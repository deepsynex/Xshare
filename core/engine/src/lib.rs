//! High-level XShare engine: peer registry, handshake, multi-recipient transfer manager,
//! pause/resume/cancel control, incoming approval gating, and streaming transfer execution.

pub mod session;

use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::sync::{broadcast, oneshot, Mutex, RwLock, Semaphore};
use xsp_discovery::udp_beacon::LocalNodeConfig;
use xsp_discovery::{DiscoveredPeer, PeerRegistry, TransportEndpoint, TransportKind, UdpDiscoveryService};
use xsp_file_transfer::build_offer_entries;
use xsp_protocol::{
    FileOfferEntry, HelloPayload, OsType, TransferRejectPayload, XspFrame,
    XspPayload, FLAG_ACK_REQUESTED, TRANSPORT_QUIC_LAN, TRANSPORT_TCP_TLS, XSP_DEFAULT_CHUNK_SIZE,
    XSP_VERSION_1_0,
};
use xsp_security::{DeviceIdentity, PairingSession, TrustStore};
use xsp_transport::{connect_best, start_listeners, BiStream, XspConnection};

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("Protocol error: {0}")]
    Protocol(#[from] xsp_protocol::ProtocolError),
    #[error("Security error: {0}")]
    Security(#[from] xsp_security::SecurityError),
    #[error("Discovery error: {0}")]
    Discovery(#[from] xsp_discovery::DiscoveryError),
    #[error("Transport error: {0}")]
    Transport(#[from] xsp_transport::TransportError),
    #[error("File transfer error: {0}")]
    FileTransfer(#[from] xsp_file_transfer::FileTransferError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Transfer offer rejected: {0}")]
    Rejected(String),
    #[error("Transfer offer expired")]
    Expired,
    #[error("Transfer cancelled")]
    Cancelled,
    #[error("No recipients provided")]
    NoRecipients,
    #[error("Unknown peer")]
    UnknownPeer,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineConfig {
    pub device_name: String,
    pub device_model: String,
    pub os_type: OsType,
    pub identity_path: PathBuf,
    pub trust_store_path: PathBuf,
    pub download_dir: PathBuf,
    pub discovery_port: u16,
    pub quic_port: u16,
    pub tcp_port: u16,
    pub max_streams_per_peer: u16,
    pub max_in_flight_mb: usize,
    pub discoverable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncomingOfferPrompt {
    pub transfer_id_hex: String,
    pub sender_device_id_hex: String,
    pub sender_name: String,
    pub total_files: u32,
    pub total_bytes: u64,
    pub files: Vec<FileOfferEntry>,
    pub expires_at_ms: u64,
    pub trusted_peer: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferProgressEvent {
    pub transfer_id_hex: String,
    pub peer_device_id_hex: String,
    pub file_id: u32,
    pub file_name: String,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub speed_bps: u64,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum EngineEvent {
    PeerDiscovered { peer: DiscoveredPeer },
    IncomingOffer { offer: IncomingOfferPrompt },
    TransferProgress { progress: TransferProgressEvent },
    TransferCompleted { transfer_id_hex: String, peer_device_id_hex: String, verified: bool },
    TransferFailed { transfer_id_hex: String, peer_device_id_hex: String, error: String },
    PairingCodeReady { pairing_id_hex: String, peer_name: String, sas_code: String },
}

pub struct XShareEngine {
    pub config: RwLock<EngineConfig>,
    pub identity: Arc<DeviceIdentity>,
    pub trust_store: Arc<RwLock<TrustStore>>,
    pub registry: Arc<RwLock<PeerRegistry>>,
    pub events_tx: broadcast::Sender<EngineEvent>,
    pending_decisions: Arc<Mutex<HashMap<String, oneshot::Sender<bool>>>>,
    pause_flags: Arc<RwLock<HashMap<String, Arc<tokio::sync::watch::Sender<bool>>>>>,
    memory_budget: Arc<Semaphore>,
}

impl XShareEngine {
    pub fn new(config: EngineConfig) -> Result<Arc<Self>, EngineError> {
        let identity = Arc::new(DeviceIdentity::load_or_create(&config.identity_path)?);
        let trust_store = Arc::new(RwLock::new(TrustStore::load(&config.trust_store_path)?));
        let (events_tx, _) = broadcast::channel(256);
        let max_permits = config.max_in_flight_mb.max(4) * 2; // 512 KiB blocks
        Ok(Arc::new(Self {
            config: RwLock::new(config),
            identity,
            trust_store,
            registry: Arc::new(RwLock::new(PeerRegistry::default())),
            events_tx,
            pending_decisions: Arc::new(Mutex::new(HashMap::new())),
            pause_flags: Arc::new(RwLock::new(HashMap::new())),
            memory_budget: Arc::new(Semaphore::new(max_permits)),
        }))
    }

    pub fn subscribe(&self) -> broadcast::Receiver<EngineEvent> {
        self.events_tx.subscribe()
    }

    pub fn device_id_hex(&self) -> String {
        xsp_security::identity::encode_hex(&self.identity.device_id)
    }

    pub async fn respond_to_offer(&self, transfer_id_hex: &str, accept: bool) -> bool {
        if let Some(tx) = self.pending_decisions.lock().await.remove(transfer_id_hex) {
            let _ = tx.send(accept);
            true
        } else {
            false
        }
    }

    pub async fn set_transfer_paused(&self, transfer_id_hex: &str, paused: bool) -> bool {
        if let Some(tx) = self.pause_flags.read().await.get(transfer_id_hex) {
            let _ = tx.send(paused);
            true
        } else {
            false
        }
    }

    /// Starts UDP discovery + QUIC + TCP+TLS 1.3 background servers.
    pub async fn start_services(self: &Arc<Self>) -> Result<(SocketAddr, SocketAddr), EngineError> {
        let cfg = self.config.read().await.clone();
        let quic_bind = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, cfg.quic_port));
        let tcp_bind = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, cfg.tcp_port));
        let (quic_listener, tcp_listener) = start_listeners(quic_bind, tcp_bind, &self.identity).await?;
        let actual_quic = quic_listener.local_addr;
        let actual_tcp = tcp_listener.local_addr;

        // Spawn discovery service
        let local_cfg = LocalNodeConfig {
            os_type: cfg.os_type,
            device_name: cfg.device_name.clone(),
            device_model: cfg.device_model.clone(),
            transport_mask: TRANSPORT_QUIC_LAN | TRANSPORT_TCP_TLS,
            quic_port: actual_quic.port(),
            tcp_port: actual_tcp.port(),
            max_streams: cfg.max_streams_per_peer,
            max_chunk_size: XSP_DEFAULT_CHUNK_SIZE,
        };
        let disc = Arc::new(UdpDiscoveryService::bind(cfg.discovery_port, self.identity.clone(), local_cfg).await?);

        let engine_ann = self.clone();
        let disc_ann = disc.clone();
        tokio::spawn(async move {
            loop {
                if engine_ann.config.read().await.discoverable {
                    let _ = disc_ann.broadcast_announce().await;
                }
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            }
        });

        let engine_recv = self.clone();
        tokio::spawn(async move {
            loop {
                if let Ok(Some(mut peer)) = disc.recv_once().await {
                    peer.trusted = engine_recv.trust_store.read().await.is_paired(&peer.device_id);
                    engine_recv.registry.write().await.upsert_endpoint(peer.clone());
                    let _ = engine_recv.events_tx.send(EngineEvent::PeerDiscovered { peer });
                }
            }
        });

        // QUIC accept loop
        let engine_q = self.clone();
        tokio::spawn(async move {
            while let Ok(conn) = quic_listener.accept().await {
                let eng = engine_q.clone();
                tokio::spawn(async move {
                    let _ = eng.handle_incoming_connection(XspConnection::Quic(conn)).await;
                });
            }
        });

        // TCP+TLS accept loop
        let engine_t = self.clone();
        tokio::spawn(async move {
            while let Ok(conn) = tcp_listener.accept().await {
                let eng = engine_t.clone();
                tokio::spawn(async move {
                    let _ = eng.handle_incoming_connection(conn).await;
                });
            }
        });

        Ok((actual_quic, actual_tcp))
    }

    pub async fn send_files_to_peers(
        self: &Arc<Self>,
        peer_ids: &[[u8; 16]],
        paths: Vec<PathBuf>,
    ) -> Result<[u8; 16], EngineError> {
        if peer_ids.is_empty() {
            return Err(EngineError::NoRecipients);
        }
        let (sources, offers) = build_offer_entries(&paths).await?;
        let sources = Arc::new(sources);
        let offers = Arc::new(offers);

        let mut transfer_id = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut transfer_id);
        let transfer_hex = xsp_security::identity::encode_hex(&transfer_id);

        let (pause_tx, pause_rx) = tokio::sync::watch::channel(false);
        self.pause_flags
            .write()
            .await
            .insert(transfer_hex.clone(), Arc::new(pause_tx));

        let peers_snapshot = {
            let reg = self.registry.read().await;
            peer_ids
                .iter()
                .filter_map(|id| reg.get(id).cloned())
                .collect::<Vec<_>>()
        };
        if peers_snapshot.is_empty() {
            return Err(EngineError::UnknownPeer);
        }

        // Launch independent recipient tasks so failure/disconnect on one never blocks others.
        for peer in peers_snapshot {
            let eng = self.clone();
            let src = sources.clone();
            let off = offers.clone();
            let rx_pause = pause_rx.clone();
            let tid_hex = transfer_hex.clone();
            tokio::spawn(async move {
                let peer_hex = xsp_security::identity::encode_hex(&peer.device_id);
                if let Err(err) = session::run_sender_session(eng.clone(), peer, transfer_id, src, off, rx_pause).await {
                    let _ = eng.events_tx.send(EngineEvent::TransferFailed {
                        transfer_id_hex: tid_hex,
                        peer_device_id_hex: peer_hex,
                        error: err.to_string(),
                    });
                }
            });
        }
        Ok(transfer_id)
    }

    async fn handle_incoming_connection(self: Arc<Self>, conn: XspConnection) -> Result<(), EngineError> {
        let mut ctrl = conn.accept_bi().await?;
        let hello = ctrl.read_frame().await?;
        let XspPayload::Hello(peer_hello) = hello.payload else {
            return Err(EngineError::Protocol(xsp_protocol::ProtocolError::MalformedFrame("expected Hello")));
        };
        verify_hello_signature(&peer_hello)?;
        let peer_id = hello.header.sender_device_id;
        let pairing = PairingSession::new();
        let cfg = self.config.read().await.clone();
        let resp_hello = build_signed_hello(
            &self.identity,
            peer_hello.nonce,
            pairing.nonce,
            pairing.public_key,
            cfg.max_streams_per_peer,
            XSP_DEFAULT_CHUNK_SIZE,
            XSP_VERSION_1_0,
        );
        let mut msg_id = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut msg_id);
        let ack_frame = XspFrame::new(
            0,
            msg_id,
            self.identity.device_id,
            peer_id,
            now_ms(),
            XspPayload::HelloAck(resp_hello),
        );
        ctrl.write_frame(&ack_frame).await?;
        session::run_receiver_session(self, conn, ctrl, peer_id, peer_hello.ed25519_pubkey).await
    }

    pub async fn connect_and_handshake(&self, peer: &DiscoveredPeer) -> Result<(XspConnection, BiStream), EngineError> {
        let conn = connect_best(peer, &self.identity).await?;
        let mut ctrl = conn.open_bi().await?;
        let pairing = PairingSession::new();
        let cfg = self.config.read().await.clone();
        let hello = build_signed_hello(
            &self.identity,
            pairing.nonce,
            pairing.nonce,
            pairing.public_key,
            cfg.max_streams_per_peer,
            XSP_DEFAULT_CHUNK_SIZE,
            0,
        );
        let mut msg_id = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut msg_id);
        let frame = XspFrame::new(
            FLAG_ACK_REQUESTED,
            msg_id,
            self.identity.device_id,
            peer.device_id,
            now_ms(),
            XspPayload::Hello(hello),
        );
        ctrl.write_frame(&frame).await?;
        let ack = ctrl.read_frame().await?;
        match ack.payload {
            XspPayload::HelloAck(h) => verify_hello_signature(&h)?,
            _ => {
                return Err(EngineError::Protocol(xsp_protocol::ProtocolError::MalformedFrame("expected HelloAck")));
            }
        }
        Ok((conn, ctrl))
    }

    pub fn inject_direct_peer(&self, device_id: [u8; 16], name: String, addr: SocketAddr, quic: bool) {
        let kind = if quic { TransportKind::LanQuic } else { TransportKind::LanTcpTls };
        let peer = DiscoveredPeer {
            device_id,
            ed25519_pubkey: None,
            device_name: name,
            device_model: "Direct Peer".to_owned(),
            os_type: OsType::Unknown,
            transport_mask: TRANSPORT_QUIC_LAN | TRANSPORT_TCP_TLS,
            max_streams: 8,
            max_chunk_size: XSP_DEFAULT_CHUNK_SIZE,
            trusted: false,
            last_seen_ms: now_ms(),
            endpoints: vec![TransportEndpoint {
                kind,
                addr: Some(addr),
                ble_identifier: None,
                signal_quality: 100,
            }],
        };
        if let Ok(mut reg) = self.registry.try_write() {
            reg.upsert_endpoint(peer.clone());
        }
        let _ = self.events_tx.send(EngineEvent::PeerDiscovered { peer });
    }
}

pub fn build_signed_hello(
    identity: &DeviceIdentity,
    _peer_nonce: [u8; 32],
    nonce: [u8; 32],
    x25519_pub: [u8; 32],
    max_streams: u16,
    preferred_chunk: u32,
    selected_version: u16,
) -> HelloPayload {
    let mut signed_msg = Vec::with_capacity(10 + 4 + 32 + 32);
    signed_msg.extend_from_slice(b"XSP1-HELLO");
    signed_msg.extend_from_slice(&XSP_VERSION_1_0.to_be_bytes());
    signed_msg.extend_from_slice(&XSP_VERSION_1_0.to_be_bytes());
    signed_msg.extend_from_slice(&nonce);
    signed_msg.extend_from_slice(&x25519_pub);
    let signature = identity.sign(&signed_msg);

    HelloPayload {
        min_version: XSP_VERSION_1_0,
        max_version: XSP_VERSION_1_0,
        selected_version,
        transport_mask: TRANSPORT_QUIC_LAN | TRANSPORT_TCP_TLS,
        max_parallel_streams: max_streams,
        preferred_chunk_size: preferred_chunk,
        nonce,
        x25519_ephemeral_pubkey: x25519_pub,
        ed25519_pubkey: identity.public_key_bytes(),
        signature,
    }
}

pub fn verify_hello_signature(h: &HelloPayload) -> Result<(), EngineError> {
    let mut signed_msg = Vec::with_capacity(10 + 4 + 32 + 32);
    signed_msg.extend_from_slice(b"XSP1-HELLO");
    signed_msg.extend_from_slice(&h.min_version.to_be_bytes());
    signed_msg.extend_from_slice(&h.max_version.to_be_bytes());
    signed_msg.extend_from_slice(&h.nonce);
    signed_msg.extend_from_slice(&h.x25519_ephemeral_pubkey);
    DeviceIdentity::verify_peer(&h.ed25519_pubkey, &signed_msg, &h.signature)?;
    Ok(())
}

pub fn make_reject_frame(
    sender_id: [u8; 16],
    receiver_id: [u8; 16],
    transfer_id: [u8; 16],
    code: u16,
    reason: &str,
) -> XspFrame {
    let mut msg_id = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut msg_id);
    XspFrame::new(
        0,
        msg_id,
        sender_id,
        receiver_id,
        now_ms(),
        XspPayload::TransferReject(TransferRejectPayload {
            transfer_id,
            reason_code: code,
            reason: reason.to_owned(),
        }),
    )
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
