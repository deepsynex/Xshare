//! High-level XShare engine: peer registry, handshake, multi-recipient transfer manager,
//! pause/resume/cancel control, incoming approval gating, and streaming transfer execution.

pub mod session;

use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{broadcast, oneshot, watch, Mutex, RwLock, Semaphore};
use xsp_discovery::udp_beacon::LocalNodeConfig;
use xsp_discovery::{DiscoveredPeer, PeerRegistry, TransportEndpoint, TransportKind, UdpDiscoveryService};
use xsp_file_transfer::build_offer_entries;
use xsp_protocol::{
    FileOfferEntry, HelloPayload, OsType, PairRequestPayload,
    TransferRejectPayload, XspFrame, XspPayload, FLAG_ACK_REQUESTED, TRANSPORT_BLE,
    TRANSPORT_QUIC_LAN, TRANSPORT_TCP_TLS, XSP_DEFAULT_CHUNK_SIZE, XSP_VERSION_1_0,
};
use xsp_security::{DeviceIdentity, PairingSession, TrustStore};
use xsp_transport::{connect_best, create_duplex_bistream_pair, start_listeners, BiStream, XspConnection};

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
    #[error("Cannot connect to your own device")]
    SelfPeerRejected,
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
    PeerRemoved { device_id_hex: String },
    PeerConnected { peer: DiscoveredPeer, sas_code: String, transport: String },
    PeerDisconnected { peer_device_id_hex: String, reason: String },
    IncomingOffer { offer: IncomingOfferPrompt },
    TransferProgress { progress: TransferProgressEvent },
    TransferCompleted { transfer_id_hex: String, peer_device_id_hex: String, verified: bool },
    TransferFailed { transfer_id_hex: String, peer_device_id_hex: String, error: String },
    PairingCodeReady { pairing_id_hex: String, peer_name: String, sas_code: String },
    PairingPinChanged { pin: String },
    BleConnectClient { ble_address: String },
    BleSendData { ble_address: String, as_server: bool, hex_data: String },
    BleCloseSession { ble_address: String, as_server: bool },
}

struct ActiveConnectionHandle {
    peer_id: [u8; 16],
    cancel_tx: watch::Sender<bool>,
    shared_ble_ctrl: Option<Arc<Mutex<BiStream>>>,
}

pub struct XShareEngine {
    pub config: RwLock<EngineConfig>,
    pub identity: Arc<DeviceIdentity>,
    pub trust_store: Arc<RwLock<TrustStore>>,
    pub registry: Arc<RwLock<PeerRegistry>>,
    pub events_tx: broadcast::Sender<EngineEvent>,
    pending_decisions: Arc<Mutex<HashMap<String, oneshot::Sender<bool>>>>,
    pause_flags: Arc<RwLock<HashMap<String, Arc<watch::Sender<bool>>>>>,
    memory_budget: Arc<Semaphore>,
    listening_ports: RwLock<(u16, u16)>,
    local_ips: RwLock<Vec<IpAddr>>,
    active_connection: Mutex<Option<ActiveConnectionHandle>>,
    pair_pin: RwLock<String>,
    require_pin_for_incoming: AtomicBool,
    pin_verified_peers: RwLock<HashSet<[u8; 16]>>,
    ble_inbound_txs: Arc<RwLock<HashMap<(String, bool), (u64, tokio::sync::mpsc::UnboundedSender<Vec<u8>>)>>>,
}

impl XShareEngine {
    pub fn new(config: EngineConfig) -> Result<Arc<Self>, EngineError> {
        let identity = Arc::new(DeviceIdentity::load_or_create(&config.identity_path)?);
        let trust_store = Arc::new(RwLock::new(TrustStore::load(&config.trust_store_path)?));
        let (events_tx, _) = broadcast::channel(512);
        let max_permits = config.max_in_flight_mb.max(4) * 2; // 512 KiB blocks
        let mut initial_ips = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
            if sock.connect("8.8.8.8:80").is_ok() {
                if let Ok(local) = sock.local_addr() {
                    initial_ips.push(local.ip());
                }
            }
        }
        Ok(Arc::new(Self {
            config: RwLock::new(config),
            identity,
            trust_store,
            registry: Arc::new(RwLock::new(PeerRegistry::default())),
            events_tx,
            pending_decisions: Arc::new(Mutex::new(HashMap::new())),
            pause_flags: Arc::new(RwLock::new(HashMap::new())),
            memory_budget: Arc::new(Semaphore::new(max_permits)),
            listening_ports: RwLock::new((0, 0)),
            local_ips: RwLock::new(initial_ips),
            active_connection: Mutex::new(None),
            pair_pin: RwLock::new(xsp_security::pairing::generate_pin_4digit()),
            require_pin_for_incoming: AtomicBool::new(true),
            pin_verified_peers: RwLock::new(HashSet::new()),
            ble_inbound_txs: Arc::new(RwLock::new(HashMap::new())),
        }))
    }

    pub async fn set_local_ips(&self, mut ips: Vec<IpAddr>) {
        if !ips.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)) {
            ips.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
        }
        *self.local_ips.write().await = ips;
    }

    pub fn is_self_sync(&self, device_id: &[u8; 16], addr: Option<SocketAddr>) -> bool {
        if device_id == &self.identity.device_id {
            return true;
        }
        if device_id[8..] == [0u8; 8] && device_id[..8] == self.identity.device_id[..8] {
            return true;
        }
        if let Some(sa) = addr {
            let (q_port, t_port) = self.listening_ports.try_read().map(|g| *g).unwrap_or((0, 0));
            let is_own_port = (q_port > 0 && sa.port() == q_port) || (t_port > 0 && sa.port() == t_port);
            if is_own_port {
                if sa.ip().is_loopback() {
                    return true;
                }
                if let Ok(ips) = self.local_ips.try_read() {
                    if ips.contains(&sa.ip()) {
                        return true;
                    }
                }
            }
        }
        false
    }

    pub fn subscribe(&self) -> broadcast::Receiver<EngineEvent> {
        self.events_tx.subscribe()
    }

    pub fn device_id_hex(&self) -> String {
        xsp_security::identity::encode_hex(&self.identity.device_id)
    }

    pub async fn pair_pin(&self) -> String {
        self.pair_pin.read().await.clone()
    }

    pub async fn regenerate_pair_pin(&self) -> String {
        let next = xsp_security::pairing::generate_pin_4digit();
        *self.pair_pin.write().await = next.clone();
        self.pin_verified_peers.write().await.clear();
        let _ = self.events_tx.send(EngineEvent::PairingPinChanged { pin: next.clone() });
        next
    }

    pub async fn set_pair_pin(&self, pin: &str) -> Result<(), EngineError> {
        if pin.len() != 4 || !pin.bytes().all(|b| b.is_ascii_digit()) {
            return Err(EngineError::Rejected("PIN must be exactly 4 digits".into()));
        }
        *self.pair_pin.write().await = pin.to_owned();
        self.pin_verified_peers.write().await.clear();
        let _ = self.events_tx.send(EngineEvent::PairingPinChanged { pin: pin.to_owned() });
        Ok(())
    }

    pub fn set_require_pin_for_incoming(&self, required: bool) {
        self.require_pin_for_incoming.store(required, Ordering::Relaxed);
    }

    pub fn require_pin_for_incoming(&self) -> bool {
        self.require_pin_for_incoming.load(Ordering::Relaxed)
    }

    pub(crate) async fn mark_peer_pin_verified(
        &self,
        peer_id: [u8; 16],
        pubkey: [u8; 32],
        name: &str,
    ) {
        self.pin_verified_peers.write().await.insert(peer_id);
        self.trust_store.write().await.upsert(xsp_security::identity::TrustedDeviceRecord {
            device_id_hex: xsp_security::identity::encode_hex(&peer_id),
            ed25519_pubkey_hex: xsp_security::identity::encode_hex(&pubkey),
            device_name: name.to_owned(),
            auto_accept: false,
            paired_at_ms: now_ms(),
        });
    }

    pub(crate) async fn is_peer_pin_verified(&self, peer_id: &[u8; 16]) -> bool {
        !self.require_pin_for_incoming() || self.pin_verified_peers.read().await.contains(peer_id)
    }

    pub(crate) async fn borrow_active_ble_ctrl(&self, peer_id: &[u8; 16]) -> Option<Arc<Mutex<BiStream>>> {
        let g = self.active_connection.lock().await;
        g.as_ref()
            .filter(|h| &h.peer_id == peer_id)
            .and_then(|h| h.shared_ble_ctrl.clone())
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
        *self.listening_ports.write().await = (actual_quic.port(), actual_tcp.port());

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
                    if peer.device_id == engine_recv.identity.device_id {
                        continue;
                    }
                    peer.trusted = engine_recv.trust_store.read().await.is_paired(&peer.device_id);
                    let removed = {
                        let mut reg = engine_recv.registry.write().await;
                        let mut rem = Vec::new();
                        for ep in &peer.endpoints {
                            if let Some(a) = ep.addr {
                                rem.extend(reg.remove_synthetic_matching_addr(a, &peer.device_id));
                            }
                        }
                        reg.upsert_endpoint(peer.clone());
                        rem
                    };
                    for old_id in removed {
                        let _ = engine_recv.events_tx.send(EngineEvent::PeerRemoved {
                            device_id_hex: xsp_security::identity::encode_hex(&old_id),
                        });
                    }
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
        let (sas_code, shared_secret) = pairing.compute_sas_and_secret(
            peer_hello.x25519_ephemeral_pubkey,
            &peer_hello.nonce,
            &resp_hello.nonce,
            &peer_id,
            &self.identity.device_id,
        );
        let mut msg_id = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut msg_id);
        let ack_frame = XspFrame::new(
            0,
            msg_id,
            self.identity.device_id,
            peer_id,
            now_ms(),
            XspPayload::HelloAck(resp_hello.clone()),
        );
        ctrl.write_frame(&ack_frame).await?;
        session::run_receiver_session(
            self,
            conn,
            ctrl,
            peer_id,
            peer_hello.ed25519_pubkey,
            sas_code,
            shared_secret,
            peer_hello.nonce,
            resp_hello.nonce,
        )
        .await
    }

    pub async fn connect_and_handshake(self: &Arc<Self>, peer: &DiscoveredPeer) -> Result<(XspConnection, BiStream), EngineError> {
        let (conn, ctrl, _, _, _, _, _, _) = self.connect_and_handshake_with_sas(peer).await?;
        Ok((conn, ctrl))
    }

    pub async fn connect_and_handshake_with_sas(
        self: &Arc<Self>,
        peer: &DiscoveredPeer,
    ) -> Result<(XspConnection, BiStream, [u8; 16], [u8; 32], String, [u8; 32], [u8; 32], [u8; 32]), EngineError> {
        let conn = match connect_best(peer, &self.identity).await {
            Ok(c) => c,
            Err(ip_err) => {
                if let Some(ble_id) = peer.endpoints.iter().find_map(|e| e.ble_identifier.as_deref()) {
                    self.open_ble_client_connection(ble_id).await?
                } else {
                    return Err(ip_err.into());
                }
            }
        };
        let mut ctrl = conn.open_bi().await?;
        let pairing = PairingSession::new();
        let cfg = self.config.read().await.clone();
        let client_nonce = pairing.nonce;
        let hello = build_signed_hello(
            &self.identity,
            client_nonce,
            client_nonce,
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
        let ack_hello = match ack.payload {
            XspPayload::HelloAck(h) => {
                verify_hello_signature(&h)?;
                h
            }
            _ => {
                return Err(EngineError::Protocol(xsp_protocol::ProtocolError::MalformedFrame("expected HelloAck")));
            }
        };
        let actual_id = ack.header.sender_device_id;
        if actual_id == self.identity.device_id {
            return Err(EngineError::SelfPeerRejected);
        }
        let derived = xsp_security::identity::derive_device_id(&ack_hello.ed25519_pubkey);
        if derived != actual_id {
            return Err(EngineError::Security(xsp_security::SecurityError::CryptoVerificationFailed));
        }
        let (sas_code, shared_secret) = pairing.compute_sas_and_secret(
            ack_hello.x25519_ephemeral_pubkey,
            &client_nonce,
            &ack_hello.nonce,
            &self.identity.device_id,
            &actual_id,
        );
        Ok((
            conn,
            ctrl,
            actual_id,
            ack_hello.ed25519_pubkey,
            sas_code,
            shared_secret,
            client_nonce,
            ack_hello.nonce,
        ))
    }

    /// Establishes a verified static single XSP connection requiring the responder's 4-digit PIN.
    pub async fn connect_peer(
        self: &Arc<Self>,
        peer_id: [u8; 16],
        pin_4digit: &str,
    ) -> Result<(DiscoveredPeer, String, String), EngineError> {
        if pin_4digit.len() != 4 || !pin_4digit.bytes().all(|b| b.is_ascii_digit()) {
            return Err(EngineError::Rejected("4-digit PIN is required for P2P connection".into()));
        }
        self.disconnect_peer().await;

        let peer = {
            let reg = self.registry.read().await;
            reg.get(&peer_id).cloned().ok_or(EngineError::UnknownPeer)?
        };
        if self.is_self_sync(&peer.device_id, peer.best_endpoint().and_then(|e| e.addr)) {
            return Err(EngineError::SelfPeerRejected);
        }

        let (conn, mut ctrl, actual_id, actual_pubkey, sas_code, shared_secret, client_nonce, server_nonce) =
            self.connect_and_handshake_with_sas(&peer).await?;

        let mut pairing_id = [0u8; 16];
        let mut init_nonce = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut pairing_id);
        rand::thread_rng().fill_bytes(&mut init_nonce);
        let commitment = xsp_security::pairing::pin_commitment(
            &shared_secret,
            &client_nonce,
            &server_nonce,
            pin_4digit,
        );
        let signature = xsp_security::pairing::sign_pair_request(
            &self.identity,
            &pairing_id,
            &commitment,
            &init_nonce,
        );
        let mut pair_msg_id = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut pair_msg_id);
        ctrl.write_frame(&XspFrame::new(
            FLAG_ACK_REQUESTED,
            pair_msg_id,
            self.identity.device_id,
            actual_id,
            now_ms(),
            XspPayload::PairRequest(PairRequestPayload {
                pairing_id,
                sas_commitment_sha256: commitment,
                initiator_nonce: init_nonce,
                signature,
            }),
        ))
        .await?;

        let pair_resp = tokio::time::timeout(Duration::from_secs(15), ctrl.read_frame())
            .await
            .map_err(|_| EngineError::Rejected("4-digit PIN handshake timed out".into()))??;
        match pair_resp.payload {
            XspPayload::PairComplete(pc) if pc.pairing_id == pairing_id && pc.status == 0 => {
                self.mark_peer_pin_verified(actual_id, actual_pubkey, &peer.device_name).await;
            }
            XspPayload::PairComplete(_) => {
                return Err(EngineError::Rejected("Incorrect 4-digit PIN".into()));
            }
            XspPayload::Error(err) => {
                return Err(EngineError::Rejected(err.message));
            }
            _ => {
                return Err(EngineError::Protocol(xsp_protocol::ProtocolError::MalformedFrame("expected PairComplete")));
            }
        }

        let ping_nonce = rand::thread_rng().next_u64();
        let mut msg_id = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut msg_id);
        ctrl.write_frame(&XspFrame::new(
            FLAG_ACK_REQUESTED,
            msg_id,
            self.identity.device_id,
            actual_id,
            now_ms(),
            XspPayload::Ping(ping_nonce),
        ))
        .await?;

        let pong = tokio::time::timeout(Duration::from_secs(8), ctrl.read_frame())
            .await
            .map_err(|_| EngineError::Protocol(xsp_protocol::ProtocolError::MalformedFrame("Ping timeout")))??;
        match pong.payload {
            XspPayload::Pong(n) if n == ping_nonce => {}
            _ => return Err(EngineError::Protocol(xsp_protocol::ProtocolError::MalformedFrame("expected Pong"))),
        }

        let remote_addr = conn.remote_addr();
        let ble_id = conn.ble_identifier().map(str::to_owned);
        let transport_kind = conn.transport_kind();
        let transport_label = match transport_kind {
            TransportKind::LanQuic => "QUIC TLS 1.3".to_owned(),
            TransportKind::WifiDirect => "Wi-Fi Direct QUIC".to_owned(),
            TransportKind::BluetoothGatt => "Bluetooth BLE (Offline P2P)".to_owned(),
            _ => "TCP TLS 1.3".to_owned(),
        };
        let mut updated_peer = DiscoveredPeer {
            device_id: actual_id,
            ed25519_pubkey: Some(actual_pubkey),
            device_name: peer.device_name.clone(),
            device_model: peer.device_model.clone(),
            os_type: peer.os_type,
            transport_mask: peer.transport_mask,
            max_streams: peer.max_streams,
            max_chunk_size: peer.max_chunk_size,
            trusted: true,
            last_seen_ms: now_ms(),
            endpoints: peer.endpoints.clone(),
        };
        if transport_kind != TransportKind::BluetoothGatt
            && remote_addr.port() > 0
            && !updated_peer.endpoints.iter().any(|e| e.addr == Some(remote_addr))
        {
            updated_peer.endpoints.push(TransportEndpoint {
                kind: transport_kind,
                addr: Some(remote_addr),
                ble_identifier: None,
                signal_quality: 100,
            });
        }
        if let Some(ref b_id) = ble_id {
            if !updated_peer.endpoints.iter().any(|e| e.ble_identifier.as_deref() == Some(b_id.as_str())) {
                updated_peer.endpoints.push(TransportEndpoint {
                    kind: TransportKind::BluetoothGatt,
                    addr: None,
                    ble_identifier: Some(b_id.clone()),
                    signal_quality: 90,
                });
            }
        }

        {
            let mut reg = self.registry.write().await;
            if actual_id != peer_id {
                reg.remove(&peer_id);
                let _ = self.events_tx.send(EngineEvent::PeerRemoved {
                    device_id_hex: xsp_security::identity::encode_hex(&peer_id),
                });
            }
            if remote_addr.port() > 0 {
                for rem in reg.remove_synthetic_matching_addr(remote_addr, &actual_id) {
                    let _ = self.events_tx.send(EngineEvent::PeerRemoved {
                        device_id_hex: xsp_security::identity::encode_hex(&rem),
                    });
                }
            }
            reg.upsert_endpoint(updated_peer.clone());
            if let Some(existing) = reg.get(&actual_id) {
                updated_peer = existing.clone();
            }
        }

        let is_ble = transport_kind == TransportKind::BluetoothGatt;
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let (shared_ctrl, mut opt_ctrl) = if is_ble {
            (Some(Arc::new(Mutex::new(ctrl))), None)
        } else {
            (None, Some(ctrl))
        };
        *self.active_connection.lock().await = Some(ActiveConnectionHandle {
            peer_id: actual_id,
            cancel_tx,
            shared_ble_ctrl: shared_ctrl.clone(),
        });

        let _ = self.events_tx.send(EngineEvent::PeerConnected {
            peer: updated_peer.clone(),
            sas_code: sas_code.clone(),
            transport: transport_label.clone(),
        });

        // Keepalive Ping/Pong loop holding the single static control session open cleanly.
        let eng = self.clone();
        let peer_hex = xsp_security::identity::encode_hex(&actual_id);
        tokio::spawn(async move {
            let _keep_conn = conn;
            loop {
                tokio::select! {
                    _ = cancel_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(12)) => {
                        if *cancel_rx.borrow() {
                            break;
                        }
                        let nonce = rand::thread_rng().next_u64();
                        let mut mid = [0u8; 16];
                        rand::thread_rng().fill_bytes(&mut mid);
                        let ping = XspFrame::new(
                            FLAG_ACK_REQUESTED,
                            mid,
                            eng.identity.device_id,
                            actual_id,
                            now_ms(),
                            XspPayload::Ping(nonce),
                        );
                        if let Some(ref shared) = shared_ctrl {
                            let Ok(mut guard) = shared.try_lock() else {
                                // A BLE transfer is actively using this control stream.
                                continue;
                            };
                            if guard.write_frame(&ping).await.is_err() {
                                break;
                            }
                            match tokio::time::timeout(Duration::from_secs(8), guard.read_frame()).await {
                                Ok(Ok(frame)) if matches!(frame.payload, XspPayload::Pong(n) if n == nonce) => {}
                                _ => break,
                            }
                        } else if let Some(ref mut c) = opt_ctrl {
                            if c.write_frame(&ping).await.is_err() {
                                break;
                            }
                            match tokio::time::timeout(Duration::from_secs(8), c.read_frame()).await {
                                Ok(Ok(frame)) if matches!(frame.payload, XspPayload::Pong(n) if n == nonce) => {}
                                _ => break,
                            }
                        } else {
                            break;
                        }
                    }
                }
            }
            if !*cancel_rx.borrow() {
                let mut g = eng.active_connection.lock().await;
                if g.as_ref().map(|a| a.peer_id == actual_id).unwrap_or(false) {
                    *g = None;
                    let _ = eng.events_tx.send(EngineEvent::PeerDisconnected {
                        peer_device_id_hex: peer_hex,
                        reason: "Connection closed".to_owned(),
                    });
                }
            }
        });

        Ok((updated_peer, sas_code, transport_label))
    }

    pub async fn disconnect_peer(&self) {
        if let Some(prev) = self.active_connection.lock().await.take() {
            let _ = prev.cancel_tx.send(true);
            let _ = self.events_tx.send(EngineEvent::PeerDisconnected {
                peer_device_id_hex: xsp_security::identity::encode_hex(&prev.peer_id),
                reason: "Disconnected by user".to_owned(),
            });
        }
    }

    pub fn inject_direct_peer(&self, device_id: [u8; 16], name: String, addr: SocketAddr, quic: bool) {
        if self.is_self_sync(&device_id, Some(addr)) {
            return;
        }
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
            if reg.find_verified_by_endpoint(addr).is_some() && reg.get(&device_id).is_none() {
                return;
            }
            reg.upsert_endpoint(peer.clone());
        }
        let _ = self.events_tx.send(EngineEvent::PeerDiscovered { peer });
    }

    /// Registers a peer discovered via offline BLE (works with or without a LAN IPv4 address).
    pub fn inject_ble_peer(
        &self,
        device_id: [u8; 16],
        name: String,
        os_type: OsType,
        ble_address: String,
        wifi_addr: Option<SocketAddr>,
        signal_quality: u8,
    ) {
        if self.is_self_sync(&device_id, wifi_addr) {
            return;
        }
        let mut endpoints = Vec::new();
        let mut mask = TRANSPORT_BLE;
        if let Some(addr) = wifi_addr {
            endpoints.push(TransportEndpoint {
                kind: TransportKind::LanQuic,
                addr: Some(addr),
                ble_identifier: None,
                signal_quality,
            });
            mask |= TRANSPORT_QUIC_LAN | TRANSPORT_TCP_TLS;
        }
        endpoints.push(TransportEndpoint {
            kind: TransportKind::BluetoothGatt,
            addr: None,
            ble_identifier: Some(ble_address.clone()),
            signal_quality,
        });
        let peer = DiscoveredPeer {
            device_id,
            ed25519_pubkey: None,
            device_name: if name.trim().is_empty() {
                format!("BLE Device ({})", ble_address.chars().take(8).collect::<String>())
            } else {
                name
            },
            device_model: if wifi_addr.is_some() {
                "BLE + Wi-Fi Peer".to_owned()
            } else {
                "Bluetooth BLE (Offline P2P)".to_owned()
            },
            os_type,
            transport_mask: mask,
            max_streams: 8,
            max_chunk_size: XSP_DEFAULT_CHUNK_SIZE,
            trusted: false,
            last_seen_ms: now_ms(),
            endpoints,
        };
        if let Ok(mut reg) = self.registry.try_write() {
            if let Some(existing) = reg.find_by_ble_identifier(&ble_address) {
                if existing.ed25519_pubkey.is_some() && existing.device_id != device_id {
                    let verified_id = existing.device_id;
                    let mut merged = peer.clone();
                    merged.device_id = verified_id;
                    merged.ed25519_pubkey = existing.ed25519_pubkey;
                    reg.upsert_endpoint(merged.clone());
                    let _ = self.events_tx.send(EngineEvent::PeerDiscovered { peer: merged });
                    return;
                }
            }
            reg.upsert_endpoint(peer.clone());
        }
        let _ = self.events_tx.send(EngineEvent::PeerDiscovered { peer });
    }

    pub async fn open_ble_client_connection(
        self: &Arc<Self>,
        ble_address: &str,
    ) -> Result<XspConnection, EngineError> {
        let conn = self.spawn_ble_bridge(ble_address.to_owned(), false).await;
        let _ = self.events_tx.send(EngineEvent::BleConnectClient {
            ble_address: ble_address.to_owned(),
        });
        Ok(conn)
    }

    pub async fn on_ble_server_connected(self: &Arc<Self>, ble_address: String) {
        let conn = self.spawn_ble_bridge(ble_address, true).await;
        let eng = self.clone();
        tokio::spawn(async move {
            let _ = eng.handle_incoming_connection(conn).await;
        });
    }

    async fn spawn_ble_bridge(self: &Arc<Self>, ble_address: String, as_server: bool) -> XspConnection {
        static BLE_SESSION_SEQ: AtomicU64 = AtomicU64::new(1);
        let session_id = BLE_SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
        let (local_bi, mut bridge_bi) = create_duplex_bistream_pair(256 * 1024);
        let (in_tx, mut in_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        self.ble_inbound_txs
            .write()
            .await
            .insert((ble_address.clone(), as_server), (session_id, in_tx));

        let eng_out = self.clone();
        let addr_out = ble_address.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                match bridge_bi.recv.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let hex_data = xsp_security::identity::encode_hex(&buf[..n]);
                        let _ = eng_out.events_tx.send(EngineEvent::BleSendData {
                            ble_address: addr_out.clone(),
                            as_server,
                            hex_data,
                        });
                    }
                }
            }
            let still_active = {
                let mut g = eng_out.ble_inbound_txs.write().await;
                if g.get(&(addr_out.clone(), as_server)).map(|(id, _)| *id) == Some(session_id) {
                    g.remove(&(addr_out.clone(), as_server));
                    true
                } else {
                    false
                }
            };
            if still_active {
                let _ = eng_out.events_tx.send(EngineEvent::BleCloseSession {
                    ble_address: addr_out,
                    as_server,
                });
            }
        });

        tokio::spawn(async move {
            while let Some(chunk) = in_rx.recv().await {
                if bridge_bi.send.write_all(&chunk).await.is_err() {
                    break;
                }
                let _ = bridge_bi.send.flush().await;
            }
        });

        XspConnection::BleGatt(Arc::new(Mutex::new(Some(local_bi))), ble_address)
    }

    pub async fn on_ble_data_received(&self, ble_address: &str, as_server: bool, data: Vec<u8>) {
        if let Some((_, tx)) = self
            .ble_inbound_txs
            .read()
            .await
            .get(&(ble_address.to_owned(), as_server))
            .cloned()
        {
            let _ = tx.send(data);
        }
    }

    pub async fn on_ble_disconnected(&self, ble_address: &str, as_server: bool) {
        self.ble_inbound_txs
            .write()
            .await
            .remove(&(ble_address.to_owned(), as_server));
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
