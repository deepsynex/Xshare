use crate::registry::{DiscoveredPeer, TransportEndpoint, TransportKind};
use crate::DiscoveryError;
use rand::RngCore;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::RwLock;
use xsp_protocol::{DiscoveryAnnouncePayload, OsType, XspFrame, XspPayload};
use xsp_security::DeviceIdentity;

pub const XSP_DISCOVERY_PORT: u16 = 48554;
pub const XSP_DISCOVERY_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 78, 83);

#[derive(Clone)]
pub struct LocalNodeConfig {
    pub os_type: OsType,
    pub device_name: String,
    pub device_model: String,
    pub transport_mask: u32,
    pub quic_port: u16,
    pub tcp_port: u16,
    pub max_streams: u16,
    pub max_chunk_size: u32,
}

pub struct UdpDiscoveryService {
    socket: Arc<UdpSocket>,
    identity: Arc<DeviceIdentity>,
    config: Arc<RwLock<LocalNodeConfig>>,
}

impl UdpDiscoveryService {
    pub async fn bind(
        port: u16,
        identity: Arc<DeviceIdentity>,
        config: LocalNodeConfig,
    ) -> Result<Self, DiscoveryError> {
        let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_reuse_address(true)?;
        sock.set_broadcast(true)?;
        sock.set_nonblocking(true)?;
        let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
        sock.bind(&socket2::SockAddr::from(bind_addr))?;

        let std_sock: std::net::UdpSocket = sock.into();
        let udp = UdpSocket::from_std(std_sock)?;
        let _ = udp.join_multicast_v4(XSP_DISCOVERY_MULTICAST_V4, Ipv4Addr::UNSPECIFIED);

        Ok(Self {
            socket: Arc::new(udp),
            identity,
            config: Arc::new(RwLock::new(config)),
        })
    }

    pub async fn broadcast_announce(&self) -> Result<(), DiscoveryError> {
        let cfg = self.config.read().await.clone();
        let mut msg_id = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut msg_id);
        let frame = XspFrame::new(
            0,
            msg_id,
            self.identity.device_id,
            [0u8; 16],
            now_ms(),
            XspPayload::DiscoveryAnnounce(DiscoveryAnnouncePayload {
                os_type: cfg.os_type,
                transport_mask: cfg.transport_mask,
                quic_port: cfg.quic_port,
                tcp_port: cfg.tcp_port,
                max_streams: cfg.max_streams,
                max_chunk_size: cfg.max_chunk_size,
                ed25519_pubkey: self.identity.public_key_bytes(),
                device_name: cfg.device_name,
                device_model: cfg.device_model,
            }),
        );
        let bytes = frame.encode_bytes()?;
        let mcast = SocketAddr::V4(SocketAddrV4::new(XSP_DISCOVERY_MULTICAST_V4, XSP_DISCOVERY_PORT));
        let bcast = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, XSP_DISCOVERY_PORT));
        let _ = self.socket.send_to(&bytes, mcast).await;
        let _ = self.socket.send_to(&bytes, bcast).await;
        Ok(())
    }

    pub async fn send_query(&self) -> Result<(), DiscoveryError> {
        let cfg = self.config.read().await;
        let mut msg_id = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut msg_id);
        let frame = XspFrame::new(
            0,
            msg_id,
            self.identity.device_id,
            [0u8; 16],
            now_ms(),
            XspPayload::DiscoveryQuery {
                os_type: cfg.os_type,
                transport_mask: cfg.transport_mask,
            },
        );
        let bytes = frame.encode_bytes()?;
        let mcast = SocketAddr::V4(SocketAddrV4::new(XSP_DISCOVERY_MULTICAST_V4, XSP_DISCOVERY_PORT));
        let _ = self.socket.send_to(&bytes, mcast).await;
        Ok(())
    }

    pub async fn recv_once(&self) -> Result<Option<DiscoveredPeer>, DiscoveryError> {
        let mut buf = vec![0u8; 4096];
        let (len, from_addr) = self.socket.recv_from(&mut buf).await?;
        let frame = match XspFrame::decode_bytes(&buf[..len]) {
            Ok(f) => f,
            Err(_) => return Ok(None),
        };
        if frame.header.sender_device_id == self.identity.device_id {
            return Ok(None);
        }
        match frame.payload {
            XspPayload::DiscoveryAnnounce(ann) => {
                if xsp_security::identity::derive_device_id(&ann.ed25519_pubkey)
                    != frame.header.sender_device_id
                {
                    return Ok(None);
                }
                let mut endpoints = Vec::new();
                if ann.quic_port > 0 {
                    endpoints.push(TransportEndpoint {
                        kind: TransportKind::LanQuic,
                        addr: Some(SocketAddr::new(from_addr.ip(), ann.quic_port)),
                        ble_identifier: None,
                        signal_quality: 95,
                    });
                }
                if ann.tcp_port > 0 {
                    endpoints.push(TransportEndpoint {
                        kind: TransportKind::LanTcpTls,
                        addr: Some(SocketAddr::new(from_addr.ip(), ann.tcp_port)),
                        ble_identifier: None,
                        signal_quality: 85,
                    });
                }
                Ok(Some(DiscoveredPeer {
                    device_id: frame.header.sender_device_id,
                    ed25519_pubkey: Some(ann.ed25519_pubkey),
                    device_name: ann.device_name,
                    device_model: ann.device_model,
                    os_type: ann.os_type,
                    transport_mask: ann.transport_mask,
                    max_streams: ann.max_streams,
                    max_chunk_size: ann.max_chunk_size,
                    trusted: false,
                    last_seen_ms: now_ms(),
                    endpoints,
                }))
            }
            XspPayload::DiscoveryQuery { .. } => {
                let _ = self.broadcast_announce().await;
                Ok(None)
            }
            _ => Ok(None),
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
