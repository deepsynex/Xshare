//! QUIC (quinn + rustls TLS 1.3) and TCP+TLS 1.3 transport adapters with automatic fallback.

pub mod quic;
pub mod tcp_tls;

use std::net::SocketAddr;
use std::sync::Arc;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use xsp_discovery::{DiscoveredPeer, TransportKind};
use xsp_protocol::{ProtocolError, XspFrame};
use xsp_security::{DeviceIdentity, TlsCertificateBundle};

pub const XSP_ALPN: &[u8] = b"xsp/1";

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("QUIC error: {0}")]
    Quic(String),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("No reachable transport endpoint available for peer")]
    NoReachableEndpoint,
    #[error("Protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("Security error: {0}")]
    Security(#[from] xsp_security::SecurityError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub trait DynStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> DynStream for T {}

pub type BoxedStream = Box<dyn DynStream>;

pub struct BiStream {
    pub send: Box<dyn AsyncWrite + Unpin + Send>,
    pub recv: Box<dyn AsyncRead + Unpin + Send>,
}

/// Creates a pair of in-memory bidirectional streams backed by `tokio::io::duplex` for bridging BLE GATT.
pub fn create_duplex_bistream_pair(buffer_bytes: usize) -> (BiStream, BiStream) {
    let (a, b) = tokio::io::duplex(buffer_bytes.max(16 * 1024));
    let (r_a, w_a) = tokio::io::split(a);
    let (r_b, w_b) = tokio::io::split(b);
    (
        BiStream {
            send: Box::new(w_a),
            recv: Box::new(r_a),
        },
        BiStream {
            send: Box::new(w_b),
            recv: Box::new(r_b),
        },
    )
}

impl BiStream {
    pub async fn write_frame(&mut self, frame: &XspFrame) -> Result<(), TransportError> {
        frame.write_to(&mut self.send).await?;
        Ok(())
    }

    pub async fn read_frame(&mut self) -> Result<XspFrame, TransportError> {
        Ok(XspFrame::read_from(&mut self.recv).await?)
    }
}

pub enum XspConnection {
    Quic(quinn::Connection),
    TcpTls(Arc<tokio::sync::Mutex<Option<BiStream>>>, SocketAddr),
    BleGatt(Arc<tokio::sync::Mutex<Option<BiStream>>>, String),
}

impl XspConnection {
    pub fn remote_addr(&self) -> SocketAddr {
        match self {
            Self::Quic(conn) => conn.remote_address(),
            Self::TcpTls(_, addr) => *addr,
            Self::BleGatt(_, _) => SocketAddr::from(([0, 0, 0, 0], 0)),
        }
    }

    pub fn ble_identifier(&self) -> Option<&str> {
        match self {
            Self::BleGatt(_, id) => Some(id.as_str()),
            _ => None,
        }
    }

    pub fn transport_kind(&self) -> TransportKind {
        match self {
            Self::Quic(_) => TransportKind::LanQuic,
            Self::TcpTls(_, _) => TransportKind::LanTcpTls,
            Self::BleGatt(_, _) => TransportKind::BluetoothGatt,
        }
    }

    pub fn supports_parallel_streams(&self) -> bool {
        matches!(self, Self::Quic(_))
    }

    pub async fn open_bi(&self) -> Result<BiStream, TransportError> {
        match self {
            Self::Quic(conn) => {
                let (send, recv) = conn
                    .open_bi()
                    .await
                    .map_err(|e| TransportError::Quic(e.to_string()))?;
                Ok(BiStream {
                    send: Box::new(send),
                    recv: Box::new(recv),
                })
            }
            Self::TcpTls(slot, _) => slot
                .lock()
                .await
                .take()
                .ok_or_else(|| TransportError::Tls("TCP TLS stream already claimed".into())),
            Self::BleGatt(slot, _) => slot
                .lock()
                .await
                .take()
                .ok_or_else(|| TransportError::Tls("BLE GATT stream already claimed".into())),
        }
    }

    pub async fn accept_bi(&self) -> Result<BiStream, TransportError> {
        match self {
            Self::Quic(conn) => {
                let (send, recv) = conn
                    .accept_bi()
                    .await
                    .map_err(|e| TransportError::Quic(e.to_string()))?;
                Ok(BiStream {
                    send: Box::new(send),
                    recv: Box::new(recv),
                })
            }
            Self::TcpTls(slot, _) => slot
                .lock()
                .await
                .take()
                .ok_or_else(|| TransportError::Tls("TCP TLS stream already claimed".into())),
            Self::BleGatt(slot, _) => slot
                .lock()
                .await
                .take()
                .ok_or_else(|| TransportError::Tls("BLE GATT stream already claimed".into())),
        }
    }
}

/// Connects to the highest-priority reachable endpoint of `peer` (QUIC first, then TCP+TLS fallback).
pub async fn connect_best(
    peer: &DiscoveredPeer,
    _identity: &DeviceIdentity,
) -> Result<XspConnection, TransportError> {
    let mut candidates = peer.endpoints.clone();
    candidates.sort_by_key(|e| (e.kind, std::cmp::Reverse(e.signal_quality)));

    for ep in candidates {
        let Some(addr) = ep.addr else { continue };
        match ep.kind {
            TransportKind::WifiDirect | TransportKind::LanQuic => {
                if let Ok(conn) = quic::connect_quic(addr).await {
                    return Ok(XspConnection::Quic(conn));
                }
            }
            TransportKind::LanTcpTls => {
                if let Ok(conn) = tcp_tls::connect_tcp_tls(addr).await {
                    return Ok(conn);
                }
            }
            _ => {}
        }
    }
    Err(TransportError::NoReachableEndpoint)
}

pub async fn start_listeners(
    quic_bind: SocketAddr,
    tcp_bind: SocketAddr,
    identity: &DeviceIdentity,
) -> Result<(quic::QuicListener, tcp_tls::TcpTlsListener), TransportError> {
    let cert_bundle = TlsCertificateBundle::generate_for_device(identity)?;
    let quic_listener = quic::QuicListener::bind(quic_bind, &cert_bundle)?;
    let tcp_listener = tcp_tls::TcpTlsListener::bind(tcp_bind, &cert_bundle).await?;
    Ok((quic_listener, tcp_listener))
}
