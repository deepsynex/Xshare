use crate::{TransportError, XSP_ALPN};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Endpoint, ServerConfig, TransportConfig};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;
use xsp_security::{build_tls_client_config, build_tls_server_config, TlsCertificateBundle};

pub struct QuicListener {
    pub endpoint: Endpoint,
    pub local_addr: SocketAddr,
}

impl QuicListener {
    pub fn bind(bind_addr: SocketAddr, cert: &TlsCertificateBundle) -> Result<Self, TransportError> {
        let tls_server = build_tls_server_config(cert, &[XSP_ALPN])?;
        let quic_tls = QuicServerConfig::try_from(tls_server)
            .map_err(|e| TransportError::Quic(e.to_string()))?;
        let mut server_cfg = ServerConfig::with_crypto(Arc::new(quic_tls));
        let mut transport = TransportConfig::default();
        transport.max_concurrent_bidi_streams(64u32.into());
        transport.keep_alive_interval(Some(Duration::from_secs(5)));
        transport.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
        server_cfg.transport_config(Arc::new(transport));

        let endpoint = Endpoint::server(server_cfg, bind_addr)?;
        let local_addr = endpoint.local_addr()?;
        Ok(Self {
            endpoint,
            local_addr,
        })
    }

    pub async fn accept(&self) -> Result<quinn::Connection, TransportError> {
        let connecting = self
            .endpoint
            .accept()
            .await
            .ok_or_else(|| TransportError::Quic("QUIC endpoint closed".into()))?;
        connecting
            .await
            .map_err(|e| TransportError::Quic(e.to_string()))
    }
}

pub async fn connect_quic(addr: SocketAddr) -> Result<quinn::Connection, TransportError> {
    let tls_client = build_tls_client_config(None, &[XSP_ALPN])?;
    let quic_tls = QuicClientConfig::try_from(tls_client)
        .map_err(|e| TransportError::Quic(e.to_string()))?;
    let mut client_cfg = ClientConfig::new(Arc::new(quic_tls));
    let mut transport = TransportConfig::default();
    transport.max_concurrent_bidi_streams(64u32.into());
    transport.keep_alive_interval(Some(Duration::from_secs(5)));
    client_cfg.transport_config(Arc::new(transport));

    let bind_ep = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
    let mut endpoint = Endpoint::client(bind_ep)?;
    endpoint.set_default_client_config(client_cfg);

    let connecting = endpoint
        .connect(addr, "localhost")
        .map_err(|e| TransportError::Quic(e.to_string()))?;
    let conn = tokio::time::timeout(Duration::from_secs(8), connecting)
        .await
        .map_err(|_| TransportError::Quic("QUIC connect timed out".into()))?
        .map_err(|e| TransportError::Quic(e.to_string()))?;
    Ok(conn)
}
