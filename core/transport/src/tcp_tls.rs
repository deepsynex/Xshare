use crate::{BiStream, TransportError, XspConnection, XSP_ALPN};
use rustls::pki_types::ServerName;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use xsp_security::{build_tls_client_config, build_tls_server_config, TlsCertificateBundle};

pub struct TcpTlsListener {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    pub local_addr: SocketAddr,
}

impl TcpTlsListener {
    pub async fn bind(
        bind_addr: SocketAddr,
        cert: &TlsCertificateBundle,
    ) -> Result<Self, TransportError> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let server_cfg = build_tls_server_config(cert, &[XSP_ALPN])?;
        Ok(Self {
            listener,
            acceptor: TlsAcceptor::from(server_cfg),
            local_addr,
        })
    }

    pub async fn accept(&self) -> Result<XspConnection, TransportError> {
        let (stream, remote) = self.listener.accept().await?;
        stream.set_nodelay(true)?;
        let tls_stream = self.acceptor.accept(stream).await?;
        let (recv, send) = tokio::io::split(tls_stream);
        let bi = BiStream {
            send: Box::new(send),
            recv: Box::new(recv),
        };
        Ok(XspConnection::TcpTls(Arc::new(Mutex::new(Some(bi))), remote))
    }
}

pub async fn connect_tcp_tls(addr: SocketAddr) -> Result<XspConnection, TransportError> {
    let tcp = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(addr))
        .await
        .map_err(|_| TransportError::Tls("TCP connect timeout".into()))??;
    tcp.set_nodelay(true)?;
    let client_cfg = build_tls_client_config(None, &[XSP_ALPN])?;
    let connector = TlsConnector::from(client_cfg);
    let sni = ServerName::try_from("localhost".to_owned())
        .map_err(|e| TransportError::Tls(e.to_string()))?;
    let tls_stream = connector.connect(sni, tcp).await?;
    let (recv, send) = tokio::io::split(tls_stream);
    let bi = BiStream {
        send: Box::new(send),
        recv: Box::new(recv),
    };
    Ok(XspConnection::TcpTls(Arc::new(Mutex::new(Some(bi))), addr))
}
