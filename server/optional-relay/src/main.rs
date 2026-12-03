//! Optional zero-knowledge XShare Relay server.
//! Peers only connect here when direct LAN / Wi-Fi Direct / P2P is impossible (transport priority 5).
//! The relay forwards opaque TLS-encrypted / XSP-framed byte streams by pairing rendezvous token.

use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bind_addr = std::env::var("XSHARE_RELAY_BIND").unwrap_or_else(|_| "0.0.0.0:48557".into());
    let listener = TcpListener::bind(&bind_addr).await?;
    let waiting: Arc<Mutex<HashMap<[u8; 16], TcpStream>>> = Arc::new(Mutex::new(HashMap::new()));
    println!("XShare Optional Relay listening on {bind_addr}");

    loop {
        let (mut sock, _) = listener.accept().await?;
        let waiting = waiting.clone();
        tokio::spawn(async move {
            let mut token = [0u8; 16];
            if sock.read_exact(&mut token).await.is_err() {
                return;
            }
            let peer = waiting.lock().await.remove(&token);
            if let Some(mut first) = peer {
                let _ = first.write_all(b"READY").await;
                let _ = sock.write_all(b"READY").await;
                let _ = tokio::io::copy_bidirectional(&mut first, &mut sock).await;
            } else {
                waiting.lock().await.insert(token, sock);
            }
        });
    }
}
