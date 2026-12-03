use sha2::{Digest, Sha256};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{SystemTime, UNIX_EPOCH};
use xsp_engine::{EngineConfig, EngineEvent, XShareEngine};
use xsp_protocol::OsType;

fn temp_dir(name: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("xshare_it_{name}_{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn end_to_end_quic_file_transfer_with_sha256_verification() {
    let rx_root = temp_dir("rx");
    let tx_root = temp_dir("tx");
    let payload_path = tx_root.join("sample_video.bin");
    let data: Vec<u8> = (0..(1_500_000usize)).map(|i| (i % 251) as u8).collect();
    std::fs::write(&payload_path, &data).unwrap();
    let expected_sha: [u8; 32] = Sha256::digest(&data).into();

    let rx_engine = XShareEngine::new(EngineConfig {
        device_name: "Windows-Rx".into(),
        device_model: "Win11".into(),
        os_type: OsType::Windows,
        identity_path: rx_root.join("id.json"),
        trust_store_path: rx_root.join("trust.json"),
        download_dir: rx_root.join("downloads"),
        discovery_port: 0,
        quic_port: 0,
        tcp_port: 0,
        max_streams_per_peer: 4,
        max_in_flight_mb: 8,
        discoverable: false,
    })
    .unwrap();
    let (quic_addr, _tcp_addr) = rx_engine.start_services().await.unwrap();
    let mut rx_events = rx_engine.subscribe();
    let rx_eng_accept = rx_engine.clone();
    tokio::spawn(async move {
        while let Ok(ev) = rx_events.recv().await {
            if let EngineEvent::IncomingOffer { offer } = ev {
                rx_eng_accept.respond_to_offer(&offer.transfer_id_hex, true).await;
            }
        }
    });

    let tx_engine = XShareEngine::new(EngineConfig {
        device_name: "Android-Tx".into(),
        device_model: "Pixel".into(),
        os_type: OsType::Android,
        identity_path: tx_root.join("id.json"),
        trust_store_path: tx_root.join("trust.json"),
        download_dir: tx_root.join("downloads"),
        discovery_port: 0,
        quic_port: 0,
        tcp_port: 0,
        max_streams_per_peer: 4,
        max_in_flight_mb: 8,
        discoverable: false,
    })
    .unwrap();
    let _ = tx_engine.start_services().await.unwrap();
    let direct_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, quic_addr.port()));
    tx_engine.inject_direct_peer(rx_engine.identity.device_id, "Windows-Rx".into(), direct_addr, true);

    let mut tx_events = tx_engine.subscribe();
    let _tid = tx_engine
        .send_files_to_peers(&[rx_engine.identity.device_id], vec![payload_path])
        .await
        .unwrap();

    let mut verified = false;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Ok(EngineEvent::TransferCompleted { verified: v, .. })) =
            tokio::time::timeout(std::time::Duration::from_secs(5), tx_events.recv()).await
        {
            verified = v;
            break;
        }
    }
    assert!(verified);
    let saved = rx_root.join("downloads").join("sample_video.bin");
    let got_sha: [u8; 32] = Sha256::digest(std::fs::read(saved).unwrap()).into();
    assert_eq!(got_sha, expected_sha);
}
