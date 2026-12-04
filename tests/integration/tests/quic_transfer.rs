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
        match tokio::time::timeout(std::time::Duration::from_secs(5), tx_events.recv()).await {
            Ok(Ok(EngineEvent::TransferCompleted { verified: v, .. })) => {
                verified = v;
                break;
            }
            Ok(Ok(EngineEvent::TransferFailed { error, .. })) => {
                panic!("Transfer failed: {error}");
            }
            Ok(Ok(_)) => {}
            Ok(Err(e)) => panic!("Event channel error: {e}"),
            Err(_) => {}
        }
    }
    assert!(verified);
    let saved = rx_root.join("downloads").join("sample_video.bin");
    let got_sha: [u8; 32] = Sha256::digest(std::fs::read(saved).unwrap()).into();
    assert_eq!(got_sha, expected_sha);
}

#[tokio::test]
async fn self_discovery_filtered_and_static_single_connection_replaces_previous() {
    let root = temp_dir("single_conn");
    let make_cfg = |name: &str, sub: &str| EngineConfig {
        device_name: name.into(),
        device_model: "Test".into(),
        os_type: OsType::Android,
        identity_path: root.join(format!("{sub}_id.json")),
        trust_store_path: root.join(format!("{sub}_trust.json")),
        download_dir: root.join(format!("{sub}_dl")),
        discovery_port: 0,
        quic_port: 0,
        tcp_port: 0,
        max_streams_per_peer: 4,
        max_in_flight_mb: 8,
        discoverable: false,
    };

    let client = XShareEngine::new(make_cfg("Client", "client")).unwrap();
    let (client_quic, client_tcp) = client.start_services().await.unwrap();

    // Injecting own device ID, own BLE prefix, or loopback + own listening port must be rejected.
    client.inject_direct_peer(
        client.identity.device_id,
        "SelfExact".into(),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, client_quic.port())),
        true,
    );
    let mut self_ble = [0u8; 16];
    self_ble[..8].copy_from_slice(&client.identity.device_id[..8]);
    client.inject_direct_peer(
        self_ble,
        "SelfBle".into(),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 48555)),
        true,
    );
    client.inject_direct_peer(
        [9u8; 16],
        "SelfPort".into(),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, client_tcp.port())),
        false,
    );
    assert!(client.registry.read().await.list().is_empty(), "Own device appeared in registry");

    let peer_b = XShareEngine::new(make_cfg("PeerB", "b")).unwrap();
    let (b_quic, _) = peer_b.start_services().await.unwrap();
    let peer_c = XShareEngine::new(make_cfg("PeerC", "c")).unwrap();
    let (c_quic, _) = peer_c.start_services().await.unwrap();

    let mut b_events = peer_b.subscribe();
    let synth_b_id = [42u8; 16];
    client.inject_direct_peer(
        synth_b_id,
        "PeerB".into(),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, b_quic.port())),
        true,
    );
    let (connected_b, sas_b, _) = client.connect_peer(synth_b_id).await.unwrap();
    assert_eq!(connected_b.device_id, peer_b.identity.device_id);
    assert_eq!(sas_b.len(), 6);

    // PeerB should observe PeerConnected with the matching SAS code.
    let mut matched_rx_sas = false;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Ok(EngineEvent::PeerConnected { sas_code, .. })) =
            tokio::time::timeout(std::time::Duration::from_secs(2), b_events.recv()).await
        {
            assert_eq!(sas_code, sas_b);
            matched_rx_sas = true;
            break;
        }
    }
    assert!(matched_rx_sas, "Receiver did not emit matching PeerConnected SAS event");

    // Connecting to PeerC replaces the previous connection cleanly without breaking.
    client.inject_direct_peer(
        peer_c.identity.device_id,
        "PeerC".into(),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, c_quic.port())),
        true,
    );
    let mut tx_events = client.subscribe();
    let (connected_c, _, _) = client.connect_peer(peer_c.identity.device_id).await.unwrap();
    assert_eq!(connected_c.device_id, peer_c.identity.device_id);

    let mut saw_disconnected = false;
    let d_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while tokio::time::Instant::now() < d_deadline {
        if let Ok(Ok(EngineEvent::PeerDisconnected { .. })) =
            tokio::time::timeout(std::time::Duration::from_secs(1), tx_events.recv()).await
        {
            saw_disconnected = true;
            break;
        }
    }
    assert!(saw_disconnected, "Connecting to PeerC did not disconnect PeerB");

    client.disconnect_peer().await;
}
