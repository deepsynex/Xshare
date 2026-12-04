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
    let rx_pin = rx_engine.pair_pin().await;
    tx_engine.connect_peer(rx_engine.identity.device_id, &rx_pin).await.unwrap();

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
    let b_pin = peer_b.pair_pin().await;
    let wrong_pin = if b_pin == "0000" { "1111" } else { "0000" };
    assert!(
        client.connect_peer(synth_b_id, wrong_pin).await.is_err(),
        "Wrong 4-digit PIN must be rejected"
    );
    let (connected_b, sas_b, _) = client.connect_peer(synth_b_id, &b_pin).await.unwrap();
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
    let c_pin = peer_c.pair_pin().await;
    let mut tx_events = client.subscribe();
    let (connected_c, _, _) = client.connect_peer(peer_c.identity.device_id, &c_pin).await.unwrap();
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

fn decode_hex_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[tokio::test]
async fn offline_ble_peer_discovery_pin_handshake_and_transfer_without_wifi() {
    let rx_root = temp_dir("ble_rx");
    let tx_root = temp_dir("ble_tx");
    let payload_path = tx_root.join("offline_note.bin");
    let data: Vec<u8> = (0..(180_000usize)).map(|i| ((i * 7) % 251) as u8).collect();
    std::fs::write(&payload_path, &data).unwrap();
    let expected_sha: [u8; 32] = Sha256::digest(&data).into();

    let make_cfg = |name: &str, root: &std::path::Path| EngineConfig {
        device_name: name.into(),
        device_model: "OfflineBLE".into(),
        os_type: OsType::Android,
        identity_path: root.join("id.json"),
        trust_store_path: root.join("trust.json"),
        download_dir: root.join("downloads"),
        discovery_port: 0,
        quic_port: 0,
        tcp_port: 0,
        max_streams_per_peer: 4,
        max_in_flight_mb: 8,
        discoverable: false,
    };

    let rx_engine = XShareEngine::new(make_cfg("BLE-Receiver", &rx_root)).unwrap();
    let tx_engine = XShareEngine::new(make_cfg("BLE-Sender", &tx_root)).unwrap();

    // Bridge BLE client <-> server GATT frames without any IP / Wi-Fi sockets.
    let mut tx_sub = tx_engine.subscribe();
    let mut rx_sub = rx_engine.subscribe();
    let rx_for_tx = rx_engine.clone();
    tokio::spawn(async move {
        while let Ok(ev) = tx_sub.recv().await {
            match ev {
                EngineEvent::BleConnectClient { .. } => {
                    rx_for_tx.clone().on_ble_server_connected("AA:BB:CC:DD:EE:01".into()).await;
                }
                EngineEvent::BleSendData { as_server: false, hex_data, .. } => {
                    let bytes = decode_hex_bytes(&hex_data);
                    rx_for_tx.on_ble_data_received("AA:BB:CC:DD:EE:01", true, bytes).await;
                }
                EngineEvent::BleCloseSession { as_server: false, .. } => {
                    rx_for_tx.on_ble_disconnected("AA:BB:CC:DD:EE:01", true).await;
                }
                _ => {}
            }
        }
    });
    let tx_for_rx = tx_engine.clone();
    let rx_for_offer = rx_engine.clone();
    tokio::spawn(async move {
        while let Ok(ev) = rx_sub.recv().await {
            match ev {
                EngineEvent::BleSendData { as_server: true, hex_data, .. } => {
                    let bytes = decode_hex_bytes(&hex_data);
                    tx_for_rx.on_ble_data_received("11:22:33:44:55:FF", false, bytes).await;
                }
                EngineEvent::IncomingOffer { offer } => {
                    rx_for_offer.respond_to_offer(&offer.transfer_id_hex, true).await;
                }
                _ => {}
            }
        }
    });

    // Inject self BLE beacon first — must be filtered out even when Wi-Fi IP is None!
    let mut self_prefix = [0u8; 16];
    self_prefix[..8].copy_from_slice(&tx_engine.identity.device_id[..8]);
    tx_engine.inject_ble_peer(
        self_prefix,
        "SelfOffline".into(),
        OsType::Android,
        "00:00:00:00:00:01".into(),
        None,
        90,
    );
    assert!(tx_engine.registry.read().await.list().is_empty());

    // Inject remote BLE peer with NO Wi-Fi IP (None) — must still appear!
    let mut rx_prefix = [0u8; 16];
    rx_prefix[..8].copy_from_slice(&rx_engine.identity.device_id[..8]);
    tx_engine.inject_ble_peer(
        rx_prefix,
        "Galaxy S24 Offline".into(),
        OsType::Android,
        "11:22:33:44:55:FF".into(),
        None,
        85,
    );
    assert_eq!(tx_engine.registry.read().await.list().len(), 1);

    let rx_pin = rx_engine.pair_pin().await;
    let bad_pin = if rx_pin == "0000" { "9999" } else { "0000" };
    assert!(
        tx_engine.connect_peer(rx_prefix, bad_pin).await.is_err(),
        "Offline BLE handshake must reject wrong PIN"
    );

    let (connected, _sas, transport) = tx_engine.connect_peer(rx_prefix, &rx_pin).await.unwrap();
    assert_eq!(connected.device_id, rx_engine.identity.device_id);
    assert!(transport.contains("BLE"), "Expected BLE transport, got {transport}");

    let mut tx_done = tx_engine.subscribe();
    let _tid = tx_engine
        .send_files_to_peers(&[connected.device_id], vec![payload_path])
        .await
        .unwrap();

    let mut verified = false;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Ok(EngineEvent::TransferCompleted { verified: v, .. })) =
            tokio::time::timeout(std::time::Duration::from_secs(5), tx_done.recv()).await
        {
            verified = v;
            break;
        }
    }
    assert!(verified, "Offline BLE file transfer did not complete & verify");
    let saved = rx_root.join("downloads").join("offline_note.bin");
    let got_sha: [u8; 32] = Sha256::digest(std::fs::read(saved).unwrap()).into();
    assert_eq!(got_sha, expected_sha);
}
