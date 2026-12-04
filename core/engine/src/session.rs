use crate::{
    make_reject_frame, now_ms, EngineError, EngineEvent, IncomingOfferPrompt, TransferProgressEvent,
    XShareEngine,
};
use rand::RngCore;
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{oneshot, Mutex};
use xsp_discovery::DiscoveredPeer;
use xsp_file_transfer::{
    compute_total_chunks, read_chunk_at, sha256_file_streaming, write_chunk_at, AdaptiveTuning,
    ChunkBitmap, ResumeJournal, TransferSourceFile,
};
use xsp_protocol::{
    ChunkAckPayload, ChunkAckStatus, DataChunkPayload, FileCompletePayload, FileOfferEntry,
    FileVerifiedPayload, PairCompletePayload, ResumeFileEntry, TransferAcceptPayload,
    TransferOfferPayload, XspFrame, XspPayload, FLAG_ACK_REQUESTED, FLAG_FINAL_ITEM,
};
use xsp_security::{resolve_safe_destination, ReplayGuard};
use xsp_transport::{BiStream, XspConnection};

fn new_msg_id() -> [u8; 16] {
    let mut id = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut id);
    id
}

pub async fn run_sender_session(
    engine: Arc<XShareEngine>,
    peer: DiscoveredPeer,
    transfer_id: [u8; 16],
    sources: Arc<Vec<TransferSourceFile>>,
    offers: Arc<Vec<FileOfferEntry>>,
    pause_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<(), EngineError> {
    let total_bytes: u64 = sources.iter().map(|s| s.size_bytes).sum();
    if let Some(ble_ctrl) = engine.borrow_active_ble_ctrl(&peer.device_id).await {
        let mut guard = ble_ctrl.lock().await;
        let tuning = AdaptiveTuning::for_total_bytes(
            total_bytes,
            1,
            peer.max_chunk_size.min(65536),
        );
        return run_sender_on_ctrl(
            engine,
            None,
            &mut guard,
            &peer,
            transfer_id,
            sources,
            offers,
            pause_rx,
            tuning.chunk_size.min(65536),
        )
        .await;
    }

    let (conn, mut ctrl) = engine.connect_and_handshake(&peer).await?;
    let conn = Arc::new(conn);
    let tuning = AdaptiveTuning::for_total_bytes(total_bytes, peer.max_streams, peer.max_chunk_size);
    let chunk_sz = if conn.transport_kind() == xsp_discovery::TransportKind::BluetoothGatt {
        tuning.chunk_size.min(65536)
    } else {
        tuning.chunk_size
    };
    run_sender_on_ctrl(
        engine,
        Some(&conn),
        &mut ctrl,
        &peer,
        transfer_id,
        sources,
        offers,
        pause_rx,
        chunk_sz,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_sender_on_ctrl(
    engine: Arc<XShareEngine>,
    conn: Option<&Arc<XspConnection>>,
    ctrl: &mut BiStream,
    peer: &DiscoveredPeer,
    transfer_id: [u8; 16],
    sources: Arc<Vec<TransferSourceFile>>,
    offers: Arc<Vec<FileOfferEntry>>,
    mut pause_rx: tokio::sync::watch::Receiver<bool>,
    preferred_chunk_size: u32,
) -> Result<(), EngineError> {
    let total_bytes: u64 = sources.iter().map(|s| s.size_bytes).sum();
    let cfg = engine.config.read().await.clone();
    let offer = TransferOfferPayload {
        transfer_id,
        expires_at_ms: now_ms() + 120_000,
        total_files: offers.len() as u32,
        total_bytes,
        preferred_chunk_size,
        sender_name: cfg.device_name,
        files: (*offers).clone(),
    };
    let offer_frame = XspFrame::new(
        FLAG_ACK_REQUESTED,
        new_msg_id(),
        engine.identity.device_id,
        peer.device_id,
        now_ms(),
        XspPayload::TransferOffer(offer),
    );
    ctrl.write_frame(&offer_frame).await?;

    let resp = ctrl.read_frame().await?;
    let accept = match resp.payload {
        XspPayload::TransferAccept(a) => a,
        XspPayload::TransferReject(r) => return Err(EngineError::Rejected(r.reason)),
        _ => {
            return Err(EngineError::Protocol(
                xsp_protocol::ProtocolError::MalformedFrame("expected TransferAccept"),
            ))
        }
    };

    let resume_map: HashMap<u32, ChunkBitmap> = accept
        .resume_entries
        .iter()
        .filter_map(|r| {
            sources
                .iter()
                .find(|s| s.file_id == r.file_id)
                .map(|s| {
                    let tc = compute_total_chunks(s.size_bytes, accept.negotiated_chunk_size);
                    (r.file_id, ChunkBitmap::from_raw(tc, r.bitmap.clone()))
                })
        })
        .collect();

    let started = Instant::now();
    let sent_total = Arc::new(AtomicU64::new(0));
    let tid_hex = xsp_security::identity::encode_hex(&transfer_id);
    let peer_hex = xsp_security::identity::encode_hex(&peer.device_id);
    let stream_count = if conn.map(|c| c.supports_parallel_streams()).unwrap_or(false) {
        accept.max_parallel_streams.max(1) as usize
    } else {
        1
    };

    for src in sources.iter() {
        let total_chunks = compute_total_chunks(src.size_bytes, accept.negotiated_chunk_size);
        let existing_bm = resume_map.get(&src.file_id);
        let mut queue = VecDeque::new();
        for chunk_idx in 0..total_chunks {
            if !existing_bm.map(|b| b.is_set(chunk_idx)).unwrap_or(false) {
                queue.push_back(chunk_idx);
            }
        }

        if stream_count > 1 && queue.len() > 1 {
            let conn = conn.expect("parallel streams imply QUIC connection");
            let shared_q = Arc::new(Mutex::new(queue));
            let mut handles = Vec::with_capacity(stream_count);
            for _ in 0..stream_count {
                let eng = engine.clone();
                let c = conn.clone();
                let q = shared_q.clone();
                let src_clone = src.clone();
                let sent_ref = sent_total.clone();
                let tid_h = tid_hex.clone();
                let peer_h = peer_hex.clone();
                let mut prx = pause_rx.clone();
                let peer_id = peer.device_id;
                let chunk_sz = accept.negotiated_chunk_size;

                handles.push(tokio::spawn(async move {
                    let mut stream = c.open_bi().await?;
                    loop {
                        while *prx.borrow() {
                            if prx.changed().await.is_err() {
                                return Err(EngineError::Cancelled);
                            }
                        }
                        let next_idx = { q.lock().await.pop_front() };
                        let Some(chunk_idx) = next_idx else { break };
                        send_single_chunk(
                            &eng,
                            &mut stream,
                            transfer_id,
                            &src_clone,
                            chunk_idx,
                            total_chunks,
                            chunk_sz,
                            peer_id,
                            &sent_ref,
                            total_bytes,
                            started,
                            &tid_h,
                            &peer_h,
                        )
                        .await?;
                    }
                    Ok::<(), EngineError>(())
                }));
            }
            for h in handles {
                h.await.map_err(|_| EngineError::Cancelled)??;
            }
        } else {
            while let Some(chunk_idx) = queue.pop_front() {
                while *pause_rx.borrow() {
                    if pause_rx.changed().await.is_err() {
                        return Err(EngineError::Cancelled);
                    }
                }
                send_single_chunk(
                    &engine,
                    ctrl,
                    transfer_id,
                    src,
                    chunk_idx,
                    total_chunks,
                    accept.negotiated_chunk_size,
                    peer.device_id,
                    &sent_total,
                    total_bytes,
                    started,
                    &tid_hex,
                    &peer_hex,
                )
                .await?;
            }
        }

        let complete_frame = XspFrame::new(
            FLAG_ACK_REQUESTED,
            new_msg_id(),
            engine.identity.device_id,
            peer.device_id,
            now_ms(),
            XspPayload::FileComplete(FileCompletePayload {
                transfer_id,
                file_id: src.file_id,
                expected_sha256: src.sha256,
            }),
        );
        ctrl.write_frame(&complete_frame).await?;
        let verified = ctrl.read_frame().await?;
        if let XspPayload::FileVerified(v) = verified.payload {
            if v.status != 0 {
                return Err(EngineError::FileTransfer(
                    xsp_file_transfer::FileTransferError::FileHashMismatch,
                ));
            }
        }
    }

    let done = XspFrame::new(
        0,
        new_msg_id(),
        engine.identity.device_id,
        peer.device_id,
        now_ms(),
        XspPayload::TransferComplete {
            transfer_id,
            status: 0,
        },
    );
    ctrl.write_frame(&done).await?;
    let _ = engine.events_tx.send(EngineEvent::TransferCompleted {
        transfer_id_hex: tid_hex,
        peer_device_id_hex: peer_hex,
        verified: true,
    });
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn send_single_chunk(
    engine: &XShareEngine,
    stream: &mut BiStream,
    transfer_id: [u8; 16],
    src: &TransferSourceFile,
    chunk_idx: u64,
    total_chunks: u64,
    chunk_size: u32,
    peer_id: [u8; 16],
    sent_total: &AtomicU64,
    total_bytes: u64,
    started: Instant,
    tid_hex: &str,
    peer_hex: &str,
) -> Result<(), EngineError> {
    let offset = chunk_idx * (chunk_size as u64);
    let _permit = engine
        .memory_budget
        .acquire()
        .await
        .map_err(|_| EngineError::Cancelled)?;
    let (data, chunk_sha256) = read_chunk_at(&src.disk_path, offset, chunk_size).await?;
    let is_last = chunk_idx + 1 == total_chunks;
    let flags = if is_last {
        FLAG_ACK_REQUESTED | FLAG_FINAL_ITEM
    } else {
        FLAG_ACK_REQUESTED
    };
    let chunk_frame = XspFrame::new(
        flags,
        new_msg_id(),
        engine.identity.device_id,
        peer_id,
        now_ms(),
        XspPayload::DataChunk(DataChunkPayload {
            transfer_id,
            file_id: src.file_id,
            chunk_index: chunk_idx,
            offset,
            chunk_sha256,
            data: data.clone(),
        }),
    );
    stream.write_frame(&chunk_frame).await?;
    let ack = stream.read_frame().await?;
    if let XspPayload::ChunkAck(a) = ack.payload {
        if a.status == ChunkAckStatus::HashMismatchRetry {
            stream.write_frame(&chunk_frame).await?;
            let _ = stream.read_frame().await?;
        }
    }
    let current = sent_total.fetch_add(data.len() as u64, Ordering::Relaxed) + data.len() as u64;
    let elapsed = started.elapsed().as_secs_f64().max(0.001);
    let _ = engine.events_tx.send(EngineEvent::TransferProgress {
        progress: TransferProgressEvent {
            transfer_id_hex: tid_hex.to_owned(),
            peer_device_id_hex: peer_hex.to_owned(),
            file_id: src.file_id,
            file_name: src.relative_path.clone(),
            bytes_transferred: current,
            total_bytes,
            speed_bps: (current as f64 / elapsed) as u64,
            state: "Transferring".to_owned(),
        },
    });
    Ok(())
}

struct ReceiverSharedState {
    bitmaps: HashMap<u32, (ChunkBitmap, PathBuf, PathBuf)>,
    destinations: HashMap<u32, (FileOfferEntry, PathBuf)>,
    replay: ReplayGuard,
    received_bytes: u64,
    chunk_size: u32,
    total_bytes: u64,
    tid_hex: String,
    peer_hex: String,
    peer_id: [u8; 16],
    started: Instant,
}

async fn process_data_chunk(
    engine: &XShareEngine,
    state: &Mutex<ReceiverSharedState>,
    chunk: DataChunkPayload,
) -> Result<XspFrame, EngineError> {
    let mut guard = state.lock().await;
    let (part_path, _state_path, already_set) = {
        let Some((bm, part, st)) = guard.bitmaps.get(&chunk.file_id) else {
            return Err(EngineError::Protocol(xsp_protocol::ProtocolError::MalformedFrame("unknown file_id")));
        };
        (part.clone(), st.clone(), bm.is_set(chunk.chunk_index))
    };

    let status = if already_set {
        ChunkAckStatus::DuplicateIgnored
    } else {
        drop(guard);
        let write_res = write_chunk_at(
            &part_path,
            chunk.offset,
            &chunk.data,
            &chunk.chunk_sha256,
            chunk.chunk_index,
        )
        .await;
        guard = state.lock().await;
        match write_res {
            Ok(()) => {
                let tid_h = guard.tid_hex.clone();
                let c_sz = guard.chunk_size;
                let expected_sha = guard
                    .destinations
                    .get(&chunk.file_id)
                    .map(|(m, _)| xsp_security::identity::encode_hex(&m.sha256))
                    .unwrap_or_default();
                let size_b = guard
                    .destinations
                    .get(&chunk.file_id)
                    .map(|(m, _)| m.size_bytes)
                    .unwrap_or(0);
                if let Some((bm, _, st)) = guard.bitmaps.get_mut(&chunk.file_id) {
                    bm.mark(chunk.chunk_index);
                    let journal = ResumeJournal {
                        transfer_id_hex: tid_h,
                        file_id: chunk.file_id,
                        expected_sha256_hex: expected_sha,
                        size_bytes: size_b,
                        chunk_size: c_sz,
                        bitmap: bm.clone(),
                    };
                    let _ = journal.save_atomic(st);
                }
                guard.received_bytes += chunk.data.len() as u64;
                ChunkAckStatus::Accepted
            }
            Err(xsp_file_transfer::FileTransferError::ChunkHashMismatch(_)) => {
                ChunkAckStatus::HashMismatchRetry
            }
            Err(_) => ChunkAckStatus::WriteError,
        }
    };

    let elapsed = guard.started.elapsed().as_secs_f64().max(0.001);
    let fname = guard
        .destinations
        .get(&chunk.file_id)
        .map(|(m, _)| m.relative_path.clone())
        .unwrap_or_default();
    let _ = engine.events_tx.send(EngineEvent::TransferProgress {
        progress: TransferProgressEvent {
            transfer_id_hex: guard.tid_hex.clone(),
            peer_device_id_hex: guard.peer_hex.clone(),
            file_id: chunk.file_id,
            file_name: fname,
            bytes_transferred: guard.received_bytes,
            total_bytes: guard.total_bytes,
            speed_bps: (guard.received_bytes as f64 / elapsed) as u64,
            state: "Receiving".to_owned(),
        },
    });

    Ok(XspFrame::new(
        0,
        new_msg_id(),
        engine.identity.device_id,
        guard.peer_id,
        now_ms(),
        XspPayload::ChunkAck(ChunkAckPayload {
            transfer_id: chunk.transfer_id,
            file_id: chunk.file_id,
            chunk_index: chunk.chunk_index,
            status,
            window_credits: 16,
        }),
    ))
}

#[allow(clippy::too_many_arguments)]
pub async fn run_receiver_session(
    engine: Arc<XShareEngine>,
    conn: XspConnection,
    mut ctrl: BiStream,
    peer_id: [u8; 16],
    peer_pubkey: [u8; 32],
    sas_code: String,
    shared_secret: [u8; 32],
    client_nonce: [u8; 32],
    server_nonce: [u8; 32],
) -> Result<(), EngineError> {
    let conn = Arc::new(conn);
    let is_ble_persistent = conn.transport_kind() == xsp_discovery::TransportKind::BluetoothGatt;
    let mut replay = ReplayGuard::new();
    let mut emitted_connected = false;
    let mut pin_verified = engine.is_peer_pin_verified(&peer_id).await;
    let peer_hex_id = xsp_security::identity::encode_hex(&peer_id);

    'session_outer: loop {
    let offer = loop {
        let frame = match ctrl.read_frame().await {
            Ok(f) => f,
            Err(_) if emitted_connected => {
                let _ = engine.events_tx.send(EngineEvent::PeerDisconnected {
                    peer_device_id_hex: peer_hex_id,
                    reason: "Peer closed connection".to_owned(),
                });
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        };
        replay.validate_and_record(
            frame.header.message_id,
            frame.header.timestamp_ms,
            now_ms(),
        )?;
        match frame.payload {
            XspPayload::PairRequest(req) => {
                xsp_security::pairing::verify_pair_request_sig(
                    &peer_pubkey,
                    &req.pairing_id,
                    &req.sas_commitment_sha256,
                    &req.initiator_nonce,
                    &req.signature,
                )?;
                let current_pin = engine.pair_pin().await;
                let expected = xsp_security::pairing::pin_commitment(
                    &shared_secret,
                    &client_nonce,
                    &server_nonce,
                    &current_pin,
                );
                let matched = expected
                    .iter()
                    .zip(req.sas_commitment_sha256.iter())
                    .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                    == 0;
                let pc = XspFrame::new(
                    0,
                    new_msg_id(),
                    engine.identity.device_id,
                    peer_id,
                    now_ms(),
                    XspPayload::PairComplete(PairCompletePayload {
                        pairing_id: req.pairing_id,
                        status: if matched { 0 } else { 1 },
                        trusted: matched,
                    }),
                );
                ctrl.write_frame(&pc).await?;
                if !matched {
                    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
                    return Err(EngineError::Rejected("Incorrect 4-digit PIN".to_owned()));
                }
                pin_verified = true;
                let remote = conn.remote_addr();
                let ble_id = conn.ble_identifier().map(str::to_owned);
                let label = if let Some(ref b) = ble_id {
                    format!("BLE {b}")
                } else {
                    remote.ip().to_string()
                };
                engine
                    .mark_peer_pin_verified(peer_id, peer_pubkey, &label)
                    .await;
            }
            XspPayload::Ping(nonce) => {
                if !pin_verified {
                    return Err(EngineError::Rejected("4-digit PIN required before connection".to_owned()));
                }
                let pong = XspFrame::new(
                    0,
                    new_msg_id(),
                    engine.identity.device_id,
                    peer_id,
                    now_ms(),
                    XspPayload::Pong(nonce),
                );
                ctrl.write_frame(&pong).await?;
                if !emitted_connected && peer_id != engine.identity.device_id {
                    emitted_connected = true;
                    let remote = conn.remote_addr();
                    let ble_id = conn.ble_identifier().map(str::to_owned);
                    let t_kind = conn.transport_kind();
                    let t_label = match t_kind {
                        xsp_discovery::TransportKind::LanQuic => "QUIC TLS 1.3".to_owned(),
                        xsp_discovery::TransportKind::WifiDirect => "Wi-Fi Direct QUIC".to_owned(),
                        xsp_discovery::TransportKind::BluetoothGatt => "Bluetooth BLE (Offline P2P)".to_owned(),
                        _ => "TCP TLS 1.3".to_owned(),
                    };
                    let peer_obj = {
                        let mut reg = engine.registry.write().await;
                        let mut base = reg.get(&peer_id).cloned().unwrap_or_else(|| DiscoveredPeer {
                            device_id: peer_id,
                            ed25519_pubkey: Some(peer_pubkey),
                            device_name: if let Some(ref bid) = ble_id {
                                format!("BLE Peer ({})", bid.chars().take(8).collect::<String>())
                            } else {
                                format!("Peer ({})", remote.ip())
                            },
                            device_model: "XShare Device".to_owned(),
                            os_type: xsp_protocol::OsType::Unknown,
                            transport_mask: if ble_id.is_some() {
                                xsp_protocol::TRANSPORT_BLE
                            } else {
                                xsp_protocol::TRANSPORT_QUIC_LAN | xsp_protocol::TRANSPORT_TCP_TLS
                            },
                            max_streams: 8,
                            max_chunk_size: xsp_protocol::XSP_DEFAULT_CHUNK_SIZE,
                            trusted: true,
                            last_seen_ms: now_ms(),
                            endpoints: if let Some(ref bid) = ble_id {
                                vec![xsp_discovery::TransportEndpoint {
                                    kind: xsp_discovery::TransportKind::BluetoothGatt,
                                    addr: None,
                                    ble_identifier: Some(bid.clone()),
                                    signal_quality: 90,
                                }]
                            } else {
                                vec![xsp_discovery::TransportEndpoint {
                                    kind: xsp_discovery::TransportKind::LanQuic,
                                    addr: Some(std::net::SocketAddr::new(remote.ip(), 48555)),
                                    ble_identifier: None,
                                    signal_quality: 95,
                                }]
                            },
                        });
                        base.ed25519_pubkey = Some(peer_pubkey);
                        base.trusted = true;
                        base.last_seen_ms = now_ms();
                        if remote.port() > 0 {
                            reg.remove_synthetic_matching_addr(remote, &peer_id);
                        }
                        reg.upsert_endpoint(base.clone());
                        base
                    };
                    let _ = engine.events_tx.send(EngineEvent::PeerConnected {
                        peer: peer_obj,
                        sas_code: sas_code.clone(),
                        transport: t_label,
                    });
                }
            }
            XspPayload::TransferOffer(offer) => {
                if !pin_verified {
                    let rej = make_reject_frame(
                        engine.identity.device_id,
                        peer_id,
                        offer.transfer_id,
                        1007,
                        "4-digit PIN pairing required before transfer",
                    );
                    let _ = ctrl.write_frame(&rej).await;
                    return Err(EngineError::Rejected("4-digit PIN pairing required".to_owned()));
                }
                break offer;
            }
            XspPayload::TransferCancel(_) => return Ok(()),
            _ => {
                return Err(EngineError::Protocol(
                    xsp_protocol::ProtocolError::MalformedFrame("expected PairRequest, Ping, or TransferOffer"),
                ));
            }
        }
    };
    if offer.expires_at_ms < now_ms() {
        let rej = make_reject_frame(
            engine.identity.device_id,
            peer_id,
            offer.transfer_id,
            1006,
            "Transfer offer expired",
        );
        let _ = ctrl.write_frame(&rej).await;
        return Err(EngineError::Expired);
    }

    let cfg = engine.config.read().await.clone();
    let mut destinations = HashMap::new();
    for f in &offer.files {
        let dest = resolve_safe_destination(&cfg.download_dir, &f.relative_path)?;
        destinations.insert(f.file_id, (f.clone(), dest));
    }

    let tid_hex = xsp_security::identity::encode_hex(&offer.transfer_id);
    let peer_hex = xsp_security::identity::encode_hex(&peer_id);
    let trusted = engine.trust_store.read().await.is_auto_accept_allowed(&peer_id);

    let accepted = if trusted {
        true
    } else {
        let (tx, rx) = oneshot::channel();
        engine.pending_decisions.lock().await.insert(tid_hex.clone(), tx);
        let _ = engine.events_tx.send(EngineEvent::IncomingOffer {
            offer: IncomingOfferPrompt {
                transfer_id_hex: tid_hex.clone(),
                sender_device_id_hex: peer_hex.clone(),
                sender_name: offer.sender_name.clone(),
                total_files: offer.total_files,
                total_bytes: offer.total_bytes,
                files: offer.files.clone(),
                expires_at_ms: offer.expires_at_ms,
                trusted_peer: engine.trust_store.read().await.is_paired(&peer_id),
            },
        });
        matches!(
            tokio::time::timeout(std::time::Duration::from_secs(120), rx).await,
            Ok(Ok(true))
        )
    };

    if !accepted {
        let rej = make_reject_frame(
            engine.identity.device_id,
            peer_id,
            offer.transfer_id,
            1009,
            "Rejected by recipient",
        );
        ctrl.write_frame(&rej).await?;
        return Err(EngineError::Rejected("Rejected by recipient".into()));
    }

    let chunk_size = offer.preferred_chunk_size.clamp(65536, 4 * 1024 * 1024);
    let mut bitmaps = HashMap::new();
    let mut resume_entries = Vec::new();
    for (file_id, (meta, dest)) in &destinations {
        let part_path = dest.with_extension("xsharepart");
        let state_path = dest.with_extension("xsharestate");
        let total_chunks = compute_total_chunks(meta.size_bytes, chunk_size);
        let bm = if let Ok(Some(journal)) = ResumeJournal::load(&state_path) {
            if journal.expected_sha256_hex == xsp_security::identity::encode_hex(&meta.sha256) {
                resume_entries.push(ResumeFileEntry {
                    file_id: *file_id,
                    confirmed_bytes: journal.bitmap.completed_chunks() * (chunk_size as u64),
                    bitmap: journal.bitmap.bytes.clone(),
                });
                journal.bitmap
            } else {
                ChunkBitmap::new(total_chunks)
            }
        } else {
            ChunkBitmap::new(total_chunks)
        };
        bitmaps.insert(*file_id, (bm, part_path, state_path));
    }

    let accept_frame = XspFrame::new(
        0,
        new_msg_id(),
        engine.identity.device_id,
        peer_id,
        now_ms(),
        XspPayload::TransferAccept(TransferAcceptPayload {
            transfer_id: offer.transfer_id,
            negotiated_chunk_size: chunk_size,
            max_parallel_streams: cfg.max_streams_per_peer,
            resume_entries,
        }),
    );
    ctrl.write_frame(&accept_frame).await?;

    let shared_state = Arc::new(Mutex::new(ReceiverSharedState {
        bitmaps,
        destinations,
        replay,
        received_bytes: 0,
        chunk_size,
        total_bytes: offer.total_bytes,
        tid_hex: tid_hex.clone(),
        peer_hex: peer_hex.clone(),
        peer_id,
        started: Instant::now(),
    }));

    // Accept parallel QUIC data streams in background if supported by transport.
    let data_task = if conn.supports_parallel_streams() {
        let c = conn.clone();
        let st = shared_state.clone();
        let eng = engine.clone();
        Some(tokio::spawn(async move {
            while let Ok(mut stream) = c.accept_bi().await {
                let st_inner = st.clone();
                let eng_inner = eng.clone();
                tokio::spawn(async move {
                    while let Ok(frame) = stream.read_frame().await {
                        {
                            let mut g = st_inner.lock().await;
                            if g.replay
                                .validate_and_record(
                                    frame.header.message_id,
                                    frame.header.timestamp_ms,
                                    now_ms(),
                                )
                                .is_err()
                            {
                                break;
                            }
                        }
                        if let XspPayload::DataChunk(chunk) = frame.payload {
                            if let Ok(ack) = process_data_chunk(&eng_inner, &st_inner, chunk).await {
                                if stream.write_frame(&ack).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        }))
    } else {
        None
    };

    loop {
        let frame = ctrl.read_frame().await?;
        {
            let mut g = shared_state.lock().await;
            g.replay
                .validate_and_record(frame.header.message_id, frame.header.timestamp_ms, now_ms())?;
        }
        match frame.payload {
            XspPayload::DataChunk(chunk) => {
                let ack = process_data_chunk(&engine, &shared_state, chunk).await?;
                ctrl.write_frame(&ack).await?;
            }
            XspPayload::FileComplete(fc) => {
                let (part_path, state_path, dest_path) = {
                    let g = shared_state.lock().await;
                    let Some((_, part, st)) = g.bitmaps.get(&fc.file_id) else { continue };
                    let Some((_, dest)) = g.destinations.get(&fc.file_id) else { continue };
                    (part.clone(), st.clone(), dest.clone())
                };
                let actual_sha = if part_path.exists() {
                    sha256_file_streaming(&part_path).await?
                } else {
                    if let Some(p) = part_path.parent() {
                        tokio::fs::create_dir_all(p).await?;
                    }
                    tokio::fs::write(&part_path, &[]).await?;
                    sha256_file_streaming(&part_path).await?
                };
                let status = if actual_sha == fc.expected_sha256 {
                    if let Some(parent) = dest_path.parent() {
                        tokio::fs::create_dir_all(parent).await?;
                    }
                    tokio::fs::rename(&part_path, &dest_path).await?;
                    let _ = tokio::fs::remove_file(&state_path).await;
                    0u8
                } else {
                    1u8
                };
                let resp = XspFrame::new(
                    0,
                    new_msg_id(),
                    engine.identity.device_id,
                    peer_id,
                    now_ms(),
                    XspPayload::FileVerified(FileVerifiedPayload {
                        transfer_id: fc.transfer_id,
                        file_id: fc.file_id,
                        status,
                        actual_sha256: actual_sha,
                    }),
                );
                ctrl.write_frame(&resp).await?;
            }
            XspPayload::TransferComplete { .. } => {
                let _ = engine.events_tx.send(EngineEvent::TransferCompleted {
                    transfer_id_hex: tid_hex,
                    peer_device_id_hex: peer_hex,
                    verified: true,
                });
                break;
            }
            XspPayload::TransferCancel(_) => {
                if let Some(t) = data_task {
                    t.abort();
                }
                return Err(EngineError::Cancelled);
            }
            _ => {}
        }
    }
    if let Some(t) = data_task {
        t.abort();
    }
    if is_ble_persistent {
        replay = std::mem::take(&mut shared_state.lock().await.replay);
        continue 'session_outer;
    }
    break;
    }
    Ok(())
}
