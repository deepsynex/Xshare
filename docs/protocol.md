# XSP (XShare Protocol) v1.0 Specification

## 1. Overview

**XSP v1.0** is a binary, versioned, message-oriented application protocol designed to operate identically over **QUIC bidirectional/unidirectional streams**, **TLS 1.3 TCP streams**, **BLE GATT bootstrap characteristics**, and **UDP discovery datagrams**.

All multi-byte integers are encoded in **big-endian (network byte order)**. Strings are UTF-8 encoded, length-prefixed with `u16` (for names/paths `<= 65535` bytes) or `u32`.

---

## 2. Common Frame Header (72 Bytes Fixed)

Every XSP message begins with the exact **72-byte** header below:

| Offset | Length | Field | Type | Description |
|---:|---:|---|---|---|
| `0` | `4` | `magic` | `[u8; 4]` | ASCII `"XSP1"` (`0x58 0x53 0x50 0x31`) |
| `4` | `2` | `version` | `u16` | `0x0100` (major `1`, minor `0`) |
| `6` | `2` | `msg_type` | `u16` | Message opcode (Section 3) |
| `8` | `2` | `flags` | `u16` | Bit `0`: ACK requested; Bit `1`: Reserved; Bit `2`: Encrypted envelope; Bit `3`: Final item |
| `10` | `2` | `reserved` | `u16` | Must be `0x0000` in v1.0 |
| `12` | `16` | `message_id` | `[u8; 16]` | Unique random 128-bit UUID per message (replay protection & ACKs) |
| `28` | `16` | `sender_device_id` | `[u8; 16]` | First 16 bytes of `SHA-256(sender_ed25519_pubkey)` |
| `44` | `16` | `receiver_device_id` | `[u8; 16]` | Target device ID, or `0x00..00` for broadcast discovery |
| `60` | `8` | `timestamp_ms` | `u64` | UTC Unix epoch timestamp in milliseconds |
| `68` | `4` | `payload_len` | `u32` | Byte length of following `payload` (`0 .. 16_777_216`) |

**Validation Rules**:
- Reject immediately if `magic != b"XSP1"` or major version `(version >> 8) != 1`.
- Reject if `payload_len > 16_777_216` (`16 MiB`).
- For authenticated sessions, `sender_device_id` MUST match the peer's verified TLS/Ed25519 identity.
- `timestamp_ms` MUST fall within `±300_000 ms` (5 minutes) of peer clock (after pairing skew calibration) and `message_id` MUST NOT appear in the replay cache.

---

## 3. Message Types (`msg_type`)

| Opcode | Name | Purpose |
|---:|---|---|
| `0x0001` | `DiscoveryAnnounce` | Advertise device identity, OS, model, capabilities, endpoints |
| `0x0002` | `DiscoveryQuery` | Active LAN/UDP probe requesting nearby `DiscoveryAnnounce` |
| `0x0003` | `Hello` | Session initialization, protocol min/max version, nonces, capabilities |
| `0x0004` | `HelloAck` | Selected capabilities, responder nonce, ephemeral X25519 key |
| `0x0005` | `PairRequest` | Initiate authenticated pairing with Ed25519 signature & SAS binding |
| `0x0006` | `PairVerify` | Confirm 6-digit Short Authentication String (SAS) |
| `0x0007` | `PairComplete` | Persist mutual trust status (`paired = 1`) |
| `0x0010` | `TransferOffer` | Propose file/folder transfer batch with expiration and total size |
| `0x0011` | `TransferAccept` | Accept offer, negotiate chunk size / stream count, provide resume offsets |
| `0x0012` | `TransferReject` | Decline or policy-reject offer (`reason_code`, `reason_text`) |
| `0x0013` | `FileMetadata` | Per-file metadata: `file_id`, safe relative path, byte length, SHA-256 |
| `0x0020` | `DataChunk` | Binary file chunk + offset + chunk SHA-256 |
| `0x0021` | `ChunkAck` | Selective/contiguous chunk acknowledgement + flow credits |
| `0x0022` | `FileComplete` | End-of-file marker with expected full-file SHA-256 |
| `0x0023` | `FileVerified` | Receiver SHA-256 verification status (`0 = ok`, non-zero = mismatch/io error) |
| `0x0030` | `TransferPause` | Pause active transfer session |
| `0x0031` | `TransferResume` | Resume paused/interrupted transfer with chunk bitmaps |
| `0x0032` | `TransferCancel` | Abort active transfer session cleanly |
| `0x0033` | `TransferComplete` | Batch session finished |
| `0x0040` | `Ping` | Keepalive / RTT latency probe |
| `0x0041` | `Pong` | Keepalive response echoing probe nonce |
| `0x00FF` | `Error` | Protocol or application error frame |

---

## 4. Payload Binary Layouts

### 4.1 `DiscoveryAnnounce` (`0x0001`)
| Field | Type | Description |
|---|---|---|
| `os_type` | `u8` | `1=Android`, `2=Windows`, `3=macOS`, `4=iOS`, `5=Linux`, `0=Unknown` |
| `transport_mask` | `u32` | Bit `0`: QUIC/LAN, Bit `1`: TCP/TLS, Bit `2`: BLE, Bit `3`: Wi-Fi Direct, Bit `4`: Wi-Fi Aware, Bit `5`: Relay |
| `quic_port` | `u16` | Listening QUIC port (e.g. `48555`) |
| `tcp_port` | `u16` | Listening TCP+TLS fallback port (e.g. `48556`) |
| `max_streams` | `u16` | Max parallel data streams supported |
| `max_chunk_size` | `u32` | Max supported chunk bytes |
| `ed25519_pubkey` | `[u8; 32]` | Device public identity key |
| `device_name` | `str16` (`u16 len + utf8`) | User-visible device name |
| `device_model` | `str16` | Hardware model |

### 4.2 `Hello` (`0x0003`) & `HelloAck` (`0x0004`)
| Field | Type | Description |
|---|---|---|
| `min_version` | `u16` | Minimum supported XSP version (`0x0100`) |
| `max_version` | `u16` | Maximum supported XSP version (`0x0100`) |
| `selected_version` | `u16` | `0x0000` in `Hello`; negotiated version in `HelloAck` |
| `transport_mask` | `u32` | Supported transport capabilities |
| `max_parallel_streams` | `u16` | Maximum concurrent QUIC/TLS data streams |
| `preferred_chunk_size` | `u32` | Preferred chunk byte size |
| `nonce` | `[u8; 32]` | Cryptographic random nonce |
| `x25519_ephemeral_pubkey` | `[u8; 32]` | Ephemeral X25519 public key for session key confirmation |
| `ed25519_pubkey` | `[u8; 32]` | Long-term Ed25519 identity key |
| `signature` | `[u8; 64]` | Ed25519 signature over `b"XSP1-HELLO" || min_version || max_version || nonce || x25519_ephemeral_pubkey` |

### 4.3 `PairRequest` (`0x0005`), `PairVerify` (`0x0006`), `PairComplete` (`0x0007`)
- **`PairRequest`**: `pairing_id(16) + sas_commitment_sha256(32) + initiator_nonce(32) + ed25519_signature(64)`
- **`PairVerify`**: `pairing_id(16) + responder_nonce(32) + user_confirmed(1) + ed25519_signature(64)`
- **`PairComplete`**: `pairing_id(16) + status(1) + trusted_flag(1)`

### 4.4 `TransferOffer` (`0x0010`)
| Field | Type | Description |
|---|---|---|
| `transfer_id` | `[u8; 16]` | Unique transfer session ID |
| `expires_at_ms` | `u64` | Offer expiration UTC epoch ms |
| `total_files` | `u32` | Number of files in batch |
| `total_bytes` | `u64` | Sum of all file byte sizes |
| `preferred_chunk_size` | `u32` | Suggested chunk size (`65536 .. 4194304`) |
| `sender_name` | `str16` | Display name of sender |
| `files` | `FileOfferEntry[total_files]` | Each: `file_id(u32) + size_bytes(u64) + mtime_ms(u64) + is_dir(u8) + sha256(32) + rel_path(str16) + mime_type(str16)` |

### 4.5 `TransferAccept` (`0x0011`) & `TransferReject` (`0x0012`)
- **`TransferAccept`**: `transfer_id(16) + negotiated_chunk_size(u32) + max_parallel_streams(u16) + resume_count(u32)` followed by `resume_count` entries of `file_id(u32) + confirmed_bytes(u64) + bitmap_len(u32) + bitmap_bytes`
- **`TransferReject`**: `transfer_id(16) + reason_code(u16) + reason(str16)`

### 4.6 `FileMetadata` (`0x0013`)
| Field | Type | Description |
|---|---|---|
| `transfer_id` | `[u8; 16]` | Transfer ID |
| `file_id` | `u32` | Zero-based file index |
| `size_bytes` | `u64` | Exact file byte length |
| `chunk_size` | `u32` | Chunk size for this file |
| `total_chunks` | `u64` | `ceil(size_bytes / chunk_size)` (or `0` for empty file) |
| `mtime_ms` | `u64` | Modification time UTC ms |
| `is_directory` | `u8` | `1` for directory marker, `0` for file |
| `sha256` | `[u8; 32]` | Full-file SHA-256 digest (`SHA-256("")` for empty file) |
| `relative_path` | `str16` | Sanitized POSIX-style relative path (`/` separators, no `..`, no drive prefix) |

### 4.7 `DataChunk` (`0x0020`)
| Field | Type | Description |
|---|---|---|
| `transfer_id` | `[u8; 16]` | Transfer session ID |
| `file_id` | `u32` | File identifier |
| `chunk_index` | `u64` | Zero-based chunk ordinal |
| `offset` | `u64` | Byte offset (`chunk_index * chunk_size`) |
| `data_len` | `u32` | Exact chunk byte length (`> 0` unless empty file edge) |
| `chunk_sha256` | `[u8; 32]` | `SHA-256(data)` |
| `data` | `[u8; data_len]` | Raw file slice |

### 4.8 `ChunkAck` (`0x0021`)
| Field | Type | Description |
|---|---|---|
| `transfer_id` | `[u8; 16]` | Transfer session ID |
| `file_id` | `u32` | File identifier |
| `chunk_index` | `u64` | Acknowledged chunk index |
| `status` | `u8` | `0=Accepted`, `1=DuplicateIgnored`, `2=HashMismatchRetry`, `3=WriteError` |
| `window_credits` | `u32` | Receiver backpressure credits (max additional in-flight chunks) |

### 4.9 `FileComplete` (`0x0022`) & `FileVerified` (`0x0023`)
- **`FileComplete`**: `transfer_id(16) + file_id(u32) + expected_sha256(32)`
- **`FileVerified`**: `transfer_id(16) + file_id(u32) + status(u8) + actual_sha256(32)` (`status: 0=Verified, 1=HashMismatch, 2=MissingChunks, 3=IoError`)

### 4.10 Control Messages (`0x0030`–`0x0041`, `0x00FF`)
- **`TransferPause`**: `transfer_id(16) + reason_code(u16)`
- **`TransferResume`**: `transfer_id(16) + entry_count(u32) + [file_id(u32) + next_expected_chunk(u64) + bitmap_len(u32) + bitmap_bytes]...`
- **`TransferCancel`**: `transfer_id(16) + reason_code(u16)`
- **`TransferComplete`**: `transfer_id(16) + status(u8)`
- **`Ping` / `Pong`**: `nonce(u64)`
- **`Error`**: `error_code(u16) + fatal(u8) + message(str16)`

---

## 5. BLE Advertisement Service Data Compact Format (20 Bytes)

Because legacy BLE advertisements allow max **31 bytes**, XShare broadcasts:
- 128-bit Service UUID: `78535031-5853-4841-5245-303030303031` (or 16-bit Service Data UUID `0xFE58` for test/dev mode)
- **20-byte Service Data**:
  - `0..2`: Magic `"XS"` (`0x58 0x53`)
  - `2`: Version (`0x10` = v1.0)
  - `3`: OS Type (`1=Android, 2=Windows, 3=macOS, 4=iOS`)
  - `4..12`: Truncated `device_id[0..8]`
  - `12`: Capability & status flags (`bit0: discoverable`, `bit1: wifi_direct_ready`, `bit2: lan_ip_present`, `bit3: requires_pairing`)
  - `13..15`: Listening port (`u16` big-endian)
  - `15..19`: Optional IPv4 LAN address (`0.0.0.0` if P2P only)
  - `19`: Short name CRC8 / rotation counter

Full identity (`ed25519_pubkey`), device name, and Wi-Fi Direct / Local-Only Hotspot credentials are fetched via the BLE GATT Characteristics (`IDENTITY`, `CAPABILITIES`, `WIFI_BOOTSTRAP`).

---

## 6. Transfer State Machine

```text
[Idle] -> [Offering / PendingApproval] -> [Accepted / Negotiating]
  -> [Transferring] <-> [Paused]
  -> [Verifying] -> [Completed | Failed | Cancelled | Expired]
```

## 7. Canonical Test Vectors

Deterministic test vectors covering header serialization, `Hello`, `TransferOffer`, `DataChunk`, `ChunkAck`, `Error`, SAS derivation, and path sanitization live in [shared/test-vectors/xsp_v1_vectors.json](../shared/test-vectors/xsp_v1_vectors.json).
