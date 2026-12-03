# XShare Security Architecture

## 1. Threat Model & Security Guarantees

XShare operates over untrusted local Wi-Fi networks, direct peer-to-peer Wi-Fi links, and Bluetooth LE advertisements. Our security model enforces:

1. **Cryptographic Device Identity**: Every installation generates a persistent **Ed25519** keypair stored in platform-protected storage (Android Keystore / EncryptedSharedPreferences, Windows DPAPI, Apple Keychain). The 16-byte `device_id` is `SHA-256(ed25519_pubkey)[0..16]`.
2. **Transport Encryption (TLS 1.3)**: All QUIC and TCP data channels use **TLS 1.3** (`rustls` in Rust core; `SslStream` / `MsQuic` TLS 1.3 in .NET; `Network.framework` TLS 1.3 on Apple). No plaintext file chunks are ever transmitted.
3. **Authenticated Key Binding & Pairing**:
   - During TLS 1.3 connection setup, peers exchange `Hello`/`HelloAck` messages signed by their Ed25519 identity key binding the TLS peer certificate / session exporter or ephemeral X25519 key to `sender_device_id`.
   - **Short Authentication String (SAS)**: `HKDF-SHA256(ikm = x25519_shared_secret, salt = initiator_nonce || responder_nonce, info = "XSP1-SAS" || initiator_id || responder_id)` yields a deterministic **6-digit numeric verification code** displayed on both devices during first-time pairing.
4. **No Automatic Acceptance by Default**:
   - `auto_accept` is **disabled by default** (`false`).
   - Every incoming transfer displays sender name, verified device ID fingerprint, pairing trust status, file count, total size, and file list, requiring explicit user confirmation (`Accept` / `Reject`).
   - Only devices explicitly added to the **Trusted Devices** list *and* opted in by the user may auto-accept (with path sanitization and size limits still enforced).
5. **Path Traversal & File System Safety**:
   - All incoming `relative_path` values undergo strict canonical validation (`core/security/src/path_guard.rs` and `apps/windows/XShare.Core/Security/PathGuard.cs`):
     - Must be non-empty valid UTF-8, `<= 1024` bytes.
     - Rejects NUL bytes (`\0`), control characters (`< 0x20`), leading `/` or `\`, Windows drive prefixes (`C:`, `\\?\`), UNC paths (`\\server\share`), alternate data streams (`:`), `.` or `..` path segments, Windows reserved filenames (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`), and symlinks/reparse points.
     - Resolves output path strictly inside the configured `download_dir` and verifies canonical prefix containment before creating `.xsharepart` files.
6. **Replay Protection & Transfer Expiration**:
   - Every XSP frame includes a 128-bit `message_id` and `timestamp_ms`.
   - Peers reject messages outside a `±300s` replay window or with previously observed `message_id` values in a bounded sliding window (last 65,536 IDs / 10 minutes).
   - `TransferOffer` includes `expires_at_ms` (default 120 seconds); unaccepted offers expire automatically and cannot be replayed later.
7. **End-to-End Integrity Verification**:
   - Every `DataChunk` carries `chunk_sha256`; corrupt chunks are rejected immediately with `ChunkAck(status=HashMismatchRetry)`.
   - Upon completion, the receiver verifies the full-file incremental **SHA-256** digest before atomically renaming `<file>.xsharepart` to its final destination.
8. **Zero Unauthorized File Exposure**:
   - XShare exposes **zero** browseable file servers or pull endpoints. Receivers only receive files explicitly pushed by a sender after the receiver clicks **Accept**.
