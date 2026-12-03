# XShare Technical Architecture & OS Platform Analysis

## 1. Design Principles

1. **Protocol-First Separation**: UI layers (Jetpack Compose, WinUI 3, SwiftUI) never implement socket framing or cryptography. All wire logic adheres strictly to **XSP v1.0** (`docs/protocol.md`).
2. **Bounded-Memory Streaming**: Files are read and written in fixed chunks (64 KiB – 4 MiB, default 512 KiB) via asynchronous positional/sequential file I/O. Entire files are never buffered in RAM.
3. **Zero-Trust Local Networking**: Discovery is unauthenticated advertisement only. Every transfer session requires mutual TLS 1.3 (or XSP-pinned Ed25519 identity verification), replay protection, explicit user consent (unless an explicitly paired & trusted device has auto-accept enabled in Settings), and strict path validation.
4. **Offline-First**: Discovery and bulk transfer operate on local Wi-Fi, Wi-Fi Direct / Local-Only Hotspot, and BLE without any internet access.

---

## 2. Hybrid Wireless Networking Engine

### Transport Selection Priority

1. **Direct High-Speed Wi-Fi P2P Link** (Wi-Fi Direct Group / Android Local-Only Hotspot / Windows Wi-Fi Direct Legacy AP bootstrapped over BLE GATT)
2. **Existing Local Wi-Fi / LAN** (mDNS DNS-SD `_xshare._tcp.local.` + UDP multicast discovery -> direct QUIC over UDP `48555` or TLS 1.3 over TCP `48556`)
3. **Platform-Specific Wi-Fi P2P Adapters** (Android Wi-Fi Aware NAN / Apple Multipeer-compatible adapter when both peers support it)
4. **Other Supported Transport Adapters** (USB/tethered RNDIS/NCM IP link, Ethernet LAN)
5. **Optional Internet Relay** (`server/optional-relay/` — end-to-end encrypted pass-through only if explicitly enabled and direct reachability fails)

### Role Split: Bluetooth LE vs Wi-Fi

- **Bluetooth LE**:
  - Low-power proximity discovery (16-byte service data beacon with truncated device ID, OS type, capability flags, and ephemeral Wi-Fi bootstrap state).
  - Lightweight GATT handshake to exchange full Ed25519 identity key, active LAN IP/ports, or ephemeral Wi-Fi Direct / SoftAP credentials (`SSID`, `passphrase`, `GO IP`, `port`) when no router exists.
  - **Never** used for bulk file data.
- **Wi-Fi (QUIC + TLS 1.3)**:
  - Carries all control negotiation and parallel file chunk streams.
  - QUIC (`quinn` / `msquic` / `Network.framework`) eliminates head-of-line blocking across parallel chunk streams and supports seamless connection migration when interfaces switch.
  - TCP + TLS 1.3 (`48556`) serves as automatic fallback on networks/firewalls that throttle UDP.

---

## 3. Operating System Limitations & Mitigation Matrix

| Platform | Bluetooth LE Constraints | Wi-Fi Direct / P2P Constraints | Filesystem & Background Constraints | XShare Mitigation |
|---|---|---|---|---|
| **Android (API 26–35+)** | Legacy adv payload limited to **31 bytes**; Android 12+ requires `BLUETOOTH_SCAN`, `BLUETOOTH_ADVERTISE`, `BLUETOOTH_CONNECT`; OEMs kill background BLE. | `WifiP2pManager` interoperability with Windows works via Group Owner (`192.168.49.1`), whereas iOS/macOS lack standard Wi-Fi Direct. `WifiAwareManager` is hardware-dependent and Android-only. | Scoped Storage (`content://` URIs via SAF) prevents raw POSIX path opens; Android 14+ requires Foreground Service `connectedDevice` for reliable background transfers. | Compact 20-byte BLE Service Data + GATT read for full endpoint info; Foreground Service during active share/receive; stream SAF `ParcelFileDescriptor` or chunk callback across JNI; Local-Only Hotspot / GO fallback for cross-OS offline links. |
| **Windows 10/11** | `GattServiceProvider` peripheral mode is unsupported on some older desktop BT dongles (`IsPeripheralRoleSupported == false`). | `WiFiDirectAdvertisementPublisher` Legacy AP mode requires WDI P2P driver support; simultaneous STA+GO may halve airtime; Windows Firewall blocks inbound UDP/TCP unless permitted. | MSIX-packaged WinUI 3 apps restrict arbitrary filesystem paths without pickers/`FutureAccessList` and block loopback without exemption. | Probe `BluetoothAdapter.IsPeripheralRoleSupported` at runtime and fall back to Central scan + mDNS; support both Wi-Fi Direct Legacy AP and existing LAN/hotspot; use `FileOpenPicker`/`FolderPicker` and explicit download path config. |
| **iOS / iPadOS (16+)** | Background BLE advertising strips service UUIDs into Apple overflow area; app suspension closes sockets. | **No public Wi-Fi Direct P2P**. `MultipeerConnectivity` is Apple-only (incompatible with Android/Windows). `WiFiAware` restricted to newer entitlements/OS. | Sandbox requires `NSLocalNetworkUsageDescription` + `NSBonjourServices` in `Info.plist`; DocumentPicker security-scoped URLs require `startAccessingSecurityScopedResource()`. | Use `Network.framework` (QUIC + Bonjour) + `CoreBluetooth` GATT + `NEHotspotConfiguration` (join Android/Windows SoftAP with user prompt) + `beginBackgroundTask`. |
| **macOS (13+)** | Requires `com.apple.security.device.bluetooth` sandbox entitlement. | No public Wi-Fi Direct / AWDL API. | App Sandbox requires network client/server + user-selected & downloads read/write entitlements. | `Network.framework` QUIC/TLS + Bonjour + `CoreBluetooth` + optional `CoreWLAN` SoftAP join. |

---

## 4. Concurrency, Multi-Stream & Multi-Device Engine

```text
+-------------------------------------------------------------------+
|                         UI (Compose / WinUI3 / SwiftUI)           |
+---------------------------------+---------------------------------+
                                  | Events / Commands (FFI / JNI)
+---------------------------------v---------------------------------+
|                     XShareEngine & TransferManager                |
|  - PeerRegistry (BLE + mDNS + Wi-Fi Direct merged by DeviceId)    |
|  - Multi-Recipient Session Coordinator (1..N independent peers)   |
|  - Weighted Bandwidth & Memory Budget Controller                  |
+--------+--------------------+--------------------+----------------+
         |                    |                    |
+--------v--------+  +--------v--------+  +--------v--------+
| Recipient #1    |  | Recipient #2    |  | Recipient #3    |
| QUIC / TLS 1.3  |  | QUIC / TLS 1.3  |  | TCP + TLS 1.3   |
| 1 Control Stream|  | 1 Control Stream|  | Multiplexed     |
| K Data Streams  |  | K Data Streams  |  | Framing         |
+--------+--------+  +--------+--------+  +--------+--------+
         |                    |                    |
+--------v--------------------v--------------------v----------------+
|                   Streaming Chunk & Hash Engine                   |
|  - Zero-RAM-bloat chunk reader (Arc/shared source read by offset) |
|  - Per-chunk SHA-256 + incremental full-file SHA-256              |
|  - `.xsharepart` + `.xsharestate` atomic resume journal           |
+-------------------------------------------------------------------+
```

### Multi-Recipient Isolation Rules
- Selecting `N` recipients creates `1` logical **BatchTransfer** backed by `N` independent **RecipientSession** state machines.
- File chunks are read from disk into a bounded buffer pool (`<= 32 MiB` global in-flight cap across all recipients) so sending a 20 GB video to 4 devices never causes OOM on mobile.
- If Recipient #2 disconnects or rejects, Recipients #1 and #3 proceed uninterrupted; Recipient #2 transitions to `Paused/Disconnected` or `Rejected` with independent retry/resume.
