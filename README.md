# XShare — Universal Cross-Platform Wireless File Sharing System

**XShare** is an independent, cross-platform wireless file-sharing platform built around a shared Rust core, the **XSP (XShare Protocol) v1.0** binary protocol, TLS 1.3 + QUIC encrypted transport, hybrid Bluetooth LE + Wi-Fi discovery/bootstrapping, and native applications for **Android**, **Windows 10/11**, **macOS**, and **iOS/iPadOS**.

## Architecture Overview

- **Shared Core (`core/`)**: Rust asynchronous workspace (`tokio`, `quinn` QUIC + `rustls` TLS 1.3, `sha2`, `ed25519-dalek`, `x25519-dalek`) implementing XSP v1.0 framing, cryptographic identity & pairing, peer discovery, transport priority selection, streaming chunked file I/O, and multi-recipient transfer orchestration.
- **Stable Bindings (`bindings/`)**: C ABI (`xshare_core.h`), Android JNI (`libxshare_jni.so` + Kotlin wrapper), Windows C# P/Invoke (`XShare.NativeBindings`), and Swift Package (`XShareCoreKit`).
- **Native Applications (`apps/`)**:
  - **Android (`apps/android/`)**: Kotlin + Jetpack Compose, BLE advertising/scanning, NSD (mDNS), Wi-Fi Direct, Wi-Fi Aware capability detection, SAF native file/folder pickers.
  - **Windows (`apps/windows/`)**: C# (.NET 10) + WinUI 3 UI (`XShare.Windows.App`), runnable .NET 10 XSP v1.0 engine (`XShare.Core`), CLI host (`XShare.Windows.Cli`), and automated test suite (`XShare.Windows.Tests`), with WinRT BLE and Wi-Fi Direct adapters.
  - **macOS (`apps/macos/`)** & **iOS (`apps/ios/`)**: Swift + SwiftUI + `Network.framework` + `CoreBluetooth` + Bonjour + native pickers.
- **Optional Relay (`server/optional-relay/`)**: Zero-knowledge TLS-tunneled relay fallback when direct LAN / Wi-Fi P2P is unavailable.

## Repository Layout

```text
XShare/
├── apps/
│   ├── android/            # Kotlin + Jetpack Compose Android app
│   ├── ios/                # SwiftUI + Network.framework + CoreBluetooth iOS app
│   ├── macos/              # SwiftUI + Bonjour + CoreBluetooth macOS app
│   └── windows/            # C# .NET 10 XShare.Core, WinUI 3 app, CLI, and test suite
├── core/
│   ├── protocol/           # XSP v1.0 wire framing & binary codec
│   ├── security/           # Ed25519 identity, X25519/SAS pairing, TLS 1.3, replay & path guards
│   ├── discovery/          # mDNS/DNS-SD, UDP beacon, BLE payload codec, PeerRegistry
│   ├── transport/          # QUIC (quinn) + TLS 1.3 TCP fallback + relay tunnel adapters
│   ├── file-transfer/      # Streaming chunk I/O, SHA-256 verifier, resume bitmap, adaptive concurrency
│   └── engine/             # XShareEngine, multi-recipient TransferManager, bandwidth scheduler
├── bindings/
│   ├── c-abi/              # Stable C ABI shared library & header
│   ├── android/            # JNI bridge + Kotlin bindings
│   ├── windows/            # C# P/Invoke SafeHandle bindings
│   └── apple/              # Swift Package bridging C ABI
├── shared/
│   ├── models/             # Canonical cross-platform schema & error catalog
│   └── test-vectors/       # Deterministic XSP v1.0 binary test vectors & generator
├── server/
│   └── optional-relay/     # Optional TLS-encrypted relay server
├── tests/
│   ├── unit/               # Protocol & security unit tests
│   ├── integration/        # Rust QUIC/TLS end-to-end integration tests
│   ├── interoperability/   # Cross-runtime XSP v1.0 interoperability harness
│   └── performance/        # Chunk size & stream count throughput benchmarks
└── docs/
    ├── architecture.md
    ├── protocol.md
    ├── security.md
    └── setup.md
```

## Milestone 1 Status (Android → Windows Prototype)

See [docs/setup.md](docs/setup.md) for toolchain prerequisites, build commands, and real-device test checklist.
- **Runnable in `.NET 10` & `Python 3.12` on Windows without external packages**:
  - `shared/test-vectors/generate_vectors.py` & `tests/unit/test_xsp_protocol.py`
  - `apps/windows/XShare.Core` (XSP v1.0 binary protocol, QUIC/TLS 1.3 transport, UDP mDNS discovery, streaming SHA-256)
  - `apps/windows/XShare.Windows.Cli` (live sender/receiver node)
  - `apps/windows/XShare.Windows.Tests` & `tests/performance/XShare.PerfBench`
- **Requires Rust (`cargo`), Android SDK/JDK, and physical Android + Windows Wi-Fi/BLE hardware for full cross-device verification**:
  - Rust workspace (`Cargo.toml` / `core/*` / `bindings/*`)
  - Android APK (`apps/android/`)
  - WinUI 3 GUI (`apps/windows/XShare.Windows.App/`)
