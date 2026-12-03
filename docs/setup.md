# XShare Setup, Build & Real-Device Testing Guide

## 1. Environment Requirements

### Common
- **Git** 2.40+
- **Python** 3.10+ (for test-vector generation and unit verification)

### Rust Shared Core (`core/`, `bindings/`, `server/`)
- **Rust toolchain** (`rustup`, `rustc`, `cargo` 1.80+)
- **Windows**: Visual Studio 2022 Build Tools (Desktop development with C++) or `x86_64-pc-windows-msvc` target
- **Android cross-compilation**:
  - `rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android`
  - Android NDK r26+ (`cargo-ndk` recommended: `cargo install cargo-ndk`)
- **Apple cross-compilation (on macOS)**:
  - `rustup target add aarch64-apple-ios aarch64-apple-ios-sim aarch64-apple-darwin x86_64-apple-darwin`
  - Xcode 15+

### Windows App (`apps/windows/`)
- **.NET 10 SDK** (`10.0+`)
- For `XShare.Windows.App` (WinUI 3 GUI): Windows 10 1809+ / Windows 11, Visual Studio 2022/2025 with `.NET Desktop Development` + `Windows App SDK` workloads, and NuGet network access for initial package restore.
- For `XShare.Core`, `XShare.Windows.Cli`, and `XShare.Windows.Tests`: **Builds and runs with `.NET 10 SDK` alone** (zero external NuGet dependencies).

### Android App (`apps/android/`)
- Android Studio Ladybug+ / JDK 17+ / Android SDK Platform 35 / Android NDK r26+
- Real Android device (Android 10+ / API 29+ recommended) with Wi-Fi + Bluetooth enabled and USB Debugging (`adb`).

---

## 2. Quick Start: Verify Protocol Vectors & Windows Engine Offline

1. **Generate & verify canonical XSP v1.0 test vectors**:
   ```powershell
   python shared/test-vectors/generate_vectors.py --verify
   python -m unittest discover -s tests/unit -v
   ```

2. **Build & run the Windows `.NET 10` XSP v1.0 test suite** (real loopback QUIC + TLS 1.3 + resume + SHA-256 + security tests):
   ```powershell
   dotnet run --project apps/windows/XShare.Windows.Tests/XShare.Windows.Tests.csproj
   ```

3. **Run the chunk/stream performance benchmark**:
   ```powershell
   dotnet run -c Release --project tests/performance/XShare.PerfBench/XShare.PerfBench.csproj
   ```

4. **Start the Windows XSP Receiver CLI (over real LAN / hotspot)**:
   ```powershell
   dotnet run --project apps/windows/XShare.Windows.Cli/XShare.Windows.Cli.csproj -- receive --out ./downloads
   ```

5. **Send a file using the Windows XSP Sender CLI**:
   ```powershell
   dotnet run --project apps/windows/XShare.Windows.Cli/XShare.Windows.Cli.csproj -- send --peer <WINDOWS_OR_ANDROID_IP>:48556 --file ./sample.bin
   ```

---

## 3. Building the Rust Shared Core & FFI Libraries

```powershell
# Run all Rust unit & integration tests
cargo test --workspace

# Build Windows FFI DLL (`target/release/xshare_c_abi.dll`)
cargo build --release -p xshare-c-abi

# Build Android JNI `.so` libraries
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o apps/android/app/src/main/jniLibs build --release -p xshare-android-jni
```

---

## 4. Building Android & WinUI 3 Apps

### Android
```powershell
cd apps/android
./gradlew assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

### Windows WinUI 3 GUI
```powershell
dotnet restore apps/windows/XShare.Windows.App/XShare.Windows.App.csproj
dotnet build apps/windows/XShare.Windows.App/XShare.Windows.App.csproj -c Release -p:Platform=x64
```

---

## 4B. Building the iOS App (`apps/ios/`)

> **Note:** Apple requires **macOS + Xcode 15+** to compile and sign iOS `.ipa` binaries (`xcodebuild` does not run on Windows).

### Option 1: Build on a Mac with Xcode
```bash
brew install xcodegen
cd apps/ios
xcodegen generate
open XShare.xcodeproj
```
1. Select your **Apple Development Team** under *Signing & Capabilities*.
2. Connect your iPhone/iPad via USB, select it as the run target, and click **Run (⌘R)**.
3. On first launch, allow **Local Network**, **Bluetooth**, and **Photos** permissions.

### Option 2: Build Unsigned `.ipa` via GitHub Actions
Push changes or trigger the `Build XShare iOS` workflow ([.github/workflows/ios-build.yml](../.github/workflows/ios-build.yml)), which runs on `macos-15`, executes `XShareTests`, and uploads `XShare-unsigned.ipa` (installable via AltStore / Sideloadly or re-signed with an Apple developer profile).

---

## 5. Milestone 1 Real-Device Android → Windows Testing Procedure

1. Connect the Android phone and Windows PC to the **same Wi-Fi network** OR enable **Android Local-Only Hotspot / Windows Mobile Hotspot** (no internet connection required!).
2. Allow UDP ports `5353`, `48554`, `48555` and TCP port `48556` in Windows Defender Firewall (Private profile).
3. Launch XShare Receiver on Windows (GUI or `XShare.Windows.Cli receive`).
4. Launch XShare on the real Android device, grant Bluetooth (`BLUETOOTH_SCAN`/`ADVERTISE`/`CONNECT`) and Nearby Wi-Fi (`NEARBY_WIFI_DEVICES`) permissions.
5. Verify the Windows device appears in **Nearby Devices** (via BLE advertisement and/or mDNS `_xshare._tcp.local.`), confirm the 6-digit SAS pairing code matches on both screens, pick a real file (e.g. a 100 MB video), tap **Send**, tap **Accept** on Windows, and confirm completion with matching SHA-256 digest.
