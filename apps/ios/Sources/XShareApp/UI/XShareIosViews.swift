import PhotosUI
import SwiftUI
import UniformTypeIdentifiers

private enum XSharePalette {
    static let bg = Color(red: 0.04, green: 0.05, blue: 0.09)
    static let card = Color(red: 0.075, green: 0.095, blue: 0.15)
    static let cardAlt = Color(red: 0.11, green: 0.14, blue: 0.22)
    static let blue = Color(red: 0.23, green: 0.51, blue: 0.96)
    static let purple = Color(red: 0.55, green: 0.36, blue: 0.96)
    static let cyan = Color(red: 0.13, green: 0.83, blue: 0.93)
    static let green = Color(red: 0.06, green: 0.72, blue: 0.51)
    static let red = Color(red: 0.94, green: 0.27, blue: 0.27)
    static let accentGradient = LinearGradient(colors: [blue, purple], startPoint: .topLeading, endPoint: .bottomTrailing)
}

public enum XShareIosTab: Int, CaseIterable {
    case connect, share, history, settings
}

public struct XShareRootView: View {
    @ObservedObject var engine: XspTransferEngine
    @ObservedObject var wireless: AppleWirelessCoordinator
    @State private var selectedTab: XShareIosTab = .connect

    public init(engine: XspTransferEngine) {
        self.engine = engine
        self.wireless = engine.wireless
    }

    public var body: some View {
        TabView(selection: $selectedTab) {
            ConnectDeviceView(engine: engine, wireless: wireless, selectedTab: $selectedTab)
                .tabItem { Label("Connect", systemImage: "dot.radiowaves.left.and.right") }
                .tag(XShareIosTab.connect)

            ShareWorkspaceView(engine: engine, wireless: wireless, selectedTab: $selectedTab)
                .tabItem { Label("Share", systemImage: "paperplane.fill") }
                .badge(engine.pendingOffer == nil ? 0 : 1)
                .tag(XShareIosTab.share)

            TransferHistoryView(engine: engine)
                .tabItem { Label("History", systemImage: "clock.arrow.circlepath") }
                .tag(XShareIosTab.history)

            SettingsView(engine: engine, wireless: wireless)
                .tabItem { Label("Settings", systemImage: "gearshape.fill") }
                .tag(XShareIosTab.settings)
        }
        .preferredColorScheme(.dark)
        .tint(XSharePalette.blue)
        .onChange(of: engine.connectedPeer?.peer.deviceIdHex) { newId in
            if newId != nil {
                selectedTab = .share
            }
        }
        .sheet(item: $engine.pendingOffer) { offer in
            IncomingOfferConsentSheet(offer: offer) { accept in
                engine.respondToPendingOffer(accept: accept)
            }
        }
    }
}

private struct ConnectionStatusHeader: View {
    @ObservedObject var engine: XspTransferEngine
    @ObservedObject var wireless: AppleWirelessCoordinator
    @Binding var selectedTab: XShareIosTab

    var body: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                if let conn = engine.connectedPeer {
                    Text("● Connected: \(conn.peer.deviceName)")
                        .font(.subheadline.bold())
                        .foregroundColor(.white)
                    Text("\(conn.transportLabel) • Code \(conn.sasCode)")
                        .font(.caption)
                        .foregroundColor(Color(red: 0.65, green: 0.95, blue: 0.82))
                } else {
                    Text(engine.isConnecting ? "Connecting..." : "Step 1: Connect a Device")
                        .font(.subheadline.bold())
                        .foregroundColor(.white)
                    Text("Your IP: \(wireless.localIpv4) • Hidden from discovery")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
            }
            Spacer()
            if engine.connectedPeer != nil {
                Button("Share") { selectedTab = .share }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                Button("Disconnect") { engine.disconnectPeer() }
                    .buttonStyle(.bordered)
                    .tint(XSharePalette.red)
                    .controlSize(.small)
            }
        }
        .padding(14)
        .background(engine.connectedPeer != nil ? Color(red: 0.055, green: 0.18, blue: 0.15) : XSharePalette.card)
        .overlay(
            RoundedRectangle(cornerRadius: 14)
                .stroke(engine.connectedPeer != nil ? XSharePalette.green : Color.clear, lineWidth: 1.5)
        )
        .cornerRadius(14)
    }
}

// MARK: - 1. Step 1: Connect Device (Self-Filtered Nearby Devices + Direct IP)
private struct ConnectDeviceView: View {
    @ObservedObject var engine: XspTransferEngine
    @ObservedObject var wireless: AppleWirelessCoordinator
    @Binding var selectedTab: XShareIosTab

    @State private var manualIp = ""
    @State private var hotspotSsid = ""
    @State private var hotspotPass = ""
    @State private var pinPromptPeer: DiscoveredPeer?
    @State private var pinInput = ""
    @State private var showPinPrompt = false

    var body: some View {
        NavigationStack {
            List {
                Section {
                    ConnectionStatusHeader(engine: engine, wireless: wireless, selectedTab: $selectedTab)
                        .listRowBackground(Color.clear)
                        .listRowInsets(EdgeInsets())
                }

                Section {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Your Device: \(engine.deviceName)")
                            .font(.headline).foregroundColor(.white)
                        Text("IP: \(wireless.localIpv4) • \(wireless.bleStateText) • QUIC :\(engine.listeningQuicPort)")
                            .font(.caption).foregroundColor(.white.opacity(0.85))
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("YOUR 4-DIGIT PAIR PIN")
                                    .font(.caption2).foregroundColor(.white.opacity(0.75))
                                Text(engine.pairingPin)
                                    .font(.title2.monospacedDigit()).bold().foregroundColor(.white)
                            }
                            Spacer()
                            Button("New PIN") { engine.regeneratePairingPin() }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                        }
                        .padding(10)
                        .background(Color.black.opacity(0.25))
                        .cornerRadius(12)
                        Text(engine.statusBanner)
                            .font(.caption2).foregroundColor(.white.opacity(0.85))
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(14)
                    .background(XSharePalette.accentGradient)
                    .cornerRadius(16)
                    .listRowBackground(Color.clear)
                    .listRowInsets(EdgeInsets())
                }

                Section("Nearby Devices (\(wireless.peers.count))") {
                    if wireless.peers.isEmpty {
                        Text("Scanning BLE (works even with Wi-Fi OFF), Bonjour & UDP 48554. Your own iPhone is filtered out.")
                            .font(.footnote)
                            .foregroundColor(.secondary)
                            .listRowBackground(XSharePalette.card)
                    } else {
                        ForEach(wireless.peers) { peer in
                            let isConnected = engine.connectedPeer?.peer.deviceIdHex == peer.deviceIdHex
                            PeerConnectRow(
                                peer: peer,
                                isConnected: isConnected,
                                isBusy: engine.isConnecting,
                                onConnect: {
                                    pinPromptPeer = peer
                                    pinInput = ""
                                    showPinPrompt = true
                                },
                                onDisconnect: { engine.disconnectPeer() }
                            )
                            .listRowBackground(XSharePalette.card)
                        }
                    }
                }

                Section("Connect Directly by IP") {
                    HStack {
                        TextField("Peer IP (e.g. 192.168.1.9)", text: $manualIp)
                            .keyboardType(.decimalPad)
                        Button("Connect") {
                            if let peer = wireless.injectDirectPeer(host: manualIp) {
                                pinPromptPeer = peer
                                pinInput = ""
                                showPinPrompt = true
                            }
                            manualIp = ""
                        }
                        .disabled(engine.isConnecting || manualIp.trimmingCharacters(in: .whitespaces).isEmpty)
                    }
                    .listRowBackground(XSharePalette.card)
                }

                Section("Join Offline Hotspot (Optional)") {
                    TextField("Hotspot SSID", text: $hotspotSsid)
                    SecureField("Passphrase", text: $hotspotPass)
                    Button("Connect Wi-Fi Hotspot") {
                        wireless.joinPeerHotspot(ssid: hotspotSsid, passphrase: hotspotPass)
                    }
                    .disabled(hotspotSsid.isEmpty)
                    if !wireless.hotspotNotice.isEmpty {
                        Text(wireless.hotspotNotice).font(.caption).foregroundColor(XSharePalette.cyan)
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(XSharePalette.bg)
            .navigationTitle("XShare")
            .toolbar {
                Button { wireless.refreshDiscovery() } label: { Image(systemName: "arrow.clockwise") }
            }
            .alert("4-Digit P2P Pair PIN", isPresented: $showPinPrompt) {
                TextField("4-digit PIN (e.g. 4829)", text: $pinInput)
                    .keyboardType(.numberPad)
                Button("Verify & Connect") {
                    let cleanPin = String(pinInput.filter { $0.isNumber }.prefix(4))
                    if let target = pinPromptPeer {
                        engine.connectToPeer(target, pin4Digit: cleanPin)
                    }
                }
                Button("Cancel", role: .cancel) { pinPromptPeer = nil }
            } message: {
                Text("Enter the 4-digit PIN shown on \(pinPromptPeer?.deviceName ?? "the other device") to authenticate.")
            }
        }
    }
}

// MARK: - 2. Step 2: Single-Connection Share Workspace
private struct ShareWorkspaceView: View {
    @ObservedObject var engine: XspTransferEngine
    @ObservedObject var wireless: AppleWirelessCoordinator
    @Binding var selectedTab: XShareIosTab

    @State private var showFilePicker = false
    @State private var showFolderPicker = false
    @State private var photoItems: [PhotosPickerItem] = []

    var body: some View {
        NavigationStack {
            List {
                Section {
                    ConnectionStatusHeader(engine: engine, wireless: wireless, selectedTab: $selectedTab)
                        .listRowBackground(Color.clear)
                        .listRowInsets(EdgeInsets())
                }

                if let conn = engine.connectedPeer {
                    Section("Send to \(conn.peer.deviceName)") {
                        HStack(spacing: 8) {
                            Button("Files") { showFilePicker = true }.buttonStyle(.borderedProminent)
                            Button("Folder") { showFolderPicker = true }.buttonStyle(.bordered)
                            PhotosPicker("Photos/Video", selection: $photoItems, matching: .any(of: [.images, .videos]))
                                .buttonStyle(.bordered)
                        }
                        .padding(.vertical, 4)

                        ForEach(engine.stagedFileURLs, id: \.self) { url in
                            Text(url.lastPathComponent).lineLimit(1)
                        }
                        if !engine.stagedFileURLs.isEmpty {
                            Button("Clear Queue", role: .destructive) { engine.clearStaged() }
                        }

                        Button {
                            engine.sendStagedFilesToConnected()
                        } label: {
                            Text("Send \(engine.stagedFileURLs.count) Item(s) to \(conn.peer.deviceName)")
                                .fontWeight(.semibold)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 10)
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(engine.stagedFileURLs.isEmpty)
                    }
                } else {
                    Section {
                        VStack(alignment: .leading, spacing: 10) {
                            Text("No Device Connected").font(.headline)
                            Text("Connect to one target device in Step 1 first to send files over a dedicated static connection.")
                                .font(.caption).foregroundColor(.secondary)
                            Button("← Step 1: Go to Connect") { selectedTab = .connect }
                                .buttonStyle(.borderedProminent)
                        }
                        .padding(.vertical, 6)
                        .listRowBackground(XSharePalette.cardAlt)
                    }
                }

                if let offer = engine.pendingOffer {
                    Section("Incoming Transfer Request") {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("From \(offer.senderName)").font(.headline)
                            Text("\(offer.totalFiles) file(s) • \(formatBytes(offer.totalBytes))").foregroundColor(XSharePalette.cyan)
                            HStack(spacing: 12) {
                                Button("Accept") { engine.respondToPendingOffer(accept: true) }
                                    .buttonStyle(.borderedProminent).tint(XSharePalette.green)
                                Button("Reject") { engine.respondToPendingOffer(accept: false) }
                                    .buttonStyle(.bordered).tint(XSharePalette.red)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }

                Section("Master Transfer Progress (\(engine.activeTransfers.count))") {
                    let items = Array(engine.activeTransfers.values)
                    if items.isEmpty {
                        Text("Listening on IP \(wireless.localIpv4) • Saved to Files → On My iPhone → XShare")
                            .font(.caption).foregroundColor(.secondary)
                    } else {
                        let masterTotal = items.reduce(UInt64(0)) { $0 + $1.totalBytes }
                        let masterDone = items.reduce(UInt64(0)) { $0 + min($1.bytesTransferred, $1.totalBytes) }
                        let activeSpeed = items.filter { $0.state != "Completed" && !$0.state.hasPrefix("Failed") }
                            .reduce(0.0) { $0 + $1.speedBytesPerSec }
                        let allDone = items.allSatisfy { $0.state == "Completed" }
                        let rawFrac = masterTotal > 0 ? min(1.0, Double(masterDone) / Double(masterTotal)) : 0.0
                        let masterFrac = allDone ? 1.0 : min(0.99, rawFrac)

                        VStack(alignment: .leading, spacing: 6) {
                            Text(items.count > 1 ? "Master Progress (\(items.count) transfers at once)" : "Master Progress")
                                .font(.headline)
                            ProgressView(value: masterFrac)
                            if allDone {
                                Text("Completed • \(formatBytes(masterTotal)) (SHA-256 Verified)")
                                    .font(.caption).foregroundColor(XSharePalette.green)
                            } else if rawFrac >= 0.99 && masterDone >= masterTotal && masterTotal > 0 {
                                Text("Verifying SHA-256... (99%)")
                                    .font(.caption).foregroundColor(XSharePalette.cyan)
                            } else {
                                Text("\(Int(masterFrac * 100))% • \(formatBytes(masterDone)) / \(formatBytes(masterTotal)) • \(formatBytes(UInt64(activeSpeed)))/s")
                                    .font(.caption).foregroundColor(XSharePalette.cyan)
                            }
                        }
                        .padding(.vertical, 6)

                        ForEach(items) { item in
                            let rawItemFrac = item.totalBytes > 0 ? min(1.0, Double(item.bytesTransferred) / Double(item.totalBytes)) : 0
                            let frac = item.state == "Completed" ? 1.0 : min(0.99, rawItemFrac)
                            VStack(alignment: .leading, spacing: 6) {
                                Text("\(item.peerName): \(item.fileName)").font(.subheadline.bold())
                                ProgressView(value: frac)
                                Text(item.state == "Completed"
                                    ? "Completed (\(formatBytes(item.totalBytes)))"
                                    : "\(Int(frac * 100))% • \(formatBytes(item.bytesTransferred)) / \(formatBytes(item.totalBytes)) • \(formatBytes(UInt64(item.speedBytesPerSec)))/s • ETA \(formatEta(item.etaSeconds))")
                                    .font(.caption).foregroundColor(.secondary)
                                if item.state != "Completed" {
                                    HStack(spacing: 10) {
                                        Button("Pause") { engine.setPaused(item.transferIdHex, paused: true) }.buttonStyle(.bordered)
                                        Button("Resume") { engine.setPaused(item.transferIdHex, paused: false) }.buttonStyle(.bordered)
                                        Button("Cancel", role: .destructive) { engine.cancelTransfer(item.transferIdHex) }.buttonStyle(.bordered)
                                    }
                                }
                            }
                            .padding(.vertical, 4)
                        }
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(XSharePalette.bg)
            .navigationTitle("Share")
            .sheet(isPresented: $showFilePicker) {
                DocumentPickerSheet(contentTypes: [.item], allowsMultiple: true) { urls in
                    engine.addStagedURLs(urls)
                }
            }
            .sheet(isPresented: $showFolderPicker) {
                DocumentPickerSheet(contentTypes: [.folder], allowsMultiple: false) { urls in
                    engine.addStagedURLs(urls)
                }
            }
            .onChange(of: photoItems) { items in
                Task {
                    let urls = await MediaStagingHelper.stagePhotoItems(items)
                    engine.addStagedURLs(urls)
                }
            }
        }
    }
}

// MARK: - 3. Transfer History
private struct TransferHistoryView: View {
    @ObservedObject var engine: XspTransferEngine

    var body: some View {
        NavigationStack {
            List(engine.history) { item in
                VStack(alignment: .leading, spacing: 4) {
                    Text("\(item.direction) • \(item.peerName)").font(.headline)
                    Text("\(item.fileSummary) (\(formatBytes(item.totalBytes))) • \(item.status)")
                        .font(.caption).foregroundColor(.secondary)
                }
            }
            .scrollContentBackground(.hidden)
            .background(XSharePalette.bg)
            .navigationTitle("History")
        }
    }
}

// MARK: - 4. Settings
private struct SettingsView: View {
    @ObservedObject var engine: XspTransferEngine
    @ObservedObject var wireless: AppleWirelessCoordinator

    var body: some View {
        NavigationStack {
            Form {
                Section("Identity & Visibility") {
                    TextField("Device Name", text: $engine.deviceName)
                    Toggle("Discoverable to Nearby Devices", isOn: $engine.discoverable)
                }
                Section("Privacy & Transport") {
                    Toggle("Auto-Accept Explicitly Trusted Devices", isOn: $engine.autoAcceptTrusted)
                    Toggle("Prefer QUIC over TCP+TLS 1.3", isOn: $engine.preferQuic)
                    Text("Wi-Fi Aware: \(wireless.wifiAwareSupported ? "Supported" : "Fallback Bonjour/QUIC")")
                        .foregroundColor(.secondary)
                }
                Section("Trusted Devices (\(engine.trustedDeviceIdsHex.count))") {
                    ForEach(Array(engine.trustedDeviceIdsHex), id: \.self) { id in
                        Text(id).font(.caption.monospaced())
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(XSharePalette.bg)
            .navigationTitle("Settings")
        }
    }
}

private struct PeerConnectRow: View {
    let peer: DiscoveredPeer
    let isConnected: Bool
    let isBusy: Bool
    let onConnect: () -> Void
    let onDisconnect: () -> Void

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: iconForOs(peer.osType))
                .foregroundColor(isConnected ? XSharePalette.green : XSharePalette.cyan)
                .font(.title3)
            VStack(alignment: .leading, spacing: 2) {
                Text(peer.deviceName).fontWeight(.semibold)
                Text("\(peer.osType.displayName) • \(peer.host):\(peer.quicPort)")
                    .font(.caption).foregroundColor(.secondary)
            }
            Spacer()
            if isConnected {
                Button("Connected", action: onDisconnect)
                    .buttonStyle(.bordered)
                    .tint(XSharePalette.green)
                    .controlSize(.small)
            } else {
                Button("Connect", action: onConnect)
                    .buttonStyle(.borderedProminent)
                    .disabled(isBusy)
                    .controlSize(.small)
            }
        }
        .padding(.vertical, 4)
    }

    private func iconForOs(_ os: XspOsType) -> String {
        switch os {
        case .windows: return "desktopcomputer"
        case .macOS: return "laptopcomputer"
        case .iOS: return "iphone"
        case .android: return "smartphone"
        default: return "wifi"
        }
    }
}

private struct IncomingOfferConsentSheet: View {
    let offer: IncomingOfferPrompt
    let onDecision: (Bool) -> Void

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 14) {
                Text("Incoming XShare Transfer").font(.title2.bold())
                Text("From: \(offer.senderName)").foregroundColor(.white)
                Text("Device ID: \(offer.senderDeviceIdHex.prefix(12))...").font(.caption.monospaced()).foregroundColor(.secondary)
                Text("\(offer.totalFiles) file(s) • \(formatBytes(offer.totalBytes))").foregroundColor(XSharePalette.cyan)
                List(offer.files) { f in
                    Text("\(f.relativePath) (\(formatBytes(f.sizeBytes)))").font(.caption)
                }
                HStack(spacing: 12) {
                    Button("Reject") { onDecision(false) }
                        .buttonStyle(.bordered).tint(XSharePalette.red).frame(maxWidth: .infinity)
                    Button("Accept") { onDecision(true) }
                        .buttonStyle(.borderedProminent).tint(XSharePalette.green).frame(maxWidth: .infinity)
                }
            }
            .padding()
            .background(XSharePalette.bg)
        }
    }
}

private func formatBytes(_ bytes: UInt64) -> String {
    if bytes < 1024 { return "\(bytes) B" }
    let kb = Double(bytes) / 1024.0
    if kb < 1024 { return String(format: "%.1f KB", kb) }
    let mb = kb / 1024.0
    if mb < 1024 { return String(format: "%.1f MB", mb) }
    return String(format: "%.2f GB", mb / 1024.0)
}

private func formatEta(_ secs: Double?) -> String {
    guard let s = secs, s.isFinite, s >= 0 else { return "--" }
    let total = Int(ceil(s))
    return String(format: "%02d:%02d", total / 60, total % 60)
}
