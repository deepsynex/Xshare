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
    case home, discover, send, receive, transfers, history, settings
}

public struct XShareRootView: View {
    @ObservedObject var engine: XspTransferEngine
    @ObservedObject var wireless: AppleWirelessCoordinator
    @State private var selectedTab: XShareIosTab = .home
    @State private var selectedPeerIds: Set<String> = []

    public init(engine: XspTransferEngine) {
        self.engine = engine
        self.wireless = engine.wireless
    }

    public var body: some View {
        TabView(selection: $selectedTab) {
            HomeDashboardView(engine: engine, wireless: wireless, selectedPeerIds: $selectedPeerIds, selectedTab: $selectedTab)
                .tabItem { Label("Home", systemImage: "house.fill") }
                .tag(XShareIosTab.home)

            DeviceDiscoveryView(engine: engine, wireless: wireless, selectedPeerIds: $selectedPeerIds)
                .tabItem { Label("Discover", systemImage: "dot.radiowaves.left.and.right") }
                .tag(XShareIosTab.discover)

            SendFilesView(engine: engine, wireless: wireless, selectedPeerIds: $selectedPeerIds, selectedTab: $selectedTab)
                .tabItem { Label("Send", systemImage: "paperplane.fill") }
                .tag(XShareIosTab.send)

            ReceiveFilesView(engine: engine, wireless: wireless)
                .tabItem { Label("Receive", systemImage: "tray.and.arrow.down.fill") }
                .badge(engine.pendingOffer == nil ? 0 : 1)
                .tag(XShareIosTab.receive)

            TransferDashboardView(engine: engine)
                .tabItem { Label("Transfers", systemImage: "arrow.up.arrow.down.circle.fill") }
                .tag(XShareIosTab.transfers)

            TransferHistoryView(engine: engine)
                .tabItem { Label("History", systemImage: "clock.arrow.circlepath") }
                .tag(XShareIosTab.history)

            SettingsView(engine: engine, wireless: wireless)
                .tabItem { Label("Settings", systemImage: "gearshape.fill") }
                .tag(XShareIosTab.settings)
        }
        .preferredColorScheme(.dark)
        .tint(XSharePalette.blue)
        .sheet(item: $engine.pendingOffer) { offer in
            IncomingOfferConsentSheet(offer: offer) { accept in
                engine.respondToPendingOffer(accept: accept)
            }
        }
    }
}

// MARK: - 1. Home Dashboard
private struct HomeDashboardView: View {
    @ObservedObject var engine: XspTransferEngine
    @ObservedObject var wireless: AppleWirelessCoordinator
    @Binding var selectedPeerIds: Set<String>
    @Binding var selectedTab: XShareIosTab

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(engine.deviceName).font(.title2.bold()).foregroundColor(.white)
                        Text(engine.statusBanner).font(.subheadline).foregroundColor(.white.opacity(0.9))
                        Text("My IP: \(wireless.localIpv4) • \(wireless.bleStateText) • QUIC :\(engine.listeningQuicPort)")
                            .font(.caption)
                            .foregroundColor(.white.opacity(0.8))
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(20)
                    .background(XSharePalette.accentGradient)
                    .cornerRadius(22)

                    HStack(spacing: 12) {
                        Button { selectedTab = .send } label: {
                            Label("Send Files", systemImage: "arrow.up.circle.fill")
                                .frame(maxWidth: .infinity).padding(.vertical, 14)
                        }
                        .buttonStyle(.borderedProminent)

                        Button { selectedTab = .receive } label: {
                            Label("Receive", systemImage: "arrow.down.circle.fill")
                                .frame(maxWidth: .infinity).padding(.vertical, 14)
                        }
                        .buttonStyle(.bordered)
                    }

                    Text("Nearby Devices (\(wireless.peers.count))").font(.headline)
                    if wireless.peers.isEmpty {
                        Text("Scanning via BLE, Bonjour (_xshare._tcp) & UDP 48554. Open XShare on Windows/Android/Mac or use Discover to enter a direct IP.")
                            .font(.footnote)
                            .foregroundColor(.secondary)
                            .padding()
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(XSharePalette.card)
                            .cornerRadius(16)
                    } else {
                        ForEach(wireless.peers) { peer in
                            PeerRowCard(peer: peer, isSelected: selectedPeerIds.contains(peer.id)) {
                                toggleSelection(peer.id)
                            }
                        }
                    }
                }
                .padding()
            }
            .background(XSharePalette.bg)
            .navigationTitle("XShare")
        }
    }

    private func toggleSelection(_ id: String) {
        if selectedPeerIds.contains(id) { selectedPeerIds.remove(id) }
        else { selectedPeerIds.insert(id) }
    }
}

// MARK: - 2. Device Discovery
private struct DeviceDiscoveryView: View {
    @ObservedObject var engine: XspTransferEngine
    @ObservedObject var wireless: AppleWirelessCoordinator
    @Binding var selectedPeerIds: Set<String>
    @State private var manualIp = ""
    @State private var hotspotSsid = ""
    @State private var hotspotPass = ""

    var body: some View {
        NavigationStack {
            List {
                Section("Direct IP Fallback") {
                    HStack {
                        TextField("Peer IP (e.g. 192.168.1.9)", text: $manualIp)
                            .keyboardType(.decimalPad)
                        Button("Add") {
                            wireless.injectDirectPeer(host: manualIp)
                            manualIp = ""
                        }
                        .disabled(manualIp.trimmingCharacters(in: .whitespaces).isEmpty)
                    }
                }

                Section("Join Android/Windows Hotspot (Offline)") {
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

                Section("Nearby Devices (\(wireless.peers.count))") {
                    ForEach(wireless.peers) { peer in
                        PeerRowCard(peer: peer, isSelected: selectedPeerIds.contains(peer.id)) {
                            if selectedPeerIds.contains(peer.id) { selectedPeerIds.remove(peer.id) }
                            else { selectedPeerIds.insert(peer.id) }
                        }
                        .listRowBackground(XSharePalette.card)
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(XSharePalette.bg)
            .navigationTitle("Discover")
            .toolbar {
                Button { wireless.refreshDiscovery() } label: { Image(systemName: "arrow.clockwise") }
            }
        }
    }
}

// MARK: - 3. Send Files
private struct SendFilesView: View {
    @ObservedObject var engine: XspTransferEngine
    @ObservedObject var wireless: AppleWirelessCoordinator
    @Binding var selectedPeerIds: Set<String>
    @Binding var selectedTab: XShareIosTab

    @State private var showFilePicker = false
    @State private var showFolderPicker = false
    @State private var photoItems: [PhotosPickerItem] = []

    var body: some View {
        NavigationStack {
            VStack(spacing: 12) {
                HStack(spacing: 8) {
                    Button("Files") { showFilePicker = true }.buttonStyle(.borderedProminent)
                    Button("Folder") { showFolderPicker = true }.buttonStyle(.bordered)
                    PhotosPicker("Photos/Video", selection: $photoItems, matching: .any(of: [.images, .videos]))
                        .buttonStyle(.bordered)
                }
                .padding(.top, 8)

                List {
                    Section("Staged Items (\(engine.stagedFileURLs.count))") {
                        ForEach(engine.stagedFileURLs, id: \.self) { url in
                            Text(url.lastPathComponent).lineLimit(1)
                        }
                        if !engine.stagedFileURLs.isEmpty {
                            Button("Clear Queue", role: .destructive) { engine.clearStaged() }
                        }
                    }

                    Section("Select Recipients (\(selectedPeerIds.count))") {
                        ForEach(wireless.peers) { peer in
                            PeerRowCard(peer: peer, isSelected: selectedPeerIds.contains(peer.id)) {
                                if selectedPeerIds.contains(peer.id) { selectedPeerIds.remove(peer.id) }
                                else { selectedPeerIds.insert(peer.id) }
                            }
                        }
                    }
                }
                .scrollContentBackground(.hidden)

                Button {
                    let chosen = wireless.peers.filter { selectedPeerIds.contains($0.id) }
                    engine.sendStagedFiles(to: chosen)
                    selectedTab = .transfers
                } label: {
                    Text("Send to \(selectedPeerIds.count) Device(s)")
                        .fontWeight(.semibold)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 14)
                        .background(XSharePalette.accentGradient)
                        .foregroundColor(.white)
                        .cornerRadius(14)
                }
                .disabled(engine.stagedFileURLs.isEmpty || selectedPeerIds.isEmpty)
                .padding(.horizontal)
                .padding(.bottom, 10)
            }
            .background(XSharePalette.bg)
            .navigationTitle("Send Files")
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

// MARK: - 4. Receive Files
private struct ReceiveFilesView: View {
    @ObservedObject var engine: XspTransferEngine
    @ObservedObject var wireless: AppleWirelessCoordinator

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Receiver Active").font(.headline).foregroundColor(XSharePalette.cyan)
                    Text("IP: \(wireless.localIpv4) • QUIC :\(engine.listeningQuicPort) • TLS :\(engine.listeningTcpPort)")
                        .font(.caption).foregroundColor(.secondary)
                    Text("Saved to Files app → On My iPhone → XShare")
                        .font(.caption).foregroundColor(.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
                .background(XSharePalette.card)
                .cornerRadius(16)

                if let offer = engine.pendingOffer {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Incoming from \(offer.senderName)").font(.title3.bold())
                        Text("\(offer.totalFiles) file(s) • \(formatBytes(offer.totalBytes))")
                            .foregroundColor(XSharePalette.cyan)
                        ForEach(offer.files.prefix(5)) { f in
                            Text("• \(f.relativePath)").font(.caption).foregroundColor(.secondary)
                        }
                        HStack(spacing: 12) {
                            Button("Accept") { engine.respondToPendingOffer(accept: true) }
                                .buttonStyle(.borderedProminent).tint(XSharePalette.green)
                            Button("Reject") { engine.respondToPendingOffer(accept: false) }
                                .buttonStyle(.bordered).tint(XSharePalette.red)
                        }
                    }
                    .padding()
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(XSharePalette.cardAlt)
                    .cornerRadius(18)
                } else {
                    Text("Waiting for incoming transfers. Auto-accept is disabled by default.")
                        .foregroundColor(.secondary)
                        .padding()
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(XSharePalette.card)
                        .cornerRadius(16)
                }
                Spacer()
            }
            .padding()
            .background(XSharePalette.bg)
            .navigationTitle("Receive Files")
        }
    }
}

// MARK: - 5. Transfer Dashboard
private struct TransferDashboardView: View {
    @ObservedObject var engine: XspTransferEngine

    var body: some View {
        NavigationStack {
            List {
                ForEach(Array(engine.activeTransfers.values)) { item in
                    let frac = item.totalBytes > 0 ? min(1.0, Double(item.bytesTransferred) / Double(item.totalBytes)) : 0
                    VStack(alignment: .leading, spacing: 8) {
                        Text("\(item.peerName): \(item.fileName)").font(.headline)
                        ProgressView(value: frac)
                        Text("\(formatBytes(item.bytesTransferred)) / \(formatBytes(item.totalBytes)) • \(formatBytes(UInt64(item.speedBytesPerSec)))/s • ETA \(formatEta(item.etaSeconds))")
                            .font(.caption).foregroundColor(.secondary)
                        HStack(spacing: 10) {
                            Button("Pause") { engine.setPaused(item.transferIdHex, paused: true) }.buttonStyle(.bordered)
                            Button("Resume") { engine.setPaused(item.transferIdHex, paused: false) }.buttonStyle(.bordered)
                            Button("Cancel", role: .destructive) { engine.cancelTransfer(item.transferIdHex) }.buttonStyle(.bordered)
                        }
                    }
                    .padding(.vertical, 6)
                }
            }
            .scrollContentBackground(.hidden)
            .background(XSharePalette.bg)
            .navigationTitle("Transfers")
        }
    }
}

// MARK: - 6. Transfer History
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

// MARK: - 7. Settings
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

private struct PeerRowCard: View {
    let peer: DiscoveredPeer
    let isSelected: Bool
    let onTap: () -> Void

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: iconForOs(peer.osType)).foregroundColor(XSharePalette.cyan).font(.title3)
            VStack(alignment: .leading, spacing: 2) {
                Text(peer.deviceName).fontWeight(.semibold)
                Text("\(peer.osType.displayName) • \(peer.host):\(peer.quicPort) • \(peer.transportLabel)")
                    .font(.caption).foregroundColor(.secondary)
            }
            Spacer()
            if isSelected {
                Image(systemName: "checkmark.circle.fill").foregroundColor(XSharePalette.blue)
            }
        }
        .padding(12)
        .background(XSharePalette.card)
        .overlay(RoundedRectangle(cornerRadius: 14).stroke(isSelected ? XSharePalette.blue : Color.clear, lineWidth: 2))
        .cornerRadius(14)
        .contentShape(Rectangle())
        .onTapGesture(perform: onTap)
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
