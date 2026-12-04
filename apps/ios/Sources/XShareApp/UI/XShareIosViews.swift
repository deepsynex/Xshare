import PhotosUI
import SwiftUI
import UniformTypeIdentifiers

private enum XSharePalette {
    static let bgTopGlow = Color(red: 0.055, green: 0.137, blue: 0.337)
    static let bgMid = Color(red: 0.024, green: 0.051, blue: 0.129)
    static let bgDeep = Color(red: 0.016, green: 0.031, blue: 0.078)
    static let card = Color(red: 0.055, green: 0.090, blue: 0.188)
    static let cardAlt = Color(red: 0.082, green: 0.125, blue: 0.251)
    static let cardBorder = Color(red: 0.122, green: 0.188, blue: 0.361)
    static let blue = Color(red: 0.102, green: 0.655, blue: 1.000)
    static let blueDeep = Color(red: 0.000, green: 0.384, blue: 1.000)
    static let purple = Color(red: 0.627, green: 0.353, blue: 1.000)
    static let purpleDeep = Color(red: 0.365, green: 0.275, blue: 0.965)
    static let cyan = Color(red: 0.220, green: 0.741, blue: 0.973)
    static let green = Color(red: 0.133, green: 0.773, blue: 0.369)
    static let red = Color(red: 0.937, green: 0.267, blue: 0.267)
    static let orange = Color(red: 0.961, green: 0.620, blue: 0.043)
    static let textMuted = Color(red: 0.557, green: 0.639, blue: 0.812)

    static let bgGradient = LinearGradient(
        colors: [bgTopGlow, bgMid, bgDeep],
        startPoint: .top,
        endPoint: .bottom
    )
    static let sendGradient = LinearGradient(
        colors: [blue, blueDeep],
        startPoint: .topLeading,
        endPoint: .bottomTrailing
    )
    static let receiveGradient = LinearGradient(
        colors: [purple, purpleDeep],
        startPoint: .topLeading,
        endPoint: .bottomTrailing
    )
}

public enum XShareIosTab: String, CaseIterable {
    case home = "Home"
    case history = "History"
    case files = "Files"
    case profile = "Profile"

    var iconName: String {
        switch self {
        case .home: return "house.fill"
        case .history: return "clock.arrow.circlepath"
        case .files: return "folder"
        case .profile: return "person"
        }
    }
}

private enum XShareRootModal: Identifiable {
    case send
    case receive
    case incoming(IncomingOfferPrompt)

    var id: String {
        switch self {
        case .send: return "send"
        case .receive: return "receive"
        case let .incoming(offer): return "incoming:\(offer.id)"
        }
    }
}

public struct XShareRootView: View {
    @ObservedObject var engine: XspTransferEngine
    @ObservedObject var wireless: AppleWirelessCoordinator

    @State private var selectedTab: XShareIosTab = .home
    @State private var activeModal: XShareRootModal?
    @State private var showActivityAlert = false
    @State private var showManualIpAlert = false
    @State private var manualIpDraft = ""

    @State private var pinPromptPeer: DiscoveredPeer?
    @State private var pinInput = ""
    @State private var showPinPrompt = false

    public init(engine: XspTransferEngine) {
        self.engine = engine
        self.wireless = engine.wireless
    }

    public var body: some View {
        VStack(spacing: 0) {
            ZStack {
                XSharePalette.bgGradient.ignoresSafeArea()
                Group {
                    switch selectedTab {
                    case .home:
                        HomeDashboardView(
                            engine: engine,
                            wireless: wireless,
                            onBellTap: { showActivityAlert = true },
                            onSettingsTap: { selectedTab = .profile },
                            onSendCardTap: { activeModal = .send },
                            onReceiveCardTap: { activeModal = .receive },
                            onSeeAllFiles: {
                                engine.refreshRecentFiles()
                                selectedTab = .files
                            },
                            onQuickShareFile: { file in
                                engine.quickStageFile(file)
                                if engine.connectedPeer == nil {
                                    activeModal = .send
                                }
                            },
                            onPeerTap: { peer in
                                if engine.connectedPeer?.peer.deviceIdHex == peer.deviceIdHex {
                                    activeModal = .send
                                } else {
                                    pinPromptPeer = peer
                                    pinInput = ""
                                    showPinPrompt = true
                                }
                            },
                            onOpenManualIp: { showManualIpAlert = true }
                        )
                    case .history:
                        TransferHistoryView(engine: engine)
                    case .files:
                        FilesBrowserView(
                            engine: engine,
                            onOpenSendSheet: { activeModal = .send },
                            onQuickShareFile: { file in
                                engine.quickStageFile(file)
                                if engine.connectedPeer == nil { activeModal = .send }
                            }
                        )
                    case .profile:
                        ProfileSettingsView(
                            engine: engine,
                            wireless: wireless,
                            onOpenManualIp: { showManualIpAlert = true }
                        )
                    }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            XShareBottomTabBar(selectedTab: $selectedTab, onTabChanged: { tab in
                if tab == .files { engine.refreshRecentFiles() }
            })
        }
        .preferredColorScheme(.dark)
        .onChange(of: engine.pendingOffer?.id) { newId in
            if newId != nil, let offer = engine.pendingOffer {
                activeModal = .incoming(offer)
            }
        }
        .sheet(item: $activeModal, onDismiss: {
            if engine.pendingOffer != nil {
                engine.respondToPendingOffer(accept: false)
            }
        }) { modal in
            switch modal {
            case .send:
                SendFilesSheetView(
                    engine: engine,
                    wireless: wireless,
                    onPickPeer: { peer in
                        activeModal = nil
                        pinPromptPeer = peer
                        pinInput = ""
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) {
                            showPinPrompt = true
                        }
                    }
                )
            case .receive:
                ReceiveModeSheetView(engine: engine, wireless: wireless)
            case let .incoming(offer):
                IncomingOfferConsentSheet(offer: offer) { accept in
                    engine.respondToPendingOffer(accept: accept)
                    activeModal = nil
                }
            }
        }
        .alert("Activity & Status", isPresented: $showActivityAlert) {
            Button("OK", role: .cancel) {}
        } message: {
            Text("\(engine.statusBanner)\nIP: \(wireless.localIpv4) • \(wireless.bleStateText)")
        }
        .alert("Connect Directly by IP", isPresented: $showManualIpAlert) {
            TextField("Peer IP (e.g. 192.168.1.9)", text: $manualIpDraft)
                .keyboardType(.decimalPad)
            Button("Next: Enter PIN") {
                if let peer = wireless.injectDirectPeer(host: manualIpDraft) {
                    pinPromptPeer = peer
                    pinInput = ""
                    showPinPrompt = true
                }
                manualIpDraft = ""
            }
            Button("Cancel", role: .cancel) { manualIpDraft = "" }
        } message: {
            Text("Enter the IPv4 address of the XShare device, then authenticate with its 4-digit PIN.")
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
            Text("Enter the 4-digit PIN displayed on \(pinPromptPeer?.deviceName ?? "the other device") to authenticate.")
        }
    }
}

// MARK: - 1. Home Dashboard (Matches Reference Dark Navy Mockup)
private struct HomeDashboardView: View {
    @ObservedObject var engine: XspTransferEngine
    @ObservedObject var wireless: AppleWirelessCoordinator

    let onBellTap: () -> Unit
    let onSettingsTap: () -> Unit
    let onSendCardTap: () -> Unit
    let onReceiveCardTap: () -> Unit
    let onSeeAllFiles: () -> Unit
    let onQuickShareFile: (LocalSharedFile) -> Unit
    let onPeerTap: (DiscoveredPeer) -> Unit
    let onOpenManualIp: () -> Unit

    var body: some View {
        ScrollView(showsIndicators: false) {
            VStack(alignment: .leading, spacing: 18) {
                // Header
                HStack(spacing: 10) {
                    XShareBrandLogoMark()
                        .frame(width: 38, height: 38)
                    VStack(alignment: .leading, spacing: 1) {
                        Text("xShare")
                            .font(.system(size: 22, weight: .heavy))
                            .foregroundColor(.white)
                        Text("Share • Connect • Transfer")
                            .font(.system(size: 11.5))
                            .foregroundColor(XSharePalette.textMuted)
                    }
                    Spacer()
                    Button(action: onBellTap) {
                        ZStack(alignment: .topTrailing) {
                            Image(systemName: "bell")
                                .font(.system(size: 20, weight: .medium))
                                .foregroundColor(.white)
                                .padding(6)
                            if engine.pendingOffer != nil || !engine.activeTransfers.isEmpty {
                                Circle()
                                    .fill(XSharePalette.red)
                                    .frame(width: 8, height: 8)
                                    .offset(x: -4, y: 4)
                            }
                        }
                    }
                    Button(action: onSettingsTap) {
                        Image(systemName: "gearshape")
                            .font(.system(size: 20, weight: .medium))
                            .foregroundColor(.white)
                            .padding(6)
                    }
                }

                // Hero Banner
                HStack(alignment: .center, spacing: 8) {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Share Files\nAcross Devices")
                            .font(.system(size: 25, weight: .bold))
                            .lineSpacing(2)
                            .foregroundColor(.white)
                        Text("Fast. Secure. Anywhere.")
                            .font(.system(size: 13))
                            .foregroundColor(XSharePalette.textMuted)

                        Button(action: { engine.regeneratePairingPin() }) {
                            HStack(spacing: 6) {
                                Text("PIN")
                                    .font(.caption2.bold())
                                    .foregroundColor(XSharePalette.textMuted)
                                Text(engine.pairingPin)
                                    .font(.system(size: 14, weight: .heavy, design: .monospaced))
                                    .foregroundColor(XSharePalette.cyan)
                                Image(systemName: "arrow.clockwise")
                                    .font(.caption2.bold())
                                    .foregroundColor(XSharePalette.cyan)
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            .background(XSharePalette.card)
                            .overlay(
                                RoundedRectangle(cornerRadius: 10)
                                    .stroke(XSharePalette.cardBorder, lineWidth: 1)
                            )
                            .cornerRadius(10)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)

                    HeroDeviceGraphicView()
                        .frame(width: 162, height: 138)
                }

                // Connected Strip
                if let conn = engine.connectedPeer {
                    HStack(spacing: 10) {
                        Circle().fill(XSharePalette.green).frame(width: 8, height: 8)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Connected: \(conn.peer.deviceName)")
                                .font(.subheadline.bold())
                                .foregroundColor(.white)
                                .lineLimit(1)
                            Text("\(conn.transportLabel) • Code \(conn.sasCode)")
                                .font(.caption2)
                                .foregroundColor(Color(red: 0.55, green: 0.94, blue: 0.72))
                        }
                        Spacer()
                        Button("Disconnect") { engine.disconnectPeer() }
                            .font(.caption.bold())
                            .foregroundColor(XSharePalette.red)
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                    .background(Color(red: 0.047, green: 0.165, blue: 0.141))
                    .overlay(
                        RoundedRectangle(cornerRadius: 14)
                            .stroke(XSharePalette.green.opacity(0.6), lineWidth: 1)
                    )
                    .cornerRadius(14)
                }

                // Two Large Gradient Action Cards
                HStack(spacing: 12) {
                    Button(action: onSendCardTap) {
                        HeroGradientTile(
                            title: "Send Files",
                            subtitle: "Share to nearby devices",
                            systemIcon: "paperplane.fill",
                            gradient: XSharePalette.sendGradient
                        )
                    }
                    .buttonStyle(.plain)

                    Button(action: onReceiveCardTap) {
                        HeroGradientTile(
                            title: "Receive Files",
                            subtitle: "Get files from others",
                            systemIcon: "square.and.arrow.down",
                            gradient: XSharePalette.receiveGradient
                        )
                    }
                    .buttonStyle(.plain)
                }

                // Master Progress Card (Active Multi-File Transfer)
                if !engine.activeTransfers.isEmpty {
                    MasterTransferProgressCard(engine: engine)
                }

                // Recent Files
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Text("Recent Files")
                            .font(.system(size: 18, weight: .bold))
                            .foregroundColor(.white)
                        Spacer()
                        Button(action: onSeeAllFiles) {
                            HStack(spacing: 3) {
                                Text("See All")
                                    .font(.subheadline.weight(.medium))
                                Image(systemName: "chevron.right")
                                    .font(.caption.bold())
                            }
                            .foregroundColor(XSharePalette.blue)
                        }
                    }

                    VStack(spacing: 0) {
                        if engine.recentFiles.isEmpty {
                            VStack(alignment: .leading, spacing: 4) {
                                Text("No recent files yet")
                                    .font(.subheadline.bold())
                                    .foregroundColor(.white)
                                Text("Received and staged XShare files appear here for instant sharing.")
                                    .font(.caption)
                                    .foregroundColor(XSharePalette.textMuted)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(16)
                        } else {
                            let topFiles = Array(engine.recentFiles.prefix(4))
                            ForEach(Array(topFiles.enumerated()), id: \.element.id) { idx, file in
                                RecentFileItemRow(file: file, onShare: { onQuickShareFile(file) })
                                if idx < topFiles.count - 1 {
                                    Divider()
                                        .background(XSharePalette.cardBorder.opacity(0.65))
                                        .padding(.horizontal, 14)
                                }
                            }
                        }
                    }
                    .background(XSharePalette.card)
                    .overlay(
                        RoundedRectangle(cornerRadius: 20)
                            .stroke(XSharePalette.cardBorder, lineWidth: 1)
                    )
                    .cornerRadius(20)
                }

                // Nearby Devices Horizontal Strip
                VStack(alignment: .leading, spacing: 10) {
                    HStack(spacing: 8) {
                        Text("Nearby Devices")
                            .font(.system(size: 18, weight: .bold))
                            .foregroundColor(.white)
                        Circle()
                            .fill(wireless.peers.isEmpty && !wireless.bleAvailable ? XSharePalette.orange : XSharePalette.green)
                            .frame(width: 8, height: 8)
                        Text(wireless.peers.isEmpty ? "Scanning" : "\(wireless.peers.count) device(s) found")
                            .font(.caption)
                            .foregroundColor(XSharePalette.textMuted)
                        Spacer()
                        Button("+ IP", action: onOpenManualIp)
                            .font(.caption.bold())
                            .foregroundColor(XSharePalette.cyan)
                        Button(action: { wireless.refreshDiscovery() }) {
                            Image(systemName: "arrow.clockwise")
                                .font(.system(size: 16, weight: .semibold))
                                .foregroundColor(XSharePalette.blue)
                        }
                    }

                    if wireless.peers.isEmpty {
                        Text(wireless.bleAvailable
                             ? "Scanning Bluetooth BLE (works even with Wi-Fi OFF), Bonjour & UDP. Your iPhone is excluded."
                             : "Enable Bluetooth or Wi-Fi to discover nearby XShare devices (or tap + IP).")
                            .font(.caption)
                            .foregroundColor(XSharePalette.textMuted)
                            .padding(14)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(XSharePalette.card)
                            .overlay(RoundedRectangle(cornerRadius: 16).stroke(XSharePalette.cardBorder, lineWidth: 1))
                            .cornerRadius(16)
                    } else {
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 12) {
                                ForEach(wireless.peers) { peer in
                                    let isConn = engine.connectedPeer?.peer.deviceIdHex == peer.deviceIdHex
                                    Button(action: { onPeerTap(peer) }) {
                                        NearbyDeviceCompactTile(peer: peer, isConnected: isConn)
                                    }
                                    .buttonStyle(.plain)
                                }
                            }
                        }
                    }
                }
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 14)
        }
    }
}

private typealias Unit = Void

private struct HeroGradientTile: View {
    let title: String
    let subtitle: String
    let systemIcon: String
    let gradient: LinearGradient

    var body: some View {
        VStack(alignment: .leading) {
            Image(systemName: systemIcon)
                .font(.system(size: 24, weight: .semibold))
                .foregroundColor(.white)
            Spacer()
            HStack(alignment: .bottom) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.system(size: 16, weight: .bold))
                        .foregroundColor(.white)
                    Text(subtitle)
                        .font(.system(size: 11))
                        .foregroundColor(.white.opacity(0.85))
                        .lineLimit(1)
                }
                Spacer(minLength: 4)
                ZStack {
                    Circle()
                        .fill(Color.white.opacity(0.22))
                        .frame(width: 26, height: 26)
                    Image(systemName: "chevron.right")
                        .font(.system(size: 11, weight: .bold))
                        .foregroundColor(.white)
                }
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, minHeight: 110, maxHeight: 110, alignment: .leading)
        .background(gradient)
        .cornerRadius(20)
    }
}

private struct RecentFileItemRow: View {
    let file: LocalSharedFile
    let onShare: () -> Void

    var body: some View {
        HStack(spacing: 12) {
            FileBadgeTile(fileName: file.name)
            VStack(alignment: .leading, spacing: 2) {
                Text(file.name)
                    .font(.system(size: 14.5, weight: .semibold))
                    .foregroundColor(.white)
                    .lineLimit(1)
                Text("\(formatBytes(file.sizeBytes)) • \(formatShortDate(file.modifiedAt))")
                    .font(.caption)
                    .foregroundColor(XSharePalette.textMuted)
            }
            Spacer()
            Button(action: onShare) {
                ZStack {
                    Circle()
                        .fill(XSharePalette.cardAlt)
                        .frame(width: 34, height: 34)
                    Image(systemName: "square.and.arrow.up")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundColor(XSharePalette.textMuted)
                }
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }
}

private struct FileBadgeTile: View {
    let fileName: String

    var body: some View {
        let ext = (fileName as NSString).pathExtension.lowercased()
        let spec: (Color, String?, String) = {
            switch ext {
            case "pdf": return (XSharePalette.red, "PDF", "doc.fill")
            case "xls", "xlsx", "csv": return (Color(red: 0.086, green: 0.639, blue: 0.290), "X", "tablecells.fill")
            case "jpg", "jpeg", "png", "heic", "webp": return (Color(red: 0.055, green: 0.647, blue: 0.914), nil, "photo.fill")
            case "mp4", "mov", "mkv": return (Color(red: 0.545, green: 0.361, blue: 0.965), nil, "play.fill")
            case "mp3", "m4a", "wav": return (XSharePalette.orange, nil, "music.note")
            default: return (XSharePalette.blue, nil, "doc.text.fill")
            }
        }()

        ZStack {
            RoundedRectangle(cornerRadius: 12)
                .fill(spec.0)
                .frame(width: 42, height: 42)
            if let textLabel = spec.1 {
                Text(textLabel)
                    .font(.system(size: textLabel.count > 1 ? 12 : 17, weight: .heavy))
                    .foregroundColor(.white)
            } else {
                Image(systemName: spec.2)
                    .font(.system(size: 18, weight: .semibold))
                    .foregroundColor(.white)
            }
        }
    }
}

private struct NearbyDeviceCompactTile: View {
    let peer: DiscoveredPeer
    let isConnected: Bool

    var body: some View {
        HStack(spacing: 10) {
            ZStack(alignment: .bottomTrailing) {
                Image(systemName: iconForOs(peer.osType))
                    .font(.system(size: 24, weight: .medium))
                    .foregroundColor(isConnected ? XSharePalette.green : XSharePalette.blue)
                    .frame(width: 34, height: 34)
                Circle()
                    .fill(XSharePalette.green)
                    .frame(width: 9, height: 9)
                    .overlay(Circle().stroke(XSharePalette.card, lineWidth: 1.5))
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(peer.deviceName)
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundColor(.white)
                    .lineLimit(1)
                Text(isConnected ? "Connected • Send" : (peer.host.hasPrefix("ble://") ? "Offline BLE • PIN" : "Tap to connect"))
                    .font(.system(size: 11))
                    .foregroundColor(isConnected ? XSharePalette.green : XSharePalette.textMuted)
                    .lineLimit(1)
            }
            Spacer(minLength: 4)
            Image(systemName: "chevron.right")
                .font(.caption.bold())
                .foregroundColor(XSharePalette.textMuted)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 11)
        .frame(width: 196)
        .background(XSharePalette.card)
        .overlay(
            RoundedRectangle(cornerRadius: 16)
                .stroke(isConnected ? XSharePalette.green : XSharePalette.cardBorder, lineWidth: 1.2)
        )
        .cornerRadius(16)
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

private struct MasterTransferProgressCard: View {
    @ObservedObject var engine: XspTransferEngine

    var body: some View {
        let items = Array(engine.activeTransfers.values)
        let totalAll = items.reduce(UInt64(0)) { $0 + $1.totalBytes }
        let doneAll = items.reduce(UInt64(0)) { $0 + min($1.bytesTransferred, $1.totalBytes) }
        let totalSpeed = items.filter { $0.state != "Completed" }.reduce(0.0) { $0 + $1.speedBytesPerSec }
        let safeSpeedBytes = totalSpeed.isFinite && totalSpeed >= 0 ? UInt64(min(totalSpeed, 10_000_000_000)) : 0
        let allCompleted = items.allSatisfy { $0.state == "Completed" }
        let rawFrac = totalAll > 0 ? min(1.0, Double(doneAll) / Double(totalAll)) : 0.0
        let displayFrac = allCompleted ? 1.0 : min(0.99, rawFrac)

        VStack(alignment: .leading, spacing: 8) {
            Text(items.count > 1 ? "Master Progress (\(items.count) transfers at once)" : "Master Progress • \(items.first?.fileName ?? "")")
                .font(.subheadline.bold())
                .foregroundColor(.white)
                .lineLimit(1)
            ProgressView(value: displayFrac)
                .tint(allCompleted ? XSharePalette.green : XSharePalette.blue)
            Text(allCompleted
                 ? "Completed • \(formatBytes(totalAll)) (SHA-256 Verified)"
                 : (rawFrac >= 0.99 && doneAll >= totalAll && totalAll > 0
                    ? "Verifying SHA-256... (99%)"
                    : "\(Int(displayFrac * 100))% • \(formatBytes(doneAll)) / \(formatBytes(totalAll)) • \(formatBytes(safeSpeedBytes))/s"))
                .font(.caption)
                .foregroundColor(allCompleted ? Color(red: 0.55, green: 0.94, blue: 0.72) : XSharePalette.cyan)
        }
        .padding(14)
        .background(allCompleted ? Color(red: 0.047, green: 0.165, blue: 0.141) : XSharePalette.cardAlt)
        .overlay(
            RoundedRectangle(cornerRadius: 16)
                .stroke(allCompleted ? XSharePalette.green : XSharePalette.blue, lineWidth: 1)
        )
        .cornerRadius(16)
    }
}

// MARK: - 2. History, 3. Files, 4. Profile & Sheets
private struct TransferHistoryView: View {
    @ObservedObject var engine: XspTransferEngine

    var body: some View {
        NavigationStack {
            List {
                if engine.history.isEmpty {
                    Text("No transfers recorded yet.")
                        .foregroundColor(XSharePalette.textMuted)
                        .listRowBackground(XSharePalette.card)
                } else {
                    ForEach(engine.history) { item in
                        VStack(alignment: .leading, spacing: 4) {
                            Text("\(item.direction) • \(item.peerName)").font(.headline).foregroundColor(.white)
                            Text("\(item.fileSummary) (\(formatBytes(item.totalBytes))) • \(item.status)")
                                .font(.caption).foregroundColor(XSharePalette.textMuted)
                        }
                        .listRowBackground(XSharePalette.card)
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(Color.clear)
            .navigationTitle("History")
        }
    }
}

private struct FilesBrowserView: View {
    @ObservedObject var engine: XspTransferEngine
    let onOpenSendSheet: () -> Unit
    let onQuickShareFile: (LocalSharedFile) -> Unit

    var body: some View {
        NavigationStack {
            List {
                Section("Staged to Send (\(engine.stagedFileURLs.count))") {
                    if engine.stagedFileURLs.isEmpty {
                        Button("Pick Files or Photos to Send", action: onOpenSendSheet)
                            .foregroundColor(XSharePalette.blue)
                    } else {
                        ForEach(engine.stagedFileURLs, id: \.self) { url in
                            Text(url.lastPathComponent).foregroundColor(.white).lineLimit(1)
                        }
                        HStack {
                            Button("Clear") { engine.clearStaged() }.foregroundColor(XSharePalette.red)
                            Spacer()
                            Button(engine.connectedPeer == nil ? "Pick Device" : "Send Now") {
                                if engine.connectedPeer != nil { engine.sendStagedFilesToConnected() }
                                else { onOpenSendSheet() }
                            }
                            .buttonStyle(.borderedProminent)
                        }
                    }
                }
                .listRowBackground(XSharePalette.card)

                Section("Downloads / XShare (\(engine.recentFiles.count))") {
                    if engine.recentFiles.isEmpty {
                        Text("No received files yet.").foregroundColor(XSharePalette.textMuted)
                    } else {
                        ForEach(engine.recentFiles) { file in
                            RecentFileItemRow(file: file, onShare: { onQuickShareFile(file) })
                                .listRowInsets(EdgeInsets())
                        }
                    }
                }
                .listRowBackground(XSharePalette.card)
            }
            .scrollContentBackground(.hidden)
            .background(Color.clear)
            .navigationTitle("Files")
            .toolbar {
                Button(action: { engine.refreshRecentFiles() }) { Image(systemName: "arrow.clockwise") }
            }
        }
    }
}

private struct ProfileSettingsView: View {
    @ObservedObject var engine: XspTransferEngine
    @ObservedObject var wireless: AppleWirelessCoordinator
    let onOpenManualIp: () -> Unit

    var body: some View {
        NavigationStack {
            Form {
                Section("Device Profile & PIN") {
                    TextField("Device Name", text: $engine.deviceName)
                    HStack {
                        VStack(alignment: .leading) {
                            Text("4-Digit P2P Pair PIN").font(.caption).foregroundColor(XSharePalette.textMuted)
                            Text(engine.pairingPin).font(.title2.monospacedDigit().bold()).foregroundColor(XSharePalette.cyan)
                        }
                        Spacer()
                        Button("New PIN") { engine.regeneratePairingPin() }.buttonStyle(.bordered)
                    }
                    Text("IP: \(wireless.localIpv4) • \(wireless.bleStateText)")
                        .font(.caption).foregroundColor(XSharePalette.textMuted)
                    Text("ID: \(engine.identity.deviceIdHex)")
                        .font(.caption2.monospaced()).foregroundColor(XSharePalette.textMuted)
                }
                .listRowBackground(XSharePalette.card)

                Section("Visibility & Background") {
                    Toggle("Discoverable to Nearby Devices", isOn: $engine.discoverable)
                    Toggle("Keep Running in Background", isOn: $engine.backgroundRunningEnabled)
                    Toggle("Auto-Accept Explicitly Trusted", isOn: $engine.autoAcceptTrusted)
                    Toggle("Prefer QUIC over TCP+TLS 1.3", isOn: $engine.preferQuic)
                    Button("Connect Manually by IP", action: onOpenManualIp)
                    if engine.connectedPeer != nil {
                        Button("Disconnect Active Peer", role: .destructive) { engine.disconnectPeer() }
                    }
                }
                .listRowBackground(XSharePalette.card)
            }
            .scrollContentBackground(.hidden)
            .background(Color.clear)
            .navigationTitle("Profile")
        }
    }
}

private struct SendFilesSheetView: View {
    @ObservedObject var engine: XspTransferEngine
    @ObservedObject var wireless: AppleWirelessCoordinator
    let onPickPeer: (DiscoveredPeer) -> Unit

    @Environment(\.dismiss) private var dismiss
    @State private var showFilePicker = false
    @State private var showFolderPicker = false
    @State private var photoItems: [PhotosPickerItem] = []

    var body: some View {
        NavigationStack {
            List {
                if let conn = engine.connectedPeer {
                    Section("Connected Recipient") {
                        Text("\(conn.peer.deviceName) • \(conn.transportLabel)")
                            .foregroundColor(XSharePalette.green)
                    }
                    .listRowBackground(XSharePalette.card)
                } else {
                    Section("Step 1: Connect a Nearby Device") {
                        if wireless.peers.isEmpty {
                            Button("Scan Nearby Devices") { wireless.refreshDiscovery() }
                        } else {
                            ForEach(wireless.peers) { peer in
                                Button(action: { onPickPeer(peer) }) {
                                    NearbyDeviceCompactTile(peer: peer, isConnected: false)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                    .listRowBackground(XSharePalette.card)
                }

                Section("Step 2: Select Content") {
                    HStack(spacing: 8) {
                        Button("Files") { showFilePicker = true }.buttonStyle(.borderedProminent)
                        Button("Folder") { showFolderPicker = true }.buttonStyle(.bordered)
                        PhotosPicker("Photos/Video", selection: $photoItems, matching: .any(of: [.images, .videos]))
                            .buttonStyle(.bordered)
                    }
                    ForEach(engine.stagedFileURLs, id: \.self) { url in
                        Text(url.lastPathComponent).lineLimit(1)
                    }
                    if !engine.stagedFileURLs.isEmpty {
                        Button("Send \(engine.stagedFileURLs.count) Item(s)") {
                            engine.sendStagedFilesToConnected()
                            dismiss()
                        }
                        .disabled(engine.connectedPeer == nil)
                        .buttonStyle(.borderedProminent)
                    }
                }
                .listRowBackground(XSharePalette.card)
            }
            .scrollContentBackground(.hidden)
            .background(XSharePalette.bgMid)
            .navigationTitle("Send Files")
            .toolbar { Button("Close") { dismiss() } }
            .sheet(isPresented: $showFilePicker) {
                DocumentPickerSheet(contentTypes: [.item], allowsMultiple: true) { engine.addStagedURLs($0) }
            }
            .sheet(isPresented: $showFolderPicker) {
                DocumentPickerSheet(contentTypes: [.folder], allowsMultiple: false) { engine.addStagedURLs($0) }
            }
            .onChange(of: photoItems) { items in
                Task { engine.addStagedURLs(await MediaStagingHelper.stagePhotoItems(items)) }
            }
        }
        .preferredColorScheme(.dark)
    }
}

private struct ReceiveModeSheetView: View {
    @ObservedObject var engine: XspTransferEngine
    @ObservedObject var wireless: AppleWirelessCoordinator
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            VStack(spacing: 16) {
                Text("Ask the sender to select '\(engine.deviceName)' and enter your 4-digit Pair PIN:")
                    .font(.subheadline)
                    .foregroundColor(XSharePalette.textMuted)
                    .multilineTextAlignment(.center)

                Text(engine.pairingPin)
                    .font(.system(size: 38, weight: .heavy, design: .monospaced))
                    .foregroundColor(.white)
                    .padding(.vertical, 16)
                    .frame(maxWidth: .infinity)
                    .background(XSharePalette.cardAlt)
                    .overlay(RoundedRectangle(cornerRadius: 16).stroke(XSharePalette.purple, lineWidth: 1))
                    .cornerRadius(16)

                Text("IP: \(wireless.localIpv4) • \(wireless.bleStateText)")
                    .font(.caption)
                    .foregroundColor(XSharePalette.cyan)

                Toggle("Discoverable", isOn: $engine.discoverable)
                    .padding(.horizontal, 4)

                HStack(spacing: 12) {
                    Button("New PIN") { engine.regeneratePairingPin() }
                        .buttonStyle(.bordered)
                        .frame(maxWidth: .infinity)
                    Button("Ready") { dismiss() }
                        .buttonStyle(.borderedProminent)
                        .frame(maxWidth: .infinity)
                }
                Spacer()
            }
            .padding(20)
            .background(XSharePalette.bgMid)
            .navigationTitle("Receive Files")
        }
        .preferredColorScheme(.dark)
    }
}

// MARK: - Bottom Bar & Custom Vector Graphics
private struct XShareBottomTabBar: View {
    @Binding var selectedTab: XShareIosTab
    let onTabChanged: (XShareIosTab) -> Void

    var body: some View {
        HStack(spacing: 0) {
            ForEach(XShareIosTab.allCases, id: \.self) { tab in
                let isSelected = selectedTab == tab
                Button(action: {
                    selectedTab = tab
                    onTabChanged(tab)
                }) {
                    VStack(spacing: 4) {
                        Image(systemName: tab.iconName)
                            .font(.system(size: 19, weight: isSelected ? .semibold : .regular))
                        Text(tab.rawValue)
                            .font(.system(size: 11, weight: isSelected ? .semibold : .regular))
                        RoundedRectangle(cornerRadius: 2)
                            .fill(isSelected ? XSharePalette.blue : Color.clear)
                            .frame(width: 42, height: 2.5)
                    }
                    .foregroundColor(isSelected ? XSharePalette.blue : XSharePalette.textMuted)
                    .frame(maxWidth: .infinity)
                    .padding(.top, 8)
                    .padding(.bottom, 4)
                }
                .buttonStyle(.plain)
            }
        }
        .background(Color(red: 0.039, green: 0.071, blue: 0.157))
        .overlay(
            Rectangle()
                .fill(XSharePalette.cardBorder.opacity(0.6))
                .frame(height: 0.8),
            alignment: .top
        )
    }
}

private struct XShareBrandLogoMark: View {
    var body: some View {
        Canvas { ctx, size in
            let w = size.width
            let h = size.height
            let strokeW = w * 0.20

            var p1 = Path()
            p1.move(to: CGPoint(x: w * 0.16, y: h * 0.22))
            p1.addLine(to: CGPoint(x: w * 0.78, y: h * 0.84))
            ctx.stroke(p1, with: .linearGradient(Gradient(colors: [XSharePalette.cyan, XSharePalette.blueDeep]), startPoint: .zero, endPoint: CGPoint(x: w, y: h)), style: StrokeStyle(lineWidth: strokeW, lineCap: .round))

            var p2 = Path()
            p2.move(to: CGPoint(x: w * 0.78, y: h * 0.22))
            p2.addLine(to: CGPoint(x: w * 0.16, y: h * 0.84))
            ctx.stroke(p2, with: .linearGradient(Gradient(colors: [XSharePalette.blue, XSharePalette.purple]), startPoint: CGPoint(x: w, y: 0), endPoint: CGPoint(x: 0, y: h)), style: StrokeStyle(lineWidth: strokeW, lineCap: .round))
        }
    }
}

private struct HeroDeviceGraphicView: View {
    var body: some View {
        ZStack {
            Canvas { ctx, size in
                let w = size.width
                let h = size.height

                var wave = Path()
                wave.move(to: CGPoint(x: 0, y: h * 0.86))
                wave.addCurve(to: CGPoint(x: w, y: h * 0.76), control1: CGPoint(x: w * 0.30, y: h * 0.72), control2: CGPoint(x: w * 0.65, y: h * 0.96))
                ctx.stroke(wave, with: .color(XSharePalette.cyan.opacity(0.65)), style: StrokeStyle(lineWidth: 2.8, lineCap: .round))

                // Phone outline left
                let phoneRect = CGRect(x: w * 0.10, y: h * 0.36, width: w * 0.27, height: h * 0.45)
                let phonePath = Path(roundedRect: phoneRect, cornerRadius: 8)
                ctx.fill(phonePath, with: .color(Color(red: 0.04, green: 0.08, blue: 0.18)))
                ctx.stroke(phonePath, with: .color(XSharePalette.cyan), style: StrokeStyle(lineWidth: 1.6))

                // Laptop outline right
                let screenRect = CGRect(x: w * 0.54, y: h * 0.42, width: w * 0.38, height: h * 0.34)
                let screenPath = Path(roundedRect: screenRect, cornerRadius: 6)
                ctx.fill(screenPath, with: .color(Color(red: 0.04, green: 0.08, blue: 0.18)))
                ctx.stroke(screenPath, with: .color(XSharePalette.cyan), style: StrokeStyle(lineWidth: 1.6))

                let baseRect = CGRect(x: w * 0.47, y: h * 0.77, width: w * 0.48, height: 5)
                ctx.fill(Path(roundedRect: baseRect, cornerRadius: 3), with: .color(XSharePalette.cyan))
            }

            Image(systemName: "wifi")
                .font(.system(size: 19, weight: .bold))
                .foregroundColor(.white)
                .offset(x: -5, y: 0)

            HStack(spacing: 8) {
                miniBadge(color: XSharePalette.blue, icon: "photo.fill").offset(y: 6)
                miniBadge(color: XSharePalette.purple, icon: "play.fill").offset(y: -4)
                miniBadge(color: XSharePalette.green, icon: "doc.text.fill").offset(y: -2)
                miniBadge(color: XSharePalette.orange, icon: "music.note").offset(y: 10)
            }
            .offset(x: 4, y: -44)
        }
    }

    private func miniBadge(color: Color, icon: String) -> some View {
        ZStack {
            RoundedRectangle(cornerRadius: 7)
                .fill(color)
                .frame(width: 24, height: 24)
            Image(systemName: icon)
                .font(.system(size: 12, weight: .bold))
                .foregroundColor(.white)
        }
    }
}

private struct IncomingOfferConsentSheet: View {
    let offer: IncomingOfferPrompt
    let onDecision: (Bool) -> Void

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 14) {
                Text("Incoming XShare Transfer").font(.title2.bold()).foregroundColor(.white)
                Text("From: \(offer.senderName)").foregroundColor(.white)
                Text("Device ID: \(offer.senderDeviceIdHex.prefix(12))...").font(.caption.monospaced()).foregroundColor(XSharePalette.textMuted)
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
            .background(XSharePalette.bgMid)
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

private func formatShortDate(_ date: Date) -> String {
    let fmt = DateFormatter()
    fmt.dateFormat = "MMM d, h:mm a"
    return fmt.string(from: date)
}
