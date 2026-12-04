import BackgroundTasks
import CryptoKit
import Foundation
import Network
import UIKit
import UserNotifications

public struct IncomingOfferPrompt: Identifiable, Sendable {
    public var id: String { transferIdHex }
    public let transferIdHex: String
    public let senderDeviceIdHex: String
    public let senderName: String
    public let totalFiles: UInt32
    public let totalBytes: UInt64
    public let files: [FileOfferEntry]
    public let trustedPeer: Bool
}

public struct TransferProgressItem: Identifiable, Sendable {
    public let id: String
    public let transferIdHex: String
    public let peerName: String
    public let fileName: String
    public let bytesTransferred: UInt64
    public let totalBytes: UInt64
    public let speedBytesPerSec: Double
    public let etaSeconds: Double?
    public let state: String
}

public struct TransferHistoryRecord: Identifiable, Codable, Sendable {
    public let id: String
    public let direction: String
    public let peerName: String
    public let fileSummary: String
    public let totalBytes: UInt64
    public let timestampMs: UInt64
    public let status: String
}

public struct ConnectedPeerSession: Equatable, Sendable {
    public let peer: DiscoveredPeer
    public let sasCode: String
    public let transportLabel: String
}

public struct LocalSharedFile: Identifiable, Equatable, Sendable {
    public let id: String
    public let url: URL
    public let name: String
    public let sizeBytes: UInt64
    public let modifiedAt: Date
}

private struct ChunkBitmap: Codable {
    var totalChunks: UInt64
    var bytes: [UInt8]

    init(totalChunks: UInt64) {
        self.totalChunks = totalChunks
        self.bytes = [UInt8](repeating: 0, count: Int((totalChunks + 7) / 8))
    }

    func isSet(_ index: UInt64) -> Bool {
        guard index < totalChunks else { return false }
        return (bytes[Int(index / 8)] & (1 << Int(index % 8))) != 0
    }

    mutating func mark(_ index: UInt64) {
        guard index < totalChunks else { return }
        bytes[Int(index / 8)] |= (1 << Int(index % 8))
    }

    var completedCount: UInt64 {
        (0..<totalChunks).reduce(0) { $0 + (isSet($1) ? 1 : 0) }
    }
}

private struct ResumeJournal: Codable {
    let transferIdHex: String
    let fileId: UInt32
    let expectedSha256Hex: String
    let sizeBytes: UInt64
    let chunkSize: UInt32
    var bitmap: ChunkBitmap
}

/// Real XSP v1.0 streaming QUIC / TLS 1.3 transfer engine for iOS using Network.framework + CryptoKit.
@MainActor
public final class XspTransferEngine: ObservableObject {
    public nonisolated static let bgTaskIdentifier = "com.xshare.ios.bgtransfer"
    private nonisolated static let bgRegisterLock = NSLock()
    private nonisolated(unsafe) static var bgTaskRegistered = false

    @Published public var deviceName: String = UIDevice.current.name {
        didSet { wireless?.syncConfig(deviceName: deviceName) }
    }
    @Published public var discoverable: Bool = true {
        didSet { wireless?.syncConfig(discoverable: discoverable) }
    }
    @Published public var autoAcceptTrusted: Bool = false
    @Published public var preferQuic: Bool = true
    @Published public var backgroundRunningEnabled: Bool = true {
        didSet { wireless?.syncConfig(backgroundEnabled: backgroundRunningEnabled) }
    }
    @Published public var trustedDeviceIdsHex: Set<String> = []
    @Published public var stagedFileURLs: [URL] = []
    @Published public var pendingOffer: IncomingOfferPrompt?
    @Published public var activeTransfers: [String: TransferProgressItem] = [:]
    @Published public var history: [TransferHistoryRecord] = []
    @Published public var statusBanner: String = "Starting XShare engine..."
    @Published public var listeningQuicPort: UInt16 = 0 {
        didSet { wireless?.syncConfig(quicPort: listeningQuicPort) }
    }
    @Published public var listeningTcpPort: UInt16 = 0 {
        didSet { wireless?.syncConfig(tcpPort: listeningTcpPort) }
    }
    @Published public var connectedPeer: ConnectedPeerSession?
    @Published public var isConnecting: Bool = false
    @Published public var pairingPin: String = XspPinPairing.generatePin4Digit()
    @Published public var recentFiles: [LocalSharedFile] = []

    public let identity: XspDeviceIdentity
    public let downloadDirectory: URL
    public private(set) var wireless: AppleWirelessCoordinator!

    private actor BleTransferGate {
        private var locked = false
        private var waiters: [CheckedContinuation<Void, Never>] = []
        func acquire() async {
            if !locked { locked = true; return }
            await withCheckedContinuation { cont in waiters.append(cont) }
        }
        func tryAcquire() -> Bool {
            if locked { return false }
            locked = true
            return true
        }
        func release() {
            if waiters.isEmpty { locked = false }
            else { waiters.removeFirst().resume() }
        }
    }

    private enum XspTransportLink: @unchecked Sendable {
        case nw(NWConnection, String, String)
        case ble(BleGattByteChannel, String)

        var remoteHost: String {
            switch self {
            case let .nw(_, host, _): return host
            case let .ble(_, uid): return "ble://\(uid)"
            }
        }
        var transportLabel: String {
            switch self {
            case let .nw(_, _, label): return label
            case .ble: return "Bluetooth BLE (Offline P2P)"
            }
        }
        var isBlePersistent: Bool {
            if case .ble = self { return true }
            return false
        }
        var bleId: String? {
            if case let .ble(_, uid) = self { return uid }
            return nil
        }
    }

    private final class PinAuthStore: @unchecked Sendable {
        private let lock = NSLock()
        private var currentPin: String
        private var verifiedPeers: Set<String> = []

        init(initialPin: String) {
            self.currentPin = initialPin
        }

        func regenerate() -> String {
            let next = XspPinPairing.generatePin4Digit()
            lock.lock()
            currentPin = next
            verifiedPeers.removeAll()
            lock.unlock()
            return next
        }

        func getPin() -> String {
            lock.lock()
            defer { lock.unlock() }
            return currentPin
        }

        func markVerified(_ hex: String) {
            lock.lock()
            verifiedPeers.insert(hex.lowercased())
            lock.unlock()
        }

        func isVerified(_ hex: String) -> Bool {
            lock.lock()
            defer { lock.unlock() }
            return verifiedPeers.contains(hex.lowercased())
        }
    }

    private let tlsIdentity: sec_identity_t?
    private var quicListener: NWListener?
    private var tcpListener: NWListener?
    private var activeConnTask: Task<Void, Never>?
    private var activeConnection: XspTransportLink?
    private var activeBleState: (peerIdHex: String, channel: BleGattByteChannel, gate: BleTransferGate)?
    private let pinStore: PinAuthStore
    private var pendingContinuation: CheckedContinuation<Bool, Never>?
    private var pausedTransfers: Set<String> = []
    private var cancelledTransfers: Set<String> = []
    private var backgroundTaskId: UIBackgroundTaskIdentifier = .invalid
    private var servicesStarted = false

    public init() {
        let initialPin = XspPinPairing.generatePin4Digit()
        self.pinStore = PinAuthStore(initialPin: initialPin)
        self.pairingPin = initialPin
        self.identity = XspDeviceIdentity.loadOrCreate()
        self.tlsIdentity = TlsIdentityBuilder.loadOrCreateSecIdentity()

        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first!
        self.downloadDirectory = docs.appendingPathComponent("XShare", isDirectory: true)
        try? FileManager.default.createDirectory(at: downloadDirectory, withIntermediateDirectories: true)

        self.wireless = AppleWirelessCoordinator(identity: identity)
        self.wireless.syncConfig(
            deviceName: deviceName,
            quicPort: XspConstants.quicPort,
            tcpPort: XspConstants.tcpPort,
            discoverable: discoverable,
            backgroundEnabled: backgroundRunningEnabled
        )
        self.wireless.onIncomingBleChannel = { [weak self] bleId, channel in
            Task.detached { [weak self] in
                await self?.handleIncomingLink(.ble(channel, bleId))
            }
        }
        refreshRecentFiles()
    }

    nonisolated public static func registerBackgroundTasks() {
        bgRegisterLock.lock()
        let already = bgTaskRegistered
        bgTaskRegistered = true
        bgRegisterLock.unlock()
        guard !already else { return }
        BGTaskScheduler.shared.register(forTaskWithIdentifier: bgTaskIdentifier, using: nil) { task in
            task.expirationHandler = {
                task.setTaskCompleted(success: false)
            }
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 8.0) {
                task.setTaskCompleted(success: true)
            }
        }
    }

    public func handleScenePhaseChanged(isActive: Bool, isBackground: Bool) {
        if isBackground {
            let hasLiveWork = !activeTransfers.isEmpty || pendingOffer != nil || connectedPeer != nil
            if backgroundRunningEnabled {
                if hasLiveWork {
                    beginBackgroundAssertion()
                }
                scheduleBackgroundKeepaliveTask()
                if !hasLiveWork {
                    wireless.pauseNetworkSocketsForBackground()
                }
            } else {
                wireless.pauseNetworkSocketsForBackground()
                endBackgroundAssertionIfNeeded()
            }
        } else if isActive {
            if tcpListener == nil || quicListener == nil {
                startListeners()
            }
            wireless.resumeNetworkSocketsFromBackground()
            refreshRecentFiles()
            if activeTransfers.values.allSatisfy({ $0.state == "Completed" || $0.state.hasPrefix("Failed") || $0.state.hasPrefix("Rejected") }) {
                UIApplication.shared.isIdleTimerDisabled = false
                endBackgroundAssertionIfNeeded()
            }
        }
    }

    private func beginBackgroundAssertion() {
        guard backgroundRunningEnabled, backgroundTaskId == .invalid else { return }
        backgroundTaskId = UIApplication.shared.beginBackgroundTask(withName: "XShareTransfer") { [weak self] in
            Task { @MainActor in
                self?.wireless.pauseNetworkSocketsForBackground()
                self?.endBackgroundAssertionIfNeeded()
            }
        }
    }

    private func endBackgroundAssertionIfNeeded() {
        if backgroundTaskId != .invalid {
            UIApplication.shared.endBackgroundTask(backgroundTaskId)
            backgroundTaskId = .invalid
        }
    }

    private func scheduleBackgroundKeepaliveTask() {
        let req = BGProcessingTaskRequest(identifier: Self.bgTaskIdentifier)
        req.requiresNetworkConnectivity = false
        req.requiresExternalPower = false
        req.earliestBeginDate = Date(timeIntervalSinceNow: 60)
        try? BGTaskScheduler.shared.submit(req)
    }

    private func postBackgroundNotification(title: String, body: String) {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default
        let req = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(req, withCompletionHandler: nil)
    }

    public func refreshRecentFiles() {
        let dir = downloadDirectory
        let urls = (try? FileManager.default.contentsOfDirectory(
            at: dir,
            includingPropertiesForKeys: [.isRegularFileKey, .fileSizeKey, .contentModificationDateKey],
            options: [.skipsHiddenFiles]
        )) ?? []
        var list: [LocalSharedFile] = []
        for u in urls {
            let ext = u.pathExtension.lowercased()
            if ext == "xsharepart" || ext == "xsharestate" { continue }
            guard let vals = try? u.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey, .contentModificationDateKey]),
                  vals.isRegularFile == true else { continue }
            list.append(LocalSharedFile(
                id: u.path,
                url: u,
                name: u.lastPathComponent,
                sizeBytes: UInt64(vals.fileSize ?? 0),
                modifiedAt: vals.contentModificationDate ?? Date()
            ))
        }
        recentFiles = list.sorted { $0.modifiedAt > $1.modifiedAt }
    }

    public func quickStageFile(_ file: LocalSharedFile) {
        addStagedURLs([file.url])
        if connectedPeer != nil {
            sendStagedFilesToConnected()
        } else {
            statusBanner = "Staged \(file.name). Tap a Nearby Device and enter its 4-digit PIN to send."
        }
    }

    public func regeneratePairingPin() {
        let next = pinStore.regenerate()
        pairingPin = next
        statusBanner = "New 4-digit Pair PIN: \(next)"
    }

    nonisolated private func getCurrentPin() -> String {
        pinStore.getPin()
    }

    nonisolated private func markPinVerified(_ peerIdHex: String) {
        pinStore.markVerified(peerIdHex)
    }

    nonisolated private func isPinVerified(_ peerIdHex: String) -> Bool {
        pinStore.isVerified(peerIdHex)
    }

    public func startServices() {
        guard !servicesStarted else { return }
        servicesStarted = true
        startListeners()
        wireless.startDiscovery()
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    public func respondToPendingOffer(accept: Bool) {
        pendingContinuation?.resume(returning: accept)
        pendingContinuation = nil
        pendingOffer = nil
    }

    public func setPaused(_ transferIdHex: String, paused: Bool) {
        if paused { pausedTransfers.insert(transferIdHex) }
        else { pausedTransfers.remove(transferIdHex) }
    }

    public func cancelTransfer(_ transferIdHex: String) {
        cancelledTransfers.insert(transferIdHex)
    }

    public func addStagedURLs(_ urls: [URL]) {
        for u in urls where !stagedFileURLs.contains(u) {
            stagedFileURLs.append(u)
        }
    }

    public func clearStaged() { stagedFileURLs.removeAll() }

    public func toggleTrusted(_ deviceIdHex: String) {
        if trustedDeviceIdsHex.contains(deviceIdHex) { trustedDeviceIdsHex.remove(deviceIdHex) }
        else { trustedDeviceIdsHex.insert(deviceIdHex) }
    }

    public func connectToPeer(_ peer: DiscoveredPeer, pin4Digit: String) {
        guard XspPinPairing.isValidPin4Digit(pin4Digit) else {
            statusBanner = "Enter the 4-digit Pairing PIN shown on the other device."
            return
        }
        if wireless.isSelfPeer(deviceId: peer.deviceId, deviceIdHex: peer.deviceIdHex, host: peer.host, quicPort: peer.quicPort, tcpPort: peer.tcpPort) {
            statusBanner = "Cannot connect to your own device."
            return
        }
        disconnectPeer()

        let useQuic = preferQuic
        let secId = tlsIdentity
        isConnecting = true
        statusBanner = "Verifying 4-digit PIN with \(peer.deviceName)..."

        activeConnTask = Task.detached { [weak self] in
            guard let self else { return }
            do {
                let link = try await self.connectLink(peer: peer, preferQuic: useQuic, tlsId: secId)
                await MainActor.run { self.activeConnection = link }

                let x25519 = Curve25519.KeyAgreement.PrivateKey()
                let clientNonce = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
                let sig = try self.identity.signHelloTranscript(
                    minVersion: XspConstants.version1_0,
                    maxVersion: XspConstants.version1_0,
                    nonce32: clientNonce,
                    x25519Pub32: x25519.publicKey.rawRepresentation
                )
                let hello = HelloPayload(
                    minVersion: XspConstants.version1_0,
                    maxVersion: XspConstants.version1_0,
                    selectedVersion: 0,
                    transportMask: XspConstants.transportQuicLan | XspConstants.transportTcpTls | XspConstants.transportBle,
                    maxParallelStreams: 8,
                    preferredChunkSize: XspConstants.defaultChunkSize,
                    nonce32: clientNonce,
                    x25519Ephemeral32: x25519.publicKey.rawRepresentation,
                    ed25519Pubkey32: self.identity.publicKey32,
                    signature64: sig
                )
                try await Self.sendLinkFrame(link, frame: self.makeFrame(.hello, flags: XspConstants.flagAckRequested, receiverId: peer.deviceId, payload: XspCodec.encodeHello(hello)))
                let ackFrame = try await Self.readLinkFrame(link)
                guard ackFrame.header.msgType == .helloAck else {
                    throw XspProtocolError.malformedFrame("Expected HelloAck")
                }
                let ackHello = try XspCodec.decodeHello(ackFrame.payload)
                try XspDeviceIdentity.verifyPeerHello(ackHello, senderDeviceId: ackFrame.header.senderDeviceId)
                let actualId = ackFrame.header.senderDeviceId
                guard actualId != self.identity.deviceId else {
                    throw XspProtocolError.malformedFrame("Cannot connect to your own device")
                }
                let shared = try x25519.sharedSecretFromKeyAgreement(with: Curve25519.KeyAgreement.PublicKey(rawRepresentation: ackHello.x25519Ephemeral32))
                let sharedData = shared.withUnsafeBytes { Data($0) }
                let sasCode = XspSasPairing.deriveSasCode(
                    sharedSecret: sharedData,
                    initiatorNonce: clientNonce,
                    responderNonce: ackHello.nonce32,
                    initiatorId: self.identity.deviceId,
                    responderId: actualId
                )

                // Mandatory 4-digit PIN handshake over XSP PairRequest -> PairComplete
                let pairingId = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
                let initNonce = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
                let commitment = XspPinPairing.computePinCommitment(
                    sharedSecret: sharedData,
                    clientNonce: clientNonce,
                    serverNonce: ackHello.nonce32,
                    pin4Digit: pin4Digit
                )
                let pairSig = try XspPinPairing.signPairRequest(
                    identity: self.identity,
                    pairingId: pairingId,
                    commitment: commitment,
                    initiatorNonce: initNonce
                )
                let pairReq = PairRequestPayload(
                    pairingId: pairingId,
                    sasCommitmentSha256: commitment,
                    initiatorNonce: initNonce,
                    signature64: pairSig
                )
                try await Self.sendLinkFrame(link, frame: self.makeFrame(.pairRequest, flags: XspConstants.flagAckRequested, receiverId: actualId, payload: XspCodec.encodePairRequest(pairReq)))

                let pairResp = try await Self.readLinkFrame(link)
                guard pairResp.header.msgType == .pairComplete else {
                    throw XspProtocolError.malformedFrame("Expected PairComplete response")
                }
                let pc = try XspCodec.decodePairComplete(pairResp.payload)
                guard pc.pairingId == pairingId, pc.status == 0 else {
                    throw XspProtocolError.malformedFrame("Incorrect 4-digit PIN")
                }

                let pingNonce = Data((0..<8).map { _ in UInt8.random(in: 0...255) })
                try await Self.sendLinkFrame(link, frame: self.makeFrame(.ping, flags: XspConstants.flagAckRequested, receiverId: actualId, payload: pingNonce))
                let pong = try await Self.readLinkFrame(link)
                guard pong.header.msgType == .pong, pong.payload == pingNonce else {
                    throw XspProtocolError.malformedFrame("Expected matching Pong")
                }

                self.markPinVerified(actualId.hexString)
                let verifiedPeer = DiscoveredPeer(
                    deviceId: actualId,
                    deviceIdHex: actualId.hexString,
                    deviceName: peer.deviceName,
                    deviceModel: peer.deviceModel,
                    osType: peer.osType,
                    host: peer.host,
                    quicPort: peer.quicPort,
                    tcpPort: peer.tcpPort,
                    maxStreams: ackHello.maxParallelStreams,
                    maxChunkSize: ackHello.preferredChunkSize,
                    trusted: true,
                    signalQuality: 100,
                    transportLabel: link.transportLabel,
                    lastSeenMs: Self.nowMs(),
                    isVerified: true,
                    blePeripheralId: peer.blePeripheralId ?? link.bleId
                )

                var bleGate: BleTransferGate?
                if case let .ble(ch, _) = link {
                    let g = BleTransferGate()
                    bleGate = g
                    await MainActor.run {
                        self.activeBleState = (actualId.hexString, ch, g)
                    }
                }

                await MainActor.run {
                    self.trustedDeviceIdsHex.insert(actualId.hexString)
                    self.wireless.promoteVerifiedPeer(verifiedPeer, replacingSyntheticId: peer.id)
                    self.isConnecting = false
                    self.connectedPeer = ConnectedPeerSession(peer: verifiedPeer, sasCode: sasCode, transportLabel: link.transportLabel)
                    self.statusBanner = "Connected to \(verifiedPeer.deviceName) • Code \(sasCode)"
                }

                while !Task.isCancelled {
                    try await Task.sleep(nanoseconds: 12_000_000_000)
                    if Task.isCancelled { break }
                    if let g = bleGate {
                        guard await g.tryAcquire() else { continue }
                        defer { Task { await g.release() } }
                        let kaNonce = Data((0..<8).map { _ in UInt8.random(in: 0...255) })
                        try await Self.sendLinkFrame(link, frame: self.makeFrame(.ping, flags: XspConstants.flagAckRequested, receiverId: actualId, payload: kaNonce))
                        let kaPong = try await Self.readLinkFrame(link)
                        if kaPong.header.msgType != .pong || kaPong.payload != kaNonce { break }
                    } else {
                        let kaNonce = Data((0..<8).map { _ in UInt8.random(in: 0...255) })
                        try await Self.sendLinkFrame(link, frame: self.makeFrame(.ping, flags: XspConstants.flagAckRequested, receiverId: actualId, payload: kaNonce))
                        let kaPong = try await Self.readLinkFrame(link)
                        guard kaPong.header.msgType == .pong, kaPong.payload == kaNonce else { break }
                    }
                }
            } catch {
                await MainActor.run {
                    self.isConnecting = false
                    if !Task.isCancelled {
                        self.connectedPeer = nil
                        self.activeBleState = nil
                        self.statusBanner = "Connection ended: \(error.localizedDescription)"
                    }
                }
            }
        }
    }

    public func disconnectPeer() {
        activeConnTask?.cancel()
        activeConnTask = nil
        if let conn = activeConnection {
            Self.closeLink(conn)
        }
        activeConnection = nil
        activeBleState = nil
        isConnecting = false
        if connectedPeer != nil {
            connectedPeer = nil
            statusBanner = "Disconnected"
        }
    }

    public func sendStagedFilesToConnected() {
        guard let target = connectedPeer?.peer else { return }
        sendStagedFiles(to: [target])
    }

    public func sendStagedFiles(to peers: [DiscoveredPeer]) {
        guard !peers.isEmpty, !stagedFileURLs.isEmpty else { return }
        let urls = stagedFileURLs
        stagedFileURLs.removeAll()
        let transferId = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
        let tidHex = transferId.hexString
        let useQuic = preferQuic
        let senderName = deviceName
        let secId = tlsIdentity

        Task.detached { [weak self] in
            guard let self else { return }
            let manifest: [(URL, FileOfferEntry)]
            do {
                manifest = try Self.buildManifest(from: urls)
            } catch {
                await MainActor.run { self.statusBanner = "File read error: \(error.localizedDescription)" }
                return
            }

            await withTaskGroup(of: Void.self) { group in
                for peer in peers {
                    group.addTask {
                        await self.sendToSinglePeer(
                            peer: peer, transferId: transferId, tidHex: tidHex,
                            manifest: manifest, senderName: senderName, useQuic: useQuic, tlsId: secId
                        )
                    }
                }
            }
        }
    }

    private func startListeners() {
        guard let secId = tlsIdentity else {
            statusBanner = "TLS identity unavailable"
            return
        }

        tcpListener?.cancel()
        quicListener?.cancel()
        tcpListener = nil
        quicListener = nil

        startTcpListener(identity: secId, port: NWEndpoint.Port(rawValue: XspConstants.tcpPort) ?? .any)
        startQuicListener(identity: secId, port: NWEndpoint.Port(rawValue: XspConstants.quicPort) ?? .any)
    }

    private func startTcpListener(identity secId: sec_identity_t, port: NWEndpoint.Port, isFallback: Bool = false) {
        let tcpTlsParams = Self.makeTlsParameters(identity: secId, useQuic: false)
        guard let listener = try? NWListener(using: tcpTlsParams, on: port) else { return }
        listener.service = NWListener.Service(name: deviceName, type: "_xshare._tcp")
        listener.stateUpdateHandler = { [weak self, weak listener] state in
            switch state {
            case .ready:
                if let actual = listener?.port?.rawValue {
                    Task { @MainActor in
                        self?.listeningTcpPort = actual
                        self?.statusBanner = "Ready (QUIC :\(self?.listeningQuicPort ?? 0) • TLS :\(actual))"
                    }
                }
            case .failed:
                listener?.cancel()
                if !isFallback {
                    Task { @MainActor in
                        self?.startTcpListener(identity: secId, port: .any, isFallback: true)
                    }
                }
            case .cancelled:
                Task { @MainActor in
                    if self?.tcpListener === listener { self?.tcpListener = nil }
                }
            default:
                break
            }
        }
        listener.newConnectionHandler = { [weak self] conn in
            Task.detached { await self?.handleIncomingLink(.nw(conn, Self.extractHost(conn), "TCP TLS 1.3")) }
        }
        listener.start(queue: .global(qos: .userInitiated))
        tcpListener = listener
    }

    private func startQuicListener(identity secId: sec_identity_t, port: NWEndpoint.Port, isFallback: Bool = false) {
        let quicParams = Self.makeTlsParameters(identity: secId, useQuic: true)
        guard let qListener = try? NWListener(using: quicParams, on: port) else { return }
        qListener.stateUpdateHandler = { [weak self, weak qListener] state in
            switch state {
            case .ready:
                if let actual = qListener?.port?.rawValue {
                    Task { @MainActor in
                        self?.listeningQuicPort = actual
                        self?.statusBanner = "Listening (QUIC :\(actual) • TLS :\(self?.listeningTcpPort ?? 0))"
                    }
                }
            case .failed:
                qListener?.cancel()
                if !isFallback {
                    Task { @MainActor in
                        self?.startQuicListener(identity: secId, port: .any, isFallback: true)
                    }
                }
            case .cancelled:
                Task { @MainActor in
                    if self?.quicListener === qListener { self?.quicListener = nil }
                }
            default:
                break
            }
        }
        qListener.newConnectionHandler = { [weak self] conn in
            Task.detached { await self?.handleIncomingLink(.nw(conn, Self.extractHost(conn), "QUIC TLS 1.3")) }
        }
        qListener.start(queue: .global(qos: .userInitiated))
        quicListener = qListener
    }

    nonisolated private static func makeTlsParameters(identity: sec_identity_t?, useQuic: Bool) -> NWParameters {
        if useQuic {
            let opts = NWProtocolQUIC.Options(alpn: [XspConstants.alpn])
            opts.direction = .bidirectional
            opts.idleTimeout = 120_000
            opts.initialMaxData = 16_777_216
            opts.initialMaxStreamDataBidirectionalLocal = 4_194_304
            opts.initialMaxStreamDataBidirectionalRemote = 4_194_304
            opts.initialMaxStreamsBidirectional = 16
            let sec = opts.securityProtocolOptions
            sec_protocol_options_set_min_tls_protocol_version(sec, .TLSv13)
            if let identity { sec_protocol_options_set_local_identity(sec, identity) }
            sec_protocol_options_set_verify_block(sec, { _, _, complete in complete(true) }, .global())
            let params = NWParameters(quic: opts)
            params.includePeerToPeer = true
            return params
        } else {
            let tls = NWProtocolTLS.Options()
            let sec = tls.securityProtocolOptions
            sec_protocol_options_set_min_tls_protocol_version(sec, .TLSv13)
            sec_protocol_options_add_tls_application_protocol(sec, XspConstants.alpn)
            if let identity { sec_protocol_options_set_local_identity(sec, identity) }
            sec_protocol_options_set_verify_block(sec, { _, _, complete in complete(true) }, .global())
            let params = NWParameters(tls: tls)
            params.includePeerToPeer = true
            return params
        }
    }

    nonisolated private func sendToSinglePeer(
        peer: DiscoveredPeer,
        transferId: Data,
        tidHex: String,
        manifest: [(URL, FileOfferEntry)],
        senderName: String,
        useQuic: Bool,
        tlsId: sec_identity_t?
    ) async {
        do {
            let activeBle = await MainActor.run { self.activeBleState }
            if let bleState = activeBle, bleState.peerIdHex.caseInsensitiveCompare(peer.deviceIdHex) == .orderedSame {
                await bleState.gate.acquire()
                do {
                    try await sendOverLink(
                        .ble(bleState.channel, peer.blePeripheralId ?? ""),
                        peer: peer, transferId: transferId, tidHex: tidHex,
                        manifest: manifest, senderName: senderName, chunkCap: 65536
                    )
                } catch {
                    await bleState.gate.release()
                    throw error
                }
                await bleState.gate.release()
                return
            }

            let link = try await connectLink(peer: peer, preferQuic: useQuic, tlsId: tlsId)
            defer { Self.closeLink(link) }

            let x25519 = Curve25519.KeyAgreement.PrivateKey()
            let nonce = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
            let sig = try identity.signHelloTranscript(
                minVersion: XspConstants.version1_0,
                maxVersion: XspConstants.version1_0,
                nonce32: nonce,
                x25519Pub32: x25519.publicKey.rawRepresentation
            )
            let hello = HelloPayload(
                minVersion: XspConstants.version1_0,
                maxVersion: XspConstants.version1_0,
                selectedVersion: 0,
                transportMask: XspConstants.transportQuicLan | XspConstants.transportTcpTls | XspConstants.transportBle,
                maxParallelStreams: 8,
                preferredChunkSize: XspConstants.defaultChunkSize,
                nonce32: nonce,
                x25519Ephemeral32: x25519.publicKey.rawRepresentation,
                ed25519Pubkey32: identity.publicKey32,
                signature64: sig
            )
            try await Self.sendLinkFrame(link, frame: makeFrame(.hello, flags: XspConstants.flagAckRequested, receiverId: peer.deviceId, payload: XspCodec.encodeHello(hello)))
            let ackFrame = try await Self.readLinkFrame(link)
            guard ackFrame.header.msgType == .helloAck else { throw XspProtocolError.malformedFrame("Expected HelloAck") }
            try XspDeviceIdentity.verifyPeerHello(try XspCodec.decodeHello(ackFrame.payload), senderDeviceId: ackFrame.header.senderDeviceId)

            let cap: UInt32 = link.isBlePersistent ? 65536 : XspConstants.defaultChunkSize
            try await sendOverLink(link, peer: peer, transferId: transferId, tidHex: tidHex, manifest: manifest, senderName: senderName, chunkCap: cap)
        } catch {
            await recordOutcome(tidHex: tidHex, peerIdHex: peer.deviceIdHex, peerName: peer.deviceName, direction: "Sent", fileCount: manifest.count, totalBytes: 0, status: "Failed: \(error.localizedDescription)")
        }
    }

    nonisolated private func sendOverLink(
        _ link: XspTransportLink,
        peer: DiscoveredPeer,
        transferId: Data,
        tidHex: String,
        manifest: [(URL, FileOfferEntry)],
        senderName: String,
        chunkCap: UInt32
    ) async throws {
        let totalBytes = manifest.reduce(UInt64(0)) { $0 + $1.1.sizeBytes }
        let offer = TransferOfferPayload(
            transferId: transferId,
            expiresAtMs: Self.nowMs() + 120_000,
            totalFiles: UInt32(manifest.count),
            totalBytes: totalBytes,
            preferredChunkSize: min(XspConstants.defaultChunkSize, chunkCap),
            senderName: senderName,
            files: manifest.map(\.1)
        )
        try await Self.sendLinkFrame(link, frame: makeFrame(.transferOffer, flags: XspConstants.flagAckRequested, receiverId: peer.deviceId, payload: try XspCodec.encodeTransferOffer(offer)))

        let resp = try await Self.readLinkFrame(link)
        if resp.header.msgType == .transferReject {
            let rej = try XspCodec.decodeTransferReject(resp.payload)
            await recordOutcome(tidHex: tidHex, peerIdHex: peer.deviceIdHex, peerName: peer.deviceName, direction: "Sent", fileCount: manifest.count, totalBytes: totalBytes, status: "Rejected: \(rej.reason)")
            return
        }
        guard resp.header.msgType == .transferAccept else {
            throw XspProtocolError.malformedFrame("Expected TransferAccept")
        }
        let accept = try XspCodec.decodeTransferAccept(resp.payload)
        let chunkSz = max(65536, accept.negotiatedChunkSize)

        var sentTotal: UInt64 = 0
        let start = Date()
        for (url, meta) in manifest {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }

            let totalChunks = meta.sizeBytes == 0 ? 0 : (meta.sizeBytes + UInt64(chunkSz) - 1) / UInt64(chunkSz)
            let handle = try FileHandle(forReadingFrom: url)
            defer { try? handle.close() }

            for idx in 0..<totalChunks {
                while await isPaused(tidHex) {
                    if await isCancelled(tidHex) { throw CancellationError() }
                    try await Task.sleep(nanoseconds: 100_000_000)
                }
                if await isCancelled(tidHex) { throw CancellationError() }

                let offset = idx * UInt64(chunkSz)
                try handle.seek(toOffset: offset)
                let data = try handle.read(upToCount: Int(chunkSz)) ?? Data()
                let chunkSha = Data(SHA256.hash(data: data))
                let chunkPayload = XspCodec.encodeDataChunk(DataChunkPayload(
                    transferId: transferId, fileId: meta.fileId,
                    chunkIndex: idx, offset: offset,
                    chunkSha256: chunkSha, data: data
                ))
                try await Self.sendLinkFrame(link, frame: makeFrame(.dataChunk, flags: XspConstants.flagAckRequested, receiverId: peer.deviceId, payload: chunkPayload))
                let ack = try await Self.readLinkFrame(link)
                if ack.header.msgType == .chunkAck {
                    let parsed = try XspCodec.decodeChunkAck(ack.payload)
                    if parsed.status == .hashMismatchRetry {
                        try await Self.sendLinkFrame(link, frame: makeFrame(.dataChunk, flags: XspConstants.flagAckRequested, receiverId: peer.deviceId, payload: chunkPayload))
                        _ = try await Self.readLinkFrame(link)
                    }
                }

                sentTotal += UInt64(data.count)
                let sentSnapshot = sentTotal
                let elapsed = max(0.001, Date().timeIntervalSince(start))
                let speed = Double(sentSnapshot) / elapsed
                let eta = speed > 1 ? Double(totalBytes &- sentSnapshot) / speed : nil
                await MainActor.run {
                    self.upsertProgressItem(TransferProgressItem(
                        id: "\(tidHex):\(peer.deviceIdHex)",
                        transferIdHex: tidHex,
                        peerName: peer.deviceName,
                        fileName: meta.relativePath,
                        bytesTransferred: sentSnapshot,
                        totalBytes: totalBytes,
                        speedBytesPerSec: speed,
                        etaSeconds: eta,
                        state: "Sending"
                    ))
                }
            }

            let fc = XspCodec.encodeFileComplete(FileCompletePayload(transferId: transferId, fileId: meta.fileId, expectedSha256: meta.sha256))
            try await Self.sendLinkFrame(link, frame: makeFrame(.fileComplete, flags: XspConstants.flagAckRequested, receiverId: peer.deviceId, payload: fc))
            let verFrame = try await Self.readLinkFrame(link)
            let ver = try XspCodec.decodeFileVerified(verFrame.payload)
            if ver.status != 0 {
                throw XspProtocolError.malformedFrame("Receiver SHA-256 verification failed")
            }
        }

        var donePayload = transferId.prefix(16).padded(to: 16)
        donePayload.append(0)
        try await Self.sendLinkFrame(link, frame: makeFrame(.transferComplete, receiverId: peer.deviceId, payload: donePayload))
        await recordOutcome(tidHex: tidHex, peerIdHex: peer.deviceIdHex, peerName: peer.deviceName, direction: "Sent", fileCount: manifest.count, totalBytes: totalBytes, status: "Verified (SHA-256)")
    }

    nonisolated private func handleIncomingLink(_ link: XspTransportLink) async {
        defer { Self.closeLink(link) }
        if case let .nw(conn, _, _) = link {
            conn.start(queue: .global(qos: .userInitiated))
            do { try await Self.waitReady(conn) } catch { return }
        }

        let replay = XspReplayGuard()
        do {
            let helloFrame = try await Self.readLinkFrame(link)
            guard helloFrame.header.msgType == .hello else { return }
            try await replay.validateAndRecord(messageId: helloFrame.header.messageId, timestampMs: helloFrame.header.timestampMs, nowMs: Self.nowMs())
            let peerHello = try XspCodec.decodeHello(helloFrame.payload)
            try XspDeviceIdentity.verifyPeerHello(peerHello, senderDeviceId: helloFrame.header.senderDeviceId)

            let peerId = helloFrame.header.senderDeviceId
            let peerIdHex = peerId.hexString

            let x25519 = Curve25519.KeyAgreement.PrivateKey()
            let nonce = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
            let sig = try identity.signHelloTranscript(
                minVersion: XspConstants.version1_0, maxVersion: XspConstants.version1_0,
                nonce32: nonce, x25519Pub32: x25519.publicKey.rawRepresentation
            )
            let ackHello = HelloPayload(
                minVersion: XspConstants.version1_0, maxVersion: XspConstants.version1_0,
                selectedVersion: XspConstants.version1_0,
                transportMask: XspConstants.transportQuicLan | XspConstants.transportTcpTls | XspConstants.transportBle,
                maxParallelStreams: 4, preferredChunkSize: XspConstants.defaultChunkSize,
                nonce32: nonce, x25519Ephemeral32: x25519.publicKey.rawRepresentation,
                ed25519Pubkey32: identity.publicKey32, signature64: sig
            )
            let shared = try x25519.sharedSecretFromKeyAgreement(with: Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerHello.x25519Ephemeral32))
            let sharedData = shared.withUnsafeBytes { Data($0) }
            let sasCode = XspSasPairing.deriveSasCode(
                sharedSecret: sharedData,
                initiatorNonce: peerHello.nonce32,
                responderNonce: nonce,
                initiatorId: peerId,
                responderId: identity.deviceId
            )
            try await Self.sendLinkFrame(link, frame: makeFrame(.helloAck, receiverId: peerId, payload: XspCodec.encodeHello(ackHello)))

            var pinVerified = isPinVerified(peerIdHex)
            var wasPingSession = false

            outerSessionLoop: while true {
            var offerOpt: TransferOfferPayload?
            while true {
                let nextFrame: XspFrame
                do {
                    nextFrame = try await Self.readLinkFrame(link)
                } catch {
                    if wasPingSession {
                        await MainActor.run {
                            if self.connectedPeer?.peer.deviceIdHex == peerIdHex {
                                self.connectedPeer = nil
                                self.statusBanner = "Peer disconnected"
                            }
                        }
                        return
                    }
                    throw error
                }
                try await replay.validateAndRecord(messageId: nextFrame.header.messageId, timestampMs: nextFrame.header.timestampMs, nowMs: Self.nowMs())

                if nextFrame.header.msgType == .pairRequest {
                    let req = try XspCodec.decodePairRequest(nextFrame.payload)
                    let validSig = XspPinPairing.verifyPairRequestSignature(peerEdPubkey: peerHello.ed25519Pubkey32, req: req)
                    let expected = XspPinPairing.computePinCommitment(
                        sharedSecret: sharedData,
                        clientNonce: peerHello.nonce32,
                        serverNonce: nonce,
                        pin4Digit: getCurrentPin()
                    )
                    let matched = validSig && XspPinPairing.constantTimeEquals(expected, req.sasCommitmentSha256)
                    let pcPayload = XspCodec.encodePairComplete(PairCompletePayload(
                        pairingId: req.pairingId,
                        status: matched ? 0 : 1,
                        trusted: matched
                    ))
                    try await Self.sendLinkFrame(link, frame: makeFrame(.pairComplete, receiverId: peerId, payload: pcPayload))
                    if !matched {
                        try? await Task.sleep(nanoseconds: 60_000_000)
                        return
                    }
                    pinVerified = true
                    markPinVerified(peerIdHex)
                    continue
                }

                if nextFrame.header.msgType == .ping {
                    guard pinVerified else {
                        let err = try XspCodec.encodeError(ErrorPayload(errorCode: 1007, fatal: true, message: "4-digit PIN required"))
                        try? await Self.sendLinkFrame(link, frame: makeFrame(.error, receiverId: peerId, payload: err))
                        return
                    }
                    try await Self.sendLinkFrame(link, frame: makeFrame(.pong, receiverId: peerId, payload: nextFrame.payload))
                    if !wasPingSession && peerId != identity.deviceId {
                        wasPingSession = true
                        let fallbackHost = link.remoteHost
                        let tLabel = link.transportLabel
                        let bleId = link.bleId
                        let maxStreams = peerHello.maxParallelStreams
                        let maxChunk = peerHello.preferredChunkSize
                        let nowTime = Self.nowMs()
                        await MainActor.run {
                            self.trustedDeviceIdsHex.insert(peerIdHex)
                            let existing = self.wireless.peers.first(where: { $0.deviceIdHex == peerIdHex })
                            let promoted = existing ?? DiscoveredPeer(
                                deviceId: peerId, deviceIdHex: peerIdHex,
                                deviceName: bleId != nil ? "BLE Peer (\(bleId!.prefix(6)))" : "Peer (\(fallbackHost))",
                                deviceModel: "XShare",
                                osType: .unknown, host: fallbackHost,
                                quicPort: XspConstants.quicPort, tcpPort: XspConstants.tcpPort,
                                maxStreams: maxStreams, maxChunkSize: maxChunk,
                                trusted: true, signalQuality: 95, transportLabel: tLabel,
                                lastSeenMs: nowTime, isVerified: true, blePeripheralId: bleId
                            )
                            self.wireless.promoteVerifiedPeer(promoted)
                            if self.connectedPeer == nil {
                                self.connectedPeer = ConnectedPeerSession(peer: promoted, sasCode: sasCode, transportLabel: tLabel)
                                self.statusBanner = "Connected to \(promoted.deviceName) • Code \(sasCode)"
                            }
                        }
                    }
                    continue
                }
                if nextFrame.header.msgType == .transferOffer {
                    let parsedOffer = try XspCodec.decodeTransferOffer(nextFrame.payload)
                    guard pinVerified else {
                        let rej = try XspCodec.encodeTransferReject(TransferRejectPayload(transferId: parsedOffer.transferId, reasonCode: 1007, reason: "4-digit PIN pairing required"))
                        try? await Self.sendLinkFrame(link, frame: makeFrame(.transferReject, receiverId: peerId, payload: rej))
                        return
                    }
                    offerOpt = parsedOffer
                    break
                }
                return
            }
            guard let offer = offerOpt else { return }

            var destMap: [UInt32: (FileOfferEntry, URL)] = [:]
            for f in offer.files {
                let dest = try XspPathGuard.resolveSafeDestination(downloadRoot: downloadDirectory, relativePath: f.relativePath)
                destMap[f.fileId] = (f, dest)
            }

            let tidHex = offer.transferId.hexString
            let accepted = await requestUserApproval(IncomingOfferPrompt(
                transferIdHex: tidHex,
                senderDeviceIdHex: peerIdHex,
                senderName: offer.senderName,
                totalFiles: offer.totalFiles,
                totalBytes: offer.totalBytes,
                files: offer.files,
                trustedPeer: await MainActor.run { trustedDeviceIdsHex.contains(peerIdHex) }
            ))

            if !accepted {
                let rej = try XspCodec.encodeTransferReject(TransferRejectPayload(transferId: offer.transferId, reasonCode: 1009, reason: "Rejected by user"))
                try await Self.sendLinkFrame(link, frame: makeFrame(.transferReject, receiverId: peerId, payload: rej))
                if link.isBlePersistent { continue outerSessionLoop }
                return
            }

            let chunkSz = max(65536, min(4 * 1024 * 1024, offer.preferredChunkSize))
            var bitmaps: [UInt32: (ChunkBitmap, URL, URL)] = [:]
            var resumeEntries: [ResumeFileEntry] = []
            for (fid, (meta, dest)) in destMap {
                let part = dest.appendingPathExtension("xsharepart")
                let state = dest.appendingPathExtension("xsharestate")
                let tc = meta.sizeBytes == 0 ? 0 : (meta.sizeBytes + UInt64(chunkSz) - 1) / UInt64(chunkSz)
                var bm = ChunkBitmap(totalChunks: tc)
                if let rawState = try? Data(contentsOf: state),
                   let journal = try? JSONDecoder().decode(ResumeJournal.self, from: rawState),
                   journal.expectedSha256Hex == meta.sha256.hexString,
                   FileManager.default.fileExists(atPath: part.path) {
                    bm = journal.bitmap
                    resumeEntries.append(ResumeFileEntry(
                        fileId: fid,
                        confirmedBytes: min(meta.sizeBytes, bm.completedCount * UInt64(chunkSz)),
                        bitmap: Data(bm.bytes)
                    ))
                }
                bitmaps[fid] = (bm, part, state)
            }

            let acc = XspCodec.encodeTransferAccept(TransferAcceptPayload(
                transferId: offer.transferId, negotiatedChunkSize: chunkSz,
                maxParallelStreams: 1, resumeEntries: resumeEntries
            ))
            try await Self.sendLinkFrame(link, frame: makeFrame(.transferAccept, receiverId: peerId, payload: acc))

            var receivedBytes: UInt64 = 0
            let started = Date()
            while true {
                let frame = try await Self.readLinkFrame(link)
                try await replay.validateAndRecord(messageId: frame.header.messageId, timestampMs: frame.header.timestampMs, nowMs: Self.nowMs())

                switch frame.header.msgType {
                case .dataChunk:
                    let chunk = try XspCodec.decodeDataChunk(frame.payload)
                    guard var entry = bitmaps[chunk.fileId] else { continue }
                    let ackStatus: XspChunkAckStatus
                    if entry.0.isSet(chunk.chunkIndex) {
                        ackStatus = .duplicateIgnored
                    } else if Data(SHA256.hash(data: chunk.data)) != chunk.chunkSha256 {
                        ackStatus = .hashMismatchRetry
                    } else {
                        try FileManager.default.createDirectory(at: entry.1.deletingLastPathComponent(), withIntermediateDirectories: true)
                        if !FileManager.default.fileExists(atPath: entry.1.path) {
                            FileManager.default.createFile(atPath: entry.1.path, contents: nil)
                        }
                        let fh = try FileHandle(forUpdating: entry.1)
                        try fh.seek(toOffset: chunk.offset)
                        try fh.write(contentsOf: chunk.data)
                        try fh.close()

                        entry.0.mark(chunk.chunkIndex)
                        bitmaps[chunk.fileId] = entry
                        if let meta = destMap[chunk.fileId]?.0 {
                            let j = ResumeJournal(
                                transferIdHex: tidHex, fileId: chunk.fileId,
                                expectedSha256Hex: meta.sha256.hexString,
                                sizeBytes: meta.sizeBytes, chunkSize: chunkSz, bitmap: entry.0
                            )
                            if let encoded = try? JSONEncoder().encode(j) {
                                try? encoded.write(to: entry.2, options: .atomic)
                            }
                        }
                        receivedBytes += UInt64(chunk.data.count)
                        let receivedSnapshot = receivedBytes
                        let elapsed = max(0.001, Date().timeIntervalSince(started))
                        let speed = Double(receivedSnapshot) / elapsed
                        let eta = speed > 1 ? Double(offer.totalBytes &- receivedSnapshot) / speed : nil
                        let fname = destMap[chunk.fileId]?.0.relativePath ?? "file"
                        await MainActor.run {
                            self.upsertProgressItem(TransferProgressItem(
                                id: "\(tidHex):\(peerIdHex)", transferIdHex: tidHex,
                                peerName: offer.senderName, fileName: fname,
                                bytesTransferred: receivedSnapshot, totalBytes: offer.totalBytes,
                                speedBytesPerSec: speed, etaSeconds: eta, state: "Receiving"
                            ))
                        }
                        ackStatus = .accepted
                    }
                    let ack = XspCodec.encodeChunkAck(ChunkAckPayload(
                        transferId: chunk.transferId, fileId: chunk.fileId,
                        chunkIndex: chunk.chunkIndex, status: ackStatus, windowCredits: 16
                    ))
                    try await Self.sendLinkFrame(link, frame: makeFrame(.chunkAck, receiverId: peerId, payload: ack))

                case .fileComplete:
                    let fc = try XspCodec.decodeFileComplete(frame.payload)
                    guard let (_, part, state) = bitmaps[fc.fileId],
                          let (_, dest) = destMap[fc.fileId] else { continue }
                    if !FileManager.default.fileExists(atPath: part.path) {
                        try FileManager.default.createDirectory(at: part.deletingLastPathComponent(), withIntermediateDirectories: true)
                        FileManager.default.createFile(atPath: part.path, contents: Data())
                    }
                    let actualSha = try Self.sha256Streaming(part)
                    let ok = actualSha == fc.expectedSha256
                    if ok {
                        try FileManager.default.createDirectory(at: dest.deletingLastPathComponent(), withIntermediateDirectories: true)
                        if FileManager.default.fileExists(atPath: dest.path) {
                            try FileManager.default.removeItem(at: dest)
                        }
                        try FileManager.default.moveItem(at: part, to: dest)
                        try? FileManager.default.removeItem(at: state)
                    }
                    let ver = XspCodec.encodeFileVerified(FileVerifiedPayload(
                        transferId: fc.transferId, fileId: fc.fileId,
                        status: ok ? 0 : 1, actualSha256: actualSha
                    ))
                    try await Self.sendLinkFrame(link, frame: makeFrame(.fileVerified, receiverId: peerId, payload: ver))

                case .transferComplete:
                    await recordOutcome(tidHex: tidHex, peerIdHex: peerIdHex, peerName: offer.senderName, direction: "Received", fileCount: Int(offer.totalFiles), totalBytes: offer.totalBytes, status: "Verified (SHA-256)")
                    if link.isBlePersistent { continue outerSessionLoop }
                    return

                case .transferCancel:
                    if link.isBlePersistent { continue outerSessionLoop }
                    return

                default:
                    break
                }
            }
            }
        } catch {
            await MainActor.run { self.statusBanner = "Session ended: \(error.localizedDescription)" }
        }
    }

    private func requestUserApproval(_ prompt: IncomingOfferPrompt) async -> Bool {
        let shouldAuto = await MainActor.run {
            autoAcceptTrusted && prompt.trustedPeer
        }
        if shouldAuto { return true }

        return await withCheckedContinuation { continuation in
            Task { @MainActor in
                if self.pendingContinuation != nil {
                    continuation.resume(returning: false)
                    return
                }
                self.pendingContinuation = continuation
                self.pendingOffer = prompt
                if UIApplication.shared.applicationState != .active {
                    self.beginBackgroundAssertion()
                    self.postBackgroundNotification(
                        title: "Incoming XShare Transfer",
                        body: "\(prompt.senderName) wants to send \(prompt.totalFiles) file(s)"
                    )
                }
            }
        }
    }

    private func isPaused(_ tid: String) async -> Bool {
        await MainActor.run { pausedTransfers.contains(tid) }
    }

    private func isCancelled(_ tid: String) async -> Bool {
        await MainActor.run { cancelledTransfers.contains(tid) }
    }

    private func upsertProgressItem(_ item: TransferProgressItem) {
        if !activeTransfers.isEmpty &&
            activeTransfers[item.id] == nil &&
            activeTransfers.values.allSatisfy({ $0.state == "Completed" || $0.state.hasPrefix("Failed") || $0.state.hasPrefix("Rejected") }) {
            activeTransfers.removeAll()
        }
        activeTransfers[item.id] = item
        if backgroundRunningEnabled {
            beginBackgroundAssertion()
            UIApplication.shared.isIdleTimerDisabled = true
        }
    }

    private func recordOutcome(tidHex: String, peerIdHex: String, peerName: String, direction: String, fileCount: Int, totalBytes: UInt64, status: String) async {
        await MainActor.run {
            let key = "\(tidHex):\(peerIdHex)"
            if let existing = self.activeTransfers[key] {
                let doneState = status.contains("Verified") ? "Completed" : status
                self.activeTransfers[key] = TransferProgressItem(
                    id: existing.id,
                    transferIdHex: existing.transferIdHex,
                    peerName: existing.peerName,
                    fileName: existing.fileName,
                    bytesTransferred: doneState == "Completed" ? existing.totalBytes : existing.bytesTransferred,
                    totalBytes: existing.totalBytes,
                    speedBytesPerSec: 0,
                    etaSeconds: 0,
                    state: doneState
                )
            }
            self.statusBanner = "\(direction) \(fileCount) file(s) • \(status)"
            self.history.insert(TransferHistoryRecord(
                id: UUID().uuidString,
                direction: direction,
                peerName: peerName,
                fileSummary: "\(fileCount) item(s)",
                totalBytes: totalBytes,
                timestampMs: Self.nowMs(),
                status: status
            ), at: 0)
            self.refreshRecentFiles()
            if self.activeTransfers.values.allSatisfy({ $0.state == "Completed" || $0.state.hasPrefix("Failed") || $0.state.hasPrefix("Rejected") }) {
                UIApplication.shared.isIdleTimerDisabled = false
                if UIApplication.shared.applicationState != .active {
                    self.postBackgroundNotification(title: "XShare Transfer Finished", body: "\(direction) \(fileCount) file(s) (\(peerName))")
                }
                self.endBackgroundAssertionIfNeeded()
            }
        }
    }

    nonisolated private func makeFrame(_ type: XspMessageType, flags: UInt16 = 0, receiverId: Data, payload: Data) -> XspFrame {
        let msgId = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
        return XspFrame(
            header: XspHeader(
                msgType: type, flags: flags, messageId: msgId,
                senderDeviceId: identity.deviceId, receiverDeviceId: receiverId,
                timestampMs: Self.nowMs(), payloadLen: UInt32(payload.count)
            ),
            payload: payload
        )
    }

    nonisolated private static func nowMs() -> UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }

    nonisolated private static func buildManifest(from urls: [URL]) throws -> [(URL, FileOfferEntry)] {
        var result: [(URL, FileOfferEntry)] = []
        var nextId: UInt32 = 0
        for root in urls {
            let scoped = root.startAccessingSecurityScopedResource()
            defer { if scoped { root.stopAccessingSecurityScopedResource() } }

            var isDir: ObjCBool = false
            FileManager.default.fileExists(atPath: root.path, isDirectory: &isDir)
            if isDir.boolValue {
                let rootName = root.lastPathComponent
                if let enumerator = FileManager.default.enumerator(at: root, includingPropertiesForKeys: [.isRegularFileKey, .fileSizeKey]) {
                    for case let fileURL as URL in enumerator {
                        let vals = try fileURL.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
                        guard vals.isRegularFile == true else { continue }
                        let relSub = fileURL.path.replacingOccurrences(of: root.path + "/", with: "")
                        let sha = try sha256Streaming(fileURL)
                        result.append((fileURL, FileOfferEntry(
                            fileId: nextId, sizeBytes: UInt64(vals.fileSize ?? 0),
                            mtimeMs: nowMs(), isDir: false, sha256: sha,
                            relativePath: "\(rootName)/\(relSub)", mimeType: "application/octet-stream"
                        )))
                        nextId += 1
                    }
                }
            } else {
                let attrs = try FileManager.default.attributesOfItem(atPath: root.path)
                let size = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
                let sha = try sha256Streaming(root)
                result.append((root, FileOfferEntry(
                    fileId: nextId, sizeBytes: size, mtimeMs: nowMs(),
                    isDir: false, sha256: sha, relativePath: root.lastPathComponent,
                    mimeType: "application/octet-stream"
                )))
                nextId += 1
            }
        }
        return result
    }

    nonisolated private static func sha256Streaming(_ url: URL) throws -> Data {
        let fh = try FileHandle(forReadingFrom: url)
        defer { try? fh.close() }
        var hasher = SHA256()
        while let chunk = try fh.read(upToCount: 256 * 1024), !chunk.isEmpty {
            hasher.update(data: chunk)
        }
        return Data(hasher.finalize())
    }

    private final class OnceFlag: @unchecked Sendable {
        private let lock = NSLock()
        private var fired = false
        func claim() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            if fired { return false }
            fired = true
            return true
        }
    }

    nonisolated private func connectLink(
        peer: DiscoveredPeer,
        preferQuic: Bool,
        tlsId: sec_identity_t?
    ) async throws -> XspTransportLink {
        let hasIp = !peer.host.isEmpty && !peer.host.hasPrefix("ble://")
        if hasIp {
            do {
                let (conn, label) = try await Self.connectBest(
                    host: peer.host,
                    quicPort: peer.quicPort,
                    tcpPort: peer.tcpPort,
                    preferQuic: preferQuic,
                    tlsId: tlsId
                )
                return .nw(conn, peer.host, label)
            } catch {
                if let bleId = peer.blePeripheralId {
                    let ch = try await wireless.openBleClientChannel(peripheralUUID: bleId)
                    return .ble(ch, bleId)
                }
                throw error
            }
        }
        guard let bleId = peer.blePeripheralId ?? (peer.host.hasPrefix("ble://") ? String(peer.host.dropFirst(6)) : nil) else {
            throw XspProtocolError.malformedFrame("No reachable Wi-Fi IP or BLE peer identifier")
        }
        let ch = try await wireless.openBleClientChannel(peripheralUUID: bleId)
        return .ble(ch, bleId)
    }

    nonisolated private static func extractHost(_ conn: NWConnection) -> String {
        if let rep = conn.currentPath?.remoteEndpoint, case let .hostPort(h, _) = rep {
            return "\(h)".components(separatedBy: "%").first ?? "\(h)"
        }
        return "LAN"
    }

    nonisolated private static func closeLink(_ link: XspTransportLink) {
        switch link {
        case let .nw(conn, _, _): conn.cancel()
        case let .ble(ch, _): ch.close()
        }
    }

    nonisolated private static func sendLinkFrame(_ link: XspTransportLink, frame: XspFrame) async throws {
        switch link {
        case let .nw(conn, _, _):
            try await sendFrame(conn, frame: frame)
        case let .ble(ch, _):
            try ch.send(try frame.encode())
        }
    }

    nonisolated private static func readLinkFrame(_ link: XspTransportLink) async throws -> XspFrame {
        switch link {
        case let .nw(conn, _, _):
            return try await readFrame(conn)
        case let .ble(ch, _):
            let hdrData = try await ch.readExact(XspConstants.headerSize)
            let hdr = try XspHeader.decode(hdrData)
            let body = hdr.payloadLen == 0 ? Data() : try await ch.readExact(Int(hdr.payloadLen))
            return XspFrame(header: hdr, payload: body)
        }
    }

    nonisolated private static func connectBest(
        host: String,
        quicPort: UInt16,
        tcpPort: UInt16,
        preferQuic: Bool,
        tlsId: sec_identity_t?
    ) async throws -> (NWConnection, String) {
        if preferQuic && quicPort > 0, let port = NWEndpoint.Port(rawValue: quicPort) {
            let params = makeTlsParameters(identity: tlsId, useQuic: true)
            let conn = NWConnection(host: NWEndpoint.Host(host), port: port, using: params)
            conn.start(queue: .global(qos: .userInitiated))
            do {
                try await waitReady(conn)
                return (conn, "QUIC TLS 1.3")
            } catch {
                conn.cancel()
            }
        }
        guard tcpPort > 0, let tPort = NWEndpoint.Port(rawValue: tcpPort) else {
            throw XspProtocolError.malformedFrame("No reachable peer port")
        }
        let params = makeTlsParameters(identity: tlsId, useQuic: false)
        let conn = NWConnection(host: NWEndpoint.Host(host), port: tPort, using: params)
        conn.start(queue: .global(qos: .userInitiated))
        try await waitReady(conn)
        return (conn, "TCP TLS 1.3")
    }

    nonisolated private static func waitReady(_ conn: NWConnection) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            let once = OnceFlag()
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if once.claim() { cont.resume() }
                case .failed(let err):
                    if once.claim() { cont.resume(throwing: err) }
                case .cancelled:
                    if once.claim() { cont.resume(throwing: CancellationError()) }
                default:
                    break
                }
            }
        }
    }

    nonisolated private static func sendFrame(_ conn: NWConnection, frame: XspFrame) async throws {
        let data = try frame.encode()
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            let once = OnceFlag()
            conn.send(content: data, completion: .contentProcessed { err in
                guard once.claim() else { return }
                if let err { cont.resume(throwing: err) }
                else { cont.resume() }
            })
        }
    }

    nonisolated private static func readFrame(_ conn: NWConnection) async throws -> XspFrame {
        let hdrData = try await readExact(conn, count: XspConstants.headerSize)
        let hdr = try XspHeader.decode(hdrData)
        let body = hdr.payloadLen == 0 ? Data() : try await readExact(conn, count: Int(hdr.payloadLen))
        return XspFrame(header: hdr, payload: body)
    }

    nonisolated private static func readExact(_ conn: NWConnection, count: Int) async throws -> Data {
        var acc = Data(capacity: count)
        while acc.count < count {
            let need = count - acc.count
            let chunk: Data = try await withCheckedThrowingContinuation { cont in
                let once = OnceFlag()
                conn.receive(minimumIncompleteLength: 1, maximumLength: need) { data, _, isComplete, error in
                    guard once.claim() else { return }
                    if let error {
                        cont.resume(throwing: error)
                    } else if let data, !data.isEmpty {
                        cont.resume(returning: data)
                    } else if isComplete {
                        cont.resume(throwing: XspProtocolError.malformedFrame("Unexpected EOF"))
                    } else {
                        cont.resume(throwing: XspProtocolError.malformedFrame("Empty socket read"))
                    }
                }
            }
            acc.append(chunk)
        }
        return acc
    }
}
