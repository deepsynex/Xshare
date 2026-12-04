import CryptoKit
import Foundation
import Network
import UIKit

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
    @Published public var deviceName: String = UIDevice.current.name
    @Published public var discoverable: Bool = true
    @Published public var autoAcceptTrusted: Bool = false
    @Published public var preferQuic: Bool = true
    @Published public var trustedDeviceIdsHex: Set<String> = []
    @Published public var stagedFileURLs: [URL] = []
    @Published public var pendingOffer: IncomingOfferPrompt?
    @Published public var activeTransfers: [String: TransferProgressItem] = [:]
    @Published public var history: [TransferHistoryRecord] = []
    @Published public var statusBanner: String = "Starting XShare engine..."
    @Published public var listeningQuicPort: UInt16 = 0
    @Published public var listeningTcpPort: UInt16 = 0
    @Published public var connectedPeer: ConnectedPeerSession?
    @Published public var isConnecting: Bool = false

    public let identity: XspDeviceIdentity
    public let downloadDirectory: URL
    public private(set) var wireless: AppleWirelessCoordinator!

    private let tlsIdentity: sec_identity_t?
    private var quicListener: NWListener?
    private var tcpListener: NWListener?
    private var activeConnTask: Task<Void, Never>?
    private var activeConnection: NWConnection?
    private var pendingContinuation: CheckedContinuation<Bool, Never>?
    private var pausedTransfers: Set<String> = []
    private var cancelledTransfers: Set<String> = []

    public init() {
        self.identity = XspDeviceIdentity.loadOrCreate()
        self.tlsIdentity = TlsIdentityBuilder.loadOrCreateSecIdentity()

        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first!
        self.downloadDirectory = docs.appendingPathComponent("XShare", isDirectory: true)
        try? FileManager.default.createDirectory(at: downloadDirectory, withIntermediateDirectories: true)

        self.wireless = AppleWirelessCoordinator(
            identity: identity,
            deviceNameProvider: { [weak self] in self?.deviceName ?? "iPhone" },
            quicPortProvider: { [weak self] in self?.listeningQuicPort ?? XspConstants.quicPort },
            tcpPortProvider: { [weak self] in self?.listeningTcpPort ?? XspConstants.tcpPort },
            isDiscoverableProvider: { [weak self] in self?.discoverable ?? true }
        )
    }

    public func startServices() {
        startListeners()
        wireless.startDiscovery()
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

    public func connectToPeer(_ peer: DiscoveredPeer) {
        if wireless.isSelfPeer(deviceId: peer.deviceId, deviceIdHex: peer.deviceIdHex, host: peer.host, quicPort: peer.quicPort, tcpPort: peer.tcpPort) {
            statusBanner = "Cannot connect to your own device."
            return
        }
        disconnectPeer()

        let useQuic = preferQuic
        let secId = tlsIdentity
        isConnecting = true
        statusBanner = "Connecting to \(peer.deviceName)..."

        activeConnTask = Task.detached { [weak self] in
            guard let self else { return }
            do {
                let (conn, transportLabel) = try await Self.connectBest(
                    host: peer.host,
                    quicPort: peer.quicPort,
                    tcpPort: peer.tcpPort,
                    preferQuic: useQuic,
                    tlsId: secId
                )
                await MainActor.run { self.activeConnection = conn }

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
                    transportMask: XspConstants.transportQuicLan | XspConstants.transportTcpTls,
                    maxParallelStreams: 8,
                    preferredChunkSize: XspConstants.defaultChunkSize,
                    nonce32: clientNonce,
                    x25519Ephemeral32: x25519.publicKey.rawRepresentation,
                    ed25519Pubkey32: self.identity.publicKey32,
                    signature64: sig
                )
                try await Self.sendFrame(conn, frame: self.makeFrame(.hello, flags: XspConstants.flagAckRequested, receiverId: peer.deviceId, payload: XspCodec.encodeHello(hello)))
                let ackFrame = try await Self.readFrame(conn)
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
                let sasCode = shared.withUnsafeBytes { rawBuf in
                    XspSasPairing.deriveSasCode(
                        sharedSecret: Data(rawBuf),
                        initiatorNonce: clientNonce,
                        responderNonce: ackHello.nonce32,
                        initiatorId: self.identity.deviceId,
                        responderId: actualId
                    )
                }

                let pingNonce = Data((0..<8).map { _ in UInt8.random(in: 0...255) })
                try await Self.sendFrame(conn, frame: self.makeFrame(.ping, flags: XspConstants.flagAckRequested, receiverId: actualId, payload: pingNonce))
                let pong = try await Self.readFrame(conn)
                guard pong.header.msgType == .pong, pong.payload == pingNonce else {
                    throw XspProtocolError.malformedFrame("Expected matching Pong")
                }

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
                    trusted: await MainActor.run { self.trustedDeviceIdsHex.contains(actualId.hexString) },
                    signalQuality: 100,
                    transportLabel: transportLabel,
                    lastSeenMs: Self.nowMs(),
                    isVerified: true
                )

                await MainActor.run {
                    self.wireless.promoteVerifiedPeer(verifiedPeer, replacingSyntheticId: peer.id)
                    self.isConnecting = false
                    self.connectedPeer = ConnectedPeerSession(peer: verifiedPeer, sasCode: sasCode, transportLabel: transportLabel)
                    self.statusBanner = "Connected to \(verifiedPeer.deviceName) • Code \(sasCode)"
                }

                while !Task.isCancelled {
                    try await Task.sleep(nanoseconds: 12_000_000_000)
                    if Task.isCancelled { break }
                    let kaNonce = Data((0..<8).map { _ in UInt8.random(in: 0...255) })
                    try await Self.sendFrame(conn, frame: self.makeFrame(.ping, flags: XspConstants.flagAckRequested, receiverId: actualId, payload: kaNonce))
                    let kaPong = try await Self.readFrame(conn)
                    guard kaPong.header.msgType == .pong, kaPong.payload == kaNonce else { break }
                }
            } catch {
                await MainActor.run {
                    self.isConnecting = false
                    if !Task.isCancelled {
                        self.connectedPeer = nil
                        self.statusBanner = "Connection ended: \(error.localizedDescription)"
                    }
                }
            }
        }
    }

    public func disconnectPeer() {
        activeConnTask?.cancel()
        activeConnTask = nil
        activeConnection?.cancel()
        activeConnection = nil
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

        // TCP + TLS 1.3 Listener (48556)
        let tcpTlsParams = Self.makeTlsParameters(identity: secId, useQuic: false)
        if let port = NWEndpoint.Port(rawValue: XspConstants.tcpPort),
           let listener = try? NWListener(using: tcpTlsParams, on: port) {
            listener.service = NWListener.Service(name: deviceName, type: "_xshare._tcp")
            listener.stateUpdateHandler = { [weak self] state in
                if case .ready = state, let actual = listener.port?.rawValue {
                    Task { @MainActor in
                        self?.listeningTcpPort = actual
                        self?.statusBanner = "Listening (TCP+TLS :\(actual))"
                    }
                }
            }
            listener.newConnectionHandler = { [weak self] conn in
                Task.detached { await self?.handleIncomingConnection(conn) }
            }
            listener.start(queue: .global(qos: .userInitiated))
            tcpListener = listener
        }

        // QUIC + TLS 1.3 Listener (48555)
        let quicParams = Self.makeTlsParameters(identity: secId, useQuic: true)
        if let qPort = NWEndpoint.Port(rawValue: XspConstants.quicPort),
           let qListener = try? NWListener(using: quicParams, on: qPort) {
            qListener.stateUpdateHandler = { [weak self] state in
                if case .ready = state, let actual = qListener.port?.rawValue {
                    Task { @MainActor in
                        self?.listeningQuicPort = actual
                        self?.statusBanner = "Listening (QUIC :\(actual) • TLS :\(self?.listeningTcpPort ?? 0))"
                    }
                }
            }
            qListener.newConnectionHandler = { [weak self] conn in
                Task.detached { await self?.handleIncomingConnection(conn) }
            }
            qListener.start(queue: .global(qos: .userInitiated))
            quicListener = qListener
        }
    }

    nonisolated private static func makeTlsParameters(identity: sec_identity_t?, useQuic: Bool) -> NWParameters {
        if useQuic {
            let opts = NWProtocolQUIC.Options(alpn: [XspConstants.alpn])
            opts.direction = .bidirectional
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
        let portVal = (useQuic && peer.quicPort > 0) ? peer.quicPort : peer.tcpPort
        let actuallyQuic = useQuic && peer.quicPort > 0
        guard let port = NWEndpoint.Port(rawValue: portVal) else { return }

        let params = Self.makeTlsParameters(identity: tlsId, useQuic: actuallyQuic)
        let conn = NWConnection(host: NWEndpoint.Host(peer.host), port: port, using: params)
        conn.start(queue: .global(qos: .userInitiated))
        defer { conn.cancel() }

        do {
            try await Self.waitReady(conn)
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
                transportMask: XspConstants.transportQuicLan | XspConstants.transportTcpTls,
                maxParallelStreams: 8,
                preferredChunkSize: XspConstants.defaultChunkSize,
                nonce32: nonce,
                x25519Ephemeral32: x25519.publicKey.rawRepresentation,
                ed25519Pubkey32: identity.publicKey32,
                signature64: sig
            )
            try await Self.sendFrame(conn, frame: makeFrame(.hello, flags: XspConstants.flagAckRequested, receiverId: peer.deviceId, payload: XspCodec.encodeHello(hello)))
            let ackFrame = try await Self.readFrame(conn)
            guard ackFrame.header.msgType == .helloAck else { throw XspProtocolError.malformedFrame("Expected HelloAck") }
            try XspDeviceIdentity.verifyPeerHello(try XspCodec.decodeHello(ackFrame.payload), senderDeviceId: ackFrame.header.senderDeviceId)

            let totalBytes = manifest.reduce(UInt64(0)) { $0 + $1.1.sizeBytes }
            let offer = TransferOfferPayload(
                transferId: transferId,
                expiresAtMs: Self.nowMs() + 120_000,
                totalFiles: UInt32(manifest.count),
                totalBytes: totalBytes,
                preferredChunkSize: XspConstants.defaultChunkSize,
                senderName: senderName,
                files: manifest.map(\.1)
            )
            try await Self.sendFrame(conn, frame: makeFrame(.transferOffer, flags: XspConstants.flagAckRequested, receiverId: peer.deviceId, payload: try XspCodec.encodeTransferOffer(offer)))

            let resp = try await Self.readFrame(conn)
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
                    try await Self.sendFrame(conn, frame: makeFrame(.dataChunk, flags: XspConstants.flagAckRequested, receiverId: peer.deviceId, payload: chunkPayload))
                    let ack = try await Self.readFrame(conn)
                    if ack.header.msgType == .chunkAck {
                        let parsed = try XspCodec.decodeChunkAck(ack.payload)
                        if parsed.status == .hashMismatchRetry {
                            try await Self.sendFrame(conn, frame: makeFrame(.dataChunk, flags: XspConstants.flagAckRequested, receiverId: peer.deviceId, payload: chunkPayload))
                            _ = try await Self.readFrame(conn)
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
                try await Self.sendFrame(conn, frame: makeFrame(.fileComplete, flags: XspConstants.flagAckRequested, receiverId: peer.deviceId, payload: fc))
                let verFrame = try await Self.readFrame(conn)
                let ver = try XspCodec.decodeFileVerified(verFrame.payload)
                if ver.status != 0 {
                    throw XspProtocolError.malformedFrame("Receiver SHA-256 verification failed")
                }
            }

            var donePayload = transferId.prefix(16).padded(to: 16)
            donePayload.append(0)
            try await Self.sendFrame(conn, frame: makeFrame(.transferComplete, receiverId: peer.deviceId, payload: donePayload))
            await recordOutcome(tidHex: tidHex, peerIdHex: peer.deviceIdHex, peerName: peer.deviceName, direction: "Sent", fileCount: manifest.count, totalBytes: totalBytes, status: "Verified (SHA-256)")
        } catch {
            await recordOutcome(tidHex: tidHex, peerIdHex: peer.deviceIdHex, peerName: peer.deviceName, direction: "Sent", fileCount: manifest.count, totalBytes: 0, status: "Failed: \(error.localizedDescription)")
        }
    }

    nonisolated private func handleIncomingConnection(_ conn: NWConnection) async {
        conn.start(queue: .global(qos: .userInitiated))
        defer { conn.cancel() }

        let replay = XspReplayGuard()
        do {
            try await Self.waitReady(conn)
            let helloFrame = try await Self.readFrame(conn)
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
                transportMask: XspConstants.transportQuicLan | XspConstants.transportTcpTls,
                maxParallelStreams: 4, preferredChunkSize: XspConstants.defaultChunkSize,
                nonce32: nonce, x25519Ephemeral32: x25519.publicKey.rawRepresentation,
                ed25519Pubkey32: identity.publicKey32, signature64: sig
            )
            let shared = try x25519.sharedSecretFromKeyAgreement(with: Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerHello.x25519Ephemeral32))
            let sasCode = shared.withUnsafeBytes { rawBuf in
                XspSasPairing.deriveSasCode(
                    sharedSecret: Data(rawBuf),
                    initiatorNonce: peerHello.nonce32,
                    responderNonce: nonce,
                    initiatorId: peerId,
                    responderId: identity.deviceId
                )
            }
            try await Self.sendFrame(conn, frame: makeFrame(.helloAck, receiverId: peerId, payload: XspCodec.encodeHello(ackHello)))

            var offerOpt: TransferOfferPayload?
            var wasPingSession = false
            while true {
                let nextFrame: XspFrame
                do {
                    nextFrame = try await Self.readFrame(conn)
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
                if nextFrame.header.msgType == .ping {
                    try await Self.sendFrame(conn, frame: makeFrame(.pong, receiverId: peerId, payload: nextFrame.payload))
                    if !wasPingSession && peerId != identity.deviceId {
                        wasPingSession = true
                        var remoteHost = "LAN"
                        if let rep = conn.currentPath?.remoteEndpoint, case let .hostPort(h, _) = rep {
                            remoteHost = "\(h)".components(separatedBy: "%").first ?? "\(h)"
                        }
                        let maxStreams = peerHello.maxParallelStreams
                        let maxChunk = peerHello.preferredChunkSize
                        let fallbackHost = remoteHost
                        let nowTime = Self.nowMs()
                        await MainActor.run {
                            let trusted = self.trustedDeviceIdsHex.contains(peerIdHex)
                            let existing = self.wireless.peers.first(where: { $0.deviceIdHex == peerIdHex })
                            let promoted = existing ?? DiscoveredPeer(
                                deviceId: peerId, deviceIdHex: peerIdHex,
                                deviceName: "Peer (\(fallbackHost))", deviceModel: "XShare",
                                osType: .unknown, host: fallbackHost,
                                quicPort: XspConstants.quicPort, tcpPort: XspConstants.tcpPort,
                                maxStreams: maxStreams, maxChunkSize: maxChunk,
                                trusted: trusted, signalQuality: 95, transportLabel: "QUIC / TLS 1.3",
                                lastSeenMs: nowTime, isVerified: true
                            )
                            self.wireless.promoteVerifiedPeer(promoted)
                            if self.connectedPeer == nil {
                                self.connectedPeer = ConnectedPeerSession(peer: promoted, sasCode: sasCode, transportLabel: promoted.transportLabel)
                                self.statusBanner = "Connected to \(promoted.deviceName) • Code \(sasCode)"
                            }
                        }
                    }
                    continue
                }
                if nextFrame.header.msgType == .transferOffer {
                    offerOpt = try XspCodec.decodeTransferOffer(nextFrame.payload)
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
                try await Self.sendFrame(conn, frame: makeFrame(.transferReject, receiverId: peerId, payload: rej))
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
            try await Self.sendFrame(conn, frame: makeFrame(.transferAccept, receiverId: peerId, payload: acc))

            var receivedBytes: UInt64 = 0
            let started = Date()
            while true {
                let frame = try await Self.readFrame(conn)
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
                    try await Self.sendFrame(conn, frame: makeFrame(.chunkAck, receiverId: peerId, payload: ack))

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
                    try await Self.sendFrame(conn, frame: makeFrame(.fileVerified, receiverId: peerId, payload: ver))

                case .transferComplete:
                    await recordOutcome(tidHex: tidHex, peerIdHex: peerIdHex, peerName: offer.senderName, direction: "Received", fileCount: Int(offer.totalFiles), totalBytes: offer.totalBytes, status: "Verified (SHA-256)")
                    return

                case .transferCancel:
                    return

                default:
                    break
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
                self.pendingContinuation = continuation
                self.pendingOffer = prompt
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
            conn.send(content: data, completion: .contentProcessed { err in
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
                conn.receive(minimumIncompleteLength: 1, maximumLength: need) { data, _, isComplete, error in
                    if let error {
                        cont.resume(throwing: error)
                    } else if let data, !data.isEmpty {
                        cont.resume(returning: data)
                    } else if isComplete {
                        cont.resume(throwing: XspProtocolError.malformedFrame("Unexpected EOF"))
                    }
                }
            }
            acc.append(chunk)
        }
        return acc
    }
}
