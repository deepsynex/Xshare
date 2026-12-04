import Foundation

public enum XspConstants {
    public static let magic = Data([0x58, 0x53, 0x50, 0x31]) // "XSP1"
    public static let version1_0: UInt16 = 0x0100
    public static let headerSize = 72
    public static let maxPayloadSize = 16 * 1024 * 1024
    public static let defaultChunkSize: UInt32 = 512 * 1024
    public static let discoveryPort: UInt16 = 48554
    public static let quicPort: UInt16 = 48555
    public static let tcpPort: UInt16 = 48556
    public static let multicastGroupV4 = "239.255.78.83"
    public static let bleServiceUUID = "78535031-5853-4841-5245-303030303031"
    public static let bleRxCharUUID = "78535031-5853-4841-5245-303030303032"
    public static let bleTxCharUUID = "78535031-5853-4841-5245-303030303033"
    public static let bleInfoCharUUID = "78535031-5853-4841-5245-303030303034"
    public static let alpn = "xsp/1"

    public static let flagAckRequested: UInt16 = 0x0001
    public static let flagFinalItem: UInt16 = 0x0008

    public static let transportQuicLan: UInt32 = 1 << 0
    public static let transportTcpTls: UInt32 = 1 << 1
    public static let transportBle: UInt32 = 1 << 2
}

public enum XspOsType: UInt8, Codable, Sendable {
    case unknown = 0
    case android = 1
    case windows = 2
    case macOS = 3
    case iOS = 4
    case linux = 5

    public var displayName: String {
        switch self {
        case .android: return "Android"
        case .windows: return "Windows"
        case .macOS: return "macOS"
        case .iOS: return "iOS"
        case .linux: return "Linux"
        case .unknown: return "Device"
        }
    }
}

public enum XspMessageType: UInt16, Sendable {
    case discoveryAnnounce = 0x0001
    case discoveryQuery = 0x0002
    case hello = 0x0003
    case helloAck = 0x0004
    case pairRequest = 0x0005
    case pairVerify = 0x0006
    case pairComplete = 0x0007
    case transferOffer = 0x0010
    case transferAccept = 0x0011
    case transferReject = 0x0012
    case fileMetadata = 0x0013
    case dataChunk = 0x0020
    case chunkAck = 0x0021
    case fileComplete = 0x0022
    case fileVerified = 0x0023
    case transferPause = 0x0030
    case transferResume = 0x0031
    case transferCancel = 0x0032
    case transferComplete = 0x0033
    case ping = 0x0040
    case pong = 0x0041
    case error = 0x00FF
}

public enum XspChunkAckStatus: UInt8, Sendable {
    case accepted = 0
    case duplicateIgnored = 1
    case hashMismatchRetry = 2
    case writeError = 3
}

public enum XspProtocolError: Error, LocalizedError {
    case invalidMagicOrVersion
    case payloadTooLarge(Int)
    case malformedFrame(String)
    case unknownMessageType(UInt16)

    public var errorDescription: String? {
        switch self {
        case .invalidMagicOrVersion: return "Invalid XSP magic bytes or unsupported version."
        case .payloadTooLarge(let n): return "Payload too large (\(n) bytes)."
        case .malformedFrame(let msg): return "Malformed XSP frame: \(msg)"
        case .unknownMessageType(let op): return "Unknown XSP opcode: 0x\(String(op, radix: 16))"
        }
    }
}

public struct XspHeader: Equatable, Sendable {
    public let version: UInt16
    public let msgType: XspMessageType
    public let flags: UInt16
    public let reserved: UInt16
    public let messageId: Data       // 16 bytes
    public let senderDeviceId: Data  // 16 bytes
    public let receiverDeviceId: Data // 16 bytes
    public let timestampMs: UInt64
    public let payloadLen: UInt32

    public init(
        version: UInt16 = XspConstants.version1_0,
        msgType: XspMessageType,
        flags: UInt16 = 0,
        reserved: UInt16 = 0,
        messageId: Data,
        senderDeviceId: Data,
        receiverDeviceId: Data,
        timestampMs: UInt64,
        payloadLen: UInt32 = 0
    ) {
        self.version = version
        self.msgType = msgType
        self.flags = flags
        self.reserved = reserved
        self.messageId = messageId
        self.senderDeviceId = senderDeviceId
        self.receiverDeviceId = receiverDeviceId
        self.timestampMs = timestampMs
        self.payloadLen = payloadLen
    }

    public func encode(payloadLen overrideLen: UInt32) -> Data {
        var out = Data(capacity: XspConstants.headerSize)
        out.append(XspConstants.magic)
        out.appendBE(version)
        out.appendBE(msgType.rawValue)
        out.appendBE(flags)
        out.appendBE(reserved)
        out.append(messageId.prefix(16).padded(to: 16))
        out.append(senderDeviceId.prefix(16).padded(to: 16))
        out.append(receiverDeviceId.prefix(16).padded(to: 16))
        out.appendBE(timestampMs)
        out.appendBE(overrideLen)
        return out
    }

    public static func decode(_ data: Data) throws -> XspHeader {
        guard data.count >= XspConstants.headerSize else {
            throw XspProtocolError.malformedFrame("Header shorter than 72 bytes")
        }
        guard data.prefix(4) == XspConstants.magic else {
            throw XspProtocolError.invalidMagicOrVersion
        }
        let version = data.readUInt16BE(at: 4)
        guard (version >> 8) == 1 else {
            throw XspProtocolError.invalidMagicOrVersion
        }
        let rawType = data.readUInt16BE(at: 6)
        guard let msgType = XspMessageType(rawValue: rawType) else {
            throw XspProtocolError.unknownMessageType(rawType)
        }
        let flags = data.readUInt16BE(at: 8)
        let reserved = data.readUInt16BE(at: 10)
        let msgId = Data(data[12..<28])
        let senderId = Data(data[28..<44])
        let receiverId = Data(data[44..<60])
        let tsMs = data.readUInt64BE(at: 60)
        let payloadLen = data.readUInt32BE(at: 68)
        guard Int(payloadLen) <= XspConstants.maxPayloadSize else {
            throw XspProtocolError.payloadTooLarge(Int(payloadLen))
        }
        return XspHeader(
            version: version,
            msgType: msgType,
            flags: flags,
            reserved: reserved,
            messageId: msgId,
            senderDeviceId: senderId,
            receiverDeviceId: receiverId,
            timestampMs: tsMs,
            payloadLen: payloadLen
        )
    }
}

public struct XspFrame: Equatable, Sendable {
    public let header: XspHeader
    public let payload: Data

    public init(header: XspHeader, payload: Data) {
        self.header = header
        self.payload = payload
    }

    public func encode() throws -> Data {
        guard payload.count <= XspConstants.maxPayloadSize else {
            throw XspProtocolError.payloadTooLarge(payload.count)
        }
        var out = header.encode(payloadLen: UInt32(payload.count))
        out.append(payload)
        return out
    }

    public static func decode(_ raw: Data) throws -> XspFrame {
        let header = try XspHeader.decode(raw)
        let expected = XspConstants.headerSize + Int(header.payloadLen)
        guard raw.count == expected else {
            throw XspProtocolError.malformedFrame("Expected \(expected) bytes, got \(raw.count)")
        }
        return XspFrame(header: header, payload: Data(raw[XspConstants.headerSize..<expected]))
    }
}

public struct DiscoveryAnnouncePayload: Equatable, Sendable {
    public let osType: XspOsType
    public let transportMask: UInt32
    public let quicPort: UInt16
    public let tcpPort: UInt16
    public let maxStreams: UInt16
    public let maxChunkSize: UInt32
    public let ed25519Pubkey: Data // 32 bytes
    public let deviceName: String
    public let deviceModel: String
}

public struct HelloPayload: Equatable, Sendable {
    public let minVersion: UInt16
    public let maxVersion: UInt16
    public let selectedVersion: UInt16
    public let transportMask: UInt32
    public let maxParallelStreams: UInt16
    public let preferredChunkSize: UInt32
    public let nonce32: Data
    public let x25519Ephemeral32: Data
    public let ed25519Pubkey32: Data
    public let signature64: Data
}

public struct PairRequestPayload: Equatable, Sendable {
    public let pairingId: Data
    public let sasCommitmentSha256: Data
    public let initiatorNonce: Data
    public let signature64: Data

    public init(pairingId: Data, sasCommitmentSha256: Data, initiatorNonce: Data, signature64: Data) {
        self.pairingId = pairingId
        self.sasCommitmentSha256 = sasCommitmentSha256
        self.initiatorNonce = initiatorNonce
        self.signature64 = signature64
    }
}

public struct PairVerifyPayload: Equatable, Sendable {
    public let pairingId: Data
    public let responderNonce: Data
    public let userConfirmed: Bool
    public let signature64: Data

    public init(pairingId: Data, responderNonce: Data, userConfirmed: Bool, signature64: Data) {
        self.pairingId = pairingId
        self.responderNonce = responderNonce
        self.userConfirmed = userConfirmed
        self.signature64 = signature64
    }
}

public struct PairCompletePayload: Equatable, Sendable {
    public let pairingId: Data
    public let status: UInt8
    public let trusted: Bool

    public init(pairingId: Data, status: UInt8, trusted: Bool) {
        self.pairingId = pairingId
        self.status = status
        self.trusted = trusted
    }
}

public struct FileOfferEntry: Identifiable, Equatable, Sendable {
    public var id: UInt32 { fileId }
    public let fileId: UInt32
    public let sizeBytes: UInt64
    public let mtimeMs: UInt64
    public let isDir: Bool
    public let sha256: Data
    public let relativePath: String
    public let mimeType: String
}

public struct TransferOfferPayload: Equatable, Sendable {
    public let transferId: Data
    public let expiresAtMs: UInt64
    public let totalFiles: UInt32
    public let totalBytes: UInt64
    public let preferredChunkSize: UInt32
    public let senderName: String
    public let files: [FileOfferEntry]
}

public struct ResumeFileEntry: Equatable, Sendable {
    public let fileId: UInt32
    public let confirmedBytes: UInt64
    public let bitmap: Data
}

public struct TransferAcceptPayload: Equatable, Sendable {
    public let transferId: Data
    public let negotiatedChunkSize: UInt32
    public let maxParallelStreams: UInt16
    public let resumeEntries: [ResumeFileEntry]
}

public struct TransferRejectPayload: Equatable, Sendable {
    public let transferId: Data
    public let reasonCode: UInt16
    public let reason: String
}

public struct DataChunkPayload: Equatable, Sendable {
    public let transferId: Data
    public let fileId: UInt32
    public let chunkIndex: UInt64
    public let offset: UInt64
    public let chunkSha256: Data
    public let data: Data
}

public struct ChunkAckPayload: Equatable, Sendable {
    public let transferId: Data
    public let fileId: UInt32
    public let chunkIndex: UInt64
    public let status: XspChunkAckStatus
    public let windowCredits: UInt32
}

public struct FileCompletePayload: Equatable, Sendable {
    public let transferId: Data
    public let fileId: UInt32
    public let expectedSha256: Data
}

public struct FileVerifiedPayload: Equatable, Sendable {
    public let transferId: Data
    public let fileId: UInt32
    public let status: UInt8
    public let actualSha256: Data
}

public struct ErrorPayload: Equatable, Sendable {
    public let errorCode: UInt16
    public let fatal: Bool
    public let message: String
}

public enum XspCodec {
    public static func encodeDiscoveryAnnounce(_ p: DiscoveryAnnouncePayload) throws -> Data {
        var out = Data()
        out.append(p.osType.rawValue)
        out.appendBE(p.transportMask)
        out.appendBE(p.quicPort)
        out.appendBE(p.tcpPort)
        out.appendBE(p.maxStreams)
        out.appendBE(p.maxChunkSize)
        out.append(p.ed25519Pubkey.prefix(32).padded(to: 32))
        try out.appendStr16(p.deviceName)
        try out.appendStr16(p.deviceModel)
        return out
    }

    public static func decodeDiscoveryAnnounce(_ buf: Data) throws -> DiscoveryAnnouncePayload {
        var r = ByteReader(buf)
        let os = XspOsType(rawValue: try r.readU8()) ?? .unknown
        let mask = try r.readU32()
        let qp = try r.readU16()
        let tp = try r.readU16()
        let streams = try r.readU16()
        let maxChunk = try r.readU32()
        let pk = try r.readBytes(32)
        let name = try r.readStr16()
        let model = try r.readStr16()
        return DiscoveryAnnouncePayload(
            osType: os, transportMask: mask, quicPort: qp, tcpPort: tp,
            maxStreams: streams, maxChunkSize: maxChunk, ed25519Pubkey: pk,
            deviceName: name, deviceModel: model
        )
    }

    public static func encodeHello(_ p: HelloPayload) -> Data {
        var out = Data(capacity: 176)
        out.appendBE(p.minVersion)
        out.appendBE(p.maxVersion)
        out.appendBE(p.selectedVersion)
        out.appendBE(p.transportMask)
        out.appendBE(p.maxParallelStreams)
        out.appendBE(p.preferredChunkSize)
        out.append(p.nonce32.prefix(32).padded(to: 32))
        out.append(p.x25519Ephemeral32.prefix(32).padded(to: 32))
        out.append(p.ed25519Pubkey32.prefix(32).padded(to: 32))
        out.append(p.signature64.prefix(64).padded(to: 64))
        return out
    }

    public static func decodeHello(_ buf: Data) throws -> HelloPayload {
        var r = ByteReader(buf)
        return HelloPayload(
            minVersion: try r.readU16(),
            maxVersion: try r.readU16(),
            selectedVersion: try r.readU16(),
            transportMask: try r.readU32(),
            maxParallelStreams: try r.readU16(),
            preferredChunkSize: try r.readU32(),
            nonce32: try r.readBytes(32),
            x25519Ephemeral32: try r.readBytes(32),
            ed25519Pubkey32: try r.readBytes(32),
            signature64: try r.readBytes(64)
        )
    }

    public static func encodeTransferOffer(_ o: TransferOfferPayload) throws -> Data {
        var out = Data()
        out.append(o.transferId.prefix(16).padded(to: 16))
        out.appendBE(o.expiresAtMs)
        out.appendBE(o.totalFiles)
        out.appendBE(o.totalBytes)
        out.appendBE(o.preferredChunkSize)
        try out.appendStr16(o.senderName)
        for f in o.files {
            out.appendBE(f.fileId)
            out.appendBE(f.sizeBytes)
            out.appendBE(f.mtimeMs)
            out.append(f.isDir ? 1 : 0)
            out.append(f.sha256.prefix(32).padded(to: 32))
            try out.appendStr16(f.relativePath)
            try out.appendStr16(f.mimeType)
        }
        return out
    }

    public static func decodeTransferOffer(_ buf: Data) throws -> TransferOfferPayload {
        var r = ByteReader(buf)
        let tid = try r.readBytes(16)
        let exp = try r.readU64()
        let count = try r.readU32()
        guard count <= 100_000 else { throw XspProtocolError.payloadTooLarge(Int(count)) }
        let total = try r.readU64()
        let chunk = try r.readU32()
        let sender = try r.readStr16()
        var files: [FileOfferEntry] = []
        files.reserveCapacity(Int(count))
        for _ in 0..<count {
            let fid = try r.readU32()
            let sz = try r.readU64()
            let mtime = try r.readU64()
            let isDir = try r.readU8() != 0
            let sha = try r.readBytes(32)
            let rel = try r.readStr16()
            let mime = try r.readStr16()
            files.append(FileOfferEntry(
                fileId: fid, sizeBytes: sz, mtimeMs: mtime,
                isDir: isDir, sha256: sha, relativePath: rel, mimeType: mime
            ))
        }
        return TransferOfferPayload(
            transferId: tid, expiresAtMs: exp, totalFiles: count,
            totalBytes: total, preferredChunkSize: chunk, senderName: sender, files: files
        )
    }

    public static func encodeTransferAccept(_ a: TransferAcceptPayload) -> Data {
        var out = Data()
        out.append(a.transferId.prefix(16).padded(to: 16))
        out.appendBE(a.negotiatedChunkSize)
        out.appendBE(a.maxParallelStreams)
        out.appendBE(UInt32(a.resumeEntries.count))
        for r in a.resumeEntries {
            out.appendBE(r.fileId)
            out.appendBE(r.confirmedBytes)
            out.appendBE(UInt32(r.bitmap.count))
            out.append(r.bitmap)
        }
        return out
    }

    public static func decodeTransferAccept(_ buf: Data) throws -> TransferAcceptPayload {
        var r = ByteReader(buf)
        let tid = try r.readBytes(16)
        let chunk = try r.readU32()
        let streams = try r.readU16()
        let count = try r.readU32()
        guard count <= 100_000 else { throw XspProtocolError.payloadTooLarge(Int(count)) }
        var entries: [ResumeFileEntry] = []
        for _ in 0..<count {
            let fid = try r.readU32()
            let conf = try r.readU64()
            let bLen = try r.readU32()
            let bm = try r.readBytes(Int(bLen))
            entries.append(ResumeFileEntry(fileId: fid, confirmedBytes: conf, bitmap: bm))
        }
        return TransferAcceptPayload(
            transferId: tid, negotiatedChunkSize: chunk,
            maxParallelStreams: streams, resumeEntries: entries
        )
    }

    public static func encodeTransferReject(_ rej: TransferRejectPayload) throws -> Data {
        var out = Data()
        out.append(rej.transferId.prefix(16).padded(to: 16))
        out.appendBE(rej.reasonCode)
        try out.appendStr16(rej.reason)
        return out
    }

    public static func decodeTransferReject(_ buf: Data) throws -> TransferRejectPayload {
        var r = ByteReader(buf)
        return TransferRejectPayload(
            transferId: try r.readBytes(16),
            reasonCode: try r.readU16(),
            reason: try r.readStr16()
        )
    }

    public static func encodeDataChunk(_ c: DataChunkPayload) -> Data {
        var out = Data(capacity: 72 + c.data.count)
        out.append(c.transferId.prefix(16).padded(to: 16))
        out.appendBE(c.fileId)
        out.appendBE(c.chunkIndex)
        out.appendBE(c.offset)
        out.appendBE(UInt32(c.data.count))
        out.append(c.chunkSha256.prefix(32).padded(to: 32))
        out.append(c.data)
        return out
    }

    public static func decodeDataChunk(_ buf: Data) throws -> DataChunkPayload {
        var r = ByteReader(buf)
        let tid = try r.readBytes(16)
        let fid = try r.readU32()
        let idx = try r.readU64()
        let off = try r.readU64()
        let len = try r.readU32()
        let sha = try r.readBytes(32)
        let data = try r.readBytes(Int(len))
        return DataChunkPayload(
            transferId: tid, fileId: fid, chunkIndex: idx,
            offset: off, chunkSha256: sha, data: data
        )
    }

    public static func encodeChunkAck(_ a: ChunkAckPayload) -> Data {
        var out = Data(capacity: 33)
        out.append(a.transferId.prefix(16).padded(to: 16))
        out.appendBE(a.fileId)
        out.appendBE(a.chunkIndex)
        out.append(a.status.rawValue)
        out.appendBE(a.windowCredits)
        return out
    }

    public static func decodeChunkAck(_ buf: Data) throws -> ChunkAckPayload {
        var r = ByteReader(buf)
        return ChunkAckPayload(
            transferId: try r.readBytes(16),
            fileId: try r.readU32(),
            chunkIndex: try r.readU64(),
            status: XspChunkAckStatus(rawValue: try r.readU8()) ?? .writeError,
            windowCredits: try r.readU32()
        )
    }

    public static func encodeFileComplete(_ c: FileCompletePayload) -> Data {
        var out = Data(capacity: 52)
        out.append(c.transferId.prefix(16).padded(to: 16))
        out.appendBE(c.fileId)
        out.append(c.expectedSha256.prefix(32).padded(to: 32))
        return out
    }

    public static func decodeFileComplete(_ buf: Data) throws -> FileCompletePayload {
        var r = ByteReader(buf)
        return FileCompletePayload(
            transferId: try r.readBytes(16),
            fileId: try r.readU32(),
            expectedSha256: try r.readBytes(32)
        )
    }

    public static func encodeFileVerified(_ v: FileVerifiedPayload) -> Data {
        var out = Data(capacity: 53)
        out.append(v.transferId.prefix(16).padded(to: 16))
        out.appendBE(v.fileId)
        out.append(v.status)
        out.append(v.actualSha256.prefix(32).padded(to: 32))
        return out
    }

    public static func decodeFileVerified(_ buf: Data) throws -> FileVerifiedPayload {
        var r = ByteReader(buf)
        return FileVerifiedPayload(
            transferId: try r.readBytes(16),
            fileId: try r.readU32(),
            status: try r.readU8(),
            actualSha256: try r.readBytes(32)
        )
    }

    public static func encodeError(_ e: ErrorPayload) throws -> Data {
        var out = Data()
        out.appendBE(e.errorCode)
        out.append(e.fatal ? 1 : 0)
        try out.appendStr16(e.message)
        return out
    }

    public static func decodeError(_ buf: Data) throws -> ErrorPayload {
        var r = ByteReader(buf)
        return ErrorPayload(
            errorCode: try r.readU16(),
            fatal: try r.readU8() != 0,
            message: try r.readStr16()
        )
    }

    public static func encodePairRequest(_ p: PairRequestPayload) -> Data {
        var out = Data(capacity: 144)
        out.append(p.pairingId.prefix(16).padded(to: 16))
        out.append(p.sasCommitmentSha256.prefix(32).padded(to: 32))
        out.append(p.initiatorNonce.prefix(32).padded(to: 32))
        out.append(p.signature64.prefix(64).padded(to: 64))
        return out
    }

    public static func decodePairRequest(_ buf: Data) throws -> PairRequestPayload {
        var r = ByteReader(buf)
        return PairRequestPayload(
            pairingId: try r.readBytes(16),
            sasCommitmentSha256: try r.readBytes(32),
            initiatorNonce: try r.readBytes(32),
            signature64: try r.readBytes(64)
        )
    }

    public static func encodePairVerify(_ p: PairVerifyPayload) -> Data {
        var out = Data(capacity: 113)
        out.append(p.pairingId.prefix(16).padded(to: 16))
        out.append(p.responderNonce.prefix(32).padded(to: 32))
        out.append(p.userConfirmed ? 1 : 0)
        out.append(p.signature64.prefix(64).padded(to: 64))
        return out
    }

    public static func decodePairVerify(_ buf: Data) throws -> PairVerifyPayload {
        var r = ByteReader(buf)
        return PairVerifyPayload(
            pairingId: try r.readBytes(16),
            responderNonce: try r.readBytes(32),
            userConfirmed: try r.readU8() != 0,
            signature64: try r.readBytes(64)
        )
    }

    public static func encodePairComplete(_ p: PairCompletePayload) -> Data {
        var out = Data(capacity: 18)
        out.append(p.pairingId.prefix(16).padded(to: 16))
        out.append(p.status)
        out.append(p.trusted ? 1 : 0)
        return out
    }

    public static func decodePairComplete(_ buf: Data) throws -> PairCompletePayload {
        var r = ByteReader(buf)
        return PairCompletePayload(
            pairingId: try r.readBytes(16),
            status: try r.readU8(),
            trusted: try r.readU8() != 0
        )
    }
}

private struct ByteReader {
    private let data: Data
    private var pos: Int = 0

    init(_ data: Data) { self.data = data }

    mutating func readU8() throws -> UInt8 {
        guard pos < data.count else { throw XspProtocolError.malformedFrame("Unexpected EOF (u8)") }
        let v = data[data.startIndex + pos]
        pos += 1
        return v
    }

    mutating func readU16() throws -> UInt16 {
        guard pos + 2 <= data.count else { throw XspProtocolError.malformedFrame("Unexpected EOF (u16)") }
        let v = data.readUInt16BE(at: pos)
        pos += 2
        return v
    }

    mutating func readU32() throws -> UInt32 {
        guard pos + 4 <= data.count else { throw XspProtocolError.malformedFrame("Unexpected EOF (u32)") }
        let v = data.readUInt32BE(at: pos)
        pos += 4
        return v
    }

    mutating func readU64() throws -> UInt64 {
        guard pos + 8 <= data.count else { throw XspProtocolError.malformedFrame("Unexpected EOF (u64)") }
        let v = data.readUInt64BE(at: pos)
        pos += 8
        return v
    }

    mutating func readBytes(_ count: Int) throws -> Data {
        guard count >= 0, pos + count <= data.count else {
            throw XspProtocolError.malformedFrame("Truncated \(count) bytes")
        }
        let s = data.startIndex + pos
        let slice = Data(data[s..<(s + count)])
        pos += count
        return slice
    }

    mutating func readStr16() throws -> String {
        let len = Int(try readU16())
        let bytes = try readBytes(len)
        guard let str = String(data: bytes, encoding: .utf8) else {
            throw XspProtocolError.malformedFrame("Invalid UTF-8 string")
        }
        return str
    }
}

extension Data {
    mutating func appendBE<T: FixedWidthInteger>(_ value: T) {
        var be = value.bigEndian
        Swift.withUnsafeBytes(of: &be) { append(contentsOf: $0) }
    }

    mutating func appendStr16(_ value: String) throws {
        let raw = Data(value.utf8)
        guard raw.count <= Int(UInt16.max) else {
            throw XspProtocolError.payloadTooLarge(raw.count)
        }
        appendBE(UInt16(raw.count))
        append(raw)
    }

    func padded(to length: Int) -> Data {
        if count >= length { return Data(prefix(length)) }
        var copy = self
        copy.append(Data(repeating: 0, count: length - count))
        return copy
    }

    func readUInt16BE(at offset: Int) -> UInt16 {
        let s = startIndex + offset
        return (UInt16(self[s]) << 8) | UInt16(self[s + 1])
    }

    func readUInt32BE(at offset: Int) -> UInt32 {
        let s = startIndex + offset
        return (UInt32(self[s]) << 24)
            | (UInt32(self[s + 1]) << 16)
            | (UInt32(self[s + 2]) << 8)
            | UInt32(self[s + 3])
    }

    func readUInt64BE(at offset: Int) -> UInt64 {
        let hi = UInt64(readUInt32BE(at: offset))
        let lo = UInt64(readUInt32BE(at: offset + 4))
        return (hi << 32) | lo
    }

    public var hexString: String {
        map { String(format: "%02x", $0) }.joined()
    }

    public init?(hexString: String) {
        let chars = Array(hexString)
        guard chars.count % 2 == 0 else { return nil }
        var bytes = Data(capacity: chars.count / 2)
        for i in stride(from: 0, to: chars.count, by: 2) {
            guard let b = UInt8(String(chars[i...i + 1]), radix: 16) else { return nil }
            bytes.append(b)
        }
        self = bytes
    }
}
