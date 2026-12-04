import CryptoKit
import Foundation
import Security

public enum XspSecurityError: Error, LocalizedError {
    case cryptoVerificationFailed
    case replayDetected
    case clockSkewExceeded
    case unsafeRelativePath(String)

    public var errorDescription: String? {
        switch self {
        case .cryptoVerificationFailed: return "Cryptographic signature or identity mismatch."
        case .replayDetected: return "Replay attack detected (duplicate message ID)."
        case .clockSkewExceeded: return "Message timestamp exceeds 300s skew window."
        case .unsafeRelativePath(let msg): return "Unsafe relative path rejected: \(msg)"
        }
    }
}

/// Manages the persistent Ed25519 identity key (stored in iOS Keychain) and TLS 1.3 SecIdentity.
public final class XspDeviceIdentity: @unchecked Sendable {
    public let signingKey: Curve25519.Signing.PrivateKey
    public let publicKey32: Data
    public let deviceId: Data // First 16 bytes of SHA-256(publicKey32)

    public var deviceIdHex: String { deviceId.hexString }

    private init(signingKey: Curve25519.Signing.PrivateKey) {
        self.signingKey = signingKey
        self.publicKey32 = signingKey.publicKey.rawRepresentation
        let digest = SHA256.hash(data: self.publicKey32)
        self.deviceId = Data(digest.prefix(16))
    }

    public static func loadOrCreate() -> XspDeviceIdentity {
        let service = "com.xshare.ios.identity"
        let account = "ed25519-seed"
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
        ]
        var result: AnyObject?
        if SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
           let raw = result as? Data,
           let key = try? Curve25519.Signing.PrivateKey(rawRepresentation: raw) {
            return XspDeviceIdentity(signingKey: key)
        }

        let created = Curve25519.Signing.PrivateKey()
        let save: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: created.rawRepresentation,
        ]
        SecItemDelete(query as CFDictionary)
        SecItemAdd(save as CFDictionary, nil)
        return XspDeviceIdentity(signingKey: created)
    }

    public func signHelloTranscript(minVersion: UInt16, maxVersion: UInt16, nonce32: Data, x25519Pub32: Data) throws -> Data {
        let msg = Self.helloTranscript(minVersion: minVersion, maxVersion: maxVersion, nonce32: nonce32, x25519Pub32: x25519Pub32)
        return try signingKey.signature(for: msg)
    }

    public static func verifyPeerHello(_ hello: HelloPayload, senderDeviceId: Data) throws {
        let derived = Data(SHA256.hash(data: hello.ed25519Pubkey32).prefix(16))
        guard derived == senderDeviceId else {
            throw XspSecurityError.cryptoVerificationFailed
        }
        let pub = try Curve25519.Signing.PublicKey(rawRepresentation: hello.ed25519Pubkey32)
        let transcript = helloTranscript(
            minVersion: hello.minVersion,
            maxVersion: hello.maxVersion,
            nonce32: hello.nonce32,
            x25519Pub32: hello.x25519Ephemeral32
        )
        guard pub.isValidSignature(hello.signature64, for: transcript) else {
            throw XspSecurityError.cryptoVerificationFailed
        }
    }

    private static func helloTranscript(minVersion: UInt16, maxVersion: UInt16, nonce32: Data, x25519Pub32: Data) -> Data {
        var buf = Data("XSP1-HELLO".utf8)
        buf.appendBE(minVersion)
        buf.appendBE(maxVersion)
        buf.append(nonce32.prefix(32).padded(to: 32))
        buf.append(x25519Pub32.prefix(32).padded(to: 32))
        return buf
    }
}

public enum XspSasPairing {
    /// Derives the canonical 6-digit SAS verification code matching Rust, Windows, and Python vectors.
    public static func deriveSasCode(
        sharedSecret: Data,
        initiatorNonce: Data,
        responderNonce: Data,
        initiatorId: Data,
        responderId: Data
    ) -> String {
        var salt = Data()
        salt.append(initiatorNonce)
        salt.append(responderNonce)

        var info = Data("XSP1-SAS".utf8)
        info.append(initiatorId)
        info.append(responderId)

        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: sharedSecret),
            salt: salt,
            info: info,
            outputByteCount: 4
        )
        let bytes = derived.withUnsafeBytes { Data($0) }
        let raw = bytes.readUInt32BE(at: 0) % 1_000_000
        return String(format: "%06u", raw)
    }
}

public enum XspPinPairing {
    public static func generatePin4Digit() -> String {
        String(format: "%04u", UInt32.random(in: 0..<10_000))
    }

    public static func isValidPin4Digit(_ pin: String) -> Bool {
        pin.count == 4 && pin.allSatisfy { $0.isASCII && $0.isNumber }
    }

    public static func computePinCommitment(
        sharedSecret: Data,
        clientNonce: Data,
        serverNonce: Data,
        pin4Digit: String
    ) -> Data {
        var buf = Data("XSP1-PIN".utf8)
        buf.append(sharedSecret.prefix(32).padded(to: 32))
        buf.append(clientNonce.prefix(32).padded(to: 32))
        buf.append(serverNonce.prefix(32).padded(to: 32))
        buf.append(Data(pin4Digit.utf8))
        return Data(SHA256.hash(data: buf))
    }

    public static func pairRequestTranscript(
        pairingId: Data,
        commitment: Data,
        initiatorNonce: Data
    ) -> Data {
        var buf = Data("XSP1-PAIRREQ".utf8)
        buf.append(pairingId.prefix(16).padded(to: 16))
        buf.append(commitment.prefix(32).padded(to: 32))
        buf.append(initiatorNonce.prefix(32).padded(to: 32))
        return buf
    }

    public static func signPairRequest(
        identity: XspDeviceIdentity,
        pairingId: Data,
        commitment: Data,
        initiatorNonce: Data
    ) throws -> Data {
        let msg = pairRequestTranscript(
            pairingId: pairingId,
            commitment: commitment,
            initiatorNonce: initiatorNonce
        )
        return try identity.signingKey.signature(for: msg)
    }

    public static func verifyPairRequestSignature(
        peerEdPubkey: Data,
        req: PairRequestPayload
    ) -> Bool {
        guard let pub = try? Curve25519.Signing.PublicKey(rawRepresentation: peerEdPubkey) else {
            return false
        }
        let msg = pairRequestTranscript(
            pairingId: req.pairingId,
            commitment: req.sasCommitmentSha256,
            initiatorNonce: req.initiatorNonce
        )
        return pub.isValidSignature(req.signature64, for: msg)
    }

    public static func constantTimeEquals(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count {
            diff |= a[a.startIndex + i] ^ b[b.startIndex + i]
        }
        return diff == 0
    }
}

public enum XspPathGuard {
    private static let windowsReserved: Set<String> = [
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    ]

    public static func resolveSafeDestination(downloadRoot: URL, relativePath: String) throws -> URL {
        guard !relativePath.isEmpty, relativePath.utf8.count <= 1024 else {
            throw XspSecurityError.unsafeRelativePath("Invalid length")
        }
        guard !relativePath.unicodeScalars.contains(where: { $0.value < 0x20 }) else {
            throw XspSecurityError.unsafeRelativePath("Control character rejected")
        }
        guard !relativePath.hasPrefix("/"),
              !relativePath.hasPrefix("\\"),
              !relativePath.contains(":"),
              !relativePath.contains("\\") else {
            throw XspSecurityError.unsafeRelativePath("Absolute, drive prefix, backslash, or ADS rejected")
        }

        let segments = relativePath.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        for seg in segments {
            if seg.isEmpty || seg == "." || seg == ".." {
                throw XspSecurityError.unsafeRelativePath("Unsafe segment '\(seg)'")
            }
            if seg.hasSuffix(" ") || seg.hasSuffix(".") {
                throw XspSecurityError.unsafeRelativePath("Trailing whitespace or dot in '\(seg)'")
            }
            let stem = seg.split(separator: ".", maxSplits: 1).first.map { String($0).uppercased() } ?? ""
            if windowsReserved.contains(stem) {
                throw XspSecurityError.unsafeRelativePath("Reserved filename '\(seg)'")
            }
        }

        var url = downloadRoot.standardizedFileURL
        for seg in segments {
            url.appendPathComponent(seg, isDirectory: false)
        }
        let rootPath = downloadRoot.standardizedFileURL.path
        guard url.standardizedFileURL.path.hasPrefix(rootPath.hasSuffix("/") ? rootPath : rootPath + "/") else {
            throw XspSecurityError.unsafeRelativePath("Resolved path escapes download directory")
        }
        return url
    }
}

public actor XspReplayGuard {
    private let maxClockSkewMs: UInt64 = 300_000
    private let maxTracked = 65_536
    private var seen: Set<Data> = []
    private var order: [Data] = []

    public init() {}

    public func validateAndRecord(messageId: Data, timestampMs: UInt64, nowMs: UInt64) throws {
        let diff = timestampMs >= nowMs ? (timestampMs - nowMs) : (nowMs - timestampMs)
        guard diff <= maxClockSkewMs else {
            throw XspSecurityError.clockSkewExceeded
        }
        guard !seen.contains(messageId) else {
            throw XspSecurityError.replayDetected
        }
        if order.count >= maxTracked {
            let oldest = order.removeFirst()
            seen.remove(oldest)
        }
        seen.insert(messageId)
        order.append(messageId)
    }
}
