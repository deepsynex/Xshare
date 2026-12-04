import CryptoKit
import Foundation
import Security

/// Generates a unique per-device ECDSA P-256 self-signed X.509 certificate and stores it with
/// its private key in the iOS Keychain so Network.framework TLS 1.3 / QUIC listeners obtain a valid `sec_identity_t`.
public enum TlsIdentityBuilder {
    private static let certLabel = "com.xshare.ios.tls.cert"
    private static let keyTag = Data("com.xshare.ios.tls.key".utf8)

    public static func loadOrCreateSecIdentity() -> sec_identity_t? {
        if let existing = fetchIdentityFromKeychain() {
            return sec_identity_create(existing)
        }
        guard createAndStoreIdentity(), let created = fetchIdentityFromKeychain() else {
            return nil
        }
        return sec_identity_create(created)
    }

    private static func fetchIdentityFromKeychain() -> SecIdentity? {
        let labeledQuery: [String: Any] = [
            kSecClass as String: kSecClassIdentity,
            kSecAttrLabel as String: certLabel,
            kSecReturnRef as String: true,
        ]
        var item: CFTypeRef?
        if SecItemCopyMatching(labeledQuery as CFDictionary, &item) == errSecSuccess,
           let raw = item,
           CFGetTypeID(raw) == SecIdentityGetTypeID() {
            return (raw as! SecIdentity)
        }

        // Fallback on real iOS hardware when Keychain stores identity without propagating kSecAttrLabel onto SecIdentity
        let allQuery: [String: Any] = [
            kSecClass as String: kSecClassIdentity,
            kSecReturnRef as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]
        var allItems: CFTypeRef?
        guard SecItemCopyMatching(allQuery as CFDictionary, &allItems) == errSecSuccess,
              let list = allItems as? [Any] else {
            return nil
        }
        for entry in list {
            let cf = entry as CFTypeRef
            guard CFGetTypeID(cf) == SecIdentityGetTypeID() else { continue }
            let identity = (cf as! SecIdentity)
            var cert: SecCertificate?
            if SecIdentityCopyCertificate(identity, &cert) == errSecSuccess, let cert {
                let summary = (SecCertificateCopySubjectSummary(cert) as String?) ?? ""
                if summary == "XShare" {
                    return identity
                }
            }
        }
        return nil
    }

    private static func createAndStoreIdentity() -> Bool {
        let p256 = P256.Signing.PrivateKey()
        let x963 = p256.x963Representation // 0x04 || X(32) || Y(32) || D(32)
        let privAttrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits as String: 256,
        ]
        var cfErr: Unmanaged<CFError>?
        guard let secKey = SecKeyCreateWithData(x963 as CFData, privAttrs as CFDictionary, &cfErr) else {
            return false
        }

        let spkiPub = Data(x963.prefix(65))
        let pubDigest = Data(Insecure.SHA1.hash(data: spkiPub))
        guard let certDer = try? buildSelfSignedCertDer(signingKey: p256, uncompressedPub65: spkiPub),
              let secCert = SecCertificateCreateWithData(nil, certDer as CFData) else {
            return false
        }

        let keyQuery: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: keyTag,
            kSecAttrApplicationLabel as String: pubDigest,
            kSecAttrLabel as String: certLabel,
            kSecValueRef as String: secKey,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        SecItemDelete([kSecClass as String: kSecClassKey, kSecAttrApplicationTag as String: keyTag] as CFDictionary)
        let keyStatus = SecItemAdd(keyQuery as CFDictionary, nil)
        guard keyStatus == errSecSuccess || keyStatus == errSecDuplicateItem else { return false }

        let certQuery: [String: Any] = [
            kSecClass as String: kSecClassCertificate,
            kSecAttrLabel as String: certLabel,
            kSecValueRef as String: secCert,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        SecItemDelete([kSecClass as String: kSecClassCertificate, kSecAttrLabel as String: certLabel] as CFDictionary)
        let certStatus = SecItemAdd(certQuery as CFDictionary, nil)
        return certStatus == errSecSuccess || certStatus == errSecDuplicateItem
    }

    private static func buildSelfSignedCertDer(signingKey: P256.Signing.PrivateKey, uncompressedPub65: Data) throws -> Data {
        // Minimal RFC 5280 TBSCertificate with ECDSA-with-SHA256 (1.2.840.10045.4.3.2)
        let serial = derInteger(Data([0x01, UInt8.random(in: 1...250), UInt8.random(in: 1...250)]))
        let sigAlg = derSequence(derOid([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]))
        let cnSet = derSet(derSequence(derOid([0x55, 0x04, 0x03]) + derUtf8String("XShare")))
        let name = derSequence(cnSet)
        let validity = derSequence(derUtcTime("250101000000Z") + derUtcTime("350101000000Z"))
        let ecPubAlg = derSequence(
            derOid([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]) + // id-ecPublicKey
            derOid([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]) // prime256v1
        )
        let spki = derSequence(ecPubAlg + derBitString(uncompressedPub65))

        var tbsInner = Data()
        tbsInner.append(derExplicitTag(0, derInteger(Data([0x02])))) // v3
        tbsInner.append(serial)
        tbsInner.append(sigAlg)
        tbsInner.append(name)
        tbsInner.append(validity)
        tbsInner.append(name)
        tbsInner.append(spki)
        let tbs = derSequence(tbsInner)

        let sig = try signingKey.signature(for: tbs).derRepresentation
        return derSequence(tbs + sigAlg + derBitString(sig))
    }

    private static func derLength(_ len: Int) -> Data {
        if len < 0x80 { return Data([UInt8(len)]) }
        var bytes: [UInt8] = []
        var v = len
        while v > 0 { bytes.insert(UInt8(v & 0xFF), at: 0); v >>= 8 }
        return Data([0x80 | UInt8(bytes.count)] + bytes)
    }

    private static func derTLV(_ tag: UInt8, _ body: Data) -> Data {
        var out = Data([tag])
        out.append(derLength(body.count))
        out.append(body)
        return out
    }

    private static func derSequence(_ body: Data) -> Data { derTLV(0x30, body) }
    private static func derSet(_ body: Data) -> Data { derTLV(0x31, body) }
    private static func derOid(_ bytes: [UInt8]) -> Data { derTLV(0x06, Data(bytes)) }
    private static func derUtf8String(_ s: String) -> Data { derTLV(0x0C, Data(s.utf8)) }
    private static func derUtcTime(_ s: String) -> Data { derTLV(0x17, Data(s.utf8)) }
    private static func derExplicitTag(_ idx: UInt8, _ body: Data) -> Data { derTLV(0xA0 | idx, body) }

    private static func derInteger(_ raw: Data) -> Data {
        var body = raw
        if let first = body.first, (first & 0x80) != 0 {
            body.insert(0x00, at: 0)
        }
        return derTLV(0x02, body)
    }

    private static func derBitString(_ raw: Data) -> Data {
        var body = Data([0x00])
        body.append(raw)
        return derTLV(0x03, body)
    }
}
