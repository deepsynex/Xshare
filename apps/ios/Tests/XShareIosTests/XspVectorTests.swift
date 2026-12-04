import XCTest

final class XspVectorTests: XCTestCase {
    func testCanonicalErrorFrameMatchesVectorHex() throws {
        let expectedHex = "58535031010000ff000000005152535455565758595a5b5c5d5e5f60d9c2e699586b948f4022c7994ffe14c689c7460452eddff119fea0419e785c74000001a23b3a352d0000001c03ef010017506174682074726176657273616c2072656a6563746564"
        let raw = try XCTUnwrap(Data(hexString: expectedHex))
        let frame = try XspFrame.decode(raw)
        XCTAssertEqual(frame.header.msgType, .error)
        XCTAssertEqual(frame.header.timestampMs, 1_796_290_000_173)
        let err = try XspCodec.decodeError(frame.payload)
        XCTAssertEqual(err.errorCode, 1007)
        XCTAssertTrue(err.fatal)
        XCTAssertEqual(err.message, "Path traversal rejected")
        XCTAssertEqual(try frame.encode(), raw)
    }

    func testCanonicalSasMatches078701() throws {
        let secret = Data(1...32)
        let initNonce = Data(0x40...0x5F)
        let respNonce = Data(0xA0...0xBF)
        let initId = try XCTUnwrap(Data(hexString: "89c7460452eddff119fea0419e785c74"))
        let respId = try XCTUnwrap(Data(hexString: "d9c2e699586b948f4022c7994ffe14c6"))
        XCTAssertEqual(
            XspSasPairing.deriveSasCode(
                sharedSecret: secret, initiatorNonce: initNonce,
                responderNonce: respNonce, initiatorId: initId, responderId: respId
            ),
            "078701"
        )
    }

    func testPathGuardRejectsTraversalAndReservedNames() {
        let root = URL(fileURLWithPath: "/tmp/xshare_downloads")
        XCTAssertNoThrow(try XspPathGuard.resolveSafeDestination(downloadRoot: root, relativePath: "photos/holiday.jpg"))
        XCTAssertThrowsError(try XspPathGuard.resolveSafeDestination(downloadRoot: root, relativePath: "../secret.txt"))
        XCTAssertThrowsError(try XspPathGuard.resolveSafeDestination(downloadRoot: root, relativePath: "folder/CON.txt"))
        XCTAssertThrowsError(try XspPathGuard.resolveSafeDestination(downloadRoot: root, relativePath: "file.txt:ads"))
    }

    func testPairRequestCodecAndPinCommitmentValidation() throws {
        let id = XspDeviceIdentity.loadOrCreate()
        let shared = Data(repeating: 0x11, count: 32)
        let cNonce = Data(repeating: 0x22, count: 32)
        let sNonce = Data(repeating: 0x33, count: 32)
        let pairingId = Data(repeating: 0x44, count: 16)
        let initNonce = Data(repeating: 0x55, count: 32)

        XCTAssertTrue(XspPinPairing.isValidPin4Digit("0429"))
        XCTAssertFalse(XspPinPairing.isValidPin4Digit("429"))
        XCTAssertFalse(XspPinPairing.isValidPin4Digit("12a4"))

        let goodCommit = XspPinPairing.computePinCommitment(
            sharedSecret: shared,
            clientNonce: cNonce,
            serverNonce: sNonce,
            pin4Digit: "4829"
        )
        let wrongCommit = XspPinPairing.computePinCommitment(
            sharedSecret: shared,
            clientNonce: cNonce,
            serverNonce: sNonce,
            pin4Digit: "4828"
        )
        XCTAssertNotEqual(goodCommit, wrongCommit)
        XCTAssertTrue(XspPinPairing.constantTimeEquals(goodCommit, goodCommit))
        XCTAssertFalse(XspPinPairing.constantTimeEquals(goodCommit, wrongCommit))

        let sig = try XspPinPairing.signPairRequest(
            identity: id,
            pairingId: pairingId,
            commitment: goodCommit,
            initiatorNonce: initNonce
        )
        let req = PairRequestPayload(
            pairingId: pairingId,
            sasCommitmentSha256: goodCommit,
            initiatorNonce: initNonce,
            signature64: sig
        )
        let encoded = XspCodec.encodePairRequest(req)
        XCTAssertEqual(encoded.count, 144)
        let decoded = try XspCodec.decodePairRequest(encoded)
        XCTAssertEqual(decoded, req)
        XCTAssertTrue(XspPinPairing.verifyPairRequestSignature(peerEdPubkey: id.publicKey32, req: decoded))

        let pc = PairCompletePayload(pairingId: pairingId, status: 0, trusted: true)
        let pcEnc = XspCodec.encodePairComplete(pc)
        XCTAssertEqual(pcEnc.count, 18)
        XCTAssertEqual(try XspCodec.decodePairComplete(pcEnc), pc)
    }
}
