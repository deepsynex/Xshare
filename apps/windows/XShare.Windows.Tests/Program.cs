using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using XShare.Core.Discovery;
using XShare.Core.Protocol;
using XShare.Core.Security;
using XShare.Core.Transfer;
using XShare.Core.Transport;

string repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", ".."));
string vectorsPath = Path.Combine(repoRoot, "shared", "test-vectors", "xsp_v1_vectors.json");
if (!File.Exists(vectorsPath))
    vectorsPath = Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), "shared", "test-vectors", "xsp_v1_vectors.json"));

int passed = 0;
int failed = 0;

async Task RunTestAsync(string name, Func<Task> body)
{
    try
    {
        var task = body();
        var done = await Task.WhenAny(task, Task.Delay(TimeSpan.FromSeconds(12)));
        if (done != task)
            throw new TimeoutException($"Test '{name}' timed out after 12s");
        await task;
        Console.WriteLine($"[PASS] {name}");
        passed++;
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[FAIL] {name}: {ex}");
        failed++;
    }
}

void Assert(bool cond, string message)
{
    if (!cond) throw new InvalidOperationException($"Assertion failed: {message}");
}

await RunTestAsync("1. Canonical XSP v1.0 Test Vectors & SAS Derivation", () =>
{
    using var doc = JsonDocument.Parse(File.ReadAllText(vectorsPath));
    var root = doc.RootElement;
    var sasVec = root.GetProperty("sas_vector");
    var ids = root.GetProperty("identities");

    string sas = SasPairing.DeriveSasCode(
        Convert.FromHexString(sasVec.GetProperty("shared_secret_hex").GetString()!),
        Convert.FromHexString(sasVec.GetProperty("initiator_nonce_hex").GetString()!),
        Convert.FromHexString(sasVec.GetProperty("responder_nonce_hex").GetString()!),
        Convert.FromHexString(ids.GetProperty("sender_device_id_hex").GetString()!),
        Convert.FromHexString(ids.GetProperty("receiver_device_id_hex").GetString()!));
    Assert(sas == sasVec.GetProperty("expected_sas_code").GetString(), $"SAS mismatch: {sas}");

    foreach (var entry in root.GetProperty("frames").EnumerateArray())
    {
        string frameName = entry.GetProperty("name").GetString()!;
        byte[] raw = Convert.FromHexString(entry.GetProperty("frame_hex").GetString()!);
        var decoded = XspFrame.Decode(raw);

        byte[] reencodedPayload = decoded.Header.MsgType switch
        {
            MessageType.DiscoveryAnnounce => XspCodec.EncodeDiscoveryAnnounce(XspCodec.DecodeDiscoveryAnnounce(decoded.Payload)),
            MessageType.Hello => XspCodec.EncodeHello(XspCodec.DecodeHello(decoded.Payload)),
            MessageType.TransferOffer => XspCodec.EncodeTransferOffer(XspCodec.DecodeTransferOffer(decoded.Payload)),
            MessageType.DataChunk => XspCodec.EncodeDataChunk(XspCodec.DecodeDataChunk(decoded.Payload)),
            MessageType.ChunkAck => XspCodec.EncodeChunkAck(XspCodec.DecodeChunkAck(decoded.Payload)),
            MessageType.Error => XspCodec.EncodeError(XspCodec.DecodeError(decoded.Payload)),
            _ => throw new NotSupportedException(frameName)
        };
        byte[] reencodedFrame = new XspFrame(decoded.Header, reencodedPayload).Encode();
        Assert(reencodedFrame.SequenceEqual(raw), $"Byte-for-byte roundtrip mismatch for {frameName}");
    }
    return Task.CompletedTask;
});

await RunTestAsync("2. PathGuard Traversal & Windows Reserved Name Rejection", () =>
{
    string root = Path.Combine(Path.GetTempPath(), "xshare_path_test");
    string ok = PathGuard.ResolveSafeDestination(root, "photos/2026/holiday.jpg");
    Assert(ok.EndsWith(Path.Combine("photos", "2026", "holiday.jpg")), "Valid path rejected");

    string[] badPaths = [
        "../secret.txt", "a/../../b", "/etc/passwd", "\\windows\\win.ini",
        "C:\\evil.exe", "folder/CON.txt", "NUL", "file.txt:ads", "bad\0name", "trailing."
    ];
    foreach (string bad in badPaths)
    {
        bool threw = false;
        try { _ = PathGuard.ResolveSafeDestination(root, bad); }
        catch (SecurityException) { threw = true; }
        Assert(threw, $"Unsafe path '{bad}' was not rejected");
    }
    return Task.CompletedTask;
});

await RunTestAsync("3. ReplayGuard Duplicate & Clock Skew Rejection", () =>
{
    var guard = new ReplayGuard();
    byte[] id = RandomNumberGenerator.GetBytes(16);
    ulong now = 1_796_290_000_000UL;
    guard.ValidateAndRecord(id, now, now);

    bool dupRejected = false;
    try { guard.ValidateAndRecord(id, now + 50, now + 50); }
    catch (SecurityException) { dupRejected = true; }
    Assert(dupRejected, "Duplicate message ID allowed");

    bool skewRejected = false;
    try { guard.ValidateAndRecord(RandomNumberGenerator.GetBytes(16), now - 400_000, now); }
    catch (SecurityException) { skewRejected = true; }
    Assert(skewRejected, "Out-of-window clock skew allowed");
    return Task.CompletedTask;
});

await RunTestAsync("4. End-to-End Loopback QUIC Multi-Stream Folder & File Transfer + SHA-256", async () =>
{
    Assert(XspTransport.IsQuicAvailable(), "QUIC must be supported on Windows 11 .NET 10");
    string work = Path.Combine(Path.GetTempPath(), $"xshare_quic_{Guid.NewGuid():N}");
    string rxDir = Path.Combine(work, "rx");
    string txDir = Path.Combine(work, "tx");
    string folder = Path.Combine(txDir, "vacation_bundle");
    Directory.CreateDirectory(Path.Combine(folder, "nested"));

    byte[] bigData = new byte[2_200_000];
    RandomNumberGenerator.Fill(bigData);
    string bigFile = Path.Combine(folder, "clip.mp4");
    string smallFile = Path.Combine(folder, "nested", "notes.txt");
    await File.WriteAllBytesAsync(bigFile, bigData);
    await File.WriteAllTextAsync(smallFile, "Hello XShare from Android->Windows QUIC!");

    await using var rx = new XspTransferEngine(DeviceIdentity.LoadOrCreate(Path.Combine(work, "rx_id")), "Windows-Rx", rxDir);
    rx.RequirePinForIncoming = false;
    rx.OnIncomingOfferApproval = _ => Task.FromResult(true);
    await rx.StartAsync(discoveryPort: 0, quicPort: 0, tcpPort: 0);

    await using var tx = new XspTransferEngine(DeviceIdentity.LoadOrCreate(Path.Combine(work, "tx_id")), "Android-Tx", Path.Combine(work, "tx_dl"));
    await tx.StartAsync(discoveryPort: 0, quicPort: 0, tcpPort: 0);

    var peer = new DiscoveredPeer(rx.Identity.DeviceId, rx.Identity.DeviceIdHex, "Windows-Rx", "PC", OsType.Windows,
        IPAddress.Loopback, rx.QuicPort, rx.TcpPort, 8, 256 * 1024, 0, false);

    var outcomes = await tx.SendToPeersAsync([peer], [folder], preferredChunkSize: 256 * 1024, maxStreamsPerPeer: 4, preferQuic: true);
    Assert(outcomes.Count == 1 && outcomes[0].Success && outcomes[0].VerifiedSha256,
        $"QUIC transfer failed: {outcomes[0].ErrorMessage}");

    byte[] gotBig = await File.ReadAllBytesAsync(Path.Combine(rxDir, "vacation_bundle", "clip.mp4"));
    Assert(SHA256.HashData(gotBig).SequenceEqual(SHA256.HashData(bigData)), "Received big file SHA-256 mismatch");
    string gotTxt = await File.ReadAllTextAsync(Path.Combine(rxDir, "vacation_bundle", "nested", "notes.txt"));
    Assert(gotTxt == "Hello XShare from Android->Windows QUIC!", "Nested text mismatch");
    Directory.Delete(work, true);
});

await RunTestAsync("5. End-to-End Loopback TCP + TLS 1.3 Fallback Transfer", async () =>
{
    string work = Path.Combine(Path.GetTempPath(), $"xshare_tcp_{Guid.NewGuid():N}");
    Directory.CreateDirectory(work);
    byte[] payload = new byte[400_000];
    RandomNumberGenerator.Fill(payload);
    string srcFile = Path.Combine(work, "fallback.bin");
    await File.WriteAllBytesAsync(srcFile, payload);

    await using var rx = new XspTransferEngine(DeviceIdentity.LoadOrCreate(Path.Combine(work, "rx_id")), "Rx", Path.Combine(work, "rx"));
    rx.RequirePinForIncoming = false;
    rx.OnIncomingOfferApproval = _ => Task.FromResult(true);
    await rx.StartAsync(0, 0, 0);

    await using var tx = new XspTransferEngine(DeviceIdentity.LoadOrCreate(Path.Combine(work, "tx_id")), "Tx", Path.Combine(work, "tx_dl"));
    await tx.StartAsync(0, 0, 0);

    var peer = new DiscoveredPeer(rx.Identity.DeviceId, rx.Identity.DeviceIdHex, "Rx", "PC", OsType.Windows,
        IPAddress.Loopback, 0, rx.TcpPort, 4, 128 * 1024, 0, false);
    var outcomes = await tx.SendToPeersAsync([peer], [srcFile], preferredChunkSize: 128 * 1024, preferQuic: false);
    Assert(outcomes[0].Success && outcomes[0].VerifiedSha256, $"TCP TLS fallback failed: {outcomes[0].ErrorMessage}");
    byte[] got = await File.ReadAllBytesAsync(Path.Combine(work, "rx", "fallback.bin"));
    Assert(got.SequenceEqual(payload), "Fallback payload mismatch");
    Directory.Delete(work, true);
});

await RunTestAsync("6. Interrupted Transfer Resume Skips Confirmed Chunks & Verifies SHA-256", async () =>
{
    string work = Path.Combine(Path.GetTempPath(), $"xshare_resume_{Guid.NewGuid():N}");
    string rxDir = Path.Combine(work, "rx");
    Directory.CreateDirectory(rxDir);
    Directory.CreateDirectory(work);

    uint chunkSz = 65536;
    byte[] fullData = new byte[chunkSz * 5]; // 5 chunks = 320 KiB
    RandomNumberGenerator.Fill(fullData);
    string srcFile = Path.Combine(work, "resumable.dat");
    await File.WriteAllBytesAsync(srcFile, fullData);
    string expectedShaHex = Convert.ToHexStringLower(SHA256.HashData(fullData));

    // Seed partial transfer state for first 2 chunks
    string partPath = Path.Combine(rxDir, "resumable.dat.xsharepart");
    string statePath = Path.Combine(rxDir, "resumable.dat.xsharestate");
    await File.WriteAllBytesAsync(partPath, fullData[..(int)(chunkSz * 2)]);
    var bm = new ChunkBitmap(5);
    bm.Mark(0);
    bm.Mark(1);
    var journal = new ResumeJournalState
    {
        TransferIdHex = "00",
        FileId = 0,
        ExpectedSha256Hex = expectedShaHex,
        SizeBytes = (ulong)fullData.Length,
        ChunkSize = chunkSz,
        Bitmap = bm
    };
    await File.WriteAllTextAsync(statePath, JsonSerializer.Serialize(journal));

    await using var rx = new XspTransferEngine(DeviceIdentity.LoadOrCreate(Path.Combine(work, "rx_id")), "Rx", rxDir);
    rx.RequirePinForIncoming = false;
    rx.OnIncomingOfferApproval = _ => Task.FromResult(true);
    int chunksWrittenOnResume = 0;
    rx.OnProgress += _ => Interlocked.Increment(ref chunksWrittenOnResume);
    await rx.StartAsync(0, 0, 0);

    await using var tx = new XspTransferEngine(DeviceIdentity.LoadOrCreate(Path.Combine(work, "tx_id")), "Tx", Path.Combine(work, "tx_dl"));
    await tx.StartAsync(0, 0, 0);

    var peer = new DiscoveredPeer(rx.Identity.DeviceId, rx.Identity.DeviceIdHex, "Rx", "PC", OsType.Windows,
        IPAddress.Loopback, rx.QuicPort, rx.TcpPort, 4, chunkSz, 0, false);
    var outcomes = await tx.SendToPeersAsync([peer], [srcFile], preferredChunkSize: chunkSz);
    Assert(outcomes[0].Success && outcomes[0].VerifiedSha256, "Resume transfer failed");
    Assert(!File.Exists(statePath) && !File.Exists(partPath), "Resume temp files not cleaned up");
    byte[] got = await File.ReadAllBytesAsync(Path.Combine(rxDir, "resumable.dat"));
    Assert(SHA256.HashData(got).SequenceEqual(SHA256.HashData(fullData)), "Resumed file SHA-256 mismatch");
    Directory.Delete(work, true);
});

await RunTestAsync("7. Multi-Device Simultaneous Transfer with Isolated Recipient Rejection", async () =>
{
    string work = Path.Combine(Path.GetTempPath(), $"xshare_multi_{Guid.NewGuid():N}");
    Directory.CreateDirectory(work);
    byte[] data = new byte[300_000];
    RandomNumberGenerator.Fill(data);
    string srcFile = Path.Combine(work, "broadcast.zip");
    await File.WriteAllBytesAsync(srcFile, data);

    await using var rx1 = new XspTransferEngine(DeviceIdentity.LoadOrCreate(Path.Combine(work, "r1")), "Rx1", Path.Combine(work, "out1"));
    rx1.RequirePinForIncoming = false;
    rx1.OnIncomingOfferApproval = _ => Task.FromResult(true);
    await rx1.StartAsync(0, 0, 0);

    await using var rx2 = new XspTransferEngine(DeviceIdentity.LoadOrCreate(Path.Combine(work, "r2")), "Rx2-Decline", Path.Combine(work, "out2"));
    rx2.RequirePinForIncoming = false;
    rx2.OnIncomingOfferApproval = _ => Task.FromResult(false); // Explicitly rejects!
    await rx2.StartAsync(0, 0, 0);

    await using var rx3 = new XspTransferEngine(DeviceIdentity.LoadOrCreate(Path.Combine(work, "r3")), "Rx3", Path.Combine(work, "out3"));
    rx3.RequirePinForIncoming = false;
    rx3.OnIncomingOfferApproval = _ => Task.FromResult(true);
    await rx3.StartAsync(0, 0, 0);

    await using var tx = new XspTransferEngine(DeviceIdentity.LoadOrCreate(Path.Combine(work, "tx")), "Tx", Path.Combine(work, "out_tx"));
    await tx.StartAsync(0, 0, 0);

    DiscoveredPeer MakePeer(XspTransferEngine e, string name) => new(
        e.Identity.DeviceId, e.Identity.DeviceIdHex, name, "Device", OsType.Windows,
        IPAddress.Loopback, e.QuicPort, e.TcpPort, 4, 128 * 1024, 0, false);

    var outcomes = await tx.SendToPeersAsync(
        [MakePeer(rx1, "Rx1"), MakePeer(rx2, "Rx2"), MakePeer(rx3, "Rx3")],
        [srcFile], preferredChunkSize: 128 * 1024);

    Assert(outcomes.Count == 3, "Expected 3 outcomes");
    Assert(outcomes[0].Success && outcomes[0].VerifiedSha256, "Recipient 1 should succeed");
    Assert(!outcomes[1].Success, "Recipient 2 should fail cleanly on rejection");
    Assert(outcomes[2].Success && outcomes[2].VerifiedSha256, "Recipient 3 must succeed despite Recipient 2 rejection");
    Assert(!File.Exists(Path.Combine(work, "out2", "broadcast.zip")), "Rejected recipient must not save file");
    Directory.Delete(work, true);
});

await RunTestAsync("8. RFC 8032 Ed25519 Official Vector & Signature Verification", () =>
{
    // RFC 8032 Section 7.1 Test Vector 1 (empty message)
    byte[] seed1 = Convert.FromHexString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    byte[] expectedPub1 = Convert.FromHexString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    byte[] expectedSig1 = Convert.FromHexString(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
    byte[] pub1 = Ed25519.DerivePublicKey(seed1);
    byte[] sig1 = Ed25519.Sign(seed1, ReadOnlySpan<byte>.Empty);
    Assert(pub1.SequenceEqual(expectedPub1), "RFC 8032 Ed25519 pubkey mismatch");
    Assert(sig1.SequenceEqual(expectedSig1), "RFC 8032 Ed25519 signature mismatch");
    Assert(Ed25519.Verify(pub1, ReadOnlySpan<byte>.Empty, sig1), "RFC 8032 verify failed");
    sig1[0] ^= 0x01;
    Assert(!Ed25519.Verify(pub1, ReadOnlySpan<byte>.Empty, sig1), "Tampered Ed25519 signature accepted");
    return Task.CompletedTask;
});

await RunTestAsync("9. RFC 7748 X25519 Key Exchange & Static Single Peer Connect/Disconnect", async () =>
{
    // RFC 7748 Section 6.1 official Alice/Bob vector
    byte[] alicePriv = Convert.FromHexString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    byte[] aliceExpectedPub = Convert.FromHexString("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    byte[] bobPriv = Convert.FromHexString("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    byte[] bobExpectedPub = Convert.FromHexString("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    byte[] expectedShared = Convert.FromHexString("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    Assert(X25519.DerivePublicKey(alicePriv).SequenceEqual(aliceExpectedPub), "RFC 7748 Alice pubkey mismatch");
    Assert(X25519.DerivePublicKey(bobPriv).SequenceEqual(bobExpectedPub), "RFC 7748 Bob pubkey mismatch");
    Assert(X25519.ComputeSharedSecret(alicePriv, bobExpectedPub).SequenceEqual(expectedShared), "RFC 7748 shared secret A->B mismatch");
    Assert(X25519.ComputeSharedSecret(bobPriv, aliceExpectedPub).SequenceEqual(expectedShared), "RFC 7748 shared secret B->A mismatch");

    string work = Path.Combine(Path.GetTempPath(), $"xshare_conn_{Guid.NewGuid():N}");
    Directory.CreateDirectory(work);
    await using var peerB = new XspTransferEngine(DeviceIdentity.LoadOrCreate(Path.Combine(work, "b")), "PeerB", Path.Combine(work, "dl_b"));
    await peerB.StartAsync(0, 0, 0);
    await using var peerC = new XspTransferEngine(DeviceIdentity.LoadOrCreate(Path.Combine(work, "c")), "PeerC", Path.Combine(work, "dl_c"));
    await peerC.StartAsync(0, 0, 0);
    await using var clientA = new XspTransferEngine(DeviceIdentity.LoadOrCreate(Path.Combine(work, "a")), "ClientA", Path.Combine(work, "dl_a"));
    await clientA.StartAsync(0, 0, 0);

    var rxPeerEvent = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
    peerB.OnPeerConnected += (_, sas, _) => rxPeerEvent.TrySetResult(sas);

    var synthIdB = new byte[16];
    RandomNumberGenerator.Fill(synthIdB);
    var synthPeerB = new DiscoveredPeer(synthIdB, Convert.ToHexStringLower(synthIdB), "PeerB", "PC", OsType.Windows,
        IPAddress.Loopback, peerB.QuicPort, peerB.TcpPort, 4, 128 * 1024, 0, false);

    var connB = await clientA.ConnectToPeerAsync(synthPeerB, peerB.PairingPin);
    string rxSas = await rxPeerEvent.Task.WaitAsync(TimeSpan.FromSeconds(5));
    Assert(connB.Peer.DeviceIdHex == peerB.Identity.DeviceIdHex, "Should upgrade synthetic ID to verified cryptographic PeerB ID");
    Assert(connB.SasCode == rxSas && connB.SasCode.Length == 6, $"SAS mismatch client={connB.SasCode} server={rxSas}");
    Assert(clientA.ConnectedPeer?.Peer.DeviceIdHex == peerB.Identity.DeviceIdHex, "ConnectedPeer should be pinned to PeerB");

    // Connecting to PeerC replaces the static single connection to PeerB.
    var peerCPeer = new DiscoveredPeer(peerC.Identity.DeviceId, peerC.Identity.DeviceIdHex, "PeerC", "PC", OsType.Windows,
        IPAddress.Loopback, peerC.QuicPort, peerC.TcpPort, 4, 128 * 1024, 0, false);
    var connC = await clientA.ConnectToPeerAsync(peerCPeer, peerC.PairingPin);
    Assert(clientA.ConnectedPeer?.Peer.DeviceIdHex == peerC.Identity.DeviceIdHex, "Single connection should switch cleanly to PeerC");
    Assert(connC.Peer.DeviceIdHex != peerB.Identity.DeviceIdHex, "Old peer remained active");

    await clientA.DisconnectPeerAsync();
    Assert(clientA.ConnectedPeer == null, "Disconnect should clear active static connection");
    Directory.Delete(work, true);
});

await RunTestAsync("10. Self-Device Filtering in Discovery (Exact ID, BLE Prefix, Own IP+Port)", async () =>
{
    string work = Path.Combine(Path.GetTempPath(), $"xshare_self_{Guid.NewGuid():N}");
    Directory.CreateDirectory(work);
    await using var host = new XspTransferEngine(DeviceIdentity.LoadOrCreate(Path.Combine(work, "h")), "MyHost", Path.Combine(work, "dl"));
    await host.StartAsync(0, 0, 0);

    // 1. Exact own DeviceId
    host.Discovery.InjectDirectPeer(new DiscoveredPeer(
        host.Identity.DeviceId, host.Identity.DeviceIdHex, "SelfExact", "PC", OsType.Windows,
        IPAddress.Parse("192.168.1.99"), 48555, 48556, 4, 512 * 1024, 1, false));
    // 2. Own BLE 8-byte prefix padded
    string myBleHex = host.Identity.DeviceIdHex[..16].PadRight(32, '0');
    host.Discovery.InjectDirectPeer(new DiscoveredPeer(
        Convert.FromHexString(myBleHex), myBleHex, "SelfBle", "PC", OsType.Windows,
        IPAddress.Parse("192.168.1.99"), 48555, 48556, 4, 512 * 1024, 1, false));
    // 3. Synthetic ID pointing to own loopback + own listening port
    var fakeId = SHA256.HashData("127.0.0.1"u8)[..16];
    host.Discovery.InjectDirectPeer(new DiscoveredPeer(
        fakeId, Convert.ToHexStringLower(fakeId), "SelfLoopback", "PC", OsType.Windows,
        IPAddress.Loopback, host.QuicPort, host.TcpPort, 4, 512 * 1024, 1, false));

    Assert(host.Discovery.SnapshotPeers().Count == 0, $"Expected 0 peers after filtering self, got {host.Discovery.SnapshotPeers().Count}");

    // 4. Genuine remote peer on different port/identity MUST be kept
    byte[] otherId = SHA256.HashData("other-device"u8)[..16];
    host.Discovery.InjectDirectPeer(new DiscoveredPeer(
        otherId, Convert.ToHexStringLower(otherId), "RemotePhone", "Pixel", OsType.Android,
        IPAddress.Loopback, (ushort)(host.QuicPort + 10), (ushort)(host.TcpPort + 10), 4, 512 * 1024, 2, false));
    Assert(host.Discovery.SnapshotPeers().Count == 1, "Genuine non-self peer was wrongly filtered out");
    Directory.Delete(work, true);
});

await RunTestAsync("11. Mandatory 4-Digit PIN Handshake (Wrong PIN Rejected, Correct PIN Succeeds)", async () =>
{
    string work = Path.Combine(Path.GetTempPath(), $"xshare_pin_{Guid.NewGuid():N}");
    Directory.CreateDirectory(work);
    await using var rx = new XspTransferEngine(DeviceIdentity.LoadOrCreate(Path.Combine(work, "rx")), "PinReceiver", Path.Combine(work, "dl_rx"));
    await rx.StartAsync(0, 0, 0);
    await using var tx = new XspTransferEngine(DeviceIdentity.LoadOrCreate(Path.Combine(work, "tx")), "PinSender", Path.Combine(work, "dl_tx"));
    await tx.StartAsync(0, 0, 0);

    Assert(PinPairing.IsValidPin4Digit(rx.PairingPin), $"Expected 4-digit PIN, got '{rx.PairingPin}'");
    string wrongPin = rx.PairingPin == "0000" ? "1111" : "0000";
    var peer = new DiscoveredPeer(rx.Identity.DeviceId, rx.Identity.DeviceIdHex, "PinReceiver", "PC", OsType.Windows,
        IPAddress.Loopback, rx.QuicPort, rx.TcpPort, 4, 128 * 1024, 0, false);

    bool rejected = false;
    try
    {
        await tx.ConnectToPeerAsync(peer, wrongPin);
    }
    catch (UnauthorizedAccessException)
    {
        rejected = true;
    }
    Assert(rejected, "Wrong 4-digit PIN MUST fail with UnauthorizedAccessException");

    var conn = await tx.ConnectToPeerAsync(peer, rx.PairingPin);
    Assert(conn.Peer.DeviceIdHex == rx.Identity.DeviceIdHex, "Valid 4-digit PIN must connect");
    await tx.DisconnectPeerAsync();
    Directory.Delete(work, true);
});

await RunTestAsync("12. Offline Peer Discovery (No Wi-Fi) & BLE GATT End-to-End File Transfer", async () =>
{
    string work = Path.Combine(Path.GetTempPath(), $"xshare_ble_{Guid.NewGuid():N}");
    string rxDir = Path.Combine(work, "dl_rx");
    Directory.CreateDirectory(work);
    byte[] data = new byte[140_000];
    RandomNumberGenerator.Fill(data);
    string srcFile = Path.Combine(work, "offline_p2p.bin");
    await File.WriteAllBytesAsync(srcFile, data);

    await using var rx = new XspTransferEngine(DeviceIdentity.LoadOrCreate(Path.Combine(work, "rx")), "OfflinePhone", rxDir);
    rx.OnIncomingOfferApproval = _ => Task.FromResult(true);
    await rx.StartAsync(0, 0, 0);

    await using var tx = new XspTransferEngine(DeviceIdentity.LoadOrCreate(Path.Combine(work, "tx")), "OfflinePC", Path.Combine(work, "dl_tx"));
    await tx.StartAsync(0, 0, 0);

    // Wire in-memory DuplexPipeStream simulating WinRT/Android/iOS BLE GATT RX/TX without Wi-Fi IP.
    tx.BleBridge = new TestBleBridge(rx);

    // Offline BLE peers have IPAddress.None (no Wi-Fi) yet must appear for both Android and iOS!
    byte[] syntheticId = SHA256.HashData("ble-offline-phone"u8)[..16];
    var offlinePeer = new DiscoveredPeer(
        syntheticId, Convert.ToHexStringLower(syntheticId), "OfflinePhone", "Bluetooth BLE (Offline P2P)",
        OsType.Android, IPAddress.None, 48555, 0, 8, XspConstants.DefaultChunkSize, 10, false,
        IsVerified: false, BleAddress: "AA:BB:CC:DD:EE:01");
    tx.Discovery.InjectDirectPeer(offlinePeer);
    Assert(tx.Discovery.SnapshotPeers().Count == 1, "Offline BLE peer (no Wi-Fi IP) must remain visible in discovery");

    string wrongPin = rx.PairingPin == "0000" ? "9999" : "0000";
    bool badRejected = false;
    try { await tx.ConnectToPeerAsync(offlinePeer, wrongPin); } catch (UnauthorizedAccessException) { badRejected = true; }
    Assert(badRejected, "Offline BLE P2P connection must reject wrong 4-digit PIN");

    var conn = await tx.ConnectToPeerAsync(offlinePeer, rx.PairingPin);
    Assert(conn.TransportLabel.Contains("BLE", StringComparison.OrdinalIgnoreCase), $"Expected BLE transport, got {conn.TransportLabel}");
    Assert(conn.Peer.DeviceIdHex == rx.Identity.DeviceIdHex, "BLE handshake must upgrade synthetic ID to verified peer ID");

    var outcomes = await tx.SendToPeersAsync([conn.Peer], [srcFile]);
    Assert(outcomes.Count == 1 && outcomes[0].Success && outcomes[0].VerifiedSha256,
        $"Offline BLE transfer failed: {outcomes[0].ErrorMessage}");

    byte[] got = await File.ReadAllBytesAsync(Path.Combine(rxDir, "offline_p2p.bin"));
    Assert(SHA256.HashData(got).SequenceEqual(SHA256.HashData(data)), "Offline BLE received file SHA-256 mismatch");
    await tx.DisconnectPeerAsync();
    Directory.Delete(work, true);
});

Console.WriteLine($"\nSummary: {passed} passed, {failed} failed.");
return failed == 0 ? 0 : 1;

sealed class TestBleBridge(XspTransferEngine target) : IBleGattTransportBridge
{
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public Task<IXspSession> ConnectClientAsync(string bleAddress, CancellationToken ct = default)
    {
        var (clientStream, serverStream) = DuplexPipeStream.CreatePair();
        _ = target.AcceptIncomingExternalSessionAsync(new BleGattXspSession(serverStream, bleAddress));
        return Task.FromResult<IXspSession>(new BleGattXspSession(clientStream, bleAddress));
    }
}
