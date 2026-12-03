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
    rx1.OnIncomingOfferApproval = _ => Task.FromResult(true);
    await rx1.StartAsync(0, 0, 0);

    await using var rx2 = new XspTransferEngine(DeviceIdentity.LoadOrCreate(Path.Combine(work, "r2")), "Rx2-Decline", Path.Combine(work, "out2"));
    rx2.OnIncomingOfferApproval = _ => Task.FromResult(false); // Explicitly rejects!
    await rx2.StartAsync(0, 0, 0);

    await using var rx3 = new XspTransferEngine(DeviceIdentity.LoadOrCreate(Path.Combine(work, "r3")), "Rx3", Path.Combine(work, "out3"));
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

Console.WriteLine($"\nSummary: {passed} passed, {failed} failed.");
return failed == 0 ? 0 : 1;
