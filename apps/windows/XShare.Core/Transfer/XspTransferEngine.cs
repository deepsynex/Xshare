using System.Collections.Concurrent;
using System.Net.Quic;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using XShare.Core.Discovery;
using XShare.Core.Protocol;
using XShare.Core.Security;
using XShare.Core.Transport;

namespace XShare.Core.Transfer;

public sealed record IncomingTransferPrompt(
    string TransferIdHex,
    string SenderDeviceIdHex,
    string SenderName,
    uint TotalFiles,
    ulong TotalBytes,
    IReadOnlyList<FileOfferEntry> Files,
    bool TrustedPeer);

public sealed record TransferProgressSnapshot(
    string TransferIdHex,
    string PeerDeviceIdHex,
    string PeerName,
    string FileName,
    ulong BytesTransferred,
    ulong TotalBytes,
    double SpeedBytesPerSec,
    string State);

public sealed record RecipientTransferOutcome(
    string PeerDeviceIdHex,
    bool Success,
    bool VerifiedSha256,
    string? ErrorMessage);

public sealed class ChunkBitmap
{
    public ulong TotalChunks { get; set; }
    public byte[] Bytes { get; set; } = [];

    public ChunkBitmap() { }

    public ChunkBitmap(ulong totalChunks)
    {
        TotalChunks = totalChunks;
        Bytes = new byte[(int)((totalChunks + 7) / 8)];
    }

    public bool IsSet(ulong index)
    {
        if (index >= TotalChunks) return false;
        return (Bytes[index / 8] & (1 << (int)(index % 8))) != 0;
    }

    public bool Mark(ulong index)
    {
        if (index >= TotalChunks) return false;
        byte mask = (byte)(1 << (int)(index % 8));
        bool already = (Bytes[index / 8] & mask) != 0;
        Bytes[index / 8] |= mask;
        return !already;
    }

    public ulong CompletedCount()
    {
        ulong c = 0;
        for (ulong i = 0; i < TotalChunks; i++)
            if (IsSet(i)) c++;
        return c;
    }
}

public sealed class ResumeJournalState
{
    public string TransferIdHex { get; set; } = "";
    public uint FileId { get; set; }
    public string ExpectedSha256Hex { get; set; } = "";
    public ulong SizeBytes { get; set; }
    public uint ChunkSize { get; set; }
    public ChunkBitmap Bitmap { get; set; } = new();
}

[SupportedOSPlatform("windows")]
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
public sealed class XspTransferEngine : IAsyncDisposable
{
    public DeviceIdentity Identity { get; }
    public string DeviceName { get; set; }
    public string DownloadDirectory { get; set; }
    public bool AutoAcceptTrusted { get; set; }
    public HashSet<string> TrustedDeviceIdsHex { get; } = new(StringComparer.OrdinalIgnoreCase);

    private QuicListener? _quicListener;
    private TcpListener? _tcpListener;
    private UdpDiscoveryHost? _discovery;
    private CancellationTokenSource? _cts;
    private readonly ConcurrentDictionary<string, bool> _pausedTransfers = new();
    private readonly ConcurrentDictionary<string, CancellationTokenSource> _activeCts = new();
    private readonly SemaphoreSlim _memoryBudget = new(32, 32); // Caps RAM across recipients (32 chunks max in flight)

    public ushort QuicPort { get; private set; }
    public ushort TcpPort { get; private set; }
    public UdpDiscoveryHost Discovery => _discovery ?? throw new InvalidOperationException("Engine not started.");

    /// <summary>
    /// Required user approval callback; defaults to explicit rejection if unset (no silent auto-accept).
    /// </summary>
    public Func<IncomingTransferPrompt, Task<bool>>? OnIncomingOfferApproval { get; set; }
    public event Action<TransferProgressSnapshot>? OnProgress;
    public event Action<string, string, bool>? OnTransferCompleted;

    public XspTransferEngine(DeviceIdentity identity, string deviceName, string downloadDirectory)
    {
        Identity = identity;
        DeviceName = deviceName;
        DownloadDirectory = downloadDirectory;
        Directory.CreateDirectory(downloadDirectory);
    }

    public async Task StartAsync(int discoveryPort = UdpDiscoveryHost.DefaultDiscoveryPort, int quicPort = 48555, int tcpPort = 48556)
    {
        _cts = new CancellationTokenSource();
        var bound = await XspTransport.BindListenersAsync(Identity, quicPort, tcpPort, _cts.Token);
        _quicListener = bound.Quic;
        _tcpListener = bound.Tcp;
        QuicPort = bound.QuicPort;
        TcpPort = bound.TcpPort;

        _discovery = new UdpDiscoveryHost(
            Identity,
            DeviceName,
            Environment.OSVersion.VersionString,
            QuicPort,
            TcpPort,
            discoveryPort);
        _discovery.Start();

        if (_quicListener != null && OperatingSystem.IsWindows())
            _ = Task.Run(() => AcceptQuicLoopAsync(_quicListener, _cts.Token));
        _ = Task.Run(() => AcceptTcpLoopAsync(_tcpListener, _cts.Token));
    }

    public void SetPaused(string transferIdHex, bool paused) => _pausedTransfers[transferIdHex] = paused;
    public void CancelTransfer(string transferIdHex)
    {
        if (_activeCts.TryGetValue(transferIdHex, out var cts)) cts.Cancel();
    }

    /// <summary>
    /// Sends files or directories simultaneously to 1..N recipients without interrupting healthy peers if one fails.
    /// </summary>
    public async Task<IReadOnlyList<RecipientTransferOutcome>> SendToPeersAsync(
        IReadOnlyList<DiscoveredPeer> peers,
        IReadOnlyList<string> sourcePaths,
        uint preferredChunkSize = XspConstants.DefaultChunkSize,
        int maxStreamsPerPeer = 4,
        bool preferQuic = true,
        CancellationToken ct = default)
    {
        var manifest = await BuildManifestAsync(sourcePaths, ct);
        byte[] transferId = RandomNumberGenerator.GetBytes(16);
        string tidHex = Convert.ToHexStringLower(transferId);

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        _activeCts[tidHex] = linkedCts;
        try
        {
            var tasks = peers.Select(p => SendToSinglePeerAsync(
                p, transferId, tidHex, manifest, preferredChunkSize, maxStreamsPerPeer, preferQuic, linkedCts.Token));
            return await Task.WhenAll(tasks);
        }
        finally
        {
            _activeCts.TryRemove(tidHex, out _);
            _pausedTransfers.TryRemove(tidHex, out _);
        }
    }

    private async Task<RecipientTransferOutcome> SendToSinglePeerAsync(
        DiscoveredPeer peer,
        byte[] transferId,
        string tidHex,
        List<(string DiskPath, FileOfferEntry Meta)> manifest,
        uint preferredChunkSize,
        int maxStreams,
        bool preferQuic,
        CancellationToken ct)
    {
        try
        {
            await using var session = await XspTransport.ConnectBestAsync(
                peer.Address, peer.QuicPort, peer.TcpPort, preferQuic, ct);
            await using var ctrl = await session.OpenStreamAsync(ct);

            await PerformClientHandshakeAsync(ctrl, peer.DeviceId, ct);

            ulong totalBytes = manifest.Aggregate(0UL, (acc, x) => acc + x.Meta.SizeBytes);
            var offer = new TransferOfferPayload(
                transferId,
                (ulong)DateTimeOffset.UtcNow.AddMinutes(2).ToUnixTimeMilliseconds(),
                (uint)manifest.Count,
                totalBytes,
                preferredChunkSize,
                DeviceName,
                manifest.Select(m => m.Meta).ToList());

            await ctrl.WriteFrameAsync(MakeFrame(MessageType.TransferOffer, XspConstants.FlagAckRequested, peer.DeviceId,
                XspCodec.EncodeTransferOffer(offer)), ct);

            var resp = await ctrl.ReadFrameAsync(ct) ?? throw new EndOfStreamException("Connection closed awaiting offer response.");
            if (resp.Header.MsgType == MessageType.TransferReject)
            {
                var rej = XspCodec.DecodeTransferReject(resp.Payload);
                return new RecipientTransferOutcome(peer.DeviceIdHex, false, false, rej.Reason);
            }
            if (resp.Header.MsgType != MessageType.TransferAccept)
                throw new InvalidDataException($"Expected TransferAccept, got {resp.Header.MsgType}");

            var accept = XspCodec.DecodeTransferAccept(resp.Payload);
            var resumeBitmaps = new Dictionary<uint, ChunkBitmap>();
            foreach (var r in accept.ResumeEntries)
            {
                var meta = manifest.First(m => m.Meta.FileId == r.FileId).Meta;
                ulong tc = meta.SizeBytes == 0 ? 0 : (meta.SizeBytes + accept.NegotiatedChunkSize - 1) / accept.NegotiatedChunkSize;
                resumeBitmaps[r.FileId] = new ChunkBitmap { TotalChunks = tc, Bytes = r.Bitmap };
            }

            long sentTotal = 0;
            var started = DateTimeOffset.UtcNow;
            int streamCount = session.SupportsParallelStreams ? Math.Clamp((int)accept.MaxParallelStreams, 1, maxStreams) : 1;

            foreach (var (diskPath, meta) in manifest)
            {
                ulong totalChunks = meta.SizeBytes == 0 ? 0 : (meta.SizeBytes + accept.NegotiatedChunkSize - 1) / accept.NegotiatedChunkSize;
                resumeBitmaps.TryGetValue(meta.FileId, out var skipBm);

                var pendingChunks = new ConcurrentQueue<ulong>();
                for (ulong c = 0; c < totalChunks; c++)
                {
                    if (skipBm != null && skipBm.IsSet(c))
                    {
                        long skippedLen = (long)Math.Min(accept.NegotiatedChunkSize, meta.SizeBytes - c * accept.NegotiatedChunkSize);
                        Interlocked.Add(ref sentTotal, skippedLen);
                        continue;
                    }
                    pendingChunks.Enqueue(c);
                }

                using SafeFileHandle readHandle = File.OpenHandle(diskPath, FileMode.Open, FileAccess.Read, FileShare.Read, FileOptions.Asynchronous | FileOptions.RandomAccess);

                async Task SendWorkerAsync(IXspStream stream)
                {
                    while (pendingChunks.TryDequeue(out ulong chunkIdx))
                    {
                        ct.ThrowIfCancellationRequested();
                        while (_pausedTransfers.TryGetValue(tidHex, out bool p) && p)
                            await Task.Delay(100, ct);

                        await _memoryBudget.WaitAsync(ct);
                        try
                        {
                            long offset = (long)(chunkIdx * accept.NegotiatedChunkSize);
                            int len = (int)Math.Min(accept.NegotiatedChunkSize, (ulong)((long)meta.SizeBytes - offset));
                            byte[] buf = new byte[len];
                            int filled = 0;
                            while (filled < len)
                            {
                                int n = await RandomAccess.ReadAsync(readHandle, buf.AsMemory(filled), offset + filled, ct);
                                if (n == 0) break;
                                filled += n;
                            }
                            byte[] chunkHash = SHA256.HashData(buf.AsSpan(0, filled));
                            var chunkFrame = MakeFrame(
                                MessageType.DataChunk,
                                (ushort)(XspConstants.FlagAckRequested | (chunkIdx + 1 == totalChunks ? XspConstants.FlagFinalItem : 0)),
                                peer.DeviceId,
                                XspCodec.EncodeDataChunk(new DataChunkPayload(transferId, meta.FileId, chunkIdx, (ulong)offset, chunkHash, buf.AsMemory(0, filled))));

                            await stream.WriteFrameAsync(chunkFrame, ct);
                            var ackFrame = await stream.ReadFrameAsync(ct) ?? throw new EndOfStreamException("Missing ChunkAck.");
                            var ack = XspCodec.DecodeChunkAck(ackFrame.Payload);
                            if (ack.Status == ChunkAckStatus.HashMismatchRetry)
                            {
                                await stream.WriteFrameAsync(chunkFrame, ct);
                                _ = await stream.ReadFrameAsync(ct);
                            }
                            else if (ack.Status == ChunkAckStatus.WriteError)
                            {
                                throw new IOException($"Receiver write error on chunk {chunkIdx}");
                            }

                            long nowBytes = Interlocked.Add(ref sentTotal, filled);
                            double elapsed = Math.Max(0.001, (DateTimeOffset.UtcNow - started).TotalSeconds);
                            OnProgress?.Invoke(new TransferProgressSnapshot(
                                tidHex, peer.DeviceIdHex, peer.DeviceName, meta.RelativePath,
                                (ulong)nowBytes, totalBytes, nowBytes / elapsed, "Transferring"));
                        }
                        finally
                        {
                            _memoryBudget.Release();
                        }
                    }
                }

                if (streamCount > 1 && pendingChunks.Count > 1)
                {
                    var workers = new List<Task>(streamCount);
                    for (int s = 0; s < streamCount; s++)
                    {
                        workers.Add(Task.Run(async () =>
                        {
                            await using var ds = await session.OpenStreamAsync(ct);
                            await SendWorkerAsync(ds);
                        }, ct));
                    }
                    await Task.WhenAll(workers);
                }
                else
                {
                    await SendWorkerAsync(ctrl);
                }

                await ctrl.WriteFrameAsync(MakeFrame(MessageType.FileComplete, XspConstants.FlagAckRequested, peer.DeviceId,
                    XspCodec.EncodeFileComplete(new FileCompletePayload(transferId, meta.FileId, meta.Sha256))), ct);

                var verFrame = await ctrl.ReadFrameAsync(ct) ?? throw new EndOfStreamException("Missing FileVerified.");
                var ver = XspCodec.DecodeFileVerified(verFrame.Payload);
                if (ver.Status != 0)
                    return new RecipientTransferOutcome(peer.DeviceIdHex, false, false, "Receiver SHA-256 verification failed.");
            }

            await ctrl.WriteFrameAsync(MakeFrame(MessageType.TransferComplete, 0, peer.DeviceId, [.. transferId, 0]), ct);
            OnTransferCompleted?.Invoke(tidHex, peer.DeviceIdHex, true);
            return new RecipientTransferOutcome(peer.DeviceIdHex, true, true, null);
        }
        catch (Exception ex)
        {
            return new RecipientTransferOutcome(peer.DeviceIdHex, false, false, ex.Message);
        }
    }

    private async Task AcceptQuicLoopAsync(QuicListener listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                if (OperatingSystem.IsWindows())
                {
                    var session = await XspTransport.AcceptQuicAsync(listener, ct);
                    _ = Task.Run(async () =>
                    {
                        try { await HandleIncomingSessionAsync(session, ct); }
                        catch (Exception ex) { Console.Error.WriteLine($"[QUIC RX ERROR] {ex.Message}"); }
                    }, ct);
                }
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex) { Console.Error.WriteLine($"[QUIC ACCEPT ERROR] {ex.Message}"); }
        }
    }

    private async Task AcceptTcpLoopAsync(TcpListener listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var session = await XspTransport.AcceptTcpTlsAsync(listener, Identity, ct);
                _ = Task.Run(async () =>
                {
                    try { await HandleIncomingSessionAsync(session, ct); }
                    catch (Exception ex) { Console.Error.WriteLine($"[TCP RX ERROR] {ex.Message}"); }
                }, ct);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex) { Console.Error.WriteLine($"[TCP ACCEPT ERROR] {ex.Message}"); }
        }
    }

    private async Task HandleIncomingSessionAsync(IXspSession session, CancellationToken ct)
    {
        await using (session)
        {
            await using var ctrl = await session.AcceptStreamAsync(ct);
            var replay = new ReplayGuard();

            var helloFrame = await ctrl.ReadFrameAsync(ct);
            if (helloFrame == null || helloFrame.Header.MsgType != MessageType.Hello) return;
            ulong nowMs = (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            replay.ValidateAndRecord(helloFrame.Header.MessageId, helloFrame.Header.TimestampMs, nowMs);

            var peerHello = XspCodec.DecodeHello(helloFrame.Payload);
            VerifyPeerHello(peerHello, helloFrame.Header.SenderDeviceId);

            byte[] peerId = helloFrame.Header.SenderDeviceId;
            string peerIdHex = Convert.ToHexStringLower(peerId);

            var respHello = BuildSignedHello(
                XspConstants.Version1_0,
                RandomNumberGenerator.GetBytes(32),
                RandomNumberGenerator.GetBytes(32));
            await ctrl.WriteFrameAsync(MakeFrame(MessageType.HelloAck, 0, peerId, XspCodec.EncodeHello(respHello)), ct);

            var offerFrame = await ctrl.ReadFrameAsync(ct);
            if (offerFrame == null || offerFrame.Header.MsgType != MessageType.TransferOffer) return;
            replay.ValidateAndRecord(offerFrame.Header.MessageId, offerFrame.Header.TimestampMs,
                (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());

            var offer = XspCodec.DecodeTransferOffer(offerFrame.Payload);
            if (offer.ExpiresAtMs < (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds())
            {
                await ctrl.WriteFrameAsync(MakeFrame(MessageType.TransferReject, 0, peerId,
                    XspCodec.EncodeTransferReject(new TransferRejectPayload(offer.TransferId, 1006, "Offer expired"))), ct);
                return;
            }

            // Validate every path strictly before prompting or touching disk
            var destMap = new Dictionary<uint, (FileOfferEntry Meta, string DestPath)>();
            foreach (var f in offer.Files)
            {
                string dest = PathGuard.ResolveSafeDestination(DownloadDirectory, f.RelativePath);
                destMap[f.FileId] = (f, dest);
            }

            string tidHex = Convert.ToHexStringLower(offer.TransferId);
            bool isTrusted = TrustedDeviceIdsHex.Contains(peerIdHex);
            bool accepted = isTrusted && AutoAcceptTrusted;
            if (!accepted && OnIncomingOfferApproval != null)
            {
                accepted = await OnIncomingOfferApproval(new IncomingTransferPrompt(
                    tidHex, peerIdHex, offer.SenderName, offer.TotalFiles, offer.TotalBytes, offer.Files, isTrusted));
            }
            if (!accepted)
            {
                await ctrl.WriteFrameAsync(MakeFrame(MessageType.TransferReject, 0, peerId,
                    XspCodec.EncodeTransferReject(new TransferRejectPayload(offer.TransferId, 1009, "Rejected by user"))), ct);
                return;
            }

            uint negotiatedChunk = Math.Clamp(offer.PreferredChunkSize, 65536u, 4u * 1024u * 1024u);
            var bitmaps = new ConcurrentDictionary<uint, (ChunkBitmap Bitmap, string PartPath, string StatePath)>();
            var resumeEntries = new List<ResumeFileEntry>();
            long receivedBytes = 0;

            foreach (var (fid, (meta, dest)) in destMap)
            {
                string partPath = dest + ".xsharepart";
                string statePath = dest + ".xsharestate";
                ulong totalChunks = meta.SizeBytes == 0 ? 0 : (meta.SizeBytes + negotiatedChunk - 1) / negotiatedChunk;
                ChunkBitmap bm = new(totalChunks);

                if (File.Exists(statePath) && File.Exists(partPath))
                {
                    var loaded = JsonSerializer.Deserialize<ResumeJournalState>(await File.ReadAllTextAsync(statePath, ct));
                    if (loaded != null && loaded.ExpectedSha256Hex == Convert.ToHexStringLower(meta.Sha256))
                    {
                        bm = loaded.Bitmap;
                        ulong doneChunks = bm.CompletedCount();
                        ulong confirmed = Math.Min(meta.SizeBytes, doneChunks * negotiatedChunk);
                        receivedBytes += (long)confirmed;
                        resumeEntries.Add(new ResumeFileEntry(fid, confirmed, bm.Bytes));
                    }
                }
                bitmaps[fid] = (bm, partPath, statePath);
            }

            await ctrl.WriteFrameAsync(MakeFrame(MessageType.TransferAccept, 0, peerId,
                XspCodec.EncodeTransferAccept(new TransferAcceptPayload(offer.TransferId, negotiatedChunk, 8, resumeEntries))), ct);

            var fileLocks = new ConcurrentDictionary<uint, SemaphoreSlim>();
            var started = DateTimeOffset.UtcNow;

            async Task<XspFrame> HandleChunkAsync(DataChunkPayload chunk)
            {
                var fl = fileLocks.GetOrAdd(chunk.FileId, _ => new SemaphoreSlim(1, 1));
                await fl.WaitAsync(ct);
                try
                {
                    var (bm, partPath, statePath) = bitmaps[chunk.FileId];
                    ChunkAckStatus status;
                    if (bm.IsSet(chunk.ChunkIndex))
                    {
                        status = ChunkAckStatus.DuplicateIgnored;
                    }
                    else
                    {
                        byte[] actualHash = SHA256.HashData(chunk.Data.Span);
                        if (!actualHash.AsSpan().SequenceEqual(chunk.ChunkSha256))
                        {
                            status = ChunkAckStatus.HashMismatchRetry;
                        }
                        else
                        {
                            Directory.CreateDirectory(Path.GetDirectoryName(partPath)!);
                            using (var handle = File.OpenHandle(partPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.ReadWrite, FileOptions.Asynchronous | FileOptions.RandomAccess))
                            {
                                await RandomAccess.WriteAsync(handle, chunk.Data, (long)chunk.Offset, ct);
                            }
                            bm.Mark(chunk.ChunkIndex);
                            var meta = destMap[chunk.FileId].Meta;
                            var st = new ResumeJournalState
                            {
                                TransferIdHex = tidHex,
                                FileId = chunk.FileId,
                                ExpectedSha256Hex = Convert.ToHexStringLower(meta.Sha256),
                                SizeBytes = meta.SizeBytes,
                                ChunkSize = negotiatedChunk,
                                Bitmap = bm
                            };
                            await File.WriteAllTextAsync(statePath, JsonSerializer.Serialize(st), ct);
                            long nowB = Interlocked.Add(ref receivedBytes, chunk.Data.Length);
                            double elapsed = Math.Max(0.001, (DateTimeOffset.UtcNow - started).TotalSeconds);
                            OnProgress?.Invoke(new TransferProgressSnapshot(
                                tidHex, peerIdHex, offer.SenderName, meta.RelativePath,
                                (ulong)nowB, offer.TotalBytes, nowB / elapsed, "Receiving"));
                            status = ChunkAckStatus.Accepted;
                        }
                    }
                    return MakeFrame(MessageType.ChunkAck, 0, peerId,
                        XspCodec.EncodeChunkAck(new ChunkAckPayload(chunk.TransferId, chunk.FileId, chunk.ChunkIndex, status, 16)));
                }
                finally
                {
                    fl.Release();
                }
            }

            using var dataCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            Task? parallelAcceptTask = null;
            if (session.SupportsParallelStreams)
            {
                parallelAcceptTask = Task.Run(async () =>
                {
                    while (!dataCts.Token.IsCancellationRequested)
                    {
                        try
                        {
                            var ds = await session.AcceptStreamAsync(dataCts.Token);
                            _ = Task.Run(async () =>
                            {
                                await using (ds)
                                {
                                    while (await ds.ReadFrameAsync(dataCts.Token) is { } df)
                                    {
                                        replay.ValidateAndRecord(df.Header.MessageId, df.Header.TimestampMs,
                                            (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
                                        if (df.Header.MsgType == MessageType.DataChunk)
                                        {
                                            var ack = await HandleChunkAsync(XspCodec.DecodeDataChunk(df.Payload));
                                            await ds.WriteFrameAsync(ack, dataCts.Token);
                                        }
                                    }
                                }
                            }, dataCts.Token);
                        }
                        catch { break; }
                    }
                }, dataCts.Token);
            }

            while (await ctrl.ReadFrameAsync(ct) is { } frame)
            {
                replay.ValidateAndRecord(frame.Header.MessageId, frame.Header.TimestampMs,
                    (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());

                if (frame.Header.MsgType == MessageType.DataChunk)
                {
                    var ack = await HandleChunkAsync(XspCodec.DecodeDataChunk(frame.Payload));
                    await ctrl.WriteFrameAsync(ack, ct);
                }
                else if (frame.Header.MsgType == MessageType.FileComplete)
                {
                    var fc = XspCodec.DecodeFileComplete(frame.Payload);
                    var (_, partPath, statePath) = bitmaps[fc.FileId];
                    var (_, destPath) = destMap[fc.FileId];
                    if (!File.Exists(partPath))
                    {
                        Directory.CreateDirectory(Path.GetDirectoryName(partPath)!);
                        await File.WriteAllBytesAsync(partPath, [], ct);
                    }
                    byte[] actualSha = await ComputeFileSha256Async(partPath, ct);
                    byte status = actualSha.AsSpan().SequenceEqual(fc.ExpectedSha256) ? (byte)0 : (byte)1;
                    if (status == 0)
                    {
                        Directory.CreateDirectory(Path.GetDirectoryName(destPath)!);
                        File.Move(partPath, destPath, overwrite: true);
                        if (File.Exists(statePath)) File.Delete(statePath);
                    }
                    await ctrl.WriteFrameAsync(MakeFrame(MessageType.FileVerified, 0, peerId,
                        XspCodec.EncodeFileVerified(new FileVerifiedPayload(fc.TransferId, fc.FileId, status, actualSha))), ct);
                }
                else if (frame.Header.MsgType == MessageType.TransferComplete)
                {
                    OnTransferCompleted?.Invoke(tidHex, peerIdHex, true);
                    break;
                }
            }

            await dataCts.CancelAsync();
            if (parallelAcceptTask != null) try { await parallelAcceptTask; } catch { }
        }
    }

    private async Task PerformClientHandshakeAsync(IXspStream ctrl, byte[] peerId, CancellationToken ct)
    {
        var hello = BuildSignedHello(
            0,
            RandomNumberGenerator.GetBytes(32),
            RandomNumberGenerator.GetBytes(32));
        await ctrl.WriteFrameAsync(MakeFrame(MessageType.Hello, XspConstants.FlagAckRequested, peerId, XspCodec.EncodeHello(hello)), ct);
        var ack = await ctrl.ReadFrameAsync(ct) ?? throw new EndOfStreamException("Missing HelloAck.");
        if (ack.Header.MsgType != MessageType.HelloAck)
            throw new InvalidDataException("Expected HelloAck.");
        VerifyPeerHello(XspCodec.DecodeHello(ack.Payload), ack.Header.SenderDeviceId);
    }

    private HelloPayload BuildSignedHello(ushort selectedVersion, byte[] nonce32, byte[] x25519Pub32)
    {
        byte[] transcript = BuildHelloTranscript(XspConstants.Version1_0, XspConstants.Version1_0, nonce32, x25519Pub32);
        byte[] sig = Identity.SignHelloTranscript(transcript);
        return new HelloPayload(
            XspConstants.Version1_0, XspConstants.Version1_0, selectedVersion,
            XspConstants.TransportQuicLan | XspConstants.TransportTcpTls,
            8, XspConstants.DefaultChunkSize,
            nonce32, x25519Pub32, Identity.PublicKey32, sig);
    }

    private static void VerifyPeerHello(HelloPayload hello, byte[] senderDeviceId)
    {
        byte[] derived = SHA256.HashData(hello.Ed25519Pubkey32)[..16];
        if (!derived.AsSpan().SequenceEqual(senderDeviceId))
            throw new SecurityException("Peer device ID does not match Ed25519 public key.");
        byte[] transcript = BuildHelloTranscript(hello.MinVersion, hello.MaxVersion, hello.Nonce32, hello.X25519Ephemeral32);
        if (!Ed25519.Verify(hello.Ed25519Pubkey32, transcript, hello.Signature64))
            throw new SecurityException("Peer Hello Ed25519 signature verification failed.");
    }

    private static byte[] BuildHelloTranscript(ushort minVersion, ushort maxVersion, byte[] nonce32, byte[] x25519Pub32)
    {
        byte[] buf = new byte[10 + 4 + 32 + 32];
        "XSP1-HELLO"u8.CopyTo(buf);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(10, 2), minVersion);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(12, 2), maxVersion);
        nonce32.AsSpan(0, 32).CopyTo(buf.AsSpan(14, 32));
        x25519Pub32.AsSpan(0, 32).CopyTo(buf.AsSpan(46, 32));
        return buf;
    }

    private XspFrame MakeFrame(MessageType type, ushort flags, byte[] receiverId, byte[] payload) =>
        new(new XspHeader(
            XspConstants.Version1_0, type, flags, 0,
            RandomNumberGenerator.GetBytes(16),
            Identity.DeviceId, receiverId,
            (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            (uint)payload.Length), payload);

    public static async Task<byte[]> ComputeFileSha256Async(string path, CancellationToken ct = default)
    {
        await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 256 * 1024, useAsync: true);
        return await SHA256.HashDataAsync(fs, ct);
    }

    private static async Task<List<(string DiskPath, FileOfferEntry Meta)>> BuildManifestAsync(IReadOnlyList<string> paths, CancellationToken ct)
    {
        var list = new List<(string, FileOfferEntry)>();
        uint nextId = 0;

        async Task AddFileAsync(string disk, string rel)
        {
            var fi = new FileInfo(disk);
            byte[] sha = await ComputeFileSha256Async(disk, ct);
            ulong mtime = (ulong)new DateTimeOffset(fi.LastWriteTimeUtc).ToUnixTimeMilliseconds();
            list.Add((disk, new FileOfferEntry(nextId++, (ulong)fi.Length, mtime, false, sha, rel, "application/octet-stream")));
        }

        foreach (string p in paths)
        {
            if (Directory.Exists(p))
            {
                string rootName = Path.GetFileName(p.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
                foreach (string file in Directory.EnumerateFiles(p, "*", SearchOption.AllDirectories))
                {
                    string sub = Path.GetRelativePath(p, file).Replace('\\', '/');
                    await AddFileAsync(file, $"{rootName}/{sub}");
                }
            }
            else if (File.Exists(p))
            {
                await AddFileAsync(p, Path.GetFileName(p));
            }
            else
            {
                throw new FileNotFoundException("Selected path does not exist.", p);
            }
        }
        return list;
    }

    public async ValueTask DisposeAsync()
    {
        if (_cts != null) await _cts.CancelAsync();
        if (_discovery != null) await _discovery.DisposeAsync();
        if (_quicListener != null) await _quicListener.DisposeAsync();
        _tcpListener?.Stop();
        _memoryBudget.Dispose();
    }
}
