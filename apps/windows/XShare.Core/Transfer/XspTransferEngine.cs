using System.Collections.Concurrent;
using System.Net;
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

public sealed record ConnectedPeerSession(
    DiscoveredPeer Peer,
    string SasCode,
    string TransportLabel);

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
    private string _deviceName;
    private string _pairingPin = PinPairing.GeneratePin4Digit();
    public DeviceIdentity Identity { get; }
    public string PairingPin => _pairingPin;
    public bool RequirePinForIncoming { get; set; } = true;
    public IBleGattTransportBridge? BleBridge { get; set; }
    public event Action<string>? OnPairingPinChanged;
    private readonly ConcurrentDictionary<string, byte> _pinVerifiedPeersHex = new(StringComparer.OrdinalIgnoreCase);
    private (SemaphoreSlim Lock, IXspStream Ctrl, string PeerIdHex)? _activeBleControl;
    public string DeviceName
    {
        get => _deviceName;
        set
        {
            _deviceName = value;
            if (_discovery != null) _discovery.DeviceName = value;
        }
    }
    public string DownloadDirectory { get; set; }
    public bool AutoAcceptTrusted { get; set; }
    public HashSet<string> TrustedDeviceIdsHex { get; } = new(StringComparer.OrdinalIgnoreCase);

    private QuicListener? _quicListener;
    private TcpListener? _tcpListener;
    private UdpDiscoveryHost? _discovery;
    private CancellationTokenSource? _cts;
    private readonly SemaphoreSlim _connectLock = new(1, 1);
    private CancellationTokenSource? _activeConnCts;
    private ConnectedPeerSession? _connectedPeer;
    private readonly ConcurrentDictionary<string, bool> _pausedTransfers = new();
    private readonly ConcurrentDictionary<string, CancellationTokenSource> _activeCts = new();
    private readonly SemaphoreSlim _memoryBudget = new(32, 32); // Caps RAM across recipients (32 chunks max in flight)

    public ushort QuicPort { get; private set; }
    public ushort TcpPort { get; private set; }
    public UdpDiscoveryHost Discovery => _discovery ?? throw new InvalidOperationException("Engine not started.");
    public ConnectedPeerSession? ConnectedPeer => _connectedPeer;

    /// <summary>
    /// Required user approval callback; defaults to explicit rejection if unset (no silent auto-accept).
    /// </summary>
    public Func<IncomingTransferPrompt, Task<bool>>? OnIncomingOfferApproval { get; set; }
    public event Action<TransferProgressSnapshot>? OnProgress;
    public event Action<string, string, bool>? OnTransferCompleted;
    public event Action<DiscoveredPeer, string, string>? OnPeerConnected;
    public event Action<string, string>? OnPeerDisconnected;

    public XspTransferEngine(DeviceIdentity identity, string deviceName, string downloadDirectory)
    {
        Identity = identity;
        _deviceName = deviceName;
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

    public string RegeneratePairingPin()
    {
        _pairingPin = PinPairing.GeneratePin4Digit();
        _pinVerifiedPeersHex.Clear();
        OnPairingPinChanged?.Invoke(_pairingPin);
        return _pairingPin;
    }

    public void SetPairingPin(string pin4Digit)
    {
        if (!PinPairing.IsValidPin4Digit(pin4Digit))
            throw new ArgumentException("Pairing PIN must be exactly 4 digits.", nameof(pin4Digit));
        _pairingPin = pin4Digit;
        _pinVerifiedPeersHex.Clear();
        OnPairingPinChanged?.Invoke(_pairingPin);
    }

    public Task AcceptIncomingExternalSessionAsync(IXspSession session)
    {
        var token = _cts?.Token ?? CancellationToken.None;
        return Task.Run(async () =>
        {
            try { await HandleIncomingSessionAsync(session, token); }
            catch (Exception ex) { Console.Error.WriteLine($"[BLE RX ERROR] {ex.Message}"); }
        }, token);
    }

    /// <summary>
    /// Establishes a single static verified XSP v1.0 connection requiring the responder's 4-digit PIN.
    /// Supports both Wi-Fi QUIC/TCP+TLS and offline BLE GATT when Wi-Fi is disabled.
    /// </summary>
    public async Task<ConnectedPeerSession> ConnectToPeerAsync(
        DiscoveredPeer peer,
        string pin4Digit,
        bool preferQuic = true,
        CancellationToken ct = default)
    {
        if (!PinPairing.IsValidPin4Digit(pin4Digit))
            throw new ArgumentException("Enter the 4-digit PIN shown on the other device.", nameof(pin4Digit));

        if (_discovery != null && _discovery.IsSelfPeer(peer.DeviceId, peer.DeviceIdHex, peer.Address, peer.QuicPort, peer.TcpPort))
            throw new InvalidOperationException("Cannot connect to your own device.");

        await _connectLock.WaitAsync(ct);
        try
        {
            await DisconnectPeerLockedAsync(emitEvent: true);

            bool tryQuic = preferQuic;
            while (true)
            {
                IXspSession session = await ConnectTransportSessionAsync(peer, tryQuic, ct);
                IXspStream? ctrl = null;
                try
                {
                    ctrl = await session.OpenStreamAsync(ct);
                    var (actualId, sasCode, sharedSecret, clientNonce, serverNonce) =
                        await PerformClientHandshakeAsync(ctrl, peer.DeviceId, ct);

                    byte[] pairingId = RandomNumberGenerator.GetBytes(16);
                    byte[] initNonce = RandomNumberGenerator.GetBytes(32);
                    byte[] commitment = PinPairing.ComputePinCommitment(sharedSecret, clientNonce, serverNonce, pin4Digit);
                    byte[] sig = PinPairing.SignPairRequest(Identity, pairingId, commitment, initNonce);
                    var pairReq = new PairRequestPayload(pairingId, commitment, initNonce, sig);
                    await ctrl.WriteFrameAsync(
                        MakeFrame(MessageType.PairRequest, XspConstants.FlagAckRequested, actualId, XspCodec.EncodePairRequest(pairReq)),
                        ct);

                    using var pinCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    pinCts.CancelAfter(TimeSpan.FromSeconds(15));
                    var pairResp = await ctrl.ReadFrameAsync(pinCts.Token)
                        ?? throw new EndOfStreamException("Connection closed awaiting 4-digit PIN response.");
                    if (pairResp.Header.MsgType != MessageType.PairComplete)
                        throw new InvalidDataException("Expected PairComplete response.");
                    var pc = XspCodec.DecodePairComplete(pairResp.Payload);
                    if (!pc.PairingId.AsSpan().SequenceEqual(pairingId) || pc.Status != 0)
                        throw new UnauthorizedAccessException("Incorrect 4-digit PIN.");

                    byte[] pingPayload = RandomNumberGenerator.GetBytes(8);
                    await ctrl.WriteFrameAsync(MakeFrame(MessageType.Ping, XspConstants.FlagAckRequested, actualId, pingPayload), ct);
                    using var pingCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    pingCts.CancelAfter(TimeSpan.FromSeconds(8));
                    var pong = await ctrl.ReadFrameAsync(pingCts.Token) ?? throw new EndOfStreamException("Connection closed awaiting Pong.");
                    if (pong.Header.MsgType != MessageType.Pong || !pong.Payload.AsSpan().SequenceEqual(pingPayload))
                        throw new InvalidDataException("Invalid Ping/Pong keepalive handshake.");

                    string actualHex = Convert.ToHexStringLower(actualId);
                    _pinVerifiedPeersHex[actualHex] = 1;
                    TrustedDeviceIdsHex.Add(actualHex);

                    var remoteIp = session.RemoteEndPoint?.Address ?? peer.Address;
                    var updatedPeer = peer with
                    {
                        DeviceId = actualId,
                        DeviceIdHex = actualHex,
                        Address = remoteIp,
                        Trusted = true,
                        LastSeenMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                        IsVerified = true,
                        BleAddress = session.BleAddress ?? peer.BleAddress
                    };
                    _discovery?.PromoteVerifiedPeer(updatedPeer, peer.DeviceIdHex);
                    if (_discovery != null && _discovery.TryGetPeer(actualHex, out var stored) && stored != null)
                        updatedPeer = stored;

                    var connInfo = new ConnectedPeerSession(updatedPeer, sasCode, session.TransportLabel);
                    var keepaliveCts = new CancellationTokenSource();
                    _activeConnCts = keepaliveCts;
                    _connectedPeer = connInfo;

                    SemaphoreSlim? bleLock = session.BleAddress != null ? new SemaphoreSlim(1, 1) : null;
                    if (bleLock != null)
                        _activeBleControl = (bleLock, ctrl, actualHex);

                    _ = RunConnectedKeepaliveAsync(session, ctrl, bleLock, actualId, actualHex, keepaliveCts);
                    OnPeerConnected?.Invoke(updatedPeer, sasCode, session.TransportLabel);
                    return connInfo;
                }
                catch (Exception ex) when (tryQuic &&
                                           session.TransportLabel.Contains("QUIC", StringComparison.OrdinalIgnoreCase) &&
                                           ex is not UnauthorizedAccessException &&
                                           peer.TcpPort > 0 &&
                                           !ct.IsCancellationRequested)
                {
                    if (ctrl != null) try { await ctrl.DisposeAsync(); } catch { }
                    try { await session.DisposeAsync(); } catch { }
                    tryQuic = false;
                }
                catch
                {
                    if (ctrl != null) try { await ctrl.DisposeAsync(); } catch { }
                    try { await session.DisposeAsync(); } catch { }
                    throw;
                }
            }
        }
        finally
        {
            _connectLock.Release();
        }
    }

    private async Task<IXspSession> ConnectTransportSessionAsync(DiscoveredPeer peer, bool preferQuic, CancellationToken ct)
    {
        bool hasRoutableIp = !peer.Address.Equals(IPAddress.Any) &&
                             !peer.Address.Equals(IPAddress.None) &&
                             (peer.QuicPort > 0 || peer.TcpPort > 0);
        if (hasRoutableIp)
        {
            try
            {
                return await XspTransport.ConnectBestAsync(peer.Address, peer.QuicPort, peer.TcpPort, preferQuic, ct);
            }
            catch when (!string.IsNullOrEmpty(peer.BleAddress) && BleBridge != null)
            {
                // Fall back seamlessly to offline BLE GATT if LAN sockets are unreachable.
            }
        }

        if (!string.IsNullOrEmpty(peer.BleAddress) && BleBridge != null)
            return await BleBridge.ConnectClientAsync(peer.BleAddress, ct);

        throw new IOException("No reachable Wi-Fi IP or Bluetooth BLE GATT endpoint for this device.");
    }

    public async Task DisconnectPeerAsync()
    {
        await _connectLock.WaitAsync();
        try
        {
            await DisconnectPeerLockedAsync(emitEvent: true);
        }
        finally
        {
            _connectLock.Release();
        }
    }

    private async Task DisconnectPeerLockedAsync(bool emitEvent)
    {
        var prevPeer = _connectedPeer;
        _connectedPeer = null;
        _activeBleControl = null;
        var prevCts = _activeConnCts;
        _activeConnCts = null;
        if (prevCts != null)
        {
            try { await prevCts.CancelAsync(); } catch { }
            prevCts.Dispose();
        }
        if (emitEvent && prevPeer != null)
            OnPeerDisconnected?.Invoke(prevPeer.Peer.DeviceIdHex, "Disconnected by user");
    }

    private async Task RunConnectedKeepaliveAsync(
        IXspSession session,
        IXspStream ctrl,
        SemaphoreSlim? bleLock,
        byte[] peerId,
        string peerIdHex,
        CancellationTokenSource keepaliveCts)
    {
        try
        {
            await using (session)
            await using (ctrl)
            {
                var token = keepaliveCts.Token;
                while (!token.IsCancellationRequested)
                {
                    await Task.Delay(TimeSpan.FromSeconds(12), token);
                    if (bleLock != null && !bleLock.Wait(0))
                        continue; // Skip keepalive tick while BLE file transfer holds control stream
                    try
                    {
                        byte[] nonce = RandomNumberGenerator.GetBytes(8);
                        await ctrl.WriteFrameAsync(MakeFrame(MessageType.Ping, XspConstants.FlagAckRequested, peerId, nonce), token);
                        using var respCts = CancellationTokenSource.CreateLinkedTokenSource(token);
                        respCts.CancelAfter(TimeSpan.FromSeconds(8));
                        var pong = await ctrl.ReadFrameAsync(respCts.Token);
                        if (pong == null || pong.Header.MsgType != MessageType.Pong || !pong.Payload.AsSpan().SequenceEqual(nonce))
                            break;
                    }
                    finally
                    {
                        bleLock?.Release();
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch { }

        if (!keepaliveCts.IsCancellationRequested &&
            _connectedPeer?.Peer.DeviceIdHex.Equals(peerIdHex, StringComparison.OrdinalIgnoreCase) == true &&
            ReferenceEquals(_activeConnCts, keepaliveCts))
        {
            _connectedPeer = null;
            _activeBleControl = null;
            _activeConnCts = null;
            OnPeerDisconnected?.Invoke(peerIdHex, "Connection lost");
        }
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
            var bleActive = _activeBleControl;
            if (bleActive.HasValue && bleActive.Value.PeerIdHex.Equals(peer.DeviceIdHex, StringComparison.OrdinalIgnoreCase))
            {
                await bleActive.Value.Lock.WaitAsync(ct);
                try
                {
                    return await SendOverControlStreamAsync(
                        null, bleActive.Value.Ctrl, peer, transferId, tidHex, manifest,
                        Math.Min(preferredChunkSize, 65536u), 1, ct);
                }
                finally
                {
                    bleActive.Value.Lock.Release();
                }
            }

            for (int attempt = 0; attempt < 2; attempt++)
            {
                bool useQuicAttempt = preferQuic && attempt == 0;
                await using var session = await ConnectTransportSessionAsync(peer, useQuicAttempt, ct);
                bool isQuicSession = session.TransportLabel.Contains("QUIC", StringComparison.OrdinalIgnoreCase);
                await using var ctrl = await session.OpenStreamAsync(ct);
                try
                {
                    await PerformClientHandshakeAsync(ctrl, peer.DeviceId, ct);
                    uint chunkSz = session.BleAddress != null ? Math.Min(preferredChunkSize, 65536u) : preferredChunkSize;
                    var outcome = await SendOverControlStreamAsync(
                        session, ctrl, peer, transferId, tidHex, manifest, chunkSz, maxStreams, ct);

                    if (!outcome.Success &&
                        isQuicSession &&
                        preferQuic &&
                        peer.TcpPort > 0 &&
                        !ct.IsCancellationRequested &&
                        outcome.ErrorMessage is { } msg &&
                        (msg.Contains("QUIC", StringComparison.OrdinalIgnoreCase) ||
                         msg.Contains("abort", StringComparison.OrdinalIgnoreCase) ||
                         msg.Contains("reset", StringComparison.OrdinalIgnoreCase) ||
                         msg.Contains("closed", StringComparison.OrdinalIgnoreCase)))
                    {
                        continue; // Seamless fallback to TCP + TLS 1.3 if peer QUIC aborts mid-transfer
                    }
                    return outcome;
                }
                catch when (isQuicSession && preferQuic && peer.TcpPort > 0 && !ct.IsCancellationRequested)
                {
                    // Seamless fallback to TCP + TLS 1.3 if QUIC handshake/stream aborts
                }
            }
            return new RecipientTransferOutcome(peer.DeviceIdHex, false, false, "Transfer failed after QUIC and TCP+TLS attempts.");
        }
        catch (Exception ex)
        {
            return new RecipientTransferOutcome(peer.DeviceIdHex, false, false, ex.Message);
        }
    }

    private async Task<RecipientTransferOutcome> SendOverControlStreamAsync(
        IXspSession? session,
        IXspStream ctrl,
        DiscoveredPeer peer,
        byte[] transferId,
        string tidHex,
        List<(string DiskPath, FileOfferEntry Meta)> manifest,
        uint preferredChunkSize,
        int maxStreams,
        CancellationToken ct)
    {
        try
        {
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
            int streamCount = session != null && session.SupportsParallelStreams ? Math.Clamp((int)accept.MaxParallelStreams, 1, maxStreams) : 1;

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

                if (streamCount > 1 && pendingChunks.Count > 1 && session != null)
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

            var (ecPriv, ecPub) = X25519.GenerateKeyPair();
            byte[] respNonce = RandomNumberGenerator.GetBytes(32);
            var respHello = BuildSignedHello(
                XspConstants.Version1_0,
                respNonce,
                ecPub);
            byte[] shared = X25519.ComputeSharedSecret(ecPriv, peerHello.X25519Ephemeral32);
            string sasCode = SasPairing.DeriveSasCode(shared, peerHello.Nonce32, respNonce, peerId, Identity.DeviceId);
            await ctrl.WriteFrameAsync(MakeFrame(MessageType.HelloAck, 0, peerId, XspCodec.EncodeHello(respHello)), ct);

            XspFrame? offerFrame = null;
            bool wasConnectedPing = false;
            bool isBlePersistent = !string.IsNullOrEmpty(session.BleAddress);
            bool pinVerified = !RequirePinForIncoming || _pinVerifiedPeersHex.ContainsKey(peerIdHex);

            while (!ct.IsCancellationRequested)
            {
            offerFrame = null;
            while (!ct.IsCancellationRequested)
            {
                var nextFrame = await ctrl.ReadFrameAsync(ct);
                if (nextFrame == null)
                {
                    if (wasConnectedPing)
                        OnPeerDisconnected?.Invoke(peerIdHex, "Peer closed connection");
                    return;
                }
                replay.ValidateAndRecord(nextFrame.Header.MessageId, nextFrame.Header.TimestampMs,
                    (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());

                if (nextFrame.Header.MsgType == MessageType.PairRequest)
                {
                    var req = XspCodec.DecodePairRequest(nextFrame.Payload);
                    bool validSig = PinPairing.VerifyPairRequestSignature(
                        peerHello.Ed25519Pubkey32, req.PairingId, req.SasCommitmentSha256, req.InitiatorNonce, req.Signature);
                    byte[] expectedCommit = PinPairing.ComputePinCommitment(shared, peerHello.Nonce32, respNonce, _pairingPin);
                    bool matched = validSig && CryptographicOperations.FixedTimeEquals(expectedCommit, req.SasCommitmentSha256);

                    await ctrl.WriteFrameAsync(MakeFrame(MessageType.PairComplete, 0, peerId,
                        XspCodec.EncodePairComplete(new PairCompletePayload(req.PairingId, matched ? (byte)0 : (byte)1, matched))), ct);
                    if (!matched)
                    {
                        await Task.Delay(60, ct);
                        return;
                    }
                    pinVerified = true;
                    _pinVerifiedPeersHex[peerIdHex] = 1;
                    TrustedDeviceIdsHex.Add(peerIdHex);
                    continue;
                }

                if (nextFrame.Header.MsgType == MessageType.Ping)
                {
                    if (!pinVerified)
                    {
                        await ctrl.WriteFrameAsync(MakeFrame(MessageType.Error, 0, peerId,
                            XspCodec.EncodeError(new ErrorPayload(1007, true, "4-digit PIN pairing required"))), ct);
                        return;
                    }
                    await ctrl.WriteFrameAsync(MakeFrame(MessageType.Pong, 0, peerId, nextFrame.Payload), ct);
                    if (!wasConnectedPing && !peerId.AsSpan().SequenceEqual(Identity.DeviceId))
                    {
                        wasConnectedPing = true;
                        var remoteIp = session.RemoteEndPoint?.Address ?? System.Net.IPAddress.None;
                        DiscoveredPeer? peerObj = null;
                        if (_discovery != null)
                        {
                            if (!_discovery.TryGetPeer(peerIdHex, out peerObj) || peerObj == null)
                            {
                                string label = session.BleAddress != null
                                    ? $"BLE Peer ({session.BleAddress[..Math.Min(8, session.BleAddress.Length)]})"
                                    : $"Peer ({remoteIp})";
                                peerObj = new DiscoveredPeer(
                                    peerId, peerIdHex, label, "XShare Device", OsType.Unknown,
                                    remoteIp, 48555, 48556, 8, XspConstants.DefaultChunkSize,
                                    DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), true, true, session.BleAddress);
                            }
                            else if (session.BleAddress != null && string.IsNullOrEmpty(peerObj.BleAddress))
                            {
                                peerObj = peerObj with { BleAddress = session.BleAddress };
                            }
                            _discovery.PromoteVerifiedPeer(peerObj);
                            if (_discovery.TryGetPeer(peerIdHex, out var latest) && latest != null)
                                peerObj = latest;
                        }
                        else
                        {
                            peerObj = new DiscoveredPeer(
                                peerId, peerIdHex, $"Peer ({remoteIp})", "XShare Device", OsType.Unknown,
                                remoteIp, 48555, 48556, 8, XspConstants.DefaultChunkSize,
                                DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), true, true, session.BleAddress);
                        }
                        if (_connectedPeer == null)
                            _connectedPeer = new ConnectedPeerSession(peerObj, sasCode, session.TransportLabel);
                        OnPeerConnected?.Invoke(peerObj, sasCode, session.TransportLabel);
                    }
                    continue;
                }
                if (nextFrame.Header.MsgType == MessageType.TransferOffer)
                {
                    if (!pinVerified)
                    {
                        var badOffer = XspCodec.DecodeTransferOffer(nextFrame.Payload);
                        await ctrl.WriteFrameAsync(MakeFrame(MessageType.TransferReject, 0, peerId,
                            XspCodec.EncodeTransferReject(new TransferRejectPayload(badOffer.TransferId, 1007, "4-digit PIN pairing required"))), ct);
                        return;
                    }
                    offerFrame = nextFrame;
                    break;
                }
                return;
            }
            if (offerFrame == null) return;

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
            if (!isBlePersistent) break;
            }
        }
    }

    private async Task<(byte[] ActualPeerId, string SasCode, byte[] SharedSecret, byte[] ClientNonce, byte[] ServerNonce)> PerformClientHandshakeAsync(
        IXspStream ctrl,
        byte[] peerId,
        CancellationToken ct)
    {
        var (ecPriv, ecPub) = X25519.GenerateKeyPair();
        byte[] clientNonce = RandomNumberGenerator.GetBytes(32);
        var hello = BuildSignedHello(0, clientNonce, ecPub);
        await ctrl.WriteFrameAsync(MakeFrame(MessageType.Hello, XspConstants.FlagAckRequested, peerId, XspCodec.EncodeHello(hello)), ct);
        var ack = await ctrl.ReadFrameAsync(ct) ?? throw new EndOfStreamException("Missing HelloAck.");
        if (ack.Header.MsgType != MessageType.HelloAck)
            throw new InvalidDataException("Expected HelloAck.");
        var ackHello = XspCodec.DecodeHello(ack.Payload);
        VerifyPeerHello(ackHello, ack.Header.SenderDeviceId);
        if (ack.Header.SenderDeviceId.AsSpan().SequenceEqual(Identity.DeviceId))
            throw new InvalidOperationException("Cannot connect to your own device.");
        byte[] shared = X25519.ComputeSharedSecret(ecPriv, ackHello.X25519Ephemeral32);
        string sas = SasPairing.DeriveSasCode(shared, clientNonce, ackHello.Nonce32, Identity.DeviceId, ack.Header.SenderDeviceId);
        return (ack.Header.SenderDeviceId, sas, shared, clientNonce, ackHello.Nonce32);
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
        await DisconnectPeerLockedAsync(emitEvent: false);
        if (_cts != null) await _cts.CancelAsync();
        if (_discovery != null) await _discovery.DisposeAsync();
        if (_quicListener != null) await _quicListener.DisposeAsync();
        _tcpListener?.Stop();
        _connectLock.Dispose();
        _memoryBudget.Dispose();
    }
}
