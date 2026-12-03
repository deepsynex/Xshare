using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using XShare.Core.Protocol;
using XShare.Core.Security;

namespace XShare.Core.Discovery;

public sealed record DiscoveredPeer(
    byte[] DeviceId,
    string DeviceIdHex,
    string DeviceName,
    string DeviceModel,
    OsType OsType,
    IPAddress Address,
    ushort QuicPort,
    ushort TcpPort,
    ushort MaxStreams,
    uint MaxChunkSize,
    long LastSeenMs,
    bool Trusted);

public sealed class UdpDiscoveryHost : IAsyncDisposable
{
    public const int DefaultDiscoveryPort = 48554;
    private static readonly IPAddress MulticastGroup = IPAddress.Parse("239.255.78.83");

    private readonly UdpClient _udp;
    private readonly DeviceIdentity _identity;
    private readonly string _deviceName;
    private readonly string _deviceModel;
    private readonly ushort _quicPort;
    private readonly ushort _tcpPort;
    private readonly ConcurrentDictionary<string, DiscoveredPeer> _peers = new();
    private CancellationTokenSource? _cts;
    private Task? _recvTask;
    private Task? _announceTask;

    public event Action<DiscoveredPeer>? PeerUpdated;
    public bool Discoverable { get; set; } = true;

    public UdpDiscoveryHost(
        DeviceIdentity identity,
        string deviceName,
        string deviceModel,
        ushort quicPort,
        ushort tcpPort,
        int discoveryPort = DefaultDiscoveryPort)
    {
        _identity = identity;
        _deviceName = deviceName;
        _deviceModel = deviceModel;
        _quicPort = quicPort;
        _tcpPort = tcpPort;

        _udp = new UdpClient(AddressFamily.InterNetwork);
        _udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        _udp.EnableBroadcast = true;
        _udp.Client.Bind(new IPEndPoint(IPAddress.Any, discoveryPort));
        try
        {
            foreach (var ni in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) continue;
                foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                {
                    if (ua.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(ua.Address))
                    {
                        try { _udp.JoinMulticastGroup(MulticastGroup, ua.Address); } catch { }
                    }
                }
            }
        }
        catch
        {
            try { _udp.JoinMulticastGroup(MulticastGroup); } catch { }
        }
    }

    public IReadOnlyList<DiscoveredPeer> SnapshotPeers() =>
        _peers.Values.OrderByDescending(p => p.LastSeenMs).ToList();

    public void InjectDirectPeer(DiscoveredPeer peer)
    {
        _peers[peer.DeviceIdHex] = peer;
        PeerUpdated?.Invoke(peer);
    }

    public void Start()
    {
        if (_cts != null) return;
        _cts = new CancellationTokenSource();
        _recvTask = Task.Run(() => ReceiveLoopAsync(_cts.Token));
        _announceTask = Task.Run(() => AnnounceLoopAsync(_cts.Token));
    }

    public async Task AnnounceOnceAsync(CancellationToken ct = default)
    {
        if (!Discoverable) return;
        var ann = new DiscoveryAnnouncePayload(
            OsType.Windows,
            XspConstants.TransportQuicLan | XspConstants.TransportTcpTls,
            _quicPort,
            _tcpPort,
            8,
            XspConstants.DefaultChunkSize,
            _identity.PublicKey32,
            _deviceName,
            _deviceModel);
        var hdr = new XspHeader(
            XspConstants.Version1_0,
            MessageType.DiscoveryAnnounce,
            0,
            0,
            RandomNumberGenerator.GetBytes(16),
            _identity.DeviceId,
            new byte[16],
            (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            0);
        byte[] bytes = new XspFrame(hdr, XspCodec.EncodeDiscoveryAnnounce(ann)).Encode();
        try
        {
            await _udp.SendAsync(bytes, new IPEndPoint(MulticastGroup, DefaultDiscoveryPort), ct);
            await _udp.SendAsync(bytes, new IPEndPoint(IPAddress.Broadcast, DefaultDiscoveryPort), ct);
            foreach (var bcast in GetSubnetBroadcastAddresses())
            {
                await _udp.SendAsync(bytes, new IPEndPoint(bcast, DefaultDiscoveryPort), ct);
            }
        }
        catch
        {
            // Transient interface change or offline NIC ignored gracefully.
        }
    }

    private static IEnumerable<IPAddress> GetSubnetBroadcastAddresses()
    {
        var seen = new HashSet<IPAddress>();
        foreach (var ni in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) continue;
            if (ni.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Loopback) continue;
            foreach (var ua in ni.GetIPProperties().UnicastAddresses)
            {
                if (ua.Address.AddressFamily != AddressFamily.InterNetwork || ua.IPv4Mask == null) continue;
                byte[] ip = ua.Address.GetAddressBytes();
                byte[] mask = ua.IPv4Mask.GetAddressBytes();
                byte[] bcast = new byte[4];
                for (int i = 0; i < 4; i++)
                    bcast[i] = (byte)(ip[i] | ~mask[i]);
                var addr = new IPAddress(bcast);
                if (seen.Add(addr)) yield return addr;
            }
        }
    }

    private async Task AnnounceLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            await AnnounceOnceAsync(ct);
            await Task.Delay(3000, ct).ConfigureAwait(false);
        }
    }

    private async Task ReceiveLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var res = await _udp.ReceiveAsync(ct);
                var frame = XspFrame.Decode(res.Buffer);
                if (frame.Header.SenderDeviceId.AsSpan().SequenceEqual(_identity.DeviceId))
                    continue;
                if (frame.Header.MsgType == MessageType.DiscoveryAnnounce)
                {
                    var ann = XspCodec.DecodeDiscoveryAnnounce(frame.Payload);
                    var derived = SHA256.HashData(ann.PublicKey32)[..16];
                    if (!derived.AsSpan().SequenceEqual(frame.Header.SenderDeviceId))
                        continue;

                    string hex = Convert.ToHexStringLower(frame.Header.SenderDeviceId);
                    var peer = new DiscoveredPeer(
                        frame.Header.SenderDeviceId,
                        hex,
                        ann.DeviceName,
                        ann.DeviceModel,
                        ann.OsType,
                        res.RemoteEndPoint.Address,
                        ann.QuicPort,
                        ann.TcpPort,
                        ann.MaxStreams,
                        ann.MaxChunkSize,
                        DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                        false);
                    _peers[hex] = peer;
                    PeerUpdated?.Invoke(peer);
                }
                else if (frame.Header.MsgType == MessageType.DiscoveryQuery)
                {
                    await AnnounceOnceAsync(ct);
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                // Ignore malformed UDP datagrams from unrelated LAN devices.
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_cts != null)
        {
            await _cts.CancelAsync();
            if (_recvTask != null) try { await _recvTask; } catch { }
            if (_announceTask != null) try { await _announceTask; } catch { }
            _cts.Dispose();
        }
        _udp.Dispose();
    }
}
