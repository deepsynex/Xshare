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
    bool Trusted,
    bool IsVerified = false,
    string? BleAddress = null);

public sealed class UdpDiscoveryHost : IAsyncDisposable
{
    public const int DefaultDiscoveryPort = 48554;
    private static readonly IPAddress MulticastGroup = IPAddress.Parse("239.255.78.83");

    private readonly UdpClient _udp;
    private readonly DeviceIdentity _identity;
    private readonly string _deviceModel;
    private readonly ushort _quicPort;
    private readonly ushort _tcpPort;
    private readonly ConcurrentDictionary<string, DiscoveredPeer> _peers = new();
    private CancellationTokenSource? _cts;
    private Task? _recvTask;
    private Task? _announceTask;

    public string DeviceName { get; set; }
    public event Action<DiscoveredPeer>? PeerUpdated;
    public event Action<string>? PeerRemoved;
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
        DeviceName = deviceName;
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

    public static HashSet<IPAddress> GetOwnLocalAddresses()
    {
        var result = new HashSet<IPAddress> { IPAddress.Loopback, IPAddress.IPv6Loopback };
        try
        {
            foreach (var ni in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) continue;
                foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                {
                    IPAddress normalized = ua.Address.IsIPv4MappedToIPv6 ? ua.Address.MapToIPv4() : ua.Address;
                    result.Add(normalized);
                }
            }
        }
        catch { }
        return result;
    }

    public bool IsSelfPeer(byte[] deviceId, string deviceIdHex, IPAddress addr, ushort quicPort, ushort tcpPort)
    {
        if (deviceId.AsSpan().SequenceEqual(_identity.DeviceId))
            return true;
        if (deviceIdHex.Equals(_identity.DeviceIdHex, StringComparison.OrdinalIgnoreCase))
            return true;
        if (deviceIdHex.Length >= 16 && _identity.DeviceIdHex.StartsWith(deviceIdHex[..16], StringComparison.OrdinalIgnoreCase))
            return true;

        IPAddress normalized = addr.IsIPv4MappedToIPv6 ? addr.MapToIPv4() : addr;
        bool ownPort = (quicPort > 0 && quicPort == _quicPort) || (tcpPort > 0 && tcpPort == _tcpPort);
        if (ownPort && (IPAddress.IsLoopback(normalized) || GetOwnLocalAddresses().Contains(normalized)))
            return true;
        return false;
    }

    public IReadOnlyList<DiscoveredPeer> SnapshotPeers() =>
        _peers.Values.Where(p => !IsSelfPeer(p.DeviceId, p.DeviceIdHex, p.Address, p.QuicPort, p.TcpPort))
            .OrderByDescending(p => p.LastSeenMs)
            .ToList();

    public void InjectDirectPeer(DiscoveredPeer peer)
    {
        if (IsSelfPeer(peer.DeviceId, peer.DeviceIdHex, peer.Address, peer.QuicPort, peer.TcpPort))
            return;

        IPAddress normalized = peer.Address.IsIPv4MappedToIPv6 ? peer.Address.MapToIPv4() : peer.Address;
        bool hasRoutableIp = !normalized.Equals(IPAddress.Any) && !normalized.Equals(IPAddress.None);
        if (!peer.IsVerified && hasRoutableIp && _peers.Values.Any(p => p.IsVerified && NormalizeIp(p.Address).Equals(normalized)))
            return;

        if (!peer.IsVerified && !string.IsNullOrEmpty(peer.BleAddress) &&
            _peers.Values.Any(p => p.IsVerified && string.Equals(p.BleAddress, peer.BleAddress, StringComparison.OrdinalIgnoreCase)))
            return;

        _peers[peer.DeviceIdHex] = peer with { Address = normalized };
        PeerUpdated?.Invoke(peer with { Address = normalized });
    }

    public void PromoteVerifiedPeer(DiscoveredPeer verifiedPeer, string? oldSyntheticIdHex = null)
    {
        if (IsSelfPeer(verifiedPeer.DeviceId, verifiedPeer.DeviceIdHex, verifiedPeer.Address, verifiedPeer.QuicPort, verifiedPeer.TcpPort))
            return;

        IPAddress normalized = NormalizeIp(verifiedPeer.Address);
        bool hasRoutableIp = !normalized.Equals(IPAddress.Any) && !normalized.Equals(IPAddress.None);
        if (!string.IsNullOrEmpty(oldSyntheticIdHex) &&
            !oldSyntheticIdHex.Equals(verifiedPeer.DeviceIdHex, StringComparison.OrdinalIgnoreCase))
        {
            if (_peers.TryRemove(oldSyntheticIdHex, out _))
                PeerRemoved?.Invoke(oldSyntheticIdHex);
        }

        foreach (var kv in _peers.ToArray())
        {
            if (!kv.Key.Equals(verifiedPeer.DeviceIdHex, StringComparison.OrdinalIgnoreCase) &&
                !kv.Value.IsVerified &&
                ((hasRoutableIp && NormalizeIp(kv.Value.Address).Equals(normalized)) ||
                 (!string.IsNullOrEmpty(verifiedPeer.BleAddress) &&
                  string.Equals(kv.Value.BleAddress, verifiedPeer.BleAddress, StringComparison.OrdinalIgnoreCase))))
            {
                if (_peers.TryRemove(kv.Key, out _))
                    PeerRemoved?.Invoke(kv.Key);
            }
        }

        var promoted = verifiedPeer with { Address = normalized, IsVerified = true };
        _peers[promoted.DeviceIdHex] = promoted;
        PeerUpdated?.Invoke(promoted);
    }

    public bool TryGetPeer(string deviceIdHex, out DiscoveredPeer? peer) => _peers.TryGetValue(deviceIdHex, out peer);

    private static IPAddress NormalizeIp(IPAddress ip) => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;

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
            DeviceName,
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
                        false,
                        true);
                    PromoteVerifiedPeer(peer);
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
