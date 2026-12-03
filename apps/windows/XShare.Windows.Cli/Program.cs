using System.Net;
using XShare.Core.Discovery;
using XShare.Core.Protocol;
using XShare.Core.Security;
using XShare.Core.Transfer;

if (args.Length == 0)
{
    PrintUsage();
    return 1;
}

string mode = args[0].ToLowerInvariant();
string appDataDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "XShare");
var identity = DeviceIdentity.LoadOrCreate(appDataDir);

if (mode == "receive")
{
    string outDir = GetArg(args, "--out") ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads", "XShare");
    bool autoAccept = args.Contains("--yes");
    string name = GetArg(args, "--name") ?? Environment.MachineName;

    await using var engine = new XspTransferEngine(identity, name, outDir);
    engine.OnIncomingOfferApproval = async offer =>
    {
        Console.WriteLine();
        Console.WriteLine($"[INCOMING OFFER] From: {offer.SenderName} ({offer.SenderDeviceIdHex})");
        Console.WriteLine($"  Files: {offer.TotalFiles}, Total Bytes: {offer.TotalBytes:N0}");
        foreach (var f in offer.Files.Take(10))
            Console.WriteLine($"   - {f.RelativePath} ({f.SizeBytes:N0} bytes)");
        if (autoAccept)
        {
            Console.WriteLine("  Auto-accepted (--yes).");
            return true;
        }
        Console.Write("Accept transfer? [y/N]: ");
        string? line = await Task.Run(Console.ReadLine);
        return string.Equals(line?.Trim(), "y", StringComparison.OrdinalIgnoreCase);
    };
    engine.OnProgress += p =>
    {
        double pct = p.TotalBytes == 0 ? 100.0 : (p.BytesTransferred * 100.0 / p.TotalBytes);
        Console.Write($"\r[{p.State}] {p.FileName}: {pct:F1}% ({p.SpeedBytesPerSec / (1024 * 1024):F2} MB/s)   ");
    };
    engine.OnTransferCompleted += (tid, peerId, verified) =>
    {
        Console.WriteLine($"\n[COMPLETED] Transfer={tid} Peer={peerId} SHA256Verified={verified}");
    };

    await engine.StartAsync();
    Console.WriteLine($"XShare Receiver '{name}' listening (QUIC UDP :{engine.QuicPort}, TLS TCP :{engine.TcpPort}, Discovery UDP :48554)");
    Console.WriteLine($"Device ID: {identity.DeviceIdHex}");
    Console.WriteLine($"Download folder: {outDir}");
    Console.WriteLine("Press Ctrl+C to stop.");

    using var stop = new CancellationTokenSource();
    Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop.Cancel(); };
    try { await Task.Delay(Timeout.Infinite, stop.Token); } catch (OperationCanceledException) { }
    return 0;
}

if (mode == "discover")
{
    await using var engine = new XspTransferEngine(identity, Environment.MachineName, Path.GetTempPath());
    await engine.StartAsync(quicPort: 0, tcpPort: 0);
    Console.WriteLine("Scanning for nearby XShare devices for 6 seconds...");
    engine.Discovery.PeerUpdated += p =>
        Console.WriteLine($"  FOUND: {p.DeviceName} ({p.OsType}) | IP={p.Address} | QUIC={p.QuicPort} | TCP={p.TcpPort} | ID={p.DeviceIdHex}");
    await Task.Delay(6000);
    var peers = engine.Discovery.SnapshotPeers();
    Console.WriteLine($"Total discovered: {peers.Count}");
    return 0;
}

if (mode == "send")
{
    string? peerEndpoint = GetArg(args, "--peer");
    string? fileArg = GetArg(args, "--file");
    if (string.IsNullOrWhiteSpace(fileArg))
    {
        PrintUsage();
        return 1;
    }

    bool useQuic = !args.Contains("--tcp");
    await using var engine = new XspTransferEngine(identity, Environment.MachineName, Path.GetTempPath());
    await engine.StartAsync(discoveryPort: string.IsNullOrWhiteSpace(peerEndpoint) ? UdpDiscoveryHost.DefaultDiscoveryPort : 0, quicPort: 0, tcpPort: 0);
    engine.OnProgress += p =>
    {
        double pct = p.TotalBytes == 0 ? 100.0 : (p.BytesTransferred * 100.0 / p.TotalBytes);
        Console.Write($"\r[SENDING] {p.FileName}: {pct:F1}% ({p.SpeedBytesPerSec / (1024 * 1024):F2} MB/s)   ");
    };

    DiscoveredPeer targetPeer;
    if (!string.IsNullOrWhiteSpace(peerEndpoint))
    {
        var parts = peerEndpoint.Split(':');
        var ip = IPAddress.Parse(parts[0]);
        ushort port = parts.Length > 1 ? ushort.Parse(parts[1]) : (ushort)(useQuic ? 48555 : 48556);
        targetPeer = new DiscoveredPeer(
            new byte[16], "direct", peerEndpoint, "Direct Peer", OsType.Unknown,
            ip, useQuic ? port : (ushort)0, useQuic ? (ushort)48556 : port, 8, XspConstants.DefaultChunkSize,
            DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), false);
    }
    else
    {
        Console.WriteLine("Discovering nearby XShare peers over Wi-Fi LAN...");
        await Task.Delay(4000);
        var discovered = engine.Discovery.SnapshotPeers();
        if (discovered.Count == 0)
        {
            Console.WriteLine("No nearby XShare devices discovered. Pass --peer <ip:port> or ensure XShare is open on the target device.");
            return 1;
        }
        for (int i = 0; i < discovered.Count; i++)
            Console.WriteLine($"  [{i}] {discovered[i].DeviceName} ({discovered[i].OsType}) @ {discovered[i].Address}");
        Console.Write("Select device index [0]: ");
        string? choice = Console.ReadLine();
        int idx = int.TryParse(choice, out int parsed) && parsed >= 0 && parsed < discovered.Count ? parsed : 0;
        targetPeer = discovered[idx];
    }

    var results = await engine.SendToPeersAsync([targetPeer], [fileArg], preferQuic: useQuic);
    Console.WriteLine();
    foreach (var r in results)
        Console.WriteLine($"Peer={r.PeerDeviceIdHex} Success={r.Success} Verified={r.VerifiedSha256} Error={r.ErrorMessage}");
    return results.All(r => r.Success) ? 0 : 2;
}

PrintUsage();
return 1;

static string? GetArg(string[] args, string flag)
{
    int idx = Array.IndexOf(args, flag);
    return (idx >= 0 && idx + 1 < args.Length) ? args[idx + 1] : null;
}

static void PrintUsage()
{
    Console.WriteLine("XShare CLI (XSP v1.0)");
    Console.WriteLine("  discover");
    Console.WriteLine("  receive [--out <dir>] [--name <deviceName>] [--yes]");
    Console.WriteLine("  send [--peer <ip:port>] --file <fileOrFolderPath> [--tcp]");
}
