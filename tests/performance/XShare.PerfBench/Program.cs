using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using XShare.Core.Discovery;
using XShare.Core.Protocol;
using XShare.Core.Security;
using XShare.Core.Transfer;

string work = Path.Combine(Path.GetTempPath(), $"xshare_bench_{Guid.NewGuid():N}");
Directory.CreateDirectory(work);

try
{
    int payloadMb = 16;
    byte[] payload = new byte[payloadMb * 1024 * 1024];
    RandomNumberGenerator.Fill(payload);
    string srcFile = Path.Combine(work, "bench_16mb.bin");
    await File.WriteAllBytesAsync(srcFile, payload);

    await using var rx = new XspTransferEngine(DeviceIdentity.LoadOrCreate(Path.Combine(work, "rx_id")), "BenchRx", Path.Combine(work, "rx"));
    rx.OnIncomingOfferApproval = _ => Task.FromResult(true);
    await rx.StartAsync(0, 0, 0);

    await using var tx = new XspTransferEngine(DeviceIdentity.LoadOrCreate(Path.Combine(work, "tx_id")), "BenchTx", Path.Combine(work, "tx_dl"));
    await tx.StartAsync(0, 0, 0);

    var peer = new DiscoveredPeer(rx.Identity.DeviceId, rx.Identity.DeviceIdHex, "BenchRx", "PC", OsType.Windows,
        IPAddress.Loopback, rx.QuicPort, rx.TcpPort, 8, 1024 * 1024, 0, false);

    uint[] chunkSizes = [128 * 1024, 512 * 1024, 1024 * 1024];
    int[] streamCounts = [1, 4, 8];

    Console.WriteLine($"XShare Loopback QUIC Benchmark ({payloadMb} MiB payload, TLS 1.3 + SHA-256 per-chunk & full-file):");
    foreach (uint cs in chunkSizes)
    {
        foreach (int streams in streamCounts)
        {
            string rxOut = Path.Combine(work, "rx", "bench_16mb.bin");
            if (File.Exists(rxOut)) File.Delete(rxOut);

            var sw = Stopwatch.StartNew();
            var res = await tx.SendToPeersAsync([peer], [srcFile], preferredChunkSize: cs, maxStreamsPerPeer: streams, preferQuic: true);
            sw.Stop();
            double mbps = (payloadMb * 8.0) / sw.Elapsed.TotalSeconds;
            double mibPerSec = payloadMb / sw.Elapsed.TotalSeconds;
            Console.WriteLine($"  chunk={cs / 1024,4} KiB | streams={streams} | time={sw.ElapsedMilliseconds,4} ms | {mibPerSec,6:F1} MiB/s ({mbps,7:F1} Mbps) | verified={res[0].VerifiedSha256}");
        }
    }
}
finally
{
    Directory.Delete(work, true);
}
