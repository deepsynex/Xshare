using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace XShare.Core.Security;

public sealed class DeviceIdentity
{
    public byte[] DeviceId { get; }
    public string DeviceIdHex => Convert.ToHexStringLower(DeviceId);
    public byte[] PublicKey32 { get; }
    public X509Certificate2 TlsCertificate { get; }

    private readonly byte[] _ed25519Seed32;

    private DeviceIdentity(byte[] ed25519Seed32, byte[] publicKey32, X509Certificate2 cert)
    {
        _ed25519Seed32 = ed25519Seed32;
        PublicKey32 = publicKey32;
        DeviceId = SHA256.HashData(publicKey32)[..16];
        TlsCertificate = cert;
    }

    public static DeviceIdentity LoadOrCreate(string keyDirectory)
    {
        Directory.CreateDirectory(keyDirectory);
        string pfxPath = Path.Combine(keyDirectory, "xshare_identity.pfx");
        string seedPath = Path.Combine(keyDirectory, "xshare_ed25519_seed.bin");

        if (File.Exists(pfxPath) && File.Exists(seedPath))
        {
            var cert = X509CertificateLoader.LoadPkcs12FromFile(pfxPath, null, X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable);
            byte[] seed = File.ReadAllBytes(seedPath);
            if (seed.Length == 32)
            {
                byte[] pub = Ed25519.DerivePublicKey(seed);
                return new DeviceIdentity(seed, pub, cert);
            }
        }

        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] newSeed = RandomNumberGenerator.GetBytes(32);
        byte[] pub32 = Ed25519.DerivePublicKey(newSeed);
        byte[] devId = SHA256.HashData(pub32)[..16];
        var req = new CertificateRequest($"CN=XShare-{Convert.ToHexStringLower(devId)}", key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        san.AddIpAddress(System.Net.IPAddress.Loopback);
        req.CertificateExtensions.Add(san.Build());
        var certNew = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5));

        byte[] pfxBytes = certNew.Export(X509ContentType.Pkcs12);
        File.WriteAllBytes(pfxPath, pfxBytes);
        File.WriteAllBytes(seedPath, newSeed);
        var loadedCert = X509CertificateLoader.LoadPkcs12(pfxBytes, null, X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable);
        return new DeviceIdentity(newSeed, pub32, loadedCert);
    }

    public byte[] SignHelloTranscript(ReadOnlySpan<byte> data) =>
        Ed25519.Sign(_ed25519Seed32, data);
}

public static class SasPairing
{
    /// <summary>
    /// Derives the canonical 6-digit Short Authentication String (HKDF-SHA256) matching Rust & Python vectors.
    /// </summary>
    public static string DeriveSasCode(
        ReadOnlySpan<byte> sharedSecret,
        ReadOnlySpan<byte> initiatorNonce,
        ReadOnlySpan<byte> responderNonce,
        ReadOnlySpan<byte> initiatorId,
        ReadOnlySpan<byte> responderId)
    {
        byte[] salt = new byte[initiatorNonce.Length + responderNonce.Length];
        initiatorNonce.CopyTo(salt);
        responderNonce.CopyTo(salt.AsSpan(initiatorNonce.Length));

        byte[] info = new byte[8 + initiatorId.Length + responderId.Length];
        "XSP1-SAS"u8.CopyTo(info);
        initiatorId.CopyTo(info.AsSpan(8));
        responderId.CopyTo(info.AsSpan(8 + initiatorId.Length));

        byte[] okm = HKDF.DeriveKey(HashAlgorithmName.SHA256, sharedSecret.ToArray(), 4, salt, info);
        uint val = BinaryPrimitives.ReadUInt32BigEndian(okm) % 1_000_000;
        return val.ToString("D6");
    }
}

public static class PinPairing
{
    public static string GeneratePin4Digit() =>
        RandomNumberGenerator.GetInt32(0, 10_000).ToString("D4");

    public static bool IsValidPin4Digit(string? pin) =>
        pin is { Length: 4 } && pin.All(char.IsAsciiDigit);

    public static byte[] ComputePinCommitment(
        ReadOnlySpan<byte> sharedSecret,
        ReadOnlySpan<byte> clientNonce,
        ReadOnlySpan<byte> serverNonce,
        string pin4Digit)
    {
        byte[] pinBytes = Encoding.UTF8.GetBytes(pin4Digit);
        byte[] buf = new byte[8 + 32 + 32 + 32 + pinBytes.Length];
        "XSP1-PIN"u8.CopyTo(buf);
        sharedSecret[..32].CopyTo(buf.AsSpan(8));
        clientNonce[..32].CopyTo(buf.AsSpan(40));
        serverNonce[..32].CopyTo(buf.AsSpan(72));
        pinBytes.CopyTo(buf.AsSpan(104));
        return SHA256.HashData(buf);
    }

    public static byte[] BuildPairRequestTranscript(
        ReadOnlySpan<byte> pairingId,
        ReadOnlySpan<byte> commitment,
        ReadOnlySpan<byte> initiatorNonce)
    {
        byte[] buf = new byte[92];
        "XSP1-PAIRREQ"u8.CopyTo(buf);
        pairingId[..16].CopyTo(buf.AsSpan(12));
        commitment[..32].CopyTo(buf.AsSpan(28));
        initiatorNonce[..32].CopyTo(buf.AsSpan(60));
        return buf;
    }

    public static byte[] SignPairRequest(
        DeviceIdentity identity,
        ReadOnlySpan<byte> pairingId,
        ReadOnlySpan<byte> commitment,
        ReadOnlySpan<byte> initiatorNonce) =>
        identity.SignHelloTranscript(BuildPairRequestTranscript(pairingId, commitment, initiatorNonce));

    public static bool VerifyPairRequestSignature(
        ReadOnlySpan<byte> peerEdPubkey,
        byte[] pairingId,
        byte[] commitment,
        byte[] initiatorNonce,
        byte[] signature) =>
        Ed25519.Verify(peerEdPubkey, BuildPairRequestTranscript(pairingId, commitment, initiatorNonce), signature);
}

public static class PathGuard
{
    private static readonly HashSet<string> WindowsReserved = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    public static string ResolveSafeDestination(string downloadRoot, string relativePath)
    {
        if (string.IsNullOrEmpty(relativePath) || Encoding.UTF8.GetByteCount(relativePath) > 1024)
            throw new SecurityException("Invalid relative path length.");

        foreach (char ch in relativePath)
        {
            if (ch < 0x20)
                throw new SecurityException("Control character in path rejected.");
        }
        if (relativePath.StartsWith('/') || relativePath.StartsWith('\\') || relativePath.Contains(':') || relativePath.Contains('\\'))
            throw new SecurityException("Absolute path, drive prefix, backslash, or ADS rejected.");

        string[] segments = relativePath.Split('/');
        foreach (string seg in segments)
        {
            if (string.IsNullOrEmpty(seg) || seg == "." || seg == "..")
                throw new SecurityException($"Unsafe path segment '{seg}' rejected.");
            if (seg.EndsWith(' ') || seg.EndsWith('.'))
                throw new SecurityException($"Trailing whitespace/dot in '{seg}' rejected.");
            string stem = seg.Split('.', 2)[0];
            if (WindowsReserved.Contains(stem))
                throw new SecurityException($"Reserved Windows filename '{seg}' rejected.");
        }

        string rootFull = Path.GetFullPath(downloadRoot);
        string combined = Path.GetFullPath(Path.Combine(new[] { rootFull }.Concat(segments).ToArray()));
        if (!combined.StartsWith(rootFull.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            throw new SecurityException("Resolved destination escapes download root.");

        return combined;
    }
}

public sealed class ReplayGuard
{
    private const long MaxClockSkewMs = 300_000;
    private const int MaxTrackedIds = 65_536;
    private readonly ConcurrentDictionary<string, long> _seen = new();
    private readonly ConcurrentQueue<string> _order = new();

    public void ValidateAndRecord(ReadOnlySpan<byte> messageId, ulong timestampMs, ulong nowMs)
    {
        long diff = Math.Abs((long)timestampMs - (long)nowMs);
        if (diff > MaxClockSkewMs)
            throw new SecurityException("XSP clock skew exceeds 300s replay window.");

        string key = Convert.ToHexStringLower(messageId);
        if (!_seen.TryAdd(key, (long)timestampMs))
            throw new SecurityException("Replay attack detected: duplicate message ID.");

        _order.Enqueue(key);
        while (_order.Count > MaxTrackedIds && _order.TryDequeue(out string? old))
        {
            _seen.TryRemove(old, out _);
        }
    }
}

public sealed class SecurityException(string message) : Exception(message);
