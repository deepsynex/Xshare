using System.Numerics;
using System.Security.Cryptography;

namespace XShare.Core.Security;

/// <summary>
/// Pure-managed RFC 8032 Ed25519 keypair generation, signing, and verification
/// ensuring 100% cryptographic interoperability with Rust `ed25519-dalek`.
/// </summary>
public static class Ed25519
{
    private static readonly BigInteger P = (BigInteger.One << 255) - 19;
    private static readonly BigInteger L = (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493");
    private static readonly BigInteger D = Mod(BigInteger.Parse("-121665") * ModInverse(121666, P), P);
    private static readonly BigInteger SqrtM1 = BigInteger.ModPow(2, (P - 1) / 4, P);
    private static readonly ExtPoint BasePoint = new(
        BigInteger.Parse("15112221349535400772501151409588531511454012693041857206046113283949847762202"),
        Mod(4 * ModInverse(5, P), P),
        BigInteger.One,
        Mod(BigInteger.Parse("15112221349535400772501151409588531511454012693041857206046113283949847762202") * Mod(4 * ModInverse(5, P), P), P));

    private readonly record struct ExtPoint(BigInteger X, BigInteger Y, BigInteger Z, BigInteger T);

    public static byte[] DerivePublicKey(ReadOnlySpan<byte> seed32)
    {
        if (seed32.Length != 32) throw new ArgumentException("Ed25519 seed must be 32 bytes.");
        byte[] h = SHA512.HashData(seed32);
        BigInteger a = ClampScalar(h.AsSpan(0, 32));
        return EncodePoint(ScalarMult(BasePoint, a));
    }

    public static byte[] Sign(ReadOnlySpan<byte> seed32, ReadOnlySpan<byte> message)
    {
        if (seed32.Length != 32) throw new ArgumentException("Ed25519 seed must be 32 bytes.");
        byte[] h = SHA512.HashData(seed32);
        BigInteger a = ClampScalar(h.AsSpan(0, 32));
        byte[] pub = EncodePoint(ScalarMult(BasePoint, a));

        byte[] rHash = Sha512Concat(h.AsSpan(32, 32), message);
        BigInteger r = Mod(FromLittleEndian(rHash), L);
        byte[] rEnc = EncodePoint(ScalarMult(BasePoint, r));

        byte[] kHash = Sha512Concat3(rEnc, pub, message);
        BigInteger k = Mod(FromLittleEndian(kHash), L);
        BigInteger s = Mod(r + k * a, L);

        byte[] sig = new byte[64];
        rEnc.CopyTo(sig, 0);
        WriteLittleEndian32(s, sig.AsSpan(32, 32));
        return sig;
    }

    public static bool Verify(ReadOnlySpan<byte> publicKey32, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature64)
    {
        if (publicKey32.Length != 32 || signature64.Length != 64) return false;
        if (!TryDecodePoint(publicKey32, out ExtPoint aPoint)) return false;
        if (!TryDecodePoint(signature64[..32], out ExtPoint rPoint)) return false;

        BigInteger s = FromLittleEndian(signature64.Slice(32, 32));
        if (s >= L) return false;

        byte[] kHash = Sha512Concat3(signature64[..32], publicKey32, message);
        BigInteger k = Mod(FromLittleEndian(kHash), L);

        ExtPoint lhs = ScalarMult(BasePoint, s);
        ExtPoint rhs = Add(rPoint, ScalarMult(aPoint, k));
        return PointsEqual(ScalarMult(lhs, 8), ScalarMult(rhs, 8));
    }

    private static BigInteger ClampScalar(ReadOnlySpan<byte> raw32)
    {
        byte[] clamped = raw32.ToArray();
        clamped[0] &= 0xF8;
        clamped[31] &= 0x7F;
        clamped[31] |= 0x40;
        return FromLittleEndian(clamped);
    }

    private static ExtPoint ScalarMult(ExtPoint pt, BigInteger scalar)
    {
        ExtPoint acc = new(BigInteger.Zero, BigInteger.One, BigInteger.One, BigInteger.Zero);
        ExtPoint cur = pt;
        BigInteger k = scalar;
        while (k > BigInteger.Zero)
        {
            if (!k.IsEven) acc = Add(acc, cur);
            cur = Add(cur, cur);
            k >>= 1;
        }
        return acc;
    }

    private static ExtPoint Add(ExtPoint a, ExtPoint b)
    {
        BigInteger aVal = Mod((a.Y - a.X) * (b.Y - b.X), P);
        BigInteger bVal = Mod((a.Y + a.X) * (b.Y + b.X), P);
        BigInteger cVal = Mod(a.T * 2 * D * b.T, P);
        BigInteger dVal = Mod(a.Z * 2 * b.Z, P);
        BigInteger eVal = Mod(bVal - aVal, P);
        BigInteger fVal = Mod(dVal - cVal, P);
        BigInteger gVal = Mod(dVal + cVal, P);
        BigInteger hVal = Mod(bVal + aVal, P);
        return new ExtPoint(
            Mod(eVal * fVal, P),
            Mod(gVal * hVal, P),
            Mod(fVal * gVal, P),
            Mod(eVal * hVal, P));
    }

    private static bool PointsEqual(ExtPoint a, ExtPoint b) =>
        Mod(a.X * b.Z, P) == Mod(b.X * a.Z, P) &&
        Mod(a.Y * b.Z, P) == Mod(b.Y * a.Z, P);

    private static byte[] EncodePoint(ExtPoint pt)
    {
        BigInteger zInv = ModInverse(pt.Z, P);
        BigInteger x = Mod(pt.X * zInv, P);
        BigInteger y = Mod(pt.Y * zInv, P);
        byte[] outBytes = new byte[32];
        WriteLittleEndian32(y, outBytes);
        if (!x.IsEven) outBytes[31] |= 0x80;
        return outBytes;
    }

    private static bool TryDecodePoint(ReadOnlySpan<byte> enc, out ExtPoint pt)
    {
        pt = default;
        if (enc.Length != 32) return false;
        byte[] copy = enc.ToArray();
        int sign = (copy[31] >> 7) & 1;
        copy[31] &= 0x7F;
        BigInteger y = FromLittleEndian(copy);
        if (y >= P) return false;

        BigInteger y2 = Mod(y * y, P);
        BigInteger u = Mod(y2 - 1, P);
        BigInteger v = Mod(D * y2 + 1, P);
        BigInteger v3 = Mod(v * v * v, P);
        BigInteger v7 = Mod(v3 * v3 * v, P);
        BigInteger x = Mod(u * v3 * BigInteger.ModPow(Mod(u * v7, P), (P - 5) / 8, P), P);
        BigInteger vx2 = Mod(v * x * x, P);
        if (vx2 != u)
        {
            if (vx2 == Mod(-u, P)) x = Mod(x * SqrtM1, P);
            else return false;
        }
        if (x.IsZero && sign == 1) return false;
        if ((x.IsEven ? 0 : 1) != sign) x = Mod(-x, P);
        pt = new ExtPoint(x, y, BigInteger.One, Mod(x * y, P));
        return true;
    }

    private static BigInteger Mod(BigInteger x, BigInteger m)
    {
        BigInteger r = x % m;
        return r.Sign < 0 ? r + m : r;
    }

    private static BigInteger ModInverse(BigInteger a, BigInteger m) =>
        BigInteger.ModPow(Mod(a, m), m - 2, m);

    private static BigInteger FromLittleEndian(ReadOnlySpan<byte> bytes) =>
        new(bytes, isUnsigned: true, isBigEndian: false);

    private static void WriteLittleEndian32(BigInteger val, Span<byte> dest)
    {
        dest.Clear();
        val.TryWriteBytes(dest, out _, isUnsigned: true, isBigEndian: false);
    }

    private static byte[] Sha512Concat(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        sha.AppendData(a);
        sha.AppendData(b);
        return sha.GetHashAndReset();
    }

    private static byte[] Sha512Concat3(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b, ReadOnlySpan<byte> c)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        sha.AppendData(a);
        sha.AppendData(b);
        sha.AppendData(c);
        return sha.GetHashAndReset();
    }
}
