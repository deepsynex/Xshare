using System.Numerics;
using System.Security.Cryptography;

namespace XShare.Core.Security;

/// <summary>
/// Pure-managed RFC 7748 X25519 ephemeral Diffie-Hellman key agreement
/// for canonical SAS verification across Windows, Android (x25519-dalek), and iOS (CryptoKit).
/// </summary>
public static class X25519
{
    private static readonly BigInteger P = (BigInteger.One << 255) - 19;
    private static readonly BigInteger A24 = 121665;
    private static readonly byte[] BasePointU = CreateBasePoint();

    private static byte[] CreateBasePoint()
    {
        byte[] u = new byte[32];
        u[0] = 9;
        return u;
    }

    public static (byte[] PrivateKey32, byte[] PublicKey32) GenerateKeyPair()
    {
        byte[] priv = RandomNumberGenerator.GetBytes(32);
        byte[] pub = DerivePublicKey(priv);
        return (priv, pub);
    }

    public static byte[] DerivePublicKey(ReadOnlySpan<byte> privateKey32) =>
        ScalarMult(privateKey32, BasePointU);

    public static byte[] ComputeSharedSecret(ReadOnlySpan<byte> privateKey32, ReadOnlySpan<byte> peerPublicKey32) =>
        ScalarMult(privateKey32, peerPublicKey32);

    public static byte[] ScalarMult(ReadOnlySpan<byte> kRaw, ReadOnlySpan<byte> uRaw)
    {
        if (kRaw.Length != 32 || uRaw.Length != 32)
            throw new ArgumentException("X25519 inputs must be 32 bytes.");

        byte[] kBytes = kRaw.ToArray();
        kBytes[0] &= 248;
        kBytes[31] &= 127;
        kBytes[31] |= 64;

        byte[] uBytes = uRaw.ToArray();
        uBytes[31] &= 127; // Mask unused high bit per RFC 7748 section 5

        BigInteger k = new(kBytes, isUnsigned: true, isBigEndian: false);
        BigInteger u = Mod(new BigInteger(uBytes, isUnsigned: true, isBigEndian: false));

        BigInteger x1 = u;
        BigInteger x2 = BigInteger.One;
        BigInteger z2 = BigInteger.Zero;
        BigInteger x3 = u;
        BigInteger z3 = BigInteger.One;
        bool swap = false;

        for (int t = 254; t >= 0; t--)
        {
            bool kt = ((k >> t) & BigInteger.One) != BigInteger.Zero;
            swap ^= kt;
            if (swap)
            {
                (x2, x3) = (x3, x2);
                (z2, z3) = (z3, z2);
            }
            swap = kt;

            BigInteger a = Mod(x2 + z2);
            BigInteger aa = Mod(a * a);
            BigInteger b = Mod(x2 - z2);
            BigInteger bb = Mod(b * b);
            BigInteger e = Mod(aa - bb);
            BigInteger c = Mod(x3 + z3);
            BigInteger d = Mod(x3 - z3);
            BigInteger da = Mod(d * a);
            BigInteger cb = Mod(c * b);

            BigInteger sum = Mod(da + cb);
            BigInteger diff = Mod(da - cb);
            x3 = Mod(sum * sum);
            z3 = Mod(x1 * Mod(diff * diff));
            x2 = Mod(aa * bb);
            z2 = Mod(e * Mod(aa + Mod(A24 * e)));
        }

        if (swap)
        {
            (x2, x3) = (x3, x2);
            (z2, z3) = (z3, z2);
        }

        BigInteger res = Mod(x2 * BigInteger.ModPow(z2, P - 2, P));
        byte[] encoded = res.ToByteArray(isUnsigned: true, isBigEndian: false);
        byte[] out32 = new byte[32];
        encoded.AsSpan(0, Math.Min(32, encoded.Length)).CopyTo(out32);
        return out32;
    }

    private static BigInteger Mod(BigInteger v)
    {
        BigInteger r = v % P;
        return r.Sign < 0 ? r + P : r;
    }
}
