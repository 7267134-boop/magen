namespace Magen.Shared;

using System.Numerics;
using System.Security.Cryptography;

/// <summary>
/// Zero-dependency RFC 8032 Ed25519 signature verifier with small-order public key rejection
/// and compiled-in Magen Release Ed25519 keyring (SCR-20261223-12, MED-24).
/// </summary>
public static class Ed25519SignatureVerifier
{
    private static readonly BigInteger P = (BigInteger.One << 255) - 19;
    private static readonly BigInteger L =
        (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493");
    private static readonly BigInteger D =
        BigInteger.Parse("37095705934669439343138083508754565189542113879843219016388785533085940283555");
    private static readonly BigInteger SqrtM1 = BigInteger.ModPow(2, (P - 1) / 4, P);
    private static readonly BigInteger ExpP5Over8 = (P - 5) / 8;

    private static readonly Point BasePoint = new(
        BigInteger.Parse("15112221349535400772501151409588531511454012693041857206046113283949847762202"),
        BigInteger.Parse("46316835694926478169428394003475163141307993866256225615783033603165251855960"),
        BigInteger.One,
        Mod(BigInteger.Parse("15112221349535400772501151409588531511454012693041857206046113283949847762202") *
            BigInteger.Parse("46316835694926478169428394003475163141307993866256225615783033603165251855960")));

    private static readonly Point Identity = new(BigInteger.Zero, BigInteger.One, BigInteger.One, BigInteger.Zero);

    private readonly record struct Point(BigInteger X, BigInteger Y, BigInteger Z, BigInteger T);

    /// <summary>
    /// Compiled-in Magen v3.2..v3.7.3 Release Ed25519 public keyring (mirrors ModelIntegrity.PinnedReleasePublicKeys32).
    /// </summary>
    public static readonly byte[][] PinnedReleasePublicKeys32 =
    {
        new byte[]
        {
            0xA7, 0x3E, 0x34, 0x01, 0x8D, 0xD3, 0x75, 0xD5, 0x6A, 0xE7, 0xEB, 0x0C, 0x74, 0x31, 0x7D, 0xA6,
            0x26, 0xE7, 0x1F, 0x7D, 0x65, 0x41, 0x49, 0xC8, 0x61, 0x62, 0xF0, 0xA6, 0xB1, 0xBC, 0xFD, 0xC3
        },
        new byte[]
        {
            0x60, 0xF4, 0xA4, 0xE0, 0xCC, 0x3B, 0x4A, 0xF9, 0x11, 0xAE, 0x77, 0xB7, 0xD5, 0x83, 0xD6, 0xF1,
            0x05, 0xF2, 0x0D, 0x5A, 0x05, 0x57, 0x7F, 0xEA, 0xAC, 0xC6, 0x1B, 0xAC, 0x92, 0xCB, 0xFE, 0xAD
        },
        new byte[]
        {
            0x2C, 0xC3, 0x05, 0x68, 0x8E, 0xE3, 0x91, 0xEC, 0x90, 0x44, 0xE7, 0x9A, 0x5D, 0xEB, 0xF6, 0x7E,
            0x14, 0x54, 0xA7, 0xE4, 0xF1, 0xB3, 0x4C, 0xB9, 0x08, 0xB8, 0x43, 0x72, 0xB5, 0x9E, 0x4E, 0xE5
        },
        new byte[]
        {
            0x7E, 0xFB, 0xD5, 0xDC, 0xFC, 0x1D, 0xDA, 0x0F, 0xC0, 0x2D, 0xE1, 0x08, 0x72, 0x1B, 0x8B, 0xC8,
            0xF6, 0xB7, 0x78, 0x57, 0xC8, 0xFF, 0x2A, 0x78, 0xBE, 0xDB, 0x98, 0x6A, 0x78, 0x7E, 0x7A, 0xE9
        }
    };

    public static bool VerifyAgainstPinnedReleaseKeys(byte[] signature, byte[] message)
    {
        if (signature is null || message is null || signature.Length != 64)
            return false;

        for (int i = 0; i < PinnedReleasePublicKeys32.Length; i++)
        {
            if (Verify(PinnedReleasePublicKeys32[i], signature, message))
                return true;
        }
        return false;
    }

    public static bool Verify(byte[] publicKey, byte[] signature, byte[] message)
    {
        if (publicKey is null || signature is null || message is null)
            return false;
        if (publicKey.Length != 32 || signature.Length != 64)
            return false;

        if (!TryDecodePoint(publicKey, out var a))
            return false;

        if (IsSmallOrder(a))
            return false;

        var rBytes = signature.AsSpan(0, 32);
        var sBytes = signature.AsSpan(32, 32);

        if (!TryDecodePoint(rBytes, out var r))
            return false;

        var s = new BigInteger(sBytes, isUnsigned: true, isBigEndian: false);
        if (s >= L)
            return false;

        byte[] hDigest;
        using (var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA512))
        {
            sha.AppendData(rBytes);
            sha.AppendData(publicKey);
            sha.AppendData(message);
            hDigest = sha.GetHashAndReset();
        }

        var h = new BigInteger(hDigest, isUnsigned: true, isBigEndian: false) % L;
        var lhs = ScalarMul(BasePoint, s);
        var rhs = Add(r, ScalarMul(a, h));
        return PointsEqual(lhs, rhs);
    }

    private static bool IsSmallOrder(in Point pt)
    {
        var p2 = Add(pt, pt);
        var p4 = Add(p2, p2);
        var p8 = Add(p4, p4);
        return PointsEqual(p8, Identity);
    }

    private static BigInteger Mod(BigInteger v)
    {
        var r = v % P;
        return r.Sign < 0 ? r + P : r;
    }

    private static bool TryDecodePoint(ReadOnlySpan<byte> enc, out Point pt)
    {
        pt = Identity;
        Span<byte> yBuf = stackalloc byte[32];
        enc.CopyTo(yBuf);
        var sign = (yBuf[31] >> 7) & 1;
        yBuf[31] &= 0x7F;

        var y = new BigInteger(yBuf, isUnsigned: true, isBigEndian: false);
        if (y >= P) return false;

        var y2 = Mod(y * y);
        var u = Mod(y2 - 1);
        var v = Mod(D * y2 + 1);
        var v3 = Mod(v * v * v);
        var v7 = Mod(v3 * v3 * v);
        var x = Mod(u * v3 * BigInteger.ModPow(Mod(u * v7), ExpP5Over8, P));

        var vx2 = Mod(v * x * x);
        if (vx2 != u)
        {
            if (vx2 != Mod(-u))
                return false;
            x = Mod(x * SqrtM1);
        }

        if (x.IsZero && sign == 1)
            return false;

        if (((x & 1) == BigInteger.One) != (sign == 1))
            x = P - x;

        pt = new Point(x, y, BigInteger.One, Mod(x * y));
        return true;
    }

    private static Point Add(in Point p1, in Point p2)
    {
        var a = Mod((p1.Y - p1.X) * (p2.Y - p2.X));
        var b = Mod((p1.Y + p1.X) * (p2.Y + p2.X));
        var c = Mod(2 * D * p1.T * p2.T);
        var d = Mod(2 * p1.Z * p2.Z);
        var e = Mod(b - a);
        var f = Mod(d - c);
        var g = Mod(d + c);
        var h = Mod(b + a);
        return new Point(Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h));
    }

    private static Point ScalarMul(Point p, BigInteger k)
    {
        var result = Identity;
        var addend = p;
        while (k > 0)
        {
            if (!k.IsEven)
                result = Add(result, addend);
            addend = Add(addend, addend);
            k >>= 1;
        }
        return result;
    }

    private static bool PointsEqual(in Point p1, in Point p2)
        => Mod(p1.X * p2.Z - p2.X * p1.Z).IsZero
        && Mod(p1.Y * p2.Z - p2.Y * p1.Z).IsZero;
}
