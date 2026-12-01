namespace Magen.FastPath;

using System.Numerics;
using System.Security.Cryptography;

/// <summary>
/// Pure-C# RFC 8032 Ed25519 signature verifier for Magen 3.2 DNS dataset updates ([R10-P2-01]).
/// Zero third-party dependencies, zero unmanaged code, small-order public key rejection ([8]A != Identity),
/// and pinned Magen 3.2 DNS signing public key.
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why):
/// - What: Cryptographically verifies Ed25519 (.sig) signatures over DNS dataset archives
///   (magen-dns-v3.2-categorized.tsv.gz) before loading into CategorizedDomainIndex.
/// - How: Implements RFC 8032 Ed25519 verification over Curve25519 (p = 2^255 - 19, L = 2^252 + ...)
///   using System.Numerics.BigInteger and System.Security.Cryptography.SHA512.
/// - Why: Closes [R10-P2-01] supply-chain integrity gap so tampered DNS datasets or MITM updates
///   are rejected before atomic index swap.
/// </remarks>
internal static class DnsEd25519Verifier
{
    // Pinned Magen 3.2 DNS Dataset Signing Public Key (matches artifacts/dns/magen-dns-signing.pub)
    internal static readonly byte[] PinnedDnsReleasePublicKey32 =
    [
        0x0B, 0x0F, 0xFD, 0x51, 0x62, 0x76, 0xBA, 0x91, 0x2A, 0xCD, 0x78, 0x05, 0xDD, 0xAC, 0x73, 0xEE,
        0x31, 0x23, 0x91, 0xFE, 0x79, 0x37, 0x52, 0x05, 0xF1, 0xAE, 0x16, 0x20, 0x94, 0x58, 0x9F, 0xD7
    ];

    private static readonly byte[] Ed25519SpkiPrefix =
    [
        0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00
    ];

    private static readonly BigInteger P = (BigInteger.One << 255) - 19;
    private static readonly BigInteger L = (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493");
    private static readonly BigInteger D = Mod(-121665 * ModInv(121666));
    private static readonly BigInteger I = BigInteger.ModPow(2, (P - 1) >> 2, P);
    private static readonly (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) BasePoint = BuildBasePoint();

    /// <summary>Parses a 32-byte raw or RFC 8410 SPKI PEM Ed25519 public key.</summary>
    public static bool TryParsePublicKeyPem(string pemText, out byte[] rawKey32)
    {
        rawKey32 = Array.Empty<byte>();
        if (string.IsNullOrWhiteSpace(pemText))
            return false;

        var lines = pemText.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        var b64 = string.Concat(lines.Where(l => !l.StartsWith("-----", StringComparison.Ordinal)).Select(l => l.Trim()));
        try
        {
            byte[] der = Convert.FromBase64String(b64);
            if (der.Length == 44 && der.AsSpan(0, Ed25519SpkiPrefix.Length).SequenceEqual(Ed25519SpkiPrefix))
            {
                rawKey32 = der.AsSpan(Ed25519SpkiPrefix.Length, 32).ToArray();
                return true;
            }
            if (der.Length == 32)
            {
                rawKey32 = der;
                return true;
            }
        }
        catch (FormatException) { }
        return false;
    }

    /// <summary>Verifies a 64-byte RFC 8032 Ed25519 signature over message using the pinned or supplied 32-byte public key.</summary>
    public static bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature64, ReadOnlySpan<byte> publicKey32)
    {
        if (signature64.Length != 64 || publicKey32.Length != 32)
            return false;

        if (!TryDecodePoint(publicKey32, out var pointA))
            return false;

        // Reject small-order public keys ([8]A == Identity)
        var eightA = ScalarMul(pointA, 8);
        if (IsIdentity(eightA))
            return false;

        if (!TryDecodePoint(signature64[..32], out var pointR))
            return false;

        BigInteger s = DecodeLittleEndianUnsigned(signature64[32..64]);
        if (s >= L)
            return false;

        // h = SHA-512(R || A || M) mod L
        byte[] hashInput = new byte[64 + message.Length];
        signature64[..32].CopyTo(hashInput.AsSpan(0, 32));
        publicKey32.CopyTo(hashInput.AsSpan(32, 32));
        message.CopyTo(hashInput.AsSpan(64));

        Span<byte> digest = stackalloc byte[64];
        SHA512.HashData(hashInput, digest);
        BigInteger h = DecodeLittleEndianUnsigned(digest) % L;

        // Check [8][S]B == [8](R + [h]A)
        var lhs = ScalarMul(BasePoint, s);
        var rhs = PointAdd(pointR, ScalarMul(pointA, h));
        return PointsEqual(lhs, rhs);
    }

    /// <summary>Verifies a file on disk against its sidecar .sig file using the pinned or explicit public key.</summary>
    public static bool VerifyFile(string filePath, string? sigPath = null, byte[]? publicKey32 = null)
    {
        string effectiveSig = sigPath ?? (filePath + ".sig");
        if (!File.Exists(filePath) || !File.Exists(effectiveSig))
            return false;

        byte[] key = publicKey32 ?? PinnedDnsReleasePublicKey32;
        byte[] sig = File.ReadAllBytes(effectiveSig);
        if (sig.Length != 64)
            return false;

        byte[] payload = File.ReadAllBytes(filePath);
        return Verify(payload, sig, key);
    }

    private static (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) BuildBasePoint()
    {
        BigInteger by = Mod(4 * ModInv(5));
        BigInteger bx = RecoverX(by, signBit: 0);
        return (bx, by, BigInteger.One, Mod(bx * by));
    }

    private static bool TryDecodePoint(ReadOnlySpan<byte> enc32, out (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) pt)
    {
        pt = default;
        Span<byte> copy = stackalloc byte[32];
        enc32.CopyTo(copy);
        int signBit = (copy[31] >> 7) & 1;
        copy[31] &= 0x7F;
        BigInteger y = DecodeLittleEndianUnsigned(copy);
        if (y >= P)
            return false;

        BigInteger x = RecoverX(y, signBit);
        if (x < 0)
            return false;

        pt = (x, y, BigInteger.One, Mod(x * y));
        return true;
    }

    private static BigInteger RecoverX(BigInteger y, int signBit)
    {
        BigInteger y2 = Mod(y * y);
        BigInteger u = Mod(y2 - 1);
        BigInteger v = Mod(D * y2 + 1);
        BigInteger x2 = Mod(u * ModInv(v));
        if (x2.IsZero)
            return signBit == 0 ? BigInteger.Zero : -BigInteger.One;

        BigInteger x = BigInteger.ModPow(x2, (P + 3) >> 3, P);
        if (Mod(x * x) != x2)
            x = Mod(x * I);
        if (Mod(x * x) != x2)
            return -BigInteger.One;

        if ((x.IsEven ? 0 : 1) != signBit)
            x = P - x;
        return x;
    }

    private static (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) PointAdd(
        (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) p1,
        (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) p2)
    {
        BigInteger a = Mod((p1.Y - p1.X) * (p2.Y - p2.X));
        BigInteger b = Mod((p1.Y + p1.X) * (p2.Y + p2.X));
        BigInteger c = Mod(2 * p1.T * p2.T * D);
        BigInteger d = Mod(2 * p1.Z * p2.Z);
        BigInteger e = Mod(b - a);
        BigInteger f = Mod(d - c);
        BigInteger g = Mod(d + c);
        BigInteger h = Mod(b + a);
        return (Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h));
    }

    private static (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) ScalarMul(
        (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) pt,
        BigInteger scalar)
    {
        var acc = (BigInteger.Zero, BigInteger.One, BigInteger.One, BigInteger.Zero);
        var addend = pt;
        while (scalar > 0)
        {
            if (!scalar.IsEven)
                acc = PointAdd(acc, addend);
            addend = PointAdd(addend, addend);
            scalar >>= 1;
        }
        return acc;
    }

    private static bool IsIdentity((BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) pt) =>
        Mod(pt.X).IsZero && Mod(pt.Y - pt.Z).IsZero;

    private static bool PointsEqual(
        (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) p1,
        (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) p2) =>
        Mod(p1.X * p2.Z - p2.X * p1.Z).IsZero &&
        Mod(p1.Y * p2.Z - p2.Y * p1.Z).IsZero;

    private static BigInteger DecodeLittleEndianUnsigned(ReadOnlySpan<byte> bytes) =>
        new(bytes, isUnsigned: true, isBigEndian: false);

    private static BigInteger Mod(BigInteger v)
    {
        BigInteger r = v % P;
        return r.Sign < 0 ? r + P : r;
    }

    private static BigInteger ModInv(BigInteger v) =>
        BigInteger.ModPow(Mod(v), P - 2, P);
}
