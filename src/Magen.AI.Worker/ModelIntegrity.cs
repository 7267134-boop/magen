namespace Magen.AI.Worker;

using System.Numerics;
using System.Security.Cryptography;
using System.Text;

/// <summary>
/// MODEL INTEGRITY GATE ⟲ spec 05.5 ("the C# side refuses unsigned models").
/// Magen 2.1 QA-Verified hardening:
/// 1. Strict single-handle TOCTOU elimination: opens model file ONCE via FileStream
///    (FileShare.Read), enforces the 512 MB cap on that handle, verifies SHA-256
///    and Ed25519 signature over that exact in-memory buffer, and hands the
///    verified byte[] directly to InferenceSession(byte[], SessionOptions).
/// 2. MAGEN_ALLOW_UNSIGNED_MODELS=1 is strictly compiled ONLY in #if DEBUG
///    builds (completely absent in Release binaries).
/// 3. RFC 8032 Ed25519 signature verification with small-order public key rejection
///    ([8]A != Identity) and full 12-byte RFC 8410 SPKI DER header validation.
/// </summary>
internal static class ModelIntegrity
{
    private static readonly string[] ForbiddenLegacyVisionModels =
    {
        "vision_mobilenetv3_v2_int8.onnx",
        "vision_mobilenetv3_int8.onnx",
        "vision_starter.onnx",
        "text_starter.onnx"
    };

    /// <summary>
    /// Magen 3.2 Anti-Downgrade Gate (Shabbat Council Ruling):
    /// Refuses legacy v2 (0.07% Recall) and starter placeholder ONNX files in Release builds
    /// even if they carry historical signatures from the same Ed25519 key.
    /// </summary>
    public static bool IsForbiddenLegacyModel(string modelPath)
    {
        var fileName = Path.GetFileName(modelPath);
        foreach (var forbidden in ForbiddenLegacyVisionModels)
        {
            if (string.Equals(fileName, forbidden, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    /// <summary>
    /// Verifies a signed JSON calibration table (modesty-calibration-0-100.json) via SHA-256 + Ed25519
    /// in a single TOCTOU-free memory read (INV-SEC-01).
    /// </summary>
    public static bool VerifyCalibrationFile(string calibrationPath, out byte[] verifiedBytes, out string error)
        => VerifyCompanionFile(calibrationPath, out verifiedBytes, out error, maxSizeBytes: 4L * 1024 * 1024);

    private const long MaxModelSizeBytes = 512L * 1024 * 1024; // 512 MB safety cap
    private static readonly int MaxSidecarFileBytes = 4096; // AI-03: 4 KB cap for .pub / .sig sidecars

    // AI-03: Compiled-in pinned Ed25519 release public key (from models/magen-model-signing.pub)
    // used exclusively in Release (!DEBUG) builds to prevent per-model .pub / env-var trust-anchor hijack.
    private static readonly byte[] PinnedReleasePublicKey32 =
    {
        0xA7, 0x3E, 0x34, 0x01, 0x8D, 0xD3, 0x75, 0xD5, 0x6A, 0xE7, 0xEB, 0x0C, 0x74, 0x31, 0x7D, 0xA6,
        0x26, 0xE7, 0x1F, 0x7D, 0x65, 0x41, 0x49, 0xC8, 0x61, 0x62, 0xF0, 0xA6, 0xB1, 0xBC, 0xFD, 0xC3
    };

    // SCR-20261213-05: Immutable compiled-in Release Ed25519 Keyring covering all official
    // Magen v3.2..v3.7.3 signed production artifacts (zero disk .pub trust in Release builds):
    //   [0] magen-model-signing.pub      (DictaBERT INT8, Vision v4.1, vocab.txt, models-manifest.json)
    //   [1] magen-vision-v4.7-signing.pub (magen-vision-v4.7-ultra-fp32.onnx)
    //   [2] magen-meta-v3.6-signing.pub   (magen-meta-combiner-v3.6.onnx)
    //   [3] magen-v34-text-signing.pub    (student_4096_v2_int8.onnx, magen-lexicon-v3.2.mdic)
    internal static readonly byte[][] PinnedReleasePublicKeys32 =
    {
        PinnedReleasePublicKey32,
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

    private static string ResolveSignaturePath(string filePath)
    {
        var primary = filePath + ".sig";
        if (File.Exists(primary)) return primary;
        var ed25519 = filePath + ".ed25519.sig";
        if (File.Exists(ed25519)) return ed25519;
        return primary;
    }

    private static bool VerifyAgainstTrustedKeys(string filePath, byte[] sigBytes, byte[] rawBytes, out bool hasKey)
    {
#if !DEBUG
        hasKey = true;
        foreach (var pinnedKey in PinnedReleasePublicKeys32)
        {
            if (Ed25519Verifier.Verify(pinnedKey, sigBytes, rawBytes))
                return true;
        }
        return false;
#else
        if (TryLoadPublicKey(filePath, out var devKey))
        {
            hasKey = true;
            if (Ed25519Verifier.Verify(devKey, sigBytes, rawBytes))
                return true;
        }
        hasKey = true;
        foreach (var pinnedKey in PinnedReleasePublicKeys32)
        {
            if (Ed25519Verifier.Verify(pinnedKey, sigBytes, rawBytes))
                return true;
        }
        return false;
#endif
    }

    // RFC 8410 Ed25519 SubjectPublicKeyInfo (SPKI) DER 12-byte prefix:
    // SEQUENCE (42) { SEQUENCE (5) { OID 1.3.101.112 }, BIT STRING (33, 0 unused bits) }
    private static readonly byte[] Ed25519SpkiPrefix =
    {
        0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00
    };

    /// <summary>
    /// Reads the model file ONCE via a single FileStream into memory and verifies its
    /// integrity before returning the verified byte[] for direct loading into ONNX Runtime.
    /// </summary>
    public static bool TryLoadVerifiedModel(string modelPath, out byte[] modelBytes, out string error, bool requireSignature = false)
    {
        modelBytes = Array.Empty<byte>();
#if !DEBUG
        if (IsForbiddenLegacyModel(modelPath))
        {
            error = $"anti-downgrade gate rejected forbidden legacy model ({Path.GetFileName(modelPath)})";
            return false;
        }
#endif
        error = string.Empty;

        byte[] rawBytes;
        try
        {
            if (!File.Exists(modelPath))
            {
                error = $"model file not found ({modelPath})";
                return false;
            }

            // Single-handle bounded read eliminates FileInfo.Length -> ReadAllBytes TOCTOU.
            using var fs = new FileStream(modelPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (fs.Length <= 0 || fs.Length > MaxModelSizeBytes)
            {
                error = $"model size out of bounds ({fs.Length} bytes)";
                return false;
            }

            var expectedLen = (int)fs.Length;
            rawBytes = new byte[expectedLen];
            var totalRead = 0;
            while (totalRead < expectedLen)
            {
                var read = fs.Read(rawBytes, totalRead, expectedLen - totalRead);
                if (read == 0)
                {
                    error = "model file truncated during read";
                    return false;
                }
                totalRead += read;
            }

            // Reject if file grew past expected length while reading.
            if (fs.ReadByte() != -1)
            {
                error = "model file modified concurrently during read";
                return false;
            }
        }
        catch (Exception ex)
        {
            error = $"model unreadable: {ex.Message}";
            return false;
        }

#if DEBUG
        // Dev-only escape hatch — strictly compiled out of Release builds.
        if (string.Equals(
            Environment.GetEnvironmentVariable("MAGEN_ALLOW_UNSIGNED_MODELS"),
            "1", StringComparison.Ordinal))
        {
            Console.Error.WriteLine(
                $"[magen-ai] WARNING: MAGEN_ALLOW_UNSIGNED_MODELS=1 active in DEBUG build for '{modelPath}'.");
            modelBytes = rawBytes;
            return true;
        }
#endif

        // 1. Compute SHA-256 over the single in-memory buffer.
        var actualDigest = SHA256.HashData(rawBytes);

        // 2. Verify SHA-256 sidecar (<model>.sha256).
        var shaSidecar = modelPath + ".sha256";
        if (!File.Exists(shaSidecar))
        {
            error = $"integrity manifest missing ({shaSidecar})";
            return false;
        }

        if (!VerifySha256Sidecar(shaSidecar, actualDigest, out error))
            return false;

        // 3. Verify Ed25519 signature (<model>.sig or <model>.ed25519.sig) against pinned Release keyring.
        var sigPath = ResolveSignaturePath(modelPath);
        var hasSig = File.Exists(sigPath);
        var hasPubKey = TryLoadPublicKey(modelPath, out _);

        var strictEnv = string.Equals(
            Environment.GetEnvironmentVariable("MAGEN_REQUIRE_MODEL_SIGNATURE"),
            "1", StringComparison.Ordinal);
        var enforceSig = requireSignature || strictEnv;

        if (enforceSig || hasSig || hasPubKey)
        {
            if (!hasSig)
            {
                error = $"Ed25519 public key configured/required — signature missing ({sigPath})";
                return false;
            }

            if (!TryReadSignature(sigPath, out var sigBytes, out error))
                return false;

            if (!VerifyAgainstTrustedKeys(modelPath, sigBytes, rawBytes, out var keyFound))
            {
                error = keyFound
                    ? "Ed25519 signature INVALID — refusing to load"
                    : "Ed25519 signature required/present but signing public key not found";
                return false;
            }
        }
        else
        {
            Console.Error.WriteLine(
                $"[magen-ai] WARNING: Model '{Path.GetFileName(modelPath)}' verified via SHA-256 only (no .sig/.pub present and strict mode not requested).");
        }

        modelBytes = rawBytes;
        return true;
    }

    /// <summary>Compatibility wrapper for callers/tests checking verification status only.</summary>
    public static bool TryVerify(string modelPath, out string error)
        => TryLoadVerifiedModel(modelPath, out _, out error);

    /// <summary>
    /// MAGEN 2.2 COMPANION FILE INTEGRITY GATE (e.g., <c>vocab.txt</c> + <c>.sha256</c> + <c>.sig</c>).
    /// Performs a single-handle TOCTOU-free read, verifies SHA-256 against <c>{filePath}.sha256</c>,
    /// and strictly enforces Ed25519 signature verification against <c>{filePath}.sig</c> using
    /// the companion signing public key (<c>magen-model-signing.pub</c> or <c>{filePath}.pub</c>).
    /// Fail-closed: refuses any companion file missing either <c>.sha256</c> or <c>.sig</c>.
    /// </summary>
    public static bool VerifyCompanionFile(
        string filePath,
        out byte[] verifiedBytes,
        out string error,
        long maxSizeBytes = 64L * 1024 * 1024)
    {
        verifiedBytes = Array.Empty<byte>();
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(filePath))
        {
            error = "companion file path is empty";
            return false;
        }

        byte[] rawBytes;
        try
        {
            if (!File.Exists(filePath))
            {
                error = $"companion file not found ({filePath})";
                return false;
            }

            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (fs.Length <= 0 || fs.Length > maxSizeBytes)
            {
                error = $"companion file size out of bounds ({fs.Length} bytes)";
                return false;
            }

            var expectedLen = (int)fs.Length;
            rawBytes = new byte[expectedLen];
            var totalRead = 0;
            while (totalRead < expectedLen)
            {
                var read = fs.Read(rawBytes, totalRead, expectedLen - totalRead);
                if (read == 0)
                {
                    error = "companion file truncated during read";
                    return false;
                }
                totalRead += read;
            }

            if (fs.ReadByte() != -1)
            {
                error = "companion file modified concurrently during read";
                return false;
            }
        }
        catch (Exception ex)
        {
            error = $"companion file unreadable: {ex.Message}";
            return false;
        }

        // 1. Verify SHA-256 sidecar (<file>.sha256)
        var actualDigest = SHA256.HashData(rawBytes);
        var shaSidecar = filePath + ".sha256";
        if (!File.Exists(shaSidecar))
        {
            error = $"companion SHA-256 manifest missing ({shaSidecar})";
            return false;
        }

        if (!VerifySha256Sidecar(shaSidecar, actualDigest, out error))
            return false;

        // 2. Strictly require Ed25519 signature (<file>.sig or <file>.ed25519.sig) against pinned Release keyring
        var sigPath = ResolveSignaturePath(filePath);
        if (!File.Exists(sigPath))
        {
            error = $"companion Ed25519 signature missing ({sigPath})";
            return false;
        }

        if (!TryReadSignature(sigPath, out var sigBytes, out error))
            return false;

        if (!VerifyAgainstTrustedKeys(filePath, sigBytes, rawBytes, out var compKeyFound))
        {
            error = compKeyFound
                ? "companion Ed25519 signature INVALID — refusing to load"
                : "companion Ed25519 signing public key not found";
            return false;
        }

        verifiedBytes = rawBytes;
        return true;
    }

    /// <summary>Verification-only overload for companion files (e.g., <c>vocab.txt</c>).</summary>
    public static bool VerifyCompanionFile(string filePath, out string error)
        => VerifyCompanionFile(filePath, out _, out error);

    private static bool VerifySha256Sidecar(string sidecarPath, byte[] actualDigest, out string error)
    {
        error = string.Empty;
        string expected;
        try
        {
            // SCR-20261225-15 (MED-58): Enforce 4 KB bounded single-handle read to prevent OOM on oversized .sha256 sidecars.
            if (!TryReadBoundedSmallFile(sidecarPath, MaxSidecarFileBytes, out var rawBytes, out var readErr))
            {
                error = $"integrity manifest {readErr}";
                return false;
            }
            var content = Encoding.UTF8.GetString(rawBytes);
            if (content.Length > 0 && content[0] == '\uFEFF')
                content = content[1..];
            var nl = content.IndexOfAny(['\r', '\n']);
            expected = (nl >= 0 ? content[..nl] : content).Trim();
            // Tolerate "<sha256> <filename>" (sha256sum format): take token 0.
            var sp = expected.IndexOfAny([' ', '\t']);
            if (sp > 0) expected = expected[..sp];
            expected = expected.ToLowerInvariant();
        }
        catch (Exception)
        {
            error = "integrity manifest unreadable";
            return false;
        }

        if (expected.Length != 64 || !expected.All(Uri.IsHexDigit))
        {
            error = "integrity manifest malformed";
            return false;
        }

        var actualHex = Convert.ToHexString(actualDigest).ToLowerInvariant();
        if (!CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(expected),
            Encoding.ASCII.GetBytes(actualHex)))
        {
            error = "digest MISMATCH — refusing to load";
            return false;
        }

        return true;
    }

    /// <summary>
    /// Resolves the 32-byte Ed25519 verification public key (AI-03).
    /// </summary>
    /// <remarks>
    /// What: Enforces the compiled-in pinned release public key in Release builds and caps sidecar reads to 4 KB.
    /// How: Under !DEBUG returns PinnedReleasePublicKey32 directly; under DEBUG supports test sidecars via TryReadBoundedSmallFile.
    /// Why: Prevents trust-anchor hijack via attacker-dropped .pub files or MAGEN_MODEL_PUBLIC_KEY and eliminates sidecar OOM.
    /// </remarks>
    private static bool TryLoadPublicKey(string modelPath, out byte[] publicKey32)
    {
        publicKey32 = Array.Empty<byte>();
#if !DEBUG
        publicKey32 = PinnedReleasePublicKey32;
        return true;
#else
        var perModelPub = modelPath + ".pub";
        if (File.Exists(perModelPub))
        {
            if (!TryReadBoundedSmallFile(perModelPub, MaxSidecarFileBytes, out var raw, out _))
                return false;
            return TryParsePublicKeyBytes(raw, out publicKey32);
        }

        var modelDir = Path.GetDirectoryName(modelPath) ?? Path.Combine(AppContext.BaseDirectory, "models");
        string[] candidateFiles =
        {
            Path.Combine(modelDir, "magen-model-signing.pub"),
            Path.Combine(AppContext.BaseDirectory, "models", "magen-model-signing.pub"),
        };

        foreach (var path in candidateFiles)
        {
            if (!File.Exists(path)) continue;
            if (TryReadBoundedSmallFile(path, MaxSidecarFileBytes, out var raw, out _) &&
                TryParsePublicKeyBytes(raw, out publicKey32))
                return true;
        }

        var envKey = Environment.GetEnvironmentVariable("MAGEN_MODEL_PUBLIC_KEY");
        if (!string.IsNullOrWhiteSpace(envKey) && envKey.Length <= MaxSidecarFileBytes)
        {
            if (TryParsePublicKeyBytes(Encoding.UTF8.GetBytes(envKey.Trim()), out publicKey32))
                return true;
        }

        return false;
#endif
    }

    /// <summary>Single-handle bounded read for small cryptographic sidecar files (.sig / .pub, AI-03).</summary>
    internal static bool TryReadBoundedSmallFile(string path, int maxBytes, out byte[] bytes, out string error)
    {
        bytes = Array.Empty<byte>();
        error = string.Empty;
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (fs.Length <= 0 || fs.Length > maxBytes)
            {
                error = $"sidecar size out of bounds ({fs.Length} bytes; max {maxBytes})";
                return false;
            }

            var expectedLen = (int)fs.Length;
            var buf = new byte[expectedLen];
            var totalRead = 0;
            while (totalRead < expectedLen)
            {
                var read = fs.Read(buf, totalRead, expectedLen - totalRead);
                if (read == 0)
                {
                    error = "sidecar truncated during read";
                    return false;
                }
                totalRead += read;
            }

            if (fs.ReadByte() != -1)
            {
                error = "sidecar modified concurrently during read";
                return false;
            }

            bytes = buf;
            return true;
        }
        catch (Exception ex)
        {
            error = $"sidecar unreadable: {ex.Message}";
            return false;
        }
    }

    private static bool TryParsePublicKeyBytes(byte[] raw, out byte[] publicKey32)
    {
        publicKey32 = Array.Empty<byte>();
        if (raw.Length == 32)
        {
            publicKey32 = raw;
            return true;
        }

        // Strict RFC 8410 SubjectPublicKeyInfo DER for Ed25519: exact 12-byte OID header + 32-byte key.
        if (raw.Length == 44 && raw.AsSpan(0, 12).SequenceEqual(Ed25519SpkiPrefix))
        {
            publicKey32 = raw[12..];
            return true;
        }

        var text = Encoding.UTF8.GetString(raw).Trim();
        if (text.StartsWith("-----BEGIN", StringComparison.Ordinal))
        {
            var lines = text.Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .Select(l => l.Trim())
                .Where(l => !l.StartsWith("-----", StringComparison.Ordinal));
            var b64 = string.Concat(lines);
            try
            {
                var der = Convert.FromBase64String(b64);
                return TryParsePublicKeyBytes(der, out publicKey32);
            }
            catch { return false; }
        }

        if (text.Length == 64 && text.All(Uri.IsHexDigit))
        {
            publicKey32 = Convert.FromHexString(text);
            return true;
        }

        try
        {
            var decoded = Convert.FromBase64String(text);
            if (decoded.Length == 32 || decoded.Length == 44)
                return TryParsePublicKeyBytes(decoded, out publicKey32);
        }
        catch { /* not base64 */ }

        return false;
    }

    private static bool TryReadSignature(string sigPath, out byte[] sig64, out string error)
    {
        sig64 = Array.Empty<byte>();
        error = string.Empty;
        try
        {
            if (!TryReadBoundedSmallFile(sigPath, MaxSidecarFileBytes, out var raw, out var readErr))
            {
                error = $"Ed25519 signature {readErr}";
                return false;
            }
            if (raw.Length == 64)
            {
                sig64 = raw;
                return true;
            }

            var text = Encoding.UTF8.GetString(raw).Trim();
            if (text.Length == 128 && text.All(Uri.IsHexDigit))
            {
                sig64 = Convert.FromHexString(text);
                return true;
            }

            var decoded = Convert.FromBase64String(text);
            if (decoded.Length == 64)
            {
                sig64 = decoded;
                return true;
            }

            error = "Ed25519 signature malformed (expected 64 bytes)";
            return false;
        }
        catch (Exception ex)
        {
            error = $"Ed25519 signature unreadable: {ex.Message}";
            return false;
        }
    }

    /// <summary>
    /// Zero-dependency RFC 8032 Ed25519 signature verifier over in-memory buffers,
    /// hardened with small-order public key rejection (prevents torsion forgery).
    /// </summary>
    internal static class Ed25519Verifier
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

        public static bool Verify(byte[] publicKey, byte[] signature, byte[] message)
        {
            if (publicKey.Length != 32 || signature.Length != 64)
                return false;

            if (!TryDecodePoint(publicKey, out var a))
                return false;

            // QA FIX (Agent 8): Reject small-order public keys (order 1, 2, 4, or 8)
            // so Identity/torsion keys cannot forge signatures (e.g. R=Identity, s=0).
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
}
