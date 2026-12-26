using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Magen.AI.Worker;

/// <summary>
/// Magen 3.4 MDIC v3.2 / v3.3 Encrypted Multilingual Lexicon &amp; Collocation Reader.
/// [SCR-20261222-06 / HIGH-46] Hardened:
/// - Removed hardcoded default passphrase; explicit non-empty keyPassphrase is required.
/// - Added LoadVerified(...) enforcing ModelIntegrity.VerifyCompanionFile (Ed25519 + SHA-256) TOCTOU-free.
/// - Added 64-bit encLen bounds + 64 MB cap guard against integer overflow / OOM.
/// - Added authenticated MDIC v3.3 envelope (HMAC-SHA256 verified in constant time before decrypting).
/// - Enforced word-boundary allowlist matching to prevent substring allowlist bypasses.
/// </summary>
/// <remarks>
/// SCR-20261226-23 (LOW-66): Superseded legacy v3.4 archival reader retained solely for Wave06
/// regression compatibility; active production runtime uses Magen.Inspect.BinaryDictionary (MDIC v2).
/// </remarks>
public sealed class MagenV34MdicV32Reader
{
    internal static readonly uint MaxMdicPayloadBytes = 64u * 1024u * 1024u;
    private static readonly int HeaderSizeBytes = 28;
    private static readonly int HmacTagSizeBytes = 32;

    public HashSet<string> BlockedTerms { get; } = new(StringComparer.Ordinal);
    public HashSet<string> AllowlistTerms { get; } = new(StringComparer.Ordinal);
    public List<MagenV34CanonicalTextEngine.CollocationRule> Collocations { get; } = new();
    public int VersionMajor { get; }
    public int VersionMinor { get; }
    public bool IsAuthenticatedEnvelope { get; }

    /// <summary>
    /// [SCR-20261222-06 / HIGH-46] Production TOCTOU-free loader: verifies Ed25519 signature + SHA-256 sidecar
    /// via <see cref="ModelIntegrity.VerifyCompanionFile(string, out byte[], out string, long)"/> before decrypting.
    /// </summary>
    public static MagenV34MdicV32Reader LoadVerified(string mdicPath, string keyPassphrase)
    {
        if (string.IsNullOrWhiteSpace(keyPassphrase))
            throw new ArgumentException("MDIC key passphrase must be explicitly provided.", nameof(keyPassphrase));

        if (!ModelIntegrity.VerifyCompanionFile(mdicPath, out byte[] verifiedBytes, out string error, MaxMdicPayloadBytes + HeaderSizeBytes + HmacTagSizeBytes))
            throw new CryptographicException($"Refusing unsigned or tampered MDIC file '{mdicPath}': {error}");

        return new MagenV34MdicV32Reader(verifiedBytes, keyPassphrase);
    }

    /// <summary>
    /// [SCR-20261222-06 / HIGH-46] Creates an authenticated MDIC v3.3 binary envelope
    /// (Header + SHA256-CTR ciphertext + 32-byte HMAC-SHA256 tag over Header||Ciphertext).
    /// </summary>
    public static byte[] CreateAuthenticatedV33Blob(byte[] plaintextUtf8Json, string keyPassphrase)
    {
        ArgumentNullException.ThrowIfNull(plaintextUtf8Json);
        if (string.IsNullOrWhiteSpace(keyPassphrase))
            throw new ArgumentException("MDIC key passphrase must be explicitly provided.", nameof(keyPassphrase));
        if ((uint)plaintextUtf8Json.Length == 0 || (uint)plaintextUtf8Json.Length > MaxMdicPayloadBytes)
            throw new ArgumentOutOfRangeException(nameof(plaintextUtf8Json), "MDIC payload size out of allowed bounds.");

        uint encLen = (uint)plaintextUtf8Json.Length;
        byte[] blob = new byte[HeaderSizeBytes + encLen + HmacTagSizeBytes];
        blob[0] = (byte)'M'; blob[1] = (byte)'D'; blob[2] = (byte)'I'; blob[3] = (byte)'C';
        BitConverter.TryWriteBytes(blob.AsSpan(4, 2), (ushort)3);
        BitConverter.TryWriteBytes(blob.AsSpan(6, 2), (ushort)3);
        BitConverter.TryWriteBytes(blob.AsSpan(8, 4), encLen);

        byte[] nonce = new byte[16];
        RandomNumberGenerator.Fill(nonce);
        Buffer.BlockCopy(nonce, 0, blob, 12, 16);

        byte[] encKey = SHA256.HashData(Encoding.UTF8.GetBytes(keyPassphrase));
        byte[] blockIn = new byte[32 + 16 + 4];
        Buffer.BlockCopy(encKey, 0, blockIn, 0, 32);
        Buffer.BlockCopy(nonce, 0, blockIn, 32, 16);

        uint ctr = 0;
        Span<byte> ks = stackalloc byte[32];
        for (int i = 0; i < encLen; i += 32)
        {
            BitConverter.TryWriteBytes(blockIn.AsSpan(48, 4), ctr);
            SHA256.HashData(blockIn, ks);
            int chunk = (int)Math.Min(32, encLen - i);
            for (int j = 0; j < chunk; j++)
                blob[HeaderSizeBytes + i + j] = (byte)(plaintextUtf8Json[i + j] ^ ks[j]);
            ctr++;
        }

        byte[] macKey = DeriveV33MacKey(keyPassphrase);
        byte[] tag = HMACSHA256.HashData(macKey, blob.AsSpan(0, HeaderSizeBytes + (int)encLen));
        Buffer.BlockCopy(tag, 0, blob, HeaderSizeBytes + (int)encLen, HmacTagSizeBytes);
        return blob;
    }

    private static byte[] DeriveV33MacKey(string keyPassphrase)
        => SHA256.HashData(Encoding.UTF8.GetBytes("MAGEN-MDIC-MAC-V3.3:" + keyPassphrase));

    public MagenV34MdicV32Reader(string mdicPath, string keyPassphrase)
        : this(File.ReadAllBytes(mdicPath), keyPassphrase)
    {
    }

    internal MagenV34MdicV32Reader(byte[] blob, string keyPassphrase)
    {
        ArgumentNullException.ThrowIfNull(blob);
        if (string.IsNullOrWhiteSpace(keyPassphrase))
            throw new ArgumentException("MDIC key passphrase must be explicitly provided.", nameof(keyPassphrase));

        if (blob.Length < HeaderSizeBytes || Encoding.ASCII.GetString(blob, 0, 4) != "MDIC")
            throw new InvalidDataException("Invalid MDIC header magic.");

        VersionMajor = BitConverter.ToUInt16(blob, 4);
        VersionMinor = BitConverter.ToUInt16(blob, 6);
        uint encLen = BitConverter.ToUInt32(blob, 8);
        if (encLen == 0 || encLen > MaxMdicPayloadBytes)
            throw new InvalidDataException($"MDIC payload length {encLen} exceeds safe bounds (1..{MaxMdicPayloadBytes}).");

        bool requiresMac = VersionMajor > 3 || (VersionMajor == 3 && VersionMinor >= 3);
        long requiredLen = (long)HeaderSizeBytes + encLen + (requiresMac ? HmacTagSizeBytes : 0L);
        if (blob.LongLength < requiredLen)
            throw new InvalidDataException("Truncated MDIC payload.");

        if (requiresMac)
        {
            byte[] macKey = DeriveV33MacKey(keyPassphrase);
            ReadOnlySpan<byte> signedRegion = blob.AsSpan(0, HeaderSizeBytes + (int)encLen);
            ReadOnlySpan<byte> storedTag = blob.AsSpan(HeaderSizeBytes + (int)encLen, HmacTagSizeBytes);
            byte[] expectedTag = HMACSHA256.HashData(macKey, signedRegion);
            if (!CryptographicOperations.FixedTimeEquals(expectedTag, storedTag))
                throw new CryptographicException("MDIC v3.3 HMAC-SHA256 authentication failed (wrong key or tampered ciphertext).");
            IsAuthenticatedEnvelope = true;
        }

        byte[] nonce = new byte[16];
        Buffer.BlockCopy(blob, 12, nonce, 0, 16);
        byte[] key = SHA256.HashData(Encoding.UTF8.GetBytes(keyPassphrase));
        byte[] dec = new byte[encLen];

        byte[] blockIn = new byte[32 + 16 + 4];
        Buffer.BlockCopy(key, 0, blockIn, 0, 32);
        Buffer.BlockCopy(nonce, 0, blockIn, 32, 16);

        uint ctr = 0;
        Span<byte> ks = stackalloc byte[32];
        for (int i = 0; i < encLen; i += 32)
        {
            BitConverter.TryWriteBytes(blockIn.AsSpan(48, 4), ctr);
            SHA256.HashData(blockIn, ks);
            int chunk = (int)Math.Min(32, encLen - i);
            for (int j = 0; j < chunk; j++)
                dec[i + j] = (byte)(blob[HeaderSizeBytes + i + j] ^ ks[j]);
            ctr++;
        }

        using var doc = JsonDocument.Parse(dec);
        var root = doc.RootElement;
        if (root.TryGetProperty("blocked_terms", out var bt))
            foreach (var el in bt.EnumerateArray()) BlockedTerms.Add(el.GetString() ?? "");
        if (root.TryGetProperty("allowlist_terms", out var at))
            foreach (var el in at.EnumerateArray()) AllowlistTerms.Add(el.GetString() ?? "");
        if (root.TryGetProperty("collocation_rules", out var cr))
        {
            foreach (var item in cr.EnumerateArray())
            {
                var ga = new List<string>();
                foreach (var x in item.GetProperty("group_a").EnumerateArray()) ga.Add(x.GetString() ?? "");
                var gb = new List<string>();
                foreach (var x in item.GetProperty("group_b").EnumerateArray()) gb.Add(x.GetString() ?? "");
                Collocations.Add(new MagenV34CanonicalTextEngine.CollocationRule(
                    item.GetProperty("id").GetString() ?? "",
                    ga.ToArray(), gb.ToArray(),
                    item.GetProperty("score").GetSingle(),
                    item.GetProperty("category").GetString() ?? ""
                ));
            }
        }
    }

    /// <summary>
    /// [SCR-20261222-06 / HIGH-46] Word-boundary matcher so allowlist terms never match as substrings
    /// inside concatenated blocked words (e.g. "torah" will not match "torahporn").
    /// </summary>
    internal static bool ContainsWholePhrase(string text, string phrase)
    {
        if (string.IsNullOrEmpty(text) || string.IsNullOrEmpty(phrase)) return false;
        int start = 0;
        while (start <= text.Length - phrase.Length)
        {
            int idx = text.IndexOf(phrase, start, StringComparison.Ordinal);
            if (idx < 0) return false;
            bool leftOk = idx == 0 || !char.IsLetterOrDigit(text[idx - 1]);
            int after = idx + phrase.Length;
            bool rightOk = after == text.Length || !char.IsLetterOrDigit(text[after]);
            if (leftOk && rightOk) return true;
            start = idx + 1;
        }
        return false;
    }

    public float EvaluateCanonicalText(string canonicalText)
    {
        if (string.IsNullOrEmpty(canonicalText)) return 0f;
        foreach (var allow in AllowlistTerms)
            if (allow.Length > 0 && ContainsWholePhrase(canonicalText, allow))
                return 0f;

        float maxScore = 0f;
        foreach (var rule in Collocations)
        {
            bool a = false, b = false;
            foreach (var ta in rule.GroupA) if (canonicalText.Contains(ta, StringComparison.Ordinal)) { a = true; break; }
            if (a) foreach (var tb in rule.GroupB) if (canonicalText.Contains(tb, StringComparison.Ordinal)) { b = true; break; }
            if (a && b && rule.Score > maxScore) maxScore = rule.Score;
        }
        if (maxScore >= 0.9f) return maxScore;

        foreach (var term in BlockedTerms)
        {
            if (term.Length >= 3 && canonicalText.Contains(term, StringComparison.Ordinal))
                return 0.95f;
        }
        return maxScore;
    }
}
