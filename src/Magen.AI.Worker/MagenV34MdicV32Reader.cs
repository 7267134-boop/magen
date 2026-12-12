using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Magen.AI.Worker;

/// <summary>
/// Magen 3.4 MDIC v3.2 Encrypted Multilingual Lexicon & Collocation Reader (SHA256-CTR, zero plaintext on disk).
/// </summary>
public sealed class MagenV34MdicV32Reader
{
    public HashSet<string> BlockedTerms { get; } = new(StringComparer.Ordinal);
    public HashSet<string> AllowlistTerms { get; } = new(StringComparer.Ordinal);
    public List<MagenV34CanonicalTextEngine.CollocationRule> Collocations { get; } = new();
    public int VersionMajor { get; }
    public int VersionMinor { get; }

    public MagenV34MdicV32Reader(string mdicPath, string keyPassphrase = "MAGEN-MDIC-V3.2-2026-PROD-KEY")
    {
        byte[] blob = File.ReadAllBytes(mdicPath);
        if (blob.Length < 28 || Encoding.ASCII.GetString(blob, 0, 4) != "MDIC")
            throw new InvalidDataException("Invalid MDIC header magic.");

        VersionMajor = BitConverter.ToUInt16(blob, 4);
        VersionMinor = BitConverter.ToUInt16(blob, 6);
        uint encLen = BitConverter.ToUInt32(blob, 8);
        if (blob.Length < 28 + encLen)
            throw new InvalidDataException("Truncated MDIC payload.");

        byte[] nonce = new byte[16];
        Buffer.BlockCopy(blob, 12, nonce, 0, 16);
        byte[] key = SHA256.HashData(Encoding.UTF8.GetBytes(keyPassphrase));
        byte[] dec = new byte[encLen];

        byte[] blockIn = new byte[32 + 16 + 4];
        Buffer.BlockCopy(key, 0, blockIn, 0, 32);
        Buffer.BlockCopy(nonce, 0, blockIn, 32, 16);

        uint ctr = 0;
        for (int i = 0; i < encLen; i += 32)
        {
            BitConverter.TryWriteBytes(blockIn.AsSpan(48, 4), ctr);
            byte[] ks = SHA256.HashData(blockIn);
            int chunk = (int)Math.Min(32, encLen - i);
            for (int j = 0; j < chunk; j++)
                dec[i + j] = (byte)(blob[28 + i + j] ^ ks[j]);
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

    public float EvaluateCanonicalText(string canonicalText)
    {
        if (string.IsNullOrEmpty(canonicalText)) return 0f;
        foreach (var allow in AllowlistTerms)
            if (allow.Length > 0 && canonicalText.Contains(allow, StringComparison.Ordinal))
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
