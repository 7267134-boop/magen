using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Magen.AI.Worker;

/// <summary>
/// Magen 3.4 Bit-Exact Text Canonicalizer & Fast-Hash 4096 Feature Extractor.
/// Mirrors Python `magen_v34_text_and_mdic_build.py` (CRC32 + Head/Mid/Tail/ShortTail windowing).
/// </summary>
/// <remarks>
/// SCR-20261226-23 (LOW-66): Superseded legacy v3.4 archival engine retained solely for Wave06
/// regression compatibility; active production runtime uses DictaBERT INT8 + BinaryDictionary v2.
/// </remarks>
public sealed class MagenV34CanonicalTextEngine
{
    private static readonly uint[] Crc32Table = BuildCrc32Table();
    private static readonly Regex ZeroWidthRe = new(@"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad]", RegexOptions.Compiled);
    private static readonly Regex DiacriticsRe = new(@"[\u0591-\u05c7\u064b-\u065f\u0670]", RegexOptions.Compiled);
    private static readonly Regex PunctRe = new(@"[/\\?&=+%#@*:;|,.\-_()\[\]{}<>""'`~]+", RegexOptions.Compiled);
    private static readonly Regex SpacedLettersRe = new(@"\b(?:[a-z]\s+){3,}[a-z]\b", RegexOptions.Compiled);
    private static readonly Regex RepeatCharsRe = new(@"(.)\1{2,}", RegexOptions.Compiled);
    private static readonly Regex TokenRe = new(@"[a-z0-9\u0590-\u05ff\u0400-\u04ff\u0600-\u06ff\u00c0-\u024f_]+", RegexOptions.Compiled);

    public sealed record CollocationRule(string Id, string[] GroupA, string[] GroupB, float Score, string Category);

    private readonly Dictionary<char, string> _homoglyphs = new();
    private readonly Dictionary<char, string> _leet = new();
    private readonly Dictionary<string, string> _translit = new();
    private readonly List<CollocationRule> _collocations = new();

    public MagenV34CanonicalTextEngine(string canonicalizerJsonPath)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(canonicalizerJsonPath, Encoding.UTF8));
        var root = doc.RootElement;
        if (root.TryGetProperty("homoglyph_map", out var hm))
        {
            foreach (var p in hm.EnumerateObject())
                if (p.Name.Length == 1) _homoglyphs[p.Name[0]] = p.Value.GetString() ?? "";
        }
        if (root.TryGetProperty("leet_map", out var lm))
        {
            foreach (var p in lm.EnumerateObject())
                if (p.Name.Length == 1) _leet[p.Name[0]] = p.Value.GetString() ?? "";
        }
        if (root.TryGetProperty("translit_he_en", out var tm))
        {
            foreach (var p in tm.EnumerateObject())
                _translit[p.Name] = p.Value.GetString() ?? "";
        }
        if (root.TryGetProperty("collocation_rules", out var cr))
        {
            foreach (var item in cr.EnumerateArray())
            {
                var id = item.GetProperty("id").GetString() ?? "";
                var ga = ReadStringArray(item.GetProperty("group_a"));
                var gb = ReadStringArray(item.GetProperty("group_b"));
                var sc = item.GetProperty("score").GetSingle();
                var cat = item.GetProperty("category").GetString() ?? "";
                _collocations.Add(new CollocationRule(id, ga, gb, sc, cat));
            }
        }
    }

    private static string[] ReadStringArray(JsonElement arr)
    {
        var list = new List<string>();
        foreach (var el in arr.EnumerateArray()) list.Add(el.GetString() ?? "");
        return list.ToArray();
    }

    private static uint[] BuildCrc32Table()
    {
        var tbl = new uint[256];
        for (uint i = 0; i < 256; i++)
        {
            uint c = i;
            for (int k = 0; k < 8; k++)
                c = (c & 1) != 0 ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            tbl[i] = c;
        }
        return tbl;
    }

    public static uint Crc32(string s)
    {
        var bytes = Encoding.UTF8.GetBytes(s);
        uint c = 0xFFFFFFFFu;
        foreach (byte b in bytes)
            c = Crc32Table[(c ^ b) & 0xFF] ^ (c >> 8);
        return c ^ 0xFFFFFFFFu;
    }

    public string Canonicalize(string raw)
    {
        if (string.IsNullOrEmpty(raw)) return string.Empty;
        string s = raw;
        for (int i = 0; i < 3; i++)
        {
            string dec = WebUtility.HtmlDecode(Uri.UnescapeDataString(s.Replace('+', ' ')));
            if (dec == s) break;
            s = dec;
        }
        // [SCR-20261222-06 / HIGH-45] Sanitize unpaired UTF-16 surrogates so Normalize(FormKC) never throws ArgumentException.
        s = SanitizeUnpairedSurrogates(s).Normalize(NormalizationForm.FormKC).ToLowerInvariant();
        s = ZeroWidthRe.Replace(s, "");
        s = DiacriticsRe.Replace(s, "");
        s = PunctRe.Replace(s, " ");

        var words = s.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        var normWords = new List<string>(words.Length);
        var extraTokens = new List<string>();

        foreach (var w in words)
        {
            bool hasLatin = false, hasHomo = false, hasLeet = false;
            foreach (char ch in w)
            {
                if (ch >= 'a' && ch <= 'z') hasLatin = true;
                if (_homoglyphs.ContainsKey(ch)) hasHomo = true;
                if (_leet.ContainsKey(ch)) hasLeet = true;
            }
            // [SCR-20261222-06 / HIGH-45] Fold homoglyphs even for 100% Cyrillic/Greek tokens (not only mixed Latin+Homo).
            if (hasHomo)
            {
                var sb = new StringBuilder(w.Length);
                foreach (char ch in w) sb.Append(_homoglyphs.TryGetValue(ch, out var rep) ? rep : ch.ToString());
                var wf = sb.ToString();
                if (hasLatin)
                {
                    normWords.Add(wf);
                    extraTokens.Add(wf);
                }
                else
                {
                    normWords.Add(w);
                    if (wf != w) extraTokens.Add(wf);
                }
            }
            else
            {
                normWords.Add(w);
            }

            if (hasLatin && hasLeet)
            {
                var sb = new StringBuilder(w.Length);
                foreach (char ch in w) sb.Append(_leet.TryGetValue(ch, out var rep) ? rep : ch.ToString());
                var wl = RepeatCharsRe.Replace(sb.ToString(), "$1");
                if (wl != w) extraTokens.Add(wl);
            }

            var wc = RepeatCharsRe.Replace(w, "$1");
            if (wc != w) extraTokens.Add(wc);
        }

        string joined = string.Join(' ', normWords);
        foreach (Match m in SpacedLettersRe.Matches(joined))
            extraTokens.Add(m.Value.Replace(" ", ""));

        foreach (var kv in _translit)
            if (joined.Contains(kv.Key, StringComparison.Ordinal))
                extraTokens.Add(kv.Value);

        return extraTokens.Count > 0 ? joined + " " + string.Join(' ', extraTokens) : joined;
    }

    public float[] ExtractWindowFeatures(string text, int buckets = 4096)
    {
        var vec = new float[buckets];
        string canon = Canonicalize(text);
        var matches = TokenRe.Matches(canon);
        if (matches.Count == 0) return vec;

        var toks = new List<string>(matches.Count);
        foreach (Match m in matches) toks.Add(m.Value);
        if (toks.Count > 1024)
        {
            int mid = toks.Count / 2;
            var sliced = new List<string>(1024);
            sliced.AddRange(toks.GetRange(0, 384));
            sliced.AddRange(toks.GetRange(mid - 128, 256));
            sliced.AddRange(toks.GetRange(toks.Count - 384, 384));
            toks = sliced;
        }

        int mask = buckets - 1;
        for (int i = 0; i < toks.Count; i++)
        {
            string t = toks[i];
            vec[Crc32("w:" + t) & mask] += 1.0f;
            if (i + 1 < toks.Count)
                vec[Crc32("b:" + t + "_" + toks[i + 1]) & mask] += 1.2f;
            if (t.Length >= 4)
            {
                int step = t.Length <= 12 ? 1 : 2;
                for (int j = 0; j <= t.Length - 4; j += step)
                    vec[Crc32("c:" + t.Substring(j, 4)) & mask] += 0.5f;
            }
        }

        foreach (var rule in _collocations)
        {
            bool hitA = false, hitB = false;
            foreach (var a in rule.GroupA) if (canon.Contains(a, StringComparison.Ordinal)) { hitA = true; break; }
            if (hitA)
            {
                foreach (var b in rule.GroupB) if (canon.Contains(b, StringComparison.Ordinal)) { hitB = true; break; }
            }
            if (hitA && hitB)
                vec[Crc32("col:" + rule.Id) & mask] += 4.0f;
        }

        double sumSq = 0.0;
        for (int i = 0; i < buckets; i++)
        {
            if (vec[i] > 0f)
            {
                float v = MathF.Log(1.0f + vec[i]);
                vec[i] = v;
                sumSq += (double)v * v;
            }
        }
        float norm = (float)Math.Sqrt(sumSq);
        if (norm > 1e-6f)
        {
            for (int i = 0; i < buckets; i++) vec[i] /= norm;
        }
        return vec;
    }

    /// <summary>
    /// [SCR-20261222-06 / HIGH-45] Replaces unpaired UTF-16 high/low surrogates with U+FFFD
    /// so NormalizationForm.FormKC never crashes on malformed input or split surrogate pairs.
    /// </summary>
    internal static string SanitizeUnpairedSurrogates(string input)
    {
        if (string.IsNullOrEmpty(input)) return string.Empty;
        bool needsClean = false;
        for (int i = 0; i < input.Length; i++)
        {
            char c = input[i];
            if (char.IsHighSurrogate(c))
            {
                if (i + 1 < input.Length && char.IsLowSurrogate(input[i + 1]))
                {
                    i++;
                    continue;
                }
                needsClean = true;
                break;
            }
            if (char.IsLowSurrogate(c))
            {
                needsClean = true;
                break;
            }
        }
        if (!needsClean) return input;

        var sb = new StringBuilder(input.Length);
        for (int i = 0; i < input.Length; i++)
        {
            char c = input[i];
            if (char.IsHighSurrogate(c))
            {
                if (i + 1 < input.Length && char.IsLowSurrogate(input[i + 1]))
                {
                    sb.Append(c);
                    sb.Append(input[++i]);
                }
                else
                {
                    sb.Append('\uFFFD');
                }
            }
            else if (char.IsLowSurrogate(c))
            {
                sb.Append('\uFFFD');
            }
            else
            {
                sb.Append(c);
            }
        }
        return sb.ToString();
    }

    /// <summary>
    /// [SCR-20261222-06 / HIGH-45] Slices a string without ever splitting a UTF-16 surrogate pair.
    /// </summary>
    internal static string SafeSliceSurrogateBoundary(string text, int start, int length)
    {
        if (string.IsNullOrEmpty(text) || length <= 0) return string.Empty;
        int s = Math.Clamp(start, 0, text.Length);
        int e = s + Math.Clamp(length, 0, text.Length - s);

        if (s < text.Length && char.IsLowSurrogate(text[s]))
            s++;
        if (e > s && char.IsHighSurrogate(text[e - 1]))
            e--;

        return e > s ? text.Substring(s, e - s) : string.Empty;
    }

    public List<float[]> ExtractMultiWindowBatch(string text, int buckets = 4096)
    {
        if (string.IsNullOrEmpty(text))
            return new List<float[]> { ExtractWindowFeatures(string.Empty, buckets) };
        if (text.Length <= 320)
            return new List<float[]> { ExtractWindowFeatures(text, buckets) };
        int mid = text.Length / 2;
        int midStart = Math.Max(0, mid - 160);
        return new List<float[]>
        {
            ExtractWindowFeatures(SafeSliceSurrogateBoundary(text, 0, 320), buckets),
            ExtractWindowFeatures(SafeSliceSurrogateBoundary(text, midStart, Math.Min(320, text.Length - midStart)), buckets),
            ExtractWindowFeatures(SafeSliceSurrogateBoundary(text, text.Length - 320, 320), buckets),
            ExtractWindowFeatures(SafeSliceSurrogateBoundary(text, text.Length - 120, 120), buckets),
        };
    }
}
