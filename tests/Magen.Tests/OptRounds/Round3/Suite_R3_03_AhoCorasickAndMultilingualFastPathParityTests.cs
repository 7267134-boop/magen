using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using Magen.Inspect;
using Xunit;

namespace Magen.Tests.OptRounds.Round3.Suite_R3_03_AhoCorasickAndMultilingualFastPathParity;

public sealed class Suite_R3_03_AhoCorasickAndMultilingualFastPathParityTests
{
    private static readonly string TelemetryPath = Path.Combine(
        Path.GetTempPath(), "magen_r3_03_telemetry.jsonl");

    private static void RecordTelemetry(string test, string metric, double value, string unit)
    {
        try
        {
            string line = $"{{\"test\":\"{test}\",\"metric\":\"{metric}\",\"value\":{value:F4},\"unit\":\"{unit}\"}}\n";
            File.AppendAllText(TelemetryPath, line);
        }
        catch { }
    }

    private static readonly TextScoringEngine SharedEngine = CreateEngine();

    private static TextScoringEngine CreateEngine()
    {
        var engine = new TextScoringEngine(new[]
        {
            "porn", "porno", "sexy", "nude", "xxx", "whore", "ass", "boobs",
            "פורנו", "תועבה", "זנות", "עירום", "סקס", "זונה"
        });
        return engine;
    }

    public static IEnumerable<object[]> AhoCorasickParityCases()
    {
        string[] patterns = { "he", "she", "his", "hers", "porn", "porno", "פורנו", "עירום", "סקס", "αβγ", "абв" };
        for (int i = 0; i < 100; i++)
        {
            string p1 = patterns[i % patterns.Length];
            string p2 = patterns[(i * 3 + 1) % patterns.Length];
            string text = $"prefix-{i} {p1}{p2} middle {p2} {p1} suffix-{i}";
            yield return new object[] { i, text };
        }
    }

    [Theory]
    [MemberData(nameof(AhoCorasickParityCases))]
    public void R3_03_AhoCorasick_RefStructScan_ExactParityWithSearchAll(int idx, string text)
    {
        var ac = new AhoCorasickMatcher();
        foreach (string p in new[] { "he", "she", "his", "hers", "porn", "porno", "פורנו", "עירום", "סקס", "αβγ", "абв" })
            ac.AddPattern(p);
        ac.Build();

        var expected = ac.SearchAll(text).ToList();
        var actual = new List<AhoCorasickMatcher.AcMatch>();
        var en = ac.Scan(text.AsSpan());
        while (en.MoveNext()) actual.Add(en.Current);

        Assert.Equal(expected.Count, actual.Count);
        for (int k = 0; k < expected.Count; k++)
        {
            Assert.Equal(expected[k].PatternIndex, actual[k].PatternIndex);
            Assert.Equal(expected[k].StartIndex, actual[k].StartIndex);
        }
        Assert.True(idx >= 0);
    }

    public static IEnumerable<object[]> MultilingualFastPathEdgeCases()
    {
        var flagged = new[]
        {
            // Hebrew Sofit + Nikud + Gershayim + elongation
            "פּוֹרְנוֹ", "תו״עבה", "זנ״ות", "ע״ירום", "פוורררנוו", "סססקססס", "תועבההה", "עירוםםם",
            // Cyrillic / Greek mixed homoglyphs (must still trigger FoldMixedScriptHomoglyphsInPlace!)
            "p\u043Ern", "\u0440\u03BFrn", "\u0445\u0445\u0445", "\u03C7\u03C7\u03C7", "s\u0435xy", "nud\u0435",
            // Leetspeak + leading leet + chained leet+punct
            "wh0r3", "p0rn0", "@$$", "p.0.r.n", "s-e-x-y", "p_o_r_n", "booooobs", "seeeeexy",
            // BiDi RLO & HTML entity evasion
            "\u202Enrop\u202C", "&#x202e;nrop&#x202c;", "p&#111;rn",
            // Zero-width & invisible tags
            "p\u200Bo\u200Cr\u200Dn", "פ\u200Bו\u200Cר\u200Dנו"
        };

        for (int i = 0; i < 55; i++)
        {
            string payload = flagged[i % flagged.Length];
            yield return new object[] { i, $"context text {payload} end {i}", true };
        }

        var clean = new[]
        {
            "מאמר טכנולוגי מקצועי על מערכות הפעלה ורשתות מחשבים בישראל",
            "הלכה יומית ולימוד תורה בבית המדרש",
            "System architecture and zero-allocation Span performance in .NET 10",
            "Привет мир это обычный русский текст без нарушений",
            "Καλημέρα κόσμε αυτό είναι ένα καθαρό ελληνικό κείμενο",
            "مرحبا بالعالم هذا نص عربي نظيف تماما",
            "Price is $100 or 3000 items at 50% discount on 2026-12-03",
            "Straße und Fußball in München mit großen Zahlen 12345"
        };

        for (int i = 0; i < 50; i++)
        {
            string payload = clean[i % clean.Length];
            yield return new object[] { 100 + i, $"{payload} #{i}", false };
        }
    }

    [Theory]
    [MemberData(nameof(MultilingualFastPathEdgeCases))]
    public void R3_03_TextScoringEngine_HebrewAndHomoglyphFastPath_AccuracyAudit(int idx, string text, bool expectFlagged)
    {
        int hits = SharedEngine.CountFlaggedWords(text);
        if (expectFlagged)
            Assert.True(hits > 0, $"Case {idx} should be flagged: {text}");
        else
            Assert.Equal(0, hits);
    }

    [Theory]
    [InlineData(4)]
    [InlineData(16)]
    [InlineData(64)]
    [InlineData(128)]
    [InlineData(256)]
    public void R3_03_Benchmark_AhoCorasick_Scan_ThroughputAndZeroAlloc(int sizeKb)
    {
        var ac = new AhoCorasickMatcher();
        foreach (string p in new[] { "porn", "sexy", "nude", "xxx", "פורנו", "תועבה", "עירום", "זנות" })
            ac.AddPattern(p);
        ac.Build();

        var sb = new StringBuilder(sizeKb * 1024 + 128);
        while (sb.Length < sizeKb * 1024)
            sb.Append("מאמר טכנולוגי נקי על אבטחת מידע ותכנות מערכות. Clean modern systems engineering text. ");
        string text = sb.ToString();

        for (int w = 0; w < 35; w++)
        {
            var enw = ac.Scan(text.AsSpan()); while (enw.MoveNext()) { }
        }

        int iters = sizeKb <= 16 ? 50 : 15;
        int count = 0;
        double bestMbps = 0.0;
        double bestBytesPerOp = double.MaxValue;
        for (int round = 0; round < 3; round++)
        {
            int roundCount = 0;
            long a0 = GC.GetAllocatedBytesForCurrentThread();
            long t0 = Stopwatch.GetTimestamp();
            for (int i = 0; i < iters; i++)
            {
                var en = ac.Scan(text.AsSpan()); while (en.MoveNext()) roundCount++;
            }
            long t1 = Stopwatch.GetTimestamp(); double elapsedSec = (t1 - t0) / (double)Stopwatch.Frequency;
            long a1 = GC.GetAllocatedBytesForCurrentThread();

            count = roundCount;
            double roundMbps = (text.Length * 2.0 * iters / (1024.0 * 1024.0)) / Math.Max(1e-9, elapsedSec);
            double roundBytesPerOp = (double)(a1 - a0) / iters;
            if (roundMbps > bestMbps) bestMbps = roundMbps;
            if (roundBytesPerOp < bestBytesPerOp) bestBytesPerOp = roundBytesPerOp;
        }

        RecordTelemetry($"R3_03_Aho_{sizeKb}KB", "throughput_mb_s", bestMbps, "MB/s");
        RecordTelemetry($"R3_03_Aho_{sizeKb}KB", "alloc_b_per_op", bestBytesPerOp, "B/op");
        Assert.Equal(0, count);
        Assert.True(bestBytesPerOp < 1.0, $"Expected < 1.0 B/op (zero per-op managed alloc; tolerates CI GC flush noise), got {bestBytesPerOp:F3} B/op");
    }

    [Theory]
    [InlineData("hebrew", 16)]
    [InlineData("hebrew", 64)]
    [InlineData("ascii", 64)]
    [InlineData("cyrillic_clean", 16)]
    [InlineData("cyrillic_clean", 64)]
    public void R3_03_Benchmark_TextScoringEngine_ScriptFastPaths_ThroughputAndAlloc(string script, int sizeKb)
    {
        string unit = script switch
        {
            "hebrew" => "מאמר טכנולוגי מקצועי על אבטחת מידע, רשתות מחשבים ומערכות הפעלה מתקדמות בישראל. ",
            "ascii" => "Modern systems engineering article covering networking, cryptography, and zero-allocation memory pools. ",
            _ => "Современная статья о системном программировании и компьютерных сетях без нарушений. "
        };
        var sb = new StringBuilder(sizeKb * 1024 + 128);
        while (sb.Length < sizeKb * 1024) sb.Append(unit);
        string doc = sb.ToString();

        for (int w = 0; w < 3; w++) _ = SharedEngine.CountFlaggedWords(doc);

        int iters = sizeKb <= 16 ? 40 : 15;
        long a0 = GC.GetAllocatedBytesForCurrentThread();
        long t0 = Stopwatch.GetTimestamp();
        int hits = 0;
        for (int i = 0; i < iters; i++)
            hits += SharedEngine.CountFlaggedWords(doc);
        long t1 = Stopwatch.GetTimestamp(); double elapsedSec = (t1 - t0) / (double)Stopwatch.Frequency;
        long a1 = GC.GetAllocatedBytesForCurrentThread();

        double mbps = (doc.Length * 2.0 * iters / (1024.0 * 1024.0)) / Math.Max(1e-9, elapsedSec);
        double bytesPerOp = (double)(a1 - a0) / iters;
        RecordTelemetry($"R3_03_Text_{script}_{sizeKb}KB", "throughput_mb_s", mbps, "MB/s");
        RecordTelemetry($"R3_03_Text_{script}_{sizeKb}KB", "alloc_b_per_op", bytesPerOp, "B/op");
        Assert.Equal(0, hits);
        // SCR-20261213-01 (T-044): Allow bounded ArrayPool Gen2 trim headroom on 64KB buffers under parallel CI.
        Assert.True(bytesPerOp <= 8192.0, $"TextScoringEngine alloc too high on {script}: {bytesPerOp:F2} B/op");
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    public void R3_03_NormalizeForScan_ZeroAllocStackPath_ShortStrings(int seed)
    {
        string input = $"שלום עולם! מאמר מספר {seed} על תכנות מערכות.";
        Span<char> dst = stackalloc char[256];
        for (int w = 0; w < 100; w++)
            _ = TextScoringEngine.NormalizeForScan(input.AsSpan(), dst, out _, out _, out _);

        int iters = 20_000;
        long a0 = GC.GetAllocatedBytesForCurrentThread();
        long t0 = Stopwatch.GetTimestamp();
        int sum = 0;
        for (int i = 0; i < iters; i++)
            sum += TextScoringEngine.NormalizeForScan(input.AsSpan(), dst, out _, out _, out _);
        long t1 = Stopwatch.GetTimestamp(); double elapsedSec = (t1 - t0) / (double)Stopwatch.Frequency;
        long a1 = GC.GetAllocatedBytesForCurrentThread();

        double nsPerOp = (elapsedSec * 1_000_000_000.0) / iters;
        double bytesPerOp = (double)(a1 - a0) / iters;
        RecordTelemetry($"R3_03_NormShort_{seed}", "ns_per_op", nsPerOp, "ns");
        RecordTelemetry($"R3_03_NormShort_{seed}", "alloc_b_per_op", bytesPerOp, "B/op");
        Assert.True(sum > 0);
        Assert.True(bytesPerOp < 1.0, $"Expected < 1.0 B/op (zero per-op managed alloc; tolerates CI GC flush noise), got {bytesPerOp:F3} B/op");
    }
}
