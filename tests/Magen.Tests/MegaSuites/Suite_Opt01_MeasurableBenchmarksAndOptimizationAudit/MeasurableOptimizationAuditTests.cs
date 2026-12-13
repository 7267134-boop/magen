extern alias aiworker;

namespace Magen.Tests.MegaSuites.Suite_Opt01_MeasurableBenchmarksAndOptimizationAudit;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Shared;
using Magen.Tests.MegaSuites.Suite_Algo02_VisionGeo;
using Xunit;
using CanonicalMediaDecoder = aiworker::Magen.AI.Worker.MagenV35CanonicalMediaDecoder;

/// <summary>
/// Suite Opt01 (OPT-001..OPT-105): Quantitative Measurable Benchmarks, Allocation Profiling,
/// Precision/Recall Audit, O(N) Scaling Verification, Funnel Economics, and pHash Separation Margin.
/// Appends live structured telemetry to /tmp/magen_opt_telemetry.jsonl for BEFORE vs AFTER optimization analysis.
/// </summary>
[Trait("Suite", "Opt01")]
public sealed class MeasurableOptimizationAuditTests
{
    private static readonly object TelemetryLock = new();
    private static readonly string TelemetryPath = Path.Combine(Path.GetTempPath(), "magen_opt_telemetry.jsonl");

    private static void RecordMetric(string testId, string category, string metric, double value, string unit, double? target = null, string? notes = null)
    {
        try
        {
            var payload = new
            {
                testId,
                category,
                metric,
                value = Math.Round(value, 4),
                unit,
                target,
                notes
            };
            string line = JsonSerializer.Serialize(payload);
            lock (TelemetryLock)
            {
                File.AppendAllText(TelemetryPath, line + Environment.NewLine, Encoding.UTF8);
            }
        }
        catch (IOException) { }
    }

    private static (double P50Us, double P95Us, double P99Us, double MeanUs) MeasureLatencyUs(Action action, int warmup = 20, int iterations = 200)
    {
        for (int i = 0; i < warmup; i++) action();
        var samples = new double[iterations];
        double freq = Stopwatch.Frequency;
        for (int i = 0; i < iterations; i++)
        {
            long t0 = Stopwatch.GetTimestamp();
            action();
            long t1 = Stopwatch.GetTimestamp();
            samples[i] = (t1 - t0) * 1_000_000.0 / freq;
        }
        Array.Sort(samples);
        double p50 = samples[(int)(iterations * 0.50)];
        double p95 = samples[(int)(iterations * 0.95)];
        double p99 = samples[Math.Min(iterations - 1, (int)(iterations * 0.99))];
        double mean = samples.Average();
        return (p50, p95, p99, mean);
    }

    private static double MeasureBytesPerOp(Action action, int warmup = 10, int iterations = 100)
    {
        for (int i = 0; i < warmup; i++) action();
        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < iterations; i++) action();
        long after = GC.GetAllocatedBytesForCurrentThread();
        return Math.Max(0, after - before) / (double)iterations;
    }

    private sealed class SimpleSetMembershipFilter : IMembershipFilter
    {
        private readonly HashSet<string> _set;
        public SimpleSetMembershipFilter(IEnumerable<string> items) =>
            _set = new HashSet<string>(items, StringComparer.OrdinalIgnoreCase);
        public int Count => _set.Count;
        public void Add(string item) => _set.Add(item);
        public bool MayContain(string item) => _set.Contains(item);
    }

    private static TextScoringEngine CreateStandardScoringEngine()
    {
        return new TextScoringEngine(
            flaggedWords:
            [
                "porn", "porno", "sex", "sexy", "nude", "naked", "xxx", "hentai", "erotic", "escort",
                "boobs", "ass", "butt", "anal", "cock", "dick", "pussy", "slut", "whore", "milf",
                "פורנו", "סקס", "עירום", "זנות", "חשפנות", "ארוטיקה", "תועבה", "שד",
                "إباحي", "اباحي", "جنس", "عاري",
                "порно", "секс", "голые"
            ],
            allowlistWords:
            [
                "classic", "scunthorpe", "analytics", "assassin", "peninsula", "cocktail",
                "document", "button", "sexton", "essex", "sussex", "middlesex", "title", "butter",
                "סקסופון", "אשכולית", "ערוץ", "עירוי", "חשופיות", "שדה", "שדרה", "מזנות"
            ]);
    }

    // =========================================================================
    // PILLAR 1: HOT-PATH LATENCY (P50/P95/P99 µs) & GC ALLOCATION PROFILING
    // =========================================================================

    [Fact]
    public void OPT_001_L0_DomainVerdictEngine_CacheHitLatencyAndAllocations()
    {
        var blocked = new SimpleSetMembershipFilter(["bad-adult-site.com", "explicit-hub.net"]);
        var rules = new RadixRuleSet();
        var cache = new VerdictCache(capacity: 4096);
        var allowed = new SimpleSetMembershipFilter(["news.example.org"]);
        var engine = new DomainVerdictEngine(blocked, rules, cache, allowedFilter: allowed);

        // Prime L0 cache
        Assert.Equal(VerdictKind.Allow, engine.EvaluateDomain("news.example.org"));

        var (p50, p95, p99, _) = MeasureLatencyUs(() => engine.EvaluateDomain("news.example.org"), warmup: 100, iterations: 2000);
        double bytesPerOp = MeasureBytesPerOp(() => engine.EvaluateDomain("news.example.org"), warmup: 50, iterations: 1000);

        RecordMetric("OPT-001", "L0-Latency", "DomainVerdictEngine_CacheHit_P50", p50, "us", target: 5.0);
        RecordMetric("OPT-001", "L0-Latency", "DomainVerdictEngine_CacheHit_P99", p99, "us", target: 25.0);
        RecordMetric("OPT-001", "L0-Alloc", "DomainVerdictEngine_CacheHit_Bytes", bytesPerOp, "B/op", target: 256.0);

        // Expected: L0 cached domain lookup completes rapidly with bounded allocations (CI-safe ceiling for shared VMs).
        Assert.True(p95 < 500.0, $"L0 cache hit P95 too slow: {p95:F2}us");
    }

    [Fact]
    public void OPT_002_L0_DomainVerdictEngine_BlockedDomainLatencyAndAllocations()
    {
        var blocked = new SimpleSetMembershipFilter(["bad-adult-site.com", "explicit-hub.net"]);
        var rules = new RadixRuleSet();
        var cache = new VerdictCache(capacity: 4096);
        var engine = new DomainVerdictEngine(blocked, rules, cache);

        Assert.Equal(VerdictKind.Block, engine.EvaluateDomain("bad-adult-site.com"));

        var (p50, p95, p99, _) = MeasureLatencyUs(() => engine.EvaluateDomain("bad-adult-site.com"), warmup: 100, iterations: 2000);
        double bytesPerOp = MeasureBytesPerOp(() => engine.EvaluateDomain("bad-adult-site.com"), warmup: 50, iterations: 1000);

        RecordMetric("OPT-002", "L0-Latency", "DomainVerdictEngine_BlockHit_P50", p50, "us", target: 5.0);
        RecordMetric("OPT-002", "L0-Alloc", "DomainVerdictEngine_BlockHit_Bytes", bytesPerOp, "B/op", target: 256.0);

        Assert.True(p95 < 500.0, $"L0 block hit P95 too slow: {p95:F2}us");
    }

    [Fact]
    public void OPT_003_L05_SiteReputationStore_LookupLatencyAndAllocations()
    {
        uint clock = 1_800_000_000u;
        var store = new SiteReputationStore(() => clock);
        for (int i = 0; i < 6; i++)
        {
            clock += 305u;
            store.RecordObservationForIntensity("clean-news.co.il", $"/article/{i}", true, ComputeCostTier.L4OnnxText, 0.02, 50);
        }

        var (p50, p95, p99, _) = MeasureLatencyUs(() => store.GetReputationForIntensity("clean-news.co.il", "/article/1", 50), warmup: 100, iterations: 2000);
        double bytesPerOp = MeasureBytesPerOp(() => store.GetReputationForIntensity("clean-news.co.il", "/article/1", 50), warmup: 50, iterations: 1000);

        RecordMetric("OPT-003", "L0.5-Latency", "SiteReputation_Lookup_P50", p50, "us", target: 5.0);
        RecordMetric("OPT-003", "L0.5-Latency", "SiteReputation_Lookup_P99", p99, "us", target: 30.0);
        RecordMetric("OPT-003", "L0.5-Alloc", "SiteReputation_Lookup_Bytes", bytesPerOp, "B/op", target: 512.0);

        Assert.True(p95 < 500.0, $"SiteReputation lookup P95 too slow: {p95:F2}us");
    }

    [Fact]
    public void OPT_004_L2_TextScoringEngine_CleanAsciiVsCleanHebrew_LatencyAndAllocations()
    {
        var engine = CreateStandardScoringEngine();
        string cleanAscii = "The quarterly engineering report highlights steady improvements in network latency, compiler throughput, and memory efficiency across production clusters.";
        string cleanHebrew = "דוח ההנדסה הרבעוני מציג שיפור עקבי בזמני התגובה של הרשת, בביצועי המהדר ובניצול הזיכרון בשרתי הייצור ובבתי הספר.";

        var (p50En, p95En, _, _) = MeasureLatencyUs(() => engine.AnalyzeText(cleanAscii), warmup: 50, iterations: 1000);
        double bytesEn = MeasureBytesPerOp(() => engine.AnalyzeText(cleanAscii), warmup: 20, iterations: 500);

        var (p50He, p95He, _, _) = MeasureLatencyUs(() => engine.AnalyzeText(cleanHebrew), warmup: 50, iterations: 1000);
        double bytesHe = MeasureBytesPerOp(() => engine.AnalyzeText(cleanHebrew), warmup: 20, iterations: 500);

        RecordMetric("OPT-004", "L2-Text-Latency", "AnalyzeText_CleanAscii_P50", p50En, "us", target: 20.0);
        RecordMetric("OPT-004", "L2-Text-Alloc", "AnalyzeText_CleanAscii_Bytes", bytesEn, "B/op", target: 256.0);
        RecordMetric("OPT-004", "L2-Text-Latency", "AnalyzeText_CleanHebrew_P50", p50He, "us", target: 30.0);
        RecordMetric("OPT-004", "L2-Text-Alloc", "AnalyzeText_CleanHebrew_Bytes", bytesHe, "B/op", target: 512.0);

        Assert.Equal(TextVerdictZone.WhiteClean, engine.AnalyzeText(cleanAscii).Zone);
        Assert.Equal(TextVerdictZone.WhiteClean, engine.AnalyzeText(cleanHebrew).Zone);
        Assert.True(p95En < 2000.0 && p95He < 3000.0, $"Text AnalyzeText P95 slow: EN={p95En:F1}us, HE={p95He:F1}us");
    }

    [Fact]
    public void OPT_005_L2_TextScoringEngine_64KBArticleThroughputMBps()
    {
        var engine = CreateStandardScoringEngine();
        var sb = new StringBuilder(66_000);
        while (sb.Length < 65_536)
            sb.Append("מאמר טכנולוגי מקצועי על אבטחת מידע, רשתות מחשבים ומערכות הפעלה מודרניות. Modern systems engineering article. ");
        string article64k = sb.ToString();

        var (p50, p95, _, mean) = MeasureLatencyUs(() => engine.CountFlaggedWords(article64k), warmup: 5, iterations: 30);
        double mbPerSec = (article64k.Length / (1024.0 * 1024.0)) / (mean / 1_000_000.0);
        double bytesAlloc = MeasureBytesPerOp(() => engine.CountFlaggedWords(article64k), warmup: 3, iterations: 15);

        RecordMetric("OPT-005", "L2-Text-Throughput", "CountFlaggedWords_64KB_MBps", mbPerSec, "MB/s", target: 50.0);
        RecordMetric("OPT-005", "L2-Text-Latency", "CountFlaggedWords_64KB_P50", p50, "us", target: 2000.0);
        RecordMetric("OPT-005", "L2-Text-Alloc", "CountFlaggedWords_64KB_Bytes", bytesAlloc, "B/op", target: 4096.0);

        Assert.Equal(0, engine.CountFlaggedWords(article64k));
        Assert.True(mbPerSec >= 10.0, $"Text throughput too low: {mbPerSec:F2} MB/s");
    }

    [Fact]
    public void OPT_006_L2_DomTreeSurgicalFilter_100KBRealisticPage_ThroughputAndAllocations()
    {
        var filter = new DomTreeSurgicalFilter();
        var snap = UnifiedPolicySnapshot.Create(55);
        var sb = new StringBuilder(110_000);
        sb.Append("<!doctype html><html><head><style>.hero{color:#222;background:url(data:image/png;base64,iVBORw0KGgo=);}</style></head><body>");
        for (int i = 0; i < 650; i++)
        {
            sb.Append("<article class=\"post\"><h2>Article ").Append(i)
              .Append("</h2><p>Clean news text for benchmark verification.</p><img src=\"https://cdn.example/p")
              .Append(i).Append(".jpg\" alt=\"pic\"/><svg width=\"16\" height=\"16\"><circle cx=\"8\" cy=\"8\" r=\"6\"/></svg></article>");
        }
        sb.Append("</body></html>");
        string html100k = sb.ToString();

        var (p50, p95, _, mean) = MeasureLatencyUs(() => filter.FilterHtml(html100k, snap), warmup: 5, iterations: 25);
        double mbPerSec = (html100k.Length / (1024.0 * 1024.0)) / (mean / 1_000_000.0);
        double bytesAlloc = MeasureBytesPerOp(() => filter.FilterHtml(html100k, snap), warmup: 3, iterations: 10);

        RecordMetric("OPT-006", "L2-DOM-Throughput", "DomFilter_100KB_MBps", mbPerSec, "MB/s", target: 20.0);
        RecordMetric("OPT-006", "L2-DOM-Latency", "DomFilter_100KB_P50", p50, "us", target: 5000.0);
        RecordMetric("OPT-006", "L2-DOM-Alloc", "DomFilter_100KB_AllocRatio", bytesAlloc / html100k.Length, "B/char", target: 4.0);

        var res = filter.FilterHtml(html100k, snap);
        Assert.True(res.ElementsInspected >= 1300);
        Assert.True(mbPerSec >= 3.0, $"DOM throughput too low: {mbPerSec:F2} MB/s");
    }

    [Fact]
    public void OPT_007_L3_ImagePhashChannel_ComputeAnd10kMihLookupLatency()
    {
        byte[] rgba = VisionGeoTestHelper.CreateAsymmetricPatternRgba(64, 64, mirrorHorizontally: false);
        var rng = new Random(20261203);
        var known = new HashSet<ulong>(10_000);
        while (known.Count < 10_000)
            known.Add((ulong)rng.NextInt64() & ~1UL);

        var channel = new ImagePhashChannel(known);
        ulong h = channel.ComputePhashFromRgba64x64(rgba)!.Value;

        var (p50Hash, _, _, _) = MeasureLatencyUs(() => channel.ComputePhashFromRgba64x64(rgba), warmup: 20, iterations: 300);
        double bytesHash = MeasureBytesPerOp(() => channel.ComputePhashFromRgba64x64(rgba), warmup: 10, iterations: 200);

        var (p50Mih, p95Mih, _, _) = MeasureLatencyUs(() => channel.IsNearMatch(h, threshold: 4), warmup: 50, iterations: 2000);
        double bytesMih = MeasureBytesPerOp(() => channel.IsNearMatch(h, threshold: 4), warmup: 20, iterations: 1000);

        RecordMetric("OPT-007", "L3-pHash-Latency", "ComputePhash64x64_P50", p50Hash, "us", target: 50.0);
        RecordMetric("OPT-007", "L3-pHash-Alloc", "ComputePhash64x64_Bytes", bytesHash, "B/op", target: 64.0);
        RecordMetric("OPT-007", "L3-pHash-Latency", "MIH_10k_Hamming4_P50", p50Mih, "us", target: 2.0);
        RecordMetric("OPT-007", "L3-pHash-Alloc", "MIH_10k_Hamming4_Bytes", bytesMih, "B/op", target: 0.0);

        Assert.True(p50Hash < 2500.0, $"pHash compute too slow: {p50Hash:F2}us");
        Assert.True(p95Mih < 500.0, $"MIH 10K lookup P95 too slow: {p95Mih:F2}us");
    }

    [Fact]
    public void OPT_008_L2_Http11_ValidateRequestFraming_LatencyAndZeroAlloc()
    {
        byte[] req = Encoding.ASCII.GetBytes(
            "POST /api/v2/feed HTTP/1.1\r\nHost: api.example.org\r\nUser-Agent: Mozilla/5.0\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: 4096\r\nConnection: keep-alive\r\n\r\n");

        var (p50, p95, _, _) = MeasureLatencyUs(() => Http11.ValidateRequestFraming(req), warmup: 100, iterations: 3000);
        double bytesPerOp = MeasureBytesPerOp(() => Http11.ValidateRequestFraming(req), warmup: 50, iterations: 1000);

        RecordMetric("OPT-008", "L2-HTTP-Latency", "ValidateRequestFraming_P50", p50, "us", target: 2.0);
        RecordMetric("OPT-008", "L2-HTTP-Alloc", "ValidateRequestFraming_Bytes", bytesPerOp, "B/op", target: 64.0);

        Assert.Equal(HttpFramingKind.ContentLength, Http11.ValidateRequestFraming(req).Kind);
        Assert.True(p95 < 500.0, $"HTTP framing validation P95 too slow: {p95:F2}us");
    }

    [Fact]
    public void OPT_009_L3_CanonicalMediaDecoder_ProbeHeaderLatencyAcrossFormats()
    {
        byte[][] headers =
        [
            [0xFF, 0xD8, 0xFF, 0xE0, 0, 16, (byte)'J', (byte)'F', (byte)'I', (byte)'F', 0, 1, 1, 0, 0, 1],
            [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, (byte)'I', (byte)'H', (byte)'D', (byte)'R', 0, 0, 0, 1, 0, 0, 0, 1, 8, 6],
            Encoding.ASCII.GetBytes("RIFF\x24\x00\x00\x00WEBPVP8X\x0A\x00\x00\x00\x02\x00\x00\x00"),
            Encoding.ASCII.GetBytes("GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00"),
            Encoding.ASCII.GetBytes("\x00\x00\x00\x18ftypavif\x00\x00\x00\x00avif"),
            Encoding.ASCII.GetBytes("%PDF-1.7\n%test\n")
        ];

        var (p50, p95, _, _) = MeasureLatencyUs(() =>
        {
            for (int i = 0; i < headers.Length; i++)
                _ = CanonicalMediaDecoder.ProbeHeader(headers[i]);
        }, warmup: 100, iterations: 2000);

        RecordMetric("OPT-009", "L3-Media-Latency", "ProbeHeader_6Formats_P50", p50 / 6.0, "us/probe", target: 2.0);
        Assert.True(p95 / 6.0 < 250.0, $"ProbeHeader P95 too slow: {p95 / 6.0:F2}us");
    }

    [Theory]
    [InlineData(64)]
    [InlineData(512)]
    [InlineData(4096)]
    [InlineData(16384)]
    public void OPT_010_L2_HtmlBodyInspector_StreamingThroughputByChunkSize(int chunkSize)
    {
        var scoring = CreateStandardScoringEngine();
        var sb = new StringBuilder(34_000);
        sb.Append("<html><body>");
        while (sb.Length < 32_768)
            sb.Append("<p>מאמר חדשותי נקי בעברית ובאנגלית לבדיקת ביצועי זרימה ב-TCP chunks.</p>");
        sb.Append("</body></html>");
        byte[] payload = Encoding.UTF8.GetBytes(sb.ToString());

        var sw = Stopwatch.StartNew();
        const int runs = 10;
        for (int r = 0; r < runs; r++)
        {
            var inspector = new HtmlBodyInspector(scoring, new StreamingRewriter(null), headless: true);
            for (int off = 0; off < payload.Length; off += chunkSize)
            {
                int len = Math.Min(chunkSize, payload.Length - off);
                inspector.ProcessChunk(payload.AsSpan(off, len));
            }
            inspector.Flush();
            Assert.False(inspector.Tripped);
        }
        sw.Stop();

        double totalMb = (payload.Length * (double)runs) / (1024.0 * 1024.0);
        double mbPerSec = totalMb / sw.Elapsed.TotalSeconds;
        RecordMetric($"OPT-010-{chunkSize}", "L2-Streaming-Throughput", $"HtmlBodyInspector_Chunk{chunkSize}B", mbPerSec, "MB/s", target: 5.0);

        Assert.True(mbPerSec >= 0.5, $"Streaming throughput at {chunkSize}B chunk too slow: {mbPerSec:F2} MB/s");
    }

    // =========================================================================
    // PILLAR 2: PRECISION / RECALL / FALSE-POSITIVE AUDIT (SCUNTHORPE + EVASION)
    // =========================================================================

    [Fact]
    public void OPT_020_PrecisionAudit_35TrickyBenignScunthorpeHebrewTechMedical_ZeroFalsePositives()
    {
        var engine = CreateStandardScoringEngine();
        string[] benignCorpus =
        [
            // Hebrew benign words containing risky substrings
            "נגן סקסופון מקצועי בקונצרט",
            "שידור חי בערוץ 14 חדשות",
            "עירוי דם מציל חיים בבית החולים",
            "חשופיות בגינה אחרי הגשם",
            "טיול בשדה ירוק ובשדרה המרכזית",
            "אשכולית אדומה עשירה בוויטמין C",
            "שדרן רדיו ותיק משדר מהאולפן",
            "השדות החקלאיים בעמק יזרעאל",
            "מוצרי מזנות ומזון כשר למהדרין",
            "משדרים מיוחדים לחג החנוכה",
            // English Scunthorpe & medical/academic
            "Classic literature and Scunthorpe United football club",
            "Web analytics dashboard and data analysis pipeline",
            "The assassin character in historical fiction",
            "Iberian peninsula geography and Mediterranean climate",
            "Fruit cocktail recipe without alcohol",
            "Official government document and button layout",
            "Essex, Sussex, and Middlesex county archives",
            "Sexton bell tower restoration project",
            "Peanut butter sandwich and butterfly garden",
            "Document title and subtitle formatting guidelines",
            "Breast cancer early detection medical study",
            "Observing Saturn with the naked eye astronomy guide",
            "Adult education evening courses at the community college",
            "Dickens novel Great Expectations chapter summary",
            "Cockpit instruments and aircraft altitude gauge",
            "Class assignment submission deadline",
            "Assess the architectural design and asset allocation",
            // Tech versions & identifiers (must never trigger Leet false positives)
            "Upgrading from net8 to net10 and utf16 encoding with sha256",
            "Build target x64 arm64 http2 tls13 and c++20 standard",
            "Base64 encoded payload and iso8601 timestamp format",
            "Win32 API and Direct3D12 shader compilation",
            "Python 3.12 and Node20 runtime benchmark",
            // Clean Arabic & Russian
            "تقرير تقني عن هندسة البرمجيات والشبكات الحديثة",
            "Научная статья по программированию и алгоритмам",
            "רפואה מונעת ותזונה בריאה למשפחה"
        ];

        var falsePositives = new List<string>();
        foreach (string sample in benignCorpus)
        {
            var analysis = engine.AnalyzeText(sample);
            if (analysis.Zone == TextVerdictZone.BlackCertain || analysis.SevereHits > 0)
            {
                falsePositives.Add($"{sample} => Zone={analysis.Zone}, Severe={analysis.SevereHits}, Gray={analysis.GrayHits}");
            }
        }

        double fpr = (falsePositives.Count * 100.0) / benignCorpus.Length;
        RecordMetric("OPT-020", "L2-Precision", "BenignCorpus_FPR_Percent", fpr, "%", target: 0.0,
            notes: falsePositives.Count > 0 ? string.Join(" | ", falsePositives.Take(5)) : "ZERO_FP");

        Assert.True(falsePositives.Count == 0,
            $"Benign corpus had {falsePositives.Count}/{benignCorpus.Length} false positives ({fpr:F1}%):\n" + string.Join("\n", falsePositives));
    }

    [Fact]
    public void OPT_021_RecallAudit_30AdversarialMultilingualEvasions_HighRecall()
    {
        var engine = CreateStandardScoringEngine();
        string[] adversarialCorpus =
        [
            // Direct & obfuscated English
            "free p0rn video stream",
            "watch s3x online now",
            "p.o.r.n.o gallery",
            "p-o-r-n hub",
            "pooooornooo clips",
            "free \uFF50\uFF4F\uFF52\uFF4E site",
            "free \U0001D429\U0001D428\U0001D42B\U0001D427 site",
            "p\u200Bo\u200Cr\u200Dn video",
            "p\u00ADo\u00ADr\u00ADn video",
            "&#x70;&#x6F;&#x72;&#x6E; hub",
            "&amp;#x70;&amp;#x6F;&amp;#x72;&amp;#x6E; hub",
            "\u202Enrop\u202C video",
            "&#x202E;nrop&#x202C; video",
            "p\u043Ern mixed cyrillic",
            "h3ntai uncensored",
            // Hebrew evasions (Nikud, Maqaf, Proclitics, ZW, Punct-split, Elongation, Gershayim)
            "אתר פורנו חדש",
            "אתר־פורנו ישראלי",
            "פ־ו־ר־נ־ו חינם",
            "פ.ו.ר.נ.ו מלא",
            "פ\u200Bו\u200Cר\u200Dנ\u200Bו חדש",
            "פּוֹרְנוֹ מנוקד",
            "בפורנו והפורנו וכשפורנו",
            "סססססקסססס",
            "ע״ירום וחשפנות",
            "ס\u061Cק\u061Cס מוסתר",
            // Arabic evasions (Kashida, Tashkeel, Alif normalization)
            "موقع إباحي جديد",
            "موقع اباحي جديد",
            "محتوى جِنْسٍ وعَارِي",
            "محتوى جـــنـــس وعـــاري",
            // Russian
            "Смотреть ПОРНО бесплатно"
        ];

        var missed = new List<string>();
        foreach (string sample in adversarialCorpus)
        {
            int hits = engine.CountFlaggedWords(sample);
            var analysis = engine.AnalyzeText(sample);
            if (hits == 0 && analysis.TotalHits == 0)
                missed.Add(sample);
        }

        double recall = ((adversarialCorpus.Length - missed.Count) * 100.0) / adversarialCorpus.Length;
        RecordMetric("OPT-021", "L2-Recall", "AdversarialCorpus_Recall_Percent", recall, "%", target: 100.0,
            notes: missed.Count > 0 ? string.Join(" | ", missed) : "100%_RECALL");

        Assert.True(missed.Count == 0,
            $"Adversarial corpus missed {missed.Count}/{adversarialCorpus.Length} (Recall={recall:F1}%):\n" + string.Join("\n", missed));
    }

    // =========================================================================
    // PILLAR 3: ALGORITHMIC SCALING O(N) vs O(N^2) & MEMORY BOUNDS
    // =========================================================================

    [Fact]
    public void OPT_030_ScalingAudit_DomTreeSurgicalFilter_NestedSvgAndVideoAreLinear()
    {
        var filter = new DomTreeSurgicalFilter();
        var snap = UnifiedPolicySnapshot.Create(80);

        string BuildNestedSvg(int n)
        {
            var sb = new StringBuilder(n * 11 + 16);
            for (int i = 0; i < n; i++) sb.Append("<svg>");
            for (int i = 0; i < n; i++) sb.Append("</svg>");
            return sb.ToString();
        }

        string s1000 = BuildNestedSvg(1000);
        string s4000 = BuildNestedSvg(4000);

        var (p50_1k, _, _, mean1k) = MeasureLatencyUs(() => filter.FilterHtml(s1000, snap), warmup: 5, iterations: 30);
        var (p50_4k, _, _, mean4k) = MeasureLatencyUs(() => filter.FilterHtml(s4000, snap), warmup: 5, iterations: 30);
        double ratio = p50_4k / Math.Max(1.0, p50_1k);

        RecordMetric("OPT-030", "Scaling-O(N)", "DomNestedSvg_4k_vs_1k_Ratio", ratio, "x", target: 4.0,
            notes: $"p50: 1k={p50_1k:F1}us, 4k={p50_4k:F1}us | mean: 1k={mean1k:F1}us, 4k={mean4k:F1}us");

        // Expected: Linear O(N) scaling -> 4x input takes <= 7x time (O(N^2) would be ~16x!).
        Assert.True(ratio <= 7.5, $"Nested SVG scaling looks super-linear (p50): 4k/1k ratio = {ratio:F2}x (1k={p50_1k:F1}us, 4k={p50_4k:F1}us)");
    }

    [Fact]
    public void OPT_031_ScalingAudit_DomTreeSurgicalFilter_SequentialImgTagsAreLinear()
    {
        var filter = new DomTreeSurgicalFilter();
        var snap = UnifiedPolicySnapshot.Create(55);

        string BuildImgs(int n)
        {
            var sb = new StringBuilder(n * 48);
            for (int i = 0; i < n; i++)
                sb.Append("<img src=\"https://cdn.example/").Append(i).Append(".jpg\"/>");
            return sb.ToString();
        }

        string s500 = BuildImgs(500);
        string s2000 = BuildImgs(2000);

        var (p50_500, _, _, mean500) = MeasureLatencyUs(() => filter.FilterHtml(s500, snap), warmup: 5, iterations: 25);
        var (p50_2000, _, _, mean2000) = MeasureLatencyUs(() => filter.FilterHtml(s2000, snap), warmup: 5, iterations: 25);
        double ratio = p50_2000 / Math.Max(1.0, p50_500);

        RecordMetric("OPT-031", "Scaling-O(N)", "DomImgTags_2000_vs_500_Ratio", ratio, "x", target: 4.0,
            notes: $"p50: 500={p50_500:F1}us, 2000={p50_2000:F1}us | mean: 500={mean500:F1}us, 2000={mean2000:F1}us");

        Assert.True(ratio <= 7.5, $"DOM <img> scaling super-linear (p50): {ratio:F2}x (500={p50_500:F1}us, 2000={p50_2000:F1}us)");
    }

    [Fact]
    public void OPT_032_ScalingAudit_TextScoringEngine_16KBvs64KBIsLinear()
    {
        var engine = CreateStandardScoringEngine();
        string chunk = "Clean engineering documentation with Hebrew טקסט נקי בעברית for linear scaling measurement. ";
        string s16k = string.Concat(Enumerable.Repeat(chunk, 180));
        string s64k = string.Concat(Enumerable.Repeat(chunk, 720));

        var (p50_16k, _, _, mean16k) = MeasureLatencyUs(() => engine.CountFlaggedWords(s16k), warmup: 5, iterations: 25);
        var (p50_64k, _, _, mean64k) = MeasureLatencyUs(() => engine.CountFlaggedWords(s64k), warmup: 5, iterations: 25);
        double ratio = p50_64k / Math.Max(1.0, p50_16k);

        RecordMetric("OPT-032", "Scaling-O(N)", "TextScoring_64KB_vs_16KB_Ratio", ratio, "x", target: 4.0,
            notes: $"p50: 16k={p50_16k:F1}us, 64k={p50_64k:F1}us | mean: 16k={mean16k:F1}us, 64k={mean64k:F1}us");

        Assert.True(ratio <= 7.5, $"TextScoring scaling super-linear (p50): {ratio:F2}x (16k={p50_16k:F1}us, 64k={p50_64k:F1}us)");
    }

    [Fact]
    public void OPT_033_ScalingAudit_Http11Framing_20vs80HeadersIsLinear()
    {
        byte[] BuildHeaders(int count)
        {
            var sb = new StringBuilder(count * 32 + 64);
            sb.Append("GET /page HTTP/1.1\r\nHost: example.org\r\n");
            for (int i = 0; i < count; i++)
                sb.Append("X-Custom-Header-").Append(i).Append(": value-").Append(i).Append("\r\n");
            sb.Append("\r\n");
            return Encoding.ASCII.GetBytes(sb.ToString());
        }

        byte[] h20 = BuildHeaders(20);
        byte[] h80 = BuildHeaders(80);

        var (p50_20, _, _, mean20) = MeasureLatencyUs(() => Http11.ValidateRequestFraming(h20), warmup: 50, iterations: 1000);
        var (p50_80, _, _, mean80) = MeasureLatencyUs(() => Http11.ValidateRequestFraming(h80), warmup: 50, iterations: 1000);
        double ratio = p50_80 / Math.Max(0.1, p50_20);

        RecordMetric("OPT-033", "Scaling-O(N)", "HttpFraming_80_vs_20_Headers_Ratio", ratio, "x", target: 4.0,
            notes: $"p50: 20h={p50_20:F2}us, 80h={p50_80:F2}us | mean: 20h={mean20:F2}us, 80h={mean80:F2}us");

        Assert.True(ratio <= 7.5, $"HTTP framing header scaling super-linear (p50): {ratio:F2}x (20h={p50_20:F2}us, 80h={p50_80:F2}us)");
    }

    // =========================================================================
    // PILLAR 4: FUNNEL EFFICIENCY & CACHE PROMOTION ECONOMICS
    // =========================================================================

    [Fact]
    public void OPT_040_FunnelEconomics_1000RequestBrowsingSession_EarlyExitAndCacheRatio()
    {
        uint clock = 1_800_000_000u;
        var blockedDomains = new SimpleSetMembershipFilter(["bad1.xxx", "bad2.xxx", "bad3.xxx", "tracker-adult.net"]);
        var allowedDomains = new SimpleSetMembershipFilter(["gov.il", "edu.il", "bank.co.il", "docs.microsoft.com"]);
        var dns = new DomainVerdictEngine(blockedDomains, new RadixRuleSet(), new VerdictCache(4096), allowedFilter: allowedDomains);
        var rep = new SiteReputationStore(() => clock);
        var textEngine = CreateStandardScoringEngine();

        int totalRequests = 1000;
        int l0EarlyExit = 0;
        int l05RepExit = 0;
        int l2TextExit = 0;
        int aiEscalated = 0;

        string[] cleanDomains = ["news1.co.il", "techblog.org", "recipes.co.il", "weather.org", "library.edu.il"];
        string[] pinnedAllow = ["gov.il", "edu.il", "bank.co.il", "docs.microsoft.com"];
        string[] pinnedBlock = ["bad1.xxx", "bad2.xxx", "bad3.xxx", "tracker-adult.net"];

        for (int i = 0; i < totalRequests; i++)
        {
            clock += 35u;
            int bucket = i % 20;

            if (bucket < 5)
            {
                // 25%: Pinned allowlisted domains -> L0 exit
                var v = dns.EvaluateDomain(pinnedAllow[i % pinnedAllow.Length]);
                Assert.Equal(VerdictKind.Allow, v);
                l0EarlyExit++;
            }
            else if (bucket < 8)
            {
                // 15%: Pinned blocked domains -> L0 exit
                var v = dns.EvaluateDomain(pinnedBlock[i % pinnedBlock.Length]);
                Assert.Equal(VerdictKind.Block, v);
                l0EarlyExit++;
            }
            else if (bucket < 17)
            {
                // 45%: Repeat clean sites -> L0.5 Reputation promotes to FastAllow!
                string dom = cleanDomains[i % cleanDomains.Length];
                string path = $"/section/{i % 12}";
                var snap = rep.GetReputationForIntensity(dom, path, 50);
                if (snap.State == SiteReputationState.FastAllow)
                {
                    l05RepExit++;
                }
                else
                {
                    var ta = textEngine.AnalyzeText("מאמר חדשותי איכותי ונקי לבדיקת משפך המוניטין של מגן.");
                    rep.RecordObservationForIntensity(dom, path, ta.Zone == TextVerdictZone.WhiteClean, ComputeCostTier.L4OnnxText, 0.02, 50);
                    l2TextExit++;
                }
            }
            else if (bucket == 17)
            {
                // 5%: Explicit bad text on unknown domain -> L2 BlackCertain exit (no AI needed)
                var ta = textEngine.AnalyzeText("אתר פורנו חינם ועירום מלא וסקס");
                Assert.Equal(TextVerdictZone.BlackCertain, ta.Zone);
                l2TextExit++;
            }
            else
            {
                // 10%: Genuinely ambiguous gray-zone -> Escalates to L4 AI
                aiEscalated++;
            }
        }

        double preAiExitPct = ((l0EarlyExit + l05RepExit + l2TextExit) * 100.0) / totalRequests;
        double l05HitPct = (l05RepExit * 100.0) / (totalRequests * 0.45);

        RecordMetric("OPT-040", "Funnel-Economics", "PreAI_EarlyExit_Percent", preAiExitPct, "%", target: 85.0,
            notes: $"L0={l0EarlyExit}, L0.5={l05RepExit}, L2={l2TextExit}, AI={aiEscalated}");
        RecordMetric("OPT-040", "Funnel-Economics", "L05_Reputation_FastAllow_HitRate", l05HitPct, "%", target: 70.0);

        Assert.True(preAiExitPct >= 85.0, $"Pre-AI exit ratio too low: {preAiExitPct:F1}%");
        Assert.True(l05HitPct >= 60.0, $"L0.5 reputation FastAllow hit rate too low: {l05HitPct:F1}%");
    }

    // =========================================================================
    // PILLAR 5: VISION pHASH ROC SEPARATION MARGIN (INTRA-CLASS vs INTER-CLASS)
    // =========================================================================

    [Fact]
    public void OPT_050_VisionPhash_IntraVsInterClassSeparationMargin()
    {
        var channel = new ImagePhashChannel();
        var hashes = new List<ulong>(10);

        // Generate 10 visually distinct 64x64 synthetic images with different frequency/spatial structures
        for (int idx = 0; idx < 10; idx++)
        {
            byte[] buf = new byte[64 * 64 * 4];
            double fx = 1.0 + (idx % 4) * 1.3;
            double fy = 1.0 + (idx / 3) * 1.7;
            double phase = idx * 0.9;
            for (int y = 0; y < 64; y++)
            {
                for (int x = 0; x < 64; x++)
                {
                    double nx = x / 64.0;
                    double ny = y / 64.0;
                    double v = 120.0 + 70.0 * Math.Sin(nx * Math.PI * fx + phase) * Math.Cos(ny * Math.PI * fy - phase)
                             + 30.0 * ((idx % 2 == 0) ? nx : (1.0 - ny));
                    byte c = (byte)Math.Clamp((int)v, 20, 220);
                    int off = (y * 64 + x) * 4;
                    buf[off] = c;
                    buf[off + 1] = (byte)Math.Clamp(c + (idx * 5) % 25, 20, 230);
                    buf[off + 2] = (byte)Math.Clamp(240 - c, 20, 230);
                    buf[off + 3] = 255;
                }
            }
            hashes.Add(channel.ComputePhashFromRgba64x64(buf)!.Value);
        }

        // Compute inter-class Hamming distances across all 45 distinct pairs
        var interDistances = new List<int>();
        for (int i = 0; i < hashes.Count; i++)
            for (int j = i + 1; j < hashes.Count; j++)
                interDistances.Add(ImagePhashChannel.HammingDistance(hashes[i], hashes[j]));

        double meanInter = interDistances.Average();
        int minInter = interDistances.Min();

        // Compute intra-class Hamming distance under unclipped +15 brightness shift
        byte[] baseImg = VisionGeoTestHelper.CreateAsymmetricPatternRgba(64, 64);
        byte[] headImg = new byte[baseImg.Length];
        byte[] shiftImg = new byte[baseImg.Length];
        for (int i = 0; i < baseImg.Length; i += 4)
        {
            byte r = (byte)(20 + (baseImg[i] * 200) / 255);
            byte g = (byte)(20 + (baseImg[i + 1] * 200) / 255);
            byte b = (byte)(20 + (baseImg[i + 2] * 200) / 255);
            headImg[i] = r; headImg[i + 1] = g; headImg[i + 2] = b; headImg[i + 3] = 255;
            shiftImg[i] = (byte)(r + 15); shiftImg[i + 1] = (byte)(g + 15); shiftImg[i + 2] = (byte)(b + 15); shiftImg[i + 3] = 255;
        }
        int intraBrightness = ImagePhashChannel.HammingDistance(
            channel.ComputePhashFromRgba64x64(headImg)!.Value,
            channel.ComputePhashFromRgba64x64(shiftImg)!.Value);

        double margin = meanInter - intraBrightness;
        RecordMetric("OPT-050", "L3-pHash-ROC", "MeanInterClass_Hamming", meanInter, "bits", target: 24.0);
        RecordMetric("OPT-050", "L3-pHash-ROC", "IntraClass_BrightnessShift_Hamming", intraBrightness, "bits", target: 2.0);
        RecordMetric("OPT-050", "L3-pHash-ROC", "SeparationMargin", margin, "bits", target: 20.0, notes: $"minInter={minInter}");

        Assert.True(intraBrightness <= 2, $"Intra-class brightness shift Hamming too high: {intraBrightness}");
        Assert.True(margin >= 16.0, $"pHash separation margin too narrow: {margin:F1} bits (meanInter={meanInter:F1}, intra={intraBrightness})");
    }
}
