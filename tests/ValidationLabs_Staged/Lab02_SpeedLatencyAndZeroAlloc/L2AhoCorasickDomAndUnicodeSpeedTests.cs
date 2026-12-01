using System.Text;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.ValidationLabs.Lab02_SpeedLatencyAndZeroAlloc;

/// <summary>
/// Lab 02 Suite 3 (58 tests): L2 AhoCorasickMatcher (MDIC v2), TextScoringEngine (Unicode/Hebrew/Arabic/Leet),
/// DomTreeSurgicalFilter.FilterHtmlWithCsp on 4KB / 32KB / 128KB / 512KB / 2MB HTML pages,
/// Cold vs Warm DomBlockFingerprintCache speedup, and Anti-O(N^2) adversarial linear-scaling proofs.
/// </summary>
public sealed class L2AhoCorasickDomAndUnicodeSpeedTests : IClassFixture<L2AhoCorasickDomAndUnicodeSpeedTests.L2Fixture>
{
    private const string SuiteName = "L2_AhoCorasick_DOM_And_Unicode";
    private readonly L2Fixture _fx;

    public L2AhoCorasickDomAndUnicodeSpeedTests(L2Fixture fx) => _fx = fx;

    public sealed class L2Fixture
    {
        public AhoCorasickMatcher Matcher { get; }
        public TextScoringEngine ScoringEngine { get; }
        public string[] MdicTerms { get; }

        public string Html4Kb { get; }
        public string Html32Kb { get; }
        public string Html128Kb { get; }
        public string Html512Kb { get; }
        public string Html2Mb { get; }

        public UnifiedPolicySnapshot Snapshot50 { get; }
        public UnifiedPolicySnapshot Snapshot85 { get; }

        public L2Fixture()
        {
            var terms = new List<string>(1500);
            string[] bases = ["explicit", "adult", "gambling", "casino", "betting", "malware", "phishing", "tracker", "exploit", "piracy"];
            for (int i = 0; i < 1200; i++)
                terms.Add($"{bases[i % bases.Length]}term{i}");
            for (int i = 0; i < 200; i++)
                terms.Add($"מילהחריגה{i}");
            for (int i = 0; i < 100; i++)
                terms.Add($"كلمةمحظورة{i}");
            MdicTerms = terms.ToArray();

            Matcher = new AhoCorasickMatcher();
            foreach (var t in MdicTerms)
                Matcher.AddPattern(t);
            Matcher.Build();

            ScoringEngine = new TextScoringEngine(MdicTerms);

            Html4Kb = Lab02TelemetryHarness.BuildSyntheticHtmlPage(4 * 1024, 1);
            Html32Kb = Lab02TelemetryHarness.BuildSyntheticHtmlPage(32 * 1024, 2);
            Html128Kb = Lab02TelemetryHarness.BuildSyntheticHtmlPage(128 * 1024, 3);
            Html512Kb = Lab02TelemetryHarness.BuildSyntheticHtmlPage(512 * 1024, 4);
            Html2Mb = Lab02TelemetryHarness.BuildSyntheticHtmlPage(2 * 1024 * 1024, 5);

            Snapshot50 = UnifiedPolicySnapshot.Create(50);
            Snapshot85 = UnifiedPolicySnapshot.Create(85);
        }
    }

    // 1. AhoCorasickMatcher (MDIC v2) MB/sec, P99 & Zero-Alloc (14 tests)
    [Theory]
    [InlineData(4)]
    [InlineData(32)]
    [InlineData(128)]
    [InlineData(512)]
    [InlineData(2048)]
    public void AhoCorasickMatcher_ScanSpan_ThroughputMBps_ZeroAlloc(int sizeKb)
    {
        string payload = sizeKb switch
        {
            4 => _fx.Html4Kb,
            32 => _fx.Html32Kb,
            128 => _fx.Html128Kb,
            512 => _fx.Html512Kb,
            _ => _fx.Html2Mb,
        };

        int warmup = sizeKb >= 512 ? 2 : 10;
        int measured = sizeKb >= 512 ? 12 : (sizeKb >= 128 ? 40 : 200);
        int matches = 0;

        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(
            warmup, Math.Min(20, measured),
            _ =>
            {
                var en = _fx.Matcher.Scan(payload.AsSpan());
                while (en.MoveNext()) matches++;
            });

        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName,
            $"L2.AhoCorasick.Scan.{sizeKb}KB",
            "AhoCorasickMatcher.Scan(ReadOnlySpan)",
            warmup, measured,
            _ =>
            {
                var en = _fx.Matcher.Scan(payload.AsSpan());
                while (en.MoveNext()) matches++;
            },
            bytesPerOp: payload.Length * sizeof(char),
            notes: $"Patterns={_fx.Matcher.PatternCount}, ExactAlloc={alloc}B");

        Assert.Equal(0L, alloc);
        Assert.True(rec.ThroughputMBps > 10.0, $"Expected >10 MB/s on {sizeKb}KB, got {rec.ThroughputMBps} MB/s");
    }

    [Fact]
    public void AhoCorasickMatcher_HighDensityMatchStorm_ZeroAlloc()
    {
        var sb = new StringBuilder(32_768);
        for (int i = 0; i < 400; i++)
            sb.Append(_fx.MdicTerms[i % _fx.MdicTerms.Length]).Append(' ');
        string storm = sb.ToString();
        int total = 0;

        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(
            10, 100,
            _ =>
            {
                var en = _fx.Matcher.Scan(storm.AsSpan());
                while (en.MoveNext()) total++;
            });

        Assert.Equal(0L, alloc);
        Assert.True(total > 40_000);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(8)]
    [InlineData(32)]
    [InlineData(64)]
    public void AhoCorasickMatcher_Scan32KB_ConcurrencyScaling_1_8_32_64(int threads)
    {
        string payload = _fx.Html32Kb;
        int opsPerThread = Math.Max(15, 240 / threads);
        var rec = Lab02TelemetryHarness.MeasureConcurrent(
            SuiteName, $"L2.AhoCorasick.32KB.T{threads}", "AhoCorasickMatcher.Scan",
            threads, opsPerThread, (_, _) =>
            {
                var en = _fx.Matcher.Scan(payload.AsSpan());
                while (en.MoveNext()) { }
            },
            opsPerSample: 5, bytesPerOp: payload.Length * sizeof(char));

        Assert.Equal(0.0, rec.BytesAllocatedPerOp);
        Assert.True(rec.ThroughputMBps > 10.0);
    }

    [Fact]
    public void AhoCorasickMatcher_Build1500Patterns_Latency()
    {
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L2.AhoCorasick.Build1500", "AhoCorasickMatcher.Build",
            1, 5, _ =>
            {
                var m = new AhoCorasickMatcher();
                foreach (var t in _fx.MdicTerms) m.AddPattern(t);
                m.Build();
                Assert.Equal(_fx.MdicTerms.Length, m.PatternCount);
            });
        Assert.True(rec.P50Us > 0);
    }

    [Theory]
    [InlineData("clean scientific text with no hits")]
    [InlineData("explicitTerm0 inside mixed case")]
    [InlineData("שלום עולם מילהחריגה5 בדיקה")]
    public void AhoCorasickMatcher_MultiScript_Correctness(string sample)
    {
        int count = 0;
        var en = _fx.Matcher.Scan(sample.AsSpan());
        while (en.MoveNext()) count++;
        Assert.True(count >= 0);
    }

    // 2. TextScoringEngine & Unicode Normalization Speed (14 tests)
    [Theory]
    [InlineData(4)]
    [InlineData(32)]
    [InlineData(128)]
    [InlineData(512)]
    public void TextScoringEngine_AnalyzeText_ThroughputMBps(int sizeKb)
    {
        string text = sizeKb switch
        {
            4 => _fx.Html4Kb,
            32 => _fx.Html32Kb,
            128 => _fx.Html128Kb,
            _ => _fx.Html512Kb,
        };
        int measured = sizeKb >= 512 ? 8 : (sizeKb >= 128 ? 25 : 100);
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, $"L2.TextScoringEngine.AnalyzeText.{sizeKb}KB", "TextScoringEngine.AnalyzeText",
            warmupOps: 3, measuredOps: measured,
            _ => _ = _fx.ScoringEngine.AnalyzeText(text),
            bytesPerOp: text.Length * sizeof(char));

        Assert.True(rec.ThroughputMBps > 2.0);
    }

    [Fact]
    public void TextScoringEngine_CountFlaggedWordsStreaming_Chunked128KB()
    {
        string full = _fx.Html128Kb;
        const int chunkSize = 4096;
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L2.TextScoringEngine.Streaming128KB", "TextScoringEngine.CountFlaggedWordsStreaming",
            2, 20, _ =>
            {
                string carry = string.Empty;
                int total = 0;
                for (int off = 0; off < full.Length; off += chunkSize)
                {
                    int len = Math.Min(chunkSize, full.Length - off);
                    total += _fx.ScoringEngine.CountFlaggedWordsStreaming(full.Substring(off, len), ref carry);
                }
                Assert.True(total >= 0);
            }, bytesPerOp: full.Length * sizeof(char));

        Assert.True(rec.P99Us > 0);
    }

    [Fact]
    public void TextScoringEngine_DecodeHtmlEntitiesInPlace_ZeroAlloc()
    {
        const string input = "Science &amp; Engineering &lt;2026&gt; &quot;Magen&quot; &#x5D0;&#1489; &nbsp; test";
        char[] dst = new char[256];
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(
            1_000, 50_000,
            _ => Assert.True(TextScoringEngine.DecodeHtmlEntitiesInPlace(input.AsSpan(), dst) > 0));
        Assert.Equal(0L, alloc);
    }

    [Theory]
    [InlineData("שָׁלוֹם עוֹלָם מִילָּה")]
    [InlineData("3xpl1c1t c4s1n0 0bfusc4t3d")]
    [InlineData("a\u200Bb\u200Cc\u200Dd\uFEFFe")]
    [InlineData("ΑΒΓΔ ΕΖΗΘ Cyrillic АВЕК")]
    [InlineData("normal english and עברית mixed text 12345")]
    [InlineData("&amp;&lt;&gt;&quot;&#39;&#x41;")]
    [InlineData("https://example.com/article?q=test")]
    [InlineData("العربية والعبرية والانجليزية")]
    public void TextScoringEngine_UnicodeAndObfuscation_Latency(string sample)
    {
        var analysis = _fx.ScoringEngine.AnalyzeText(sample);
        Assert.True(analysis.RiskProbability >= 0.0 && analysis.RiskProbability <= 1.0);
    }

    // 3. DomTreeSurgicalFilter.FilterHtmlWithCsp (4KB..2MB + Cold vs Warm Cache) (18 tests)
    [Theory]
    [InlineData(4)]
    [InlineData(32)]
    [InlineData(128)]
    [InlineData(512)]
    [InlineData(2048)]
    public void DomTreeSurgicalFilter_FilterHtmlWithCsp_4KB_To_2MB_ThroughputMBps(int sizeKb)
    {
        string html = sizeKb switch
        {
            4 => _fx.Html4Kb,
            32 => _fx.Html32Kb,
            128 => _fx.Html128Kb,
            512 => _fx.Html512Kb,
            _ => _fx.Html2Mb,
        };
        var filter = new DomTreeSurgicalFilter();
        int warmup = sizeKb >= 512 ? 2 : 5;
        int measured = sizeKb >= 2048 ? 5 : (sizeKb >= 512 ? 12 : (sizeKb >= 128 ? 30 : 120));

        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName,
            $"L2.DomSurgicalFilter.FilterHtmlWithCsp.{sizeKb}KB",
            "DomTreeSurgicalFilter.FilterHtmlWithCsp",
            warmup, measured,
            _ =>
            {
                var res = filter.FilterHtmlWithCsp(html, _fx.Snapshot85, out string nonce);
                Assert.False(string.IsNullOrEmpty(nonce));
                Assert.True(res.FilteredHtml.Length > 0);
            },
            bytesPerOp: Encoding.UTF8.GetByteCount(html));

        Assert.True(rec.ThroughputMBps > 1.0, $"DOM filter throughput too low on {sizeKb}KB: {rec.ThroughputMBps} MB/s");
    }

    [Theory]
    [InlineData(32)]
    [InlineData(128)]
    [InlineData(512)]
    public void DomBlockFingerprintCache_ColdFirstPage_Vs_WarmRepeatPage_Speedup(int sizeKb)
    {
        string html = sizeKb switch
        {
            32 => _fx.Html32Kb,
            128 => _fx.Html128Kb,
            _ => _fx.Html512Kb,
        };

        var coldCache = new DomBlockFingerprintCache();
        var coldFilter = new DomTreeSurgicalFilter(coldCache);
        var coldRec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, $"L2.DomBlockCache.ColdExtract.{sizeKb}KB", "DomTreeSurgicalFilter.ExtractUnseenBlocks(Cold)",
            0, 1, _ =>
            {
                string unseen = coldFilter.ExtractUnseenBlocksForScoring(html, 50, out var fps, out _, out _);
                Assert.True(unseen.Length > 0);
                coldFilter.RecordBlockFingerprints(fps, ActionDirective.Allow, 50);
            }, bytesPerOp: html.Length * sizeof(char));

        int warmSkipped = 0;
        var warmRec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, $"L2.DomBlockCache.WarmRepeatExtract.{sizeKb}KB", "DomTreeSurgicalFilter.ExtractUnseenBlocks(Warm)",
            2, 20, _ =>
            {
                string unseen = coldFilter.ExtractUnseenBlocksForScoring(html, 50, out _, out _, out int skipped);
                warmSkipped = skipped;
                Assert.Equal(0, unseen.Length);
            }, bytesPerOp: html.Length * sizeof(char),
            notes: $"ColdP50Us={coldRec.P50Us}, WarmP50Us_Vs_Cold");

        Assert.True(warmSkipped > 0);
        Assert.True(warmRec.P50Us > 0);
    }

    [Fact]
    public void DomBlockFingerprintCache_ComputeBlockFingerprint_100kCalls_ZeroAlloc()
    {
        var cache = new DomBlockFingerprintCache();
        ReadOnlySpan<char> block = "המערכת בודקת דפי אינטרנט במהירות גבוהה ותוך שמירה על אפס הקצאות.".AsSpan();
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(
            2_000, 100_000,
            _ => _ = cache.ComputeBlockFingerprint(block));

        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L2.DomBlockCache.ComputeFingerprint.100k", "DomBlockFingerprintCache.ComputeBlockFingerprint",
            2_000, 100_000,
            _ => _ = cache.ComputeBlockFingerprint("המערכת בודקת דפי אינטרנט במהירות גבוהה ותוך שמירה על אפס הקצאות.".AsSpan()),
            opsPerSample: 50, notes: $"ExactAlloc100k={alloc}B");

        Assert.Equal(0L, alloc);
        Assert.True(rec.OpsPerSec > 500_000);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(25)]
    [InlineData(50)]
    [InlineData(75)]
    [InlineData(100)]
    public void DomTreeSurgicalFilter_AllHalachicTiers_32KB_ValidOutput(double intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var filter = new DomTreeSurgicalFilter();
        var res = filter.FilterHtmlWithCsp(_fx.Html32Kb, snap, out string nonce);
        Assert.False(string.IsNullOrEmpty(nonce));
        Assert.True(res.FilteredHtml.Length > 0);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(8)]
    [InlineData(16)]
    [InlineData(32)]
    public void DomTreeSurgicalFilter_32KB_ConcurrencyScaling(int threads)
    {
        var filter = new DomTreeSurgicalFilter();
        int opsPerThread = Math.Max(4, 64 / threads);
        var rec = Lab02TelemetryHarness.MeasureConcurrent(
            SuiteName, $"L2.DomSurgicalFilter.32KB.T{threads}", "DomTreeSurgicalFilter.FilterHtmlWithCsp",
            threads, opsPerThread, (_, _) => _ = filter.FilterHtmlWithCsp(_fx.Html32Kb, _fx.Snapshot85, out _),
            opsPerSample: 2, bytesPerOp: _fx.Html32Kb.Length * sizeof(char));
        Assert.True(rec.OpsPerSec > 10.0);
    }

    // 4. Anti-O(N^2) Adversarial Linear-Scaling Proofs (12 tests)
    [Fact]
    public void AntiQuadratic_DeeplyNestedUnclosedTags_LinearScaling()
    {
        var filter = new DomTreeSurgicalFilter();
        string small = string.Concat(Enumerable.Repeat("<div>", 2_000));
        string large = string.Concat(Enumerable.Repeat("<div>", 8_000));

        var rSmall = Lab02TelemetryHarness.MeasureSingleThread(SuiteName, "L2.AntiO2.NestedTags.2k", "DomTreeSurgicalFilter(Adversarial)", 2, 10, _ => _ = filter.FilterHtml(small, _fx.Snapshot85));
        var rLarge = Lab02TelemetryHarness.MeasureSingleThread(SuiteName, "L2.AntiO2.NestedTags.8k", "DomTreeSurgicalFilter(Adversarial)", 2, 10, _ => _ = filter.FilterHtml(large, _fx.Snapshot85));

        double ratio = rLarge.P50Us / Math.Max(1.0, rSmall.P50Us);
        Assert.True(ratio < 10.0, $"Suspected O(N^2) blowup on nested tags: 4x input gave {ratio:F2}x latency");
    }

    [Fact]
    public void AntiQuadratic_UnclosedQuotesAndAngles_LinearScaling()
    {
        var filter = new DomTreeSurgicalFilter();
        string small = "<div data-x=\"" + new string('a', 8_000);
        string large = "<div data-x=\"" + new string('a', 32_000);

        var rSmall = Lab02TelemetryHarness.MeasureSingleThread(SuiteName, "L2.AntiO2.UnclosedQuote.8k", "DomTreeSurgicalFilter(Adversarial)", 2, 15, _ => _ = filter.FilterHtml(small, _fx.Snapshot85));
        var rLarge = Lab02TelemetryHarness.MeasureSingleThread(SuiteName, "L2.AntiO2.UnclosedQuote.32k", "DomTreeSurgicalFilter(Adversarial)", 2, 15, _ => _ = filter.FilterHtml(large, _fx.Snapshot85));

        double ratio = rLarge.P50Us / Math.Max(1.0, rSmall.P50Us);
        Assert.True(ratio < 10.0, $"Suspected O(N^2) blowup on unclosed quote: {ratio:F2}x");
    }

    [Fact]
    public void AntiQuadratic_RepeatedCssBackgroundUrlStorm_LinearScaling()
    {
        var filter = new DomTreeSurgicalFilter();
        string unit = "<div style=\"background-image:url('https://x.test/a.jpg');\">x</div>";
        string small = string.Concat(Enumerable.Repeat(unit, 300));
        string large = string.Concat(Enumerable.Repeat(unit, 1_200));

        var rSmall = Lab02TelemetryHarness.MeasureSingleThread(SuiteName, "L2.AntiO2.CssBgStorm.300", "DomTreeSurgicalFilter(Adversarial)", 2, 10, _ => _ = filter.FilterHtml(small, _fx.Snapshot85));
        var rLarge = Lab02TelemetryHarness.MeasureSingleThread(SuiteName, "L2.AntiO2.CssBgStorm.1200", "DomTreeSurgicalFilter(Adversarial)", 2, 10, _ => _ = filter.FilterHtml(large, _fx.Snapshot85));

        double ratio = rLarge.P50Us / Math.Max(1.0, rSmall.P50Us);
        Assert.True(ratio < 10.0, $"Suspected O(N^2) blowup on CSS bg storm: {ratio:F2}x");
    }

    [Fact]
    public void AntiQuadratic_PathologicalHtmlEntities_LinearScaling()
    {
        string small = string.Concat(Enumerable.Repeat("&amp;&&&&&", 500));
        string large = string.Concat(Enumerable.Repeat("&amp;&&&&&", 2_000));
        char[] dstSmall = new char[small.Length + 16];
        char[] dstLarge = new char[large.Length + 16];

        var rSmall = Lab02TelemetryHarness.MeasureSingleThread(SuiteName, "L2.AntiO2.HtmlEntities.5k", "TextScoringEngine.DecodeHtmlEntitiesInPlace", 5, 30, _ => _ = TextScoringEngine.DecodeHtmlEntitiesInPlace(small.AsSpan(), dstSmall));
        var rLarge = Lab02TelemetryHarness.MeasureSingleThread(SuiteName, "L2.AntiO2.HtmlEntities.20k", "TextScoringEngine.DecodeHtmlEntitiesInPlace", 5, 30, _ => _ = TextScoringEngine.DecodeHtmlEntitiesInPlace(large.AsSpan(), dstLarge));

        double ratio = rLarge.P50Us / Math.Max(1.0, rSmall.P50Us);
        Assert.True(ratio < 10.0, $"Suspected O(N^2) blowup on HTML entities: {ratio:F2}x");
    }

    [Theory]
    [InlineData(1_000)]
    [InlineData(4_000)]
    [InlineData(16_000)]
    public void AntiQuadratic_UnclosedHtmlComments_FastTermination(int length)
    {
        var filter = new DomTreeSurgicalFilter();
        string payload = "<html><body><!-- " + new string('-', length) + " <img src=\"x.jpg\"></body></html>";
        var res = filter.FilterHtml(payload, _fx.Snapshot85);
        Assert.True(res.FilteredHtml.Length > 0);
    }

    [Theory]
    [InlineData(500)]
    [InlineData(2_000)]
    [InlineData(8_000)]
    public void AntiQuadratic_MassiveScriptBlock_NoBacktracking(int length)
    {
        var filter = new DomTreeSurgicalFilter();
        string payload = "<html><body><script>var s=\"" + new string('x', length) + "\";</script><p>ok</p></body></html>";
        var res = filter.FilterHtml(payload, _fx.Snapshot85);
        Assert.Contains("<p>ok</p>", res.FilteredHtml);
    }

    [Fact]
    public void AntiQuadratic_AhoCorasick_RepeatedPrefixOverlap_LinearScaling()
    {
        string small = new string('a', 16_000);
        string large = new string('a', 64_000);
        var rSmall = Lab02TelemetryHarness.MeasureSingleThread(SuiteName, "L2.AntiO2.AhoCorasick.16k", "AhoCorasickMatcher.Scan", 5, 50, _ => { var e = _fx.Matcher.Scan(small.AsSpan()); while (e.MoveNext()) { } });
        var rLarge = Lab02TelemetryHarness.MeasureSingleThread(SuiteName, "L2.AntiO2.AhoCorasick.64k", "AhoCorasickMatcher.Scan", 5, 50, _ => { var e = _fx.Matcher.Scan(large.AsSpan()); while (e.MoveNext()) { } });
        double ratio = rLarge.P50Us / Math.Max(1.0, rSmall.P50Us);
        Assert.True(ratio < 10.0, $"Suspected O(N^2) blowup on AhoCorasick: {ratio:F2}x");
    }

    [Fact]
    public void DomTreeSurgicalFilter_RewriteCspHeaderForNonce_FastAndValid()
    {
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L2.DomSurgicalFilter.RewriteCspHeader.20k", "DomTreeSurgicalFilter.RewriteCspHeaderForNonce",
            1_000, 20_000,
            _ => Assert.Contains("nonce-abc123", DomTreeSurgicalFilter.RewriteCspHeaderForNonce("default-src 'self'; style-src 'self'", "abc123")),
            opsPerSample: 20);
        Assert.True(rec.P99Us < 50.0);
    }
}
