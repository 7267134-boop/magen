using System;
using System.Diagnostics;
using System.Text;
using System.Threading.Tasks;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Shared;
using Magen.Tests.MegaSuites.Suite_Algo01_VisionColor;
using Xunit;

namespace Magen.Tests.MegaSuites.Suite_Algo10_StressConcurrencyAndFuzz;

/// <summary>
/// ADV-ST-001..ADV-ST-005: High-Concurrency Thread-Safety, Adversarial Fuzzing,
/// ReDoS / Quadratic Blowup SLA Verification, Malformed Surrogates, Deeply Nested DOM,
/// and Corrupt Binary Header Resilience.
/// </summary>
public sealed class StressConcurrencyAndFuzzTests
{
    [Fact]
    [Trait("TestId", "ADV-ST-001")]
    public void ADV_ST_001_TextScoringEngine_ReDoS_And_80KB_Zalgo_CompletesUnder500ms()
    {
        var engine = new TextScoringEngine(new[] { "porn", "xxx", "פורנו", "סקס", "nude" });

        var sb = new StringBuilder(85_000);
        for (int i = 0; i < 4000; i++)
            sb.Append("a\u0301\u200B.b\u0302\u00AD-c\u0303 ");
        sb.Append(" p\u0300\u200Bo\u0301\u00ADr\u0302n ");
        string payload = sb.ToString();

        var sw = Stopwatch.StartNew();
        int hits = engine.CountFlaggedWords(payload);
        sw.Stop();

        Assert.True(hits >= 1, "Missed payload inside 80KB adversarial Zalgo");
        Assert.True(sw.ElapsedMilliseconds < 500, $"Quadratic blowup! Took {sw.ElapsedMilliseconds}ms");
    }

    [Fact]
    [Trait("TestId", "ADV-ST-002")]
    public void ADV_ST_002_DomFilter_10000_NestedDivs_NoStackOverflow_And_Fast()
    {
        var sb = new StringBuilder(120_000);
        for (int i = 0; i < 10_000; i++) sb.Append("<div>");
        sb.Append("hello world");
        for (int i = 0; i < 10_000; i++) sb.Append("</div>");
        string deepHtml = sb.ToString();

        var snapshot = new UnifiedPolicyCoordinator().UpdateIntensity(70);
        var filter = new DomTreeSurgicalFilter();

        var sw = Stopwatch.StartNew();
        var res = filter.FilterHtml(deepHtml, snapshot);
        sw.Stop();

        Assert.Contains("hello world", res.Html);
        Assert.True(sw.ElapsedMilliseconds < 1500, $"Deeply nested DOM took {sw.ElapsedMilliseconds}ms");
    }

    [Fact]
    [Trait("TestId", "ADV-ST-003")]
    public void ADV_ST_003_TextScoringEngine_LoneUtf16Surrogates_And_NullBytes_NeverCrash()
    {
        var engine = new TextScoringEngine(new[] { "porn", "פורנו" });
        string[] malformed =
        {
            "",
            "\0\0\0",
            "\uD800",
            "\uDC00",
            "\uDC00\uD800",
            "p\uD800o\uDC00r\uD83Dn",
            "פ\uD800ו\uDC00רנו"
        };

        foreach (string s in malformed)
        {
            int hits = engine.CountFlaggedWords(s);
            Assert.True(hits >= 0);
            var analysis = engine.AnalyzeText(s);
            Assert.True(analysis.TotalHits >= 0);
        }
    }

    [Fact]
    [Trait("TestId", "ADV-ST-004")]
    public void ADV_ST_004_CorruptAndTruncated_BinaryMedia_Tls_Http_Dns_NeverThrow()
    {
        var pixel = new PixelHeuristicsEngine();
        var rng = new Random(20261203);
        byte[][] probes = new byte[40][];
        probes[0] = Array.Empty<byte>();
        probes[1] = new byte[] { 0xFF };
        probes[2] = new byte[] { 0x89, 0x50, 0x4E, 0x47 };
        probes[3] = new byte[] { 0xFF, 0xD8, 0xFF, 0xE0 };
        probes[4] = Encoding.ASCII.GetBytes("GIF89a");
        probes[5] = new byte[] { 0x16, 0x03, 0x01, 0xFF, 0xFF };
        for (int i = 6; i < probes.Length; i++)
        {
            probes[i] = new byte[rng.Next(1, 256)];
            rng.NextBytes(probes[i]);
        }

        foreach (byte[] buf in probes)
        {
            var px = pixel.Analyze(buf);
            if (px.HasValue)
                Assert.False(double.IsNaN(px.Value.SkinPercent));

            _ = SniExtractor.TryExtractSniStrict(buf, out _, out _);
            _ = Http11.ValidateRequestFraming(buf);
            _ = Http11.ValidateResponseFraming(buf);
            _ = Http11.SniffMagicMediaKind(buf);
            _ = DnsSinkholeResponder.ParseQueryDomain(buf);
            _ = DnsSinkholeResponder.ExtractAnswerCnames(buf);
        }
    }

    [Fact]
    [Trait("TestId", "ADV-ST-005")]
    public void ADV_ST_005_HighConcurrency_ParallelHammer_AllCoreEngines_ThreadSafe()
    {
        var textEngine = new TextScoringEngine(new[] { "porn", "xxx", "פורנו", "סקס", "nude" });
        var pixel = new PixelHeuristicsEngine();
        using var urlStore = new UrlPrefixRuleStore();
        urlStore.AddRule("reddit.com/r/nsfw", ActionDirective.BlockConnection, 10);
        urlStore.AddRule("example.com/safe", ActionDirective.Allow, 100);

        byte[] skinRgba = VisionColorTestHelper.CreateSkinPatchRgba64(12, 12, 52, 52, 215, 165, 135, 30, 50, 90);
        byte[] blueRgba = VisionColorTestHelper.CreateSolidRgba64(20, 40, 180);

        Parallel.For(0, 64, new ParallelOptions { MaxDegreeOfParallelism = 8 }, i =>
        {
            for (int iter = 0; iter < 15; iter++)
            {
                int h1 = textEngine.CountFlaggedWords("hello \u202Enrop\u202C and פּוֹרְנוֹ");
                Assert.True(h1 >= 2);
                int h2 = textEngine.CountFlaggedWords("Essex analyst studying Berakhot 2a");
                Assert.Equal(0, h2);

                var rSkin = pixel.AnalyzeRgba64x64(skinRgba, 65.0);
                Assert.True(rSkin.SkinRatio >= 0.20);
                var rBlue = pixel.AnalyzeRgba64x64(blueRgba, 65.0);
                Assert.Equal(PixelVerdictAction.Allow, rBlue.Action);

                var d1 = DnsHeuristicAnalyzer.Analyze("free-porn-hd.xxx", 70.0);
                Assert.True(d1.Verdict == VerdictKind.Block || d1.RiskScore >= 0.30);

                Assert.True(urlStore.TryEvaluateUrl("https://reddit.com/r/nsfw/post", 50, out var dir));
                Assert.Equal(ActionDirective.BlockConnection, dir);

                var pf = PipelinePriorFusion.FuseLogOdds(
                    StageSignalContext.Neutral().WithDomainPrior(0.6).WithL2Score(0.7).WithL3Score(0.2));
                Assert.InRange(pf.FusedProbability, 0.0, 1.0);
            }
        });
    }
}
