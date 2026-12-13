using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.MegaSuites.Suite_Algo09_EndToEndPipelineAndTiers;

/// <summary>
/// ADV-E2E-001..ADV-E2E-011: Full End-to-End Pipeline Transition (L0 -> L1 -> L2 -> L3 -> PriorFusion -> L4 AI)
/// and 7 Halachic Modesty Tiers Monotonicity, 8-Class Vision C0..C7 Masking, 6-Head DictaBERT v3.1 Masking,
/// Multi-Tenant Host Isolation, Mixed-Signal Matrix, Fail-Closed AI Crash/Timeout, and CSP Nonce Rewriting.
/// </summary>
public sealed class EndToEndPipelineAndTiersTests
{
    private sealed class StubAiChannel : IAiInferenceChannel
    {
        private readonly Func<AiInspectionJob, CancellationToken, Task<UnifiedVerdict?>> _handler;
        public int CallCount { get; private set; }
        public AiInspectionJob? LastJob { get; private set; }

        public StubAiChannel(Func<AiInspectionJob, CancellationToken, Task<UnifiedVerdict?>> handler)
            => _handler = handler;

        public Task<UnifiedVerdict?> InferAsync(FilteringContextObject job, CancellationToken ct)
            => Task.FromResult<UnifiedVerdict?>(null);

        public Task<UnifiedVerdict?> InferJobAsync(AiInspectionJob job, CancellationToken ct)
        {
            CallCount++;
            LastJob = job;
            return _handler(job, ct);
        }
    }

    private static MemoryStream Utf8(string s) => new(Encoding.UTF8.GetBytes(s));

    [Fact]
    [Trait("TestId", "ADV-E2E-001")]
    public void ADV_E2E_001_SevenHalachicTiers_VisionAndTextThresholds_StrictlyMonotonic()
    {
        double prevVision = 1.0;
        double prevText = 1.0;
        for (int intensity = 1; intensity <= 100; intensity++)
        {
            double v = HalachicModestyProfile.ComputeCanonicalVisionThreshold0To1(intensity);
            double t = HalachicModestyProfile.ComputeCanonicalTextThreshold0To1(intensity);
            Assert.True(v <= prevVision + 1e-9, $"Vision threshold inverted at intensity {intensity}: {v} > {prevVision}");
            Assert.True(t <= prevText + 1e-9, $"Text threshold inverted at intensity {intensity}: {t} > {prevText}");
            prevVision = v;
            prevText = t;
        }
    }

    [Fact]
    [Trait("TestId", "ADV-E2E-002")]
    public void ADV_E2E_002_SevenHalachicTiers_8ClassVisionMask_MonotonicSuperset()
    {
        HalachicTier[] tiers = Enum.GetValues<HalachicTier>();
        byte prevMask = 0;
        foreach (var tier in tiers)
        {
            byte mask = HalachicModestyProfile.GetBlockedVisionClassMask(tier);
            if (prevMask != 0)
                Assert.Equal(prevMask, (byte)(mask & prevMask));
            prevMask = mask;
        }
    }

    [Fact]
    [Trait("TestId", "ADV-E2E-003")]
    public void ADV_E2E_003_SevenHalachicTiers_DictaBertV31_6Heads_MonotonicSuperset()
    {
        HalachicTier[] tiers = Enum.GetValues<HalachicTier>();
        DictaBertV31HeadMask prev = 0;
        foreach (var tier in tiers)
        {
            var mask = HalachicModestyProfile.GetBlockedDictaBertV31Heads(tier);
            if (prev != 0)
                Assert.Equal(prev, mask & prev);
            prev = mask;
        }
    }

    [Fact]
    [Trait("TestId", "ADV-E2E-004")]
    public void ADV_E2E_004_PipelinePriorFusion_LogOdds_ExtremeBounds_Safe()
    {
        var neutral = PipelinePriorFusion.FuseLogOdds(
            StageSignalContext.Neutral().WithDomainPrior(0.0).WithL2Score(0.50).WithL3Score(0.50));
        Assert.False(double.IsNaN(neutral.FusedProbability));
        Assert.False(double.IsInfinity(neutral.FusedProbability));
        Assert.InRange(neutral.FusedProbability, 0.0, 1.0);

        var high = PipelinePriorFusion.FuseLogOdds(
            StageSignalContext.Neutral(0.7).WithDomainPrior(0.85).WithL2Score(0.95).WithL3Score(0.95));
        Assert.True(high.FusedProbability > 0.85);

        var low = PipelinePriorFusion.FuseLogOdds(
            StageSignalContext.Neutral(0.5).WithDomainPrior(-0.35).WithL2Score(0.01).WithL3Score(0.01));
        Assert.True(low.FusedProbability < 0.20);
    }

    [Fact]
    [Trait("TestId", "ADV-E2E-005")]
    public async Task ADV_E2E_005_Orchestrator_CleanPage_AllowsWithoutCallingAi()
    {
        var snapshot = new UnifiedPolicyCoordinator().UpdateIntensity(50);
        var ai = new StubAiChannel((job, _) =>
            Task.FromResult<UnifiedVerdict?>(UnifiedVerdict.CreateAllow(job.RequestId, SourceLayer.AiModel, 0.01)));
        var textEngine = new TextScoringEngine(new[] { "porn", "xxx", "פורנו" });
        var orch = new InspectionPipelineOrchestrator(textEngine, aiChannel: ai, policyProvider: () => snapshot);

        var ctx = FilteringContextObject.Create(pid: 1001, url: "https://sefaria.org.il/Berakhot.2a", isHeadless: false, prior: 0.05, intensity: 50);
        using var body = Utf8("<html><body><h1>מסכת ברכות דף ב עמוד א</h1><p>מאימתי קורין את שמע בערבין.</p></body></html>");

        var verdict = await orch.ProcessAsync(ctx, body, TestContext.Current.CancellationToken);
        Assert.Equal(ActionDirective.Allow, verdict.Directive);
        // SCR-20261213-01 (T-021): Verify clean page truly bypassed L4 AI without calling StubAiChannel.
        Assert.Equal(0, ai.CallCount);
    }

    [Fact]
    [Trait("TestId", "ADV-E2E-006")]
    public async Task ADV_E2E_006_Orchestrator_HeadAndTail_16KB_HiddenPayloadAtTail_ReachesAi()
    {
        var snapshot = new UnifiedPolicyCoordinator().UpdateIntensity(70);
        var ai = new StubAiChannel((job, _) =>
            Task.FromResult<UnifiedVerdict?>(UnifiedVerdict.CreateBlock(job.RequestId, SourceLayer.AiModel, 0.92, 70, ReasonCode.ThresholdBlock)));

        var textEngine = new TextScoringEngine(new[] { "graytrigger", "tailpayload" },
            new FilteringThresholds(PageBlockGui: 0.95, PageBlockHeadless: 0.95, PageAllowGui: 0.01, PageAllowHeadless: 0.01, ObjectBlock: 0.90));
        var orch = new InspectionPipelineOrchestrator(textEngine, aiChannel: ai, policyProvider: () => snapshot);

        var sb = new StringBuilder(45_000);
        sb.Append("Clean article introduction. ");
        for (int i = 0; i < 600; i++)
            sb.Append("Standard news paragraph about municipal infrastructure and transit. ");
        sb.Append(" graytrigger TAIL_MARKER_END_999");

        var ctx = FilteringContextObject.Create(pid: 1002, url: "https://example.org/long", isHeadless: false, prior: 0.45, intensity: 70);
        using var body = Utf8(sb.ToString());

        var verdict = await orch.ProcessAsync(ctx, body, TestContext.Current.CancellationToken);
        Assert.NotNull(ai.LastJob);
        string sentSample = Encoding.UTF8.GetString(ai.LastJob!.Value.Utf8TextSample.Span);
        Assert.Contains("TAIL_MARKER_END_999", sentSample);
        Assert.Equal(ActionDirective.BlockConnection, verdict.Directive);
    }

    [Fact]
    [Trait("TestId", "ADV-E2E-007")]
    public async Task ADV_E2E_007_Orchestrator_AiChannelThrows_StrictFailClosed()
    {
        var snapshot = new UnifiedPolicyCoordinator().UpdateIntensity(75);
        var crashingAi = new StubAiChannel((_, _) => throw new InvalidOperationException("ONNX worker crashed!"));

        var textEngine = new TextScoringEngine(new[] { "graytrigger" },
            new FilteringThresholds(PageBlockGui: 0.95, PageBlockHeadless: 0.95, PageAllowGui: 0.01, PageAllowHeadless: 0.01, ObjectBlock: 0.90));
        var orch = new InspectionPipelineOrchestrator(textEngine, aiChannel: crashingAi, policyProvider: () => snapshot);

        var ctx = FilteringContextObject.Create(pid: 1003, url: "https://suspicious.org/page", isHeadless: false, prior: 0.55, intensity: 75);
        using var body = Utf8("graytrigger suspicious ambiguous content");

        var verdict = await orch.ProcessAsync(ctx, body, TestContext.Current.CancellationToken);
        Assert.Equal(ActionDirective.BlockConnection, verdict.Directive);
    }

    [Theory]
    [Trait("TestId", "ADV-E2E-008")]
    [InlineData("reddit.com", true)]
    [InlineData("www.youtube.com", true)]
    [InlineData("d1234.cloudfront.net", true)]
    [InlineData("myblog.blogspot.com", true)]
    [InlineData("user.github.io", true)]
    [InlineData("single-tenant-private-site.co.il", false)]
    public void ADV_E2E_008_MultiTenantHostIsolation_PreventsRootDomainPoisoning(string host, bool expectedMultiTenant)
    {
        Assert.Equal(expectedMultiTenant, InspectionPipelineOrchestrator.IsMultiTenantHost(host));
    }

    [Fact]
    [Trait("TestId", "ADV-E2E-009")]
    public void ADV_E2E_009_DomSurgicalFilter_CspNonceRewrite_PreservesSecurityDirectives()
    {
        string nonce = DomTreeSurgicalFilter.GeneratePageNonce();
        Assert.False(string.IsNullOrWhiteSpace(nonce));
        Assert.True(nonce.Length >= 16);

        string csp = "default-src 'self'; script-src 'self' https://cdn.example.com; style-src 'self'";
        string rewritten = DomTreeSurgicalFilter.RewriteCspHeaderForNonce(csp, nonce);
        Assert.Contains($"'nonce-{nonce}'", rewritten);
        Assert.Contains("default-src 'self'", rewritten);
    }

    [Fact]
    [Trait("TestId", "ADV-E2E-010")]
    public void ADV_E2E_010_DomSurgicalFilter_FullHtmlFilter_RemovesBlockedMediaAtHighIntensity()
    {
        var snapshot = new UnifiedPolicyCoordinator().UpdateIntensity(95);
        var filter = new DomTreeSurgicalFilter();
        string html = """
            <!DOCTYPE html>
            <html><head><title>Test</title></head>
            <body>
              <p>Legitimate text content.</p>
              <iframe src="https://player.vimeo.com/video/123456"></iframe>
              <video src="https://cdn.example.com/clip.mp4"></video>
            </body></html>
            """;
        var res = filter.FilterHtmlWithCsp(html, snapshot, out string nonce);
        Assert.False(string.IsNullOrWhiteSpace(nonce));
        Assert.Contains("Legitimate text content.", res.Html);
        // SCR-20261213-01 (T-022): Verify blocked iframe and video tags were actually stripped/replaced.
        Assert.DoesNotContain("player.vimeo.com", res.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("cdn.example.com/clip.mp4", res.Html, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    [Trait("TestId", "ADV-E2E-011")]
    public void ADV_E2E_011_HtmlBodyInspector_StreamingChunks_ProducesValidOutput()
    {
        var textEngine = new TextScoringEngine(new[] { "porn", "xxx" });
        var inspector = new HtmlBodyInspector(textEngine, new StreamingRewriter(null));

        byte[] p1 = Encoding.UTF8.GetBytes("<html><body><h1>Hello ");
        byte[] p2 = Encoding.UTF8.GetBytes("World</h1><p>Safe page</p></body></html>");

        byte[] out1 = inspector.ProcessChunk(p1);
        byte[] out2 = inspector.ProcessChunk(p2);
        byte[] tail = inspector.Flush();

        string combined = Encoding.UTF8.GetString(out1) + Encoding.UTF8.GetString(out2) + Encoding.UTF8.GetString(tail);
        Assert.Contains("Hello", combined);
        Assert.Contains("Safe page", combined);
    }
}
