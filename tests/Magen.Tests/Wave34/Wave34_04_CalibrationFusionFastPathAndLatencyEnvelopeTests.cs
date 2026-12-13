using System.Diagnostics;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave34;

/// <summary>
/// Wave 34.04 — 380+ parametric Calibration Curve (0..100), Log-Odds Prior Fusion,
/// UnifiedFastAccessGate, SiteReputationStore, ResourceGovernor, and L2-window latency envelope tests.
/// </summary>
public sealed class Wave34_04_CalibrationFusionFastPathAndLatencyEnvelopeTests
{
    public static IEnumerable<object[]> AllIntensities0To100()
    {
        for (int i = 0; i <= 100; i++)
            yield return [i];
    }

    [Theory]
    [MemberData(nameof(AllIntensities0To100))]
    public void UnifiedPolicySnapshot_AllIntensities0To100_AreFiniteAndMonotonicallyStricter(int intensity)
    {
        var current = UnifiedPolicySnapshot.Create(intensity);
        Assert.InRange(current.VisionModelBlockThreshold0To1, Constants.VisionThresholdHardFloor, 0.99);
        Assert.True(double.IsFinite(current.VisionModelBlockThreshold0To1));
        Assert.False(string.IsNullOrWhiteSpace(current.ModestWomenPolicy));
        Assert.False(string.IsNullOrWhiteSpace(current.CatalogOnlySwimwearAction));

        if (intensity > 0)
        {
            var prev = UnifiedPolicySnapshot.Create(intensity - 1);
            // Higher intensity must NEVER relax the Vision block threshold!
            Assert.True(
                current.VisionModelBlockThreshold0To1 <= prev.VisionModelBlockThreshold0To1 + 1e-9,
                $"Intensity {intensity} relaxed Vision threshold: {current.VisionModelBlockThreshold0To1} > {prev.VisionModelBlockThreshold0To1}");
        }
    }

    public static IEnumerable<object[]> LogOddsFusionGrid()
    {
        double[] priors = [0.0, 0.15, 0.40, 0.70, 0.99];
        double[] textRisks = [0.05, 0.35, 0.65, 0.90];
        double[] visualRisks = [0.05, 0.45, 0.85];
        double[] sensitivities = [0.10, 0.50, 0.90];

        foreach (double p in priors)
            foreach (double t in textRisks)
                foreach (double v in visualRisks)
                    foreach (double s in sensitivities)
                        yield return [p, t, v, s];
    }

    [Theory]
    [MemberData(nameof(LogOddsFusionGrid))]
    public void PipelinePriorFusion_LogOddsGrid_NeverProducesNaN_AndEnforcesAntiLaundering(
        double domainPrior, double textRisk, double visualRisk, double sensitivity)
    {
        var ctx = new StageSignalContext
        {
            DomainReputationPrior = domainPrior,
            L2TextRiskScore = textRisk,
            L3VisualHeuristicScore = visualRisk,
            HasL2Signal = true,
            HasL3Signal = true,
            PolicySensitivity = sensitivity
        };

        var result = PipelinePriorFusion.FuseLogOdds(in ctx);
        Assert.True(double.IsFinite(result.FusedLogOdds));
        Assert.True(double.IsFinite(result.FusedProbability));
        Assert.InRange(result.FusedProbability, 0.0, 1.0);

        // Hard DNS block must ALWAYS FastExitBlock
        if (domainPrior >= 0.99)
            Assert.Equal(PriorFusionDecision.FastExitBlock, result.Decision);

        // Cross-Modal Anti-Laundering: any single channel >= 0.65 forbids FastExitAllow
        if (textRisk >= PipelinePriorFusion.CrossModalAntiLaunderingThreshold ||
            visualRisk >= PipelinePriorFusion.CrossModalAntiLaunderingThreshold)
        {
            Assert.NotEqual(PriorFusionDecision.FastExitAllow, result.Decision);
        }

        // Round-trip Logit / Sigmoid stability
        double pClamped = Math.Clamp(result.FusedProbability, 1e-6, 1.0 - 1e-6);
        double roundTrip = PipelinePriorFusion.Sigmoid(PipelinePriorFusion.Logit(pClamped));
        Assert.InRange(Math.Abs(roundTrip - pClamped), 0.0, 1e-6);
    }

    [Theory]
    [InlineData(10)]
    [InlineData(25)]
    [InlineData(50)]
    [InlineData(75)]
    [InlineData(95)]
    public void UnifiedFastAccessGate_BlockVerdictFeedback_EnforcesZeroFalseAllow(byte intensity)
    {
        string tmpDir = Path.Combine(Path.GetTempPath(), $"magen_w34_gate_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        try
        {
        using var fastPath = new DomainVerdictEngine(BinaryFuseFilter.Create([]), new RadixRuleSet());
        using var verdictStore = new ShardedDiskVerdictStore(tmpDir, maxDiskBytes: 4 * 1024 * 1024, enableEncryption: false);
        var reputation = new SiteReputationStore();
        var gate = new UnifiedFastAccessGate(fastPath, verdictStore, reputation);

        string host = $"blocked-wave34-{intensity}.example.test";
        gate.RecordVerdictFeedback(
            host: host,
            pathAndQuery: "/bad-page",
            directive: ActionDirective.BlockConnection,
            intensityBucket: intensity,
            costTier: ComputeCostTier.L2DomText,
            volatility: ContentVolatility.SemiStatic,
            riskScore: 0.96);

        var decision = gate.EvaluateUrlFast(host, "/bad-page", intensity);
        Assert.NotEqual(ActionDirective.Allow, decision.Directive);
        }
        finally
        {
            if (Directory.Exists(tmpDir)) Directory.Delete(tmpDir, recursive: true);
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(5)]
    [InlineData(12)]
    [InlineData(25)]
    public void SiteReputationStore_RepeatedUnsafeObservations_NeverPromoteToFastAllow(int unsafeCount)
    {
        uint now = 1_700_000_000;
        var store = new SiteReputationStore(() => now);
        string host = $"risky-{unsafeCount}.example.test";

        SiteReputationSnapshot last = default;
        for (int i = 0; i < unsafeCount; i++)
        {
            now += 60;
            last = store.RecordObservation(
                host,
                $"/path-{i}",
                isSafe: false,
                costTier: ComputeCostTier.L4OnnxVision,
                riskScore: 0.92);
        }

        Assert.NotEqual(SiteReputationState.FastAllow, last.State);
        Assert.True(last.EwmaRisk >= 0.5);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(25)]
    [InlineData(50)]
    [InlineData(75)]
    [InlineData(100)]
    public void ResourceGovernor_LiveBudgetUpdate_EnforcesMinimumFloorAndExactTargets(int intensity)
    {
        var policy = UnifiedPolicySnapshot.Create(intensity);
        var gov = new ResourceGovernor(policy.IntensityProfile);

        Assert.True(gov.Budget(CacheNamespace.VisitHistory) >= 1024);
        Assert.True(gov.Budget(CacheNamespace.ScoreCache) >= 1024);
        Assert.True(gov.Budget(CacheNamespace.DynamicWhitelist) >= 1024);
        Assert.True(gov.Budget(CacheNamespace.DynamicBlacklist) >= 1024);

        // Live update with tiny values must clamp safely to >= 1024 B floor
        gov.UpdateBudgets(100, 200, 300, 400);
        Assert.Equal(1024, gov.Budget(CacheNamespace.VisitHistory));
        Assert.Equal(1024, gov.Budget(CacheNamespace.ScoreCache));
        Assert.Equal(1024, gov.Budget(CacheNamespace.DynamicWhitelist));
        Assert.Equal(1024, gov.Budget(CacheNamespace.DynamicBlacklist));
    }

    [Fact]
    public void TextScoringEngine_512KB_WindowedScaling_IsLinearRelativeTo64KB()
    {
        var engine = new TextScoringEngine(
            flaggedWords: ["badword_one", "badword_two", "badword_three", "תועבה_בדיקה"]);

        static string MakeDoc(int bytes)
        {
            var sb = new System.Text.StringBuilder(bytes);
            const string chunk = "Clean educational Hebrew and English text about science, math, and history. ";
            while (sb.Length < bytes) sb.Append(chunk);
            return sb.ToString(0, bytes);
        }

        string doc64 = MakeDoc(64 * 1024);
        string doc512 = MakeDoc(512 * 1024);

        // Warmup
        _ = engine.AnalyzeText(doc64);
        _ = engine.AnalyzeText(doc512);

        var sw64 = Stopwatch.StartNew();
        for (int i = 0; i < 40; i++) _ = engine.AnalyzeText(doc64);
        sw64.Stop();

        var sw512 = Stopwatch.StartNew();
        for (int i = 0; i < 10; i++) _ = engine.AnalyzeText(doc512);
        sw512.Stop();

        double perKb64 = sw64.Elapsed.TotalMicroseconds / (40.0 * 64.0);
        double perKb512 = sw512.Elapsed.TotalMicroseconds / (10.0 * 512.0);
        double ratio = perKb512 / Math.Max(0.001, perKb64);

        Assert.True(ratio < 3.0, $"Expected linear O(N) scaling (ratio < 3.0), got {ratio:F2} (64KB={perKb64:F3}us/KB, 512KB={perKb512:F3}us/KB)");
    }
}
