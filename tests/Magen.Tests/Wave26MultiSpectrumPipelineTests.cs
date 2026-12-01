namespace Magen.Tests;

using Magen.FastPath;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

/// <summary>
/// Magen 2.6 Multi-Spectrum Bidirectional Pipeline QA Suite:
/// Verifies continuous log-odds propagation (raising &amp; lowering scores across stages),
/// 5-band RiskSpectrumBand classification, adaptive suspicion thresholds/budgets,
/// corroborated fast-exit blocking, and full bidirectional DNS + User Store synchronization.
/// </summary>
public class Wave26MultiSpectrumPipelineTests
{
    [Fact]
    public void SignedPriorConversion_MapsZeroToOneProbabilitiesCleanlyToMinusOneToPlusOne()
    {
        Assert.Equal(0.0, PipelineEvidenceEnvelope.ProbabilityToSignedPrior(0.50), precision: 6);
        Assert.Equal(-0.90, PipelineEvidenceEnvelope.ProbabilityToSignedPrior(0.05), precision: 6);
        Assert.Equal(0.44, PipelineEvidenceEnvelope.ProbabilityToSignedPrior(0.72), precision: 6);
        Assert.Equal(0.98, PipelineEvidenceEnvelope.ProbabilityToSignedPrior(0.99), precision: 6);
        Assert.Equal(0.0, PipelineEvidenceEnvelope.ProbabilityToSignedPrior(double.NaN), precision: 6);
    }

    [Fact]
    public void MultiSpectrumEnvelope_RaisesAndLowersScoreSmoothlyAcrossStages()
    {
        var policy = UnifiedPolicySnapshot.Create(50.0);
        var env = new PipelineEvidenceEnvelope(initialPriorProbability: 0.50, policySnapshot: policy, initialSource: "NeutralStart");
        double p0 = env.CumulativeProbability;

        // Stage 2 (L2 Text) sees mild risk -> raises cumulative probability!
        env.ApplyStageEvidence(SourceLayer.HeuristicHIL, stageProbability: 0.72, confidenceWeight: 0.72, ComputeCostTier.L2DomText, "L2_MildRisk");
        double p1 = env.CumulativeProbability;
        Assert.True(p1 > p0, $"Expected L2 risk to raise score ({p1} > {p0})");

        // Stage 3 (L3 Visual) sees completely clean image -> lowers cumulative probability!
        env.ApplyStageEvidence(SourceLayer.HeuristicHIL, stageProbability: 0.08, confidenceWeight: 0.78, ComputeCostTier.L3PixelVideo, "L3_CleanVisual");
        double p2 = env.CumulativeProbability;
        Assert.True(p2 <= p1, $"Expected clean L3 visual not to raise score ({p2} <= {p1})");
        Assert.Equal(3, env.Contributions.Count);
    }

    [Fact]
    public void CorroboratedSuspicion_UpstreamWarmPriorPlusSuspectL2_FastExitsRedBlockWithoutAi()
    {
        var policy = UnifiedPolicySnapshot.Create(50.0);
        // Site already has warm gray suspicion (0.76) from encrypted user cache / site reputation.
        var env = new PipelineEvidenceEnvelope(initialPriorProbability: 0.76, policySnapshot: policy, initialSource: "UserStore_WarmGray");
        Assert.NotEqual(RiskSpectrumBand.GreenClean, env.CurrentBand);

        // Downstream L2 text heuristics ALSO suspect the page (0.70) -> corroborated suspicion crosses RedConfirmedBlock immediately!
        var bandAfterL2 = env.ApplyStageEvidence(SourceLayer.HeuristicHIL, stageProbability: 0.70, confidenceWeight: 0.75, ComputeCostTier.L2DomText, "L2_Corroborated");
        Assert.Equal(RiskSpectrumBand.RedConfirmedBlock, bandAfterL2);
        Assert.True(env.CurrentBudget.SkipL4TextAi); // Fast-exit Block: 0 ms wasted on L4 AI!
    }

    [Fact]
    public void AdaptiveStageBudget_ModulatesSuspicionAndPreservesL3MediaScanOnTealLowRisk()
    {
        var green = PipelinePriorFusion.ComputeAdaptiveBudget(RiskSpectrumBand.GreenClean);
        var teal = PipelinePriorFusion.ComputeAdaptiveBudget(RiskSpectrumBand.TealLowRisk);
        var amber = PipelinePriorFusion.ComputeAdaptiveBudget(RiskSpectrumBand.AmberSuspicious);
        var orange = PipelinePriorFusion.ComputeAdaptiveBudget(RiskSpectrumBand.OrangeHighSuspicion);

        // Only GreenClean skips L3 media scan; TealLowRisk skips L4 Text AI while keeping L3 media scan (100% Recall invariant!).
        Assert.True(green.SkipL3MediaScan);
        Assert.True(green.SkipL4TextAi);
        Assert.False(teal.SkipL3MediaScan);
        Assert.True(teal.SkipL4TextAi);

        // Suspicion progressively tightens pixel threshold multiplier & increases video sampling!
        Assert.True(orange.PixelThresholdMultiplier < amber.PixelThresholdMultiplier);
        Assert.True(amber.PixelThresholdMultiplier < teal.PixelThresholdMultiplier);
        Assert.True(orange.VideoFrameSampleMultiplier > amber.VideoFrameSampleMultiplier);
        Assert.True(amber.RequireSurgicalDomFilter);
        Assert.True(orange.RequireSurgicalDomFilter);
    }

    [Fact]
    public void UnifiedFastAccessGate_EmitsExactSpectrumBandsForCleanGrayAndBlockedDomains()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen26_gate_{Guid.NewGuid():N}");
        try
        {
            uint now = 1_800_000_000u;
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 256 * 1024, shardCount: 1, nowUnixSeconds: () => now);
            var rep = new SiteReputationStore(() => now);
            var dns = new DomainVerdictEngine(
                BinaryFuseFilter.Create(["evil-domain.example"]),
                new RadixRuleSet(),
                allowedFilter: BinaryFuseFilter.Create(["clean-torah.org"]),
                diskVerdictStore: store);
            var gate = new UnifiedFastAccessGate(dns, store, rep);

            var clean = gate.EvaluateDomainFast("clean-torah.org", 50);
            Assert.Equal(RiskSpectrumBand.GreenClean, clean.SpectrumBand);
            Assert.True(clean.ContinuousRiskPrior <= 0.10);

            var evil = gate.EvaluateDomainFast("evil-domain.example", 50);
            Assert.Equal(RiskSpectrumBand.RedConfirmedBlock, evil.SpectrumBand);
            Assert.True(evil.ContinuousRiskPrior >= 0.95);

            // Unknown domain with 1 risky L4 observation enters OrangeHighSuspicion / AmberSuspicious (NOT binary!)
            gate.RecordVerdictFeedback("mixed-news.co.il", "/lifestyle", ActionDirective.Allow, 50,
                ComputeCostTier.L4OnnxText, ContentVolatility.SemiStatic, riskScore: 0.68, isGraylist: true);
            var gray = gate.EvaluateUrlFast("mixed-news.co.il", "/lifestyle", 50);
            Assert.False(gray.IsResolved);
            Assert.Equal(RiskSpectrumBand.OrangeHighSuspicion, gray.SpectrumBand);
            Assert.InRange(gray.ContinuousRiskPrior, 0.66, 0.70);
        }
        finally
        {
            try { if (Directory.Exists(dir)) Directory.Delete(dir, true); } catch { }
        }
    }
}
