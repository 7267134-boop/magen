using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave05;

/// <summary>
/// Wave 05 (SCR-20261222-05) — Agent B verification suite:
/// CRIT-10: PipelineEvidenceEnvelope log-odds scale unification with Constants.FusionPreModelBlockBase
/// and PipelinePriorFusion.ComputePreModelBlockThreshold across all 7 Halachic tiers (0..100).
/// </summary>
public sealed class Wave05_AgentB_MultiSpectrumLogOddsTests
{
    public static IEnumerable<object[]> AllIntensities0To100Step2()
    {
        for (int intensity = 0; intensity <= 100; intensity += 2)
            yield return new object[] { intensity };
    }

    public static IEnumerable<object[]> StrictIntensities75To100AndCleanScores()
    {
        int[] intensities = [75, 80, 85, 90, 95, 100];
        double[] cleanScores = [0.0, 0.01, 0.02, 0.05];
        foreach (int i in intensities)
            foreach (double s in cleanScores)
                yield return new object[] { i, s };
    }

    // 1. Direct regression for CRIT-10: clean L3 images (p=0.0..0.05) on neutral domain MUST NEVER
    //    trigger FastExitBlock or RedConfirmedBlock at ANY intensity 0..100 (especially 75..100).
    [Theory]
    [MemberData(nameof(AllIntensities0To100Step2))]
    public void CleanL3Image_NeutralDomain_NeverBlocksAcrossAllIntensities_0To100(int intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var env = new PipelineEvidenceEnvelope(initialPriorProbability: 0.50, policySnapshot: snap);

        var band = env.ApplyStageEvidence(
            SourceLayer.HeuristicHIL,
            stageProbability: 0.02,
            confidenceWeight: Constants.FusionStageLlrWeight,
            costTier: ComputeCostTier.L3PixelVideo,
            rationale: "CRIT-10 clean image");

        Assert.NotEqual(PriorFusionDecision.FastExitBlock, env.LastFusion.Decision);
        Assert.NotEqual(RiskSpectrumBand.RedConfirmedBlock, band);
        Assert.True(band <= RiskSpectrumBand.TealLowRisk,
            $"Intensity {intensity}: clean L3 image produced band={band} (cumProb={env.CumulativeProbability:F4}, effT={env.LastFusion.EffectiveThreshold:F4})");
        Assert.True(env.CumulativeLogOdds >= Constants.MultiSpectrumNegativeFloorLogOdds - 1e-9,
            "Anti-laundering floor must remain preserved.");
    }

    [Theory]
    [MemberData(nameof(StrictIntensities75To100AndCleanScores))]
    public void StrictTiers_75To100_CleanScores_0To005_PassWithoutFalsePositive(int intensity, double cleanScore)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var env = new PipelineEvidenceEnvelope(initialPriorProbability: 0.50, policySnapshot: snap);

        var band = env.ApplyStageEvidence(
            SourceLayer.HeuristicHIL,
            stageProbability: cleanScore,
            confidenceWeight: Constants.FusionStageLlrWeight,
            costTier: ComputeCostTier.L3PixelVideo,
            rationale: $"CRIT-10 clean={cleanScore:F2}");

        Assert.NotEqual(PriorFusionDecision.FastExitBlock, env.LastFusion.Decision);
        Assert.NotEqual(RiskSpectrumBand.RedConfirmedBlock, band);
        Assert.False(env.CurrentBudget.RequireSurgicalDomFilter);
    }

    // 2. Clean padding anti-laundering STILL holds (25 clean paragraphs followed by 1 explicit element)
    [Theory]
    [InlineData(0)]
    [InlineData(20)]
    [InlineData(40)]
    [InlineData(60)]
    [InlineData(75)]
    [InlineData(90)]
    [InlineData(100)]
    public void AntiLaundering_25CleanElements_CannotMaskSingleExplicitL3Element(int intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var env = new PipelineEvidenceEnvelope(initialPriorProbability: 0.50, policySnapshot: snap);

        for (int k = 0; k < 25; k++)
        {
            env.ApplyStageEvidence(
                SourceLayer.HeuristicHIL, 0.02, Constants.FusionStageLlrWeight,
                ComputeCostTier.L2DomText, $"clean_para_{k}");
        }

        Assert.True(env.CumulativeLogOdds >= Constants.MultiSpectrumNegativeFloorLogOdds - 1e-9);
        Assert.NotEqual(RiskSpectrumBand.RedConfirmedBlock, env.CurrentBand);

        var afterExplicit = env.ApplyStageEvidence(
            SourceLayer.HeuristicHIL, 0.98, 1.50,
            ComputeCostTier.L3PixelVideo, "single_explicit_image");

        Assert.Equal(RiskSpectrumBand.RedConfirmedBlock, afterExplicit);
        Assert.Equal(PriorFusionDecision.FastExitBlock, env.LastFusion.Decision);
    }

    // 3. Monotonicity across 7 Halachic tiers for borderline and high-risk L3 images
    [Theory]
    [InlineData(0.35)]
    [InlineData(0.55)]
    [InlineData(0.75)]
    [InlineData(0.90)]
    [InlineData(0.98)]
    public void DangerousAndGrayL3Images_BlockDecisionIsMonotonicAcross7Tiers(double l3Score)
    {
        int[] tiers = [0, 20, 40, 60, 75, 90, 100];
        PriorFusionDecision prevDecision = PriorFusionDecision.FastExitAllow;
        RiskSpectrumBand prevBand = RiskSpectrumBand.GreenClean;

        foreach (int t in tiers)
        {
            var snap = UnifiedPolicySnapshot.Create(t);
            var env = new PipelineEvidenceEnvelope(initialPriorProbability: 0.50, policySnapshot: snap);
            var band = env.ApplyStageEvidence(
                SourceLayer.HeuristicHIL, l3Score, Constants.FusionStageLlrWeight,
                ComputeCostTier.L3PixelVideo, "tier_monotonic");

            Assert.True(env.LastFusion.Decision >= prevDecision,
                $"Non-monotonic Decision at tier {t} for L3={l3Score}: {env.LastFusion.Decision} < {prevDecision}");
            Assert.True(band >= prevBand,
                $"Non-monotonic Band at tier {t} for L3={l3Score}: {band} < {prevBand}");

            prevDecision = env.LastFusion.Decision;
            prevBand = band;
        }
    }

    // 4. Deterministic hard-block L1 DNS prior (>= 0.99) ALWAYS triggers RedConfirmedBlock even at intensity 0
    [Theory]
    [InlineData(0)]
    [InlineData(20)]
    [InlineData(50)]
    [InlineData(75)]
    [InlineData(100)]
    public void HardBlockDnsPrior_AlwaysRedConfirmedBlock_EvenAtBasicTier(int intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var env = new PipelineEvidenceEnvelope(initialPriorProbability: 0.995, policySnapshot: snap);

        Assert.Equal(PriorFusionDecision.FastExitBlock, env.LastFusion.Decision);
        Assert.Equal(RiskSpectrumBand.RedConfirmedBlock, env.CurrentBand);
    }

    // 5. Constants single-source-of-truth contract verification
    [Fact]
    public void Constants_PreModelScaleContract_StrictlyAboveNegativeFloorProbability()
    {
        double floorProb = PipelinePriorFusion.Sigmoid(Constants.MultiSpectrumNegativeFloorLogOdds);
        double minPreModelBlock = PipelinePriorFusion.ComputePreModelBlockThreshold(1.0);
        double maxPreModelBlock = PipelinePriorFusion.ComputePreModelBlockThreshold(0.0);

        Assert.Equal(0.72, Constants.FusionPreModelBlockBase, precision: 6);
        Assert.Equal(0.22, Constants.FusionPreModelAllowBase, precision: 6);
        Assert.True(floorProb < 0.20, $"Negative floor prob {floorProb:F4} must stay well below pre-model block threshold.");
        Assert.True(minPreModelBlock > floorProb + 0.35,
            $"Even at intensity 100, pre-model block ({minPreModelBlock:F4}) must exceed negative floor ({floorProb:F4}).");
        Assert.True(maxPreModelBlock > minPreModelBlock);
    }

    // 6. L2 positive context dampening + obfuscation boost interact cleanly with L3 clean images
    [Theory]
    [InlineData(75, true)]
    [InlineData(90, true)]
    [InlineData(100, true)]
    [InlineData(75, false)]
    [InlineData(90, false)]
    [InlineData(100, false)]
    public void L2ContextSignals_CleanL3Image_WithKosherContextVsObfuscation(int intensity, bool obfuscated)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var env = new PipelineEvidenceEnvelope(initialPriorProbability: 0.50, policySnapshot: snap);
        env.ApplyL2ContextSignals(positiveContextScore: 0.85, obfuscationWarning: obfuscated);

        var band = env.ApplyStageEvidence(
            SourceLayer.HeuristicHIL, 0.02, Constants.FusionStageLlrWeight,
            ComputeCostTier.L3PixelVideo, "l3_clean_after_l2");

        if (!obfuscated)
        {
            Assert.NotEqual(PriorFusionDecision.FastExitBlock, env.LastFusion.Decision);
            Assert.NotEqual(RiskSpectrumBand.RedConfirmedBlock, band);
        }
        else
        {
            // Obfuscation boost (+1.10 log-odds) raises worstSuspiciousLogOdds above initial domain prior
            Assert.True(env.CumulativeLogOdds > env.InitialDomainLogOdds);
        }
    }

    // 7. Non-finite inputs fail safely without crashing or NaN propagation
    [Theory]
    [InlineData(double.NaN)]
    [InlineData(double.PositiveInfinity)]
    [InlineData(double.NegativeInfinity)]
    public void NonFiniteStageProbability_FailsSafelyWithoutNaN(double badProb)
    {
        var snap = UnifiedPolicySnapshot.Create(100);
        var env = new PipelineEvidenceEnvelope(initialPriorProbability: badProb, policySnapshot: snap);
        env.ApplyStageEvidence(SourceLayer.HeuristicHIL, badProb, badProb, ComputeCostTier.L3PixelVideo, "non_finite");

        Assert.True(double.IsFinite(env.CumulativeLogOdds));
        Assert.True(double.IsFinite(env.CumulativeProbability));
        Assert.True(double.IsFinite(env.LastFusion.EffectiveThreshold));
    }

    // 8. Trusted domain + clean L3 image stays GreenClean/TealLowRisk across all tiers
    [Theory]
    [InlineData(0)]
    [InlineData(50)]
    [InlineData(75)]
    [InlineData(90)]
    [InlineData(100)]
    public void TrustedDomain_CleanL3Image_StaysGreenOrTeal(int intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var env = new PipelineEvidenceEnvelope(initialPriorProbability: 0.05, policySnapshot: snap);
        var band = env.ApplyStageEvidence(
            SourceLayer.HeuristicHIL, 0.02, Constants.FusionStageLlrWeight,
            ComputeCostTier.L3PixelVideo, "trusted_clean");

        Assert.True(band <= RiskSpectrumBand.TealLowRisk);
        Assert.NotEqual(PriorFusionDecision.FastExitBlock, env.LastFusion.Decision);
    }
}
