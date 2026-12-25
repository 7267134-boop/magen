using CsCheck;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave05;

/// <summary>
/// Wave 05 (SCR-20261222-05) — Agent C verification suite:
/// HIGH-33: PipelinePriorFusion.FuseLogOdds scale separation &amp; FastExitBlock invariants
/// across all intensities 0..100, including CsCheck property-based monotonicity verification.
/// </summary>
public sealed class Wave05_AgentC_PriorFusionCalibrationTests
{
    public static IEnumerable<object[]> LowL3ScoresAtStrictTiers()
    {
        int[] intensities = [75, 80, 85, 90, 95, 100];
        double[] lowScores = [0.00, 0.02, 0.05, 0.10, 0.15, 0.20, 0.25, 0.30, 0.35];
        foreach (int i in intensities)
            foreach (double s in lowScores)
                yield return new object[] { i, s };
    }

    // 1. Direct regression for HIGH-33: L3 score 0.15 (and all 0.00..0.35) at intensities 75..100
    //    MUST NEVER trigger FastExitBlock on a neutral domain.
    [Theory]
    [MemberData(nameof(LowL3ScoresAtStrictTiers))]
    public void LowL3VisualHeuristicScore_AtStrictTiers_NeverTriggersFastExitBlock(int intensity, double l3Score)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var ctx = StageSignalContext.FromSnapshot(snap, domainReputationPrior: 0.0, l3VisualHeuristicScore: l3Score);

        var result = PipelinePriorFusion.FuseLogOdds(in ctx, snap);

        Assert.NotEqual(PriorFusionDecision.FastExitBlock, result.Decision);
        Assert.Equal(PipelinePriorFusion.ComputeVisionBlockThreshold(in ctx, snap), result.EffectiveThreshold, precision: 6);
        Assert.True(result.EffectiveThreshold <= (intensity >= 90 ? Constants.VisionThresholdMehadrinHardCeiling : Constants.VisionThresholdHardCeiling));
    }

    // 2. CsCheck property-based test: FuseLogOdds is strictly monotonic in L3 score across 0..100
    [Fact]
    public void CsCheck_FuseLogOdds_MonotonicInL3Score_AcrossAllIntensities0To100()
    {
        (from intensity in Gen.Int[0, 100]
         from domainPrior in Gen.Double[-0.8, 0.8]
         from l3Low in Gen.Double[0.01, 0.99]
         from delta in Gen.Double[0.0, 0.99]
         select (intensity, domainPrior, l3Low, Math.Min(1.0, l3Low + delta)))
        .Sample(t =>
        {
            var snap = UnifiedPolicySnapshot.Create(t.intensity);
            var ctxLow = StageSignalContext.FromSnapshot(snap, domainReputationPrior: t.domainPrior, l3VisualHeuristicScore: t.l3Low);
            var ctxHigh = StageSignalContext.FromSnapshot(snap, domainReputationPrior: t.domainPrior, l3VisualHeuristicScore: t.Item4);

            var rLow = PipelinePriorFusion.FuseLogOdds(in ctxLow, snap);
            var rHigh = PipelinePriorFusion.FuseLogOdds(in ctxHigh, snap);

            Assert.True(rHigh.FusedProbability >= rLow.FusedProbability - 1e-9,
                $"FusedProbability regressed: {rHigh.FusedProbability} < {rLow.FusedProbability}");
            Assert.True(rHigh.Decision >= rLow.Decision,
                $"Decision regressed at intensity={t.intensity}, prior={t.domainPrior:F2}, L3={t.l3Low:F2}->{t.Item4:F2}: {rHigh.Decision} < {rLow.Decision}");
        }, iter: 1000);
    }

    // 3. CsCheck property-based test: FuseLogOdds is monotonic in Intensity (0..100) for fixed signals
    [Fact]
    public void CsCheck_FuseLogOdds_MonotonicInIntensity_AcrossAllSignals()
    {
        (from iLow in Gen.Int[0, 99]
         from iDelta in Gen.Int[1, 100]
         from domainPrior in Gen.Double[-0.8, 0.8]
         from l3Score in Gen.Double[0.0, 1.0]
         select (iLow, Math.Min(100, iLow + iDelta), domainPrior, l3Score))
        .Sample(t =>
        {
            var snapLow = UnifiedPolicySnapshot.Create(t.iLow);
            var snapHigh = UnifiedPolicySnapshot.Create(t.Item2);
            var ctxLow = StageSignalContext.FromSnapshot(snapLow, domainReputationPrior: t.domainPrior, l3VisualHeuristicScore: t.l3Score);
            var ctxHigh = StageSignalContext.FromSnapshot(snapHigh, domainReputationPrior: t.domainPrior, l3VisualHeuristicScore: t.l3Score);

            var rLow = PipelinePriorFusion.FuseLogOdds(in ctxLow, snapLow);
            var rHigh = PipelinePriorFusion.FuseLogOdds(in ctxHigh, snapHigh);

            Assert.True(rHigh.EffectiveThreshold <= rLow.EffectiveThreshold + 1e-9,
                $"EffectiveThreshold increased with intensity: {t.iLow}->{t.Item2}");
            Assert.True(rHigh.Decision >= rLow.Decision,
                $"Decision weakened with intensity {t.iLow}->{t.Item2} (L3={t.l3Score:F2}, prior={t.domainPrior:F2}): {rHigh.Decision} < {rLow.Decision}");
        }, iter: 1000);
    }

    // 4. CsCheck property-based test: Clean L3 images (0.0..0.15) on neutral/trusted domains NEVER FastExitBlock
    [Fact]
    public void CsCheck_CleanAndLowL3_OnNeutralOrTrustedDomain_NeverFastExitBlock()
    {
        (from intensity in Gen.Int[0, 100]
         from domainPrior in Gen.Double[-1.0, 0.05]
         from l3Score in Gen.Double[0.0, 0.15]
         select (intensity, domainPrior, l3Score))
        .Sample(t =>
        {
            var snap = UnifiedPolicySnapshot.Create(t.intensity);
            var ctx = StageSignalContext.FromSnapshot(snap, domainReputationPrior: t.domainPrior, l3VisualHeuristicScore: t.l3Score);
            var r = PipelinePriorFusion.FuseLogOdds(in ctx, snap);

            Assert.NotEqual(PriorFusionDecision.FastExitBlock, r.Decision);
        }, iter: 1000);
    }

    // 5. High-risk L3 scores (>= 0.90) + corroborating signals still FastExitBlock cleanly
    [Theory]
    [InlineData(75, 0.95, 0.0)]
    [InlineData(90, 0.92, 0.0)]
    [InlineData(100, 0.90, 0.0)]
    [InlineData(50, 0.95, 0.30)]
    [InlineData(20, 0.98, 0.50)]
    [InlineData(0, 0.98, 0.60)]
    public void HighRiskL3_TriggersFastExitBlockAppropriately(int intensity, double l3Score, double domainPrior)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var ctx = StageSignalContext.FromSnapshot(snap, domainReputationPrior: domainPrior, l3VisualHeuristicScore: l3Score);
        var r = PipelinePriorFusion.FuseLogOdds(in ctx, snap);

        Assert.Equal(PriorFusionDecision.FastExitBlock, r.Decision);
    }

    // 6. Cross-modal anti-laundering: clean L2 text + high L3 visual (>= 0.65) NEVER FastExitAllow
    [Theory]
    [InlineData(0, 0.65)]
    [InlineData(40, 0.70)]
    [InlineData(75, 0.75)]
    [InlineData(100, 0.80)]
    public void CrossModalAntiLaundering_CleanL2CannotLaunderHighL3IntoAllow(int intensity, double l3Score)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var ctx = StageSignalContext.FromSnapshot(
            snap, domainReputationPrior: -0.50, l2TextRiskScore: 0.02, l3VisualHeuristicScore: l3Score, l2PositiveContextScore: 0.90);
        var r = PipelinePriorFusion.FuseLogOdds(in ctx, snap);

        Assert.NotEqual(PriorFusionDecision.FastExitAllow, r.Decision);
    }

    // 7. Parity between PipelinePriorFusion.FuseLogOdds and PipelineEvidenceEnvelope on clean/high-risk L3
    [Theory]
    [InlineData(0)]
    [InlineData(20)]
    [InlineData(40)]
    [InlineData(60)]
    [InlineData(75)]
    [InlineData(90)]
    [InlineData(100)]
    public void ParityWithMultiSpectrumPipeline_CleanImageNeverBlocks_InEitherEngine(int intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var ctx = StageSignalContext.FromSnapshot(snap, domainReputationPrior: 0.0, l3VisualHeuristicScore: 0.05);
        var fusion = PipelinePriorFusion.FuseLogOdds(in ctx, snap);

        var env = new PipelineEvidenceEnvelope(0.50, snap);
        env.ApplyStageEvidence(SourceLayer.HeuristicHIL, 0.05, Constants.FusionStageLlrWeight, ComputeCostTier.L3PixelVideo, "parity");

        Assert.NotEqual(PriorFusionDecision.FastExitBlock, fusion.Decision);
        Assert.NotEqual(PriorFusionDecision.FastExitBlock, env.LastFusion.Decision);
        Assert.Equal(fusion.EffectiveThreshold, env.LastFusion.EffectiveThreshold, precision: 6);
    }

    // 8. ComputePreModelBlockThreshold monotonicity across all 0..100 sensitivity values
    [Fact]
    public void ComputePreModelBlockThreshold_StrictlyDecreasingFromSensitivity0To1()
    {
        double prev = double.PositiveInfinity;
        for (int s = 0; s <= 100; s += 5)
        {
            double t = PipelinePriorFusion.ComputePreModelBlockThreshold(s / 100.0);
            Assert.True(t < prev, $"Expected strictly decreasing threshold at s={s}: {t} >= {prev}");
            Assert.InRange(t, 0.55, 0.85);
            prev = t;
        }
    }

    // 9. Hard-block DNS prior (>= 0.99) overrides even clean L3 score
    [Theory]
    [InlineData(0)]
    [InlineData(50)]
    [InlineData(75)]
    [InlineData(100)]
    public void HardBlockDnsPrior_AlwaysFastExitBlock_WithCleanL3(int intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var ctx = StageSignalContext.FromSnapshot(snap, domainReputationPrior: 0.995, l3VisualHeuristicScore: 0.01);
        var r = PipelinePriorFusion.FuseLogOdds(in ctx, snap);

        Assert.Equal(PriorFusionDecision.FastExitBlock, r.Decision);
    }

    // 10. Null snapshot fallback uses DefaultPreModelBlockBase without crashing
    [Theory]
    [InlineData(0.02, PriorFusionDecision.FastExitAllow)]
    [InlineData(0.15, PriorFusionDecision.FastExitAllow)]
    [InlineData(0.98, PriorFusionDecision.FastExitBlock)]
    public void NullSnapshot_UsesPreModelScaleCleanly(double l3Score, PriorFusionDecision expected)
    {
        var ctx = new StageSignalContext(
            domainReputationPrior: 0.0,
            l2TextRiskScore: 0.0,
            l3VisualHeuristicScore: l3Score,
            policySensitivity: 0.50,
            hasL2Signal: false,
            hasL3Signal: true);
        var r = PipelinePriorFusion.FuseLogOdds(in ctx, snapshot: null);
        Assert.Equal(expected, r.Decision);
    }
}
