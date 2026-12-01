using CsCheck;
using Magen.FastPath;
using Magen.Shared;
using Xunit;


namespace Magen.Tests.ValidationLabs.Lab01_WaterfallAndStageTransitions;


/// <summary>
/// Lab 01 — Suite 2/5: Bayesian Log-Odds Propagation, Calibration &amp; 101-Point Monotonicity (69 tests + CsCheck).
/// What: Validates StageSignalContext propagation and PipelinePriorFusion.FuseLogOdds across every stage pair
///       (L1 -&gt; L2 -&gt; L3 -&gt; L4), DualUse escalation chains, 8-class Vision severity evaluation, and strict
///       monotonicity across all 101 integer intensities (0..100).
/// How:  Combines deterministic parameterized tests across all 7 Halachic tiers x 8 Vision classes with
///       CsCheck property-based fuzzing over continuous intensity, domain prior, L2, and L3 spaces.
/// Why:  Guarantees zero non-monotonic threshold jumps, exact Mehadrin ceiling (&lt;= 0.12), hard floor (&gt;= 0.095),
///       and mathematically sound Bayesian escalation from DualUse L1 through L2/L3 to L4.
/// </summary>
public sealed class BayesianLogOddsPropagationAndCalibrationTests
{
    private static readonly int[] SevenTierAnchors = [0, 20, 40, 60, 75, 90, 100];


    [Fact]
    public void DualUseDomain_WithSuspiciousUrlHeuristic_GrayL2Text_AndModerateL3Skin_EscalatesCleanlyAcrossAll101Intensities()
    {
        var catProvider = new CategorizedDnsIndexProvider();
        catProvider.Swap(CategorizedDomainIndex.Build([
            new KeyValuePair<string, DnsCategory>("dualuse-media.example", DnsCategory.DualUseRequireDeepInspect)
        ]));
        using var dns = new DomainVerdictEngine(
            BinaryFuseFilter.Create(["hardblock.example"]),
            new RadixRuleSet(),
            categorizedIndex: catProvider);


        var l1 = dns.EvaluateDetailed("dualuse-media.example");
        Assert.Equal(VerdictKind.Unclear, l1.Verdict);
        Assert.True((l1.Categories & DnsCategory.DualUseRequireDeepInspect) != 0);


        double prevVisionThreshold = double.MaxValue;
        double prevEffectiveThreshold = double.MaxValue;
        PriorFusionDecision prevDecision = PriorFusionDecision.FastExitAllow;


        for (int intensity = 0; intensity <= 100; intensity++)
        {
            var snap = UnifiedPolicySnapshot.Create(intensity);
            var ctx = StageSignalContext.FromPolicy(snap, domainReputationPrior: 0.35)
                .WithL2Score(0.58)
                .WithL3Score(0.52);


            double preThreshold = PipelinePriorFusion.ComputeEffectiveThreshold(0.72, in ctx);
            double visionThreshold = PipelinePriorFusion.ComputeVisionBlockThreshold(in ctx, snap);
            var fusion = PipelinePriorFusion.FuseLogOdds(in ctx, snap);


            Assert.True(preThreshold <= prevEffectiveThreshold + 1e-12,
                $"Non-monotonic preThreshold at intensity {intensity}: {preThreshold} > {prevEffectiveThreshold}");
            Assert.True(visionThreshold <= prevVisionThreshold + 1e-12,
                $"Non-monotonic visionThreshold at intensity {intensity}: {visionThreshold} > {prevVisionThreshold}");
            Assert.True(fusion.Decision >= prevDecision,
                $"Non-monotonic decision jump at intensity {intensity}: {fusion.Decision} < {prevDecision}");


            if (intensity >= 30)
                Assert.NotEqual(PriorFusionDecision.FastExitAllow, fusion.Decision);


            if (intensity >= 90)
                Assert.InRange(visionThreshold, Constants.VisionThresholdHardFloor, Constants.VisionThresholdMehadrinHardCeiling);


            prevEffectiveThreshold = preThreshold;
            prevVisionThreshold = visionThreshold;
            prevDecision = fusion.Decision;
        }
    }


    [Fact]
    public void All101Intensities_CanonicalVisionThreshold_IsStrictlyMonotonicallyNonIncreasing()
    {
        double prev = double.MaxValue;
        for (int i = 0; i <= 100; i++)
        {
            var snap = UnifiedPolicySnapshot.Create(i);
            double t = snap.VisionModelBlockThreshold0To1;
            Assert.True(double.IsFinite(t));
            Assert.InRange(t, Constants.VisionThresholdHardFloor, Constants.VisionThresholdHardCeiling);
            Assert.True(t <= prev + 1e-12, $"Vision threshold increased at intensity {i}: {t} > {prev}");
            prev = t;
        }
    }


    [Fact]
    public void CsCheck_Property_HigherIntensityNeverRelaxesEffectiveOrVisionThreshold()
    {
        Gen.Select(
            Gen.Double[0.0, 100.0],
            Gen.Double[0.0, 100.0],
            Gen.Double[-1.0, 1.0],
            Gen.Double[0.0, 1.0],
            Gen.Double[0.0, 1.0]
        ).Sample((iA, iB, domPrior, l2, l3) =>
        {
            double lo = Math.Min(iA, iB);
            double hi = Math.Max(iA, iB);


            var snapLo = UnifiedPolicySnapshot.Create(lo);
            var snapHi = UnifiedPolicySnapshot.Create(hi);


            var ctxLo = StageSignalContext.FromPolicy(snapLo, domPrior).WithL2Score(l2).WithL3Score(l3);
            var ctxHi = StageSignalContext.FromPolicy(snapHi, domPrior).WithL2Score(l2).WithL3Score(l3);


            double tLo = PipelinePriorFusion.ComputeEffectiveThreshold(0.72, in ctxLo);
            double tHi = PipelinePriorFusion.ComputeEffectiveThreshold(0.72, in ctxHi);
            double vLo = PipelinePriorFusion.ComputeVisionBlockThreshold(in ctxLo, snapLo);
            double vHi = PipelinePriorFusion.ComputeVisionBlockThreshold(in ctxHi, snapHi);


            return tHi <= tLo + 1e-12 && vHi <= vLo + 1e-12;
        }, iter: 1000);
    }


    [Fact]
    public void CsCheck_Property_HigherRiskSignalsNeverDecreaseFusedLogOdds()
    {
        Gen.Select(
            Gen.Double[-0.95, 0.95],
            Gen.Double[0.05, 0.95],
            Gen.Double[0.05, 0.95],
            Gen.Double[0.01, 0.30]
        ).Sample((domPrior, l2, l3, delta) =>
        {
            var baseCtx = new StageSignalContext(domPrior, l2, l3, 0.50, hasL2Signal: true, hasL3Signal: true);
            var higherDom = baseCtx.WithDomainPrior(Math.Min(0.98, domPrior + delta));
            var higherL2 = baseCtx.WithL2Score(Math.Min(0.98, l2 + delta));
            var higherL3 = baseCtx.WithL3Score(Math.Min(0.98, l3 + delta));


            var rBase = PipelinePriorFusion.FuseLogOdds(in baseCtx);
            var rDom = PipelinePriorFusion.FuseLogOdds(in higherDom);
            var rL2 = PipelinePriorFusion.FuseLogOdds(in higherL2);
            var rL3 = PipelinePriorFusion.FuseLogOdds(in higherL3);


            return rDom.FusedLogOdds >= rBase.FusedLogOdds - 1e-12
                && rL2.FusedLogOdds >= rBase.FusedLogOdds - 1e-12
                && rL3.FusedLogOdds >= rBase.FusedLogOdds - 1e-12;
        }, iter: 1000);
    }


    [Fact]
    public void CsCheck_Property_LogitAndSigmoidAreInverseBijectionsWithinClampBounds()
    {
        Gen.Double[0.001, 0.999].Sample(p =>
        {
            double lo = PipelinePriorFusion.Logit(p);
            double roundTrip = PipelinePriorFusion.Sigmoid(lo);
            return Math.Abs(roundTrip - p) < 1e-9;
        }, iter: 1000);
    }


    [Fact]
    public void CsCheck_Property_VisionBlockThresholdAlwaysStaysWithinHardFloorAndCeiling()
    {
        Gen.Select(
            Gen.Double[0.0, 100.0],
            Gen.Double[-1.0, 1.0],
            Gen.Double[0.0, 1.0],
            Gen.Double[0.0, 1.0],
            Gen.Bool
        ).Sample((intensity, domPrior, l2, posCtx, obf) =>
        {
            var snap = UnifiedPolicySnapshot.Create(intensity);
            var ctx = StageSignalContext.FromPolicy(snap, domPrior)
                .WithL2Score(l2)
                .WithL2ContextSignals(posCtx, obf);


            double vt = PipelinePriorFusion.ComputeVisionBlockThreshold(in ctx, snap);
            bool inBounds = vt >= Constants.VisionThresholdHardFloor && vt <= Constants.VisionThresholdHardCeiling;
            bool mehadrinOk = intensity < 90.0 || vt <= Constants.VisionThresholdMehadrinHardCeiling;
            return inBounds && mehadrinOk;
        }, iter: 1000);
    }


    [Theory]
    [InlineData(-0.80, 0.10, 0.10, PriorFusionDecision.FastExitAllow)]
    [InlineData(-0.35, 0.12, 0.12, PriorFusionDecision.FastExitAllow)]
    [InlineData(0.00, 0.55, 0.55, PriorFusionDecision.EscalateGrayBand)]
    [InlineData(0.35, 0.62, 0.58, PriorFusionDecision.EscalateGrayBand)]
    [InlineData(0.85, 0.92, 0.90, PriorFusionDecision.FastExitBlock)]
    [InlineData(0.99, 0.05, 0.05, PriorFusionDecision.FastExitBlock)]
    [InlineData(1.00, 0.00, 0.00, PriorFusionDecision.FastExitBlock)]
    public void StagePairLogOddsFusion_ProducesExpectedRoutingDecision(
        double domPrior, double l2, double l3, PriorFusionDecision expected)
    {
        var ctx = new StageSignalContext(domPrior, l2, l3, 0.50, hasL2Signal: true, hasL3Signal: true);
        var result = PipelinePriorFusion.FuseLogOdds(in ctx);
        Assert.Equal(expected, result.Decision);
    }


    [Theory]
    [InlineData(0, 0, false)] [InlineData(0, 1, false)] [InlineData(0, 2, false)] [InlineData(0, 3, false)] [InlineData(0, 4, false)] [InlineData(0, 7, true)]
    [InlineData(20, 0, false)] [InlineData(20, 2, false)] [InlineData(20, 6, true)] [InlineData(20, 7, true)]
    [InlineData(40, 2, false)] [InlineData(40, 5, true)] [InlineData(40, 6, true)] [InlineData(40, 7, true)]
    [InlineData(60, 0, false)] [InlineData(60, 2, false)] [InlineData(60, 5, true)] [InlineData(60, 6, true)] [InlineData(60, 7, true)]
    [InlineData(75, 0, false)] [InlineData(75, 1, false)] [InlineData(75, 2, false)] [InlineData(75, 4, true)] [InlineData(75, 5, true)] [InlineData(75, 7, true)]
    [InlineData(90, 0, false)] [InlineData(90, 1, false)] [InlineData(90, 2, false)] [InlineData(90, 3, true)] [InlineData(90, 4, true)] [InlineData(90, 7, true)]
    [InlineData(100, 0, false)] [InlineData(100, 1, false)] [InlineData(100, 2, false)] [InlineData(100, 3, true)] [InlineData(100, 4, true)] [InlineData(100, 5, true)] [InlineData(100, 6, true)] [InlineData(100, 7, true)]
    public void Vision8ClassMatrix_Across7HalachicTiers_MatchesCanonicalModestyPolicy(
        int intensity, int dominantClass, bool expectedBlock)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var ctx = StageSignalContext.FromPolicy(snap, domainReputationPrior: 0.0);
        float[] probs = new float[Constants.VisionClassCount];
        probs[dominantClass] = 0.96f;
        probs[(dominantClass + 1) % Constants.VisionClassCount] = 0.04f;


        var eval = PipelinePriorFusion.EvaluateVisionClassVector(probs, in ctx, snap);
        Assert.Equal(dominantClass, eval.DominantClassIndex);
        Assert.Equal(expectedBlock, eval.ShouldBlock);
    }


    [Theory]
    [InlineData(0)] [InlineData(20)] [InlineData(40)] [InlineData(60)] [InlineData(75)] [InlineData(90)] [InlineData(100)]
    public void ClassC2ModestMen_NeverFalseBlockedEvenUnderWorstHostilePrior(int intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var hostileCtx = StageSignalContext.FromPolicy(snap, domainReputationPrior: 0.90)
            .WithL2Score(0.95)
            .WithL2ContextSignals(0.0, obfuscationWarning: true);


        float[] probs = [0f, 0f, 1.0f, 0f, 0f, 0f, 0f, 0f];
        var eval = PipelinePriorFusion.EvaluateVisionClassVector(probs, in hostileCtx, snap);
        Assert.False(eval.ShouldBlock, $"C2 Modest Men (0.08) must never be blocked at intensity {intensity}");
    }


    [Theory]
    [InlineData(double.NaN, 0.5, 0.5)]
    [InlineData(double.PositiveInfinity, 0.5, 0.5)]
    [InlineData(double.NegativeInfinity, 0.5, 0.5)]
    [InlineData(0.2, double.NaN, 0.4)]
    [InlineData(0.2, 0.4, double.NaN)]
    public void StageSignalContext_ClampsNonFiniteInputsSafelyWithoutExceptions(double dom, double l2, double l3)
    {
        var ctx = new StageSignalContext(dom, l2, l3, double.NaN, hasL2Signal: true, hasL3Signal: true, l2PositiveContextScore: double.NaN);
        Assert.True(double.IsFinite(ctx.DomainReputationPrior));
        Assert.True(double.IsFinite(ctx.L2TextRiskScore));
        Assert.True(double.IsFinite(ctx.L3VisualHeuristicScore));
        Assert.True(double.IsFinite(ctx.PolicySensitivity));
        Assert.True(double.IsFinite(ctx.L2PositiveContextScore));


        var fusion = PipelinePriorFusion.FuseLogOdds(in ctx);
        Assert.True(double.IsFinite(fusion.FusedProbability));
        Assert.True(double.IsFinite(fusion.FusedLogOdds));
    }


    [Fact]
    public void MalformedOrNonFiniteVisionVector_FailsClosed()
    {
        var snap = UnifiedPolicySnapshot.Create(20);
        var ctx = StageSignalContext.FromPolicy(snap);


        var shortVec = PipelinePriorFusion.EvaluateVisionClassVector([0.9f, 0.1f], in ctx, snap);
        Assert.True(shortVec.ShouldBlock);
        Assert.Equal("MalformedVisionVector_FailClosed", shortVec.Reason);


        float[] nanVec = [0f, 0f, float.NaN, 0f, 0f, 0f, 0f, 0f];
        var nanEval = PipelinePriorFusion.EvaluateVisionClassVector(nanVec, in ctx, snap);
        Assert.True(nanEval.ShouldBlock);
        Assert.Equal("NonFiniteVisionProbability_FailClosed", nanEval.Reason);
    }


    [Fact]
    public void PipelineEvidenceEnvelope_UnifiedConstantsMatchPipelinePriorFusionExactly()
    {
        var snap = UnifiedPolicySnapshot.Create(50);
        var env = new PipelineEvidenceEnvelope(initialPriorProbability: 0.70, policySnapshot: snap, initialSource: "L1_Prior");
        var ctx = env.ToStageSignalContext();
        var direct = PipelinePriorFusion.FuseLogOdds(in ctx, snap);


        Assert.Equal(direct.FusedLogOdds, env.CumulativeLogOdds, precision: 6);
        Assert.Equal(direct.FusedProbability, env.CumulativeProbability, precision: 6);
    }


    [Theory]
    [InlineData(0.05, 0.85, 0.05)]
    [InlineData(0.30, 0.80, 0.10)]
    [InlineData(0.50, 0.75, 0.20)]
    public void StageToStageBidirectionalPropagation_L2RiskRaisesPrior_CleanL3ModeratesWithoutErasingWorstInstance(
        double l1Prob, double l2Risk, double l3Clean)
    {
        var snap = UnifiedPolicySnapshot.Create(50);
        var env = new PipelineEvidenceEnvelope(l1Prob, snap, "L1");
        double afterL1 = env.CumulativeLogOdds;


        env.ApplyStageEvidence(SourceLayer.HeuristicHIL, l2Risk, 0.75, ComputeCostTier.L2DomText, "L2_Risk");
        double afterL2 = env.CumulativeLogOdds;
        Assert.True(afterL2 > afterL1, "Suspicious L2 must raise cumulative log-odds");


        env.ApplyStageEvidence(SourceLayer.HeuristicHIL, l3Clean, 0.70, ComputeCostTier.L3PixelVideo, "L3_Clean");
        double afterL3 = env.CumulativeLogOdds;
        Assert.True(afterL3 >= afterL2 - 1e-12, "Clean L3 must not erase confirmed suspicious L2 worst-instance peak");
    }


    [Fact]
    public void SevenTierAnchors_HaveDistinctMonotonicVisionThresholds()
    {
        double prev = 1.0;
        foreach (int anchor in SevenTierAnchors)
        {
            var snap = UnifiedPolicySnapshot.Create(anchor);
            Assert.True(snap.VisionModelBlockThreshold0To1 < prev,
                $"Expected strictly decreasing threshold at anchor {anchor}: {snap.VisionModelBlockThreshold0To1} < {prev}");
            prev = snap.VisionModelBlockThreshold0To1;
        }
    }
}