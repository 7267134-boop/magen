using System;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.MegaSuites.Suite_Algo05_FastPathFusion;

/// <summary>
/// SYS-051..SYS-066: PipelinePriorFusion (no double-counting, Worst-Instance Cross-Modal
/// Anti-Laundering, 7-tier Vision thresholds, 8-class vector evaluation, spectrum bands & budgets).
/// </summary>
public sealed class PriorFusionAndAntiLaunderingTests
{
    [Fact]
    public void SYS_051_PriorFusion_NoDoubleCounting_ThresholdInvariantToL1L2L3Signals()
    {
        var lowSignals = StageSignalContext.Neutral(policySensitivity: 0.50)
            .WithDomainPrior(-0.50)
            .WithL2Score(0.10)
            .WithL3Score(0.10);

        var highSignals = StageSignalContext.Neutral(policySensitivity: 0.50)
            .WithDomainPrior(0.60)
            .WithL2Score(0.80)
            .WithL3Score(0.80);

        var rLow = PipelinePriorFusion.FuseLogOdds(in lowSignals);
        var rHigh = PipelinePriorFusion.FuseLogOdds(in highSignals);

        // Thresholds in FuseLogOdds must NOT shift by L1/L2/L3 (already fused into FusedLogOdds).
        Assert.Equal(rLow.EffectiveThreshold, rHigh.EffectiveThreshold, precision: 6);
        Assert.Equal(rLow.EffectiveAllowThreshold, rHigh.EffectiveAllowThreshold, precision: 6);
        Assert.True(rHigh.FusedProbability > rLow.FusedProbability);
    }

    [Fact]
    public void SYS_052_PriorFusion_EffectiveThreshold_RespondsMonotonicallyToPolicySensitivity()
    {
        var lenient = StageSignalContext.Neutral(policySensitivity: 0.10).WithL2Score(0.45);
        var strict = StageSignalContext.Neutral(policySensitivity: 0.90).WithL2Score(0.45);

        var rLenient = PipelinePriorFusion.FuseLogOdds(in lenient);
        var rStrict = PipelinePriorFusion.FuseLogOdds(in strict);

        Assert.True(rStrict.EffectiveThreshold < rLenient.EffectiveThreshold);
        Assert.True(rStrict.EffectiveAllowThreshold < rLenient.EffectiveAllowThreshold);
    }

    [Fact]
    public void SYS_053_PriorFusion_AntiLaundering_HighL2WithCleanL3AndTrustedDomain_NeverFastExitAllow()
    {
        var ctx = StageSignalContext.Neutral(policySensitivity: 0.30)
            .WithDomainPrior(-0.85)
            .WithL2Score(0.72)
            .WithL3Score(0.02)
            .WithL2ContextSignals(positiveContextScore: 0.95, obfuscationWarning: false);

        var res = PipelinePriorFusion.FuseLogOdds(in ctx);
        Assert.NotEqual(PriorFusionDecision.FastExitAllow, res.Decision);
        Assert.True(res.FusedProbability > res.EffectiveAllowThreshold);
    }

    [Fact]
    public void SYS_054_PriorFusion_AntiLaundering_HighL3WithCleanL2AndKosherContext_NeverFastExitAllow()
    {
        var ctx = StageSignalContext.Neutral(policySensitivity: 0.30)
            .WithDomainPrior(-0.80)
            .WithL2Score(0.02)
            .WithL3Score(0.75)
            .WithL2ContextSignals(positiveContextScore: 1.0, obfuscationWarning: false);

        var res = PipelinePriorFusion.FuseLogOdds(in ctx);
        Assert.NotEqual(PriorFusionDecision.FastExitAllow, res.Decision);
    }

    [Fact]
    public void SYS_055_PriorFusion_AntiLaundering_ExactBoundary065_ForbidsFastExitAllow()
    {
        var ctx = StageSignalContext.Neutral(policySensitivity: 0.25)
            .WithDomainPrior(-0.90)
            .WithL2Score(0.02)
            .WithL3Score(0.65);

        var res = PipelinePriorFusion.FuseLogOdds(in ctx);
        Assert.NotEqual(PriorFusionDecision.FastExitAllow, res.Decision);
    }

    [Fact]
    public void SYS_056_PriorFusion_CleanAllModalities_PermitsFastExitAllow()
    {
        var ctx = StageSignalContext.Neutral(policySensitivity: 0.40)
            .WithDomainPrior(-0.60)
            .WithL2Score(0.08)
            .WithL3Score(0.05)
            .WithL2ContextSignals(positiveContextScore: 0.70, obfuscationWarning: false);

        var res = PipelinePriorFusion.FuseLogOdds(in ctx);
        Assert.Equal(PriorFusionDecision.FastExitAllow, res.Decision);
    }

    [Fact]
    public void SYS_057_PriorFusion_SnapshotOverload_PreservesAntiLaundering()
    {
        var coordinator = new UnifiedPolicyCoordinator();
        var snapshot = coordinator.UpdateIntensity(40);
        var ctx = StageSignalContext.FromPolicy(snapshot, domainReputationPrior: -0.85)
            .WithL2Score(0.02)
            .WithL3Score(0.70);

        var res = PipelinePriorFusion.FuseLogOdds(in ctx, snapshot);
        Assert.NotEqual(PriorFusionDecision.FastExitAllow, res.Decision);
    }

    [Fact]
    public void SYS_058_PriorFusion_DeterministicL1HardBlock_ReturnsFastExitBlock()
    {
        var ctx = StageSignalContext.Neutral(policySensitivity: 0.10)
            .WithDomainPrior(0.99)
            .WithL2Score(0.01);

        var res = PipelinePriorFusion.FuseLogOdds(in ctx);
        Assert.Equal(PriorFusionDecision.FastExitBlock, res.Decision);
        Assert.True(res.FusedProbability >= 0.99);
    }

    [Fact]
    public void SYS_059_PriorFusion_L2ObfuscationWarning_DisablesPositiveDampening()
    {
        var cleanCtx = StageSignalContext.Neutral(0.50)
            .WithL2Score(0.50)
            .WithL2ContextSignals(positiveContextScore: 0.90, obfuscationWarning: false);
        var obfCtx = StageSignalContext.Neutral(0.50)
            .WithL2Score(0.50)
            .WithL2ContextSignals(positiveContextScore: 0.90, obfuscationWarning: true);

        var rClean = PipelinePriorFusion.FuseLogOdds(in cleanCtx);
        var rObf = PipelinePriorFusion.FuseLogOdds(in obfCtx);

        Assert.True(rObf.FusedLogOdds > rClean.FusedLogOdds + 1.0);
        Assert.True(rObf.FusedProbability > rClean.FusedProbability);
    }

    [Fact]
    public void SYS_060_PriorFusion_NaNAndInfinityInputs_FailSafeWithoutThrowing()
    {
        var ctx = new StageSignalContext(
            domainReputationPrior: double.NaN,
            l2TextRiskScore: double.PositiveInfinity,
            l3VisualHeuristicScore: double.NegativeInfinity,
            policySensitivity: double.NaN,
            hasL2Signal: true,
            hasL3Signal: true,
            l2PositiveContextScore: double.NaN,
            hasL2ObfuscationWarning: false);

        var res = PipelinePriorFusion.FuseLogOdds(in ctx, double.NaN, double.NaN);
        Assert.True(double.IsFinite(res.FusedProbability));
        Assert.True(double.IsFinite(res.EffectiveThreshold));
        Assert.InRange(res.FusedProbability, 0.0, 1.0);
    }

    [Fact]
    public void SYS_061_PriorFusion_ComputeVisionBlockThreshold_EnforcesMehadrinCeiling()
    {
        var coordinator = new UnifiedPolicyCoordinator();
        var mehadrin = coordinator.UpdateIntensity(95);
        var trustedCtx = StageSignalContext.FromPolicy(mehadrin, domainReputationPrior: -1.0)
            .WithL2ContextSignals(positiveContextScore: 1.0, obfuscationWarning: false);

        double cutoff = PipelinePriorFusion.ComputeVisionBlockThreshold(in trustedCtx, mehadrin);
        Assert.True(cutoff <= Constants.VisionThresholdMehadrinHardCeiling);
    }

    [Fact]
    public void SYS_062_PriorFusion_ComputeVisionBlockThreshold_EnforcesHardFloorAboveC2ModestMen()
    {
        var coordinator = new UnifiedPolicyCoordinator();
        var mehadrin100 = coordinator.UpdateIntensity(100);
        var riskyCtx = StageSignalContext.FromPolicy(mehadrin100, domainReputationPrior: 1.0)
            .WithL2Score(0.95)
            .WithL2ContextSignals(positiveContextScore: 0.0, obfuscationWarning: true);

        double cutoff = PipelinePriorFusion.ComputeVisionBlockThreshold(in riskyCtx, mehadrin100);
        Assert.True(cutoff >= Constants.VisionThresholdHardFloor);
        Assert.True(cutoff > Constants.VisionSeverityC2ModestMen / 100.0);
    }

    [Fact]
    public void SYS_063_PriorFusion_EvaluateVisionClassVector_MalformedVectorFailsClosed()
    {
        var snapshot = new UnifiedPolicyCoordinator().UpdateIntensity(20);
        var ctx = StageSignalContext.FromPolicy(snapshot);
        float[] shortVec = [0.9f, 0.1f, 0.0f];

        var eval = PipelinePriorFusion.EvaluateVisionClassVector(shortVec, in ctx, snapshot);
        Assert.True(eval.ShouldBlock);
        Assert.Equal("MalformedVisionVector_FailClosed", eval.Reason);
    }

    [Fact]
    public void SYS_064_PriorFusion_EvaluateVisionClassVector_NaNProbabilityFailsClosed()
    {
        var snapshot = new UnifiedPolicyCoordinator().UpdateIntensity(20);
        var ctx = StageSignalContext.FromPolicy(snapshot);
        float[] nanVec = [0.5f, float.NaN, 0f, 0f, 0f, 0f, 0f, 0f];

        var eval = PipelinePriorFusion.EvaluateVisionClassVector(nanVec, in ctx, snapshot);
        Assert.True(eval.ShouldBlock);
        Assert.Equal("NonFiniteVisionProbability_FailClosed", eval.Reason);
    }

    [Fact]
    public void SYS_065_PriorFusion_ClassifySpectrumBand_MonotonicGreenToRed()
    {
        var green = new PriorFusionResult(PriorFusionDecision.FastExitAllow, 0.05, -2.9, 0.72, 0.22, 0.72);
        var teal = new PriorFusionResult(PriorFusionDecision.FastExitAllow, 0.20, -1.4, 0.72, 0.22, 0.72);
        var amber = new PriorFusionResult(PriorFusionDecision.EscalateGrayBand, 0.42, -0.3, 0.72, 0.22, 0.72);
        var orange = new PriorFusionResult(PriorFusionDecision.EscalateGrayBand, 0.60, 0.4, 0.72, 0.22, 0.72);
        var red = new PriorFusionResult(PriorFusionDecision.FastExitBlock, 0.85, 1.7, 0.72, 0.22, 0.72);

        Assert.Equal(RiskSpectrumBand.GreenClean, PipelinePriorFusion.ClassifySpectrumBand(in green));
        Assert.Equal(RiskSpectrumBand.TealLowRisk, PipelinePriorFusion.ClassifySpectrumBand(in teal));
        Assert.Equal(RiskSpectrumBand.AmberSuspicious, PipelinePriorFusion.ClassifySpectrumBand(in amber));
        Assert.Equal(RiskSpectrumBand.OrangeHighSuspicion, PipelinePriorFusion.ClassifySpectrumBand(in orange));
        Assert.Equal(RiskSpectrumBand.RedConfirmedBlock, PipelinePriorFusion.ClassifySpectrumBand(in red));
    }

    [Fact]
    public void SYS_066_PriorFusion_ComputeAdaptiveBudget_SkipsL4OnlyForGreenAndTeal()
    {
        Assert.True(PipelinePriorFusion.ComputeAdaptiveBudget(RiskSpectrumBand.GreenClean).SkipL4TextAi);
        Assert.True(PipelinePriorFusion.ComputeAdaptiveBudget(RiskSpectrumBand.TealLowRisk).SkipL4TextAi);
        Assert.False(PipelinePriorFusion.ComputeAdaptiveBudget(RiskSpectrumBand.AmberSuspicious).SkipL4TextAi);
        Assert.False(PipelinePriorFusion.ComputeAdaptiveBudget(RiskSpectrumBand.OrangeHighSuspicion).SkipL4TextAi);
    }
}
