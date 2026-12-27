using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave14;

/// <summary>
/// Wave 14 (SCR-20261225-14) — Agent D verification suite:
/// MED-47: DnsCategoryPolicy enforces risk flags &amp; DualUseRequireDeepInspect before ProtectedAllowMask, and honors WhitelistOnlyMode.
/// MED-48: EvaluateVisionClassVector rejects negative / &gt;1 probabilities fail-closed, breaks ties toward higher severity, and enforces perClassMaxProb.
/// MED-49: PipelineRunner.Run evaluates Risk.ObjectScores &gt;= ObjectBlock and emits UnifiedVerdict.CreateSurgical before TerminalAllow.
/// </summary>
public sealed class Wave14_AgentD_DnsPolicyFusionAndRunnerTests
{
    private sealed class NeutralStage : IPipelineStage
    {
        public string Name => "neutral";
        public int Order => 10;
        public StageResult? Result { get; }
        public NeutralStage(StageResult? result = null) => Result = result;
        public StageOutcome Process(PipelineContext ctx, CancellationToken ct) =>
            new(StageOutcomeKind.Continue, Name, ReasonCode.None);
    }

    private sealed class EscalateStage : IPipelineStage
    {
        public string Name => "escalate";
        public int Order => 20;
        public StageOutcome Process(PipelineContext ctx, CancellationToken ct) =>
            new(StageOutcomeKind.EscalateAi, Name, ReasonCode.GrayEscalation);
    }

    // ── MED-47: DnsCategoryPolicy precedence & WhitelistOnlyMode ─────────────

    [Theory]
    [InlineData(DnsCategory.IlEssential | DnsCategory.Gambling, 20.0, VerdictKind.Block)]
    [InlineData(DnsCategory.TorahEdu | DnsCategory.DatingChat, 35.0, VerdictKind.Block)]
    [InlineData(DnsCategory.IlEssential | DnsCategory.SocialMedia, 80.0, VerdictKind.Block)]
    [InlineData(DnsCategory.TorahEdu | DnsCategory.ShortFormVideo, 50.0, VerdictKind.Block)]
    [InlineData(DnsCategory.IlEssential | DnsCategory.PiracyWarez, 40.0, VerdictKind.Block)]
    [InlineData(DnsCategory.IlEssential | DnsCategory.AdsTrackers, 25.0, VerdictKind.Block)]
    [InlineData(DnsCategory.TorahEdu | DnsCategory.DrugsViolence, 30.0, VerdictKind.Block)]
    [InlineData(DnsCategory.IlEssential | DnsCategory.DynDnsShortener, 75.0, VerdictKind.Block)]
    [InlineData(DnsCategory.IlEssential | DnsCategory.DualUseRequireDeepInspect, 50.0, VerdictKind.Unclear)]
    [InlineData(DnsCategory.TorahEdu | DnsCategory.DualUseRequireDeepInspect, 90.0, VerdictKind.Block)]
    [InlineData(DnsCategory.IlEssential | DnsCategory.Gambling, 5.0, VerdictKind.Unclear)]
    [InlineData(DnsCategory.IlEssential | DnsCategory.Adult, 0.0, VerdictKind.Block)]
    public void Med47_ProtectedAllowMask_NeverShadowsRiskOrDualUseFlags(
        DnsCategory flags, double intensity, VerdictKind expected)
    {
        var policy = UnifiedPolicySnapshot.Create(intensity).Dns;
        Assert.Equal(expected, DnsCategoryPolicy.Evaluate(flags, intensity, in policy));
    }

    [Theory]
    [InlineData(DnsCategory.IlEssential, 0.0)]
    [InlineData(DnsCategory.IlEssential, 50.0)]
    [InlineData(DnsCategory.IlEssential, 95.0)]
    [InlineData(DnsCategory.TorahEdu, 100.0)]
    public void Med47_PureProtectedAllow_StaysAllowedAcross0To100(DnsCategory pure, double intensity)
    {
        var policy = UnifiedPolicySnapshot.Create(intensity).Dns;
        Assert.Equal(VerdictKind.Allow, DnsCategoryPolicy.Evaluate(pure, intensity, in policy));
    }

    [Theory]
    [InlineData(DnsCategory.IlCommerceServices)]
    [InlineData(DnsCategory.GlobalClean)]
    [InlineData(DnsCategory.IlCommerceServices | DnsCategory.GlobalClean)]
    public void Med47_WhitelistOnlyMode_DeniesBlindAllowForCommerceAndGlobalClean(DnsCategory flags)
    {
        var wlPolicy = UnifiedPolicySnapshot.Create(50.0).Dns with { WhitelistOnlyMode = true };
        Assert.Equal(VerdictKind.Unclear, DnsCategoryPolicy.Evaluate(flags, 50.0, in wlPolicy));

        var normalPolicy = UnifiedPolicySnapshot.Create(50.0).Dns with { WhitelistOnlyMode = false };
        Assert.Equal(VerdictKind.Allow, DnsCategoryPolicy.Evaluate(flags, 50.0, in normalPolicy));
    }

    // ── MED-48: EvaluateVisionClassVector negative/>1, tie-breaking, perClassMaxProb ──

    [Theory]
    [InlineData(-0.001f, 0)]
    [InlineData(-0.5f, 3)]
    [InlineData(1.001f, 0)]
    [InlineData(2.5f, 7)]
    public void Med48_OutOfRangeProbabilities_FailClosed(float badValue, int index)
    {
        var snap = UnifiedPolicySnapshot.Create(20);
        var ctx = StageSignalContext.FromPolicy(snap);
        float[] vec = [0.2f, 0.2f, 0.2f, 0.1f, 0.1f, 0.1f, 0.05f, 0.05f];
        vec[index] = badValue;

        var eval = PipelinePriorFusion.EvaluateVisionClassVector(vec, in ctx, snap);
        Assert.True(eval.ShouldBlock);
        Assert.Equal(1.0, eval.WeightedSeverity0To1);
        Assert.Equal("OutOfRangeVisionProbability_FailClosed", eval.Reason);
    }

    [Theory]
    [InlineData(0, 7)]
    [InlineData(2, 6)]
    [InlineData(3, 5)]
    [InlineData(1, 4)]
    [InlineData(0, 3)]
    public void Med48_ExactTie_BreaksTowardHigherSeverityClass(int lowClass, int highClass)
    {
        var snap = UnifiedPolicySnapshot.Create(50);
        var ctx = StageSignalContext.FromPolicy(snap);
        var vec = new float[Constants.VisionClassCount];
        vec[lowClass] = 0.50f;
        vec[highClass] = 0.50f;

        var eval = PipelinePriorFusion.EvaluateVisionClassVector(vec, in ctx, snap);
        Assert.Equal(highClass, eval.DominantClassIndex);
    }

    [Theory]
    [InlineData(0, 7, 0.45f)]   // Tier 1 BasicSafe C7 max = 0.45
    [InlineData(20, 6, 0.72f)]  // Tier 2 FamilyProtected C6 max = 0.72
    [InlineData(35, 6, 0.55f)]  // Tier 3 TraditionalAdvanced C6 max = 0.55
    [InlineData(50, 5, 0.50f)]  // Tier 4 ReligiousNational C5 max = 0.50
    [InlineData(65, 4, 0.42f)]  // Tier 5 ToraniStrict C4 max = 0.42
    [InlineData(80, 3, 0.55f)]  // Tier 6 HarediMehadrin C3 max = 0.55
    [InlineData(95, 3, 0.38f)]  // Tier 7 MehadrinAbsolute C3 max = 0.38
    public void Med48_PerClassMaxProb_BlocksWhenBlockedClassHitsCap_EvenIfC0IsDominant(
        double intensity, int blockedClass, float probAtCap)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var ctx = StageSignalContext.FromPolicy(snap);
        var vec = new float[Constants.VisionClassCount];
        vec[blockedClass] = probAtCap;
        vec[0] = Math.Max(0f, 1.0f - probAtCap);

        var eval = PipelinePriorFusion.EvaluateVisionClassVector(vec, in ctx, snap);
        Assert.True(eval.ShouldBlock, $"Intensity={intensity}, C{blockedClass}={probAtCap} must block via perClassMaxProb.");
        Assert.StartsWith("PerClassMaxProbExceeded_C", eval.Reason);
    }

    [Fact]
    public void Med48_PerClassMaxProb_AllowsJustBelowCapOnTier1()
    {
        var snap = UnifiedPolicySnapshot.Create(0);
        var ctx = StageSignalContext.FromPolicy(snap);
        float[] vec = [0.56f, 0f, 0f, 0f, 0f, 0f, 0f, 0.44f];

        var eval = PipelinePriorFusion.EvaluateVisionClassVector(vec, in ctx, snap);
        Assert.False(eval.ShouldBlock);
    }

    // ── MED-49: PipelineRunner enforces Risk.ObjectScores >= ObjectBlock ────

    [Fact]
    public void Med49_LowPageRisk_WithHighObjectScore_EmitsSurgicalRemoveNode()
    {
        var fco = FilteringContextObject.Create(1, "https://news.example/article", isHeadless: false, prior: 0.02);
        var ctx = new PipelineContext(fco)
        {
            Thresholds = new FilteringThresholds(PageBlockGui: 0.85, PageAllowGui: 0.15, ObjectBlock: 0.75)
        };
        ctx.Risk.ObjectScores["img-bad"] = new ObjectScore
        {
            ElementId = "img-bad",
            ElementType = "img",
            LogOdds = 3.0 // ~0.953 >= 0.75
        };

        var runner = new PipelineRunner([new NeutralStage()]);
        var outcome = runner.Run(ctx, TestContext.Current.CancellationToken);

        Assert.Equal(StageOutcomeKind.TerminalAllow, outcome.Kind);
        Assert.NotNull(ctx.FinalVerdict);
        Assert.Equal(ActionDirective.RemoveNode, ctx.FinalVerdict!.Directive);
        Assert.Contains("img-bad", ctx.FinalVerdict.TargetDomNodeIds);
    }

    [Fact]
    public void Med49_BlurNodePreference_WinsPrimaryDirectiveInCreateSurgical()
    {
        var fco = FilteringContextObject.Create(1, "https://shop.example", isHeadless: false, prior: 0.02);
        var ctx = new PipelineContext(fco)
        {
            Thresholds = new FilteringThresholds(PageBlockGui: 0.85, PageAllowGui: 0.15, ObjectBlock: 0.75)
        };
        ctx.Risk.ObjectScores["img-1"] = new ObjectScore { ElementId = "img-1", ElementType = "img", LogOdds = 2.5, IntendedAction = ActionDirective.RemoveNode };
        ctx.Risk.ObjectScores["img-2"] = new ObjectScore { ElementId = "img-2", ElementType = "img", LogOdds = 2.5, IntendedAction = ActionDirective.BlurNode };

        var runner = new PipelineRunner([new NeutralStage()]);
        runner.Run(ctx, TestContext.Current.CancellationToken);

        Assert.Equal(ActionDirective.BlurNode, ctx.FinalVerdict!.Directive);
        Assert.Equal(2, ctx.FinalVerdict.TargetDomNodeIds.Count);
    }

    [Fact]
    public void Med49_NonFiniteObjectScore_TriggersSurgicalRemoval()
    {
        var fco = FilteringContextObject.Create(1, "https://clean.example", isHeadless: false, prior: 0.01);
        var ctx = new PipelineContext(fco)
        {
            Thresholds = new FilteringThresholds(PageBlockGui: 0.85, PageAllowGui: 0.15, ObjectBlock: 0.80)
        };
        ctx.Risk.ObjectScores["img-nan"] = new ObjectScore { ElementId = "img-nan", ElementType = "img", LogOdds = double.NaN };

        var runner = new PipelineRunner([new NeutralStage()]);
        runner.Run(ctx, TestContext.Current.CancellationToken);

        Assert.Equal(ActionDirective.RemoveNode, ctx.FinalVerdict!.Directive);
        Assert.Contains("img-nan", ctx.FinalVerdict.TargetDomNodeIds);
    }

    [Fact]
    public void Med49_UnresolvedEscalationUnderBorderlineBlock_StillBlocksFullConnection()
    {
        var fco = FilteringContextObject.Create(1, "https://risky.example", isHeadless: false, prior: 0.30);
        var ctx = new PipelineContext(fco)
        {
            BorderlinePolicy = BorderlinePolicy.Block,
            Thresholds = new FilteringThresholds(PageBlockGui: 0.85, PageAllowGui: 0.10, ObjectBlock: 0.75)
        };
        ctx.Risk.ObjectScores["img-bad"] = new ObjectScore { ElementId = "img-bad", ElementType = "img", LogOdds = 3.0 };

        var runner = new PipelineRunner([new EscalateStage()], BorderlinePolicy.Block);
        var outcome = runner.Run(ctx, TestContext.Current.CancellationToken);

        Assert.Equal(StageOutcomeKind.TerminalBlock, outcome.Kind);
        Assert.Equal(ActionDirective.BlockConnection, ctx.FinalVerdict!.Directive);
    }
}
