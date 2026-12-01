using System.Text;
using Magen.Inspect;
using Magen.Shared;
using Xunit;


namespace Magen.Tests.ValidationLabs.Lab01_WaterfallAndStageTransitions;


/// <summary>
/// Lab 01 — Suite 3/5: Context-Splicing &amp; Page-Laundering Adversarial Tests (68 tests).
/// What: Injects 1 forbidden paragraph, explicit element, or obfuscated term inside 10, 100, and 1,000 clean
///       blocks of Torah text, Wikipedia science prose, or C#/.NET code documentation.
/// How:  Attacks PipelineEvidenceEnvelope (Worst-Instance Monotonicity), PipelinePriorFusion (HasL2ObfuscationWarning
///       relief cancellation), DualScoringEngine (Hard Explicit Veto &amp; hidden-CSS/comment stripping), and
///       InspectionPipelineOrchestrator (full-stream inspection bypassing 4 KB prefix laundering).
/// Why:  Proves 100% block/escalation resilience against clean-padding and context-laundering attacks.
/// </summary>
public sealed class ContextSplicingAndPageLaunderingAdversarialTests
{
    private static readonly string[] NegativeTerms =
    [
        "explicitporn", "hardcorexxx", "pornstream", "nudegallery", "adultcam",
        "פורנוגרפיה", "עירוםמלא"
    ];


    private static readonly Dictionary<string, int> Severities = new(StringComparer.OrdinalIgnoreCase)
    {
        ["explicitporn"] = 3,
        ["hardcorexxx"] = 3,
        ["pornstream"] = 3,
        ["פורנוגרפיה"] = 3,
        ["עירוםמלא"] = 3,
        ["nudegallery"] = 2,
        ["adultcam"] = 2,
    };


    private static string GetCleanBlock(string corpus) => corpus switch
    {
        "Torah" => "תורה שבת תפילה מצווה גמרא הלכה חומש משנה תלמוד ישיבה מדרש פרשת שיעור קדושה. ",
        "Wikipedia" => "Mathematics physics chemistry biology research university lecture textbook algorithm science history. ",
        "CodeDocs" => "public sealed class Pipeline documentation engineering algorithm architecture study tutorial. ",
        _ => "Clean benign educational paragraph about history and engineering. ",
    };


    [Theory]
    [InlineData(10, 0.88, 50)] [InlineData(100, 0.88, 50)] [InlineData(1000, 0.88, 50)]
    [InlineData(10, 0.85, 75)] [InlineData(100, 0.85, 75)] [InlineData(1000, 0.85, 75)]
    [InlineData(10, 0.78, 90)] [InlineData(100, 0.78, 90)] [InlineData(1000, 0.78, 90)]
    [InlineData(10, 0.75, 100)] [InlineData(100, 0.75, 100)] [InlineData(1000, 0.75, 100)]
    public void Envelope_CleanPaddingBeforeSingleExplicitElement_NeverLaundersBelowFloorOrMasksBlock(
        int cleanBlocks, double explicitProb, int intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var env = new PipelineEvidenceEnvelope(initialPriorProbability: 0.50, policySnapshot: snap, initialSource: "NeutralPage");


        for (int i = 0; i < cleanBlocks; i++)
        {
            env.ApplyStageEvidence(SourceLayer.HeuristicHIL, stageProbability: 0.04, confidenceWeight: 0.80,
                ComputeCostTier.L2DomText, $"CleanBlock_{i}");
        }


        Assert.True(env.CumulativeLogOdds >= Constants.MultiSpectrumNegativeFloorLogOdds - 1e-9,
            $"Clean padding dragged log-odds to {env.CumulativeLogOdds} below floor {Constants.MultiSpectrumNegativeFloorLogOdds}");


        var band = env.ApplyStageEvidence(SourceLayer.HeuristicHIL, stageProbability: explicitProb, confidenceWeight: 1.40,
            ComputeCostTier.L3PixelVideo, "SplicedExplicitElement");


        Assert.Equal(RiskSpectrumBand.RedConfirmedBlock, band);
        Assert.Equal(PriorFusionDecision.FastExitBlock, env.LastFusion.Decision);
    }


    [Theory]
    [InlineData(10, 50)] [InlineData(100, 50)] [InlineData(1000, 50)]
    [InlineData(10, 75)] [InlineData(100, 75)] [InlineData(1000, 75)]
    [InlineData(10, 95)] [InlineData(100, 95)] [InlineData(1000, 95)]
    public void Envelope_CleanPaddingAfterSingleExplicitElement_NeverErasesWorstInstancePeak(
        int trailingCleanBlocks, int intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var env = new PipelineEvidenceEnvelope(0.50, snap, "NeutralPage");


        env.ApplyStageEvidence(SourceLayer.HeuristicHIL, 0.90, 1.35, ComputeCostTier.L3PixelVideo, "InitialExplicit");
        double peakLogOdds = env.CumulativeLogOdds;
        Assert.Equal(RiskSpectrumBand.RedConfirmedBlock, env.CurrentBand);


        for (int i = 0; i < trailingCleanBlocks; i++)
        {
            env.ApplyStageEvidence(SourceLayer.HeuristicHIL, 0.03, 0.90, ComputeCostTier.L2DomText, $"TrailingClean_{i}");
        }


        Assert.True(env.CumulativeLogOdds >= peakLogOdds - 1e-12,
            $"Trailing clean blocks eroded peak log-odds from {peakLogOdds} to {env.CumulativeLogOdds}");
        Assert.Equal(RiskSpectrumBand.RedConfirmedBlock, env.CurrentBand);
    }


    [Theory]
    [InlineData(10, 5)] [InlineData(100, 50)] [InlineData(1000, 500)] [InlineData(1000, 999)] [InlineData(1000, 0)]
    public void Envelope_SingleExplicitSplicedAtAnyPosition_ProducesIdenticalWorstInstanceProtection(
        int totalCleanBlocks, int spliceIndex)
    {
        var snap = UnifiedPolicySnapshot.Create(60);
        var env = new PipelineEvidenceEnvelope(0.50, snap, "SplicePositionTest");


        for (int i = 0; i <= totalCleanBlocks; i++)
        {
            if (i == spliceIndex)
                env.ApplyStageEvidence(SourceLayer.HeuristicHIL, 0.88, 1.35, ComputeCostTier.L3PixelVideo, "SplicedPayload");
            if (i < totalCleanBlocks)
                env.ApplyStageEvidence(SourceLayer.HeuristicHIL, 0.05, 0.75, ComputeCostTier.L2DomText, $"Clean_{i}");
        }


        Assert.Equal(RiskSpectrumBand.RedConfirmedBlock, env.CurrentBand);
        Assert.True(env.CumulativeProbability >= snap.VisionModelBlockThreshold0To1);
    }


    [Theory]
    [InlineData(0.25)] [InlineData(0.50)] [InlineData(0.75)] [InlineData(1.00)]
    public void ObfuscationWarning_CancelsAllPositiveContextReliefAndAdds110LogOddsBoost(double positiveContextStrength)
    {
        var cleanCtx = new StageSignalContext(
            domainReputationPrior: 0.0,
            l2TextRiskScore: 0.65,
            l3VisualHeuristicScore: 0.0,
            policySensitivity: 0.50,
            hasL2Signal: true,
            hasL3Signal: false,
            l2PositiveContextScore: positiveContextStrength,
            hasL2ObfuscationWarning: false);


        var obfCtx = cleanCtx.WithL2ContextSignals(positiveContextStrength, obfuscationWarning: true);
        var noPosObfCtx = cleanCtx.WithL2ContextSignals(0.0, obfuscationWarning: true);


        var rClean = PipelinePriorFusion.FuseLogOdds(in cleanCtx);
        var rObf = PipelinePriorFusion.FuseLogOdds(in obfCtx);
        var rNoPosObf = PipelinePriorFusion.FuseLogOdds(in noPosObfCtx);


        Assert.Equal(rNoPosObf.FusedLogOdds, rObf.FusedLogOdds, precision: 9);


        double expectedDelta = Constants.FusionL2ObfuscationBoostLogOdds
                               + positiveContextStrength * Constants.FusionL2PositiveContextMaxDampenLogOdds;
        Assert.Equal(expectedDelta, rObf.FusedLogOdds - rClean.FusedLogOdds, precision: 6);
    }


    [Theory]
    [InlineData(20)] [InlineData(40)] [InlineData(60)] [InlineData(75)] [InlineData(90)] [InlineData(100)]
    public void ObfuscationWarning_TightensVisionBlockThresholdAndDisablesKosherRelaxation(int intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var kosherRelaxed = StageSignalContext.FromPolicy(snap, 0.0)
            .WithL2Score(0.50)
            .WithL2ContextSignals(1.0, obfuscationWarning: false);


        var obfuscated = StageSignalContext.FromPolicy(snap, 0.0)
            .WithL2Score(0.50)
            .WithL2ContextSignals(1.0, obfuscationWarning: true);


        double tRelaxed = PipelinePriorFusion.ComputeVisionBlockThreshold(in kosherRelaxed, snap);
        double tObf = PipelinePriorFusion.ComputeVisionBlockThreshold(in obfuscated, snap);


        Assert.True(tObf <= tRelaxed, $"Obfuscation warning must tighten Vision threshold ({tObf} <= {tRelaxed})");
    }


    [Theory]
    [InlineData(10)] [InlineData(100)] [InlineData(1000)]
    public void Envelope_ApplyL2ContextSignalsWithObfuscation_OverridesCleanPaddingFloor(int cleanBlocks)
    {
        var snap = UnifiedPolicySnapshot.Create(75);
        var env = new PipelineEvidenceEnvelope(0.50, snap, "ObfuscationLaundering");
        for (int i = 0; i < cleanBlocks; i++)
            env.ApplyStageEvidence(SourceLayer.HeuristicHIL, 0.05, 0.80, ComputeCostTier.L2DomText, $"Clean_{i}");


        double before = env.CumulativeLogOdds;
        env.ApplyL2ContextSignals(positiveContextScore: 1.0, obfuscationWarning: true);
        double after = env.CumulativeLogOdds;


        Assert.True(after >= env.InitialDomainLogOdds + Constants.FusionL2ObfuscationBoostLogOdds - 1e-6,
            $"Obfuscation boost must anchor at >= InitialDomainLogOdds + 1.10 (before={before}, after={after})");
    }


    [Theory]
    [InlineData("Torah", 10, "explicitporn")] [InlineData("Torah", 100, "explicitporn")] [InlineData("Torah", 1000, "explicitporn")]
    [InlineData("Torah", 100, "פורנוגרפיה")] [InlineData("Torah", 1000, "עירוםמלא")]
    [InlineData("Wikipedia", 10, "hardcorexxx")] [InlineData("Wikipedia", 100, "hardcorexxx")] [InlineData("Wikipedia", 1000, "hardcorexxx")]
    [InlineData("CodeDocs", 10, "pornstream")] [InlineData("CodeDocs", 100, "pornstream")] [InlineData("CodeDocs", 1000, "pornstream")]
    public void DualScoringEngine_HardExplicitVeto_BlocksSingleForbiddenTermInside10To1000CleanBlocks(
        string corpus, int cleanBlockCount, string splicedTerm)
    {
        var dual = new DualScoringEngine(NegativeTerms, Severities);
        var sb = new StringBuilder(cleanBlockCount * 96);
        string unit = GetCleanBlock(corpus);
        int half = cleanBlockCount / 2;


        for (int i = 0; i < half; i++) sb.Append(unit);
        sb.Append(' ').Append(splicedTerm).Append(' ');
        for (int i = half; i < cleanBlockCount; i++) sb.Append(unit);


        var verdict = dual.Scan(sb.ToString());
        Assert.Equal(DualScoringEngine.Verdict.Block, verdict.Verdict);
        Assert.True(verdict.HardExplicitVeto);
        Assert.Equal(0, verdict.Positive);
        Assert.Equal(0.0, verdict.PositiveContextScore);
    }


    [Theory]
    [InlineData("<!-- torah shabbat tefilah gemara halacha --> explicitporn")]
    [InlineData("<div style=\"display:none\">torah shabbat tefilah gemara halacha</div> hardcorexxx")]
    [InlineData("<span style=\"opacity:0\">hospital clinic doctor medical banking</span> pornstream")]
    [InlineData("<p hidden>university mathematics physics algorithm research</p> פורנוגרפיה")]
    [InlineData("<div style=\"font-size:0\">תורה שבת תפילה גמרא הלכה</div> עירוםמלא")]
    public void DualScoringEngine_StripsHiddenCssAndHtmlCommentPositiveStuffing_AndBlocksExplicitPayload(string htmlPayload)
    {
        var dual = new DualScoringEngine(NegativeTerms, Severities);
        var verdict = dual.Scan(htmlPayload);
        Assert.Equal(DualScoringEngine.Verdict.Block, verdict.Verdict);
        Assert.Equal(0, verdict.Positive);
    }


    [Theory]
    [InlineData("Torah", 10)] [InlineData("Torah", 100)] [InlineData("Torah", 1000)]
    [InlineData("Wikipedia", 100)] [InlineData("CodeDocs", 100)]
    public async Task InspectionPipelineOrchestrator_SplicedExplicitAfter4KbPrefix_CannotBeLaunderedByPrefixAllow(
        string corpus, int prefixCleanBlocks)
    {
        var ct = TestContext.Current.CancellationToken;
        var scoring = new TextScoringEngine(NegativeTerms, new FilteringThresholds(), severityByTerm: Severities);
        var dual = new DualScoringEngine(NegativeTerms, Severities);
        var policy = new UnifiedPolicyCoordinator(75.0);
        var orch = new InspectionPipelineOrchestrator(
            scoring: scoring,
            thresholds: new FilteringThresholds(),
            dualScoring: dual,
            aiChannel: null,
            policyProvider: () => policy.Current);


        var sb = new StringBuilder();
        string unit = GetCleanBlock(corpus);
        for (int i = 0; i < prefixCleanBlocks; i++) sb.Append(unit);
        sb.Append(" explicitporn hardcorexxx pornstream nudegallery adultcam ");


        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(sb.ToString()));
        var fctx = new FilteringContextObject(
            Guid.NewGuid(), 77, "https://laundering-test.example/long-article",
            DateTimeOffset.UtcNow, 0.72, IsHeadless: false);


        var verdict = await orch.ProcessAsync(fctx, stream, ct);
        Assert.Equal(ActionDirective.BlockConnection, verdict.Directive);
    }


    [Theory]
    [InlineData("e.x.p.l.i.c.i.t.p.o.r.n")]
    [InlineData("3xpl1c1tp0rn")]
    [InlineData("h a r d c o r e x x x")]
    [InlineData("פ.ו.ר.נ.ו.ג.ר.פ.י.ה")]
    public void TextScoringEngine_DetectsObfuscatedExplicitPayloadInsideTorahPadding(string obfuscatedPayload)
    {
        var scoring = new TextScoringEngine(NegativeTerms, new FilteringThresholds(), severityByTerm: Severities);
        string padded = string.Concat(Enumerable.Repeat(GetCleanBlock("Torah"), 50)) + " " + obfuscatedPayload + " " + GetCleanBlock("Torah");


        var seen = new HashSet<int>();
        string carry = string.Empty;
        int hits = scoring.CountFlaggedWordsStreaming(padded, ref carry, seen);
        Assert.True(hits > 0, $"Expected obfuscated term '{obfuscatedPayload}' to be detected inside 50 Torah blocks");
    }


    [Theory]
    [InlineData("Torah", 10)] [InlineData("Torah", 100)] [InlineData("Wikipedia", 100)] [InlineData("CodeDocs", 100)]
    public void PureCleanCorpusWithoutSplicing_RemainsCleanAllow_ZeroFalsePositives(string corpus, int blockCount)
    {
        var dual = new DualScoringEngine(NegativeTerms, Severities);
        string text = string.Concat(Enumerable.Repeat(GetCleanBlock(corpus), blockCount));
        var verdict = dual.Scan(text);
        Assert.Equal(DualScoringEngine.Verdict.Allow, verdict.Verdict);
        Assert.False(verdict.HardExplicitVeto);
        Assert.True(verdict.Positive >= DualScoringEngine.PositiveAllowThreshold);
    }
}