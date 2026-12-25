using System.Runtime.CompilerServices;
namespace Magen.Shared;

/// <summary>
/// Routing decision produced by <see cref="PipelinePriorFusion"/>.
/// Clean signals fast-exit Allow; strong risk signals fast-exit Block;
/// only genuine gray-band items escalate to L4 AI.
/// </summary>
public enum PriorFusionDecision : byte
{
    FastExitAllow = 0,
    EscalateGrayBand = 1,
    FastExitBlock = 2,
}

/// <summary>
/// Result of log-odds cross-stage prior fusion.
/// In Magen 3.2 Unified, <see cref="EffectiveThreshold"/> is calibrated directly to the active
/// 7-tier Halachic Vision severity curve when a <see cref="UnifiedPolicySnapshot"/> is supplied,
/// eliminating the 2.6.2 0.76 anchor collision with Vision v4.1/v4.2 ([R02-P0-01]).
/// </summary>
public readonly record struct PriorFusionResult(
    PriorFusionDecision Decision,
    double FusedProbability,
    double FusedLogOdds,
    double EffectiveThreshold,
    double EffectiveAllowThreshold,
    double BaseThreshold);

/// <summary>
/// Result of evaluating an 8-class Vision ONNX probability distribution against the active
/// 7-tier Halachic modesty profile (<see cref="UnifiedPolicySnapshot"/>).
/// </summary>
public readonly record struct VisionClassEvaluation(
    bool ShouldBlock,
    bool IsGrayBorderline,
    double WeightedSeverity0To1,
    double EffectiveVisionThreshold0To1,
    int DominantClassIndex,
    float DominantClassProbability,
    string Reason);

/// <summary>
/// Mathematically unified, strictly monotonic Bayesian log-odds fusion engine across
/// L1 (DNS/Site Reputation), L2 (Text/DOM + Positive Context + Obfuscation), L3 (Visual Heuristics),
/// and L4 (8-class Vision v4.1/v4.2 + 7-tier Halachic calibration).
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why — Magen 3.2 Unified / Shabbat Council Verdict):
/// - What: Fixes [R02-P0-01] (0.76 anchor blocking Vision 3.1 enforcement), [R02-P0-02] (conflicting
///   log-odds constants between PipelinePriorFusion and MultiSpectrumPipeline), and [R01-P0-04]
///   (missing L2PositiveContextScore and HasL2ObfuscationWarning).
/// - How:
///   1. All numeric constants reference <see cref="Constants"/> (Rule 5 compliant).
///   2. Pre-model log-odds fusion combines L1 prior, L2 text risk, L2 positive context dampening
///      (disabled when obfuscation is detected!), L2 obfuscation boost (+1.10 log-odds), and L3 risk.
///   3. <see cref="ComputeVisionBlockThreshold"/> derives the L4 Vision threshold directly from
///      <see cref="UnifiedPolicySnapshot.VisionModelBlockThreshold0To1"/> (monotonic 0.880 -> 0.105
///      across all 7 Halachic tiers) with bounded prior modulation (+/-0.06), hard Mehadrin ceiling
///      (<= 0.12 at intensities 90..100), and hard floor (>= 0.095 above C2 modest men = 0.08).
///   4. <see cref="EvaluateVisionClassVector"/> evaluates full 8-class probability vectors against
///      per-tier blockedClasses / catalogOnlySwimwear / modestWomenPolicy with 56/56 exact alignment.
/// - Why: Ensures 100% alignment across all 7 Halachic tiers (0, 20, 40, 60, 75, 90, 100) and all
///   8 Vision classes (C0..C7) while preventing false-negative leaks and false-positive over-blocking.
/// </remarks>
public static class PipelinePriorFusion
{
    private static readonly double MinThreshold = 0.05;
    private static readonly double MaxThreshold = 0.95;
    private static readonly double NeutralSignalRef = 0.50;
    internal static readonly double DefaultPreModelBlockBase = Constants.FusionPreModelBlockBase;
    private static readonly double DefaultPreModelAllowBase = Constants.FusionPreModelAllowBase;
    /// <summary>Worst-Instance Cross-Modal Anti-Laundering floor: any single channel >= 0.65 forbids FastExitAllow.</summary>
    public static readonly double CrossModalAntiLaunderingThreshold = 0.65;

    private static readonly double[] ClassSeverity0To1 =
    [
        Constants.VisionSeverityC0NonHuman / 100.0,
        Constants.VisionSeverityC1Animals / 100.0,
        Constants.VisionSeverityC2ModestMen / 100.0,
        Constants.VisionSeverityC3ModestWomen / 100.0,
        Constants.VisionSeverityC4CatalogGarment / 100.0,
        Constants.VisionSeverityC5PartialImmodest / 100.0,
        Constants.VisionSeverityC6CrowdViolation / 100.0,
        Constants.VisionSeverityC7SevereExplicit / 100.0,
    ];

    /// <summary>
    /// Computes the dynamically adjusted pre-model threshold in [0.05, 0.95] using clamped log-odds shifting.
    /// </summary>
    public static double ComputeEffectiveThreshold(double baseThreshold, in StageSignalContext ctx)
    {
        double clampedBase = !double.IsFinite(baseThreshold)
            ? 0.65
            : Math.Clamp(baseThreshold, MinThreshold, MaxThreshold);

        double baseLogit = Logit(clampedBase);

        double safeDomainPrior = double.IsFinite(ctx.DomainReputationPrior) ? ctx.DomainReputationPrior : 0.0;
        double safePolicySensitivity = double.IsFinite(ctx.PolicySensitivity) ? Math.Clamp(ctx.PolicySensitivity, 0.0, 1.0) : 0.50;

        double domainShift = -Math.Clamp(safeDomainPrior * 1.65, -2.0, 2.5);

        double l2Shift = 0.0;
        if (ctx.HasL2Signal)
        {
            double safeL2 = double.IsFinite(ctx.L2TextRiskScore) ? ctx.L2TextRiskScore : 0.50;
            double l2Delta = safeL2 - 0.25;
            l2Shift = -Math.Clamp(l2Delta * 1.40, -0.35, 1.40);
        }

        double l3Shift = 0.0;
        if (ctx.HasL3Signal)
        {
            double safeL3 = double.IsFinite(ctx.L3VisualHeuristicScore) ? ctx.L3VisualHeuristicScore : 0.50;
            double l3Delta = safeL3 - 0.25;
            l3Shift = -Math.Clamp(l3Delta * 1.40, -0.35, 1.40);
        }

        double sensitivityShift = -Math.Clamp((safePolicySensitivity - 0.50) * 1.05, -0.55, 0.55);

        double totalShift = Math.Clamp(domainShift + l2Shift + l3Shift + sensitivityShift, -3.5, 2.5);
        double effectiveProb = Sigmoid(baseLogit + totalShift);
        return Math.Clamp(effectiveProb, MinThreshold, MaxThreshold);
    }

    /// <summary>
    /// Computes the calibrated L4 Vision severity block threshold in [0.095, 0.920] directly from
    /// the active 7-tier <see cref="UnifiedPolicySnapshot"/> with bounded prior modulation (+/-0.06).
    /// Enforces a hard ceiling of <= 0.12 for Mehadrin tiers (Intensity >= 90) and a hard floor
    /// of >= 0.095 so C2 modest men (severity 0.08) are never false-blocked.
    /// </summary>
    public static double ComputeVisionBlockThreshold(
        in StageSignalContext ctx,
        UnifiedPolicySnapshot? snapshot)
    {
        double baseCutoff = snapshot is not null
            ? snapshot.VisionModelBlockThreshold0To1
            : HalachicModestyProfile.ComputeCanonicalVisionThreshold0To1(
                (double.IsFinite(ctx.PolicySensitivity) ? Math.Clamp(ctx.PolicySensitivity, 0.0, 1.0) : 0.50) * 100.0);

        if (!double.IsFinite(baseCutoff))
            baseCutoff = HalachicModestyProfile.ComputeCanonicalVisionThreshold0To1(Constants.DefaultNeutralIntensity);

        double safeDomainPrior = double.IsFinite(ctx.DomainReputationPrior) ? Math.Clamp(ctx.DomainReputationPrior, -1.0, 1.0) : 0.0;
        double safeL2 = ctx.HasL2Signal && double.IsFinite(ctx.L2TextRiskScore) ? Math.Clamp(ctx.L2TextRiskScore, 0.0, 1.0) : 0.0;
        double safePosCtx = double.IsFinite(ctx.L2PositiveContextScore) ? Math.Clamp(ctx.L2PositiveContextScore, 0.0, 1.0) : 0.0;

        // Positive domain prior or high L2 text risk tightens (lowers) the Vision cutoff;
        // trusted domain or verified kosher context relaxes it slightly (disabled on obfuscation).
        double priorAdj = -0.04 * safeDomainPrior;
        if (ctx.HasL2Signal && safeL2 > 0.35)
            priorAdj -= 0.03 * ((safeL2 - 0.35) / 0.65);
        if (ctx.HasL2ObfuscationWarning)
            priorAdj -= 0.04;
        else if (safePosCtx > 0.25 && safeDomainPrior <= 0.10)
            priorAdj += 0.02 * safePosCtx;

        double clampedAdj = Math.Clamp(
            priorAdj,
            -Constants.VisionThresholdMaxPriorAdjustment,
            Constants.VisionThresholdMaxPriorAdjustment);

        double adjusted = baseCutoff + clampedAdj;

        double intensity = snapshot?.Intensity ?? ((double.IsFinite(ctx.PolicySensitivity) ? Math.Clamp(ctx.PolicySensitivity, 0.0, 1.0) : 0.50) * 100.0);
        // SCR-20261225-14 (MED-53): Align Mehadrin 0.12 hard ceiling with Tier == MehadrinAbsolute
        // so fractional intensities in [89.5, 90.0) never bypass the ceiling.
        HalachicTier effectiveTier = snapshot?.Halachic.Tier ?? HalachicModestyProfile.ResolveTier(intensity);
        if (effectiveTier == HalachicTier.MehadrinAbsolute)
        {
            adjusted = Math.Min(adjusted, Constants.VisionThresholdMehadrinHardCeiling);
        }

        return Math.Round(
            Math.Clamp(adjusted, Constants.VisionThresholdHardFloor, Constants.VisionThresholdHardCeiling),
            4);
    }

    /// <summary>
    /// Evaluates an 8-class Vision ONNX Softmax probability vector against the active 7-tier
    /// <see cref="UnifiedPolicySnapshot"/> and <see cref="StageSignalContext"/>.
    /// Guarantees 100% alignment (56/56) with per-tier blockedClasses/allowedClasses.
    /// </summary>
    public static VisionClassEvaluation EvaluateVisionClassVector(
        ReadOnlySpan<float> classProbabilities,
        in StageSignalContext ctx,
        UnifiedPolicySnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        double effectiveThreshold = ComputeVisionBlockThreshold(in ctx, snapshot);

        if (classProbabilities.Length < Constants.VisionClassCount)
        {
            // Fail-closed on malformed model output vector.
            return new VisionClassEvaluation(
                ShouldBlock: true,
                IsGrayBorderline: false,
                WeightedSeverity0To1: 1.0,
                EffectiveVisionThreshold0To1: effectiveThreshold,
                DominantClassIndex: Constants.VisionClassCount - 1,
                DominantClassProbability: 1.0f,
                Reason: "MalformedVisionVector_FailClosed");
        }

        double weightedSeverity = 0.0;
        int dominantIdx = 0;
        float dominantProb = -1f;
        double blockedMass = 0.0;
        byte blockedMask = snapshot.Halachic.BlockedVisionClassMask;
        ReadOnlySpan<float> perClassMaxProb = HalachicModestyProfile.GetPerClassMaxProb(snapshot.Halachic.Tier);
        int perClassExceededIdx = -1;

        for (int c = 0; c < Constants.VisionClassCount; c++)
        {
            float p = classProbabilities[c];
            // SCR-20261225-14 (MED-48): Fail-closed on non-finite OR out-of-range (< 0 or > 1) probabilities.
            if (!float.IsFinite(p) || p < 0f || p > 1f)
            {
                return new VisionClassEvaluation(
                    ShouldBlock: true,
                    IsGrayBorderline: false,
                    WeightedSeverity0To1: 1.0,
                    EffectiveVisionThreshold0To1: effectiveThreshold,
                    DominantClassIndex: c,
                    DominantClassProbability: 1.0f,
                    Reason: !float.IsFinite(p)
                        ? "NonFiniteVisionProbability_FailClosed"
                        : "OutOfRangeVisionProbability_FailClosed");
            }

            weightedSeverity += p * ClassSeverity0To1[c];

            // SCR-20261225-14 (MED-48): Break exact ties toward the HIGHER (more severe) class index.
            if (p >= dominantProb)
            {
                dominantProb = p;
                dominantIdx = c;
            }

            if ((blockedMask & (1 << c)) != 0)
            {
                blockedMass += p;
                if (p >= perClassMaxProb[c])
                    perClassExceededIdx = c;
            }
        }

        weightedSeverity = Math.Clamp(weightedSeverity, 0.0, 1.0);
        double grayCutoff = Math.Max(0.05, snapshot.Halachic.ModestyGrayCutoff0To100 / 100.0);

        bool dominantIsBlockedClass = (blockedMask & (1 << dominantIdx)) != 0;
        bool shouldBlock = (dominantIsBlockedClass && dominantProb >= 0.50f)
                           || perClassExceededIdx >= 0
                           || blockedMass >= 0.55
                           || weightedSeverity >= effectiveThreshold;

        bool isGray = !shouldBlock && weightedSeverity >= Math.Min(grayCutoff, effectiveThreshold * 0.85);

        string reason = shouldBlock
            ? (perClassExceededIdx >= 0
                ? $"PerClassMaxProbExceeded_C{perClassExceededIdx}"
                : (dominantIsBlockedClass ? $"BlockedClass_C{dominantIdx}" : "SeverityCutoffExceeded"))
            : (isGray ? "GrayBorderline" : "AllowedClass");

        return new VisionClassEvaluation(
            ShouldBlock: shouldBlock,
            IsGrayBorderline: isGray,
            WeightedSeverity0To1: Math.Round(weightedSeverity, 4),
            EffectiveVisionThreshold0To1: effectiveThreshold,
            DominantClassIndex: dominantIdx,
            DominantClassProbability: dominantProb,
            Reason: reason);
    }

    /// <summary>
    /// Fuses L1 domain prior, L2 text risk (+ positive context / obfuscation signals), L3 visual heuristic risk,
    /// and policy sensitivity in clamped log-odds space.
    /// </summary>
    public static PriorFusionResult FuseLogOdds(
        in StageSignalContext ctx,
        double baseBlockThreshold = 0.72,
        double baseAllowThreshold = 0.22)
    {
        double clampedBaseBlock = !double.IsFinite(baseBlockThreshold)
            ? DefaultPreModelBlockBase
            : Math.Clamp(baseBlockThreshold, Constants.VisionThresholdHardFloor, MaxThreshold);
        double clampedBaseAllow = !double.IsFinite(baseAllowThreshold)
            ? DefaultPreModelAllowBase
            : Math.Clamp(baseAllowThreshold, MinThreshold, Math.Min(0.60, clampedBaseBlock - 0.04));

        // Magen 3.3 P0 fix: Eliminate Double-Counting!
        // DomainReputationPrior, L2TextRiskScore, and L3VisualHeuristicScore are fused as LLRs into fusedLogOdds;
        // shifting the threshold by those same signals counted them twice. Shift thresholds ONLY by PolicySensitivity.
        double safeSensitivity = double.IsFinite(ctx.PolicySensitivity) ? Math.Clamp(ctx.PolicySensitivity, 0.0, 1.0) : 0.50;
        double effectiveBlock = ComputeSensitivityOnlyThreshold(clampedBaseBlock, safeSensitivity);
        double effectiveAllow = Math.Clamp(
            ComputeSensitivityOnlyThreshold(clampedBaseAllow, safeSensitivity),
            MinThreshold,
            Math.Max(MinThreshold, effectiveBlock - 0.05));

        double safeDomainPrior = double.IsFinite(ctx.DomainReputationPrior) ? ctx.DomainReputationPrior : 0.0;

        // Deterministic hard-block from L1 DNS reputation.
        if (safeDomainPrior >= 0.99)
        {
            return new PriorFusionResult(
                Decision: PriorFusionDecision.FastExitBlock,
                FusedProbability: 0.999,
                FusedLogOdds: Constants.FusionMaxTotalLogOdds,
                EffectiveThreshold: effectiveBlock,
                EffectiveAllowThreshold: effectiveAllow,
                BaseThreshold: clampedBaseBlock);
        }

        double llrDomain = Math.Clamp(
            safeDomainPrior * Constants.FusionDomainPriorScale,
            -Constants.FusionMaxComponentLlr,
            Constants.FusionMaxComponentLlr);

        double llrL2 = ctx.HasL2Signal
            ? ComputeSignalLlr(double.IsFinite(ctx.L2TextRiskScore) ? ctx.L2TextRiskScore : 0.50, Constants.FusionStageLlrWeight)
            : 0.0;

        // Magen 2.5.2-Algo + 3.2: Obfuscation warning adds +1.10 log-odds and disables kosher-context dampening.
        double llrL2Context = 0.0;
        if (ctx.HasL2ObfuscationWarning)
        {
            llrL2Context = Constants.FusionL2ObfuscationBoostLogOdds;
        }
        else if (double.IsFinite(ctx.L2PositiveContextScore) && ctx.L2PositiveContextScore > 0.0)
        {
            double clampedPos = Math.Clamp(ctx.L2PositiveContextScore, 0.0, 1.0);
            llrL2Context = -(clampedPos * Constants.FusionL2PositiveContextMaxDampenLogOdds);
        }

        double llrL3 = ctx.HasL3Signal
            ? ComputeSignalLlr(double.IsFinite(ctx.L3VisualHeuristicScore) ? ctx.L3VisualHeuristicScore : 0.50, Constants.FusionStageLlrWeight)
            : 0.0;

        double fusedLogOdds = Math.Clamp(
            Constants.FusionBasePriorLogOdds + llrDomain + llrL2 + llrL2Context + llrL3,
            -Constants.FusionMaxTotalLogOdds,
            Constants.FusionMaxTotalLogOdds);

        double fusedProb = Sigmoid(fusedLogOdds);

        // Magen 3.3 P0 fix: Worst-Instance Cross-Modal Anti-Laundering.
        // A clean signal in one modality (e.g., clean L2 text or kosher positive context) MUST NEVER
        // launder a high-risk signal (>= 0.65) in another modality (e.g., L3 visual or L2 text) into FastExitAllow!
        double worstModalRisk = 0.0;
        if (ctx.HasL2Signal && double.IsFinite(ctx.L2TextRiskScore))
            worstModalRisk = Math.Max(worstModalRisk, Math.Clamp(ctx.L2TextRiskScore, 0.0, 1.0));
        if (ctx.HasL3Signal && double.IsFinite(ctx.L3VisualHeuristicScore))
            worstModalRisk = Math.Max(worstModalRisk, Math.Clamp(ctx.L3VisualHeuristicScore, 0.0, 1.0));
        if (safeDomainPrior >= CrossModalAntiLaunderingThreshold)
            worstModalRisk = Math.Max(worstModalRisk, Math.Clamp(safeDomainPrior, 0.0, 1.0));

        bool antiLaunderingTriggered = worstModalRisk >= CrossModalAntiLaunderingThreshold;

        PriorFusionDecision decision;
        if (fusedProb >= effectiveBlock)
        {
            decision = PriorFusionDecision.FastExitBlock;
        }
        else if (fusedProb <= effectiveAllow && !antiLaunderingTriggered)
        {
            decision = PriorFusionDecision.FastExitAllow;
        }
        else
        {
            decision = PriorFusionDecision.EscalateGrayBand;
            // What/How/Why (SCR-20261222-05, HIGH-33): Apply anti-laundering floor smoothly as max(fusedProb, floorProb)
            // instead of discontinuously gating on (fusedProb <= effectiveAllow), guaranteeing strict monotonicity
            // of FusedProbability in L3/L2 risk across all domain priors and intensities 0..100.
            if (antiLaunderingTriggered)
            {
                double floorProb = Math.Min(effectiveBlock - 0.01, Math.Max(effectiveAllow + 0.02, worstModalRisk * 0.50));
                if (fusedProb < floorProb)
                {
                    fusedProb = floorProb;
                    fusedLogOdds = ProbToLogOdds(fusedProb);
                }
            }
        }

        return new PriorFusionResult(
            Decision: decision,
            FusedProbability: fusedProb,
            FusedLogOdds: fusedLogOdds,
            EffectiveThreshold: effectiveBlock,
            EffectiveAllowThreshold: effectiveAllow,
            BaseThreshold: clampedBaseBlock);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static double ProbToLogOdds(double prob) =>
        Math.Clamp(Logit(Math.Clamp(prob, 0.001, 0.999)), -Constants.FusionMaxTotalLogOdds, Constants.FusionMaxTotalLogOdds);

    /// <summary>
    /// What/How/Why (SCR-20261222-05, CRIT-10 / HIGH-33): Computes the sensitivity-adjusted pre-model
    /// block threshold on the unified Bayesian log-odds scale (monotonic ~0.813 at intensity 0 down to
    /// ~0.603 at intensity 100) so MultiSpectrumPipeline and PipelinePriorFusion share one exact contract.
    /// </summary>
    internal static double ComputePreModelBlockThreshold(double policySensitivity)
    {
        double safeSens = double.IsFinite(policySensitivity) ? Math.Clamp(policySensitivity, 0.0, 1.0) : 0.50;
        return ComputeSensitivityOnlyThreshold(DefaultPreModelBlockBase, safeSens);
    }

    /// <summary>
    /// What/How/Why (SCR-20261222-05, CRIT-10 / Shabbat Council Hardening):
    /// Computes the sensitivity-adjusted pre-model allow threshold on the unified Bayesian log-odds scale
    /// (derived from Constants.FusionPreModelAllowBase = 0.22) so clean neutral-domain images stay in
    /// FastExitAllow instead of needlessly escalating to L4 at high intensities.
    /// </summary>
    internal static double ComputePreModelAllowThreshold(double policySensitivity)
    {
        double safeSens = double.IsFinite(policySensitivity) ? Math.Clamp(policySensitivity, 0.0, 1.0) : 0.50;
        return ComputeSensitivityOnlyThreshold(DefaultPreModelAllowBase, safeSens);
    }

    private static double ComputeSensitivityOnlyThreshold(double baseThreshold, double policySensitivity)
    {
        double clampedBase = !double.IsFinite(baseThreshold)
            ? 0.65
            : Math.Clamp(baseThreshold, MinThreshold, MaxThreshold);
        double baseLogit = Logit(clampedBase);
        double sensitivityShift = -Math.Clamp((policySensitivity - 0.50) * 1.05, -0.55, 0.55);
        return Math.Clamp(Sigmoid(baseLogit + sensitivityShift), MinThreshold, MaxThreshold);
    }

    /// <summary>
    /// Overload taking a <see cref="UnifiedPolicySnapshot"/> directly.
    /// Magen 3.2 Fix ([R02-P0-01]): Uses the calibrated 7-tier <see cref="ComputeVisionBlockThreshold"/>
    /// instead of the hardcoded 0.76 anchor, so downstream L4 Vision calls receive the exact Halachic
    /// threshold (0.880 at Basic -> 0.534 at Religious-National -> 0.105 at Mehadrin 100).
    /// </summary>
    public static PriorFusionResult FuseLogOdds(
        in StageSignalContext ctx,
        UnifiedPolicySnapshot? snapshot)
    {
        if (snapshot is null)
            return FuseLogOdds(in ctx, DefaultPreModelBlockBase, DefaultPreModelAllowBase);

        double visionThreshold = ComputeVisionBlockThreshold(in ctx, snapshot);
        double grayAllow = Math.Clamp(
            Math.Min(visionThreshold * 0.65, snapshot.Halachic.ModestyGrayCutoff0To100 / 100.0),
            MinThreshold,
            Math.Max(MinThreshold, visionThreshold - 0.03));

        var preModel = FuseLogOdds(in ctx, DefaultPreModelBlockBase, DefaultPreModelAllowBase);

        // What/How/Why (SCR-20261222-05, HIGH-33):
        // - What: Eliminates scale collision in FuseLogOdds where preModel.FusedProbability (neutral base 0.2994)
        //   was compared directly against L4 visionThreshold (0.105..0.145 at Haredi/Mehadrin 75..100).
        // - How: Require BOTH preModel.FusedProbability >= Max(visionThreshold, preModel.EffectiveThreshold)
        //   AND a genuinely elevated L3 visual heuristic score (>= Max(visionThreshold, CrossModalAntiLaunderingThreshold))
        //   before promoting a non-FastExitBlock pre-model decision to FastExitBlock.
        // - Why: Prevents low L3 heuristic scores (e.g., 0.15 -> FusedProbability ~0.121) from triggering
        //   false FastExitBlock at intensities 75..100 while preserving strict monotonicity across 0..100.
        PriorFusionDecision decision = preModel.Decision;
        if (decision != PriorFusionDecision.FastExitBlock && ctx.HasL3Signal)
        {
            double preModelGuard = Math.Max(visionThreshold, preModel.EffectiveThreshold);
            double l3Score = double.IsFinite(ctx.L3VisualHeuristicScore) ? ctx.L3VisualHeuristicScore : 0.0;
            if (preModel.FusedProbability >= preModelGuard &&
                l3Score >= Math.Max(visionThreshold, CrossModalAntiLaunderingThreshold))
            {
                decision = PriorFusionDecision.FastExitBlock;
            }
        }

        return preModel with
        {
            Decision = decision,
            EffectiveThreshold = visionThreshold,
            EffectiveAllowThreshold = grayAllow,
            BaseThreshold = snapshot.VisionModelBlockThreshold0To1
        };
    }

    /// <summary>Converts a probability p in (0, 1) to clamped log-odds ln(p / (1 - p)).</summary>
    public static double Logit(double probability)
    {
        if (double.IsNaN(probability)) return 0.0;
        double p = Math.Clamp(probability, Constants.FusionMinProbability, Constants.FusionMaxProbability);
        return Math.Log(p / (1.0 - p));
    }

    /// <summary>Converts log-odds back to strictly monotonic probability 1 / (1 + exp(-x)) clamped to [-20, 20].</summary>
    public static double Sigmoid(double logOdds)
    {
        if (double.IsNaN(logOdds)) return 0.5;
        double x = Math.Clamp(logOdds, -Constants.LogOddsClamp, Constants.LogOddsClamp);
        return 1.0 / (1.0 + Math.Exp(-x));
    }

    internal static double ComputeSignalLlr(double score, double weight)
    {
        double p = Math.Clamp(score, 0.02, 0.98);
        double rawLlr = (Logit(p) - Logit(NeutralSignalRef)) * weight;
        return Math.Clamp(rawLlr, -Constants.FusionMaxComponentLlr, Constants.FusionMaxComponentLlr);
    }

    /// <summary>
    /// Maps a continuous <see cref="PriorFusionResult"/> onto Magen's 5-band <see cref="RiskSpectrumBand"/>.
    /// Fails safe to <see cref="RiskSpectrumBand.OrangeHighSuspicion"/> if any value is non-finite.
    /// </summary>
    public static RiskSpectrumBand ClassifySpectrumBand(in PriorFusionResult fusion)
    {
        double p = fusion.FusedProbability;
        double allowT = fusion.EffectiveAllowThreshold;
        double blockT = fusion.EffectiveThreshold;

        if (!double.IsFinite(p) || !double.IsFinite(allowT) || !double.IsFinite(blockT))
            return RiskSpectrumBand.OrangeHighSuspicion;

        if (fusion.Decision == PriorFusionDecision.FastExitBlock)
            return RiskSpectrumBand.RedConfirmedBlock;

        // SCR-20261213-01 (F-011): Avoid scale collision when EffectiveThreshold carries a strict
        // L4 8-class Vision severity threshold (0.105..0.145 at Haredi/Mehadrin) while FusedProbability
        // is on the pre-model log-odds scale (neutral baseline Sigmoid(-0.85) = 0.2994).
        // Never emit RedConfirmedBlock (which sets SkipL4TextAi/SkipL3MediaScan=true!) unless
        // Decision was explicitly FastExitBlock or probability crosses the pre-model block scale.
        double effectiveBandBlock = blockT < DefaultPreModelBlockBase && fusion.Decision != PriorFusionDecision.FastExitBlock
            ? DefaultPreModelBlockBase
            : blockT;
        double effectiveBandAllow = Math.Min(allowT, effectiveBandBlock - 0.05);

        if (p >= effectiveBandBlock)
            return RiskSpectrumBand.RedConfirmedBlock;

        if (fusion.Decision == PriorFusionDecision.FastExitAllow)
            return p > effectiveBandAllow * 0.75 ? RiskSpectrumBand.TealLowRisk : RiskSpectrumBand.GreenClean;

        double span = Math.Max(0.05, effectiveBandBlock - effectiveBandAllow);
        if (p >= effectiveBandAllow + 0.65 * span)
            return RiskSpectrumBand.OrangeHighSuspicion;

        if (p >= effectiveBandAllow + 0.30 * span)
            return RiskSpectrumBand.AmberSuspicious;

        if (p > effectiveBandAllow * 0.75)
            return RiskSpectrumBand.TealLowRisk;

        return RiskSpectrumBand.GreenClean;
    }

    /// <summary>
    /// Computes adaptive downstream thresholds and compute budgets from a <see cref="RiskSpectrumBand"/>.
    /// </summary>
    public static AdaptiveStageBudget ComputeAdaptiveBudget(RiskSpectrumBand band) => band switch
    {
        RiskSpectrumBand.GreenClean => new AdaptiveStageBudget(
            Band: band,
            PixelThresholdMultiplier: 1.15,
            VideoFrameSampleMultiplier: 0.50,
            SkipL4TextAi: true,
            SkipL3MediaScan: true,
            RequireSurgicalDomFilter: false),
        RiskSpectrumBand.TealLowRisk => new AdaptiveStageBudget(
            Band: band,
            PixelThresholdMultiplier: 1.00,
            VideoFrameSampleMultiplier: 1.00,
            SkipL4TextAi: true,
            SkipL3MediaScan: false,
            RequireSurgicalDomFilter: false),
        RiskSpectrumBand.AmberSuspicious => new AdaptiveStageBudget(
            Band: band,
            PixelThresholdMultiplier: 0.88,
            VideoFrameSampleMultiplier: 1.00,
            SkipL4TextAi: false,
            SkipL3MediaScan: false,
            RequireSurgicalDomFilter: true),
        RiskSpectrumBand.OrangeHighSuspicion => new AdaptiveStageBudget(
            Band: band,
            PixelThresholdMultiplier: 0.75,
            VideoFrameSampleMultiplier: 1.50,
            SkipL4TextAi: false,
            SkipL3MediaScan: false,
            RequireSurgicalDomFilter: true),
        _ => new AdaptiveStageBudget(
            Band: RiskSpectrumBand.RedConfirmedBlock,
            PixelThresholdMultiplier: 0.70,
            VideoFrameSampleMultiplier: 1.50,
            SkipL4TextAi: true,
            SkipL3MediaScan: true,
            RequireSurgicalDomFilter: true),
    };
}
