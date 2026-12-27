namespace Magen.Shared;

/// <summary>
/// Five-band Multi-Spectrum risk classification for Magen 3.2 Unified ("רב-צבעי" — non-binary pipeline).
/// Replaces coarse Allow/Block binary decisions with calibrated continuous risk bands that modulate
/// downstream suspicion, threshold strictness, surgical DOM filtering, and L4 AI escalation.
/// </summary>
public enum RiskSpectrumBand : byte
{
    /// <summary>Green (Clean): high-confidence benign content — Fast-Exit Allow, skips L3/L4.</summary>
    GreenClean = 0,
    /// <summary>Teal (Low-Risk): benign text/HTML — skips L4 Text AI while still allowing lightweight L3 media checks.</summary>
    TealLowRisk = 1,
    /// <summary>Amber (Suspicious Gray): surgical DOM/object inspection (Blur/Remove risky elements), -12% pixel threshold.</summary>
    AmberSuspicious = 2,
    /// <summary>Orange (High-Suspicion): tightened L2/L3 thresholds (-25%), +50% video sampling, immediate L4 AI escalation with prior.</summary>
    OrangeHighSuspicion = 3,
    /// <summary>Red (Confirmed Risk): corroborated multi-stage suspicion or hard block — immediate BlockConnection (0 ms AI).</summary>
    RedConfirmedBlock = 4,
}

/// <summary>
/// Adaptive downstream thresholds and compute-budget multipliers derived from the current <see cref="RiskSpectrumBand"/>.
/// </summary>
public readonly record struct AdaptiveStageBudget(
    RiskSpectrumBand Band,
    double PixelThresholdMultiplier,
    double VideoFrameSampleMultiplier,
    bool SkipL4TextAi,
    bool SkipL3MediaScan,
    bool RequireSurgicalDomFilter);

/// <summary>
/// Single stage's bidirectional evidence contribution in log-odds space (explainable audit trail).
/// </summary>
public readonly record struct StageEvidenceContribution(
    SourceLayer Stage,
    double StageProbability,
    double LogOddsDelta,
    double ConfidenceWeight,
    ComputeCostTier CostTier,
    string Rationale);

/// <summary>
/// Magen 3.2 Unified Bidirectional Multi-Spectrum Evidence Envelope with Worst-Instance Anti-Laundering.
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why — Magen 3.2 Unified / Shabbat Council Verdict):
/// - What: Fixes [R02-P0-02] — unifies all log-odds constants with <see cref="PipelinePriorFusion"/>
///   and eliminates Negative Evidence Accumulation Blindness (Log-Odds Laundering).
/// - How:
///   1. Uses identical base prior (<see cref="Constants.FusionBasePriorLogOdds"/> = -0.85) and domain
///      scale (<see cref="Constants.FusionDomainPriorScale"/> = 2.40) as <see cref="PipelinePriorFusion"/>.
///   2. Enforces Worst-Instance Monotonicity: clean elements (p &lt; 0.50) may only lower
///      <c>_cumulativeLogOdds</c> down to <see cref="Constants.MultiSpectrumNegativeFloorLogOdds"/> (-1.60),
///      while any suspicious element (p &gt;= 0.50) is evaluated from
///      <c>Math.Max(_cumulativeLogOdds, _initialDomainLogOdds)</c> so 25 clean paragraphs can NEVER
///      launder or mask a single explicit element!
///   3. Retains the active <see cref="UnifiedPolicySnapshot"/> so <see cref="RecomputeState"/> uses the
///      exact calibrated 7-tier threshold rather than the legacy 0.76 anchor.
/// - Why: Prevents adversarial "clean-padding" attacks on long pages while maintaining zero false-positive
///   drift across all 7 Halachic tiers.
/// </remarks>
public sealed class PipelineEvidenceEnvelope
{
    private readonly List<StageEvidenceContribution> _contributions = new(8);
    private readonly UnifiedPolicySnapshot? _policySnapshot;
    private readonly double _policySensitivity;
    private readonly double _initialDomainLogOdds;

    private double _signedDomainPrior;
    private double? _l2Score;
    private double? _l3Score;
    private double _l2PositiveContextScore;
    private bool _hasL2ObfuscationWarning;
    private double _cumulativeLogOdds;
    private double _worstSuspiciousLogOdds;

    public PipelineEvidenceEnvelope(
        double initialPriorProbability = 0.50,
        UnifiedPolicySnapshot? policySnapshot = null,
        string initialSource = "Phase1_Init")
    {
        double clampedProb = double.IsFinite(initialPriorProbability)
            ? Math.Clamp(initialPriorProbability, 0.005, 0.995)
            : 0.50;
        _policySnapshot = policySnapshot;
        _policySensitivity = policySnapshot is null
            ? 0.50
            : Math.Clamp(policySnapshot.Intensity / 100.0, 0.0, 1.0);
        _signedDomainPrior = ProbabilityToSignedPrior(clampedProb);

        double initialDelta = Math.Clamp(
            _signedDomainPrior * Constants.FusionDomainPriorScale,
            -Constants.FusionMaxComponentLlr,
            Constants.FusionMaxComponentLlr);
        _initialDomainLogOdds = Math.Clamp(
            Constants.FusionBasePriorLogOdds + initialDelta,
            -Constants.FusionMaxTotalLogOdds,
            Constants.FusionMaxTotalLogOdds);
        _cumulativeLogOdds = _initialDomainLogOdds;
        _worstSuspiciousLogOdds = _initialDomainLogOdds;

        _contributions.Add(new StageEvidenceContribution(
            SourceLayer.DnsReputation,
            clampedProb,
            initialDelta,
            1.0,
            ComputeCostTier.L1Dns,
            initialSource));

        RecomputeState();
    }

    public double CumulativeLogOdds => _cumulativeLogOdds;
    public double CumulativeProbability => PipelinePriorFusion.Sigmoid(_cumulativeLogOdds);
    public double SignedDomainPrior => _signedDomainPrior;
    public double InitialDomainLogOdds => _initialDomainLogOdds;
    public RiskSpectrumBand CurrentBand { get; private set; }
    public AdaptiveStageBudget CurrentBudget { get; private set; }
    public PriorFusionResult LastFusion { get; private set; }
    public IReadOnlyList<StageEvidenceContribution> Contributions => _contributions;

    /// <summary>Converts a probability in [0.0, 1.0] (0.5 = neutral) to a signed domain prior in [-1.0, +1.0].</summary>
    public static double ProbabilityToSignedPrior(double probability)
    {
        if (!double.IsFinite(probability))
            return 0.0;
        return Math.Clamp((probability - 0.50) * 2.0, -1.0, 1.0);
    }

    private bool _l2ObfuscationBoostApplied;
    private double _appliedL2PositiveDampening;

    /// <summary>Propagates L2 kosher positive context and obfuscation warning signals into the envelope.</summary>
    /// <remarks>
    /// What/How/Why (SCR-20261213-01, F-012): Ensures idempotent single application of the L2 obfuscation
    /// boost and applies bounded L2 positive-context dampening (respecting anti-laundering floor) instead
    /// of double-counting or dropping L2 context signals.
    /// </remarks>
    public RiskSpectrumBand ApplyL2ContextSignals(double positiveContextScore, bool obfuscationWarning)
    {
        _l2PositiveContextScore = double.IsFinite(positiveContextScore)
            ? Math.Clamp(positiveContextScore, 0.0, 1.0)
            : 0.0;
        _hasL2ObfuscationWarning = _hasL2ObfuscationWarning || obfuscationWarning;

        if (obfuscationWarning && !_l2ObfuscationBoostApplied)
        {
            _l2ObfuscationBoostApplied = true;
            double boostBase = Math.Max(_cumulativeLogOdds, _initialDomainLogOdds);
            _cumulativeLogOdds = Math.Clamp(
                boostBase + Constants.FusionL2ObfuscationBoostLogOdds,
                -Constants.FusionMaxTotalLogOdds,
                Constants.FusionMaxTotalLogOdds);
            _worstSuspiciousLogOdds = Math.Max(_worstSuspiciousLogOdds, _cumulativeLogOdds);
        }
        else if (!_hasL2ObfuscationWarning && _l2PositiveContextScore > 0.0 && _worstSuspiciousLogOdds <= _initialDomainLogOdds)
        {
            double desiredDampen = Math.Clamp(
                _l2PositiveContextScore * Constants.FusionL2PositiveContextMaxDampenLogOdds,
                0.0,
                Constants.FusionL2PositiveContextMaxDampenLogOdds);
            double deltaDampen = desiredDampen - _appliedL2PositiveDampening;
            if (deltaDampen > 0.0)
            {
                _appliedL2PositiveDampening = desiredDampen;
                double floor = Math.Min(_initialDomainLogOdds, Constants.MultiSpectrumNegativeFloorLogOdds);
                _cumulativeLogOdds = Math.Clamp(
                    Math.Max(floor, _cumulativeLogOdds - deltaDampen),
                    -Constants.FusionMaxTotalLogOdds,
                    Constants.FusionMaxTotalLogOdds);
            }
        }

        RecomputeState();
        return CurrentBand;
    }

    /// <summary>
    /// Applies a stage's continuous probability evidence with Worst-Instance Anti-Laundering.
    /// Clean elements cannot drag cumulative log-odds below <see cref="Constants.MultiSpectrumNegativeFloorLogOdds"/>;
    /// suspicious elements (>= 0.50) are evaluated from at least <see cref="InitialDomainLogOdds"/> so prior
    /// clean paragraphs can never mask a single explicit element.
    /// </summary>
    public RiskSpectrumBand ApplyStageEvidence(
        SourceLayer stage,
        double stageProbability,
        double confidenceWeight,
        ComputeCostTier costTier,
        string rationale)
    {
        double p = double.IsFinite(stageProbability)
            ? Math.Clamp(stageProbability, 0.02, 0.98)
            : 0.50;
        double w = double.IsFinite(confidenceWeight)
            ? Math.Clamp(confidenceWeight, 0.05, 2.50)
            : Constants.FusionStageLlrWeight;

        double delta = Math.Clamp(
            PipelinePriorFusion.Logit(p) * w,
            -Constants.FusionMaxComponentLlr,
            Constants.FusionMaxComponentLlr);

        if (p >= Constants.MultiSpectrumSuspiciousPivotProbability)
        {
            // Worst-Instance Monotonicity: evaluate suspicious element against at least the initial
            // domain prior (never against a clean-padded floor accumulated from benign siblings).
            double anchor = Math.Max(_cumulativeLogOdds, _initialDomainLogOdds);
            double candidate = Math.Clamp(
                anchor + delta,
                -Constants.FusionMaxTotalLogOdds,
                Constants.FusionMaxTotalLogOdds);
            _worstSuspiciousLogOdds = Math.Max(_worstSuspiciousLogOdds, candidate);
            _cumulativeLogOdds = Math.Max(candidate, _worstSuspiciousLogOdds);
        }
        else
        {
            // Clean evidence may gently lower the envelope, but NEVER below the anti-laundering floor
            // and NEVER erasing a previously confirmed worst-instance suspicious element.
            double floor = Math.Min(_initialDomainLogOdds, Constants.MultiSpectrumNegativeFloorLogOdds);
            double lowered = Math.Max(floor, _cumulativeLogOdds + delta);
            _cumulativeLogOdds = _worstSuspiciousLogOdds > _initialDomainLogOdds
                ? Math.Max(_cumulativeLogOdds, _worstSuspiciousLogOdds)
                : Math.Clamp(lowered, -Constants.FusionMaxTotalLogOdds, Constants.FusionMaxTotalLogOdds);
        }

        // Retain worst-case (max) L2/L3 risk score across multiple elements.
        if (stage == SourceLayer.HeuristicHIL && costTier == ComputeCostTier.L2DomText)
            _l2Score = _l2Score.HasValue ? Math.Max(_l2Score.Value, p) : p;
        else if (stage == SourceLayer.HeuristicHIL && costTier == ComputeCostTier.L3PixelVideo)
            _l3Score = _l3Score.HasValue ? Math.Max(_l3Score.Value, p) : p;

        _contributions.Add(new StageEvidenceContribution(stage, p, delta, w, costTier, rationale));
        RecomputeState();
        return CurrentBand;
    }

    /// <summary>Builds a synchronized <see cref="StageSignalContext"/> reflecting all accumulated upstream signals.</summary>
    public StageSignalContext ToStageSignalContext() => new(
        domainReputationPrior: _signedDomainPrior,
        l2TextRiskScore: _l2Score ?? 0.0,
        l3VisualHeuristicScore: _l3Score ?? 0.0,
        policySensitivity: _policySensitivity,
        hasL2Signal: _l2Score.HasValue,
        hasL3Signal: _l3Score.HasValue,
        l2PositiveContextScore: _l2PositiveContextScore,
        hasL2ObfuscationWarning: _hasL2ObfuscationWarning);

    private void RecomputeState()
    {
        var sigCtx = ToStageSignalContext();
        var fusion = _policySnapshot is not null
            ? PipelinePriorFusion.FuseLogOdds(in sigCtx, _policySnapshot)
            : PipelinePriorFusion.FuseLogOdds(in sigCtx);

        double cumProb = CumulativeProbability;
        // What/How/Why (SCR-20261222-05, CRIT-10):
        // - What: Unifies PipelineEvidenceEnvelope decision threshold on the Pre-Model Bayesian log-odds scale
        //   instead of comparing pre-model CumulativeProbability against the L4 Vision severity cutoff (0.105..0.145).
        // - How: Always floors decisionBlockThreshold at PipelinePriorFusion.ComputePreModelBlockThreshold(_policySensitivity)
        //   (monotonic 0.8130 -> 0.6034 across intensity 0..100, derived from Constants.FusionPreModelBlockBase = 0.72),
        //   while still honoring deterministic hard-block DNS/L1 FastExitBlock from fusion.
        // - Why: MultiSpectrumNegativeFloorLogOdds (-1.60) yields Sigmoid(-1.60) = 0.1680 >= 0.145, which previously
        //   caused 100% of clean L3 images (p = 0.0..0.05) on neutral domains to trigger RedConfirmedBlock at intensity >= 75.
        double preModelBlockThreshold = PipelinePriorFusion.ComputePreModelBlockThreshold(_policySensitivity);
        double preModelAllowThreshold = PipelinePriorFusion.ComputePreModelAllowThreshold(_policySensitivity);
        double decisionBlockThreshold = Math.Max(fusion.EffectiveThreshold, preModelBlockThreshold);
        double decisionAllowThreshold = Math.Min(
            Math.Max(fusion.EffectiveAllowThreshold, preModelAllowThreshold),
            decisionBlockThreshold - 0.05);

        var alignedFusion = fusion with
        {
            FusedProbability = cumProb,
            FusedLogOdds = _cumulativeLogOdds,
            Decision = (fusion.Decision == PriorFusionDecision.FastExitBlock || cumProb >= decisionBlockThreshold)
                ? PriorFusionDecision.FastExitBlock
                : (cumProb <= decisionAllowThreshold
                    ? PriorFusionDecision.FastExitAllow
                    : PriorFusionDecision.EscalateGrayBand)
        };

        LastFusion = alignedFusion;
        CurrentBand = PipelinePriorFusion.ClassifySpectrumBand(in alignedFusion);
        CurrentBudget = PipelinePriorFusion.ComputeAdaptiveBudget(CurrentBand);
    }
}
