namespace Magen.Shared;

/// <summary>
/// Cross-stage signal envelope passed through the Magen 3.2 Unified filtering funnel:
/// L1 (DNS / Site Reputation) -&gt; L2 (Text / DOM + Positive Context + Obfuscation) -&gt; L3 (Visual Heuristics) -&gt; L4 (AI).
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why — Magen 3.2 Unified):
/// - What: Value-type signal carrier uniting 2.6.2 NaN-safe clamping with 2.5.2-Algo L2 signals
///   (<see cref="L2PositiveContextScore"/> and <see cref="HasL2ObfuscationWarning"/>) and optional
///   8-class Vision severity provenance.
/// - How: Immutable <c>readonly record struct</c> with backward-compatible constructor defaults and
///   fluent <c>With*</c> helpers so zero heap allocations occur on the hot path.
/// - Why: Resolves [R01-P0-04] so Magen.Inspect (2.5.2-Algo) and PipelinePriorFusion (3.2) share
///   one compiled contract with 100% backward compatibility.
/// </remarks>
public readonly record struct StageSignalContext
{
    /// <summary>
    /// Signed domain reputation prior in [-1.0, +1.0]:
    /// negative = verified clean/trusted domain; 0 = neutral/unknown; positive = elevated risk; &gt;= 0.99 = hard block.
    /// </summary>
    public double DomainReputationPrior { get; init; }

    /// <summary>Normalized L2 text/DOM risk score in [0.0, 1.0].</summary>
    public double L2TextRiskScore { get; init; }

    /// <summary>Normalized L3 visual heuristic risk score in [0.0, 1.0].</summary>
    public double L3VisualHeuristicScore { get; init; }

    /// <summary>Normalized active policy sensitivity in [0.0, 1.0] (Intensity / 100.0).</summary>
    public double PolicySensitivity { get; init; }

    /// <summary>True when L2 text/DOM inspection has contributed a score to this context.</summary>
    public bool HasL2Signal { get; init; }

    /// <summary>True when L3 visual heuristics inspection has contributed a score to this context.</summary>
    public bool HasL3Signal { get; init; }

    /// <summary>
    /// Normalized kosher/safe positive context strength in [0.0, 1.0] (Torah, Financial, Medical, Academic)
    /// propagated from L2 DualScoringEngine to dampen false-positive escalation on legitimate pages.
    /// Ignored when <see cref="HasL2ObfuscationWarning"/> is true (anti-laundering).
    /// </summary>
    public double L2PositiveContextScore { get; init; }

    /// <summary>
    /// True when L2 detected intentional obfuscation (leetspeak, elongation, space/punct splitting, homoglyphs)
    /// alongside a flagged match — propagates an explicit +1.10 log-odds boost into PipelinePriorFusion.
    /// </summary>
    public bool HasL2ObfuscationWarning { get; init; }

    /// <summary>Creates a clamped, validated <see cref="StageSignalContext"/>.</summary>
    public StageSignalContext(
        double domainReputationPrior,
        double l2TextRiskScore = 0.0,
        double l3VisualHeuristicScore = 0.0,
        double policySensitivity = 0.5,
        bool hasL2Signal = false,
        bool hasL3Signal = false,
        double l2PositiveContextScore = 0.0,
        bool hasL2ObfuscationWarning = false)
    {
        DomainReputationPrior = ClampFinite(domainReputationPrior, -1.0, 1.0, 0.0);
        L2TextRiskScore = ClampFinite(l2TextRiskScore, 0.0, 1.0, 0.0);
        L3VisualHeuristicScore = ClampFinite(l3VisualHeuristicScore, 0.0, 1.0, 0.0);
        PolicySensitivity = ClampFinite(policySensitivity, 0.0, 1.0, 0.5);
        HasL2Signal = hasL2Signal;
        HasL3Signal = hasL3Signal;
        L2PositiveContextScore = ClampFinite(l2PositiveContextScore, 0.0, 1.0, 0.0);
        HasL2ObfuscationWarning = hasL2ObfuscationWarning;
    }

    /// <summary>Neutral baseline context (unknown domain, neutral 50% sensitivity).</summary>
    public static StageSignalContext Neutral(double policySensitivity = 0.5) =>
        new(0.0, 0.0, 0.0, policySensitivity, false, false, 0.0, false);

    /// <summary>Creates a context seeded from a <see cref="UnifiedPolicySnapshot"/> and optional domain prior.</summary>
    public static StageSignalContext FromPolicy(
        UnifiedPolicySnapshot? snapshot,
        double domainReputationPrior = 0.0)
    {
        double sensitivity = snapshot is null ? 0.5 : Math.Clamp(snapshot.Intensity / 100.0, 0.0, 1.0);
        return new StageSignalContext(domainReputationPrior, 0.0, 0.0, sensitivity, false, false, 0.0, false);
    }

    /// <summary>Returns a copy updated with an L2 text/DOM score.</summary>
    public StageSignalContext WithL2Score(double l2Score) =>
        this with { L2TextRiskScore = ClampFinite(l2Score, 0.0, 1.0, 0.0), HasL2Signal = true };

    /// <summary>Returns a copy updated with an L3 visual heuristic score.</summary>
    public StageSignalContext WithL3Score(double l3Score) =>
        this with { L3VisualHeuristicScore = ClampFinite(l3Score, 0.0, 1.0, 0.0), HasL3Signal = true };

    /// <summary>Returns a copy updated with a domain reputation prior.</summary>
    public StageSignalContext WithDomainPrior(double prior) =>
        this with { DomainReputationPrior = ClampFinite(prior, -1.0, 1.0, 0.0) };

    /// <summary>Returns a copy updated with L2 kosher positive context strength and obfuscation warning flag.</summary>
    public StageSignalContext WithL2ContextSignals(double positiveContextScore, bool obfuscationWarning) =>
        this with
        {
            L2PositiveContextScore = ClampFinite(positiveContextScore, 0.0, 1.0, 0.0),
            HasL2ObfuscationWarning = obfuscationWarning
        };

    private static double ClampFinite(double value, double min, double max, double fallback)
    {
        if (double.IsNaN(value) || double.IsInfinity(value))
            return fallback;
        return Math.Clamp(value, min, max);
    }

    /// <summary>Neutral domain prior (unknown/unclassified host).</summary>
    public static readonly double NeutralDomainPrior = 0.0;

    /// <summary>Trusted/allowlisted domain prior.</summary>
    public static readonly double TrustedDomainPrior = -0.35;

    /// <summary>Elevated-risk domain prior.</summary>
    public static readonly double RiskyDomainPrior = 0.65;

    /// <summary>Deterministic hard-block domain prior.</summary>
    public static readonly double HardBlockDomainPrior = 1.0;

    /// <summary>Creates a signal context seeded with policy sensitivity from an active snapshot.</summary>
    public static StageSignalContext FromSnapshot(
        UnifiedPolicySnapshot? snapshot,
        double domainReputationPrior = 0.0,
        double l2TextRiskScore = 0.0,
        double l3VisualHeuristicScore = 0.0,
        bool hasL2Signal = false,
        bool hasL3Signal = false,
        double l2PositiveContextScore = 0.0,
        bool hasL2ObfuscationWarning = false)
        => new(
            domainReputationPrior: domainReputationPrior,
            l2TextRiskScore: l2TextRiskScore,
            l3VisualHeuristicScore: l3VisualHeuristicScore,
            policySensitivity: (snapshot?.Intensity ?? Constants.DefaultNeutralIntensity) / 100.0,
            hasL2Signal: hasL2Signal || l2TextRiskScore > 0.0,
            hasL3Signal: hasL3Signal || l3VisualHeuristicScore > 0.0,
            l2PositiveContextScore: l2PositiveContextScore,
            hasL2ObfuscationWarning: hasL2ObfuscationWarning);
}
