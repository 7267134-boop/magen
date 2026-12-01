namespace Magen.Shared;

// ============================================================================
// CORE MODELS part 2 — ScoringContext (RiskState), ObjectScore, UnifiedVerdict.
// All ⟲ recovered with audit hardening (±20 clamp, IntendedAction default,
// severity clamps, IsFlagged, ReasonCode, NaN guards).
// ============================================================================

/// <summary>Per-element risk accumulator ⟲ full recovered shape.</summary>
public sealed class ObjectScore
{
    public string ElementId { get; init; } = "";
    public string ElementType { get; init; } = "";
    public double LogOdds { get; set; }
    public double Probability => ScoringContext.Sigmoid(LogOdds);
    public string? SourceUrl { get; set; }
    public SourceLayer LastUpdatedBy { get; set; }

    /// <summary>Null ⇒ RemoveNode default at finalization ⟲ RECOVERED.</summary>
    public ActionDirective? IntendedAction { get; set; }
}

/// <summary>Dual-track scoring state ⟲ (page-level + per-object), log-odds domain.</summary>
public sealed class ScoringContext
{
    public const double ClampMagnitude = Constants.LogOddsClamp;

    public double PageLogOdds { get; set; }
    public Dictionary<string, ObjectScore> ObjectScores { get; } =
        new(StringComparer.OrdinalIgnoreCase);

    public double PageProbability => Sigmoid(PageLogOdds);

    public bool DecisiveFactorHit { get; set; }
    public SourceLayer? DecisiveSource { get; set; }
    public ActionDirective? DecisiveAction { get; set; }

    /// <summary>[Flags] stage completeness ⟲ RECOVERED — end-of-funnel requires All or degraded reason.</summary>
    [Flags]
    public enum StageCompletion : byte { None = 0, Dns = 1, Hil = 2, Ai = 4, All = Dns | Hil | Ai }

    public StageCompletion CompletedStages { get; set; }

    public static ScoringContext Create(double priorProbability)
    {
        var safePrior = double.IsNaN(priorProbability) ? 0.05 : priorProbability;
        var clamped = Math.Clamp(safePrior, 0.001, 0.999);
        return new ScoringContext { PageLogOdds = Math.Log(clamped / (1.0 - clamped)) };
    }

    /// <summary>
    /// Strictly monotonic sigmoid with NaN guard (0.5) and ±20 clamp (SHRD-01).
    /// </summary>
    /// <remarks>
    /// SHRD-01 (What/How/Why): Clamps input log-odds to [-ClampMagnitude, ClampMagnitude] before
    /// computing 1/(1+exp(-x)) so Sigmoid is strictly monotonic without a downward jump at ±20.
    /// </remarks>
    public static double Sigmoid(double logOdds)
    {
        if (double.IsNaN(logOdds)) return 0.5;
        double x = Math.Clamp(logOdds, -ClampMagnitude, ClampMagnitude);
        return 1.0 / (1.0 + Math.Exp(-x));
    }
}

/// <summary>Terminal verdict ⟲ UVDM v2 — immutable once emitted (invariant #1).</summary>
public sealed record UnifiedVerdict(
    Guid RequestId,
    ushort SchemaVersion,
    ActionDirective Directive,
    SourceLayer Source,
    double ProbabilityScore,
    byte SeverityLevel,
    IReadOnlyList<string> TargetDomNodeIds,
    bool IsFlagged,
    ReasonCode Reason)
{
    public const ushort CurrentSchemaVersion = 2;

    public static UnifiedVerdict CreateAllow(Guid rid, SourceLayer src, double prob) =>
        new(rid, CurrentSchemaVersion, ActionDirective.Allow, src, prob, 1,
            Array.Empty<string>(), false, ReasonCode.ThresholdAllow);

    /// <summary>Severity clamped 1..10 ⟲; decisive block=10 / allow=1 mapping applied by caller.</summary>
    public static UnifiedVerdict CreateBlock(Guid rid, SourceLayer src, double prob,
                                             byte severity, ReasonCode reason)
    {
        var sev = Math.Clamp(severity, (byte)1, (byte)10);
        return new UnifiedVerdict(rid, CurrentSchemaVersion,
            ActionDirective.BlockConnection, src, prob, sev,
            Array.Empty<string>(), false, reason);
    }

    /// <summary>Surgical ⟲: Blur wins over Remove as primary; severity mid=5 ⟲.</summary>
    public static UnifiedVerdict CreateSurgical(
        Guid rid, SourceLayer src, double pageProb,
        IReadOnlyDictionary<string, ActionDirective> objectVerdicts,
        bool flagged = false)
    {
        ActionDirective primary = ActionDirective.RemoveNode;
        foreach (var v in objectVerdicts.Values)
            if (v == ActionDirective.BlurNode) { primary = ActionDirective.BlurNode; break; }

        return new UnifiedVerdict(rid, CurrentSchemaVersion, primary, src, pageProb, 5,
            objectVerdicts.Keys.ToArray(), flagged, ReasonCode.GrayEscalation);
    }
}
