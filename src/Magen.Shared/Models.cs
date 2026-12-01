namespace Magen.Shared;

// ============================================================================
// CORE MODELS part 1 — FCO, evidence, StageResult (Magen 3.2 Unified).
// ============================================================================

/// <summary>
/// Filtering Context Object — per-request operational identity.
/// Immutable after creation; RequestId correlates verdicts back to requests.
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why — [R02-P0-03] / [R17-P0-02]):
/// - What: Extends <see cref="FilteringContextObject"/> with backward-compatible optional
///   <see cref="TextSample"/> and <see cref="EffectiveBlockThreshold"/> init properties.
/// - Why: Fixes the P0 bug where <c>MmfRingBufferChannel.InferAsync</c> sent <c>job.Url</c>
///   instead of the extracted page text sample to DictaBERT v2 with a hardcoded 0.5 threshold.
/// </remarks>
public sealed record FilteringContextObject(
    Guid RequestId,
    uint ProcessId,
    string Url,
    DateTimeOffset TimestampUtc,
    double PriorProbability,
    bool IsHeadless)
{
    /// <summary>Optional extracted page text sample for L4 DictaBERT v2 text inference ([R02-P0-03]).</summary>
    public string? TextSample { get; init; }

    /// <summary>Optional calibrated effective block threshold in [0.05..0.95] propagated to L4 AI.</summary>
    public double? EffectiveBlockThreshold { get; init; }

    /// <summary>Optional Halachic intensity (0..100) propagated to L4 AI (Magen 3.2 [R2-P0-03]).</summary>
    public byte? Intensity { get; init; }

    /// <summary>Factory: prior from L2 when available else legacy 0.05; NaN-safe and clamped to avoid log(0).</summary>
    public static FilteringContextObject Create(
        uint pid,
        string url,
        bool isHeadless,
        double prior = 0.05,
        string? textSample = null,
        double? effectiveBlockThreshold = null,
        byte? intensity = null)
    {
        var safePrior = double.IsNaN(prior) ? 0.05 : prior;
        var clamped = Math.Clamp(safePrior, 0.001, 0.999);
        return new FilteringContextObject(
            Guid.NewGuid(),
            pid,
            url,
            DateTimeOffset.UtcNow,
            clamped,
            isHeadless)
        {
            TextSample = textSample,
            EffectiveBlockThreshold = effectiveBlockThreshold,
            Intensity = intensity.HasValue ? Math.Clamp(intensity.Value, (byte)0, (byte)100) : null,
        };
    }
}

/// <summary>Per-element evidence emitted by a gate. Evidence only — never a decision.</summary>
public readonly record struct ObjectEvidence(
    string ElementId,
    string ElementType,
    double LikelihoodRatio,
    bool IsDecisive,
    ActionDirective? DecisiveAction,
    string? SourceUrl);

/// <summary>Standard gate output with the three legacy factories.</summary>
public readonly record struct StageResult(
    SourceLayer Source,
    double PageLikelihoodRatio,
    IReadOnlyList<ObjectEvidence> ObjectEvidences,
    bool IsDecisive,
    ActionDirective? DecisiveAction)
{
    public static StageResult Neutral(SourceLayer src) => new(src, 1.0,
        Array.Empty<ObjectEvidence>(), false, null);

    public static StageResult Decisive(SourceLayer src, ActionDirective action) =>
        new(src, 1.0, Array.Empty<ObjectEvidence>(), true, action);

    /// <summary>RECOVERED contract: internal error ⇒ decisive block, never pass-through.</summary>
    public static StageResult CreateFailClosed(SourceLayer src) =>
        new(src, 1.0, Array.Empty<ObjectEvidence>(), true, ActionDirective.BlockConnection);
}

/// <summary>Profile thresholds exact legacy values incl. headless variants + BorderlinePolicy.</summary>
public sealed record FilteringThresholds(
    double PageBlockGui = Constants.PageBlockThresholdGui,
    double PageBlockHeadless = Constants.PageBlockThresholdHeadless,
    double PageAllowGui = Constants.PageAllowThresholdGui,
    double PageAllowHeadless = Constants.PageAllowThresholdHeadless,
    double ObjectBlock = Constants.ObjectBlockThreshold,
    BorderlinePolicy Borderline = BorderlinePolicy.AllowWithFlag)
{
    public (double block, double allow) For(bool headless) => headless
        ? (PageBlockHeadless, PageAllowHeadless)
        : (PageBlockGui, PageAllowGui);
}
