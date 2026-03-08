namespace Magen.CoreService.Pipeline.Models;

using System;
using System.Collections.Generic;

/// <summary>
/// The standardized output every filtering stage (DNS, HIL, AI) returns.
/// The Statistical Decision Engine consumes this to update the ScoringContext.
///
/// Design principle: each stage reports EVIDENCE, not DECISIONS.
/// The Decision Engine applies the evidence and makes the call.
/// Exception: Decisive Factors bypass probability math entirely.
/// </summary>
public readonly struct StageResult
{
    /// <summary>
    /// Which filtering stage produced this result.
    /// </summary>
    public SourceLayer Source { get; init; }

    // ── Page-Level Evidence ──────────────────────────────────────────────

    /// <summary>
    /// Likelihood Ratio for the page as a whole.
    /// LR > 1.0 = evidence toward danger (e.g., domain in gray list → LR = 3.0)
    /// LR &lt; 1.0 = evidence toward safety (e.g., no suspicious keywords → LR = 0.3)
    /// LR = 1.0 = no information (neutral)
    /// </summary>
    public double PageLikelihoodRatio { get; init; }

    // ── Object-Level Evidence ────────────────────────────────────────────

    /// <summary>
    /// Per-element evidence. Each entry updates or creates an ObjectScore
    /// in the ScoringContext. Can be empty (e.g., DNS stage has no DOM knowledge).
    /// </summary>
    public IReadOnlyList<ObjectEvidence> ObjectEvidences { get; init; }

    // ── Decisive Factor ──────────────────────────────────────────────────

    /// <summary>
    /// True if this stage found a signal so strong that further analysis is unnecessary.
    /// Examples: domain in whitelist (→ Allow), domain in blacklist (→ Block),
    /// known malware signature, certified safe content marker.
    /// </summary>
    public bool IsDecisive { get; init; }

    /// <summary>
    /// The action the decisive factor demands. Only meaningful when IsDecisive = true.
    /// Can be Allow (whitelist) OR BlockConnection (blacklist) — symmetric.
    /// </summary>
    public ActionDirective? DecisiveAction { get; init; }

    // ── Factory Methods ──────────────────────────────────────────────────

    /// <summary>
    /// Creates a neutral result (no information, no objects, not decisive).
    /// </summary>
    public static StageResult Neutral(SourceLayer source) => new()
    {
        Source = source,
        PageLikelihoodRatio = 1.0,
        ObjectEvidences = Array.Empty<ObjectEvidence>(),
        IsDecisive = false
    };

    /// <summary>
    /// Creates a decisive result that immediately ends the pipeline.
    /// </summary>
    public static StageResult Decisive(SourceLayer source, ActionDirective action) => new()
    {
        Source = source,
        PageLikelihoodRatio = 1.0,
        ObjectEvidences = Array.Empty<ObjectEvidence>(),
        IsDecisive = true,
        DecisiveAction = action
    };

    /// <summary>
    /// Creates a fail-closed result that blocks the connection when analysis encounters an error.
    /// Prevents attackers from crafting payloads that crash parsers to bypass the filter.
    /// </summary>
    public static StageResult CreateFailClosed(SourceLayer source) => new()
    {
        Source = source,
        PageLikelihoodRatio = 1.0,
        ObjectEvidences = Array.Empty<ObjectEvidence>(),
        IsDecisive = true,
        DecisiveAction = ActionDirective.BlockConnection
    };
}

/// <summary>
/// Evidence about a single DOM element provided by a filtering stage.
/// The Decision Engine uses this to update the corresponding ObjectScore.
/// If no ObjectScore exists for this ElementId, one is created automatically.
/// </summary>
public readonly struct ObjectEvidence
{
    /// <summary>
    /// Unique identifier matching an ObjectScore in ScoringContext.
    /// </summary>
    public string ElementId { get; init; }

    /// <summary>
    /// HTML element type: "img", "video", "iframe".
    /// </summary>
    public string ElementType { get; init; }

    /// <summary>
    /// Likelihood Ratio for this specific object.
    /// LR > 1.0 = evidence toward danger.
    /// LR &lt; 1.0 = evidence toward safety.
    /// </summary>
    public double LikelihoodRatio { get; init; }

    /// <summary>
    /// True if this specific object's evidence is decisive (e.g., AI classified
    /// a single image with 99%+ confidence). Applies only to this object, not the page.
    /// </summary>
    public bool IsDecisive { get; init; }

    /// <summary>
    /// The action the decisive factor demands for THIS object.
    /// Can be Allow or RemoveNode/BlurNode.
    /// </summary>
    public ActionDirective? DecisiveAction { get; init; }

    /// <summary>
    /// URL of the resource (image src, video src), if available.
    /// </summary>
    public string? SourceUrl { get; init; }
}
