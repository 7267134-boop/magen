namespace Magen.Shared.Inspection.Models;

using System;
using Magen.Shared.Inspection;
using Magen.Shared.Inspection.Models;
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

    // ג”€ג”€ Page-Level Evidence ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// Likelihood Ratio for the page as a whole.
    /// LR &gt; 1.0 = evidence toward danger (e.g., domain in gray list ג†’ LR = 3.0)
    /// LR &lt; 1.0 = evidence toward safety (e.g., no suspicious keywords ג†’ LR = 0.3)
    /// LR = 1.0 = no information (neutral)
    /// </summary>
    public double PageLikelihoodRatio { get; init; }

    // ג”€ג”€ Object-Level Evidence ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// Per-element evidence. Each entry updates or creates an ObjectScore
    /// in the ScoringContext. Can be empty (e.g., DNS stage has no DOM knowledge).
    /// </summary>
    public IReadOnlyList<ObjectEvidence> ObjectEvidences { get; init; }

    // ג”€ג”€ Decisive Factor ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// True if this stage found a signal so strong that further analysis is unnecessary.
    /// </summary>
    public bool IsDecisive { get; init; }

    /// <summary>
    /// The action the decisive factor demands. Only meaningful when IsDecisive = true.
    /// </summary>
    public ActionDirective? DecisiveAction { get; init; }

    // ג”€ג”€ Factory Methods ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    public static StageResult Neutral(SourceLayer source) => new()
    {
        Source = source,
        PageLikelihoodRatio = 1.0,
        ObjectEvidences = Array.Empty<ObjectEvidence>(),
        IsDecisive = false
    };

    public static StageResult Decisive(SourceLayer source, ActionDirective action) => new()
    {
        Source = source,
        PageLikelihoodRatio = 1.0,
        ObjectEvidences = Array.Empty<ObjectEvidence>(),
        IsDecisive = true,
        DecisiveAction = action
    };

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
/// </summary>
public readonly struct ObjectEvidence
{
    public string ElementId { get; init; }
    public string ElementType { get; init; }
    public double LikelihoodRatio { get; init; }
    public bool IsDecisive { get; init; }
    public ActionDirective? DecisiveAction { get; init; }
    public string? SourceUrl { get; init; }
}

