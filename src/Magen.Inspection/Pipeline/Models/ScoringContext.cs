namespace Magen.Inspection.Pipeline.Models;

using System;
using Magen.Shared.Inspection;
using Magen.Shared.Inspection.Models;
using System.Collections.Generic;
using Magen.Shared.Inspection.Models;

/// <summary>
/// Dual-track scoring state that flows through the filtering pipeline.
/// Maintains two independent probability tracks:
///   - Page-Level: overall site risk (is this domain/content dangerous?)
///   - Object-Level: per-element risk (is THIS image/video inappropriate?)
///
/// Uses Log-Odds internally for numerical stability:
///   logOdds = log(p / (1-p))
///   Update: logOdds += log(LikelihoodRatio)
///   Read:   probability = sigmoid(logOdds)
///
/// Log-Odds avoids floating-point underflow when multiplying many small
/// probabilities, and reduces Bayesian update to a single addition (1 clock cycle).
/// </summary>
internal sealed class ScoringContext
{
    // ג”€ג”€ Page-Level Track ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
    
    /// <summary>
    /// Accumulated log-odds for overall page risk.
    /// Positive = more likely dangerous, Negative = more likely safe.
    /// </summary>
    public double PageLogOdds { get; set; }

    /// <summary>
    /// Converts PageLogOdds to a human-readable probability in [0, 1].
    /// </summary>
    public double PageProbability => Sigmoid(PageLogOdds);

    // ג”€ג”€ Object-Level Track ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// Per-element mismatch scores. Key = element identifier (img src hash, XPath, data-magen-id).
    /// This dictionary grows dynamically as filtering stages discover new elements ג€”
    /// DNS discovers nothing, HIL discovers text-based elements, AI discovers visual elements.
    /// </summary>
    public Dictionary<string, ObjectScore> ObjectScores { get; } = new(StringComparer.OrdinalIgnoreCase);

    // ג”€ג”€ Decisive Factor State ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// Set to true when any stage returns a decisive factor (whitelist/blacklist hit,
    /// malware signature, 99%+ AI confidence). Stops further pipeline processing.
    /// </summary>
    public bool DecisiveFactorHit { get; set; }

    /// <summary>
    /// The stage that triggered the decisive factor.
    /// </summary>
    public SourceLayer? DecisiveSource { get; set; }

    /// <summary>
    /// The action dictated by the decisive factor (Allow or BlockConnection).
    /// Decisive factors are always whole-page decisions.
    /// </summary>
    public ActionDirective? DecisiveAction { get; set; }

    // ג”€ג”€ Stage Tracking ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// Tracks which filtering stages have completed, enabling the engine
    /// to verify that all stages ran before issuing a final verdict.
    /// </summary>
    public StageCompletionFlags CompletedStages { get; set; }

    // ג”€ג”€ Factory ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// Creates a new ScoringContext with an initial prior probability.
    /// Clamps to (0.001, 0.999) to prevent log(0) or log(infinity).
    /// </summary>
    public static ScoringContext Create(double priorProbability)
    {
        double clamped = Math.Clamp(priorProbability, 0.001, 0.999);
        return new ScoringContext
        {
            PageLogOdds = Math.Log(clamped / (1.0 - clamped))
        };
    }

    // ג”€ג”€ Math Utilities ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// Sigmoid function: converts log-odds ג†’ probability.
    /// ֿƒ(x) = 1 / (1 + e^(-x))
    /// </summary>
    public static double Sigmoid(double logOdds)
    {
        if (logOdds > 20.0) return 0.999;   // Prevent overflow
        if (logOdds < -20.0) return 0.001;   // Prevent underflow
        return 1.0 / (1.0 + Math.Exp(-logOdds));
    }
}

/// <summary>
/// Tracks which filtering stages have executed. Flags allow combination.
/// </summary>
[Flags]
internal enum StageCompletionFlags : byte
{
    None = 0,
    Dns  = 1,
    Hil  = 2,
    Ai   = 4,
    All  = Dns | Hil | Ai
}

/// <summary>
/// Mismatch score for a single DOM element (image, video, iframe).
/// Maintained independently of the page-level score so that a clean page
/// with one bad image can be handled surgically.
/// </summary>
internal sealed class ObjectScore
{
    /// <summary>
    /// Unique identifier for this element within the page.
    /// Can be an img src hash, XPath, or data-magen-id attribute.
    /// </summary>
    public string ElementId { get; init; } = string.Empty;

    /// <summary>
    /// HTML tag type: "img", "video", "iframe", "object".
    /// Used by the Active Filtering Module to select the correct enforcement.
    /// </summary>
    public string ElementType { get; init; } = string.Empty;

    /// <summary>
    /// Accumulated log-odds for this specific element's risk.
    /// </summary>
    public double LogOdds { get; set; }

    /// <summary>
    /// Converts LogOdds to a human-readable probability in [0, 1].
    /// </summary>
    public double Probability => ScoringContext.Sigmoid(LogOdds);

    /// <summary>
    /// The URL of the resource (e.g., image src), if available.
    /// </summary>
    public string? SourceUrl { get; set; }

    /// <summary>
    /// The last filtering stage that updated this score.
    /// </summary>
    public SourceLayer LastUpdatedBy { get; set; }

    /// <summary>
    /// The intended surgical action for this object (BlurNode vs RemoveNode),
    /// set when a per-object decisive factor is applied. Null means no specific
    /// action was requested ג€” default to RemoveNode at finalization.
    /// </summary>
    public ActionDirective? IntendedAction { get; set; }
}

