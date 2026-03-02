namespace Magen.CoreService.Pipeline;

using Magen.CoreService.Pipeline.Models;

/// <summary>
/// The mathematical brain of the pipeline.
/// Consumes StageResults, applies Bayesian log-odds updates to the ScoringContext,
/// and evaluates whether sufficient certainty exists to make a decision.
///
/// Three decision paths (all symmetric — can result in ALLOW or BLOCK):
///   1. Decisive Factor: stage returns unambiguous signal → immediate exit
///   2. Certainty Threshold: accumulated probability crosses Allow or Block threshold → early exit
///   3. End-of-Funnel: all stages complete → forced final verdict (including mixed/surgical)
/// </summary>
public interface IStatisticalDecisionEngine
{
    /// <summary>
    /// Applies a StageResult's evidence to the ScoringContext.
    /// Updates PageLogOdds with the page LR, and each affected ObjectScore
    /// with per-object LRs. Creates new ObjectScores for newly discovered elements.
    /// Applies damping factor to compensate for correlated evidence between stages.
    /// </summary>
    void ApplyStageResult(ScoringContext scoring, StageResult result);

    /// <summary>
    /// Evaluates whether the current scoring state provides enough certainty
    /// to make a decision without running further stages.
    ///
    /// Checks (in order):
    ///   1. Was a Decisive Factor set? → return its verdict
    ///   2. PageProbability below AllowThreshold? → ALLOW early exit
    ///   3. PageProbability above BlockThreshold? → BLOCK early exit
    ///   4. Otherwise → return null (continue pipeline)
    /// </summary>
    /// <returns>
    /// A verdict if a decision can be made now; null if more evidence is needed.
    /// </returns>
    UnifiedVerdictDataModel? EvaluateDecision(
        ScoringContext scoring,
        FilteringContextObject context);

    /// <summary>
    /// Called after ALL stages have completed. MUST return a final verdict.
    /// Handles four cases:
    ///   A. Page safe, all objects safe → Allow
    ///   B. Page dangerous → Block connection
    ///   C. Page safe, some objects dangerous → Allow + surgical per-object actions
    ///   D. Borderline → apply user's BorderlinePolicy (Block/AllowWithFlag/Allow)
    /// </summary>
    UnifiedVerdictDataModel FinalizeVerdict(
        ScoringContext scoring,
        FilteringContextObject context);
}
