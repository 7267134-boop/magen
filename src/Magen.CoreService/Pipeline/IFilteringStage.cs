namespace Magen.CoreService.Pipeline;

using System.Threading;
using System.Threading.Tasks;
using Magen.CoreService.Pipeline.Models;

/// <summary>
/// Uniform interface for every filtering engine in the pipeline (DNS, HIL, AI).
/// Each stage receives the current scoring state and HTML payload, performs its
/// analysis, and returns a StageResult containing evidence (Likelihood Ratios)
/// and/or decisive factors.
///
/// Design principle: stages report EVIDENCE, not DECISIONS.
/// The IStatisticalDecisionEngine applies evidence and makes decisions.
/// Exception: Decisive Factors bypass normal probability flow.
///
/// Stages are executed in Priority order (lower = first):
///   DNS (10) → HIL (20) → AI (30)
/// </summary>
public interface IFilteringStage
{
    /// <summary>
    /// Human-readable name for logging (e.g., "DNS Reputation", "HIL Scanner", "AI Vision").
    /// </summary>
    string StageName { get; }

    /// <summary>
    /// The source layer identifier for this stage.
    /// </summary>
    SourceLayer Source { get; }

    /// <summary>
    /// Execution priority — lower values run first.
    /// DNS = 10, HIL = 20, AI = 30. Gaps allow future insertion.
    /// </summary>
    int Priority { get; }

    /// <summary>
    /// Executes the stage's analysis on the HTML payload.
    /// 
    /// Receives:
    ///   - context: request identity (PID, URL, headless status)
    ///   - scoring: current dual-track scoring state (read — do NOT modify directly)
    ///   - rawHtml: the full HTML payload for text/pattern analysis
    ///   - ct: cancellation token
    ///
    /// Returns:
    ///   StageResult with page-level LR, object-level evidences, and/or decisive factor.
    ///   The Decision Engine will apply these results to the ScoringContext.
    /// </summary>
    Task<StageResult> AnalyzeAsync(
        FilteringContextObject context,
        ScoringContext scoring,
        string rawHtml,
        CancellationToken ct);
}
