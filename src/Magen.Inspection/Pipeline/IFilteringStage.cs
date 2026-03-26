namespace Magen.Inspection.Pipeline;

using System.Threading;
using System.Threading.Tasks;
using Magen.Shared.Inspection.Models;

/// <summary>
/// Uniform interface for every filtering engine in the pipeline (DNS, HIL, AI).
/// Stages report EVIDENCE, not DECISIONS.
/// </summary>
internal interface IFilteringStage
{
    string StageName { get; }
    SourceLayer Source { get; }
    int Priority { get; }

    Task<StageResult> AnalyzeAsync(
        FilteringContextObject context,
        ScoringContext scoring,
        string rawHtml,
        CancellationToken ct);
}
