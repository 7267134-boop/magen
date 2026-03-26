namespace Magen.Inspection.Pipeline;

using Magen.Inspection.Pipeline.Models;
using Magen.Shared.Inspection.Models;

/// <summary>
/// Applies stage evidence to the ScoringContext and makes early-exit/final decisions.
/// </summary>
internal interface IStatisticalDecisionEngine
{
    void ApplyStageResult(ScoringContext scoring, StageResult result);
    UnifiedVerdictDataModel? EvaluateDecision(ScoringContext scoring, FilteringContextObject context);
    UnifiedVerdictDataModel FinalizeVerdict(ScoringContext scoring, FilteringContextObject context);
}
