namespace Magen.CoreService.Pipeline;

using Magen.CoreService.Pipeline.Models;

/// <summary>
/// Evaluates risk scores incrementally as the DOM travels through the Pipeline.
/// Responsible for Bayesian probability updates, dynamic threshold mapping, and Early Exit logic.
/// </summary>
public interface IDecisionEngine
{
    /// <summary>
    /// Evaluates if the current accumulated probability in the FCO crosses the dynamic threshold
    /// for immediate termination (Early Exit), bypassing further heavy processing (e.g., AI).
    /// </summary>
    /// <param name="context">The current state of the request.</param>
    /// <param name="currentProbability">The aggregated probability score.</param>
    /// <param name="source">The layer that just provided the updated score.</param>
    /// <returns>A UVDM if an Early Exit condition is met (Block); otherwise, null to continue processing.</returns>
    UnifiedVerdictDataModel? EvaluateEarlyExit(FilteringContextObject context, double currentProbability, SourceLayer source);

    /// <summary>
    /// Formulates the final verdict at the end of the Pipeline run, if an Early Exit was not triggered.
    /// </summary>
    UnifiedVerdictDataModel FinalizeVerdict(FilteringContextObject context, double finalProbability, SourceLayer source);
    
    /// <summary>
    /// Updates an existing probability using Bayesian inference given new evidence.
    /// </summary>
    double UpdateProbability(double priorProbability, double evidenceProbability);
}
