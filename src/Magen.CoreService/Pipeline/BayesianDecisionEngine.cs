namespace Magen.CoreService.Pipeline;

using System;
using Microsoft.Extensions.Logging;
using Magen.CoreService.Pipeline.Models;

/// <summary>
/// The mathematical heart of the pipeline.
/// Implements Bayesian probability updates and Dynamic Threshold Mapping to provide
/// O(1) complexity Early Exit logic when thresholds are breached.
/// </summary>
public class BayesianDecisionEngine : IDecisionEngine
{
    private readonly ILogger<BayesianDecisionEngine> _logger;

    // Thresholds: Above CriticalThreshold -> BLOCK immediately
    private const double CriticalThresholdDefault = 0.85;
    private const double CriticalThresholdHeadless = 0.70; // Headless background tasks get less leniency

    public BayesianDecisionEngine(ILogger<BayesianDecisionEngine> logger)
    {
        _logger = logger;
    }

    public UnifiedVerdictDataModel? EvaluateEarlyExit(FilteringContextObject context, double currentProbability, SourceLayer source)
    {
        double dynamicThreshold = context.IsHeadless ? CriticalThresholdHeadless : CriticalThresholdDefault;

        if (currentProbability >= dynamicThreshold)
        {
            _logger.LogWarning("[DecisionEngine] EARLY EXIT triggered! Probability {Prob:P2} >= Threshold {Thresh:P2}. Source: {Source}", 
                currentProbability, dynamicThreshold, source);
            
            byte severity = CalculateSeverityMap(currentProbability);
            return UnifiedVerdictDataModel.CreateBlock(context.RequestId, source, currentProbability, severity);
        }

        return null; // Continue pipeline processing
    }

    public UnifiedVerdictDataModel FinalizeVerdict(FilteringContextObject context, double finalProbability, SourceLayer source)
    {
        double dynamicThreshold = context.IsHeadless ? CriticalThresholdHeadless : CriticalThresholdDefault;

        // At the very end of the pipeline, if we crossed the threshold, block it.
        if (finalProbability >= dynamicThreshold)
        {
            byte severity = CalculateSeverityMap(finalProbability);
            return UnifiedVerdictDataModel.CreateBlock(context.RequestId, source, finalProbability, severity);
        }

        // If it survived all AI and HIL without crossing the threshold, allow it.
        return UnifiedVerdictDataModel.CreateAllow(context.RequestId, source, finalProbability);
    }

    /// <summary>
    /// Applies Bayes' Theorem to update the probability of a threat given new evidence.
    /// P(Threat | Evidence) = (P(Evidence | Threat) * P(Threat)) / P(Evidence)
    /// Simplified binary update assuming independent evidence sources.
    /// </summary>
    public double UpdateProbability(double priorProbability, double evidenceProbability)
    {
        // Prevent DivideByZero and edge case NaNs
        priorProbability = Math.Clamp(priorProbability, 0.001, 0.999);
        evidenceProbability = Math.Clamp(evidenceProbability, 0.001, 0.999);

        // Bayesian probability update (odds form)
        double priorOdds = priorProbability / (1.0 - priorProbability);
        double evidenceOdds = evidenceProbability / (1.0 - evidenceProbability);
        
        double posteriorOdds = priorOdds * evidenceOdds;

        // Convert back to probability
        double posteriorProbability = posteriorOdds / (1.0 + posteriorOdds);
        
        return posteriorProbability;
    }

    /// <summary>
    /// Maps a probability score (0.0 to 1.0) to a severity level (1-10).
    /// </summary>
    private static byte CalculateSeverityMap(double probability)
    {
        int scaled = (int)(probability * 10);
        return (byte)Math.Clamp(scaled, 1, 10);
    }
}
