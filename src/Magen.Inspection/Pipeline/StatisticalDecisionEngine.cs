namespace Magen.Inspection.Pipeline;

using System;
using Magen.Shared.Inspection;
using Magen.Shared.Inspection.Models;
using System.Collections.Generic;
using System.Linq;
using Microsoft.Extensions.Logging;
using Magen.Shared.Inspection.Models;

/// <summary>
/// The mathematical brain of the Magen filtering pipeline.
///
/// Implements dual-track Bayesian scoring using Log-Odds for numerical stability:
///   - Page-Level: overall site risk
///   - Object-Level: per-element risk (images, videos, iframes)
///
/// Three symmetric decision paths (both Allow and Block):
///   1. Decisive Factor ג†’ immediate exit (whitelist/blacklist, malware signature)
///   2. Certainty Threshold ג†’ early exit when probability crosses Allow or Block threshold
///   3. End-of-Funnel ג†’ forced final verdict after all stages (including surgical mixed verdicts)
///
/// Purpose: Consolidates arbitrary Risk/Safe evidences from independent plugins 
/// into a mathematically sound, unified probability score.
/// 
/// Dependencies:
///   - FilteringThresholds (options/config)
/// 
/// Performance: all math is addition on FP64 (~1ns per update). 50 objects ֳ— 3 stages = ~150ns.
/// </summary>
internal sealed class StatisticalDecisionEngine : IStatisticalDecisionEngine
{
    private readonly ILogger<StatisticalDecisionEngine> _logger;
    private readonly FilteringThresholds _thresholds;

    public StatisticalDecisionEngine(
        ILogger<StatisticalDecisionEngine> logger,
        FilteringThresholds thresholds)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _thresholds = thresholds ?? throw new ArgumentNullException(nameof(thresholds));
    }

    // ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•
    //  APPLY STAGE RESULT ג€” Bayesian Log-Odds Update
    // ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•

    /// <summary>
    /// Updates the internal Bayesian Context with the evidence from a completed stage.
    /// 
    /// Inputs:
    ///   - scoring: The active tracking session for this request.
    ///   - result: The Likelihood Ratios returned by the completed Stage.
    /// Side Effects: Modifies the `scoring` object's LogOdds values (Page and Object level).
    /// </summary>
    public void ApplyStageResult(ScoringContext scoring, StageResult result)
    {
        // ג”€ג”€ Handle Decisive Factor ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        if (result.IsDecisive)
        {
            scoring.DecisiveFactorHit = true;
            scoring.DecisiveSource = result.Source;
            scoring.DecisiveAction = result.DecisiveAction;

            _logger.LogWarning(
                "[DecisionEngine] DECISIVE FACTOR from {Source}: {Action}",
                result.Source, result.DecisiveAction);
            return; // No probability update needed ג€” decision is absolute
        }

        // ג”€ג”€ Page-Level Bayesian Update ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        if (result.PageLikelihoodRatio > 0.0 && Math.Abs(result.PageLikelihoodRatio - 1.0) > 1e-9)
        {
            double dampedLR = ApplyDamping(result.PageLikelihoodRatio);
            scoring.PageLogOdds += Math.Log(dampedLR);

            _logger.LogTrace(
                "[DecisionEngine] Page update from {Source}: LR={LR:F3} ג†’ PageProb={Prob:P2}",
                result.Source, dampedLR, scoring.PageProbability);
        }

        // ג”€ג”€ Object-Level Bayesian Updates ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        if (result.ObjectEvidences != null)
        {
            foreach (var evidence in result.ObjectEvidences)
            {
                // Handle per-object decisive factors
                if (evidence.IsDecisive)
                {
                    var objScore = GetOrCreateObjectScore(scoring, evidence);
                    // Push log-odds to extreme value to reflect decisive confidence
                    objScore.LogOdds = evidence.DecisiveAction == ActionDirective.Allow ? -15.0 : 15.0;
                    objScore.LastUpdatedBy = result.Source;
                    // Preserve the intended action (BlurNode vs RemoveNode) for end-to-end enforcement
                    if (evidence.DecisiveAction == ActionDirective.BlurNode || evidence.DecisiveAction == ActionDirective.RemoveNode)
                        objScore.IntendedAction = evidence.DecisiveAction;
                    continue;
                }

                // Standard Bayesian update for this object
                if (Math.Abs(evidence.LikelihoodRatio - 1.0) > 1e-9 && evidence.LikelihoodRatio > 0.0)
                {
                    var objScore = GetOrCreateObjectScore(scoring, evidence);
                    double dampedLR = ApplyDamping(evidence.LikelihoodRatio);
                    objScore.LogOdds += Math.Log(dampedLR);
                    objScore.LastUpdatedBy = result.Source;
                }
            }
        }
    }

    // ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•
    //  EVALUATE DECISION ג€” Check if we can exit early
    // ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•

    /// <summary>
    /// Checks the current accumulated log-odds against configured thresholds to see 
    /// if an early terminal decision can be reached to save CPU time.
    /// 
    /// Inputs:
    ///   - scoring: The active tracking session.
    ///   - context: Request context metadata.
    /// Returns: A terminal UVDM verdict if threshold crossed; null if still uncertain.
    /// </summary>
    public UnifiedVerdictDataModel? EvaluateDecision(
        ScoringContext scoring,
        FilteringContextObject context)
    {
        // ג”€ג”€ Path 1: Decisive Factor ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        if (scoring.DecisiveFactorHit && scoring.DecisiveAction.HasValue)
        {
            byte severity = scoring.DecisiveAction == ActionDirective.BlockConnection
                ? (byte)10  // Decisive block = maximum severity
                : (byte)1;  // Decisive allow = minimum severity

            _logger.LogWarning(
                "[DecisionEngine] DECISIVE EXIT: {Action} from {Source}",
                scoring.DecisiveAction, scoring.DecisiveSource);

            return scoring.DecisiveAction == ActionDirective.Allow
                ? UnifiedVerdictDataModel.CreateAllow(context.RequestId, scoring.DecisiveSource ?? SourceLayer.None, scoring.PageProbability)
                : UnifiedVerdictDataModel.CreateBlock(context.RequestId, scoring.DecisiveSource ?? SourceLayer.None, scoring.PageProbability, severity);
        }

        // ג”€ג”€ Path 2: Certainty Threshold (symmetric) ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        double pageProb = scoring.PageProbability;
        double blockThreshold = _thresholds.GetPageBlockThreshold(context.IsHeadless);
        double allowThreshold = _thresholds.GetPageAllowThreshold(context.IsHeadless);

        // Check ALLOW threshold (page is very likely safe)
        if (pageProb <= allowThreshold)
        {
            // Fix #11: Ensure we don't Early Allow if there are decisive/blocked objects
            bool hasBlockedObjects = scoring.ObjectScores.Values.Any(o => o.Probability >= _thresholds.ObjectBlockThreshold);
            if (!hasBlockedObjects)
            {
                _logger.LogInformation(
                    "[DecisionEngine] EARLY ALLOW: PageProb={Prob:P2} <= AllowThreshold={Thresh:P2}",
                    pageProb, allowThreshold);

                return UnifiedVerdictDataModel.CreateAllow(
                    context.RequestId, SourceLayer.None, pageProb);
            }
        }

        // Check BLOCK threshold (page is very likely dangerous)
        if (pageProb >= blockThreshold)
        {
            byte severity = CalculateSeverity(pageProb);
            _logger.LogWarning(
                "[DecisionEngine] EARLY BLOCK: PageProb={Prob:P2} >= BlockThreshold={Thresh:P2}",
                pageProb, blockThreshold);

            return UnifiedVerdictDataModel.CreateBlock(
                context.RequestId, SourceLayer.None, pageProb, severity);
        }

        // ג”€ג”€ Uncertainty zone ג€” need more evidence ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        return null;
    }

    // ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•
    //  FINALIZE VERDICT ג€” End-of-funnel forced decision
    // ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•

    /// <summary>
    /// Forces a final verdict when all stages are exhausted.
    /// Handles mixed edge cases (e.g., Safe page but 3 blocked images).
    /// 
    /// Inputs:
    ///   - scoring: The finalized Tracking session.
    ///   - context: Request context metadata.
    /// Returns: A complete UVDM representing Block, Allow, or Surgical modification.
    /// </summary>
    public UnifiedVerdictDataModel FinalizeVerdict(
        ScoringContext scoring,
        FilteringContextObject context)
    {
        double pageProb = scoring.PageProbability;
        double blockThreshold = _thresholds.GetPageBlockThreshold(context.IsHeadless);
        double allowThreshold = _thresholds.GetPageAllowThreshold(context.IsHeadless);

        // ג”€ג”€ CASE B: Page is dangerous ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        if (pageProb >= blockThreshold)
        {
            return UnifiedVerdictDataModel.CreateBlock(
                context.RequestId, SourceLayer.AiModel, pageProb, CalculateSeverity(pageProb));
        }

        // ג”€ג”€ CASE A / C / D: Page is allowed or borderline ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        // Collect objects that need surgical action
        var objectVerdicts = new Dictionary<string, ActionDirective>();
        foreach (var kvp in scoring.ObjectScores)
        {
            double objProb = kvp.Value.Probability;
            if (objProb >= _thresholds.ObjectBlockThreshold)
            {
                // Preserve the object's actual intended action (e.g., BlurNode from ImageAnalyzer)
                // instead of forcing RemoveNode for all.
                ActionDirective objAction = kvp.Value.IntendedAction ?? ActionDirective.RemoveNode;
                objectVerdicts[kvp.Key] = objAction;
            }
        }

        // ג”€ג”€ CASE A: Page safe, all objects safe ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        if (pageProb <= allowThreshold && objectVerdicts.Count == 0)
        {
            return UnifiedVerdictDataModel.CreateAllow(
                context.RequestId, SourceLayer.AiModel, pageProb);
        }

        // ג”€ג”€ CASE C: Page safe, some objects blocked (surgical) ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        if (pageProb <= allowThreshold && objectVerdicts.Count > 0)
        {
            _logger.LogWarning(
                "[DecisionEngine] SURGICAL: Page allowed, {Count} objects blocked.",
                objectVerdicts.Count);

            return UnifiedVerdictDataModel.CreateSurgical(
                context.RequestId, SourceLayer.AiModel, pageProb, objectVerdicts);
        }

        // ג”€ג”€ CASE D: Borderline ג€” apply user policy ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        _logger.LogInformation(
            "[DecisionEngine] BORDERLINE: PageProb={Prob:P2}. Policy={Policy}",
            pageProb, _thresholds.DefaultBorderlinePolicy);

        return _thresholds.DefaultBorderlinePolicy switch
        {
            BorderlinePolicy.Block => UnifiedVerdictDataModel.CreateBlock(
                context.RequestId, SourceLayer.AiModel, pageProb, CalculateSeverity(pageProb)),

            BorderlinePolicy.Allow => UnifiedVerdictDataModel.CreateAllow(
                context.RequestId, SourceLayer.AiModel, pageProb),

            // AllowWithFlag ג€” allow but with elevated severity for logging
            _ => objectVerdicts.Count > 0
                ? UnifiedVerdictDataModel.CreateSurgical(
                    context.RequestId, SourceLayer.AiModel, pageProb, objectVerdicts)
                : UnifiedVerdictDataModel.CreateAllow(
                    context.RequestId, SourceLayer.AiModel, pageProb)
        };
    }

    // ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•
    //  PRIVATE UTILITIES
    // ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•

    /// <summary>
    /// Gets an existing ObjectScore or creates a new one for this element.
    /// New objects start with neutral log-odds (0.0 = 50% probability).
    /// </summary>
    private static ObjectScore GetOrCreateObjectScore(ScoringContext scoring, ObjectEvidence evidence)
    {
        if (!scoring.ObjectScores.TryGetValue(evidence.ElementId, out var objScore))
        {
            objScore = new ObjectScore
            {
                ElementId = evidence.ElementId,
                ElementType = evidence.ElementType,
                LogOdds = 0.0, // Neutral prior for newly discovered objects
                SourceUrl = evidence.SourceUrl
            };
            scoring.ObjectScores[evidence.ElementId] = objScore;
        }

        // Update SourceUrl if not set (first stage to discover it wins)
        if (objScore.SourceUrl == null && evidence.SourceUrl != null)
            objScore.SourceUrl = evidence.SourceUrl;

        return objScore;
    }

    /// <summary>
    /// Applies the damping factor to a Likelihood Ratio to compensate
    /// for correlated evidence between stages.
    /// effectiveLR = LR^dampingFactor
    /// </summary>
    private double ApplyDamping(double likelihoodRatio)
    {
        if (Math.Abs(_thresholds.DampingFactor - 1.0) < 1e-9)
            return likelihoodRatio; // No damping ג€” fast path

        return Math.Pow(likelihoodRatio, _thresholds.DampingFactor);
    }

    /// <summary>
    /// Maps a probability score (0.0 to 1.0) to a severity level (1-10).
    /// </summary>
    private static byte CalculateSeverity(double probability)
    {
        int scaled = (int)(probability * 10);
        return (byte)Math.Clamp(scaled, 1, 10);
    }
}

