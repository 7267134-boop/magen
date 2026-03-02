namespace Magen.CoreService.Pipeline.Hil;

using System;
using System.Collections.Generic;
using Magen.CoreService.Pipeline.Models;

/// <summary>
/// Aggregates all sub-analyser evidences (text, image, link, video) into a
/// single page-level Likelihood Ratio and a consolidated list of per-object
/// evidences, ready for consumption by <see cref="HilStage"/> and the
/// <c>StatisticalDecisionEngine</c>.
///
/// <para><b>Global_Safety_Score</b>:
///   Computes the fractional area of the viewport occupied by "safe" elements
///   (those with LR ≤ 1.0 or no evidence at all).
///   Score = Σ(safe element areas) / Σ(all element areas)
///   This metric tells the decision engine how much of the visible page is
///   considered clean, even if individual objects are flagged.
/// </para>
/// </summary>
public sealed class HilAggregator
{
    private readonly HilConfiguration _config;

    public HilAggregator(HilConfiguration config)
    {
        _config = config ?? throw new ArgumentNullException(nameof(config));
    }

    /// <summary>
    /// Merges page-level LRs from all sub-analysers and produces the final
    /// HIL-stage <see cref="StageResult"/>.
    /// </summary>
    /// <param name="root">The parsed DOM tree root node.</param>
    /// <param name="textPageLR">Page-level LR from text analysis.</param>
    /// <param name="linkPageLR">Page-level LR from link analysis.</param>
    /// <param name="objectEvidences">All per-object evidences across all sub-analysers.</param>
    public StageResult Aggregate(
        DomNode root,
        double textPageLR,
        double linkPageLR,
        List<ObjectEvidence> objectEvidences)
    {
        // ── Merge page LRs multiplicatively ──────────────────────────
        // Each sub-analyser contributes independent evidence to the page level.
        double combinedPageLR = textPageLR * linkPageLR;

        // ── Compute Global_Safety_Score from DOM geometry ────────────
        double safetyScore = ComputeGlobalSafetyScore(root, objectEvidences);

        // If safety score is very high (>95% safe area) but page LR is marginally
        // elevated, pull the page LR back toward neutral — the page is mostly clean.
        if (safetyScore > 0.95 && combinedPageLR > 1.0 && combinedPageLR < 3.0)
        {
            combinedPageLR = Math.Sqrt(combinedPageLR); // dampen toward 1.0
        }

        // ── Filter object evidences: only keep flagged objects ────────
        var flaggedObjects = new List<ObjectEvidence>();
        foreach (var ev in objectEvidences)
        {
            if (ev.LikelihoodRatio > 1.0 + _config.AggregationFlagFloor)
                flaggedObjects.Add(ev);
        }

        // ── Check for any decisive evidence ──────────────────────────
        ObjectEvidence? decisiveEvidence = null;
        foreach (var ev in flaggedObjects)
        {
            if (ev.IsDecisive)
            {
                decisiveEvidence = ev;
                break;
            }
        }

        // ── Build StageResult ────────────────────────────────────────
        var result = new StageResult
        {
            PageLikelihoodRatio = combinedPageLR,
            ObjectEvidences = flaggedObjects
        };

        if (decisiveEvidence != null)
        {
            result.IsDecisive = true;
            result.DecisiveAction = decisiveEvidence.Value.DecisiveAction;
        }

        return result;
    }

    // ── Global Safety Score ───────────────────────────────────────────────

    /// <summary>
    /// Computes the fraction of total DOM area occupied by safe elements.
    /// Elements with no evidence or LR ≤ 1.0 are considered safe.
    /// </summary>
    private double ComputeGlobalSafetyScore(DomNode root, List<ObjectEvidence> evidences)
    {
        // Build a lookup of flagged element IDs → LR
        var flaggedLRs = new Dictionary<string, double>(StringComparer.Ordinal);
        foreach (var ev in evidences)
        {
            if (ev.LikelihoodRatio > 1.0)
            {
                // Keep the highest LR if multiple evidences for same element
                if (!flaggedLRs.TryGetValue(ev.ElementId, out double existing) ||
                    ev.LikelihoodRatio > existing)
                {
                    flaggedLRs[ev.ElementId] = ev.LikelihoodRatio;
                }
            }
        }

        // Walk the DOM tree and sum areas
        float totalArea = 0f;
        float safeArea = 0f;
        ComputeAreas(root, flaggedLRs, ref totalArea, ref safeArea);

        if (totalArea <= 0f)
            return 1.0; // no geometry → assume fully safe

        return safeArea / totalArea;
    }

    private static void ComputeAreas(
        DomNode node,
        Dictionary<string, double> flaggedLRs,
        ref float totalArea,
        ref float safeArea)
    {
        float area = node.Area;
        if (area > 0)
        {
            totalArea += area;
            if (!flaggedLRs.ContainsKey(node.Id))
                safeArea += area;
        }

        foreach (var child in node.Children)
            ComputeAreas(child, flaggedLRs, ref totalArea, ref safeArea);
    }
}
