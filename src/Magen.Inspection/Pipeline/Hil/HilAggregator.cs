namespace Magen.Inspection.Pipeline.Hil;

using System;
using Magen.Shared.Inspection;
using Magen.Shared.Inspection.Models;
using System.Collections.Generic;
using Magen.Shared.Inspection.Models;

/// <summary>
/// Aggregates all channel evidences into a single page-level Likelihood
/// Ratio and a consolidated list of per-object evidences, ready for
/// consumption by <see cref="HilStage"/> and the
/// <c>StatisticalDecisionEngine</c>.
///
/// <para><b>Dual-Track Evidence</b>:
///   The aggregator preserves BOTH danger evidence (LR &gt; 1.0) and
///   safety evidence (LR &lt; 1.0).  Safety evidence drives early ALLOW
///   exits via the decision engine's threshold checks, while danger
///   evidence drives early BLOCK exits.  Neutral evidence (LR ג‰ˆ 1.0)
///   is filtered out as uninformative.
/// </para>
///
/// <para><b>Multi-Channel Merge</b>:
///   Accepts an arbitrary number of <see cref="ChannelAnalysisResult"/>
///   objects (one per channel) and combines them multiplicatively:
///   <c>combinedPageLR = גˆ channelLR_i</c>
///   This means safety evidence (LR &lt; 1) from one channel can pull the
///   combined LR below 1.0, accelerating an early ALLOW decision.
/// </para>
///
/// <para><b>Global_Safety_Score</b>:
///   Computes the fractional area of the viewport occupied by "safe" elements
///   (those with LR ג‰₪ 1.0 or no evidence at all).
///   Score = ־£(safe element areas) / ־£(all element areas)
/// </para>
///
/// <para><b>Safety Dampening</b>:
///   If safety score &gt; 95% but page LR is marginally elevated (1.0ג€“3.0),
///   the page LR is dampened toward neutral (גˆLR), because the page is
///   mostly clean.
/// </para>
/// </summary>
internal sealed class HilAggregator
{
    private readonly HilConfiguration _config;

    public HilAggregator(HilConfiguration config)
    {
        _config = config ?? throw new ArgumentNullException(nameof(config));
    }

    /// <summary>
    /// Merges results from all HIL channels into a single
    /// <see cref="StageResult"/>.
    ///
    /// Both positive (safety, LR &lt; 1) and negative (danger, LR &gt; 1)
    /// object evidences are preserved and forwarded to the
    /// <c>StatisticalDecisionEngine</c> for Bayesian Log-Odds update.
    /// </summary>
    /// <param name="root">The parsed DOM tree root node.</param>
    /// <param name="channelResults">Results from each channel.</param>
    public StageResult Aggregate(
        DomNode root,
        IReadOnlyList<ChannelAnalysisResult> channelResults)
    {
        // ג”€ג”€ Merge page LRs multiplicatively ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        // Safety evidence (LR < 1) from any channel pulls the combined
        // LR down, enabling early ALLOW.  Danger evidence (LR > 1)
        // pushes it up, enabling early BLOCK.
        double combinedPageLR = 1.0;
        var allEvidences = new List<ObjectEvidence>();

        foreach (var result in channelResults)
        {
            combinedPageLR *= result.PageLikelihoodRatio;
            allEvidences.AddRange(result.ObjectEvidences);
        }

        // ג”€ג”€ Compute Global_Safety_Score from DOM geometry ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        double safetyScore = ComputeGlobalSafetyScore(root, allEvidences);

        // If safety score is very high (>95% safe area) but page LR is marginally
        // elevated, pull the page LR back toward neutral ג€” the page is mostly clean.
        if (safetyScore > 0.95 && combinedPageLR > 1.0 && combinedPageLR < 3.0)
        {
            combinedPageLR = Math.Sqrt(combinedPageLR); // dampen toward 1.0
        }

        // ג”€ג”€ Filter: keep ALL non-neutral object evidences ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        // Both danger (LR > 1) and safety (LR < 1) evidences are
        // forwarded to the StatisticalDecisionEngine.  Only truly
        // neutral evidences (LR ג‰ˆ 1.0) are discarded.
        var significantObjects = new List<ObjectEvidence>();
        foreach (var ev in allEvidences)
        {
            bool isDanger = ev.LikelihoodRatio > 1.0 + _config.AggregationFlagFloor;
            bool isSafety = ev.LikelihoodRatio < 1.0 - _config.AggregationFlagFloor;
            if (isDanger || isSafety || ev.IsDecisive)
                significantObjects.Add(ev);
        }

        // ג”€ג”€ Check for any decisive evidence ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        ObjectEvidence? decisiveEvidence = null;
        foreach (var ev in significantObjects)
        {
            if (ev.IsDecisive)
            {
                decisiveEvidence = ev;
                break;
            }
        }

        // ג”€ג”€ Build StageResult ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        // Only page-level decisive factors (BlockConnection/Allow) are stage-decisive.
        // Object-level actions (BlurNode/RemoveNode) are NOT stage-decisive ג€” they
        // should not cause the entire TCP connection to be dropped.
        if (decisiveEvidence != null && 
            (decisiveEvidence.Value.DecisiveAction == ActionDirective.BlockConnection ||
             decisiveEvidence.Value.DecisiveAction == ActionDirective.Allow))
        {
            return new StageResult
            {
                PageLikelihoodRatio = combinedPageLR,
                ObjectEvidences = significantObjects,
                IsDecisive = true,
                DecisiveAction = decisiveEvidence.Value.DecisiveAction
            };
        }

        return new StageResult
        {
            PageLikelihoodRatio = combinedPageLR,
            ObjectEvidences = significantObjects
        };
    }

    // ג”€ג”€ Global Safety Score ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// Computes the fraction of total DOM area occupied by safe elements.
    /// Elements with no evidence or LR ג‰₪ 1.0 are considered safe.
    /// </summary>
    private double ComputeGlobalSafetyScore(DomNode root, List<ObjectEvidence> evidences)
    {
        var flaggedLRs = new Dictionary<string, double>(StringComparer.Ordinal);
        foreach (var ev in evidences)
        {
            if (ev.LikelihoodRatio > 1.0)
            {
                if (!flaggedLRs.TryGetValue(ev.ElementId, out double existing) ||
                    ev.LikelihoodRatio > existing)
                {
                    flaggedLRs[ev.ElementId] = ev.LikelihoodRatio;
                }
            }
        }

        float totalArea = 0f;
        float safeArea = 0f;
        ComputeAreas(root, flaggedLRs, ref totalArea, ref safeArea);

        if (totalArea <= 0f)
            return 1.0; // no geometry ג†’ assume fully safe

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

