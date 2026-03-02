namespace Magen.CoreService.Pipeline.Hil.Text;

using System;
using System.Collections.Generic;
using Microsoft.Extensions.Logging;
using Magen.CoreService.Pipeline.Models;

/// <summary>
/// Orchestrates the two text-analysis algorithms (Aho-Corasick pattern
/// matching and Multinomial Naive Bayes classification) over every text
/// node in the DOM tree.
///
/// <para><b>Flow</b>:
///   1. Collect all <see cref="DomNode"/>s that carry text content.
///   2. Run Aho-Corasick → blacklisted patterns → high–LR object evidence.
///   3. Run NBC on each text block → per-category probability → page-level LR.
///   4. Return aggregated page LR + per-object evidences.
/// </para>
/// </summary>
public sealed class TextAnalyzer
{
    private readonly ILogger<TextAnalyzer> _logger;
    private readonly AhoCorasickMatcher _acMatcher;
    private readonly NaiveBayesClassifier _nbClassifier;
    private readonly HilConfiguration _config;

    public TextAnalyzer(
        ILogger<TextAnalyzer> logger,
        AhoCorasickMatcher acMatcher,
        NaiveBayesClassifier nbClassifier,
        HilConfiguration config)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _acMatcher = acMatcher;
        _nbClassifier = nbClassifier;
        _config = config;
    }

    /// <summary>
    /// Analyses all text nodes in <paramref name="root"/> and returns a
    /// page-level Likelihood Ratio together with per-object evidences for
    /// any flagged text blocks.
    /// </summary>
    public TextAnalysisResult Analyze(DomNode root)
    {
        var textNodes = new List<DomNode>();
        CollectTextNodes(root, textNodes);

        double pageLR = 1.0; // neutral
        var objectEvidences = new List<ObjectEvidence>();

        foreach (var node in textNodes)
        {
            if (string.IsNullOrWhiteSpace(node.TextContent))
                continue;

            string text = node.TextContent!;

            // ── Step 1: Aho-Corasick blacklist scan ──────────────────
            if (_acMatcher.IsReady)
            {
                var matches = _acMatcher.Search(text.AsSpan());
                if (matches.Count > 0)
                {
                    _logger.LogTrace("[HIL-Text] AC matched {Count} patterns in node {Id}",
                        matches.Count, node.Id);

                    // Each matched node gets a strong evidence push.
                    double lr = _config.AcMatchLikelihoodRatio;
                    // Multiple matches in the same node compound evidence slightly.
                    double compoundLR = Math.Pow(lr, Math.Min(matches.Count, _config.AcMaxCompoundMatches));

                    objectEvidences.Add(new ObjectEvidence
                    {
                        ElementId = node.Id,
                        ElementType = node.Tag,
                        LikelihoodRatio = compoundLR,
                        IsDecisive = false
                    });

                    // Also push the page LR upward.
                    pageLR *= Math.Pow(compoundLR, _config.AcToPageDampeningExponent);
                }
            }

            // ── Step 2: Naive Bayes classification ───────────────────
            if (_nbClassifier.IsReady)
            {
                var (category, probability) = _nbClassifier.Classify(text);

                if (category != ContentCategory.Safe && probability > _config.NbcNeutralFloor)
                {
                    _logger.LogTrace(
                        "[HIL-Text] NBC classified node {Id} as {Cat} (p={Prob:F3})",
                        node.Id, category, probability);

                    // Convert probability → Likelihood Ratio
                    // LR = P(danger) / P(safe) ≈ p / (1 - p)
                    double lr = probability / (1.0 - Math.Min(probability, 0.999));

                    objectEvidences.Add(new ObjectEvidence
                    {
                        ElementId = node.Id,
                        ElementType = node.Tag,
                        LikelihoodRatio = lr,
                        IsDecisive = false
                    });

                    pageLR *= Math.Pow(lr, _config.NbcToPageDampeningExponent);
                }
            }
        }

        _logger.LogTrace("[HIL-Text] Done — PageLR={LR:F3}, Evidences={Count}",
            pageLR, objectEvidences.Count);

        return new TextAnalysisResult
        {
            PageLikelihoodRatio = pageLR,
            ObjectEvidences = objectEvidences
        };
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    private static void CollectTextNodes(DomNode node, List<DomNode> results)
    {
        if (!string.IsNullOrWhiteSpace(node.TextContent))
            results.Add(node);

        foreach (var child in node.Children)
            CollectTextNodes(child, results);
    }
}

/// <summary>
/// Aggregated result of the text analysis pass.
/// </summary>
public sealed class TextAnalysisResult
{
    public double PageLikelihoodRatio { get; init; } = 1.0;
    public List<ObjectEvidence> ObjectEvidences { get; init; } = new();
}
