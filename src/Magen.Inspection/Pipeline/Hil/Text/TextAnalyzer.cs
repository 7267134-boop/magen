namespace Magen.Inspection.Pipeline.Hil.Text;

using System;
using Magen.Shared.Inspection;
using Magen.Shared.Inspection.Models;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Magen.Shared.Inspection.Models;

/// <summary>
/// The Text analysis channel of the HIL pipeline.
///
/// Implements <see cref="IHilChannel"/> to provide text-based content
/// classification using two complementary algorithms:
///
/// <para><b>Aho-Corasick (AC)</b>:
///   Fast multi-pattern matching against a blacklisted keyword set.
///   Each match pushes a strong evidence ObjectEvidence and contributes
///   (dampened) to the page-level Likelihood Ratio.
/// </para>
///
/// <para><b>Multinomial Naive Bayes (NBC)</b>:
///   Statistical classification of each text block into content categories.
///   Non-safe classifications above the neutral floor generate per-object
///   evidence and contribute to the page LR.
/// </para>
///
/// <para><b>Responsibilities</b>:
///   - Collect text-bearing DOM nodes via <see cref="DomCollector"/>.
///   - Run AC pattern scan on each node's text content.
///   - Run NBC classification on each node's text content.
///   - Aggregate per-node results into a <see cref="ChannelAnalysisResult"/>.
/// </para>
///
/// <para><b>Extension points</b>:
///   - Add new text heuristics (e.g., regex patterns, sentiment analysis)
///     by injecting additional analysers into the constructor and running
///     them alongside AC/NBC in the <see cref="AnalyzeAsync"/> loop.
/// </para>
/// </summary>
internal sealed class TextAnalyzer : IHilChannel
{
    public string ChannelName => "Text";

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

    /// <inheritdoc/>
    public Task<ChannelAnalysisResult> AnalyzeAsync(DomNode root, CancellationToken ct)
    {
        var textNodes = DomCollector.CollectTextNodes(root);

        double pageLR = 1.0; // neutral
        var objectEvidences = new List<ObjectEvidence>();

        foreach (var node in textNodes)
        {
            ct.ThrowIfCancellationRequested();

            if (string.IsNullOrWhiteSpace(node.TextContent))
                continue;

            string text = node.TextContent!;

            // ג”€ג”€ Step 1: Aho-Corasick blacklist scan ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
            if (_acMatcher.IsReady)
            {
                var matches = _acMatcher.Search(text.AsSpan());
                if (matches.Count > 0)
                {
                    _logger.LogTrace("[HIL-Text] AC matched {Count} patterns in node {Id}",
                        matches.Count, node.Id);

                    double lr = _config.AcMatchLikelihoodRatio;
                    double compoundLR = Math.Pow(lr, Math.Min(matches.Count, _config.AcMaxCompoundMatches));

                    objectEvidences.Add(new ObjectEvidence
                    {
                        ElementId = node.Id,
                        ElementType = node.Tag,
                        LikelihoodRatio = compoundLR,
                        IsDecisive = false
                    });

                    pageLR *= Math.Pow(compoundLR, _config.AcToPageDampeningExponent);
                }
            }

            // ג”€ג”€ Step 2: Naive Bayes classification ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
            if (_nbClassifier.IsReady)
            {
                var (category, probability) = _nbClassifier.Classify(text);

                if (category != ContentCategory.Safe && probability > _config.NbcNeutralFloor)
                {
                    // Danger evidence: content classified as unsafe
                    _logger.LogTrace(
                        "[HIL-Text] NBC classified node {Id} as {Cat} (p={Prob:F3})",
                        node.Id, category, probability);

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
                else if (category == ContentCategory.Safe && probability > 0.70)
                {
                    // Safety evidence: content is clearly safe ג†’ LR < 1.0
                    // This accelerates early ALLOW decisions via the
                    // StatisticalDecisionEngine's threshold check.
                    double safetyLR = (1.0 - probability) / Math.Max(probability, 0.001);

                    _logger.LogTrace(
                        "[HIL-Text] NBC safety signal for node {Id} (p={Prob:F3}, safetyLR={LR:F3})",
                        node.Id, probability, safetyLR);

                    objectEvidences.Add(new ObjectEvidence
                    {
                        ElementId = node.Id,
                        ElementType = node.Tag,
                        LikelihoodRatio = safetyLR,
                        IsDecisive = false
                    });

                    pageLR *= Math.Pow(safetyLR, _config.NbcToPageDampeningExponent);
                }
            }
        }

        _logger.LogTrace("[HIL-Text] Done ג€” PageLR={LR:F3}, Evidences={Count}",
            pageLR, objectEvidences.Count);

        return Task.FromResult(new ChannelAnalysisResult
        {
            ChannelName = ChannelName,
            PageLikelihoodRatio = pageLR,
            ObjectEvidences = objectEvidences
        });
    }
}

