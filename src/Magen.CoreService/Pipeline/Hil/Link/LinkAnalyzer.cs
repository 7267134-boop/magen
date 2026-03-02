namespace Magen.CoreService.Pipeline.Hil.Link;

using System;
using System.Collections.Generic;
using Microsoft.Extensions.Logging;
using Magen.CoreService.Pipeline.Models;

/// <summary>
/// Analyses all links (&lt;a&gt; elements) in the DOM tree against a Bloom filter
/// blacklist, applying DOM-weighted scoring based on structural context.
///
/// <para><b>Flow</b>:
///   1. Collect all <see cref="DomNode"/>s with <c>href</c> attributes.
///   2. Normalise each URL to its domain (host) component.
///   3. Check the domain against the Bloom filter blacklist.
///   4. Apply a DOM-position weight multiplier (nav &gt; main &gt; footer).
///   5. Aggregate into page-level LR and per-link object evidences.
/// </para>
///
/// <para>
/// The Bloom filter is <b>not pre-loaded with data</b>.  Call
/// <see cref="BloomFilter.Add"/> or <see cref="BloomFilter.LoadFromFile"/>
/// to populate it before invoking <see cref="Analyze"/>.
/// </para>
/// </summary>
public sealed class LinkAnalyzer
{
    private readonly ILogger<LinkAnalyzer> _logger;
    private readonly BloomFilter _bloomFilter;
    private readonly HilConfiguration _config;

    /// <summary>
    /// Base Likelihood Ratio assigned to a link whose domain matches
    /// the Bloom filter.  The actual LR is multiplied by the DOM-weight.
    /// </summary>
    private const double BaseBloomMatchLR = 6.0;

    public LinkAnalyzer(
        ILogger<LinkAnalyzer> logger,
        BloomFilter bloomFilter,
        HilConfiguration config)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _bloomFilter = bloomFilter;
        _config = config;
    }

    /// <summary>
    /// Analyses all link nodes under <paramref name="root"/> and returns
    /// page-level LR and per-object evidences.
    /// </summary>
    public LinkAnalysisResult Analyze(DomNode root)
    {
        var linkNodes = new List<DomNode>();
        CollectLinkNodes(root, linkNodes);

        double pageLR = 1.0;
        var objectEvidences = new List<ObjectEvidence>();

        foreach (var node in linkNodes)
        {
            if (string.IsNullOrWhiteSpace(node.Href))
                continue;

            string? domain = ExtractDomain(node.Href);
            if (domain == null)
                continue;

            // ── Bloom filter check ───────────────────────────────────
            if (_bloomFilter.MayContain(domain))
            {
                // Determine DOM weight based on structural position
                double weight = GetDomWeight(node.ParentSemanticTag);

                double lr = BaseBloomMatchLR * weight;

                _logger.LogTrace(
                    "[HIL-Link] Bloom hit for domain '{Domain}' in node {Id} (weight={W:F1}, LR={LR:F1})",
                    domain, node.Id, weight, lr);

                objectEvidences.Add(new ObjectEvidence
                {
                    ElementId = node.Id,
                    ElementType = node.Tag,
                    LikelihoodRatio = lr,
                    IsDecisive = false,
                    SourceUrl = node.Href
                });

                // Dampened contribution to page level
                pageLR *= Math.Pow(lr, 0.4);
            }
        }

        return new LinkAnalysisResult
        {
            PageLikelihoodRatio = pageLR,
            ObjectEvidences = objectEvidences
        };
    }

    // ── DOM weight based on structural position ──────────────────────────

    private double GetDomWeight(string? semanticTag)
    {
        if (semanticTag == null)
            return _config.LinkWeightMain; // default (content body)

        return semanticTag.ToLowerInvariant() switch
        {
            "nav" or "header" => _config.LinkWeightNav,
            "footer" or "aside" => _config.LinkWeightFooter,
            _ => _config.LinkWeightMain
        };
    }

    // ── URL normalisation ────────────────────────────────────────────────

    /// <summary>
    /// Extracts the domain (host) from a URL string.
    /// Returns null for malformed / relative URLs.
    /// </summary>
    private static string? ExtractDomain(string href)
    {
        // Handle protocol-relative URLs
        if (href.StartsWith("//"))
            href = "https:" + href;

        if (Uri.TryCreate(href, UriKind.Absolute, out var uri))
            return uri.Host.ToLowerInvariant();

        return null; // relative link — not relevant for domain blacklist
    }

    private static void CollectLinkNodes(DomNode node, List<DomNode> results)
    {
        if (node.Tag == "a" && !string.IsNullOrWhiteSpace(node.Href))
            results.Add(node);

        foreach (var child in node.Children)
            CollectLinkNodes(child, results);
    }
}

/// <summary>
/// Aggregated result of the link analysis pass.
/// </summary>
public sealed class LinkAnalysisResult
{
    public double PageLikelihoodRatio { get; init; } = 1.0;
    public List<ObjectEvidence> ObjectEvidences { get; init; } = new();
}
