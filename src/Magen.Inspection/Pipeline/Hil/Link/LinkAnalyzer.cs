namespace Magen.Inspection.Pipeline.Hil.Link;

using System;
using Magen.Shared.Inspection;
using Magen.Shared.Inspection.Models;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Magen.Shared.Inspection.Models;

/// <summary>
/// The Link analysis channel of the HIL pipeline.
///
/// Implements <see cref="IHilChannel"/> to detect links to known-bad
/// domains and rated URLs, using two complementary data sources:
///
/// <para><b>Bloom Filter</b>:
///   Ultra-fast probabilistic check against a pre-loaded domain blacklist.
///   Matches are weighted by DOM position (nav &gt; main &gt; footer).
/// </para>
///
/// <para><b>Database Rating (ILinkDatabase)</b>:
///   Asynchronous lookup of domain risk ratings from a local database.
///   Returns exact LR values when available.
/// </para>
///
/// <para><b>Coverage</b>:
///   - &lt;a href&gt; elements (explicit links)
///   - Naked URLs in text content (discovered by <see cref="DomCollector"/>)
///   - &lt;iframe&gt;, &lt;embed&gt;, &lt;object&gt; src URLs (embed elements)
/// </para>
///
/// <para><b>Responsibilities</b>:
///   - Collect link nodes and embed nodes via <see cref="DomCollector"/>.
///   - Extract and normalise domain from each URL.
///   - Run Bloom filter check ג†’ evidence if hit.
///   - Run DB rating lookup ג†’ evidence if rated.
///   - Apply DOM-weight multiplier based on semantic position.
///   - Aggregate into a <see cref="ChannelAnalysisResult"/>.
/// </para>
///
/// <para><b>Extension points</b>:
///   - Add new link-reputation sources by injecting additional services
///     alongside <see cref="ILinkDatabase"/>.
/// </para>
/// </summary>
internal sealed class LinkAnalyzer : IHilChannel
{
    public string ChannelName => "Link";

    private readonly ILogger<LinkAnalyzer> _logger;
    private readonly BloomFilter _bloomFilter;
    private readonly HilConfiguration _config;
    private readonly ILinkDatabase _linkDatabase;

    /// <summary>
    /// Base Likelihood Ratio assigned to a link whose domain matches
    /// the Bloom filter.  The actual LR is multiplied by the DOM-weight.
    /// </summary>
    private const double BaseBloomMatchLR = 6.0;

    public LinkAnalyzer(
        ILogger<LinkAnalyzer> logger,
        BloomFilter bloomFilter,
        HilConfiguration config,
        ILinkDatabase linkDatabase)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _bloomFilter = bloomFilter;
        _config = config;
        _linkDatabase = linkDatabase ?? throw new ArgumentNullException(nameof(linkDatabase));
    }

    /// <inheritdoc/>
    public async Task<ChannelAnalysisResult> AnalyzeAsync(DomNode root, CancellationToken ct)
    {
        // Collect all link-like nodes: <a>, naked URLs, and embed src URLs
        var linkNodes = DomCollector.CollectLinkNodes(root);
        var embedNodes = DomCollector.CollectEmbedNodes(root);

        double pageLR = 1.0;
        var objectEvidences = new List<ObjectEvidence>();

        // Process all link and embed URLs
        foreach (var node in EnumerateAllUrlNodes(linkNodes, embedNodes))
        {
            ct.ThrowIfCancellationRequested();

            string? url = node.Href ?? node.Src;
            if (string.IsNullOrWhiteSpace(url))
                continue;

            string? domain = ExtractDomain(url);
            if (domain == null)
                continue;

            // ג”€ג”€ Bloom filter check ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
            if (_bloomFilter.MayContain(domain))
            {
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
                    SourceUrl = url
                });

                pageLR *= Math.Pow(lr, 0.4);
            }

            // ג”€ג”€ Database Rating Check ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
            double? dbRating = await _linkDatabase.GetLinkRatingAsync(domain, ct);
            if (dbRating.HasValue)
            {
                double weight = GetDomWeight(node.ParentSemanticTag);
                double dbLr = dbRating.Value * weight;

                _logger.LogTrace(
                    "[HIL-Link] DB hit for domain '{Domain}' in node {Id} (weight={W:F1}, LR={LR:F1})",
                    domain, node.Id, weight, dbLr);

                objectEvidences.Add(new ObjectEvidence
                {
                    ElementId = node.Id + "_db",
                    ElementType = node.Tag,
                    LikelihoodRatio = dbLr,
                    IsDecisive = false,
                    SourceUrl = url
                });

                pageLR *= Math.Pow(dbLr, 0.4);
            }
        }

        return new ChannelAnalysisResult
        {
            ChannelName = ChannelName,
            PageLikelihoodRatio = pageLR,
            ObjectEvidences = objectEvidences
        };
    }

    // ג”€ג”€ Helpers ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// Yields all nodes that carry a URL for checking (links + embeds).
    /// </summary>
    private static IEnumerable<DomNode> EnumerateAllUrlNodes(
        List<DomNode> linkNodes, List<DomNode> embedNodes)
    {
        foreach (var n in linkNodes) yield return n;
        foreach (var n in embedNodes) yield return n;
    }

    /// <summary>
    /// DOM weight based on structural position.
    /// </summary>
    private double GetDomWeight(string? semanticTag)
    {
        if (semanticTag == null)
            return _config.LinkWeightMain;

        return semanticTag.ToLowerInvariant() switch
        {
            "nav" or "header" => _config.LinkWeightNav,
            "footer" or "aside" => _config.LinkWeightFooter,
            _ => _config.LinkWeightMain
        };
    }

    /// <summary>
    /// Extracts the domain (host) from a URL string.
    /// Returns null for malformed / relative URLs.
    /// </summary>
    private static string? ExtractDomain(string href)
    {
        if (href.StartsWith("//"))
            href = "https:" + href;

        if (Uri.TryCreate(href.Trim(), UriKind.Absolute, out var uri))
            return uri.Host.ToLowerInvariant();

        return null;
    }
}

