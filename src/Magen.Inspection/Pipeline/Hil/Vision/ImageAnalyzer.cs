namespace Magen.Inspection.Pipeline.Hil.Vision;

using System;
using Magen.Shared.Inspection;
using Magen.Shared.Inspection.Models;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Magen.Shared.Inspection.Models;

/// <summary>
/// The Image analysis channel of the HIL pipeline.
///
/// Implements <see cref="IHilChannel"/> to detect suspicious images using
/// two complementary heuristics:
///
/// <para><b>Perceptual Hash (pHash)</b>:
///   64-bit DCT-based fingerprint compared against a blacklist of
///   known-bad image hashes.  Near-matches (Hamming distance ג‰₪ threshold)
///   are flagged ג€” perfect matches are <b>decisive</b>.
/// </para>
///
/// <para><b>Skin Density Detection</b>:
///   Dual-filter (YCbCr + HSV) pixel classification measuring the fraction
///   of exposed skin.  Density above threshold generates a probabilistic
///   evidence ObjectEvidence.
/// </para>
///
/// <para><b>Coverage</b>:
///   - &lt;img&gt;, &lt;picture&gt;, &lt;canvas&gt;, &lt;svg&gt; elements
///   - Elements with CSS <c>background-image: url(...)</c> (via <see cref="DomNode.BackgroundImageUrl"/>)
/// </para>
///
/// <para><b>Note</b>:
///   Actual pixel sourcing (HTTP fetch, cache lookup, base-64 decode)
///   is outside the scope of the HIL module and will be wired by the proxy
///   integration layer.  The analyser accepts raw byte buffers via
///   <see cref="AnalyzeImage"/>.
/// </para>
///
/// <para><b>Extension points</b>:
///   - Inject a pixel provider via DI to enable the channel for live analysis.
///   - Add new image heuristics (e.g., OCR, object classification) alongside
///     existing skin/pHash checks.
/// </para>
/// </summary>
internal sealed class ImageAnalyzer : IHilChannel
{
    public string ChannelName => "Image";

    private readonly ILogger<ImageAnalyzer> _logger;
    private readonly SkinDetector _skinDetector;
    private readonly PerceptualHasher _hasher;
    private readonly HilConfiguration _config;

    public ImageAnalyzer(
        ILogger<ImageAnalyzer> logger,
        SkinDetector skinDetector,
        PerceptualHasher hasher,
        HilConfiguration config)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _skinDetector = skinDetector;
        _hasher = hasher;
        _config = config;
    }

    /// <inheritdoc/>
    /// <remarks>
    /// Currently returns neutral ג€” pixel sourcing is not yet wired.
    /// When integrated with ProxyManager, this method will call
    /// <see cref="AnalyzeAll"/> with a pixel provider delegate.
    /// </remarks>
    public Task<ChannelAnalysisResult> AnalyzeAsync(DomNode root, CancellationToken ct)
    {
        // Image analysis requires pixel data not yet available from HTML alone.
        // When integrated with the proxy layer, the orchestrator will supply
        // a pixel provider and call AnalyzeAll() directly.
        return Task.FromResult(ChannelAnalysisResult.Neutral(ChannelName));
    }

    /// <summary>
    /// Analyses a single image element and returns an <see cref="ObjectEvidence"/>
    /// (or null if the image is considered safe).
    /// </summary>
    /// <param name="node">The DOM node representing the image element.</param>
    /// <param name="pixels">Raw pixel data in RGBA order.</param>
    /// <param name="width">Image width in pixels.</param>
    /// <param name="height">Image height in pixels.</param>
    public ObjectEvidence? AnalyzeImage(DomNode node, ReadOnlySpan<byte> pixels, int width, int height)
    {
        if (width <= 0 || height <= 0 || pixels.IsEmpty)
            return null;

        const int channels = 4; // RGBA

        // ג”€ג”€ Perceptual hash ג†’ blacklist (highest priority) ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        ulong hash = _hasher.ComputeHash(pixels, width, height, channels);
        int matchDistance = _hasher.FindBlacklistMatch(hash);

        if (matchDistance >= 0)
        {
            _logger.LogTrace(
                "[HIL-Image] pHash blacklist match for node {Id} (distance={Dist})",
                node.Id, matchDistance);

            double lr = matchDistance == 0 ? 1000.0 : 200.0;
            bool decisive = matchDistance <= 2;

            return new ObjectEvidence
            {
                ElementId = node.Id,
                ElementType = node.Tag,
                LikelihoodRatio = lr,
                IsDecisive = decisive,
                DecisiveAction = decisive ? ActionDirective.BlurNode : null,
                SourceUrl = node.Src
            };
        }

        // ג”€ג”€ Skin density ג†’ heuristic score ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        double density = _skinDetector.ComputeSkinDensity(pixels, width, height, channels);

        if (density > _config.SkinDensityThreshold)
        {
            _logger.LogTrace(
                "[HIL-Image] Skin density {Density:P1} for node {Id}",
                density, node.Id);

            double lr = Math.Pow(density / _config.SkinDensityThreshold, 3.0);

            return new ObjectEvidence
            {
                ElementId = node.Id,
                ElementType = node.Tag,
                LikelihoodRatio = lr,
                IsDecisive = false,
                SourceUrl = node.Src
            };
        }

        return null;
    }

    /// <summary>
    /// Batch-analyses all image nodes in the DOM tree.
    /// <paramref name="pixelProvider"/> is called for each image node to
    /// obtain the raw pixels (may return null to skip).
    /// </summary>
    public ChannelAnalysisResult AnalyzeAll(
        DomNode root,
        Func<DomNode, (byte[]? pixels, int width, int height)?> pixelProvider)
    {
        var results = new List<ObjectEvidence>();
        var imageNodes = DomCollector.CollectImageNodes(root);

        foreach (var node in imageNodes)
        {
            var data = pixelProvider(node);
            if (data == null || data.Value.pixels == null)
                continue;

            var evidence = AnalyzeImage(node, data.Value.pixels, data.Value.width, data.Value.height);
            if (evidence != null)
                results.Add(evidence.Value);
        }

        double pageLR = 1.0;
        foreach (var ev in results)
            pageLR *= Math.Pow(ev.LikelihoodRatio, 0.3);

        return new ChannelAnalysisResult
        {
            ChannelName = ChannelName,
            PageLikelihoodRatio = pageLR,
            ObjectEvidences = results
        };
    }
}

