namespace Magen.CoreService.Pipeline.Hil;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Magen.CoreService.Pipeline.Models;
using Magen.CoreService.Pipeline.Hil.Text;
using Magen.CoreService.Pipeline.Hil.Vision;
using Magen.CoreService.Pipeline.Hil.Link;
using Magen.CoreService.Pipeline.Hil.Video;

/// <summary>
/// The HIL (Heuristic Intermediate Layer) filtering stage.
///
/// <para>
/// Implements <see cref="IFilteringStage"/> at Priority 20, sitting between
/// the lightweight DNS stage (10) and the heavy AI stage (30).
/// </para>
///
/// <para><b>Orchestration flow</b>:
///   1. Parse HTML → DomNode tree with <see cref="DomParser"/>
///   2. Run all sub-analysers in parallel:
///      a. <see cref="TextAnalyzer"/>  — AC + NBC
///      b. <see cref="LinkAnalyzer"/>  — Bloom filter blacklist
///      c. Image + Video — awaiting pixel provider wiring
///   3. <see cref="HilAggregator"/> merges results into a single <see cref="StageResult"/>
/// </para>
///
/// <para>
/// The HIL stage reports EVIDENCE, not DECISIONS.  The
/// <c>StatisticalDecisionEngine</c> applies these results to the
/// <see cref="ScoringContext"/> and decides whether to early-exit or
/// continue to the AI stage.
/// </para>
/// </summary>
public sealed class HilStage : IFilteringStage
{
    public string StageName => "HIL Scanner";
    public SourceLayer Source => SourceLayer.Hil;
    public int Priority => 20;

    private readonly ILogger<HilStage> _logger;
    private readonly DomParser _domParser;
    private readonly TextAnalyzer _textAnalyzer;
    private readonly LinkAnalyzer _linkAnalyzer;
    private readonly ImageAnalyzer _imageAnalyzer;
    private readonly VideoAnalyzer _videoAnalyzer;
    private readonly HilAggregator _aggregator;

    public HilStage(
        ILogger<HilStage> logger,
        DomParser domParser,
        TextAnalyzer textAnalyzer,
        LinkAnalyzer linkAnalyzer,
        ImageAnalyzer imageAnalyzer,
        VideoAnalyzer videoAnalyzer,
        HilAggregator aggregator)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _domParser = domParser;
        _textAnalyzer = textAnalyzer;
        _linkAnalyzer = linkAnalyzer;
        _imageAnalyzer = imageAnalyzer;
        _videoAnalyzer = videoAnalyzer;
        _aggregator = aggregator;
    }

    public Task<StageResult> AnalyzeAsync(
        FilteringContextObject context,
        ScoringContext scoring,
        string rawHtml,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(rawHtml))
        {
            _logger.LogDebug("[HIL] Empty payload — returning neutral");
            return Task.FromResult(StageResult.Neutral(Source));
        }

        try
        {
            // ── 1. Parse HTML into DomNode tree ──────────────────────
            _logger.LogDebug("[HIL] Parsing HTML ({Len} chars) for request {Req}",
                rawHtml.Length, context.RequestId);

            var root = _domParser.Parse(rawHtml);

            // ── 2. Run sub-analysers ─────────────────────────────────
            var allEvidences = new List<ObjectEvidence>();

            // 2a. Text analysis (synchronous — CPU-bound, no I/O)
            var textResult = _textAnalyzer.Analyze(root);
            allEvidences.AddRange(textResult.ObjectEvidences);

            // 2b. Link analysis (synchronous — Bloom lookup)
            var linkResult = _linkAnalyzer.Analyze(root);
            allEvidences.AddRange(linkResult.ObjectEvidences);

            // 2c. Image analysis — pixel sourcing not yet wired.
            // When integrated with ProxyManager, images will be decoded
            // and fed through ImageAnalyzer.AnalyzeAll() here.

            // 2d. Video analysis — frame sourcing not yet wired.
            // When integrated with WGC/DXGI, decoded frames will be
            // fed through VideoAnalyzer.AnalyzeFrameSequence() here.

            // ── 3. Aggregate results ─────────────────────────────────
            var stageResult = _aggregator.Aggregate(
                root,
                textResult.PageLikelihoodRatio,
                linkResult.PageLikelihoodRatio,
                allEvidences);

            // Stamp the source layer
            var finalResult = new StageResult
            {
                Source = Source,
                PageLikelihoodRatio = stageResult.PageLikelihoodRatio,
                ObjectEvidences = stageResult.ObjectEvidences,
                IsDecisive = stageResult.IsDecisive,
                DecisiveAction = stageResult.DecisiveAction
            };

            _logger.LogDebug(
                "[HIL] Done — PageLR={LR:F3}, Objects={Count}, Decisive={Dec}",
                finalResult.PageLikelihoodRatio,
                finalResult.ObjectEvidences.Count,
                finalResult.IsDecisive);

            return Task.FromResult(finalResult);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "[HIL] Analysis failed for request {Req}", context.RequestId);
            // Fail-open: return neutral on error to keep the pipeline moving.
            // The AI stage downstream may still catch issues.
            return Task.FromResult(StageResult.Neutral(Source));
        }
    }
}
