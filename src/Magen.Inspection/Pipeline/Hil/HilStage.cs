namespace Magen.Inspection.Pipeline.Hil;

using System;
using Magen.Shared.Inspection;
using Magen.Shared.Inspection.Models;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Magen.Shared.Inspection.Models;

/// <summary>
/// The HIL (Heuristic Intermediate Layer) filtering stage.
///
/// <para>
/// Implements <see cref="IFilteringStage"/> at Priority 20, sitting between
/// the lightweight DNS stage (10) and the heavy AI stage (30).
/// </para>
///
/// <para><b>Architecture</b>:
///   The HIL stage is a channel-based orchestrator. It discovers all
///   registered <see cref="IHilChannel"/> implementations via DI and
///   executes them against the parsed DOM tree:
///
///   1. Parse HTML ג†’ DomNode tree with <see cref="DomParser"/>
///   2. Run all registered channels (Text, Link, Image, Video, ...)
///   3. <see cref="HilAggregator"/> merges channel results into a
///      single <see cref="StageResult"/>
/// </para>
///
/// <para><b>Extension</b>:
///   To add a new analysis channel, implement <see cref="IHilChannel"/>
///   and register it in the DI container. HilStage will discover and
///   execute it automatically ג€” no orchestrator code changes needed.
/// </para>
///
/// <para>
/// The HIL stage reports EVIDENCE, not DECISIONS.  The
/// <c>StatisticalDecisionEngine</c> applies these results to the
/// <see cref="ScoringContext"/> and decides whether to early-exit or
/// continue to the AI stage.
/// </para>
/// </summary>
internal sealed class HilStage : IFilteringStage
{
    public string StageName => "HIL Scanner";
    public SourceLayer Source => SourceLayer.HeuristicHIL;
    public int Priority => 20;

    private readonly ILogger<HilStage> _logger;
    private readonly DomParser _domParser;
    private readonly IHilChannel[] _channels;
    private readonly HilAggregator _aggregator;

    public HilStage(
        ILogger<HilStage> logger,
        DomParser domParser,
        IEnumerable<IHilChannel> channels,
        HilAggregator aggregator)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _domParser = domParser;
        _channels = channels?.ToArray() ?? throw new ArgumentNullException(nameof(channels));
        _aggregator = aggregator;

        _logger.LogInformation(
            "[HIL] Initialized with {Count} channels: {Names}",
            _channels.Length, string.Join(", ", _channels.Select(c => c.ChannelName)));
    }

    public async Task<StageResult> AnalyzeAsync(
        FilteringContextObject context,
        ScoringContext scoring,
        string rawHtml,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(rawHtml))
        {
            _logger.LogDebug("[HIL] Empty payload ג€” returning neutral");
            return StageResult.Neutral(Source);
        }

        try
        {
            // ג”€ג”€ 1. Parse HTML into DomNode tree ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
            _logger.LogDebug("[HIL] Parsing HTML ({Len} chars) for request {Req}",
                rawHtml.Length, context.RequestId);

            var root = _domParser.Parse(rawHtml);

            // ג”€ג”€ 2. Run all channels ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
            var channelResults = new List<ChannelAnalysisResult>(_channels.Length);

            foreach (var channel in _channels)
            {
                ct.ThrowIfCancellationRequested();

                _logger.LogTrace("[HIL] Running channel: {Channel}", channel.ChannelName);
                var result = await channel.AnalyzeAsync(root, ct).ConfigureAwait(false);
                channelResults.Add(result);

                _logger.LogTrace(
                    "[HIL] Channel {Channel} done ג€” PageLR={LR:F3}, Objects={Count}",
                    channel.ChannelName, result.PageLikelihoodRatio, result.ObjectEvidences.Count);
            }

            // ג”€ג”€ 3. Aggregate results ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
            var stageResult = _aggregator.Aggregate(root, channelResults);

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
                "[HIL] Done ג€” PageLR={LR:F3}, Objects={Count}, Decisive={Dec}",
                finalResult.PageLikelihoodRatio,
                finalResult.ObjectEvidences.Count,
                finalResult.IsDecisive);

            return finalResult;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "[HIL] Analysis failed ג€” FAIL-CLOSED for request {Req}", context.RequestId);
            // Fail-closed: block on error to prevent attackers from crafting payloads
            // that crash parsers to bypass the filter.
            return StageResult.CreateFailClosed(Source);
        }
    }
}

