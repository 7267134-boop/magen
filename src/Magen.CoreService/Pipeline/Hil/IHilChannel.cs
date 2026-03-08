namespace Magen.CoreService.Pipeline.Hil;

using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Uniform interface for every HIL sub-analysis channel.
///
/// Each channel owns a single content domain (text, links, images, video)
/// and is responsible for:
///   1. Collecting relevant DOM nodes from the parsed tree.
///   2. Running its specific heuristics.
///   3. Returning a <see cref="ChannelAnalysisResult"/> with page-level LR
///      and per-object evidences.
///
/// Channels report EVIDENCE, not DECISIONS — the HilAggregator and
/// StatisticalDecisionEngine downstream handle scoring and verdicts.
///
/// Extension point: to add a new analysis channel (e.g., "Script"),
/// implement this interface and register via DI. HilStage will discover
/// it automatically.
/// </summary>
public interface IHilChannel
{
    /// <summary>
    /// Human-readable name for logging and diagnostics.
    /// Examples: "Text", "Link", "Image", "Video".
    /// </summary>
    string ChannelName { get; }

    /// <summary>
    /// Analyses the DOM tree and returns channel-specific evidence.
    /// </summary>
    /// <param name="root">
    /// The parsed DOM tree root node produced by <see cref="DomParser"/>.
    /// </param>
    /// <param name="ct">Cancellation token for cooperative shutdown.</param>
    /// <returns>
    /// A <see cref="ChannelAnalysisResult"/> containing the channel's
    /// page-level Likelihood Ratio and any per-object evidences.
    /// </returns>
    Task<ChannelAnalysisResult> AnalyzeAsync(DomNode root, CancellationToken ct);
}
