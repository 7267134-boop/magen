namespace Magen.CoreService.Pipeline.Hil;

using System.Collections.Generic;
using Magen.CoreService.Pipeline.Models;

/// <summary>
/// Unified result type returned by every <see cref="IHilChannel"/>.
///
/// Replaces the former channel-specific result types
/// (<c>TextAnalysisResult</c>, <c>LinkAnalysisResult</c>) with a single
/// structure that the <see cref="HilAggregator"/> can process generically.
///
/// <para><b>Invariants</b>:
///   - <see cref="PageLikelihoodRatio"/> ≥ 0.  Value of 1.0 means neutral.
///   - <see cref="ObjectEvidences"/> is never null (may be empty).
/// </para>
/// </summary>
public sealed class ChannelAnalysisResult
{
    /// <summary>
    /// The channel that produced this result.
    /// </summary>
    public string ChannelName { get; init; } = string.Empty;

    /// <summary>
    /// Combined page-level Likelihood Ratio from this channel.
    /// LR &gt; 1.0 = evidence toward danger.
    /// LR &lt; 1.0 = evidence toward safety.
    /// LR = 1.0 = no information (neutral).
    /// </summary>
    public double PageLikelihoodRatio { get; init; } = 1.0;

    /// <summary>
    /// Per-element evidences discovered by this channel.
    /// May be empty if no flagged objects were found.
    /// </summary>
    public List<ObjectEvidence> ObjectEvidences { get; init; } = new();

    /// <summary>
    /// Creates a neutral result for the given channel (no evidence).
    /// </summary>
    public static ChannelAnalysisResult Neutral(string channelName) => new()
    {
        ChannelName = channelName,
        PageLikelihoodRatio = 1.0,
        ObjectEvidences = new()
    };
}
