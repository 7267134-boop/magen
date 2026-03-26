namespace Magen.Shared.Inspection.Models;

using System.Collections.Generic;

/// <summary>
/// Unified result type returned by every IHilChannel.
/// The HilAggregator processes these generically.
/// </summary>
public sealed class ChannelAnalysisResult
{
    public string ChannelName { get; init; } = string.Empty;
    public double PageLikelihoodRatio { get; init; } = 1.0;
    public List<ObjectEvidence> ObjectEvidences { get; init; } = new();

    public static ChannelAnalysisResult Neutral(string channelName) => new()
    {
        ChannelName = channelName,
        PageLikelihoodRatio = 1.0,
        ObjectEvidences = new()
    };
}

