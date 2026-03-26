namespace Magen.Inspection.Pipeline;

using System.Threading;
using System.Threading.Tasks;
using Magen.Shared.Inspection.Models;

/// <summary>
/// Uniform interface for every HIL sub-analysis channel (text, links, images, video).
/// Channels report EVIDENCE, not DECISIONS.
/// </summary>
internal interface IHilChannel
{
    string ChannelName { get; }
    Task<ChannelAnalysisResult> AnalyzeAsync(DomNode root, CancellationToken ct);
}


