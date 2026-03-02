namespace Magen.CoreService.Pipeline.Models;

using System;

/// <summary>
/// Represents the Operational Identity (FCO) of a single HTTP response flow through the Pipeline.
/// Correlates the original request ID, the originating OS process, and manages the baseline probabilistic state.
/// This object is meant to be passed (by reference) through the Zero-Copy shared memory architecture.
/// </summary>
public class FilteringContextObject
{
    /// <summary>
    /// Unique identifier for this specific web request/response cycle.
    /// Used to synchronize decisions with the specific tab/window.
    /// </summary>
    public Guid RequestId { get; init; }

    /// <summary>
    /// The Process ID (PID) of the application (e.g., chrome.exe) that initiated the request.
    /// Captured via the Socket/ALE dual-handle in ContextInterceptor.
    /// </summary>
    public uint ProcessId { get; init; }

    /// <summary>
    /// The target URL being accessed. Used for cache lookups and context building.
    /// </summary>
    public string Url { get; init; } = string.Empty;

    /// <summary>
    /// The exact time the payload arrived at the Pipeline ingress.
    /// </summary>
    public DateTime Timestamp { get; init; }

    /// <summary>
    /// The initial Bayesian prior probability of threat (0.0 to 1.0),
    /// calculated from early heuristics like DNS reputation or Host categorization.
    /// Immutable after creation — the ScoringContext manages live probability state.
    /// </summary>
    public double PriorProbability { get; init; }
    
    /// <summary>
    /// Indicates whether the originating process is currently headless/backgrounded,
    /// which can affect the dynamic thresholding (e.g., lower threshold for background tasks).
    /// </summary>
    public bool IsHeadless { get; init; }

    /// <summary>
    /// Factory method for creating a new context with a fresh UUID.
    /// </summary>
    public static FilteringContextObject Create(uint processId, string url, bool isHeadless)
    {
        return new FilteringContextObject
        {
            RequestId = Guid.NewGuid(),
            ProcessId = processId,
            Url = url,
            IsHeadless = isHeadless,
            Timestamp = DateTime.UtcNow,
            // Starter baseline probability. This would ideally be set by a DNS reputation service earlier in the flow.
            PriorProbability = 0.05 
        };
    }
}
