namespace Magen.CoreService.Pipeline;

using Magen.CoreService.Pipeline.Models;

/// <summary>
/// Manages the dynamic "Storage over CPU" memory for the Pipeline.
/// Operates on a Time-to-Live (TTL) basis to cache recent verdicts (UVDMs) and bypass processing
/// for identified safe hashes or known bad URLs/Nodes. Uses probabilistic data structures (Bloom Filters)
/// for O(1) negative lookups.
/// </summary>
public interface ITtlCacheManager
{
    /// <summary>
    /// Attempts to retrieve a cached verdict for the current context.
    /// </summary>
    /// <param name="context">The contextual routing object containing URL and metadata.</param>
    /// <param name="contentHash">The hash of the physical content (e.g., HTML string hash or Image hash).</param>
    /// <returns>The cached UVDM, or null if a full evaluation is required.</returns>
    UnifiedVerdictDataModel? TryGetCachedVerdict(FilteringContextObject context, string contentHash);

    /// <summary>
    /// Stores an evaluated verdict in the cache with a predefined TTL, governed by the severity.
    /// </summary>
    /// <param name="context">The contextual routing object.</param>
    /// <param name="contentHash">The hash of the physical content.</param>
    /// <param name="verdict">The final verdict to cache.</param>
    void CacheVerdict(FilteringContextObject context, string contentHash, UnifiedVerdictDataModel verdict);
}
