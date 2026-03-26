namespace Magen.Shared.Inspection;

using Magen.Shared.Inspection.Models;

/// <summary>
/// Provides TTL-based verdict caching to skip repeated analysis of identical content.
/// </summary>
public interface ITtlCacheManager
{
    UnifiedVerdictDataModel? TryGetCachedVerdict(FilteringContextObject context, string contentHash);
    void CacheVerdict(FilteringContextObject context, string contentHash, UnifiedVerdictDataModel verdict);
}
