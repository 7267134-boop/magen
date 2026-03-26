namespace Magen.Inspection.Pipeline;

using System;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using Magen.Shared.Inspection;
using Magen.Shared.Inspection.Models;

/// <summary>
/// Implements the ITtlCacheManager using IMemoryCache for O(1) lookups.
/// This acts as the "Storage over CPU" layer, preventing redundant deep analysis
/// of recently processed and cleared HTML fragments or full pages.
/// </summary>
internal class PipelineCache : ITtlCacheManager
{
    private readonly IMemoryCache _memoryCache;
    private readonly ILogger<PipelineCache> _logger;

    public PipelineCache(IMemoryCache memoryCache, ILogger<PipelineCache> logger)
    {
        _memoryCache = memoryCache;
        _logger = logger;
    }

    public UnifiedVerdictDataModel? TryGetCachedVerdict(FilteringContextObject context, string contentHash)
    {
        // Unique key combining the context (Headless/UI profile) and the hash of the payload
        string cacheKey = GenerateCacheKey(context, contentHash);

        if (_memoryCache.TryGetValue(cacheKey, out UnifiedVerdictDataModel? cachedVerdict))
        {
            _logger.LogTrace("[PipelineCache] HIT for hash: {Hash}. Restoring Verdict: {Directive} (Severity: {Severity})", 
                contentHash, cachedVerdict?.Directive, cachedVerdict?.SeverityLevel);
            
            // Re-bind the request ID to the current context so the proxy can match it
            if (cachedVerdict != null)
            {
                return new UnifiedVerdictDataModel
                {
                    RequestId = context.RequestId,
                    Source = SourceLayer.CacheHit,
                    ProbabilityScore = cachedVerdict.ProbabilityScore,
                    SeverityLevel = cachedVerdict.SeverityLevel,
                    Directive = cachedVerdict.Directive,
                    TargetDomNodeIds = cachedVerdict.TargetDomNodeIds
                };
            }
        }

        return null;
    }

    public void CacheVerdict(FilteringContextObject context, string contentHash, UnifiedVerdictDataModel verdict)
    {
        string cacheKey = GenerateCacheKey(context, contentHash);

        // Determine TTL based on the severity of the verdict
        TimeSpan ttl = DetermineTtl(verdict);

        var cacheEntryOptions = new MemoryCacheEntryOptions()
            .SetAbsoluteExpiration(ttl);

        _memoryCache.Set(cacheKey, verdict, cacheEntryOptions);
        
        _logger.LogDebug("[PipelineCache] SET cache for hash: {Hash} with TTL: {Ttl} minutes (Directive: {Directive})", 
            contentHash, ttl.TotalMinutes, verdict.Directive);
    }

    /// <summary>
    /// Generates a key that separates cache entries based on the strictness of the context.
    /// Headless processes might have a different threshold than UI processes.
    /// </summary>
    private static string GenerateCacheKey(FilteringContextObject context, string contentHash)
    {
        // Include the host/origin to prevent cross-domain cache poisoning:
        // a malicious domain serving identical HTML must not inherit a benign domain's "Allow" verdict.
        string host = "unknown";
        if (!string.IsNullOrEmpty(context.Url))
        {
            if (Uri.TryCreate(context.Url, UriKind.Absolute, out var uri))
                host = uri.Host.ToLowerInvariant();
        }
        return $"pipe_cache_{context.IsHeadless}_{host}_{contentHash}";
    }

    /// <summary>
    /// Safely cleans up long term blocks but keeps short term allow passes ephemeral.
    /// </summary>
    private static TimeSpan DetermineTtl(UnifiedVerdictDataModel verdict)
    {
        if (verdict.Directive == ActionDirective.Allow)
        {
            // Clear content is cached for a moderate amount of time
            return TimeSpan.FromMinutes(60); 
        }
        else
        {
            // Malicious content or blocked nodes are cached longer to save heavy CPU cycles during frequent retries
            return TimeSpan.FromHours(24);
        }
    }
}

