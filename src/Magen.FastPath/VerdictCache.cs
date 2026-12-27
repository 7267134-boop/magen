namespace Magen.FastPath;

using Magen.Shared;

/// <summary>
/// Multi-tier verdict cache ⟲ (docs/module-2-fastpath/verdict-cache.md).
/// Tier T3 semantics recovered from legacy PipelineCache:
///   • allocation-free struct key (epoch, isHeadless, host, contentHash) (PERF-05)
///   • asymmetric TTL: Allow=60min, everything else=24h ⟲
///   • cache-hit verdicts re-bind RequestId and report Source=CacheHit ⟲
///   • O(log N) expiry eviction via PriorityQueue + ReaderWriterLockSlim for concurrent reads.
/// </summary>
internal sealed class VerdictCache : IDisposable
{
    private readonly record struct VerdictKey(uint Epoch, bool IsHeadless, string Host, string ContentHash);

    private sealed class Entry
    {
        public UnifiedVerdict Verdict = null!;
        public DateTimeOffset ExpiresAt;
        public long Version;
        public int HitCount;
    }

    private readonly ReaderWriterLockSlim _rwLock = new(LockRecursionPolicy.NoRecursion);
    // LOW-38 (SCR-20261226-22): Guard RWLock against ObjectDisposedException on shutdown races.
    private int _disposed;
    private readonly Dictionary<VerdictKey, Entry> _map = new();
    private readonly PriorityQueue<(VerdictKey Key, long Version), long> _expiryHeap = new();
    private readonly int _capacity;
    private readonly Func<DateTimeOffset> _utcNow;

    public VerdictCache(int capacity = 20_000, Func<DateTimeOffset>? utcNow = null)
    {
        _capacity = Math.Max(1, capacity);
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
    }

    /// <summary>Key composition ⟲ + epoch ✦ (kept for diagnostics &amp; tests).</summary>
    public static string BuildKey(bool isHeadless, string host, string contentHash, uint policyEpoch)
        => $"{policyEpoch}|{isHeadless}|{NormalizeHost(host)}|{contentHash}";

    public void Store(bool isHeadless, string host, string contentHash, uint epoch,
                      UnifiedVerdict verdict)
    {
        ArgumentNullException.ThrowIfNull(verdict);

        var key = new VerdictKey(epoch, isHeadless, NormalizeHost(host), contentHash ?? string.Empty);

        // ⟲ RECOVERED asymmetric TTL — blocks cached far longer than allows.
        var ttl = verdict.Directive == ActionDirective.Allow
            ? Constants.CacheTtlAllow
            : Constants.CacheTtlBlock;
        var expiresAt = _utcNow() + ttl;

        _rwLock.EnterWriteLock();
        try
        {
            if (_map.TryGetValue(key, out var existing))
            {
                existing.Verdict = verdict;
                existing.ExpiresAt = expiresAt;
                existing.Version++;
                EnqueueExpiryLocked(key, existing.Version, expiresAt.UtcTicks);
                return;
            }

            if (_map.Count >= _capacity)
                EvictOldestLocked();

            var entry = new Entry { Verdict = verdict, ExpiresAt = expiresAt, Version = 1 };
            _map[key] = entry;
            EnqueueExpiryLocked(key, entry.Version, expiresAt.UtcTicks);
        }
        finally
        {
            _rwLock.ExitWriteLock();
        }
    }

    /// <summary>Zero-allocation directive lookup for FastPath domain/URL checks.</summary>
    public bool TryGetDirective(bool isHeadless, string host, string contentHash,
                                uint epoch, out ActionDirective directive)
    {
        var key = new VerdictKey(epoch, isHeadless, NormalizeHost(host), contentHash ?? string.Empty);
        var now = _utcNow();

        _rwLock.EnterReadLock();
        try
        {
            if (_map.TryGetValue(key, out var e) && e.ExpiresAt > now)
            {
                System.Threading.Interlocked.Increment(ref e.HitCount);
                directive = e.Verdict.Directive;
                return true;
            }
        }
        finally
        {
            _rwLock.ExitReadLock();
        }

        directive = default;
        return false;
    }

    /// <summary>Hit ⇒ returns a copy with Source=CacheHit and the CURRENT RequestId ⟲.</summary>
    public UnifiedVerdict? TryGet(bool isHeadless, string host, string contentHash,
                                  uint epoch, Guid currentRequestId)
    {
        var key = new VerdictKey(epoch, isHeadless, NormalizeHost(host), contentHash ?? string.Empty);
        var now = _utcNow();

        _rwLock.EnterReadLock();
        try
        {
            if (!_map.TryGetValue(key, out var e))
                return null;

            if (e.ExpiresAt > now)
            {
                System.Threading.Interlocked.Increment(ref e.HitCount);
                return e.Verdict with
                {
                    RequestId = currentRequestId,
                    Source = SourceLayer.CacheHit
                };
            }
        }
        finally
        {
            _rwLock.ExitReadLock();
        }

        // Lazy removal of expired entry under write lock.
        _rwLock.EnterWriteLock();
        try
        {
            if (_map.TryGetValue(key, out var e))
            {
                if (e.ExpiresAt <= now)
                {
                    _map.Remove(key);
                    return null;
                }

                return e.Verdict with
                {
                    RequestId = currentRequestId,
                    Source = SourceLayer.CacheHit
                };
            }
            return null;
        }
        finally
        {
            _rwLock.ExitWriteLock();
        }
    }

    /// <summary>Sweep expired entries. Called by a timer in production; tests call directly.</summary>
    public int EvictExpired()
    {
        var now = _utcNow();
        var removed = 0;
        _rwLock.EnterWriteLock();
        try
        {
            List<VerdictKey>? expired = null;
            foreach (var kv in _map)
            {
                if (kv.Value.ExpiresAt <= now)
                    (expired ??= new List<VerdictKey>()).Add(kv.Key);
            }

            if (expired is not null)
            {
                for (var i = 0; i < expired.Count; i++)
                {
                    if (_map.Remove(expired[i]))
                        removed++;
                }

                if (_expiryHeap.Count > _map.Count * 2 + 64)
                    RebuildExpiryHeapLocked();
            }
        }
        finally
        {
            _rwLock.ExitWriteLock();
        }
        return removed;
    }

    private void EnqueueExpiryLocked(VerdictKey key, long version, long expiresTicks)
    {
        _expiryHeap.Enqueue((key, version), expiresTicks);
        if (_expiryHeap.Count > _map.Count * 2 + 64)
            RebuildExpiryHeapLocked();
    }

    private void RebuildExpiryHeapLocked()
    {
        _expiryHeap.Clear();
        foreach (var kv in _map)
            _expiryHeap.Enqueue((kv.Key, kv.Value.Version), kv.Value.ExpiresAt.UtcTicks);
    }

    private void EvictOldestLocked()
    {
        // SCR-20261214-17: Expired-first + CLOCK-LFU scan-resistant eviction.
        var now = _utcNow();
        int maxSecondChanceProbes = 16;
        int probes = 0;

        while (_expiryHeap.TryDequeue(out var item, out var prio))
        {
            if (!_map.TryGetValue(item.Key, out var entry) || entry.Version != item.Version)
                continue;

            // Always evict genuinely expired entries first.
            if (entry.ExpiresAt <= now)
            {
                _map.Remove(item.Key);
                return;
            }

            int hits = System.Threading.Volatile.Read(ref entry.HitCount);
            if (hits > 0 && probes < maxSecondChanceProbes)
            {
                // Decay frequency (halve) and grant a second chance above 1-hit scan noise.
                System.Threading.Volatile.Write(ref entry.HitCount, hits >> 1);
                entry.Version++;
                long boostedPrio = Math.Max(prio, now.UtcTicks) + Constants.CacheTtlBlock.Ticks;
                EnqueueExpiryLocked(item.Key, entry.Version, boostedPrio);
                probes++;
                continue;
            }

            _map.Remove(item.Key);
            return;
        }

        // Defensive fallback if heap was somehow empty/out-of-sync.
        VerdictKey? oldestKey = null;
        var oldest = DateTimeOffset.MaxValue;
        foreach (var kv in _map)
        {
            if (kv.Value.ExpiresAt < oldest)
            {
                oldest = kv.Value.ExpiresAt;
                oldestKey = kv.Key;
            }
        }
        if (oldestKey.HasValue) _map.Remove(oldestKey.Value);
    }

    // ── Targeted invalidation ⟲ task extension (content/reputation/policy change) ──

    public int Count
    {
        get
        {
            _rwLock.EnterReadLock();
            try { return _map.Count; }
            finally { _rwLock.ExitReadLock(); }
        }
    }

    /// <summary>
    /// Drops every cached verdict for one host across ALL epochs, content hashes,
    /// and headless variants (reputation changed / manual unblock ⇒ re-evaluate).
    /// Returns the number of entries removed.
    /// </summary>
    public int InvalidateHost(string host)
    {
        var normalized = NormalizeHost(host);
        _rwLock.EnterWriteLock();
        try
        {
            List<VerdictKey>? keys = null;
            foreach (var k in _map.Keys)
            {
                if (string.Equals(k.Host, normalized, StringComparison.Ordinal))
                    (keys ??= new List<VerdictKey>()).Add(k);
            }
            if (keys is null) return 0;

            for (var i = 0; i < keys.Count; i++)
                _map.Remove(keys[i]);

            if (_expiryHeap.Count > _map.Count * 2 + 64)
                RebuildExpiryHeapLocked();

            return keys.Count;
        }
        finally
        {
            _rwLock.ExitWriteLock();
        }
    }

    /// <summary>
    /// Policy nuclear option: drop EVERYTHING.
    /// </summary>
    public void Clear()
    {
        _rwLock.EnterWriteLock();
        try
        {
            _map.Clear();
            _expiryHeap.Clear();
        }
        finally
        {
            _rwLock.ExitWriteLock();
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
            _rwLock.Dispose();
    }

    // SCR-20261226-17 (MED-79): Delegate host canonicalization to DomainVerdictEngine.Normalize
    // so www., UTS-46 dots, and IDN Punycode strictly match DNS fast-path keys.
    private static string NormalizeHost(string host) => DomainVerdictEngine.Normalize(host);
}
