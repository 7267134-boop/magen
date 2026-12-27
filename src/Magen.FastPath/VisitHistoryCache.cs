namespace Magen.FastPath;

using Magen.Shared;

/// <summary>
/// VISIT HISTORY CACHE ✦ (docs/DYNAMIC-INTENSITY.md §3).
/// The large dynamically managed cache for prior visits/pages/links/
/// classifications/scores. Governor-enforced budget (VisitHistory namespace)
/// + retention from the intensity profile.
///
/// KEY FAMILIES (poisoning defense ⟲):
///   (epoch, host)                 → prior-visit summary (zero-alloc struct key)
///
/// INVALIDATION MATRIX (doc §4):
///   policy reload   ⇒ epoch++ ⇒ keys implicitly stale (zero sweep)  ⟲
///   content changed ⇒ new SHA-256 ⇒ natural key miss
///   manual action   ⇒ InvalidateDomain / InvalidateContentHash (targeted) ✦
/// </summary>
internal sealed class VisitHistoryCache : IDisposable
{
    internal sealed record BlockedDomainView(
        string Host, string Directive, string Reason, DateTimeOffset TimestampUtc);

    internal sealed record VisitRecord(
        string Host,
        ActionDirective LastDirective,
        double LastScore,
        string ContentHash,
        IReadOnlyList<string> SampledLinkHosts,
        DateTimeOffset FirstSeenUtc,
        DateTimeOffset LastSeenUtc,
        int VisitCount,
        string Reason = "")
    {
        /// <summary>
        /// Payload byte estimate only — per-entry +96B structural overhead is
        /// accounted once inside <see cref="ResourceGovernor"/>.
        /// </summary>
        public int EstimateBytes
        {
            get
            {
                long chars = (long)(Host?.Length ?? 0) +
                             (ContentHash?.Length ?? 0) +
                             (Reason?.Length ?? 0);
                long overhead = (Host?.Length > 0 ? 24L : 0L) +
                                (ContentHash?.Length > 0 ? 24L : 0L) +
                                (Reason?.Length > 0 ? 24L : 0L);
                var links = SampledLinkHosts;
                if (links is not null)
                {
                    for (var i = 0; i < links.Count; i++)
                    {
                        var len = links[i]?.Length ?? 0;
                        chars += len;
                        if (len > 0) overhead += 24L;
                    }
                }
                long total = chars * sizeof(char) + overhead;
                return (int)Math.Min(total, int.MaxValue);
            }
        }
    }

    private readonly record struct CacheKey(uint Epoch, string Host);

    private sealed class CacheKeyComparer : IEqualityComparer<CacheKey>
    {
        public static readonly CacheKeyComparer Instance = new();

        public bool Equals(CacheKey x, CacheKey y) =>
            x.Epoch == y.Epoch &&
            StringComparer.OrdinalIgnoreCase.Equals(x.Host, y.Host);

        public int GetHashCode(CacheKey obj) =>
            HashCode.Combine(obj.Epoch, StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Host));
    }

    private sealed class Slot
    {
        public VisitRecord Record = null!;
        public long ExpiresTicks;
        public long Version;
        public byte ClockCredit;
    }

    private readonly ReaderWriterLockSlim _rwLock = new(LockRecursionPolicy.NoRecursion);
    // LOW-38 (SCR-20261226-22): Guard RWLock against ObjectDisposedException on shutdown races.
    private int _disposed;
    private readonly Dictionary<CacheKey, Slot> _map = new(CacheKeyComparer.Instance);
    // Min-heap of (key, version) ordered by ExpiresTicks for O(log N) eviction under load.
    private readonly PriorityQueue<(CacheKey Key, long Version), long> _expiryHeap = new();
    private readonly ResourceGovernor _governor;
    private readonly TimeSpan _retention;
    private readonly int _capacity;

    public VisitHistoryCache(ResourceGovernor governor, IntensityProfile profile)
    {
        _governor = governor ?? throw new ArgumentNullException(nameof(governor));
        ArgumentNullException.ThrowIfNull(profile);
        _retention = TimeSpan.FromDays(profile.HistoryRetentionDays);
        _capacity = (int)Math.Max(64, profile.HistoryBudgetBytes / 512); // ≥512B/record est.
    }

    public int Count
    {
        get
        {
            _rwLock.EnterReadLock();
            try { return _map.Count; }
            finally { _rwLock.ExitReadLock(); }
        }
    }

    /// <summary>Upserts a visit; repeat visits bump VisitCount ⟲ "never filter twice".</summary>
    public bool Record(VisitRecord record, uint policyEpoch, long nowTicks)
    {
        ArgumentNullException.ThrowIfNull(record);

        var normalizedHost = DomainVerdictEngine.Normalize(record.Host ?? string.Empty);
        if (!string.Equals(normalizedHost, record.Host, StringComparison.Ordinal))
            record = record with { Host = normalizedHost };
        var key = new CacheKey(policyEpoch, normalizedHost);
        var expires = nowTicks + _retention.Ticks;

        _rwLock.EnterWriteLock();
        try
        {
            if (_map.TryGetValue(key, out var slot))
            {
                var r = slot.Record;
                var updated = r with
                {
                    LastDirective = record.LastDirective,
                    LastScore = record.LastScore,
                    ContentHash = record.ContentHash,
                    SampledLinkHosts = record.SampledLinkHosts,
                    LastSeenUtc = record.LastSeenUtc,
                    VisitCount = r.VisitCount + 1,
                    Reason = string.IsNullOrEmpty(record.Reason) ? r.Reason : record.Reason
                };

                var oldBytes = r.EstimateBytes;
                var newBytes = updated.EstimateBytes;
                if (newBytes != oldBytes)
                {
                    // STOR-25: Reject single oversized upsert before evicting other cached visits.
                    if ((long)newBytes + ResourceGovernor.EntryOverheadBytes > _governor.Budget(CacheNamespace.VisitHistory))
                    {
                        _governor.CountOverflow(CacheNamespace.VisitHistory);
                        return false;
                    }
                    _governor.Release(CacheNamespace.VisitHistory, oldBytes);
                    while (!_governor.TryReserveAndCommit(CacheNamespace.VisitHistory, newBytes))
                    {
                        if (_map.Count <= 1)
                        {
                            // Cannot fit expanded record even alone — drop entry cleanly.
                            _map.Remove(key);
                            _governor.CountOverflow(CacheNamespace.VisitHistory);
                            return false;
                        }
                        EvictOldestLocked(nowTicks, excludeKey: key);
                    }
                }

                slot.Record = updated;
                slot.ExpiresTicks = expires;
                slot.Version++;
                slot.ClockCredit = (byte)Math.Min(4, updated.VisitCount);
                EnqueueExpiryLocked(key, slot.Version, expires);
                return true;
            }

            var payloadBytes = record.EstimateBytes;

            // SCR-20261214-17: Mirror STOR-25 guard on new-insert path so a single oversized record
            // never evicts 100% of existing history before failing the budget check.
            if ((long)payloadBytes + ResourceGovernor.EntryOverheadBytes > _governor.Budget(CacheNamespace.VisitHistory))
            {
                _governor.CountOverflow(CacheNamespace.VisitHistory);
                return false;
            }

            // Evict while at capacity OR while byte budget is exhausted.
            while (_map.Count >= _capacity ||
                   !_governor.TryReserveAndCommit(CacheNamespace.VisitHistory, payloadBytes))
            {
                if (_map.Count == 0)
                {
                    _governor.CountOverflow(CacheNamespace.VisitHistory);
                    return false; // single record exceeds total budget ⇒ never crash ⟲
                }

                EvictOldestLocked(nowTicks);
            }

            var newSlot = new Slot { Record = record, ExpiresTicks = expires, Version = 1, ClockCredit = (byte)Math.Min(4, Math.Max(0, record.VisitCount - 1)) };
            _map[key] = newSlot;
            EnqueueExpiryLocked(key, newSlot.Version, expires);
            return true;
        }
        finally
        {
            _rwLock.ExitWriteLock();
        }
    }

    /// <summary>
    /// PHASE 4 admin-audit projection: most recent blocked visits for the
    /// local Admin UI (AdminAuditApi). Never exports expired entries; only
    /// Directive==Block rows; newest-first, capped.
    /// </summary>
    public IReadOnlyList<BlockedDomainView> RecentBlocked(int max, long nowTicks)
    {
        var limit = Math.Clamp(max, 1, 500);
        _rwLock.EnterReadLock();
        try
        {
            if (_map.Count == 0) return Array.Empty<BlockedDomainView>();

            return _map.Values
                .Where(s => s.ExpiresTicks > nowTicks &&
                            s.Record.LastDirective == ActionDirective.BlockConnection)
                .OrderByDescending(s => s.Record.LastSeenUtc)
                .Take(limit)
                .Select(s => new BlockedDomainView(
                    s.Record.Host,
                    s.Record.LastDirective.ToString(),
                    s.Record.Reason,
                    s.Record.LastSeenUtc))
                .ToList();
        }
        finally
        {
            _rwLock.ExitReadLock();
        }
    }

    /// <summary>Prior-visit lookup. Expired ⇒ absent ⟲. Lock-parallel on live hits.</summary>
    public VisitRecord? TryGetVisit(string host, uint policyEpoch, long nowTicks)
    {
        if (string.IsNullOrWhiteSpace(host)) return null;
        var normalizedHost = DomainVerdictEngine.Normalize(host);
        if (normalizedHost.Length == 0) return null;
        var key = new CacheKey(policyEpoch, normalizedHost);

        _rwLock.EnterReadLock();
        try
        {
            if (!_map.TryGetValue(key, out var s)) return null;
            if (nowTicks < s.ExpiresTicks)
                return s.Record;
        }
        finally
        {
            _rwLock.ExitReadLock();
        }

        // Entry appeared expired: upgrade to write lock, re-check, and evict lazily.
        _rwLock.EnterWriteLock();
        try
        {
            if (!_map.TryGetValue(key, out var s)) return null;
            if (nowTicks >= s.ExpiresTicks)
            {
                RemoveLocked(key, s);
                return null;
            }
            return s.Record;
        }
        finally
        {
            _rwLock.ExitWriteLock();
        }
    }

    // ── Targeted invalidation ✦ (doc §4) ─────────────────────────────────

    /// <summary>Drops every entry matching the host across all epochs (user action / reputation delta).</summary>
    public int InvalidateDomain(string host)
    {
        if (string.IsNullOrWhiteSpace(host)) return 0;
        var normalizedHost = DomainVerdictEngine.Normalize(host);
        if (normalizedHost.Length == 0) return 0;

        _rwLock.EnterWriteLock();
        try
        {
            List<CacheKey>? keys = null;
            foreach (var k in _map.Keys)
            {
                if (StringComparer.OrdinalIgnoreCase.Equals(k.Host, normalizedHost))
                    (keys ??= new List<CacheKey>()).Add(k);
            }
            if (keys is null) return 0;

            for (var i = 0; i < keys.Count; i++)
            {
                if (_map.Remove(keys[i], out var slot))
                    _governor.Release(CacheNamespace.VisitHistory, slot.Record.EstimateBytes);
            }
            if (_expiryHeap.Count > _map.Count * 2 + 64)
                RebuildExpiryHeapLocked();
            return keys.Count;
        }
        finally
        {
            _rwLock.ExitWriteLock();
        }
    }

    /// <summary>Drops records carrying this content hash (content changed ✦).</summary>
    public int InvalidateContentHash(string contentHash)
    {
        if (string.IsNullOrEmpty(contentHash)) return 0;

        _rwLock.EnterWriteLock();
        try
        {
            List<CacheKey>? keys = null;
            foreach (var kv in _map)
            {
                if (kv.Value.Record.ContentHash == contentHash)
                    (keys ??= new List<CacheKey>()).Add(kv.Key);
            }
            if (keys is null) return 0;

            for (var i = 0; i < keys.Count; i++)
            {
                if (_map.Remove(keys[i], out var slot))
                    _governor.Release(CacheNamespace.VisitHistory, slot.Record.EstimateBytes);
            }
            if (_expiryHeap.Count > _map.Count * 2 + 64)
                RebuildExpiryHeapLocked();
            return keys.Count;
        }
        finally
        {
            _rwLock.ExitWriteLock();
        }
    }

    /// <summary>Full clear (policy nuclear option; epoch bump usually suffices).</summary>
    public void Clear()
    {
        _rwLock.EnterWriteLock();
        try
        {
            foreach (var slot in _map.Values)
                _governor.Release(CacheNamespace.VisitHistory, slot.Record.EstimateBytes);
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

    // ── internals ────────────────────────────────────────────────────────

    private void EnqueueExpiryLocked(CacheKey key, long version, long expiresTicks)
    {
        _expiryHeap.Enqueue((key, version), expiresTicks);

        // Compact stale versions so heap memory stays strictly O(_map.Count).
        if (_expiryHeap.Count > _map.Count * 2 + 64)
            RebuildExpiryHeapLocked();
    }

    private void RebuildExpiryHeapLocked()
    {
        _expiryHeap.Clear();
        foreach (var kv in _map)
            _expiryHeap.Enqueue((kv.Key, kv.Value.Version), kv.Value.ExpiresTicks);
    }

    private void RemoveLocked(CacheKey key, Slot slot)
    {
        _map.Remove(key);
        _governor.Release(CacheNamespace.VisitHistory, slot.Record.EstimateBytes);
    }

    private void EvictOldestLocked(long nowTicks, CacheKey? excludeKey = null)
    {
        (CacheKey Key, long Version, long Priority)? deferredExcluded = null;
        int secondChanceProbes = 0;

        while (_expiryHeap.TryDequeue(out var entry, out var prio))
        {
            if (!_map.TryGetValue(entry.Key, out var slot) || slot.Version != entry.Version)
                continue; // stale version or already removed

            if (excludeKey.HasValue && CacheKeyComparer.Instance.Equals(entry.Key, excludeKey.Value))
            {
                deferredExcluded = (entry.Key, entry.Version, prio);
                continue;
            }

            // Wave43 E4: Use separate bounded ClockCredit (never mutate VisitRecord.VisitCount!) with max-probe cap.
            if (slot.ClockCredit > 0 && secondChanceProbes < 16 && slot.ExpiresTicks > nowTicks && _map.Count > 4)
            {
                slot.ClockCredit--;
                slot.Version++;
                secondChanceProbes++;
                _expiryHeap.Enqueue((entry.Key, slot.Version), prio + TimeSpan.FromMinutes(30).Ticks);
                continue;
            }

            if (deferredExcluded.HasValue)
                _expiryHeap.Enqueue((deferredExcluded.Value.Key, deferredExcluded.Value.Version), deferredExcluded.Value.Priority);

            RemoveLocked(entry.Key, slot);
            return;
        }

        if (deferredExcluded.HasValue)
            _expiryHeap.Enqueue((deferredExcluded.Value.Key, deferredExcluded.Value.Version), deferredExcluded.Value.Priority);

        // Defensive fallback if heap was somehow out of sync with _map.
        CacheKey? oldestKey = null;
        Slot? oldestSlot = null;
        long oldest = long.MaxValue;
        foreach (var kv in _map)
        {
            if (excludeKey.HasValue && CacheKeyComparer.Instance.Equals(kv.Key, excludeKey.Value))
                continue;
            if (kv.Value.ExpiresTicks < oldest)
            {
                oldest = kv.Value.ExpiresTicks;
                oldestKey = kv.Key;
                oldestSlot = kv.Value;
            }
        }
        if (oldestKey.HasValue && oldestSlot != null)
            RemoveLocked(oldestKey.Value, oldestSlot);
    }
}
