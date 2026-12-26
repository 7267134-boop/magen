namespace Magen.FastPath;

using Magen.Shared;

internal enum ListKind { Whitelist, Blacklist }

/// <summary>
/// DYNAMIC WHITELIST / BLACKLIST STORE ✦ (docs/DYNAMIC-INTENSITY.md §3).
/// User/admin-managed entries layered ON TOP of static community lists with
/// HIGHER precedence. Features:
///   • O(1) exact-domain lookup (suffix semantics stay with RadixRuleSet ⟲).
///   • Concurrent read-parallelism via ReaderWriterLockSlim + lock-free empty fast path.
///   • Per-entry Priority (0=user, 1=cloud, 2=admin), TTL, Reason (audit ⟲).
///   • Expiration: lazy on lookup + sweep; expired ⇒ ABSENT, never trusted ⟲.
///   • CONFLICT LADDER (deterministic, doc §3):
///       highest Priority wins → tie: Block beats Allow (deny-bias ⟲ fail-closed).
///   • Storage budget via ResourceGovernor; eviction expired-first → lowest-priority → oldest.
/// </summary>
internal sealed class DynamicListStore : IDisposable
{
    public const int PriorityUser = 0;
    public const int PriorityCloud = 1;
    public const int PriorityAdmin = 2;

    internal sealed record DynamicEntry(
        string Domain,
        bool IsBlock,
        int Priority,
        string Source,
        DateTimeOffset AddedUtc,
        DateTimeOffset ExpiresUtc,
        string Reason)
    {
        /// <summary>
        /// Payload byte estimate only — per-entry +96B structural overhead is
        /// accounted once inside <see cref="ResourceGovernor"/>.
        /// </summary>
        public int EstimateBytes =>
            ((Domain?.Length ?? 0) + (Reason?.Length ?? 0) + (Source?.Length ?? 0)) * sizeof(char) +
            ((Domain?.Length > 0 ? 24 : 0) + (Reason?.Length > 0 ? 24 : 0) + (Source?.Length > 0 ? 24 : 0));
    }

    private readonly ReaderWriterLockSlim _rwLock = new(LockRecursionPolicy.NoRecursion);
    // LOW-38 (SCR-20261226-22): Guard RWLock against ObjectDisposedException on shutdown races.
    private int _disposed;
    // Keys are always lowercased via DomainVerdictEngine.Normalize → fast Ordinal comparer.
    private readonly Dictionary<string, DynamicEntry> _whitelist = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DynamicEntry> _blacklist = new(StringComparer.Ordinal);
    private readonly ResourceGovernor _governor;
    private static readonly int MaxReasonLength = 512;
    private int _totalCount;

    public DynamicListStore(ResourceGovernor governor)
    {
        _governor = governor ?? throw new ArgumentNullException(nameof(governor));
    }

    /// <summary>Adds/updates an entry. Already-expired input ⇒ ignored ⟲ safe behavior.</summary>
    public bool Add(ListKind kind, DynamicEntry entry, long nowTicks)
    {
        if (entry is null || string.IsNullOrWhiteSpace(entry.Domain)) return false;
        if (entry.ExpiresUtc.UtcTicks <= nowTicks) return false;

        // Canonicalize domain consistently with DomainVerdictEngine.Normalize
        // so "www.example.com" / "example.com." entries always match DNS queries.
        var canonical = DomainVerdictEngine.Normalize(entry.Domain);
        if (canonical.Length == 0 || !canonical.Contains('.') || UrlPrefixRuleStore.IsBarePublicSuffix(canonical.AsSpan()))
            return false; // SCR-20261226-17 (MED-80): Reject bare TLDs & public suffixes (e.g. co.il).
        string? clampedReason = entry.Reason is { Length: > 0 } r && r.Length > MaxReasonLength
            ? r[..MaxReasonLength]
            : entry.Reason;
        if (!string.Equals(canonical, entry.Domain, StringComparison.Ordinal) ||
            !ReferenceEquals(clampedReason, entry.Reason))
        {
            entry = entry with { Domain = canonical, Reason = clampedReason! };
        }

        var map = kind == ListKind.Whitelist ? _whitelist : _blacklist;
        var ns = kind == ListKind.Whitelist
            ? CacheNamespace.DynamicWhitelist : CacheNamespace.DynamicBlacklist;

        _rwLock.EnterWriteLock();
        try
        {
            // STOR-17: Pre-check total namespace budget before removing old or evicting existing entries
            // so a single oversized update can never wipe the entire list.
            var bytes = entry.EstimateBytes;
            if ((long)bytes + ResourceGovernor.EntryOverheadBytes > _governor.Budget(ns))
            {
                _governor.CountOverflow(ns);
                return false;
            }

            // SCR-20261226-17 (MED-80): Prevent lower-priority entries from overwriting live higher-priority entries
            // (e.g. PriorityUser cannot overwrite PriorityAdmin).
            if (map.TryGetValue(canonical, out var existingLive) &&
                existingLive.ExpiresUtc.UtcTicks > nowTicks &&
                entry.Priority < existingLive.Priority)
            {
                return false;
            }

            // Pre-check total reclaimable capacity BEFORE removing old or evicting anything so a failed
            // insert leaves the store completely untouched.
            long reclaimable = existingLive is not null ? existingLive.EstimateBytes + ResourceGovernor.EntryOverheadBytes : 0L;
            foreach (var kv in map)
            {
                if (string.Equals(kv.Key, canonical, StringComparison.Ordinal))
                    continue;
                if (kv.Value.ExpiresUtc.UtcTicks <= nowTicks || kv.Value.Priority <= entry.Priority)
                    reclaimable += kv.Value.EstimateBytes + ResourceGovernor.EntryOverheadBytes;
            }
            long available = _governor.Budget(ns) - _governor.Used(ns) + reclaimable;
            if (available < (long)bytes + ResourceGovernor.EntryOverheadBytes)
            {
                _governor.CountOverflow(ns);
                return false;
            }

            // Replace-in-place keeps byte accounting exact on overwrite.
            if (map.Remove(canonical, out var old))
            {
                _governor.Release(ns, old.EstimateBytes);
            }

            while (!_governor.TryReserveAndCommit(ns, bytes))
            {
                if (!EvictLowestLocked(kind, ns, nowTicks, entry.Priority))
                {
                    if (old is not null && _governor.TryReserveAndCommit(ns, old.EstimateBytes))
                        map[canonical] = old;
                    _governor.CountOverflow(ns);
                    Volatile.Write(ref _totalCount, _whitelist.Count + _blacklist.Count);
                    return false; // never exceed budget ⟲
                }
            }

            map[canonical] = entry;
            Volatile.Write(ref _totalCount, _whitelist.Count + _blacklist.Count);
            return true;
        }
        finally
        {
            _rwLock.ExitWriteLock();
        }
    }

    /// <summary>User un-list action.</summary>
    public bool Remove(ListKind kind, string domain)
    {
        var canonical = DomainVerdictEngine.Normalize(domain);
        if (canonical.Length == 0) return false;

        var map = kind == ListKind.Whitelist ? _whitelist : _blacklist;
        var ns = kind == ListKind.Whitelist
            ? CacheNamespace.DynamicWhitelist : CacheNamespace.DynamicBlacklist;

        _rwLock.EnterWriteLock();
        try
        {
            if (!map.Remove(canonical, out var e)) return false;
            _governor.Release(ns, e.EstimateBytes);
            Volatile.Write(ref _totalCount, _whitelist.Count + _blacklist.Count);
            return true;
        }
        finally
        {
            _rwLock.ExitWriteLock();
        }
    }

    /// <summary>
    /// DYNAMIC RESOLUTION layered over the static verdict:
    ///   dynamic entry exists ⇒ its decision wins (conflict ladder),
    ///   no live entry ⇒ null ⇒ caller falls back to community lists.
    /// Expired ⇒ treated absent (never trusted).
    /// </summary>
    public VerdictKind? Resolve(string domain, long nowTicks)
    {
        if (Volatile.Read(ref _totalCount) == 0) return null;

        var canonical = DomainVerdictEngine.Normalize(domain);
        if (canonical.Length == 0) return null;

        return ResolveNormalized(canonical, nowTicks);
    }

    /// <summary>
    /// Hot-path overload for callers that have already normalized the domain
    /// via <see cref="DomainVerdictEngine.Normalize"/>. Zero-lock when store is empty.
    /// </summary>
    internal VerdictKind? ResolveNormalized(string canonical, long nowTicks)
    {
        if (Volatile.Read(ref _totalCount) == 0 || string.IsNullOrEmpty(canonical))
            return null;

        _rwLock.EnterReadLock();
        try
        {
            var wl = FindLive(_whitelist, canonical, nowTicks);
            var bl = FindLive(_blacklist, canonical, nowTicks);

            if (wl == null && bl == null) return null;
            if (wl == null) return VerdictKind.Block;
            if (bl == null) return VerdictKind.Allow;

            // ── Conflict ladder (doc §3): PriorityAdmin(2) > PriorityCloud(1) > PriorityUser(0)
            //    → tie at equal priority: deny-bias (Block beats Allow) BEFORE recency ──
            if (wl.Priority != bl.Priority)
                return wl.Priority > bl.Priority ? VerdictKind.Allow : VerdictKind.Block;

            return VerdictKind.Block;
        }
        finally
        {
            _rwLock.ExitReadLock();
        }
    }

    private static DynamicEntry? FindLive(Dictionary<string, DynamicEntry> map,
                                          string domain, long nowTicks)
    {
        if (map.TryGetValue(domain, out var exact) && exact.ExpiresUtc.UtcTicks > nowTicks)
            return exact;

        return WalkParentDomains(map, domain, nowTicks);
    }

    private static DynamicEntry? WalkParentDomains(Dictionary<string, DynamicEntry> map,
                                                   string domain, long nowTicks)
    {
        int dot = domain.IndexOf('.');
        while (dot > 0 && dot + 1 < domain.Length)
        {
            string parentDomain = domain[(dot + 1)..];
            if (!parentDomain.Contains('.') || UrlPrefixRuleStore.IsBarePublicSuffix(parentDomain.AsSpan()))
                break; // never match bare TLD or public suffix (MED-80)
            if (map.TryGetValue(parentDomain, out var parentEntry) && parentEntry.ExpiresUtc.UtcTicks > nowTicks)
                return parentEntry;
            dot = domain.IndexOf('.', dot + 1);
        }
        return null;
    }

    /// <summary>Sweep expired entries across both lists (timer/test entry point).</summary>
    public int EvictExpired(long nowTicks)
    {
        if (Volatile.Read(ref _totalCount) == 0) return 0;

        _rwLock.EnterWriteLock();
        try
        {
            var removed = SweepExpired(_whitelist, CacheNamespace.DynamicWhitelist, nowTicks)
                        + SweepExpired(_blacklist, CacheNamespace.DynamicBlacklist, nowTicks);
            if (removed > 0)
                Volatile.Write(ref _totalCount, _whitelist.Count + _blacklist.Count);
            return removed;
        }
        finally
        {
            _rwLock.ExitWriteLock();
        }
    }

    /// <summary>
    /// LIVE entries of one list, for persistence snapshots. Expired entries are
    /// NOT exported — a restart must never resurrect stale trust decisions ⟲.
    /// </summary>
    public IReadOnlyList<DynamicEntry> Export(ListKind kind, long nowTicks)
    {
        var map = kind == ListKind.Whitelist ? _whitelist : _blacklist;
        _rwLock.EnterReadLock();
        try
        {
            if (map.Count == 0) return Array.Empty<DynamicEntry>();
            var list = new List<DynamicEntry>(map.Count);
            foreach (var e in map.Values)
            {
                if (e.ExpiresUtc.UtcTicks > nowTicks)
                    list.Add(e);
            }
            return list;
        }
        finally
        {
            _rwLock.ExitReadLock();
        }
    }

    /// <summary>Total live entry count across both lists (telemetry, zero-allocation).</summary>
    public int LiveCount(long nowTicks)
    {
        if (Volatile.Read(ref _totalCount) == 0) return 0;

        _rwLock.EnterReadLock();
        try
        {
            var count = 0;
            foreach (var e in _whitelist.Values)
                if (e.ExpiresUtc.UtcTicks > nowTicks) count++;
            foreach (var e in _blacklist.Values)
                if (e.ExpiresUtc.UtcTicks > nowTicks) count++;
            return count;
        }
        finally
        {
            _rwLock.ExitReadLock();
        }
    }

    private int SweepExpired(Dictionary<string, DynamicEntry> map,
                             CacheNamespace ns, long nowTicks)
    {
        List<string>? expired = null;
        foreach (var kv in map)
        {
            if (kv.Value.ExpiresUtc.UtcTicks <= nowTicks)
                (expired ??= new List<string>()).Add(kv.Key);
        }

        if (expired is null) return 0;

        for (var i = 0; i < expired.Count; i++)
        {
            if (map.Remove(expired[i], out var e))
                _governor.Release(ns, e.EstimateBytes);
        }
        return expired.Count;
    }

    private bool EvictLowestLocked(ListKind kind, CacheNamespace ns, long nowTicks, int incomingPriority)
    {
        var map = kind == ListKind.Whitelist ? _whitelist : _blacklist;

        string? victimKey = null;
        DynamicEntry? victim = null;
        var victimExpired = false;

        foreach (var kv in map)
        {
            var entry = kv.Value;
            var isExpired = entry.ExpiresUtc.UtcTicks <= nowTicks;

            // Never let lower-priority floods evict live higher-priority (e.g. PriorityAdmin) entries!
            if (!isExpired && entry.Priority > incomingPriority)
                continue;

            if (victim == null)
            {
                victim = entry;
                victimKey = kv.Key;
                victimExpired = isExpired;
                continue;
            }

            // Always evict expired entries before any live entry regardless of priority.
            if (isExpired && !victimExpired)
            {
                victim = entry;
                victimKey = kv.Key;
                victimExpired = true;
                continue;
            }
            if (!isExpired && victimExpired)
                continue;

            if (entry.Priority < victim.Priority ||
                (entry.Priority == victim.Priority &&
                 entry.ExpiresUtc < victim.ExpiresUtc))
            {
                victim = entry;
                victimKey = kv.Key;
            }
        }

        if (victimKey == null || victim == null)
            return false;

        _governor.Release(ns, victim.EstimateBytes);
        map.Remove(victimKey);
        return true;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
            _rwLock.Dispose();
    }
}
