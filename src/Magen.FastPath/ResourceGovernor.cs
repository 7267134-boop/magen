namespace Magen.FastPath;

using Magen.Shared;

/// <summary>
/// RESOURCE GOVERNOR ✦ (docs/DYNAMIC-INTENSITY.md §3).
/// Namespaced byte budgets enforced at insert time. Entry cost = payload + 96B
/// overhead (counted once here only). Overflow counted for telemetry; never throws.
/// Supports live budget updates from LoopbackConfigApi (BUG-04).
/// </summary>
internal enum CacheNamespace : byte
{ VisitHistory = 0, DynamicWhitelist = 1, DynamicBlacklist = 2, ScoreCache = 3 }

internal sealed class ResourceGovernor
{
    public const int EntryOverheadBytes = 96;

    internal sealed class NamespaceState
    {
        public long BudgetBytes;
        public long UsedBytes;
        public long OverflowCount;
    }

    private readonly Dictionary<CacheNamespace, NamespaceState> _namespaces = new();
    private readonly object _lock = new();

    public ResourceGovernor(IntensityProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);

        _namespaces[CacheNamespace.VisitHistory] =
            new NamespaceState { BudgetBytes = profile.HistoryBudgetBytes };
        _namespaces[CacheNamespace.DynamicWhitelist] =
            new NamespaceState { BudgetBytes = profile.WhitelistBudgetBytes };
        _namespaces[CacheNamespace.DynamicBlacklist] =
            new NamespaceState { BudgetBytes = profile.BlacklistBudgetBytes };
        _namespaces[CacheNamespace.ScoreCache] =
            new NamespaceState { BudgetBytes = profile.ScoreCacheBudgetBytes };
    }

    /// <summary>Updates namespace byte budgets live when config changes via PUT /api/config (BUG-04).</summary>
    public void UpdateBudgets(long historyBytes, long scoreCacheBytes, long whitelistBytes, long blacklistBytes)
    {
        lock (_lock)
        {
            _namespaces[CacheNamespace.VisitHistory].BudgetBytes = Math.Max(1024, historyBytes);
            _namespaces[CacheNamespace.ScoreCache].BudgetBytes = Math.Max(1024, scoreCacheBytes);
            _namespaces[CacheNamespace.DynamicWhitelist].BudgetBytes = Math.Max(1024, whitelistBytes);
            _namespaces[CacheNamespace.DynamicBlacklist].BudgetBytes = Math.Max(1024, blacklistBytes);
        }
    }

    public void UpdateBudgets(IntensityProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        UpdateBudgets(
            profile.HistoryBudgetBytes,
            profile.ScoreCacheBudgetBytes,
            profile.WhitelistBudgetBytes,
            profile.BlacklistBudgetBytes);
    }

    public long Used(CacheNamespace ns) { lock (_lock) return _namespaces[ns].UsedBytes; }
    public long Budget(CacheNamespace ns) { lock (_lock) return _namespaces[ns].BudgetBytes; }
    public long Overflow(CacheNamespace ns) { lock (_lock) return _namespaces[ns].OverflowCount; }

    /// <summary>
    /// Atomically checks budget and commits <c>payloadBytes + EntryOverheadBytes</c>
    /// under a single lock so concurrent writers cannot oversubscribe a namespace.
    /// </summary>
    public bool TryReserveAndCommit(CacheNamespace ns, int payloadBytes)
    {
        long cost = (long)Math.Max(0, payloadBytes) + EntryOverheadBytes;
        lock (_lock)
        {
            var st = _namespaces[ns];
            if (cost > st.BudgetBytes - st.UsedBytes)
                return false;
            st.UsedBytes += cost;
            return true;
        }
    }

    /// <summary>True when payload (+96B overhead) fits the namespace budget.</summary>
    public bool TryReserve(CacheNamespace ns, int payloadBytes)
    {
        long cost = (long)Math.Max(0, payloadBytes) + EntryOverheadBytes;
        lock (_lock)
        {
            var st = _namespaces[ns];
            return cost <= st.BudgetBytes - st.UsedBytes;
        }
    }

    public void Commit(CacheNamespace ns, int payloadBytes)
    {
        long cost = (long)Math.Max(0, payloadBytes) + EntryOverheadBytes;
        lock (_lock) _namespaces[ns].UsedBytes += cost;
    }

    public void Release(CacheNamespace ns, int payloadBytes)
    {
        long cost = (long)Math.Max(0, payloadBytes) + EntryOverheadBytes;
        lock (_lock)
        {
            var st = _namespaces[ns];
            st.UsedBytes = Math.Max(0, st.UsedBytes - cost);
        }
    }

    public void CountOverflow(CacheNamespace ns)
    {
        lock (_lock) _namespaces[ns].OverflowCount++;
    }
}
