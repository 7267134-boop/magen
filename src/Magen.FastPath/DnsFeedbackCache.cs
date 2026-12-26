namespace Magen.FastPath;

using System.Collections.Concurrent;
using Magen.Shared;

/// <summary>
/// DNS DYNAMIC FEEDBACK CACHE ⟲ (fast-path finalization prompt Part B).
/// The learning layer between deep inspection and the microsecond DNS stage:
/// when the MITM proxy / AI scores an unknown domain, the verdict lands here,
/// so FUTURE queries short-circuit without re-entering the heavy proxy.
///
/// STRUCTURE: ConcurrentDictionary (striped locks internally) with bounded
/// capacity — overflow drops EXPIRED entries first, then oldest-expiry.
/// TTL mirrors VerdictCache doctrine: Block=24h, Allow=1h ⟲ asymmetric.
/// </summary>
internal sealed class DnsFeedbackCache : IDnsFeedbackReporter, IDisposable
{
    private sealed class Entry { public byte Verdict; public long ExpiresTicks; }

    private readonly ConcurrentDictionary<string, Entry> _map =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly int _capacity;
    private readonly TimeSpan _blockTtl = Constants.CacheTtlBlock;
    private readonly TimeSpan _allowTtl = Constants.CacheTtlAllow;
    private readonly IUnifiedPolicyProvider? _policyProvider;
    private int _trimming;
    private int _policyEpoch;
    private int _disposed;
    public long Evictions;

    public uint PolicyEpoch => unchecked((uint)Volatile.Read(ref _policyEpoch));

    internal bool IsBoundToPolicyProvider => _policyProvider is not null;

    /// <summary>Clears all cached DNS feedback entries (e.g., on PolicyEpoch / tier change).</summary>
    public void Clear() => _map.Clear();

    private void OnPolicyChanged(UnifiedPolicySnapshot _)
    {
        // SCR-20261226-16 (MED-66): Automatically advance epoch and evict stale feedback on policy changes.
        Interlocked.Increment(ref _policyEpoch);
        _map.Clear();
    }

    /// <summary>Advances PolicyEpoch and clears stale Allow entries so stricter tiers never inherit lax Allows.</summary>
    public void AdvancePolicyEpoch(uint newEpoch)
    {
        int prev = Volatile.Read(ref _policyEpoch);
        int next = unchecked((int)newEpoch);
        if (next != prev)
        {
            Volatile.Write(ref _policyEpoch, next);
            _map.Clear();
        }
    }

    public DnsFeedbackCache(int capacity = 50_000, IUnifiedPolicyProvider? policyProvider = null)
    {
        _capacity = Math.Max(1, capacity);
        _policyProvider = policyProvider;
        if (_policyProvider is not null)
            _policyProvider.PolicyChanged += OnPolicyChanged;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        if (_policyProvider is not null)
            _policyProvider.PolicyChanged -= OnPolicyChanged;
    }

    public int Count => _map.Count;

    public bool TryGet(string domain, long nowTicks, out VerdictKind verdict)
    {
        var canonical = DomainVerdictEngine.Normalize(domain);
        if (canonical.Length > 0 && _map.TryGetValue(canonical, out var e))
        {
            if (nowTicks < e.ExpiresTicks)
            {
                verdict = (VerdictKind)e.Verdict;
                return true;
            }
            // DNS-14: Atomic value-matched removal prevents deleting a concurrently refreshed entry.
            _map.TryRemove(new KeyValuePair<string, Entry>(canonical, e)); // lazy expiry ⟲
        }
        verdict = default;
        return false;
    }

    /// <summary>
    /// Feedback write ⟲ prompt Part B. Called by the proxy/AI stage.
    /// SCR-20261222-08 / HIGH-50: Only ActionDirective.Allow maps to VerdictKind.Allow;
    /// RemoveNode / BlurNode evict any stale Allow without downgrading an existing Block.
    /// </summary>
    public void Report(string domain, ActionDirective directive)
    {
        var nowTicks = DateTime.UtcNow.Ticks;
        if (directive == ActionDirective.BlockConnection)
        {
            Report(domain, VerdictKind.Block, nowTicks);
        }
        else if (directive == ActionDirective.Allow)
        {
            Report(domain, VerdictKind.Allow, nowTicks);
        }
        else
        {
            var canonical = DomainVerdictEngine.Normalize(domain);
            if (canonical.Length > 0 &&
                _map.TryGetValue(canonical, out var existing) &&
                existing.Verdict == (byte)VerdictKind.Allow)
            {
                _map.TryRemove(new KeyValuePair<string, Entry>(canonical, existing));
            }
        }
    }

    public void Report(string domain, VerdictKind verdict, long nowTicks)
    {
        var canonical = DomainVerdictEngine.Normalize(domain);
        if (canonical.Length == 0) return;

        TrimExpiredThenOldest(nowTicks);
        var next = new Entry
        {
            Verdict = (byte)verdict,
            ExpiresTicks = nowTicks
                + (verdict == VerdictKind.Block ? _blockTtl.Ticks : _allowTtl.Ticks),
        };

        // SCR-20261226-16 (MED-66): A single Allow report must NEVER overwrite a live unexpired Block.
        _map.AddOrUpdate(
            canonical,
            static (_, state) => state.Next,
            static (_, existing, state) =>
            {
                if (state.Verdict == VerdictKind.Allow &&
                    existing.Verdict == (byte)VerdictKind.Block &&
                    state.NowTicks < existing.ExpiresTicks)
                {
                    return existing;
                }
                return state.Next;
            },
            (Verdict: verdict, NowTicks: nowTicks, Next: next));
    }

    /// <summary>Removes a domain (manual un-block / whitelist action).</summary>
    public bool Remove(string domain)
    {
        var canonical = DomainVerdictEngine.Normalize(domain);
        return canonical.Length > 0 && _map.TryRemove(canonical, out _);
    }

    /// <summary>
    /// BATCH eviction: one O(n) pass removes ALL expired entries AND enough
    /// oldest live entries to reach 90% of capacity, gated to one concurrent
    /// trimmer and anchored to <paramref name="nowTicks"/>.
    /// </summary>
    private void TrimExpiredThenOldest(long nowTicks)
    {
        if (_map.Count <= _capacity) return;
        if (Interlocked.CompareExchange(ref _trimming, 1, 0) != 0) return;

        try
        {
            if (_map.Count <= _capacity) return;

            var target = Math.Max(1, (int)(_capacity * 0.9)); // trim to 90%
            var expired = new List<KeyValuePair<string, Entry>>();
            var survivors = new List<KeyValuePair<string, Entry>>();

            foreach (var kv in _map)
            {
                if (kv.Value.ExpiresTicks <= nowTicks)
                    expired.Add(kv);
                else
                    survivors.Add(kv);
            }

            long evicted = 0;

            // LOW-27 (SCR-20261226-22): Value-checked TryRemove avoids deleting a concurrently refreshed entry.
            foreach (var kv in expired)
            {
                if (_map.TryRemove(kv))
                    evicted++;
            }

            // If still over, remove enough OLDEST to reach target.
            if (_map.Count > target)
            {
                survivors.Sort(static (a, b) => a.Value.ExpiresTicks.CompareTo(b.Value.ExpiresTicks));
                var excess = _map.Count - target;
                for (var i = 0; i < excess && i < survivors.Count; i++)
                {
                    if (_map.TryRemove(survivors[i]))
                        evicted++;
                }
            }

            if (evicted > 0)
                Interlocked.Add(ref Evictions, evicted);
        }
        finally
        {
            Volatile.Write(ref _trimming, 0);
        }
    }
}
