namespace Magen.Interception;

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using Magen.Shared;

/// <summary>
/// PID correlation (Magen 2.3).
/// Event-driven ConcurrentDictionary with cached TrustDecision per flow (BUG-10 fix),
/// explicit socket-close removal (BUG-06 fix), and O(1)-amortized batch eviction (BUG-12 fix).
/// </summary>
internal sealed class ProcessCorrelationTable : IDisposable
{
    internal sealed class CorrelationEntry
    {
        public uint ProcessId;
        public bool IsHeadless;
        public bool TrustedOrKnown;
        public TrustDecision? Decision;
        public bool HasDecision;
        private long _lastSeenTicks;

        public long LastSeenTicks
        {
            get => Volatile.Read(ref _lastSeenTicks);
            set
            {
                // Wave43 F4: Monotonic CAS update prevents out-of-order stale ticks from moving LastSeenTicks backward.
                while (true)
                {
                    long cur = Volatile.Read(ref _lastSeenTicks);
                    if (value <= cur) return;
                    if (Interlocked.CompareExchange(ref _lastSeenTicks, value, cur) == cur) return;
                }
            }
        }

        public CorrelationEntry(
            uint processId,
            bool isHeadless,
            bool trustedOrKnown,
            long lastSeenTicks,
            TrustDecision? decision = null)
        {
            ProcessId = processId;
            IsHeadless = isHeadless;
            TrustedOrKnown = trustedOrKnown;
            _lastSeenTicks = lastSeenTicks;
            if (decision is not null)
            {
                Decision = decision;
                HasDecision = true;
            }
        }
    }

    private readonly ConcurrentDictionary<(uint src, ushort port, byte proto), CorrelationEntry> _bySource = new();
    private readonly ConcurrentQueue<(uint src, ushort port, byte proto)> _insertionOrder = new();
    // [R08-P1-03] Dual-Stack IPv6 correlation table keyed by allocation-free UInt128 address.
    private readonly ConcurrentDictionary<(UInt128 srcV6, ushort port, byte proto), CorrelationEntry> _bySourceV6 = new();
    private readonly ConcurrentQueue<(UInt128 srcV6, ushort port, byte proto)> _insertionOrderV6 = new();
    private readonly Func<uint, bool> _classifyHeadless;
    private readonly TimeSpan _ttl;
    private readonly int _capacity;
    private readonly Timer? _sweepTimer;
    private int _evicting;
    private int _evictingV6;
    private int _disposed;

    public int Count => _bySource.Count + _bySourceV6.Count;

    /// <summary>Converts an IPAddress (IPv4 or IPv6) into a canonical 128-bit key without heap allocations.</summary>
    internal static UInt128 ToCanonicalAddress128(IPAddress address)
    {
        var v6 = address.AddressFamily == AddressFamily.InterNetwork ? address.MapToIPv6() : address;
        Span<byte> bytes = stackalloc byte[16];
        if (!v6.TryWriteBytes(bytes, out int written) || written != 16)
            return UInt128.Zero;
        ulong hi = BinaryPrimitives.ReadUInt64BigEndian(bytes[..8]);
        ulong lo = BinaryPrimitives.ReadUInt64BigEndian(bytes[8..16]);
        return new UInt128(hi, lo);
    }

    /// <summary>Registers an IPv6 (or Dual-Stack) flow entry in the correlation table ([R08-P1-03]).</summary>
    public void OnConnectV6(uint pid, IPAddress srcAddress, ushort srcPort, byte proto, long nowTicks)
    {
        if (srcAddress.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> b4 = stackalloc byte[4];
            if (srcAddress.TryWriteBytes(b4, out _))
            {
                OnConnect(pid, BinaryPrimitives.ReadUInt32BigEndian(b4), srcPort, proto, nowTicks);
                return;
            }
        }
        EnsureCapacityV6(nowTicks);
        var key = (ToCanonicalAddress128(srcAddress), srcPort, proto);
        _bySourceV6[key] = new CorrelationEntry(pid, _classifyHeadless(pid), trustedOrKnown: false, nowTicks);
        EnqueueBoundedV6(key);
    }

    /// <summary>Resolves an IPv6 (or Dual-Stack) flow entry from the correlation table ([R08-P1-03]).</summary>
    public bool TryGetV6(IPAddress srcAddress, ushort srcPort, byte proto, long nowTicks,
        out uint pid, out bool isHeadless)
    {
        if (srcAddress.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> b4 = stackalloc byte[4];
            if (srcAddress.TryWriteBytes(b4, out _))
                return TryGet(BinaryPrimitives.ReadUInt32BigEndian(b4), srcPort, proto, nowTicks, out pid, out isHeadless);
        }
        var key = (ToCanonicalAddress128(srcAddress), srcPort, proto);
        if (!_bySourceV6.TryGetValue(key, out var e))
        {
            pid = 0;
            isHeadless = false;
            return false;
        }
        if (nowTicks - e.LastSeenTicks > _ttl.Ticks)
        {
            _bySourceV6.TryRemove(new KeyValuePair<(UInt128, ushort, byte), CorrelationEntry>(key, e));
            pid = 0;
            isHeadless = false;
            return false;
        }
        e.LastSeenTicks = nowTicks;
        pid = e.ProcessId;
        isHeadless = e.IsHeadless;
        return true;
    }

    public bool RemoveV6(IPAddress srcAddress, ushort srcPort, byte proto)
        => _bySourceV6.TryRemove((ToCanonicalAddress128(srcAddress), srcPort, proto), out _);

    public ProcessCorrelationTable(
        Func<uint, bool>? classifyHeadless = null,
        TimeSpan? ttl = null,
        int capacity = Constants.FlowTableCapacity,
        TimeSpan? sweepInterval = null)
    {
        _classifyHeadless = classifyHeadless ?? (_ => false);
        _ttl = ttl ?? Constants.FlowTableTtl;
        _capacity = capacity;

        var interval = sweepInterval ?? Constants.FlowTableSweepInterval;
        if (interval > TimeSpan.Zero && interval != Timeout.InfiniteTimeSpan)
        {
            _sweepTimer = new Timer(
                static state =>
                {
                    var table = (ProcessCorrelationTable)state!;
                    if (Volatile.Read(ref table._disposed) == 0)
                        table.EvictExpired(DateTimeOffset.UtcNow.UtcTicks);
                },
                this,
                interval,
                interval);
        }
    }

    /// <summary>Socket-layer connect event. Classification cached per PID at registration time.</summary>
    public void OnConnect(uint pid, uint srcAddr, ushort srcPort, byte proto, long nowTicks)
    {
        EnsureCapacity(nowTicks);
        var key = (srcAddr, srcPort, proto);
        _bySource[key] = new CorrelationEntry(
            pid,
            _classifyHeadless(pid),
            trustedOrKnown: false,
            nowTicks);
        EnqueueBounded(key);
    }

    /// <summary>Removes a closed socket entry immediately on WINDIVERT_EVENT_SOCKET_CLOSE (BUG-06).</summary>
    public bool Remove(uint srcAddr, ushort srcPort, byte proto)
        => _bySource.TryRemove((srcAddr, srcPort, proto), out _);

    /// <summary>Updates the cached TrustDecision on an existing flow entry asynchronously (BUG-06/BUG-10).</summary>
    public void UpdateDecision(uint srcAddr, ushort srcPort, byte proto, in TrustDecision decision)
    {
        if (_bySource.TryGetValue((srcAddr, srcPort, proto), out var entry))
        {
            entry.Decision = decision;
            entry.TrustedOrKnown = decision.IsTrustedSystemOnly();
            Volatile.Write(ref entry.HasDecision, true);
        }
    }

    /// <summary>
    /// Updates the cached TrustDecision ONLY if the entry still belongs to <paramref name="expectedPid"/>,
    /// preventing stale async classification writes after ephemeral port reuse (INT-13).
    /// </summary>
    public void UpdateDecision(uint srcAddr, ushort srcPort, byte proto, uint expectedPid, in TrustDecision decision)
    {
        if (TryGetEntryWithWildcardFallback(srcAddr, srcPort, proto, out var entry, out _) &&
            entry.ProcessId == expectedPid)
        {
            entry.Decision = decision;
            entry.TrustedOrKnown = decision.IsTrustedSystemOnly();
            Volatile.Write(ref entry.HasDecision, true);
        }
    }

    public bool TryGet(uint srcAddr, ushort srcPort, byte proto, long nowTicks,
        out uint pid, out bool isHeadless)
    {
        if (!_bySource.TryGetValue((srcAddr, srcPort, proto), out var e))
        { pid = 0; isHeadless = false; return false; }

        if (nowTicks - e.LastSeenTicks > _ttl.Ticks)
        {
            _bySource.TryRemove(new KeyValuePair<(uint, ushort, byte), CorrelationEntry>((srcAddr, srcPort, proto), e));
            pid = 0;
            isHeadless = false;
            return false;
        }

        e.LastSeenTicks = nowTicks;
        pid = e.ProcessId;
        isHeadless = e.IsHeadless;
        return true;
    }

    public int EvictExpired(long nowTicks)
    {
        var removed = 0;
        foreach (var kv in _bySource)
        {
            if (nowTicks - kv.Value.LastSeenTicks > _ttl.Ticks &&
                _bySource.TryRemove(new KeyValuePair<(uint, ushort, byte), CorrelationEntry>(kv.Key, kv.Value)))
            {
                removed++;
            }
        }
        foreach (var kv in _bySourceV6)
        {
            if (nowTicks - kv.Value.LastSeenTicks > _ttl.Ticks &&
                _bySourceV6.TryRemove(new KeyValuePair<(UInt128, ushort, byte), CorrelationEntry>(kv.Key, kv.Value)))
            {
                removed++;
            }
        }
        return removed;
    }

    public void RegisterWithTrust(uint pid, uint srcAddr, ushort srcPort, byte proto,
        bool isTrustedSystem, long nowTicks)
    {
        RegisterFull(pid, srcAddr, srcPort, proto,
            isHeadless: false,
            isTrustedSystem: isTrustedSystem,
            nowTicks: nowTicks);
    }

    public void RegisterFull(uint pid, uint srcAddr, ushort srcPort, byte proto,
        bool isHeadless, bool isTrustedSystem, long nowTicks)
    {
        EnsureCapacity(nowTicks);
        var key = (srcAddr, srcPort, proto);
        _bySource[key] = new CorrelationEntry(
            pid,
            isHeadless,
            isTrustedSystem,
            nowTicks);
        EnqueueBounded(key);
    }

    /// <summary>Registers full flow metadata including the resolved <see cref="TrustDecision"/> (BUG-10).</summary>
    public void RegisterFullWithDecision(uint pid, uint srcAddr, ushort srcPort, byte proto,
        bool isHeadless, in TrustDecision decision, long nowTicks)
    {
        EnsureCapacity(nowTicks);
        var key = (srcAddr, srcPort, proto);
        _bySource[key] = new CorrelationEntry(
            pid,
            isHeadless,
            decision.IsTrustedSystemOnly(),
            nowTicks,
            decision);
        EnqueueBounded(key);
    }

    public bool TryGetDetailed(uint srcAddr, ushort srcPort, byte proto, long nowTicks,
        out uint pid, out bool isHeadless, out bool trustedOrKnown)
    {
        if (!_bySource.TryGetValue((srcAddr, srcPort, proto), out var e))
        { pid = 0; isHeadless = false; trustedOrKnown = false; return false; }

        if (nowTicks - e.LastSeenTicks > _ttl.Ticks)
        {
            _bySource.TryRemove(new KeyValuePair<(uint, ushort, byte), CorrelationEntry>((srcAddr, srcPort, proto), e));
            pid = 0;
            isHeadless = false;
            trustedOrKnown = false;
            return false;
        }

        e.LastSeenTicks = nowTicks;
        pid = e.ProcessId;
        isHeadless = e.IsHeadless;
        trustedOrKnown = e.TrustedOrKnown;
        return true;
    }

    /// <summary>
    /// Hot-path lookup returning the cached <see cref="TrustDecision"/> when already resolved,
    /// avoiding per-packet Process.GetProcessById / WinVerifyTrust calls (BUG-10 fix).
    /// </summary>
    /// <summary>
    /// Hot-path lookup returning the cached <see cref="TrustDecision"/> with UDP wildcard
    /// <c>(0, srcPort, UDP)</c> fallback for sockets bound to INADDR_ANY (BUG-10 / INT-14).
    /// </summary>
    public bool TryGetWithDecision(
        uint srcAddr,
        ushort srcPort,
        byte proto,
        long nowTicks,
        out uint pid,
        out bool isHeadless,
        out bool hasDecision,
        out TrustDecision? decision)
    {
        if (!TryGetEntryWithWildcardFallback(srcAddr, srcPort, proto, out var e, out var matchedKey))
        {
            pid = 0;
            isHeadless = false;
            hasDecision = false;
            decision = null;
            return false;
        }

        if (nowTicks - e.LastSeenTicks > _ttl.Ticks)
        {
            _bySource.TryRemove(new KeyValuePair<(uint, ushort, byte), CorrelationEntry>(matchedKey, e));
            pid = 0;
            isHeadless = false;
            hasDecision = false;
            decision = null;
            return false;
        }

        e.LastSeenTicks = nowTicks;
        pid = e.ProcessId;
        isHeadless = e.IsHeadless;
        hasDecision = Volatile.Read(ref e.HasDecision);
        decision = e.Decision;
        return true;
    }

    private bool TryGetEntryWithWildcardFallback(
        uint srcAddr,
        ushort srcPort,
        byte proto,
        out CorrelationEntry entry,
        out (uint src, ushort port, byte proto) matchedKey)
    {
        matchedKey = (srcAddr, srcPort, proto);
        if (_bySource.TryGetValue(matchedKey, out entry!))
            return true;

        // INT-14: UDP sockets bound to 0.0.0.0 (INADDR_ANY) emit outbound packets with the NIC IP.
        if (proto == FlowInfo.ProtoUdp && srcAddr != 0u)
        {
            matchedKey = (0u, srcPort, proto);
            if (_bySource.TryGetValue(matchedKey, out entry!))
                return true;
        }

        entry = default!;
        return false;
    }

    /// <summary>Bounds _insertionOrder growth under high-churn Remove()/expiry workloads (INT-13).</summary>
    private void EnqueueBounded((uint src, ushort port, byte proto) key)
    {
        int maxQueue = Math.Max(64, _capacity * 2);
        if (_insertionOrder.Count >= maxQueue)
        {
            // Opportunistically drain stale entries from queue head so memory stays bounded.
            int budget = Math.Max(16, _capacity / 4);
            while (budget-- > 0 && _insertionOrder.Count >= maxQueue && _insertionOrder.TryDequeue(out _)) { }
        }
        _insertionOrder.Enqueue(key);
    }

    /// <summary>
    /// BUG-12 fix: O(1)-amortized ring/FIFO batch eviction guarded by Interlocked.CompareExchange.
    /// Eliminates O(N^2) full-dictionary scans under high connection churn.
    /// </summary>
    private void EnsureCapacity(long nowTicks)
    {
        int count = _bySource.Count;
        if (count < _capacity) return;
        if (Interlocked.CompareExchange(ref _evicting, 1, 0) != 0)
        {
            // Cooperative hard-ceiling backpressure under multi-thread flood.
            if (count >= _capacity + Math.Max(16, _capacity / 4))
            {
                for (int k = 0; k < 2 && _insertionOrder.TryDequeue(out var oldKey); k++)
                    _bySource.TryRemove(oldKey, out _);
            }
            return;
        }

        try
        {
            int excess = Math.Max(0, _bySource.Count - _capacity);
            int targetRemove = excess + Math.Max(1, _capacity / 10);
            int removed = 0;

            // Fast O(1) ring/FIFO drain first.
            while (removed < targetRemove && _insertionOrder.TryDequeue(out var key))
            {
                if (_bySource.TryRemove(key, out _))
                    removed++;
            }

            // Fallback bounded sweep if queue drifted below current table count.
            if (_bySource.Count >= _capacity)
            {
                foreach (var kv in _bySource)
                {
                    if (removed >= targetRemove) break;
                    if (nowTicks - kv.Value.LastSeenTicks > _ttl.Ticks || _bySource.Count >= _capacity)
                    {
                        if (_bySource.TryRemove(kv.Key, out _))
                            removed++;
                    }
                }
            }
        }
        finally
        {
            Volatile.Write(ref _evicting, 0);
        }
    }

    private void EnqueueBoundedV6((UInt128 srcV6, ushort port, byte proto) key)
    {
        int maxQueue = Math.Max(64, _capacity * 2);
        if (_insertionOrderV6.Count >= maxQueue)
        {
            int budget = Math.Max(16, _capacity / 4);
            while (budget-- > 0 && _insertionOrderV6.Count >= maxQueue && _insertionOrderV6.TryDequeue(out _)) { }
        }
        _insertionOrderV6.Enqueue(key);
    }

    private void EnsureCapacityV6(long nowTicks)
    {
        int count = _bySourceV6.Count;
        if (count < _capacity) return;
        if (Interlocked.CompareExchange(ref _evictingV6, 1, 0) != 0)
        {
            // Cooperative hard-ceiling backpressure under multi-thread flood.
            if (count >= _capacity + Math.Max(16, _capacity / 4))
            {
                for (int k = 0; k < 2 && _insertionOrderV6.TryDequeue(out var oldKey); k++)
                    _bySourceV6.TryRemove(oldKey, out _);
            }
            return;
        }

        try
        {
            int excess = Math.Max(0, _bySourceV6.Count - _capacity);
            int targetRemove = excess + Math.Max(1, _capacity / 10);
            int removed = 0;

            while (removed < targetRemove && _insertionOrderV6.TryDequeue(out var key))
            {
                if (_bySourceV6.TryRemove(key, out _))
                    removed++;
            }

            if (_bySourceV6.Count >= _capacity)
            {
                foreach (var kv in _bySourceV6)
                {
                    if (removed >= targetRemove) break;
                    if (nowTicks - kv.Value.LastSeenTicks > _ttl.Ticks || _bySourceV6.Count >= _capacity)
                    {
                        if (_bySourceV6.TryRemove(new KeyValuePair<(UInt128, ushort, byte), CorrelationEntry>(kv.Key, kv.Value)))
                            removed++;
                    }
                }
            }
        }
        finally
        {
            Volatile.Write(ref _evictingV6, 0);
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
            _sweepTimer?.Dispose();
    }
}
