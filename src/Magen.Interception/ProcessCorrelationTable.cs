namespace Magen.Interception;

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using Magen.Shared;

/// <summary>
/// PID correlation (Magen 3.7.3 — SCR-20261221-03 Hardened).
/// Event-driven ConcurrentDictionary with cached TrustDecision per flow (BUG-10 fix),
/// explicit socket-close removal (BUG-06 fix), O(1)-amortized batch eviction (BUG-12 fix),
/// synchronous self-outbound socket tracking for CRIT-19 race elimination, and
/// zero-allocation IPv6 UInt128 correlation with cached TrustDecision (HIGH-30).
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
    private readonly ConcurrentQueue<((uint src, ushort port, byte proto) Key, CorrelationEntry Entry)> _insertionOrder = new();
    // [R08-P1-03 / HIGH-30] Dual-Stack IPv6 correlation table keyed by allocation-free UInt128 address.
    private readonly ConcurrentDictionary<(UInt128 srcV6, ushort port, byte proto), CorrelationEntry> _bySourceV6 = new();
    private readonly ConcurrentQueue<((UInt128 srcV6, ushort port, byte proto) Key, CorrelationEntry Entry)> _insertionOrderV6 = new();

    // SCR-20261221-03 (CRIT-19): Synchronous self-outbound socket sets registered by Magen.Core BEFORE ConnectAsync/SendAsync
    // so WinDivertBoundary.HandlePacket NEVER races with async SocketContextCapture and NEVER loops Magen's own upstream traffic.
    private static readonly int MaxSelfOutboundEntries = 4096;
    internal static readonly long SelfOutboundTtlTicks = TimeSpan.FromMinutes(5).Ticks;
    private readonly ConcurrentDictionary<(uint src, ushort port, byte proto), long> _selfOutboundV4 = new();
    private readonly ConcurrentDictionary<(UInt128 srcV6, ushort port, byte proto), long> _selfOutboundV6 = new();

    private readonly Func<uint, bool> _classifyHeadless;
    private readonly TimeSpan _ttl;
    private readonly int _capacity;
    private readonly Timer? _sweepTimer;
    private int _evicting;
    private int _evictingV6;
    private int _disposed;

    public int Count => _bySource.Count + _bySourceV6.Count;
    public int SelfOutboundCount => _selfOutboundV4.Count + _selfOutboundV6.Count;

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

    /// <summary>
    /// Converts 4 WinDivert 2.2 host-order 32-bit IPv6 address words (LSW-first: w0=bytes[12..15] .. w3=bytes[0..3])
    /// into a canonical big-endian 128-bit key matching <see cref="FromIpv6BigEndianSpan"/> (HIGH-30 / Red-Team v2).
    /// </summary>
    internal static UInt128 FromWindivertIpv6(uint w0, uint w1, uint w2, uint w3)
    {
        ulong hi = ((ulong)w3 << 32) | w2;
        ulong lo = ((ulong)w1 << 32) | w0;
        return new UInt128(hi, lo);
    }

    /// <summary>Reads a 16-byte big-endian IPv6 address span directly into a canonical UInt128 with zero allocations (HIGH-30).</summary>
    internal static UInt128 FromIpv6BigEndianSpan(ReadOnlySpan<byte> addr16)
    {
        if (addr16.Length < 16)
            return UInt128.Zero;
        ulong hi = BinaryPrimitives.ReadUInt64BigEndian(addr16[..8]);
        ulong lo = BinaryPrimitives.ReadUInt64BigEndian(addr16.Slice(8, 8));
        return new UInt128(hi, lo);
    }

    // ── CRIT-19: Synchronous Self-Outbound Socket Registration (IPv4 + IPv6) ──

    /// <summary>
    /// Synchronously registers an outbound IPv4 socket owned by Magen.Core BEFORE ConnectAsync/SendAsync
    /// so WinDivertBoundary bypasses the very first SYN/datagram without racing SocketContextCapture (CRIT-19).
    /// </summary>
    public void RegisterSelfOutboundSocket(uint srcIp, ushort srcPort, byte proto)
        => RegisterSelfOutboundSocket(srcIp, srcPort, proto, DateTime.UtcNow.Ticks);

    internal void RegisterSelfOutboundSocket(uint srcIp, ushort srcPort, byte proto, long nowTicks)
    {
        if (srcPort == 0) return;
        if (_selfOutboundV4.Count >= MaxSelfOutboundEntries)
            EvictExpiredSelfOutbound(nowTicks);
        _selfOutboundV4[(srcIp, srcPort, proto)] = nowTicks;
    }

    public bool UnregisterSelfOutboundSocket(uint srcIp, ushort srcPort, byte proto)
        => _selfOutboundV4.TryRemove((srcIp, srcPort, proto), out _);

    public bool IsSelfOutboundSocket(uint srcIp, ushort srcPort, byte proto)
        => IsSelfOutboundSocket(srcIp, srcPort, proto, DateTime.UtcNow.Ticks);

    internal bool IsSelfOutboundSocket(uint srcIp, ushort srcPort, byte proto, long nowTicks)
    {
        if (srcPort == 0) return false;
        if (_selfOutboundV4.TryGetValue((srcIp, srcPort, proto), out long ts))
        {
            if (nowTicks - ts <= SelfOutboundTtlTicks)
                return true;
            _selfOutboundV4.TryRemove(new KeyValuePair<(uint, ushort, byte), long>((srcIp, srcPort, proto), ts));
        }
        // Wildcard INADDR_ANY (0.0.0.0) fallback for sockets bound before NIC route selection.
        if (srcIp != 0u && _selfOutboundV4.TryGetValue((0u, srcPort, proto), out long wTs))
        {
            if (nowTicks - wTs <= SelfOutboundTtlTicks)
                return true;
            _selfOutboundV4.TryRemove(new KeyValuePair<(uint, ushort, byte), long>((0u, srcPort, proto), wTs));
        }
        return false;
    }

    /// <summary>Synchronously registers an outbound IPv6 socket owned by Magen.Core (CRIT-19 + HIGH-30).</summary>
    public void RegisterSelfOutboundSocketV6(UInt128 srcIpV6, ushort srcPort, byte proto)
        => RegisterSelfOutboundSocketV6(srcIpV6, srcPort, proto, DateTime.UtcNow.Ticks);

    internal void RegisterSelfOutboundSocketV6(UInt128 srcIpV6, ushort srcPort, byte proto, long nowTicks)
    {
        if (srcPort == 0) return;
        if (_selfOutboundV6.Count >= MaxSelfOutboundEntries)
            EvictExpiredSelfOutbound(nowTicks);
        _selfOutboundV6[(srcIpV6, srcPort, proto)] = nowTicks;
    }

    public bool UnregisterSelfOutboundSocketV6(UInt128 srcIpV6, ushort srcPort, byte proto)
        => _selfOutboundV6.TryRemove((srcIpV6, srcPort, proto), out _);

    public bool IsSelfOutboundSocketV6(UInt128 srcIpV6, ushort srcPort, byte proto)
        => IsSelfOutboundSocketV6(srcIpV6, srcPort, proto, DateTime.UtcNow.Ticks);

    internal bool IsSelfOutboundSocketV6(UInt128 srcIpV6, ushort srcPort, byte proto, long nowTicks)
    {
        if (srcPort == 0) return false;
        if (_selfOutboundV6.TryGetValue((srcIpV6, srcPort, proto), out long ts))
        {
            if (nowTicks - ts <= SelfOutboundTtlTicks)
                return true;
            _selfOutboundV6.TryRemove(new KeyValuePair<(UInt128, ushort, byte), long>((srcIpV6, srcPort, proto), ts));
        }
        if (srcIpV6 != UInt128.Zero && _selfOutboundV6.TryGetValue((UInt128.Zero, srcPort, proto), out long wTs))
        {
            if (nowTicks - wTs <= SelfOutboundTtlTicks)
                return true;
            _selfOutboundV6.TryRemove(new KeyValuePair<(UInt128, ushort, byte), long>((UInt128.Zero, srcPort, proto), wTs));
        }
        return false;
    }

    internal int EvictExpiredSelfOutbound(long nowTicks)
    {
        int removed = 0;
        foreach (var kv in _selfOutboundV4)
        {
            if (nowTicks - kv.Value > SelfOutboundTtlTicks &&
                _selfOutboundV4.TryRemove(new KeyValuePair<(uint, ushort, byte), long>(kv.Key, kv.Value)))
            {
                removed++;
            }
        }
        foreach (var kv in _selfOutboundV6)
        {
            if (nowTicks - kv.Value > SelfOutboundTtlTicks &&
                _selfOutboundV6.TryRemove(new KeyValuePair<(UInt128, ushort, byte), long>(kv.Key, kv.Value)))
            {
                removed++;
            }
        }
        return removed;
    }

    public void RegisterSelfOutboundSocket(IPAddress srcAddress, ushort srcPort, byte proto)
    {
        if (srcAddress.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> b4 = stackalloc byte[4];
            if (srcAddress.TryWriteBytes(b4, out _))
            {
                RegisterSelfOutboundSocket(BinaryPrimitives.ReadUInt32BigEndian(b4), srcPort, proto);
                return;
            }
        }
        RegisterSelfOutboundSocketV6(ToCanonicalAddress128(srcAddress), srcPort, proto);
    }

    public bool UnregisterSelfOutboundSocket(IPAddress srcAddress, ushort srcPort, byte proto)
    {
        if (srcAddress.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> b4 = stackalloc byte[4];
            if (srcAddress.TryWriteBytes(b4, out _))
                return UnregisterSelfOutboundSocket(BinaryPrimitives.ReadUInt32BigEndian(b4), srcPort, proto);
        }
        return UnregisterSelfOutboundSocketV6(ToCanonicalAddress128(srcAddress), srcPort, proto);
    }

    // ── HIGH-30: Zero-Alloc IPv6 Correlation & Decision Caching ──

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
        RegisterFullV6(pid, ToCanonicalAddress128(srcAddress), srcPort, proto, _classifyHeadless(pid), isTrustedSystem: false, nowTicks);
    }

    /// <summary>Zero-alloc IPv6 flow registration directly from UInt128 address (SCR-20261221-03 / HIGH-30).</summary>
    public void RegisterFullV6(uint pid, UInt128 srcV6, ushort srcPort, byte proto,
        bool isHeadless, bool isTrustedSystem, long nowTicks)
    {
        EnsureCapacityV6(nowTicks);
        var key = (srcV6, srcPort, proto);
        var entry = new CorrelationEntry(pid, isHeadless, isTrustedSystem, nowTicks);
        _bySourceV6[key] = entry;
        EnqueueBoundedV6(key, entry);
    }

    /// <summary>PID-guarded async TrustDecision backfill for IPv6 flows (HIGH-30).</summary>
    public void UpdateDecisionV6(UInt128 srcV6, ushort srcPort, byte proto, uint expectedPid, in TrustDecision decision)
    {
        if (TryGetEntryV6WithWildcardFallback(srcV6, srcPort, proto, out var entry, out _) &&
            entry.ProcessId == expectedPid)
        {
            entry.Decision = decision;
            entry.TrustedOrKnown = decision.IsTrustedSystemOnly();
            Volatile.Write(ref entry.HasDecision, true);
        }
    }

    /// <summary>Zero-alloc IPv6 hot-path lookup returning cached TrustDecision (HIGH-30).</summary>
    public bool TryGetV6WithDecision(
        UInt128 srcV6,
        ushort srcPort,
        byte proto,
        long nowTicks,
        out uint pid,
        out bool isHeadless,
        out bool hasDecision,
        out TrustDecision? decision)
    {
        if (!TryGetEntryV6WithWildcardFallback(srcV6, srcPort, proto, out var e, out var matchedKey))
        {
            pid = 0;
            isHeadless = false;
            hasDecision = false;
            decision = null;
            return false;
        }

        if (nowTicks - e.LastSeenTicks > _ttl.Ticks)
        {
            _bySourceV6.TryRemove(new KeyValuePair<(UInt128, ushort, byte), CorrelationEntry>(matchedKey, e));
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

    private bool TryGetEntryV6WithWildcardFallback(
        UInt128 srcV6,
        ushort srcPort,
        byte proto,
        out CorrelationEntry entry,
        out (UInt128 srcV6, ushort port, byte proto) matchedKey)
    {
        matchedKey = (srcV6, srcPort, proto);
        if (_bySourceV6.TryGetValue(matchedKey, out entry!))
            return true;

        if (proto == FlowInfo.ProtoUdp && srcV6 != UInt128.Zero)
        {
            matchedKey = (UInt128.Zero, srcPort, proto);
            if (_bySourceV6.TryGetValue(matchedKey, out entry!))
                return true;
        }

        entry = default!;
        return false;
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
        return TryGetV6WithDecision(ToCanonicalAddress128(srcAddress), srcPort, proto, nowTicks,
            out pid, out isHeadless, out _, out _);
    }

    public bool RemoveV6(IPAddress srcAddress, ushort srcPort, byte proto)
        => RemoveV6(ToCanonicalAddress128(srcAddress), srcPort, proto);

    public bool RemoveV6(UInt128 srcV6, ushort srcPort, byte proto)
        => _bySourceV6.TryRemove((srcV6, srcPort, proto), out _);

    /// <summary>
    /// Removes an IPv6 flow entry and, for UDP sockets bound with wildcard ::, cleans up the
    /// matching (::, srcPort, UDP) entry when owned by <paramref name="expectedPid"/> (SCR-20261225-13, MED-39).
    /// </summary>
    public bool RemoveV6WithWildcardCleanup(UInt128 srcV6, ushort srcPort, byte proto, uint? expectedPid = null)
    {
        bool removed = _bySourceV6.TryRemove((srcV6, srcPort, proto), out _);
        if (proto == FlowInfo.ProtoUdp && srcV6 != UInt128.Zero)
        {
            var wildcardKey = (UInt128.Zero, srcPort, proto);
            if (_bySourceV6.TryGetValue(wildcardKey, out var wEntry) &&
                (!expectedPid.HasValue || expectedPid.Value == 0 || wEntry.ProcessId == expectedPid.Value))
            {
                removed |= _bySourceV6.TryRemove(new KeyValuePair<(UInt128, ushort, byte), CorrelationEntry>(wildcardKey, wEntry));
            }
        }
        return removed;
    }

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
        var entry = new CorrelationEntry(
            pid,
            _classifyHeadless(pid),
            trustedOrKnown: false,
            nowTicks);
        _bySource[key] = entry;
        EnqueueBounded(key, entry);
    }

    /// <summary>Removes a closed socket entry immediately on WINDIVERT_EVENT_SOCKET_CLOSE (BUG-06).</summary>
    public bool Remove(uint srcAddr, ushort srcPort, byte proto)
        => _bySource.TryRemove((srcAddr, srcPort, proto), out _);

    /// <summary>
    /// Removes an IPv4 flow entry and, for UDP sockets bound with wildcard 0.0.0.0, cleans up the
    /// matching (0, srcPort, UDP) entry when owned by <paramref name="expectedPid"/> (SCR-20261225-13, MED-39).
    /// </summary>
    public bool RemoveWithWildcardCleanup(uint srcAddr, ushort srcPort, byte proto, uint? expectedPid = null)
    {
        bool removed = _bySource.TryRemove((srcAddr, srcPort, proto), out _);
        if (proto == FlowInfo.ProtoUdp && srcAddr != 0u)
        {
            var wildcardKey = (0u, srcPort, proto);
            if (_bySource.TryGetValue(wildcardKey, out var wEntry) &&
                (!expectedPid.HasValue || expectedPid.Value == 0 || wEntry.ProcessId == expectedPid.Value))
            {
                removed |= _bySource.TryRemove(new KeyValuePair<(uint, ushort, byte), CorrelationEntry>(wildcardKey, wEntry));
            }
        }
        return removed;
    }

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
        removed += EvictExpiredSelfOutbound(nowTicks);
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
        var entry = new CorrelationEntry(
            pid,
            isHeadless,
            isTrustedSystem,
            nowTicks);
        _bySource[key] = entry;
        EnqueueBounded(key, entry);
    }

    /// <summary>Registers full flow metadata including the resolved <see cref="TrustDecision"/> (BUG-10).</summary>
    public void RegisterFullWithDecision(uint pid, uint srcAddr, ushort srcPort, byte proto,
        bool isHeadless, in TrustDecision decision, long nowTicks)
    {
        EnsureCapacity(nowTicks);
        var key = (srcAddr, srcPort, proto);
        var entry = new CorrelationEntry(
            pid,
            isHeadless,
            decision.IsTrustedSystemOnly(),
            nowTicks,
            decision);
        _bySource[key] = entry;
        EnqueueBounded(key, entry);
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
    private void EnqueueBounded((uint src, ushort port, byte proto) key, CorrelationEntry entry)
    {
        int maxQueue = Math.Max(64, _capacity * 2);
        if (_insertionOrder.Count >= maxQueue)
        {
            int budget = Math.Max(16, _capacity / 4);
            while (budget-- > 0 && _insertionOrder.Count >= maxQueue && _insertionOrder.TryDequeue(out _)) { }
        }
        _insertionOrder.Enqueue((key, entry));
    }

    /// <summary>
    /// BUG-12 + MED-39 (SCR-20261225-13): O(1)-amortized FIFO batch eviction using value-checked
    /// TryRemove(KeyValuePair) so stale queue nodes never evict freshly re-registered entries on the same port.
    /// </summary>
    private void EnsureCapacity(long nowTicks)
    {
        int count = _bySource.Count;
        if (count < _capacity) return;
        if (Interlocked.CompareExchange(ref _evicting, 1, 0) != 0)
        {
            if (count >= _capacity + Math.Max(16, _capacity / 4))
            {
                for (int k = 0; k < 2 && _insertionOrder.TryDequeue(out var oldItem); k++)
                    _bySource.TryRemove(new KeyValuePair<(uint, ushort, byte), CorrelationEntry>(oldItem.Key, oldItem.Entry));
            }
            return;
        }

        try
        {
            int excess = Math.Max(0, _bySource.Count - _capacity);
            int targetRemove = excess + Math.Max(1, _capacity / 10);
            int removed = 0;

            while (removed < targetRemove && _insertionOrder.TryDequeue(out var item))
            {
                if (_bySource.TryRemove(new KeyValuePair<(uint, ushort, byte), CorrelationEntry>(item.Key, item.Entry)))
                    removed++;
            }

            if (_bySource.Count >= _capacity)
            {
                foreach (var kv in _bySource)
                {
                    if (removed >= targetRemove) break;
                    if (nowTicks - kv.Value.LastSeenTicks > _ttl.Ticks || _bySource.Count >= _capacity)
                    {
                        if (_bySource.TryRemove(new KeyValuePair<(uint, ushort, byte), CorrelationEntry>(kv.Key, kv.Value)))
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

    private void EnqueueBoundedV6((UInt128 srcV6, ushort port, byte proto) key, CorrelationEntry entry)
    {
        int maxQueue = Math.Max(64, _capacity * 2);
        if (_insertionOrderV6.Count >= maxQueue)
        {
            int budget = Math.Max(16, _capacity / 4);
            while (budget-- > 0 && _insertionOrderV6.Count >= maxQueue && _insertionOrderV6.TryDequeue(out _)) { }
        }
        _insertionOrderV6.Enqueue((key, entry));
    }

    private void EnsureCapacityV6(long nowTicks)
    {
        int count = _bySourceV6.Count;
        if (count < _capacity) return;
        if (Interlocked.CompareExchange(ref _evictingV6, 1, 0) != 0)
        {
            if (count >= _capacity + Math.Max(16, _capacity / 4))
            {
                for (int k = 0; k < 2 && _insertionOrderV6.TryDequeue(out var oldItem); k++)
                    _bySourceV6.TryRemove(new KeyValuePair<(UInt128, ushort, byte), CorrelationEntry>(oldItem.Key, oldItem.Entry));
            }
            return;
        }

        try
        {
            int excess = Math.Max(0, _bySourceV6.Count - _capacity);
            int targetRemove = excess + Math.Max(1, _capacity / 10);
            int removed = 0;

            while (removed < targetRemove && _insertionOrderV6.TryDequeue(out var item))
            {
                if (_bySourceV6.TryRemove(new KeyValuePair<(UInt128, ushort, byte), CorrelationEntry>(item.Key, item.Entry)))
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
