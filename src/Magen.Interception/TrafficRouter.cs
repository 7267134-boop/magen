namespace Magen.Interception;

using System.Threading;
using Magen.Shared;

/// <summary>
/// The Module-1 decision matrix (Magen 2.3).
/// Pure function: FlowInfo in -> RouteAction out.
///
/// Ordering:
/// 0. Self-PID (Magen's own process) -> PassThrough (BUG-01 fix: never self-intercept DNS/MITM!)
/// 1. QUIC (UDP/443) -> DROP (force TCP fallback)
/// 2. DNS :53 / DoT :853 over BOTH UDP and TCP -> sinkhole route
/// 3. TCP :80/:443, GUI process -> redirect to MITM + NAT entry
/// 4. TCP :80/:443, headless -> passthrough fast-path
/// 5. Unknown PID -> inspection-default (fail-safe toward filtering)
/// 6. anything else -> passthrough
/// </summary>
internal static partial class TrafficRouter
{
    public const ushort HttpPort = 80;
    public const ushort HttpsPort = 443;
    public const ushort QuicPort = 443; // UDP
    public const ushort DnsPort = 53;
    public const ushort DotPort = 853;

    /// <summary>Magen's own process ID — excluded from interception to prevent infinite loops (BUG-01).</summary>
    internal static readonly uint SelfPid = (uint)Environment.ProcessId;

    /// <summary>Decision for one outbound packet.</summary>
    public static RouteAction Route(in FlowInfo flow)
    {
        // ── 0. Self-PID exclusion: Magen's own outbound DNS/MITM traffic MUST NEVER be intercepted (BUG-01).
        if (flow.ProcessId != 0 && flow.ProcessId == SelfPid)
            return RouteAction.PassThrough;

        // ── 1. QUIC deflection — cheapest possible enforcement point.
        if (flow.IsUdp && flow.DestPort == QuicPort)
            return RouteAction.DropQuic;

        // ── 2. DNS / DoT forcing over BOTH UDP and TCP (:53 and :853).
        if ((flow.IsUdp || flow.IsTcp) && flow.DestPort is DnsPort or DotPort)
            return RouteAction.RedirectToDnsSinkhole;

        // ── 3./4./5. Web traffic of classified processes.
        if (flow.IsTcp && flow.DestPort is HttpPort or HttpsPort)
        {
            if (flow.ProcessId == 0)
                return RouteAction.RedirectToMitm; // unknown PID => fail-safe toward filtering

            return flow.IsHeadless
                ? RouteAction.PassThrough // headless fast-path
                : RouteAction.RedirectToMitm; // GUI process
        }

        // ── 6. Everything else passes untouched.
        return RouteAction.PassThrough;
    }
}

/// <summary>
/// Reverse-NAT table (Magen 2.3):
/// - Key = full source tuple (addr,port,proto) — ephemeral port-reuse safe (BUG-04 AddOrUpdate)
/// - Value = original destination + activity timestamp
/// - TTL 5min idle, refresh-on-match
/// - O(1) linked-list LRU capacity eviction + periodic background EvictExpired timer (BUG-12 fix)
/// All values stored host-order at this boundary; conversion happens once here.
/// </summary>
internal sealed class ReverseNatTable : IReverseNatTable, IDisposable
{
    // What/How/Why (SCR-20261225-13, MED-36):
    // Open TCP sockets registered via SOCKET_CONNECT remain pinned with an extended sliding TTL
    // so long-lived keep-alive/WebSocket connections never lose Reverse-NAT state mid-stream.
    internal static readonly TimeSpan LongLivedPinnedTtl = TimeSpan.FromHours(24);

    private readonly object _lock = new();
    private readonly Dictionary<NatKey, LinkedListNode<NatNode>> _map = new();
    private readonly LinkedList<NatNode> _lru = new();
    private readonly HashSet<NatKey> _openSockets = new();

    private readonly TimeSpan _ttl;
    private readonly int _capacity;
    private readonly Timer? _sweepTimer;
    private int _disposed;

    public int Count { get { lock (_lock) return _map.Count; } }

    public ReverseNatTable(
        TimeSpan? ttl = null,
        int capacity = Constants.FlowTableCapacity,
        TimeSpan? sweepInterval = null)
    {
        _ttl = ttl ?? Constants.FlowTableTtl;
        _capacity = capacity;

        // BUG-12 fix: wire periodic background EvictExpired timer (default 60s).
        var interval = sweepInterval ?? Constants.FlowTableSweepInterval;
        if (interval > TimeSpan.Zero && interval != Timeout.InfiniteTimeSpan)
        {
            _sweepTimer = new Timer(
                static state =>
                {
                    var table = (ReverseNatTable)state!;
                    if (Volatile.Read(ref table._disposed) == 0)
                        table.EvictExpired(DateTimeOffset.UtcNow.UtcTicks);
                },
                this,
                interval,
                interval);
        }
    }

    internal readonly record struct NatKey(uint SrcAddr, ushort SrcPort, byte Protocol);
    internal readonly record struct NatEntry(
        uint OriginalDstIp,
        ushort OriginalDstPort,
        long LastSeenTicks,
        uint OriginalIfIdx = 0,
        uint OriginalSubIfIdx = 0);

    private sealed class NatNode
    {
        public readonly NatKey Key;
        public uint OriginalDstIp;
        public ushort OriginalDstPort;
        public long LastSeenTicks;
        public uint OriginalIfIdx;
        public uint OriginalSubIfIdx;
        public bool IsSocketPinned;

        public NatNode(
            NatKey key,
            uint originalDstIp,
            ushort originalDstPort,
            long lastSeenTicks,
            uint originalIfIdx,
            uint originalSubIfIdx,
            bool isSocketPinned = false)
        {
            Key = key;
            OriginalDstIp = originalDstIp;
            OriginalDstPort = originalDstPort;
            LastSeenTicks = lastSeenTicks;
            OriginalIfIdx = originalIfIdx;
            OriginalSubIfIdx = originalSubIfIdx;
            IsSocketPinned = isSocketPinned;
        }
    }

    /// <summary>Marks a socket tuple as open/pinned so Reverse-NAT keeps it alive until socket close (MED-36).</summary>
    public void MarkSocketOpen(uint srcAddr, ushort srcPort, byte proto, long nowTicks)
    {
        lock (_lock)
        {
            var key = new NatKey(srcAddr, srcPort, proto);
            _openSockets.Add(key);
            if (_map.TryGetValue(key, out var existing))
            {
                existing.Value.IsSocketPinned = true;
                if (nowTicks > existing.Value.LastSeenTicks)
                    existing.Value.LastSeenTicks = nowTicks;
                if (!ReferenceEquals(_lru.First, existing))
                {
                    _lru.Remove(existing);
                    _lru.AddFirst(existing);
                }
            }
        }
    }

    /// <summary>Returns true when the given tuple is currently pinned by an open socket (MED-36).</summary>
    public bool IsSocketPinned(uint srcAddr, ushort srcPort, byte proto)
    {
        lock (_lock)
            return _openSockets.Contains(new NatKey(srcAddr, srcPort, proto));
    }

    /// <summary>Refreshes sliding TTL and promotes the entry to LRU head on outbound activity (MED-36).</summary>
    public bool Touch(uint srcAddr, ushort srcPort, byte proto, long nowTicks)
    {
        lock (_lock)
        {
            var key = new NatKey(srcAddr, srcPort, proto);
            if (!_map.TryGetValue(key, out var node))
                return false;
            if (nowTicks > node.Value.LastSeenTicks)
                node.Value.LastSeenTicks = nowTicks;
            if (!ReferenceEquals(_lru.First, node))
            {
                _lru.Remove(node);
                _lru.AddFirst(node);
            }
            return true;
        }
    }

    /// <summary>Backward-compatible Record overload defaulting IfIdx/SubIfIdx to 0.</summary>
    public bool Record(uint srcAddr, ushort srcPort, byte proto,
        uint origDstIp, ushort origDstPort, long nowTicks)
        => Record(srcAddr, srcPort, proto, origDstIp, origDstPort, nowTicks, 0u, 0u);

    /// <summary>
    /// Record BEFORE mutation (ordering matters under response races).
    /// BUG-04 + W3-CRIT-01 fix: AddOrUpdate semantics storing original IfIdx/SubIfIdx for Reverse-NAT.
    /// </summary>
    public bool Record(uint srcAddr, ushort srcPort, byte proto,
        uint origDstIp, ushort origDstPort, long nowTicks,
        uint originalIfIdx, uint originalSubIfIdx)
    {
        lock (_lock)
        {
            var key = new NatKey(srcAddr, srcPort, proto);
            bool pinned = _openSockets.Contains(key);
            if (_map.TryGetValue(key, out var existing))
            {
                existing.Value.OriginalDstIp = origDstIp;
                existing.Value.OriginalDstPort = origDstPort;
                existing.Value.LastSeenTicks = nowTicks;
                existing.Value.OriginalIfIdx = originalIfIdx;
                existing.Value.OriginalSubIfIdx = originalSubIfIdx;
                if (pinned) existing.Value.IsSocketPinned = true;
                if (!ReferenceEquals(_lru.First, existing))
                {
                    _lru.Remove(existing);
                    _lru.AddFirst(existing);
                }
                return true;
            }

            if (_map.Count >= _capacity) EvictOldestLocked();

            var node = new LinkedListNode<NatNode>(
                new NatNode(key, origDstIp, origDstPort, nowTicks, originalIfIdx, originalSubIfIdx, pinned));
            _lru.AddFirst(node);
            _map[key] = node;
            return true;
        }
    }

    /// <summary>Explicitly removes an entry on socket close / TCP RST (BUG-04).</summary>
    public bool Remove(uint srcAddr, ushort srcPort, byte proto)
    {
        lock (_lock)
        {
            var key = new NatKey(srcAddr, srcPort, proto);
            bool wasPinned = _openSockets.Remove(key);
            if (!_map.Remove(key, out var node))
                return wasPinned;
            _lru.Remove(node);
            return true;
        }
    }

    /// <summary>
    /// Lookup + refresh: a match updates LastSeen and promotes the entry to LRU head
    /// so live flows never expire mid-stream.
    /// </summary>
    public bool TryResolve(uint srcAddr, ushort srcPort, byte proto, long nowTicks,
        out uint origDstIp, out ushort origDstPort)
        => TryResolve(srcAddr, srcPort, proto, nowTicks, out origDstIp, out origDstPort, out _, out _);

    /// <summary>
    /// W3-CRIT-01: Lookup + refresh returning original IfIdx and SubIfIdx alongside destination IP:port.
    /// </summary>
    public bool TryResolve(uint srcAddr, ushort srcPort, byte proto, long nowTicks,
        out uint origDstIp, out ushort origDstPort, out uint origIfIdx, out uint origSubIfIdx)
    {
        lock (_lock)
        {
            var key = new NatKey(srcAddr, srcPort, proto);
            if (!_map.TryGetValue(key, out var node))
            {
                origDstIp = 0;
                origDstPort = 0;
                origIfIdx = 0;
                origSubIfIdx = 0;
                return false;
            }

            long effectiveTtlTicks = node.Value.IsSocketPinned ? LongLivedPinnedTtl.Ticks : _ttl.Ticks;
            if (nowTicks - node.Value.LastSeenTicks > effectiveTtlTicks)
            {
                _map.Remove(key);
                _lru.Remove(node);
                _openSockets.Remove(key);
                origDstIp = 0;
                origDstPort = 0;
                origIfIdx = 0;
                origSubIfIdx = 0;
                return false;
            }

            node.Value.LastSeenTicks = nowTicks;
            if (!ReferenceEquals(_lru.First, node))
            {
                _lru.Remove(node);
                _lru.AddFirst(node);
            }

            origDstIp = node.Value.OriginalDstIp;
            origDstPort = node.Value.OriginalDstPort;
            origIfIdx = node.Value.OriginalIfIdx;
            origSubIfIdx = node.Value.OriginalSubIfIdx;
            return true;
        }
    }

    /// <summary>Sweeper entry point (production timer; tests call directly). Respects pinned long-lived sockets (MED-36).</summary>
    public int EvictExpired(long nowTicks)
    {
        var removed = 0;
        lock (_lock)
        {
            var node = _lru.Last;
            while (node != null)
            {
                var prev = node.Previous;
                long effectiveTtlTicks = node.Value.IsSocketPinned ? LongLivedPinnedTtl.Ticks : _ttl.Ticks;
                if (nowTicks - node.Value.LastSeenTicks > effectiveTtlTicks)
                {
                    _map.Remove(node.Value.Key);
                    _openSockets.Remove(node.Value.Key);
                    _lru.Remove(node);
                    removed++;
                }
                else if (!node.Value.IsSocketPinned && nowTicks - node.Value.LastSeenTicks <= _ttl.Ticks)
                {
                    // Unpinned tail is fresh -> earlier entries are fresher too unless pinned.
                    break;
                }
                node = prev;
            }
        }
        return removed;
    }

    /// <summary>LRU eviction preferring oldest unpinned node before falling back to tail (MED-36).</summary>
    private void EvictOldestLocked()
    {
        var candidate = _lru.Last;
        if (candidate == null) return;

        while (candidate != null && candidate.Value.IsSocketPinned)
            candidate = candidate.Previous;

        var victim = candidate ?? _lru.Last!;
        _map.Remove(victim.Value.Key);
        _openSockets.Remove(victim.Value.Key);
        _lru.Remove(victim);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
            _sweepTimer?.Dispose();
    }
}
