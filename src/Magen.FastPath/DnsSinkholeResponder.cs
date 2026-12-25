namespace Magen.FastPath;

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Channels;
using Magen.Shared;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// DNS SINKHOLE LISTENER (Magen 3.2 Unified Ultra-Gate) - implements IDnsSinkhole &amp; IDnsFeedbackReporter.
/// Surgically merges 2.6.2-Hardened (DNS-07 stale UDP drain + TXID loop, DNS-08 QDCOUNT==1 enforcement,
/// placeholder fail-closed) with 2.5-DNS (CNAME Cloaking Defense, Positive Wire Response Cache,
/// Adaptive Learning Engine) + Magen 3.2 ECH / Type 65 (HTTPS) &amp; Type 64 (SVCB) stripping ([R10-P2-01]).
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why):
/// - What: Intercepts Type 65 (HTTPS) and Type 64 (SVCB) DNS queries for non-blocked domains and returns
///   a clean RFC 1035 NOERROR empty-answer (NODATA) response, preventing Encrypted Client Hello (ECH)
///   SNI concealment while preserving full CNAME cloaking protection and 2.6.2 wire hardening.
/// - How: Checks qType == 65 || qType == 64 after confirming the domain is not blocked (blocked domains
///   still get NXDOMAIN), and synthesizes BuildNoDataResponse(query, questionEnd) without forwarding upstream.
/// - Why: Closes [R10-P2-01] ECH SNI-bypass vector so browsers cleanly negotiate standard TLS 1.3 with
///   visible SNI inspected by Magen's MITM proxy.
/// </remarks>
internal sealed class DnsSinkholeResponder : IDnsSinkhole, IDnsFeedbackReporter
{
    public const int MinHeaderBytes = 12;
    public const int SinkholeTtlSeconds = 60;
    public const int UpstreamTimeoutMs = 2500;
    public const int QTypeA = 1;
    public const int QTypeCname = 5;
    public const int QTypeAaaa = 28;
    public static readonly int QTypeDname = 39;
    public const int QTypeSvcb = 64;
    public const int QTypeHttps = 65;

    private const int ChannelCapacity = 512;
    private const int MaxConcurrentQueries = 64;
    private const int MaxWireNameLength = 255;
    private const int MaxPooledUpstreamClients = 32;
    private const int MaxWireCacheEntries = 8192;
    private const int MinWireCacheTtlSeconds = 30;
    private const int MaxWireCacheTtlSeconds = 300;
    private const int MaxCompressionPointerJumps = 16;

    /// <summary>
    /// SCR-20261222-08 / HIGH-48 (What/How/Why):
    /// - What: Composite positive wire-cache key preserving exact wire QNAME, QType, QClass, RD bit, and PolicyEpoch.
    /// - How: Readonly value-type struct avoids heap allocations on hot-path lookups and guarantees www./case/epoch isolation.
    /// - Why: Prevents returning mismatched Question QNAMEs (e.g., www.example.com for example.com) and stale pre-epoch hits.
    /// </summary>
    private readonly record struct WireCacheKey(
        string RawWireName,
        int QType,
        int QClass,
        bool RdBit,
        long PolicyEpoch);

    private sealed class WireCacheEntry
    {
        public byte[] Packet = Array.Empty<byte>();
        public string CanonicalDomain = string.Empty;
        public long ExpiresTicks;
    }

    private readonly object _lifecycleLock = new();
    private UdpClient? _listener;
    private CancellationTokenSource? _cts;
    private Channel<UdpReceiveResult>? _channel;
    private Task? _receiveLoop;
    private Task[]? _workers;

    private readonly ConcurrentBag<(IPEndPoint Endpoint, UdpClient Client)> _upstreamPool = new();
    private readonly ConcurrentDictionary<WireCacheKey, WireCacheEntry> _wireCache = new();
    private long _wireCachePolicyEpoch;
    private int _pooledUpstreamCount;
    private long _droppedPackets;
    private long _wireCacheHits;
    private long _cnameCloakingBlocks;
    private long _echQueriesStripped;

    private readonly DomainVerdictEngine _engine;
    private readonly IOptionsMonitor<DnsOptions> _dns;
    private readonly DnsFeedbackCache _feedback;
    private readonly DynamicListStore? _dynamicLists;
    private readonly IUnifiedPolicyProvider? _policyProvider;
    private readonly DnsAdaptiveLearningEngine? _adaptiveLearning;
    private readonly ILogger<DnsSinkholeResponder>? _logger;

    public DnsSinkholeResponder(
        DomainVerdictEngine engine,
        IOptionsMonitor<DnsOptions> dns,
        DnsFeedbackCache? feedback = null,
        DynamicListStore? dynamicLists = null,
        ILogger<DnsSinkholeResponder>? logger = null,
        IUnifiedPolicyProvider? policyProvider = null,
        DnsAdaptiveLearningEngine? adaptiveLearning = null)
    {
        _engine = engine ?? throw new ArgumentNullException(nameof(engine));
        _dns = dns ?? throw new ArgumentNullException(nameof(dns));
        _feedback = feedback ?? new DnsFeedbackCache();
        _dynamicLists = dynamicLists;
        _logger = logger;
        _policyProvider = policyProvider;
        _adaptiveLearning = adaptiveLearning;

        if (_policyProvider is not null)
            _policyProvider.PolicyChanged += OnPolicyChanged;
    }

    private void OnPolicyChanged(UnifiedPolicySnapshot _) => InvalidateWireCache();

    /// <summary>
    /// SCR-20261222-08 / HIGH-48: Advances the wire-cache policy epoch and clears cached positive responses.
    /// </summary>
    internal void InvalidateWireCache()
    {
        Interlocked.Increment(ref _wireCachePolicyEpoch);
        _wireCache.Clear();
    }

    private long GetEffectivePolicyEpoch() =>
        Volatile.Read(ref _wireCachePolicyEpoch) + _engine.CurrentPolicyEpoch;

    public long DroppedPackets => Volatile.Read(ref _droppedPackets);
    public long WireCacheHits => Volatile.Read(ref _wireCacheHits);
    public long CnameCloakingBlocks => Volatile.Read(ref _cnameCloakingBlocks);
    public long EchQueriesStripped => Volatile.Read(ref _echQueriesStripped);

    internal int ActiveSinkholeTtlSeconds =>
        Math.Clamp(_policyProvider?.Current.Dns.SinkholeTtlSeconds ?? SinkholeTtlSeconds, 1, 86400);

    internal IPEndPoint? CurrentUpstream() => _dns.CurrentValue.TryBuildUpstreamEndpoint();

    public Task StartAsync(CancellationToken ct)
    {
        lock (_lifecycleLock)
        {
            if (_listener != null) return Task.CompletedTask;

            _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            _listener = new UdpClient(new IPEndPoint(IPAddress.Loopback, Constants.DnsSinkholePort));
            _channel = Channel.CreateBounded<UdpReceiveResult>(new BoundedChannelOptions(ChannelCapacity)
            {
                FullMode = BoundedChannelFullMode.DropWrite,
                SingleWriter = true,
                SingleReader = false
            });

            var workerCount = Math.Clamp(Environment.ProcessorCount * 2, 4, MaxConcurrentQueries);
            _workers = new Task[workerCount];
            var token = _cts.Token;
            for (var i = 0; i < workerCount; i++)
                _workers[i] = Task.Run(() => WorkerLoopAsync(token), CancellationToken.None);

            _receiveLoop = Task.Run(() => ReceiveLoopAsync(token), CancellationToken.None);
        }

        return Task.CompletedTask;
    }

    private async Task ReceiveLoopAsync(CancellationToken ct)
    {
        var writer = _channel!.Writer;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    var listener = Volatile.Read(ref _listener);
                    if (listener is null) break;

                    var result = await listener.ReceiveAsync(ct).ConfigureAwait(false);
                    if (!writer.TryWrite(result))
                    {
                        var drops = Interlocked.Increment(ref _droppedPackets);
                        if (drops == 1 || (drops & 0xFF) == 0)
                            _logger?.LogWarning("DNS sinkhole channel saturated; dropped {Count} packets.", drops);
                    }
                }
                catch (OperationCanceledException) { break; }
                catch (ObjectDisposedException) { break; }
                catch (Exception ex)
                {
                    _logger?.LogDebug(ex, "DNS sinkhole receive loop transient error.");
                }
            }
        }
        finally
        {
            writer.TryComplete();
        }
    }

    private async Task WorkerLoopAsync(CancellationToken ct)
    {
        var reader = _channel!.Reader;
        try
        {
            await foreach (var packet in reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                try
                {
                    var response = await HandleQueryAsync(packet.Buffer, ct).ConfigureAwait(false);
                    var listener = Volatile.Read(ref _listener);
                    if (response != null && listener != null)
                        await listener.SendAsync(response, packet.RemoteEndPoint, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
                catch (ObjectDisposedException) { break; }
                catch (Exception ex)
                {
                    _logger?.LogDebug(ex, "DNS sinkhole worker transient error.");
                }
            }
        }
        catch (OperationCanceledException) { }
    }

    /// <summary>
    /// Single datagram handling: DynamicList -> Categorized Engine -> Feedback -> ECH Type 65/64 Strip ->
    /// Positive Wire Cache -> Upstream Forward (DNS-07/08) -> CNAME Cloaking Defense.
    /// </summary>
    internal async Task<byte[]?> HandleQueryAsync(byte[] query, CancellationToken ct)
    {
        if (query is null || query.Length < MinHeaderBytes)
            return null;

        var activeTtl = ActiveSinkholeTtlSeconds;

        try
        {
            var domain = ParseQueryDomain(query);
            if (domain == null) return null;

            var nowTicks = DateTime.UtcNow.Ticks;
            var canonical = DomainVerdictEngine.Normalize(domain);
            if (canonical.Length == 0) return null;

            // 1. DynamicListStore overrides (Admin > Cloud > User, deny-bias).
            VerdictKind verdict;
            var dynamicVerdict = _dynamicLists?.ResolveNormalized(canonical, nowTicks);
            if (dynamicVerdict.HasValue)
            {
                verdict = dynamicVerdict.Value;
            }
            else
            {
                verdict = _engine.EvaluateStaticOnly(canonical);

                // 2. Dynamic feedback from deep inspection.
                if (verdict == VerdictKind.Unclear &&
                    _feedback.TryGet(canonical, nowTicks, out var learned))
                {
                    verdict = learned;
                }
            }

            if (verdict == VerdictKind.Block)
                return CreateSinkholeResponse(query, activeTtl);

            // 3. [R10-P2-01] ECH / HTTPS (Type 65) & SVCB (Type 64) Stripping:
            //    Return clean NOERROR empty-answer (NODATA) so browsers never receive ech= keys
            //    and always negotiate standard TLS 1.3 with visible SNI for Magen MITM inspection.
            bool hasQuestion = TryLocateQuestionEnd(query, out var parsedQType, out var parsedQClass, out var questionEnd);
            int qType = hasQuestion ? parsedQType : QTypeA;
            int qClass = hasQuestion ? parsedQClass : 1;
            bool rdBit = (query[2] & 0x01) != 0;
            if (hasQuestion && (qType == QTypeHttps || qType == QTypeSvcb))
            {
                Interlocked.Increment(ref _echQueriesStripped);
                return BuildNoDataResponse(query, questionEnd);
            }

            var dnsOpts = _dns.CurrentValue;

            // 4. SCR-20261222-08 / HIGH-48: Positive Wire Response Cache keyed by exact
            //    (rawWireName, qType, qClass, rdBit, policyEpoch) with live CNAME cloaking re-verification.
            long effectiveEpoch = GetEffectivePolicyEpoch();
            var wireKey = new WireCacheKey(domain, qType, qClass, rdBit, effectiveEpoch);
            if (_wireCache.TryGetValue(wireKey, out var cachedEntry) &&
                nowTicks < cachedEntry.ExpiresTicks &&
                cachedEntry.Packet.Length >= MinHeaderBytes)
            {
                if (HasBlockedCnameTarget(cachedEntry.Packet, out var cachedBlockedTarget))
                {
                    _wireCache.TryRemove(wireKey, out _);
                    Interlocked.Increment(ref _cnameCloakingBlocks);
                    _logger?.LogInformation(
                        "DNS CNAME cloaking blocked on wire-cache hit: {Domain} -> {CnameTarget}.",
                        canonical, cachedBlockedTarget);
                    return CreateSinkholeResponse(query, activeTtl);
                }

                Interlocked.Increment(ref _wireCacheHits);
                var cloned = (byte[])cachedEntry.Packet.Clone();
                cloned[0] = query[0];
                cloned[1] = query[1];
                return cloned;
            }

            // 5. Fail fast if upstream is still the TEST-NET placeholder (203.0.113.1).
            if (dnsOpts.IsPlaceholderUpstream)
            {
                _logger?.LogWarning(
                    "Upstream DNS is still placeholder ({Ip}); failing closed with NXDOMAIN for {Domain}.",
                    dnsOpts.UpstreamDnsIp, canonical);
                return BuildNxDomain(query);
            }

            var target = dnsOpts.TryBuildUpstreamEndpoint();
            if (target == null)
                return CreateSinkholeResponse(query, activeTtl);

            // 6. Forward upstream via pooled connected UdpClient with DNS-07 stale drain & DNS-08 QDCOUNT check.
            using var upstreamCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            upstreamCts.CancelAfter(UpstreamTimeoutMs);

            var upstream = RentUpstreamClient(target);
            var healthy = false;
            try
            {
                // SCR-20261222-08 / HIGH-53 (What/How/Why):
                // - What: Drain stale late-arriving datagrams using the socket's matching AddressFamily (IPv6Any vs Any).
                // - How: Selects IPAddress.IPv6Any for InterNetworkV6 sockets and recreates the client on SocketException.
                // - Why: Fixes WSAEFAULT on IPv6 upstream sockets that previously caused false 60s sinkholes.
                var drainAnyAddress = target.AddressFamily == AddressFamily.InterNetworkV6
                    ? IPAddress.IPv6Any
                    : IPAddress.Any;
                try
                {
                    int drained = 0;
                    while (upstream.Available > 0 && drained++ < 64)
                    {
                        var dummy = new IPEndPoint(drainAnyAddress, 0);
                        _ = upstream.Receive(ref dummy);
                    }
                }
                catch (SocketException)
                {
                    upstream.Dispose();
                    upstream = CreateUpstreamClient(target);
                }
                catch (ObjectDisposedException)
                {
                    upstream = CreateUpstreamClient(target);
                }

                await upstream.SendAsync(query, upstreamCts.Token).ConfigureAwait(false);

                // DNS-07 + SCR-20261222-08 / HIGH-48/HIGH-53 Round-2 (FINDING-R3):
                // Loop on stale/mismatched TXID, non-response packets, invalid QDCOUNT, or mismatched QNAME
                // until a valid matching response arrives or upstreamCts expires (fail-closed sinkhole on timeout).
                UdpReceiveResult res;
                while (true)
                {
                    res = await upstream.ReceiveAsync(upstreamCts.Token).ConfigureAwait(false);
                    if (res.Buffer.Length < MinHeaderBytes ||
                        res.Buffer[0] != query[0] || res.Buffer[1] != query[1] ||
                        (res.Buffer[2] & 0x80) == 0)
                    {
                        continue;
                    }

                    var respQdCount = (res.Buffer[4] << 8) | res.Buffer[5];
                    var respAnCount = (res.Buffer[6] << 8) | res.Buffer[7];
                    if (respAnCount > 0 && respQdCount != 1)
                    {
                        continue;
                    }

                    if (respQdCount >= 1)
                    {
                        var respDomain = ParseQueryDomain(res.Buffer, requireSingleQuestion: false);
                        if (respDomain is null ||
                            !string.Equals(respDomain, domain, StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }
                    }
                    break;
                }

                healthy = true;

                // 7. CNAME Cloaking Defense: inspect Answer RR CNAME targets against policy!
                if (HasBlockedCnameTarget(res.Buffer, out var blockedTarget))
                {
                    Interlocked.Increment(ref _cnameCloakingBlocks);
                    _logger?.LogInformation(
                        "DNS CNAME cloaking blocked: {Domain} -> {CnameTarget}.",
                        canonical, blockedTarget);
                    return CreateSinkholeResponse(query, activeTtl);
                }

                // 8. Store clean NOERROR response in bounded positive wire cache under current effective epoch.
                if ((res.Buffer[3] & 0x0F) == 0)
                {
                    long postEpoch = GetEffectivePolicyEpoch();
                    if (postEpoch == effectiveEpoch)
                    {
                        CacheWireResponse(wireKey, canonical, res.Buffer, nowTicks);
                    }
                }

                return res.Buffer;
            }
            finally
            {
                ReturnOrDisposeUpstreamClient(target, upstream, healthy);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return null;
        }
        catch
        {
            return CreateSinkholeResponse(query, activeTtl);
        }
    }

    internal bool HasBlockedCnameTarget(ReadOnlySpan<byte> response, out string? blockedTarget)
    {
        blockedTarget = null;
        if (!TryExtractAnswerCnames(response, out var cnames))
        {
            blockedTarget = "malformed-dns-answer";
            return true; // Fail-closed on malformed/overflow/looping DNS answers
        }
        var nowTicks = DateTime.UtcNow.Ticks;
        for (var i = 0; i < cnames.Count; i++)
        {
            var target = cnames[i];
            var normTarget = DomainVerdictEngine.Normalize(target);
            if (_dynamicLists is not null && normTarget.Length > 0)
            {
                var dynTarget = _dynamicLists.ResolveNormalized(normTarget, nowTicks);
                if (dynTarget == VerdictKind.Block)
                {
                    blockedTarget = target;
                    return true;
                }
            }
            if (_engine.Evaluate(target) == VerdictKind.Block ||
                (normTarget.Length > 0 && _feedback.TryGet(normTarget, nowTicks, out var fbTarget) && fbTarget == VerdictKind.Block))
            {
                blockedTarget = target;
                return true;
            }
        }
        return false;
    }

    internal static List<string> ExtractAnswerCnames(ReadOnlySpan<byte> packet)
    {
        TryExtractAnswerCnames(packet, out var result);
        return result;
    }

    internal static bool TryExtractAnswerCnames(ReadOnlySpan<byte> packet, out List<string> result)
    {
        result = new List<string>();
        if (packet.Length < MinHeaderBytes)
            return false;

        int qdCount = (packet[4] << 8) | packet[5];
        int anCount = (packet[6] << 8) | packet[7];
        if (anCount == 0)
            return true;
        if (anCount > 64)
            return false;

        int offset = MinHeaderBytes;

        for (var q = 0; q < qdCount; q++)
        {
            if (!TrySkipWireName(packet, ref offset))
                return false;
            if (offset + 4 > packet.Length)
                return false;
            offset += 4;
        }

        for (var a = 0; a < anCount; a++)
        {
            if (!TrySkipWireName(packet, ref offset))
                return false;
            if (offset + 10 > packet.Length)
                return false;

            int rrType = (packet[offset] << 8) | packet[offset + 1];
            int rdLen = (packet[offset + 8] << 8) | packet[offset + 9];
            offset += 10;

            if (offset + rdLen > packet.Length)
                return false;

            if ((rrType == QTypeCname || rrType == QTypeDname) && rdLen > 0)
            {
                var target = ReadCompressedWireName(packet, offset);
                if (string.IsNullOrEmpty(target))
                    return false;
                result.Add(target);
            }

            offset += rdLen;
        }

        return true;
    }

    private static bool TrySkipWireName(ReadOnlySpan<byte> packet, ref int offset)
    {
        var steps = 0;
        while (offset < packet.Length && steps++ < 128)
        {
            var len = packet[offset];
            if (len == 0)
            {
                offset++;
                return true;
            }
            if ((len & 0xC0) == 0xC0)
            {
                if (offset + 2 > packet.Length) return false;
                offset += 2;
                return true;
            }
            if ((len & 0xC0) != 0) return false;
            offset += 1 + len;
            if (offset > packet.Length) return false;
        }
        return false;
    }

    private static string? ReadCompressedWireName(ReadOnlySpan<byte> packet, int startOffset)
    {
        Span<char> chars = stackalloc char[MaxWireNameLength];
        int charLen = 0;
        int pos = startOffset;
        int jumps = 0;

        while (pos < packet.Length)
        {
            var len = packet[pos];
            if (len == 0)
                return charLen > 0 ? new string(chars[..charLen]) : null;

            if ((len & 0xC0) == 0xC0)
            {
                if (pos + 1 >= packet.Length || ++jumps > MaxCompressionPointerJumps)
                    return null;
                int ptr = ((len & 0x3F) << 8) | packet[pos + 1];
                if (ptr >= packet.Length) return null;
                pos = ptr;
                continue;
            }

            if ((len & 0xC0) != 0)
                return null;

            pos++;
            if (pos + len > packet.Length)
                return null;

            if (charLen > 0)
            {
                if (charLen >= MaxWireNameLength) return null;
                chars[charLen++] = '.';
            }

            if (charLen + len > MaxWireNameLength)
                return null;

            for (var i = 0; i < len; i++)
            {
                var b = packet[pos + i];
                if (b >= 0x80 || b < 0x21) return null;
                chars[charLen++] = (char)b;
            }

            pos += len;
        }

        return null;
    }

    private void CacheWireResponse(WireCacheKey key, string canonicalDomain, byte[] response, long nowTicks)
    {
        if (_wireCache.Count >= MaxWireCacheEntries)
        {
            foreach (var kv in _wireCache)
            {
                if (kv.Value.ExpiresTicks <= nowTicks)
                    _wireCache.TryRemove(kv.Key, out _);
            }
            if (_wireCache.Count >= MaxWireCacheEntries)
                _wireCache.Clear();
        }

        var ttlSec = Math.Clamp(MinWireCacheTtlSeconds, MinWireCacheTtlSeconds, MaxWireCacheTtlSeconds);
        _wireCache[key] = new WireCacheEntry
        {
            Packet = (byte[])response.Clone(),
            CanonicalDomain = canonicalDomain,
            ExpiresTicks = nowTicks + TimeSpan.FromSeconds(ttlSec).Ticks
        };
    }

    private static UdpClient CreateUpstreamClient(IPEndPoint target)
    {
        var client = new UdpClient(target.AddressFamily);
        client.Connect(target);
        return client;
    }

    private UdpClient RentUpstreamClient(IPEndPoint target)
    {
        while (_upstreamPool.TryTake(out var pooled))
        {
            Interlocked.Decrement(ref _pooledUpstreamCount);
            if (pooled.Endpoint.Equals(target))
                return pooled.Client;
            pooled.Client.Dispose();
        }

        return CreateUpstreamClient(target);
    }

    private void ReturnOrDisposeUpstreamClient(IPEndPoint target, UdpClient client, bool healthy)
    {
        // SCR-20261222-08 Round-2 (P6): Atomic pool cap check-and-increment.
        if (!healthy || Interlocked.Increment(ref _pooledUpstreamCount) > MaxPooledUpstreamClients)
        {
            if (healthy)
                Interlocked.Decrement(ref _pooledUpstreamCount);
            client.Dispose();
            return;
        }

        _upstreamPool.Add((target, client));
    }

    public async ValueTask DisposeAsync()
    {
        CancellationTokenSource? cts;
        UdpClient? listener;
        Task? receiveLoop;
        Task[]? workers;

        lock (_lifecycleLock)
        {
            cts = _cts;
            listener = _listener;
            receiveLoop = _receiveLoop;
            workers = _workers;

            _cts = null;
            _receiveLoop = null;
            _workers = null;
        }

        cts?.Cancel();
        _channel?.Writer.TryComplete();

        var tasks = new List<Task>();
        if (receiveLoop != null) tasks.Add(receiveLoop);
        if (workers != null) tasks.AddRange(workers);

        if (tasks.Count > 0)
        {
            try { await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); }
            catch { }
        }

        Interlocked.Exchange(ref _listener, null);
        listener?.Dispose();

        while (_upstreamPool.TryTake(out var pooled))
        {
            Interlocked.Decrement(ref _pooledUpstreamCount);
            pooled.Client.Dispose();
        }

        if (_policyProvider is not null)
            _policyProvider.PolicyChanged -= OnPolicyChanged;

        cts?.Dispose();
    }

    public void Report(string domain, ActionDirective directive) =>
        Report(domain, directive, observedPath: null);

    /// <summary>
    /// SCR-20261222-08 / HIGH-54 &amp; HIGH-48 (What/How/Why):
    /// - What: Explicitly implements IDnsFeedbackReporter's 3-parameter overload to preserve observedPath
    ///   for distinct-path adaptive quorum promotion and evicts ALL cached QTypes on BlockConnection.
    /// - How: Passes observedPath to _adaptiveLearning.RecordDownstreamVerdict and removes every _wireCache
    ///   entry whose normalized QNAME matches canonical across all QTypes/QClasses/RD-bits.
    /// - Why: Fixes HIGH-54 (dropped observedPath collapsing all blocks to __root__:{window}) and HIGH-48
    ///   (non-A/AAAA cached entries surviving BlockConnection).
    /// </summary>
    public void Report(string domain, ActionDirective directive, string? observedPath)
    {
        if (_adaptiveLearning is not null)
            _adaptiveLearning.RecordDownstreamVerdict(domain, directive, observedPath: observedPath);
        else
            _feedback.Report(domain, directive);

        if (directive == ActionDirective.BlockConnection)
        {
            var canonical = DomainVerdictEngine.Normalize(domain);
            if (canonical.Length > 0)
            {
                foreach (var kv in _wireCache)
                {
                    if (string.Equals(kv.Value.CanonicalDomain, canonical, StringComparison.Ordinal))
                        _wireCache.TryRemove(kv.Key, out _);
                }
            }
        }
    }

    internal bool TryGetLearned(string domain)
    {
        var canonical = DomainVerdictEngine.Normalize(domain);
        return canonical.Length > 0 &&
               _feedback.TryGet(canonical, DateTime.UtcNow.Ticks, out var v) &&
               v == VerdictKind.Block;
    }

    public int LearnedCount => _feedback.Count;

    public static string? ParseQueryDomain(ReadOnlySpan<byte> query) =>
        ParseQueryDomain(query, requireSingleQuestion: true);

    private static string? ParseQueryDomain(ReadOnlySpan<byte> query, bool requireSingleQuestion)
    {
        if (query.Length < MinHeaderBytes + 5) return null;

        if (requireSingleQuestion)
        {
            var qdCount = (query[4] << 8) | query[5];
            if (qdCount != 1) return null;
        }

        Span<char> chars = stackalloc char[MaxWireNameLength];
        var pos = MinHeaderBytes;
        var wireBytes = 0;
        var charLen = 0;

        while (pos < query.Length)
        {
            var len = query[pos];

            if (len == 0)
            {
                if (pos + 5 > query.Length)
                    return null;
                return charLen > 0 ? new string(chars[..charLen]) : null;
            }

            if ((len & 0xC0) != 0)
                return null;

            pos++;
            if (pos + len > query.Length)
                return null;

            wireBytes += len + 1;
            if (wireBytes + 1 > MaxWireNameLength)
                return null;

            if (charLen > 0)
                chars[charLen++] = '.';

            for (var i = 0; i < len; i++)
            {
                var b = query[pos + i];
                if (b >= 0x80 || b < 0x21)
                    return null;
                chars[charLen++] = (char)b;
            }

            pos += len;
        }

        return null;
    }

    public static byte[] CreateSinkholeResponse(ReadOnlySpan<byte> request) =>
        CreateSinkholeResponse(request, SinkholeTtlSeconds);

    public static byte[] CreateSinkholeResponse(ReadOnlySpan<byte> request, int ttlSeconds)
    {
        if (request.Length < MinHeaderBytes)
            return request.ToArray();

        if (!TryLocateQuestionEnd(request, out var qType, out var questionEnd))
            return BuildNxDomain(request);

        var clampedTtl = Math.Clamp(ttlSeconds, 1, 86400);
        return qType switch
        {
            QTypeA => BuildAnswer(request, questionEnd, isAaaa: false, clampedTtl),
            QTypeAaaa => BuildAnswer(request, questionEnd, isAaaa: true, clampedTtl),
            _ => BuildNxDomain(request, questionEnd)
        };
    }

    /// <summary>
    /// Builds a clean RFC 1035 NOERROR empty-answer (NODATA) response for stripped Type 65 (HTTPS/ECH)
    /// and Type 64 (SVCB) queries ([R10-P2-01]).
    /// </summary>
    public static byte[] BuildNoDataResponse(ReadOnlySpan<byte> request, int copyLen)
    {
        var response = new byte[copyLen];
        request[..copyLen].CopyTo(response);

        response[2] = 0x81; // QR=1, RD=1
        response[3] = 0x80; // RA=1, RCODE=0 (NOERROR)
        response[4] = 0x00; response[5] = (byte)(copyLen > MinHeaderBytes ? 1 : 0);
        response[6] = 0x00; response[7] = 0x00; // ANCOUNT=0 (no ech= config)
        response[8] = 0x00; response[9] = 0x00;
        response[10] = 0x00; response[11] = 0x00;
        return response;
    }

    private static bool TryLocateQuestionEnd(ReadOnlySpan<byte> request, out int qType, out int questionEnd) =>
        TryLocateQuestionEnd(request, out qType, out _, out questionEnd);

    private static bool TryLocateQuestionEnd(ReadOnlySpan<byte> request, out int qType, out int qClass, out int questionEnd)
    {
        qType = -1;
        qClass = 1;
        questionEnd = MinHeaderBytes;

        var pos = MinHeaderBytes;
        var wireBytes = 0;

        while (pos < request.Length)
        {
            var len = request[pos];
            if (len == 0)
            {
                pos++;
                if (pos + 4 > request.Length)
                    return false;

                qType = (request[pos] << 8) | request[pos + 1];
                qClass = (request[pos + 2] << 8) | request[pos + 3];
                questionEnd = pos + 4;
                return true;
            }

            if ((len & 0xC0) != 0)
                return false;

            wireBytes += len + 1;
            if (wireBytes + 1 > MaxWireNameLength)
                return false;

            pos++;
            if (pos + len > request.Length)
                return false;

            pos += len;
        }

        return false;
    }

    private static byte[] BuildAnswer(ReadOnlySpan<byte> request, int questionEnd, bool isAaaa, int ttlSeconds)
    {
        var tailLen = isAaaa ? 28 : 16;
        var response = new byte[questionEnd + tailLen];
        request[..questionEnd].CopyTo(response);

        response[2] = 0x81;
        response[3] = 0x80;
        response[4] = 0x00; response[5] = 0x01;
        response[6] = 0x00; response[7] = 0x01;
        response[8] = 0x00; response[9] = 0x00;
        response[10] = 0x00; response[11] = 0x00;

        var o = questionEnd;
        response[o++] = 0xC0; response[o++] = 0x0C;
        response[o++] = 0x00; response[o++] = (byte)(isAaaa ? QTypeAaaa : QTypeA);
        response[o++] = 0x00; response[o++] = 0x01;

        BinaryPrimitives.WriteInt32BigEndian(response.AsSpan(o, 4), ttlSeconds);
        o += 4;

        if (isAaaa)
        {
            response[o++] = 0x00; response[o++] = 0x10;
        }
        else
        {
            response[o++] = 0x00; response[o++] = 0x04;
        }

        return response;
    }

    private static byte[] BuildNxDomain(ReadOnlySpan<byte> request)
    {
        if (request.Length < MinHeaderBytes)
            return request.ToArray();

        var copyLen = TryLocateQuestionEnd(request, out _, out var questionEnd)
            ? questionEnd
            : MinHeaderBytes;
        return BuildNxDomain(request, copyLen);
    }

    private static byte[] BuildNxDomain(ReadOnlySpan<byte> request, int copyLen)
    {
        var response = new byte[copyLen];
        request[..copyLen].CopyTo(response);

        response[2] = 0x81;
        response[3] = 0x83;
        response[4] = 0x00; response[5] = (byte)(copyLen > MinHeaderBytes ? 1 : 0);
        response[6] = 0x00; response[7] = 0x00;
        response[8] = 0x00; response[9] = 0x00;
        response[10] = 0x00; response[11] = 0x00;
        return response;
    }
}
