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

    private readonly record struct InboundDatagram(UdpClient Socket, UdpReceiveResult Result);

    private readonly object _lifecycleLock = new();
    private readonly int _listenPort;
    private readonly SemaphoreSlim _tcpSlots = new(MaxConcurrentQueries, MaxConcurrentQueries);
    private UdpClient? _listener;
    private UdpClient? _listenerV6;
    private TcpListener? _tcpListenerV4;
    private TcpListener? _tcpListenerV6;
    private CancellationTokenSource? _cts;
    private Channel<InboundDatagram>? _channel;
    private Task? _receiveLoop;
    private Task? _receiveLoopV6;
    private Task? _tcpAcceptLoopV4;
    private Task? _tcpAcceptLoopV6;
    private Task[]? _workers;

    private readonly ConcurrentBag<(IPEndPoint Endpoint, UdpClient Client)> _upstreamPool = new();
    private readonly ConcurrentDictionary<WireCacheKey, WireCacheEntry> _wireCache = new();
    private long _wireCachePolicyEpoch;
    private int _pooledUpstreamCount;
    private long _droppedPackets;
    private long _wireCacheHits;
    private long _cnameCloakingBlocks;
    private long _echQueriesStripped;
    private long _tcpFallbackQueries;

    internal int BoundUdpPortV4 { get; private set; }
    internal int BoundUdpPortV6 { get; private set; }
    internal int BoundTcpPortV4 { get; private set; }
    internal int BoundTcpPortV6 { get; private set; }
    internal long TcpFallbackQueries => Volatile.Read(ref _tcpFallbackQueries);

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
        DnsAdaptiveLearningEngine? adaptiveLearning = null,
        int listenPort = Constants.DnsSinkholePort)
    {
        _engine = engine ?? throw new ArgumentNullException(nameof(engine));
        _dns = dns ?? throw new ArgumentNullException(nameof(dns));
        _feedback = feedback ?? new DnsFeedbackCache();
        _dynamicLists = dynamicLists;
        _logger = logger;
        _policyProvider = policyProvider;
        _adaptiveLearning = adaptiveLearning;
        _listenPort = listenPort;

        if (_policyProvider is not null)
            _policyProvider.PolicyChanged += OnPolicyChanged;
    }

    private void OnPolicyChanged(UnifiedPolicySnapshot _)
    {
        InvalidateWireCache();
        // SCR-20261226-16 (MED-66): Keep standalone responders synchronized without double-incrementing DI-bound caches.
        if (!_feedback.IsBoundToPolicyProvider)
            _feedback.AdvancePolicyEpoch(unchecked((uint)Volatile.Read(ref _wireCachePolicyEpoch)));
    }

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
            _listener = new UdpClient(new IPEndPoint(IPAddress.Loopback, _listenPort));
            BoundUdpPortV4 = ((IPEndPoint)_listener.Client.LocalEndPoint!).Port;

            // SCR-20261226-16 (MED-63): Listen on IPv6 [::1] UDP and IPv4/IPv6 TCP (RFC 1035 §4.2.2).
            if (Socket.OSSupportsIPv6)
            {
                try
                {
                    _listenerV6 = new UdpClient(new IPEndPoint(IPAddress.IPv6Loopback, _listenPort));
                    BoundUdpPortV6 = ((IPEndPoint)_listenerV6.Client.LocalEndPoint!).Port;
                }
                catch (SocketException ex)
                {
                    _logger?.LogDebug(ex, "DNS sinkhole IPv6 UDP listener unavailable on port {Port}.", _listenPort);
                    _listenerV6 = null;
                }
            }

            try
            {
                _tcpListenerV4 = new TcpListener(IPAddress.Loopback, _listenPort);
                _tcpListenerV4.Start();
                BoundTcpPortV4 = ((IPEndPoint)_tcpListenerV4.LocalEndpoint).Port;
            }
            catch (SocketException ex)
            {
                _logger?.LogDebug(ex, "DNS sinkhole IPv4 TCP listener unavailable on port {Port}.", _listenPort);
                _tcpListenerV4 = null;
            }

            if (Socket.OSSupportsIPv6)
            {
                try
                {
                    _tcpListenerV6 = new TcpListener(IPAddress.IPv6Loopback, _listenPort);
                    _tcpListenerV6.Start();
                    BoundTcpPortV6 = ((IPEndPoint)_tcpListenerV6.LocalEndpoint).Port;
                }
                catch (SocketException ex)
                {
                    _logger?.LogDebug(ex, "DNS sinkhole IPv6 TCP listener unavailable on port {Port}.", _listenPort);
                    _tcpListenerV6 = null;
                }
            }

            _channel = Channel.CreateBounded<InboundDatagram>(new BoundedChannelOptions(ChannelCapacity)
            {
                FullMode = BoundedChannelFullMode.DropWrite,
                SingleWriter = false,
                SingleReader = false
            });

            var workerCount = Math.Clamp(Environment.ProcessorCount * 2, 4, MaxConcurrentQueries);
            _workers = new Task[workerCount];
            var token = _cts.Token;
            for (var i = 0; i < workerCount; i++)
                _workers[i] = Task.Run(() => WorkerLoopAsync(token), CancellationToken.None);

            var v4Listener = _listener;
            var v6Listener = _listenerV6;
            _receiveLoop = Task.Run(() => ReceiveLoopAsync(v4Listener, token), CancellationToken.None);
            if (v6Listener is not null)
                _receiveLoopV6 = Task.Run(() => ReceiveLoopAsync(v6Listener, token), CancellationToken.None);
            if (_tcpListenerV4 is not null)
            {
                var tcpV4 = _tcpListenerV4;
                _tcpAcceptLoopV4 = Task.Run(() => TcpAcceptLoopAsync(tcpV4, token), CancellationToken.None);
            }
            if (_tcpListenerV6 is not null)
            {
                var tcpV6 = _tcpListenerV6;
                _tcpAcceptLoopV6 = Task.Run(() => TcpAcceptLoopAsync(tcpV6, token), CancellationToken.None);
            }
        }

        return Task.CompletedTask;
    }

    private async Task ReceiveLoopAsync(UdpClient listener, CancellationToken ct)
    {
        var writer = _channel!.Writer;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    var result = await listener.ReceiveAsync(ct).ConfigureAwait(false);
                    if (!writer.TryWrite(new InboundDatagram(listener, result)))
                    {
                        var drops = Interlocked.Increment(ref _droppedPackets);
                        if (drops == 1 || (drops & 0xFF) == 0)
                            _logger?.LogWarning("DNS sinkhole channel saturated; dropped {Count} packets.", drops);
                    }
                }
                catch (OperationCanceledException) { break; }
                catch (ObjectDisposedException) { break; }
                catch (SocketException ex)
                {
                    _logger?.LogDebug(ex, "DNS sinkhole receive loop socket error.");
                    if (ct.IsCancellationRequested) break;
                }
                catch (Exception ex)
                {
                    _logger?.LogDebug(ex, "DNS sinkhole receive loop transient error.");
                }
            }
        }
        finally
        {
            if (ReferenceEquals(listener, Volatile.Read(ref _listener)))
                writer.TryComplete();
        }
    }

    private async Task TcpAcceptLoopAsync(TcpListener tcpListener, CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await tcpListener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { break; }
                catch (ObjectDisposedException) { break; }
                catch (SocketException) { if (ct.IsCancellationRequested) break; continue; }

                if (!await _tcpSlots.WaitAsync(0, ct).ConfigureAwait(false))
                {
                    client.Dispose();
                    Interlocked.Increment(ref _droppedPackets);
                    continue;
                }

                _ = Task.Run(async () =>
                {
                    try
                    {
                        await HandleTcpClientAsync(client, ct).ConfigureAwait(false);
                    }
                    finally
                    {
                        _tcpSlots.Release();
                        client.Dispose();
                    }
                }, CancellationToken.None);
            }
        }
        catch (OperationCanceledException) { }
    }

    private async Task HandleTcpClientAsync(TcpClient client, CancellationToken ct)
    {
        try
        {
            using var connCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            connCts.CancelAfter(5000);
            var stream = client.GetStream();
            var lenBuf = new byte[2];
            if (!await ReadExactAsync(stream, lenBuf, connCts.Token).ConfigureAwait(false))
                return;

            int msgLen = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
            if (msgLen < MinHeaderBytes)
                return;

            var queryBuf = new byte[msgLen];
            if (!await ReadExactAsync(stream, queryBuf, connCts.Token).ConfigureAwait(false))
                return;

            var response = await HandleQueryAsync(queryBuf, connCts.Token).ConfigureAwait(false);
            if (response is null || response.Length < MinHeaderBytes || response.Length > ushort.MaxValue)
                return;

            var outLen = new byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(outLen, (ushort)response.Length);
            await stream.WriteAsync(outLen, connCts.Token).ConfigureAwait(false);
            await stream.WriteAsync(response, connCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { }
        catch (IOException) { }
        catch (SocketException) { }
    }

    private static async Task<bool> ReadExactAsync(NetworkStream stream, byte[] buffer, CancellationToken ct)
    {
        int read = 0;
        while (read < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(read), ct).ConfigureAwait(false);
            if (n == 0) return false;
            read += n;
        }
        return true;
    }

    private async Task WorkerLoopAsync(CancellationToken ct)
    {
        var reader = _channel!.Reader;
        try
        {
            await foreach (var item in reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                try
                {
                    var response = await HandleQueryAsync(item.Result.Buffer, ct).ConfigureAwait(false);
                    if (response != null)
                        await item.Socket.SendAsync(response, item.Result.RemoteEndPoint, ct).ConfigureAwait(false);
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

        // SCR-20261226-16 (MED-70): Reject inbound responses (QR!=0) and non-standard opcodes (Opcode!=0).
        if ((query[2] & 0x80) != 0 || ((query[2] >> 3) & 0x0F) != 0)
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

                // DNS-07 + SCR-20261222-08 / HIGH-48/HIGH-53 + SCR-20261226-16 (MED-70):
                // Enforce TXID, QR=1, Opcode=0, QDCOUNT==1, matching QNAME, QTYPE, and QCLASS.
                UdpReceiveResult res;
                while (true)
                {
                    res = await upstream.ReceiveAsync(upstreamCts.Token).ConfigureAwait(false);
                    if (!IsValidUpstreamResponse(query, domain, qType, qClass, res.Buffer))
                        continue;
                    break;
                }

                byte[] effectiveResp = res.Buffer;
                // SCR-20261226-16 (MED-63): Retry upstream over TCP when TC=1 (truncated UDP response).
                if ((effectiveResp[2] & 0x02) != 0)
                {
                    var tcpResp = await QueryUpstreamTcpAsync(target, query, domain, qType, qClass, upstreamCts.Token)
                        .ConfigureAwait(false);
                    if (tcpResp is null)
                    {
                        _logger?.LogWarning("Upstream TCP fallback failed for truncated DNS response ({Domain}); failing closed.", canonical);
                        healthy = true;
                        return CreateSinkholeResponse(query, activeTtl);
                    }
                    effectiveResp = tcpResp;
                }

                healthy = true;

                // 7. CNAME Cloaking Defense: inspect Answer RR CNAME targets against policy!
                if (HasBlockedCnameTarget(effectiveResp, out var blockedTarget))
                {
                    Interlocked.Increment(ref _cnameCloakingBlocks);
                    _logger?.LogInformation(
                        "DNS CNAME cloaking blocked: {Domain} -> {CnameTarget}.",
                        canonical, blockedTarget);
                    return CreateSinkholeResponse(query, activeTtl);
                }

                // 8. Store clean NOERROR response in bounded positive wire cache under current effective epoch.
                if ((effectiveResp[3] & 0x0F) == 0)
                {
                    long postEpoch = GetEffectivePolicyEpoch();
                    if (postEpoch == effectiveEpoch)
                    {
                        CacheWireResponse(wireKey, canonical, effectiveResp, nowTicks);
                    }
                }

                return effectiveResp;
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
        // LOW-26 (SCR-20261226-22): Allow legitimate large DNS answers up to 256 RRs instead of false-blocking >64.
        if (anCount > 256)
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
                // SCR-20261226-16 (MED-61): Enforce offset + rdLen upper bound inside RDATA before any jump.
                var target = ReadCompressedWireName(packet, offset, rdataEnd: offset + rdLen);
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

    /// <summary>
    /// SCR-20261226-16 (MED-61): Reads a RFC 1035 compressed wire name while enforcing:
    /// (1) RDATA boundary (<paramref name="rdataEnd"/>) prior to the first compression pointer jump,
    /// (2) pointer target &gt;= MinHeaderBytes (12B DNS header forbidden), and
    /// (3) strictly backward pointers (ptr &lt; pos) eliminating forward/cyclic pointer attacks.
    /// </summary>
    internal static string? ReadCompressedWireName(ReadOnlySpan<byte> packet, int startOffset, int rdataEnd = -1)
    {
        if (startOffset < MinHeaderBytes || startOffset >= packet.Length)
            return null;

        int limit = rdataEnd >= 0 ? Math.Min(rdataEnd, packet.Length) : packet.Length;
        Span<char> chars = stackalloc char[MaxWireNameLength];
        int charLen = 0;
        int pos = startOffset;
        int jumps = 0;

        while (pos < limit)
        {
            var len = packet[pos];
            if (len == 0)
                return charLen > 0 ? new string(chars[..charLen]) : (pos == startOffset ? "." : null);

            if ((len & 0xC0) == 0xC0)
            {
                if (pos + 1 >= limit || ++jumps > MaxCompressionPointerJumps)
                    return null;
                int ptr = ((len & 0x3F) << 8) | packet[pos + 1];
                if (ptr < MinHeaderBytes || ptr >= pos || ptr >= packet.Length)
                    return null;
                limit = packet.Length;
                pos = ptr;
                continue;
            }

            if ((len & 0xC0) != 0)
                return null;

            pos++;
            if (pos + len > limit)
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

    internal static bool IsValidUpstreamResponse(
        ReadOnlySpan<byte> query,
        string expectedDomain,
        int expectedQType,
        int expectedQClass,
        ReadOnlySpan<byte> response)
    {
        if (response.Length < MinHeaderBytes || query.Length < MinHeaderBytes)
            return false;

        if (response[0] != query[0] || response[1] != query[1])
            return false;

        // Require QR == 1 and Opcode == 0.
        if ((response[2] & 0x80) == 0 || ((response[2] >> 3) & 0x0F) != 0)
            return false;

        // SCR-20261226-16 (MED-70): Require QDCOUNT == 1 unconditionally (even when ANCOUNT == 0).
        int respQdCount = (response[4] << 8) | response[5];
        if (respQdCount != 1)
            return false;

        var respDomain = ParseQueryDomain(response, requireSingleQuestion: false);
        if (respDomain is null || !string.Equals(respDomain, expectedDomain, StringComparison.OrdinalIgnoreCase))
            return false;

        if (!TryLocateQuestionEnd(response, out int respQType, out int respQClass, out _))
            return false;

        return respQType == expectedQType && respQClass == expectedQClass;
    }

    private async Task<byte[]?> QueryUpstreamTcpAsync(
        IPEndPoint target,
        byte[] query,
        string expectedDomain,
        int expectedQType,
        int expectedQClass,
        CancellationToken ct)
    {
        try
        {
            using var tcp = new TcpClient(target.AddressFamily);
            await tcp.ConnectAsync(target.Address, target.Port, ct).ConfigureAwait(false);
            var stream = tcp.GetStream();

            var lenBuf = new byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(lenBuf, (ushort)query.Length);
            await stream.WriteAsync(lenBuf, ct).ConfigureAwait(false);
            await stream.WriteAsync(query, ct).ConfigureAwait(false);

            if (!await ReadExactAsync(stream, lenBuf, ct).ConfigureAwait(false))
                return null;

            int respLen = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
            if (respLen < MinHeaderBytes)
                return null;

            var respBuf = new byte[respLen];
            if (!await ReadExactAsync(stream, respBuf, ct).ConfigureAwait(false))
                return null;

            if (!IsValidUpstreamResponse(query, expectedDomain, expectedQType, expectedQClass, respBuf))
                return null;

            Interlocked.Increment(ref _tcpFallbackQueries);
            return respBuf;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return null;
        }
        catch (Exception ex)
        {
            _logger?.LogDebug(ex, "Upstream TCP DNS fallback failed for {Domain}.", expectedDomain);
            return null;
        }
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

        // LOW-30 (SCR-20261226-22): Honor actual minimum Answer RR TTL clamped to [MinWireCacheTtlSeconds, MaxWireCacheTtlSeconds].
        int rrTtl = ExtractMinAnswerTtlSeconds(response, out bool foundTtl);
        var ttlSec = foundTtl
            ? Math.Clamp(rrTtl, MinWireCacheTtlSeconds, MaxWireCacheTtlSeconds)
            : MinWireCacheTtlSeconds;
        _wireCache[key] = new WireCacheEntry
        {
            Packet = (byte[])response.Clone(),
            CanonicalDomain = canonicalDomain,
            ExpiresTicks = nowTicks + TimeSpan.FromSeconds(ttlSec).Ticks
        };
    }

    private static int ExtractMinAnswerTtlSeconds(ReadOnlySpan<byte> packet, out bool found)
    {
        found = false;
        if (packet.Length < MinHeaderBytes) return MinWireCacheTtlSeconds;
        int qdCount = (packet[4] << 8) | packet[5];
        int anCount = (packet[6] << 8) | packet[7];
        if (anCount <= 0 || anCount > 256) return MinWireCacheTtlSeconds;

        int offset = MinHeaderBytes;
        for (int q = 0; q < qdCount; q++)
        {
            if (!TrySkipWireName(packet, ref offset) || offset + 4 > packet.Length)
                return MinWireCacheTtlSeconds;
            offset += 4;
        }

        int minTtl = int.MaxValue;
        for (int a = 0; a < anCount; a++)
        {
            if (!TrySkipWireName(packet, ref offset) || offset + 10 > packet.Length)
                break;
            int ttl = BinaryPrimitives.ReadInt32BigEndian(packet.Slice(offset + 4, 4));
            int rdLen = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 8, 2));
            offset += 10 + rdLen;
            if (offset > packet.Length) break;
            if (ttl >= 0 && ttl < minTtl)
            {
                minTtl = ttl;
                found = true;
            }
        }
        return found ? minTtl : MinWireCacheTtlSeconds;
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
        UdpClient? listenerV6;
        TcpListener? tcpV4;
        TcpListener? tcpV6;
        Task? receiveLoop;
        Task? receiveLoopV6;
        Task? tcpAcceptV4;
        Task? tcpAcceptV6;
        Task[]? workers;

        lock (_lifecycleLock)
        {
            cts = _cts;
            listener = _listener;
            listenerV6 = _listenerV6;
            tcpV4 = _tcpListenerV4;
            tcpV6 = _tcpListenerV6;
            receiveLoop = _receiveLoop;
            receiveLoopV6 = _receiveLoopV6;
            tcpAcceptV4 = _tcpAcceptLoopV4;
            tcpAcceptV6 = _tcpAcceptLoopV6;
            workers = _workers;

            _cts = null;
            _receiveLoop = null;
            _receiveLoopV6 = null;
            _tcpAcceptLoopV4 = null;
            _tcpAcceptLoopV6 = null;
            _workers = null;
            _listener = null;
            _listenerV6 = null;
            _tcpListenerV4 = null;
            _tcpListenerV6 = null;
        }

        cts?.Cancel();
        _channel?.Writer.TryComplete();
        try { tcpV4?.Stop(); } catch { }
        try { tcpV6?.Stop(); } catch { }
        listener?.Dispose();
        listenerV6?.Dispose();

        var tasks = new List<Task>();
        if (receiveLoop != null) tasks.Add(receiveLoop);
        if (receiveLoopV6 != null) tasks.Add(receiveLoopV6);
        if (tcpAcceptV4 != null) tasks.Add(tcpAcceptV4);
        if (tcpAcceptV6 != null) tasks.Add(tcpAcceptV6);
        if (workers != null) tasks.AddRange(workers);

        if (tasks.Count > 0)
        {
            try { await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); }
            catch { }
        }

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

    internal static string? ParseQuestionDomain(ReadOnlySpan<byte> packet) =>
        ParseQueryDomain(packet, requireSingleQuestion: false);

    private static string? ParseQueryDomain(ReadOnlySpan<byte> query, bool requireSingleQuestion)
    {
        if (query.Length < MinHeaderBytes + 5) return null;

        if (requireSingleQuestion)
        {
            // SCR-20261226-16 (MED-70): Enforce QR==0, Opcode==0, and QDCOUNT==1 on inbound queries.
            if ((query[2] & 0x80) != 0 || ((query[2] >> 3) & 0x0F) != 0)
                return null;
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
        // LOW-24 (SCR-20261226-22): Return a valid 12-byte FORMERR (QR=1, RCODE=1) for truncated packets instead of echoing QR=0.
        if (request.Length < MinHeaderBytes)
        {
            var formErr = new byte[MinHeaderBytes];
            request.CopyTo(formErr);
            formErr[2] = 0x80; // QR=1
            formErr[3] = 0x01; // RCODE=1 (FORMERR)
            return formErr;
        }

        if (!TryLocateQuestionEnd(request, out var qType, out var qClass, out var questionEnd))
            return BuildNxDomain(request);

        var clampedTtl = Math.Clamp(ttlSeconds, 1, 86400);
        return qType switch
        {
            QTypeA => BuildAnswer(request, questionEnd, isAaaa: false, clampedTtl, qClass),
            QTypeAaaa => BuildAnswer(request, questionEnd, isAaaa: true, clampedTtl, qClass),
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

    private static byte[] BuildAnswer(ReadOnlySpan<byte> request, int questionEnd, bool isAaaa, int ttlSeconds, int qClass = 1)
    {
        // LOW-24 (SCR-20261226-22): Echo client RD bit, preserve QCLASS, and append EDNS0 OPT if ARCOUNT > 0.
        bool hasEdns = request.Length >= MinHeaderBytes && ((request[10] << 8) | request[11]) > 0;
        var tailLen = (isAaaa ? 28 : 16) + (hasEdns ? 11 : 0);
        var response = new byte[questionEnd + tailLen];
        request[..questionEnd].CopyTo(response);

        byte rdBit = (byte)(request[2] & 0x01);
        response[2] = (byte)(0x80 | rdBit);
        response[3] = 0x80; // RA=1, RCODE=0
        response[4] = 0x00; response[5] = 0x01;
        response[6] = 0x00; response[7] = 0x01;
        response[8] = 0x00; response[9] = 0x00;
        response[10] = 0x00; response[11] = (byte)(hasEdns ? 1 : 0);

        var o = questionEnd;
        response[o++] = 0xC0; response[o++] = 0x0C;
        response[o++] = 0x00; response[o++] = (byte)(isAaaa ? QTypeAaaa : QTypeA);
        response[o++] = (byte)((qClass >> 8) & 0xFF); response[o++] = (byte)(qClass & 0xFF);

        BinaryPrimitives.WriteInt32BigEndian(response.AsSpan(o, 4), ttlSeconds);
        o += 4;

        if (isAaaa)
        {
            response[o++] = 0x00; response[o++] = 0x10;
            o += 16;
        }
        else
        {
            response[o++] = 0x00; response[o++] = 0x04;
            o += 4;
        }

        if (hasEdns)
        {
            // Minimal RFC 6891 EDNS0 OPT RR (root '.', type 41, UDP payload 1232, extRCODE/ver/flags=0, RDLEN=0).
            response[o++] = 0x00;
            response[o++] = 0x00; response[o++] = 41;
            response[o++] = 0x04; response[o++] = 0xD0;
            o += 6;
        }

        return response;
    }

    private static byte[] BuildNxDomain(ReadOnlySpan<byte> request)
    {
        if (request.Length < MinHeaderBytes)
        {
            var formErr = new byte[MinHeaderBytes];
            request.CopyTo(formErr);
            formErr[2] = 0x80;
            formErr[3] = 0x01;
            return formErr;
        }

        var copyLen = TryLocateQuestionEnd(request, out _, out var questionEnd)
            ? questionEnd
            : MinHeaderBytes;
        return BuildNxDomain(request, copyLen);
    }

    private static byte[] BuildNxDomain(ReadOnlySpan<byte> request, int copyLen)
    {
        var response = new byte[copyLen];
        request[..copyLen].CopyTo(response);

        byte rdBit = (byte)(request[2] & 0x01);
        response[2] = (byte)(0x80 | rdBit);
        response[3] = 0x83;
        response[4] = 0x00; response[5] = (byte)(copyLen > MinHeaderBytes ? 1 : 0);
        response[6] = 0x00; response[7] = 0x00;
        response[8] = 0x00; response[9] = 0x00;
        response[10] = 0x00; response[11] = 0x00;
        return response;
    }
}
