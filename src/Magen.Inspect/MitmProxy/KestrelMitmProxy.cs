namespace Magen.Inspect.MitmProxy;

using System.Buffers;
using System.IO.Compression;
using System.IO.Hashing;
using System.Text.RegularExpressions;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Text;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Magen.Shared;
using SkiaSharp;
using Microsoft.Extensions.Logging;

/// <summary>
/// STREAMING MITM PROXY CORE (Magen 2.1 QA-Verified + Security Audit Pass-2 Hardened; doc 04.3).
/// Raw socket HTTP/80 + HTTPS/443 inspect -> enforce -> relay.
///
/// Key Magen 2.1 Security-Hardened Upgrades:
/// 1. Dual protocol: detects TLS (first byte == 0x16) vs plain HTTP/80 (!= 0x16) seamlessly.
/// 2. Anti-Smuggling (RFC 9112): enforces ValidateRequestFraming / ValidateResponseFraming —
///    rejects CL+TE conflicts, invalid/conflicting Content-Length, non-final/unsupported TE,
///    bare CR/LF, obs-fold, whitespace before ':', duplicate Host, and premature request body EOF.
/// 3. Anti-SNI-Spoofing &amp; Domain Fronting Defense:
///    • Rejects malformed/duplicate TLS SNI via SniExtractor.TryExtractSniStrict (fail-closed).
///    • Verifies target IP matches DNS resolution of SNI before granting SNI bypass passthrough
///      (blocks spoofed "SNI: www.gov.il" bypass to arbitrary blocked IPs).
///    • Verifies HTTPS HTTP Host header matches TLS SNI (blocks domain fronting evasion).
/// 4. SSRF &amp; Loopback recursion defense: resolves upstream IP:port from ReverseNatTable and
///    blocks loopback/unspecified/link-local/multicast targets.
/// 5. Zero socket/stream leaks &amp; zero double-dispose across ALL error paths (certificate forge,
///    TLS server/client handshake, upstream connect, passthrough, and concurrent shutdown).
/// 6. Full inspection wiring: HtmlBodyInspector, InspectionPipelineOrchestrator,
///    ImagePhashChannel + PixelHeuristicsEngine, and CoreCounters with SemaphoreSlim(512) cap.
/// </summary>
internal sealed class MitmProxyCore : IDisposable
{
    private const int MaxHeaderBytes = 32 * 1024;
    private const int IoBufferSize = 16 * 1024;
    private const int MaxConcurrentConnections = 512;
    private const int MaxImageInspectBytes = 16 * 1024 * 1024;  // [R11-P0-04] 16 MB fail-closed cap for image/* inspection
    internal const int MaxConnectHeaderBytes = 8 * 1024;        // [R11-P0-01] 8 KB cap for CONNECT headers
    private const int MaxSvgInspectBytes = 4 * 1024 * 1024;     // [R11-P0-04] 4 MB cap for standalone SVG inspection
    private const int LoopbackConfigApiPort = 8099;             // Protected local config API port (never dial via proxy)
    private const int MaxPipelineSampleBytes = 256 * 1024;      // 256 KB sample for L4/pipeline escalation
    internal const long MaxRequestBodyBytes = 64L * 1024 * 1024; // 64 MB POST/PUT body cap
    internal int MaxHtmlBufferBytes { get; set; } = 4 * 1024 * 1024; // W3-MED-01: 4 MB cap (configurable in tests)

    // What/How/Why (SCR-20261222-05, CRIT-12 / HIGH-03 / CRIT-14):
    // Static readonly limits (Rule 5 compliant) + linear-time NonBacktracking SVG XSS regexes + AI-null error counter.
    private static readonly long MaxStreamingHtmlDecompressedBytes = 32L * 1024 * 1024;
    private static readonly int StreamingHtmlPrefixBufferBytes = 64 * 1024;
    private static readonly int MaxStreamingContentEncodingDepth = 2;
    private static readonly int MaxGrayEscalationsPerStream = 3;
    private static readonly byte[] ChunkedTerminatorBytes = "0\r\n\r\n"u8.ToArray();
    private static readonly TimeSpan SvgRegexTimeout = TimeSpan.FromMilliseconds(250);
    private static readonly Regex SvgActiveTagRegex = new(
        @"<(?:\w+:)?(script|foreignObject|animate|animateTransform|animateMotion|set|discard|handler)\b",
        RegexOptions.IgnoreCase | RegexOptions.NonBacktracking, SvgRegexTimeout);
    private static readonly Regex SvgEventHandlerRegex = new(
        @"[\s/""']on[a-z]{2,24}\s*=",
        RegexOptions.IgnoreCase | RegexOptions.NonBacktracking, SvgRegexTimeout);
    private long _aiChannelNullErrors;
    internal long AiChannelNullErrors => Interlocked.Read(ref _aiChannelNullErrors);

    internal static readonly TimeSpan HandshakeTimeout = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan IoTimeout = TimeSpan.FromSeconds(30);
    // What/How/Why (SCR-20261222-11, MED-02): Bound idle WebSocket tunnels so stalled sockets cannot exhaust 512 slots.
    internal static readonly TimeSpan WebSocketIdleTimeout = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan SniDnsVerifyTimeout = TimeSpan.FromSeconds(3);

    private readonly CertificateAuthority _ca;
    private readonly TextScoringEngine _scoring;
    private readonly ILogger<MitmProxyCore>? _logger;
    private readonly IReverseNatTable? _natTable;
    private readonly IPipelineOrchestrator? _pipeline;
    private readonly ImagePhashChannel? _imagePhash;
    private readonly PixelHeuristicsEngine? _pixelHeuristics;
    private readonly CoreCounters? _counters;
    private readonly DomTreeSurgicalFilter? _domFilter;
    // LOW-01 (SCR-20261226-21): Retained optional ctor parameters for ABI compatibility; dead unread fields removed.
    private readonly Func<MagenInspectV3Bridge>? _videoBridgeFactory;
    private readonly Func<UnifiedPolicySnapshot>? _policyProvider;
    private readonly IAiInferenceChannel? _aiChannel;
    private readonly IShardedVerdictStore? _verdictStore;
    private readonly IUrlPrefixRuleStore? _urlPrefixRules;
    private readonly IPerceptualHashIndex? _perceptualHashIndex;
    private readonly IDomBlockFingerprintCache? _domBlockCache;
    private readonly IFastPathEngine? _fastPathEngine;
    private readonly IUnifiedFastAccessGate? _fastAccessGate;
    private readonly SniBypassList _sniBypass;
    private readonly VideoResourceSessionCache _videoSessionCache = new();

    // [R12-P1-01] Exact /32 (IPv4) & /128 (IPv6) DNS IP cache per SNI — ZERO /24 CDN subnet wildcards!
    private static readonly ConcurrentDictionary<string, (HashSet<IPAddress> Ips, long ExpiresUtcTicks)> SniIpPoolCache =
        new(StringComparer.OrdinalIgnoreCase);

    // SCR-20261226-16 (MED-62): Public DoH resolvers unified in Magen.Shared.SharedDomainLists.

    private readonly SemaphoreSlim _connectionSlots = new(MaxConcurrentConnections, MaxConcurrentConnections);
    private readonly Socket _listener;
    private Socket? _listenerV6;
    private readonly int _requestedListenPort;
    private readonly int _protectedConfigApiPort;
    private readonly bool _allowLoopbackUpstreamForTesting;
    private readonly UpstreamConnectionPool _upstreamPool = new();
    private static readonly VideoExtractorOptions _videoExtractorOptions = new();
    private CancellationTokenSource? _cts;
    private Task? _acceptTask;
    private Task? _acceptTaskV6;
    private int _disposed;

    /// <summary>Actual bound TCP port after Start() (supports ephemeral port 0 in integration tests).</summary>
    internal int BoundPort { get; private set; }

    public MitmProxyCore(
        CertificateAuthority ca,
        TextScoringEngine scoring,
        ILogger<MitmProxyCore>? logger,
        IReverseNatTable? natTable = null,
        IPipelineOrchestrator? pipeline = null,
        ImagePhashChannel? imagePhash = null,
        PixelHeuristicsEngine? pixelHeuristics = null,
        CoreCounters? counters = null,
        IEnumerable<string>? sniBypassDomains = null,
        DomTreeSurgicalFilter? domFilter = null,
        CssInjector? cssInjector = null,
        DualScoringEngine? dualScoring = null,
        TextAnalysisRouter? textRouter = null,
        Func<MagenInspectV3Bridge>? videoBridgeFactory = null,
        Func<UnifiedPolicySnapshot>? policyProvider = null,
        IAiInferenceChannel? aiChannel = null,
        IShardedVerdictStore? verdictStore = null,
        IUrlPrefixRuleStore? urlPrefixRules = null,
        IPerceptualHashIndex? perceptualHashIndex = null,
        IDomBlockFingerprintCache? domBlockCache = null,
        IFastPathEngine? fastPathEngine = null,
        IUnifiedFastAccessGate? fastAccessGate = null,
        int? listenPort = null,
        bool allowLoopbackUpstreamForTesting = false,
        int? protectedConfigApiPort = null)
    {
        _ca = ca;
        _scoring = scoring;
        _logger = logger;
        _natTable = natTable;
        _pipeline = pipeline;
        _imagePhash = imagePhash;
        _pixelHeuristics = pixelHeuristics;
        _counters = counters;
        _domFilter = domFilter;
        _ = cssInjector;
        _ = dualScoring;
        _ = textRouter;
        _videoBridgeFactory = videoBridgeFactory;
        _policyProvider = policyProvider;
        _aiChannel = aiChannel;
        _verdictStore = verdictStore;
        _urlPrefixRules = urlPrefixRules;
        _perceptualHashIndex = perceptualHashIndex;
        _domBlockCache = domBlockCache;
        _fastPathEngine = fastPathEngine;
        _fastAccessGate = fastAccessGate;
        _requestedListenPort = listenPort ?? Constants.MitmProxyPort;
        _protectedConfigApiPort = protectedConfigApiPort is > 0 and <= 65535
            ? protectedConfigApiPort.Value
            : LoopbackConfigApiPort;
        _allowLoopbackUpstreamForTesting = allowLoopbackUpstreamForTesting;
        _sniBypass = SniBypassList.Load(sniBypassDomains, logger);
        _listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
    }

    public void Start()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (_cts != null) return;
        var cts = new CancellationTokenSource();
        try
        {
            _listener.Bind(new IPEndPoint(IPAddress.Loopback, _requestedListenPort));
            _listener.Listen(511);
            BoundPort = ((IPEndPoint)_listener.LocalEndPoint!).Port;
            _cts = cts;
            _acceptTask = Task.Run(() => AcceptLoop(_listener, cts.Token));

            // [R11-P0-01] Dual-stack IPv6 loopback listener ([::1]:BoundPort) best-effort alongside 127.0.0.1.
            if (Socket.OSSupportsIPv6)
            {
                try
                {
                    var v6 = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
                    v6.Bind(new IPEndPoint(IPAddress.IPv6Loopback, BoundPort));
                    v6.Listen(511);
                    _listenerV6 = v6;
                    _acceptTaskV6 = Task.Run(() => AcceptLoop(v6, cts.Token));
                }
                catch (Exception ex)
                {
                    _logger?.LogWarning(ex, "IPv6 loopback listener on [::1]:{Port} unavailable; IPv4 listener active.", BoundPort);
                }
            }

            _logger?.LogInformation(
                "MITM proxy on 127.0.0.1:{Port} & [::1]:{Port} (Transparent + HTTP CONNECT, max {Slots} concurrent, inspection live)",
                BoundPort, BoundPort, MaxConcurrentConnections);
        }
        catch
        {
            cts.Dispose();
            throw;
        }
    }

    public void Stop()
    {
        var cts = Interlocked.Exchange(ref _cts, null);
        try { cts?.Cancel(); } catch { }
        try { _listener.Dispose(); } catch { }
        try { _listenerV6?.Dispose(); } catch { }
        try { _acceptTask?.Wait(TimeSpan.FromSeconds(2)); } catch { }
        try { _acceptTaskV6?.Wait(TimeSpan.FromSeconds(2)); } catch { }
        _acceptTask = null;
        _acceptTaskV6 = null;
        _listenerV6 = null;
        cts?.Dispose();
        _upstreamPool.Dispose();
    }

    private async Task AcceptLoop(Socket listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            Socket? client = null;
            var slotAcquired = false;
            try
            {
                await _connectionSlots.WaitAsync(ct).ConfigureAwait(false);
                slotAcquired = true;

                client = await listener.AcceptAsync(ct).ConfigureAwait(false);
                client.NoDelay = true;

                var accepted = client;
                client = null; // ownership transferred to HandleConnectionAsync
                slotAcquired = false;
                _ = HandleConnectionAsync(accepted, ct);
            }
            catch (OperationCanceledException)
            {
                if (slotAcquired) TryReleaseSlot();
                client?.Dispose();
                break;
            }
            catch (ObjectDisposedException)
            {
                if (slotAcquired) TryReleaseSlot();
                client?.Dispose();
                break;
            }
            catch (Exception ex)
            {
                if (slotAcquired) TryReleaseSlot();
                client?.Dispose();
                _logger?.LogError(ex, "Accept error.");
            }
        }
    }

    private async Task HandleConnectionAsync(Socket client, CancellationToken ct)
    {
        var clientOwnedByStream = false;
        Socket? upstreamSocket = null;
        byte[]? peekBuf = null;
        try
        {
            _counters?.IncrementFlow();

            using var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            handshakeCts.CancelAfter(HandshakeTimeout);

            // 1) Peek up to 16 KB + 5B header (handles PQ TLS 1.3 ClientHellos > 2 KB, HTTP CONNECT, and plain HTTP/80).
            var (rentedPeek, peekLen) = await SniExtractor.PeekClientHelloAsync(client, handshakeCts.Token)
                .ConfigureAwait(false);
            peekBuf = rentedPeek;
            if (peekLen <= 0)
                return;

            string? explicitConnectHost = null;
            int explicitConnectPort = 0;
            bool isConnectTunnel = false;

            // Shabbat Council P2 (HIGH-04): If first plain TCP packet is a <8-byte prefix of "CONNECT ",
            // read until 8 bytes so fragmented "CONN" + "ECT ..." cannot bypass isConnectTunnel enforcement.
            if (peekLen < 8 && peekBuf[0] != 0x16 &&
                Http11.StartsWithIgnoreCase("CONNECT "u8, peekBuf.AsSpan(0, peekLen)))
            {
                while (peekLen < 8)
                {
                    var n = await client.ReceiveAsync(
                        peekBuf.AsMemory(peekLen, 8 - peekLen), SocketFlags.None, handshakeCts.Token)
                        .ConfigureAwait(false);
                    if (n <= 0) break;
                    peekLen += n;
                    if (!Http11.StartsWithIgnoreCase("CONNECT "u8, peekBuf.AsSpan(0, Math.Min(peekLen, 8))))
                        break;
                }
            }

            // [R11-P0-01] Explicit HTTP Proxy CONNECT tunnel handling (for WfpAndSystemProxy mode)
            if (peekLen >= 8 && Http11.StartsWithIgnoreCase(peekBuf.AsSpan(0, peekLen), "CONNECT "u8))
            {
                isConnectTunnel = true;
                // Ensure full CONNECT header block (\r\n\r\n) is received up to MaxConnectHeaderBytes.
                var headerEnd = Http11.FindHeaderEnd(peekBuf.AsSpan(0, peekLen));
                while (headerEnd <= 0 && peekLen < MaxConnectHeaderBytes)
                {
                    var n = await client.ReceiveAsync(
                        peekBuf.AsMemory(peekLen, MaxConnectHeaderBytes - peekLen), SocketFlags.None, handshakeCts.Token)
                        .ConfigureAwait(false);
                    if (n <= 0) return;
                    peekLen += n;
                    headerEnd = Http11.FindHeaderEnd(peekBuf.AsSpan(0, peekLen));
                }

                // What/How/Why (SCR-20261222-11, MED-06):
                // Explicitly enforce headerEnd <= MaxConnectHeaderBytes (8 KB) because PeekClientHelloAsync can read
                // up to 16,389 bytes in the first ReceiveAsync call, previously bypassing the while-loop cap.
                if (!IsConnectHeaderWithinLimit(headerEnd, peekLen))
                {
                    await SendSocketResponseBestEffortAsync(client, BlockPage.RenderBadRequest(), handshakeCts.Token).ConfigureAwait(false);
                    return;
                }

                if (!Http11.TryParseConnectRequest(peekBuf.AsSpan(0, headerEnd), out var connHost, out var connPort, out var connErr))
                {
                    _logger?.LogWarning("Rejected invalid HTTP CONNECT request: {Reason}", connErr);
                    await SendSocketResponseBestEffortAsync(client, BlockPage.RenderBadRequest(), handshakeCts.Token).ConfigureAwait(false);
                    return;
                }

                if (!IsAllowedConnectPort(connPort))
                {
                    _logger?.LogWarning("SSRF/Port defense: blocked CONNECT to disallowed port {Host}:{Port}.", connHost, connPort);
                    await SendSocketResponseBestEffortAsync(client, BlockPage.RenderForbidden("Blocked: disallowed CONNECT port."), handshakeCts.Token).ConfigureAwait(false);
                    return;
                }

                if (IsBlockedDohHost(connHost) || IsExplicitHostDisallowed(connHost))
                {
                    _logger?.LogWarning("SSRF/DoH defense: blocked CONNECT to {Host}:{Port}.", connHost, connPort);
                    await SendSocketResponseBestEffortAsync(client, BlockPage.RenderForbidden("Blocked: restricted destination."), handshakeCts.Token).ConfigureAwait(false);
                    return;
                }

                // [R11-P0-03] Pre-Connect L1 DNS + L0.5 Domain Gate BEFORE opening any upstream TCP socket!
                if (IsDomainBlockedByFastPathOrGate(connHost))
                {
                    _logger?.LogWarning("Pre-Connect L1/L0.5 BLOCK for CONNECT {Host}:{Port}.", connHost, connPort);
                    await SendSocketResponseBestEffortAsync(client, BlockPage.RenderForbidden($"Blocked domain: {connHost}"), handshakeCts.Token).ConfigureAwait(false);
                    return;
                }

                explicitConnectHost = connHost;
                explicitConnectPort = connPort;

                // Acknowledge tunnel establishment, then peek the inner TLS ClientHello (supports ML-KEM multi-packet).
                await SendSocketResponseBestEffortAsync(client, BlockPage.RenderConnectEstablished(), handshakeCts.Token).ConfigureAwait(false);
                ArrayPool<byte>.Shared.Return(peekBuf);
                peekBuf = null;

                var (tlsPeek, tlsPeekLen) = await SniExtractor.PeekClientHelloAsync(client, handshakeCts.Token)
                    .ConfigureAwait(false);
                peekBuf = tlsPeek;
                peekLen = tlsPeekLen;
                if (peekLen <= 0)
                    return;
            }
            else if (peekBuf[0] != 0x16)
            {
                // Wave 04 (CRIT-13): Ensure complete plain-HTTP header block (CRLFCRLF) is buffered
                // before attempting absolute-form proxy rewrite so fragmented headers cannot bypass Host normalization.
                if (Http11.FindHeaderEnd(peekBuf.AsSpan(0, peekLen)) <= 0)
                {
                    if (peekBuf.Length < MaxHeaderBytes)
                    {
                        var largerBuf = ArrayPool<byte>.Shared.Rent(MaxHeaderBytes);
                        Buffer.BlockCopy(peekBuf, 0, largerBuf, 0, peekLen);
                        ArrayPool<byte>.Shared.Return(peekBuf);
                        peekBuf = largerBuf;
                    }
                    while (Http11.FindHeaderEnd(peekBuf.AsSpan(0, peekLen)) <= 0 && peekLen < MaxHeaderBytes)
                    {
                        var n = await client.ReceiveAsync(
                            peekBuf.AsMemory(peekLen, MaxHeaderBytes - peekLen), SocketFlags.None, handshakeCts.Token)
                            .ConfigureAwait(false);
                        if (n <= 0) break;
                        peekLen += n;
                    }
                }

                if (Http11.TryRewriteAbsoluteFormRequest(peekBuf.AsSpan(0, peekLen), out var originRewritten, out var absHost, out var absPort))
                {
                    // [R11-P0-01] + Wave 04 (HIGH-05): Explicit HTTP proxy plain-text absolute-form port & SSRF allowlist
                    if (!IsAllowedPlainHttpPort(absPort) || IsBlockedDohHost(absHost) || IsExplicitHostDisallowed(absHost))
                    {
                        await SendSocketResponseBestEffortAsync(client, BlockPage.RenderForbidden("Blocked: restricted HTTP proxy target."), handshakeCts.Token).ConfigureAwait(false);
                        return;
                    }
                    if (IsDomainBlockedByFastPathOrGate(absHost))
                    {
                        await SendSocketResponseBestEffortAsync(client, BlockPage.Render(absHost), handshakeCts.Token).ConfigureAwait(false);
                        return;
                    }

                    explicitConnectHost = absHost;
                    explicitConnectPort = absPort;
                    ArrayPool<byte>.Shared.Return(peekBuf);
                    peekBuf = null;
                    peekBuf = ArrayPool<byte>.Shared.Rent(Math.Max(originRewritten.Length, SniExtractor.MaxPeekBytes));
                    originRewritten.CopyTo(peekBuf, 0);
                    peekLen = originRewritten.Length;
                }
                else
                {
                    // Shabbat Council P2 (CRIT-13): If first line carries an explicit http:// absolute-form
                    // target that failed strict rewrite (e.g., userinfo, :00 port, duplicate Host, #fragment),
                    // fail-closed immediately with 400 Bad Request instead of falling through.
                    var firstEol = peekBuf.AsSpan(0, peekLen).IndexOf((byte)'\n');
                    var firstLineSpan = firstEol > 0 ? peekBuf.AsSpan(0, firstEol) : peekBuf.AsSpan(0, peekLen);
                    if (Http11.ContainsIgnoreCase(firstLineSpan, " http://"u8))
                    {
                        await SendSocketResponseBestEffortAsync(client, BlockPage.RenderBadRequest(), handshakeCts.Token).ConfigureAwait(false);
                        return;
                    }
                }
            }

            var isTls = peekBuf[0] == 0x16;
            string? sni = null;
            if (isTls)
            {
                if (!SniExtractor.TryExtractSniStrict(peekBuf.AsSpan(0, peekLen), out sni, out var sniMalformed, out var hasEch) &&
                    sniMalformed)
                {
                    _logger?.LogWarning("Malformed or spoofed TLS ClientHello/SNI detected — fail-closed.");
                    return;
                }
                if (hasEch)
                {
                    _logger?.LogWarning("TLS 1.3 ECH (0xFE0D) extension detected in ClientHello — fail-closed.");
                    return;
                }

                // [R11-P0-02] Strict CONNECT host == TLS SNI consistency check (anti-domain-fronting).
                if (!string.IsNullOrWhiteSpace(explicitConnectHost))
                {
                    if (!string.IsNullOrWhiteSpace(sni) && !IsHostMatchingSni(explicitConnectHost, sni))
                    {
                        _logger?.LogWarning("Domain fronting blocked: CONNECT={ConnHost} != TLS SNI={Sni}.", explicitConnectHost, sni);
                        return;
                    }
                    if (string.IsNullOrWhiteSpace(sni) && !IPAddress.TryParse(explicitConnectHost, out _))
                    {
                        _logger?.LogWarning("TLS ClientHello missing SNI inside CONNECT {ConnHost} — fail-closed.", explicitConnectHost);
                        return;
                    }
                }
            }
            else if (isConnectTunnel)
            {
                // Wave 04 (HIGH-04): Refuse non-TLS payload inside ANY CONNECT tunnel (443, 8443, etc.) — fail-closed.
                _logger?.LogWarning("Non-TLS bytes inside CONNECT {Host}:{Port} tunnel — fail-closed.",
                    explicitConnectHost ?? "<unknown>", explicitConnectPort);
                return;
            }

            // 2) Resolve upstream IP:port safely (explicit CONNECT/HTTP host OR ReverseNatTable) with SSRF/loopback defense.
            var upstreamTarget = await ResolveUpstreamEndpointAsync(
                client, sni, isTls, peekBuf.AsMemory(0, peekLen), handshakeCts.Token,
                explicitConnectHost, explicitConnectPort)
                .ConfigureAwait(false);
            if (upstreamTarget is not { } target)
            {
                _logger?.LogWarning("Blocked or unresolvable upstream for Host={Host} SNI={Sni} (fail-closed).",
                    explicitConnectHost ?? "<none>", sni ?? "<none>");
                return;
            }

            var displayHost = !string.IsNullOrWhiteSpace(sni)
                ? sni
                : (!string.IsNullOrWhiteSpace(explicitConnectHost) ? explicitConnectHost : target.Address.ToString());

            // [R11-P0-03] Pre-Connect L1 DNS + L0.5 Domain Gate for transparent mode as well.
            if (IsBlockedDohHost(displayHost) || IsDomainBlockedByFastPathOrGate(displayHost))
            {
                _logger?.LogWarning("Pre-Connect L1/L0.5 BLOCK for {Host}.", displayHost);
                if (!isTls)
                    await SendSocketResponseBestEffortAsync(client, BlockPage.Render(displayHost), handshakeCts.Token).ConfigureAwait(false);
                return;
            }

            // 3) Banking/medical/gov SNI bypass: verify target IP genuinely resolves (EXACT /32 or /128) to SNI
            //    before granting raw TCP passthrough (prevents SNI-spoofed MITM bypass on shared CDNs!).
            if (isTls && !string.IsNullOrWhiteSpace(sni) && _sniBypass.ShouldBypass(sni))
            {
                var ipVerified = await VerifySniMatchesTargetIpAsync(sni, target.Address, handshakeCts.Token)
                    .ConfigureAwait(false);

                if (ipVerified)
                {
                    _logger?.LogInformation("SNI bypass passthrough for pinned domain {Host} ({Ip}).", sni, target.Address);
                    clientOwnedByStream = true; // PassthroughTcpAsync guarantees client disposal
                    try
                    {
                        await PassthroughTcpAsync(client, peekBuf, peekLen, target, handshakeCts.Token, ct)
                            .ConfigureAwait(false);
                    }
                    finally
                    {
                        if (peekBuf is not null) { ArrayPool<byte>.Shared.Return(peekBuf); peekBuf = null; }
                    }
                    return;
                }

                // Target IP does not match exact DNS resolution of the claimed bypass domain -> refuse bypass!
                _logger?.LogWarning(
                    "SNI bypass spoofing defense: claimed SNI={Sni} does not exactly resolve to target IP {Ip} — denying passthrough.",
                    sni, target.Address);
            }

            // 4) Checkout pooled upstream connection or connect fresh socket to resolved IP:port ([R11-P2-01]).
            var poolKey = new UpstreamPoolKey(displayHost, target.Port, isTls);
            var pooledConn = _upstreamPool.TryRent(poolKey);
            NetworkStream upstreamNetStream;
            SslStream? upstreamTls = null;
            bool pooledReused = false;

            if (pooledConn is not null)
            {
                upstreamNetStream = pooledConn.NetStream;
                upstreamTls = pooledConn.TlsStream;
                pooledReused = true;
            }
            else
            {
                upstreamSocket = new Socket(
                    target.Address.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
                {
                    NoDelay = true
                };
                await upstreamSocket.ConnectAsync(target.Address, target.Port, handshakeCts.Token)
                    .ConfigureAwait(false);

                var ownedUpstream = upstreamSocket;
                upstreamSocket = null;
                upstreamNetStream = new NetworkStream(ownedUpstream, ownsSocket: true)
                {
                    ReadTimeout = (int)IoTimeout.TotalMilliseconds,
                    WriteTimeout = (int)IoTimeout.TotalMilliseconds
                };
            }

            // Transfer client socket ownership immediately into await-using streams BEFORE any cert forging
            // or TLS handshake so ZERO error paths can leak client or upstream sockets/streams.
            var clientNetStream = new NetworkStream(client, ownsSocket: true)
            {
                ReadTimeout = (int)IoTimeout.TotalMilliseconds,
                WriteTimeout = (int)IoTimeout.TotalMilliseconds
            };
            clientOwnedByStream = true;

            var ownedPeek = peekBuf;
            peekBuf = null;
            await using var replayStream = new ReplayReadStream(ownedPeek!, peekLen, clientNetStream, returnToPool: true);

            bool returnUpstreamToPool = false;
            try
            {
                if (isTls)
                {
                    var leafCert = _ca.ForgeServerCertificate(displayHost);

                    // Browser TLS leg: ALPN pinned to HTTP/1.1 (outer await-using owns replayStream).
                    await using var browserTls = new SslStream(replayStream, leaveInnerStreamOpen: true);
                    await browserTls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                    {
                        ServerCertificate = leafCert,
                        ApplicationProtocols = new List<SslApplicationProtocol> { SslApplicationProtocol.Http11 },
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    }, handshakeCts.Token).ConfigureAwait(false);

                    // Upstream TLS leg (reuse pooled SslStream if available, otherwise handshake).
                    if (upstreamTls is null)
                    {
                        upstreamTls = new SslStream(upstreamNetStream, leaveInnerStreamOpen: true);
                        await upstreamTls.AuthenticateAsClientAsync(
                            BuildUpstreamSslClientOptions(displayHost, _allowLoopbackUpstreamForTesting),
                            handshakeCts.Token).ConfigureAwait(false);
                    }

                    Func<CancellationToken, Task<Stream>>? reconnectTls = pooledReused
                        ? async retryCt =>
                        {
                            try { if (upstreamTls is not null) await upstreamTls.DisposeAsync().ConfigureAwait(false); } catch { }
                            try { if (upstreamNetStream is not null) await upstreamNetStream.DisposeAsync().ConfigureAwait(false); } catch { }
                            upstreamTls = null;
                            upstreamNetStream = null!;

                            var freshSock = new Socket(target.Address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                            try
                            {
                                using var retryHsCts = CancellationTokenSource.CreateLinkedTokenSource(retryCt);
                                retryHsCts.CancelAfter(HandshakeTimeout);
                                await freshSock.ConnectAsync(target.Address, target.Port, retryHsCts.Token).ConfigureAwait(false);
                                var freshNet = new NetworkStream(freshSock, ownsSocket: true)
                                {
                                    ReadTimeout = (int)IoTimeout.TotalMilliseconds,
                                    WriteTimeout = (int)IoTimeout.TotalMilliseconds
                                };
                                freshSock = null;
                                var freshTls = new SslStream(freshNet, leaveInnerStreamOpen: true);
                                try
                                {
                                    await freshTls.AuthenticateAsClientAsync(
                                        BuildUpstreamSslClientOptions(displayHost, _allowLoopbackUpstreamForTesting),
                                        retryHsCts.Token).ConfigureAwait(false);
                                }
                                catch
                                {
                                    await freshTls.DisposeAsync().ConfigureAwait(false);
                                    await freshNet.DisposeAsync().ConfigureAwait(false);
                                    throw;
                                }
                                upstreamNetStream = freshNet;
                                upstreamTls = freshTls;
                                pooledReused = false;
                                return freshTls;
                            }
                            catch
                            {
                                try { freshSock?.Dispose(); } catch { }
                                throw;
                            }
                        }
                        : null;

                    returnUpstreamToPool = await RelayHttpAsync(
                        displayHost, isTls: true, tlsSni: sni, browserTls, upstreamTls, ct, explicitConnectHost, reconnectTls)
                        .ConfigureAwait(false);
                }
                else
                {
                    Func<CancellationToken, Task<Stream>>? reconnectPlain = pooledReused
                        ? async retryCt =>
                        {
                            try { if (upstreamNetStream is not null) await upstreamNetStream.DisposeAsync().ConfigureAwait(false); } catch { }
                            upstreamNetStream = null!;

                            var freshSock = new Socket(target.Address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                            try
                            {
                                using var retryHsCts = CancellationTokenSource.CreateLinkedTokenSource(retryCt);
                                retryHsCts.CancelAfter(HandshakeTimeout);
                                await freshSock.ConnectAsync(target.Address, target.Port, retryHsCts.Token).ConfigureAwait(false);
                                var freshNet = new NetworkStream(freshSock, ownsSocket: true)
                                {
                                    ReadTimeout = (int)IoTimeout.TotalMilliseconds,
                                    WriteTimeout = (int)IoTimeout.TotalMilliseconds
                                };
                                freshSock = null;
                                upstreamNetStream = freshNet;
                                pooledReused = false;
                                return freshNet;
                            }
                            catch
                            {
                                try { freshSock?.Dispose(); } catch { }
                                throw;
                            }
                        }
                        : null;

                    // Plain HTTP/80 path: replay peeked request bytes directly without TLS.
                    returnUpstreamToPool = await RelayHttpAsync(
                        displayHost, isTls: false, tlsSni: null, replayStream, upstreamNetStream, ct, explicitConnectHost, reconnectPlain)
                        .ConfigureAwait(false);
                }

                if (returnUpstreamToPool && !ct.IsCancellationRequested)
                {
                    if (_upstreamPool.TryReturn(poolKey, new PooledUpstreamConnection(upstreamNetStream, upstreamTls)))
                    {
                        upstreamNetStream = null!;
                        upstreamTls = null;
                    }
                }
            }
            finally
            {
                if (upstreamTls is not null)
                {
                    try { await upstreamTls.DisposeAsync().ConfigureAwait(false); } catch { }
                }
                if (upstreamNetStream is not null)
                {
                    try { await upstreamNetStream.DisposeAsync().ConfigureAwait(false); } catch { }
                }
                _ = pooledReused;
            }
        }
        catch (OperationCanceledException) { /* shutdown or timeout */ }
        catch (Exception ex)
        {
            _logger?.LogError(ex, "MITM connection error — fail-closed for this flow.");
        }
        finally
        {
            // W3-HIGH-02 fix: return peekBuf on ALL early exits and exceptions when ownership was not transferred.
            if (peekBuf is not null)
            {
                ArrayPool<byte>.Shared.Return(peekBuf);
                peekBuf = null;
            }
            if (upstreamSocket is not null)
            {
                try { upstreamSocket.Dispose(); } catch { }
            }
            if (!clientOwnedByStream)
            {
                try { client.Dispose(); } catch { }
            }
            TryReleaseSlot();
        }
    }

    private void TryReleaseSlot()
    {
        try { _connectionSlots.Release(); }
        catch (ObjectDisposedException) { /* proxy disposed while in-flight connection exited */ }
    }

    /// <summary>
    /// BUG-05 fix: Verifies targetIp against a cached DNS pool + /24 IPv4 CDN prefix match
    /// so Cloudflare/Akamai/Imperva/F5 GeoDNS pools for pinned banking/gov/HMO apps do not
    /// break on round-robin IP rotation, while still blocking spoofed unrelated IPs.
    /// </summary>
    /// <summary>
    /// [R12-P1-01] Strict exact-IP (/32 IPv4 or /128 IPv6) SNI-to-IP verification.
    /// Completely eliminates the legacy /24 subnet prefix match that allowed Cloudflare/CDN SNI spoofing.
    /// </summary>
    internal static async Task<bool> VerifySniMatchesTargetIpAsync(
        string sni, IPAddress targetIp, CancellationToken ct)
    {
        try
        {
            var normalizedTarget = targetIp.IsIPv4MappedToIPv6 ? targetIp.MapToIPv4() : targetIp;
            long nowTicks = DateTime.UtcNow.Ticks;

            if (SniIpPoolCache.TryGetValue(sni, out var cached) && nowTicks < cached.ExpiresUtcTicks)
            {
                if (cached.Ips.Contains(normalizedTarget))
                    return true;
            }

            using var dnsCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            dnsCts.CancelAfter(SniDnsVerifyTimeout);

            var resolved = await ResolveHostAddressesViaMagenDnsAsync(sni, dnsCts.Token).ConfigureAwait(false);
            var ipSet = new HashSet<IPAddress>();
            if (cached.Ips is not null && nowTicks < cached.ExpiresUtcTicks)
            {
                foreach (var oldIp in cached.Ips) ipSet.Add(oldIp);
            }

            var matched = false;
            foreach (var addr in resolved)
            {
                var norm = addr.IsIPv4MappedToIPv6 ? addr.MapToIPv4() : addr;
                ipSet.Add(norm);
                if (norm.Equals(normalizedTarget))
                    matched = true;
            }

            if (SniIpPoolCache.Count > 2048) SniIpPoolCache.Clear();
            SniIpPoolCache[sni] = (ipSet, nowTicks + TimeSpan.FromMinutes(10).Ticks);
            return matched;
        }
        catch (Exception)
        {
            return false; // fail-closed
        }
    }

    internal static SslClientAuthenticationOptions BuildUpstreamSslClientOptions(
        string targetHost, bool allowLoopbackUpstreamForTesting)
        => new()
        {
            TargetHost = targetHost,
            ApplicationProtocols = new List<SslApplicationProtocol> { SslApplicationProtocol.Http11 },
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            // Wave 04 (HIGH-06): Enforce online OCSP/CRL revocation checking in production;
            // disable only when loopback test harness uses self-signed ephemeral certificates.
            CertificateRevocationCheckMode = allowLoopbackUpstreamForTesting
                ? X509RevocationMode.NoCheck
                : X509RevocationMode.Online,
            RemoteCertificateValidationCallback = allowLoopbackUpstreamForTesting
                ? static (_, _, _, _) => true
                : null,
        };

    /// <summary>
    /// Wave 04 (CRIT-11): Normalizes an HTTP Host header or authority string for L1/L0.5 policy evaluation
    /// by stripping IPv6 brackets, trailing :port suffixes, and trailing DNS root dots.
    /// </summary>
    internal static string NormalizeHostForPolicy(string? rawHost)
    {
        if (string.IsNullOrWhiteSpace(rawHost))
            return string.Empty;

        var trimmed = rawHost.Trim();
        if (trimmed.StartsWith('['))
        {
            var closeBracket = trimmed.IndexOf(']');
            if (closeBracket > 1)
                trimmed = trimmed[1..closeBracket];
        }
        else if (!IPAddress.TryParse(trimmed, out _))
        {
            var colon = trimmed.IndexOf(':');
            if (colon > 0)
                trimmed = trimmed[..colon];
        }

        if (trimmed.IndexOfAny(new[] { '。', '．', '｡' }) >= 0)
            trimmed = trimmed.Replace('。', '.').Replace('．', '.').Replace('｡', '.');

        return trimmed.TrimEnd('.').ToLowerInvariant();
    }

    internal bool IsAllowedConnectPort(int port)
    {
        if (port == _protectedConfigApiPort || port == LoopbackConfigApiPort ||
            port == Constants.DnsSinkholePort || (BoundPort > 0 && port == BoundPort))
            return false;
        if (port == 443 || port == 8443)
            return true;
        return _allowLoopbackUpstreamForTesting && port is > 1024 and <= 65535;
    }

    /// <summary>
    /// Wave 04 (HIGH-05): Strict port allowlist for explicit plain-HTTP proxy requests (80, 8080;
    /// ephemeral loopback ports allowed only in testing), blocking ConfigApiPort, BoundPort, and DnsSinkholePort.
    /// </summary>
    internal bool IsAllowedPlainHttpPort(int port)
    {
        if (port == _protectedConfigApiPort || port == LoopbackConfigApiPort ||
            port == Constants.DnsSinkholePort || (BoundPort > 0 && port == BoundPort))
            return false;
        if (port == 80 || port == 8080)
            return true;
        return _allowLoopbackUpstreamForTesting && port is > 1024 and <= 65535;
    }

    internal static bool IsBlockedDohHost(string? host)
    {
        var norm = NormalizeHostForPolicy(host);
        if (norm.Length == 0) return false;
        return SharedDomainLists.IsKnownDohEndpoint(norm);
    }

    private bool IsExplicitHostDisallowed(string host)
    {
        if (_allowLoopbackUpstreamForTesting)
            return false;
        var norm = NormalizeHostForPolicy(host);
        if (norm.Length == 0) return true;
        if (string.Equals(norm, "localhost", StringComparison.OrdinalIgnoreCase) ||
            norm.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
            return true;
        if (IPAddress.TryParse(norm, out var literalIp))
            return IsDisallowedUpstreamAddress(literalIp);
        return false;
    }

    private bool IsDomainBlockedByFastPathOrGate(string host)
    {
        var norm = NormalizeHostForPolicy(host);
        if (norm.Length == 0) return false;
        if (_fastPathEngine is not null && _fastPathEngine.EvaluateDomain(norm) == VerdictKind.Block)
            return true;
        if (_fastAccessGate is not null)
        {
            var gate = _fastAccessGate.EvaluateDomainFast(norm, GetActiveIntensityByte());
            if (gate.Directive == ActionDirective.BlockConnection)
                return true;
        }
        return false;
    }

    private static async Task SendSocketResponseBestEffortAsync(Socket client, byte[] payload, CancellationToken ct)
    {
        try
        {
            int sent = 0;
            while (sent < payload.Length)
            {
                int n = await client.SendAsync(payload.AsMemory(sent), SocketFlags.None, ct).ConfigureAwait(false);
                if (n <= 0) break;
                sent += n;
            }
        }
        catch { /* best-effort before fail-closed close */ }
    }

    /// <summary>
    /// Resolves the genuine upstream IP:port from ReverseNatTable using the client's source tuple.
    /// Rejects loopback, unspecified, link-local, and multicast addresses to prevent SSRF and
    /// infinite MITM loopback recursion.
    /// </summary>
    private async Task<IPEndPoint?> ResolveUpstreamEndpointAsync(
        Socket client, string? sni, bool isTls, ReadOnlyMemory<byte> peeked, CancellationToken ct,
        string? explicitHost = null, int explicitPort = 0)
    {
        // [R11-P0-01] Explicit HTTP CONNECT / HTTP proxy host resolution (bypasses ReverseNatTable).
        if (!string.IsNullOrWhiteSpace(explicitHost))
        {
            var targetPort = explicitPort > 0 ? explicitPort : (isTls ? 443 : 80);
            if (targetPort == _protectedConfigApiPort || targetPort == LoopbackConfigApiPort ||
                targetPort == Constants.DnsSinkholePort || (BoundPort > 0 && targetPort == BoundPort))
                return null;

            if (IPAddress.TryParse(explicitHost, out var explicitIp))
            {
                if (!_allowLoopbackUpstreamForTesting && IsDisallowedUpstreamAddress(explicitIp))
                    return null;
                return new IPEndPoint(explicitIp, targetPort);
            }

            var resolvedAddrs = _allowLoopbackUpstreamForTesting
                ? await Dns.GetHostAddressesAsync(explicitHost, ct).ConfigureAwait(false)
                : await ResolveHostAddressesViaMagenDnsAsync(explicitHost, ct).ConfigureAwait(false);
            // Red-Team anti-DNS-rebinding: verify ALL returned IPs before dialing any.
            IPEndPoint? selected = null;
            foreach (var addr in resolvedAddrs)
            {
                if (!_allowLoopbackUpstreamForTesting && IsDisallowedUpstreamAddress(addr))
                    return null;
                selected ??= new IPEndPoint(addr, targetPort);
            }
            return selected;
        }

        if (_natTable is not null)
        {
            if (client.RemoteEndPoint is not IPEndPoint remoteEp)
                return null;

            var remoteIpv4 = remoteEp.Address.IsIPv4MappedToIPv6
                ? remoteEp.Address.MapToIPv4()
                : remoteEp.Address;

            if (remoteIpv4.AddressFamily != AddressFamily.InterNetwork)
                return null;

            Span<byte> ipBytes = stackalloc byte[4];
            if (!remoteIpv4.TryWriteBytes(ipBytes, out _))
                return null;

            var srcIpHostOrder = BinaryPrimitives.ReadUInt32BigEndian(ipBytes);
            var srcPort = (ushort)remoteEp.Port;

            if (!_natTable.TryResolve(
                    srcIpHostOrder, srcPort, FlowInfo.ProtoTcp, DateTime.UtcNow.Ticks,
                    out var origDstIp, out var origDstPort))
            {
                return null; // Not in ReverseNatTable -> refuse to dial untrusted client SNI (fail-closed).
            }

            Span<byte> dstBytes = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(dstBytes, origDstIp);
            var dstIp = new IPAddress(dstBytes);

            if (IsDisallowedUpstreamAddress(dstIp) || origDstPort == 0)
                return null;

            return new IPEndPoint(dstIp, origDstPort);
        }

        // Dev/unit-test fallback when no ReverseNatTable is injected:
        // STILL enforces strict SSRF / loopback protection on every resolved IP!
        var hostToResolve = sni;
        var defaultPort = isTls ? 443 : 80;

        if (string.IsNullOrWhiteSpace(hostToResolve) && !isTls)
        {
            if (Http11.TryGetHostHeader(peeked.Span, out var hostHeader) && !string.IsNullOrWhiteSpace(hostHeader))
            {
                var colon = hostHeader.LastIndexOf(':');
                if (colon > 0 && int.TryParse(hostHeader[(colon + 1)..], out var parsedPort) &&
                    parsedPort is > 0 and <= 65535)
                {
                    hostToResolve = hostHeader[..colon];
                    defaultPort = parsedPort;
                }
                else
                {
                    hostToResolve = hostHeader;
                }
            }
        }

        if (string.IsNullOrWhiteSpace(hostToResolve))
            return null;

        if (IPAddress.TryParse(hostToResolve, out var literalIp))
            return (!_allowLoopbackUpstreamForTesting && IsDisallowedUpstreamAddress(literalIp)) ? null : new IPEndPoint(literalIp, defaultPort);

        var addrs = _allowLoopbackUpstreamForTesting
            ? await Dns.GetHostAddressesAsync(hostToResolve, ct).ConfigureAwait(false)
            : await ResolveHostAddressesViaMagenDnsAsync(hostToResolve, ct).ConfigureAwait(false);
        IPEndPoint? picked = null;
        foreach (var addr in addrs)
        {
            if (!_allowLoopbackUpstreamForTesting && IsDisallowedUpstreamAddress(addr))
                return null;
            picked ??= new IPEndPoint(addr, defaultPort);
        }

        return picked;
    }

    /// <summary>
    /// Resolves upstream hostnames directly through Magen's own local DNS sinkhole
    /// (<c>127.0.0.1:53353</c>) using a raw RFC 1035 UDP A query issued from Magen.Core.exe
    /// (which is permitted at WFP Weight 15). Eliminates the WFP deadlock where Windows
    /// <c>Dns.GetHostAddressesAsync</c> delegates to <c>svchost.exe</c> UDP/53 (blocked at Weight 10).
    /// Returns an empty array immediately if Magen's sinkhole returns NXDOMAIN, REFUSED, or 0.0.0.0.
    /// Falls back to <see cref="Dns.GetHostAddressesAsync(string, CancellationToken)"/> ONLY when
    /// the local sinkhole socket is unavailable (e.g., isolated unit tests).
    /// </summary>
    internal static async Task<IPAddress[]> ResolveHostAddressesViaMagenDnsAsync(
        string host,
        CancellationToken ct,
        int? dnsPortOverride = null,
        bool allowSystemFallback = true)
    {
        if (string.IsNullOrWhiteSpace(host))
            return Array.Empty<IPAddress>();

        var cleanHost = host.Trim().TrimEnd('.');
        if (IPAddress.TryParse(cleanHost, out var literal))
            return new[] { literal };

        var dnsPort = dnsPortOverride is > 0 and <= 65535 ? dnsPortOverride.Value : Constants.DnsSinkholePort;
        if (TryBuildDnsAQuery(cleanHost, out var queryBytes, out var txId))
        {
            try
            {
                // Wave 04 (HIGH-07): Bind explicitly to 127.0.0.1:0 so non-loopback spoofers cannot inject packets,
                // and verify RemoteEndPoint == 127.0.0.1:dnsPort + TXID + QNAME across bounded retries.
                using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeoutCts.CancelAfter(1500);

                var endpoint = new IPEndPoint(IPAddress.Loopback, dnsPort);
                await udp.SendAsync(queryBytes, endpoint, timeoutCts.Token).ConfigureAwait(false);

                int validPortAttempts = 0;
                int wrongPortIgnored = 0;
                while (validPortAttempts < 8 && wrongPortIgnored < 64)
                {
                    var recv = await udp.ReceiveAsync(timeoutCts.Token).ConfigureAwait(false);
                    if (!recv.RemoteEndPoint.Address.Equals(IPAddress.Loopback) ||
                        recv.RemoteEndPoint.Port != dnsPort)
                    {
                        wrongPortIgnored++;
                        continue; // Ignore spoofed packets from unexpected source IP/port without burning valid budget
                    }

                    validPortAttempts++;
                    if (TryParseDnsResponse(recv.Buffer, txId, cleanHost, out var resolved, out var isBlocked))
                    {
                        if (isBlocked)
                            return Array.Empty<IPAddress>();
                        if (resolved.Length > 0)
                            return resolved;
                        break;
                    }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception)
            {
                // Sinkhole unreachable / not started (e.g. unit test without DnsSinkholeResponder) -> controlled fallback below.
            }
        }

        if (!allowSystemFallback)
            return Array.Empty<IPAddress>();

        try
        {
            return await Dns.GetHostAddressesAsync(cleanHost, ct).ConfigureAwait(false);
        }
        catch (SocketException)
        {
            return Array.Empty<IPAddress>();
        }
    }

    internal static bool TryBuildDnsAQuery(string host, out byte[] packet, out ushort txId)
    {
        packet = Array.Empty<byte>();
        txId = 0;

        var trimmed = host.Trim().TrimEnd('.');
        if (trimmed.Length == 0 || trimmed.Length > 253)
            return false;

        var labels = trimmed.Split('.');
        var nameLen = 1; // terminal zero byte
        foreach (var label in labels)
        {
            if (label.Length is 0 or > 63)
                return false;
            nameLen += 1 + label.Length;
        }

        var buf = new byte[12 + nameLen + 4];
        Span<byte> txBytes = stackalloc byte[2];
        RandomNumberGenerator.Fill(txBytes);
        txId = BinaryPrimitives.ReadUInt16BigEndian(txBytes);

        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(0, 2), txId);
        buf[2] = 0x01; // RD=1 (recursion desired)
        buf[5] = 0x01; // QDCOUNT=1

        var pos = 12;
        foreach (var label in labels)
        {
            buf[pos++] = (byte)label.Length;
            for (var i = 0; i < label.Length; i++)
            {
                var ch = label[i];
                if (ch > 0x7F)
                    return false;
                buf[pos++] = (byte)ch;
            }
        }
        buf[pos++] = 0x00;
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(pos, 2), 1); // QTYPE=A
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(pos + 2, 2), 1); // QCLASS=IN

        packet = buf;
        return true;
    }

    internal static bool TryParseDnsResponse(
        ReadOnlySpan<byte> response, ushort expectedTxId, out IPAddress[] addresses, out bool isBlocked)
        => TryParseDnsResponse(response, expectedTxId, expectedHost: null, out addresses, out isBlocked);

    internal static bool TryParseDnsResponse(
        ReadOnlySpan<byte> response, ushort expectedTxId, string? expectedHost,
        out IPAddress[] addresses, out bool isBlocked)
    {
        addresses = Array.Empty<IPAddress>();
        isBlocked = false;

        if (response.Length < 12)
            return false;

        var rxId = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(0, 2));
        if (rxId != expectedTxId)
            return false;

        if ((response[2] & 0x80) == 0) // QR bit must be 1 (response)
            return false;

        if ((response[2] & 0x02) != 0) // TC bit (truncated) -> fail-closed
            return false;

        var qdCount = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(4, 2));
        var anCount = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(6, 2));
        var pos = 12;

        string? firstQuestionName = null;
        for (var q = 0; q < qdCount; q++)
        {
            if (q == 0 && !string.IsNullOrWhiteSpace(expectedHost))
            {
                if (!TryReadDnsName(response, ref pos, out firstQuestionName) || pos + 4 > response.Length)
                    return false;
            }
            else
            {
                if (!TrySkipDnsName(response, ref pos) || pos + 4 > response.Length)
                    return false;
            }
            pos += 4; // QTYPE + QCLASS
        }

        if (!string.IsNullOrWhiteSpace(expectedHost))
        {
            if (qdCount != 1)
                return false;
            var normExpected = expectedHost.Trim().TrimEnd('.');
            if (!string.Equals(firstQuestionName, normExpected, StringComparison.OrdinalIgnoreCase))
                return false;
        }

        var rcode = response[3] & 0x0F;
        if (rcode == 3 || rcode == 5) // NXDOMAIN or REFUSED -> sinkhole block
        {
            isBlocked = true;
            return true;
        }
        if (rcode != 0)
            return false;

        var ips = new List<IPAddress>(anCount);
        for (var a = 0; a < anCount; a++)
        {
            if (!TrySkipDnsName(response, ref pos) || pos + 10 > response.Length)
                return false;

            var rType = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(pos, 2));
            var rClass = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(pos + 2, 2));
            var rdLen = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(pos + 8, 2));
            pos += 10;
            if (pos + rdLen > response.Length)
                return false;

            if (rClass == 1 && rType == 1 && rdLen == 4)
            {
                var ip = new IPAddress(response.Slice(pos, 4));
                if (ip.Equals(IPAddress.Any))
                {
                    isBlocked = true;
                    return true;
                }
                ips.Add(ip);
            }
            else if (rClass == 1 && rType == 28 && rdLen == 16)
            {
                var ip6 = new IPAddress(response.Slice(pos, 16));
                if (ip6.Equals(IPAddress.IPv6Any))
                {
                    isBlocked = true;
                    return true;
                }
                ips.Add(ip6);
            }

            pos += rdLen;
        }

        addresses = ips.ToArray();
        return true;
    }

    private static bool TryReadDnsName(ReadOnlySpan<byte> msg, ref int pos, out string name)
    {
        name = string.Empty;
        var sb = new StringBuilder(64);
        var cur = pos;
        var jumped = false;
        var steps = 0;

        while (cur < msg.Length && steps++ < 128)
        {
            var len = msg[cur];
            if (len == 0)
            {
                if (!jumped) pos = cur + 1;
                name = sb.ToString();
                return true;
            }
            if ((len & 0xC0) == 0xC0)
            {
                if (cur + 2 > msg.Length)
                    return false;
                int ptr = ((len & 0x3F) << 8) | msg[cur + 1];
                if (ptr >= cur || ptr >= msg.Length)
                    return false;
                if (!jumped)
                {
                    pos = cur + 2;
                    jumped = true;
                }
                cur = ptr;
                continue;
            }
            if ((len & 0xC0) != 0)
                return false;
            cur++;
            if (cur + len > msg.Length)
                return false;
            if (sb.Length > 0) sb.Append('.');
            for (int i = 0; i < len; i++)
                sb.Append((char)msg[cur + i]);
            cur += len;
        }
        return false;
    }

    private static bool TrySkipDnsName(ReadOnlySpan<byte> msg, ref int pos)
    {
        var steps = 0;
        while (pos < msg.Length && steps++ < 128)
        {
            var len = msg[pos];
            if (len == 0)
            {
                pos++;
                return true;
            }
            if ((len & 0xC0) == 0xC0)
            {
                if (pos + 2 > msg.Length)
                    return false;
                pos += 2;
                return true;
            }
            if ((len & 0xC0) != 0)
                return false;
            pos += 1 + len;
            if (pos > msg.Length)
                return false;
        }
        return false;
    }

    /// <summary>Blocks loopback, unspecified, link-local, and multicast targets (SSRF/loop defense).</summary>
    internal static bool IsDisallowedUpstreamAddress(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6)
            ip = ip.MapToIPv4();

        if (IPAddress.IsLoopback(ip) ||
            ip.Equals(IPAddress.Any) ||
            ip.Equals(IPAddress.IPv6Any) ||
            ip.Equals(IPAddress.Broadcast) ||
            ip.IsIPv6LinkLocal ||
            ip.IsIPv6Multicast ||
            ip.IsIPv6SiteLocal)
        {
            return true;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> b = stackalloc byte[4];
            if (ip.TryWriteBytes(b, out _))
            {
                // 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16 (IMDS), 224.0.0.0/4 (multicast),
                // plus RFC 1918 / RFC 6598 private ranges (10/8, 172.16/12, 192.168/16, 100.64/10) for SSRF hardening.
                if (b[0] == 0 || b[0] == 127 || (b[0] == 169 && b[1] == 254) || b[0] >= 224 ||
                    b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                    (b[0] == 192 && b[1] == 168) || (b[0] == 100 && b[1] >= 64 && b[1] <= 127))
                    return true;
            }
        }
        else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            Span<byte> b6 = stackalloc byte[16];
            if (ip.TryWriteBytes(b6, out _))
            {
                // fc00::/7 (IPv6 ULA private), fe80::/10 (link-local), ff00::/8 (multicast)
                if ((b6[0] & 0xFE) == 0xFC || (b6[0] == 0xFE && (b6[1] & 0xC0) == 0x80) || b6[0] == 0xFF)
                    return true;

                // LOW-04 (SCR-20261226-21): Block IPv6 transition prefixes to prevent SSRF bypasses.
                // 1) IPv4-compatible ::/96 (deprecated RFC 4291)
                bool isIpv4Compat = true;
                for (int i = 0; i < 12; i++)
                {
                    if (b6[i] != 0) { isIpv4Compat = false; break; }
                }
                if (isIpv4Compat)
                    return true;

                // 2) 6to4 prefix 2002::/16 (embeds IPv4 in bytes 2..5)
                if (b6[0] == 0x20 && b6[1] == 0x02)
                    return true;

                // 3) NAT64 well-known prefix 64:ff9b::/96 (embeds IPv4 in bytes 12..15)
                if (b6[0] == 0x00 && b6[1] == 0x64 && b6[2] == 0xFF && b6[3] == 0x9B &&
                    b6[4] == 0 && b6[5] == 0 && b6[6] == 0 && b6[7] == 0 &&
                    b6[8] == 0 && b6[9] == 0 && b6[10] == 0 && b6[11] == 0)
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>Transparent raw TCP passthrough for verified SNI-bypassed pinned banking/medical apps.</summary>
    private static async Task PassthroughTcpAsync(
        Socket client, byte[] peekBuf, int peekLen, IPEndPoint target,
        CancellationToken handshakeCt, CancellationToken ct)
    {
        var clientOwnedByStream = false;
        Socket? upstreamSocket = null;
        try
        {
            upstreamSocket = new Socket(target.Address.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
            {
                NoDelay = true
            };
            await upstreamSocket.ConnectAsync(target.Address, target.Port, handshakeCt).ConfigureAwait(false);

            await using var clientStream = new NetworkStream(client, ownsSocket: true);
            clientOwnedByStream = true;

            var ownedUpstream = upstreamSocket;
            upstreamSocket = null; // single-owner transfer to NetworkStream (no double-dispose)
            await using var upstreamStream = new NetworkStream(ownedUpstream, ownsSocket: true);

            // Replay the peeked ClientHello bytes untouched to upstream.
            await WriteWithTimeoutAsync(upstreamStream, peekBuf.AsMemory(0, peekLen), ct).ConfigureAwait(false);

            using var linkCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var c2u = CopyWithTimeoutAsync(clientStream, upstreamStream, linkCts.Token);
            var u2c = CopyWithTimeoutAsync(upstreamStream, clientStream, linkCts.Token);

            await Task.WhenAny(c2u, u2c).ConfigureAwait(false);
            linkCts.Cancel();
            try { await Task.WhenAll(c2u, u2c).ConfigureAwait(false); } catch { }
        }
        finally
        {
            if (upstreamSocket is not null)
            {
                try { upstreamSocket.Dispose(); } catch { }
            }
            if (!clientOwnedByStream)
            {
                try { client.Dispose(); } catch { }
            }
        }
    }

    private static async Task CopyWithTimeoutAsync(Stream src, Stream dst, CancellationToken ct)
    {
        var buf = ArrayPool<byte>.Shared.Rent(IoBufferSize);
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var n = await ReadWithTimeoutAsync(src, buf.AsMemory(0, IoBufferSize), ct).ConfigureAwait(false);
                if (n <= 0) break;
                await WriteWithTimeoutAsync(dst, buf.AsMemory(0, n), ct).ConfigureAwait(false);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    /// <summary>
    /// What/How/Why (SCR-20261222-11, MED-06):
    /// Enforces strict 8 KB CONNECT header cap even when PeekClientHelloAsync read up to 16,389 bytes.
    /// </summary>
    internal static bool IsConnectHeaderWithinLimit(int headerEnd, int peekLen)
        => headerEnd > 0 && headerEnd <= MaxConnectHeaderBytes && headerEnd == peekLen;

    /// <summary>
    /// What/How/Why (SCR-20261222-11, MED-02):
    /// Validates RFC 6455 HTTP 101 Switching Protocols response headers before entering WebSocket tunnel mode:
    /// requires valid response framing (no CL/TE conflict), Upgrade: websocket, Connection: upgrade,
    /// and a non-empty Sec-WebSocket-Accept header.
    /// </summary>
    internal static string? TryExtractHeaderValue(ReadOnlySpan<byte> headSpan, string headerName)
    {
        var text = Encoding.ASCII.GetString(headSpan);
        foreach (var rawLine in text.Split("\r\n", StringSplitOptions.RemoveEmptyEntries))
        {
            int colon = rawLine.IndexOf(':');
            if (colon <= 0) continue;
            if (rawLine.AsSpan(0, colon).Trim().Equals(headerName, StringComparison.OrdinalIgnoreCase))
            {
                var val = rawLine.AsSpan(colon + 1).Trim();
                if (val.Length > 0)
                    return val.ToString();
            }
        }
        return null;
    }

    internal static bool IsValidWebSocketUpgradeResponse(ReadOnlySpan<byte> respHeadSpan, string? expectedClientKey = null)
    {
        var framing = Http11.ValidateResponseFraming(respHeadSpan);
        if (framing.Kind == HttpFramingKind.Invalid)
            return false;
        if (framing.Kind == HttpFramingKind.ContentLength && framing.ContentLength > 0)
            return false;
        if (framing.Kind == HttpFramingKind.Chunked)
            return false;
        if (!Http11.IsWebSocketUpgradeRequest(respHeadSpan))
            return false;

        string? acceptValue = null;
        int acceptCount = 0;
        var text = Encoding.ASCII.GetString(respHeadSpan);
        foreach (var rawLine in text.Split("\r\n", StringSplitOptions.RemoveEmptyEntries))
        {
            int colon = rawLine.IndexOf(':');
            if (colon <= 0) continue;
            var name = rawLine.AsSpan(0, colon).Trim();
            if (name.Equals("Sec-WebSocket-Accept", StringComparison.OrdinalIgnoreCase))
            {
                acceptCount++;
                acceptValue = rawLine.AsSpan(colon + 1).Trim().ToString();
            }
        }

        // Reject missing or duplicate Sec-WebSocket-Accept headers (smuggling vector).
        if (acceptCount != 1 || string.IsNullOrEmpty(acceptValue) || acceptValue.Length != 28 || acceptValue[^1] != '=')
            return false;

        // Verify valid 20-byte SHA-1 Base64 encoding.
        Span<byte> decoded = stackalloc byte[24];
        if (!Convert.TryFromBase64String(acceptValue, decoded, out int bytesWritten) || bytesWritten != 20)
            return false;

        // When the client's Sec-WebSocket-Key is known, enforce exact RFC 6455 §4.2.2 SHA-1 digest match.
        if (!string.IsNullOrWhiteSpace(expectedClientKey))
        {
            const string wsGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
            var expectedHash = System.Security.Cryptography.SHA1.HashData(
                Encoding.ASCII.GetBytes(expectedClientKey.Trim() + wsGuid));
            if (!decoded[..20].SequenceEqual(expectedHash))
                return false;
        }

        return true;
    }

    /// <summary>
    /// What/How/Why (SCR-20261222-11, MED-02):
    /// Bidirectional WebSocket tunnel with per-operation idle timeout (prevents 512-slot starvation),
    /// RFC 6455 frame parsing &amp; text content inspection via TextScoringEngine, and Task.WhenAll teardown.
    /// </summary>
    internal static async Task TunnelBidirectionalAsync(
        Stream a,
        Stream b,
        CancellationToken ct,
        TextScoringEngine? textScoring = null,
        TimeSpan? idleTimeout = null)
    {
        var effectiveTimeout = idleTimeout ?? WebSocketIdleTimeout;
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var c2sInspector = textScoring is not null ? new WebSocketFrameInspector(textScoring) : null;
        var s2cInspector = textScoring is not null ? new WebSocketFrameInspector(textScoring) : null;
        var t1 = PumpRawAsync(a, b, linked.Token, c2sInspector, effectiveTimeout);
        var t2 = PumpRawAsync(b, a, linked.Token, s2cInspector, effectiveTimeout);
        await Task.WhenAny(t1, t2).ConfigureAwait(false);
        try { await linked.CancelAsync().ConfigureAwait(false); } catch { }
        try { await Task.WhenAll(t1, t2).ConfigureAwait(false); } catch { }
    }

    private static async Task PumpRawAsync(
        Stream src,
        Stream dst,
        CancellationToken ct,
        WebSocketFrameInspector? frameInspector,
        TimeSpan idleTimeout)
    {
        var buf = ArrayPool<byte>.Shared.Rent(IoBufferSize);
        try
        {
            while (!ct.IsCancellationRequested)
            {
                int n;
                using (var readTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                {
                    readTimeoutCts.CancelAfter(idleTimeout);
                    n = await src.ReadAsync(buf.AsMemory(0, IoBufferSize), readTimeoutCts.Token).ConfigureAwait(false);
                }
                if (n <= 0) break;

                if (frameInspector is not null && !frameInspector.InspectChunk(buf.AsSpan(0, n)))
                {
                    break;
                }

                using (var writeTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                {
                    writeTimeoutCts.CancelAfter(idleTimeout);
                    await dst.WriteAsync(buf.AsMemory(0, n), writeTimeoutCts.Token).ConfigureAwait(false);
                    await dst.FlushAsync(writeTimeoutCts.Token).ConfigureAwait(false);
                }
            }
        }
        catch { /* normal peer close or idle timeout */ }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    /// <summary>
    /// HTTP-aware bidirectional relay (both HTTP/80 and HTTPS/443):
    /// • Enforces RFC 9112 anti-smuggling request &amp; response framing validation.
    /// • Enforces TLS SNI == HTTP Host consistency on HTTPS (domain fronting defense).
    /// • browser request + body (Content-Length / chunked) -> header rewrite -> upstream;
    /// • upstream response -> Content-Type gate (HTML / image/* / passthrough) -> enforce -> browser.
    /// </summary>
    internal async Task<bool> RelayHttpAsync(string host, bool isTls, string? tlsSni, Stream browser,
        Stream upstream, CancellationToken ct, string? connectHost = null,
        Func<CancellationToken, Task<Stream>>? reconnectFreshUpstream = null)
    {
        var buf = ArrayPool<byte>.Shared.Rent(IoBufferSize);
        var head = ArrayPool<byte>.Shared.Rent(MaxHeaderBytes);
        byte[]? pendingPipelinedReq = null;
        int pendingPipelinedLen = 0;
        bool upstreamReusable = false;
        try
        {
            // BUG-04 + Wave 04 (HIGH-11): HTTP/1.1 Keep-Alive loop preserving pipelined trailing bytes.
            for (int reqCount = 0; reqCount < 100 && !ct.IsCancellationRequested; reqCount++)
            {
                int initialReqBuffered = 0;
                if (pendingPipelinedLen > 0 && pendingPipelinedReq is not null)
                {
                    Buffer.BlockCopy(pendingPipelinedReq, 0, head, 0, pendingPipelinedLen);
                    initialReqBuffered = pendingPipelinedLen;
                    pendingPipelinedLen = 0;
                }

                var (reqHeaderEnd, reqTotalRead) = await ReadHeadAsync(
                    browser, head, MaxHeaderBytes, ct, initialReqBuffered).ConfigureAwait(false);
                if (reqHeaderEnd <= 0) return upstreamReusable;

                var reqHeadSpan = head.AsSpan(0, reqHeaderEnd);

                var reqFraming = Http11.ValidateRequestFraming(reqHeadSpan);
                if (reqFraming.Kind == HttpFramingKind.Invalid)
                {
                    _logger?.LogWarning("Rejected smuggled/malformed HTTP request for {Host}: {Reason}",
                        host, reqFraming.RejectionReason);
                    await SendBadRequestAsync(browser, ct).ConfigureAwait(false);
                    return false;
                }

                // [R11-P0-02] Strict Host header requirement + 3-way Domain Fronting defense (CONNECT == TLS SNI == HTTP Host)
                if (!Http11.TryGetHostHeader(reqHeadSpan, out var httpHost) || string.IsNullOrWhiteSpace(httpHost))
                {
                    _logger?.LogWarning("Missing or empty Host header for {Host} — fail-closed.", host);
                    await SendBadRequestAsync(browser, ct).ConfigureAwait(false);
                    return false;
                }

                if (isTls)
                {
                    if (!string.IsNullOrWhiteSpace(tlsSni))
                    {
                        if (!IsHostMatchingSni(httpHost, tlsSni))
                        {
                            _logger?.LogWarning(
                                "Domain fronting blocked: TLS SNI={Sni} does not match HTTP Host={HttpHost} — fail-closed.",
                                tlsSni, httpHost);
                            await SendBadRequestAsync(browser, ct).ConfigureAwait(false);
                            return false;
                        }
                    }
                    else if (!string.IsNullOrWhiteSpace(connectHost) && !IsHostMatchingSni(httpHost, connectHost))
                    {
                        _logger?.LogWarning(
                            "Domain fronting blocked: CONNECT={ConnHost} does not match HTTP Host={HttpHost} — fail-closed.",
                            connectHost, httpHost);
                        await SendBadRequestAsync(browser, ct).ConfigureAwait(false);
                        return false;
                    }
                    else if (string.IsNullOrWhiteSpace(tlsSni) && !_allowLoopbackUpstreamForTesting)
                    {
                        _logger?.LogWarning("HTTPS request without TLS SNI for Host={HttpHost} — fail-closed.", httpHost);
                        await SendBadRequestAsync(browser, ct).ConfigureAwait(false);
                        return false;
                    }
                }
                else
                {
                    // Wave 04 (CRIT-11): Strip :port and IPv6 brackets before L1/L0.5 policy evaluation.
                    host = NormalizeHostForPolicy(httpHost);
                }

                // BUG-03 fix: preserve HTTP method (HEAD) and WebSocket Upgrade headers.
                Http11.TryGetRequestTarget(reqHeadSpan, out var requestMethod, out var requestTarget);
                var isUpgradeReq = Http11.IsWebSocketUpgradeRequest(reqHeadSpan);
                var clientWsKey = isUpgradeReq ? TryExtractHeaderValue(reqHeadSpan, "Sec-WebSocket-Key") : null;
                // LOW-02 (SCR-20261226-21): Honor HTTP/1.0 default-close unless client explicitly requests Connection: keep-alive.
                var clientWantsClose = Http11.ShouldCloseForClientRequest(reqHeadSpan);

                // Block DNS-over-HTTPS (DoH) tunneling attempts inside HTTP/HTTPS proxy.
                if (Http11.IsDohRequest(reqHeadSpan, requestTarget) || IsBlockedDohHost(host))
                {
                    _logger?.LogWarning("Blocked DNS-over-HTTPS (DoH) request to {Host}{Path}.", host, requestTarget);
                    await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                    return false;
                }

                var requestUrl = requestTarget.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                                 requestTarget.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
                    ? requestTarget
                    : $"{(isTls ? "https" : "http")}://{host}{requestTarget}";

                byte activeIntensity = GetActiveIntensityByte();

                // [R11-P0-03] Per-request L1 DNS Domain Gate (closes DoH/Keep-Alive/302-redirect bypasses).
                if (_fastPathEngine is not null && _fastPathEngine.EvaluateDomain(host) == VerdictKind.Block)
                {
                    _logger?.LogWarning("L1 FastPath domain BLOCK for {Host}{Path}", host, requestTarget);
                    await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                    return false;
                }

                // [R11-P0-03] Per-request L0.5 UnifiedFastAccessGate URL check BEFORE hitting upstream.
                bool urlPrefixFastAllow = false;
                if (_fastAccessGate is not null)
                {
                    var fastDecision = _fastAccessGate.EvaluateUrlFast(host, requestTarget, activeIntensity);
                    if (fastDecision.Directive == ActionDirective.BlockConnection)
                    {
                        _logger?.LogWarning("L0.5 FastAccessGate URL BLOCK for {Host}{Path}", host, requestTarget);
                        await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                        return false;
                    }
                    if (fastDecision.IsResolved && fastDecision.Directive == ActionDirective.Allow)
                    {
                        urlPrefixFastAllow = true;
                    }
                }

                // Magen 2.4 Fix 4: L0.5 URL-Prefix bidirectional fast-exit before HTML/image buffering.
                if (!urlPrefixFastAllow && _urlPrefixRules is not null)
                {
                    if (_urlPrefixRules.TryEvaluate(host, requestTarget, activeIntensity, out var prefixDirective))
                    {
                        if (prefixDirective == ActionDirective.BlockConnection)
                        {
                            _logger?.LogWarning("L0.5 URL-prefix BLOCK for {Host}{Path}", host, requestTarget);
                            await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                            return false;
                        }
                        if (prefixDirective == ActionDirective.Allow)
                        {
                            urlPrefixFastAllow = true;
                        }
                    }
                }

                // What/How/Why (SCR-20261222-11, MED-03):
                // Validate Content-Length <= MaxRequestBodyBytes (64 MB) BEFORE writing request headers
                // to upstream so oversized requests are rejected locally with 413 and ZERO bytes reach upstream.
                if (reqFraming.Kind == HttpFramingKind.ContentLength && reqFraming.ContentLength > MaxRequestBodyBytes)
                {
                    _logger?.LogWarning("Request body Content-Length {Len} exceeds cap ({Cap}) for {Host} — rejecting before upstream send.",
                        reqFraming.ContentLength, MaxRequestBodyBytes, host);
                    await WriteWithTimeoutAsync(
                        browser,
                        "HTTP/1.1 413 Payload Too Large\r\nContent-Type: text/plain\r\nContent-Length: 17\r\nConnection: close\r\n\r\nPayload Too Large"u8.ToArray(),
                        ct).ConfigureAwait(false);
                    await browser.FlushAsync(ct).ConfigureAwait(false);
                    return false;
                }

                var rewrittenReq = Http11.RewriteRequestHeaders(reqHeadSpan, preserveKeepAlive: !clientWantsClose);
                // What/How/Why (SCR-20261222-11 v2, MED-01):
                // Restrict transparent EOF retry strictly to idempotent methods (GET/HEAD/OPTIONS)
                // so a bodyless POST/DELETE/PATCH is never double-executed on a pooled socket reset.
                bool isIdempotentMethod = requestMethod.Equals("GET", StringComparison.OrdinalIgnoreCase) ||
                                          requestMethod.Equals("HEAD", StringComparison.OrdinalIgnoreCase) ||
                                          requestMethod.Equals("OPTIONS", StringComparison.OrdinalIgnoreCase);
                bool canRetryPooledEof = reqCount == 0 &&
                                         isIdempotentMethod &&
                                         reconnectFreshUpstream is not null &&
                                         reqFraming.Kind != HttpFramingKind.Chunked &&
                                         !(reqFraming.Kind == HttpFramingKind.ContentLength && reqFraming.ContentLength > 0);

                try
                {
                    await WriteWithTimeoutAsync(upstream, rewrittenReq, ct).ConfigureAwait(false);
                }
                catch (Exception ex) when (canRetryPooledEof && ex is IOException or SocketException)
                {
                    // What/How/Why (SCR-20261222-11, MED-01):
                    // Pooled upstream closed (e.g. TLS close_notify) right before write -> retry once on fresh connection.
                    canRetryPooledEof = false;
                    upstream = await reconnectFreshUpstream!(ct).ConfigureAwait(false);
                    await WriteWithTimeoutAsync(upstream, rewrittenReq, ct).ConfigureAwait(false);
                }

                var extraBodyLen = reqTotalRead - reqHeaderEnd;
                if (reqFraming.Kind == HttpFramingKind.Chunked)
                {
                    var completed = await ForwardChunkedRequestBodyAsync(
                        browser, upstream, head, reqHeaderEnd, extraBodyLen, buf, ct).ConfigureAwait(false);
                    if (!completed)
                    {
                        _logger?.LogWarning("Truncated chunked request body for {Host} — fail-closed.", host);
                        return false;
                    }
                }
                else if (reqFraming.Kind == HttpFramingKind.ContentLength && reqFraming.ContentLength > 0)
                {
                    var completed = await ForwardFixedLengthRequestBodyAsync(
                        browser, upstream, head, reqHeaderEnd, extraBodyLen, reqFraming.ContentLength, buf, ct)
                        .ConfigureAwait(false);
                    if (!completed)
                    {
                        _logger?.LogWarning("Truncated fixed-length request body for {Host} — fail-closed.", host);
                        return false;
                    }
                    // Wave 04 (HIGH-11): Preserve any pipelined next-request bytes beyond Content-Length
                    // before ReadFinalResponseHeadAsync reuses the `head` buffer.
                    if (extraBodyLen > reqFraming.ContentLength)
                    {
                        int trailingStart = reqHeaderEnd + (int)reqFraming.ContentLength;
                        int trailingLen = extraBodyLen - (int)reqFraming.ContentLength;
                        pendingPipelinedReq ??= ArrayPool<byte>.Shared.Rent(MaxHeaderBytes);
                        Buffer.BlockCopy(head, trailingStart, pendingPipelinedReq, 0, trailingLen);
                        pendingPipelinedLen = trailingLen;
                    }
                }
                else if (extraBodyLen > 0)
                {
                    // Wave 04 (HIGH-11): Preserve pipelined next-request bytes after bodyless request
                    // (e.g. GET /a followed immediately by GET /b in the same TCP segment).
                    pendingPipelinedReq ??= ArrayPool<byte>.Shared.Rent(MaxHeaderBytes);
                    Buffer.BlockCopy(head, reqHeaderEnd, pendingPipelinedReq, 0, extraBodyLen);
                    pendingPipelinedLen = extraBodyLen;
                }

                await upstream.FlushAsync(ct).ConfigureAwait(false);

                // ---- RESPONSE PHASE (BUG-03 + W3-MED-02: loop over 1xx interim responses without losing coalesced bytes) ----
                var (respHeaderEnd, respTotalRead, statusCode) = await ReadFinalResponseHeadAsync(
                    upstream, browser, head, MaxHeaderBytes, ct).ConfigureAwait(false);
                if (respHeaderEnd <= 0 && canRetryPooledEof)
                {
                    // What/How/Why (SCR-20261222-11, MED-01):
                    // Pooled upstream returned immediate EOF (e.g. TLS close_notify) on first read -> retry once on fresh connection.
                    canRetryPooledEof = false;
                    upstream = await reconnectFreshUpstream!(ct).ConfigureAwait(false);
                    await WriteWithTimeoutAsync(upstream, rewrittenReq, ct).ConfigureAwait(false);
                    await upstream.FlushAsync(ct).ConfigureAwait(false);
                    (respHeaderEnd, respTotalRead, statusCode) = await ReadFinalResponseHeadAsync(
                        upstream, browser, head, MaxHeaderBytes, ct).ConfigureAwait(false);
                }
                if (respHeaderEnd <= 0) return false;

                // What/How/Why (SCR-20261222-11, MED-02):
                // Validate 101 Switching Protocols response headers (Upgrade: websocket, Connection: upgrade,
                // Sec-WebSocket-Accept, clean framing) before entering TunnelBidirectionalAsync with idle timeout & RFC 6455 inspection.
                if (statusCode == 101 && isUpgradeReq)
                {
                    if (!IsValidWebSocketUpgradeResponse(head.AsSpan(0, respHeaderEnd), clientWsKey))
                    {
                        _logger?.LogWarning("Rejected invalid/smuggled 101 WebSocket Upgrade response from {Host} — fail-closed.", host);
                        return false;
                    }
                    await WriteWithTimeoutAsync(browser, head.AsMemory(0, respTotalRead), ct).ConfigureAwait(false);
                    await browser.FlushAsync(ct).ConfigureAwait(false);
                    await TunnelBidirectionalAsync(browser, upstream, ct, _scoring, WebSocketIdleTimeout).ConfigureAwait(false);
                    return false;
                }

                var keepAlive = await RelayResponseAsync(
                    host, requestUrl, requestMethod, statusCode,
                    browser, upstream, head, respTotalRead, respHeaderEnd, buf, ct,
                    urlPrefixFastAllow, requestTarget)
                    .ConfigureAwait(false);

                upstreamReusable = keepAlive;
                if (!keepAlive || clientWantsClose)
                    return keepAlive;
            }
            return upstreamReusable;
        }
        finally
        {
            if (pendingPipelinedReq is not null)
                ArrayPool<byte>.Shared.Return(pendingPipelinedReq);
            ArrayPool<byte>.Shared.Return(buf);
            ArrayPool<byte>.Shared.Return(head);
        }
    }

    internal static bool IsHostMatchingSni(string httpHostHeader, string tlsSni)
    {
        var hostPart = httpHostHeader.Trim();
        if (hostPart.StartsWith('['))
        {
            var closeBracket = hostPart.IndexOf(']');
            if (closeBracket > 1)
                hostPart = hostPart[1..closeBracket];
        }
        else
        {
            var colon = hostPart.LastIndexOf(':');
            if (colon > 0)
                hostPart = hostPart[..colon];
        }

        hostPart = hostPart.TrimEnd('.');
        var normSni = tlsSni.Trim().TrimEnd('.');
        return string.Equals(hostPart, normSni, StringComparison.OrdinalIgnoreCase);
    }

    private static async Task<bool> ForwardFixedLengthRequestBodyAsync(
        Stream browser, Stream upstream, byte[] head, int bodyStart, int bufferedLen,
        long contentLength, byte[] ioBuf, CancellationToken ct)
    {
        var remaining = contentLength;
        if (bufferedLen > 0)
        {
            var initialWrite = (int)Math.Min(bufferedLen, remaining);
            await WriteWithTimeoutAsync(upstream, head.AsMemory(bodyStart, initialWrite), ct)
                .ConfigureAwait(false);
            remaining -= initialWrite;
        }

        while (remaining > 0)
        {
            var toRead = (int)Math.Min(ioBuf.Length, remaining);
            var n = await ReadWithTimeoutAsync(browser, ioBuf.AsMemory(0, toRead), ct)
                .ConfigureAwait(false);
            if (n <= 0) return false; // premature EOF -> fail-closed
            await WriteWithTimeoutAsync(upstream, ioBuf.AsMemory(0, n), ct).ConfigureAwait(false);
            remaining -= n;
        }

        return true;
    }

    private static async Task<bool> ForwardChunkedRequestBodyAsync(
        Stream browser, Stream upstream, byte[] head, int bodyStart, int bufferedLen,
        byte[] ioBuf, CancellationToken ct)
    {
        // Use ChunkedDecoder strictly as a framing completion tracker while forwarding raw chunked bytes.
        var tracker = new ChunkedDecoder();
        long forwarded = 0;

        static void NoOpEmit(ReadOnlySpan<byte> _) { }

        if (bufferedLen > 0)
        {
            tracker.Feed(head.AsSpan(bodyStart, bufferedLen), NoOpEmit, out int consumed);
            forwarded += consumed;
            if (forwarded > MaxRequestBodyBytes)
                throw new InvalidDataException("Chunked request body exceeded maximum cap.");
            if (consumed > 0)
            {
                await WriteWithTimeoutAsync(upstream, head.AsMemory(bodyStart, consumed), ct)
                    .ConfigureAwait(false);
            }
            // MITM-01: Reject trailing smuggled/pipelined bytes after terminal 0-chunk.
            if (tracker.Done && consumed < bufferedLen)
                return false;
        }

        while (!tracker.Done)
        {
            var n = await ReadWithTimeoutAsync(browser, ioBuf.AsMemory(), ct).ConfigureAwait(false);
            if (n <= 0) return false; // premature EOF before terminal 0-chunk -> fail-closed
            tracker.Feed(ioBuf.AsSpan(0, n), NoOpEmit, out int consumed);
            forwarded += consumed;
            if (forwarded > MaxRequestBodyBytes)
                throw new InvalidDataException("Chunked request body exceeded maximum cap.");
            if (consumed > 0)
                await WriteWithTimeoutAsync(upstream, ioBuf.AsMemory(0, consumed), ct).ConfigureAwait(false);
            if (tracker.Done && consumed < n)
                return false;
        }

        return true;
    }

    /// <summary>
    /// Relays one response:
    /// • Validates RFC 9112 response framing (blocks CL+TE / CL.CL response smuggling).
    /// • image/* -> ImagePhashChannel + PixelHeuristicsEngine gate (bounded buffer).
    /// • text/html -> HtmlBodyInspector + InspectionPipelineOrchestrator (streaming chunked &amp; non-chunked).
    /// • Other content types -> verbatim streaming passthrough.
    /// </summary>
    internal async Task<bool> RelayResponseAsync(
        string host, string requestUrl, string requestMethod, int statusCode,
        Stream browser, Stream upstream,
        byte[] head, int buffered, int headerEnd, byte[] ioBuf, CancellationToken ct,
        bool urlPrefixFastAllow = false,
        string requestTarget = "/")
    {
        var headSpan = head.AsSpan(0, headerEnd);
        var respFraming = Http11.ValidateResponseFraming(headSpan);
        if (respFraming.Kind == HttpFramingKind.Invalid)
        {
            _logger?.LogWarning("Rejected smuggled/malformed HTTP response from {Host}: {Reason}",
                host, respFraming.RejectionReason);
            return false; // fail-closed
        }

        var upstreamWantsClose = Http11.HasConnectionClose(headSpan);
        var headCopy = Http11.CopyHead(headSpan);

        // BUG-03 fix: HEAD, 204 No Content, 304 Not Modified carry ZERO message body!
        // Shabbat Council P1 (HIGH-11): If upstream sent unsolicited trailing bytes after a
        // bodyless response, do NOT return the desynchronized connection to the pool.
        if (Http11.IsBodylessResponse(requestMethod, statusCode))
        {
            await WriteWithTimeoutAsync(browser, headCopy, ct).ConfigureAwait(false);
            await browser.FlushAsync(ct).ConfigureAwait(false);
            return !upstreamWantsClose && buffered == headerEnd;
        }

        var chunked = respFraming.Kind == HttpFramingKind.Chunked;
        var hasContentLength = respFraming.Kind == HttpFramingKind.ContentLength;
        var contentLength = respFraming.ContentLength;
        var isHtml = !urlPrefixFastAllow && Http11.IsHtmlResponse(headSpan);
        // [R11-P0-04] Capture isSvg (no longer discarded via out _) and check Content-Encoding for images/SVG.
        bool isSvg = false;
        var isImage = !urlPrefixFastAllow && Http11.IsInspectableRasterImage(
            headSpan, hasContentLength ? contentLength : -1L, out isSvg);
        isSvg = !urlPrefixFastAllow && isSvg;
        var isVideo = !urlPrefixFastAllow && Http11.IsVideoResponse(headSpan);
        var isSse = Http11.IsSseResponse(headSpan);
        var bodyInBuf = buffered - headerEnd;

        // What/How/Why (SCR-20261222-05, HIGH-02):
        // - What: Hardens Server-Sent Events (text/event-stream) inspection with chunked decoding,
        //   Content-Encoding decompression, GrayEscalated pipeline checks, EOF Flush(), and I/O timeouts.
        // - How: Delegates to RelaySseResponseAsync using UpstreamDecodedReadStream + optional decompression
        //   chain and ReadWithTimeoutAsync/WriteWithTimeoutAsync on every I/O operation.
        // - Why: Prevents blocked keywords split across chunk boundaries or gzip/br compression from bypassing
        //   HtmlBodyInspector, and prevents stalled SSE streams from holding 512 proxy slots forever.
        if (isSse)
        {
            return await RelaySseResponseAsync(
                host, requestUrl, browser, upstream, headCopy, head, headerEnd, bodyInBuf,
                respFraming, ioBuf, ct).ConfigureAwait(false);
        }

        // What/How/Why (SCR-20261222-11, MED-05):
        // Hardened Magic-Byte Sniffing for application/octet-stream, text/plain, or missing Content-Type:
        // 1) Works even when headers fill the 32 KB head buffer (reads into a dedicated sniff buffer and replays upstream).
        // 2) Properly decodes split HTTP/1.1 chunks via ChunkedDecoder and decompresses gzip/deflate/br prefixes.
        // 3) Detects HTML served under text/plain or missing Content-Type so it cannot bypass DOM/text filtering.
        ReplayReadStream? sniffReplayUpstream = null;
        try
        {
        if (!urlPrefixFastAllow && !isHtml && !isImage && !isSvg && !isVideo &&
            Http11.ShouldSniffResponseBodyMagicBytes(headSpan))
        {
            const int targetSniffBytes = 512;
            byte[]? dedicatedSniffBuf = null;
            int dedicatedSniffLen = 0;

            if (bodyInBuf == 0 && (!hasContentLength || contentLength > 0))
            {
                int availInHead = head.Length - headerEnd;
                int toRead = hasContentLength ? (int)Math.Min(targetSniffBytes, contentLength) : targetSniffBytes;
                if (availInHead >= toRead && toRead > 0)
                {
                    int n = await ReadWithTimeoutAsync(upstream, head.AsMemory(headerEnd, toRead), ct).ConfigureAwait(false);
                    if (n > 0)
                        bodyInBuf = n;
                }
                else if (toRead > 0)
                {
                    dedicatedSniffBuf = ArrayPool<byte>.Shared.Rent(targetSniffBytes);
                    try
                    {
                        int n = await ReadWithTimeoutAsync(upstream, dedicatedSniffBuf.AsMemory(0, toRead), ct).ConfigureAwait(false);
                        if (n > 0)
                        {
                            dedicatedSniffLen = n;
                            sniffReplayUpstream = new ReplayReadStream(dedicatedSniffBuf, n, upstream, returnToPool: true, disposeInner: false);
                            upstream = sniffReplayUpstream;
                            dedicatedSniffBuf = null; // Ownership transferred to ReplayReadStream
                        }
                    }
                    finally
                    {
                        if (dedicatedSniffBuf is not null)
                        {
                            ArrayPool<byte>.Shared.Return(dedicatedSniffBuf);
                            dedicatedSniffBuf = null;
                        }
                    }
                }
            }

            ReadOnlySpan<byte> rawSniffSpan = dedicatedSniffLen > 0
                ? sniffReplayUpstream!.PeekPrefixSpan()
                : (bodyInBuf > 0 ? head.AsSpan(headerEnd, bodyInBuf) : ReadOnlySpan<byte>.Empty);

            if (!rawSniffSpan.IsEmpty)
            {
                Http11.TryGetContentEncoding(headCopy, out var sniffEncoding);
                var sniffed = SniffPayloadWithFramingAndEncoding(
                    rawSniffSpan, respFraming.Kind, sniffEncoding, out bool isSniffedHtml);
                if (sniffed == SniffedMediaKind.RasterImage) isImage = true;
                else if (sniffed == SniffedMediaKind.Svg) isSvg = true;
                else if (sniffed == SniffedMediaKind.Video) isVideo = true;
                else if (isSniffedHtml) isHtml = true;
            }
        }

        // ── STANDALONE SVG INSPECTION PATH ([R11-P0-04]) ──
        if (isSvg)
        {
            var canReuse = await RelaySvgResponseAsync(
                host, requestTarget, browser, upstream, headCopy, head, headerEnd, bodyInBuf,
                respFraming, ioBuf, ct).ConfigureAwait(false);
            return canReuse && !upstreamWantsClose;
        }

        // ── IMAGE INSPECTION PATH (BUG-01 + BUG-04 + BUG-11 + PERF-01 + [R11-P0-04]) ──
        // INFO-01 (SCR-20261226-21): Also enter RelayImageResponseAsync when AI channel is configured
        // so images are never silently skipped if _pixelHeuristics is null.
        if (isImage && (_imagePhash is not null || _pixelHeuristics is not null || _aiChannel is not null))
        {
            var canReuse = await RelayImageResponseAsync(
                host, browser, upstream, headCopy, head, headerEnd, bodyInBuf,
                respFraming, ioBuf, ct, requestTarget).ConfigureAwait(false);
            return canReuse && !upstreamWantsClose;
        }

        // ── VIDEO INSPECTION PATH (BUG-01: wire MagenInspectV3Bridge for video/* / HLS / DASH) ──
        if (isVideo && (_videoBridgeFactory is not null || _aiChannel is not null))
        {
            var canReuse = await RelayVideoResponseAsync(
                host, browser, upstream, headCopy, head, headerEnd, bodyInBuf,
                respFraming, ioBuf, ct, requestUrl, statusCode).ConfigureAwait(false);
            return canReuse && !upstreamWantsClose;
        }

        // ── PASS-THROUGH (non-HTML, non-inspected): respect Content-Length / Chunked (BUG-04 fix) ──
        if (!isHtml)
        {
            await WriteWithTimeoutAsync(browser, headCopy, ct).ConfigureAwait(false);
            if (hasContentLength)
            {
                long remaining = contentLength;
                if (bodyInBuf > 0)
                {
                    int take = (int)Math.Min(bodyInBuf, remaining);
                    await WriteWithTimeoutAsync(browser, head.AsMemory(headerEnd, take), ct).ConfigureAwait(false);
                    remaining -= take;
                }
                while (remaining > 0)
                {
                    int toRead = (int)Math.Min(IoBufferSize, remaining);
                    int n = await ReadWithTimeoutAsync(upstream, ioBuf.AsMemory(0, toRead), ct).ConfigureAwait(false);
                    if (n <= 0) { await browser.FlushAsync(ct).ConfigureAwait(false); return false; }
                    await WriteWithTimeoutAsync(browser, ioBuf.AsMemory(0, n), ct).ConfigureAwait(false);
                    remaining -= n;
                }
                await browser.FlushAsync(ct).ConfigureAwait(false);
                return !upstreamWantsClose;
            }
            if (chunked)
            {
                var tracker = new ChunkedDecoder();
                var keepAlive = !upstreamWantsClose;
                static void NoOp(ReadOnlySpan<byte> _) { }
                if (bodyInBuf > 0)
                {
                    tracker.Feed(head.AsSpan(headerEnd, bodyInBuf), NoOp, out int consumed);
                    if (consumed > 0)
                        await WriteWithTimeoutAsync(browser, head.AsMemory(headerEnd, consumed), ct).ConfigureAwait(false);
                    if (tracker.Done && consumed < bodyInBuf)
                        keepAlive = false;
                }
                while (!tracker.Done)
                {
                    int n = await ReadWithTimeoutAsync(upstream, ioBuf.AsMemory(0, IoBufferSize), ct).ConfigureAwait(false);
                    if (n <= 0) { await browser.FlushAsync(ct).ConfigureAwait(false); return false; }
                    tracker.Feed(ioBuf.AsSpan(0, n), NoOp, out int consumed);
                    if (consumed > 0)
                        await WriteWithTimeoutAsync(browser, ioBuf.AsMemory(0, consumed), ct).ConfigureAwait(false);
                    if (tracker.Done && consumed < n)
                        keepAlive = false;
                }
                await browser.FlushAsync(ct).ConfigureAwait(false);
                return keepAlive;
            }

            if (bodyInBuf > 0)
                await WriteWithTimeoutAsync(browser, head.AsMemory(headerEnd, bodyInBuf), ct).ConfigureAwait(false);
            int readEof;
            while ((readEof = await ReadWithTimeoutAsync(upstream, ioBuf.AsMemory(0, IoBufferSize), ct).ConfigureAwait(false)) > 0)
                await WriteWithTimeoutAsync(browser, ioBuf.AsMemory(0, readEof), ct).ConfigureAwait(false);
            await browser.FlushAsync(ct).ConfigureAwait(false);
            return false;
        }

        // ── INSPECTED HTML PATH (BUG-01 DOM/CSS/DualScoring + BUG-02 Content-Encoding + BUG-04 framing) ──
        var hasContentEncoding = Http11.TryGetContentEncoding(headCopy, out var contentEncoding);
        var activeSnapshot = _policyProvider?.Invoke();
        bool useDomFilter = _domFilter is not null && activeSnapshot is not null && HasActiveDomPolicy(activeSnapshot.Dom);

        // If compressed (gzip/deflate/br) OR surgical DOM filter is active, buffer bounded HTML body (up to 4 MB),
        // decompress if needed, inspect + apply DomTreeSurgicalFilter, and emit clean Content-Length + Keep-Alive!
        if (hasContentEncoding || useDomFilter)
        {
            using var rawHtml = new MemoryStream();
            var decHtml = chunked ? new ChunkedDecoder() : null;
            long remaining = hasContentLength ? contentLength : long.MaxValue;
            int maxHtmlBuffer = MaxHtmlBufferBytes;
            bool exceeded = false;
            bool eofReached = false;

            void FeedHtml(ReadOnlySpan<byte> seg)
            {
                if (chunked)
                    decHtml!.Feed(seg, slice => { if (!slice.IsEmpty) rawHtml.Write(slice); });
                else
                    rawHtml.Write(seg);
            }

            if (bodyInBuf > 0)
            {
                int take = hasContentLength ? (int)Math.Min(bodyInBuf, remaining) : bodyInBuf;
                FeedHtml(head.AsSpan(headerEnd, take));
                if (hasContentLength) remaining -= take;
                if (rawHtml.Length > maxHtmlBuffer) exceeded = true;
            }

            while (!exceeded && (chunked ? !decHtml!.Done : remaining > 0))
            {
                if (rawHtml.Length > maxHtmlBuffer) { exceeded = true; break; }
                int toRead = hasContentLength ? (int)Math.Min(IoBufferSize, remaining) : IoBufferSize;
                int n = await ReadWithTimeoutAsync(upstream, ioBuf.AsMemory(0, toRead), ct).ConfigureAwait(false);
                if (n <= 0)
                {
                    eofReached = true;
                    break;
                }
                FeedHtml(ioBuf.AsSpan(0, n));
                if (hasContentLength) remaining -= n;
                if (rawHtml.Length > maxHtmlBuffer) { exceeded = true; break; }
            }

            // What/How/Why (SCR-20261222-05, HIGH-10):
            // - What: Detects premature upstream EOF on buffered HTML responses (remaining > 0 or !decHtml.Done).
            // - How: Aborts immediately and returns false so neither a truncated body with mismatched
            //   Content-Length is relayed nor a dead socket is returned to _upstreamPool.
            // - Why: Prevents browser hangs and connection-pool poisoning.
            if (!exceeded && eofReached && ((hasContentLength && remaining > 0) || (chunked && !decHtml!.Done)))
            {
                _logger?.LogWarning("Premature upstream EOF on buffered HTML response for {Host} — closing without keep-alive.", host);
                return false;
            }

            if (!exceeded)
            {
                // What/How/Why (SCR-20261222-05, CRIT-12 / Shabbat Council Hardening):
                // Fail closed with block page on corrupt/bomb compressed buffered HTML instead of bubbling an exception.
                // What/How/Why (SCR-20261223-12, MED-07):
                // Pass explicit maxOutputBytes: maxHtmlBuffer (4 MB) instead of default 8 MB cap so buffered
                // HTML decompression stays strictly bounded to MaxHtmlBufferBytes.
                byte[]? plainBytes = null;
                bool bufferedDecompCapExceeded = false;
                try
                {
                    plainBytes = hasContentEncoding
                        ? Http11.DecompressContentEncoding(rawHtml.GetBuffer().AsSpan(0, (int)rawHtml.Length), contentEncoding, maxOutputBytes: maxHtmlBuffer)
                        : rawHtml.ToArray();
                }
                catch (InvalidDataException ex) when (hasContentEncoding && !useDomFilter && ex.Message.Contains("exceeded safety cap", StringComparison.Ordinal))
                {
                    // Compressed size fit in maxHtmlBuffer, but decompressed HTML exceeds maxHtmlBuffer;
                    // hand off to streaming O(1) decompressor (enforces 32 MB bomb cap & full inspection).
                    bufferedDecompCapExceeded = true;
                }
                catch (Exception ex)
                {
                    _logger?.LogWarning(ex, "Buffered HTML Content-Encoding ({Enc}) decompression failed for {Host} — fail-closed.", contentEncoding, host);
                    await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                    return false;
                }

                if (!bufferedDecompCapExceeded)
                {
                    // What/How/Why (SCR-20261223-12, MED-04):
                    // Detect HTML charset from Content-Type or <meta charset> (including Hebrew windows-1255 / iso-8859-8)
                    // so DOM filtering and TextScoringEngine decode non-UTF-8 pages accurately, and update Content-Type
                    // to charset=utf-8 whenever modified HTML is re-encoded as UTF-8.
                    Encoding htmlEncoding = Http11.DetectHtmlEncoding(headCopy, plainBytes!);
                    string? decodedHtmlOnce = (useDomFilter || _domBlockCache is not null)
                        ? htmlEncoding.GetString(plainBytes!)
                        : null;

                    List<ulong>? unseenBlockFps = null;
                    byte[] scoringInputBytes = plainBytes!;
                    Encoding scoringEncoding = htmlEncoding;
                    byte htmlIntensityByte = GetActiveIntensityByte();

                    // Magen 2.4 Fix 3: Skip recurring cached clean DOM blocks before TextScoringEngine / DictaBERT.
                    if (_domBlockCache is not null && _domFilter is not null && decodedHtmlOnce is not null)
                    {
                        string unseenText = _domFilter.ExtractUnseenBlocksForScoring(
                            decodedHtmlOnce, htmlIntensityByte, out int skippedClean, out bool blockedBlockHit, out unseenBlockFps);
                        if (blockedBlockHit)
                        {
                            await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                            return false;
                        }
                        if (skippedClean > 0)
                        {
                            scoringInputBytes = Encoding.UTF8.GetBytes(unseenText);
                            scoringEncoding = Encoding.UTF8;
                        }
                    }

                    if (scoringInputBytes.Length > 0)
                    {
                        var htmlInspector = new HtmlBodyInspector(_scoring, new StreamingRewriter(null), bodyEncoding: scoringEncoding);
                        _ = htmlInspector.ProcessChunk(scoringInputBytes);
                        _ = htmlInspector.Flush();

                        if (htmlInspector.Tripped)
                        {
                            _fastAccessGate?.RecordVerdictFeedback(
                                host, requestTarget, ActionDirective.BlockConnection, htmlIntensityByte,
                                ComputeCostTier.L2DomText, ContentVolatility.Volatile, htmlInspector.LastProbability);
                            await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                            return false;
                        }

                        if (htmlInspector.GrayEscalated && _pipeline is not null)
                        {
                            byte[] pipelineBytes = scoringEncoding.CodePage == Encoding.UTF8.CodePage
                                ? scoringInputBytes
                                : Encoding.UTF8.GetBytes(scoringEncoding.GetString(scoringInputBytes, 0, Math.Min(scoringInputBytes.Length, MaxPipelineSampleBytes)));
                            using var sampleMs = new MemoryStream(pipelineBytes, 0, Math.Min(pipelineBytes.Length, MaxPipelineSampleBytes), writable: false);
                            if (await EscalateToPipelineAsync(requestUrl, sampleMs, ct).ConfigureAwait(false))
                            {
                                await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                                return false;
                            }
                        }
                    }

                    if (unseenBlockFps is { Count: > 0 } && _domFilter is not null)
                        _domFilter.RecordBlockFingerprints(unseenBlockFps, ActionDirective.Allow, htmlIntensityByte);

                    byte[] finalBody = plainBytes!;
                    string? cspNonce = null;
                    bool reencodedAsUtf8 = false;
                    if (useDomFilter && _domFilter is not null && activeSnapshot is not null)
                    {
                        string htmlStr = decodedHtmlOnce ?? htmlEncoding.GetString(plainBytes!);
                        // [R2-P0-05] Generate 128-bit cryptographic per-page CSP nonce & authorize injected <style nonce="...">
                        var domResult = _domFilter.FilterHtmlWithCsp(htmlStr, activeSnapshot, out cspNonce);
                        finalBody = Encoding.UTF8.GetBytes(domResult.Html);
                        reencodedAsUtf8 = htmlEncoding.CodePage != Encoding.UTF8.CodePage;
                    }

                    _fastAccessGate?.RecordVerdictFeedback(
                        host, requestTarget, ActionDirective.Allow, htmlIntensityByte,
                        ComputeCostTier.L2DomText, ContentVolatility.Volatile, 0.05);
                    var cleanHead = Http11.RewriteResponseHeadersForInspection(
                        headCopy, stripContentEncoding: true, exactContentLength: finalBody.Length, cspNonce: cspNonce, forceUtf8Charset: reencodedAsUtf8);
                    await WriteWithTimeoutAsync(browser, cleanHead, ct).ConfigureAwait(false);
                    if (finalBody.Length > 0)
                        await WriteWithTimeoutAsync(browser, finalBody, ct).ConfigureAwait(false);
                    await browser.FlushAsync(ct).ConfigureAwait(false);
                    return !eofReached && (hasContentLength || chunked) && !upstreamWantsClose;
                }
            }

            // What/How/Why (SCR-20261222-05, CRIT-12):
            // - What: Closes full inspection bypass for HTML responses exceeding MaxHtmlBufferBytes (4 MB),
            //   both compressed (gzip/deflate/br) and uncompressed tails.
            // - How:
            //   1. If surgical DOM filtering is required (useDomFilter), Fail-Closed immediately (cannot skip DOM rewrite).
            //   2. If Content-Encoding is present, stream-decompress via UpstreamDecodedReadStream + decompression chain
            //      in fixed 16 KB ArrayPool chunks with a 32 MB decompression-bomb cap, inspecting every byte via
            //      HtmlBodyInspector + pipeline escalation.
            //   3. If uncompressed, keep HtmlBodyInspector alive across rawHtml AND every subsequent tail chunk until
            //      EOF + Flush(), checking both Tripped and GrayEscalated on every chunk without unbounded OOM buffers.
            // - Why: Eliminates 4 MB padding / compressed-HTML bypass attacks while keeping memory strictly O(1).
            if (useDomFilter)
            {
                _logger?.LogWarning("HTML response exceeded {Cap} bytes while surgical DOM filtering is active for {Host} — fail-closed.", maxHtmlBuffer, host);
                await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                return false;
            }

            if (hasContentEncoding)
            {
                return await StreamDecompressAndInspectOverflowHtmlAsync(
                    host, requestUrl, browser, upstream, headCopy, rawHtml,
                    chunked, decHtml, hasContentLength, remaining, upstreamWantsClose,
                    contentEncoding, ct).ConfigureAwait(false);
            }

            var overflowEnc = Http11.DetectHtmlEncoding(headCopy, rawHtml.GetBuffer().AsSpan(0, (int)Math.Min(rawHtml.Length, 2048)));
            var overflowInspector = new HtmlBodyInspector(_scoring, new StreamingRewriter(null), bodyEncoding: overflowEnc);
            bool overflowGrayEscalated = false;
            byte[] overflowLastSample = new byte[Math.Min(IoBufferSize, MaxPipelineSampleBytes)];
            int overflowLastSampleLen = 0;

            if (rawHtml.Length > 0)
            {
                var prefixSpan = rawHtml.GetBuffer().AsSpan(0, (int)rawHtml.Length);
                _ = overflowInspector.ProcessChunk(prefixSpan);
                if (overflowInspector.Tripped)
                {
                    await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                    return false;
                }
                if (overflowInspector.GrayEscalated && _pipeline is not null)
                {
                    overflowGrayEscalated = true;
                    using var prefixSample = new MemoryStream(rawHtml.GetBuffer(), 0, (int)Math.Min(rawHtml.Length, MaxPipelineSampleBytes), writable: false);
                    if (await EscalateToPipelineAsync(requestUrl, prefixSample, ct).ConfigureAwait(false))
                    {
                        await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                        return false;
                    }
                }
            }

            var chunkedHead = Http11.RewriteResponseHeadersForChunkedStreaming(
                headCopy,
                stripContentEncoding: false,
                preserveKeepAlive: (hasContentLength || chunked) && !upstreamWantsClose);
            await WriteWithTimeoutAsync(browser, chunkedHead, ct).ConfigureAwait(false);

            if (rawHtml.Length > 0)
            {
                await WriteHttpChunkAsync(browser, rawHtml.GetBuffer().AsMemory(0, (int)rawHtml.Length), ct)
                    .ConfigureAwait(false);
            }

            var overflowChunks = chunked ? new List<byte[]>() : null;
            var cleanEnd = true;
            while (chunked ? !decHtml!.Done : remaining > 0)
            {
                int toRead = hasContentLength ? (int)Math.Min(IoBufferSize, remaining) : IoBufferSize;
                int n = await ReadWithTimeoutAsync(upstream, ioBuf.AsMemory(0, toRead), ct).ConfigureAwait(false);
                if (n <= 0)
                {
                    cleanEnd = !hasContentLength && !chunked;
                    break;
                }

                if (chunked)
                {
                    overflowChunks!.Clear();
                    decHtml!.Feed(ioBuf.AsSpan(0, n), slice =>
                    {
                        if (!slice.IsEmpty) overflowChunks.Add(slice.ToArray());
                    });
                    foreach (var slice in overflowChunks)
                    {
                        overflowLastSampleLen = Math.Min(slice.Length, overflowLastSample.Length);
                        Buffer.BlockCopy(slice, 0, overflowLastSample, 0, overflowLastSampleLen);
                        _ = overflowInspector.ProcessChunk(slice);
                        if (overflowInspector.Tripped)
                        {
                            _logger?.LogWarning("Overflow HTML tail TRIPPED for {Host} — truncating.", host);
                            return false;
                        }
                        if (overflowInspector.GrayEscalated && !overflowGrayEscalated && _pipeline is not null)
                        {
                            overflowGrayEscalated = true;
                            using var lateSample = new MemoryStream(slice, 0, Math.Min(slice.Length, MaxPipelineSampleBytes), writable: false);
                            if (await EscalateToPipelineAsync(requestUrl, lateSample, ct).ConfigureAwait(false))
                            {
                                _logger?.LogWarning("Overflow HTML tail GrayEscalated BLOCK for {Host} — truncating.", host);
                                return false;
                            }
                        }
                        await WriteHttpChunkAsync(browser, slice, ct).ConfigureAwait(false);
                    }
                }
                else
                {
                    if (hasContentLength) remaining -= n;
                    var tailSlice = ioBuf.AsSpan(0, n);
                    overflowLastSampleLen = Math.Min(n, overflowLastSample.Length);
                    Buffer.BlockCopy(ioBuf, 0, overflowLastSample, 0, overflowLastSampleLen);
                    _ = overflowInspector.ProcessChunk(tailSlice);
                    if (overflowInspector.Tripped)
                    {
                        _logger?.LogWarning("Overflow HTML tail TRIPPED for {Host} — truncating.", host);
                        return false;
                    }
                    if (overflowInspector.GrayEscalated && !overflowGrayEscalated && _pipeline is not null)
                    {
                        overflowGrayEscalated = true;
                        using var lateSample = new MemoryStream(ioBuf, 0, Math.Min(n, MaxPipelineSampleBytes), writable: false);
                        if (await EscalateToPipelineAsync(requestUrl, lateSample, ct).ConfigureAwait(false))
                        {
                            _logger?.LogWarning("Overflow HTML tail GrayEscalated BLOCK for {Host} — truncating.", host);
                            return false;
                        }
                    }
                    await WriteHttpChunkAsync(browser, ioBuf.AsMemory(0, n), ct).ConfigureAwait(false);
                }
            }

            _ = overflowInspector.Flush();
            if (overflowInspector.Tripped)
            {
                _logger?.LogWarning("Overflow HTML EOF flush TRIPPED for {Host} — truncating.", host);
                return false;
            }
            if (overflowInspector.GrayEscalated && !overflowGrayEscalated && _pipeline is not null)
            {
                overflowGrayEscalated = true;
                using var eofSample = overflowLastSampleLen > 0
                    ? new MemoryStream(overflowLastSample, 0, overflowLastSampleLen, writable: false)
                    : new MemoryStream(rawHtml.GetBuffer(), 0, (int)Math.Min(rawHtml.Length, MaxPipelineSampleBytes), writable: false);
                if (await EscalateToPipelineAsync(requestUrl, eofSample, ct).ConfigureAwait(false))
                {
                    _logger?.LogWarning("Overflow HTML EOF flush GrayEscalated BLOCK for {Host} — truncating.", host);
                    return false;
                }
            }

            await WriteWithTimeoutAsync(browser, ChunkedTerminatorBytes, ct).ConfigureAwait(false);
            await browser.FlushAsync(ct).ConfigureAwait(false);
            return cleanEnd && (hasContentLength || chunked) && !upstreamWantsClose;
        }

        // Standard streaming HTML path (uncompressed, no DOM mutation required)
        var rewrittenHead = Http11.RewriteResponseHeadersForInspection(headCopy, stripContentEncoding: true);

        using var pipelineSample = _pipeline is not null ? new MemoryStream() : null;
        var dec = chunked ? new ChunkedDecoder() : null;
        long clRemaining = hasContentLength ? contentLength : long.MaxValue;

        byte[] first;
        var nonChunkedEof = false;
        if (chunked)
        {
            first = await DrainDecodedAsync(upstream, dec!, head, headerEnd, bodyInBuf, ioBuf, ct)
                .ConfigureAwait(false);
        }
        else if (bodyInBuf > 0)
        {
            var take = (int)Math.Min(Math.Min(bodyInBuf, IoBufferSize), clRemaining);
            first = head[headerEnd..(headerEnd + take)];
            if (hasContentLength) clRemaining -= take;
        }
        else if (hasContentLength && clRemaining == 0)
        {
            first = Array.Empty<byte>();
            nonChunkedEof = true;
        }
        else
        {
            var toRead = hasContentLength ? (int)Math.Min(IoBufferSize, clRemaining) : IoBufferSize;
            var firstRead = await ReadWithTimeoutAsync(upstream, ioBuf.AsMemory(0, toRead), ct).ConfigureAwait(false);
            if (firstRead > 0)
            {
                first = ioBuf[..firstRead];
                if (hasContentLength) clRemaining -= firstRead;
            }
            else
            {
                first = Array.Empty<byte>();
                nonChunkedEof = true;
            }
        }

        // MED-04 (W12-03 + v3): If no HTTP Content-Type charset and no BOM, prescan up to 2048 bytes across
        // small initial chunks so a <meta charset="windows-1255"> split across chunk boundaries is never missed.
        static bool HasBom(ReadOnlySpan<byte> b) =>
            (b.Length >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF) ||
            (b.Length >= 2 && ((b[0] == 0xFF && b[1] == 0xFE) || (b[0] == 0xFE && b[1] == 0xFF)));

        if (!Http11.TryGetContentTypeCharset(headCopy, out _) && !HasBom(first) && first.Length < 2048 && !nonChunkedEof)
        {
            var initialEnc = Http11.DetectHtmlEncoding(headCopy, first);
            bool foundNonUtf8 = initialEnc.CodePage != Encoding.UTF8.CodePage;
            bool seenHeadClose = Encoding.Latin1.GetString(first).IndexOf("</head>", StringComparison.OrdinalIgnoreCase) >= 0;

            if (!foundNonUtf8 && !seenHeadClose && (chunked ? !dec!.Done : clRemaining > 0))
            {
                using var prescan = new MemoryStream(Math.Max(first.Length, 2048));
                prescan.Write(first, 0, first.Length);
                var prescanChunks = chunked ? new List<byte[]>() : null;

                while (prescan.Length < 2048 && !nonChunkedEof && (chunked ? !dec!.Done : clRemaining > 0))
                {
                    if (chunked)
                    {
                        var n = await ReadWithTimeoutAsync(upstream, ioBuf.AsMemory(0, IoBufferSize), ct).ConfigureAwait(false);
                        if (n == 0) { nonChunkedEof = true; break; }
                        prescanChunks!.Clear();
                        dec!.Feed(ioBuf.AsSpan(0, n), c => prescanChunks.Add(c.ToArray()));
                        foreach (var c in prescanChunks)
                            prescan.Write(c, 0, c.Length);
                    }
                    else
                    {
                        var toRead = hasContentLength ? (int)Math.Min(IoBufferSize, clRemaining) : IoBufferSize;
                        var n = await ReadWithTimeoutAsync(upstream, ioBuf.AsMemory(0, toRead), ct).ConfigureAwait(false);
                        if (n == 0) { nonChunkedEof = true; break; }
                        if (hasContentLength) clRemaining -= n;
                        prescan.Write(ioBuf, 0, n);
                    }

                    var curSpan = prescan.GetBuffer().AsSpan(0, (int)prescan.Length);
                    if (HasBom(curSpan)) break;
                    if (Http11.DetectHtmlEncoding(headCopy, curSpan).CodePage != Encoding.UTF8.CodePage) break;
                    if (Encoding.Latin1.GetString(curSpan).IndexOf("</head>", StringComparison.OrdinalIgnoreCase) >= 0) break;
                }

                first = prescan.ToArray();
            }
        }

        var streamEnc = Http11.DetectHtmlEncoding(headCopy, first);
        var inspector = new HtmlBodyInspector(_scoring, new StreamingRewriter(null), bodyEncoding: streamEnc);

        AppendPipelineSample(pipelineSample, first);
        var processed = inspector.ProcessChunk(first);

        if (inspector.Tripped)
        {
            await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
            return false;
        }

        // What/How/Why (SCR-20261222-05, HIGH-01):
        // - What: Triggers EscalateToPipelineAsync on late-chunk and EOF GrayEscalated transitions in
        //   streaming HTML (previously only checked after chunk 1).
        // - How: Tracks grayEscalatedHandled and evaluates EscalateToPipelineAsync with the triggering
        //   chunk payload whenever inspector.GrayEscalated flips true in any subsequent chunk or Flush().
        // - Why: Prevents harmful gray-band text appearing after chunk 1 from bypassing DictaBERT/pipeline.
        bool grayEscalatedHandled = false;
        if (inspector.GrayEscalated && _pipeline is not null && pipelineSample is { Length: > 0 })
        {
            grayEscalatedHandled = true;
            if (await EscalateToPipelineAsync(requestUrl, pipelineSample, ct).ConfigureAwait(false))
            {
                await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                return false;
            }
        }

        await WriteWithTimeoutAsync(browser, rewrittenHead, ct).ConfigureAwait(false);
        if (processed.Length > 0)
            await WriteWithTimeoutAsync(browser, processed, ct).ConfigureAwait(false);

        if (!chunked && bodyInBuf > first.Length && clRemaining > 0)
        {
            var remStart = headerEnd + first.Length;
            var remLen = (int)Math.Min(bodyInBuf - first.Length, clRemaining);
            var remSlice = head.AsSpan(remStart, remLen);
            if (hasContentLength) clRemaining -= remLen;
            AppendPipelineSample(pipelineSample, remSlice);
            var remProcessed = inspector.ProcessChunk(remSlice);
            if (inspector.Tripped)
            {
                _logger?.LogWarning("Mid-stream verdict trip for {Host} — truncating.", host);
                return false;
            }
            if (inspector.GrayEscalated && !grayEscalatedHandled && _pipeline is not null)
            {
                grayEscalatedHandled = true;
                using var lateSample = new MemoryStream(head, remStart, Math.Min(remLen, MaxPipelineSampleBytes), writable: false);
                if (await EscalateToPipelineAsync(requestUrl, lateSample, ct).ConfigureAwait(false))
                {
                    _logger?.LogWarning("Mid-stream GrayEscalated BLOCK for {Host} — truncating.", host);
                    return false;
                }
            }
            if (remProcessed.Length > 0)
                await WriteWithTimeoutAsync(browser, remProcessed, ct).ConfigureAwait(false);
        }

        var emittedChunks = chunked ? new List<byte[]>() : null;
        while (!nonChunkedEof && !inspector.Tripped && (dec is null ? clRemaining > 0 : !dec.Done))
        {
            var toRead = (!chunked && hasContentLength) ? (int)Math.Min(IoBufferSize, clRemaining) : IoBufferSize;
            var n = await ReadWithTimeoutAsync(upstream, ioBuf.AsMemory(0, toRead), ct).ConfigureAwait(false);
            if (n <= 0) break;

            if (chunked)
            {
                emittedChunks!.Clear();
                dec!.Feed(ioBuf.AsSpan(0, n), slice =>
                {
                    if (!slice.IsEmpty)
                        emittedChunks.Add(slice.ToArray());
                });

                foreach (var decodedSlice in emittedChunks)
                {
                    AppendPipelineSample(pipelineSample, decodedSlice);
                    var piece = inspector.ProcessChunk(decodedSlice);
                    if (inspector.Tripped)
                    {
                        _logger?.LogWarning("Mid-stream chunked verdict trip for {Host} — truncating.", host);
                        return false;
                    }
                    if (inspector.GrayEscalated && !grayEscalatedHandled && _pipeline is not null)
                    {
                        grayEscalatedHandled = true;
                        using var lateSample = new MemoryStream(decodedSlice, 0, Math.Min(decodedSlice.Length, MaxPipelineSampleBytes), writable: false);
                        if (await EscalateToPipelineAsync(requestUrl, lateSample, ct).ConfigureAwait(false))
                        {
                            _logger?.LogWarning("Mid-stream chunked GrayEscalated BLOCK for {Host} — truncating.", host);
                            return false;
                        }
                    }
                    if (piece.Length > 0)
                        await WriteWithTimeoutAsync(browser, piece, ct).ConfigureAwait(false);
                }

                if (dec.Done) break;
            }
            else
            {
                if (hasContentLength) clRemaining -= n;
                var rawSlice = ioBuf.AsSpan(0, n);
                AppendPipelineSample(pipelineSample, rawSlice);
                var piece = inspector.ProcessChunk(rawSlice);
                if (inspector.Tripped)
                {
                    _logger?.LogWarning("Mid-stream verdict trip for {Host} — truncating.", host);
                    return false;
                }
                if (inspector.GrayEscalated && !grayEscalatedHandled && _pipeline is not null)
                {
                    grayEscalatedHandled = true;
                    using var lateSample = new MemoryStream(ioBuf, 0, Math.Min(n, MaxPipelineSampleBytes), writable: false);
                    if (await EscalateToPipelineAsync(requestUrl, lateSample, ct).ConfigureAwait(false))
                    {
                        _logger?.LogWarning("Mid-stream GrayEscalated BLOCK for {Host} — truncating.", host);
                        return false;
                    }
                }
                if (piece.Length > 0)
                    await WriteWithTimeoutAsync(browser, piece, ct).ConfigureAwait(false);
            }
        }

        var tail = inspector.Flush();
        if (inspector.Tripped)
        {
            _logger?.LogWarning("EOF verdict trip for {Host} — truncating.", host);
            return false;
        }
        if (inspector.GrayEscalated && !grayEscalatedHandled && _pipeline is not null && pipelineSample is { Length: > 0 })
        {
            grayEscalatedHandled = true;
            if (await EscalateToPipelineAsync(requestUrl, pipelineSample, ct).ConfigureAwait(false))
            {
                _logger?.LogWarning("EOF flush GrayEscalated BLOCK for {Host} — truncating.", host);
                return false;
            }
        }
        if (tail.Length > 0)
            await WriteWithTimeoutAsync(browser, tail, ct).ConfigureAwait(false);

        // BUG-07 fix: removed dead duplicate EscalateToPipelineAsync call at EOF whose result was discarded.
        await browser.FlushAsync(ct).ConfigureAwait(false);
        return false;
        }
        finally
        {
            if (sniffReplayUpstream is not null)
                sniffReplayUpstream.Dispose();
        }
    }

    private static bool HasActiveDomPolicy(in DomElementPolicy dom) =>
        dom.ImageAction != DomElementAction.Allow ||
        dom.VideoAction != DomElementAction.Allow ||
        dom.VideoIframeAction != DomElementAction.Allow ||
        dom.SvgAction != DomElementAction.Allow ||
        dom.CanvasAction != DomElementAction.Allow ||
        dom.CssBackgroundImageAction != DomElementAction.Allow;

    /// <summary>
    /// BUG-01 fix: Video response inspection via MagenInspectV3Bridge over a bounded 256 KB probe window.
    /// </summary>
    private static bool PrepareVideoKeyframePacket(
        ReadOnlySpan<byte> span,
        ref byte[]? activeExtradata,
        ref ushort activeCodecTag,
        CancellationToken ct,
        out byte[]? keyframePacket,
        out ushort extradataLength)
    {
        if (VideoStreamExtractor.TryExtractMp4CodecExtradata(span, out var parsedExtradata, out var parsedCodec))
        {
            activeExtradata = parsedExtradata;
            activeCodecTag = parsedCodec;
        }

        byte[]? extractedFrameBytes = null;
        // LOW-03 (SCR-20261226-21): Honor configured VideoExtractorOptions instead of hardcoded parameterless ctor.
        using (var extractorResult = new VideoStreamExtractor(_videoExtractorOptions).ExtractFromSpan(span, ct))
        {
            if (!string.IsNullOrEmpty(extractorResult.Metadata.VideoCodec))
            {
                activeCodecTag = VideoStreamExtractor.ResolveCodecTag(extractorResult.Metadata.VideoCodec, activeCodecTag);
            }

            for (int fi = 0; fi < extractorResult.Frames.Count; fi++)
            {
                var f = extractorResult.Frames[fi];
                if (f.RequiresSandboxKeyframeDecode &&
                    !f.KeyframeMetadataMemory.IsEmpty &&
                    !f.Descriptor.SourceTag.StartsWith("hls-segment-uri", StringComparison.Ordinal) &&
                    !f.Descriptor.SourceTag.StartsWith("dash-segment-uri", StringComparison.Ordinal))
                {
                    extractedFrameBytes = f.KeyframeMetadataMemory.ToArray();
                    break;
                }
            }
        }

        ReadOnlySpan<byte> keyframeSource = extractedFrameBytes is not null
            ? extractedFrameBytes.AsSpan()
            : span;

        return VideoStreamExtractor.TryExtractCompressedKeyframePacket(
            keyframeSource,
            activeExtradata is not null ? activeExtradata.AsSpan() : ReadOnlySpan<byte>.Empty,
            activeCodecTag,
            out keyframePacket,
            out extradataLength);
    }

    internal static string CanonicalizeVideoSessionKey(string host, string requestUrl)
    {
        string normalizedHost = (host ?? string.Empty).Trim().ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(requestUrl))
            return normalizedHost;

        string target = requestUrl.Trim();
        string pathAndQuery = target;

        if (Uri.TryCreate(target, UriKind.Absolute, out Uri? absUri))
        {
            if (string.IsNullOrEmpty(normalizedHost))
                normalizedHost = absUri.Authority.ToLowerInvariant();
            pathAndQuery = absUri.PathAndQuery;
        }

        int qIdx = pathAndQuery.IndexOf('?');
        if (qIdx < 0)
        {
            return string.IsNullOrEmpty(normalizedHost)
                ? pathAndQuery
                : $"{normalizedHost}{pathAndQuery}";
        }

        string path = pathAndQuery.Substring(0, qIdx);
        string query = pathAndQuery.Substring(qIdx + 1);
        int fragIdx = query.IndexOf('#');
        if (fragIdx >= 0) query = query.Substring(0, fragIdx);

        // Preserve identity query parameters (e.g. id, itag, v, mime) and strip ONLY volatile range/streaming params (range, rn, rbuf)
        var keptParams = new List<string>();
        foreach (string part in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eqIdx = part.IndexOf('=');
            string key = eqIdx >= 0 ? part.Substring(0, eqIdx) : part;
            if (key.Equals("range", StringComparison.OrdinalIgnoreCase) ||
                key.Equals("rn", StringComparison.OrdinalIgnoreCase) ||
                key.Equals("rbuf", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            keptParams.Add(part);
        }

        keptParams.Sort(StringComparer.OrdinalIgnoreCase);
        string prefix = string.IsNullOrEmpty(normalizedHost) ? path : $"{normalizedHost}{path}";
        return keptParams.Count > 0 ? $"{prefix}?{string.Join('&', keptParams)}" : prefix;
    }

    /// <summary>
    /// What/How/Why (SCR-20261222-11, MED-05):
    /// Decodes chunked framing (including split/multi-chunk prefixes) and decompresses gzip/deflate/br
    /// prefixes before invoking Http11.SniffMagicMediaKind, and also detects HTML signatures under
    /// text/plain or missing Content-Type so obfuscated HTML pages cannot bypass filtering.
    /// </summary>
    internal static SniffedMediaKind SniffPayloadWithFramingAndEncoding(
        ReadOnlySpan<byte> rawBody,
        HttpFramingKind framingKind,
        string? contentEncoding,
        out bool isSniffedHtml)
    {
        isSniffedHtml = false;
        if (rawBody.IsEmpty)
            return SniffedMediaKind.None;

        ReadOnlySpan<byte> unchunked = rawBody;
        if (framingKind == HttpFramingKind.Chunked)
        {
            using var ms = new MemoryStream(Math.Min(rawBody.Length, 1024));
            var dec = new ChunkedDecoder();
            try
            {
                dec.Feed(rawBody, slice =>
                {
                    if (!slice.IsEmpty && ms.Length < 1024)
                    {
                        int take = (int)Math.Min(slice.Length, 1024 - ms.Length);
                        ms.Write(slice[..take]);
                    }
                }, out _);
            }
            catch
            {
                // Partial/truncated chunk boundary — inspect whatever decoded bytes we extracted.
            }
            if (ms.Length > 0)
                unchunked = ms.GetBuffer().AsSpan(0, (int)ms.Length);
            else
            {
                int crlf = rawBody.IndexOf("\r\n"u8);
                if (crlf > 0 && crlf + 2 < rawBody.Length)
                    unchunked = rawBody[(crlf + 2)..];
            }
        }

        ReadOnlySpan<byte> decoded = unchunked;
        if (!string.IsNullOrWhiteSpace(contentEncoding) &&
            !contentEncoding.Equals("identity", StringComparison.OrdinalIgnoreCase))
        {
            var decompressed = TryDecompressPrefixBestEffort(unchunked, contentEncoding, maxBytes: 512);
            if (decompressed is { Length: > 0 })
                decoded = decompressed;
        }

        var mediaKind = Http11.SniffMagicMediaKind(decoded);
        if (mediaKind != SniffedMediaKind.None)
            return mediaKind;

        isSniffedHtml = SniffHtmlMagic(decoded);
        return SniffedMediaKind.None;
    }

    private static byte[]? TryDecompressPrefixBestEffort(ReadOnlySpan<byte> compressed, string contentEncoding, int maxBytes)
    {
        if (compressed.IsEmpty) return null;
        // What/How/Why (SCR-20261222-11 v2, MED-05):
        // Peel chained Content-Encoding tokens in reverse application order (e.g., "gzip, br" -> br then gzip),
        // capped at 4 layers and maxBytes per layer to prevent decompression bombs while closing multi-encoding bypasses.
        var tokens = contentEncoding.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (tokens.Length == 0) return null;

        byte[] current = compressed.ToArray();
        bool anyDecoded = false;
        int layers = 0;
        for (int idx = tokens.Length - 1; idx >= 0 && layers < 4; idx--)
        {
            var enc = tokens[idx].ToLowerInvariant();
            if (enc == "identity") continue;
            layers++;
            try
            {
                using var input = new MemoryStream(current, writable: false);
                Stream? decomp = enc switch
                {
                    "gzip" or "x-gzip" => new GZipStream(input, CompressionMode.Decompress, leaveOpen: true),
                    "deflate" => new DeflateStream(input, CompressionMode.Decompress, leaveOpen: true),
                    "br" => new BrotliStream(input, CompressionMode.Decompress, leaveOpen: true),
                    _ => null
                };
                if (decomp is null) return anyDecoded ? current : null;
                using (decomp)
                {
                    var outBuf = new byte[maxBytes];
                    int total = 0;
                    try
                    {
                        while (total < maxBytes)
                        {
                            int n = decomp.Read(outBuf, total, maxBytes - total);
                            if (n <= 0) break;
                            total += n;
                        }
                    }
                    catch
                    {
                        // Truncated prefix stream is expected when sniffing only the first 512 bytes.
                    }
                    if (total <= 0) return anyDecoded ? current : null;
                    current = outBuf[..total];
                    anyDecoded = true;
                }
            }
            catch
            {
                return anyDecoded ? current : null;
            }
        }
        return anyDecoded ? current : null;
    }

    internal static bool SniffHtmlMagic(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 4)
            return false;
        var s = payload;
        if (s.Length >= 3 && s[0] == 0xEF && s[1] == 0xBB && s[2] == 0xBF)
            s = s[3..];

        // Skip leading whitespace and up to 8 leading HTML comments (<!-- ... -->) to prevent comment-prefix bypasses.
        for (int commentSkip = 0; commentSkip < 8; commentSkip++)
        {
            int i = 0;
            while (i < s.Length && (s[i] == (byte)' ' || s[i] == (byte)'	' || s[i] == 13 || s[i] == 10))
                i++;
            s = s[i..];
            if (s.Length >= 7 && s[0] == (byte)'<' && s[1] == (byte)'!' && s[2] == (byte)'-' && s[3] == (byte)'-')
            {
                int endIdx = s[4..].IndexOf("-->"u8);
                if (endIdx < 0) return false;
                s = s[(4 + endIdx + 3)..];
                continue;
            }
            break;
        }

        if (s.Length < 4 || s[0] != (byte)'<')
            return false;

        return Http11.StartsWithIgnoreCase(s, "<!doctype html"u8) ||
               Http11.StartsWithIgnoreCase(s, "<html"u8) ||
               Http11.StartsWithIgnoreCase(s, "<head"u8) ||
               Http11.StartsWithIgnoreCase(s, "<body"u8) ||
               Http11.StartsWithIgnoreCase(s, "<script"u8) ||
               Http11.StartsWithIgnoreCase(s, "<iframe"u8) ||
               Http11.StartsWithIgnoreCase(s, "<title"u8) ||
               Http11.StartsWithIgnoreCase(s, "<meta"u8) ||
               Http11.StartsWithIgnoreCase(s, "<div"u8) ||
               Http11.StartsWithIgnoreCase(s, "<svg"u8) ||
               Http11.StartsWithIgnoreCase(s, "<style"u8) ||
               Http11.StartsWithIgnoreCase(s, "<form"u8) ||
               Http11.StartsWithIgnoreCase(s, "<img"u8);
    }

    private async Task<bool> RelayVideoResponseAsync(
        string host, Stream browser, Stream upstream, byte[] headCopy,
        byte[] head, int headerEnd, int bodyInBuf,
        HttpFramingResult respFraming, byte[] ioBuf, CancellationToken ct,
        string requestUrl = "", int statusCode = 200)
    {
        int maxVideoProbe = 256 * 1024;
        bool chunked = respFraming.Kind == HttpFramingKind.Chunked;
        bool hasCl = respFraming.Kind == HttpFramingKind.ContentLength;
        long remaining = hasCl ? respFraming.ContentLength : long.MaxValue;

        var snap = _policyProvider?.Invoke();
        int activeIntensityInt = (int)Math.Clamp(Math.Round(snap?.Intensity ?? 50.0), 0, 100);
        string canonicalVideoUrl = CanonicalizeVideoSessionKey(host, requestUrl);
        bool isHttp206 = statusCode == 206;
        long rangeStartByte = 0;
        if (isHttp206)
            Http11.TryParseContentRangeStart(headCopy, out rangeStartByte);

        // [R2-P0-06] HTTP 206 Partial Content session cache check BEFORE reading/forwarding upstream bytes.
        var cachedState = _videoSessionCache.GetState(canonicalVideoUrl, out byte[]? cachedExtradata, out int cachedIntensity);
        bool requiresHttp206ProbeOrFailClosed = _videoSessionCache.ShouldFailClosedOrProbeHttp206(
            canonicalVideoUrl, rangeStartByte, activeIntensityInt, out bool immediateBlock);

        if (immediateBlock)
        {
            _logger?.LogWarning("VideoResourceSessionCache BLOCK (0.01ms) for HTTP {Status} {Url}.", statusCode, canonicalVideoUrl);
            await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
            return false;
        }

        using var probeWire = new MemoryStream();
        var dec = chunked ? new ChunkedDecoder() : null;
        using var probeDecoded = chunked ? new MemoryStream() : null;
        var chunkedKeepAlive = true;

        void FeedSeg(ReadOnlySpan<byte> seg)
        {
            if (chunked)
            {
                dec!.Feed(seg, s => { if (!s.IsEmpty) probeDecoded!.Write(s); }, out int consumed);
                if (consumed > 0) probeWire.Write(seg.Slice(0, consumed));
                if (dec.Done && consumed < seg.Length) chunkedKeepAlive = false;
            }
            else
            {
                probeWire.Write(seg);
            }
        }

        if (bodyInBuf > 0)
        {
            int take = hasCl ? (int)Math.Min(bodyInBuf, remaining) : bodyInBuf;
            FeedSeg(head.AsSpan(headerEnd, take));
            if (hasCl) remaining -= take;
        }

        ushort activeCodecTag = 1;
        byte[]? activeExtradata = cachedExtradata;
        bool isTextManifest = false;

        // What/How/Why (SCR-20261222-07, HIGH-71): re-probe if Clean was recorded at a lower intensity than active.
        if (cachedState != VideoResourceSessionCache.VideoVerdictState.Clean || cachedIntensity < activeIntensityInt)
        {
            bool probeEofReached = false;
            while (probeWire.Length < maxVideoProbe && (chunked ? !dec!.Done : remaining > 0))
            {
                int toRead = hasCl ? (int)Math.Min(IoBufferSize, remaining) : IoBufferSize;
                int n = await ReadWithTimeoutAsync(upstream, ioBuf.AsMemory(0, toRead), ct).ConfigureAwait(false);
                if (n <= 0) { probeEofReached = true; break; }
                FeedSeg(ioBuf.AsSpan(0, n));
                if (hasCl) remaining -= n;
            }
            if (probeEofReached && ((hasCl && remaining > 0) || (chunked && !dec!.Done)))
            {
                _logger?.LogWarning("Premature upstream EOF during video probe for {Host} — fail-closed.", host);
                return false;
            }

            var inspectStream = chunked ? probeDecoded! : probeWire;
            var rawProbeMem = inspectStream.GetBuffer().AsMemory(0, (int)inspectStream.Length);
            ReadOnlyMemory<byte> probeMem = rawProbeMem;

            // What/How/Why (SCR-20261222-05, HIGH-01):
            // - What: Decompresses HTTP Content-Encoding (gzip/br/deflate) on video and HLS/DASH manifests
            //   before format sniffing, MagenInspectV3Bridge scanning, and keyframe extraction.
            // - How: Uses TryDecompressPrefix (bounded at 4x maxVideoProbe) so both complete compressed
            //   .m3u8/.mpd manifests and truncated compressed binary prefixes decompress safely; fails closed on error.
            // - Why: Previously RelayVideoResponseAsync ignored Content-Encoding, allowing compressed HLS/DASH
            //   manifests to bypass format detection and video inspection completely.
            if (Http11.TryGetContentEncoding(headCopy, out var videoEncoding))
            {
                bool isTruncatedProbe = chunked ? !dec!.Done : remaining > 0;
                if (!TryDecompressPrefix(rawProbeMem.Span, videoEncoding, maxVideoProbe * 4, isTruncatedProbe, out byte[] decompressedProbe))
                {
                    _logger?.LogWarning("Video Content-Encoding ({Enc}) decompression failed for {Host} — fail-closed.", videoEncoding, host);
                    await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                    return false;
                }
                probeMem = decompressedProbe.AsMemory();
            }

            VideoContainerFormat detectedFormat = VideoStreamExtractor.SniffFormat(probeMem.Span, contentType: null, urlPath: requestUrl);
            isTextManifest = detectedFormat is VideoContainerFormat.HlsPlaylist or VideoContainerFormat.DashManifest;
            // What/How/Why (SCR-20261222-05, HIGH-01 / Shabbat Council Hardening):
            // Never allow a truncated compressed text manifest (HLS/DASH) that hit the 4x probe cap to stream uninspected.
            bool looksLikeManifest = isTextManifest
                || requestUrl.Contains(".m3u8", StringComparison.OrdinalIgnoreCase)
                || requestUrl.Contains(".mpd", StringComparison.OrdinalIgnoreCase);
            if (looksLikeManifest && Http11.TryGetContentEncoding(headCopy, out _) && probeMem.Length >= maxVideoProbe * 4 && (chunked ? !dec!.Done : remaining > 0))
            {
                _logger?.LogWarning("Compressed text video manifest exceeded probe cap for {Host} — fail-closed.", host);
                await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                return false;
            }

            // Stage 1: Container & thumbnail scan via MagenInspectV3Bridge
            if (_videoBridgeFactory is not null)
            {
                try
                {
                    using var bridge = _videoBridgeFactory();
                    var report = bridge.ScanBufferedSpan(probeMem.Span, snap?.Intensity, ct);
                    if (report.Decision == VideoScanDecision.Block)
                    {
                        _videoSessionCache.Record(canonicalVideoUrl, VideoResourceSessionCache.VideoVerdictState.Blocked, cachedExtradata, activeIntensityInt);
                        _logger?.LogWarning("Video V3Bridge BLOCK for {Host}: {Reason}", host, report.Reason);
                        await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                        return false;
                    }
                }
                catch (OperationCanceledException) { throw; }
                catch (Exception ex)
                {
                    if (snap?.Ai.DenyBiasOnGrayZone == true || (isHttp206 && requiresHttp206ProbeOrFailClosed))
                    {
                        _videoSessionCache.Record(canonicalVideoUrl, VideoResourceSessionCache.VideoVerdictState.Blocked, cachedExtradata, activeIntensityInt);
                        _logger?.LogWarning(ex, "Video probe failed for {Host}; blocking under DenyBiasOnGrayZone.", host);
                        await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                        return false;
                    }
                    _logger?.LogWarning(ex, "Video probe failed for {Host}; continuing to sandbox keyframe check.", host);
                }
            }

            // Stage 2 ([R2-P0-06]): Extract clean VideoStreamExtractor keyframe + exact codecTag (1=H264, 2=HEVC, 3=VP8, 4=VP9, 5=AV1).
            // Never forward M3U8/MPD text manifests to the Media Foundation binary video decoder!
            if (!isTextManifest)
            {
                bool hasKeyframePacket = PrepareVideoKeyframePacket(
                    probeMem.Span,
                    ref activeExtradata,
                    ref activeCodecTag,
                    ct,
                    out byte[]? keyframePacket,
                    out ushort extradataLength);

                // What/How/Why (SCR-20261222-05, CRIT-14 / Shabbat Council Hardening):
                // Parity with image escalation: when _aiChannel is null on a video keyframe, track error and fail closed on DenyBiasOnGrayZone.
                if (hasKeyframePacket && keyframePacket is not null && _aiChannel is null)
                {
                    Interlocked.Increment(ref _aiChannelNullErrors);
                    _counters?.IncrementAiTimeout();
                    if (snap?.Ai.DenyBiasOnGrayZone == true)
                    {
                        _logger?.LogWarning("Video keyframe AI channel unavailable for {Host} with DenyBiasOnGrayZone — fail-closed.", host);
                        await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                        return false;
                    }
                }
                else if (hasKeyframePacket && keyframePacket is not null && _aiChannel is not null)
                {
                    try
                    {
                        double domainPrior = ResolveDomainReputationPrior(host);
                        var signalCtx = StageSignalContext.FromSnapshot(snap, domainReputationPrior: domainPrior);
                        var fusion = PipelinePriorFusion.FuseLogOdds(in signalCtx, snap);
                        float priorLogOdds = (float)PipelinePriorFusion.Logit(Math.Clamp(fusion.FusedProbability, 0.01, 0.99));
                        float effectiveThreshold = (float)Math.Clamp(fusion.EffectiveThreshold, 0.05, 0.95);

                        var aiVerdict = await _aiChannel.InferVideoKeyframeAsync(
                            Guid.NewGuid(),
                            keyframePacket,
                            activeCodecTag,
                            extradataLength,
                            ct,
                            priorLogOdds,
                            effectiveThreshold,
                            activeIntensityInt).ConfigureAwait(false);

                        if (aiVerdict is { } v && (v.Directive == ActionDirective.BlockConnection || v.ProbabilityScore >= fusion.EffectiveThreshold))
                        {
                            _videoSessionCache.Record(canonicalVideoUrl, VideoResourceSessionCache.VideoVerdictState.Blocked, activeExtradata, activeIntensityInt);
                            _logger?.LogWarning("Video AI Keyframe BLOCK for {Host} (codecTag={Codec}, score={Score:F2}).", host, activeCodecTag, v.ProbabilityScore);
                            await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                            return false;
                        }

                        if (aiVerdict is not null)
                        {
                            _videoSessionCache.Record(canonicalVideoUrl, VideoResourceSessionCache.VideoVerdictState.Clean, activeExtradata, activeIntensityInt);
                        }
                        else if (snap?.Ai.DenyBiasOnGrayZone == true || (isHttp206 && requiresHttp206ProbeOrFailClosed))
                        {
                            _logger?.LogWarning("Video AI Keyframe worker unavailable for {Host} (HTTP {Status}) — fail-closed.", host, statusCode);
                            await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                            return false;
                        }
                    }
                    catch (OperationCanceledException) { throw; }
                    catch (Exception ex)
                    {
                        if (snap?.Ai.DenyBiasOnGrayZone == true || (isHttp206 && requiresHttp206ProbeOrFailClosed))
                        {
                            _logger?.LogWarning(ex, "Video AI Keyframe inspection errored for {Host} — fail-closed.", host);
                            await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                            return false;
                        }
                    }
                }
                else if (isHttp206 && rangeStartByte > 0 && requiresHttp206ProbeOrFailClosed)
                {
                    // [R2-P0-06] Close HTTP 206 mid-stream seek / moov-at-end bypass: never release unverified mid-stream range!
                    _logger?.LogWarning(
                        "Blocked unverified HTTP 206 mid-stream video seek (rangeStart={Start}) for {Url} (intensity={Int}).",
                        rangeStartByte, canonicalVideoUrl, activeIntensityInt);
                    await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                    return false;
                }
            }
        }

        await WriteWithTimeoutAsync(browser, headCopy, ct).ConfigureAwait(false);
        if (probeWire.Length > 0)
            await WriteWithTimeoutAsync(browser, probeWire.GetBuffer().AsMemory(0, (int)probeWire.Length), ct).ConfigureAwait(false);

        // Periodic Mid-Stream Re-Probe to close Splice Attacks (benign intro spliced with harmful mid-stream content)
        const long MidStreamReprobeIntervalBytes = 1024L * 1024L;
        const int MidStreamReprobeWindowBytes = 64 * 1024;
        bool enableMidStreamReprobe = !isTextManifest && _aiChannel is not null && activeIntensityInt >= 36;
        long bytesRelayedSinceReprobe = 0;
        using var reprobeBuf = enableMidStreamReprobe ? new MemoryStream(MidStreamReprobeWindowBytes) : null;

        while (chunked ? !dec!.Done : remaining > 0)
        {
            int toRead = hasCl ? (int)Math.Min(IoBufferSize, remaining) : IoBufferSize;
            int n = await ReadWithTimeoutAsync(upstream, ioBuf.AsMemory(0, toRead), ct).ConfigureAwait(false);
            if (n <= 0) { await browser.FlushAsync(ct).ConfigureAwait(false); return false; }
            int toWrite = n;
            if (chunked)
            {
                dec!.Feed(ioBuf.AsSpan(0, n), slice =>
                {
                    if (enableMidStreamReprobe && !slice.IsEmpty)
                    {
                        bytesRelayedSinceReprobe += slice.Length;
                        if (bytesRelayedSinceReprobe >= MidStreamReprobeIntervalBytes && reprobeBuf!.Length < MidStreamReprobeWindowBytes)
                        {
                            int cap = (int)Math.Min(slice.Length, MidStreamReprobeWindowBytes - reprobeBuf.Length);
                            if (cap > 0) reprobeBuf.Write(slice.Slice(0, cap));
                        }
                    }
                }, out int consumed);
                toWrite = consumed;
                if (dec.Done && consumed < n) chunkedKeepAlive = false;
            }
            else
            {
                if (hasCl) remaining -= n;
                if (enableMidStreamReprobe && toWrite > 0)
                {
                    bytesRelayedSinceReprobe += toWrite;
                    if (bytesRelayedSinceReprobe >= MidStreamReprobeIntervalBytes && reprobeBuf!.Length < MidStreamReprobeWindowBytes)
                    {
                        int cap = (int)Math.Min(toWrite, MidStreamReprobeWindowBytes - reprobeBuf.Length);
                        if (cap > 0) reprobeBuf.Write(ioBuf, 0, cap);
                    }
                }
            }

            if (enableMidStreamReprobe && reprobeBuf!.Length >= 16 * 1024)
            {
                ReadOnlySpan<byte> midSpan = reprobeBuf.GetBuffer().AsSpan(0, (int)reprobeBuf.Length);
                if (VideoStreamExtractor.TryExtractCompressedKeyframePacket(
                        midSpan,
                        activeExtradata is not null ? activeExtradata.AsSpan() : ReadOnlySpan<byte>.Empty,
                        activeCodecTag,
                        out byte[]? midKeyframePacket,
                        out ushort midExtraLen) &&
                    midKeyframePacket is not null)
                {
                    try
                    {
                        double domainPrior = ResolveDomainReputationPrior(host);
                        var signalCtx = StageSignalContext.FromSnapshot(snap, domainReputationPrior: domainPrior);
                        var fusion = PipelinePriorFusion.FuseLogOdds(in signalCtx, snap);
                        float priorLogOdds = (float)PipelinePriorFusion.Logit(Math.Clamp(fusion.FusedProbability, 0.01, 0.99));
                        float effectiveThreshold = (float)Math.Clamp(fusion.EffectiveThreshold, 0.05, 0.95);

                        var midVerdict = await _aiChannel!.InferVideoKeyframeAsync(
                            Guid.NewGuid(),
                            midKeyframePacket,
                            activeCodecTag,
                            midExtraLen,
                            ct,
                            priorLogOdds,
                            effectiveThreshold,
                            activeIntensityInt).ConfigureAwait(false);

                        if (midVerdict is { } mv && (mv.Directive == ActionDirective.BlockConnection || mv.ProbabilityScore >= fusion.EffectiveThreshold))
                        {
                            _videoSessionCache.Record(canonicalVideoUrl, VideoResourceSessionCache.VideoVerdictState.Blocked, activeExtradata, activeIntensityInt);
                            _logger?.LogWarning("Video Mid-Stream Re-Probe BLOCK (Splice Attack) for {Host} (score={Score:F2}).", host, mv.ProbabilityScore);
                            await browser.FlushAsync(ct).ConfigureAwait(false);
                            return false;
                        }
                    }
                    catch (OperationCanceledException) { throw; }
                    catch (Exception ex)
                    {
                        _logger?.LogWarning(ex, "Video Mid-Stream Re-Probe failed for {Host}.", host);
                    }
                }

                bytesRelayedSinceReprobe = 0;
                reprobeBuf.SetLength(0);
            }

            if (toWrite > 0)
                await WriteWithTimeoutAsync(browser, ioBuf.AsMemory(0, toWrite), ct).ConfigureAwait(false);
        }

        await browser.FlushAsync(ct).ConfigureAwait(false);
        return hasCl || (chunked && chunkedKeepAlive);
    }

    /// <summary>
    /// BUG-01 + BUG-04 + BUG-11 + PERF-01 fix:
    /// - Single MemoryStream when !chunked (eliminates 8 MB double buffer).
    /// - Respects Content-Length / ChunkedDecoder.Done (eliminates 30s EOF hang).
    /// - Single SkiaSharp 64x64 decode shared by ImagePhashChannel + PixelHeuristicsEngine.
    /// - Actually blocks on PixelVerdictAction.Block and fuses Gray via StageSignalContext/PipelinePriorFusion.
    /// </summary>
    private static async Task WriteHttpChunkAsync(Stream dst, ReadOnlyMemory<byte> payload, CancellationToken ct)
    {
        if (payload.IsEmpty) return;
        var headerBytes = Encoding.ASCII.GetBytes($"{payload.Length:X}\r\n");
        await WriteWithTimeoutAsync(dst, headerBytes, ct).ConfigureAwait(false);
        await WriteWithTimeoutAsync(dst, payload, ct).ConfigureAwait(false);
        await WriteWithTimeoutAsync(dst, "\r\n"u8.ToArray(), ct).ConfigureAwait(false);
    }

    private static string StripAsciiControlCharsIfPresent(string input)
    {
        bool hasCtrl = false;
        for (int i = 0; i < input.Length; i++)
        {
            if (input[i] < 0x20) { hasCtrl = true; break; }
        }
        if (!hasCtrl) return input;
        var sb = new StringBuilder(input.Length);
        for (int i = 0; i < input.Length; i++)
        {
            char c = input[i];
            if (c >= 0x20) sb.Append(c);
        }
        return sb.ToString();
    }

    /// <summary>
    /// Scans only XML opening tags (skipping comments and text nodes) for inline event handlers (on*=)
    /// so benign SVG text such as "&lt;text&gt;only=true&lt;/text&gt;" never triggers a false positive.
    /// </summary>
    internal static bool HasDangerousSvgEventHandler(string svg)
    {
        int i = 0;
        int len = svg.Length;
        while (i < len)
        {
            int lt = svg.IndexOf('<', i);
            if (lt < 0 || lt + 1 >= len) break;
            if (svg.AsSpan(lt).StartsWith("<!--", StringComparison.Ordinal))
            {
                int endComment = svg.IndexOf("-->", lt + 4, StringComparison.Ordinal);
                if (endComment < 0) break;
                i = endComment + 3;
                continue;
            }
            if (svg.AsSpan(lt).StartsWith("<![CDATA[", StringComparison.OrdinalIgnoreCase))
            {
                int endCdata = svg.IndexOf("]]>", lt + 9, StringComparison.Ordinal);
                if (endCdata < 0) break;
                i = endCdata + 3;
                continue;
            }
            char next = svg[lt + 1];
            if (next == '/' || next == '?' || next == '!')
            {
                int gtSkip = svg.IndexOf('>', lt + 2);
                if (gtSkip < 0) break;
                i = gtSkip + 1;
                continue;
            }
            int pos = lt + 1;
            char quote = '\0';
            while (pos < len)
            {
                char c = svg[pos];
                if (quote != '\0')
                {
                    if (c == quote) quote = '\0';
                }
                else if (c == '"' || c == '\'')
                {
                    quote = c;
                }
                else if (c == '>')
                {
                    break;
                }
                pos++;
            }
            int tagLen = Math.Min(pos, len) - lt;
            if (tagLen > 4)
            {
                string tagSlice = svg.Substring(lt, tagLen);
                if (SvgEventHandlerRegex.IsMatch(tagSlice))
                    return true;
            }
            i = pos + 1;
        }
        return false;
    }

    /// <summary>
    /// Allows benign same-document SVG &lt;use href="#local-id"/&gt; / &lt;use xlink:href="#local-id"/&gt; references
    /// while blocking external URLs, data:/javascript: schemes, or malformed &lt;use&gt; targets.
    /// </summary>
    internal static bool HasDangerousSvgUseTag(string svg)
    {
        int i = 0;
        int len = svg.Length;
        while (i < len)
        {
            int lt = svg.IndexOf('<', i);
            if (lt < 0 || lt + 4 >= len) break;
            if (svg.AsSpan(lt).StartsWith("<!--", StringComparison.Ordinal))
            {
                int endComment = svg.IndexOf("-->", lt + 4, StringComparison.Ordinal);
                if (endComment < 0) break;
                i = endComment + 3;
                continue;
            }
            int nameStart = lt + 1;
            int nameEnd = nameStart;
            while (nameEnd < len && (char.IsLetterOrDigit(svg[nameEnd]) || svg[nameEnd] == ':' || svg[nameEnd] == '_' || svg[nameEnd] == '-'))
                nameEnd++;
            var tagName = svg.AsSpan(nameStart, nameEnd - nameStart);
            int colon = tagName.IndexOf(':');
            if (colon >= 0) tagName = tagName.Slice(colon + 1);

            if (tagName.Equals("use", StringComparison.OrdinalIgnoreCase))
            {
                int pos = nameEnd;
                char quote = '\0';
                while (pos < len)
                {
                    char c = svg[pos];
                    if (quote != '\0') { if (c == quote) quote = '\0'; }
                    else if (c == '"' || c == '\'') quote = c;
                    else if (c == '>') break;
                    pos++;
                }
                string tagBody = svg.Substring(nameEnd, Math.Min(pos, len) - nameEnd);
                int hrefIdx = tagBody.IndexOf("href", StringComparison.OrdinalIgnoreCase);
                while (hrefIdx >= 0)
                {
                    int eq = hrefIdx + 4;
                    while (eq < tagBody.Length && char.IsWhiteSpace(tagBody[eq])) eq++;
                    if (eq < tagBody.Length && tagBody[eq] == '=')
                    {
                        int vStart = eq + 1;
                        while (vStart < tagBody.Length && char.IsWhiteSpace(tagBody[vStart])) vStart++;
                        string val;
                        if (vStart < tagBody.Length && (tagBody[vStart] == '"' || tagBody[vStart] == '\''))
                        {
                            char q = tagBody[vStart++];
                            int vEnd = tagBody.IndexOf(q, vStart);
                            val = vEnd >= 0 ? tagBody.Substring(vStart, vEnd - vStart) : tagBody.Substring(vStart);
                        }
                        else
                        {
                            int vEnd = vStart;
                            while (vEnd < tagBody.Length && !char.IsWhiteSpace(tagBody[vEnd]) && tagBody[vEnd] != '/' && tagBody[vEnd] != '>') vEnd++;
                            val = tagBody.Substring(vStart, vEnd - vStart);
                        }
                        string trimmed = val.Trim();
                        if (trimmed.Length < 2 || trimmed[0] != '#' || trimmed.Contains(':') || trimmed.Contains("//", StringComparison.Ordinal))
                            return true;
                        for (int k = 0; k < trimmed.Length; k++)
                            if (trimmed[k] < 0x20) return true;
                    }
                    hrefIdx = tagBody.IndexOf("href", hrefIdx + 4, StringComparison.OrdinalIgnoreCase);
                }
                i = pos + 1;
                continue;
            }
            i = nameEnd > lt ? nameEnd : lt + 1;
        }
        return false;
    }

    /// <summary>
    /// What/How/Why (SCR-20261222-05, HIGH-03): Extracts and decodes all base64-encoded <c>data:image/</c>
    /// payloads inside an SVG strictly within attribute/URI boundaries, stripping all whitespace before
    /// base64 decoding. Returns false (fail-closed) when > 8 payloads or a payload exceeding MaxSvgInspectBytes is found.
    /// </summary>
    internal static bool TryExtractEmbeddedSvgBase64Images(string svgText, out List<byte[]> images)
    {
        images = new List<byte[]>();
        if (string.IsNullOrEmpty(svgText) || !svgText.Contains("data:image/", StringComparison.OrdinalIgnoreCase))
            return true;

        int searchPos = 0;
        int embeddedBase64Count = 0;
        while (searchPos < svgText.Length)
        {
            int idx = svgText.IndexOf("data:image/", searchPos, StringComparison.OrdinalIgnoreCase);
            if (idx < 0) break;

            int attrEnd = idx;
            while (attrEnd < svgText.Length &&
                   svgText[attrEnd] != '"' && svgText[attrEnd] != '\'' &&
                   svgText[attrEnd] != ')' && svgText[attrEnd] != '<' &&
                   svgText[attrEnd] != '>')
            {
                attrEnd++;
            }
            // Strip self-closing XML tag terminator '/>' when attribute value is unquoted
            if (attrEnd < svgText.Length && svgText[attrEnd] == '>' && attrEnd > idx && svgText[attrEnd - 1] == '/')
                attrEnd--;

            int attrLen = attrEnd - idx;
            int relB64 = svgText.AsSpan(idx, attrLen).IndexOf(";base64,".AsSpan(), StringComparison.OrdinalIgnoreCase);
            searchPos = attrEnd < svgText.Length ? attrEnd + 1 : svgText.Length;
            if (relB64 < 0) continue;

            int dataStart = idx + relB64 + 8;
            int rawLen = attrEnd - dataStart;
            if (++embeddedBase64Count > 8 || rawLen > MaxSvgInspectBytes)
                return false;

            var sbB64 = new StringBuilder(rawLen);
            for (int k = dataStart; k < attrEnd; k++)
            {
                char ch = svgText[k];
                if (!char.IsWhiteSpace(ch))
                    sbB64.Append(ch);
            }

            if (sbB64.Length >= 16)
            {
                try
                {
                    images.Add(Convert.FromBase64String(sbB64.ToString()));
                }
                catch (FormatException)
                {
                    // What/How/Why (SCR-20261222-05, HIGH-03 / Shabbat Council Hardening):
                    // Fail closed on malformed base64 in data:image/*;base64, so browser-lenient decoders cannot bypass inspection.
                    return false;
                }
            }
        }
        return true;
    }

    private async Task<bool> RelaySvgResponseAsync(
        string host, string requestTarget, Stream browser, Stream upstream, byte[] headCopy,
        byte[] head, int headerEnd, int bodyInBuf,
        HttpFramingResult respFraming, byte[] ioBuf, CancellationToken ct)
    {
        bool chunked = respFraming.Kind == HttpFramingKind.Chunked;
        bool hasCl = respFraming.Kind == HttpFramingKind.ContentLength;
        long remaining = hasCl ? respFraming.ContentLength : long.MaxValue;

        using var rawWire = new MemoryStream();
        using var decodedBody = chunked ? new MemoryStream() : null;
        var dec = chunked ? new ChunkedDecoder() : null;
        var exceededCap = false;
        var chunkedKeepAlive = true;
        var eofReached = false;

        void FeedSvg(ReadOnlySpan<byte> seg)
        {
            if (chunked)
            {
                dec!.Feed(seg, slice => { if (!slice.IsEmpty) decodedBody!.Write(slice); }, out int consumed);
                if (consumed > 0) rawWire.Write(seg.Slice(0, consumed));
                if (dec.Done && consumed < seg.Length) chunkedKeepAlive = false;
            }
            else
            {
                rawWire.Write(seg);
            }
        }

        if (bodyInBuf > 0)
        {
            int take = hasCl ? (int)Math.Min(bodyInBuf, remaining) : bodyInBuf;
            FeedSvg(head.AsSpan(headerEnd, take));
            if (hasCl) remaining -= take;
        }

        while (!exceededCap && (chunked ? !dec!.Done : remaining > 0))
        {
            if (rawWire.Length > MaxSvgInspectBytes || (decodedBody is not null && decodedBody.Length > MaxSvgInspectBytes))
            {
                exceededCap = true;
                break;
            }
            int toRead = hasCl ? (int)Math.Min(IoBufferSize, remaining) : IoBufferSize;
            int n = await ReadWithTimeoutAsync(upstream, ioBuf.AsMemory(0, toRead), ct).ConfigureAwait(false);
            if (n <= 0)
            {
                eofReached = true;
                break;
            }
            FeedSvg(ioBuf.AsSpan(0, n));
            if (hasCl) remaining -= n;
        }

        // What/How/Why (SCR-20261222-05, HIGH-10):
        // Fail-closed on premature upstream EOF for SVG responses (remaining > 0 or !dec.Done).
        if (!exceededCap && eofReached && ((hasCl && remaining > 0) || (chunked && !dec!.Done)))
        {
            _logger?.LogWarning("Premature upstream EOF on SVG response for {Host} — closing without keep-alive.", host);
            return false;
        }

        if (exceededCap)
        {
            _logger?.LogWarning("SVG exceeded {Cap} byte cap for {Host} — fail-closed.", MaxSvgInspectBytes, host);
            await WriteWithTimeoutAsync(browser, BlockPage.RenderImageBlock(), ct).ConfigureAwait(false);
            await browser.FlushAsync(ct).ConfigureAwait(false);
            return false;
        }

        var inspectStream = chunked ? decodedBody! : rawWire;
        byte[] svgPlainBytes;
        try
        {
            if (Http11.TryGetContentEncoding(headCopy, out var svgEncoding))
            {
                svgPlainBytes = Http11.DecompressContentEncoding(
                    inspectStream.GetBuffer().AsSpan(0, (int)inspectStream.Length),
                    svgEncoding,
                    maxOutputBytes: MaxSvgInspectBytes);
            }
            else
            {
                svgPlainBytes = inspectStream.ToArray();
            }
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "SVG decompression failed for {Host} — fail-closed.", host);
            await WriteWithTimeoutAsync(browser, BlockPage.RenderImageBlock(), ct).ConfigureAwait(false);
            await browser.FlushAsync(ct).ConfigureAwait(false);
            return false;
        }

        // 1) Lexical text inspection on SVG content
        var svgInspector = new HtmlBodyInspector(_scoring, new StreamingRewriter(null));
        _ = svgInspector.ProcessChunk(svgPlainBytes);
        _ = svgInspector.Flush();
        if (svgInspector.Tripped)
        {
            await WriteWithTimeoutAsync(browser, BlockPage.RenderImageBlock(), ct).ConfigureAwait(false);
            await browser.FlushAsync(ct).ConfigureAwait(false);
            return false;
        }

        // What/How/Why (SCR-20261222-05, HIGH-03):
        // - What: Hardens SVG inspection against XSS (<script>, <foreignObject>, <animate>, <set>, onload=/onerror=,
        //   javascript:), attribute-bounded data:image/ parsing, whitespace-evasion in base64 payloads, and
        //   runs _imagePhash / _perceptualHashIndex on every embedded raster image.
        // - How: Uses O(N) NonBacktracking regexes for active SVG/event-handler blocking; parses each data:image/
        //   strictly within its enclosing attribute boundary; strips all whitespace before Convert.FromBase64String;
        //   runs mirror-invariant pHash/dHash lookup before PixelHeuristics + AI escalation.
        // - Why: Closes single-space base64 bypass ("data:image/png;base64, <payload>"), prior non-base64
        //   data:image/ desync bypass, SVG XSS vectors, and missing pHash enforcement.
        var svgText = Encoding.UTF8.GetString(svgPlainBytes);
        // What/How/Why (SCR-20261222-05, HIGH-03 / Shabbat Council Round 2 Hardening):
        // - Avoids unnecessary LOH copies when '&' or control chars (< 0x20) are absent.
        // - Decodes HTML/XML character entities BEFORE both XSS checks and embedded data:image/ extraction
        //   (closing "data&#x3a;image/png;base64,..." entity bypass).
        // - Scopes on*= event-handler checks to opening XML tags (preventing false positives on <text>only=true</text>)
        //   and allows safe same-document <use href="#id"> fragments while blocking external/scheme <use> references.
        var svgDecoded = svgText.IndexOf('&') >= 0 ? System.Net.WebUtility.HtmlDecode(svgText) : svgText;
        string svgNormalized = StripAsciiControlCharsIfPresent(svgDecoded);
        if (SvgActiveTagRegex.IsMatch(svgText) ||
            (!ReferenceEquals(svgDecoded, svgText) && SvgActiveTagRegex.IsMatch(svgDecoded)) ||
            HasDangerousSvgEventHandler(svgText) ||
            (!ReferenceEquals(svgDecoded, svgText) && HasDangerousSvgEventHandler(svgDecoded)) ||
            HasDangerousSvgUseTag(svgText) ||
            (!ReferenceEquals(svgDecoded, svgText) && HasDangerousSvgUseTag(svgDecoded)) ||
            svgNormalized.Contains("javascript:", StringComparison.OrdinalIgnoreCase) ||
            svgNormalized.Contains("vbscript:", StringComparison.OrdinalIgnoreCase) ||
            svgNormalized.Contains("data:text/html", StringComparison.OrdinalIgnoreCase) ||
            svgNormalized.Contains("data:image/svg+xml", StringComparison.OrdinalIgnoreCase))
        {
            _logger?.LogWarning("Blocked active/XSS SVG payload for {Host}.", host);
            await WriteWithTimeoutAsync(browser, BlockPage.RenderImageBlock(), ct).ConfigureAwait(false);
            await browser.FlushAsync(ct).ConfigureAwait(false);
            return false;
        }
        svgNormalized = string.Empty; // release LOH reference before image decode

        if ((_pixelHeuristics is not null || _imagePhash is not null || _perceptualHashIndex is not null) &&
            svgDecoded.Contains("data:image/", StringComparison.OrdinalIgnoreCase))
        {
            var snap = _policyProvider?.Invoke();
            double activeIntensity = snap?.Intensity ?? 50.0;
            byte activeIntensityByte = (byte)Math.Clamp((int)Math.Round(activeIntensity), 0, 100);
            if (!TryExtractEmbeddedSvgBase64Images(svgDecoded, out var embeddedImages))
            {
                _logger?.LogWarning("Blocked SVG with excessive/oversized embedded base64 payload for {Host}.", host);
                await WriteWithTimeoutAsync(browser, BlockPage.RenderImageBlock(), ct).ConfigureAwait(false);
                await browser.FlushAsync(ct).ConfigureAwait(false);
                return false;
            }

            foreach (var embeddedImg in embeddedImages)
            {
                {
                    try
                    {
                        var rgbaBuf = ArrayPool<byte>.Shared.Rent(PixelHeuristicsEngine.TotalPixels * 4);
                        try
                        {
                            bool decoded = PixelHeuristicsEngine.TryDecodeToRgba64x64(
                                embeddedImg, rgbaBuf.AsSpan(0, PixelHeuristicsEngine.TotalPixels * 4),
                                out bool skippedTiny, skipTinyIcons: false);
                            if (decoded && !skippedTiny)
                            {
                                var rgba64 = rgbaBuf.AsSpan(0, PixelHeuristicsEngine.TotalPixels * 4);

                                // Run _imagePhash / _perceptualHashIndex on embedded SVG raster images
                                if (_imagePhash is not null || _perceptualHashIndex is not null)
                                {
                                    if (_perceptualHashIndex is not null)
                                    {
                                        ulong dHash64 = _perceptualHashIndex.ComputeDHash64FromRgba(
                                            rgba64, PixelHeuristicsEngine.Grid, PixelHeuristicsEngine.Grid);
                                        if (_perceptualHashIndex.TryFindNearMatch(
                                            dHash64, activeIntensityByte, Constants.MihDefaultMaxHamming,
                                            out var mihVerdict, out _) && mihVerdict != ActionDirective.Allow)
                                        {
                                            await WriteWithTimeoutAsync(browser, BlockPage.RenderImageBlock(), ct).ConfigureAwait(false);
                                            await browser.FlushAsync(ct).ConfigureAwait(false);
                                            return false;
                                        }
                                    }

                                    if (ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(
                                        rgba64, out ulong phashOrig, out ulong phashMirror))
                                    {
                                        bool phashHit = _imagePhash is not null
                                            ? _imagePhash.TryLookupMirrorInvariant(
                                                phashOrig, phashMirror, activeIntensityByte,
                                                out var phVerdict, out _,
                                                indexOverride: _perceptualHashIndex,
                                                maxHammingDistance: Constants.MihDefaultMaxHamming)
                                            : TryLookupMirrorInvariantDirect(
                                                _perceptualHashIndex!, phashOrig, phashMirror, activeIntensityByte,
                                                out phVerdict, out _);

                                        if (phashHit && phVerdict != ActionDirective.Allow)
                                        {
                                            _logger?.LogWarning("Blocked SVG embedded image via pHash match for {Host}.", host);
                                            await WriteWithTimeoutAsync(browser, BlockPage.RenderImageBlock(), ct).ConfigureAwait(false);
                                            await browser.FlushAsync(ct).ConfigureAwait(false);
                                            return false;
                                        }
                                    }
                                }

                                if (_pixelHeuristics is not null)
                                {
                                    var v = _pixelHeuristics.AnalyzeRgba64x64(rgba64, activeIntensity);
                                    if (v.Action == PixelVerdictAction.Block)
                                    {
                                        await WriteWithTimeoutAsync(browser, BlockPage.RenderImageBlock(), ct).ConfigureAwait(false);
                                        await browser.FlushAsync(ct).ConfigureAwait(false);
                                        return false;
                                    }
                                    if (v.Action == PixelVerdictAction.GrayEscalateToAi)
                                    {
                                        double svgDomainPrior = ResolveDomainReputationPrior(host);
                                        var svgAiOutcome = await EscalateGrayImageToAiWithOutcomeAsync(
                                            embeddedImg.AsMemory(), v, snap, ct, svgDomainPrior).ConfigureAwait(false);
                                        if (svgAiOutcome == AiImageOutcome.Block ||
                                            (svgAiOutcome == AiImageOutcome.Error && snap?.Ai.DenyBiasOnGrayZone == true))
                                        {
                                            await WriteWithTimeoutAsync(browser, BlockPage.RenderImageBlock(), ct).ConfigureAwait(false);
                                            await browser.FlushAsync(ct).ConfigureAwait(false);
                                            return false;
                                        }
                                    }
                                }
                            }
                            else if (!decoded && !skippedTiny)
                            {
                                // Corrupt/unsupported embedded image inside SVG -> fail-closed
                                await WriteWithTimeoutAsync(browser, BlockPage.RenderImageBlock(), ct).ConfigureAwait(false);
                                await browser.FlushAsync(ct).ConfigureAwait(false);
                                return false;
                            }
                        }
                        finally
                        {
                            ArrayPool<byte>.Shared.Return(rgbaBuf);
                        }
                    }
                    catch (OperationCanceledException) { throw; }
                    catch
                    {
                        // Malformed embedded base64/image inside SVG -> fail-closed.
                        await WriteWithTimeoutAsync(browser, BlockPage.RenderImageBlock(), ct).ConfigureAwait(false);
                        await browser.FlushAsync(ct).ConfigureAwait(false);
                        return false;
                    }
                }
            }
        }

        _fastAccessGate?.RecordVerdictFeedback(
            host, requestTarget, ActionDirective.Allow, GetActiveIntensityByte(),
            ComputeCostTier.L2DomText, ContentVolatility.Immutable, 0.05);

        await WriteWithTimeoutAsync(browser, headCopy, ct).ConfigureAwait(false);
        if (rawWire.Length > 0)
            await WriteWithTimeoutAsync(browser, rawWire.GetBuffer().AsMemory(0, (int)rawWire.Length), ct).ConfigureAwait(false);
        await browser.FlushAsync(ct).ConfigureAwait(false);
        return !eofReached && (hasCl || (chunked && chunkedKeepAlive));
    }

    internal async Task<bool> RelayImageResponseAsync(
        string host, Stream browser, Stream upstream, byte[] headCopy,
        byte[] head, int headerEnd, int bodyInBuf,
        HttpFramingResult respFraming, byte[] ioBuf, CancellationToken ct,
        string requestTarget = "/")
    {
        bool chunked = respFraming.Kind == HttpFramingKind.Chunked;
        bool hasCl = respFraming.Kind == HttpFramingKind.ContentLength;
        long remaining = hasCl ? respFraming.ContentLength : long.MaxValue;

        using var rawWireBody = new MemoryStream();
        using var decodedBody = chunked ? new MemoryStream() : null;
        var dec = chunked ? new ChunkedDecoder() : null;
        var exceededCap = false;
        var chunkedKeepAlive = true;
        var eofReached = false;

        void FeedSegment(ReadOnlySpan<byte> segment)
        {
            if (chunked)
            {
                dec!.Feed(segment, slice =>
                {
                    if (!slice.IsEmpty) decodedBody!.Write(slice);
                }, out int consumed);
                if (consumed > 0) rawWireBody.Write(segment.Slice(0, consumed));
                if (dec.Done && consumed < segment.Length) chunkedKeepAlive = false;
            }
            else
            {
                rawWireBody.Write(segment);
            }
        }

        if (bodyInBuf > 0)
        {
            int take = hasCl ? (int)Math.Min(bodyInBuf, remaining) : bodyInBuf;
            FeedSegment(head.AsSpan(headerEnd, take));
            if (hasCl) remaining -= take;
        }

        while (!exceededCap && (chunked ? !dec!.Done : remaining > 0))
        {
            if (rawWireBody.Length > MaxImageInspectBytes || (decodedBody is not null && decodedBody.Length > MaxImageInspectBytes))
            {
                exceededCap = true;
                break;
            }

            int toRead = hasCl ? (int)Math.Min(IoBufferSize, remaining) : IoBufferSize;
            var n = await ReadWithTimeoutAsync(upstream, ioBuf.AsMemory(0, toRead), ct).ConfigureAwait(false);
            if (n <= 0)
            {
                eofReached = true;
                break;
            }
            FeedSegment(ioBuf.AsSpan(0, n));
            if (hasCl) remaining -= n;
        }

        // What/How/Why (SCR-20261222-05, HIGH-10):
        // Fail-closed on premature upstream EOF for buffered image responses (remaining > 0 or !dec.Done).
        if (!exceededCap && eofReached && ((hasCl && remaining > 0) || (chunked && !dec!.Done)))
        {
            _logger?.LogWarning("Premature upstream EOF on image response for {Host} — closing without keep-alive.", host);
            return false;
        }

        if (!exceededCap)
        {
            var inspectStream = chunked ? decodedBody! : rawWireBody;
            var rawImageSpan = inspectStream.GetBuffer().AsSpan(0, (int)inspectStream.Length);

            // [R11-P0-04] Decompress HTTP Content-Encoding (gzip/br/deflate) on image responses BEFORE SkiaSharp/AI!
            byte[]? decompressedImage = null;
            if (Http11.TryGetContentEncoding(headCopy, out var imageContentEncoding))
            {
                try
                {
                    decompressedImage = Http11.DecompressContentEncoding(
                        rawImageSpan, imageContentEncoding, maxOutputBytes: MaxImageInspectBytes);
                }
                catch (Exception ex)
                {
                    _logger?.LogWarning(ex, "Image Content-Encoding ({Enc}) decompression failed for {Host} — fail-closed.",
                        imageContentEncoding, host);
                    await WriteWithTimeoutAsync(browser, BlockPage.RenderImageBlock(), ct).ConfigureAwait(false);
                    await browser.FlushAsync(ct).ConfigureAwait(false);
                    return false;
                }
            }

            var imageSpan = decompressedImage is not null ? decompressedImage.AsSpan() : rawImageSpan;
            var snap = _policyProvider?.Invoke();
            double activeIntensity = snap?.Intensity ?? 50.0;
            byte activeIntensityByte = (byte)Math.Clamp((int)Math.Round(activeIntensity), 0, 100);

            // Magen 2.4 Fix 2: tiny images (< 2 KB) fast-exit Allow before SkiaSharp/AI.
            if (imageSpan.Length >= Constants.TinyImageMaxBytesFastExit)
            {
                ulong assetHash64 = XxHash64.HashToUInt64(imageSpan);
                bool resolvedFromL05 = false;

                // Magen 2.4 L0.5a: Exact Asset Content Hash check BEFORE SkiaSharp decode!
                if (_verdictStore is not null &&
                    _verdictStore.TryGet(VerdictNamespace.AssetHash, assetHash64, activeIntensityByte, out var cachedAsset))
                {
                    if (cachedAsset.Directive != ActionDirective.Allow)
                    {
                        await WriteWithTimeoutAsync(browser, BlockPage.RenderImageBlock(), ct).ConfigureAwait(false);
                        await browser.FlushAsync(ct).ConfigureAwait(false);
                        return false;
                    }
                    resolvedFromL05 = true;
                }

                if (!resolvedFromL05)
                {
                    // PERF-01 + Fix 2: single linear 64x64 decode with <= 48x48 tiny-icon fast-exit!
                    var rgbaBuf = ArrayPool<byte>.Shared.Rent(PixelHeuristicsEngine.TotalPixels * 4);
                    try
                    {
                        bool decodedOk = PixelHeuristicsEngine.TryDecodeToRgba64x64(
                            imageSpan,
                            rgbaBuf.AsSpan(0, PixelHeuristicsEngine.TotalPixels * 4),
                            out bool skippedTinyIcon,
                            skipTinyIcons: true);

                        if (decodedOk && !skippedTinyIcon)
                        {
                            var rgba64 = rgbaBuf.AsSpan(0, PixelHeuristicsEngine.TotalPixels * 4);
                            ulong dHash64 = 0UL;
                            bool hasDHash = false;
                            bool hasPhashPair = ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(
                                rgba64, out ulong phashOrig, out ulong phashMirror);

                            // Magen 2.4/3.2 L0.5b ([R2-P2-01]): 64-bit dHash + Mirror-Invariant AVX2 pHash (Hamming <= 4)
                            // lookup for BOTH canonical and horizontally mirrored orientations BEFORE Vision AI!
                            if (_perceptualHashIndex is not null)
                            {
                                dHash64 = _perceptualHashIndex.ComputeDHash64FromRgba(
                                    rgba64, PixelHeuristicsEngine.Grid, PixelHeuristicsEngine.Grid);
                                hasDHash = true;

                                if (_perceptualHashIndex.TryFindNearMatch(
                                    dHash64,
                                    activeIntensityByte,
                                    Constants.MihDefaultMaxHamming,
                                    out var mihVerdict,
                                    out int matchedDist))
                                {
                                    if (mihVerdict != ActionDirective.Allow)
                                    {
                                        _verdictStore?.Put(VerdictNamespace.AssetHash, assetHash64, mihVerdict, activeIntensityByte, Constants.DiskCacheTtlAssetBlock);
                                        await WriteWithTimeoutAsync(browser, BlockPage.RenderImageBlock(), ct).ConfigureAwait(false);
                                        await browser.FlushAsync(ct).ConfigureAwait(false);
                                        return false;
                                    }

                                    if (matchedDist <= Constants.MihAllowMaxHamming)
                                    {
                                        _verdictStore?.Put(VerdictNamespace.AssetHash, assetHash64, ActionDirective.Allow, activeIntensityByte, Constants.DiskCacheTtlAssetAllow);
                                        resolvedFromL05 = true;
                                    }
                                }
                            }

                            // [R2-P2-01] Mirror-Invariant DCT-II pHash check (Hamming <= 4 on orig AND mirror) against IPerceptualHashIndex
                            if (!resolvedFromL05 && hasPhashPair && (_imagePhash is not null || _perceptualHashIndex is not null))
                            {
                                bool mirrorHit = _imagePhash is not null
                                    ? _imagePhash.TryLookupMirrorInvariant(
                                        phashOrig, phashMirror, activeIntensityByte,
                                        out var phVerdict, out int phDist,
                                        indexOverride: _perceptualHashIndex,
                                        maxHammingDistance: Constants.MihDefaultMaxHamming)
                                    : TryLookupMirrorInvariantDirect(
                                        _perceptualHashIndex!, phashOrig, phashMirror, activeIntensityByte,
                                        out phVerdict, out phDist);

                                if (mirrorHit)
                                {
                                    if (phVerdict != ActionDirective.Allow)
                                    {
                                        _logger?.LogWarning("Image Mirror-Invariant pHash BLOCK (dist={Dist}) for {Host}.", phDist, host);
                                        _verdictStore?.Put(VerdictNamespace.AssetHash, assetHash64, phVerdict, activeIntensityByte, Constants.DiskCacheTtlAssetBlock);
                                        await WriteWithTimeoutAsync(browser, BlockPage.RenderImageBlock(), ct).ConfigureAwait(false);
                                        await browser.FlushAsync(ct).ConfigureAwait(false);
                                        return false;
                                    }

                                    if (phDist <= Constants.MihAllowMaxHamming)
                                    {
                                        _verdictStore?.Put(VerdictNamespace.AssetHash, assetHash64, ActionDirective.Allow, activeIntensityByte, Constants.DiskCacheTtlAssetAllow);
                                        resolvedFromL05 = true;
                                    }
                                }
                            }

                            if (!resolvedFromL05)
                            {
                                // Stage 2: Calibrated PixelHeuristics with active intensity + real Block enforcement (BUG-01).
                                if (_pixelHeuristics is not null)
                                {
                                    var pxVerdict = (PixelHeuristicsEngine.IsPotentiallyAnimatedHeader(imageSpan)
                                        ? _pixelHeuristics.AnalyzeWithIntensity(imageSpan, activeIntensity)
                                        : null) ?? _pixelHeuristics.AnalyzeRgba64x64(rgba64, activeIntensity);

                                    if (pxVerdict.Action == PixelVerdictAction.Block)
                                    {
                                        _logger?.LogWarning(
                                            "PixelHeuristics BLOCK for {Host} (exposure={Exp:F1}, skin={Skin:F1}%).",
                                            host, pxVerdict.ExposureScore0To100, pxVerdict.SkinRatio * 100.0);
                                        RecordImageVerdictL05(assetHash64, hasDHash, dHash64, hasPhashPair, phashOrig, phashMirror, ActionDirective.BlockConnection, activeIntensityByte);
                                        await WriteWithTimeoutAsync(browser, BlockPage.RenderImageBlock(), ct).ConfigureAwait(false);
                                        await browser.FlushAsync(ct).ConfigureAwait(false);
                                        return false;
                                    }

                                    var aiErrored = false;
                                    if (pxVerdict.Action == PixelVerdictAction.GrayEscalateToAi)
                                    {
                                        var imageBytes = decompressedImage is not null
                                            ? decompressedImage.AsMemory()
                                            : inspectStream.GetBuffer().AsMemory(0, (int)inspectStream.Length);
                                        double domainPrior = ResolveDomainReputationPrior(host);
                                        var aiOutcome = await EscalateGrayImageToAiWithOutcomeAsync(imageBytes, pxVerdict, snap, ct, domainPrior).ConfigureAwait(false);
                                        if (aiOutcome == AiImageOutcome.Block)
                                        {
                                            RecordImageVerdictL05(assetHash64, hasDHash, dHash64, hasPhashPair, phashOrig, phashMirror, ActionDirective.BlockConnection, activeIntensityByte);
                                            await WriteWithTimeoutAsync(browser, BlockPage.RenderImageBlock(), ct).ConfigureAwait(false);
                                            await browser.FlushAsync(ct).ConfigureAwait(false);
                                            return false;
                                        }
                                        if (aiOutcome == AiImageOutcome.Error)
                                        {
                                            aiErrored = true;
                                            if (snap?.Ai.DenyBiasOnGrayZone == true)
                                            {
                                                await WriteWithTimeoutAsync(browser, BlockPage.RenderImageBlock(), ct).ConfigureAwait(false);
                                                await browser.FlushAsync(ct).ConfigureAwait(false);
                                                return false;
                                            }
                                        }
                                    }

                                    // MITM-04: Never poison L0.5 cache with Allow when AI escalation faulted.
                                    if (!aiErrored)
                                        RecordImageVerdictL05(assetHash64, hasDHash, dHash64, hasPhashPair, phashOrig, phashMirror, ActionDirective.Allow, activeIntensityByte);
                                }
                                // INFO-01 (SCR-20261226-21): When _pixelHeuristics is null, fall back to AI inspection / fail-closed policy.
                                else if (_aiChannel is not null)
                                {
                                    var imageBytes = decompressedImage is not null
                                        ? decompressedImage.AsMemory()
                                        : inspectStream.GetBuffer().AsMemory(0, (int)inspectStream.Length);
                                    double domainPrior = ResolveDomainReputationPrior(host);
                                    var fallbackPx = new PixelHeuristicVerdict(PixelVerdictAction.GrayEscalateToAi, 50.0, 0, 0, 0, 0, 0, 0, activeIntensity, "pixel_heuristics_null", false, false);
                                    var aiOutcome = await EscalateGrayImageToAiWithOutcomeAsync(imageBytes, fallbackPx, snap, ct, domainPrior).ConfigureAwait(false);
                                    if (aiOutcome != AiImageOutcome.Allow && (aiOutcome == AiImageOutcome.Block || snap?.Ai.DenyBiasOnGrayZone == true))
                                    {
                                        await WriteWithTimeoutAsync(browser, BlockPage.RenderImageBlock(), ct).ConfigureAwait(false);
                                        await browser.FlushAsync(ct).ConfigureAwait(false);
                                        return false;
                                    }
                                    if (aiOutcome == AiImageOutcome.Allow)
                                        RecordImageVerdictL05(assetHash64, hasDHash, dHash64, hasPhashPair, phashOrig, phashMirror, ActionDirective.Allow, activeIntensityByte);
                                }
                            }
                        }
                        else if (!decodedOk && !skippedTinyIcon)
                        {
                            // SCR-20261213-04: Fail-closed on decompression bombs (>30MP / >8.38MP) or corrupt/unsupported image streams.
                            var fallbackImg = decompressedImage is not null
                                ? decompressedImage.AsMemory()
                                : inspectStream.GetBuffer().AsMemory(0, (int)inspectStream.Length);
                            var fallbackOutcome = _aiChannel is not null && fallbackImg.Length <= 515_968
                                ? await EscalateGrayImageToAiWithOutcomeAsync(
                                    fallbackImg,
                                    new PixelHeuristicVerdict(PixelVerdictAction.GrayEscalateToAi, 85.0, 0, 0, 0, 0, 0, 0, activeIntensity, "decode_fallback", false, false),
                                    snap, ct, ResolveDomainReputationPrior(host)).ConfigureAwait(false)
                                : AiImageOutcome.Block;
                            if (fallbackOutcome != AiImageOutcome.Allow)
                            {
                                await WriteWithTimeoutAsync(browser, BlockPage.RenderImageBlock(), ct).ConfigureAwait(false);
                                await browser.FlushAsync(ct).ConfigureAwait(false);
                                return false;
                            }
                        }
                    }
                    finally
                    {
                        ArrayPool<byte>.Shared.Return(rgbaBuf);
                    }
                }
            }

            // [R2-P0-05] Server-Side SkiaSharp Pixel Blur: when active DOM image policy is BlurCss,
            // blur the image pixels on the proxy side BEFORE sending to the browser so strict CSP or DevTools cannot unblur it.
            // SCR-20261213-01 (F-041): Always pass the de-chunked, decompressed image bytes (never rawWireBody) to SkiaSharp.
            byte[]? blurredJpeg = null;
            if (snap?.Dom.ImageAction == DomElementAction.BlurCss)
            {
                var blurSourceSpan = decompressedImage is not null
                    ? decompressedImage.AsSpan()
                    : inspectStream.GetBuffer().AsSpan(0, (int)inspectStream.Length);
                if (blurSourceSpan.Length >= Constants.TinyImageMaxBytesFastExit &&
                    TryApplyServerSideSkiaBlur(blurSourceSpan, snap.Dom.BlurRadiusPx, out var candidateJpeg))
                {
                    blurredJpeg = candidateJpeg;
                }
            }
            if (blurredJpeg is not null)
            {
                var blurredHead = RewriteImageHeadForServerBlur(headCopy, blurredJpeg.Length);
                await WriteWithTimeoutAsync(browser, blurredHead, ct).ConfigureAwait(false);
                await WriteWithTimeoutAsync(browser, blurredJpeg, ct).ConfigureAwait(false);
                await browser.FlushAsync(ct).ConfigureAwait(false);
                return !eofReached && (hasCl || (chunked && chunkedKeepAlive));
            }

            await WriteWithTimeoutAsync(browser, headCopy, ct).ConfigureAwait(false);
            if (rawWireBody.Length > 0)
            {
                await WriteWithTimeoutAsync(
                    browser, rawWireBody.GetBuffer().AsMemory(0, (int)rawWireBody.Length), ct)
                    .ConfigureAwait(false);
            }
            await browser.FlushAsync(ct).ConfigureAwait(false);
            return !eofReached && (hasCl || (chunked && chunkedKeepAlive));
        }

        // [R11-P0-04] Zero Fail-Open on oversized images (> 16 MB): fail-closed with image block response!
        _logger?.LogWarning(
            "Image exceeded {Cap} byte inspection cap for {Host}{Path} — blocking fail-closed (no uninspected passthrough).",
            MaxImageInspectBytes, host, requestTarget);
        _fastAccessGate?.RecordVerdictFeedback(
            host, requestTarget, ActionDirective.BlockConnection, GetActiveIntensityByte(),
            ComputeCostTier.L3PixelVideo, ContentVolatility.Immutable, 0.90);
        await WriteWithTimeoutAsync(browser, BlockPage.RenderImageBlock(), ct).ConfigureAwait(false);
        await browser.FlushAsync(ct).ConfigureAwait(false);
        return false;
    }

    /// <summary>
    /// What/How/Why (SCR-20261222-05, HIGH-02):
    /// Hardened SSE (text/event-stream) relay with chunked decoding, Content-Encoding decompression,
    /// GrayEscalated pipeline escalation, EOF Flush(), and strict ReadWithTimeoutAsync/WriteWithTimeoutAsync.
    /// </summary>
    private async Task<bool> RelaySseResponseAsync(
        string host, string requestUrl, Stream browser, Stream upstream, byte[] headCopy,
        byte[] head, int headerEnd, int bodyInBuf,
        HttpFramingResult respFraming, byte[] ioBuf, CancellationToken ct)
    {
        bool chunked = respFraming.Kind == HttpFramingKind.Chunked;
        bool hasCl = respFraming.Kind == HttpFramingKind.ContentLength;
        long remaining = hasCl ? respFraming.ContentLength : long.MaxValue;
        bool hasEncoding = Http11.TryGetContentEncoding(headCopy, out var sseEncoding);

        var sseInspector = new HtmlBodyInspector(_scoring, new StreamingRewriter(null));
        bool grayEscalatedHandled = false;

        if (hasEncoding)
        {
            // Compressed SSE: stream-decompress via UpstreamDecodedReadStream + decompression chain,
            // inspect every decompressed event chunk, and emit decompressed chunked SSE to browser.
            using var source = new UpstreamDecodedReadStream(
                upstream,
                bodyInBuf > 0 ? head.AsMemory(headerEnd, hasCl ? (int)Math.Min(bodyInBuf, remaining) : bodyInBuf) : ReadOnlyMemory<byte>.Empty,
                chunked,
                chunked ? new ChunkedDecoder() : null,
                hasCl,
                hasCl ? Math.Max(0, remaining - Math.Min(bodyInBuf, remaining)) : long.MaxValue);

            Stream decompStream;
            try
            {
                decompStream = BuildDecompressionStreamChain(source, sseEncoding);
            }
            catch (Exception ex)
            {
                _logger?.LogWarning(ex, "Unsupported/invalid SSE Content-Encoding ({Enc}) for {Host} — fail-closed.", sseEncoding, host);
                await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                return false;
            }

            using var decomp = decompStream;
            var sseHead = Http11.RewriteResponseHeadersForChunkedStreaming(
                headCopy, stripContentEncoding: true, preserveKeepAlive: false);
            bool headersSent = false;
            long totalDecompressed = 0;
            int sseGrayEscalations = 0;
            byte[] lastSseSample = new byte[Math.Min(IoBufferSize, MaxPipelineSampleBytes)];
            int lastSseSampleLen = 0;
            var plainBuf = ArrayPool<byte>.Shared.Rent(IoBufferSize);
            try
            {
                while (!ct.IsCancellationRequested)
                {
                    int n;
                    try
                    {
                        n = await ReadWithTimeoutAsync(decomp, plainBuf.AsMemory(0, IoBufferSize), ct).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is InvalidDataException or InvalidOperationException)
                    {
                        _logger?.LogWarning(ex, "Corrupt compressed SSE stream for {Host} — fail-closed.", host);
                        if (!headersSent)
                            await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                        return false;
                    }
                    if (n <= 0) break;

                    // What/How/Why (SCR-20261222-05, HIGH-02 / Shabbat Council Hardening):
                    // Enforce decompression bomb cap on compressed SSE streams to prevent infinite CPU/bandwidth DoS.
                    totalDecompressed += n;
                    if (totalDecompressed > MaxStreamingHtmlDecompressedBytes)
                    {
                        _logger?.LogWarning("Compressed SSE exceeded {Cap} byte decompression cap for {Host} — fail-closed.", MaxStreamingHtmlDecompressedBytes, host);
                        if (!headersSent)
                            await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                        return false;
                    }

                    var span = plainBuf.AsSpan(0, n);
                    lastSseSampleLen = Math.Min(n, lastSseSample.Length);
                    Buffer.BlockCopy(plainBuf, 0, lastSseSample, 0, lastSseSampleLen);
                    _ = sseInspector.ProcessChunk(span);
                    if (sseInspector.Tripped)
                    {
                        _logger?.LogWarning("Compressed SSE sliding-window verdict TRIPPED for {Host} — closing stream.", host);
                        if (!headersSent)
                            await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                        return false;
                    }
                    if (sseInspector.GrayEscalated && sseGrayEscalations < MaxGrayEscalationsPerStream && _pipeline is not null)
                    {
                        sseGrayEscalations++;
                        using var sample = new MemoryStream(lastSseSample, 0, lastSseSampleLen, writable: false);
                        if (await EscalateToPipelineAsync(requestUrl, sample, ct).ConfigureAwait(false))
                        {
                            _logger?.LogWarning("Compressed SSE GrayEscalated BLOCK for {Host} — closing stream.", host);
                            if (!headersSent)
                                await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                            return false;
                        }
                    }

                    if (!headersSent)
                    {
                        await WriteWithTimeoutAsync(browser, sseHead, ct).ConfigureAwait(false);
                        headersSent = true;
                    }
                    await WriteHttpChunkAsync(browser, plainBuf.AsMemory(0, n), ct).ConfigureAwait(false);
                    await browser.FlushAsync(ct).ConfigureAwait(false);
                }

                _ = sseInspector.Flush();
                if (sseInspector.Tripped)
                {
                    _logger?.LogWarning("Compressed SSE EOF flush TRIPPED for {Host} — closing stream.", host);
                    if (!headersSent)
                        await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                    return false;
                }
                if (sseInspector.GrayEscalated && sseGrayEscalations < MaxGrayEscalationsPerStream && _pipeline is not null)
                {
                    sseGrayEscalations++;
                    using var eofSample = new MemoryStream(lastSseSample, 0, lastSseSampleLen, writable: false);
                    if (await EscalateToPipelineAsync(requestUrl, eofSample, ct).ConfigureAwait(false))
                        return false;
                }

                if (!source.CleanEnd || !source.IsFullyConsumed)
                    _logger?.LogWarning("Premature upstream EOF on compressed SSE response for {Host} — closing stream.", host);
                if (headersSent)
                {
                    await WriteWithTimeoutAsync(browser, ChunkedTerminatorBytes, ct).ConfigureAwait(false);
                    await browser.FlushAsync(ct).ConfigureAwait(false);
                }
                return false;
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(plainBuf);
            }
        }

        // Uncompressed SSE (chunked or non-chunked)
        var dec = chunked ? new ChunkedDecoder() : null;
        var decodedSlices = chunked ? new List<byte[]>() : null;
        bool headSent = false;
        byte[] lastUncompSseSample = new byte[Math.Min(IoBufferSize, MaxPipelineSampleBytes)];
        int lastUncompSseSampleLen = 0;

        async Task<bool> InspectAndForwardSseSegmentAsync(ReadOnlyMemory<byte> wireSeg)
        {
            if (wireSeg.IsEmpty) return true;

            if (chunked)
            {
                decodedSlices!.Clear();
                dec!.Feed(wireSeg.Span, s => { if (!s.IsEmpty) decodedSlices.Add(s.ToArray()); }, out int consumed);
                foreach (var slice in decodedSlices)
                {
                    lastUncompSseSampleLen = Math.Min(slice.Length, lastUncompSseSample.Length);
                    Buffer.BlockCopy(slice, 0, lastUncompSseSample, 0, lastUncompSseSampleLen);
                    _ = sseInspector.ProcessChunk(slice);
                    if (sseInspector.Tripped)
                    {
                        _logger?.LogWarning("Chunked SSE sliding-window verdict TRIPPED for {Host} — closing stream.", host);
                        if (!headSent)
                            await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                        return false;
                    }
                    if (sseInspector.GrayEscalated && !grayEscalatedHandled && _pipeline is not null)
                    {
                        grayEscalatedHandled = true;
                        using var sample = new MemoryStream(slice, 0, Math.Min(slice.Length, MaxPipelineSampleBytes), writable: false);
                        if (await EscalateToPipelineAsync(requestUrl, sample, ct).ConfigureAwait(false))
                        {
                            _logger?.LogWarning("Chunked SSE GrayEscalated BLOCK for {Host} — closing stream.", host);
                            if (!headSent)
                                await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                            return false;
                        }
                    }
                }
                if (!headSent)
                {
                    await WriteWithTimeoutAsync(browser, headCopy, ct).ConfigureAwait(false);
                    headSent = true;
                }
                if (consumed > 0)
                {
                    await WriteWithTimeoutAsync(browser, wireSeg.Slice(0, consumed), ct).ConfigureAwait(false);
                    await browser.FlushAsync(ct).ConfigureAwait(false);
                }
                return true;
            }
            else
            {
                lastUncompSseSampleLen = Math.Min(wireSeg.Length, lastUncompSseSample.Length);
                wireSeg.Span.Slice(0, lastUncompSseSampleLen).CopyTo(lastUncompSseSample);
                _ = sseInspector.ProcessChunk(wireSeg.Span);
                if (sseInspector.Tripped)
                {
                    _logger?.LogWarning("SSE sliding-window verdict TRIPPED for {Host} — closing stream.", host);
                    if (!headSent)
                        await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                    return false;
                }
                if (sseInspector.GrayEscalated && !grayEscalatedHandled && _pipeline is not null)
                {
                    grayEscalatedHandled = true;
                    using var sample = new MemoryStream(wireSeg.ToArray(), 0, Math.Min(wireSeg.Length, MaxPipelineSampleBytes), writable: false);
                    if (await EscalateToPipelineAsync(requestUrl, sample, ct).ConfigureAwait(false))
                    {
                        _logger?.LogWarning("SSE GrayEscalated BLOCK for {Host} — closing stream.", host);
                        if (!headSent)
                            await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                        return false;
                    }
                }
                if (!headSent)
                {
                    await WriteWithTimeoutAsync(browser, headCopy, ct).ConfigureAwait(false);
                    headSent = true;
                }
                await WriteWithTimeoutAsync(browser, wireSeg, ct).ConfigureAwait(false);
                await browser.FlushAsync(ct).ConfigureAwait(false);
                return true;
            }
        }

        if (bodyInBuf > 0)
        {
            int take = hasCl ? (int)Math.Min(bodyInBuf, remaining) : bodyInBuf;
            if (hasCl) remaining -= take;
            if (!await InspectAndForwardSseSegmentAsync(head.AsMemory(headerEnd, take)).ConfigureAwait(false))
                return false;
        }
        else
        {
            await WriteWithTimeoutAsync(browser, headCopy, ct).ConfigureAwait(false);
            await browser.FlushAsync(ct).ConfigureAwait(false);
            headSent = true;
        }

        bool ssePrematureEof = false;
        while (!ct.IsCancellationRequested && (chunked ? !dec!.Done : remaining > 0))
        {
            int toRead = hasCl ? (int)Math.Min(IoBufferSize, remaining) : IoBufferSize;
            var n = await ReadWithTimeoutAsync(upstream, ioBuf.AsMemory(0, toRead), ct).ConfigureAwait(false);
            if (n <= 0)
            {
                ssePrematureEof = (hasCl && remaining > 0) || (chunked && !dec!.Done);
                break;
            }
            if (hasCl) remaining -= n;
            if (!await InspectAndForwardSseSegmentAsync(ioBuf.AsMemory(0, n)).ConfigureAwait(false))
                return false;
        }

        _ = sseInspector.Flush();
        if (ssePrematureEof)
        {
            _logger?.LogWarning("Premature upstream EOF on SSE response for {Host} — closing stream.", host);
            return false;
        }
        if (sseInspector.Tripped)
        {
            _logger?.LogWarning("SSE EOF flush TRIPPED for {Host} — closing stream.", host);
            return false;
        }
        if (sseInspector.GrayEscalated && !grayEscalatedHandled && _pipeline is not null)
        {
            grayEscalatedHandled = true;
            using var eofSample = new MemoryStream(lastUncompSseSample, 0, lastUncompSseSampleLen, writable: false);
            if (await EscalateToPipelineAsync(requestUrl, eofSample, ct).ConfigureAwait(false))
                return false;
        }

        return false;
    }

    /// <summary>
    /// What/How/Why (SCR-20261222-05, CRIT-12):
    /// Streaming decompression &amp; rolling-window inspection for compressed HTML responses exceeding 4 MB.
    /// Zero OOM allocations, 32 MB decompression-bomb fail-closed cap, and full HtmlBodyInspector + pipeline coverage.
    /// </summary>
    private async Task<bool> StreamDecompressAndInspectOverflowHtmlAsync(
        string host, string requestUrl, Stream browser, Stream upstream, byte[] headCopy,
        MemoryStream rawHtmlPrefix, bool chunked, ChunkedDecoder? decHtml,
        bool hasContentLength, long remaining, bool upstreamWantsClose,
        string contentEncoding, CancellationToken ct)
    {
        using var source = new UpstreamDecodedReadStream(
            upstream,
            rawHtmlPrefix.GetBuffer().AsMemory(0, (int)rawHtmlPrefix.Length),
            chunked,
            decHtml,
            hasContentLength,
            remaining);

        Stream decompStream;
        try
        {
            decompStream = BuildDecompressionStreamChain(source, contentEncoding);
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Unsupported Content-Encoding ({Enc}) on >4MB HTML for {Host} — fail-closed.", contentEncoding, host);
            await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
            return false;
        }

        using var decomp = decompStream;
        var inspector = new HtmlBodyInspector(_scoring, new StreamingRewriter(null));
        bool grayEscalatedHandled = false;
        bool headersSent = false;
        long totalDecompressed = 0;
        byte[] lastPlainSample = new byte[Math.Min(IoBufferSize, MaxPipelineSampleBytes)];
        int lastPlainSampleLen = 0;

        using var prefixPlain = new MemoryStream(StreamingHtmlPrefixBufferBytes);
        var plainBuf = ArrayPool<byte>.Shared.Rent(IoBufferSize);
        var chunkedHead = Http11.RewriteResponseHeadersForChunkedStreaming(
            headCopy,
            stripContentEncoding: true,
            preserveKeepAlive: (hasContentLength || chunked) && !upstreamWantsClose);

        try
        {
            while (true)
            {
                int n;
                try
                {
                    n = await ReadWithTimeoutAsync(decomp, plainBuf.AsMemory(0, IoBufferSize), ct).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is InvalidDataException or InvalidOperationException)
                {
                    _logger?.LogWarning(ex, "Corrupt compressed >4MB HTML stream for {Host} — fail-closed.", host);
                    if (!headersSent)
                        await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                    return false;
                }
                if (n <= 0) break;

                totalDecompressed += n;
                if (totalDecompressed > MaxStreamingHtmlDecompressedBytes)
                {
                    _logger?.LogWarning("Decompression bomb cap ({Cap} bytes) exceeded on >4MB HTML for {Host} — fail-closed.",
                        MaxStreamingHtmlDecompressedBytes, host);
                    if (!headersSent)
                        await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                    return false;
                }

                lastPlainSampleLen = Math.Min(n, lastPlainSample.Length);
                Buffer.BlockCopy(plainBuf, 0, lastPlainSample, 0, lastPlainSampleLen);
                _ = inspector.ProcessChunk(plainBuf.AsSpan(0, n));
                if (inspector.Tripped)
                {
                    _logger?.LogWarning("Streaming decompressed >4MB HTML TRIPPED for {Host}.", host);
                    if (!headersSent)
                        await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                    return false;
                }
                if (inspector.GrayEscalated && !grayEscalatedHandled && _pipeline is not null)
                {
                    grayEscalatedHandled = true;
                    using var sample = new MemoryStream(plainBuf, 0, Math.Min(n, MaxPipelineSampleBytes), writable: false);
                    if (await EscalateToPipelineAsync(requestUrl, sample, ct).ConfigureAwait(false))
                    {
                        _logger?.LogWarning("Streaming decompressed >4MB HTML GrayEscalated BLOCK for {Host}.", host);
                        if (!headersSent)
                            await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                        return false;
                    }
                }

                if (!headersSent)
                {
                    prefixPlain.Write(plainBuf, 0, n);
                    if (prefixPlain.Length >= StreamingHtmlPrefixBufferBytes)
                    {
                        await WriteWithTimeoutAsync(browser, chunkedHead, ct).ConfigureAwait(false);
                        await WriteHttpChunkAsync(browser, prefixPlain.GetBuffer().AsMemory(0, (int)prefixPlain.Length), ct).ConfigureAwait(false);
                        prefixPlain.SetLength(0);
                        headersSent = true;
                    }
                }
                else
                {
                    await WriteHttpChunkAsync(browser, plainBuf.AsMemory(0, n), ct).ConfigureAwait(false);
                }
            }

            _ = inspector.Flush();
            if (inspector.Tripped)
            {
                _logger?.LogWarning("Streaming decompressed >4MB HTML EOF flush TRIPPED for {Host}.", host);
                if (!headersSent)
                    await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                return false;
            }
            if (inspector.GrayEscalated && !grayEscalatedHandled && _pipeline is not null)
            {
                grayEscalatedHandled = true;
                using var sample = lastPlainSampleLen > 0
                    ? new MemoryStream(lastPlainSample, 0, lastPlainSampleLen, writable: false)
                    : new MemoryStream(prefixPlain.GetBuffer(), 0, (int)Math.Min(prefixPlain.Length, MaxPipelineSampleBytes), writable: false);
                if (await EscalateToPipelineAsync(requestUrl, sample, ct).ConfigureAwait(false))
                {
                    if (!headersSent)
                        await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                    return false;
                }
            }

            if (!headersSent)
            {
                await WriteWithTimeoutAsync(browser, chunkedHead, ct).ConfigureAwait(false);
                if (prefixPlain.Length > 0)
                    await WriteHttpChunkAsync(browser, prefixPlain.GetBuffer().AsMemory(0, (int)prefixPlain.Length), ct).ConfigureAwait(false);
            }

            await WriteWithTimeoutAsync(browser, ChunkedTerminatorBytes, ct).ConfigureAwait(false);
            await browser.FlushAsync(ct).ConfigureAwait(false);
            return source.CleanEnd && source.IsFullyConsumed && (hasContentLength || chunked) && !upstreamWantsClose;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(plainBuf);
        }
    }

    /// <summary>
    /// What/How/Why (SCR-20261222-05, CRIT-12 / HIGH-01 / HIGH-02 / Shabbat Council Hardening):
    /// Caps stacked Content-Encoding depth at 2 (matching Http11.DecompressContentEncoding), validates all
    /// tokens upfront before allocating any native decoder, disposes partial chains on error, and handles
    /// RFC 9110 zlib-wrapped deflate as well as raw deflate via AutoDeflateReadStream.
    /// </summary>
    internal static Stream BuildDecompressionStreamChain(Stream inner, string contentEncoding)
    {
        var tokens = contentEncoding.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (tokens.Length > MaxStreamingContentEncodingDepth)
            throw new NotSupportedException($"Content-Encoding depth {tokens.Length} exceeds cap ({MaxStreamingContentEncodingDepth}).");

        for (int i = 0; i < tokens.Length; i++)
        {
            var tok = tokens[i].ToLowerInvariant();
            if (tok is not ("identity" or "gzip" or "x-gzip" or "deflate" or "br"))
                throw new NotSupportedException($"Unsupported Content-Encoding token '{tok}'.");
        }

        Stream current = inner;
        try
        {
            for (int i = tokens.Length - 1; i >= 0; i--)
            {
                var tok = tokens[i].ToLowerInvariant();
                current = tok switch
                {
                    "identity" => current,
                    "gzip" or "x-gzip" => new GZipStream(current, CompressionMode.Decompress, leaveOpen: false),
                    "deflate" => new AutoDeflateReadStream(current),
                    "br" => new BrotliStream(current, CompressionMode.Decompress, leaveOpen: false),
                    _ => throw new NotSupportedException($"Unsupported Content-Encoding token '{tok}'.")
                };
            }
            return current;
        }
        catch
        {
            if (!ReferenceEquals(current, inner))
                current.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Transparent RFC 9110 deflate adapter: peeks the first 2 bytes of the stream to select ZLibStream
    /// when a valid zlib header (CM=8, FCHECK % 31 == 0) is present, or raw DeflateStream otherwise.
    /// </summary>
    private sealed class AutoDeflateReadStream : Stream
    {
        private readonly Stream _inner;
        private Stream? _decoder;

        public AutoDeflateReadStream(Stream inner) => _inner = inner;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        private Stream InitDecoderSync()
        {
            if (_decoder is not null) return _decoder;
            var header = new byte[2];
            int filled = 0;
            while (filled < 2)
            {
                int r = _inner.Read(header, filled, 2 - filled);
                if (r <= 0) break;
                filled += r;
            }
            var prefixed = new PrefixConcatStream(header, filled, _inner);
            bool isZlib = filled == 2 && (header[0] & 0x0F) == 8 && (((header[0] << 8) | header[1]) % 31) == 0;
            _decoder = isZlib
                ? new ZLibStream(prefixed, CompressionMode.Decompress, leaveOpen: false)
                : new DeflateStream(prefixed, CompressionMode.Decompress, leaveOpen: false);
            return _decoder;
        }

        private async ValueTask<Stream> InitDecoderAsync(CancellationToken ct)
        {
            if (_decoder is not null) return _decoder;
            var header = new byte[2];
            int filled = 0;
            while (filled < 2)
            {
                int r = await _inner.ReadAsync(header.AsMemory(filled, 2 - filled), ct).ConfigureAwait(false);
                if (r <= 0) break;
                filled += r;
            }
            var prefixed = new PrefixConcatStream(header, filled, _inner);
            bool isZlib = filled == 2 && (header[0] & 0x0F) == 8 && (((header[0] << 8) | header[1]) % 31) == 0;
            _decoder = isZlib
                ? new ZLibStream(prefixed, CompressionMode.Decompress, leaveOpen: false)
                : new DeflateStream(prefixed, CompressionMode.Decompress, leaveOpen: false);
            return _decoder;
        }

        public override int Read(byte[] buffer, int offset, int count) =>
            InitDecoderSync().Read(buffer, offset, count);

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var dec = await InitDecoderAsync(cancellationToken).ConfigureAwait(false);
            return await dec.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                if (_decoder is not null) _decoder.Dispose();
                else _inner.Dispose();
            }
            base.Dispose(disposing);
        }

        private sealed class PrefixConcatStream : Stream
        {
            private readonly byte[] _prefix;
            private readonly int _prefixLen;
            private int _pos;
            private readonly Stream _tail;

            public PrefixConcatStream(byte[] prefix, int prefixLen, Stream tail)
            {
                _prefix = prefix;
                _prefixLen = prefixLen;
                _tail = tail;
            }

            public override bool CanRead => true;
            public override bool CanSeek => false;
            public override bool CanWrite => false;
            public override long Length => throw new NotSupportedException();
            public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
            public override void Flush() { }
            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();
            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

            public override int Read(byte[] buffer, int offset, int count)
            {
                int total = 0;
                if (_pos < _prefixLen && count > 0)
                {
                    int take = Math.Min(count, _prefixLen - _pos);
                    Buffer.BlockCopy(_prefix, _pos, buffer, offset, take);
                    _pos += take;
                    total += take;
                    offset += take;
                    count -= take;
                }
                if (count > 0)
                    total += _tail.Read(buffer, offset, count);
                return total;
            }

            public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                int total = 0;
                if (_pos < _prefixLen && buffer.Length > 0)
                {
                    int take = Math.Min(buffer.Length, _prefixLen - _pos);
                    _prefix.AsSpan(_pos, take).CopyTo(buffer.Span);
                    _pos += take;
                    total += take;
                    buffer = buffer.Slice(take);
                }
                if (buffer.Length > 0)
                    total += await _tail.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                return total;
            }

            protected override void Dispose(bool disposing)
            {
                if (disposing) _tail.Dispose();
                base.Dispose(disposing);
            }
        }
    }

    /// <summary>
    /// Decompresses a complete or truncated-prefix compressed buffer up to <paramref name="maxOutputBytes"/>.
    /// Tolerates premature end-of-stream ONLY when <paramref name="allowTruncatedPrefix"/> is true and bytes were extracted.
    /// </summary>
    internal static bool TryDecompressPrefix(
        ReadOnlySpan<byte> compressed,
        string encoding,
        int maxOutputBytes,
        bool allowTruncatedPrefix,
        out byte[] decompressed)
    {
        decompressed = Array.Empty<byte>();
        if (compressed.IsEmpty || string.IsNullOrWhiteSpace(encoding))
        {
            decompressed = compressed.ToArray();
            return true;
        }

        try
        {
            using var msIn = new MemoryStream(compressed.ToArray(), writable: false);
            using var decomp = BuildDecompressionStreamChain(msIn, encoding);
            using var msOut = new MemoryStream();
            var buf = ArrayPool<byte>.Shared.Rent(16 * 1024);
            try
            {
                while (msOut.Length < maxOutputBytes)
                {
                    int toRead = (int)Math.Min(buf.Length, maxOutputBytes - msOut.Length + 1);
                    int n;
                    try
                    {
                        n = decomp.Read(buf, 0, toRead);
                    }
                    catch (Exception) when (allowTruncatedPrefix && msOut.Length > 0)
                    {
                        break;
                    }
                    if (n <= 0) break;
                    msOut.Write(buf, 0, n);
                    if (msOut.Length > maxOutputBytes)
                    {
                        if (allowTruncatedPrefix)
                        {
                            msOut.SetLength(maxOutputBytes);
                            break;
                        }
                        return false; // decompression bomb cap exceeded
                    }
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buf);
            }

            decompressed = msOut.ToArray();
            return decompressed.Length > 0 || compressed.IsEmpty;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Streaming adapter exposing an already-buffered prefix plus remaining upstream bytes (chunked or CL)
    /// as a standard read-only Stream for GZipStream/DeflateStream/BrotliStream with ReadWithTimeoutAsync.
    /// </summary>
    private sealed class UpstreamDecodedReadStream : Stream
    {
        private readonly Stream _upstream;
        private readonly ReadOnlyMemory<byte> _prefix;
        private int _prefixOffset;
        private readonly bool _chunked;
        private readonly ChunkedDecoder? _dec;
        private readonly bool _hasCl;
        private long _remaining;
        private readonly Queue<byte[]> _decodedQueue = new();
        private byte[]? _currentSlice;
        private int _currentOffset;
        private bool _eof;

        public bool CleanEnd { get; private set; } = true;
        public bool IsFullyConsumed => _chunked ? _dec!.Done : (!_hasCl || _remaining == 0);

        public UpstreamDecodedReadStream(
            Stream upstream,
            ReadOnlyMemory<byte> prefix,
            bool chunked,
            ChunkedDecoder? dec,
            bool hasCl,
            long remaining)
        {
            _upstream = upstream;
            _prefix = prefix;
            _chunked = chunked;
            _dec = dec;
            _hasCl = hasCl;
            _remaining = remaining;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count) =>
            throw new NotSupportedException("UpstreamDecodedReadStream is async-only; use ReadAsync.");

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (buffer.IsEmpty) return 0;

            if (_prefixOffset < _prefix.Length)
            {
                int take = Math.Min(buffer.Length, _prefix.Length - _prefixOffset);
                _prefix.Span.Slice(_prefixOffset, take).CopyTo(buffer.Span);
                _prefixOffset += take;
                return take;
            }

            while (true)
            {
                if (_currentSlice is not null && _currentOffset < _currentSlice.Length)
                {
                    int take = Math.Min(buffer.Length, _currentSlice.Length - _currentOffset);
                    _currentSlice.AsSpan(_currentOffset, take).CopyTo(buffer.Span);
                    _currentOffset += take;
                    if (_currentOffset >= _currentSlice.Length)
                    {
                        _currentSlice = null;
                        _currentOffset = 0;
                    }
                    return take;
                }

                if (_decodedQueue.Count > 0)
                {
                    _currentSlice = _decodedQueue.Dequeue();
                    _currentOffset = 0;
                    continue;
                }

                if (_eof || (_chunked ? _dec!.Done : _remaining <= 0))
                    return 0;

                int toRead = _hasCl ? (int)Math.Min(IoBufferSize, _remaining) : IoBufferSize;
                var wireBuf = ArrayPool<byte>.Shared.Rent(toRead);
                try
                {
                    int n = await ReadWithTimeoutAsync(_upstream, wireBuf.AsMemory(0, toRead), cancellationToken).ConfigureAwait(false);
                    if (n <= 0)
                    {
                        _eof = true;
                        CleanEnd = !_hasCl && !_chunked;
                        return 0;
                    }

                    if (_chunked)
                    {
                        _dec!.Feed(wireBuf.AsSpan(0, n), slice =>
                        {
                            if (!slice.IsEmpty) _decodedQueue.Enqueue(slice.ToArray());
                        });
                    }
                    else
                    {
                        if (_hasCl) _remaining -= n;
                        int take = Math.Min(buffer.Length, n);
                        wireBuf.AsSpan(0, take).CopyTo(buffer.Span);
                        if (n > take)
                        {
                            _currentSlice = wireBuf.AsSpan(take, n - take).ToArray();
                            _currentOffset = 0;
                        }
                        return take;
                    }
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(wireBuf);
                }
            }
        }
    }

    internal enum AiImageOutcome : byte { Allow = 0, Block = 1, Error = 2 }

    /// <summary>
    /// W3-MED-03 + MITM-04 fix: fuses L3 visual heuristic score via StageSignalContext/PipelinePriorFusion
    /// and routes actual buffered image bytes to _aiChannel.InferImageAsync.
    /// Backward-compatible wrapper returning true when blocked.
    /// </summary>
    internal async Task<bool> EscalateGrayImageToAiAsync(
        ReadOnlyMemory<byte> imageBytes,
        PixelHeuristicVerdict pxVerdict,
        UnifiedPolicySnapshot? snap,
        CancellationToken ct,
        double domainReputationPrior = 0.0)
    {
        var outcome = await EscalateGrayImageToAiWithOutcomeAsync(imageBytes, pxVerdict, snap, ct, domainReputationPrior)
            .ConfigureAwait(false);
        return outcome == AiImageOutcome.Block || (outcome == AiImageOutcome.Error && snap?.Ai.DenyBiasOnGrayZone == true);
    }

    /// <summary>
    /// MITM-04: Returns distinct <see cref="AiImageOutcome"/> (Allow / Block / Error) so callers never
    /// poison the L0.5 cache with Allow when the AI channel faults.
    /// </summary>
    internal async Task<AiImageOutcome> EscalateGrayImageToAiWithOutcomeAsync(
        ReadOnlyMemory<byte> imageBytes,
        PixelHeuristicVerdict pxVerdict,
        UnifiedPolicySnapshot? snap,
        CancellationToken ct,
        double domainReputationPrior = 0.0)
    {
        _counters?.IncrementAiJob();
        var signalCtx = StageSignalContext.FromSnapshot(
            snap,
            domainReputationPrior: domainReputationPrior,
            l3VisualHeuristicScore: pxVerdict.ExposureScore0To100 / 100.0);
        var fusion = PipelinePriorFusion.FuseLogOdds(in signalCtx, snap);

        if (fusion.Decision == PriorFusionDecision.FastExitBlock)
            return AiImageOutcome.Block;

        // What/How/Why (SCR-20261222-05, CRIT-14):
        // - What: Eliminates Fail-Open Allow when _aiChannel is null during PriorFusionDecision.EscalateGrayBand.
        // - How: Increments error counters (_aiChannelNullErrors & _counters.IncrementAiTimeout) and returns
        //   AiImageOutcome.Error so callers enforce DenyBiasOnGrayZone and never poison the L0.5 Allow cache.
        // - Why: Matches the null-response fail-closed contract when the AI worker is disconnected or absent.
        if (fusion.Decision == PriorFusionDecision.EscalateGrayBand)
        {
            if (_aiChannel is null)
            {
                Interlocked.Increment(ref _aiChannelNullErrors);
                _counters?.IncrementAiTimeout();
                _logger?.LogWarning("AI channel is null during EscalateGrayBand — returning AiImageOutcome.Error (Fail-Closed, no L0.5 Allow cache).");
                return AiImageOutcome.Error;
            }
            try
            {
                var priorLogOdds = (float)PipelinePriorFusion.Logit(Math.Clamp(fusion.FusedProbability, 0.01, 0.99));
                var effectiveThreshold = (float)Math.Clamp(fusion.EffectiveThreshold, 0.05, 0.95);
                var activeIntensity = snap is not null
                    ? (int)Math.Clamp(Math.Round(snap.Intensity), 0, 100)
                    : (int)GetActiveIntensityByte();
                UnifiedVerdict? aiRes;
                if (imageBytes.Length > 515_968)
                {
                    var rentedRgb = ArrayPool<byte>.Shared.Rent(PixelHeuristicsEngine.Rgb384ByteCount);
                    try
                    {
                        if (PixelHeuristicsEngine.TryDecodeToRgb384x384(
                                imageBytes.Span,
                                rentedRgb.AsSpan(0, PixelHeuristicsEngine.Rgb384ByteCount)))
                        {
                            aiRes = await _aiChannel.InferRgb384Async(
                                Guid.NewGuid(),
                                rentedRgb.AsMemory(0, PixelHeuristicsEngine.Rgb384ByteCount),
                                ct,
                                priorLogOdds,
                                effectiveThreshold,
                                activeIntensity).ConfigureAwait(false);
                        }
                        else
                        {
                            return AiImageOutcome.Error;
                        }
                    }
                    finally
                    {
                        ArrayPool<byte>.Shared.Return(rentedRgb);
                    }
                }
                else
                {
                    aiRes = await _aiChannel.InferImageAsync(
                        Guid.NewGuid(),
                        imageBytes,
                        ct,
                        priorLogOdds,
                        effectiveThreshold,
                        activeIntensity).ConfigureAwait(false);
                }
                if (aiRes is null)
                {
                    _logger?.LogWarning("AI image escalation returned null (worker timeout/unavailable); returning Error to avoid L0.5 Allow cache poisoning.");
                    return AiImageOutcome.Error;
                }
                if (aiRes.Directive == ActionDirective.BlockConnection || aiRes.ProbabilityScore >= fusion.EffectiveThreshold)
                    return AiImageOutcome.Block;
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                _logger?.LogWarning(ex, "AI image escalation failed; returning Error to avoid L0.5 Allow cache poisoning.");
                return AiImageOutcome.Error;
            }
        }

        return AiImageOutcome.Allow;
    }

    private byte GetActiveIntensityByte()
    {
        var snap = _policyProvider?.Invoke();
        double val = snap?.Intensity ?? 50.0;
        return (byte)Math.Clamp((int)Math.Round(val), 0, 100);
    }

    private double ResolveDomainReputationPrior(string host)
    {
        if (string.IsNullOrWhiteSpace(host))
            return StageSignalContext.NeutralDomainPrior;

        // Magen 2.5.1: Query Unified Fast-Access Gate (DNS Store + Encrypted User Store + Beta-Binomial Site Reputation)
        // so images and DOM objects inherit continuous shades of gray (0.05..0.99), not just binary Allow/Block!
        if (_fastAccessGate is not null)
        {
            var decision = _fastAccessGate.EvaluateDomainFast(host, GetActiveIntensityByte());
            return PipelineEvidenceEnvelope.ProbabilityToSignedPrior(decision.ContinuousRiskPrior);
        }

        if (_fastPathEngine is null)
            return StageSignalContext.NeutralDomainPrior;

        return _fastPathEngine.EvaluateDomain(host) switch
        {
            VerdictKind.Allow => StageSignalContext.TrustedDomainPrior,
            VerdictKind.Block => 1.0,
            _ => StageSignalContext.NeutralDomainPrior
        };
    }

    private static bool TryLookupMirrorInvariantDirect(
        IPerceptualHashIndex index,
        ulong hash,
        ulong mirrorHash,
        byte activeIntensity,
        out ActionDirective verdict,
        out int matchedDistance)
    {
        verdict = ActionDirective.Allow;
        matchedDistance = int.MaxValue;
        ActionDirective vMirror = ActionDirective.Allow;
        int dMirror = int.MaxValue;
        // What/How/Why (SCR-20261222-07, HIGH-69): route DCT pHash fallback lookups to PerceptualHashSpace.PHash.
        bool hitOrig = index.TryFindNearMatchPHash(hash, activeIntensity, Constants.MihDefaultMaxHamming, out var vOrig, out int dOrig);
        bool hitMirror = mirrorHash != hash &&
            index.TryFindNearMatchPHash(mirrorHash, activeIntensity, Constants.MihDefaultMaxHamming, out vMirror, out dMirror);

        if (!hitOrig && !hitMirror) return false;
        if (hitOrig && vOrig != ActionDirective.Allow)
        {
            verdict = vOrig;
            matchedDistance = hitMirror && vMirror != ActionDirective.Allow ? Math.Min(dOrig, dMirror) : dOrig;
            return true;
        }
        if (hitMirror && vMirror != ActionDirective.Allow)
        {
            verdict = vMirror;
            matchedDistance = dMirror;
            return true;
        }
        verdict = ActionDirective.Allow;
        matchedDistance = hitOrig && hitMirror ? Math.Min(dOrig, dMirror) : (hitOrig ? dOrig : dMirror);
        return true;
    }

    private static bool TryApplyServerSideSkiaBlur(ReadOnlySpan<byte> imageSpan, int blurRadiusPx, out byte[]? blurredJpeg)
    {
        blurredJpeg = null;
        if (imageSpan.IsEmpty) return false;
        try
        {
            using var skData = SKData.CreateCopy(imageSpan);
            using var codec = SKCodec.Create(skData);
            if (codec is null) return false;
            var info = codec.Info;
            if (info.Width <= 0 || info.Height <= 0 ||
                info.Width > ImagePhashChannel.MaxImageDimension || info.Height > ImagePhashChannel.MaxImageDimension ||
                (long)info.Width * info.Height > ImagePhashChannel.MaxDecodedPixels)
            {
                return false;
            }

            var decInfo = new SKImageInfo(info.Width, info.Height, SKColorType.Rgba8888, SKAlphaType.Premul);
            using var srcBmp = new SKBitmap(decInfo);
            if (codec.GetPixels(decInfo, srcBmp.GetPixels()) is not (SKCodecResult.Success or SKCodecResult.IncompleteInput))
                return false;

            using var surface = SKSurface.Create(new SKImageInfo(info.Width, info.Height, SKColorType.Rgba8888, SKAlphaType.Opaque));
            if (surface is null) return false;

            float sigma = Math.Clamp(blurRadiusPx > 0 ? blurRadiusPx : 18f, 4f, 48f);
            using var blurFilter = SKImageFilter.CreateBlur(sigma, sigma);
            using var paint = new SKPaint { ImageFilter = blurFilter, IsAntialias = true };
            surface.Canvas.Clear(SKColors.White);
            using var srcImg = SKImage.FromBitmap(srcBmp);
            surface.Canvas.DrawImage(srcImg, 0f, 0f, new SKSamplingOptions(SKFilterMode.Linear), paint);

            using var snapshot = surface.Snapshot();
            using var encoded = snapshot.Encode(SKEncodedImageFormat.Jpeg, 80);
            if (encoded is null) return false;

            blurredJpeg = encoded.ToArray();
            return blurredJpeg.Length > 0;
        }
        catch
        {
            return false;
        }
    }

    // What/How/Why (SCR-20261223-12, MED-12):
    // Uses Encoding.Latin1 (ISO-8859-1) instead of Encoding.ASCII when rewriting response headers
    // so non-ASCII bytes (0x80..0xFF, e.g., UTF-8 Hebrew filenames in Content-Disposition) survive 1:1.
    internal static byte[] RewriteImageHeadForServerBlur(byte[] originalHead, int blurredLength)
    {
        var baseHead = Http11.RewriteResponseHeadersForInspection(
            originalHead, stripContentEncoding: true, exactContentLength: blurredLength);
        var headStr = Encoding.Latin1.GetString(baseHead);
        var lines = headStr.Split("\r\n");
        var sb = new StringBuilder(headStr.Length + 40);
        bool replacedContentType = false;
        for (int i = 0; i < lines.Length; i++)
        {
            var line = lines[i];
            if (line.Length == 0) continue;
            if (line.StartsWith("Content-Type:", StringComparison.OrdinalIgnoreCase))
            {
                sb.Append("Content-Type: image/jpeg\r\n");
                replacedContentType = true;
                continue;
            }
            sb.Append(line).Append("\r\n");
        }
        if (!replacedContentType)
            sb.Append("Content-Type: image/jpeg\r\n");
        sb.Append("\r\n");
        return Encoding.Latin1.GetBytes(sb.ToString());
    }

    private void RecordImageVerdictL05(
        ulong assetHash64,
        bool hasDHash,
        ulong dHash64,
        bool hasPhashPair,
        ulong phashOrig,
        ulong phashMirror,
        ActionDirective directive,
        byte intensityBucket)
    {
        TimeSpan ttl = directive == ActionDirective.Allow
            ? Constants.DiskCacheTtlAssetAllow
            : Constants.DiskCacheTtlAssetBlock;

        _verdictStore?.PutCostAware(VerdictNamespace.AssetHash, assetHash64, directive, intensityBucket, ComputeCostTier.L4OnnxVision, ContentVolatility.Immutable, baseTtlOverride: ttl);
        if (hasDHash)
            _perceptualHashIndex?.Index(dHash64, directive, intensityBucket, ttl);
        if (hasPhashPair)
        {
            if (_imagePhash is not null)
                _imagePhash.IndexMirrorInvariant(phashOrig, phashMirror, directive, intensityBucket, ttl, _perceptualHashIndex);
            else if (_perceptualHashIndex is not null)
            {
                // What/How/Why (SCR-20261222-07, HIGH-69): route DCT pHash fallback indexing to PerceptualHashSpace.PHash.
                _perceptualHashIndex.IndexPHash(phashOrig, directive, intensityBucket, ttl);
                if (phashMirror != phashOrig)
                    _perceptualHashIndex.IndexPHash(phashMirror, directive, intensityBucket, ttl);
            }
        }
    }

    private static void AppendPipelineSample(MemoryStream? sample, ReadOnlySpan<byte> data)
    {
        if (sample is null || data.IsEmpty) return;
        var remaining = MaxPipelineSampleBytes - (int)sample.Length;
        if (remaining <= 0) return;
        sample.Write(data[..Math.Min(data.Length, remaining)]);
    }

    private async Task<bool> EscalateToPipelineAsync(
        string requestUrl, MemoryStream sample, CancellationToken ct)
    {
        if (_pipeline is null) return false;
        try
        {
            sample.Position = 0;
            var ctx = FilteringContextObject.Create(pid: 0, url: requestUrl, isHeadless: false);
            var verdict = await _pipeline.ProcessAsync(ctx, sample, ct).ConfigureAwait(false);
            return verdict.Directive == ActionDirective.BlockConnection;
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Pipeline orchestrator escalation failed for {Url} — fail-closed.", requestUrl);
            return true; // fail-closed
        }
    }

    /// <summary>
    /// Reads upstream until the chunked decoder yields at least one non-empty decoded payload,
    /// accumulating ALL slices emitted during that Feed call so zero bytes are lost.
    /// </summary>
    private static async Task<byte[]> DrainDecodedAsync(Stream upstream, ChunkedDecoder dec,
        byte[] head, int headerEnd, int bodyInBuf, byte[] ioBuf, CancellationToken ct)
    {
        using var acc = new MemoryStream();

        void OnEmit(ReadOnlySpan<byte> s)
        {
            if (!s.IsEmpty) acc.Write(s);
        }

        if (bodyInBuf > 0)
        {
            dec.Feed(head.AsSpan(headerEnd, bodyInBuf), OnEmit);
            if (dec.Done || acc.Length > 0)
                return acc.ToArray();
        }

        while (acc.Length == 0 && !dec.Done)
        {
            var n = await ReadWithTimeoutAsync(upstream, ioBuf.AsMemory(), ct).ConfigureAwait(false);
            if (n <= 0) break;
            dec.Feed(ioBuf.AsSpan(0, n), OnEmit);
        }

        return acc.ToArray();
    }

    private async Task SendBlockPageAsync(Stream browser, string host, CancellationToken ct)
    {
        _logger?.LogWarning("Verdict TRIPPED for {Host} — serving local block page.", host);
        await WriteWithTimeoutAsync(browser, BlockPage.Render(host), ct).ConfigureAwait(false);
        await browser.FlushAsync(ct).ConfigureAwait(false);
    }

    private static async Task SendBadRequestAsync(Stream browser, CancellationToken ct)
    {
        try
        {
            await WriteWithTimeoutAsync(browser, BlockPage.RenderBadRequest(), ct).ConfigureAwait(false);
            await browser.FlushAsync(ct).ConfigureAwait(false);
        }
        catch { /* best-effort before fail-closed close */ }
    }

    /// <summary>
    /// W3-MED-02 fix: reads response headers, forwarding any 1xx interim responses (100/103)
    /// while shifting coalesced tail bytes (head[hEnd..tRead]) to the front of head so a coalesced
    /// 200 OK response is never overwritten or lost.
    /// </summary>
    internal static async Task<(int HeaderEnd, int TotalRead, int StatusCode)> ReadFinalResponseHeadAsync(
        Stream upstream, Stream browser, byte[] head, int maxLen, CancellationToken ct)
    {
        var preBuffered = 0;
        var interimCount = 0;
        while (true)
        {
            var (hEnd, tRead) = await ReadHeadAsync(upstream, head, maxLen, ct, preBuffered).ConfigureAwait(false);
            if (hEnd <= 0) return (-1, tRead, 0);

            Http11.TryGetStatusCode(head.AsSpan(0, hEnd), out var statusCode);
            if (statusCode is >= 100 and < 200 && statusCode != 101)
            {
                // MITM-18: Cap interim 1xx responses at 8 to prevent infinite-1xx DoS.
                if (++interimCount > 8) return (-1, tRead, 0);
                await WriteWithTimeoutAsync(browser, head.AsMemory(0, hEnd), ct).ConfigureAwait(false);
                await browser.FlushAsync(ct).ConfigureAwait(false);
                var remaining = tRead - hEnd;
                if (remaining > 0)
                    Buffer.BlockCopy(head, hEnd, head, 0, remaining);
                preBuffered = remaining;
                continue;
            }

            return (hEnd, tRead, statusCode);
        }
    }

    /// <summary>
    /// Reads from stream until CRLFCRLF or cap.
    /// Returns (HeaderEnd, TotalRead) so any body bytes already buffered behind CRLFCRLF are preserved.
    /// </summary>
    internal static async Task<(int HeaderEnd, int TotalRead)> ReadHeadAsync(
        Stream stream, byte[] head, int maxLen, CancellationToken ct, int initialBuffered = 0)
    {
        var len = initialBuffered;
        var limit = Math.Min(head.Length, maxLen);
        var existingEnd = Http11.FindHeaderEnd(head.AsSpan(0, len));
        if (existingEnd > 0) return (existingEnd, len);

        while (len < limit)
        {
            var n = await ReadWithTimeoutAsync(stream, head.AsMemory(len, limit - len), ct)
                .ConfigureAwait(false);
            if (n <= 0) return (-1, len);

            len += n;
            var end = Http11.FindHeaderEnd(head.AsSpan(0, len));
            if (end > 0) return (end, len);
        }
        return (-1, len); // head exceeded cap -> fail-closed
    }

    // MITM-02 fix: NetworkStream/SslStream ReadTimeout/WriteTimeout apply ONLY to synchronous I/O;
    // ReadAsync/WriteAsync completely ignore them. Always enforce IoTimeout via linked CTS.
    private static ValueTask<int> ReadWithTimeoutAsync(
        Stream stream, Memory<byte> buffer, CancellationToken ct)
        => ReadWithTimeoutSlowAsync(stream, buffer, ct);

    private static async ValueTask<int> ReadWithTimeoutSlowAsync(
        Stream stream, Memory<byte> buffer, CancellationToken ct)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(IoTimeout);
        return await stream.ReadAsync(buffer, timeoutCts.Token).ConfigureAwait(false);
    }

    private static ValueTask WriteWithTimeoutAsync(
        Stream stream, ReadOnlyMemory<byte> buffer, CancellationToken ct)
        => WriteWithTimeoutSlowAsync(stream, buffer, ct);

    private static async ValueTask WriteWithTimeoutSlowAsync(
        Stream stream, ReadOnlyMemory<byte> buffer, CancellationToken ct)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(IoTimeout);
        await stream.WriteAsync(buffer, timeoutCts.Token).ConfigureAwait(false);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        Stop();
        _cts?.Dispose();
        _connectionSlots.Dispose();
    }
}

/// <summary>
/// Israeli banking, payment, medical/HMO, and government SNI bypass list for certificate-pinned apps.
/// Parses the structured magen-sni-bypass/1 schema from sni-bypass-il.json (policy.allowSubdomains +
/// categories[*].domains[*]) without scraping metadata strings, with built-in IL fallback seeds.
/// </summary>
internal sealed class SniBypassList
{
    // What/How/Why (SCR-20261222-11, MED-13):
    // Strictly prohibit CWD-relative paths (e.g. "artifacts/sni-bypass-il.json") so launching
    // from a user-writable working directory can never inject domains into SniBypassList.
    private static readonly string[] ConfigSearchPaths =
    {
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Magen", "config", "sni-bypass-il.json"),
        Path.Combine(AppContext.BaseDirectory, "sni-bypass-il.json"),
        Path.Combine(AppContext.BaseDirectory, "config", "sni-bypass-il.json"),
        Path.Combine(AppContext.BaseDirectory, "artifacts", "sni-bypass-il.json"),
    };

    internal static IReadOnlyList<string> GetConfigSearchPaths() => ConfigSearchPaths;

    private static readonly string[] DefaultSeedDomains =
    {
        // [R12-P1-01] Narrowed to explicit authenticated Israeli government portals (broad *.gov.il / *.muni.il removed)
        "login.gov.il",
        "my.gov.il",
        "forms.gov.il",
        "taxes.gov.il",
        "btl.gov.il",
        "court.gov.il",
        "health.gov.il",
        // Israeli banks, credit & clearing
        "*.boi.org.il",
        "*.leumi.co.il",
        "*.bankleumi.co.il",
        "*.bankhapoalim.co.il",
        "*.poalim.co.il",
        "*.bitpay.co.il",
        "*.discountbank.co.il",
        "*.telebank.co.il",
        "*.payboxapp.com",
        "*.mizrahi-tefahot.co.il",
        "*.fibi.co.il",
        "*.bankotsar.co.il",
        "*.otsar.co.il",
        "*.bankmassad.co.il",
        "*.u-bank.co.il",
        "*.bank-yahav.co.il",
        "*.yahav.co.il",
        "*.bankjerusalem.co.il",
        "*.mercantile.co.il",
        "*.onezerobank.com",
        "*.onezero.co.il",
        "*.isracard.co.il",
        "*.cal-online.co.il",
        "*.max.co.il",
        "*.shva.co.il",
        "*.masav.co.il",
        // Israeli medical / HMOs (Kupot Holim) & hospitals
        "*.clalit.co.il",
        "*.clalit.org.il",
        "*.maccabi4u.co.il",
        "*.maccabident.co.il",
        "*.meuhedet.co.il",
        "*.leumit.co.il",
        "*.sheba.co.il",
        "*.tasmc.org.il",
        "*.hadassah.org.il",
        "*.rambam.org.il",
        "*.assuta.co.il",
        "*.szmc.org.il",
        "*.mdais.org",
    };

    private readonly HashSet<string> _exact = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _wildcardSuffixes = new(StringComparer.OrdinalIgnoreCase);

    private SniBypassList(IEnumerable<string> patterns)
    {
        foreach (var raw in patterns)
        {
            var p = (raw ?? string.Empty).Trim().TrimEnd('.').ToLowerInvariant();
            if (p.Length == 0 || p.Contains(' ') || p.Contains('\t')) continue;

            if (p.StartsWith("*.", StringComparison.Ordinal) && p.Length > 2)
            {
                var baseDomain = p[2..];
                _exact.Add(baseDomain);
                _wildcardSuffixes.Add("." + baseDomain);
            }
            else
            {
                _exact.Add(p);
            }
        }
    }

    public static SniBypassList Load(IEnumerable<string>? overrides, ILogger? logger)
    {
        var collected = new List<string>(DefaultSeedDomains);

        foreach (var path in ConfigSearchPaths)
        {
            if (!File.Exists(path)) continue;
            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(path));
                ParseConfigDocument(doc.RootElement, collected);
                logger?.LogInformation("Loaded SNI bypass config from {Path}.", path);
                break;
            }
            catch (Exception ex)
            {
                logger?.LogWarning(ex, "Failed to parse SNI bypass config at {Path}; using built-in seeds.", path);
            }
        }

        if (overrides is not null)
            collected.AddRange(overrides);

        return new SniBypassList(collected);
    }

    public bool ShouldBypass(string? sni)
    {
        if (string.IsNullOrWhiteSpace(sni)) return false;
        var host = sni.Trim().TrimEnd('.').ToLowerInvariant();
        if (_exact.Contains(host)) return true;

        // PERF-03 fix: O(labels) suffix walk against HashSet instead of O(K) linear wildcard scan.
        int dot = host.IndexOf('.');
        while (dot >= 0 && dot < host.Length - 1)
        {
            if (_wildcardSuffixes.Contains(host[dot..]))
                return true;
            dot = host.IndexOf('.', dot + 1);
        }

        return false;
    }

    /// <summary>
    /// Parses magen-sni-bypass/1 schema:
    /// { "policy": { "matchMode": "suffix_or_exact", "allowSubdomains": true },
    ///   "categories": [ { "id": "...", "domains": [ "gov.il", ... ] } ] }
    /// Also supports flat { "domains": [...] } or a bare JSON string array.
    /// </summary>
    internal static void ParseConfigDocument(JsonElement root, List<string> target)
    {
        if (root.ValueKind == JsonValueKind.Array)
        {
            AddDomainArray(root, allowSubdomains: true, target);
            return;
        }

        if (root.ValueKind != JsonValueKind.Object)
            return;

        var allowSubdomains = true;
        if (root.TryGetProperty("policy", out var policy) && policy.ValueKind == JsonValueKind.Object)
        {
            if (policy.TryGetProperty("allowSubdomains", out var subProp) &&
                (subProp.ValueKind == JsonValueKind.True || subProp.ValueKind == JsonValueKind.False))
            {
                allowSubdomains = subProp.GetBoolean();
            }
            else if (policy.TryGetProperty("matchMode", out var modeProp) &&
                     modeProp.ValueKind == JsonValueKind.String)
            {
                allowSubdomains = !string.Equals(modeProp.GetString(), "exact", StringComparison.OrdinalIgnoreCase);
            }
        }

        if (root.TryGetProperty("categories", out var categories) && categories.ValueKind == JsonValueKind.Array)
        {
            foreach (var cat in categories.EnumerateArray())
            {
                if (cat.ValueKind == JsonValueKind.Object &&
                    cat.TryGetProperty("domains", out var catDomains) &&
                    catDomains.ValueKind == JsonValueKind.Array)
                {
                    AddDomainArray(catDomains, allowSubdomains, target);
                }
            }
        }

        if (root.TryGetProperty("domains", out var topDomains) && topDomains.ValueKind == JsonValueKind.Array)
        {
            AddDomainArray(topDomains, allowSubdomains, target);
        }
    }

    private static void AddDomainArray(JsonElement array, bool allowSubdomains, List<string> target)
    {
        foreach (var item in array.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String) continue;
            var s = item.GetString()?.Trim();
            if (string.IsNullOrWhiteSpace(s) || !s.Contains('.') || s.Contains(' ')) continue;

            if (allowSubdomains && !s.StartsWith("*.", StringComparison.Ordinal))
                target.Add("*." + s);
            else
                target.Add(s);
        }
    }
}

/// <summary>
/// Replays manually-peeked ClientHello or HTTP request bytes into the stream pipeline,
/// then delegates to the live network stream (fixes double-consume and disposes inner cleanly).
/// </summary>
internal sealed class ReplayReadStream : Stream
{
    private byte[]? _prefix;
    private readonly int _count;
    private readonly bool _returnToPool;
    private readonly bool _disposeInner;
    private int _pos;
    private readonly Stream _inner;

    public ReplayReadStream(byte[] prefix, int count, Stream inner, bool returnToPool = false, bool disposeInner = true)
    {
        _prefix = returnToPool ? prefix : prefix[..count];
        _count = count;
        _returnToPool = returnToPool;
        _disposeInner = disposeInner;
        _inner = inner;
    }

    internal ReadOnlySpan<byte> PeekPrefixSpan()
        => _prefix is not null && _count > 0 ? _prefix.AsSpan(0, _count) : ReadOnlySpan<byte>.Empty;

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();
    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
    {
        if (_prefix is not null && _pos < _count)
        {
            var c = Math.Min(buffer.Length, _count - _pos);
            _prefix.AsSpan(_pos, c).CopyTo(buffer.Span);
            _pos += c;
            return c;
        }
        return await _inner.ReadAsync(buffer, ct).ConfigureAwait(false);
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct)
        => ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
        => _inner.WriteAsync(buffer, ct);

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct = default)
        => _inner.WriteAsync(buffer.AsMemory(offset, count), ct).AsTask();

    public override Task FlushAsync(CancellationToken ct) => _inner.FlushAsync(ct);
    public override void Flush() => _inner.Flush();
    public override int Read(byte[] b, int o, int c) => throw new NotSupportedException();
    public override void Write(byte[] b, int o, int c) => throw new NotSupportedException();
    public override long Seek(long o, SeekOrigin s) => throw new NotSupportedException();
    public override void SetLength(long v) => throw new NotSupportedException();

    private void ReturnPooledPrefix()
    {
        var buf = Interlocked.Exchange(ref _prefix, null);
        if (buf is not null && _returnToPool)
            ArrayPool<byte>.Shared.Return(buf);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            ReturnPooledPrefix();
            if (_disposeInner)
                _inner.Dispose();
        }
        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        ReturnPooledPrefix();
        if (_disposeInner)
            await _inner.DisposeAsync().ConfigureAwait(false);
        await base.DisposeAsync().ConfigureAwait(false);
    }
}

/// <summary>
/// What/How/Why (SCR-20261222-11, MED-01):
/// Normalizes Host to lowercase so "Example.COM" and "example.com" share the same pool bucket
/// without case-variant bucket duplication.
/// </summary>
internal readonly record struct UpstreamPoolKey
{
    public string Host { get; }
    public int Port { get; }
    public bool IsTls { get; }

    public UpstreamPoolKey(string host, int port, bool isTls)
    {
        Host = (host ?? string.Empty).Trim().Trim('[', ']').ToLowerInvariant();
        Port = port;
        IsTls = isTls;
    }
}

internal sealed class PooledUpstreamConnection : IDisposable
{
    public NetworkStream NetStream { get; }
    public SslStream? TlsStream { get; }
    public long ReturnedAtTick { get; }

    public PooledUpstreamConnection(NetworkStream netStream, SslStream? tlsStream)
    {
        NetStream = netStream;
        TlsStream = tlsStream;
        ReturnedAtTick = Environment.TickCount64;
    }

    public bool IsAlive()
    {
        try
        {
            var sock = NetStream.Socket;
            if (!sock.Connected) return false;
            // What/How/Why (SCR-20261222-11, MED-01):
            // An idle HTTP/1.1 pooled socket MUST NOT be readable: SelectRead with Available == 0 means TCP FIN,
            // and SelectRead with Available > 0 means unsolicited bytes or a TLS close_notify alert record.
            // Rejecting both prevents returning dead/closing TLS sessions to callers.
            if (sock.Poll(0, SelectMode.SelectRead))
                return false;
            return true;
        }
        catch
        {
            return false;
        }
    }

    public void Dispose()
    {
        try { TlsStream?.Dispose(); } catch { }
        try { NetStream.Dispose(); } catch { }
    }
}

/// <summary>
/// [R11-P2-01] + What/How/Why (SCR-20261222-11, MED-01):
/// Bounded, domain-isolated upstream TCP/TLS connection pool (max 4 idle per key, 45s TTL, max 64 total pooled sockets):
/// - Evicts empty queues from _buckets lock-free to prevent unbounded key growth.
/// - Double-checks _disposed AFTER enqueue in TryReturn to eliminate Dispose() socket leaks.
/// </summary>
internal sealed class UpstreamConnectionPool : IDisposable
{
    private const int MaxIdlePerKey = 4;
    private const int MaxTotalPooled = 64;
    private const long IdleTtlMs = 45_000;

    // What/How/Why (SCR-20261222-11 v2, MED-01):
    // Guard bucket lookup/eviction, capacity checks, and Dispose() with a single lightweight lock
    // (<=64 sockets total -> nanosecond hold time) to eliminate the ConcurrentDictionary empty-bucket
    // eviction race that could otherwise orphan returned sockets and permanently poison _totalCount.
    private readonly object _lock = new();
    private readonly Dictionary<UpstreamPoolKey, Queue<PooledUpstreamConnection>> _buckets = new();
    private int _totalCount;
    private bool _disposed;

    internal int BucketCount
    {
        get { lock (_lock) return _buckets.Count; }
    }

    internal int TotalCount
    {
        get { lock (_lock) return _totalCount; }
    }

    public PooledUpstreamConnection? TryRent(UpstreamPoolKey key)
    {
        List<PooledUpstreamConnection>? staleToDispose = null;
        PooledUpstreamConnection? found = null;
        long now = Environment.TickCount64;

        lock (_lock)
        {
            if (_disposed || !_buckets.TryGetValue(key, out var queue))
                return null;

            while (queue.Count > 0)
            {
                var conn = queue.Dequeue();
                _totalCount--;
                if (now - conn.ReturnedAtTick <= IdleTtlMs && conn.IsAlive())
                {
                    found = conn;
                    break;
                }
                (staleToDispose ??= new List<PooledUpstreamConnection>()).Add(conn);
            }

            if (queue.Count == 0)
                _buckets.Remove(key);
        }

        if (staleToDispose is not null)
        {
            foreach (var stale in staleToDispose)
                stale.Dispose();
        }
        return found;
    }

    public bool TryReturn(UpstreamPoolKey key, PooledUpstreamConnection conn)
    {
        if (!conn.IsAlive())
            return false;

        lock (_lock)
        {
            if (_disposed || _totalCount >= MaxTotalPooled)
                return false;

            if (!_buckets.TryGetValue(key, out var queue))
            {
                queue = new Queue<PooledUpstreamConnection>(MaxIdlePerKey);
                _buckets[key] = queue;
            }
            if (queue.Count >= MaxIdlePerKey)
                return false;

            queue.Enqueue(conn);
            _totalCount++;
            return true;
        }
    }

    public void Dispose()
    {
        List<PooledUpstreamConnection> toDispose;
        lock (_lock)
        {
            if (_disposed)
                return;
            _disposed = true;
            toDispose = new List<PooledUpstreamConnection>(_totalCount);
            foreach (var kv in _buckets)
            {
                while (kv.Value.Count > 0)
                {
                    toDispose.Add(kv.Value.Dequeue());
                    _totalCount--;
                }
            }
            _buckets.Clear();
            _totalCount = 0;
        }

        foreach (var conn in toDispose)
            conn.Dispose();
    }
}

/// <summary>
/// What/How/Why (SCR-20261222-11, MED-02):
/// Stateful RFC 6455 WebSocket frame parser and text-frame content inspector.
/// Unmasks client-to-server text/continuation frames and scores UTF-8 text payloads through
/// TextScoringEngine; returns false (fail-closed terminate tunnel) if a text frame trips the filter.
/// </summary>
internal sealed class WebSocketFrameInspector
{
    private const int MaxBufferedTextBytes = 16 * 1024;
    private readonly TextScoringEngine _scoring;

    private enum ParseState { Header0, Header1, Len16, Len64, MaskKey, Payload }
    private ParseState _state = ParseState.Header0;
    private byte _opcode;
    private bool _masked;
    private int _auxPos;
    private readonly byte[] _auxBuf = new byte[8];
    private readonly byte[] _maskKey = new byte[4];
    private long _payloadRemaining;
    private long _payloadOffset;
    private bool _isTextFrame;
    private bool _inTextContinuation;
    private readonly MemoryStream _textBuf = new(512);

    public WebSocketFrameInspector(TextScoringEngine scoring) => _scoring = scoring;

    /// <summary>
    /// Inspects a raw WebSocket byte chunk. Returns true if allowed, false if blocked (fail-closed).
    /// </summary>
    public bool InspectChunk(ReadOnlySpan<byte> data)
    {
        int i = 0;
        while (i < data.Length)
        {
            switch (_state)
            {
                case ParseState.Header0:
                {
                    byte b0 = data[i++];
                    // What/How/Why (SCR-20261222-11 v2, MED-02):
                    // Reject non-zero RSV1/RSV2/RSV3 bits (e.g., permessage-deflate compressed frames) fail-closed
                    // so an attacker cannot tunnel compressed uninspected text past TextScoringEngine.
                    if ((b0 & 0x70) != 0)
                        return false;
                    _opcode = (byte)(b0 & 0x0F);
                    if (_opcode == 0x01)
                    {
                        _isTextFrame = true;
                        _inTextContinuation = (b0 & 0x80) == 0;
                        _textBuf.SetLength(0);
                    }
                    else if (_opcode == 0x00 && _inTextContinuation)
                    {
                        _isTextFrame = true;
                        if ((b0 & 0x80) != 0) _inTextContinuation = false;
                    }
                    else
                    {
                        _isTextFrame = false;
                        if (_opcode == 0x02) _inTextContinuation = false;
                    }
                    _state = ParseState.Header1;
                    break;
                }
                case ParseState.Header1:
                {
                    byte b1 = data[i++];
                    _masked = (b1 & 0x80) != 0;
                    int len7 = b1 & 0x7F;
                    _auxPos = 0;
                    if (len7 < 126)
                    {
                        _payloadRemaining = len7;
                        _payloadOffset = 0;
                        _state = _masked ? ParseState.MaskKey : (_payloadRemaining > 0 ? ParseState.Payload : ParseState.Header0);
                    }
                    else if (len7 == 126)
                    {
                        _state = ParseState.Len16;
                    }
                    else
                    {
                        _state = ParseState.Len64;
                    }
                    break;
                }
                case ParseState.Len16:
                {
                    _auxBuf[_auxPos++] = data[i++];
                    if (_auxPos == 2)
                    {
                        _payloadRemaining = BinaryPrimitives.ReadUInt16BigEndian(_auxBuf.AsSpan(0, 2));
                        _payloadOffset = 0;
                        _auxPos = 0;
                        _state = _masked ? ParseState.MaskKey : (_payloadRemaining > 0 ? ParseState.Payload : ParseState.Header0);
                    }
                    break;
                }
                case ParseState.Len64:
                {
                    _auxBuf[_auxPos++] = data[i++];
                    if (_auxPos == 8)
                    {
                        ulong rawLen = BinaryPrimitives.ReadUInt64BigEndian(_auxBuf.AsSpan(0, 8));
                        _payloadRemaining = rawLen > long.MaxValue ? long.MaxValue : (long)rawLen;
                        _payloadOffset = 0;
                        _auxPos = 0;
                        _state = _masked ? ParseState.MaskKey : (_payloadRemaining > 0 ? ParseState.Payload : ParseState.Header0);
                    }
                    break;
                }
                case ParseState.MaskKey:
                {
                    _maskKey[_auxPos++] = data[i++];
                    if (_auxPos == 4)
                    {
                        _auxPos = 0;
                        _state = _payloadRemaining > 0 ? ParseState.Payload : ParseState.Header0;
                    }
                    break;
                }
                case ParseState.Payload:
                {
                    int avail = data.Length - i;
                    int take = (int)Math.Min(avail, _payloadRemaining);
                    if (_isTextFrame)
                    {
                        for (int k = 0; k < take; k++)
                        {
                            byte b = data[i + k];
                            if (_masked)
                                b ^= _maskKey[(_payloadOffset + k) & 3];
                            _textBuf.WriteByte(b);
                            if (_textBuf.Length >= MaxBufferedTextBytes)
                            {
                                if (!ScoreBufferedText())
                                    return false;
                                // Preserve a 512-byte UTF-8-aligned overlap tail so keywords straddling the 16 KB boundary are never split,
                                // even inside single chunks larger than 16 KB (e.g., Len64 frames).
                                RetainOverlapTail(512);
                            }
                        }
                    }
                    i += take;
                    _payloadOffset += take;
                    _payloadRemaining -= take;
                    if (_payloadRemaining == 0)
                    {
                        if (_isTextFrame && _textBuf.Length > 0)
                        {
                            if (!ScoreBufferedText())
                                return false;
                            _textBuf.SetLength(0);
                        }
                        _state = ParseState.Header0;
                    }
                    break;
                }
            }
        }
        return true;
    }

    private void RetainOverlapTail(int overlapBytes)
    {
        int len = (int)_textBuf.Length;
        if (len <= overlapBytes) return;
        byte[] buf = _textBuf.GetBuffer();
        int start = len - overlapBytes;
        // Advance past any UTF-8 continuation bytes (10xxxxxx) so multi-byte characters (e.g., Hebrew) are never split.
        while (start < len && (buf[start] & 0xC0) == 0x80)
            start++;
        int keep = len - start;
        if (keep > 0)
            Buffer.BlockCopy(buf, start, buf, 0, keep);
        _textBuf.SetLength(keep);
    }

    private bool ScoreBufferedText()
    {
        var text = Encoding.UTF8.GetString(_textBuf.GetBuffer(), 0, (int)_textBuf.Length);
        var analysis = _scoring.AnalyzeText(text);
        return analysis.Zone != TextVerdictZone.BlackCertain;
    }
}
