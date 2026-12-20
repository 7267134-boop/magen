namespace Magen.Inspect.MitmProxy;

using System.Buffers;
using System.IO.Hashing;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Text;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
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
    private const int MaxConnectHeaderBytes = 8 * 1024;         // [R11-P0-01] 8 KB cap for CONNECT headers
    private const int MaxSvgInspectBytes = 4 * 1024 * 1024;     // [R11-P0-04] 4 MB cap for standalone SVG inspection
    private const int LoopbackConfigApiPort = 8099;             // Protected local config API port (never dial via proxy)
    private const int MaxPipelineSampleBytes = 256 * 1024;      // 256 KB sample for L4/pipeline escalation
    private const long MaxRequestBodyBytes = 64L * 1024 * 1024; // 64 MB POST/PUT body cap
    internal int MaxHtmlBufferBytes { get; set; } = 4 * 1024 * 1024; // W3-MED-01: 4 MB cap (configurable in tests)

    private static readonly TimeSpan HandshakeTimeout = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan IoTimeout = TimeSpan.FromSeconds(30);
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
    private readonly CssInjector? _cssInjector;
    private readonly DualScoringEngine? _dualScoring;
    private readonly TextAnalysisRouter? _textRouter;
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

    // Public DoH resolvers blocked at proxy boundary to prevent DNS-bypass tunneling.
    private static readonly HashSet<string> BlockedDohHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
        "2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844",
        "dns.google", "dns.google.com", "cloudflare-dns.com", "mozilla.cloudflare-dns.com",
        "dns.quad9.net", "doh.opendns.com", "dns.nextdns.io", "doh.cleanbrowsing.org",
    };

    private readonly SemaphoreSlim _connectionSlots = new(MaxConcurrentConnections, MaxConcurrentConnections);
    private readonly Socket _listener;
    private Socket? _listenerV6;
    private readonly int _requestedListenPort;
    private readonly bool _allowLoopbackUpstreamForTesting;
    private readonly UpstreamConnectionPool _upstreamPool = new();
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
        bool allowLoopbackUpstreamForTesting = false)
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
        _cssInjector = cssInjector;
        _dualScoring = dualScoring;
        _textRouter = textRouter;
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
        _allowLoopbackUpstreamForTesting = allowLoopbackUpstreamForTesting;
        _sniBypass = SniBypassList.Load(sniBypassDomains, logger);
        _listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
    }

    public void Start()
    {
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
        _cts?.Cancel();
        try { _listener.Dispose(); } catch { }
        try { _listenerV6?.Dispose(); } catch { }
        try { _acceptTask?.Wait(TimeSpan.FromSeconds(2)); } catch { }
        try { _acceptTaskV6?.Wait(TimeSpan.FromSeconds(2)); } catch { }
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

            // [R11-P0-01] Explicit HTTP Proxy CONNECT tunnel handling (for WfpAndSystemProxy mode)
            if (peekLen >= 8 && Http11.StartsWithIgnoreCase(peekBuf.AsSpan(0, peekLen), "CONNECT "u8))
            {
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

                // Reject oversized CONNECT headers or pipelined smuggled bytes after CONNECT headers.
                if (headerEnd <= 0 || headerEnd != peekLen)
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
            else if (peekBuf[0] != 0x16 &&
                     Http11.TryRewriteAbsoluteFormRequest(peekBuf.AsSpan(0, peekLen), out var originRewritten, out var absHost, out var absPort))
            {
                // [R11-P0-01] Explicit HTTP proxy plain-text absolute-form request (GET http://host/path HTTP/1.1)
                if (absPort == LoopbackConfigApiPort || absPort == BoundPort || IsBlockedDohHost(absHost) || IsExplicitHostDisallowed(absHost))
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
                peekBuf = ArrayPool<byte>.Shared.Rent(Math.Max(originRewritten.Length, SniExtractor.MaxPeekBytes));
                originRewritten.CopyTo(peekBuf, 0);
                peekLen = originRewritten.Length;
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
            else if (!string.IsNullOrWhiteSpace(explicitConnectHost) && explicitConnectPort == 443)
            {
                // Refusing non-TLS payload inside HTTPS CONNECT :443 tunnel.
                _logger?.LogWarning("Non-TLS bytes inside CONNECT {Host}:443 tunnel — fail-closed.", explicitConnectHost);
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
                        await upstreamTls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                        {
                            TargetHost = displayHost,
                            ApplicationProtocols = new List<SslApplicationProtocol> { SslApplicationProtocol.Http11 },
                            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                            RemoteCertificateValidationCallback = _allowLoopbackUpstreamForTesting
                                ? static (_, _, _, _) => true
                                : null,
                        }, handshakeCts.Token).ConfigureAwait(false);
                    }

                    returnUpstreamToPool = await RelayHttpAsync(
                        displayHost, isTls: true, tlsSni: sni, browserTls, upstreamTls, ct, explicitConnectHost)
                        .ConfigureAwait(false);
                }
                else
                {
                    // Plain HTTP/80 path: replay peeked request bytes directly without TLS.
                    returnUpstreamToPool = await RelayHttpAsync(
                        displayHost, isTls: false, tlsSni: null, replayStream, upstreamNetStream, ct, explicitConnectHost)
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
    /// Verifies that the NAT-resolved upstream IP actually belongs to the claimed SNI hostname
    /// via DNS resolution (defends against SNI-spoofed bypass of pinned banking/gov domains).
    /// </summary>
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

    private bool IsAllowedConnectPort(int port)
    {
        if (port == LoopbackConfigApiPort || (BoundPort > 0 && port == BoundPort))
            return false;
        if (port == 443 || port == 8443)
            return true;
        return _allowLoopbackUpstreamForTesting && port is > 1024 and <= 65535;
    }

    private static bool IsBlockedDohHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host)) return false;
        return BlockedDohHosts.Contains(host.Trim().TrimEnd('.'));
    }

    private bool IsExplicitHostDisallowed(string host)
    {
        if (_allowLoopbackUpstreamForTesting)
            return false;
        var norm = host.Trim().TrimEnd('.');
        if (string.Equals(norm, "localhost", StringComparison.OrdinalIgnoreCase) ||
            norm.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
            return true;
        if (IPAddress.TryParse(norm, out var literalIp))
            return IsDisallowedUpstreamAddress(literalIp);
        return false;
    }

    private bool IsDomainBlockedByFastPathOrGate(string host)
    {
        if (string.IsNullOrWhiteSpace(host)) return false;
        if (_fastPathEngine is not null && _fastPathEngine.EvaluateDomain(host) == VerdictKind.Block)
            return true;
        if (_fastAccessGate is not null)
        {
            var gate = _fastAccessGate.EvaluateDomainFast(host, GetActiveIntensityByte());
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
            if (targetPort == LoopbackConfigApiPort || (BoundPort > 0 && targetPort == BoundPort))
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
                using var udp = new UdpClient(AddressFamily.InterNetwork);
                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeoutCts.CancelAfter(1500);

                var endpoint = new IPEndPoint(IPAddress.Loopback, dnsPort);
                await udp.SendAsync(queryBytes, endpoint, timeoutCts.Token).ConfigureAwait(false);
                var recv = await udp.ReceiveAsync(timeoutCts.Token).ConfigureAwait(false);

                if (TryParseDnsResponse(recv.Buffer, txId, out var resolved, out var isBlocked))
                {
                    if (isBlocked)
                        return Array.Empty<IPAddress>();
                    if (resolved.Length > 0)
                        return resolved;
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

        var rcode = response[3] & 0x0F;
        if (rcode == 3 || rcode == 5) // NXDOMAIN or REFUSED -> sinkhole block
        {
            isBlocked = true;
            return true;
        }
        if (rcode != 0)
            return false;

        var qdCount = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(4, 2));
        var anCount = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(6, 2));
        var pos = 12;

        for (var q = 0; q < qdCount; q++)
        {
            if (!TrySkipDnsName(response, ref pos) || pos + 4 > response.Length)
                return false;
            pos += 4; // QTYPE + QCLASS
        }

        var ips = new List<IPAddress>(anCount);
        for (var a = 0; a < anCount; a++)
        {
            if (!TrySkipDnsName(response, ref pos) || pos + 10 > response.Length)
                return false;

            var rType = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(pos, 2));
            var rdLen = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(pos + 8, 2));
            pos += 10;
            if (pos + rdLen > response.Length)
                return false;

            if (rType == 1 && rdLen == 4)
            {
                var ip = new IPAddress(response.Slice(pos, 4));
                if (ip.Equals(IPAddress.Any))
                {
                    isBlocked = true;
                    return true;
                }
                ips.Add(ip);
            }
            else if (rType == 28 && rdLen == 16)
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
    /// BUG-03 + MITM-17 fix: bidirectional WebSocket / Upgrade tunnel with linked cancellation
    /// and <see cref="Task.WhenAll"/> teardown so neither pump touches a disposed SslStream.
    /// </summary>
    private static async Task TunnelBidirectionalAsync(Stream a, Stream b, CancellationToken ct)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var t1 = PumpRawAsync(a, b, linked.Token);
        var t2 = PumpRawAsync(b, a, linked.Token);
        await Task.WhenAny(t1, t2).ConfigureAwait(false);
        try { await linked.CancelAsync().ConfigureAwait(false); } catch { }
        try { await Task.WhenAll(t1, t2).ConfigureAwait(false); } catch { }
    }

    private static async Task PumpRawAsync(Stream src, Stream dst, CancellationToken ct)
    {
        var buf = ArrayPool<byte>.Shared.Rent(IoBufferSize);
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var n = await src.ReadAsync(buf.AsMemory(0, IoBufferSize), ct).ConfigureAwait(false);
                if (n <= 0) break;
                await dst.WriteAsync(buf.AsMemory(0, n), ct).ConfigureAwait(false);
                await dst.FlushAsync(ct).ConfigureAwait(false);
            }
        }
        catch { /* normal peer close */ }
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
    private async Task<bool> RelayHttpAsync(string host, bool isTls, string? tlsSni, Stream browser,
        Stream upstream, CancellationToken ct, string? connectHost = null)
    {
        var buf = ArrayPool<byte>.Shared.Rent(IoBufferSize);
        var head = ArrayPool<byte>.Shared.Rent(MaxHeaderBytes);
        bool upstreamReusable = false;
        try
        {
            // BUG-04 fix: HTTP/1.1 Keep-Alive loop (reuses TLS + TCP connection across resources).
            for (int reqCount = 0; reqCount < 100 && !ct.IsCancellationRequested; reqCount++)
            {
                var (reqHeaderEnd, reqTotalRead) = await ReadHeadAsync(browser, head, MaxHeaderBytes, ct).ConfigureAwait(false);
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
                    host = httpHost;
                }

                // BUG-03 fix: preserve HTTP method (HEAD) and WebSocket Upgrade headers.
                Http11.TryGetRequestTarget(reqHeadSpan, out var requestMethod, out var requestTarget);
                var isUpgradeReq = Http11.IsWebSocketUpgradeRequest(reqHeadSpan);
                var clientWantsClose = Http11.HasConnectionClose(reqHeadSpan);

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

                var rewrittenReq = Http11.RewriteRequestHeaders(reqHeadSpan, preserveKeepAlive: !clientWantsClose);
                await WriteWithTimeoutAsync(upstream, rewrittenReq, ct).ConfigureAwait(false);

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
                    if (reqFraming.ContentLength > MaxRequestBodyBytes)
                    {
                        _logger?.LogWarning("Request body Content-Length {Len} exceeds cap for {Host} — fail-closed.",
                            reqFraming.ContentLength, host);
                        return false;
                    }
                    var completed = await ForwardFixedLengthRequestBodyAsync(
                        browser, upstream, head, reqHeaderEnd, extraBodyLen, reqFraming.ContentLength, buf, ct)
                        .ConfigureAwait(false);
                    if (!completed)
                    {
                        _logger?.LogWarning("Truncated fixed-length request body for {Host} — fail-closed.", host);
                        return false;
                    }
                }

                await upstream.FlushAsync(ct).ConfigureAwait(false);

                // ---- RESPONSE PHASE (BUG-03 + W3-MED-02: loop over 1xx interim responses without losing coalesced bytes) ----
                var (respHeaderEnd, respTotalRead, statusCode) = await ReadFinalResponseHeadAsync(
                    upstream, browser, head, MaxHeaderBytes, ct).ConfigureAwait(false);
                if (respHeaderEnd <= 0) return false;

                // BUG-03 fix: 101 Switching Protocols (WebSocket Upgrade) -> bidirectional tunnel!
                if (statusCode == 101 && isUpgradeReq)
                {
                    await WriteWithTimeoutAsync(browser, head.AsMemory(0, respTotalRead), ct).ConfigureAwait(false);
                    await browser.FlushAsync(ct).ConfigureAwait(false);
                    await TunnelBidirectionalAsync(browser, upstream, ct).ConfigureAwait(false);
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
        if (Http11.IsBodylessResponse(requestMethod, statusCode))
        {
            await WriteWithTimeoutAsync(browser, headCopy, ct).ConfigureAwait(false);
            await browser.FlushAsync(ct).ConfigureAwait(false);
            return !upstreamWantsClose;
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

        // [R11-P1-01] Server-Sent Events (text/event-stream) — rolling text window inspection with ZERO EOF buffering!
        // Ensures AI chat streams (ChatGPT/Claude/Gemini) flow in real time while still tripping on blocked content.
        if (isSse)
        {
            var sseInspector = new HtmlBodyInspector(_scoring, new StreamingRewriter(null));
            await WriteWithTimeoutAsync(browser, headCopy, ct).ConfigureAwait(false);
            if (bodyInBuf > 0)
            {
                _ = sseInspector.ProcessChunk(head.AsSpan(headerEnd, bodyInBuf));
                if (sseInspector.Tripped) return false;
                await WriteWithTimeoutAsync(browser, head.AsMemory(headerEnd, bodyInBuf), ct).ConfigureAwait(false);
            }
            await browser.FlushAsync(ct).ConfigureAwait(false);
            while (!ct.IsCancellationRequested)
            {
                var n = await upstream.ReadAsync(ioBuf.AsMemory(0, IoBufferSize), ct).ConfigureAwait(false);
                if (n <= 0) break;
                _ = sseInspector.ProcessChunk(ioBuf.AsSpan(0, n));
                if (sseInspector.Tripped)
                {
                    _logger?.LogWarning("SSE sliding-window verdict TRIPPED for {Host} — closing stream.", host);
                    return false;
                }
                await browser.WriteAsync(ioBuf.AsMemory(0, n), ct).ConfigureAwait(false);
                await browser.FlushAsync(ct).ConfigureAwait(false);
            }
            return false;
        }

        // [R11-P0-04] Magic-Byte Sniffing for application/octet-stream, text/plain, or missing Content-Type
        if (!urlPrefixFastAllow && !isHtml && !isImage && !isSvg && !isVideo &&
            Http11.ShouldSniffResponseBodyMagicBytes(headSpan))
        {
            if (bodyInBuf == 0 && (!hasContentLength || contentLength > 0))
            {
                int maxSniff = Math.Min(head.Length - headerEnd, 512);
                if (maxSniff > 0)
                {
                    int toRead = hasContentLength ? (int)Math.Min(maxSniff, contentLength) : maxSniff;
                    int n = await ReadWithTimeoutAsync(upstream, head.AsMemory(headerEnd, toRead), ct).ConfigureAwait(false);
                    if (n > 0)
                        bodyInBuf = n;
                }
            }
            if (bodyInBuf > 0)
            {
                var sniffSpan = head.AsSpan(headerEnd, bodyInBuf);
                // SCR-20261213-01 (F-042): Strip leading HTTP/1.1 chunked framing prefix before magic-byte sniffing
                // so chunked application/octet-stream images/SVGs/videos cannot bypass magic-byte detection.
                if (respFraming.Kind == HttpFramingKind.Chunked)
                {
                    int crlf = sniffSpan.IndexOf("\r\n"u8);
                    if (crlf > 0 && crlf + 2 < sniffSpan.Length)
                        sniffSpan = sniffSpan[(crlf + 2)..];
                }
                var sniffed = Http11.SniffMagicMediaKind(sniffSpan);
                if (sniffed == SniffedMediaKind.RasterImage) isImage = true;
                else if (sniffed == SniffedMediaKind.Svg) isSvg = true;
                else if (sniffed == SniffedMediaKind.Video) isVideo = true;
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
        if (isImage && (_imagePhash is not null || _pixelHeuristics is not null))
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
                if (n <= 0) break;
                FeedHtml(ioBuf.AsSpan(0, n));
                if (hasContentLength) remaining -= n;
                if (rawHtml.Length > maxHtmlBuffer) { exceeded = true; break; }
            }

            if (!exceeded)
            {
                byte[] plainBytes = hasContentEncoding
                    ? Http11.DecompressContentEncoding(rawHtml.GetBuffer().AsSpan(0, (int)rawHtml.Length), contentEncoding)
                    : rawHtml.ToArray();

                string? decodedHtmlOnce = (useDomFilter || _domBlockCache is not null)
                    ? Encoding.UTF8.GetString(plainBytes)
                    : null;

                List<ulong>? unseenBlockFps = null;
                byte[] scoringInputBytes = plainBytes;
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
                        scoringInputBytes = Encoding.UTF8.GetBytes(unseenText);
                }

                if (scoringInputBytes.Length > 0)
                {
                    var htmlInspector = new HtmlBodyInspector(_scoring, new StreamingRewriter(null));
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
                        using var sampleMs = new MemoryStream(scoringInputBytes, 0, Math.Min(scoringInputBytes.Length, MaxPipelineSampleBytes), writable: false);
                        if (await EscalateToPipelineAsync(requestUrl, sampleMs, ct).ConfigureAwait(false))
                        {
                            await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                            return false;
                        }
                    }
                }

                if (unseenBlockFps is { Count: > 0 } && _domFilter is not null)
                    _domFilter.RecordBlockFingerprints(unseenBlockFps, ActionDirective.Allow, htmlIntensityByte);

                byte[] finalBody = plainBytes;
                string? cspNonce = null;
                if (useDomFilter && _domFilter is not null && activeSnapshot is not null)
                {
                    string htmlStr = decodedHtmlOnce ?? Encoding.UTF8.GetString(plainBytes);
                    // [R2-P0-05] Generate 128-bit cryptographic per-page CSP nonce & authorize injected <style nonce="...">
                    var domResult = _domFilter.FilterHtmlWithCsp(htmlStr, activeSnapshot, out cspNonce);
                    finalBody = Encoding.UTF8.GetBytes(domResult.Html);
                }

                _fastAccessGate?.RecordVerdictFeedback(
                    host, requestTarget, ActionDirective.Allow, htmlIntensityByte,
                    ComputeCostTier.L2DomText, ContentVolatility.Volatile, 0.05);
                var cleanHead = Http11.RewriteResponseHeadersForInspection(
                    headCopy, stripContentEncoding: true, exactContentLength: finalBody.Length, cspNonce: cspNonce);
                await WriteWithTimeoutAsync(browser, cleanHead, ct).ConfigureAwait(false);
                if (finalBody.Length > 0)
                    await WriteWithTimeoutAsync(browser, finalBody, ct).ConfigureAwait(false);
                await browser.FlushAsync(ct).ConfigureAwait(false);
                return !upstreamWantsClose;
            }

            // W3-MED-01 fix: body exceeded MaxHtmlBufferBytes (4 MB).
            // Never discard rawHtml or fall through with mismatched Content-Length / stripped Content-Encoding!
            // Inspect uncompressed prefix if possible, then flush buffered bytes + exact remainder via chunked framing.
            if (!hasContentEncoding && rawHtml.Length > 0)
            {
                var prefixInspector = new HtmlBodyInspector(_scoring, new StreamingRewriter(null));
                _ = prefixInspector.ProcessChunk(rawHtml.GetBuffer().AsSpan(0, (int)rawHtml.Length));
                _ = prefixInspector.Flush();
                if (prefixInspector.Tripped)
                {
                    await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                    return false;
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
                        await WriteHttpChunkAsync(browser, slice, ct).ConfigureAwait(false);
                }
                else
                {
                    if (hasContentLength) remaining -= n;
                    await WriteHttpChunkAsync(browser, ioBuf.AsMemory(0, n), ct).ConfigureAwait(false);
                }
            }

            await WriteWithTimeoutAsync(browser, "0\r\n\r\n"u8.ToArray(), ct).ConfigureAwait(false);
            await browser.FlushAsync(ct).ConfigureAwait(false);
            return cleanEnd && (hasContentLength || chunked) && !upstreamWantsClose;
        }

        // Standard streaming HTML path (uncompressed, no DOM mutation required)
        var inspector = new HtmlBodyInspector(_scoring, new StreamingRewriter(null));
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

        AppendPipelineSample(pipelineSample, first);
        var processed = inspector.ProcessChunk(first);

        if (inspector.Tripped)
        {
            await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
            return false;
        }

        if (inspector.GrayEscalated && _pipeline is not null && pipelineSample is { Length: > 0 })
        {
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
        if (tail.Length > 0)
            await WriteWithTimeoutAsync(browser, tail, ct).ConfigureAwait(false);

        // BUG-07 fix: removed dead duplicate EscalateToPipelineAsync call at EOF whose result was discarded.
        await browser.FlushAsync(ct).ConfigureAwait(false);
        return false;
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
        using (var extractorResult = new VideoStreamExtractor().ExtractFromSpan(span, ct))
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
        var cachedState = _videoSessionCache.GetState(canonicalVideoUrl, out byte[]? cachedExtradata);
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

        if (cachedState != VideoResourceSessionCache.VideoVerdictState.Clean)
        {
            while (probeWire.Length < maxVideoProbe && (chunked ? !dec!.Done : remaining > 0))
            {
                int toRead = hasCl ? (int)Math.Min(IoBufferSize, remaining) : IoBufferSize;
                int n = await ReadWithTimeoutAsync(upstream, ioBuf.AsMemory(0, toRead), ct).ConfigureAwait(false);
                if (n <= 0) break;
                FeedSeg(ioBuf.AsSpan(0, n));
                if (hasCl) remaining -= n;
            }

            var inspectStream = chunked ? probeDecoded! : probeWire;
            var probeMem = inspectStream.GetBuffer().AsMemory(0, (int)inspectStream.Length);
            VideoContainerFormat detectedFormat = VideoStreamExtractor.SniffFormat(probeMem.Span, contentType: null, urlPath: requestUrl);
            isTextManifest = detectedFormat is VideoContainerFormat.HlsPlaylist or VideoContainerFormat.DashManifest;

            // Stage 1: Container & thumbnail scan via MagenInspectV3Bridge
            if (_videoBridgeFactory is not null)
            {
                try
                {
                    using var bridge = _videoBridgeFactory();
                    var report = bridge.ScanBufferedSpan(probeMem.Span, snap?.Intensity, ct);
                    if (report.Decision == VideoScanDecision.Block)
                    {
                        _videoSessionCache.Record(canonicalVideoUrl, VideoResourceSessionCache.VideoVerdictState.Blocked, cachedExtradata);
                        _logger?.LogWarning("Video V3Bridge BLOCK for {Host}: {Reason}", host, report.Reason);
                        await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                        return false;
                    }
                }
                catch (OperationCanceledException) { throw; }
                catch (Exception ex)
                {
                    if (snap?.Ai.DenyBiasOnGrayZone == true)
                    {
                        _videoSessionCache.Record(canonicalVideoUrl, VideoResourceSessionCache.VideoVerdictState.Blocked, cachedExtradata);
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

                if (hasKeyframePacket && keyframePacket is not null && _aiChannel is not null)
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
                            _videoSessionCache.Record(canonicalVideoUrl, VideoResourceSessionCache.VideoVerdictState.Blocked, activeExtradata);
                            _logger?.LogWarning("Video AI Keyframe BLOCK for {Host} (codecTag={Codec}, score={Score:F2}).", host, activeCodecTag, v.ProbabilityScore);
                            await SendBlockPageAsync(browser, host, ct).ConfigureAwait(false);
                            return false;
                        }

                        if (aiVerdict is not null)
                        {
                            _videoSessionCache.Record(canonicalVideoUrl, VideoResourceSessionCache.VideoVerdictState.Clean, activeExtradata);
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
                            _videoSessionCache.Record(canonicalVideoUrl, VideoResourceSessionCache.VideoVerdictState.Blocked, activeExtradata);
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

    /// <summary>
    /// [R11-P0-04] Inspects standalone <c>image/svg+xml</c> responses: decompresses Content-Encoding,
    /// scans SVG text via <see cref="HtmlBodyInspector"/>, blocks dangerous embedded <c>&lt;script&gt;</c>
    /// or <c>&lt;foreignObject&gt;</c>, and extracts any embedded <c>data:image/*;base64,...</c> payloads
    /// for full <see cref="PixelHeuristicsEngine"/> / <see cref="ImagePhashChannel"/> / AI inspection.
    /// </summary>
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
            if (n <= 0) break;
            FeedSvg(ioBuf.AsSpan(0, n));
            if (hasCl) remaining -= n;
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

        // 2) Inspect embedded data:image/*;base64 payloads inside SVG (<image href="data:image/...">)
        var svgText = Encoding.UTF8.GetString(svgPlainBytes);
        if (svgText.Contains("<script", StringComparison.OrdinalIgnoreCase) ||
            svgText.Contains("<foreignObject", StringComparison.OrdinalIgnoreCase))
        {
            _logger?.LogWarning("Blocked active SVG containing <script> or <foreignObject> for {Host}.", host);
            await WriteWithTimeoutAsync(browser, BlockPage.RenderImageBlock(), ct).ConfigureAwait(false);
            await browser.FlushAsync(ct).ConfigureAwait(false);
            return false;
        }

        if ((_pixelHeuristics is not null || _imagePhash is not null) &&
            svgText.Contains("data:image/", StringComparison.OrdinalIgnoreCase))
        {
            var snap = _policyProvider?.Invoke();
            double activeIntensity = snap?.Intensity ?? 50.0;
            int searchPos = 0;
            int embeddedBase64Count = 0;
            while (searchPos < svgText.Length)
            {
                int idx = svgText.IndexOf("data:image/", searchPos, StringComparison.OrdinalIgnoreCase);
                if (idx < 0) break;
                int b64Marker = svgText.IndexOf(";base64,", idx, StringComparison.OrdinalIgnoreCase);
                if (b64Marker < 0) break;
                int dataStart = b64Marker + 8;
                int dataEnd = dataStart;
                while (dataEnd < svgText.Length &&
                       svgText[dataEnd] != '"' && svgText[dataEnd] != '\'' &&
                       svgText[dataEnd] != ')' && svgText[dataEnd] != '<' &&
                       !char.IsWhiteSpace(svgText[dataEnd]))
                {
                    dataEnd++;
                }
                searchPos = dataEnd;

                int b64Len = dataEnd - dataStart;
                if (++embeddedBase64Count > 8 || b64Len > MaxSvgInspectBytes)
                {
                    _logger?.LogWarning("Blocked SVG with excessive/oversized embedded base64 payload (count={Count}, len={Len}) for {Host}.",
                        embeddedBase64Count, b64Len, host);
                    await WriteWithTimeoutAsync(browser, BlockPage.RenderImageBlock(), ct).ConfigureAwait(false);
                    await browser.FlushAsync(ct).ConfigureAwait(false);
                    return false;
                }
                if (b64Len >= 32)
                {
                    try
                    {
                        var embeddedImg = Convert.FromBase64String(svgText.Substring(dataStart, b64Len));
                        var rgbaBuf = ArrayPool<byte>.Shared.Rent(PixelHeuristicsEngine.TotalPixels * 4);
                        try
                        {
                            if (PixelHeuristicsEngine.TryDecodeToRgba64x64(
                                embeddedImg, rgbaBuf.AsSpan(0, PixelHeuristicsEngine.TotalPixels * 4),
                                out bool skippedTiny, skipTinyIcons: false) && !skippedTiny)
                            {
                                var rgba64 = rgbaBuf.AsSpan(0, PixelHeuristicsEngine.TotalPixels * 4);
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
                        }
                        finally
                        {
                            ArrayPool<byte>.Shared.Return(rgbaBuf);
                        }
                    }
                    catch
                    {
                        // Malformed embedded base64 inside SVG -> fail-closed.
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
        return hasCl || (chunked && chunkedKeepAlive);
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
            if (n <= 0) break;
            FeedSegment(ioBuf.AsSpan(0, n));
            if (hasCl) remaining -= n;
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
                return hasCl || (chunked && chunkedKeepAlive);
            }

            await WriteWithTimeoutAsync(browser, headCopy, ct).ConfigureAwait(false);
            if (rawWireBody.Length > 0)
            {
                await WriteWithTimeoutAsync(
                    browser, rawWireBody.GetBuffer().AsMemory(0, (int)rawWireBody.Length), ct)
                    .ConfigureAwait(false);
            }
            await browser.FlushAsync(ct).ConfigureAwait(false);
            return hasCl || (chunked && chunkedKeepAlive);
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

        if (fusion.Decision == PriorFusionDecision.EscalateGrayBand && _aiChannel is not null)
        {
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
        bool hitOrig = index.TryFindNearMatch(hash, activeIntensity, Constants.MihDefaultMaxHamming, out var vOrig, out int dOrig);
        bool hitMirror = mirrorHash != hash &&
            index.TryFindNearMatch(mirrorHash, activeIntensity, Constants.MihDefaultMaxHamming, out vMirror, out dMirror);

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

    private static byte[] RewriteImageHeadForServerBlur(byte[] originalHead, int blurredLength)
    {
        var baseHead = Http11.RewriteResponseHeadersForInspection(
            originalHead, stripContentEncoding: true, exactContentLength: blurredLength);
        var headStr = Encoding.ASCII.GetString(baseHead);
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
        return Encoding.ASCII.GetBytes(sb.ToString());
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
                _perceptualHashIndex.Index(phashOrig, directive, intensityBucket, ttl);
                if (phashMirror != phashOrig)
                    _perceptualHashIndex.Index(phashMirror, directive, intensityBucket, ttl);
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
    private static readonly string[] ConfigSearchPaths =
    {
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Magen", "config", "sni-bypass-il.json"),
        Path.Combine("artifacts", "sni-bypass-il.json"),
        Path.Combine("artifacts", "config", "sni-bypass-il.json"),
        Path.Combine(AppContext.BaseDirectory, "sni-bypass-il.json"),
        Path.Combine(AppContext.BaseDirectory, "config", "sni-bypass-il.json"),
    };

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
    private int _pos;
    private readonly Stream _inner;

    public ReplayReadStream(byte[] prefix, int count, Stream inner, bool returnToPool = false)
    {
        _prefix = returnToPool ? prefix : prefix[..count];
        _count = count;
        _returnToPool = returnToPool;
        _inner = inner;
    }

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
            _inner.Dispose();
        }
        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        ReturnPooledPrefix();
        await _inner.DisposeAsync().ConfigureAwait(false);
        await base.DisposeAsync().ConfigureAwait(false);
    }
}

internal readonly record struct UpstreamPoolKey(string Host, int Port, bool IsTls);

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
            // Poll for read with 0 timeout: if readable with 0 bytes available, peer closed FIN.
            if (sock.Poll(0, SelectMode.SelectRead) && sock.Available == 0)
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
/// [R11-P2-01] Bounded, domain-isolated upstream TCP/TLS connection pool (max 4 idle per key,
/// 45s TTL, max 64 total pooled sockets) to eliminate repeated TLS handshakes on image-heavy pages.
/// </summary>
internal sealed class UpstreamConnectionPool : IDisposable
{
    private const int MaxIdlePerKey = 4;
    private const int MaxTotalPooled = 64;
    private const long IdleTtlMs = 45_000;

    private readonly ConcurrentDictionary<UpstreamPoolKey, ConcurrentQueue<PooledUpstreamConnection>> _buckets = new();
    private int _totalCount;
    private int _disposed;

    public PooledUpstreamConnection? TryRent(UpstreamPoolKey key)
    {
        if (Volatile.Read(ref _disposed) != 0)
            return null;
        if (!_buckets.TryGetValue(key, out var queue))
            return null;

        long now = Environment.TickCount64;
        while (queue.TryDequeue(out var conn))
        {
            Interlocked.Decrement(ref _totalCount);
            if (now - conn.ReturnedAtTick <= IdleTtlMs && conn.IsAlive())
                return conn;
            conn.Dispose();
        }
        return null;
    }

    public bool TryReturn(UpstreamPoolKey key, PooledUpstreamConnection conn)
    {
        if (Volatile.Read(ref _disposed) != 0 || !conn.IsAlive())
            return false;

        if (Volatile.Read(ref _totalCount) >= MaxTotalPooled)
            return false;

        var queue = _buckets.GetOrAdd(key, static _ => new ConcurrentQueue<PooledUpstreamConnection>());
        if (queue.Count >= MaxIdlePerKey)
            return false;

        queue.Enqueue(conn);
        Interlocked.Increment(ref _totalCount);
        return true;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        foreach (var kv in _buckets)
        {
            while (kv.Value.TryDequeue(out var conn))
            {
                Interlocked.Decrement(ref _totalCount);
                conn.Dispose();
            }
        }
        _buckets.Clear();
    }
}
