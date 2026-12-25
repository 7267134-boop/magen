#pragma warning disable xUnit1051
namespace Magen.Tests;

using System.IO.Compression;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Interception;
using Magen.Interception.Native;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using System.IO.Hashing;
using Xunit;

/// <summary>
/// Magen 3.2 Unified — Division 2 Live Seam &amp; Adversarial Integration Test Suite.
/// Verifies zero-driver WfpAndSystemProxy enforcement, LOLBins hardening, dual-stack IPv6,
/// live HTTP CONNECT + WebProxy MITM, SSRF/DoH/Domain-Fronting blocking, gzip/&gt;16MB/SVG/magic-byte
/// image inspection, SSE non-blocking streaming, exact /32 SNI verification, and ECDSA P-256 leaf certs.
/// </summary>
public sealed class Wave32NetworkAndMitmSeamTests
{
    // ── 1. L0 WFP Proxy Enforcement, App-Scoped CRL/OCSP, QUIC/853 & SystemProxyConfigurer ──

    [Fact]
    public void WfpProxyEnforcementPlan_EliminatesBlindPermitAll_AndEnforcesQuicDotAndAppScopedCrl()
    {
        var plan = WfpFailClosedManager.BuildProxyEnforcementPlan(
            @"C:\Program Files\Magen\Magen.Core.exe",
            @"C:\Windows\System32\svchost.exe");

        // Zero blind weight-15 PERMIT-ALL without ALE_APP_ID condition.
        Assert.DoesNotContain(plan, r =>
            r.Action == WfpNative.FWP_ACTION_PERMIT && r.Weight == 15 && !r.RequiresAppIdCondition);

        // Magen.Core.exe permitted at weight 15 via ALE_APP_ID on V4 & V6.
        Assert.Contains(plan, r => r.Key == WfpFailClosedManager.PermitMagenCoreV4Key && r.Weight == 15 && r.RequiresAppIdCondition);
        Assert.Contains(plan, r => r.Key == WfpFailClosedManager.PermitMagenCoreV6Key && r.Weight == 15 && r.RequiresAppIdCondition);

        // CRL/OCSP TCP/80 strictly scoped via ALE_APP_ID to lsass.exe (MED-26 closes svchost BITS/WinHTTP TCP/80 bypass by default).
        Assert.Contains(plan, r => r.Key == WfpFailClosedManager.PermitCrlOcspLsassV4Key && r.RemotePort == 80 && r.RequiresAppIdCondition);
        Assert.Contains(plan, r => r.Key == WfpFailClosedManager.PermitCrlOcspLsassV6Key && r.RemotePort == 80 && r.RequiresAppIdCondition);
        Assert.DoesNotContain(plan, r => r.Key == WfpFailClosedManager.PermitCrlOcspV4Key);
        Assert.DoesNotContain(plan, r => r.Key == WfpFailClosedManager.PermitCrlOcspV6Key);

        // QUIC (UDP/443) and DoT/DoQ (TCP+UDP/853) blocked at weight 12 on V4 & V6.
        Assert.Contains(plan, r => r.Key == WfpFailClosedManager.BlockQuicUdp443V4Key && r.Action == WfpNative.FWP_ACTION_BLOCK && r.Protocol == 17 && r.RemotePort == 443 && r.Weight == 12);
        Assert.Contains(plan, r => r.Key == WfpFailClosedManager.BlockQuicUdp443V6Key && r.Action == WfpNative.FWP_ACTION_BLOCK && r.Protocol == 17 && r.RemotePort == 443 && r.Weight == 12);
        Assert.Contains(plan, r => r.Key == WfpFailClosedManager.BlockDotTcp853V4Key && r.Action == WfpNative.FWP_ACTION_BLOCK && r.Protocol == 6 && r.RemotePort == 853 && r.Weight == 12);
        Assert.Contains(plan, r => r.Key == WfpFailClosedManager.BlockDoqUdp853V4Key && r.Action == WfpNative.FWP_ACTION_BLOCK && r.Protocol == 17 && r.RemotePort == 853 && r.Weight == 12);

        // Direct outbound HTTP/HTTPS/DNS blocked at weight 10 to force all browsers through 127.0.0.1:8443.
        Assert.Contains(plan, r => r.Key == WfpFailClosedManager.BlockDirectHttp80V4Key && r.Action == WfpNative.FWP_ACTION_BLOCK && r.RemotePort == 80 && r.Weight == 10);
        Assert.Contains(plan, r => r.Key == WfpFailClosedManager.BlockDirectHttps443V4Key && r.Action == WfpNative.FWP_ACTION_BLOCK && r.RemotePort == 443 && r.Weight == 10);
        Assert.Contains(plan, r => r.Key == WfpFailClosedManager.BlockDirectDnsUdp53V4Key && r.Action == WfpNative.FWP_ACTION_BLOCK && r.RemotePort == 53 && r.Weight == 10);
    }

    [Fact]
    public async Task WinDivertBoundary_WfpAndSystemProxy_ActivatesAndRestoresSystemProxyConfigurer()
    {
        bool enabled = false;
        bool restored = false;
        using var configurer = new SystemProxyConfigurer(
            NullLogger<SystemProxyConfigurer>.Instance,
            proxyPort: Constants.MitmProxyPort,
            applyOverride: () => { enabled = true; return true; },
            restoreOverride: () => { restored = true; });

        using var correlation = new ProcessCorrelationTable(sweepInterval: Timeout.InfiniteTimeSpan);
        var trust = new TrustClassifier(new NullProcessReputationProvider());
        using var reverseNat = new ReverseNatTable(sweepInterval: Timeout.InfiniteTimeSpan);
        using var boundary = new WinDivertBoundary(
            correlation,
            trust,
            reverseNat,
            new SocketContextCapture(correlation, trust, NullLogger<SocketContextCapture>.Instance, reverseNat: reverseNat),
            NullLogger<WinDivertBoundary>.Instance,
            new InterceptionOptions { Mode = InterceptionMode.WfpAndSystemProxy },
            nativeLibraryProbe: _ => false,
            systemProxyConfigurer: configurer);

        await boundary.StartAsync(CancellationToken.None);
        Assert.True(enabled);
        Assert.True(configurer.IsActive);
        Assert.True(boundary.IsActivelyRoutingTraffic);

        await boundary.StopAsync();
        Assert.True(restored);
        Assert.False(configurer.IsActive);
        Assert.False(boundary.IsActivelyRoutingTraffic);
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\curl.exe")]
    [InlineData(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")]
    [InlineData(@"C:\Program Files\PowerShell\7\pwsh.exe")]
    [InlineData(@"C:\Windows\System32\certutil.exe")]
    [InlineData(@"C:\Windows\System32\mshta.exe")]
    [InlineData(@"C:\Windows\System32\wsl.exe")]
    public void TrustClassifier_DeniesTrustedSystemBypass_ForMicrosoftSignedLolBins(string exePath)
    {
        var policy = new TrustPolicyDocument(
            TrustEnabled: true,
            Rules: new List<TrustRule>
            {
                new TrustRule("sys32", TrustRuleMatchType.PathPrefix, @"c:\windows\system32\", TrafficTrust.TrustedSystem, RequireSignature: true),
                new TrustRule("ms-pub", TrustRuleMatchType.PublisherExact, "Microsoft Windows", TrafficTrust.TrustedSystem, RequireSignature: true),
            });

        var classifier = new TrustClassifier(
            new FakeSignedReputationProvider(exePath, "Microsoft Windows"),
            policy,
            getProcessStartTimeUtcTicks: _ => 12345L);

        var decision = classifier.Classify(pid: 9001, nowTicks: DateTime.UtcNow.Ticks);
        Assert.Equal(TrafficTrust.UntrustedWeb, decision.Trust);
        Assert.Equal(TrustAction.InspectFull, decision.Action);
        Assert.StartsWith("lolbin-pinned:", decision.RuleId, StringComparison.Ordinal);
    }

    [Fact]
    public void ProcessCorrelationTable_SupportsDualStackIpv6Flows()
    {
        using var table = new ProcessCorrelationTable(sweepInterval: Timeout.InfiniteTimeSpan);
        var now = DateTimeOffset.UtcNow.UtcTicks;
        var ipv6 = IPAddress.Parse("2001:db8::42");

        table.OnConnectV6(pid: 7777, ipv6, srcPort: 54321, proto: FlowInfo.ProtoTcp, nowTicks: now);
        Assert.True(table.TryGetV6(ipv6, 54321, FlowInfo.ProtoTcp, now + 1000, out var pid, out _));
        Assert.Equal(7777u, pid);
        Assert.True(table.RemoveV6(ipv6, 54321, FlowInfo.ProtoTcp));
        Assert.False(table.TryGetV6(ipv6, 54321, FlowInfo.ProtoTcp, now + 2000, out _, out _));
    }

    // ── 2. CertificateAuthority ECDSA P-256 & Validity Window ──

    [Fact]
    public void CertificateAuthority_ForgesEcdsaP256LeafCert_With90DayValidity()
    {
        using var ca = new CertificateAuthority(autoInstallRootCaAtRuntime: false);
        var leaf = ca.ForgeServerCertificate("secure.example.org");

        Assert.True(leaf.HasPrivateKey);
        using var ecdsa = leaf.GetECDsaPrivateKey();
        Assert.NotNull(ecdsa);
        Assert.Equal(256, ecdsa!.KeySize);
        Assert.True(leaf.NotBefore.ToUniversalTime() <= DateTime.UtcNow);
        Assert.True((leaf.NotAfter.ToUniversalTime() - DateTime.UtcNow).TotalDays <= 91);
    }

    // ── 3. Http11 Framing, Missing Host, Magic-Byte Sniffing & SSRF Ranges ──

    [Fact]
    public void Http11_RejectsMissingHostHeader_AndSniffsMagicMediaBytes()
    {
        var noHostReq = "GET /index.html HTTP/1.1\r\nUser-Agent: Test\r\n\r\n"u8;
        var framing = Http11.ValidateRequestFraming(noHostReq);
        Assert.Equal(HttpFramingKind.Invalid, framing.Kind);
        Assert.Contains("Host", framing.RejectionReason, StringComparison.OrdinalIgnoreCase);

        Assert.Equal(SniffedMediaKind.RasterImage, Http11.SniffMagicMediaKind(new byte[] { 0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10 }));
        Assert.Equal(SniffedMediaKind.RasterImage, Http11.SniffMagicMediaKind(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }));
        Assert.Equal(SniffedMediaKind.Svg, Http11.SniffMagicMediaKind("  <svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"u8));
        Assert.Equal(SniffedMediaKind.Video, Http11.SniffMagicMediaKind(new byte[] { 0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42 }));

        Assert.True(MitmProxyCore.IsDisallowedUpstreamAddress(IPAddress.Parse("127.0.0.1")));
        Assert.True(MitmProxyCore.IsDisallowedUpstreamAddress(IPAddress.Parse("::1")));
        Assert.True(MitmProxyCore.IsDisallowedUpstreamAddress(IPAddress.Parse("169.254.169.254")));
        Assert.True(MitmProxyCore.IsDisallowedUpstreamAddress(IPAddress.Parse("10.0.0.5")));
        Assert.True(MitmProxyCore.IsDisallowedUpstreamAddress(IPAddress.Parse("192.168.1.1")));
        Assert.True(MitmProxyCore.IsDisallowedUpstreamAddress(IPAddress.Parse("fc00::1")));
        Assert.False(MitmProxyCore.IsDisallowedUpstreamAddress(IPAddress.Parse("93.184.216.34")));
    }

    // ── 4. LIVE E2E: Real MitmProxyCore + Real HttpClient/WebProxy (HTTP CONNECT, SSRF, DNS Block, Domain Fronting, Gzip Image, >16MB, SVG, SSE) ──

    [Fact]
    public async Task LiveMitmProxy_HttpConnect_BlocksSsrfLoopback8099_AndBlockedDomain_ViaFastPath()
    {
        using var ca = new CertificateAuthority(autoInstallRootCaAtRuntime: false);
        var scoring = new TextScoringEngine(new[] { "blockedword" });
        var fastPath = new StubFastPathEngine(d =>
            d.Contains("blocked.example", StringComparison.OrdinalIgnoreCase) ? VerdictKind.Block : VerdictKind.Allow);

        using var proxy = new MitmProxyCore(
            ca, scoring, NullLogger<MitmProxyCore>.Instance,
            fastPathEngine: fastPath,
            listenPort: 0,
            allowLoopbackUpstreamForTesting: false);
        proxy.Start();

        // 1) SSRF defense: CONNECT 127.0.0.1:8099 (LoopbackConfigApi) MUST return 403 Forbidden.
        var ssrfResp = await SendRawTcpAsync(proxy.BoundPort,
            "CONNECT 127.0.0.1:8099 HTTP/1.1\r\nHost: 127.0.0.1:8099\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 403 Forbidden", ssrfResp, StringComparison.Ordinal);

        // 2) Pre-Connect DNS Gate: CONNECT blocked.example:443 MUST return 403 Forbidden BEFORE upstream dial.
        var dnsBlockResp = await SendRawTcpAsync(proxy.BoundPort,
            "CONNECT blocked.example:443 HTTP/1.1\r\nHost: blocked.example:443\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 403 Forbidden", dnsBlockResp, StringComparison.Ordinal);

        // 3) DoH defense: CONNECT dns.google:443 MUST return 403 Forbidden.
        var dohResp = await SendRawTcpAsync(proxy.BoundPort,
            "CONNECT dns.google:443 HTTP/1.1\r\nHost: dns.google:443\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 403 Forbidden", dohResp, StringComparison.Ordinal);

        // 4) CONNECT with smuggled Content-Length MUST return 400 Bad Request.
        var smuggleResp = await SendRawTcpAsync(proxy.BoundPort,
            "CONNECT clean.example:443 HTTP/1.1\r\nHost: clean.example:443\r\nContent-Length: 5\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 400 Bad Request", smuggleResp, StringComparison.Ordinal);
    }

    [Fact]
    public async Task LiveMitmProxy_HttpClientWithWebProxy_ConnectsHttps_BlocksDomainFronting_GzipImage_OversizedImage_AndSvg()
    {
        using var ca = new CertificateAuthority(autoInstallRootCaAtRuntime: false);
        var originCert = ca.ForgeServerCertificate("127.0.0.1");

        // Build deterministic PNG-headered image payloads (>= 4 KB) without native SkiaSharp dependency on Linux CI.
        var blockedPngBytes = CreateDeterministicPngPayload(8192, seed: 0xA5);
        var gzippedBlockedPng = GzipCompress(blockedPngBytes);
        var cleanPngBytes = CreateDeterministicPngPayload(8192, seed: 0x3C);
        ulong blockedPngHash = XxHash64.HashToUInt64(blockedPngBytes);
        ulong cleanPngHash = XxHash64.HashToUInt64(cleanPngBytes);
        var verdictStore = new StubVerdictStore(new Dictionary<ulong, ActionDirective>
        {
            [blockedPngHash] = ActionDirective.BlockConnection,
            [cleanPngHash] = ActionDirective.Allow,
        });

        // Spin up a real local TLS origin server serving clean HTML, gzipped skin image, >16MB image, active SVG, and SSE.
        using var originListener = new TcpListener(IPAddress.Loopback, 0);
        originListener.Start();
        int originPort = ((IPEndPoint)originListener.LocalEndpoint).Port;
        using var originCts = new CancellationTokenSource();

        var originTask = Task.Run(async () =>
        {
            while (!originCts.IsCancellationRequested)
            {
                TcpClient? c = null;
                try
                {
                    c = await originListener.AcceptTcpClientAsync(originCts.Token);
                    _ = Task.Run(async () =>
                    {
                        using var client = c;
                        await using var ssl = new SslStream(client.GetStream(), leaveInnerStreamOpen: false);
                        await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                        {
                            ServerCertificate = originCert,
                            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                        }, originCts.Token);

                        var reqBuf = new byte[4096];
                        int n = await ssl.ReadAsync(reqBuf, originCts.Token);
                        if (n <= 0) return;
                        var reqText = Encoding.ASCII.GetString(reqBuf, 0, n);

                        if (reqText.Contains("GET /clean-html ", StringComparison.Ordinal))
                        {
                            var body = "<html><body><h1>Shalom Magen 3.2</h1></body></html>"u8.ToArray();
                            var hdr = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n");
                            await ssl.WriteAsync(hdr, originCts.Token);
                            await ssl.WriteAsync(body, originCts.Token);
                        }
                        else if (reqText.Contains("GET /gzip-skin.png ", StringComparison.Ordinal))
                        {
                            var hdr = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Encoding: gzip\r\nContent-Length: {gzippedBlockedPng.Length}\r\nConnection: close\r\n\r\n");
                            await ssl.WriteAsync(hdr, originCts.Token);
                            await ssl.WriteAsync(gzippedBlockedPng, originCts.Token);
                        }
                        else if (reqText.Contains("GET /clean.png ", StringComparison.Ordinal))
                        {
                            var hdr = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {cleanPngBytes.Length}\r\nConnection: close\r\n\r\n");
                            await ssl.WriteAsync(hdr, originCts.Token);
                            await ssl.WriteAsync(cleanPngBytes, originCts.Token);
                        }
                        else if (reqText.Contains("GET /disguised-octet.bin ", StringComparison.Ordinal))
                        {
                            var hdr = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {blockedPngBytes.Length}\r\nConnection: close\r\n\r\n");
                            await ssl.WriteAsync(hdr, originCts.Token);
                            await ssl.WriteAsync(blockedPngBytes, originCts.Token);
                        }
                        else if (reqText.Contains("GET /oversized.jpg ", StringComparison.Ordinal))
                        {
                            // > 16 MB image stream -> MUST fail-closed (403) without fail-open passthrough.
                            int totalSize = (16 * 1024 * 1024) + 65536;
                            var hdr = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: {totalSize}\r\nConnection: close\r\n\r\n");
                            await ssl.WriteAsync(hdr, originCts.Token);
                            var chunk = new byte[65536];
                            chunk[0] = 0xFF; chunk[1] = 0xD8; chunk[2] = 0xFF;
                            int remaining = totalSize;
                            while (remaining > 0)
                            {
                                int toSend = Math.Min(chunk.Length, remaining);
                                try { await ssl.WriteAsync(chunk.AsMemory(0, toSend), originCts.Token); }
                                catch { break; }
                                remaining -= toSend;
                            }
                        }
                        else if (reqText.Contains("GET /evil.svg ", StringComparison.Ordinal))
                        {
                            var svg = "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>"u8.ToArray();
                            var hdr = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\nContent-Length: {svg.Length}\r\nConnection: close\r\n\r\n");
                            await ssl.WriteAsync(hdr, originCts.Token);
                            await ssl.WriteAsync(svg, originCts.Token);
                        }
                        else if (reqText.Contains("GET /stream.sse ", StringComparison.Ordinal))
                        {
                            var hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"u8.ToArray();
                            await ssl.WriteAsync(hdr, originCts.Token);
                            await ssl.WriteAsync("data: hello chunk 1\n\n"u8.ToArray(), originCts.Token);
                            await ssl.FlushAsync(originCts.Token);
                        }
                        await ssl.FlushAsync(originCts.Token);
                    });
                }
                catch { c?.Dispose(); break; }
            }
        });

        var scoring = new TextScoringEngine(new[] { "forbiddenword" });
        var pixelEngine = new PixelHeuristicsEngine();
        using var proxy = new MitmProxyCore(
            ca, scoring, NullLogger<MitmProxyCore>.Instance,
            pixelHeuristics: pixelEngine,
            policyProvider: () => UnifiedPolicySnapshot.Create(85),
            verdictStore: verdictStore,
            listenPort: 0,
            allowLoopbackUpstreamForTesting: true);
        proxy.Start();

        try
        {
            using var handler = new SocketsHttpHandler
            {
                Proxy = new WebProxy($"http://127.0.0.1:{proxy.BoundPort}"),
                UseProxy = true,
                SslOptions = new SslClientAuthenticationOptions
                {
                    RemoteCertificateValidationCallback = (_, _, _, _) => true
                }
            };
            using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };

            // 1) Real HTTP CONNECT + clean HTML via WebProxy
            var cleanResp = await http.GetAsync($"https://127.0.0.1:{originPort}/clean-html");
            Assert.Equal(HttpStatusCode.OK, cleanResp.StatusCode);
            var cleanBody = await cleanResp.Content.ReadAsStringAsync();
            Assert.Contains("Shalom Magen 3.2", cleanBody, StringComparison.Ordinal);

            // 2) Clean non-skin PNG passes through
            var cleanImgResp = await http.GetAsync($"https://127.0.0.1:{originPort}/clean.png");
            Assert.Equal(HttpStatusCode.OK, cleanImgResp.StatusCode);

            // 3) Gzip-compressed image is decompressed BEFORE XxHash64/PixelHeuristics and BLOCKED (403)!
            var gzipImgResp = await http.GetAsync($"https://127.0.0.1:{originPort}/gzip-skin.png");
            Assert.Equal(HttpStatusCode.Forbidden, gzipImgResp.StatusCode);

            // 3b) PNG disguised as application/octet-stream is sniffed via Magic-Bytes and BLOCKED (403)!
            var sniffImgResp = await http.GetAsync($"https://127.0.0.1:{originPort}/disguised-octet.bin");
            Assert.Equal(HttpStatusCode.Forbidden, sniffImgResp.StatusCode);

            // 4) >16 MB oversized image is BLOCKED Fail-Closed (403) instead of Fail-Open!
            var bigImgResp = await http.GetAsync($"https://127.0.0.1:{originPort}/oversized.jpg");
            Assert.Equal(HttpStatusCode.Forbidden, bigImgResp.StatusCode);

            // 5) Standalone active SVG (<script>) is BLOCKED (403)!
            var svgResp = await http.GetAsync($"https://127.0.0.1:{originPort}/evil.svg");
            Assert.Equal(HttpStatusCode.Forbidden, svgResp.StatusCode);

            // 6) SSE (text/event-stream) streams immediately without EOF buffering hang!
            var sseResp = await http.GetAsync($"https://127.0.0.1:{originPort}/stream.sse", HttpCompletionOption.ResponseHeadersRead);
            Assert.Equal(HttpStatusCode.OK, sseResp.StatusCode);
            var sseText = await sseResp.Content.ReadAsStringAsync();
            Assert.Contains("hello chunk 1", sseText, StringComparison.Ordinal);

            // 7) Domain Fronting over CONNECT: CONNECT 127.0.0.1:<originPort> with HTTP Host: evil-fronted.com -> 400 Bad Request!
            using var dfTcp = new TcpClient();
            await dfTcp.ConnectAsync(IPAddress.Loopback, proxy.BoundPort);
            var dfNet = dfTcp.GetStream();
            var connBytes = Encoding.ASCII.GetBytes($"CONNECT 127.0.0.1:{originPort} HTTP/1.1\r\nHost: 127.0.0.1:{originPort}\r\n\r\n");
            await dfNet.WriteAsync(connBytes);
            var connRespBuf = new byte[256];
            int connRead = await dfNet.ReadAsync(connRespBuf);
            Assert.Contains("200 Connection Established", Encoding.ASCII.GetString(connRespBuf, 0, connRead), StringComparison.Ordinal);

            await using var dfSsl = new SslStream(dfNet, leaveInnerStreamOpen: false, (_, _, _, _) => true);
            await dfSsl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "127.0.0.1" });
            await dfSsl.WriteAsync("GET /clean-html HTTP/1.1\r\nHost: evil-fronted.com\r\nConnection: close\r\n\r\n"u8.ToArray());
            await dfSsl.FlushAsync();
            var dfRespBuf = new byte[512];
            int dfRead = await dfSsl.ReadAsync(dfRespBuf);
            Assert.StartsWith("HTTP/1.1 400 Bad Request", Encoding.ASCII.GetString(dfRespBuf, 0, dfRead), StringComparison.Ordinal);
        }
        finally
        {
            originCts.Cancel();
            originListener.Stop();
            try { await originTask; } catch { }
        }
    }

    // ── Helpers ──

    private static async Task<string> SendRawTcpAsync(int port, string rawRequest)
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, port);
        await using var stream = tcp.GetStream();
        var bytes = Encoding.ASCII.GetBytes(rawRequest);
        await stream.WriteAsync(bytes);
        await stream.FlushAsync();

        var buf = new byte[2048];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        int read = await stream.ReadAsync(buf, cts.Token);
        return Encoding.UTF8.GetString(buf, 0, read);
    }

    private static byte[] CreateDeterministicPngPayload(int length, byte seed)
    {
        var buf = new byte[length];
        // Valid 8-byte PNG magic header
        buf[0] = 0x89; buf[1] = 0x50; buf[2] = 0x4E; buf[3] = 0x47;
        buf[4] = 0x0D; buf[5] = 0x0A; buf[6] = 0x1A; buf[7] = 0x0A;
        for (int i = 8; i < length; i++)
            buf[i] = (byte)((i * 31 + seed) & 0xFF);
        return buf;
    }

    private sealed class StubVerdictStore(Dictionary<ulong, ActionDirective> map) : IShardedVerdictStore
    {
        public uint CurrentPolicyEpoch => 1;
        public long RamHitCount => 0;
        public long DiskHitCount => 0;
        public long BloomMissSkipCount => 0;
        public void AdvancePolicyEpoch() { }
        public bool TryGet(VerdictNamespace ns, ulong keyHash64, byte intensityBucket, out CachedVerdictEntry entry, ulong secondaryKeyHash64 = 0)
        {
            if (ns == VerdictNamespace.AssetHash && map.TryGetValue(keyHash64, out var dir))
            {
                entry = CachedVerdictEntry.Create(keyHash64, ns, dir, intensityBucket, 1u, (uint)DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds());
                return true;
            }
            entry = default;
            return false;
        }
        public void Put(VerdictNamespace ns, ulong keyHash64, ActionDirective directive, byte intensityBucket, TimeSpan ttl, ulong secondaryKeyHash64 = 0) { }
        public void PutCostAware(VerdictNamespace ns, ulong keyHash64, ActionDirective directive, byte intensityBucket, ComputeCostTier costTier, ContentVolatility volatility, bool isGraylist = false, TimeSpan? baseTtlOverride = null) { }
        public void Flush() { }
        public void Dispose() { }
    }

    private static byte[] GzipCompress(byte[] raw)
    {
        using var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionLevel.Fastest, leaveOpen: true))
            gz.Write(raw, 0, raw.Length);
        return ms.ToArray();
    }

    private sealed class FakeSignedReputationProvider(string imagePath, string publisher) : IProcessReputationProvider
    {
        public string? GetImagePath(uint pid) => imagePath;
        public string? GetSignerPublisher(string path) => publisher;
        public bool? IsSignatureValid(string path) => true;
    }

    private sealed class StubFastPathEngine(Func<string, VerdictKind> eval) : IFastPathEngine
    {
        public VerdictKind EvaluateDomain(string domain) => eval(domain);
    }
}
