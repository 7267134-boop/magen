using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Shared;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Magen.Tests.Wave04;

/// <summary>
/// Wave 04 (SCR-20261221-04) — Agent A verification suite:
/// CRIT-11 (Host:port &amp; IPv6 normalization in L1/L0.5 policy),
/// HIGH-04 (Non-TLS payload rejection inside CONNECT on ANY port),
/// HIGH-05 (Plain-HTTP port allowlist &amp; ConfigApiOptions.Port wiring),
/// HIGH-06 (Upstream TLS online certificate revocation check),
/// HIGH-07 (DNS Sinkhole UDP loopback binding, RemoteEndPoint/TXID/QNAME/RCLASS/TC checks),
/// HIGH-11 (HTTP/1.1 Keep-Alive pipelined trailing byte preservation),
/// CRIT-13 seam (Fragmented plain-HTTP absolute-form header reassembly).
/// </summary>
public sealed class Wave04_AgentA_MitmRequestConnectDnsTests : IClassFixture<Wave04SharedCaFixture>
{
    private readonly CertificateAuthority _sharedCa;
    public Wave04_AgentA_MitmRequestConnectDnsTests(Wave04SharedCaFixture fixture) => _sharedCa = fixture.Ca;

    private sealed class StaticFastPathEngine : IFastPathEngine
    {
        private readonly HashSet<string> _blocked;

        public StaticFastPathEngine(params string[] blockedDomains)
        {
            _blocked = new HashSet<string>(blockedDomains, StringComparer.OrdinalIgnoreCase);
        }

        public VerdictKind EvaluateDomain(string domain)
            => _blocked.Contains(MitmProxyCore.NormalizeHostForPolicy(domain))
                ? VerdictKind.Block
                : VerdictKind.Unclear;

        public VerdictKind EvaluateIp(uint ipv4HostOrder) => VerdictKind.Unclear;
        public ValueTask LoadSnapshotAsync(string snapshotPath, CancellationToken ct) => ValueTask.CompletedTask;
    }

    private sealed class StaticUrlPrefixStore : IUrlPrefixRuleStore
    {
        private readonly Dictionary<string, ActionDirective> _rules = new(StringComparer.OrdinalIgnoreCase);

        public void AddRule(string hostAndPath, ActionDirective directive, byte minIntensity = 0, bool isUserOverride = false)
            => _rules[hostAndPath] = directive;

        public bool TryEvaluate(string host, string pathAndQuery, byte activeIntensity, out ActionDirective directive)
        {
            if (_rules.TryGetValue($"{host}{pathAndQuery}", out directive))
                return true;
            directive = ActionDirective.Allow;
            return false;
        }

        public bool TryEvaluateUrl(string fullUrl, byte activeIntensity, out ActionDirective directive)
        {
            if (_rules.TryGetValue(fullUrl, out directive))
                return true;
            directive = ActionDirective.Allow;
            return false;
        }
    }

    private static DomainVerdictEngine CreateVerdictEngine(string[] blockedDomains, string[] allowedDomains)
    {
        var rules = new RadixRuleSet();
        foreach (var b in blockedDomains) rules.Block(b);
        foreach (var a in allowedDomains) rules.Allow(a);
        return new DomainVerdictEngine(BinaryFuseFilter.Create(blockedDomains), rules, allowedFilter: BinaryFuseFilter.Create(allowedDomains));
    }

    // =========================================================================
    // CRIT-11: Host:port & IPv6 normalization in DomainVerdictEngine + MitmProxyCore
    // =========================================================================

    [Theory]
    [InlineData("blocked.example.com", "blocked.example.com")]
    [InlineData("blocked.example.com:80", "blocked.example.com")]
    [InlineData("blocked.example.com:443", "blocked.example.com")]
    [InlineData("blocked.example.com:8080", "blocked.example.com")]
    [InlineData("blocked.example.com:8443", "blocked.example.com")]
    [InlineData("BLOCKED.EXAMPLE.COM:80", "blocked.example.com")]
    [InlineData("blocked.example.com.:80", "blocked.example.com")]
    [InlineData("  blocked.example.com:443  ", "blocked.example.com")]
    [InlineData("[2606:4700:4700::1111]:443", "2606:4700:4700::1111")]
    [InlineData("[2606:4700:4700::1111]", "2606:4700:4700::1111")]
    [InlineData("[::1]:8080", "::1")]
    [InlineData("2606:4700:4700::1111", "2606:4700:4700::1111")]
    [InlineData("1.1.1.1:443", "1.1.1.1")]
    [InlineData("8.8.8.8:80", "8.8.8.8")]
    [InlineData("dns.google.:443", "dns.google")]
    [InlineData("", "")]
    [InlineData("   ", "")]
    [InlineData(null, "")]
    public void Crit11_NormalizeHostForPolicy_StripsPortBracketsAndTrailingDots(string? input, string expected)
    {
        Assert.Equal(expected, MitmProxyCore.NormalizeHostForPolicy(input));
    }

    [Theory]
    [InlineData("1.1.1.1:443", true)]
    [InlineData("1.1.1.1:80", true)]
    [InlineData("8.8.8.8:8443", true)]
    [InlineData("dns.google:443", true)]
    [InlineData("dns.google.:443", true)]
    [InlineData("cloudflare-dns.com:80", true)]
    [InlineData("mozilla.cloudflare-dns.com:443", true)]
    [InlineData("[2606:4700:4700::1111]:443", true)]
    [InlineData("[2001:4860:4860::8888]:443", true)]
    [InlineData("dns.quad9.net:8443", true)]
    [InlineData("doh.opendns.com:443", true)]
    [InlineData("dns.nextdns.io:443", true)]
    [InlineData("doh.cleanbrowsing.org:443", true)]
    [InlineData("safe.example.org:443", false)]
    [InlineData("wikipedia.org:80", false)]
    [InlineData("", false)]
    public void Crit11_IsBlockedDohHost_CatchesPortSuffixedAndIpv6BracketedResolvers(string host, bool expectedBlocked)
    {
        Assert.Equal(expectedBlocked, MitmProxyCore.IsBlockedDohHost(host));
    }

    [Theory]
    [InlineData("evil.example.com")]
    [InlineData("evil.example.com:80")]
    [InlineData("evil.example.com:8080")]
    [InlineData("evil.example.com:443")]
    [InlineData("EVIL.EXAMPLE.COM:80")]
    [InlineData("evil.example.com.:80")]
    [InlineData("sub.evil.example.com:80")]
    [InlineData("deep.sub.evil.example.com:8080")]
    [InlineData("  evil.example.com:80  ")]
    [InlineData("evil.example.com:65535")]
    public void Crit11_DomainVerdictEngine_BlocksHostWithPortSuffix(string candidate)
    {
        using var engine = CreateVerdictEngine(
            new[] { "evil.example.com" },
            new[] { "good.example.com" });

        Assert.Equal(VerdictKind.Block, engine.EvaluateDomain(candidate));
    }

    [Theory]
    [InlineData("good.example.com")]
    [InlineData("good.example.com:80")]
    [InlineData("good.example.com:443")]
    [InlineData("sub.good.example.com:8080")]
    [InlineData("GOOD.EXAMPLE.COM.:443")]
    public void Crit11_DomainVerdictEngine_AllowsWhitelistedHostWithPortSuffix(string candidate)
    {
        using var engine = CreateVerdictEngine(
            new[] { "evil.example.com" },
            new[] { "good.example.com" });

        Assert.Equal(VerdictKind.Allow, engine.EvaluateDomain(candidate));
    }

    [Fact]
    public async Task Crit11_LivePlainHttp_HostWithPortSuffix_IsBlockedByFastPath()
    {
        using var fastPath = CreateVerdictEngine(
            new[] { "blocked-port-test.example" },
            Array.Empty<string>());

        using var upstreamListener = new TcpListener(IPAddress.Loopback, 0);
        upstreamListener.Start();
        int upstreamPort = ((IPEndPoint)upstreamListener.LocalEndpoint).Port;

        using var proxy = new MitmProxyCore(
            _sharedCa, new TextScoringEngine(), logger: null,
            fastPathEngine: fastPath,
            listenPort: 0,
            allowLoopbackUpstreamForTesting: true);
        proxy.Start();

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, proxy.BoundPort, cts.Token);
        await using var stream = client.GetStream();

        // Plain HTTP absolute-form targeting loopback upstream, with Host carrying :port suffix
        var req = $"GET http://127.0.0.1:{upstreamPort}/index.html HTTP/1.1\r\n" +
                  $"Host: blocked-port-test.example:80\r\n" +
                  $"Connection: close\r\n\r\n";
        // Wait: TryRewriteAbsoluteFormRequest normalizes Host to URI authority (127.0.0.1:upstreamPort).
        // To test plain-HTTP Host: blocked:80 directly through RelayHttpAsync, send origin-form where
        // ResolveUpstreamEndpointAsync dials 127.0.0.1:upstreamPort OR send absolute-form to blocked-port-test.example:80!
        var absBlockedReq = "GET http://blocked-port-test.example:80/page HTTP/1.1\r\n" +
                            "Host: blocked-port-test.example:80\r\n" +
                            "Connection: close\r\n\r\n";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(absBlockedReq), cts.Token);
        await stream.FlushAsync(cts.Token);

        var respBuf = new byte[4096];
        int read = await stream.ReadAsync(respBuf, cts.Token);
        var respText = Encoding.UTF8.GetString(respBuf, 0, read);

        Assert.Contains("403", respText);
        Assert.False(upstreamListener.Pending());
    }

    // =========================================================================
    // HIGH-04: Reject non-TLS payload inside CONNECT on ANY port (443, 8443, etc.)
    // =========================================================================

    [Theory]
    [InlineData("GET /secret HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")]
    [InlineData("POST /exfil HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\n\r\ndata")]
    [InlineData("SSH-2.0-OpenSSH_9.0\r\n")]
    [InlineData("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")]
    [InlineData("PLAIN_NON_TLS_TUNNEL_PAYLOAD_BYTES")]
    public async Task High04_LiveConnect_OnNon443Port_RejectsNonTlsPayloadFailClosed(string nonTlsPayload)
    {
        int upstreamHitCount = 0;
        using var upstreamListener = new TcpListener(IPAddress.Loopback, 0);
        upstreamListener.Start();
        int upstreamPort = ((IPEndPoint)upstreamListener.LocalEndpoint).Port;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var acceptTask = Task.Run(async () =>
        {
            try
            {
                using var s = await upstreamListener.AcceptTcpClientAsync(cts.Token);
                Interlocked.Increment(ref upstreamHitCount);
            }
            catch { /* expected: proxy never dials upstream */ }
        }, cts.Token);

        using var proxy = new MitmProxyCore(
            _sharedCa, new TextScoringEngine(), logger: null,
            listenPort: 0,
            allowLoopbackUpstreamForTesting: true);
        proxy.Start();

        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, proxy.BoundPort, cts.Token);
        await using var stream = client.GetStream();

        // CONNECT to ephemeral non-443 port (same code path as :8443)
        var connectReq = $"CONNECT 127.0.0.1:{upstreamPort} HTTP/1.1\r\nHost: 127.0.0.1:{upstreamPort}\r\n\r\n";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(connectReq), cts.Token);
        await stream.FlushAsync(cts.Token);

        var respBuf = new byte[1024];
        int n = await stream.ReadAsync(respBuf, cts.Token);
        var respStr = Encoding.ASCII.GetString(respBuf, 0, n);
        Assert.Contains("200 Connection Established", respStr);

        // Now send non-TLS bytes inside the CONNECT tunnel -> must be closed without dialing upstream!
        await stream.WriteAsync(Encoding.ASCII.GetBytes(nonTlsPayload), cts.Token);
        await stream.FlushAsync(cts.Token);

        int after = await stream.ReadAsync(respBuf, cts.Token);
        Assert.Equal(0, after); // clean fail-closed EOF
        Assert.Equal(0, Volatile.Read(ref upstreamHitCount));

        cts.Cancel();
        try { await acceptTask; } catch { }
    }

    // =========================================================================
    // HIGH-05: Port allowlist for plain-HTTP & CONNECT + ConfigApiOptions.Port DI
    // =========================================================================

    [Theory]
    [InlineData(80, false, true)]
    [InlineData(8080, false, true)]
    [InlineData(443, false, false)]
    [InlineData(8443, false, false)]
    [InlineData(22, false, false)]
    [InlineData(25, false, false)]
    [InlineData(53, false, false)]
    [InlineData(135, false, false)]
    [InlineData(445, false, false)]
    [InlineData(3389, false, false)]
    [InlineData(8099, false, false)]
    [InlineData(53353, false, false)]
    [InlineData(9123, false, false)]
    [InlineData(12345, false, false)]
    [InlineData(0, false, false)]
    [InlineData(-1, false, false)]
    [InlineData(65536, false, false)]
    [InlineData(80, true, true)]
    [InlineData(8080, true, true)]
    [InlineData(12345, true, true)]
    [InlineData(8099, true, false)]
    [InlineData(9123, true, false)]
    [InlineData(53353, true, false)]
    [InlineData(22, true, false)]
    public void High05_IsAllowedPlainHttpPort_EnforcesAllowlistAndProtectedPorts(
        int port, bool allowLoopbackTesting, bool expected)
    {
        using var proxy = new MitmProxyCore(
            _sharedCa, new TextScoringEngine(), logger: null,
            listenPort: 0,
            allowLoopbackUpstreamForTesting: allowLoopbackTesting,
            protectedConfigApiPort: 9123);

        Assert.Equal(expected, proxy.IsAllowedPlainHttpPort(port));
    }

    [Theory]
    [InlineData(443, false, true)]
    [InlineData(8443, false, true)]
    [InlineData(80, false, false)]
    [InlineData(8080, false, false)]
    [InlineData(22, false, false)]
    [InlineData(8099, false, false)]
    [InlineData(9123, false, false)]
    [InlineData(53353, false, false)]
    [InlineData(12345, false, false)]
    [InlineData(443, true, true)]
    [InlineData(8443, true, true)]
    [InlineData(12345, true, true)]
    [InlineData(8099, true, false)]
    [InlineData(9123, true, false)]
    [InlineData(53353, true, false)]
    public void High05_IsAllowedConnectPort_EnforcesAllowlistAndProtectedPorts(
        int port, bool allowLoopbackTesting, bool expected)
    {
        using var proxy = new MitmProxyCore(
            _sharedCa, new TextScoringEngine(), logger: null,
            listenPort: 0,
            allowLoopbackUpstreamForTesting: allowLoopbackTesting,
            protectedConfigApiPort: 9123);

        Assert.Equal(expected, proxy.IsAllowedConnectPort(port));
    }

    [Fact]
    public void High05_BoundPort_IsAlwaysBlockedForBothConnectAndPlainHttp()
    {
        using var proxy = new MitmProxyCore(
            _sharedCa, new TextScoringEngine(), logger: null,
            listenPort: 0,
            allowLoopbackUpstreamForTesting: true);
        proxy.Start();

        Assert.True(proxy.BoundPort > 1024);
        Assert.False(proxy.IsAllowedConnectPort(proxy.BoundPort));
        Assert.False(proxy.IsAllowedPlainHttpPort(proxy.BoundPort));
    }

    [Fact]
    public void High05_DependencyInjection_WiresCustomConfigApiPortIntoMitmProxyCore()
    {
        var services = new ServiceCollection();
        services.AddSingleton(new ConfigApiOptions { Port = 9444 });
        services.AddMagenInspection();

        using var sp = services.BuildServiceProvider();
        var proxy = sp.GetRequiredService<MitmProxyCore>();

        Assert.False(proxy.IsAllowedConnectPort(9444));
        Assert.False(proxy.IsAllowedPlainHttpPort(9444));
        Assert.False(proxy.IsAllowedConnectPort(8099));
        Assert.False(proxy.IsAllowedPlainHttpPort(8099));
        Assert.True(proxy.IsAllowedConnectPort(443));
        Assert.True(proxy.IsAllowedPlainHttpPort(80));
    }

    [Theory]
    [InlineData(22)]
    [InlineData(25)]
    [InlineData(3389)]
    [InlineData(8099)]
    [InlineData(9555)]
    [InlineData(53353)]
    public async Task High05_LivePlainHttpProxy_BlocksDisallowedPortWith403(int disallowedPort)
    {
        using var proxy = new MitmProxyCore(
            _sharedCa, new TextScoringEngine(), logger: null,
            listenPort: 0,
            allowLoopbackUpstreamForTesting: false,
            protectedConfigApiPort: 9555);
        proxy.Start();

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, proxy.BoundPort, cts.Token);
        await using var stream = client.GetStream();

        var req = $"GET http://127.0.0.1:{disallowedPort}/api/status HTTP/1.1\r\n" +
                  $"Host: 127.0.0.1:{disallowedPort}\r\nConnection: close\r\n\r\n";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(req), cts.Token);
        await stream.FlushAsync(cts.Token);

        var buf = new byte[2048];
        int n = await stream.ReadAsync(buf, cts.Token);
        var resp = Encoding.UTF8.GetString(buf, 0, n);
        Assert.Contains("403", resp);
    }

    // =========================================================================
    // HIGH-06: Upstream TLS online certificate revocation checking
    // =========================================================================

    [Theory]
    [InlineData("example.com")]
    [InlineData("bank.co.il")]
    [InlineData("api.github.com")]
    public void High06_BuildUpstreamSslClientOptions_EnforcesOnlineRevocationInProduction(string host)
    {
        var opts = MitmProxyCore.BuildUpstreamSslClientOptions(host, allowLoopbackUpstreamForTesting: false);

        Assert.Equal(host, opts.TargetHost);
        Assert.Equal(X509RevocationMode.Online, opts.CertificateRevocationCheckMode);
        Assert.Null(opts.RemoteCertificateValidationCallback);
        Assert.Equal(SslProtocols.Tls12 | SslProtocols.Tls13, opts.EnabledSslProtocols);
        Assert.NotNull(opts.ApplicationProtocols);
        Assert.Contains(SslApplicationProtocol.Http11, opts.ApplicationProtocols!);
    }

    [Fact]
    public void High06_BuildUpstreamSslClientOptions_DisablesRevocationOnlyInLoopbackTesting()
    {
        var opts = MitmProxyCore.BuildUpstreamSslClientOptions("localhost", allowLoopbackUpstreamForTesting: true);

        Assert.Equal(X509RevocationMode.NoCheck, opts.CertificateRevocationCheckMode);
        Assert.NotNull(opts.RemoteCertificateValidationCallback);
        Assert.Equal(SslProtocols.Tls12 | SslProtocols.Tls13, opts.EnabledSslProtocols);
    }

    // =========================================================================
    // HIGH-07: DNS Sinkhole UDP client hardening & RFC 1035 parser validation
    // =========================================================================

    private static byte[] BuildMockDnsResponse(
        ushort txId, string qname, byte rcode, IPAddress? answerIp = null,
        bool isResponse = true, bool truncated = false, ushort rClass = 1)
    {
        using var ms = new MemoryStream();
        Span<byte> hdr = stackalloc byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(hdr[0..2], txId);
        hdr[2] = (byte)((isResponse ? 0x80 : 0x00) | (truncated ? 0x02 : 0x00) | 0x01);
        hdr[3] = (byte)(0x80 | (rcode & 0x0F));
        BinaryPrimitives.WriteUInt16BigEndian(hdr[4..6], 1); // QDCOUNT=1
        BinaryPrimitives.WriteUInt16BigEndian(hdr[6..8], (ushort)(answerIp is not null ? 1 : 0)); // ANCOUNT
        ms.Write(hdr);

        foreach (var label in qname.Split('.'))
        {
            var lb = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)lb.Length);
            ms.Write(lb);
        }
        ms.WriteByte(0);
        ms.Write(new byte[] { 0x00, 0x01, 0x00, 0x01 }); // QTYPE=A, QCLASS=IN

        if (answerIp is not null)
        {
            ms.Write(new byte[] { 0xC0, 0x0C }); // pointer to offset 12
            var ipBytes = answerIp.GetAddressBytes();
            ushort rType = ipBytes.Length == 16 ? (ushort)28 : (ushort)1;
            Span<byte> rr = stackalloc byte[10];
            BinaryPrimitives.WriteUInt16BigEndian(rr[0..2], rType);
            BinaryPrimitives.WriteUInt16BigEndian(rr[2..4], rClass);
            BinaryPrimitives.WriteUInt32BigEndian(rr[4..8], 60);
            BinaryPrimitives.WriteUInt16BigEndian(rr[8..10], (ushort)ipBytes.Length);
            ms.Write(rr);
            ms.Write(ipBytes);
        }

        return ms.ToArray();
    }

    [Fact]
    public void High07_TryParseDnsResponse_RejectsWrongTxId()
    {
        var pkt = BuildMockDnsResponse(0x1234, "example.com", 0, IPAddress.Parse("93.184.216.34"));
        Assert.False(MitmProxyCore.TryParseDnsResponse(pkt, 0x5678, "example.com", out _, out _));
    }

    [Fact]
    public void High07_TryParseDnsResponse_RejectsQueryPacketWithoutQrBit()
    {
        var pkt = BuildMockDnsResponse(0x1234, "example.com", 0, IPAddress.Parse("93.184.216.34"), isResponse: false);
        Assert.False(MitmProxyCore.TryParseDnsResponse(pkt, 0x1234, "example.com", out _, out _));
    }

    [Fact]
    public void High07_TryParseDnsResponse_RejectsTruncatedPacket()
    {
        var pkt = BuildMockDnsResponse(0x1234, "example.com", 0, IPAddress.Parse("93.184.216.34"), truncated: true);
        Assert.False(MitmProxyCore.TryParseDnsResponse(pkt, 0x1234, "example.com", out _, out _));
    }

    [Fact]
    public void High07_TryParseDnsResponse_RejectsQnameMismatchSpoof()
    {
        var pkt = BuildMockDnsResponse(0x1234, "attacker.evil.com", 0, IPAddress.Parse("1.2.3.4"));
        Assert.False(MitmProxyCore.TryParseDnsResponse(pkt, 0x1234, "bank.example.com", out _, out _));
    }

    [Fact]
    public void High07_TryParseDnsResponse_IgnoresNonInClassAnswers()
    {
        var pkt = BuildMockDnsResponse(0x1234, "example.com", 0, IPAddress.Parse("93.184.216.34"), rClass: 3); // CH class
        Assert.True(MitmProxyCore.TryParseDnsResponse(pkt, 0x1234, "example.com", out var ips, out var blocked));
        Assert.False(blocked);
        Assert.Empty(ips);
    }

    [Theory]
    [InlineData(3)] // NXDOMAIN
    [InlineData(5)] // REFUSED
    public void High07_TryParseDnsResponse_TreatsNxdomainAndRefusedAsBlocked(byte rcode)
    {
        var pkt = BuildMockDnsResponse(0x2222, "blocked.example", rcode);
        Assert.True(MitmProxyCore.TryParseDnsResponse(pkt, 0x2222, "blocked.example", out var ips, out var blocked));
        Assert.True(blocked);
        Assert.Empty(ips);
    }

    [Fact]
    public void High07_TryParseDnsResponse_TreatsZeroIpAsSinkholeBlock()
    {
        var pkt4 = BuildMockDnsResponse(0x3333, "blocked.example", 0, IPAddress.Any);
        Assert.True(MitmProxyCore.TryParseDnsResponse(pkt4, 0x3333, "blocked.example", out _, out var blocked4));
        Assert.True(blocked4);

        var pkt6 = BuildMockDnsResponse(0x3334, "blocked.example", 0, IPAddress.IPv6Any);
        Assert.True(MitmProxyCore.TryParseDnsResponse(pkt6, 0x3334, "blocked.example", out _, out var blocked6));
        Assert.True(blocked6);
    }

    [Fact]
    public void High07_TryParseDnsResponse_AcceptsValidIpv4AndIpv6Answers()
    {
        var pkt4 = BuildMockDnsResponse(0x4444, "valid.example", 0, IPAddress.Parse("93.184.216.34"));
        Assert.True(MitmProxyCore.TryParseDnsResponse(pkt4, 0x4444, "VALID.EXAMPLE.", out var ips4, out var blocked4));
        Assert.False(blocked4);
        Assert.Single(ips4);
        Assert.Equal(IPAddress.Parse("93.184.216.34"), ips4[0]);

        var pkt6 = BuildMockDnsResponse(0x4445, "valid.example", 0, IPAddress.Parse("2606:2800:220:1::248"));
        Assert.True(MitmProxyCore.TryParseDnsResponse(pkt6, 0x4445, "valid.example", out var ips6, out var blocked6));
        Assert.False(blocked6);
        Assert.Single(ips6);
        Assert.Equal(IPAddress.Parse("2606:2800:220:1::248"), ips6[0]);
    }

    [Fact]
    public async Task High07_LiveUdpSinkhole_IgnoresSpoofedSourcePortAndWrongTxIdAndAcceptsGenuineReply()
    {
        using var sinkhole = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var spoofer = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int sinkholePort = ((IPEndPoint)sinkhole.Client.LocalEndPoint!).Port;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var serverTask = Task.Run(async () =>
        {
            var req = await sinkhole.ReceiveAsync(cts.Token);
            ushort txId = BinaryPrimitives.ReadUInt16BigEndian(req.Buffer.AsSpan(0, 2));

            // 1) Spoofer sends reply with valid TXID from WRONG source port -> must be ignored!
            var spoofFromWrongPort = BuildMockDnsResponse(txId, "genuine.example", 0, IPAddress.Parse("198.51.100.99"));
            await spoofer.SendAsync(spoofFromWrongPort, req.RemoteEndPoint, cts.Token);

            // 2) Sinkhole sends packet with WRONG TXID -> must be ignored!
            var wrongTx = BuildMockDnsResponse((ushort)(txId ^ 0xFFFF), "genuine.example", 0, IPAddress.Parse("198.51.100.88"));
            await sinkhole.SendAsync(wrongTx, req.RemoteEndPoint, cts.Token);

            // 3) Sinkhole sends packet with WRONG QNAME -> must be ignored!
            var wrongQname = BuildMockDnsResponse(txId, "other.example", 0, IPAddress.Parse("198.51.100.77"));
            await sinkhole.SendAsync(wrongQname, req.RemoteEndPoint, cts.Token);

            // 4) Genuine reply from sinkhole with matching TXID + QNAME -> must be accepted!
            var genuine = BuildMockDnsResponse(txId, "genuine.example", 0, IPAddress.Parse("93.184.216.34"));
            await sinkhole.SendAsync(genuine, req.RemoteEndPoint, cts.Token);
        }, cts.Token);

        var resolved = await MitmProxyCore.ResolveHostAddressesViaMagenDnsAsync(
            "genuine.example", cts.Token, dnsPortOverride: sinkholePort, allowSystemFallback: false);

        await serverTask;
        Assert.Single(resolved);
        Assert.Equal(IPAddress.Parse("93.184.216.34"), resolved[0]);
    }

    // =========================================================================
    // HIGH-11: Pipelined HTTP/1.1 requests preserved across Keep-Alive
    // =========================================================================

    [Fact]
    public async Task High11_LivePipelinedTwoGetsInSingleTcpSegment_BothResponsesReturnedIntact()
    {
        using var upstreamListener = new TcpListener(IPAddress.Loopback, 0);
        upstreamListener.Start();
        int upstreamPort = ((IPEndPoint)upstreamListener.LocalEndpoint).Port;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var upstreamTask = Task.Run(async () =>
        {
            using var uClient = await upstreamListener.AcceptTcpClientAsync(cts.Token);
            await using var uStream = uClient.GetStream();
            var buf = new byte[4096];
            for (int i = 0; i < 2; i++)
            {
                int n = await uStream.ReadAsync(buf, cts.Token);
                if (n <= 0) break;
                var reqText = Encoding.ASCII.GetString(buf, 0, n);
                var body = reqText.Contains("/second") ? "BODY-SECOND" : "BODY-FIRST";
                var resp = $"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {body.Length}\r\n" +
                           $"Connection: keep-alive\r\n\r\n{body}";
                await uStream.WriteAsync(Encoding.ASCII.GetBytes(resp), cts.Token);
                await uStream.FlushAsync(cts.Token);
            }
        }, cts.Token);

        using var proxy = new MitmProxyCore(
            _sharedCa, new TextScoringEngine(), logger: null,
            listenPort: 0,
            allowLoopbackUpstreamForTesting: true);
        proxy.Start();

        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, proxy.BoundPort, cts.Token);
        await using var stream = client.GetStream();

        // Send TWO pipelined requests in ONE WriteAsync!
        var pipelined =
            $"GET http://127.0.0.1:{upstreamPort}/first HTTP/1.1\r\nHost: 127.0.0.1:{upstreamPort}\r\nConnection: keep-alive\r\n\r\n" +
            $"GET /second HTTP/1.1\r\nHost: 127.0.0.1:{upstreamPort}\r\nConnection: close\r\n\r\n";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(pipelined), cts.Token);
        await stream.FlushAsync(cts.Token);

        var allResp = new MemoryStream();
        var rbuf = new byte[4096];
        while (true)
        {
            int n = await stream.ReadAsync(rbuf, cts.Token);
            if (n <= 0) break;
            allResp.Write(rbuf, 0, n);
            var text = Encoding.UTF8.GetString(allResp.ToArray());
            if (text.Contains("BODY-FIRST") && text.Contains("BODY-SECOND"))
                break;
        }

        var full = Encoding.UTF8.GetString(allResp.ToArray());
        Assert.Contains("BODY-FIRST", full);
        Assert.Contains("BODY-SECOND", full);
        await upstreamTask;
    }

    [Fact]
    public async Task High11_LivePipelinedPostContentLengthPlusGet_BothResponsesReturnedIntact()
    {
        using var upstreamListener = new TcpListener(IPAddress.Loopback, 0);
        upstreamListener.Start();
        int upstreamPort = ((IPEndPoint)upstreamListener.LocalEndpoint).Port;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var upstreamTask = Task.Run(async () =>
        {
            using var uClient = await upstreamListener.AcceptTcpClientAsync(cts.Token);
            await using var uStream = uClient.GetStream();
            var buf = new byte[4096];
            for (int i = 0; i < 2; i++)
            {
                int n = await uStream.ReadAsync(buf, cts.Token);
                if (n <= 0) break;
                var reqText = Encoding.ASCII.GetString(buf, 0, n);
                // If POST body arrived separately, read remaining 5 bytes
                if (reqText.StartsWith("POST") && !reqText.Contains("HELLO"))
                {
                    int m = await uStream.ReadAsync(buf, cts.Token);
                    reqText += Encoding.ASCII.GetString(buf, 0, m);
                }
                var body = reqText.StartsWith("POST") ? "POST-OK" : "NEXT-GET-OK";
                var resp = $"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {body.Length}\r\n" +
                           $"Connection: keep-alive\r\n\r\n{body}";
                await uStream.WriteAsync(Encoding.ASCII.GetBytes(resp), cts.Token);
                await uStream.FlushAsync(cts.Token);
            }
        }, cts.Token);

        using var proxy = new MitmProxyCore(
            _sharedCa, new TextScoringEngine(), logger: null,
            listenPort: 0,
            allowLoopbackUpstreamForTesting: true);
        proxy.Start();

        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, proxy.BoundPort, cts.Token);
        await using var stream = client.GetStream();

        var pipelined =
            $"POST http://127.0.0.1:{upstreamPort}/upload HTTP/1.1\r\nHost: 127.0.0.1:{upstreamPort}\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nHELLO" +
            $"GET /after-post HTTP/1.1\r\nHost: 127.0.0.1:{upstreamPort}\r\nConnection: close\r\n\r\n";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(pipelined), cts.Token);
        await stream.FlushAsync(cts.Token);

        var allResp = new MemoryStream();
        var rbuf = new byte[4096];
        while (true)
        {
            int n = await stream.ReadAsync(rbuf, cts.Token);
            if (n <= 0) break;
            allResp.Write(rbuf, 0, n);
            var text = Encoding.UTF8.GetString(allResp.ToArray());
            if (text.Contains("POST-OK") && text.Contains("NEXT-GET-OK"))
                break;
        }

        var full = Encoding.UTF8.GetString(allResp.ToArray());
        Assert.Contains("POST-OK", full);
        Assert.Contains("NEXT-GET-OK", full);
        await upstreamTask;
    }

    [Fact]
    public async Task High11_LivePipelinedAllowedThenBlockedUrl_SecondRequestIsBlockedByL05()
    {
        using var upstreamListener = new TcpListener(IPAddress.Loopback, 0);
        upstreamListener.Start();
        int upstreamPort = ((IPEndPoint)upstreamListener.LocalEndpoint).Port;

        var urlRules = new StaticUrlPrefixStore();
        urlRules.AddRule("127.0.0.1/forbidden", ActionDirective.BlockConnection);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var upstreamTask = Task.Run(async () =>
        {
            using var uClient = await upstreamListener.AcceptTcpClientAsync(cts.Token);
            await using var uStream = uClient.GetStream();
            var buf = new byte[4096];
            int n = await uStream.ReadAsync(buf, cts.Token);
            if (n > 0)
            {
                var body = "FIRST-ALLOWED";
                var resp = $"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {body.Length}\r\n" +
                           $"Connection: keep-alive\r\n\r\n{body}";
                await uStream.WriteAsync(Encoding.ASCII.GetBytes(resp), cts.Token);
                await uStream.FlushAsync(cts.Token);
            }
        }, cts.Token);

        using var proxy = new MitmProxyCore(
            _sharedCa, new TextScoringEngine(), logger: null,
            urlPrefixRules: urlRules,
            listenPort: 0,
            allowLoopbackUpstreamForTesting: true);
        proxy.Start();

        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, proxy.BoundPort, cts.Token);
        await using var stream = client.GetStream();

        var pipelined =
            $"GET http://127.0.0.1:{upstreamPort}/ok HTTP/1.1\r\nHost: 127.0.0.1:{upstreamPort}\r\nConnection: keep-alive\r\n\r\n" +
            $"GET /forbidden HTTP/1.1\r\nHost: 127.0.0.1:{upstreamPort}\r\nConnection: close\r\n\r\n";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(pipelined), cts.Token);
        await stream.FlushAsync(cts.Token);

        var allResp = new MemoryStream();
        var rbuf = new byte[4096];
        while (true)
        {
            int n = await stream.ReadAsync(rbuf, cts.Token);
            if (n <= 0) break;
            allResp.Write(rbuf, 0, n);
        }

        var full = Encoding.UTF8.GetString(allResp.ToArray());
        Assert.Contains("FIRST-ALLOWED", full);
        Assert.Contains("403", full);
        await upstreamTask;
    }

    // =========================================================================
    // CRIT-13 seam: Fragmented plain-HTTP absolute-form headers reassembled
    // =========================================================================

    [Fact]
    public async Task Crit13Seam_FragmentedPlainHttpAbsoluteForm_ReassemblesAndBlocksBlockedAuthority()
    {
        var fastPath = new StaticFastPathEngine("blocked-frag.example");

        using var proxy = new MitmProxyCore(
            _sharedCa, new TextScoringEngine(), logger: null,
            fastPathEngine: fastPath,
            listenPort: 0,
            allowLoopbackUpstreamForTesting: true);
        proxy.Start();

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var client = new TcpClient();
        client.NoDelay = true;
        await client.ConnectAsync(IPAddress.Loopback, proxy.BoundPort, cts.Token);
        await using var stream = client.GetStream();

        // Drip the absolute-form request in tiny TCP fragments so initial peek does NOT contain \r\n\r\n
        var part1 = Encoding.ASCII.GetBytes("GET http://blocked-frag.example/p HTTP/1.1\r\n");
        var part2 = Encoding.ASCII.GetBytes("Host: spoofed-safe.example\r\n");
        var part3 = Encoding.ASCII.GetBytes("Connection: close\r\n\r\n");

        await stream.WriteAsync(part1, cts.Token);
        await stream.FlushAsync(cts.Token);
        await Task.Delay(30, cts.Token);
        await stream.WriteAsync(part2, cts.Token);
        await stream.FlushAsync(cts.Token);
        await Task.Delay(30, cts.Token);
        await stream.WriteAsync(part3, cts.Token);
        await stream.FlushAsync(cts.Token);

        var buf = new byte[4096];
        int n = await stream.ReadAsync(buf, cts.Token);
        var resp = Encoding.UTF8.GetString(buf, 0, n);

        Assert.Contains("403", resp);
    }
}
