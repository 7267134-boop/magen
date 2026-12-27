using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Magen.Core;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Shared;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Magen.Tests.Wave04;

/// <summary>
/// Wave 04 (SCR-20261221-04) — 4-Agent Shabbat Council Hardening &amp; Adversarial Verification Suite.
/// Covers every P1/P2 finding from the Prosecutor (Red-Team), Defense (RFC/Windows CI),
/// Concurrency/Crypto, and Test-Rigor auditors across all 11 Wave 04 fixes.
/// </summary>
public sealed class Wave04_ShabbatCouncilHardeningTests : IClassFixture<Wave04SharedCaFixture>
{
    private readonly CertificateAuthority _sharedCa;

    public Wave04_ShabbatCouncilHardeningTests(Wave04SharedCaFixture fixture)
    {
        _sharedCa = fixture.Ca;
    }

    private static byte[] Ascii(string s) => Encoding.ASCII.GetBytes(s);

    private static DomainVerdictEngine CreateVerdictEngine(string[] blockedDomains, string[] allowedDomains)
    {
        var rules = new RadixRuleSet();
        foreach (var b in blockedDomains) rules.Block(b);
        foreach (var a in allowedDomains) rules.Allow(a);
        return new DomainVerdictEngine(BinaryFuseFilter.Create(blockedDomains), rules, allowedFilter: BinaryFuseFilter.Create(allowedDomains));
    }

    // =========================================================================
    // 1. P1 CRIT-13: Duplicate Host, :00/:000 Ports, Fragment/UserInfo, 400 Fail-Closed
    // =========================================================================

    [Theory]
    [InlineData("GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nHost: evil.example\r\n\r\n")]
    [InlineData("GET http://allowed.example/ HTTP/1.1\r\nhOsT: allowed.example\r\nHOST: evil.example\r\n\r\n")]
    [InlineData("GET http://example.com:0/ HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET http://example.com:00/ HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET http://example.com:000/ HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET http://example.com:080/ HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET http://[2001:db8::1]:00/ HTTP/1.1\r\nHost: [2001:db8::1]\r\n\r\n")]
    [InlineData("GET http://example.com/#frag HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET http://user@example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET http://example.com/\x7f HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    public void ShabbatCouncil_Crit13_TryRewriteAbsoluteForm_RejectsDuplicateHostLeadingZeroPortsAndSmuggling(string raw)
    {
        Assert.False(Http11.TryRewriteAbsoluteFormRequest(Ascii(raw), out _, out _, out _));
    }

    [Fact]
    public void ShabbatCouncil_Crit13_TryRewriteAbsoluteForm_InjectsCanonicalHostWhenMissingOnEmptyHeaderBlock()
    {
        var raw = "GET http://nohost.example/ HTTP/1.1\r\n\r\n";
        Assert.True(Http11.TryRewriteAbsoluteFormRequest(Ascii(raw), out var rewritten, out var host, out var port));
        Assert.Equal("nohost.example", host);
        Assert.Equal(80, port);
        var text = Encoding.ASCII.GetString(rewritten);
        Assert.Equal("GET / HTTP/1.1\r\nHost: nohost.example\r\n\r\n", text);
    }

    [Theory]
    [InlineData("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:8443\r\n\r\n", false)]
    [InlineData("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n", true)]
    [InlineData("CONNECT example.com:443 HTTP/1.1\r\n\r\n", false)]
    [InlineData("CONNECT example.com:443 HTTP/1.0\r\nHost: example.com:443\r\n\r\n", true)]
    [InlineData("CONNECT evil\\path:443 HTTP/1.1\r\nHost: evil\\path:443\r\n\r\n", false)]
    [InlineData("CONNECT evil?q=1:443 HTTP/1.1\r\nHost: evil?q=1:443\r\n\r\n", false)]
    [InlineData("CONNECT evil#frag:443 HTTP/1.1\r\nHost: evil#frag:443\r\n\r\n", false)]
    public void ShabbatCouncil_Crit13_TryParseConnectRequest_ValidatesPortMismatchAndForbiddenChars(string raw, bool expectedOk)
    {
        Assert.Equal(expectedOk, Http11.TryParseConnectRequest(Ascii(raw), out _, out _, out _));
    }

    [Fact]
    public async Task ShabbatCouncil_Crit13_LiveProxy_MalformedAbsoluteFormReturns400InsteadOfFallingThrough()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var proxy = new MitmProxyCore(_sharedCa, new TextScoringEngine(), logger: null, listenPort: 0, allowLoopbackUpstreamForTesting: true);
        proxy.Start();

        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, proxy.BoundPort, cts.Token);
        await using var stream = client.GetStream();

        var bad = Ascii("GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nHost: evil.example\r\n\r\n");
        await stream.WriteAsync(bad, cts.Token);
        await stream.FlushAsync(cts.Token);

        var buf = new byte[1024];
        var n = await stream.ReadAsync(buf, cts.Token);
        var resp = Encoding.ASCII.GetString(buf, 0, n);
        Assert.StartsWith("HTTP/1.1 400", resp, StringComparison.Ordinal);
    }

    // =========================================================================
    // 2. P2 HIGH-13: TryGetRequestTarget Rejects HTTP/0.9 & Malformed Versions
    // =========================================================================

    [Theory]
    [InlineData("GET /\r\nHost: example.com\r\n\r\n", false)]
    [InlineData("GET /index.html\r\n\r\n", false)]
    [InlineData("GET  HTTP/1.1\r\nHost: example.com\r\n\r\n", false)]
    [InlineData("GET /\x7f HTTP/1.1\r\nHost: example.com\r\n\r\n", false)]
    [InlineData("GET /ok HTTP/1.1\r\nHost: example.com\r\n\r\n", true)]
    [InlineData("OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n", true)]
    [InlineData("TRACE / HTTP/1.0\r\nHost: example.com\r\n\r\n", true)]
    public void ShabbatCouncil_High13_TryGetRequestTarget_RejectsHttp09AndControlBytes(string raw, bool expectedOk)
    {
        Assert.Equal(expectedOk, Http11.TryGetRequestTarget(Ascii(raw), out _, out _));
    }

    [Theory]
    [InlineData("options * HTTP/1.1\r\nHost: a.com\r\n\r\n", true)]
    [InlineData("tRaCe / HTTP/1.1\r\nHost: a.com\r\n\r\n", true)]
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 99999999999999999999999\r\n\r\n", false)]
    public void ShabbatCouncil_High13_ValidateRequestFraming_HandlesCaseInsensitiveMethodsAndOverflowCl(
        string raw, bool expectedValid)
    {
        var res = Http11.ValidateRequestFraming(Ascii(raw));
        Assert.Equal(expectedValid ? HttpFramingKind.None : HttpFramingKind.Invalid, res.Kind);
    }

    // =========================================================================
    // 3. P2 CRIT-11: DomainVerdictEngine & NormalizeHostForPolicy Multi-Colon / IPv6 / UTS-46
    // =========================================================================

    [Theory]
    [InlineData("[2606:4700:4700::1111]:443", "2606:4700:4700::1111")]
    [InlineData("[2606:4700:4700::1111]", "2606:4700:4700::1111")]
    [InlineData("2606:4700:4700::1111", "2606:4700:4700::1111")]
    [InlineData("blocked.example.com:80:80:80", "blocked.example.com")]
    [InlineData("blocked.example.com\u3002:80", "blocked.example.com")]
    [InlineData("blocked.example.com\uFF0E:443", "blocked.example.com")]
    [InlineData("blocked.example.com\uFF61:8443", "blocked.example.com")]
    public void ShabbatCouncil_Crit11_NormalizeHostForPolicy_HandlesMultiColonUts46AndIpv6(string raw, string expected)
    {
        Assert.Equal(expected, MitmProxyCore.NormalizeHostForPolicy(raw));
    }

    [Theory]
    [InlineData("[2606:4700:4700::1111]:443")]
    [InlineData("[2606:4700:4700::1111]")]
    [InlineData("2606:4700:4700::1111")]
    [InlineData("evil.example.com:80:80")]
    [InlineData("evil.example.com\u3002:80")]
    [InlineData("evil.example.com\uFF0E:443")]
    [InlineData("www.evil.example.com:8080")]
    public void ShabbatCouncil_Crit11_DomainVerdictEngine_BlocksIpv6PortMultiColonAndUts46(string probe)
    {
        using var engine = CreateVerdictEngine(
            new[] { "2606:4700:4700::1111", "evil.example.com" },
            Array.Empty<string>());

        Assert.Equal(VerdictKind.Block, engine.EvaluateDomain(probe));
    }

    // =========================================================================
    // 4. HIGH-05: Full Magen.Core + Magen.Inspect DI Wiring & Non-Loopback Port Blocking
    // =========================================================================

    [Fact]
    public async Task ShabbatCouncil_High05_AddMagenCoreAndInspection_WiresIOptionsConfigApiPortIntoMitmProxyCore()
    {
        var services = new ServiceCollection();
        services.Configure<ConfigApiOptions>(o => o.Port = 9777);
        services.AddMagenCore();
        services.AddMagenInspection();

        await using var sp = services.BuildServiceProvider();
        var proxy = sp.GetRequiredService<MitmProxyCore>();

        Assert.False(proxy.IsAllowedConnectPort(9777));
        Assert.False(proxy.IsAllowedPlainHttpPort(9777));
        Assert.False(proxy.IsAllowedConnectPort(8099));
        Assert.False(proxy.IsAllowedPlainHttpPort(8099));
        Assert.False(proxy.IsAllowedConnectPort(Constants.DnsSinkholePort));
        Assert.True(proxy.IsAllowedConnectPort(443));
        Assert.True(proxy.IsAllowedPlainHttpPort(80));
    }

    [Theory]
    [InlineData(22)]
    [InlineData(25)]
    [InlineData(135)]
    [InlineData(445)]
    [InlineData(3389)]
    [InlineData(8099)]
    public async Task ShabbatCouncil_High05_LivePlainHttp_NonLoopbackDisallowedPortBlockedByPortAllowlist(int port)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var proxy = new MitmProxyCore(_sharedCa, new TextScoringEngine(), logger: null, listenPort: 0, allowLoopbackUpstreamForTesting: false);
        proxy.Start();

        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, proxy.BoundPort, cts.Token);
        await using var stream = client.GetStream();

        var req = Ascii($"GET http://example.com:{port}/test HTTP/1.1\r\nHost: example.com:{port}\r\nConnection: close\r\n\r\n");
        await stream.WriteAsync(req, cts.Token);
        await stream.FlushAsync(cts.Token);

        var buf = new byte[1024];
        var n = await stream.ReadAsync(buf, cts.Token);
        var resp = Encoding.ASCII.GetString(buf, 0, n);
        Assert.StartsWith("HTTP/1.1 403", resp, StringComparison.Ordinal);
        Assert.Contains("restricted HTTP proxy target", resp, StringComparison.OrdinalIgnoreCase);
    }

    // =========================================================================
    // 5. P2 HIGH-04: Fragmented "CONN" + "ECT " Prefix Still Enforces CONNECT Path
    // =========================================================================

    [Fact]
    public async Task ShabbatCouncil_High04_FragmentedConnectPrefix_EnforcesConnectTlsOnly()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var proxy = new MitmProxyCore(_sharedCa, new TextScoringEngine(), logger: null, listenPort: 0, allowLoopbackUpstreamForTesting: true);
        proxy.Start();

        using var client = new TcpClient { NoDelay = true };
        await client.ConnectAsync(IPAddress.Loopback, proxy.BoundPort, cts.Token);
        await using var stream = client.GetStream();

        // Send "CONN" (4 bytes < 8) first, then the rest of CONNECT to a disallowed port (22)
        await stream.WriteAsync(Ascii("CONN"), cts.Token);
        await stream.FlushAsync(cts.Token);
        await Task.Delay(20, cts.Token);
        await stream.WriteAsync(Ascii("ECT example.com:22 HTTP/1.1\r\nHost: example.com:22\r\n\r\n"), cts.Token);
        await stream.FlushAsync(cts.Token);

        var buf = new byte[1024];
        var n = await stream.ReadAsync(buf, cts.Token);
        var resp = Encoding.ASCII.GetString(buf, 0, n);
        Assert.StartsWith("HTTP/1.1 403", resp, StringComparison.Ordinal);
    }

    // =========================================================================
    // 6. P2 HIGH-07: DNS QDCOUNT=0, Forward Compression Pointer, Spoof Flood Resilience
    // =========================================================================

    [Fact]
    public void ShabbatCouncil_High07_TryParseDnsResponse_RejectsQdCountZeroWhenExpectedHostProvided()
    {
        // QR=1, TC=0, QDCOUNT=0, ANCOUNT=1, RCODE=0 with an A record for 93.184.216.34
        var pkt = new byte[]
        {
            0x12, 0x34, 0x81, 0x80,
            0x00, 0x00, // QDCOUNT=0!
            0x00, 0x01, // ANCOUNT=1
            0x00, 0x00, 0x00, 0x00,
            0x07, (byte)'e', (byte)'x', (byte)'a', (byte)'m', (byte)'p', (byte)'l', (byte)'e',
            0x03, (byte)'c', (byte)'o', (byte)'m', 0x00,
            0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04,
            93, 184, 216, 34
        };
        Assert.False(MitmProxyCore.TryParseDnsResponse(pkt, 0x1234, "example.com", out _, out _));
    }

    [Fact]
    public void ShabbatCouncil_High07_TryParseDnsResponse_RejectsForwardCompressionPointer()
    {
        // Question at offset 12 uses a forward pointer 0xC0 0x14 (20 > 12) violating RFC 1035 §4.1.4
        var pkt = new byte[]
        {
            0x55, 0x66, 0x81, 0x80,
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xC0, 0x14, // forward pointer to offset 20!
            0x00, 0x01, 0x00, 0x01,
            0x00, 0x00,
            0x01, (byte)'a', 0x00
        };
        Assert.False(MitmProxyCore.TryParseDnsResponse(pkt, 0x5566, "a", out _, out _));
    }

    [Fact]
    public void ShabbatCouncil_High07_TryParseDnsResponse_RejectsMismatchedQnameEvenOnNxdomain()
    {
        // NXDOMAIN for "other.com" must NOT return isBlocked=true when expectedHost is "example.com"
        Assert.True(MitmProxyCore.TryBuildDnsAQuery("other.com", out var q, out var txId));
        q[2] = 0x81;
        q[3] = 0x83; // QR=1, RCODE=3 (NXDOMAIN)
        Assert.False(MitmProxyCore.TryParseDnsResponse(q, txId, "example.com", out _, out var isBlocked));
        Assert.False(isBlocked);
    }

    [Fact]
    public async Task ShabbatCouncil_High07_LiveUdpDns_SurvivesWrongPortSpoofFloodAndAcceptsGenuineReply()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var genuineServer = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var spoofer = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int genuinePort = ((IPEndPoint)genuineServer.Client.LocalEndPoint!).Port;

        var serverTask = Task.Run(async () =>
        {
            var req = await genuineServer.ReceiveAsync(cts.Token);
            // Spoofer blasts 12 packets from wrong port (would previously exhaust attempt < 8!)
            var spoofReply = new byte[req.Buffer.Length + 16];
            Buffer.BlockCopy(req.Buffer, 0, spoofReply, 0, req.Buffer.Length);
            spoofReply[2] = 0x81; spoofReply[3] = 0x80; spoofReply[7] = 1;
            int off = req.Buffer.Length;
            spoofReply[off++] = 0xC0; spoofReply[off++] = 0x0C;
            spoofReply[off++] = 0x00; spoofReply[off++] = 0x01;
            spoofReply[off++] = 0x00; spoofReply[off++] = 0x01;
            spoofReply[off++] = 0x00; spoofReply[off++] = 0x00; spoofReply[off++] = 0x00; spoofReply[off++] = 0x3C;
            spoofReply[off++] = 0x00; spoofReply[off++] = 0x04;
            spoofReply[off++] = 6; spoofReply[off++] = 6; spoofReply[off++] = 6; spoofReply[off++] = 6;

            for (int i = 0; i < 12; i++)
                await spoofer.SendAsync(spoofReply, req.RemoteEndPoint, cts.Token);

            // Genuine sinkhole sends authoritative reply (93.184.216.34)
            var goodReply = (byte[])spoofReply.Clone();
            goodReply[^4] = 93; goodReply[^3] = 184; goodReply[^2] = 216; goodReply[^1] = 34;
            await Task.Delay(25, cts.Token);
            await genuineServer.SendAsync(goodReply, req.RemoteEndPoint, cts.Token);
        }, cts.Token);

        var ips = await MitmProxyCore.ResolveHostAddressesViaMagenDnsAsync(
            "example.com", cts.Token, dnsPortOverride: genuinePort, allowSystemFallback: false);
        await serverTask;

        Assert.Single(ips);
        Assert.Equal(IPAddress.Parse("93.184.216.34"), ips[0]);
    }

    // =========================================================================
    // 7. P1 HIGH-11: Live 3-Request FIFO Pipelining + Bodyless 204 Trailing-Byte Isolation
    // =========================================================================

    [Fact]
    public async Task ShabbatCouncil_High11_LiveThreePipelinedGets_ReturnAllThreeInStrictFifoOrder()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var upstream = new TcpListener(IPAddress.Loopback, 0);
        upstream.Start();
        int upPort = ((IPEndPoint)upstream.LocalEndpoint).Port;

        var upstreamTask = Task.Run(async () =>
        {
            using var srv = await upstream.AcceptTcpClientAsync(cts.Token);
            await using var ns = srv.GetStream();
            var buf = new byte[8192];
            int buffered = 0;
            for (int i = 1; i <= 3; i++)
            {
                int hdrEnd;
                while ((hdrEnd = Http11.FindHeaderEnd(buf.AsSpan(0, buffered))) <= 0)
                {
                    int n = await ns.ReadAsync(buf.AsMemory(buffered, buf.Length - buffered), cts.Token);
                    if (n <= 0) return;
                    buffered += n;
                }
                int rem = buffered - hdrEnd;
                if (rem > 0) Buffer.BlockCopy(buf, hdrEnd, buf, 0, rem);
                buffered = rem;

                var body = $"FIFO-ITEM-{i}";
                var resp = Ascii($"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {body.Length}\r\nConnection: keep-alive\r\n\r\n{body}");
                await ns.WriteAsync(resp, cts.Token);
                await ns.FlushAsync(cts.Token);
            }
        }, cts.Token);

        using var proxy = new MitmProxyCore(_sharedCa, new TextScoringEngine(), logger: null, listenPort: 0, allowLoopbackUpstreamForTesting: true);
        proxy.Start();

        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, proxy.BoundPort, cts.Token);
        await using var cs = client.GetStream();

        var pipelined = Ascii(
            $"GET http://127.0.0.1:{upPort}/1 HTTP/1.1\r\nHost: 127.0.0.1:{upPort}\r\nConnection: keep-alive\r\n\r\n" +
            $"GET /2 HTTP/1.1\r\nHost: 127.0.0.1:{upPort}\r\nConnection: keep-alive\r\n\r\n" +
            $"GET /3 HTTP/1.1\r\nHost: 127.0.0.1:{upPort}\r\nConnection: close\r\n\r\n");
        await cs.WriteAsync(pipelined, cts.Token);
        await cs.FlushAsync(cts.Token);

        using var ms = new MemoryStream();
        var rbuf = new byte[4096];
        while (true)
        {
            int n = await cs.ReadAsync(rbuf, cts.Token);
            if (n <= 0) break;
            ms.Write(rbuf, 0, n);
            var textSoFar = Encoding.ASCII.GetString(ms.ToArray());
            if (textSoFar.Contains("FIFO-ITEM-3", StringComparison.Ordinal))
                break;
        }
        await upstreamTask;

        var all = Encoding.ASCII.GetString(ms.ToArray());
        int idx1 = all.IndexOf("FIFO-ITEM-1", StringComparison.Ordinal);
        int idx2 = all.IndexOf("FIFO-ITEM-2", StringComparison.Ordinal);
        int idx3 = all.IndexOf("FIFO-ITEM-3", StringComparison.Ordinal);
        Assert.True(idx1 >= 0 && idx2 > idx1 && idx3 > idx2, $"Expected strict FIFO order in:\n{all}");
    }

    // =========================================================================
    // 8. HIGH-12: SniExtractor Interleaved Non-Handshake, Invalid Version, Cancellation
    // =========================================================================

    [Theory]
    [InlineData(0x17)] // ApplicationData interleaved as record 2
    [InlineData(0x15)] // Alert interleaved as record 2
    [InlineData(0x14)] // ChangeCipherSpec interleaved as record 2
    public async Task ShabbatCouncil_High12_InterleavedNonHandshakeSecondRecord_StopsCleanly(byte secondRecordType)
    {
        var wire = new byte[]
        {
            0x16, 0x03, 0x01, 0x00, 0x02, 0x01, 0x00, // 2-byte ClientHello fragment
            secondRecordType, 0x03, 0x03, 0x00, 0x03, 0xAA, 0xBB, 0xCC
        };
        using var ms = new MemoryStream(wire);
        var (buf, len) = await SniExtractor.PeekClientHelloFromStreamAsync(ms, TestContext.Current.CancellationToken);
        try
        {
            Assert.True(len <= wire.Length);
            Assert.False(SniExtractor.TryExtractSniStrict(buf.AsSpan(0, len), out _, out _, out _));
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    private sealed class ChunkedReadStream(byte[] data, int maxChunk) : Stream
    {
        private int _pos;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => data.Length;
        public override long Position { get => _pos; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count)
        {
            int take = Math.Min(Math.Min(count, maxChunk), data.Length - _pos);
            if (take <= 0) return 0;
            Buffer.BlockCopy(data, _pos, buffer, offset, take);
            _pos += take;
            return take;
        }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            int take = Math.Min(Math.Min(buffer.Length, maxChunk), data.Length - _pos);
            if (take <= 0) return ValueTask.FromResult(0);
            data.AsSpan(_pos, take).CopyTo(buffer.Span);
            _pos += take;
            return ValueTask.FromResult(take);
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    [Theory]
    [InlineData(0x02, 0x00)] // SSLv2 / invalid legacy major
    [InlineData(0x03, 0x05)] // Invalid legacy minor > 0x04
    public async Task ShabbatCouncil_High12_InvalidLegacyTlsVersion_StopsAtFirstRecord(byte major, byte minor)
    {
        var wire = new byte[]
        {
            0x16, major, minor, 0x00, 0x02, 0x01, 0x00,
            0x16, 0x03, 0x01, 0x00, 0x02, 0x00, 0x10
        };
        using var ms = new ChunkedReadStream(wire, maxChunk: 7);
        var (buf, len) = await SniExtractor.PeekClientHelloFromStreamAsync(ms, TestContext.Current.CancellationToken);
        try
        {
            Assert.Equal(7, len); // Stopped cleanly after record 1 without reading record 2
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    [Fact]
    public async Task ShabbatCouncil_High12_PreCanceledToken_ThrowsOperationCanceledCleanly()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        using var ms = new MemoryStream(new byte[] { 0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00 });
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => SniExtractor.PeekClientHelloFromStreamAsync(ms, cts.Token));
    }

    // =========================================================================
    // 9. P1 HIGH-08 / HIGH-09: Tight-Barrier Dispose() Race & ObjectName Consistency
    // =========================================================================

    [Fact]
    public async Task ShabbatCouncil_High09_TightBarrierDisposeRace_ThrowsConsistentCertificateAuthorityObjectName()
    {
        for (int round = 0; round < 12; round++)
        {
            var ca = new CertificateAuthority(autoInstallRootCaAtRuntime: false);
            using var startGate = new ManualResetEventSlim(false);

            var ct = TestContext.Current.CancellationToken;
            var workers = Enumerable.Range(0, 12).Select(idx => Task.Run(() =>
            {
                startGate.Wait(TestContext.Current.CancellationToken);
                for (int i = 0; i < 15; i++)
                {
                    try
                    {
                        if ((idx + i) % 3 == 0)
                        {
                            _ = ca.IsRootCaTrustedInMachineStore();
                        }
                        else
                        {
                            var cert = ca.ForgeServerCertificate($"race-{round}-{idx}-{i}.example.com");
                            Assert.True(cert.HasPrivateKey);
                        }
                    }
                    catch (ObjectDisposedException ode)
                    {
                        // Shabbat Council P1: Must NEVER leak internal "ReaderWriterLockSlim" ObjectName!
                        Assert.Equal(nameof(CertificateAuthority), ode.ObjectName);
                        break;
                    }
                }
            }, ct)).ToArray();

            var disposer = Task.Run(() =>
            {
                startGate.Wait(TestContext.Current.CancellationToken);
                Thread.SpinWait((round % 5) * 200);
                ca.Dispose();
            }, ct);

            startGate.Set();
            await Task.WhenAll(workers.Append(disposer));
        }
    }

    [Fact]
    public void ShabbatCouncil_High08_ForgeServerCertificate_PreventsX500DnInjectionSingleCnOnly()
    {
        var cert = _sharedCa.ForgeServerCertificate("evil.com, CN=google.com, O=Fake");
        Assert.True(cert.HasPrivateKey);
        var subject = cert.Subject;
        int cnCount = subject.Split("CN=", StringSplitOptions.None).Length - 1;
        Assert.Equal(1, cnCount);
    }

    [Fact]
    public void ShabbatCouncil_High08_EnsureRootCa_PropagatesDistinctCryptographicExceptionOnThrowOnStoreFailure()
    {
        var ex = Assert.Throws<CryptographicException>(() =>
            CertificateAuthority.EnsureRootCa(
                autoInstallRootCaAtRuntime: true,
                throwOnStoreFailure: true,
                rootStoreInstaller: _ => throw new CryptographicException("Simulated store failure")));
        Assert.False(string.IsNullOrWhiteSpace(ex.Message));
    }
}
