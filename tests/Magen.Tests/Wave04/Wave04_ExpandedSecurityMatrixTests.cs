using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Text;
using Magen.Inspect.MitmProxy;
using Xunit;

namespace Magen.Tests.Wave04;

/// <summary>
/// Wave 04 (SCR-20261221-04) — Expanded high-coverage security &amp; fuzz matrix
/// across CRIT-11, CRIT-13, HIGH-05, HIGH-07, HIGH-12, and HIGH-13.
/// </summary>
public sealed class Wave04_ExpandedSecurityMatrixTests
{
    private static byte[] Ascii(string s) => Encoding.ASCII.GetBytes(s);

    // =========================================================================
    // HIGH-05 / SSRF: IsDisallowedUpstreamAddress exhaustive IPv4 & IPv6 matrix
    // =========================================================================

    [Theory]
    [InlineData("0.0.0.0", true)]
    [InlineData("0.255.255.255", true)]
    [InlineData("127.0.0.1", true)]
    [InlineData("127.255.255.254", true)]
    [InlineData("10.0.0.1", true)]
    [InlineData("10.255.255.254", true)]
    [InlineData("172.16.0.1", true)]
    [InlineData("172.24.10.5", true)]
    [InlineData("172.31.255.254", true)]
    [InlineData("192.168.0.1", true)]
    [InlineData("192.168.255.254", true)]
    [InlineData("100.64.0.1", true)]
    [InlineData("100.127.255.254", true)]
    [InlineData("169.254.169.254", true)]
    [InlineData("169.254.0.1", true)]
    [InlineData("224.0.0.1", true)]
    [InlineData("239.255.255.250", true)]
    [InlineData("240.0.0.1", true)]
    [InlineData("255.255.255.255", true)]
    [InlineData("::1", true)]
    [InlineData("::", true)]
    [InlineData("fe80::1", true)]
    [InlineData("fc00::1", true)]
    [InlineData("fd12:3456:789a::1", true)]
    [InlineData("ff02::1", true)]
    [InlineData("::ffff:127.0.0.1", true)]
    [InlineData("::ffff:10.0.0.1", true)]
    [InlineData("::ffff:169.254.169.254", true)]
    [InlineData("::ffff:192.168.1.1", true)]
    [InlineData("93.184.216.34", false)]
    [InlineData("151.101.1.69", false)]
    [InlineData("172.15.255.255", false)]
    [InlineData("172.32.0.1", false)]
    [InlineData("100.63.255.255", false)]
    [InlineData("100.128.0.1", false)]
    [InlineData("2606:2800:220:1::248", false)]
    [InlineData("2001:4860:4860::1234", false)]
    public void High05_IsDisallowedUpstreamAddress_EnforcesSsrfBoundaries(string ipStr, bool expectedBlocked)
    {
        var ip = IPAddress.Parse(ipStr);
        Assert.Equal(expectedBlocked, MitmProxyCore.IsDisallowedUpstreamAddress(ip));
    }

    // =========================================================================
    // CRIT-11: IsHostMatchingSni domain-fronting consistency matrix
    // =========================================================================

    [Theory]
    [InlineData("example.com", "example.com", true)]
    [InlineData("EXAMPLE.COM", "example.com", true)]
    [InlineData("example.com:443", "example.com", true)]
    [InlineData("example.com:8443", "example.com", true)]
    [InlineData("example.com.", "example.com", true)]
    [InlineData("example.com.:443", "example.com.", true)]
    [InlineData("  example.com:443  ", "example.com", true)]
    [InlineData("[2001:db8::1]:443", "2001:db8::1", true)]
    [InlineData("evil.com", "example.com", false)]
    [InlineData("evil.com:443", "example.com", false)]
    [InlineData("sub.example.com", "example.com", false)]
    [InlineData("example.com.evil.com", "example.com", false)]
    [InlineData("notexample.com", "example.com", false)]
    public void Crit11_IsHostMatchingSni_BlocksDomainFronting(string httpHost, string sni, bool expectedMatch)
    {
        Assert.Equal(expectedMatch, MitmProxyCore.IsHostMatchingSni(httpHost, sni));
    }

    // =========================================================================
    // HIGH-13 & CRIT-13: RFC 9112 Anti-Smuggling Request & CONNECT Matrix
    // =========================================================================

    [Theory]
    // CL+TE / TE+CL smuggling
    [InlineData("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n")]
    // Conflicting Content-Length
    [InlineData("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: -1\r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +5\r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 12abc\r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: \r\n\r\n")]
    // Unsupported / non-final Transfer-Encoding
    [InlineData("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, gzip\r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: identity\r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n")]
    // Space before colon & obs-fold
    [InlineData("GET / HTTP/1.1\r\nHost : a\r\n\r\n")]
    [InlineData("GET / HTTP/1.1\r\nContent-Length : 0\r\nHost: a\r\n\r\n")]
    [InlineData("GET / HTTP/1.1\r\nHost: a\r\n folded: value\r\n\r\n")]
    [InlineData("GET / HTTP/1.1\r\nHost: a\r\n\tfolded: value\r\n\r\n")]
    // Duplicate Host headers
    [InlineData("GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n")]
    [InlineData("GET / HTTP/1.1\r\nHost: a.com\r\nHost: a.com\r\n\r\n")]
    // Bare LF / Bare CR line endings
    [InlineData("GET / HTTP/1.1\nHost: a\n\n")]
    [InlineData("GET / HTTP/1.1\r\nHost: a\n\r\n")]
    [InlineData("GET / HTTP/1.1\r\nHost: a\rX-Smuggle: 1\r\n\r\n")]
    // Empty header name / invalid header name
    [InlineData("GET / HTTP/1.1\r\n: value\r\nHost: a\r\n\r\n")]
    [InlineData("GET / HTTP/1.1\r\nBad Header: 1\r\nHost: a\r\n\r\n")]
    [InlineData("GET / HTTP/1.1\r\nBad(Name): 1\r\nHost: a\r\n\r\n")]
    public void High13_ValidateRequestFraming_BlocksRfc9112SmugglingVectors(string rawRequest)
    {
        var framing = Http11.ValidateRequestFraming(Ascii(rawRequest));
        Assert.Equal(HttpFramingKind.Invalid, framing.Kind);
    }

    [Theory]
    [InlineData("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", true, "example.com", 443)]
    [InlineData("CONNECT example.com:8443 HTTP/1.1\r\nHost: example.com:8443\r\n\r\n", true, "example.com", 8443)]
    [InlineData("CONNECT [2001:db8::1]:443 HTTP/1.1\r\nHost: [2001:db8::1]:443\r\n\r\n", true, "2001:db8::1", 443)]
    [InlineData("CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n", true, "93.184.216.34", 443)]
    [InlineData("CONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n", false, "", 0)]
    [InlineData("CONNECT example.com:0 HTTP/1.1\r\nHost: example.com:0\r\n\r\n", false, "", 0)]
    [InlineData("CONNECT example.com:65536 HTTP/1.1\r\nHost: example.com:65536\r\n\r\n", false, "", 0)]
    [InlineData("CONNECT example.com:-1 HTTP/1.1\r\nHost: example.com:-1\r\n\r\n", false, "", 0)]
    [InlineData("CONNECT example.com:abc HTTP/1.1\r\nHost: example.com:abc\r\n\r\n", false, "", 0)]
    [InlineData("CONNECT /path HTTP/1.1\r\nHost: example.com\r\n\r\n", false, "", 0)]
    [InlineData("CONNECT http://example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", false, "", 0)]
    [InlineData("CONNECT user@example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", false, "", 0)]
    [InlineData("CONNECT example.com:443 HTTP/1.1\r\nHost: other.com:443\r\n\r\n", false, "", 0)]
    [InlineData("GET example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", false, "", 0)]
    public void Crit13_TryParseConnectRequest_ValidatesAuthorityPortAndHostConsistency(
        string raw, bool expectedOk, string expectedHost, int expectedPort)
    {
        var ok = Http11.TryParseConnectRequest(Ascii(raw), out var host, out var port, out _);
        Assert.Equal(expectedOk, ok);
        if (expectedOk)
        {
            Assert.Equal(expectedHost, host);
            Assert.Equal(expectedPort, port);
        }
    }

    // =========================================================================
    // HIGH-07: DNS Query Builder & Response Parser Fuzz Matrix
    // =========================================================================

    [Theory]
    [InlineData("example.com", true)]
    [InlineData("sub.domain.example.co.il", true)]
    [InlineData("a.b", true)]
    [InlineData("example.com.", true)]
    [InlineData("", false)]
    [InlineData("   ", false)]
    [InlineData(".", false)]
    [InlineData("a..b.com", false)]
    [InlineData(".leading.com", false)]
    [InlineData("non-ascii-\u05d0.com", false)]
    public void High07_TryBuildDnsAQuery_ValidatesHostLabels(string host, bool expectedOk)
    {
        var ok = MitmProxyCore.TryBuildDnsAQuery(host, out var packet, out var txId);
        Assert.Equal(expectedOk, ok);
        if (expectedOk)
        {
            Assert.True(packet.Length >= 17);
            Assert.Equal(txId, BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(0, 2)));
        }
    }

    [Fact]
    public void High07_TryBuildDnsAQuery_RejectsOverlongLabelAndOverlongDomain()
    {
        var label64 = new string('a', 64) + ".com";
        Assert.False(MitmProxyCore.TryBuildDnsAQuery(label64, out _, out _));

        var domain254 = string.Join('.', Enumerable.Repeat(new string('a', 50), 6));
        Assert.False(MitmProxyCore.TryBuildDnsAQuery(domain254, out _, out _));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(6)]
    [InlineData(11)]
    public void High07_TryParseDnsResponse_RejectsShortPacketsUnder12Bytes(int len)
    {
        var shortPkt = new byte[len];
        Assert.False(MitmProxyCore.TryParseDnsResponse(shortPkt, 0, "example.com", out _, out _));
    }

    [Fact]
    public void High07_TryParseDnsResponse_RejectsDnsCompressionPointerLoop()
    {
        // 12-byte header with QR=1, QDCOUNT=1, ANCOUNT=0, followed by self-referencing pointer 0xC0 0x0C
        var loopPkt = new byte[]
        {
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01
        };
        Assert.False(MitmProxyCore.TryParseDnsResponse(loopPkt, 0x1234, "example.com", out _, out _));
    }

    [Theory]
    [InlineData(1)] // FORMERR
    [InlineData(2)] // SERVFAIL
    [InlineData(4)] // NOTIMP
    public void High07_TryParseDnsResponse_RejectsErrorRcodes(byte rcode)
    {
        var pkt = new byte[]
        {
            0xAB, 0xCD, 0x81, (byte)(0x80 | rcode), 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        };
        Assert.False(MitmProxyCore.TryParseDnsResponse(pkt, 0xABCD, null, out _, out _));
    }

    // =========================================================================
    // HIGH-12: SniExtractor multi-record SNI-value split & adversarial fuzzing
    // =========================================================================

    [Theory]
    [InlineData("alpha.example.com", 40)]
    [InlineData("beta.blocked.org", 43)]
    [InlineData("gamma.service.co.il", 45)]
    [InlineData("delta.long-subdomain.example.net", 50)]
    [InlineData("epsilon.test.io", 55)]
    [InlineData("zeta.cdn.example.com", 60)]
    public async Task High12_SplitRightInsideSniHostnameBytes_ReassemblesExactSni(string host, int splitOffset)
    {
        // Build raw ClientHello handshake bytes
        var hostBytes = Encoding.ASCII.GetBytes(host);
        int listLen = 1 + 2 + hostBytes.Length;
        int extDataLen = 2 + listLen;
        int extsTotal = 4 + extDataLen;

        using var body = new MemoryStream();
        body.Write(new byte[] { 0x03, 0x03 });
        body.Write(new byte[32]);
        body.WriteByte(0x00);
        body.Write(new byte[] { 0x00, 0x02, 0x13, 0x01 });
        body.Write(new byte[] { 0x01, 0x00 });
        body.Write(new byte[] { (byte)(extsTotal >> 8), (byte)(extsTotal & 0xFF) });
        body.Write(new byte[] { 0x00, 0x00, (byte)(extDataLen >> 8), (byte)(extDataLen & 0xFF) });
        body.Write(new byte[] { (byte)(listLen >> 8), (byte)(listLen & 0xFF), 0x00 });
        body.Write(new byte[] { (byte)(hostBytes.Length >> 8), (byte)(hostBytes.Length & 0xFF) });
        body.Write(hostBytes);

        var bodyArr = body.ToArray();
        var hs = new byte[4 + bodyArr.Length];
        hs[0] = 0x01;
        hs[1] = (byte)((bodyArr.Length >> 16) & 0xFF);
        hs[2] = (byte)((bodyArr.Length >> 8) & 0xFF);
        hs[3] = (byte)(bodyArr.Length & 0xFF);
        Buffer.BlockCopy(bodyArr, 0, hs, 4, bodyArr.Length);

        int firstPart = Math.Min(splitOffset, hs.Length - 1);
        int secondPart = hs.Length - firstPart;

        using var wire = new MemoryStream();
        wire.Write(new byte[] { 0x16, 0x03, 0x01, (byte)(firstPart >> 8), (byte)(firstPart & 0xFF) });
        wire.Write(hs, 0, firstPart);
        wire.Write(new byte[] { 0x16, 0x03, 0x01, (byte)(secondPart >> 8), (byte)(secondPart & 0xFF) });
        wire.Write(hs, firstPart, secondPart);

        var wireArr = wire.ToArray();
        using var ms = new MemoryStream(wireArr);
        var (buf, len) = await SniExtractor.PeekClientHelloFromStreamAsync(ms, TestContext.Current.CancellationToken);
        try
        {
            Assert.Equal(wireArr.Length, len);
            Assert.True(SniExtractor.TryExtractSniStrict(buf.AsSpan(0, len), out var extracted, out var malformed, out var hasEch));
            Assert.False(malformed);
            Assert.False(hasEch);
            Assert.Equal(host, extracted);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    [Theory]
    [InlineData(new byte[] { 0x16, 0x03, 0x01, 0x00, 0x01, 0x02 })] // ServerHello (0x02), not ClientHello
    [InlineData(new byte[] { 0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5 })] // ApplicationData (0x17)
    [InlineData(new byte[] { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28 })] // Alert (0x15)
    [InlineData(new byte[] { 0x16, 0x03, 0x01, 0x00, 0x00 })] // Zero-length record
    [InlineData(new byte[] { 0x16, 0xFF, 0xFF, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00 })] // Invalid TLS version
    public void High12_TryExtractSniStrict_RejectsNonClientHelloAndMalformedRecords(byte[] raw)
    {
        Assert.False(SniExtractor.TryExtractSniStrict(raw, out _, out _, out _));
    }

    // =========================================================================
    // HIGH-13: Response Framing Anti-Smuggling Matrix
    // =========================================================================

    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n")]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n")]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n")]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: -4\r\n\r\n")]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, deflate\r\n\r\n")]
    [InlineData("HTTP/1.1 200 OK\r\nX-Test : 1\r\n\r\n")]
    [InlineData("HTTP/1.1 200 OK\r\nX-Test: 1\nX-Inject: 2\r\n\r\n")]
    [InlineData("HTTP/1.1 200 OK\r\nX-Test: 1\rX-Inject: 2\r\n\r\n")]
    [InlineData("HTTP/1.1 200 OK\r\n folded: 1\r\n\r\n")]
    [InlineData("HTTP/1.1 200 OK\r\n: empty-name\r\n\r\n")]
    public void High13_ValidateResponseFraming_BlocksResponseSmugglingVectors(string rawResponse)
    {
        var framing = Http11.ValidateResponseFraming(Ascii(rawResponse));
        Assert.Equal(HttpFramingKind.Invalid, framing.Kind);
    }

    // =========================================================================
    // CRIT-13: Absolute-Form Rewrite Matrix (IPv6, Ports, Spoofed Host, Queries)
    // =========================================================================

    [Theory]
    [InlineData("GET http://example.com/a/b?k=v HTTP/1.1\r\nHost: evil.com\r\n\r\n", true, "example.com", 80, "GET /a/b?k=v HTTP/1.1", "Host: example.com")]
    [InlineData("GET http://example.com:8080/api HTTP/1.1\r\nHost: fake.com\r\n\r\n", true, "example.com", 8080, "GET /api HTTP/1.1", "Host: example.com:8080")]
    [InlineData("POST http://api.example.org:80/v1 HTTP/1.1\r\nHost: spoof.org\r\nContent-Length: 0\r\n\r\n", true, "api.example.org", 80, "POST /v1 HTTP/1.1", "Host: api.example.org")]
    [InlineData("GET http://[2001:db8::1]:8080/index HTTP/1.1\r\nHost: spoof.org\r\n\r\n", true, "2001:db8::1", 8080, "GET /index HTTP/1.1", "Host: [2001:db8::1]:8080")]
    [InlineData("GET http://[2001:db8::1]/index HTTP/1.1\r\nHost: spoof.org\r\n\r\n", true, "2001:db8::1", 80, "GET /index HTTP/1.1", "Host: [2001:db8::1]")]
    [InlineData("GET http://example.com HTTP/1.1\r\nHost: spoof.org\r\n\r\n", true, "example.com", 80, "GET / HTTP/1.1", "Host: example.com")]
    [InlineData("GET http://example.com:0/bad HTTP/1.1\r\nHost: example.com\r\n\r\n", false, "", 80, "", "")]
    [InlineData("GET http://example.com:70000/bad HTTP/1.1\r\nHost: example.com\r\n\r\n", false, "", 80, "", "")]
    [InlineData("GET http://example.com/partial HTTP/1.1\r\nHost: spoof.org\r\n", false, "", 80, "", "")]
    [InlineData("GET  http://example.com/double-sp HTTP/1.1\r\nHost: example.com\r\n\r\n", false, "", 80, "", "")]
    public void Crit13_TryRewriteAbsoluteFormRequest_HandlesEdgeCasesAndRejectsMalformed(
        string rawReq, bool expectedOk, string expectedHost, int expectedPort, string expectedStartLine, string expectedHostHeader)
    {
        var ok = Http11.TryRewriteAbsoluteFormRequest(Ascii(rawReq), out var rewritten, out var host, out var port);
        Assert.Equal(expectedOk, ok);
        if (expectedOk)
        {
            Assert.Equal(expectedHost, host);
            Assert.Equal(expectedPort, port);
            var text = Encoding.ASCII.GetString(rewritten);
            Assert.StartsWith(expectedStartLine + "\r\n", text, StringComparison.Ordinal);
            Assert.Contains(expectedHostHeader + "\r\n", text, StringComparison.Ordinal);
        }
    }

    // =========================================================================
    // CRIT-11: NormalizeHostForPolicy & DoH Bypass Resistance Matrix
    // =========================================================================

    [Theory]
    [InlineData("DNS.GOOGLE", "dns.google")]
    [InlineData("dns.google.", "dns.google")]
    [InlineData("dns.google:443", "dns.google")]
    [InlineData("dns.google.:443", "dns.google")]
    [InlineData("  cloudflare-dns.com.:8443  ", "cloudflare-dns.com")]
    [InlineData("[2001:4860:4860::8888]:443", "2001:4860:4860::8888")]
    [InlineData("1.1.1.1:443", "1.1.1.1")]
    [InlineData("doh.opendns.com..", "doh.opendns.com")]
    [InlineData("mozilla.cloudflare-dns.com:443", "mozilla.cloudflare-dns.com")]
    [InlineData("dns.quad9.net.", "dns.quad9.net")]
    public void Crit11_NormalizeHostForPolicy_CanonicalizesTrailingDotsPortsAndCase(string raw, string expected)
    {
        Assert.Equal(expected, MitmProxyCore.NormalizeHostForPolicy(raw));
    }

    // =========================================================================
    // CRIT-11: IsBlockedDohHost Canonicalized DoH Provider Matrix
    // =========================================================================

    [Theory]
    [InlineData("dns.google", true)]
    [InlineData("DNS.GOOGLE.", true)]
    [InlineData("dns.google:443", true)]
    [InlineData("cloudflare-dns.com", true)]
    [InlineData("cloudflare-dns.com.:8443", true)]
    [InlineData("mozilla.cloudflare-dns.com.", true)]
    [InlineData("dns.quad9.net:443", true)]
    [InlineData("doh.opendns.com.", true)]
    [InlineData("dns.nextdns.io:443", true)]
    [InlineData("example.com", false)]
    [InlineData("docs.microsoft.com", false)]
    public void Crit11_IsBlockedDohHost_BlocksKnownDohProvidersAcrossCanonicalizations(string host, bool expectedBlocked)
    {
        Assert.Equal(expectedBlocked, MitmProxyCore.IsBlockedDohHost(host));
    }
}
