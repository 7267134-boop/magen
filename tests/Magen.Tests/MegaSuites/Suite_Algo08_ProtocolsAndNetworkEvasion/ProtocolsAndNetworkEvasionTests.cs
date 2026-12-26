using System;
using System.Buffers.Binary;
using System.IO;
using System.IO.Compression;
using System.Text;
using Magen.FastPath;
using Magen.Inspect.MitmProxy;
using Magen.Interception;
using Magen.Interception.Native;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.MegaSuites.Suite_Algo08_ProtocolsAndNetworkEvasion;

/// <summary>
/// ADV-PR-001..ADV-PR-020: Communication Protocols & Network Evasion Torture Suite.
/// Covers HTTP/1.1 Smuggling (CL.TE, TE.CL, TE.TE, CL.CL, obs-fold, bare CR/LF, NUL),
/// CONNECT tunneling, Absolute-Form Host mismatch, WebSocket/h2c/SSE upgrades,
/// Content-Encoding zip-bomb cap, Magic-Byte MIME spoofing, ChunkedDecoder trickle/overflow,
/// TLS SNI strict parsing (fragmented, GREASE, malformed, null/IP/oversized),
/// DoH detection, DNS wire-format compression-loop DoS & CNAME cloaking,
/// URL/Domain normalization & traversal bypasses, QUIC/DoT/DoQ routing, and IPv4/IPv6 PacketOps.
/// </summary>
public sealed class ProtocolsAndNetworkEvasionTests
{
    private static byte[] Ascii(string s) => Encoding.ASCII.GetBytes(s);

    // ═══════════════════════════════════════════════════════════════════════
    // 1. HTTP/1.1 REQUEST & RESPONSE SMUGGLING (RFC 9112)
    // ═══════════════════════════════════════════════════════════════════════

    [Theory]
    [Trait("TestId", "ADV-PR-001")]
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n")] // CL.TE
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n")] // TE.CL
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n")] // TE.TE dup
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked, gzip\r\n\r\n")]                 // non-final chunked
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: \r\n\r\n")]                            // empty TE
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding : chunked\r\n\r\n")]                    // space before colon
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n")]        // conflicting CL.CL
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: -1\r\n\r\n")]                             // negative CL
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 99999999999999999999999\r\n\r\n")]        // overflow CL
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 0x10\r\n\r\n")]                           // hex CL
    [InlineData("GET / HTTP/1.1\r\nHost: a.com\r\nHost: evil.com\r\n\r\n")]                                  // duplicate Host
    [InlineData("GET / HTTP/1.1\r\nHost: a.com\r\n X-Folded: yes\r\n\r\n")]                                  // obs-fold SP
    [InlineData("GET / HTTP/1.1\r\nHost: a.com\r\n\tX-Folded: yes\r\n\r\n")]                                 // obs-fold HTAB
    [InlineData("GET / HTTP/1.1\nHost: a.com\n\n")]                                                          // bare LF
    [InlineData("GET / HTTP/1.1\rHost: a.com\r\r")]                                                          // bare CR
    [InlineData("GET / HTTP/1.1\r\nHost: a.com\0evil.com\r\n\r\n")]                                          // NUL byte
    public void ADV_PR_001_Http11_AllSmugglingVectors_Rejected(string rawReq)
    {
        var res = Http11.ValidateRequestFraming(Ascii(rawReq));
        Assert.Equal(HttpFramingKind.Invalid, res.Kind);
    }

    [Fact]
    [Trait("TestId", "ADV-PR-002")]
    public void ADV_PR_002_Http11_ValidRequests_AcceptedCleanly()
    {
        var r1 = Http11.ValidateRequestFraming(Ascii("GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"));
        Assert.NotEqual(HttpFramingKind.Invalid, r1.Kind);

        var r2 = Http11.ValidateRequestFraming(Ascii("POST /api HTTP/1.1\r\nHost: example.com\r\nContent-Length: 42\r\n\r\n"));
        Assert.Equal(HttpFramingKind.ContentLength, r2.Kind);
        Assert.Equal(42, r2.ContentLength);

        var r3 = Http11.ValidateRequestFraming(Ascii("POST /upload HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n"));
        Assert.Equal(HttpFramingKind.Chunked, r3.Kind);
    }

    [Fact]
    [Trait("TestId", "ADV-PR-003")]
    public void ADV_PR_003_Http11_ResponseSplitting_And_Smuggling_Rejected()
    {
        var bad1 = Http11.ValidateResponseFraming(Ascii("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"));
        Assert.Equal(HttpFramingKind.Invalid, bad1.Kind);

        var bad2 = Http11.ValidateResponseFraming(Ascii("HTTP/1.1 200 OK\r\nSet-Cookie: a=1\nX-Injected: 2\r\n\r\n"));
        Assert.Equal(HttpFramingKind.Invalid, bad2.Kind);
    }

    [Theory]
    [Trait("TestId", "ADV-PR-004")]
    [InlineData("CONNECT evil.com:443 HTTP/1.1\r\nHost: evil.com:443\r\n\r\n", true, "evil.com", 443)]
    [InlineData("CONNECT [::1]:8443 HTTP/1.1\r\nHost: [::1]:8443\r\n\r\n", true, "::1", 8443)]
    [InlineData("CONNECT evil.com:0 HTTP/1.1\r\nHost: evil.com:0\r\n\r\n", false, "", 0)]
    [InlineData("CONNECT evil.com:99999 HTTP/1.1\r\nHost: evil.com:99999\r\n\r\n", false, "", 0)]
    public void ADV_PR_004_Http11_ConnectTunnel_Parsing_And_Validation(
        string req, bool expectedOk, string expectedHost, int expectedPort)
    {
        bool ok = Http11.TryParseConnectRequest(Ascii(req), out string host, out int port, out _);
        Assert.Equal(expectedOk, ok);
        if (expectedOk)
        {
            Assert.Equal(expectedHost, host);
            Assert.Equal(expectedPort, port);
        }
    }

    [Fact]
    [Trait("TestId", "ADV-PR-005")]
    public void ADV_PR_005_Http11_AbsoluteFormRequest_HostSpoofing_RewritesToTrueTarget()
    {
        byte[] raw = Ascii("GET http://evil.com:8080/secret?a=1 HTTP/1.1\r\nHost: safe.com\r\nUser-Agent: test\r\n\r\n");
        bool ok = Http11.TryRewriteAbsoluteFormRequest(raw, out byte[] rewritten, out string host, out int port);
        Assert.True(ok);
        Assert.Equal("evil.com", host);
        Assert.Equal(8080, port);
        string rewrittenStr = Encoding.ASCII.GetString(rewritten);
        Assert.Contains("GET /secret?a=1 HTTP/1.1", rewrittenStr);
        Assert.Contains("Host: evil.com", rewrittenStr);
    }

    [Theory]
    [Trait("TestId", "ADV-PR-006")]
    [InlineData("GET /ws HTTP/1.1\r\nHost: a.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", true)]
    [InlineData("GET /ws HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive, Upgrade\r\nUpgrade: WebSocket\r\n\r\n", true)]
    [InlineData("GET / HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive\r\n\r\n", false)]
    public void ADV_PR_006_Http11_WebSocketUpgrade_Detection(string req, bool expected)
    {
        Assert.Equal(expected, Http11.IsWebSocketUpgradeRequest(Ascii(req)));
    }

    [Theory]
    [Trait("TestId", "ADV-PR-007")]
    [InlineData("GET /dns-query?dns=AAABAAAB HTTP/1.1\r\nHost: dns.google\r\nAccept: application/dns-message\r\n\r\n", "/dns-query?dns=AAABAAAB", true)]
    [InlineData("POST /dns-query HTTP/1.1\r\nHost: cloudflare-dns.com\r\nContent-Type: application/dns-message\r\n\r\n", "/dns-query", true)]
    [InlineData("GET /resolve?name=evil.com HTTP/1.1\r\nHost: dns.google\r\nAccept: application/dns-json\r\n\r\n", "/resolve?name=evil.com", true)]
    [InlineData("GET /index.html HTTP/1.1\r\nHost: example.com\r\nAccept: text/html\r\n\r\n", "/index.html", false)]
    public void ADV_PR_007_Http11_DoH_Detection_AllVariants(string req, string target, bool expected)
    {
        Assert.Equal(expected, Http11.IsDohRequest(Ascii(req), target));
    }

    [Fact]
    [Trait("TestId", "ADV-PR-008")]
    public void ADV_PR_008_Http11_GzipZipBomb_BoundedByMaxOutputBytes()
    {
        byte[] raw = new byte[2 * 1024 * 1024];
        using var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionLevel.Optimal, leaveOpen: true))
            gz.Write(raw, 0, raw.Length);
        byte[] bomb = ms.ToArray();
        Assert.True(bomb.Length < 10_000, "Bomb should be tiny when compressed");

        Assert.Throws<InvalidDataException>(() => Http11.DecompressContentEncoding(bomb, "gzip", maxOutputBytes: 64 * 1024));
    }

    [Fact]
    [Trait("TestId", "ADV-PR-009")]
    public void ADV_PR_009_Http11_MagicByteSniffing_DefeatsMimeSpoofing()
    {
        byte[] jpeg = { 0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46 };
        byte[] png = { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00 };
        byte[] gif = Ascii("GIF89a\x01\x00\x01\x00");
        byte[] webp = Ascii("RIFF\x24\x00\x00\x00WEBPVP8 ");
        byte[] mp4 = { 0x00, 0x00, 0x00, 0x18, (byte)'f', (byte)'t', (byte)'y', (byte)'p', (byte)'i', (byte)'s', (byte)'o', (byte)'m' };
        byte[] hls = Ascii("#EXTM3U\n#EXT-X-VERSION:3\n");

        Assert.Equal(SniffedMediaKind.RasterImage, Http11.SniffMagicMediaKind(jpeg));
        Assert.Equal(SniffedMediaKind.RasterImage, Http11.SniffMagicMediaKind(png));
        Assert.Equal(SniffedMediaKind.RasterImage, Http11.SniffMagicMediaKind(gif));
        Assert.Equal(SniffedMediaKind.RasterImage, Http11.SniffMagicMediaKind(webp));
        Assert.Equal(SniffedMediaKind.Video, Http11.SniffMagicMediaKind(mp4));
        Assert.Equal(SniffedMediaKind.Video, Http11.SniffMagicMediaKind(hls));
    }

    [Fact]
    [Trait("TestId", "ADV-PR-010")]
    public void ADV_PR_010_ChunkedDecoder_1ByteTrickle_Extensions_And_Trailers()
    {
        byte[] wire = Ascii("5;foo=bar\r\nHello\r\n6;baz=1\r\n World\r\n0;end\r\nX-Trailer: 1\r\n\r\n");
        var decoder = new ChunkedDecoder();
        var output = new MemoryStream();
        bool done = false;
        for (int i = 0; i < wire.Length; i++)
        {
            done = decoder.Feed(wire.AsSpan(i, 1), span => output.Write(span));
            if (done) break;
        }
        Assert.True(done, "ChunkedDecoder did not reach terminal state on 1-byte trickle");
        Assert.Equal("Hello World", Encoding.ASCII.GetString(output.ToArray()));
    }

    [Fact]
    [Trait("TestId", "ADV-PR-011")]
    public void ADV_PR_011_Http11_ContentRange_PartialByteServing_ParsedAccurately()
    {
        byte[] h0 = Ascii("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-1023/50000\r\n\r\n");
        Assert.True(Http11.TryParseContentRangeStart(h0, out long start0));
        Assert.Equal(0, start0);

        byte[] hMid = Ascii("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 16384-32767/50000\r\n\r\n");
        Assert.True(Http11.TryParseContentRangeStart(hMid, out long startMid));
        Assert.Equal(16384, startMid);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // 2. TLS SNI EXTRACTION (CLIENTHELLO, GREASE, MALFORMED, SPOOFING)
    // ═══════════════════════════════════════════════════════════════════════

    private static byte[] BuildTlsClientHello(string? sni, bool prependGreaseExtension = false)
    {
        using var ext = new MemoryStream();
        if (prependGreaseExtension)
            ext.Write(new byte[] { 0x2A, 0x2A, 0x00, 0x00 });
        if (sni is not null)
        {
            byte[] nameBytes = Encoding.ASCII.GetBytes(sni);
            int listLen = 1 + 2 + nameBytes.Length;
            int extLen = 2 + listLen;
            ext.Write(new byte[] { 0x00, 0x00 });
            ext.Write(new byte[] { (byte)(extLen >> 8), (byte)extLen });
            ext.Write(new byte[] { (byte)(listLen >> 8), (byte)listLen });
            ext.WriteByte(0x00);
            ext.Write(new byte[] { (byte)(nameBytes.Length >> 8), (byte)nameBytes.Length });
            ext.Write(nameBytes);
        }
        byte[] extBytes = ext.ToArray();

        using var body = new MemoryStream();
        body.Write(new byte[] { 0x03, 0x03 });
        body.Write(new byte[32]);
        body.WriteByte(0x00);
        body.Write(new byte[] { 0x00, 0x02, 0x13, 0x01 });
        body.Write(new byte[] { 0x01, 0x00 });
        body.Write(new byte[] { (byte)(extBytes.Length >> 8), (byte)extBytes.Length });
        body.Write(extBytes);
        byte[] bodyBytes = body.ToArray();

        using var hs = new MemoryStream();
        hs.WriteByte(0x01);
        hs.WriteByte((byte)((bodyBytes.Length >> 16) & 0xFF));
        hs.WriteByte((byte)((bodyBytes.Length >> 8) & 0xFF));
        hs.WriteByte((byte)(bodyBytes.Length & 0xFF));
        hs.Write(bodyBytes);
        byte[] hsBytes = hs.ToArray();

        using var rec = new MemoryStream();
        rec.Write(new byte[] { 0x16, 0x03, 0x01 });
        rec.Write(new byte[] { (byte)(hsBytes.Length >> 8), (byte)hsBytes.Length });
        rec.Write(hsBytes);
        return rec.ToArray();
    }

    [Fact]
    [Trait("TestId", "ADV-PR-012")]
    public void ADV_PR_012_SniExtractor_ValidTls_WithAndWithoutGrease_And_NoSni()
    {
        byte[] hello = BuildTlsClientHello("www.example.com", prependGreaseExtension: true);
        Assert.True(SniExtractor.TryExtractSniStrict(hello, out string? sni, out bool malformed));
        Assert.False(malformed);
        Assert.Equal("www.example.com", sni);

        byte[] noSni = BuildTlsClientHello(null, prependGreaseExtension: true);
        Assert.True(SniExtractor.TryExtractSniStrict(noSni, out string? sni2, out bool malformed2));
        Assert.False(malformed2);
        Assert.Null(sni2);
    }

    [Fact]
    [Trait("TestId", "ADV-PR-013")]
    public void ADV_PR_013_SniExtractor_PlaintextHttp_Truncated_And_NullByteSni_RejectedAsMalformed()
    {
        Assert.False(SniExtractor.TryExtractSniStrict(Ascii("GET / HTTP/1.1\r\nHost: evil.com\r\n\r\n"), out _, out bool m1));
        Assert.True(m1);

        Assert.False(SniExtractor.TryExtractSniStrict(new byte[10], out _, out bool m2));
        Assert.True(m2);

        byte[] nullSni = BuildTlsClientHello("safe.com\0evil.com");
        Assert.False(SniExtractor.TryExtractSniStrict(nullSni, out string? s3, out bool m3));
        Assert.True(m3);
        Assert.Null(s3);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // 3. DNS WIRE FORMAT, COMPRESSION LOOP DOS, CNAME CLOAKING, URL BYPASSES
    // ═══════════════════════════════════════════════════════════════════════

    [Fact]
    [Trait("TestId", "ADV-PR-014")]
    public void ADV_PR_014_DnsWireFormat_CompressionPointerLoop_DoesNotInfiniteLoop()
    {
        byte[] pkt = new byte[40];
        pkt[0] = 0x12; pkt[1] = 0x34;
        pkt[2] = 0x81; pkt[3] = 0x80;
        pkt[5] = 1;
        pkt[7] = 1;
        pkt[12] = 1; pkt[13] = (byte)'a';
        pkt[14] = 3; pkt[15] = (byte)'c'; pkt[16] = (byte)'o'; pkt[17] = (byte)'m';
        pkt[18] = 0;
        pkt[20] = 1; pkt[22] = 1;
        pkt[23] = 0xC0; pkt[24] = 0x0C;
        pkt[26] = 5; pkt[28] = 1;
        pkt[32] = 60;
        pkt[34] = 2;
        pkt[35] = 0xC0; pkt[36] = 0x23;

        var cnames = DnsSinkholeResponder.ExtractAnswerCnames(pkt);
        Assert.NotNull(cnames);
    }

    [Fact]
    [Trait("TestId", "ADV-PR-015")]
    public void ADV_PR_015_DnsSinkhole_ValidQuery_And_SinkholeResponse_WellFormed()
    {
        byte[] query = new byte[]
        {
            0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            4, (byte)'e', (byte)'v', (byte)'i', (byte)'l',
            3, (byte)'c', (byte)'o', (byte)'m', 0,
            0x00, 0x01, 0x00, 0x01
        };
        string? dom = DnsSinkholeResponder.ParseQueryDomain(query);
        Assert.Equal("evil.com", dom);

        byte[] sink = DnsSinkholeResponder.CreateSinkholeResponse(query, ttlSeconds: 30);
        Assert.True(sink.Length > query.Length);
        Assert.Equal(0xAB, sink[0]);
        Assert.Equal(0xCD, sink[1]);
    }

    [Theory]
    [Trait("TestId", "ADV-PR-016")]
    [InlineData("/safe/../adult/video", "/adult/video")]
    [InlineData("/safe/%2e%2e/adult", "/adult")]
    [InlineData("/safe//adult///page", "/safe/adult/page")]
    [InlineData("/ADULT/Page", "/adult/page")]
    public void ADV_PR_016_UrlPrefixRuleStore_PathTraversal_DoubleSlash_Encoding_Normalized(
        string rawPath, string expectedPrefix)
    {
        string norm = UrlPrefixRuleStore.NormalizePath(rawPath);
        Assert.Equal(expectedPrefix, norm);
    }

    [Fact]
    [Trait("TestId", "ADV-PR-017")]
    public void ADV_PR_017_UrlPrefixRuleStore_BarePublicSuffix_Rejected_And_SubdomainIsolation()
    {
        Assert.True(UrlPrefixRuleStore.IsBarePublicSuffix("com".AsSpan()));
        Assert.True(UrlPrefixRuleStore.IsBarePublicSuffix("co.il".AsSpan()));
        Assert.False(UrlPrefixRuleStore.IsBarePublicSuffix("example.co.il".AsSpan()));

        using var store = new UrlPrefixRuleStore();
        store.AddRule("reddit.com/r/nsfw", ActionDirective.BlockConnection, intensityBucket: 10);

        Assert.True(store.TryEvaluateUrl("https://reddit.com/r/nsfw/top", 50, out var d1));
        Assert.Equal(ActionDirective.BlockConnection, d1);

        Assert.True(store.TryEvaluateUrl("https://reddit.com/r/programming/../nsfw", 50, out var d2));
        Assert.Equal(ActionDirective.BlockConnection, d2);

        Assert.False(store.TryEvaluateUrl("https://reddit.com/r/csharp", 50, out _));
    }

    // ═══════════════════════════════════════════════════════════════════════
    // 4. NETWORK / INTERCEPTION LAYER (QUIC, DoT, DoQ, IPv4/IPv6 PACKET OPS)
    // ═══════════════════════════════════════════════════════════════════════

    [Fact]
    [Trait("TestId", "ADV-PR-018")]
    public void ADV_PR_018_TrafficRouter_Quic_DoT_DoQ_SelfPid_UnknownPid_Matrix()
    {
        var quic = new FlowInfo { ProcessId = 1234, IsTcp = false, IsUdp = true, DestPort = 443, IsHeadless = false };
        Assert.Equal(RouteAction.DropQuic, TrafficRouter.Route(quic));

        Assert.Equal(RouteAction.RedirectToDnsSinkhole,
            TrafficRouter.Route(new FlowInfo { ProcessId = 1234, IsTcp = false, IsUdp = true, DestPort = 53, IsHeadless = false }));
        Assert.Equal(RouteAction.RedirectToDnsSinkhole,
            TrafficRouter.Route(new FlowInfo { ProcessId = 1234, IsTcp = true, IsUdp = false, DestPort = 53, IsHeadless = false }));

        // Wave 21 (LOW-13 / SCR-20261226-21): DoT/DoQ (port 853) fail-closed PolicyDrop (no sinkhole redirect).
        Assert.Equal(RouteAction.PolicyDrop,
            TrafficRouter.Route(new FlowInfo { ProcessId = 1234, IsTcp = true, IsUdp = false, DestPort = 853, IsHeadless = false }));
        Assert.Equal(RouteAction.PolicyDrop,
            TrafficRouter.Route(new FlowInfo { ProcessId = 1234, IsTcp = false, IsUdp = true, DestPort = 853, IsHeadless = false }));

        Assert.Equal(RouteAction.RedirectToMitm,
            TrafficRouter.Route(new FlowInfo { ProcessId = 0, IsTcp = true, IsUdp = false, DestPort = 443, IsHeadless = true }));

        Assert.Equal(RouteAction.PassThrough,
            TrafficRouter.Route(new FlowInfo { ProcessId = TrafficRouter.SelfPid, IsTcp = true, IsUdp = false, DestPort = 443, IsHeadless = false }));
    }

    [Fact]
    [Trait("TestId", "ADV-PR-019")]
    public void ADV_PR_019_PacketOps_Ipv4Fragment_And_NatChecksum()
    {
        byte[] pkt = new byte[40];
        pkt[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(2, 2), 40);
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 2;
        pkt[16] = 93; pkt[17] = 184; pkt[18] = 216; pkt[19] = 34;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(20, 2), 54321);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(22, 2), 443);
        pkt[32] = 0x50;

        Assert.True(PacketOps.IsIpv4WithTransport(pkt));
        Assert.False(PacketOps.IsIpv4NonFirstFragment(pkt));

        PacketOps.RecalculateChecksums(pkt, 20);
        Assert.True(PacketOps.IsTransportChecksumValid(pkt));

        Assert.True(PacketOps.ApplyOutboundNat(pkt, proxyPort: 18080));
        Assert.True(PacketOps.IsTransportChecksumValid(pkt));

        byte[] frag = (byte[])pkt.Clone();
        frag[6] = 0x00; frag[7] = 0x10;
        Assert.True(PacketOps.IsIpv4NonFirstFragment(frag));
    }

    [Fact]
    [Trait("TestId", "ADV-PR-020")]
    public void ADV_PR_020_ReverseNatTable_Record_Resolve_And_EvictExpired()
    {
        using var nat = new ReverseNatTable(ttl: TimeSpan.FromSeconds(10), capacity: 4, sweepInterval: Timeout.InfiniteTimeSpan);
        long t0 = DateTimeOffset.UtcNow.UtcTicks;
        Assert.True(nat.Record(0x0A000002, 50000, 6, 0x5DB8D822, 443, t0));
        Assert.True(nat.TryResolve(0x0A000002, 50000, 6, t0 + TimeSpan.FromSeconds(5).Ticks, out uint dstIp, out ushort dstPort));
        Assert.Equal(0x5DB8D822u, dstIp);
        Assert.Equal((ushort)443, dstPort);

        int evicted = nat.EvictExpired(t0 + TimeSpan.FromSeconds(30).Ticks);
        Assert.Equal(1, evicted);
        Assert.Equal(0, nat.Count);
    }
}
