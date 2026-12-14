using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Text;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.MegaSuites.Suite_Mega03_HttpSmugglingStreamingAndContentInContent;

/// <summary>
/// M03-001..M03-035: HTTP/1.1 Smuggling (2025-2026 CVEs + RFC 9112), Streaming Decoders,
/// Decompression/Zip-Bomb, Magic-Byte MIME Spoofing, Content-Within-Content Surgical DOM
/// Filtering, SPA JSON Escapes, CSP Nonce Rewriting, and ScriptRouting Mega-QA Suite.
/// </summary>
public sealed class HttpSmugglingAndContentInContentTests
{
    private static byte[] Ascii(string s) => Encoding.ASCII.GetBytes(s);
    private static byte[] Utf8(string s) => Encoding.UTF8.GetBytes(s);

    private static byte[] CompressGzip(byte[] raw)
    {
        using var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionLevel.Optimal, leaveOpen: true))
            gz.Write(raw, 0, raw.Length);
        return ms.ToArray();
    }

    private static byte[] CompressZlib(byte[] raw)
    {
        using var ms = new MemoryStream();
        using (var zl = new ZLibStream(ms, CompressionLevel.Optimal, leaveOpen: true))
            zl.Write(raw, 0, raw.Length);
        return ms.ToArray();
    }

    private static byte[] CompressRawDeflate(byte[] raw)
    {
        using var ms = new MemoryStream();
        using (var df = new DeflateStream(ms, CompressionLevel.Optimal, leaveOpen: true))
            df.Write(raw, 0, raw.Length);
        return ms.ToArray();
    }

    private static byte[] CompressBrotli(byte[] raw)
    {
        using var ms = new MemoryStream();
        using (var br = new BrotliStream(ms, CompressionLevel.Optimal, leaveOpen: true))
            br.Write(raw, 0, raw.Length);
        return ms.ToArray();
    }

    private static byte[] BuildMagicPayload(string kind) => kind switch
    {
        "jpeg" => [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01],
        "png" => [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D],
        "gif89a" => Encoding.ASCII.GetBytes("GIF89a\x01\x00\x01\x00\x00\x00"),
        "webp" => [.. Encoding.ASCII.GetBytes("RIFF"), 0x24, 0x00, 0x00, 0x00, .. Encoding.ASCII.GetBytes("WEBP")],
        "bmp" => [0x42, 0x4D, 0x46, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x36, 0x00, 0x00, 0x00],
        "avif" => [0x00, 0x00, 0x00, 0x18, .. Encoding.ASCII.GetBytes("ftypavif")],
        "mp4" => [0x00, 0x00, 0x00, 0x18, .. Encoding.ASCII.GetBytes("ftypisom")],
        "webm" => [0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x86, 0x81, 0x01],
        "hls" => Encoding.UTF8.GetBytes("\uFEFF  #EXTM3U\n#EXT-X-VERSION:3\n"),
        "svg" => Encoding.UTF8.GetBytes("<?xml version=\"1.0\"?><svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"),
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, null)
    };

    // ═══════════════════════════════════════════════════════════════════════
    // SECTION 1: 2025-2026 HTTP/1.1 SMUGGLING CVEs & RFC 9112 FRAMING
    // ═══════════════════════════════════════════════════════════════════════

    [Theory]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-001")]
    [InlineData("OPTIONS /api HTTP/1.1\r\nHost: example.com\r\nContent-Length: 10\r\n\r\n")]
    [InlineData("OPTIONS /api HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n")]
    [InlineData("OPTIONS * HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\n")]
    [InlineData("OPTIONS /cors HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n")]
    public void M03_001_Cve2025_54142_OptionsWithEntityBody_RejectedAsInvalid(string rawRequest)
    {
        var result = Http11.ValidateRequestFraming(Ascii(rawRequest));

        // Expected: HttpFramingKind.Invalid at L2 MITM Http11 framing validator; CVE-2025-54142 forbids OPTIONS requests carrying entity body framing.
        Assert.Equal(HttpFramingKind.Invalid, result.Kind);
        Assert.False(string.IsNullOrWhiteSpace(result.RejectionReason));
    }

    [Theory]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-002")]
    [InlineData("POST /upload HTTP/1.0\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n")]
    [InlineData("GET / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n")]
    [InlineData("POST /api HTTP/1.0\r\nHost: example.com\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n")]
    [InlineData("PUT /item HTTP/1.0\r\nHost: example.com\r\nTransfer-Encoding: gzip, chunked\r\n\r\n")]
    public void M03_002_Cve2026_2833_2835_2836_Http10WithChunkedTe_RejectedAsInvalid(string rawRequest)
    {
        var result = Http11.ValidateRequestFraming(Ascii(rawRequest));

        // Expected: HttpFramingKind.Invalid at L2 MITM Http11 framing validator; CVE-2026-2833/2835/2836 forbids Transfer-Encoding: chunked in HTTP/1.0.
        Assert.Equal(HttpFramingKind.Invalid, result.Kind);
        Assert.False(string.IsNullOrWhiteSpace(result.RejectionReason));
    }

    [Theory]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-003")]
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: gzip, chunked\r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked, gzip\r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: \r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked,\r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5, 10\r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 999999999999999999999999\r\n\r\n")]
    public void M03_003_ClassicSmugglingVectors_ClTe_TeCl_TeTe_ClCl_Rejected(string rawRequest)
    {
        var result = Http11.ValidateRequestFraming(Ascii(rawRequest));

        // Expected: HttpFramingKind.Invalid at L2 MITM Http11 framing validator; CL.TE, TE.CL, TE.TE, and conflicting/overflowing CL.CL must fail closed.
        Assert.Equal(HttpFramingKind.Invalid, result.Kind);
        Assert.NotNull(result.RejectionReason);
    }

    [Theory]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-004")]
    [InlineData("GET / HTTP/1.1\r\nHost: a.com\r\n X-ObsFold: sp\r\n\r\n")]
    [InlineData("GET / HTTP/1.1\r\nHost: a.com\r\n\tX-ObsFold: tab\r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length : 5\r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding\t: chunked\r\n\r\n")]
    [InlineData("GET / HTTP/1.1\nHost: a.com\n\n")]
    [InlineData("GET / HTTP/1.1\rHost: a.com\r\r")]
    [InlineData("GET / HTTP/1.1\r\nHost: a.com\0evil.com\r\n\r\n")]
    [InlineData("GET / HTTP/1.1\r\nUser-Agent: no-host\r\n\r\n")]
    [InlineData("GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n")]
    public void M03_004_HeaderSyntaxAndLineDelimiterAttacks_Rejected(string rawRequest)
    {
        var result = Http11.ValidateRequestFraming(Ascii(rawRequest));

        // Expected: HttpFramingKind.Invalid at L2 MITM Http11 validator; obs-fold, whitespace before colon, bare CR/LF, NUL bytes, and missing/duplicate Host are rejected.
        Assert.Equal(HttpFramingKind.Invalid, result.Kind);
        Assert.False(string.IsNullOrWhiteSpace(result.RejectionReason));
    }

    [Theory]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-005")]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n")]
    [InlineData("HTTP/1.1 200 OK\r\nSet-Cookie: sid=1\nX-Injected: evil\r\n\r\n")]
    [InlineData("HTTP/1.1 200 OK\r\nX-Header: a\0b\r\n\r\n")]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 10\r\nContent-Length: 20\r\n\r\n")]
    [InlineData("HTTP/1.1 200 OK\r\nServer: test\r\n folded: value\r\n\r\n")]
    public void M03_005_ResponseSplittingAndSmuggling_Rejected(string rawResponse)
    {
        var result = Http11.ValidateResponseFraming(Ascii(rawResponse));

        // Expected: HttpFramingKind.Invalid at L2 MITM Http11 response validator; response splitting and conflicting framing fail closed.
        Assert.Equal(HttpFramingKind.Invalid, result.Kind);
    }

    [Theory]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-006")]
    [InlineData("GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n", true, "None", 0L)]
    [InlineData("POST /api HTTP/1.1\r\nHost: example.com\r\nContent-Length: 128\r\n\r\n", true, "ContentLength", 128L)]
    [InlineData("POST /api HTTP/1.1\r\nHost: example.com\r\nContent-Length: 16, 16\r\n\r\n", true, "ContentLength", 16L)]
    [InlineData("POST /stream HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n", true, "Chunked", 0L)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n", false, "ContentLength", 0L)]
    public void M03_006_ValidHttp11Framing_AcceptedWithExactKindAndLength(
        string rawMessage, bool isRequest, string expectedKindName, long expectedLength)
    {
        var expectedKind = Enum.Parse<HttpFramingKind>(expectedKindName);
        var result = isRequest
            ? Http11.ValidateRequestFraming(Ascii(rawMessage))
            : Http11.ValidateResponseFraming(Ascii(rawMessage));

        // Expected: Valid RFC 9112 framing returns the exact expected HttpFramingKind and ContentLength with null RejectionReason.
        Assert.Equal(expectedKind, result.Kind);
        Assert.Equal(expectedLength, result.ContentLength);
        Assert.Null(result.RejectionReason);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // SECTION 2: CONNECT SMUGGLING, ABSOLUTE-FORM SPOOFING, UPGRADES & RANGES
    // ═══════════════════════════════════════════════════════════════════════

    [Theory]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-007")]
    [InlineData("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", true, "example.com", 443)]
    [InlineData("CONNECT [2001:db8::1]:8443 HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\n\r\n", true, "2001:db8::1", 8443)]
    [InlineData("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nContent-Length: 5\r\n\r\n", false, "", 0)]
    [InlineData("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nTransfer-Encoding: chunked\r\n\r\n", false, "", 0)]
    [InlineData("CONNECT example.com:0 HTTP/1.1\r\nHost: example.com:0\r\n\r\n", false, "", 0)]
    [InlineData("CONNECT example.com:70000 HTTP/1.1\r\nHost: example.com:70000\r\n\r\n", false, "", 0)]
    public void M03_007_ConnectTunnelSmugglingAndAuthorityValidation(
        string rawConnect, bool expectedOk, string expectedHost, int expectedPort)
    {
        bool ok = Http11.TryParseConnectRequest(Ascii(rawConnect), out string host, out int port, out string? error);

        // Expected: Valid host:port / [ipv6]:port CONNECT succeeds; CONNECT with CL/TE or invalid port fails closed with an error reason.
        Assert.Equal(expectedOk, ok);
        if (expectedOk)
        {
            Assert.Equal(expectedHost, host);
            Assert.Equal(expectedPort, port);
            Assert.Null(error);
        }
        else
        {
            Assert.False(string.IsNullOrWhiteSpace(error));
        }
    }

    [Theory]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-008")]
    [InlineData("GET http://evil.example/secret?x=1 HTTP/1.1\r\nHost: safe.example\r\n\r\n", true, "evil.example", 80, "GET /secret?x=1 HTTP/1.1", "Host: evil.example")]
    [InlineData("GET http://evil.example:8088/a/b HTTP/1.1\r\nHost: safe.example\r\n\r\n", true, "evil.example", 8088, "GET /a/b HTTP/1.1", "Host: evil.example:8088")]
    [InlineData("GET http://target.example/home HTTP/1.1\r\nUser-Agent: test\r\n\r\n", true, "target.example", 80, "GET /home HTTP/1.1", "Host: target.example")]
    [InlineData("GET /origin-form HTTP/1.1\r\nHost: safe.example\r\n\r\n", false, "", 80, "", "")]
    public void M03_008_AbsoluteFormRequest_Rfc9112HostSpoofingNormalized(
        string rawReq, bool expectedOk, string expectedHost, int expectedPort, string expectedStartLine, string expectedHostHeader)
    {
        bool ok = Http11.TryRewriteAbsoluteFormRequest(Ascii(rawReq), out byte[] rewritten, out string host, out int port);

        // Expected: RFC 9112 §3.2.2 rewrites absolute-form to origin-form and forces Host header to match the URI authority, preventing Host spoofing.
        Assert.Equal(expectedOk, ok);
        if (expectedOk)
        {
            Assert.Equal(expectedHost, host);
            Assert.Equal(expectedPort, port);
            string text = Encoding.ASCII.GetString(rewritten);
            Assert.Contains(expectedStartLine, text, StringComparison.Ordinal);
            Assert.Contains(expectedHostHeader, text, StringComparison.Ordinal);
            Assert.DoesNotContain("Host: safe.example", text, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Theory]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-009")]
    [InlineData("GET /ws HTTP/1.1\r\nHost: a.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", true, false)]
    [InlineData("GET /h2c HTTP/1.1\r\nHost: a.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n\r\n", false, false)]
    [InlineData("GET /page HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive\r\n\r\n", false, false)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\n\r\n", false, true)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: text/html; param=text/event-stream\r\n\r\n", false, false)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: text/html; param=video/mp4\r\n\r\n", false, false)]
    public void M03_009_WebSocketH2cAndSseUpgradeDetection_BlocksParameterSpoofing(
        string rawHead, bool expectedUpgrade, bool expectedSse)
    {
        byte[] bytes = Ascii(rawHead);
        bool isUpgrade = Http11.IsWebSocketUpgradeRequest(bytes);
        bool isSse = Http11.IsSseResponse(bytes);

        // Expected: Exact header-boundary media-type matching detects WebSocket/h2c upgrades and real SSE streams while rejecting Content-Type parameter spoofing.
        Assert.Equal(expectedUpgrade, isUpgrade);
        Assert.Equal(expectedSse, isSse);
        if (rawHead.Contains("param=video/mp4", StringComparison.Ordinal))
        {
            Assert.False(Http11.IsVideoResponse(bytes));
            Assert.True(Http11.IsHtmlResponse(bytes));
        }
    }

    [Fact]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-010")]
    public void M03_010_RewriteRequestHeaders_PreservesUpgradeAndEnforcesIdentity()
    {
        byte[] wsReq = Ascii("GET /chat HTTP/1.1\r\nHost: a.com\r\nAccept-Encoding: gzip, br\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
        byte[] stdReq = Ascii("GET /index.html HTTP/1.1\r\nHost: a.com\r\nAccept-Encoding: gzip, br\r\nConnection: keep-alive\r\nProxy-Connection: keep-alive\r\n\r\n");

        string wsOut = Encoding.ASCII.GetString(Http11.RewriteRequestHeaders(wsReq));
        string stdClose = Encoding.ASCII.GetString(Http11.RewriteRequestHeaders(stdReq, preserveKeepAlive: false));
        string stdKeep = Encoding.ASCII.GetString(Http11.RewriteRequestHeaders(stdReq, preserveKeepAlive: true));

        // Expected: WebSocket upgrade keeps Connection: Upgrade; standard requests strip Proxy-Connection/Accept-Encoding and enforce identity + close/keep-alive.
        Assert.Contains("Connection: Upgrade", wsOut, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Accept-Encoding: identity", wsOut, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Connection: close", wsOut, StringComparison.OrdinalIgnoreCase);

        Assert.Contains("Accept-Encoding: identity", stdClose, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Connection: close", stdClose, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Proxy-Connection:", stdClose, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Connection: keep-alive", stdKeep, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-011")]
    [InlineData("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-1023/4096\r\n\r\n", true, 0L)]
    [InlineData("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 65536-131071/500000\r\n\r\n", true, 65536L)]
    [InlineData("HTTP/1.1 206 Partial Content\r\nContent-Range:   bytes   1024-2047/*\r\n\r\n", true, 1024L)]
    [InlineData("HTTP/1.1 206 Partial Content\r\nContent-Range: items 0-10/100\r\n\r\n", false, 0L)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n", false, 0L)]
    public void M03_011_ContentRangePartialByteServing_ParsesStartOffset(
        string rawResponse, bool expectedParsed, long expectedStart)
    {
        bool parsed = Http11.TryParseContentRangeStart(Ascii(rawResponse), out long start);

        // Expected: Valid HTTP 206 bytes Content-Range returns true with exact starting byte offset; non-bytes or absent header returns false.
        Assert.Equal(expectedParsed, parsed);
        Assert.Equal(expectedStart, start);
    }

    [Theory]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-012")]
    [InlineData("GET /dns-query?dns=AAAB HTTP/1.1\r\nHost: dns.google\r\n\r\n", "/dns-query?dns=AAAB", true)]
    [InlineData("POST /resolve HTTP/1.1\r\nHost: 1.1.1.1\r\nContent-Type: application/dns-message\r\n\r\n", "/resolve", true)]
    [InlineData("GET /resolve?name=a.com HTTP/1.1\r\nHost: dns.google\r\nAccept: application/dns-json\r\n\r\n", "/resolve?name=a.com", true)]
    [InlineData("GET /api/articles HTTP/1.1\r\nHost: news.example\r\nAccept: application/json\r\n\r\n", "/api/articles", false)]
    public void M03_012_DohRequestDetection_IdentifiesDnsOverHttps(string rawReq, string target, bool expectedDoh)
    {
        bool isDoh = Http11.IsDohRequest(Ascii(rawReq), target);

        // Expected: L2 MITM Http11.IsDohRequest detects /dns-query, application/dns-message, and application/dns-json while allowing normal API traffic.
        Assert.Equal(expectedDoh, isDoh);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // SECTION 3: DECOMPRESSION, ZIP-BOMB CAP & MAGIC-BYTE MIME SPOOFING
    // ═══════════════════════════════════════════════════════════════════════

    [Theory]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-013")]
    [InlineData("gzip")]
    [InlineData("x-gzip")]
    [InlineData("deflate-zlib")]
    [InlineData("deflate-raw")]
    [InlineData("br")]
    public void M03_013_DecompressContentEncoding_SupportsGzipDeflateAndBrotli(string mode)
    {
        byte[] original = Utf8("<html><body>Magen v3.7 decompression integrity check — שלום עולם</body></html>");
        (byte[] compressed, string encoding) = mode switch
        {
            "gzip" => (CompressGzip(original), "gzip"),
            "x-gzip" => (CompressGzip(original), "x-gzip"),
            "deflate-zlib" => (CompressZlib(original), "deflate"),
            "deflate-raw" => (CompressRawDeflate(original), "deflate"),
            "br" => (CompressBrotli(original), "br"),
            _ => throw new ArgumentOutOfRangeException(nameof(mode))
        };

        byte[] decoded = Http11.DecompressContentEncoding(compressed, encoding);

        // Expected: DecompressContentEncoding faithfully recovers original UTF-8 bytes for gzip, x-gzip, RFC ZLib deflate, raw deflate, and Brotli.
        Assert.Equal(original, decoded);
    }

    [Fact]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-014")]
    public void M03_014_StackedContentEncoding_And_IdentityMaskingDefense()
    {
        byte[] original = Utf8("<p>Stacked encoding payload</p>");
        byte[] innerGzip = CompressGzip(original);
        byte[] outerBrotli = CompressBrotli(innerGzip);

        byte[] decoded = Http11.DecompressContentEncoding(outerBrotli, "gzip, br");

        byte[] multiHeader = Ascii("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Encoding: identity\r\n\r\n");
        bool hasEnc = Http11.TryGetContentEncoding(multiHeader, out string enc);

        // Expected: 2-layer stacked encoding decompresses in reverse order; 3-layer stack and unknown encodings throw NotSupportedException; trailing identity cannot mask gzip.
        Assert.Equal(original, decoded);
        Assert.True(hasEnc);
        Assert.Equal("gzip", enc);
        Assert.Throws<NotSupportedException>(() => Http11.DecompressContentEncoding(outerBrotli, "gzip, deflate, br"));
        Assert.Throws<NotSupportedException>(() => Http11.DecompressContentEncoding(original, "lzma"));
        // SCR-20261213-07: zstd is now a supported Content-Encoding; corrupt/uncompressed bytes must fail closed with InvalidDataException.
        Assert.Throws<InvalidDataException>(() => Http11.DecompressContentEncoding(original, "zstd"));
    }

    [Fact]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-015")]
    public void M03_015_ZipBombSafetyCap_ThrowsInvalidDataExceptionBeforeOom()
    {
        byte[] zeros = new byte[256 * 1024]; // 256 KB of zeros compresses to ~300 bytes
        byte[] bomb = CompressGzip(zeros);

        // Expected: DecompressContentEncoding enforces maxOutputBytes cap and throws InvalidDataException when a zip-bomb expands past 32 KB.
        Assert.True(bomb.Length < 2048);
        Assert.Throws<InvalidDataException>(() => Http11.DecompressContentEncoding(bomb, "gzip", maxOutputBytes: 32 * 1024));
    }

    [Theory]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-016")]
    [InlineData("jpeg", "RasterImage")]
    [InlineData("png", "RasterImage")]
    [InlineData("gif89a", "RasterImage")]
    [InlineData("webp", "RasterImage")]
    [InlineData("bmp", "RasterImage")]
    [InlineData("avif", "RasterImage")]
    [InlineData("mp4", "Video")]
    [InlineData("webm", "Video")]
    [InlineData("hls", "Video")]
    [InlineData("svg", "Svg")]
    public void M03_016_MagicByteMimeSpoofing_TextPlainHidingMedia_SniffedAccurately(
        string payloadKind, string expectedKindName)
    {
        var expectedKind = Enum.Parse<SniffedMediaKind>(expectedKindName);
        byte[] spoofedHead = Ascii("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n");
        byte[] payload = BuildMagicPayload(payloadKind);

        bool shouldSniff = Http11.ShouldSniffResponseBodyMagicBytes(spoofedHead);
        SniffedMediaKind sniffed = Http11.SniffMagicMediaKind(payload);

        // Expected: text/plain response triggers magic-byte sniffing and SniffMagicMediaKind identifies the true RasterImage, Video, or Svg payload.
        Assert.True(shouldSniff);
        Assert.Equal(expectedKind, sniffed);
    }

    [Theory]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-017")]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\n\r\n", 512L, false, false)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Encoding: gzip\r\n\r\n", 512L, true, false)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\n\r\n", 4096L, false, true)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: image/x-icon\r\n\r\n", 4096L, false, false)]
    public void M03_017_IsInspectableRasterImage_FastExitAndCompressionGuard(
        string rawHead, long contentLength, bool expectedInspectable, bool expectedIsSvg)
    {
        bool inspectable = Http11.IsInspectableRasterImage(Ascii(rawHead), contentLength, out bool isSvg);

        // Expected: Uncompressed tiny images (<2KB), SVGs, and favicons fast-exit; compressed images never fast-exit on wire Content-Length.
        Assert.Equal(expectedInspectable, inspectable);
        Assert.Equal(expectedIsSvg, isSvg);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // SECTION 4: 1-BYTE TRICKLE CHUNKED DECODER & STREAMING HTML INSPECTOR
    // ═══════════════════════════════════════════════════════════════════════

    [Fact]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-018")]
    public void M03_018_ChunkedDecoder_OneByteTrickleWithExtensionsTrailersAndSmuggledTail()
    {
        const string chunkedBody =
            "5;ext=1;foo=bar\r\nHello\r\n" +
            "7 ; another=ext\r\n, World\r\n" +
            "0;final=yes\r\n" +
            "X-Trailer-1: abc\r\n" +
            "X-Trailer-2: def\r\n" +
            "\r\n";
        const string smuggledTail = "GET /admin HTTP/1.1\r\nHost: internal\r\n\r\n";
        byte[] wire = Ascii(chunkedBody + smuggledTail);

        var decoder = new ChunkedDecoder();
        using var output = new MemoryStream();
        int totalConsumed = 0;

        for (int i = 0; i < wire.Length && !decoder.Done; i++)
        {
            decoder.Feed(wire.AsSpan(i, 1), span => output.Write(span), out int consumed);
            totalConsumed += consumed;
        }

        // Expected: 1-byte trickle decodes "Hello, World" identically, completes at exact end of trailer, and leaves smuggled tail bytes unconsumed.
        Assert.True(decoder.Done);
        Assert.Equal("Hello, World", Encoding.ASCII.GetString(output.ToArray()));
        Assert.Equal(chunkedBody.Length, totalConsumed);
    }

    [Theory]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-019")]
    [InlineData("\r\n")]
    [InlineData("ZZ\r\n")]
    [InlineData("4\nabcd\r\n")]
    [InlineData("4\r\nabcdXX")]
    [InlineData("1000001\r\n")]
    public void M03_019_ChunkedDecoder_MalformedFramingAndSizeOverflow_ThrowsInvalidDataException(string malformed)
    {
        var decoder = new ChunkedDecoder();

        // Expected: ChunkedDecoder fails closed with InvalidDataException on empty size, non-hex digits, bare LF, missing data CRLF, or size > 16 MB.
        Assert.Throws<InvalidDataException>(() => decoder.Feed(Ascii(malformed), _ => { }));
    }

    [Fact]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-020")]
    public void M03_020_ChunkedDecoder_ExtensionAndTrailerDosCaps_Enforced()
    {
        var extDecoder = new ChunkedDecoder();
        byte[] oversizedExt = Ascii("4;" + new string('a', ChunkedDecoder.MaxSizeExtBytes + 8) + "\r\ntest\r\n0\r\n\r\n");

        var trailerDecoder = new ChunkedDecoder();
        byte[] oversizedTrailer = Ascii("0\r\nX-Pad: " + new string('b', ChunkedDecoder.MaxTrailerBytes + 8) + "\r\n\r\n");

        // Expected: ChunkedDecoder throws InvalidDataException when chunk extensions exceed 4 KB or trailers exceed 16 KB.
        Assert.Throws<InvalidDataException>(() => extDecoder.Feed(oversizedExt, _ => { }));
        Assert.Throws<InvalidDataException>(() => trailerDecoder.Feed(oversizedTrailer, _ => { }));
    }

    [Fact]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-021")]
    public void M03_021_HtmlBodyInspector_SplitMultiByteUtf8Hebrew_TripsFailClosed()
    {
        var scoring = new TextScoringEngine(
            flaggedWords: ["פורנו", "עירום", "סקס", "זנות", "חשפנות", "ארוטיקה"]);
        var inspector = new HtmlBodyInspector(scoring, new StreamingRewriter(null), headless: true);

        byte[] payload = Utf8("<p>פורנו עירום סקס זנות חשפנות ארוטיקה</p>");

        // Feed 1 byte at a time so every 2-byte UTF-8 Hebrew character is split across chunk boundaries.
        for (int i = 0; i < payload.Length; i++)
            inspector.ProcessChunk(payload.AsSpan(i, 1));
        inspector.Flush();

        // Expected: Stateful UTF-8 decoder reassembles split Hebrew bytes without corruption, counts all 6 flagged terms, and trips fail-closed.
        Assert.Equal(payload.Length, inspector.BytesSeen);
        Assert.Equal(6, inspector.TotalHits);
        Assert.True(inspector.Tripped);
    }

    [Fact]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-022")]
    public void M03_022_HtmlBodyInspector_DeduplicatesAcrossChunksAndDefersDensityBonus()
    {
        var scoring = new TextScoringEngine(flaggedWords: ["adultword"]);
        var inspector = new HtmlBodyInspector(scoring, new StreamingRewriter(null), headless: false);

        inspector.ProcessChunk(Utf8("<p>adultword appears once</p>"));
        inspector.ProcessChunk(Utf8("<p>adultword appears again in chunk two</p>"));

        // Expected: Persistent _seenPatterns counts repeated term only once across chunks, and 1 hit does not trip before EOF.
        Assert.Equal(1, inspector.TotalHits);
        Assert.False(inspector.Tripped);
        inspector.Flush();
        Assert.Equal(1, inspector.TotalHits);
    }

    [Fact]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-023")]
    public void M03_023_StreamingRewriter_CompatibilityShimPreservesPassthroughContract()
    {
        var emptyRewriter = new StreamingRewriter(null);
        var targetedRewriter = new StreamingRewriter(["magen-1", "magen-2"]);

        byte[] sample = Utf8("<div>safe content</div>");

        // Expected: StreamingRewriter shim reports HasTargets accurately and passes UTF-8/string chunks through cleanly with empty flush.
        Assert.False(emptyRewriter.HasTargets);
        Assert.True(targetedRewriter.HasTargets);
        Assert.Equal("<div>safe content</div>", targetedRewriter.ProcessChunk("<div>safe content</div>"));
        Assert.Equal(sample, targetedRewriter.ProcessChunk(sample.AsSpan()));
        Assert.Equal(string.Empty, targetedRewriter.Flush());
        Assert.Empty(targetedRewriter.FlushBytes());
    }

    // ═══════════════════════════════════════════════════════════════════════
    // SECTION 5: CONTENT-WITHIN-CONTENT, SURGICAL DOM, SPA JSON, CSP & SCRIPTS
    // ═══════════════════════════════════════════════════════════════════════

    [Theory]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-024")]
    [InlineData("<style>.hero{background:url('data:image/png;base64,iVBORw0KGgo=')}</style>", "about:blank")]
    [InlineData("<svg viewBox=\"0 0 100 100\"><foreignObject><img src=\"x.jpg\"/></foreignObject></svg>", "data-magen-filtered=\"1\"")]
    [InlineData("<embed src=\"media.jpg\" type=\"image/jpeg\"/>", "data-magen-filtered=\"1\"")]
    [InlineData("<input type=\"image\" src=\"btn.png\" alt=\"go\"/>", "data-magen-filtered=\"1\"")]
    [InlineData("<div style=\"background-image:url('data:image/jpeg;base64,/9j/4AAQ')\">x</div>", "filter:blur(")]
    public void M03_024_DomTreeSurgicalFilter_ContentWithinContentMediaVectors_Filtered(
        string html, string expectedMarker)
    {
        var filter = new DomTreeSurgicalFilter();
        var snapshot = UnifiedPolicySnapshot.Create(65.0); // ToraniStrict: BlurCss for images/svg/cssBg

        var result = filter.FilterHtml(html, snapshot);

        // Expected: L2 DomTreeSurgicalFilter intercepts data:image/ in <style>, SVG <foreignObject>, <embed>, <input type="image">, and inline data:image/ backgrounds.
        Assert.True(result.ElementsInspected >= 1);
        Assert.Contains(expectedMarker, result.Html, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-025")]
    [InlineData("<iframe src=\"https://www.youtube.com/embed/abc\"></iframe>", 50.0, true)]
    [InlineData("<iframe data-src=\"https://player.vimeo.com/video/123\"></iframe>", 50.0, true)]
    [InlineData("<iframe src=\"https://docs.example.org/widget\"></iframe>", 50.0, false)]
    [InlineData("<iframe src=\"https://docs.example.org/widget\"></iframe>", 80.0, true)]
    public void M03_025_DomTreeSurgicalFilter_VideoAndMehadrinNestedIframes(
        string html, double intensity, bool expectedFiltered)
    {
        var filter = new DomTreeSurgicalFilter();
        var snapshot = UnifiedPolicySnapshot.Create(intensity);

        var result = filter.FilterHtml(html, snapshot);

        // Expected: Known video iframes are filtered at intensity 50; non-video iframes pass at 50 but are filtered at Mehadrin intensity >= 75.
        if (expectedFiltered)
            Assert.True(result.ElementsInspected >= 1);
        else
            Assert.Equal(0, result.ElementsInspected);
    }

    [Fact]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-026")]
    public void M03_026_DomTreeSurgicalFilter_UnclosedTagsAndOversizedUnclosedQuote_DoNotDisableFiltering()
    {
        string html =
            "<div alt=\"unclosed quote with > inside " + new string('x', 4200) +
            "<svg><circle r=\"10\">" +
            "<video autoplay poster=\"p.jpg\">" +
            "<img src=\"after.jpg\"/>";

        var filter = new DomTreeSurgicalFilter();
        var snapshot = UnifiedPolicySnapshot.Create(65.0); // ToraniStrict

        var result = filter.FilterHtml(html, snapshot);

        // Expected: INSP-06 caps quote scan at 4096 chars and applies BlurCss to unclosed <svg>/<video> while still filtering trailing <img>.
        Assert.True(result.ElementsInspected >= 3);
        Assert.True(result.ElementsBlurred >= 2);
        Assert.DoesNotContain("autoplay", result.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("poster=", result.Html, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-027")]
    public void M03_027_DomTreeSurgicalFilter_SpaJsonUnicodeEscapesAndBlockFingerprintCache()
    {
        var cache = new DomBlockFingerprintCache();
        var filter = new DomTreeSurgicalFilter(cache);

        string cleanBlock = "<article>This is a clean educational paragraph with more than forty eight characters for caching.</article>";
        string spaScript = "<script id=\"__NEXT_DATA__\" type=\"application/json\">{\"title\":\"\\u0070\\u006f\\u0072\\u006e hidden payload\"}</script>";
        string nextFlight = "<script>self.__next_f.push([1,\"explicit hidden stream text\"])</script>";
        string html = "<!-- hidden comment -->" + cleanBlock + spaScript + nextFlight;

        string unseen1 = filter.ExtractUnseenBlocksForScoring(html, 50, out int skipped1, out bool blocked1, out var fps1);
        filter.RecordBlockFingerprints(fps1, ActionDirective.Allow, 50);

        string unseen2 = filter.ExtractUnseenBlocksForScoring(html, 50, out int skipped2, out bool blocked2, out _);

        // Expected: First pass extracts SPA JSON \uXXXX decoded payload ("porn") and __next_f.push text; second pass skips the cached clean <article> block at tier 50.
        Assert.Equal(0, skipped1);
        Assert.False(blocked1);
        Assert.Contains("porn", unseen1, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("explicit hidden stream text", unseen1, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("hidden comment", unseen1, StringComparison.OrdinalIgnoreCase);

        Assert.Equal(1, skipped2);
        Assert.False(blocked2);
        Assert.Contains("porn", unseen2, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-028")]
    public void M03_028_ContentWithinContent_NoscriptTemplateShadowDomAndCommentSplitting()
    {
        string html =
            "<noscript><p>torah shabbat gemara</p></noscript>" +
            "<template shadowrootmode=\"open\"><p>torah shabbat gemara</p></template>" +
            "<p>p<!-- split -->orn and visible text</p>";

        Span<char> visibleBuf = stackalloc char[html.Length];
        int visibleLen = DualScoringEngine.StripCommentsAndHiddenElements(html.AsSpan(), visibleBuf);
        string visible = new string(visibleBuf.Slice(0, visibleLen));

        // Expected: <noscript>, <template> (including Shadow DOM), and HTML comments are stripped from visible positive context so hidden stuffing fails.
        Assert.DoesNotContain("torah", visible, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("split", visible, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("visible text", visible, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-029")]
    [InlineData("default-src 'self'; style-src 'self'; report-uri /csp-log", "abc123", "'nonce-abc123'", false)]
    [InlineData("default-src 'self'; style-src-elem 'self'; report-to default", "xyz789", "'nonce-xyz789'", false)]
    [InlineData("default-src 'self'", "n0nceA", "style-src 'self' 'nonce-n0nceA'", false)]
    [InlineData("style-src-attr 'none'; default-src 'self'", "n0nceB", "style-src 'self' 'nonce-n0nceB'", false)]
    [InlineData("style-src 'self' 'nonce-already'", "already", "'nonce-already'", false)]
    public void M03_029_CspNonceRewriting_AuthorizesStyleAndStripsReportLeaks(
        string originalCsp, string nonce, string expectedToken, bool shouldContainReport)
    {
        string rewritten = DomTreeSurgicalFilter.RewriteCspHeaderForNonce(originalCsp, nonce);
        byte[] respHead = Ascii($"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy: {originalCsp}\r\n\r\n");
        string rewrittenHead = Encoding.ASCII.GetString(
            Http11.RewriteResponseHeadersForInspection(respHead, stripContentEncoding: true, exactContentLength: 42, cspNonce: nonce));
        string cssOverride = CssInjector.GenerateSurgicalOverride(["elem_1", "bad\"][id='x"], nonce + "\"><script>");

        // Expected: RewriteCspHeaderForNonce injects 'nonce-...' into style-src/style-src-elem, strips report-uri/report-to, and CssInjector sanitizes IDs and nonces.
        Assert.Contains(expectedToken, rewritten, StringComparison.Ordinal);
        Assert.Equal(shouldContainReport, rewritten.Contains("report-uri", StringComparison.OrdinalIgnoreCase) ||
                                          rewritten.Contains("report-to", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(expectedToken, rewrittenHead, StringComparison.Ordinal);
        Assert.Contains("Content-Length: 42", rewrittenHead, StringComparison.Ordinal);
        Assert.Contains("nonce=\"" + nonce + "script\"", cssOverride, StringComparison.Ordinal);
        Assert.DoesNotContain("<script>", cssOverride, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-030")]
    [InlineData("Hello world programming documentation", "Latin", true)]
    [InlineData("שלום עולם שיעור תורה והלכה", "Hebrew", true)]
    [InlineData("مرحبا بكم في الموقع العربي", "Arabic", false)]
    [InlineData("Привет мир программирование на русском", "Cyrillic", false)]
    [InlineData("Καλημέρα κόσμε ελληνικά κείμενα", "Greek", false)]
    [InlineData("日本語のテキストと漢字の解析テスト", "Cjk", false)]
    [InlineData("Hello world שלום עולם mixed page", "Mixed", true)]
    public void M03_030_ScriptDetectorAndTextAnalysisRouter_RoutesAndCalibratesProbabilities(
        string sampleText, string expectedScriptName, bool expectedDictaBertSupported)
    {
        var expectedScript = Enum.Parse<ScriptTag>(expectedScriptName);
        var router = new TextAnalysisRouter([
            new LatinScriptAnalyzer(["forbidden"]),
            new HebrewScriptAnalyzer(["אסור"]),
            new CjkScriptAnalyzer(["禁止"])
        ]);

        double lr = router.RouteAndScore(sampleText, out ScriptTag detected, out bool needsFallback);
        double prob = TextAnalysisRouter.LikelihoodRatioToProbability(lr);

        // Expected: ScriptDetector classifies all 7 script categories accurately, sets DictaBERT fallback flag, and clean text maps LR=1.0 to probability 0.0.
        Assert.Equal(expectedScript, detected);
        Assert.Equal(!expectedDictaBertSupported, needsFallback);
        Assert.Equal(1.0, lr);
        Assert.Equal(0.0, prob);
    }

    [Fact]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-031")]
    public void M03_031_DomTreeSurgicalFilter_MonotonicSevenTiersAndBlockPageXssEncoding()
    {
        const string html = "<html><head><meta http-equiv=\"Content-Security-Policy\" content=\"style-src 'self'\"></head><body><img src=\"a.jpg\"/></body></html>";
        var filter = new DomTreeSurgicalFilter();

        var rBasic = filter.FilterHtml(html, UnifiedPolicySnapshot.Create(5.0));   // BasicSafe -> Allow
        var rRelNat = filter.FilterHtmlWithCsp(html, UnifiedPolicySnapshot.Create(50.0), out string nonce); // ReligiousNational -> BlurCss
        var rHaredi = filter.FilterHtml(html, UnifiedPolicySnapshot.Create(82.0)); // HarediMehadrin -> PlaceholderReplace
        var rMehadrin = filter.FilterHtml(html, UnifiedPolicySnapshot.Create(98.0)); // MehadrinAbsolute -> RemoveElement

        string scrubbed = DomTreeSurgicalFilter.ScrubBlockedElementInnerHtml("article", "Blocked");
        string blockPage = Encoding.UTF8.GetString(BlockPage.Render("evil<script>alert(1)</script>.com"));

        // Expected: DOM actions tighten monotonically across tiers, CSP <meta> and <style nonce> synchronize, ScrubBlockedElementInnerHtml empties inner text, and BlockPage HTML-encodes host.
        Assert.Equal(0, rBasic.ElementsBlurred + rBasic.ElementsReplaced + rBasic.ElementsRemoved);
        Assert.Equal(1, rRelNat.ElementsBlurred);
        Assert.Contains($"'nonce-{nonce}'", rRelNat.Html, StringComparison.Ordinal);
        Assert.Contains($"nonce=\"{nonce}\"", rRelNat.Html, StringComparison.Ordinal);
        Assert.Equal(1, rHaredi.ElementsReplaced);
        Assert.Contains("magen-placeholder", rHaredi.Html, StringComparison.Ordinal);
        Assert.Equal(1, rMehadrin.ElementsRemoved);
        Assert.DoesNotContain("<img", rMehadrin.Html, StringComparison.OrdinalIgnoreCase);

        Assert.Contains("data-magen-action=\"scrub\"", scrubbed, StringComparison.Ordinal);
        Assert.DoesNotContain("<script>", blockPage, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("&lt;script&gt;", blockPage, StringComparison.Ordinal);
    }

    [Theory]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-032")]
    [InlineData("HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", false)]
    [InlineData("TRACE /echo HTTP/1.1\r\nHost: example.com\r\nContent-Length: 12\r\n\r\n", true)]
    [InlineData("TRACE /echo HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n", true)]
    public void M03_032_Cve2026_Http10ResponseChunkedAndTraceWithBody_RejectedAsInvalid(string rawMessage, bool isRequest)
    {
        var result = isRequest
            ? Http11.ValidateRequestFraming(Ascii(rawMessage))
            : Http11.ValidateResponseFraming(Ascii(rawMessage));

        // Expected: HttpFramingKind.Invalid at L2 MITM Http11 validator; RFC 9112 §6.3 / CVE-2026-2833 forbids chunked TE on HTTP/1.0 responses and entity bodies on TRACE requests.
        Assert.Equal(HttpFramingKind.Invalid, result.Kind);
        Assert.False(string.IsNullOrWhiteSpace(result.RejectionReason));
    }

    [Theory]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-033")]
    [InlineData("example.com", "example.com", true)]
    [InlineData("EXAMPLE.COM:443", "example.com.", true)]
    [InlineData("[2001:db8::1]:443", "2001:db8::1", true)]
    [InlineData("evil.example", "safe.example", false)]
    [InlineData("sub.evil.example:443", "evil.example", false)]
    [InlineData("safe.example.evil.com", "safe.example", false)]
    public void M03_033_Rfc9112HostDesync_DomainFrontingHostVsSniValidation(
        string httpHostHeader, string tlsSni, bool expectedMatch)
    {
        bool matched = MitmProxyCore.IsHostMatchingSni(httpHostHeader, tlsSni);

        // Expected: MitmProxyCore.IsHostMatchingSni normalizes ports, trailing dots, case, and IPv6 brackets while rejecting domain-fronting Host/SNI mismatches.
        Assert.Equal(expectedMatch, matched);
    }

    [Theory]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-034")]
    [InlineData("<div style=background:url('data:image/png;base64,AAA');color:red>x</div>", "filter:blur(")]
    [InlineData("<svg><image href=\"pic.jpg\" width=\"10\" height=\"10\"/></svg>", "data-magen-filtered=\"1\"")]
    [InlineData("<object data=\"clip.mp4\" type=\"video/mp4\"></object>", "data-magen-filtered=\"1\"")]
    public void M03_034_DomTreeSurgicalFilter_UnquotedStyleSemicolonDataUriSvgImageAndObject_Filtered(
        string html, string expectedMarker)
    {
        var filter = new DomTreeSurgicalFilter();
        var snapshot = UnifiedPolicySnapshot.Create(65.0); // ToraniStrict

        var result = filter.FilterHtml(html, snapshot);

        // Expected: INSP-01 quote/paren-aware CSS scanner and paired/embedded media handlers catch unquoted style data:image/ URIs, SVG <image>, and <object>.
        Assert.True(result.ElementsInspected >= 1);
        Assert.Contains(expectedMarker, result.Html, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    [Trait("Suite", "Mega03")]
    [Trait("TestId", "M03-035")]
    public void M03_035_BodylessResponseMatrixAndChunkedStreamingHeaderRewrite()
    {
        byte[] respHead = Ascii("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 999999\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\n");
        string rewrittenKeep = Encoding.ASCII.GetString(
            Http11.RewriteResponseHeadersForChunkedStreaming(respHead, stripContentEncoding: false, preserveKeepAlive: true));
        string rewrittenStrip = Encoding.ASCII.GetString(
            Http11.RewriteResponseHeadersForChunkedStreaming(respHead, stripContentEncoding: true, preserveKeepAlive: false));

        // Expected: RFC 9112 §6.3 marks HEAD/1xx/204/304 bodyless while 200/206/404 carry bodies; chunked streaming rewrite strips Content-Length and emits Transfer-Encoding: chunked.
        Assert.True(Http11.IsBodylessResponse("HEAD", 200));
        Assert.True(Http11.IsBodylessResponse("GET", 101));
        Assert.True(Http11.IsBodylessResponse("GET", 204));
        Assert.True(Http11.IsBodylessResponse("GET", 304));
        Assert.False(Http11.IsBodylessResponse("GET", 200));
        Assert.False(Http11.IsBodylessResponse("GET", 206));

        Assert.DoesNotContain("Content-Length:", rewrittenKeep, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Transfer-Encoding: chunked", rewrittenKeep, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Content-Encoding: gzip", rewrittenKeep, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Connection: keep-alive", rewrittenKeep, StringComparison.OrdinalIgnoreCase);

        Assert.DoesNotContain("Content-Encoding:", rewrittenStrip, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Connection: close", rewrittenStrip, StringComparison.OrdinalIgnoreCase);
    }
}
