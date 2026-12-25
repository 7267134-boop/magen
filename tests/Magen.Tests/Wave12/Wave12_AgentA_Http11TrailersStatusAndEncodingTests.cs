namespace Magen.Tests.Wave12;

using System.IO.Compression;
using System.Text;
using CsCheck;
using Magen.Inspect.MitmProxy;
using Xunit;

/// <summary>
/// Wave 12 (SCR-20261223-12) — Track A:
/// MED-14 (ChunkedDecoder strict RFC 9112 trailer validation: C0/DEL, obs-fold, token syntax),
/// MED-15 (Http11.TryGetStatusCode strict HTTP/1.[0|1] + SP/EOL boundary),
/// MED-07 (DecompressWithStream chunked ArrayPool exact cap & zero-copy growth),
/// MED-12 (Encoding.Latin1 1:1 0x80..0xFF header preservation).
/// </summary>
public sealed class Wave12_AgentA_Http11TrailersStatusAndEncodingTests
{
    private static byte[] FeedChunked(byte[] wire, int stepSize = int.MaxValue)
    {
        var dec = new ChunkedDecoder();
        using var ms = new MemoryStream();
        for (int off = 0; off < wire.Length; off += stepSize)
        {
            int len = Math.Min(stepSize, wire.Length - off);
            dec.Feed(wire.AsSpan(off, len), span => ms.Write(span));
        }
        Assert.True(dec.Done);
        return ms.ToArray();
    }

    // ── MED-14: ChunkedDecoder.Phase.Trailer C0/DEL control bytes ──

    [Theory]
    [InlineData(0x00)]
    [InlineData(0x01)]
    [InlineData(0x02)]
    [InlineData(0x03)]
    [InlineData(0x04)]
    [InlineData(0x05)]
    [InlineData(0x06)]
    [InlineData(0x07)]
    [InlineData(0x08)]
    [InlineData(0x0B)]
    [InlineData(0x0C)]
    [InlineData(0x0E)]
    [InlineData(0x0F)]
    [InlineData(0x10)]
    [InlineData(0x11)]
    [InlineData(0x12)]
    [InlineData(0x13)]
    [InlineData(0x14)]
    [InlineData(0x15)]
    [InlineData(0x16)]
    [InlineData(0x17)]
    [InlineData(0x18)]
    [InlineData(0x19)]
    [InlineData(0x1A)]
    [InlineData(0x1B)]
    [InlineData(0x1C)]
    [InlineData(0x1D)]
    [InlineData(0x1E)]
    [InlineData(0x1F)]
    [InlineData(0x7F)]
    public void Med14_ChunkedTrailer_RejectsC0AndDelControlBytes(byte badByte)
    {
        var prefix = Encoding.ASCII.GetBytes("5\r\nhello\r\n0\r\nX-Trailer: ab");
        var suffix = Encoding.ASCII.GetBytes("cd\r\n\r\n");
        var wire = new byte[prefix.Length + 1 + suffix.Length];
        Buffer.BlockCopy(prefix, 0, wire, 0, prefix.Length);
        wire[prefix.Length] = badByte;
        Buffer.BlockCopy(suffix, 0, wire, prefix.Length + 1, suffix.Length);

        var dec = new ChunkedDecoder();
        Assert.Throws<InvalidDataException>(() => dec.Feed(wire, _ => { }));
    }

    [Theory]
    [InlineData("5\r\nhello\r\n0\r\n folded: value\r\n\r\n")]
    [InlineData("5\r\nhello\r\n0\r\n\tfolded: value\r\n\r\n")]
    [InlineData("5\r\nhello\r\n0\r\nX-One: a\r\n continued\r\n\r\n")]
    [InlineData("5\r\nhello\r\n0\r\nX-One: a\r\n\tcontinued\r\n\r\n")]
    [InlineData("5\r\nhello\r\n0\r\nNoColonLine\r\n\r\n")]
    [InlineData("5\r\nhello\r\n0\r\n: empty-name\r\n\r\n")]
    [InlineData("5\r\nhello\r\n0\r\nBad Name: value\r\n\r\n")]
    [InlineData("5\r\nhello\r\n0\r\nBad\tName: value\r\n\r\n")]
    [InlineData("5\r\nhello\r\n0\r\nBad(Name): value\r\n\r\n")]
    [InlineData("5\r\nhello\r\n0\r\nBad/Name: value\r\n\r\n")]
    [InlineData("5\r\nhello\r\n0\r\nX-Trailer: a\nb\r\n\r\n")]
    [InlineData("5\r\nhello\r\n0\r\nX-Trailer: a\rb\r\n\r\n")]
    public void Med14_ChunkedTrailer_RejectsObsFoldAndMalformedHeaderSyntax(string wireText)
    {
        var wire = Encoding.Latin1.GetBytes(wireText);
        var dec = new ChunkedDecoder();
        Assert.Throws<InvalidDataException>(() => dec.Feed(wire, _ => { }));
    }

    [Theory]
    [InlineData("5\r\nhello\r\n0\r\n\r\n", "hello")]
    [InlineData("5\r\nhello\r\n0\r\nX-Checksum: abc123\r\n\r\n", "hello")]
    [InlineData("5\r\nhello\r\n0\r\nX-One: 1\r\nX-Two: \twith-tab\r\n\r\n", "hello")]
    [InlineData("0\r\nX-Empty-Body-Trailer: ok\r\n\r\n", "")]
    [InlineData("3\r\nabc\r\n2\r\nde\r\n0\r\nX-A!#$%&'*+-.^_`|~: v\r\n\r\n", "abcde")]
    public void Med14_ChunkedTrailer_AcceptsValidRfc9112Trailers_ByteByByteAndWhole(string wireText, string expected)
    {
        var wire = Encoding.Latin1.GetBytes(wireText);
        Assert.Equal(expected, Encoding.UTF8.GetString(FeedChunked(wire)));
        Assert.Equal(expected, Encoding.UTF8.GetString(FeedChunked(wire, stepSize: 1)));
    }

    // ── MED-15: Http11.TryGetStatusCode strict RFC 9112 §4 status-line parsing ──

    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\n\r\n", 200)]
    [InlineData("HTTP/1.0 200 OK\r\n\r\n", 200)]
    [InlineData("HTTP/1.1 204 No Content\r\n\r\n", 204)]
    [InlineData("HTTP/1.1 204\r\n\r\n", 204)]
    [InlineData("HTTP/1.0 304\r\n\r\n", 304)]
    [InlineData("HTTP/1.1 101 Switching Protocols\r\n\r\n", 101)]
    [InlineData("HTTP/1.1 403 Forbidden\r\n\r\n", 403)]
    [InlineData("HTTP/1.1 503 Service Unavailable\r\n\r\n", 503)]
    [InlineData("HTTP/1.1 599 Custom\r\n\r\n", 599)]
    [InlineData("HTTP/1.1 100 Continue\r\n\r\n", 100)]
    public void Med15_TryGetStatusCode_AcceptsValidHttp1StatusLines(string head, int expectedCode)
    {
        Assert.True(Http11.TryGetStatusCode(Encoding.ASCII.GetBytes(head), out int code));
        Assert.Equal(expectedCode, code);
    }

    [Theory]
    [InlineData("HTTP/1.1 2040 OK\r\n\r\n")]
    [InlineData("HTTP/1.1 200OK\r\n\r\n")]
    [InlineData("HTTP/1.1 200\tOK\r\n\r\n")]
    [InlineData("X 204\r\n\r\n")]
    [InlineData("GARBAGE 200 OK\r\n\r\n")]
    [InlineData("HTTP/2.0 200 OK\r\n\r\n")]
    [InlineData("HTTP/1.2 200 OK\r\n\r\n")]
    [InlineData("HTTP/1.9 200 OK\r\n\r\n")]
    [InlineData("http/1.1 200 OK\r\n\r\n")]
    [InlineData("HTTP/1.1  200 OK\r\n\r\n")]
    [InlineData("HTTP/1.1 099 Invalid\r\n\r\n")]
    [InlineData("HTTP/1.1 600 Invalid\r\n\r\n")]
    [InlineData("HTTP/1.1 20 OK\r\n\r\n")]
    [InlineData("HTTP/1.1 abc OK\r\n\r\n")]
    [InlineData(" HTTP/1.1 200 OK\r\n\r\n")]
    [InlineData("")]
    public void Med15_TryGetStatusCode_RejectsMalformedOrSmuggledStatusLines(string head)
    {
        Assert.False(Http11.TryGetStatusCode(Encoding.ASCII.GetBytes(head), out int code));
        Assert.Equal(0, code);
    }

    [Fact]
    public void Med15_CsCheck_ArbitraryStatusCodesAndSuffixes_EnforcesStrictBoundary()
    {
        Gen.Int[100, 599].Select(Gen.Int[0, 9]).Sample((code, extraDigit) =>
        {
            var valid = Encoding.ASCII.GetBytes($"HTTP/1.1 {code} Reason\r\n\r\n");
            Assert.True(Http11.TryGetStatusCode(valid, out int parsed));
            Assert.Equal(code, parsed);

            var fourDigits = Encoding.ASCII.GetBytes($"HTTP/1.1 {code}{extraDigit} Reason\r\n\r\n");
            Assert.False(Http11.TryGetStatusCode(fourDigits, out _));
        }, iter: 100, seed: "0123456789AB", threads: 1);
    }

    // ── MED-12: Encoding.Latin1 1:1 byte preservation in header rewriting ──

    [Theory]
    [InlineData("דוח_חודשי.pdf")]
    [InlineData("תמונה_משפחתית_2026.jpg")]
    [InlineData("café-résumé.html")]
    [InlineData("日本語ファイル.txt")]
    public void Med12_RewriteResponseHeadersForInspection_PreservesNonAsciiBytesOneToOne(string filename)
    {
        var rawFilenameBytes = Encoding.UTF8.GetBytes(filename);
        using var headMs = new MemoryStream();
        headMs.Write("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Disposition: attachment; filename=\""u8);
        headMs.Write(rawFilenameBytes);
        headMs.Write("\"\r\nContent-Security-Policy: default-src 'self'; X-Tag: "u8);
        headMs.Write(rawFilenameBytes);
        headMs.Write("\r\n\r\n"u8);

        var rewritten = Http11.RewriteResponseHeadersForInspection(
            headMs.ToArray(), stripContentEncoding: true, exactContentLength: 123, cspNonce: "nonce12345");

        // Verify the exact UTF-8 byte sequence survived intact in BOTH Content-Disposition AND rewritten CSP!
        var lines = Encoding.Latin1.GetString(rewritten).Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        var cdLine = Assert.Single(lines, l => l.StartsWith("Content-Disposition:", StringComparison.OrdinalIgnoreCase));
        var cspLine = Assert.Single(lines, l => l.StartsWith("Content-Security-Policy:", StringComparison.OrdinalIgnoreCase));
        Assert.True(Encoding.Latin1.GetBytes(cdLine).AsSpan().IndexOf(rawFilenameBytes) >= 0);
        Assert.True(Encoding.Latin1.GetBytes(cspLine).AsSpan().IndexOf(rawFilenameBytes) >= 0);
        Assert.Contains(filename, Encoding.UTF8.GetString(Encoding.Latin1.GetBytes(cdLine)));
        Assert.Contains(filename, Encoding.UTF8.GetString(Encoding.Latin1.GetBytes(cspLine)));
    }

    [Fact]
    public void Med12_RewriteResponseHeadersForInspection_PreservesAllHighBytes0x80To0xFF()
    {
        var highBytes = new byte[128];
        for (int i = 0; i < 128; i++) highBytes[i] = (byte)(0x80 + i);

        using var headMs = new MemoryStream();
        headMs.Write("HTTP/1.1 200 OK\r\nContent-Security-Policy: default-src 'self' "u8);
        headMs.Write(highBytes);
        headMs.Write("\r\n\r\n"u8);

        var rewritten = Http11.RewriteResponseHeadersForInspection(
            headMs.ToArray(), stripContentEncoding: true, exactContentLength: 10, cspNonce: "abc");
        Assert.True(rewritten.AsSpan().IndexOf(highBytes) >= 0);
    }

    // ── MED-07: DecompressContentEncoding pooled chunked exact-cap verification ──

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(65535)]
    [InlineData(65536)]
    [InlineData(65537)]
    [InlineData(200_000)]
    public void Med07_DecompressContentEncoding_ExactBoundaryAndMultiChunkGzipBrotliDeflate(int payloadLen)
    {
        var original = new byte[payloadLen];
        new Random(12345 + payloadLen).NextBytes(original);

        foreach (var enc in new[] { "gzip", "deflate", "br" })
        {
            byte[] compressed;
            using (var ms = new MemoryStream())
            {
                Stream comp = enc switch
                {
                    "gzip" => new GZipStream(ms, CompressionLevel.Fastest, leaveOpen: true),
                    "deflate" => new ZLibStream(ms, CompressionLevel.Fastest, leaveOpen: true),
                    _ => new BrotliStream(ms, CompressionLevel.Fastest, leaveOpen: true)
                };
                using (comp) comp.Write(original, 0, original.Length);
                compressed = ms.ToArray();
            }

            var decompressed = Http11.DecompressContentEncoding(compressed, enc, maxOutputBytes: Math.Max(payloadLen, 1));
            Assert.Equal(original, decompressed);

            if (payloadLen > 0)
            {
                Assert.Throws<InvalidDataException>(() =>
                    Http11.DecompressContentEncoding(compressed, enc, maxOutputBytes: payloadLen - 1));
            }
        }
    }

    [Fact]
    public void Med07_DecompressContentEncoding_Rejects4MbPlusOneGzipBombWhenCappedAt4Mb()
    {
        const int cap = 4 * 1024 * 1024;
        var bombPlain = new byte[cap + 1];
        Array.Fill(bombPlain, (byte)'A');
        byte[] gz;
        using (var ms = new MemoryStream())
        {
            using (var g = new GZipStream(ms, CompressionLevel.Optimal, leaveOpen: true))
                g.Write(bombPlain, 0, bombPlain.Length);
            gz = ms.ToArray();
        }
        Assert.True(gz.Length < 16 * 1024); // tiny compressed bomb

        var ex = Assert.Throws<InvalidDataException>(() =>
            Http11.DecompressContentEncoding(gz, "gzip", maxOutputBytes: cap));
        Assert.Contains("exceeded safety cap", ex.Message);
    }

    // ── Extended MED-14: Full RFC 9110 tchar & invalid field-name character matrix ──

    [Theory]
    [InlineData('(')]
    [InlineData(')')]
    [InlineData('<')]
    [InlineData('>')]
    [InlineData('@')]
    [InlineData(',')]
    [InlineData(';')]
    [InlineData('\\')]
    [InlineData('"')]
    [InlineData('/')]
    [InlineData('[')]
    [InlineData(']')]
    [InlineData('?')]
    [InlineData('=')]
    [InlineData('{')]
    [InlineData('}')]
    [InlineData(' ')]
    [InlineData('\t')]
    public void Med14_ChunkedTrailer_RejectsNonTokenSeparatorsInFieldName(char badChar)
    {
        var wire = Encoding.Latin1.GetBytes($"1\r\na\r\n0\r\nX{badChar}Bad: val\r\n\r\n");
        var dec = new ChunkedDecoder();
        Assert.Throws<InvalidDataException>(() => dec.Feed(wire, _ => { }));
    }

    [Theory]
    [InlineData('!')]
    [InlineData('#')]
    [InlineData('$')]
    [InlineData('%')]
    [InlineData('&')]
    [InlineData('\'')]
    [InlineData('*')]
    [InlineData('+')]
    [InlineData('-')]
    [InlineData('.')]
    [InlineData('^')]
    [InlineData('_')]
    [InlineData('`')]
    [InlineData('|')]
    [InlineData('~')]
    public void Med14_ChunkedTrailer_AcceptsValidRfc9110TcharInFieldName(char goodChar)
    {
        var wire = Encoding.Latin1.GetBytes($"2\r\nok\r\n0\r\nX{goodChar}Good: val\r\n\r\n");
        Assert.Equal("ok", Encoding.UTF8.GetString(FeedChunked(wire)));
    }

    [Theory]
    [InlineData(100)][InlineData(101)][InlineData(102)][InlineData(103)]
    [InlineData(200)][InlineData(201)][InlineData(202)][InlineData(204)][InlineData(206)]
    [InlineData(301)][InlineData(302)][InlineData(304)][InlineData(307)][InlineData(308)]
    [InlineData(400)][InlineData(401)][InlineData(403)][InlineData(404)][InlineData(429)]
    [InlineData(500)][InlineData(502)][InlineData(503)][InlineData(504)]
    public void Med15_TryGetStatusCode_ParsesStandardHttp11AndHttp10Codes(int code)
    {
        Assert.True(Http11.TryGetStatusCode(Encoding.ASCII.GetBytes($"HTTP/1.1 {code} OK\r\n\r\n"), out int c11));
        Assert.Equal(code, c11);
        Assert.True(Http11.TryGetStatusCode(Encoding.ASCII.GetBytes($"HTTP/1.0 {code}\r\n\r\n"), out int c10));
        Assert.Equal(code, c10);
        // Trailing digit must always fail
        Assert.False(Http11.TryGetStatusCode(Encoding.ASCII.GetBytes($"HTTP/1.1 {code}0 OK\r\n\r\n"), out _));
    }

    [Theory]
    [InlineData(0x80)][InlineData(0x85)][InlineData(0x90)][InlineData(0xA0)]
    [InlineData(0xB5)][InlineData(0xC0)][InlineData(0xD7)][InlineData(0xE0)]
    [InlineData(0xF0)][InlineData(0xFA)][InlineData(0xFE)][InlineData(0xFF)]
    public void Med12_RewriteResponseHeadersForInspection_IndividualHighByteRoundTripsInCsp(byte hi)
    {
        using var ms = new MemoryStream();
        ms.Write("HTTP/1.1 200 OK\r\nContent-Security-Policy: default-src 'self' "u8);
        ms.WriteByte(hi);
        ms.Write("x\r\n\r\n"u8);
        var rewritten = Http11.RewriteResponseHeadersForInspection(ms.ToArray(), cspNonce: "n123");
        Assert.True(rewritten.AsSpan().IndexOf(hi) >= 0);
    }

    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n", false)]
    [InlineData("HTTP/1.1 204 No Content\r\n\r\n", true)]
    [InlineData("HTTP/1.1 304 Not Modified\r\n\r\n", true)]
    [InlineData("HTTP/1.1 100 Continue\r\n\r\n", true)]
    [InlineData("HTTP/1.1 101 Switching Protocols\r\n\r\n", true)]
    [InlineData("HTTP/1.1 103 Early Hints\r\n\r\n", true)]
    [InlineData("HTTP/1.1 201 Created\r\n\r\n", false)]
    [InlineData("HTTP/1.1 404 Not Found\r\n\r\n", false)]
    public void Med15_TryGetStatusCode_ComposesCleanlyWithIsBodylessResponse(string head, bool expectedBodyless)
    {
        Assert.True(Http11.TryGetStatusCode(Encoding.ASCII.GetBytes(head), out int code));
        Assert.Equal(expectedBodyless, Http11.IsBodylessResponse("GET", code));
        Assert.True(Http11.IsBodylessResponse("HEAD", code));
    }

    [Theory]
    [InlineData(1)][InlineData(2)][InlineData(3)][InlineData(4)][InlineData(5)]
    [InlineData(7)][InlineData(11)][InlineData(16)][InlineData(32)][InlineData(64)]
    public void Med14_ChunkedDecoder_MultiChunkWithMultipleValidTrailers_ArbitraryStepSizes(int step)
    {
        var wire = Encoding.ASCII.GetBytes(
            "4\r\nWiki\r\n5\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\n" +
            "X-Digest: sha256=deadbeef\r\nX-Signed-By: magen-test\r\nX-Count: 3\r\n\r\n");
        var decoded = FeedChunked(wire, stepSize: step);
        Assert.Equal("Wikipedia in\r\n\r\nchunks.", Encoding.UTF8.GetString(decoded));
    }

    // ── Shabbat Council Hardening Tests (MED-14 / MED-12 / MED-04) ──

    [Theory]
    [InlineData("Content-Length: 42")]
    [InlineData("content-length: 0")]
    [InlineData("Transfer-Encoding: chunked")]
    [InlineData("Host: evil.example")]
    public void Med14_ChunkedTrailer_RejectsRfc9112ForbiddenFramingHeaders(string forbiddenTrailer)
    {
        var raw = Encoding.ASCII.GetBytes($"3\r\nabc\r\n0\r\n{forbiddenTrailer}\r\n\r\n");
        var dec = new ChunkedDecoder();
        Assert.Throws<InvalidDataException>(() => dec.Feed(raw, _ => { }));
    }

    [Fact]
    public void Med14_ChunkedTrailer_RejectsOverflowAbove16KbCap()
    {
        var bigVal = new string('a', 17000);
        var raw = Encoding.ASCII.GetBytes($"0\r\nX-Big: {bigVal}\r\n\r\n");
        var dec = new ChunkedDecoder();
        Assert.Throws<InvalidDataException>(() => dec.Feed(raw, _ => { }));
    }

    [Fact]
    public void Med14_ChunkedSizeExtension_RejectsOverflowAbove4KbAndBareLf()
    {
        var longExt = new string('x', 5000);
        var rawOverflow = Encoding.ASCII.GetBytes($"3;{longExt}\r\nabc\r\n0\r\n\r\n");
        Assert.Throws<InvalidDataException>(() => new ChunkedDecoder().Feed(rawOverflow, _ => { }));

        var rawBareLf = Encoding.ASCII.GetBytes("3;ext=1\nabc\r\n0\r\n\r\n");
        Assert.Throws<InvalidDataException>(() => new ChunkedDecoder().Feed(rawBareLf, _ => { }));
    }

    [Fact]
    public void Med12_CspReportOnlyAndTryGetHostHeader_PreserveLatin1Bytes()
    {
        var rawUtf8 = Encoding.UTF8.GetBytes("דוח_אבטחה");
        using var headMs = new MemoryStream();
        headMs.Write("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy-Report-Only: default-src 'self'; X-Report: "u8);
        headMs.Write(rawUtf8);
        headMs.Write("\r\n\r\n"u8);

        var rewritten = Http11.RewriteResponseHeadersForInspection(
            headMs.ToArray(), stripContentEncoding: true, cspNonce: "nonce99");
        var csproLine = Assert.Single(
            Encoding.Latin1.GetString(rewritten).Split("\r\n", StringSplitOptions.RemoveEmptyEntries),
            l => l.StartsWith("Content-Security-Policy-Report-Only:", StringComparison.OrdinalIgnoreCase));
        Assert.True(Encoding.Latin1.GetBytes(csproLine).AsSpan().IndexOf(rawUtf8) >= 0);

        using var reqMs = new MemoryStream();
        reqMs.Write("GET / HTTP/1.1\r\nHost: café.example\r\n\r\n"u8);
        Assert.True(Http11.TryGetHostHeader(reqMs.ToArray(), out var host));
        Assert.NotNull(host);
        Assert.Equal("café.example", Encoding.UTF8.GetString(Encoding.Latin1.GetBytes(host!)));
    }

    [Fact]
    public void Med04_DetectHtmlEncoding_SkipsHtmlCommentsAndDataCharsetDecoys()
    {
        var head = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n");
        var bodyComment = Encoding.UTF8.GetBytes("<html><head><!-- <meta charset=\"windows-1255\"> --></head><body>שלום</body></html>");
        Assert.Equal(Encoding.UTF8.CodePage, Http11.DetectHtmlEncoding(head, bodyComment).CodePage);

        var bodyDataAttr = Encoding.UTF8.GetBytes("<html><head><meta name=\"x\" data-charset=\"windows-1255\"></head><body>שלום</body></html>");
        Assert.Equal(Encoding.UTF8.CodePage, Http11.DetectHtmlEncoding(head, bodyDataAttr).CodePage);

        Assert.Equal(Encoding.Unicode.CodePage, Http11.DetectHtmlEncoding(head, new byte[] { 0xFF, 0xFE, 0x3C, 0x00 }).CodePage);
        Assert.Equal(Encoding.BigEndianUnicode.CodePage, Http11.DetectHtmlEncoding(head, new byte[] { 0xFE, 0xFF, 0x00, 0x3C }).CodePage);

        var farMeta = Encoding.ASCII.GetBytes(new string(' ', 2100) + "<meta charset=\"windows-1255\">");
        Assert.Equal(Encoding.UTF8.CodePage, Http11.DetectHtmlEncoding(head, farMeta).CodePage);
    }

    [Fact]
    public void Med04_TryGetContentTypeCharset_FirstValidHeaderWins_EscapedBackslash_AndInvalidTrailingCharset()
    {
        var dupHead = Encoding.ASCII.GetBytes(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=windows-1255\r\nContent-Type: text/html; charset=utf-8\r\n\r\n");
        Assert.True(Http11.TryGetContentTypeCharset(dupHead, out var dupEnc));
        Assert.Equal(1255, dupEnc.CodePage);

        var quotedHead = Encoding.ASCII.GetBytes(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; title=\"a;charset=iso-8859-1\"; charset=windows-1255\r\n\r\n");
        Assert.True(Http11.TryGetContentTypeCharset(quotedHead, out var quotedEnc));
        Assert.Equal(1255, quotedEnc.CodePage);

        // Escaped backslash before closing quote must close the quoted string so charset=windows-1255 is parsed
        var escapedBsHead = Encoding.ASCII.GetBytes(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; x=\"foo\\\\\"; charset=windows-1255\r\n\r\n");
        Assert.True(Http11.TryGetContentTypeCharset(escapedBsHead, out var bsEnc));
        Assert.Equal(1255, bsEnc.CodePage);

        // Trailing invalid charset must not clobber earlier valid charset
        var trailingInvalidHead = Encoding.ASCII.GetBytes(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=windows-1255; charset=not-a-real-charset-xyz\r\n\r\n");
        Assert.True(Http11.TryGetContentTypeCharset(trailingInvalidHead, out var tiEnc));
        Assert.Equal(1255, tiEnc.CodePage);
    }

    [Fact]
    public void Med04_DetectHtmlEncoding_AdversarialEdgeCases_QuotedGt_ScriptStyleDecoys_Html5Comments_CrLf()
    {
        var noCharsetHead = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n");

        // Quoted '>' inside <meta> attribute must not prematurely truncate tag
        var quotedGt = Encoding.ASCII.GetBytes("<html><head><meta title=\"a>b\" charset=\"windows-1255\"></head></html>");
        Assert.Equal(1255, Http11.DetectHtmlEncoding(noCharsetHead, quotedGt).CodePage);

        // <script> and <style> raw-text decoys must NOT hijack UTF-8 decoding
        var scriptDecoy = Encoding.ASCII.GetBytes("<html><head><script>const s = '<meta charset=\"windows-1255\">';</script></head></html>");
        Assert.Equal(Encoding.UTF8.CodePage, Http11.DetectHtmlEncoding(noCharsetHead, scriptDecoy).CodePage);

        var styleDecoy = Encoding.ASCII.GetBytes("<html><head><style>/* <meta charset=\"windows-1255\"> */</style></head></html>");
        Assert.Equal(Encoding.UTF8.CodePage, Http11.DetectHtmlEncoding(noCharsetHead, styleDecoy).CodePage);

        // HTML5 abruptly-closed comments <!-->, <!--->, and --!> must allow subsequent real <meta charset>
        var abrupt1 = Encoding.ASCII.GetBytes("<!--><meta charset=\"windows-1255\">");
        Assert.Equal(1255, Http11.DetectHtmlEncoding(noCharsetHead, abrupt1).CodePage);

        var abrupt2 = Encoding.ASCII.GetBytes("<!---><meta charset=\"windows-1255\">");
        Assert.Equal(1255, Http11.DetectHtmlEncoding(noCharsetHead, abrupt2).CodePage);

        var bangComment = Encoding.ASCII.GetBytes("<!-- decoy --!><meta charset=\"windows-1255\">");
        Assert.Equal(1255, Http11.DetectHtmlEncoding(noCharsetHead, bangComment).CodePage);

        // CR/LF whitespace around '=' and value
        var crlfMeta = Encoding.ASCII.GetBytes("<meta charset=\r\n\"windows-1255\">");
        Assert.Equal(1255, Http11.DetectHtmlEncoding(noCharsetHead, crlfMeta).CodePage);

        // Invalid charset falls back cleanly to UTF-8
        var invalidMeta = Encoding.ASCII.GetBytes("<meta charset=\"definitely-bogus-9999\">");
        Assert.Equal(Encoding.UTF8.CodePage, Http11.DetectHtmlEncoding(noCharsetHead, invalidMeta).CodePage);
    }

    [Fact]
    public void Med04_RewriteContentTypeCharsetToUtf8_QuotedSemicolonDoesNotCorruptParameter()
    {
        var input = "text/html; title=\"a;charset=windows-1255\"; charset=iso-8859-8";
        var rewritten = Http11.RewriteContentTypeCharsetToUtf8(input);
        Assert.Contains("title=\"a;charset=windows-1255\"", rewritten, StringComparison.Ordinal);
        Assert.EndsWith("charset=utf-8", rewritten, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("iso-8859-8", rewritten, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Med14_ChunkedTrailer_33BytePrefixCollisionAccepted_AndAllRfc9112ForbiddenHeadersRejectedByteByByte()
    {
        // 33-byte benign trailer whose prefix starts with "content-length" must NOT falsely collide
        var benign33 = Encoding.ASCII.GetBytes("1\r\nA\r\n0\r\nContent-Length-Extra-Padding-1234: 1\r\n\r\n");
        var dec = new ChunkedDecoder();
        var emitted = new List<byte>();
        for (int i = 0; i < benign33.Length; i++)
            dec.Feed(benign33.AsSpan(i, 1), span => emitted.AddRange(span.ToArray()));
        Assert.True(dec.Done);
        Assert.Equal("A", Encoding.ASCII.GetString(emitted.ToArray()));

        // Every RFC 9112 §7.1.2 / RFC 9110 §6.5.1 prohibited trailer header rejected byte-by-byte
        string[] forbidden =
        {
            "Content-Length", "Transfer-Encoding", "Host", "TE", "Trailer",
            "Authorization", "Proxy-Authorization", "Connection", "Keep-Alive",
            "Upgrade", "Content-Encoding", "Content-Type", "Content-Range", "Set-Cookie"
        };
        foreach (var hdr in forbidden)
        {
            var wire = Encoding.ASCII.GetBytes($"1\r\nA\r\n0\r\n{hdr}: bad\r\n\r\n");
            var fdec = new ChunkedDecoder();
            Assert.Throws<InvalidDataException>(() =>
            {
                for (int i = 0; i < wire.Length; i++)
                    fdec.Feed(wire.AsSpan(i, 1), _ => { });
            });
        }
    }

    [Fact]
    public void Med04_DetectHtmlEncoding_SkipsRcdataTitleTextareaXmpIframeCdataAndStopsAtPlaintext()
    {
        var head = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"u8;

        string[] decoyWrappers =
        [
            "<title><meta charset=\"iso-8859-1\"></title><meta charset=\"windows-1255\">",
            "<textarea><meta charset=\"iso-8859-1\"></textarea><meta charset=\"windows-1255\">",
            "<xmp><meta charset=\"iso-8859-1\"></xmp><meta charset=\"windows-1255\">",
            "<noscript><meta charset=\"iso-8859-1\"></noscript><meta charset=\"windows-1255\">",
            "<iframe><meta charset=\"iso-8859-1\"></iframe><meta charset=\"windows-1255\">",
            "<noembed><meta charset=\"iso-8859-1\"></noembed><meta charset=\"windows-1255\">",
            "<noframes><meta charset=\"iso-8859-1\"></noframes><meta charset=\"windows-1255\">",
            "<![CDATA[<meta charset=\"iso-8859-1\">]]><meta charset=\"windows-1255\">"
        ];
        foreach (var html in decoyWrappers)
        {
            var enc = Http11.DetectHtmlEncoding(head, Encoding.ASCII.GetBytes(html));
            Assert.Equal(1255, enc.CodePage);
        }

        // <plaintext> turns the remainder of the document into raw text — <meta> after it must be ignored
        var afterPlaintext = Encoding.ASCII.GetBytes("<html><body><plaintext><meta charset=\"windows-1255\">");
        Assert.Equal(Encoding.UTF8.CodePage, Http11.DetectHtmlEncoding(head, afterPlaintext).CodePage);
    }

    [Fact]
    public void Med04_DetectHtmlEncoding_RejectsDecoyCharsetInNonContentTypeMetaAndAcceptsHttpEquivContentType()
    {
        var head = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"u8;

        // Decoy <meta name="description" content="charset=iso-8859-1"> must NOT hijack real <meta charset="windows-1255">
        var decoyHtml = Encoding.ASCII.GetBytes(
            "<meta name=\"description\" content=\"charset=iso-8859-1\"><meta content=\"text/html; charset=iso-8859-1\"><meta charset=\"windows-1255\">");
        Assert.Equal(1255, Http11.DetectHtmlEncoding(head, decoyHtml).CodePage);

        // Valid <meta http-equiv="Content-Type" content="text/html; charset=windows-1255"> in either attribute order works
        var validOrder1 = Encoding.ASCII.GetBytes("<meta http-equiv=\"Content-Type\" content=\"text/html; charset=windows-1255\">");
        var validOrder2 = Encoding.ASCII.GetBytes("<meta content=\"text/html; charset=windows-1255\" http-equiv=\"content-type\">");
        Assert.Equal(1255, Http11.DetectHtmlEncoding(head, validOrder1).CodePage);
        Assert.Equal(1255, Http11.DetectHtmlEncoding(head, validOrder2).CodePage);
    }
}
