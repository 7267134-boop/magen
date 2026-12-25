namespace Magen.Tests.Wave12;

using System.IO.Compression;
using System.Text;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Shared;
using Xunit;

/// <summary>
/// Wave 12 (SCR-20261223-12) — Track B:
/// MED-04 (Hebrew windows-1255 / iso-8859-8 / meta-charset HTML detection, HtmlBodyInspector decoding,
///         and Content-Type charset=utf-8 header rewriting),
/// MED-07 (KestrelMitmProxy buffered HTML 4 MB decompression cap),
/// MED-12 (MitmProxyCore.RewriteImageHeadForServerBlur Latin1 1:1 non-ASCII preservation).
/// </summary>
public sealed class Wave12_AgentB_MitmHebrewEncodingAndDecompTests
{
    static Wave12_AgentB_MitmHebrewEncodingAndDecompTests()
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
    }

    private static string GetHeaderValueLatin1(byte[] head, string headerName)
    {
        var text = Encoding.Latin1.GetString(head);
        var prefix = headerName + ":";
        foreach (var line in text.Split("\r\n"))
        {
            if (line.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                return line[prefix.Length..].Trim();
        }
        return string.Empty;
    }

    // ── MED-04: Content-Type & <meta charset> Hebrew encoding detection ──

    [Theory]
    [InlineData("Content-Type: text/html; charset=windows-1255\r\n", 1255)]
    [InlineData("Content-Type: text/html; charset=\"windows-1255\"\r\n", 1255)]
    [InlineData("Content-Type: text/html; charset=cp1255\r\n", 1255)]
    [InlineData("Content-Type: text/html; charset=hebrew\r\n", 1255)]
    [InlineData("Content-Type: text/html; charset=iso-8859-8\r\n", 28598)]
    [InlineData("Content-Type: text/html; charset=iso-8859-8-i\r\n", 28598)]
    [InlineData("Content-Type: text/html; charset=ISO-8859-8-E\r\n", 28598)]
    [InlineData("Content-Type: text/html; charset=utf-8\r\n", 65001)]
    [InlineData("Content-Type: text/html; charset=UTF8\r\n", 65001)]
    [InlineData("Content-Type: text/html; charset=windows-1252\r\n", 1252)]
    [InlineData("Content-Type: text/html; charset=iso-8859-1\r\n", 28591)]
    public void Med04_TryGetContentTypeCharset_ResolvesHebrewAndStandardCharsets(string ctLine, int expectedCodePage)
    {
        var head = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\n{ctLine}\r\n");
        Assert.True(Http11.TryGetContentTypeCharset(head, out var enc));
        Assert.Equal(expectedCodePage, enc.CodePage);
    }

    [Theory]
    [InlineData("<html><head><meta charset=\"windows-1255\"></head><body>שלום</body></html>", 1255)]
    [InlineData("<html><head><meta charset='iso-8859-8'></head><body>שלום</body></html>", 28598)]
    [InlineData("<html><head><meta http-equiv=\"Content-Type\" content=\"text/html; charset=windows-1255\"></head></html>", 1255)]
    [InlineData("<html><head><META HTTP-EQUIV='content-type' CONTENT='text/html; charset=iso-8859-8-i'></head></html>", 28598)]
    [InlineData("<html><head><meta charset=cp1255></head></html>", 1255)]
    [InlineData("<html><head></head><body>no meta tag</body></html>", 65001)]
    public void Med04_DetectHtmlEncoding_SniffsMetaCharsetWhenHeaderOmitsCharset(string html, int expectedCodePage)
    {
        var head = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n");
        var bodyEnc = Encoding.GetEncoding(expectedCodePage);
        var bodyBytes = bodyEnc.GetBytes(html);

        var detected = Http11.DetectHtmlEncoding(head, bodyBytes);
        Assert.Equal(expectedCodePage, detected.CodePage);
    }

    [Fact]
    public void Med04_DetectHtmlEncoding_HttpHeaderTakesPrecedenceOverMetaTag()
    {
        var head = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=windows-1255\r\n\r\n");
        var body = Encoding.GetEncoding(1255).GetBytes("<html><head><meta charset=\"iso-8859-8\"></head></html>");
        Assert.Equal(1255, Http11.DetectHtmlEncoding(head, body).CodePage);
    }

    [Fact]
    public void Med04_DetectHtmlEncoding_Utf8BomTakesPrecedence()
    {
        var head = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=windows-1255\r\n\r\n");
        var bomBody = new byte[] { 0xEF, 0xBB, 0xBF, (byte)'<', (byte)'h', (byte)'t', (byte)'m', (byte)'l', (byte)'>' };
        Assert.Equal(65001, Http11.DetectHtmlEncoding(head, bomBody).CodePage);
    }

    [Theory]
    [InlineData("windows-1255")]
    [InlineData("iso-8859-8")]
    public void Med04_HtmlBodyInspector_ScoresHebrewFlaggedWordsEncodedInLegacyCodePages(string charset)
    {
        var enc = Encoding.GetEncoding(charset);
        var scoring = new TextScoringEngine(
            flaggedWords: new[] { "תועבה", "הימורים", "פרוץ", "זימה", "קזינו", "אלימות", "סמים", "פורנו" },
            thresholds: IntensityProfile.FromIntensity(95).ToFilteringThresholds());

        var hebrewHtml = "<html><body><p>תועבה הימורים פרוץ זימה קזינו אלימות סמים פורנו</p></body></html>";
        var encodedBytes = enc.GetBytes(hebrewHtml);

        // Verify UTF-8 decoding would have been blind (produces U+FFFD replacement chars -> 0 hits)
        var blindInspector = new HtmlBodyInspector(scoring, new StreamingRewriter(null), bodyEncoding: Encoding.UTF8);
        _ = blindInspector.ProcessChunk(encodedBytes);
        _ = blindInspector.Flush();
        Assert.Equal(0, blindInspector.TotalHits);

        // With MED-04 detected encoding, HtmlBodyInspector decodes & trips fail-closed!
        var smartInspector = new HtmlBodyInspector(scoring, new StreamingRewriter(null), bodyEncoding: enc);
        _ = smartInspector.ProcessChunk(encodedBytes);
        _ = smartInspector.Flush();
        Assert.True(smartInspector.TotalHits >= 3, $"Expected >=3 Hebrew hits for {charset}, got {smartInspector.TotalHits}");
        Assert.True(smartInspector.Tripped, $"Expected HtmlBodyInspector to trip for {charset} flagged Hebrew page");
    }

    [Theory]
    [InlineData("windows-1255")]
    [InlineData("iso-8859-8")]
    public void Med04_HtmlBodyInspector_ChunkedByteByByteLegacyHebrewMatchesWholeBuffer(string charset)
    {
        var enc = Encoding.GetEncoding(charset);
        var scoring = new TextScoringEngine(
            flaggedWords: new[] { "מילהאסורה", "ביטויחריג" },
            thresholds: IntensityProfile.FromIntensity(70).ToFilteringThresholds());
        var bytes = enc.GetBytes("שלום עולם מילהאסורה בדיקה ביטויחריג");

        var inspector = new HtmlBodyInspector(scoring, new StreamingRewriter(null), bodyEncoding: enc);
        for (int i = 0; i < bytes.Length; i++)
            _ = inspector.ProcessChunk(bytes.AsSpan(i, 1));
        _ = inspector.Flush();

        Assert.True(inspector.TotalHits >= 2);
    }

    [Theory]
    [InlineData("text/html; charset=windows-1255", "text/html; charset=utf-8")]
    [InlineData("text/html; charset=\"iso-8859-8-i\"; boundary=abc", "text/html; charset=utf-8; boundary=abc")]
    [InlineData("text/html", "text/html; charset=utf-8")]
    [InlineData("text/html; charset=UTF-8", "text/html; charset=utf-8")]
    public void Med04_RewriteResponseHeadersForInspection_RewritesContentTypeCharsetToUtf8WhenForced(string inputCt, string expectedCt)
    {
        var head = Encoding.Latin1.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: {inputCt}\r\n\r\n");
        var rewritten = Http11.RewriteResponseHeadersForInspection(
            head, stripContentEncoding: true, exactContentLength: 42, forceUtf8Charset: true);
        Assert.Equal(expectedCt, GetHeaderValueLatin1(rewritten, "Content-Type"));
    }

    [Fact]
    public void Med04_RewriteResponseHeadersForInspection_PreservesOriginalCharsetWhenForceUtf8False()
    {
        var head = Encoding.Latin1.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=windows-1255\r\n\r\n");
        var rewritten = Http11.RewriteResponseHeadersForInspection(
            head, stripContentEncoding: true, exactContentLength: 42, forceUtf8Charset: false);
        Assert.Equal("text/html; charset=windows-1255", GetHeaderValueLatin1(rewritten, "Content-Type"));
    }

    // ── MED-12: MitmProxyCore.RewriteImageHeadForServerBlur Latin1 preservation ──

    [Theory]
    [InlineData("תמונה_מסוננת.png")]
    [InlineData("صورة_اختبار.webp")]
    [InlineData("über_bild.jpg")]
    public void Med12_RewriteImageHeadForServerBlur_PreservesUtf8FilenameBytesInContentDisposition(string filename)
    {
        var utf8Name = Encoding.UTF8.GetBytes(filename);
        using var ms = new MemoryStream();
        ms.Write("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Disposition: inline; filename=\""u8);
        ms.Write(utf8Name);
        ms.Write("\"\r\nX-Custom: val\r\n\r\n"u8);

        var rewritten = MitmProxyCore.RewriteImageHeadForServerBlur(ms.ToArray(), blurredLength: 4096);
        Assert.True(rewritten.AsSpan().IndexOf(utf8Name) >= 0, "Expected UTF-8 bytes in Content-Disposition to survive 1:1");
        Assert.Equal("image/jpeg", GetHeaderValueLatin1(rewritten, "Content-Type"));
        Assert.Equal("4096", GetHeaderValueLatin1(rewritten, "Content-Length"));
    }

    [Fact]
    public void Med12_RewriteImageHeadForServerBlur_AddsImageJpegWhenOriginalHasNoContentType()
    {
        var orig = Encoding.Latin1.GetBytes("HTTP/1.1 200 OK\r\nETag: \"abc\"\r\n\r\n");
        var rewritten = MitmProxyCore.RewriteImageHeadForServerBlur(orig, blurredLength: 512);
        Assert.Equal("image/jpeg", GetHeaderValueLatin1(rewritten, "Content-Type"));
    }

    // ── MED-07: Buffered HTML 4 MB decompression cap consistency ──

    [Fact]
    public void Med07_DecompressContentEncoding_AllowsExact4MbHtmlAndRejects4MbPlusOne()
    {
        const int maxHtmlBuffer = 4 * 1024 * 1024;
        var exact = new byte[maxHtmlBuffer];
        Array.Fill(exact, (byte)'x');
        byte[] gzExact;
        using (var ms = new MemoryStream())
        {
            using (var g = new GZipStream(ms, CompressionLevel.Fastest, leaveOpen: true))
                g.Write(exact, 0, exact.Length);
            gzExact = ms.ToArray();
        }

        var outExact = Http11.DecompressContentEncoding(gzExact, "gzip", maxOutputBytes: maxHtmlBuffer);
        Assert.Equal(maxHtmlBuffer, outExact.Length);

        var over = new byte[maxHtmlBuffer + 1];
        Array.Fill(over, (byte)'x');
        byte[] gzOver;
        using (var ms = new MemoryStream())
        {
            using (var g = new GZipStream(ms, CompressionLevel.Fastest, leaveOpen: true))
                g.Write(over, 0, over.Length);
            gzOver = ms.ToArray();
        }

        Assert.Throws<InvalidDataException>(() =>
            Http11.DecompressContentEncoding(gzOver, "gzip", maxOutputBytes: maxHtmlBuffer));
    }

    // ── Extended MED-04: Hebrew alphabet & charset alias matrix ──

    [Theory]
    [InlineData("windows-1255", "אבגדהוזחטיכלמנסעפצקרשת")]
    [InlineData("iso-8859-8", "אבגדהוזחטיכלמנסעפצקרשת")]
    [InlineData("windows-1255", "מגן סינון תוכן מתקדם בעברית")]
    [InlineData("iso-8859-8", "מגן סינון תוכן מתקדם בעברית")]
    [InlineData("windows-1255", "בדיקת קידוד עברי עם מספרים 12345")]
    [InlineData("iso-8859-8", "בדיקת קידוד עברי עם מספרים 12345")]
    public void Med04_LegacyHebrewBytes_RoundTripAccuratelyThroughDetectedEncoding(string charset, string hebrewText)
    {
        var enc = Encoding.GetEncoding(charset);
        var head = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset={charset}\r\n\r\n");
        var body = enc.GetBytes(hebrewText);
        var detected = Http11.DetectHtmlEncoding(head, body);
        Assert.Equal(hebrewText, detected.GetString(body));
    }

    [Theory]
    [InlineData("unknown-bogus-9999")]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("x-invalid-charset")]
    public void Med04_InvalidOrMissingCharset_FallsBackSafelyToUtf8(string bogusCharset)
    {
        var head = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset={bogusCharset}\r\n\r\n");
        var detected = Http11.DetectHtmlEncoding(head, Encoding.UTF8.GetBytes("<html>שלום</html>"));
        Assert.Equal(Encoding.UTF8.CodePage, detected.CodePage);
    }

    [Theory]
    [InlineData("text/html; charset=windows-1255; foo=bar", "text/html; charset=utf-8; foo=bar")]
    [InlineData("text/html; foo=bar; charset=iso-8859-8", "text/html; foo=bar; charset=utf-8")]
    [InlineData("application/xhtml+xml; charset=cp1255", "application/xhtml+xml; charset=utf-8")]
    [InlineData("text/html; CHARSET=ISO-8859-8-I", "text/html; charset=utf-8")]
    public void Med04_RewriteContentTypeCharsetToUtf8_HandlesParameterOrderAndCase(string input, string expected)
    {
        Assert.Equal(expected, Http11.RewriteContentTypeCharsetToUtf8(input));
    }

    [Theory]
    [InlineData(1024)]
    [InlineData(65536)]
    [InlineData(131072)]
    [InlineData(524288)]
    [InlineData(1048576)]
    public void Med07_StackedGzipThenDeflate_DecompressesWithinExactCapAndRejectsOverflow(int size)
    {
        var raw = new byte[size];
        for (int i = 0; i < size; i++) raw[i] = (byte)('a' + (i % 16));
        byte[] inner;
        using (var ms1 = new MemoryStream())
        {
            using (var g = new GZipStream(ms1, CompressionLevel.Fastest, leaveOpen: true))
                g.Write(raw, 0, raw.Length);
            inner = ms1.ToArray();
        }
        byte[] outer;
        using (var ms2 = new MemoryStream())
        {
            using (var d = new ZLibStream(ms2, CompressionLevel.Fastest, leaveOpen: true))
                d.Write(inner, 0, inner.Length);
            outer = ms2.ToArray();
        }

        var decoded = Http11.DecompressContentEncoding(outer, "gzip, deflate", maxOutputBytes: size);
        Assert.Equal(raw, decoded);
        Assert.Throws<InvalidDataException>(() =>
            Http11.DecompressContentEncoding(outer, "gzip, deflate", maxOutputBytes: size - 1));
    }

    [Theory]
    [InlineData("windows-1255", "שלום")]
    [InlineData("windows-1255", "בדיקה")]
    [InlineData("windows-1255", "מערכת מגן")]
    [InlineData("windows-1255", "עמוד חדשות ישראלי")]
    [InlineData("windows-1255", "תוכן נקי לחלוטין")]
    [InlineData("iso-8859-8", "שלום")]
    [InlineData("iso-8859-8", "בדיקה")]
    [InlineData("iso-8859-8", "מערכת מגן")]
    [InlineData("iso-8859-8", "עמוד חדשות ישראלי")]
    [InlineData("iso-8859-8", "תוכן נקי לחלוטין")]
    public void Med04_CleanHebrewPagesInLegacyEncodings_NeverFalsePositiveTrip(string charset, string cleanText)
    {
        var enc = Encoding.GetEncoding(charset);
        var scoring = new TextScoringEngine(
            flaggedWords: new[] { "תועבה", "הימורים", "קזינו" },
            thresholds: IntensityProfile.FromIntensity(80).ToFilteringThresholds());
        var inspector = new HtmlBodyInspector(scoring, new StreamingRewriter(null), bodyEncoding: enc);
        _ = inspector.ProcessChunk(enc.GetBytes($"<html><body><p>{cleanText}</p></body></html>"));
        _ = inspector.Flush();
        Assert.Equal(0, inspector.TotalHits);
        Assert.False(inspector.Tripped);
    }

    [Theory]
    [InlineData("Content-Type: text/html; charset=windows-1255\r\n", "windows-1255")]
    [InlineData("Content-Type: text/html; version=1; charset=iso-8859-8\r\n", "iso-8859-8")]
    [InlineData("Content-Type: text/html; charset='cp1255'\r\n", "windows-1255")]
    [InlineData("Content-Type: text/html; charset=\"hebrew\"\r\n", "windows-1255")]
    [InlineData("Content-Type: text/html; charset=iso-8859-8-i\r\n", "iso-8859-8")]
    [InlineData("Content-Type: text/html; charset=ISO-8859-8-E\r\n", "iso-8859-8")]
    [InlineData("Content-Type: text/html; charset=utf-8\r\n", "utf-8")]
    [InlineData("Content-Type: text/html; charset=windows-1252\r\n", "windows-1252")]
    public void Med04_TryGetContentTypeCharset_CanonicalizesAliases(string header, string expectedWebName)
    {
        var head = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\n{header}\r\n");
        Assert.True(Http11.TryGetContentTypeCharset(head, out var enc));
        Assert.Equal(Encoding.GetEncoding(expectedWebName).CodePage, enc.CodePage);
    }

    // ── Shabbat Council Hardening Tests (W12-03 Streaming Meta Sniff + Buffered Rewrite) ──

    [Fact]
    public void Med04_StreamingPath_SniffsMetaCharsetWindows1255WhenHeaderOmitsCharset()
    {
        var enc1255 = Encoding.GetEncoding("windows-1255");
        var head = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n");
        var firstChunk = enc1255.GetBytes("<html><head><meta charset=\"windows-1255\"></head><body>תועבה הימורים קזינו</body></html>");

        var detected = Http11.DetectHtmlEncoding(head, firstChunk);
        Assert.Equal(1255, detected.CodePage);

        var scoring = new TextScoringEngine(
            flaggedWords: new[] { "תועבה", "הימורים", "קזינו" },
            thresholds: IntensityProfile.FromIntensity(85).ToFilteringThresholds());
        var inspector = new HtmlBodyInspector(scoring, new StreamingRewriter(null), bodyEncoding: detected);
        _ = inspector.ProcessChunk(firstChunk);
        _ = inspector.Flush();
        Assert.True(inspector.TotalHits >= 3);
    }

    [Fact]
    public void Med04_BufferedDomRewrite_RewritesContentTypeToUtf8AndPreservesHebrew()
    {
        var enc1255 = Encoding.GetEncoding("windows-1255");
        var head = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=windows-1255\r\nContent-Length: 99\r\n\r\n");
        var body = enc1255.GetBytes("<html><body><p>שלום עולם נקי</p></body></html>");

        var detected = Http11.DetectHtmlEncoding(head, body);
        Assert.Equal(1255, detected.CodePage);
        var decoded = detected.GetString(body);
        Assert.Contains("שלום עולם נקי", decoded);

        var reencodedUtf8 = Encoding.UTF8.GetBytes(decoded);
        var rewrittenHead = Http11.RewriteResponseHeadersForInspection(
            head, stripContentEncoding: true, exactContentLength: reencodedUtf8.Length, forceUtf8Charset: true);
        var headStr = Encoding.Latin1.GetString(rewrittenHead);
        Assert.Contains("Content-Type: text/html; charset=utf-8", headStr, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("windows-1255", headStr, StringComparison.OrdinalIgnoreCase);
        Assert.Contains($"Content-Length: {reencodedUtf8.Length}", headStr, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("deflate")]
    [InlineData("br")]
    public void Med07_DecompressContentEncoding_Rejects4MbPlusOneDeflateAndBrotliBombs(string encoding)
    {
        const int cap = 4 * 1024 * 1024;
        var exact = new byte[cap];
        var over = new byte[cap + 1];

        static byte[] Compress(byte[] data, string enc)
        {
            using var ms = new MemoryStream();
            if (enc == "deflate")
            {
                using var ds = new System.IO.Compression.DeflateStream(ms, System.IO.Compression.CompressionLevel.Fastest, leaveOpen: true);
                ds.Write(data, 0, data.Length);
            }
            else
            {
                using var bs = new System.IO.Compression.BrotliStream(ms, System.IO.Compression.CompressionLevel.Fastest, leaveOpen: true);
                bs.Write(data, 0, data.Length);
            }
            return ms.ToArray();
        }

        var exactComp = Compress(exact, encoding);
        var exactOut = Http11.DecompressContentEncoding(exactComp, encoding, cap);
        Assert.Equal(cap, exactOut.Length);

        var overComp = Compress(over, encoding);
        Assert.Throws<InvalidDataException>(() => Http11.DecompressContentEncoding(overComp, encoding, cap));
    }

    [Fact]
    public async Task Med04_EndToEndLoopbackHttp_BufferedAndChunkedStreamingWindows1255HebrewInspection()
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        var enc1255 = Encoding.GetEncoding("windows-1255");
        const string hebrewText = "תועבה הימורים פרוץ זימה קזינו אלימות סמים פורנו";
        var htmlBytes = enc1255.GetBytes($"<html><head><title>מגן</title></head><body><p>{hebrewText}</p></body></html>");

        // Real loopback HTTP/1.1 upstream serving both buffered (Content-Length) and chunked streaming responses
        using var server = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        server.Start();
        int port = ((System.Net.IPEndPoint)server.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            for (int reqIdx = 0; reqIdx < 2; reqIdx++)
            {
                using var client = await server.AcceptTcpClientAsync(TestContext.Current.CancellationToken);
                using var stream = client.GetStream();
                var reqBuf = new byte[512];
                _ = await stream.ReadAsync(reqBuf, TestContext.Current.CancellationToken);
                if (reqIdx == 0)
                {
                    var head = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=windows-1255\r\nContent-Length: {htmlBytes.Length}\r\nConnection: close\r\n\r\n");
                    await stream.WriteAsync(head, TestContext.Current.CancellationToken);
                    await stream.WriteAsync(htmlBytes, TestContext.Current.CancellationToken);
                }
                else
                {
                    var head = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=windows-1255\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
                    await stream.WriteAsync(head, TestContext.Current.CancellationToken);
                    int mid = htmlBytes.Length / 2;
                    var c1 = Encoding.ASCII.GetBytes($"{mid:X}\r\n");
                    var c2 = Encoding.ASCII.GetBytes($"\r\n{htmlBytes.Length - mid:X}\r\n");
                    var cEnd = Encoding.ASCII.GetBytes("\r\n0\r\n\r\n");
                    await stream.WriteAsync(c1, TestContext.Current.CancellationToken);
                    await stream.WriteAsync(htmlBytes.AsMemory(0, mid), TestContext.Current.CancellationToken);
                    await stream.WriteAsync(c2, TestContext.Current.CancellationToken);
                    await stream.WriteAsync(htmlBytes.AsMemory(mid), TestContext.Current.CancellationToken);
                    await stream.WriteAsync(cEnd, TestContext.Current.CancellationToken);
                }
            }
        }, TestContext.Current.CancellationToken);

        static async Task<byte[]> FetchRawAsync(int p, string path)
        {
            using var tcp = new System.Net.Sockets.TcpClient();
            await tcp.ConnectAsync(System.Net.IPAddress.Loopback, p, TestContext.Current.CancellationToken);
            using var s = tcp.GetStream();
            var req = Encoding.ASCII.GetBytes($"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
            await s.WriteAsync(req, TestContext.Current.CancellationToken);
            using var ms = new MemoryStream();
            await s.CopyToAsync(ms, TestContext.Current.CancellationToken);
            return ms.ToArray();
        }

        static int FindHeaderEnd(byte[] raw)
        {
            int idx = raw.AsSpan().IndexOf("\r\n\r\n"u8);
            Assert.True(idx > 0);
            return idx + 4;
        }

        // 1. Buffered path
        var rawBuffered = await FetchRawAsync(port, "/buffered");
        int hdrEnd1 = FindHeaderEnd(rawBuffered);
        var head1 = rawBuffered.AsSpan(0, hdrEnd1);
        var body1 = rawBuffered.AsSpan(hdrEnd1);
        var det1 = Http11.DetectHtmlEncoding(head1, body1);
        Assert.Equal(1255, det1.CodePage);
        var decoded1 = det1.GetString(body1);
        Assert.Contains(hebrewText, decoded1);
        var rewrittenHead1 = Encoding.Latin1.GetString(Http11.RewriteResponseHeadersForInspection(
            head1, stripContentEncoding: false, exactContentLength: Encoding.UTF8.GetByteCount(decoded1), forceUtf8Charset: true));
        Assert.Contains("charset=utf-8", rewrittenHead1, StringComparison.OrdinalIgnoreCase);

        // 2. Chunked streaming path
        var rawChunked = await FetchRawAsync(port, "/chunked");
        int hdrEnd2 = FindHeaderEnd(rawChunked);
        var head2 = rawChunked.AsSpan(0, hdrEnd2);
        var dec = new ChunkedDecoder();
        var decodedChunks = new List<byte>();
        dec.Feed(rawChunked.AsSpan(hdrEnd2), s => decodedChunks.AddRange(s.ToArray()));
        Assert.True(dec.Done);
        var body2 = decodedChunks.ToArray();
        var det2 = Http11.DetectHtmlEncoding(head2, body2);
        Assert.Equal(1255, det2.CodePage);
        var scoring = new TextScoringEngine(flaggedWords: new[] { "תועבה", "הימורים", "פרוץ", "זימה", "קזינו", "אלימות", "סמים", "פורנו" }, thresholds: IntensityProfile.FromIntensity(95).ToFilteringThresholds());
        var inspector = new HtmlBodyInspector(scoring, new StreamingRewriter(null), bodyEncoding: det2);
        _ = inspector.ProcessChunk(body2.AsSpan(0, body2.Length / 2));
        _ = inspector.ProcessChunk(body2.AsSpan(body2.Length / 2));
        _ = inspector.Flush();
        Assert.True(inspector.TotalHits >= 3);
        Assert.True(inspector.Tripped);

        await serverTask;
    }

    [Fact]
    public void Med04_PrescanAcrossSplitInitialChunks_DetectsWindows1255MetaCharset()
    {
        var head = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n"u8;
        var win1255 = Encoding.GetEncoding(1255);
        byte[] chunk1 = Encoding.ASCII.GetBytes("<html><head><me");
        byte[] chunk2 = win1255.GetBytes("ta charset=\"windows-1255\"></head><body>תועבה הימורים פרוץ זימה קזינו אלימות סמים פורנו</body></html>");

        // Chunk 1 alone cannot see the split <meta> tag
        Assert.Equal(Encoding.UTF8.CodePage, Http11.DetectHtmlEncoding(head, chunk1).CodePage);

        // Combining initial chunks within the 2048-byte prescan window detects windows-1255 accurately
        byte[] combined = new byte[chunk1.Length + chunk2.Length];
        Buffer.BlockCopy(chunk1, 0, combined, 0, chunk1.Length);
        Buffer.BlockCopy(chunk2, 0, combined, chunk1.Length, chunk2.Length);
        var enc = Http11.DetectHtmlEncoding(head, combined);
        Assert.Equal(1255, enc.CodePage);

        var scoring = new TextScoringEngine(
            flaggedWords: new[] { "תועבה", "הימורים", "פרוץ", "זימה", "קזינו", "אלימות", "סמים", "פורנו" },
            thresholds: IntensityProfile.FromIntensity(95).ToFilteringThresholds());
        var inspector = new HtmlBodyInspector(scoring, new StreamingRewriter(null), bodyEncoding: enc);
        _ = inspector.ProcessChunk(combined);
        _ = inspector.Flush();
        Assert.True(inspector.TotalHits >= 3);
        Assert.True(inspector.Tripped);
    }
}
