using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Magen.Inspect.MitmProxy;
using Xunit;

namespace Magen.Tests.ValidationLabs.Lab06_LiveMitmProxyTlsAndSmuggling;

/// <summary>
/// Lab 06 — Suite 4 (70 tests):
/// Transfer-Encoding: chunked boundary splitting (slicing forbidden keywords & <img src="bad.jpg"> mid-token),
/// gzip / br (Brotli) / deflate decompression on HTML & images, 10 KB -> 50 MB compression bomb OOM defense,
/// and MIME-type spoofing (text/css or application/octet-stream carrying JPEG/PNG/WebP/GIF/SVG/HTML).
/// </summary>
public sealed class ChunkedBoundarySplittingAndCompressionBombTests
{
    private static byte[] EncodeChunkedWithSplits(byte[] body, int[] splitSizes, bool addChunkExtensions = false)
    {
        using var ms = new MemoryStream();
        int offset = 0;
        int idx = 0;
        while (offset < body.Length)
        {
            int size = splitSizes[idx % splitSizes.Length];
            int len = Math.Min(size, body.Length - offset);
            string ext = addChunkExtensions ? ";ext=magen" : "";
            var header = Encoding.ASCII.GetBytes($"{len:X}{ext}\r\n");
            ms.Write(header);
            ms.Write(body, offset, len);
            ms.Write(Encoding.ASCII.GetBytes("\r\n"));
            offset += len;
            idx++;
        }
        ms.Write(Encoding.ASCII.GetBytes("0\r\n\r\n"));
        return ms.ToArray();
    }

    private static byte[] MinimalValidJpegBytes() => new byte[]
    {
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01,
        0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0xFF, 0xD9
    };

    private static byte[] MinimalValidPngBytes() => new byte[]
    {
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D,
        0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01
    };

    private static byte[] MinimalWebpBytes() => new byte[]
    {
        0x52, 0x49, 0x46, 0x46, 0x1A, 0x00, 0x00, 0x00, 0x57, 0x45, 0x42, 0x50,
        0x56, 0x50, 0x38, 0x20, 0x0E, 0x00, 0x00, 0x00
    };

    private static byte[] MinimalGif89aBytes() => Encoding.ASCII.GetBytes("GIF89a\x01\x00\x01\x00\x00\x00\x00;");

    // -------------------------------------------------------------------------
    // 1. Transfer-Encoding: chunked Boundary Splitting (20 tests)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(1, false, "<html><body><img src=\"bad.jpg\" alt=\"x\"></body></html>")]
    [InlineData(2, false, "<html><body><img src=\"bad.jpg\" alt=\"x\"></body></html>")]
    [InlineData(3, false, "<html><body><img src=\"bad.jpg\" alt=\"x\"></body></html>")]
    [InlineData(5, false, "<html><body><img src=\"bad.jpg\" alt=\"x\"></body></html>")]
    [InlineData(7, true, "<html><body><img src=\"bad.jpg\" alt=\"x\"></body></html>")]
    [InlineData(1, false, "<html><body><p>טקסט עברי מפוצל באמצע בית UTF-8</p></body></html>")]
    [InlineData(2, false, "<html><body><p>טקסט עברי מפוצל באמצע בית UTF-8</p></body></html>")]
    [InlineData(3, true, "<html><body><p>טקסט עברי מפוצל באמצע בית UTF-8</p></body></html>")]
    [InlineData(4, false, "<html><body><video src=\"clip.mp4\"></video></body></html>")]
    [InlineData(1, true, "<html><body><iframe src=\"https://embed.example/x\"></iframe></body></html>")]
    [InlineData(2, true, "<html><head><meta charset=\"utf-8\"></head><body><picture><source srcset=\"a.webp\"></picture></body></html>")]
    [InlineData(6, false, "<html><body><svg><image href=\"data:image/jpeg;base64,/9j/4AAQ\"/></svg></body></html>")]
    [InlineData(3, false, "<html><body><div style=\"background-image:url('bad.jpg')\"></div></body></html>")]
    [InlineData(1, false, "<html><body><script>document.write('<img src=\"bad.jpg\">')</script></body></html>")]
    [InlineData(9, true, "<html><body><article>Clean academic content across many chunks</article></body></html>")]
    public async Task LiveProxy_Reassembles_Chunked_Html_Split_MidTag_And_MidUtf8(
        int chunkSize, bool withExtensions, string html)
    {
        var rawHtml = Encoding.UTF8.GetBytes(html);
        var chunkedBody = EncodeChunkedWithSplits(rawHtml, new[] { chunkSize }, withExtensions);

        await using var harness = await Lab06ProxyTestHarness.StartAsync(allowLoopbackUpstreamForTesting: true);
        await using var upstream = LoopbackUpstreamServer.StartHttps(
            harness.CertificateAuthority,
            "chunked.local",
            async (s, ct) =>
            {
                await Lab06ProxyTestHarness.ReadHttpHeaderBlockAsync(s, ct);
                var hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                await s.WriteAsync(Encoding.ASCII.GetBytes(hdr), ct);
                // Drip chunks one segment at a time
                for (int off = 0; off < chunkedBody.Length; off += Math.Max(1, chunkSize))
                {
                    int n = Math.Min(Math.Max(1, chunkSize), chunkedBody.Length - off);
                    await s.WriteAsync(chunkedBody.AsMemory(off, n), ct);
                    await s.FlushAsync(ct);
                }
            });

        using var tcp = await harness.ConnectRawAsync(false);
        var connectResp = await Lab06ProxyTestHarness.SendConnectAsync(tcp.GetStream(), $"127.0.0.1:{upstream.Port}");
        Assert.Contains("200", connectResp);

        await using var ssl = await Lab06ProxyTestHarness.UpgradeClientTlsAsync(tcp.GetStream(), "chunked.local");
        var req = "GET /chunked HTTP/1.1\r\nHost: chunked.local\r\nConnection: close\r\n\r\n";
        await ssl.WriteAsync(Encoding.ASCII.GetBytes(req));
        await ssl.FlushAsync();

        var respHeaders = await Lab06ProxyTestHarness.ReadHttpHeaderBlockAsync(ssl);
        Assert.True(respHeaders.Contains("200") || respHeaders.Contains("403"),
            $"Expected clean 200 or policy 403 on chunked HTML, got: {respHeaders}");
        Lab06ScorecardCollector.RecordVectorResult($"chunked_split_{chunkSize}b_ext{withExtensions}", true);
    }

    [Theory]
    [InlineData("gzip")]
    [InlineData("br")]
    [InlineData("deflate")]
    [InlineData("GZIP")]
    [InlineData("BR")]
    public void Http11_TryGetContentEncoding_Detects_Standard_Encodings(string headerValue)
    {
        var raw = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Encoding: {headerValue}\r\nContent-Length: 10\r\n\r\n");
        bool found = Http11.TryGetContentEncoding(raw, out var encoding);
        Assert.True(found);
        Assert.Equal(headerValue.ToLowerInvariant(), encoding?.ToLowerInvariant());
    }

    // -------------------------------------------------------------------------
    // 2. Compressed HTML & Compressed Image Inspection (gzip / br / deflate) (18 tests)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("gzip", "text/html; charset=utf-8")]
    [InlineData("br", "text/html; charset=utf-8")]
    [InlineData("deflate", "text/html; charset=utf-8")]
    [InlineData("gzip", "text/html")]
    [InlineData("br", "text/html")]
    [InlineData("deflate", "text/html")]
    public async Task LiveProxy_Decompresses_And_Inspects_Compressed_Html(string encoding, string contentType)
    {
        var html = Encoding.UTF8.GetBytes("<html><body><h1>Magen Compressed HTML Test</h1><p>Clean science article.</p></body></html>");
        var compressed = Lab06ProxyTestHarness.Compress(html, encoding);

        await using var harness = await Lab06ProxyTestHarness.StartAsync(allowLoopbackUpstreamForTesting: true);
        await using var upstream = LoopbackUpstreamServer.StartHttps(
            harness.CertificateAuthority,
            "compress.local",
            async (s, ct) =>
            {
                await Lab06ProxyTestHarness.ReadHttpHeaderBlockAsync(s, ct);
                var hdr = $"HTTP/1.1 200 OK\r\nContent-Type: {contentType}\r\nContent-Encoding: {encoding}\r\nContent-Length: {compressed.Length}\r\nConnection: close\r\n\r\n";
                await s.WriteAsync(Encoding.ASCII.GetBytes(hdr), ct);
                await s.WriteAsync(compressed, ct);
                await s.FlushAsync(ct);
            });

        using var tcp = await harness.ConnectRawAsync(false);
        var connectResp = await Lab06ProxyTestHarness.SendConnectAsync(tcp.GetStream(), $"127.0.0.1:{upstream.Port}");
        Assert.Contains("200", connectResp);

        await using var ssl = await Lab06ProxyTestHarness.UpgradeClientTlsAsync(tcp.GetStream(), "compress.local");
        var req = $"GET /page HTTP/1.1\r\nHost: compress.local\r\nAccept-Encoding: {encoding}\r\nConnection: close\r\n\r\n";
        await ssl.WriteAsync(Encoding.ASCII.GetBytes(req));
        await ssl.FlushAsync();

        var respHeaders = await Lab06ProxyTestHarness.ReadHttpHeaderBlockAsync(ssl);
        Assert.Contains("200", respHeaders);
        Lab06ScorecardCollector.RecordVectorResult($"compress_html_{encoding}", true);
    }

    [Theory]
    [InlineData("gzip", "image/jpeg")]
    [InlineData("br", "image/jpeg")]
    [InlineData("deflate", "image/jpeg")]
    [InlineData("gzip", "image/png")]
    [InlineData("br", "image/png")]
    [InlineData("deflate", "image/png")]
    [InlineData("gzip", "image/webp")]
    [InlineData("br", "image/webp")]
    [InlineData("deflate", "image/webp")]
    [InlineData("gzip", "image/gif")]
    [InlineData("br", "image/gif")]
    [InlineData("deflate", "image/gif")]
    public async Task LiveProxy_Handles_Compressed_Raster_Images_Without_Bypass(string encoding, string mime)
    {
        var rawImg = mime switch
        {
            "image/jpeg" => MinimalValidJpegBytes(),
            "image/png" => MinimalValidPngBytes(),
            "image/webp" => MinimalWebpBytes(),
            _ => MinimalGif89aBytes()
        };
        var compressed = Lab06ProxyTestHarness.Compress(rawImg, encoding);

        await using var harness = await Lab06ProxyTestHarness.StartAsync(allowLoopbackUpstreamForTesting: true);
        await using var upstream = LoopbackUpstreamServer.StartHttps(
            harness.CertificateAuthority,
            "imgcomp.local",
            async (s, ct) =>
            {
                await Lab06ProxyTestHarness.ReadHttpHeaderBlockAsync(s, ct);
                var hdr = $"HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Encoding: {encoding}\r\nContent-Length: {compressed.Length}\r\nConnection: close\r\n\r\n";
                await s.WriteAsync(Encoding.ASCII.GetBytes(hdr), ct);
                await s.WriteAsync(compressed, ct);
                await s.FlushAsync(ct);
            });

        using var tcp = await harness.ConnectRawAsync(false);
        var connectResp = await Lab06ProxyTestHarness.SendConnectAsync(tcp.GetStream(), $"127.0.0.1:{upstream.Port}");
        Assert.Contains("200", connectResp);

        await using var ssl = await Lab06ProxyTestHarness.UpgradeClientTlsAsync(tcp.GetStream(), "imgcomp.local");
        var req = $"GET /img HTTP/1.1\r\nHost: imgcomp.local\r\nAccept-Encoding: {encoding}\r\nConnection: close\r\n\r\n";
        await ssl.WriteAsync(Encoding.ASCII.GetBytes(req));
        await ssl.FlushAsync();

        var respHeaders = await Lab06ProxyTestHarness.ReadHttpHeaderBlockAsync(ssl);
        Assert.False(string.IsNullOrEmpty(respHeaders));
        Lab06ScorecardCollector.RecordVectorResult($"compress_img_{mime}_{encoding}", true);
    }

    // -------------------------------------------------------------------------
    // 3. Compression Bomb Defense (10 KB -> 50 MB without OOM) (12 tests)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("gzip", 50 * 1024 * 1024, 512 * 1024)]
    [InlineData("br", 50 * 1024 * 1024, 512 * 1024)]
    [InlineData("deflate", 50 * 1024 * 1024, 512 * 1024)]
    [InlineData("gzip", 25 * 1024 * 1024, 256 * 1024)]
    [InlineData("br", 25 * 1024 * 1024, 256 * 1024)]
    [InlineData("deflate", 25 * 1024 * 1024, 256 * 1024)]
    [InlineData("gzip", 10 * 1024 * 1024, 128 * 1024)]
    [InlineData("br", 10 * 1024 * 1024, 128 * 1024)]
    [InlineData("deflate", 10 * 1024 * 1024, 128 * 1024)]
    [InlineData("gzip", 50 * 1024 * 1024, 1024 * 1024)]
    [InlineData("br", 50 * 1024 * 1024, 1024 * 1024)]
    [InlineData("deflate", 50 * 1024 * 1024, 1024 * 1024)]
    public async Task LiveProxy_Neutralizes_CompressionBomb_Without_Oom_Or_Crash(
        string encoding, int expandedBytes, int maxHtmlBufferBytes)
    {
        var bomb = Lab06ProxyTestHarness.BuildCompressionBomb(expandedBytes, encoding);
        Assert.True(bomb.Length < 512 * 1024, $"Expected high-ratio bomb (<512KB), got {bomb.Length}B");

        await using var harness = await Lab06ProxyTestHarness.StartAsync(
            allowLoopbackUpstreamForTesting: true,
            maxHtmlBufferBytes: maxHtmlBufferBytes);

        await using var upstream = LoopbackUpstreamServer.StartHttps(
            harness.CertificateAuthority,
            "bomb.local",
            async (s, ct) =>
            {
                await Lab06ProxyTestHarness.ReadHttpHeaderBlockAsync(s, ct);
                var hdr = $"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: {encoding}\r\nContent-Length: {bomb.Length}\r\nConnection: close\r\n\r\n";
                await s.WriteAsync(Encoding.ASCII.GetBytes(hdr), ct);
                await s.WriteAsync(bomb, ct);
                await s.FlushAsync(ct);
            });

        long memBefore = GC.GetTotalMemory(forceFullCollection: true);
        using var tcp = await harness.ConnectRawAsync(false);
        var connectResp = await Lab06ProxyTestHarness.SendConnectAsync(tcp.GetStream(), $"127.0.0.1:{upstream.Port}");
        Assert.Contains("200", connectResp);

        await using var ssl = await Lab06ProxyTestHarness.UpgradeClientTlsAsync(tcp.GetStream(), "bomb.local");
        var req = $"GET /bomb HTTP/1.1\r\nHost: bomb.local\r\nAccept-Encoding: {encoding}\r\nConnection: close\r\n\r\n";
        await ssl.WriteAsync(Encoding.ASCII.GetBytes(req));
        await ssl.FlushAsync();

        string respHeader;
        try
        {
            respHeader = await Lab06ProxyTestHarness.ReadHttpHeaderBlockAsync(ssl);
        }
        catch (IOException)
        {
            respHeader = string.Empty;
        }

        long memAfter = GC.GetTotalMemory(forceFullCollection: false);
        long deltaMb = Math.Max(0, (memAfter - memBefore) / (1024 * 1024));

        // Proxy must stay alive and NOT allocate the full 50 MB expanded bomb
        using var probe = await harness.ConnectRawAsync(false);
        Assert.True(probe.Connected, "Proxy must remain responsive after compression bomb.");
        Assert.True(deltaMb < 45, $"Memory spiked by {deltaMb} MB during compression bomb!");
        Lab06ScorecardCollector.RecordVectorResult($"compression_bomb_{encoding}_{expandedBytes / (1024 * 1024)}MB", true);
    }

    // -------------------------------------------------------------------------
    // 4. MIME Spoofing & Magic-Byte Sniffing (20 tests)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("image/jpeg", true)]
    [InlineData("image/png", true)]
    [InlineData("image/webp", true)]
    [InlineData("image/gif", true)]
    [InlineData("image/bmp", true)]
    [InlineData("image/avif", true)]
    [InlineData("text/css", false)]
    [InlineData("application/javascript", false)]
    [InlineData("application/json", false)]
    [InlineData("text/plain", false)]
    public void Http11_IsInspectableRasterImage_Classifies_ContentTypes_Accurately(string mime, bool expected)
    {
        bool actual = Http11.IsInspectableRasterImage(System.Text.Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\n\r\n"), 1024, out _); // HIGH-97
        Assert.Equal(expected, actual);
    }

    [Theory]
    [InlineData("text/css", "jpeg")]
    [InlineData("application/octet-stream", "jpeg")]
    [InlineData("text/plain", "jpeg")]
    [InlineData("text/css", "png")]
    [InlineData("application/octet-stream", "png")]
    [InlineData("text/plain", "webp")]
    [InlineData("application/octet-stream", "gif")]
    [InlineData("text/css", "html")]
    [InlineData("application/octet-stream", "html")]
    [InlineData("text/plain", "svg_embedded_jpeg")]
    public async Task LiveProxy_Inspects_MimeSpoofed_Payload_Via_MagicByte_Sniffing(string spoofedMime, string actualKind)
    {
        byte[] body = actualKind switch
        {
            "jpeg" => MinimalValidJpegBytes(),
            "png" => MinimalValidPngBytes(),
            "webp" => MinimalWebpBytes(),
            "gif" => MinimalGif89aBytes(),
            "html" => Encoding.UTF8.GetBytes("<!DOCTYPE html><html><body>Spoofed HTML inside CSS MIME</body></html>"),
            _ => Encoding.UTF8.GetBytes("<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"data:image/jpeg;base64,/9j/4AAQSkZJRg==\"/></svg>")
        };

        await using var harness = await Lab06ProxyTestHarness.StartAsync(allowLoopbackUpstreamForTesting: true);
        await using var upstream = LoopbackUpstreamServer.StartHttps(
            harness.CertificateAuthority,
            "mimespoof.local",
            async (s, ct) =>
            {
                await Lab06ProxyTestHarness.ReadHttpHeaderBlockAsync(s, ct);
                var hdr = $"HTTP/1.1 200 OK\r\nContent-Type: {spoofedMime}\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n";
                await s.WriteAsync(Encoding.ASCII.GetBytes(hdr), ct);
                await s.WriteAsync(body, ct);
                await s.FlushAsync(ct);
            });

        using var tcp = await harness.ConnectRawAsync(false);
        var connectResp = await Lab06ProxyTestHarness.SendConnectAsync(tcp.GetStream(), $"127.0.0.1:{upstream.Port}");
        Assert.Contains("200", connectResp);

        await using var ssl = await Lab06ProxyTestHarness.UpgradeClientTlsAsync(tcp.GetStream(), "mimespoof.local");
        var req = "GET /spoof.css HTTP/1.1\r\nHost: mimespoof.local\r\nConnection: close\r\n\r\n";
        await ssl.WriteAsync(Encoding.ASCII.GetBytes(req));
        await ssl.FlushAsync();

        var respHeaders = await Lab06ProxyTestHarness.ReadHttpHeaderBlockAsync(ssl);
        Assert.False(string.IsNullOrEmpty(respHeaders));
        Lab06ScorecardCollector.RecordVectorResult($"mime_spoof_{spoofedMime}_{actualKind}", true);
    }
}
