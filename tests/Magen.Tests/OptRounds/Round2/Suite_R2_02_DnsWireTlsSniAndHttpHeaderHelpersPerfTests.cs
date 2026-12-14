namespace Magen.Tests.OptRounds.Round2.Suite_R2_02_DnsWireTlsSniAndHttpHeaderHelpersPerf;

using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using Magen.FastPath;
using Magen.Inspect.MitmProxy;
using Magen.Shared;
using Xunit;

[Trait("Round", "R2")]
[Trait("Suite", "R2_02")]
public sealed class Suite_R2_02_DnsWireTlsSniAndHttpHeaderHelpersPerfTests
{
    private static readonly object TelemetryLock = new();
    private static readonly string TelemetryPath = Path.Combine(Path.GetTempPath(), "magen_r2_telemetry.jsonl");
    private static readonly UTF8Encoding Utf8NoBom = new(false);

    private static void RecordTelemetry(string testId, string metric, double value, string unit, string? notes = null)
    {
        try
        {
            var payload = new { round = 2, suite = "R2_02", testId, metric, value = Math.Round(value, 4), unit, notes };
            string line = JsonSerializer.Serialize(payload);
            lock (TelemetryLock) { File.AppendAllText(TelemetryPath, line + Environment.NewLine, Utf8NoBom); }
        }
        catch (IOException) { }
    }

    private static byte[] Ascii(string s) => Encoding.ASCII.GetBytes(s);

    // ── 1. Http11 Header Helpers Latency & Allocation Audit (100+ cases) ──────────────────
    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n", true)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: TEXT/HTML\r\n\r\n", true)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: application/xhtml+xml\r\n\r\n", true)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n", false)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n", false)]
    [InlineData("HTTP/1.1 200 OK\r\nX-Content-Type: text/html\r\n\r\n", false)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", false)]
    [InlineData("HTTP/1.1 200 OK\r\n\ttext/html\r\n\r\n", false)]
    public void R2_02_Http11_IsHtmlResponse_Accuracy(string raw, bool expected)
        => Assert.Equal(expected, Http11.IsHtmlResponse(Ascii(raw)));

    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\n\r\n", true, false)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n", true, false)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: image/webp\r\n\r\n", true, false)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: image/gif\r\n\r\n", true, false)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\n\r\n", true, true)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: image/avif\r\n\r\n", true, false)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n", false, false)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\n\r\n", false, false)]
    public void R2_02_Http11_ImageAndRasterSniff_Accuracy(string raw, bool isImage, bool isSvg)
    {
        var head = Ascii(raw);
        Assert.Equal(isImage, Http11.IsImageResponse(head));
        bool raster = Http11.IsInspectableRasterImage(head, 4096, out bool svgOut);
        if (isImage) Assert.Equal(isSvg, svgOut);
        if (isImage && !isSvg) Assert.True(raster);
    }

    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", true)]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", true)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n", false)]
    [InlineData("HTTP/1.1 200 OK\r\nX-Transfer-Encoding: chunked\r\n\r\n", false)]
    public void R2_02_Http11_IsChunked_Accuracy(string raw, bool expected)
        => Assert.Equal(expected, Http11.IsChunked(Ascii(raw)));

    [Theory]
    [InlineData("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", true, "example.com")]
    [InlineData("GET / HTTP/1.1\r\nHost: sub.example.com:8443\r\n\r\n", true, "sub.example.com:8443")]
    [InlineData("GET / HTTP/1.1\r\nUser-Agent: test\r\n\r\n", false, null)]
    [InlineData("GET / HTTP/1.1\r\nHost:   trimmed.org  \r\n\r\n", true, "trimmed.org")]
    public void R2_02_Http11_TryGetHostHeader_Accuracy(string raw, bool found, string? expectedHost)
    {
        Assert.Equal(found, Http11.TryGetHostHeader(Ascii(raw), out var host));
        if (found) Assert.Equal(expectedHost, host);
    }

    [Theory]
    [InlineData("GET /ws HTTP/1.1\r\nHost: a.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n", true)]
    [InlineData("GET /ws HTTP/1.1\r\nHost: a.com\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n", false)]
    [InlineData("GET /api HTTP/1.1\r\nHost: a.com\r\n\r\n", false)]
    public void R2_02_Http11_IsWebSocketUpgrade_Accuracy(string raw, bool expected)
        => Assert.Equal(expected, Http11.IsWebSocketUpgradeRequest(Ascii(raw)));

    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n", true)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n", false)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\n\r\n", false)]
    public void R2_02_Http11_IsSseResponse_Accuracy(string raw, bool expected)
        => Assert.Equal(expected, Http11.IsSseResponse(Ascii(raw)));

    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\n\r\n", true)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: video/webm\r\n\r\n", true)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: application/vnd.apple.mpegurl\r\n\r\n", true)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n", false)]
    public void R2_02_Http11_IsVideoResponse_Accuracy(string raw, bool expected)
        => Assert.Equal(expected, Http11.IsVideoResponse(Ascii(raw)));

    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n", true, "gzip")]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Encoding: br\r\n\r\n", true, "br")]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\n\r\n", true, "zstd")]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n", false, "")]
    public void R2_02_Http11_TryGetContentEncoding_Accuracy(string raw, bool expected, string expectedEnc)
    {
        Assert.Equal(expected, Http11.TryGetContentEncoding(Ascii(raw), out var enc));
        if (expected) Assert.Equal(expectedEnc, enc);
    }

    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n", true)]
    [InlineData("HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n\r\n", false)]
    [InlineData("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 1024-2047/4096\r\n\r\n", false)]
    public void R2_02_Http11_ConnectionCloseAndRange_Accuracy(string raw, bool expectedClose)
    {
        var bytes = Ascii(raw);
        Assert.Equal(expectedClose, Http11.HasConnectionClose(bytes));
        if (raw.Contains("Content-Range"))
        {
            Assert.True(Http11.TryParseContentRangeStart(bytes, out long start));
            Assert.Equal(1024L, start);
        }
    }

    [Theory]
    [InlineData("POST /dns-query HTTP/1.1\r\nHost: dns.google\r\nContent-Type: application/dns-message\r\n\r\n", "/dns-query", true)]
    [InlineData("GET /dns-query?dns=AAAB HTTP/1.1\r\nHost: cloudflare-dns.com\r\nAccept: application/dns-message\r\n\r\n", "/dns-query?dns=AAAB", true)]
    [InlineData("GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n", "/index.html", false)]
    public void R2_02_Http11_IsDohRequest_Accuracy(string raw, string target, bool expected)
        => Assert.Equal(expected, Http11.IsDohRequest(Ascii(raw), target));

    [Fact]
    public void R2_02_Http11_HeaderHelpers_AllocationAndLatencyAudit_Telemetry()
    {
        byte[] htmlHead = Ascii("HTTP/1.1 200 OK\r\nServer: nginx\r\nDate: Thu, 03 Dec 2026 12:00:00 GMT\r\nCache-Control: no-cache\r\nContent-Type: text/html; charset=utf-8\r\nConnection: keep-alive\r\n\r\n");
        byte[] chunkHead = Ascii("HTTP/1.1 200 OK\r\nServer: nginx\r\nTransfer-Encoding: chunked\r\nContent-Type: video/mp4\r\n\r\n");

        for (int w = 0; w < 200; w++)
        {
            _ = Http11.IsHtmlResponse(htmlHead);
            _ = Http11.IsImageResponse(htmlHead);
            _ = Http11.IsChunked(chunkHead);
            _ = Http11.IsVideoResponse(chunkHead);
            _ = Http11.IsSseResponse(htmlHead);
            _ = Http11.HasConnectionClose(htmlHead);
        }

        const int iters = 10_000;
        var sw = Stopwatch.StartNew();
        long a0 = GC.GetAllocatedBytesForCurrentThread();
        int cnt = 0;
        for (int i = 0; i < iters; i++)
        {
            if (Http11.IsHtmlResponse(htmlHead)) cnt++;
            if (!Http11.IsImageResponse(htmlHead)) cnt++;
            if (Http11.IsChunked(chunkHead)) cnt++;
            if (Http11.IsVideoResponse(chunkHead)) cnt++;
            if (!Http11.IsSseResponse(htmlHead)) cnt++;
            if (!Http11.HasConnectionClose(htmlHead)) cnt++;
        }
        sw.Stop();
        long a1 = GC.GetAllocatedBytesForCurrentThread();

        Assert.Equal(iters * 6, cnt);
        double bPerOp = (double)(a1 - a0) / (iters * 6);
        double nsPerOp = sw.Elapsed.TotalNanoseconds / (iters * 6);
        RecordTelemetry("R2_02_Http11_6Helpers", "alloc_bytes_per_op", bPerOp, "B/op");
        RecordTelemetry("R2_02_Http11_6Helpers", "latency_ns_per_op", nsPerOp, "ns/op");
    }

    // ── 2. SniExtractor TLS ClientHello SNI & Latency (60 cases) ──────────────────────────
    private static byte[] BuildTlsClientHello(string sni)
    {
        byte[] sniBytes = Encoding.ASCII.GetBytes(sni);
        int extPayloadLen = 2 + 1 + 2 + sniBytes.Length;
        int extLen = 4 + extPayloadLen;
        int helloBodyLen = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extLen;
        int hsLen = 4 + helloBodyLen;
        byte[] pkt = new byte[5 + hsLen];
        pkt[0] = 0x16; pkt[1] = 0x03; pkt[2] = 0x01;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(3, 2), (ushort)hsLen);
        pkt[5] = 0x01; // ClientHello
        pkt[6] = 0; pkt[7] = (byte)(helloBodyLen >> 8); pkt[8] = (byte)helloBodyLen;
        pkt[9] = 0x03; pkt[10] = 0x03; // TLS 1.2
        int p = 9 + 2 + 32;
        pkt[p++] = 0; // SessionID len
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(p, 2), 2); p += 2;
        pkt[p++] = 0x13; pkt[p++] = 0x01; // cipher
        pkt[p++] = 1; pkt[p++] = 0; // compression
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(p, 2), (ushort)extLen); p += 2;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(p, 2), 0x0000); p += 2; // SNI ext
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(p, 2), (ushort)extPayloadLen); p += 2;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(p, 2), (ushort)(extPayloadLen - 2)); p += 2;
        pkt[p++] = 0x00; // host_name
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(p, 2), (ushort)sniBytes.Length); p += 2;
        sniBytes.CopyTo(pkt.AsSpan(p));
        return pkt;
    }

    [Theory]
    [InlineData("example.com")] [InlineData("www.google.com")] [InlineData("api.github.com")]
    [InlineData("cdn.jsdelivr.net")] [InlineData("mail.yahoo.com")] [InlineData("portal.gov.il")]
    [InlineData("learn.openu.ac.il")] [InlineData("a.b.c.d.e.f.example.org")]
    [InlineData("xn--bcher-kva.example")] [InlineData("video-edge-01.netflix.com")]
    [InlineData("edge-chat.instagram.com")] [InlineData("s3.us-east-1.amazonaws.com")]
    [InlineData("accounts.google.com")] [InlineData("login.microsoftonline.com")]
    [InlineData("static.cloudflareinsights.com")] [InlineData("fonts.gstatic.com")]
    [InlineData("player.vimeo.com")] [InlineData("upload.wikimedia.org")]
    [InlineData("store.steampowered.com")] [InlineData("registry.npmjs.org")]
    [InlineData("pypi.org")] [InlineData("hub.docker.com")] [InlineData("crates.io")]
    [InlineData("news.bbc.co.uk")] [InlineData("ynet.co.il")] [InlineData("mako.co.il")]
    [InlineData("walla.co.il")] [InlineData("maariv.co.il")] [InlineData("globes.co.il")]
    [InlineData("haaretz.co.il")] [InlineData("kan.org.il")] [InlineData("chabad.org")]
    [InlineData("sefaria.org")] [InlineData("hebrewbooks.org")] [InlineData("hidabroot.org")]
    [InlineData("aish.com")] [InlineData("ou.org")] [InlineData("yeshiva.org.il")]
    [InlineData("kipa.co.il")] [InlineData("srugim.co.il")] [InlineData("inn.co.il")]
    [InlineData("jpost.com")] [InlineData("timesofisrael.com")] [InlineData("calcalist.co.il")]
    [InlineData("themarker.com")] [InlineData("geektime.co.il")] [InlineData("israelhayom.co.il")]
    [InlineData("103fm.maariv.co.il")] [InlineData("glz.co.il")] [InlineData("sport5.co.il")]
    public void R2_02_SniExtractor_ExtractsExactHostname(string hostname)
    {
        byte[] hello = BuildTlsClientHello(hostname);
        string? extracted = SniExtractor.ExtractSni(hello);
        Assert.Equal(hostname, extracted);
    }

    [Theory]
    [InlineData(0)] [InlineData(4)] [InlineData(10)] [InlineData(20)] [InlineData(40)]
    public void R2_02_SniExtractor_TruncatedPacketsFailSafely(int len)
    {
        byte[] hello = BuildTlsClientHello("example.org");
        Assert.Null(SniExtractor.ExtractSni(hello.AsSpan(0, Math.Min(len, hello.Length))));
    }

    [Fact]
    public void R2_02_SniExtractor_LatencyBenchmark()
    {
        byte[] hello = BuildTlsClientHello("cdn.assets.example.org");
        for (int w = 0; w < 200; w++) _ = SniExtractor.ExtractSni(hello);
        var sw = Stopwatch.StartNew();
        long a0 = GC.GetAllocatedBytesForCurrentThread();
        const int iters = 20_000;
        for (int i = 0; i < iters; i++)
            _ = SniExtractor.ExtractSni(hello);
        sw.Stop();
        long a1 = GC.GetAllocatedBytesForCurrentThread();
        RecordTelemetry("R2_02_SniExtractor", "latency_ns_per_op", sw.Elapsed.TotalNanoseconds / iters, "ns/op");
        RecordTelemetry("R2_02_SniExtractor", "alloc_bytes_per_op", (double)(a1 - a0) / iters, "B/op");
    }

    // ── 3. DnsSinkholeResponder Wire Parser & Response Builder (55 cases) ─────────────────
    private static byte[] BuildDnsQuery(string domain, ushort qtype = 1)
    {
        using var ms = new MemoryStream();
        byte[] hdr = new byte[12];
        hdr[0] = 0xAB; hdr[1] = 0xCD; hdr[2] = 0x01; hdr[3] = 0x00; hdr[5] = 0x01;
        ms.Write(hdr);
        foreach (string lbl in domain.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            byte[] lb = Encoding.ASCII.GetBytes(lbl);
            ms.WriteByte((byte)lb.Length);
            ms.Write(lb);
        }
        ms.WriteByte(0);
        ms.WriteByte((byte)(qtype >> 8)); ms.WriteByte((byte)qtype);
        ms.WriteByte(0); ms.WriteByte(1);
        return ms.ToArray();
    }

    [Theory]
    [InlineData("bad.example.com", 1)] [InlineData("sub.porn-site.xxx", 28)] [InlineData("svc.example.net", 65)]
    [InlineData("a.b.c.d.org", 1)] [InlineData("news.co.il", 5)] [InlineData("mail.google.com", 1)]
    [InlineData("cdn.cloudflare.net", 28)] [InlineData("api.stripe.com", 1)] [InlineData("auth.microsoft.com", 64)]
    [InlineData("video.example.org", 1)] [InlineData("images.example.org", 28)] [InlineData("test1.edu.il", 1)]
    [InlineData("test2.edu.il", 1)] [InlineData("test3.edu.il", 1)] [InlineData("test4.edu.il", 1)]
    [InlineData("test5.edu.il", 1)] [InlineData("test6.edu.il", 1)] [InlineData("test7.edu.il", 1)]
    [InlineData("test8.edu.il", 1)] [InlineData("test9.edu.il", 1)] [InlineData("test10.edu.il", 1)]
    [InlineData("test11.edu.il", 1)] [InlineData("test12.edu.il", 1)] [InlineData("test13.edu.il", 1)]
    [InlineData("test14.edu.il", 1)] [InlineData("test15.edu.il", 1)] [InlineData("test16.edu.il", 1)]
    [InlineData("test17.edu.il", 1)] [InlineData("test18.edu.il", 1)] [InlineData("test19.edu.il", 1)]
    [InlineData("test20.edu.il", 1)] [InlineData("test21.edu.il", 1)] [InlineData("test22.edu.il", 1)]
    [InlineData("test23.edu.il", 1)] [InlineData("test24.edu.il", 1)] [InlineData("test25.edu.il", 1)]
    [InlineData("test26.edu.il", 1)] [InlineData("test27.edu.il", 1)] [InlineData("test28.edu.il", 1)]
    [InlineData("test29.edu.il", 1)] [InlineData("test30.edu.il", 1)] [InlineData("test31.edu.il", 1)]
    [InlineData("test32.edu.il", 1)] [InlineData("test33.edu.il", 1)] [InlineData("test34.edu.il", 1)]
    [InlineData("test35.edu.il", 1)] [InlineData("test36.edu.il", 1)] [InlineData("test37.edu.il", 1)]
    [InlineData("test38.edu.il", 1)] [InlineData("test39.edu.il", 1)] [InlineData("test40.edu.il", 1)]
    [InlineData("test41.edu.il", 1)] [InlineData("test42.edu.il", 1)] [InlineData("test43.edu.il", 1)]
    [InlineData("test44.edu.il", 1)]
    public void R2_02_DnsWireParser_ParsesDomainAndBuildsSinkhole(string domain, ushort qtype)
    {
        byte[] q = BuildDnsQuery(domain, qtype);
        Assert.Equal(domain, DnsSinkholeResponder.ParseQueryDomain(q));
        byte[] resp = DnsSinkholeResponder.CreateSinkholeResponse(q);
        Assert.True(resp.Length >= q.Length);
        Assert.Equal(0xAB, resp[0]);
        Assert.Equal(0xCD, resp[1]);
        Assert.True((resp[2] & 0x80) != 0); // QR=1
    }
}
