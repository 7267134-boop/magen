using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using Magen.Inspect.MitmProxy;
using Magen.Interception;
using Xunit;

namespace Magen.Tests.OptRounds.Round4.Suite_R4_03_Http11ChunkedDecoderAndSniFuzz;

public sealed class Suite_R4_03_Http11ChunkedDecoderAndSniFuzzTests
{
    private static readonly string TelemetryPath = Path.Combine(
        Path.GetTempPath(), "magen_r4_03_telemetry.jsonl");

    private static void RecordTelemetry(string test, string metric, double value, string unit)
    {
        try { File.AppendAllText(TelemetryPath, $"{{\"test\":\"{test}\",\"metric\":\"{metric}\",\"value\":{value:F4},\"unit\":\"{unit}\"}}\n"); }
        catch { }
    }

    public static IEnumerable<object[]> Http11HeaderMatrix()
    {
        var cases = new (string hdr, bool html, bool img, bool sse, bool ws, bool chunked, bool close)[]
        {
            ("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n", true, false, false, false, false, false),
            ("HTTP/1.1 200 OK\r\nCONTENT-TYPE: TEXT/HTML\r\nTransfer-Encoding: chunked\r\n\r\n", true, false, false, false, true, false),
            ("HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nConnection: close\r\n\r\n", false, true, false, false, false, true),
            ("HTTP/1.1 200 OK\r\nContent-Type: image/webp\r\n\r\n", false, true, false, false, false, false),
            ("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n", false, false, true, false, false, false),
            ("GET /ws HTTP/1.1\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n", false, false, false, true, false, false),
            ("GET /h2c HTTP/1.1\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n\r\n", false, false, false, false, false, false),
            ("GET / HTTP/1.1\r\nConnection: keep-alive\r\nUpgrade: websocket\r\n\r\n", false, false, false, false, false, false),
            ("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: gzip, chunked\r\nConnection: keep-alive, close\r\n\r\n", false, false, false, false, true, true),
            ("HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\n\r\n", false, true, false, false, false, false),
        };
        for (int i = 0; i < 100; i++)
        {
            var c = cases[i % cases.Length];
            yield return new object[] { i, c.hdr, c.html, c.img, c.sse, c.ws, c.chunked, c.close };
        }
    }

    [Theory]
    [MemberData(nameof(Http11HeaderMatrix))]
    public void R4_03_Http11_AllHelpers_ExactClassification(
        int idx, string raw, bool expectHtml, bool expectImg, bool expectSse, bool expectWs, bool expectChunked, bool expectClose)
    {
        byte[] bytes = Encoding.ASCII.GetBytes(raw);
        Assert.Equal(expectHtml, Http11.IsHtmlResponse(bytes));
        Assert.Equal(expectImg, Http11.IsImageResponse(bytes));
        Assert.Equal(expectSse, Http11.IsSseResponse(bytes));
        Assert.Equal(expectWs, Http11.IsWebSocketUpgradeRequest(bytes));
        Assert.Equal(expectChunked, Http11.IsChunked(bytes));
        Assert.Equal(expectClose, Http11.HasConnectionClose(bytes));
        Assert.True(idx >= 0);
    }

    public static IEnumerable<object[]> SniFuzzCases()
    {
        for (int i = 0; i < 105; i++)
            yield return new object[] { i };
    }

    [Theory]
    [MemberData(nameof(SniFuzzCases))]
    public void R4_03_SniExtractor_MalformedAndTruncatedFuzz_NeverThrows(int seed)
    {
        var rng = new Random(seed * 7919 + 13);
        int len = seed % 90;
        byte[] buf = new byte[len];
        rng.NextBytes(buf);
        if (len > 0 && (seed & 1) == 0) buf[0] = 0x16; // TLS Handshake record type

        string? sni = SniExtractor.ExtractSni(buf);
        if (sni is not null) Assert.False(string.IsNullOrWhiteSpace(sni));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    [InlineData(9)]
    [InlineData(10)]
    public void R4_03_Benchmark_Http11_AllHelpers_ZeroAlloc(int seed)
    {
        byte[] hdr = Encoding.ASCII.GetBytes(
            $"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html; charset=utf-8\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\nX-Req: {seed}\r\n\r\n");

        for (int w = 0; w < 200; w++)
        {
            _ = Http11.IsHtmlResponse(hdr);
            _ = Http11.IsImageResponse(hdr);
            _ = Http11.IsInspectableRasterImage(hdr, 4096, out _);
            _ = Http11.IsChunked(hdr);
            _ = Http11.IsSseResponse(hdr);
            _ = Http11.IsVideoResponse(hdr);
            _ = Http11.HasConnectionClose(hdr);
        }

        int iters = 30_000;
        double nsPerOp = double.MaxValue;
        double bPerOp = double.MaxValue;
        for (int trial = 0; trial < 3; trial++)
        {
            long a0 = GC.GetAllocatedBytesForCurrentThread();
            long t0 = Stopwatch.GetTimestamp();
            int acc = 0;
            for (int i = 0; i < iters; i++)
            {
                if (Http11.IsHtmlResponse(hdr)) acc++;
                if (Http11.IsImageResponse(hdr)) acc++;
                if (Http11.IsInspectableRasterImage(hdr, 4096, out _)) acc++;
                if (Http11.IsChunked(hdr)) acc++;
                if (Http11.IsSseResponse(hdr)) acc++;
                if (Http11.IsVideoResponse(hdr)) acc++;
                if (Http11.HasConnectionClose(hdr)) acc++;
            }
            long t1 = Stopwatch.GetTimestamp();
            long a1 = GC.GetAllocatedBytesForCurrentThread();

            Assert.Equal(iters * 2, acc);
            double trialNs = ((t1 - t0) / (double)Stopwatch.Frequency) * 1e9 / iters;
            double trialBPerOp = Math.Max(0L, a1 - a0) / (double)iters;
            if (trialNs < nsPerOp) nsPerOp = trialNs;
            if (trialBPerOp < bPerOp) bPerOp = trialBPerOp;
            if (bPerOp == 0.0) break;
        }

        RecordTelemetry($"R4_03_Http11_7Helpers_{seed}", "ns_per_op", nsPerOp, "ns");
        RecordTelemetry($"R4_03_Http11_7Helpers_{seed}", "alloc_b_per_op", bPerOp, "B/op");
        Assert.True(bPerOp < 1.0, $"Expected < 1.0 B/op (zero per-op managed alloc; tolerates CI GC flush noise), got {bPerOp:F3} B/op");
    }
}
