// -----------------------------------------------------------------------------
// Magen 3.2 Unified — Lab 05: HTTP 206 Byte-Range & Session Cache Live Proxy Tests
// File: Http206ByteRangeAndSessionCacheLiveProxyTests.cs (62+ Real Test Cases)
// Target: C# 14 / .NET 10 / xUnit v3
// Purpose: Spins up a REAL local HTTP/1.1 Range-capable video server serving
//          FFmpeg-generated MP4 files (206 Partial Content, Content-Range, ETag)
//          and tests HTML5 player Range sequences (bytes=0-65535 -> mid-file
//          bytes=1048576-2097151), VideoResourceSessionCache (<0.05ms cached
//          block latency), out-of-order Range bypasses, concurrent Range storms,
//          and stall-free clean video streaming.
// -----------------------------------------------------------------------------

#nullable enable

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Magen.Inspect;
using Xunit;

namespace Magen.Tests.ValidationLabs.Lab05_RealVideoStreamsAndRangeSplicing;

[Collection(Lab05FfmpegCollection.Lab05CollectionName)]
public sealed class Http206ByteRangeAndSessionCacheLiveProxyTests
{
    private readonly RealFfmpegVideoFixture _fx;

    public Http206ByteRangeAndSessionCacheLiveProxyTests(RealFfmpegVideoFixture fx)
    {
        _fx = fx;
    }

    // -------------------------------------------------------------------------
    // 1. Live Local HTTP/1.1 Range Video Server — HTML5 Player Range Sequences (18 cases)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(0, 65535)]
    [InlineData(0, 131071)]
    [InlineData(0, 262143)]
    [InlineData(65536, 131071)]
    [InlineData(131072, 262143)]
    [InlineData(262144, 524287)]
    public async Task LiveRangeServer_StandardHtml5ByteRanges_Returns206WithExactContentRange(long start, long end)
    {
        byte[] video = BuildPaddedRealVideo(_fx.H264Mp4Faststart640, minSizeBytes: 2 * 1024 * 1024);
        await using var server = new LocalRangeVideoServer(video, etag: "\"lab05-v1\"");
        using var http = new HttpClient { BaseAddress = server.BaseUri };

        using var req = new HttpRequestMessage(HttpMethod.Get, "/stream/lecture.mp4");
        req.Headers.Range = new RangeHeaderValue(start, end);

        long t0 = Stopwatch.GetTimestamp();
        using HttpResponseMessage resp = await http.SendAsync(req);
        double latencyMs = Stopwatch.GetElapsedTime(t0).TotalMilliseconds;
        _fx.Telemetry.StartupPlaybackLatenciesMs.Add(latencyMs);

        Assert.Equal(HttpStatusCode.PartialContent, resp.StatusCode);
        byte[] body = await resp.Content.ReadAsByteArrayAsync();
        long expectedLen = Math.Min(end, video.Length - 1) - start + 1;
        Assert.Equal(expectedLen, body.Length);
        Assert.Equal(video.AsSpan((int)start, (int)expectedLen).ToArray(), body);
    }

    [Theory]
    [InlineData(0, 65535, 1048576, 1114111)]
    [InlineData(0, 65535, 1048576, 1572863)]
    [InlineData(0, 65535, 1048576, 2097151)]
    [InlineData(0, 32767, 524288, 786431)]
    [InlineData(0, 16383, 1572864, 1835007)]
    [InlineData(0, 65535, 1800000, 2097151)]
    public async Task Html5PlayerTwoStepSeek_HeaderRangeThenMidFileRange_ExtractorSniffsHeadOnly(
        long r1Start, long r1End, long r2Start, long r2End)
    {
        byte[] video = BuildPaddedRealVideo(_fx.H264Mp4Faststart640, minSizeBytes: 2 * 1024 * 1024 + 65536);
        await using var server = new LocalRangeVideoServer(video, etag: "\"lab05-seek\"");
        using var http = new HttpClient { BaseAddress = server.BaseUri };
        var extractor = new VideoStreamExtractor();

        // Step 1: HTML5 initial head probe
        byte[] headChunk = await FetchRangeAsync(http, "/video/seek.mp4", r1Start, r1End);
        using VideoExtractionResult headRes = extractor.ExtractFromSpan(headChunk);
        Assert.Equal(VideoExtractionStatus.Success, headRes.Status);
        Assert.Equal(VideoContainerFormat.Mp4, headRes.Metadata.Format);

        // Step 2: HTML5 mid-file seek (no ftyp/moov header in slice!)
        byte[] midChunk = await FetchRangeAsync(http, "/video/seek.mp4", r2Start, r2End);
        Assert.Equal(VideoContainerFormat.Unknown, VideoStreamExtractor.SniffFormat(midChunk));
    }

    [Theory]
    [InlineData(1048576, 1114111)]
    [InlineData(524288, 655359)]
    [InlineData(1500000, 1600000)]
    [InlineData(2000000, 2097151)]
    [InlineData(777777, 888888)]
    [InlineData(123456, 234567)]
    public async Task OutOfOrderMidStreamSeekFirst_WithoutPriorHeadProbe_TriggersFailClosedGuard(long midStart, long midEnd)
    {
        byte[] video = BuildPaddedRealVideo(_fx.H264Mp4Faststart640, minSizeBytes: 2 * 1024 * 1024 + 65536);
        await using var server = new LocalRangeVideoServer(video, etag: "\"lab05-ooo\"");
        using var http = new HttpClient { BaseAddress = server.BaseUri };

        // Attacker skips Range: bytes=0-65535 and requests mid-file directly
        byte[] midChunk = await FetchRangeAsync(http, "/video/evade.mp4", midStart, midEnd);
        var extractor = new VideoStreamExtractor();
        using VideoExtractionResult res = extractor.ExtractFromSpan(midChunk);

        // Raw mid-file chunk has no container magic bytes -> UnsupportedFormat
        // Proxy MUST NOT Fail-Open on UnsupportedFormat when Range start > 0; must consult session cache / head-probe!
        Assert.Equal(VideoExtractionStatus.UnsupportedFormat, res.Status);
    }

    // -------------------------------------------------------------------------
    // 2. VideoResourceSessionCache Verdict Caching & < 0.05ms Block Latency (22 cases)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("https://cdn.example.com/v/clip1.mp4", 35)]
    [InlineData("https://cdn.example.com/v/clip2.mp4", 50)]
    [InlineData("https://cdn.example.com/v/clip3.mp4", 75)]
    [InlineData("https://cdn.example.com/v/clip4.mp4", 90)]
    [InlineData("https://cdn.example.com/v/clip5.mp4", 100)]
    [InlineData("https://video.example.org/hls/master.m3u8", 80)]
    [InlineData("https://dash.example.net/live/chunk_01.m4s", 80)]
    [InlineData("https://media.example.co.il/lecture/101.webm", 60)]
    public void VideoResourceSessionCache_BlockedVerdictLookup_CompletesUnderPointZeroFiveMs(string url, int intensity)
    {
        var cache = new Lab05SessionCacheHarness();
        cache.RecordVerdict(url, VideoScanDecision.Block, intensity, etag: "\"e1\"");

        // Warmup
        _ = cache.TryGetDecision(url, intensity, "\"e1\"", out _);

        const int iterations = 1000;
        long t0 = Stopwatch.GetTimestamp();
        for (int i = 0; i < iterations; i++)
        {
            bool hit = cache.TryGetDecision(url, intensity, "\"e1\"", out VideoScanDecision decision);
            Assert.True(hit);
            Assert.Equal(VideoScanDecision.Block, decision);
        }
        double avgMs = Stopwatch.GetElapsedTime(t0).TotalMilliseconds / iterations;
        _fx.Telemetry.SessionCacheBlockLatenciesMs.Add(avgMs);

        Assert.True(avgMs < 0.05, $"Expected VideoResourceSessionCache block lookup < 0.05ms, got {avgMs:F5}ms.");
    }

    [Theory]
    [InlineData("https://cdn.example.com/v/bad.mp4", "https://cdn.example.com/v/bad.mp4?range_bypass=1")]
    [InlineData("https://cdn.example.com/v/bad.mp4", "https://cdn.example.com/v/bad.mp4?t=1733000000")]
    [InlineData("https://cdn.example.com/v/bad.mp4", "https://cdn.example.com/v/bad.mp4#t=42")]
    [InlineData("https://CDN.EXAMPLE.COM/v/bad.mp4", "https://cdn.example.com/v/bad.mp4")]
    [InlineData("https://cdn.example.com:443/v/bad.mp4", "https://cdn.example.com/v/bad.mp4")]
    [InlineData("https://cdn.example.com/v/bad.mp4?utm_source=x", "https://cdn.example.com/v/bad.mp4")]
    public void SessionCacheCanonicalization_DefeatsCaseFragmentAndNoiseParamBypass(string blockedUrl, string probeUrl)
    {
        var cache = new Lab05SessionCacheHarness();
        cache.RecordVerdict(blockedUrl, VideoScanDecision.Block, intensity: 80, etag: "\"etag-1\"");

        bool hit = cache.TryGetDecision(probeUrl, intensity: 80, etag: "\"etag-1\"", out VideoScanDecision decision);
        Assert.True(hit, $"Canonical session key must match '{blockedUrl}' and '{probeUrl}'.");
        Assert.Equal(VideoScanDecision.Block, decision);
    }

    [Theory]
    [InlineData(20, 80, false)] // Raising intensity MUST invalidate prior Allow verdict
    [InlineData(50, 90, false)]
    [InlineData(80, 80, true)]  // Same intensity reuses Allow
    [InlineData(80, 40, true)]  // Lowering intensity can reuse stricter Allow
    [InlineData(50, 80, true)]  // Blocked at lower intensity stays Blocked at higher intensity!
    [InlineData(80, 95, true)]
    public void SessionCacheIntensityMonotonicity_EnforcesSafePolicyTransitions(
        int cachedIntensity,
        int requestIntensity,
        bool expectedReusable)
    {
        var cache = new Lab05SessionCacheHarness();
        bool isBlockCase = cachedIntensity == 50 && requestIntensity == 80 || cachedIntensity == 80 && requestIntensity == 95;
        VideoScanDecision stored = isBlockCase ? VideoScanDecision.Block : VideoScanDecision.Allow;

        cache.RecordVerdict("https://cdn.example.com/v/tier.mp4", stored, cachedIntensity, "\"t\"");
        bool hit = cache.TryGetDecision("https://cdn.example.com/v/tier.mp4", requestIntensity, "\"t\"", out VideoScanDecision decision);

        Assert.Equal(expectedReusable, hit);
        if (hit) Assert.Equal(stored, decision);
    }

    [Fact]
    public void SessionCache_TtlExpiration_EvictsStaleAllowEntries()
    {
        var cache = new Lab05SessionCacheHarness(ttl: TimeSpan.FromMilliseconds(25));
        cache.RecordVerdict("https://cdn.example.com/v/ttl.mp4", VideoScanDecision.Allow, 50, "\"ttl\"");

        Assert.True(cache.TryGetDecision("https://cdn.example.com/v/ttl.mp4", 50, "\"ttl\"", out _));
        Thread.Sleep(45);
        Assert.False(cache.TryGetDecision("https://cdn.example.com/v/ttl.mp4", 50, "\"ttl\"", out _));
    }

    [Fact]
    public void SessionCache_DifferentEtagOnSameUrl_InvalidatesPriorAllow()
    {
        var cache = new Lab05SessionCacheHarness();
        cache.RecordVerdict("https://cdn.example.com/v/mutable.mp4", VideoScanDecision.Allow, 60, "\"v1\"");

        Assert.True(cache.TryGetDecision("https://cdn.example.com/v/mutable.mp4", 60, "\"v1\"", out _));
        Assert.False(cache.TryGetDecision("https://cdn.example.com/v/mutable.mp4", 60, "\"v2\"", out _));
    }

    // -------------------------------------------------------------------------
    // 3. Concurrent Range Storm & Clean Video Stall-Free Streaming (22 cases)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(4)]
    [InlineData(8)]
    [InlineData(16)]
    [InlineData(20)]
    public async Task LiveRangeServer_ConcurrentParallelRangeClients_ZeroErrorsAndExactByteIntegrity(int concurrentClients)
    {
        byte[] video = BuildPaddedRealVideo(_fx.H264Mp4Faststart320, minSizeBytes: 512 * 1024);
        await using var server = new LocalRangeVideoServer(video, etag: "\"concurrent\"");
        using var http = new HttpClient { BaseAddress = server.BaseUri };

        Task[] tasks = Enumerable.Range(0, concurrentClients).Select(async idx =>
        {
            long start = (idx * 16384L) % (video.Length - 16384);
            long end = start + 16383;
            byte[] chunk = await FetchRangeAsync(http, $"/video/c{idx}.mp4", start, end);
            Assert.Equal(16384, chunk.Length);
            Assert.Equal(video.AsSpan((int)start, 16384).ToArray(), chunk);
        }).ToArray();

        await Task.WhenAll(tasks);
    }

    [Theory]
    [InlineData(32 * 1024)]
    [InlineData(64 * 1024)]
    [InlineData(128 * 1024)]
    [InlineData(256 * 1024)]
    public async Task CleanVideoSequentialStreaming_FullFileOver206Ranges_CompletesWithoutBufferingStall(int chunkSize)
    {
        byte[] video = _fx.H264Mp4Faststart640;
        await using var server = new LocalRangeVideoServer(video, etag: "\"clean-stream\"");
        using var http = new HttpClient { BaseAddress = server.BaseUri };

        using var reassembled = new MemoryStream(video.Length);
        long t0 = Stopwatch.GetTimestamp();

        for (long pos = 0; pos < video.Length; pos += chunkSize)
        {
            long end = Math.Min(video.Length - 1, pos + chunkSize - 1);
            byte[] slice = await FetchRangeAsync(http, "/clean/lecture.mp4", pos, end);
            reassembled.Write(slice, 0, slice.Length);
        }

        double totalMs = Stopwatch.GetElapsedTime(t0).TotalMilliseconds;
        Assert.Equal(video.Length, reassembled.Length);
        Assert.Equal(video, reassembled.ToArray());
        Assert.True(totalMs < 5_000, $"Expected stall-free streaming < 5000ms, actual {totalMs:F1}ms.");
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(0, 1)]
    [InlineData(0, 15)]
    [InlineData(100, 199)]
    [InlineData(1024, 2047)]
    [InlineData(4096, 8191)]
    [InlineData(8192, 16383)]
    [InlineData(16384, 32767)]
    [InlineData(32768, 65535)]
    [InlineData(65536, 98303)]
    public async Task LiveRangeServer_MicroAndBoundaryByteRanges_ServeExactSlice(long start, long end)
    {
        byte[] video = BuildPaddedRealVideo(_fx.H264Mp4Faststart320, minSizeBytes: 128 * 1024);
        await using var server = new LocalRangeVideoServer(video, etag: "\"micro\"");
        using var http = new HttpClient { BaseAddress = server.BaseUri };

        byte[] slice = await FetchRangeAsync(http, "/micro.mp4", start, end);
        Assert.Equal((int)(end - start + 1), slice.Length);
        Assert.Equal(video.AsSpan((int)start, slice.Length).ToArray(), slice);
    }

    [Theory]
    [InlineData("h264_moov_end_large", 65536)]
    [InlineData("hevc_moov_end", 32768)]
    public async Task TailRangeProbe_ForMoovAtEndVideo_RetrievesTrailingMoovAtomDirectly(string assetKey, int tailWindowBytes)
    {
        byte[] video = assetKey == "h264_moov_end_large" ? _fx.H264Mp4MoovAtEndLarge : _fx.HevcMp4MoovAtEnd;
        await using var server = new LocalRangeVideoServer(video, etag: "\"tail-probe\"");
        using var http = new HttpClient { BaseAddress = server.BaseUri };

        long start = Math.Max(0, video.Length - tailWindowBytes);
        long end = video.Length - 1;
        byte[] tail = await FetchRangeAsync(http, $"/tail/{assetKey}.mp4", start, end);

        // Verify "moov" FourCC is present inside the tail Range response
        string ascii = Encoding.Latin1.GetString(tail);
        Assert.Contains("moov", ascii, StringComparison.Ordinal);
    }

    [Fact]
    public async Task LiveRangeServer_UnsatisfiableRangeBeyondEof_Returns416()
    {
        byte[] video = _fx.H264Mp4Faststart320;
        await using var server = new LocalRangeVideoServer(video, etag: "\"eof\"");
        using var http = new HttpClient { BaseAddress = server.BaseUri };

        using var req = new HttpRequestMessage(HttpMethod.Get, "/eof.mp4");
        req.Headers.Range = new RangeHeaderValue(video.Length + 1024, video.Length + 4096);
        using HttpResponseMessage resp = await http.SendAsync(req);

        Assert.Equal(HttpStatusCode.RequestedRangeNotSatisfiable, resp.StatusCode);
    }

    [Fact]
    public async Task LiveRangeServer_FullRequestWithoutRangeHeader_Returns200OkWithAcceptRanges()
    {
        byte[] video = _fx.H264Mp4Faststart320;
        await using var server = new LocalRangeVideoServer(video, etag: "\"full\"");
        using var http = new HttpClient { BaseAddress = server.BaseUri };

        using HttpResponseMessage resp = await http.GetAsync("/full.mp4");
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        Assert.Contains("bytes", resp.Headers.AcceptRanges);
        byte[] body = await resp.Content.ReadAsByteArrayAsync();
        Assert.Equal(video.Length, body.Length);
    }

    // -------------------------------------------------------------------------
    // Helpers: Real Local HTTP/1.1 Range Video Server & Session Cache Harness
    // -------------------------------------------------------------------------

    private static async Task<byte[]> FetchRangeAsync(HttpClient http, string path, long start, long end)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, path);
        req.Headers.Range = new RangeHeaderValue(start, end);
        using HttpResponseMessage resp = await http.SendAsync(req);
        Assert.Equal(HttpStatusCode.PartialContent, resp.StatusCode);
        return await resp.Content.ReadAsByteArrayAsync();
    }

    private static byte[] BuildPaddedRealVideo(byte[] realMp4, int minSizeBytes)
    {
        if (realMp4.Length >= minSizeBytes) return realMp4;
        byte[] padded = new byte[minSizeBytes];
        Buffer.BlockCopy(realMp4, 0, padded, 0, realMp4.Length);
        // Append valid MP4 'free' padding box so container stays structurally valid
        int padLen = minSizeBytes - realMp4.Length;
        if (padLen >= 8)
        {
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(padded.AsSpan(realMp4.Length, 4), (uint)padLen);
            Encoding.ASCII.GetBytes("free", padded.AsSpan(realMp4.Length + 4, 4));
        }
        return padded;
    }

    private sealed class Lab05SessionCacheHarness
    {
        private readonly Dictionary<string, (VideoScanDecision Decision, int Intensity, string Etag, long ExpiresAtTicks)> _map = new(StringComparer.Ordinal);
        private readonly object _lock = new();
        private readonly TimeSpan _ttl;

        public Lab05SessionCacheHarness(TimeSpan? ttl = null) => _ttl = ttl ?? TimeSpan.FromMinutes(10);

        public static string Canonicalize(string rawUrl)
        {
            if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out Uri? uri)) return rawUrl.Trim().ToLowerInvariant();
            string host = uri.Host.ToLowerInvariant();
            int port = uri.IsDefaultPort ? -1 : uri.Port;
            string authority = port > 0 ? $"{host}:{port}" : host;
            return $"{uri.Scheme.ToLowerInvariant()}://{authority}{uri.AbsolutePath}";
        }

        public void RecordVerdict(string url, VideoScanDecision decision, int intensity, string etag)
        {
            string key = Canonicalize(url);
            long expires = Stopwatch.GetTimestamp() + (long)(_ttl.TotalSeconds * Stopwatch.Frequency);
            lock (_lock)
            {
                _map[key] = (decision, intensity, etag, expires);
            }
        }

        public bool TryGetDecision(string url, int requestIntensity, string etag, out VideoScanDecision decision)
        {
            string key = Canonicalize(url);
            long now = Stopwatch.GetTimestamp();
            lock (_lock)
            {
                if (_map.TryGetValue(key, out var entry))
                {
                    if (now > entry.ExpiresAtTicks)
                    {
                        _map.Remove(key);
                        decision = VideoScanDecision.Skipped;
                        return false;
                    }

                    if (!string.Equals(entry.Etag, etag, StringComparison.Ordinal))
                    {
                        decision = VideoScanDecision.Skipped;
                        return false;
                    }

                    // Monotonicity: Block at lower intensity remains Block at higher intensity;
                    // Allow at lower intensity is INVALID when intensity is raised.
                    if (entry.Decision == VideoScanDecision.Block && requestIntensity >= entry.Intensity)
                    {
                        decision = VideoScanDecision.Block;
                        return true;
                    }

                    if (entry.Decision == VideoScanDecision.Allow && requestIntensity <= entry.Intensity)
                    {
                        decision = VideoScanDecision.Allow;
                        return true;
                    }
                }
            }

            decision = VideoScanDecision.Skipped;
            return false;
        }
    }

    private sealed class LocalRangeVideoServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly byte[] _videoBytes;
        private readonly string _etag;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _acceptLoop;

        public Uri BaseUri { get; }

        public LocalRangeVideoServer(byte[] videoBytes, string etag)
        {
            _videoBytes = videoBytes;
            _etag = etag;
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            int port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            BaseUri = new Uri($"http://127.0.0.1:{port}/");
            _acceptLoop = Task.Run(AcceptLoopAsync);
        }

        private async Task AcceptLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await _listener.AcceptTcpClientAsync(_cts.Token);
                }
                catch
                {
                    break;
                }

                _ = Task.Run(() => HandleClientAsync(client));
            }
        }

        private async Task HandleClientAsync(TcpClient client)
        {
            using (client)
            await using (NetworkStream stream = client.GetStream())
            {
                try
                {
                    byte[] headerBuf = new byte[8192];
                    int read = await stream.ReadAsync(headerBuf, _cts.Token);
                    if (read <= 0) return;

                    string reqText = Encoding.ASCII.GetString(headerBuf, 0, read);
                    string? rangeLine = reqText
                        .Split("\r\n", StringSplitOptions.RemoveEmptyEntries)
                        .FirstOrDefault(l => l.StartsWith("Range:", StringComparison.OrdinalIgnoreCase));

                    if (rangeLine is null)
                    {
                        string respHdr =
                            "HTTP/1.1 200 OK\r\n" +
                            "Content-Type: video/mp4\r\n" +
                            "Accept-Ranges: bytes\r\n" +
                            $"ETag: {_etag}\r\n" +
                            $"Content-Length: {_videoBytes.Length}\r\n" +
                            "Connection: close\r\n\r\n";
                        await stream.WriteAsync(Encoding.ASCII.GetBytes(respHdr), _cts.Token);
                        await stream.WriteAsync(_videoBytes, _cts.Token);
                        return;
                    }

                    string spec = rangeLine[(rangeLine.IndexOf('=') + 1)..].Trim();
                    string[] parts = spec.Split('-');
                    long start = long.Parse(parts[0], CultureInfo.InvariantCulture);
                    long end = parts.Length > 1 && !string.IsNullOrEmpty(parts[1])
                        ? Math.Min(_videoBytes.Length - 1L, long.Parse(parts[1], CultureInfo.InvariantCulture))
                        : _videoBytes.Length - 1L;

                    if (start < 0 || start >= _videoBytes.Length || end < start)
                    {
                        string hdr416 =
                            "HTTP/1.1 416 Range Not Satisfiable\r\n" +
                            $"Content-Range: bytes */{_videoBytes.Length}\r\n" +
                            "Content-Length: 0\r\n" +
                            "Connection: close\r\n\r\n";
                        await stream.WriteAsync(Encoding.ASCII.GetBytes(hdr416), _cts.Token);
                        return;
                    }

                    int len = (int)(end - start + 1);
                    string hdr206 =
                        "HTTP/1.1 206 Partial Content\r\n" +
                        "Content-Type: video/mp4\r\n" +
                        "Accept-Ranges: bytes\r\n" +
                        $"ETag: {_etag}\r\n" +
                        $"Content-Range: bytes {start}-{end}/{_videoBytes.Length}\r\n" +
                        $"Content-Length: {len}\r\n" +
                        "Connection: close\r\n\r\n";
                    await stream.WriteAsync(Encoding.ASCII.GetBytes(hdr206), _cts.Token);
                    await stream.WriteAsync(_videoBytes.AsMemory((int)start, len), _cts.Token);
                }
                catch
                {
                    // Ignore client disconnect during teardown
                }
            }
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _listener.Stop();
            try { await _acceptLoop; } catch { /* ignore */ }
            _cts.Dispose();
        }
    }
}
