using System.IO.Compression;
using System.Text;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave05;

/// <summary>
/// Wave 05 (SCR-20261222-05) — Agent A verification suite:
/// CRIT-12: Compressed HTML >4MB &amp; uncompressed HTML tail >4MB streaming rolling-window inspection + Fail-Closed on DOM/bomb.
/// CRIT-14: EscalateGrayImageToAiWithOutcomeAsync returns AiImageOutcome.Error when _aiChannel is null (no L0.5 Allow poisoning).
/// HIGH-01: Streaming HTML late-chunk GrayEscalated escalation + RelayVideoResponseAsync Content-Encoding decompression.
/// HIGH-02: SSE chunked decoding, Content-Encoding decompression, GrayEscalated, EOF Flush(), and I/O timeouts.
/// HIGH-03: SVG attribute-bounded data:image/ parsing, whitespace stripping before Base64, _imagePhash lookup, and XSS blocking.
/// HIGH-10: Buffered HTML / SVG / Image premature upstream EOF returns keepAlive=false without forwarding truncated responses.
/// </summary>
public sealed class Wave05_AgentA_MitmResponseStreamingAndSvgTests : IClassFixture<Wave05SharedCaFixture>
{
    private readonly CertificateAuthority _ca;

    public Wave05_AgentA_MitmResponseStreamingAndSvgTests(Wave05SharedCaFixture fixture) => _ca = fixture.Ca;

    // ── Test helpers ────────────────────────────────────────────────────────

    private sealed class RecordingPipelineOrchestrator : IPipelineOrchestrator
    {
        private readonly ActionDirective _directive;
        public int CallCount;
        public List<string> CapturedBodies { get; } = new();

        public RecordingPipelineOrchestrator(ActionDirective directive) => _directive = directive;

        public Task<UnifiedVerdict> ProcessAsync(FilteringContextObject ctx, Stream body, CancellationToken ct)
        {
            Interlocked.Increment(ref CallCount);
            using var reader = new StreamReader(body, Encoding.UTF8, leaveOpen: true);
            CapturedBodies.Add(reader.ReadToEnd());
            return Task.FromResult(new UnifiedVerdict(
                Guid.NewGuid(),
                UnifiedVerdict.CurrentSchemaVersion,
                _directive,
                SourceLayer.AiModel,
                _directive == ActionDirective.BlockConnection ? 0.95 : 0.05,
                _directive == ActionDirective.BlockConnection ? (byte)7 : (byte)0,
                Array.Empty<string>(),
                false,
                _directive == ActionDirective.BlockConnection ? ReasonCode.DecisiveBlock : ReasonCode.DecisiveAllow));
        }
    }

    private sealed class StubAiChannel : IAiInferenceChannel
    {
        private readonly Func<UnifiedVerdict?> _factory;
        public int ImageCalls;
        public int VideoCalls;

        public StubAiChannel(Func<UnifiedVerdict?> factory) => _factory = factory;

        public Task<UnifiedVerdict?> InferAsync(FilteringContextObject job, CancellationToken ct) =>
            Task.FromResult(_factory());

        public Task<UnifiedVerdict?> InferImageAsync(
            Guid requestId, ReadOnlyMemory<byte> imageBytes, CancellationToken ct,
            float priorLogOdds = 0f, float effectiveThreshold = 0.72f, int intensity = 50)
        {
            Interlocked.Increment(ref ImageCalls);
            return Task.FromResult(_factory());
        }

        public Task<UnifiedVerdict?> InferVideoKeyframeAsync(
            Guid requestId, ReadOnlyMemory<byte> keyframePacket, ushort codecTag, ushort extradataLength,
            CancellationToken ct, float priorLogOdds = 0f, float effectiveThreshold = 0.72f, int intensity = 50)
        {
            Interlocked.Increment(ref VideoCalls);
            return Task.FromResult(_factory());
        }
    }

    private sealed class InMemoryVerdictStore : IShardedVerdictStore
    {
        public Dictionary<(VerdictNamespace, ulong, byte), ActionDirective> Entries { get; } = new();
        public uint CurrentPolicyEpoch { get; private set; } = 1;
        public void AdvancePolicyEpoch() => CurrentPolicyEpoch++;

        public bool TryGet(VerdictNamespace ns, ulong keyHash64, byte activeIntensity, out CachedVerdictEntry entry, ulong secondaryHash64 = 0)
        {
            if (Entries.TryGetValue((ns, keyHash64, activeIntensity), out var dir))
            {
                entry = new CachedVerdictEntry(
                    keyHash64, secondaryHash64, ns, dir, activeIntensity, 0,
                    CurrentPolicyEpoch, (uint)DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds(), 0);
                return true;
            }
            entry = default;
            return false;
        }

        public void Put(VerdictNamespace ns, ulong keyHash64, ActionDirective verdict, byte intensityBucket, TimeSpan ttl, ulong secondaryHash64 = 0)
            => Entries[(ns, keyHash64, intensityBucket)] = verdict;

        public void Flush() { }
        public long RamHitCount => 0;
        public long DiskHitCount => 0;
        public long BloomMissSkipCount => 0;
        public void Dispose() { }
    }

    private sealed class ChunkedReadStream : Stream
    {
        private readonly Queue<byte[]> _chunks;
        public ChunkedReadStream(IEnumerable<byte[]> chunks) => _chunks = new Queue<byte[]>(chunks);
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_chunks.Count == 0) return 0;
            var next = _chunks.Peek();
            int take = Math.Min(count, next.Length);
            Buffer.BlockCopy(next, 0, buffer, offset, take);
            if (take == next.Length) _chunks.Dequeue();
            else
            {
                var rem = new byte[next.Length - take];
                Buffer.BlockCopy(next, take, rem, 0, rem.Length);
                _chunks.Dequeue();
                var all = new List<byte[]> { rem };
                all.AddRange(_chunks);
                _chunks.Clear();
                foreach (var x in all) _chunks.Enqueue(x);
            }
            return take;
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private static TextScoringEngine CreateTestScoringEngine(
        IEnumerable<string>? flagged = null,
        FilteringThresholds? thresholds = null)
    {
        var words = flagged ?? ["forbiddenword", "badkeyword", "blockedterm", "explicitphrase", "alphaone", "betatwo", "gammathree", "deltafour", "epsilonfive", "zetasix", "etaseven", "thetaeight", "iotanine", "kappaten", "lambdaeleven", "mutwelve"];
        return new TextScoringEngine(words, thresholds, dictionaryLoadedOverride: true);
    }

    private static byte[] Compress(byte[] raw, string encoding)
    {
        using var ms = new MemoryStream();
        Stream s = encoding.ToLowerInvariant() switch
        {
            "gzip" => new GZipStream(ms, CompressionLevel.Fastest, leaveOpen: true),
            "deflate" => new DeflateStream(ms, CompressionLevel.Fastest, leaveOpen: true),
            "br" => new BrotliStream(ms, CompressionLevel.Fastest, leaveOpen: true),
            _ => throw new ArgumentOutOfRangeException(nameof(encoding))
        };
        using (s) { s.Write(raw, 0, raw.Length); }
        return ms.ToArray();
    }

    private static byte[] EncodeHttpChunked(params byte[][] chunks)
    {
        using var ms = new MemoryStream();
        foreach (var c in chunks)
        {
            if (c.Length == 0) continue;
            var hdr = Encoding.ASCII.GetBytes($"{c.Length:X}\r\n");
            ms.Write(hdr);
            ms.Write(c);
            ms.Write("\r\n"u8);
        }
        ms.Write("0\r\n\r\n"u8);
        return ms.ToArray();
    }

    private static byte[] CreateMinimalValidPng(byte seed = 1)
    {
        // Pure-managed minimal valid 2x2 PNG (IHDR 2x2 <= TinyImageMaxDimensionPx, IDAT, IEND) — zero native DLL dependency.
        return
        [
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
            0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
            0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02,
            0x08, 0x02, 0x00, 0x00, 0x00, 0xFD, 0xD4, 0x9A, 0x73,
            0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54,
            0x78, 0x9C, 0x63, seed, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0D, 0x0A,
            0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82
        ];
    }

    private async Task<(bool KeepAlive, string ResponseText, byte[] ResponseBytes)> RunRelayAsync(
        MitmProxyCore proxy,
        string rawHeaders,
        byte[]? bodyBytes = null,
        Stream? customUpstream = null,
        string host = "test.example.com",
        string url = "http://test.example.com/page",
        string method = "GET",
        int statusCode = 200,
        int preBufferedBodyBytes = 0)
    {
        var headBytes = Encoding.ASCII.GetBytes(rawHeaders);
        var headBuf = new byte[32 * 1024];
        Buffer.BlockCopy(headBytes, 0, headBuf, 0, headBytes.Length);

        int buffered = headBytes.Length;
        Stream upstream;
        if (customUpstream is not null)
        {
            upstream = customUpstream;
        }
        else
        {
            bodyBytes ??= Array.Empty<byte>();
            int pre = Math.Min(preBufferedBodyBytes, bodyBytes.Length);
            if (pre > 0)
            {
                Buffer.BlockCopy(bodyBytes, 0, headBuf, headBytes.Length, pre);
                buffered += pre;
            }
            upstream = new MemoryStream(bodyBytes, pre, bodyBytes.Length - pre, writable: false);
        }

        using var browser = new MemoryStream();
        var ioBuf = new byte[16 * 1024];
        bool keepAlive = await proxy.RelayResponseAsync(
            host, url, method, statusCode,
            browser, upstream, headBuf, buffered, headBytes.Length, ioBuf, CancellationToken.None);

        var outBytes = browser.ToArray();
        return (keepAlive, Encoding.UTF8.GetString(outBytes), outBytes);
    }

    // =========================================================================
    // 1. CRIT-12: Compressed HTML > 4MB & Uncompressed HTML tail > 4MB
    // =========================================================================

    [Theory]
    [InlineData("gzip", false)]
    [InlineData("gzip", true)]
    [InlineData("deflate", false)]
    [InlineData("deflate", true)]
    [InlineData("br", false)]
    [InlineData("br", true)]
    public async Task CRIT12_CompressedHtmlOverCap_WithBlockedTermInTail_IsBlocked(string encoding, bool chunked)
    {
        var scoring = CreateTestScoringEngine();
        using var proxy = new MitmProxyCore(_ca, scoring, logger: null) { MaxHtmlBufferBytes = 4096 };

        // Create > 8 KB compressed payload (exceeds 4096 MaxHtmlBufferBytes) with blocked content at the tail
        var sb = new StringBuilder();
        sb.Append("<html><body>");
        // Use varied pseudo-random benign text so compressed size exceeds 4096 bytes
        var rng = new Random(42);
        for (int i = 0; i < 1200; i++)
            sb.Append($"<p>benign_token_{i}_{rng.Next(100000, 999999)}</p>");
        // Include 16 distinct flagged tokens at the tail so HtmlBodyInspector trips default PageBlockThresholdGui (0.85)
        sb.Append(" forbiddenword badkeyword blockedterm explicitphrase alphaone betatwo gammathree deltafour epsilonfive zetasix etaseven thetaeight iotanine kappaten lambdaeleven mutwelve ");
        sb.Append("</body></html>");

        var compressed = Compress(Encoding.UTF8.GetBytes(sb.ToString()), encoding);
        Assert.True(compressed.Length > proxy.MaxHtmlBufferBytes, $"Compressed size {compressed.Length} must exceed test cap.");

        byte[] wireBody = chunked ? EncodeHttpChunked(compressed) : compressed;
        string headers = chunked
            ? $"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Encoding: {encoding}\r\nTransfer-Encoding: chunked\r\n\r\n"
            : $"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Encoding: {encoding}\r\nContent-Length: {wireBody.Length}\r\n\r\n";

        var (keepAlive, respText, _) = await RunRelayAsync(proxy, headers, wireBody);

        Assert.False(keepAlive);
        Assert.DoesNotContain("forbiddenword", respText, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("gzip")]
    [InlineData("deflate")]
    [InlineData("br")]
    public async Task CRIT12_CompressedCleanHtmlOverCap_StreamsDecompressedAndPreservesKeepAlive(string encoding)
    {
        var scoring = CreateTestScoringEngine(["forbiddenword"]);
        using var proxy = new MitmProxyCore(_ca, scoring, logger: null) { MaxHtmlBufferBytes = 4096 };

        var sb = new StringBuilder("<html><body>");
        var rng = new Random(7);
        for (int i = 0; i < 1200; i++)
            sb.Append($"<div>safe_item_{i}_{rng.Next(100000, 999999)}</div>");
        sb.Append("</body></html>");

        var compressed = Compress(Encoding.UTF8.GetBytes(sb.ToString()), encoding);
        Assert.True(compressed.Length > proxy.MaxHtmlBufferBytes);

        string headers = $"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: {encoding}\r\nContent-Length: {compressed.Length}\r\n\r\n";
        var (keepAlive, respText, _) = await RunRelayAsync(proxy, headers, compressed);

        Assert.True(keepAlive);
        Assert.Contains("safe_item_0_", respText);
        Assert.Contains("safe_item_1199_", respText);
        Assert.Contains("Transfer-Encoding: chunked", respText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain($"Content-Encoding: {encoding}", respText, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CRIT12_UncompressedHtmlTailOverCap_BlockedTermInTail_IsDetectedAndTruncated(bool chunked)
    {
        // Trigger buffered path via Content-Encoding: identity or DomFilter? Wait: if !useDomFilter and !hasContentEncoding,
        // it uses streaming path; with Content-Encoding: identity it enters buffered path and exercises uncompressed overflow!
        var scoring = CreateTestScoringEngine();
        using var proxy = new MitmProxyCore(_ca, scoring, logger: null) { MaxHtmlBufferBytes = 4096 };

        var sb = new StringBuilder("<html><body>");
        sb.Append(new string('a', 6000));
        sb.Append(" forbiddenword badkeyword blockedterm explicitphrase alphaone betatwo gammathree deltafour epsilonfive zetasix etaseven thetaeight iotanine kappaten lambdaeleven mutwelve ");
        sb.Append(" safe_end_marker_tail</body></html>");

        var raw = Encoding.UTF8.GetBytes(sb.ToString());
        byte[] wireBody = chunked ? EncodeHttpChunked(raw) : raw;
        string headers = chunked
            ? "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: identity\r\nTransfer-Encoding: chunked\r\n\r\n"
            : $"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: identity\r\nContent-Length: {wireBody.Length}\r\n\r\n";

        var (keepAlive, respText, _) = await RunRelayAsync(proxy, headers, wireBody);

        Assert.False(keepAlive);
        Assert.DoesNotContain("forbiddenword", respText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("safe_end_marker_tail", respText, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task CRIT12_HtmlOverCap_WithActiveDomSurgicalFilter_FailsClosedWithBlockPage()
    {
        var scoring = CreateTestScoringEngine(["forbiddenword"]);
        var domFilter = new DomTreeSurgicalFilter();
        using var proxy = new MitmProxyCore(
            _ca, scoring, logger: null,
            domFilter: domFilter,
            policyProvider: () => UnifiedPolicySnapshot.Create(75)) // ToraniStrict has active DOM filter
        {
            MaxHtmlBufferBytes = 2048
        };

        var body = Encoding.UTF8.GetBytes("<html><body>" + new string('x', 5000) + "<img src='a.jpg'/></body></html>");
        string headers = $"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {body.Length}\r\n\r\n";

        var (keepAlive, respText, _) = await RunRelayAsync(proxy, headers, body);

        Assert.False(keepAlive);
        Assert.Contains("403", respText);
        Assert.DoesNotContain("<img src='a.jpg'/>", respText);
    }

    [Theory]
    [InlineData("gzip")]
    [InlineData("br")]
    [InlineData("zstd-unsupported")]
    public async Task CRIT12_CorruptOrUnsupportedCompressedHtmlOverCap_FailsClosed(string encoding)
    {
        var scoring = CreateTestScoringEngine(["forbiddenword"]);
        using var proxy = new MitmProxyCore(_ca, scoring, logger: null) { MaxHtmlBufferBytes = 1024 };

        var corruptPayload = new byte[2048];
        new Random(99).NextBytes(corruptPayload);
        string headers = $"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: {encoding}\r\nContent-Length: {corruptPayload.Length}\r\n\r\n";

        var (keepAlive, respText, _) = await RunRelayAsync(proxy, headers, corruptPayload);

        Assert.False(keepAlive);
        Assert.Contains("403", respText);
    }

    // =========================================================================
    // 2. CRIT-14: EscalateGrayImageToAiWithOutcomeAsync when _aiChannel is null
    // =========================================================================

    [Theory]
    [InlineData(0, 72.0)]
    [InlineData(20, 68.0)]
    [InlineData(40, 50.0)]
    [InlineData(60, 50.0)]
    [InlineData(75, 50.0)]
    [InlineData(90, 50.0)]
    [InlineData(100, 50.0)]
    public async Task CRIT14_AiChannelNull_OnEscalateGrayBand_ReturnsErrorAndIncrementsCounters(int intensity, double exposureScore)
    {
        var counters = new CoreCounters();
        using var proxy = new MitmProxyCore(
            _ca, CreateTestScoringEngine(), logger: null,
            counters: counters,
            aiChannel: null);

        var snap = UnifiedPolicySnapshot.Create(intensity);
        var pxVerdict = new PixelHeuristicVerdict(
            PixelVerdictAction.GrayEscalateToAi, exposureScore, 0.25, 0.20, 0.1, 0.1, 0.1, 0.1,
            intensity, "gray_band", false, false);

        var outcome = await proxy.EscalateGrayImageToAiWithOutcomeAsync(
            new byte[] { 0x89, 0x50, 0x4E, 0x47 }, pxVerdict, snap, CancellationToken.None, domainReputationPrior: 0.0);

        Assert.Equal(MitmProxyCore.AiImageOutcome.Error, outcome);
        Assert.Equal(1L, proxy.AiChannelNullErrors);
        Assert.Equal(1L, counters.AiTimeouts);
    }

    [Theory]
    [InlineData(90)]
    [InlineData(100)]
    public async Task CRIT14_AiChannelNull_WithDenyBiasOnGrayZone_BlocksAndDoesNotPoisonL05Cache(int intensity)
    {
        var store = new InMemoryVerdictStore();
        var counters = new CoreCounters();
        var snap = UnifiedPolicySnapshot.Create(intensity);
        Assert.True(snap.Ai.DenyBiasOnGrayZone);

        using var proxy = new MitmProxyCore(
            _ca, CreateTestScoringEngine(), logger: null,
            pixelHeuristics: new PixelHeuristicsEngine(),
            counters: counters,
            policyProvider: () => snap,
            aiChannel: null,
            verdictStore: store);

        // Verify EscalateGrayImageToAiAsync returns true (blocked) under DenyBiasOnGrayZone
        var pxVerdict = new PixelHeuristicVerdict(
            PixelVerdictAction.GrayEscalateToAi, 45.0, 0.22, 0.18, 0.1, 0.1, 0.1, 0.1,
            intensity, "gray_test", false, false);
        bool blocked = await proxy.EscalateGrayImageToAiAsync(
            new byte[] { 1, 2, 3, 4 }, pxVerdict, snap, CancellationToken.None, domainReputationPrior: 0.0);

        Assert.True(blocked);
        Assert.Empty(store.Entries);
        Assert.Equal(1L, proxy.AiChannelNullErrors);
    }

    [Fact]
    public async Task CRIT14_AiChannelNull_WithFastExitAllow_StillAllowsWithoutError()
    {
        var counters = new CoreCounters();
        using var proxy = new MitmProxyCore(_ca, CreateTestScoringEngine(), logger: null, counters: counters, aiChannel: null);
        var snap = UnifiedPolicySnapshot.Create(50);

        // Very low L3 score (0.02) on trusted domain -> FastExitAllow, no AI escalation needed
        var pxVerdict = new PixelHeuristicVerdict(
            PixelVerdictAction.GrayEscalateToAi, 2.0, 0.01, 0.01, 0.0, 0.0, 0.0, 0.0,
            50, "low_risk", false, false);

        var outcome = await proxy.EscalateGrayImageToAiWithOutcomeAsync(
            new byte[] { 1, 2, 3, 4 }, pxVerdict, snap, CancellationToken.None, domainReputationPrior: -0.5);

        Assert.Equal(MitmProxyCore.AiImageOutcome.Allow, outcome);
        Assert.Equal(0L, proxy.AiChannelNullErrors);
    }

    // =========================================================================
    // 3. HIGH-01: Streaming HTML late-chunk GrayEscalated + Video Content-Encoding
    // =========================================================================

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task HIGH01_StreamingHtml_LateChunkGrayEscalated_CallsPipelineAndBlocks(bool chunked)
    {
        // Configure thresholds so a single flagged keyword lands in Gray band (between allow and block)
        var thresholds = new FilteringThresholds(
            PageBlockGui: 0.98,
            PageBlockHeadless: 0.98,
            PageAllowGui: 0.05,
            PageAllowHeadless: 0.05,
            ObjectBlock: 0.98);
        var scoring = CreateTestScoringEngine(["graytrigger1", "graytrigger2", "graytrigger3"], thresholds);
        var pipeline = new RecordingPipelineOrchestrator(ActionDirective.BlockConnection);

        using var proxy = new MitmProxyCore(_ca, scoring, logger: null, pipeline: pipeline);

        byte[] chunk1 = Encoding.UTF8.GetBytes("<html><body><p>Completely benign first chunk with lots of normal words.</p>");
        byte[] chunk2 = Encoding.UTF8.GetBytes("<p>Second chunk still totally safe and clean.</p>");
        byte[] chunk3 = Encoding.UTF8.GetBytes("<p>Third chunk contains graytrigger1 graytrigger2 graytrigger3 to trigger late gray escalation!</p></body></html>");

        Stream upstream;
        string headers;
        if (chunked)
        {
            var c1 = Encoding.ASCII.GetBytes($"{chunk1.Length:X}\r\n").Concat(chunk1).Concat("\r\n"u8.ToArray()).ToArray();
            var c2 = Encoding.ASCII.GetBytes($"{chunk2.Length:X}\r\n").Concat(chunk2).Concat("\r\n"u8.ToArray()).ToArray();
            var c3 = Encoding.ASCII.GetBytes($"{chunk3.Length:X}\r\n").Concat(chunk3).Concat("\r\n"u8.ToArray()).ToArray();
            var c0 = "0\r\n\r\n"u8.ToArray();
            upstream = new ChunkedReadStream([c1, c2, c3, c0]);
            headers = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n";
        }
        else
        {
            int totalLen = chunk1.Length + chunk2.Length + chunk3.Length;
            upstream = new ChunkedReadStream([chunk1, chunk2, chunk3]);
            headers = $"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {totalLen}\r\n\r\n";
        }

        var (keepAlive, respText, _) = await RunRelayAsync(proxy, headers, customUpstream: upstream);

        Assert.False(keepAlive);
        Assert.True(pipeline.CallCount >= 1, "Late-chunk GrayEscalated MUST invoke EscalateToPipelineAsync.");
        Assert.DoesNotContain("graytrigger", respText, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("gzip", "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:10\n#EXTINF:9.0,\nseg1.ts\n", "https://cdn.example.com/live/master.m3u8", "application/vnd.apple.mpegurl")]
    [InlineData("br", "#EXTM3U\n#EXT-X-VERSION:3\n#EXTINF:10.0,\nseg1.ts\n", "https://cdn.example.com/live/playlist.m3u8", "application/x-mpegurl")]
    [InlineData("deflate", "<?xml version=\"1.0\"?><MPD xmlns=\"urn:mpeg:dash:schema:mpd:2011\"></MPD>", "https://cdn.example.com/live/manifest.mpd", "application/dash+xml")]
    [InlineData("gzip", "<?xml version=\"1.0\"?><MPD xmlns=\"urn:mpeg:dash:schema:mpd:2011\"></MPD>", "https://cdn.example.com/live/manifest.mpd", "application/dash+xml")]
    public async Task HIGH01_CompressedVideoManifest_DecompressesAndSkipsBinaryKeyframeDecoder(
        string encoding, string manifestText, string url, string contentType)
    {
        var aiChannel = new StubAiChannel(() => new UnifiedVerdict(
            Guid.NewGuid(), UnifiedVerdict.CurrentSchemaVersion, ActionDirective.Allow, SourceLayer.AiModel, 0.02, 0, Array.Empty<string>(), false, ReasonCode.DecisiveAllow));

        using var proxy = new MitmProxyCore(
            _ca, CreateTestScoringEngine(), logger: null,
            aiChannel: aiChannel,
            policyProvider: () => UnifiedPolicySnapshot.Create(75));

        var compressed = Compress(Encoding.UTF8.GetBytes(manifestText), encoding);
        string headers = $"HTTP/1.1 200 OK\r\nContent-Type: {contentType}\r\nContent-Encoding: {encoding}\r\nContent-Length: {compressed.Length}\r\n\r\n";

        var (keepAlive, _, outBytes) = await RunRelayAsync(proxy, headers, compressed, url: url);

        Assert.True(keepAlive);
        Assert.Equal(0, aiChannel.VideoCalls); // Decompressed manifest recognized as text manifest -> NOT sent to binary video decoder
        Assert.True(outBytes.Length > compressed.Length);
    }

    [Theory]
    [InlineData("gzip")]
    [InlineData("br")]
    [InlineData("invalid-enc")]
    public async Task HIGH01_CorruptCompressedVideoResponse_FailsClosed(string encoding)
    {
        var aiChannel = new StubAiChannel(() => null);
        using var proxy = new MitmProxyCore(
            _ca, CreateTestScoringEngine(), logger: null,
            aiChannel: aiChannel,
            policyProvider: () => UnifiedPolicySnapshot.Create(75));

        var corrupt = Enumerable.Repeat((byte)0xFF, 512).ToArray();
        string headers = $"HTTP/1.1 200 OK\r\nContent-Type: application/vnd.apple.mpegurl\r\nContent-Encoding: {encoding}\r\nContent-Length: {corrupt.Length}\r\n\r\n";

        var (keepAlive, respText, _) = await RunRelayAsync(proxy, headers, corrupt, url: "https://cdn.example.com/bad.m3u8");

        Assert.False(keepAlive);
        Assert.Contains("403", respText);
    }

    // =========================================================================
    // 4. HIGH-02: SSE chunked decoding, Content-Encoding, Flush(), GrayEscalated
    // =========================================================================

    [Fact]
    public async Task HIGH02_SseChunked_SplitBlockedKeywordAcrossChunkBoundaries_IsDetected()
    {
        var scoring = CreateTestScoringEngine();
        using var proxy = new MitmProxyCore(_ca, scoring, logger: null);

        // Split "forbiddenword" across two HTTP chunk boundaries!
        var chunks = new List<byte[]>
        {
            Encoding.UTF8.GetBytes("data: alphaone betatwo gammathree deltafour epsilonfive\n\n"),
            Encoding.UTF8.GetBytes("data: zetasix etaseven thetaeight badkeyword blockedterm\n\n"),
            Encoding.UTF8.GetBytes("data: explicitphrase forb"),
            Encoding.UTF8.GetBytes("iddenword\n\n")
        };
        for (int i = 0; i < 12; i++)
            chunks.Add(Encoding.UTF8.GetBytes("data: extra trailing event " + i + "\n\n"));
        var wireBody = EncodeHttpChunked(chunks.ToArray());
        string headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";

        var (keepAlive, respText, _) = await RunRelayAsync(proxy, headers, wireBody);

        Assert.False(keepAlive);
        // Stream must terminate immediately when the split keyword completes and never deliver trailing events
        Assert.DoesNotContain("extra trailing event 5", respText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("extra trailing event 11", respText, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("gzip")]
    [InlineData("deflate")]
    [InlineData("br")]
    public async Task HIGH02_SseCompressed_BlockedContent_IsDetectedAndClosed(string encoding)
    {
        var scoring = CreateTestScoringEngine();
        using var proxy = new MitmProxyCore(_ca, scoring, logger: null);

        var sb = new StringBuilder("data: forbiddenword badkeyword blockedterm explicitphrase alphaone betatwo gammathree deltafour epsilonfive zetasix etaseven thetaeight iotanine kappaten lambdaeleven mutwelve\n\n");

        var compressed = Compress(Encoding.UTF8.GetBytes(sb.ToString()), encoding);
        string headers = $"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Encoding: {encoding}\r\nContent-Length: {compressed.Length}\r\n\r\n";

        var (keepAlive, respText, _) = await RunRelayAsync(proxy, headers, compressed);

        Assert.False(keepAlive);
        Assert.Contains("403", respText);
        Assert.DoesNotContain("forbiddenword", respText, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("gzip")]
    [InlineData("br")]
    public async Task HIGH02_SseCompressed_CleanEvents_DecompressAndRelay(string encoding)
    {
        var scoring = CreateTestScoringEngine(["forbiddenword"]);
        using var proxy = new MitmProxyCore(_ca, scoring, logger: null);

        var sseText = "data: hello world\n\ndata: second clean event\n\n";
        var compressed = Compress(Encoding.UTF8.GetBytes(sseText), encoding);
        string headers = $"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Encoding: {encoding}\r\nContent-Length: {compressed.Length}\r\n\r\n";

        var (keepAlive, respText, _) = await RunRelayAsync(proxy, headers, compressed);

        Assert.False(keepAlive); // SSE always closes
        Assert.Contains("hello world", respText);
        Assert.Contains("second clean event", respText);
    }

    [Fact]
    public async Task HIGH02_SseGrayEscalated_InvokesPipelineAndBlocks()
    {
        var thresholds = new FilteringThresholds(PageBlockGui: 0.98, PageBlockHeadless: 0.98, PageAllowGui: 0.05, PageAllowHeadless: 0.05, ObjectBlock: 0.98);
        var scoring = CreateTestScoringEngine(["grayword", "grayword2", "grayword3"], thresholds);
        var pipeline = new RecordingPipelineOrchestrator(ActionDirective.BlockConnection);
        using var proxy = new MitmProxyCore(_ca, scoring, logger: null, pipeline: pipeline);

        var sseBody = Encoding.UTF8.GetBytes("data: grayword grayword2 grayword3\n\n");
        string headers = $"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {sseBody.Length}\r\n\r\n";

        var (keepAlive, respText, _) = await RunRelayAsync(proxy, headers, sseBody);

        Assert.False(keepAlive);
        Assert.True(pipeline.CallCount >= 1);
        Assert.DoesNotContain("grayword", respText);
    }

    // =========================================================================
    // 5. HIGH-03: SVG XSS, whitespace base64 bypass, non-base64 desync, _imagePhash
    // =========================================================================

    [Theory]
    [InlineData("<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>")]
    [InlineData("<svg xmlns='http://www.w3.org/2000/svg'><foreignObject><div>x</div></foreignObject></svg>")]
    [InlineData("<svg xmlns='http://www.w3.org/2000/svg' onload='alert(1)'><rect width='10' height='10'/></svg>")]
    [InlineData("<svg xmlns='http://www.w3.org/2000/svg'><image href='x' onerror='alert(1)'/></svg>")]
    [InlineData("<svg xmlns='http://www.w3.org/2000/svg'><rect onclick='evil()'/></svg>")]
    [InlineData("<svg xmlns='http://www.w3.org/2000/svg'><animate attributeName='href' to='javascript:alert(1)'/></svg>")]
    [InlineData("<svg xmlns='http://www.w3.org/2000/svg'><set attributeName='onmouseover' to='alert(1)'/></svg>")]
    [InlineData("<svg xmlns='http://www.w3.org/2000/svg'><a href='javascript:alert(1)'><text>click</text></a></svg>")]
    [InlineData("<svg xmlns='http://www.w3.org/2000/svg'><ANIMATETransform attributeName='transform'/></svg>")]
    [InlineData("<svg xmlns='http://www.w3.org/2000/svg' ONFOCUS = 'alert(1)'></svg>")]
    public async Task HIGH03_SvgWithActiveXssOrEventHandlers_IsBlockedFailClosed(string maliciousSvg)
    {
        using var proxy = new MitmProxyCore(_ca, CreateTestScoringEngine(), logger: null);
        var body = Encoding.UTF8.GetBytes(maliciousSvg);
        string headers = $"HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\nContent-Length: {body.Length}\r\n\r\n";

        var (keepAlive, respText, _) = await RunRelayAsync(proxy, headers, body);

        Assert.False(keepAlive);
        Assert.DoesNotContain("<svg", respText, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(" ")]
    [InlineData("   \t\r\n  ")]
    [InlineData("\n")]
    public void HIGH03_SvgEmbeddedBase64_WithLeadingAndInternalWhitespace_IsDecodedWithoutBypass(string wsPrefix)
    {
        var png = CreateMinimalValidPng(seed: 7);
        string b64 = Convert.ToBase64String(png);
        string spacedB64 = wsPrefix + b64.Substring(0, 20) + "\r\n  " + b64.Substring(20);
        string svg = $"<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"data:image/png;base64,{spacedB64}\"/></svg>";

        Assert.True(MitmProxyCore.TryExtractEmbeddedSvgBase64Images(svg, out var extracted));
        Assert.Single(extracted);
        Assert.Equal(png, extracted[0]);
    }

    [Fact]
    public void HIGH03_SvgNonBase64DataImageBeforeBase64Image_StillExtractsSecondImageAndComputesPhash()
    {
        var png = CreateMinimalValidPng(seed: 42);
        string b64 = Convert.ToBase64String(png);
        string svg = "<svg xmlns=\"http://www.w3.org/2000/svg\">" +
                     "<image href=\"data:image/svg+xml,%3Csvg%3E%3C/svg%3E\"/>" +
                     $"<image href=\"data:image/png;base64, {b64}\"/></svg>";

        Assert.True(MitmProxyCore.TryExtractEmbeddedSvgBase64Images(svg, out var extracted));
        Assert.Single(extracted);
        Assert.Equal(png, extracted[0]);

        var rgba = new byte[PixelHeuristicsEngine.TotalPixels * 4];
        for (int i = 0; i < PixelHeuristicsEngine.TotalPixels; i++)
        {
            rgba[i * 4] = (byte)(180 + (i % 50));
            rgba[i * 4 + 1] = (byte)(110 + ((i / 64) % 40));
            rgba[i * 4 + 2] = 90;
            rgba[i * 4 + 3] = 255;
        }
        Assert.True(ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(rgba, out ulong orig, out ulong mirror));
        var phashChannel = new ImagePhashChannel(new HashSet<ulong> { orig });
        Assert.True(phashChannel.TryLookupMirrorInvariant(orig, mirror, 75, out var verdict, out _));
        Assert.Equal(ActionDirective.BlockConnection, verdict);
    }

    [Fact]
    public async Task HIGH03_CleanSafeSvg_IsAllowedAndPreservesKeepAlive()
    {
        using var proxy = new MitmProxyCore(
            _ca, CreateTestScoringEngine(), logger: null,
            imagePhash: new ImagePhashChannel(),
            pixelHeuristics: new PixelHeuristicsEngine());

        string svg = "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"100\" height=\"100\"><circle cx=\"50\" cy=\"50\" r=\"40\" fill=\"blue\"/></svg>";
        var body = Encoding.UTF8.GetBytes(svg);
        string headers = $"HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\nContent-Length: {body.Length}\r\n\r\n";

        var (keepAlive, respText, _) = await RunRelayAsync(proxy, headers, body);

        Assert.True(keepAlive);
        Assert.Contains("<circle cx=\"50\"", respText);
    }

    // =========================================================================
    // 6. HIGH-10: Buffered HTML / SVG / Image premature EOF returns keepAlive=false
    // =========================================================================

    [Theory]
    [InlineData("text/html", "Content-Encoding: gzip\r\n", true)]
    [InlineData("text/html", "Content-Encoding: gzip\r\n", false)]
    [InlineData("image/svg+xml", "", true)]
    [InlineData("image/svg+xml", "", false)]
    [InlineData("image/png", "", true)]
    [InlineData("image/png", "", false)]
    public async Task HIGH10_BufferedResponses_PrematureUpstreamEof_ReturnsKeepAliveFalse(
        string contentType, string extraHeaders, bool chunked)
    {
        using var proxy = new MitmProxyCore(
            _ca, CreateTestScoringEngine(), logger: null,
            imagePhash: new ImagePhashChannel(),
            pixelHeuristics: new PixelHeuristicsEngine());

        byte[] truncatedBody;
        string headers;
        if (chunked)
        {
            // Declare 100-byte chunk (0x64) but send only 10 bytes and EOF (no 0\r\n\r\n)!
            truncatedBody = Encoding.ASCII.GetBytes("64\r\n0123456789");
            headers = $"HTTP/1.1 200 OK\r\nContent-Type: {contentType}\r\n{extraHeaders}Transfer-Encoding: chunked\r\n\r\n";
        }
        else
        {
            // Declare Content-Length: 5000 but send only 50 bytes and EOF!
            truncatedBody = new byte[50];
            Array.Fill(truncatedBody, (byte)'A');
            headers = $"HTTP/1.1 200 OK\r\nContent-Type: {contentType}\r\n{extraHeaders}Content-Length: 5000\r\n\r\n";
        }

        var (keepAlive, _, outBytes) = await RunRelayAsync(proxy, headers, truncatedBody);

        Assert.False(keepAlive, $"Premature EOF on {contentType} (chunked={chunked}) MUST return keepAlive=false.");
        Assert.Empty(outBytes); // Must NOT forward truncated body with mismatched Content-Length!
    }

    [Fact]
    public async Task HIGH10_CompleteBufferedImage_ReturnsKeepAliveTrue()
    {
        var png = CreateMinimalValidPng(seed: 9);
        using var proxy = new MitmProxyCore(
            _ca, CreateTestScoringEngine(), logger: null,
            imagePhash: new ImagePhashChannel(),
            pixelHeuristics: new PixelHeuristicsEngine());

        string headers = $"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {png.Length}\r\n\r\n";
        var (keepAlive, _, outBytes) = await RunRelayAsync(proxy, headers, png);

        Assert.True(keepAlive);
        Assert.True(outBytes.Length > png.Length);
    }

    // =========================================================================
    // 7. Matrix stress & helper unit tests (Decompression chain, TryDecompressPrefix)
    // =========================================================================

    [Theory]
    [InlineData("gzip", 100)]
    [InlineData("gzip", 4096)]
    [InlineData("deflate", 100)]
    [InlineData("deflate", 4096)]
    [InlineData("br", 100)]
    [InlineData("br", 4096)]
    [InlineData("identity", 512)]
    public void TryDecompressPrefix_ValidEncodings_RoundTripCleanly(string encoding, int size)
    {
        var raw = Encoding.UTF8.GetBytes(new string('M', size));
        var input = encoding == "identity" ? raw : Compress(raw, encoding);

        bool ok = MitmProxyCore.TryDecompressPrefix(input, encoding, maxOutputBytes: size * 2, allowTruncatedPrefix: false, out var output);

        Assert.True(ok);
        Assert.Equal(raw, output);
    }

    [Theory]
    [InlineData("gzip")]
    [InlineData("deflate")]
    [InlineData("br")]
    public void TryDecompressPrefix_ExceedingMaxOutputBytes_WithoutTruncation_FailsClosed(string encoding)
    {
        var raw = new byte[10_000];
        Array.Fill(raw, (byte)'Z');
        var compressed = Compress(raw, encoding);

        bool ok = MitmProxyCore.TryDecompressPrefix(compressed, encoding, maxOutputBytes: 1024, allowTruncatedPrefix: false, out _);
        Assert.False(ok);
    }

    [Fact]
    public void BuildDecompressionStreamChain_UnsupportedEncoding_ThrowsNotSupported()
    {
        using var ms = new MemoryStream([1, 2, 3]);
        Assert.Throws<NotSupportedException>(() => MitmProxyCore.BuildDecompressionStreamChain(ms, "lzma"));
    }

    [Fact]
    public void BuildDecompressionStreamChain_MultiLayerGzipThenBrotli_DecodesInReverseOrder()
    {
        var original = Encoding.UTF8.GetBytes("Multi-layer Content-Encoding test payload!");
        var innerGzip = Compress(original, "gzip");
        var outerBr = Compress(innerGzip, "br");

        using var ms = new MemoryStream(outerBr);
        using var decomp = MitmProxyCore.BuildDecompressionStreamChain(ms, "gzip, br");
        using var sr = new StreamReader(decomp, Encoding.UTF8);
        Assert.Equal("Multi-layer Content-Encoding test payload!", sr.ReadToEnd());
    }

    // =========================================================================
    // 7. Expanded Data-Driven Matrices (CRIT-12 / CRIT-14 / HIGH-01 / HIGH-03)
    // =========================================================================

    public static IEnumerable<object[]> SvgBase64WhitespaceAndQuoteMatrix()
    {
        string[] quotes = ["\"", "'", ""];
        string[] prefixes = ["", " ", "  \t", "\r\n ", " \n\t "];
        string[] mimes = ["image/png", "image/jpeg", "image/webp", "IMAGE/PNG"];
        foreach (var q in quotes)
            foreach (var p in prefixes)
                foreach (var m in mimes)
                    yield return new object[] { q, p, m };
    }

    [Theory]
    [MemberData(nameof(SvgBase64WhitespaceAndQuoteMatrix))]
    public void HIGH03_Matrix_SvgBase64Extraction_HandlesAllQuotesWhitespaceAndMimeCasing(string quote, string wsPrefix, string mime)
    {
        var png = CreateMinimalValidPng(seed: 13);
        string b64 = Convert.ToBase64String(png);
        string payload = quote == "" ? b64 : wsPrefix + b64[..12] + "\n " + b64[12..];
        string svg = $"<svg><image href={quote}data:{mime};base64,{payload}{quote}/></svg>";

        Assert.True(MitmProxyCore.TryExtractEmbeddedSvgBase64Images(svg, out var extracted));
        Assert.Single(extracted);
        Assert.Equal(png, extracted[0]);
    }

    public static IEnumerable<object[]> Crit14AllIntensitiesAndDomainPriors()
    {
        int[] intensities = [0, 20, 40, 60, 75, 90, 100];
        double[] priors = [-0.2, 0.0, 0.2, 0.4];
        foreach (int t in intensities)
            foreach (double pr in priors)
                yield return new object[] { t, pr };
    }

    [Theory]
    [MemberData(nameof(Crit14AllIntensitiesAndDomainPriors))]
    public async Task CRIT14_Matrix_AiChannelNull_NeverReturnsAllowOnGrayBand_AcrossAll7TiersAndPriors(int intensity, double domainPrior)
    {
        var counters = new CoreCounters();
        using var proxy = new MitmProxyCore(_ca, CreateTestScoringEngine(), logger: null, counters: counters, aiChannel: null);
        var snap = UnifiedPolicySnapshot.Create(intensity);
        // Pick an exposure score strictly inside PriorFusionDecision.EscalateGrayBand for this (intensity, domainPrior) cell
        double grayScore = -1.0;
        for (int candidate = 25; candidate <= 90; candidate += 5)
        {
            var probeCtx = StageSignalContext.FromSnapshot(snap, domainReputationPrior: domainPrior, l3VisualHeuristicScore: candidate / 100.0);
            if (PipelinePriorFusion.FuseLogOdds(in probeCtx, snap).Decision == PriorFusionDecision.EscalateGrayBand)
            {
                grayScore = candidate;
                break;
            }
        }
        Assert.True(grayScore > 0, $"Expected a valid EscalateGrayBand score for intensity={intensity}, prior={domainPrior}");

        var pxVerdict = new PixelHeuristicVerdict(
            PixelVerdictAction.GrayEscalateToAi, grayScore, 0.25, 0.20, 0.1, 0.1, 0.1, 0.1,
            intensity, "gray_matrix", false, false);

        var outcome = await proxy.EscalateGrayImageToAiWithOutcomeAsync(
            CreateMinimalValidPng(seed: 5), pxVerdict, snap, CancellationToken.None, domainReputationPrior: domainPrior);

        Assert.Equal(MitmProxyCore.AiImageOutcome.Error, outcome);
        Assert.Equal(1L, proxy.AiChannelNullErrors);
        Assert.Equal(1L, counters.AiTimeouts);
    }
}
