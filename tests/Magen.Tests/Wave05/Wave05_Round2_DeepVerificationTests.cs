using System.IO.Compression;
using System.Text;
using Magen.AI;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave05;

/// <summary>
/// Wave 05 (SCR-20261222-05) — Round 2 Deep Shabbat Council Verification Tests.
/// Exercises every P1/P2 finding from the 4-agent Round 2 audit plus stress/concurrency,
/// 32 MB decompression bombs, 16 KB boundary splits, entity-encoded SVG embedded images,
/// benign &lt;use href="#id"&gt; vs external &lt;use&gt;, scoped SVG event handlers,
/// AutoDeflateReadStream/PrefixConcatStream 1-byte reads, video premature EOF,
/// MultimodalRouter NaN/Infinity Allow-directive fallback, and parallel stress tests.
/// </summary>
public sealed class Wave05_Round2_DeepVerificationTests : IClassFixture<Wave05SharedCaFixture>
{
    private readonly CertificateAuthority _ca;

    public Wave05_Round2_DeepVerificationTests(Wave05SharedCaFixture fixture)
    {
        _ca = fixture.Ca;
    }

    private static TextScoringEngine CreateScoringEngine(FilteringThresholds? thresholds = null)
    {
        var words = new[]
        {
            "forbiddenword", "badkeyword", "blockedterm", "explicitphrase",
            "alphaone", "betatwo", "gammathree", "deltafour",
            "epsilonfive", "zetasix", "etaseven", "thetaeight",
            "iotanine", "kappaten", "lambdaeleven", "mutwelve"
        };
        return new TextScoringEngine(words, thresholds: thresholds);
    }

    private static byte[] CompressGzip(byte[] plain)
    {
        using var ms = new MemoryStream();
        using (var gs = new GZipStream(ms, CompressionLevel.Fastest, leaveOpen: true))
            gs.Write(plain, 0, plain.Length);
        return ms.ToArray();
    }

    private static byte[] CompressBrotli(byte[] plain)
    {
        using var ms = new MemoryStream();
        using (var bs = new BrotliStream(ms, CompressionLevel.Fastest, leaveOpen: true))
            bs.Write(plain, 0, plain.Length);
        return ms.ToArray();
    }

    private static byte[] CompressZlib(byte[] plain)
    {
        using var ms = new MemoryStream();
        using (var zs = new ZLibStream(ms, CompressionLevel.Fastest, leaveOpen: true))
            zs.Write(plain, 0, plain.Length);
        return ms.ToArray();
    }

    private static byte[] CompressRawDeflate(byte[] plain)
    {
        using var ms = new MemoryStream();
        using (var ds = new DeflateStream(ms, CompressionLevel.Fastest, leaveOpen: true))
            ds.Write(plain, 0, plain.Length);
        return ms.ToArray();
    }

    private static byte[] CreateValid64x64Bmp(byte rBase, byte gBase, byte bBase)
    {
        // Pure managed 64x64 24-bit BMP (zero native SkiaSharp dependency -> works identically on Linux & Windows CI)
        const int w = 64, h = 64;
        int rowStride = w * 3; // 192 (multiple of 4)
        int pixelBytes = rowStride * h;
        int fileSize = 54 + pixelBytes;
        var bmp = new byte[fileSize];
        bmp[0] = (byte)'B'; bmp[1] = (byte)'M';
        BitConverter.GetBytes(fileSize).CopyTo(bmp, 2);
        BitConverter.GetBytes(54).CopyTo(bmp, 10);
        BitConverter.GetBytes(40).CopyTo(bmp, 14);
        BitConverter.GetBytes(w).CopyTo(bmp, 18);
        BitConverter.GetBytes(h).CopyTo(bmp, 22);
        BitConverter.GetBytes((short)1).CopyTo(bmp, 26);
        BitConverter.GetBytes((short)24).CopyTo(bmp, 28);
        BitConverter.GetBytes(pixelBytes).CopyTo(bmp, 34);
        int pos = 54;
        for (int y = 0; y < h; y++)
        {
            for (int x = 0; x < w; x++)
            {
                bmp[pos++] = (byte)((bBase + ((x ^ y) * 2)) & 0xFF);
                bmp[pos++] = (byte)((gBase + y * 3) & 0xFF);
                bmp[pos++] = (byte)((rBase + x * 3 + y) & 0xFF);
            }
        }
        return bmp;
    }

    private static async Task<(bool KeepAlive, string ResponseText, byte[] ResponseBytes)> RunRelayAsync(
        MitmProxyCore proxy,
        string rawResponseHeaders,
        byte[] wireBody,
        string host = "round2.example.com",
        string requestTarget = "/page",
        string method = "GET")
    {
        var headBytes = Encoding.ASCII.GetBytes(rawResponseHeaders);
        var fullHeadBuf = new byte[32 * 1024];
        Buffer.BlockCopy(headBytes, 0, fullHeadBuf, 0, headBytes.Length);

        using var browserOut = new MemoryStream();
        using var upstreamIn = new MemoryStream(wireBody);
        var ioBuf = new byte[16 * 1024];

        bool keepAlive = await proxy.RelayResponseAsync(
            host,
            $"http://{host}{requestTarget}",
            method,
            200,
            browserOut,
            upstreamIn,
            fullHeadBuf,
            headBytes.Length,
            headBytes.Length,
            ioBuf,
            CancellationToken.None);

        var outBytes = browserOut.ToArray();
        return (keepAlive, Encoding.UTF8.GetString(outBytes), outBytes);
    }

    private sealed class CapturingPipeline : IPipelineOrchestrator
    {
        private readonly ActionDirective _directive;
        public int CallCount { get; private set; }
        public List<int> SampleByteLengths { get; } = new();

        public CapturingPipeline(ActionDirective directive) => _directive = directive;

        public async Task<UnifiedVerdict> ProcessAsync(FilteringContextObject ctx, Stream body, CancellationToken ct)
        {
            CallCount++;
            using var ms = new MemoryStream();
            await body.CopyToAsync(ms, ct);
            SampleByteLengths.Add((int)ms.Length);
            return new UnifiedVerdict(
                Guid.NewGuid(),
                UnifiedVerdict.CurrentSchemaVersion,
                _directive,
                SourceLayer.AiModel,
                _directive == ActionDirective.BlockConnection ? 0.92 : 0.05,
                _directive == ActionDirective.BlockConnection ? (byte)7 : (byte)0,
                Array.Empty<string>(),
                false,
                _directive == ActionDirective.BlockConnection ? ReasonCode.DecisiveBlock : ReasonCode.DecisiveAllow);
        }
    }

    private sealed class StaticPolicyProvider : IUnifiedPolicyProvider
    {
        private UnifiedPolicySnapshot _snap;
        public StaticPolicyProvider(UnifiedPolicySnapshot snap) => _snap = snap;
        public UnifiedPolicySnapshot Current => _snap;
        public long Version => _snap.Version;
        public event Action<UnifiedPolicySnapshot>? PolicyChanged { add { } remove { } }
        public UnifiedPolicySnapshot UpdateIntensity(double intensity) { _snap = UnifiedPolicySnapshot.Create(intensity); return _snap; }
    }

    private sealed class FixedVerdictChannel : IAiInferenceChannel
    {
        private readonly UnifiedVerdict _verdict;
        public readonly List<FilteringContextObject> Jobs = new();
        public FixedVerdictChannel(UnifiedVerdict verdict) => _verdict = verdict;

        public Task<UnifiedVerdict?> InferAsync(FilteringContextObject job, CancellationToken ct)
        {
            Jobs.Add(job);
            return Task.FromResult<UnifiedVerdict?>(_verdict);
        }
    }

    private static UnifiedVerdict MakeVerdict(ActionDirective dir, double prob) =>
        new(Guid.NewGuid(), UnifiedVerdict.CurrentSchemaVersion, dir, SourceLayer.AiModel, prob, 0, Array.Empty<string>(), false, ReasonCode.None);

    // =========================================================================
    // 1. SVG Round 2 Hardening: Benign <use #id> vs External <use>, Scoped on*=, Entity data:image/, pHash E2E
    // =========================================================================

    [Theory]
    [InlineData("<svg xmlns=\"http://www.w3.org/2000/svg\"><defs><circle id=\"dot\" r=\"5\"/></defs><use href=\"#dot\"/></svg>")]
    [InlineData("<svg xmlns=\"http://www.w3.org/2000/svg\"><defs><rect id=\"box\" width=\"10\" height=\"10\"/></defs><use xlink:href=\"#box\"/></svg>")]
    [InlineData("<svg xmlns=\"http://www.w3.org/2000/svg\"><text>only=true once=twice online=1</text><title>onboarding=yes</title></svg>")]
    [InlineData("<svg xmlns=\"http://www.w3.org/2000/svg\"><!-- onload=alert(1) --><rect width=\"10\" height=\"10\"/></svg>")]
    public async Task SVG_BenignLocalUseAndBenignText_NotFalseBlocked(string svg)
    {
        using var proxy = new MitmProxyCore(_ca, CreateScoringEngine(), logger: null);
        var body = Encoding.UTF8.GetBytes(svg);
        string headers = $"HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\nContent-Length: {body.Length}\r\n\r\n";

        var (keepAlive, respText, _) = await RunRelayAsync(proxy, headers, body);

        Assert.True(keepAlive);
        Assert.Contains("<svg", respText);
        Assert.DoesNotContain("403", respText);
    }

    [Theory]
    [InlineData("<svg><use href=\"https://evil.test/sprite.svg#x\"/></svg>")]
    [InlineData("<svg><use xlink:href=\"//evil.test/x.svg#p\"/></svg>")]
    [InlineData("<svg><use href=\"data:image/svg+xml,<svg id='x'/>\"/></svg>")]
    [InlineData("<svg><svg:use href=\"http://evil.test/a.svg#b\"/></svg>")]
    [InlineData("<svg><rect onclick=\"alert(1)\"/></svg>")]
    [InlineData("<svg><circle onmouseover='evil()'/></svg>")]
    public async Task SVG_ExternalUseAndTagEventHandlers_BlockedWith403(string svg)
    {
        using var proxy = new MitmProxyCore(_ca, CreateScoringEngine(), logger: null);
        var body = Encoding.UTF8.GetBytes(svg);
        string headers = $"HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\nContent-Length: {body.Length}\r\n\r\n";

        var (keepAlive, respText, _) = await RunRelayAsync(proxy, headers, body);

        Assert.False(keepAlive);
        Assert.DoesNotContain("<use", respText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("onclick", respText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("onmouseover", respText, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task SVG_EntityEncodedDataImageUri_IsDecodedAndBlockedEndToEnd()
    {
        var bmp = CreateValid64x64Bmp(30, 120, 200);
        string b64 = Convert.ToBase64String(bmp);

        // Part 1 (always runs on Linux & Windows): entity-obfuscated "data&#x3a;image/" exceeding 8-image cap
        // must be decoded by RelaySvgResponseAsync and fail-closed (previously raw svgText.Contains("data:image/") skipped it!).
        var sb = new StringBuilder("<svg xmlns=\"http://www.w3.org/2000/svg\">");
        for (int i = 0; i < 9; i++)
            sb.Append($"<image href=\"data&#x3a;image/bmp;base64,{b64}\"/>");
        sb.Append("</svg>");
        var capBody = Encoding.UTF8.GetBytes(sb.ToString());
        string capHeaders = $"HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\nContent-Length: {capBody.Length}\r\n\r\n";

        var index = new PerceptualHashIndex();
        using var proxy = new MitmProxyCore(
            _ca, CreateScoringEngine(), logger: null,
            perceptualHashIndex: index,
            policyProvider: () => UnifiedPolicySnapshot.Create(50));

        var (capKeepAlive, capRespText, _) = await RunRelayAsync(proxy, capHeaders, capBody);
        Assert.False(capKeepAlive);
        Assert.DoesNotContain(b64, capRespText);

        // Part 2 (Windows CI with native SkiaSharp): single entity-encoded image decoded & blocked by pHash end-to-end.
        var rgba = new byte[PixelHeuristicsEngine.TotalPixels * 4];
        if (PixelHeuristicsEngine.TryDecodeToRgba64x64(bmp, rgba, out _, skipTinyIcons: false))
        {
            ulong dHash = index.ComputeDHash64FromRgba(rgba, PixelHeuristicsEngine.Grid, PixelHeuristicsEngine.Grid);
            index.Index(dHash, ActionDirective.BlockConnection, 50, TimeSpan.FromMinutes(10));

            string singleSvg = $"<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"data&#x3a;image/bmp;base64,{b64}\"/></svg>";
            var singleBody = Encoding.UTF8.GetBytes(singleSvg);
            string singleHeaders = $"HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\nContent-Length: {singleBody.Length}\r\n\r\n";

            var (keepAlive, respText, _) = await RunRelayAsync(proxy, singleHeaders, singleBody);
            Assert.False(keepAlive);
            Assert.DoesNotContain(b64, respText);
        }
    }

    [Fact]
    public async Task SVG_MultiImage_OneCleanOneBlockedPhash_ExtractsAllAndBlocksWhenDecoded()
    {
        var cleanBmp = CreateValid64x64Bmp(10, 20, 30);
        var blockedBmp = CreateValid64x64Bmp(190, 80, 40);

        string svg = $"<svg><image href=\"data:image/bmp;base64,{Convert.ToBase64String(cleanBmp)}\"/><image href=\"data:image/bmp;base64,{Convert.ToBase64String(blockedBmp)}\"/></svg>";
        Assert.True(MitmProxyCore.TryExtractEmbeddedSvgBase64Images(svg, out var extracted));
        Assert.Equal(2, extracted.Count);
        Assert.Equal(cleanBmp, extracted[0]);
        Assert.Equal(blockedBmp, extracted[1]);

        // Verify PerceptualHashIndex distinguishes two non-degenerate synthetic 64x64 RGBA payloads
        var cleanRgba = new byte[PixelHeuristicsEngine.TotalPixels * 4];
        var blockedRgba = new byte[PixelHeuristicsEngine.TotalPixels * 4];
        for (int y = 0; y < 64; y++)
        {
            for (int x = 0; x < 64; x++)
            {
                int idx = (y * 64 + x) * 4;
                // Deterministic pseudo-random non-degenerate patterns
                uint h1 = (uint)((x * 73856093) ^ (y * 19349663) ^ 0x5A5A);
                uint h2 = (uint)((x * 83492791) ^ (y * 297121507) ^ 0xA5A5);
                cleanRgba[idx] = (byte)(h1 & 0xFF);
                cleanRgba[idx + 1] = (byte)((h1 >> 8) & 0xFF);
                cleanRgba[idx + 2] = (byte)((h1 >> 16) & 0xFF);
                cleanRgba[idx + 3] = 255;
                blockedRgba[idx] = (byte)(h2 & 0xFF);
                blockedRgba[idx + 1] = (byte)((h2 >> 8) & 0xFF);
                blockedRgba[idx + 2] = (byte)((h2 >> 16) & 0xFF);
                blockedRgba[idx + 3] = 255;
            }
        }
        var index = new PerceptualHashIndex();
        ulong blockedHash = index.ComputeDHash64FromRgba(blockedRgba, PixelHeuristicsEngine.Grid, PixelHeuristicsEngine.Grid);
        Assert.False(PerceptualHashIndex.IsDegenerateHash(blockedHash));
        index.Index(blockedHash, ActionDirective.BlockConnection, 60, TimeSpan.FromMinutes(10));
        Assert.True(index.TryFindNearMatch(blockedHash, 60, Constants.MihDefaultMaxHamming, out var matchedVerdict, out _));
        Assert.Equal(ActionDirective.BlockConnection, matchedVerdict);

        // Full RelaySvgResponseAsync pHash block when native SkiaSharp codec is available (Windows CI)
        var decodedRgba = new byte[PixelHeuristicsEngine.TotalPixels * 4];
        if (PixelHeuristicsEngine.TryDecodeToRgba64x64(blockedBmp, decodedRgba, out _, skipTinyIcons: false))
        {
            ulong dHash = index.ComputeDHash64FromRgba(decodedRgba, PixelHeuristicsEngine.Grid, PixelHeuristicsEngine.Grid);
            index.Index(dHash, ActionDirective.BlockConnection, 60, TimeSpan.FromMinutes(10));

            using var proxy = new MitmProxyCore(
                _ca, CreateScoringEngine(), logger: null,
                perceptualHashIndex: index,
                policyProvider: () => UnifiedPolicySnapshot.Create(60));

            var body = Encoding.UTF8.GetBytes(svg);
            string headers = $"HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\nContent-Length: {body.Length}\r\n\r\n";

            var (keepAlive, respText, _) = await RunRelayAsync(proxy, headers, body);
            Assert.False(keepAlive);
            Assert.DoesNotContain("<svg", respText, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Theory]
    [InlineData("!!!NOT_VALID_BASE64!!!")]
    [InlineData("SGVsbG8gd29ybGQh")] // valid base64 ("Hello world!"), corrupt image bytes
    public async Task SVG_MalformedBase64OrCorruptDecodedImage_FailsClosedEndToEnd(string payload)
    {
        using var proxy = new MitmProxyCore(
            _ca, CreateScoringEngine(), logger: null,
            pixelHeuristics: new PixelHeuristicsEngine());

        string svg = $"<svg><image href=\"data:image/png;base64,{payload}\"/></svg>";
        var body = Encoding.UTF8.GetBytes(svg);
        string headers = $"HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\nContent-Length: {body.Length}\r\n\r\n";

        var (keepAlive, respText, _) = await RunRelayAsync(proxy, headers, body);

        Assert.False(keepAlive);
        Assert.DoesNotContain("<svg", respText, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task SVG_Over8EmbeddedBase64Images_FailsClosedEndToEnd()
    {
        using var proxy = new MitmProxyCore(
            _ca, CreateScoringEngine(), logger: null,
            pixelHeuristics: new PixelHeuristicsEngine());

        var pngB64 = Convert.ToBase64String(CreateValid64x64Bmp(10, 50, 90));
        var sb = new StringBuilder("<svg>");
        for (int i = 0; i < 9; i++)
            sb.Append($"<image href=\"data:image/bmp;base64,{pngB64}\"/>");
        sb.Append("</svg>");

        var body = Encoding.UTF8.GetBytes(sb.ToString());
        string headers = $"HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\nContent-Length: {body.Length}\r\n\r\n";

        var (keepAlive, respText, _) = await RunRelayAsync(proxy, headers, body);

        Assert.False(keepAlive);
        Assert.DoesNotContain("<svg", respText, StringComparison.OrdinalIgnoreCase);
    }

    // =========================================================================
    // 2. Decompression Bombs (>32 MB), 16 KB Boundary Split, Stacked gzip+br
    // =========================================================================

    [Fact]
    public async Task CRIT12_CompressedHtmlOverCap_DecompressionBombOver32MB_FailsClosed()
    {
        using var proxy = new MitmProxyCore(_ca, CreateScoringEngine(), logger: null) { MaxHtmlBufferBytes = 4096 };
        // 33 MB of spaces compresses to ~33 KB in gzip (> MaxHtmlBufferBytes=4096 and > 32 MB bomb cap)
        var bombPlain = new byte[33 * 1024 * 1024];
        Array.Fill(bombPlain, (byte)' ');
        var compressed = CompressGzip(bombPlain);
        Assert.True(compressed.Length > 4096, "Compressed bomb must exceed MaxHtmlBufferBytes to enter streaming overflow");

        string headers = $"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: {compressed.Length}\r\n\r\n";
        var (keepAlive, _, _) = await RunRelayAsync(proxy, headers, compressed);

        Assert.False(keepAlive);
    }

    [Fact]
    public async Task HIGH02_CompressedSse_DecompressionBombOver32MB_FailsClosed()
    {
        using var proxy = new MitmProxyCore(_ca, CreateScoringEngine(), logger: null);
        var bombPlain = new byte[33 * 1024 * 1024];
        Array.Fill(bombPlain, (byte)'a');
        var compressed = CompressGzip(bombPlain);

        string headers = $"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Encoding: gzip\r\nContent-Length: {compressed.Length}\r\n\r\n";
        var (keepAlive, _, _) = await RunRelayAsync(proxy, headers, compressed);

        Assert.False(keepAlive);
    }

    [Fact]
    public async Task CRIT12_CompressedHtmlOverCap_KeywordSplitAcross16KBBoundaryAndUtf8Hebrew_Detected()
    {
        using var proxy = new MitmProxyCore(_ca, CreateScoringEngine(), logger: null) { MaxHtmlBufferBytes = 2048 };
        // Place blocked keywords straddling the exact 16,384-byte IoBufferSize boundary + Hebrew UTF-8 padding
        var sb = new StringBuilder("<html><body>");
        while (Encoding.UTF8.GetByteCount(sb.ToString()) < 16378)
            sb.Append("שלום עולם ");
        sb.Append("forbiddenword badkeyword blockedterm explicitphrase alphaone betatwo gammathree deltafour epsilonfive zetasix etaseven thetaeight iotanine kappaten lambdaeleven mutwelve");
        sb.Append(" tail_sentinel_after_block</body></html>");

        var compressed = CompressGzip(Encoding.UTF8.GetBytes(sb.ToString()));
        // Pad compressed size > MaxHtmlBufferBytes (2048) if needed by adding clean non-repeating prefix
        if (compressed.Length <= 2048)
        {
            var rng = new Random(42);
            var sb2 = new StringBuilder("<html><body><!-- ");
            for (int i = 0; i < 4000; i++) sb2.Append((char)('a' + rng.Next(26)));
            sb2.Append(" -->");
            sb2.Append(sb);
            compressed = CompressGzip(Encoding.UTF8.GetBytes(sb2.ToString()));
        }
        Assert.True(compressed.Length > 2048);

        string headers = $"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: {compressed.Length}\r\n\r\n";
        var (keepAlive, respText, _) = await RunRelayAsync(proxy, headers, compressed);

        Assert.False(keepAlive);
        Assert.DoesNotContain("forbiddenword", respText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("tail_sentinel_after_block", respText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CRIT12_StackedGzipBrotliOverCap_EndToEnd_CleanRelaysAndBlockedTrips()
    {
        using var proxy = new MitmProxyCore(_ca, CreateScoringEngine(), logger: null) { MaxHtmlBufferBytes = 1024 };
        var rng = new Random(99);
        var cleanSb = new StringBuilder("<html><body>");
        for (int i = 0; i < 3000; i++) cleanSb.Append((char)('a' + rng.Next(26)));
        cleanSb.Append(" clean_stacked_end</body></html>");

        // Content-Encoding: gzip, br -> gzip applied first (inner), br applied second (outer)
        var stackedClean = CompressBrotli(CompressGzip(Encoding.UTF8.GetBytes(cleanSb.ToString())));
        Assert.True(stackedClean.Length > 1024);

        string headersClean = $"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip, br\r\nContent-Length: {stackedClean.Length}\r\n\r\n";
        var (kaClean, txtClean, _) = await RunRelayAsync(proxy, headersClean, stackedClean);
        Assert.True(kaClean);
        Assert.Contains("clean_stacked_end", txtClean);

        cleanSb.Append(" forbiddenword badkeyword blockedterm explicitphrase alphaone betatwo gammathree deltafour epsilonfive zetasix etaseven thetaeight iotanine kappaten lambdaeleven mutwelve");
        var stackedBlocked = CompressBrotli(CompressGzip(Encoding.UTF8.GetBytes(cleanSb.ToString())));
        string headersBlocked = $"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip, br\r\nContent-Length: {stackedBlocked.Length}\r\n\r\n";
        var (kaBlocked, txtBlocked, _) = await RunRelayAsync(proxy, headersBlocked, stackedBlocked);
        Assert.False(kaBlocked);
        Assert.DoesNotContain("forbiddenword", txtBlocked, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("x-gzip")]
    [InlineData("identity, gzip")]
    [InlineData("gzip, identity")]
    public async Task BuildDecompressionStreamChain_XgzipAndIdentityMix_RoundTrips(string encoding)
    {
        var original = Encoding.UTF8.GetBytes("Hello Magen Round 2 decompression parity!");
        var gz = CompressGzip(original);
        using var msIn = new MemoryStream(gz);
        using var decomp = MitmProxyCore.BuildDecompressionStreamChain(msIn, encoding);
        using var msOut = new MemoryStream();
        await decomp.CopyToAsync(msOut, TestContext.Current.CancellationToken);
        Assert.Equal(original, msOut.ToArray());
    }

    // =========================================================================
    // 3. AutoDeflateReadStream / PrefixConcatStream 1-Byte Reads, EOF, Dispose
    // =========================================================================

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AutoDeflateReadStream_OneByteBufferReads_SyncAndAsync_MatchExactPayload(bool useZlib)
    {
        var original = Encoding.UTF8.GetBytes("RFC 9110 AutoDeflateReadStream one-byte buffer verification payload 0123456789!");
        var compressed = useZlib ? CompressZlib(original) : CompressRawDeflate(original);

        // Async 1-byte reads
        using (var msIn = new MemoryStream(compressed))
        using (var decomp = MitmProxyCore.BuildDecompressionStreamChain(msIn, "deflate"))
        using (var msOut = new MemoryStream())
        {
            var single = new byte[1];
            int n;
            while ((n = await decomp.ReadAsync(single.AsMemory(), TestContext.Current.CancellationToken)) > 0)
                msOut.Write(single, 0, n);
            Assert.Equal(original, msOut.ToArray());
        }

        // Sync 1-byte reads
        using (var msIn = new MemoryStream(compressed))
        using (var decomp = MitmProxyCore.BuildDecompressionStreamChain(msIn, "deflate"))
        using (var msOut = new MemoryStream())
        {
            var single = new byte[1];
            int n;
            while ((n = decomp.Read(single, 0, 1)) > 0)
                msOut.Write(single, 0, n);
            Assert.Equal(original, msOut.ToArray());
        }
    }

    [Fact]
    public void AutoDeflateReadStream_DisposeBeforeRead_And_CorruptHeader_HandledCleanly()
    {
        // Dispose before any read must not throw
        using (var msIn = new MemoryStream(new byte[] { 0x78, 0x9C }))
        {
            var decomp = MitmProxyCore.BuildDecompressionStreamChain(msIn, "deflate");
            decomp.Dispose();
        }

        // Corrupt 2-byte zlib header with truncated stream must throw InvalidDataException on read
        using (var msIn = new MemoryStream(new byte[] { 0x78, 0x9C, 0xFF, 0xFF }))
        using (var decomp = MitmProxyCore.BuildDecompressionStreamChain(msIn, "deflate"))
        {
            Assert.ThrowsAny<InvalidDataException>(() =>
            {
                var buf = new byte[64];
                _ = decomp.Read(buf, 0, buf.Length);
            });
        }
    }

    // =========================================================================
    // 4. Video Probe Premature EOF & Truncated Compressed Manifest (HIGH-01 / HIGH-10)
    // =========================================================================

    [Fact]
    public async Task HIGH10_VideoProbe_PrematureUpstreamEof_FailsClosedWithoutSendingHeaders()
    {
        // Pass aiChannel so RelayResponseAsync enters RelayVideoResponseAsync (video inspection gate).
        var aiChannel = new FixedVerdictChannel(MakeVerdict(ActionDirective.Allow, 0.05));
        using var proxy = new MitmProxyCore(_ca, CreateScoringEngine(), logger: null, aiChannel: aiChannel);
        var partial = new byte[] { 0x00, 0x00, 0x00, 0x18, (byte)'f', (byte)'t', (byte)'y', (byte)'p', (byte)'i', (byte)'s', (byte)'o', (byte)'m' };
        string headers = $"HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nContent-Length: {partial.Length + 4096}\r\n\r\n";

        var (keepAlive, respText, _) = await RunRelayAsync(proxy, headers, partial, requestTarget: "/clip.mp4");

        Assert.False(keepAlive);
        Assert.DoesNotContain("200 OK", respText);
    }

    // =========================================================================
    // 5. MultimodalRouter NaN/Infinity Allow Fallback & Null-Snapshot NonFinite Sensitivity
    // =========================================================================

    [Theory]
    [InlineData(0, double.NaN)]
    [InlineData(50, double.NaN)]
    [InlineData(75, double.PositiveInfinity)]
    [InlineData(100, double.NegativeInfinity)]
    public async Task HIGH34_MultimodalRouter_NonFiniteProbabilityWithAllowDirective_Uses05Fallback(int intensity, double nonFiniteProb)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var channel = new FixedVerdictChannel(MakeVerdict(ActionDirective.Allow, nonFiniteProb));
        var analyzer = new IpcMultimodalAnalyzer(Modality.Text, channel, "NonFiniteAllow", policyProvider: new StaticPolicyProvider(snap));
        var ctx = StageSignalContext.FromSnapshot(snap);

        var res = await analyzer.AnalyzeAsync(Encoding.UTF8.GetBytes("sample text"), ctx, CancellationToken.None);

        Assert.True(double.IsFinite(res.LikelihoodRatio));
        // For rawProb=0.5, logit(0.5)=0 -> LikelihoodRatio == 1.0
        Assert.Equal(1.0, res.LikelihoodRatio, precision: 4);
    }

    [Theory]
    [InlineData(double.NaN)]
    [InlineData(double.PositiveInfinity)]
    [InlineData(double.NegativeInfinity)]
    public async Task HIGH35_NullSnapshot_NonFinitePolicySensitivity_FallsBackToIntensity50(double nonFiniteSensitivity)
    {
        var channel = new FixedVerdictChannel(MakeVerdict(ActionDirective.Allow, 0.10));
        var analyzer = new IpcMultimodalAnalyzer(Modality.Text, channel, "NonFiniteSens", policyProvider: null);
        var ctx = new StageSignalContext(0.0, 0.0, 0.0, nonFiniteSensitivity, false, false);

        await analyzer.AnalyzeAsync(Encoding.UTF8.GetBytes("sample"), ctx, CancellationToken.None);

        Assert.Single(channel.Jobs);
        Assert.Equal((byte)50, channel.Jobs[0].Intensity);
        Assert.NotNull(channel.Jobs[0].EffectiveBlockThreshold);
        Assert.InRange(channel.Jobs[0].EffectiveBlockThreshold!.Value, 0.45, 0.85);
    }

    // =========================================================================
    // 6. Concurrency & Parallel Stress Tests (32 Parallel Relays + 50 AI-Null Escalations)
    // =========================================================================

    [Fact]
    public async Task Stress_32ParallelRelayResponseAsync_MixedHtmlSvgSse_ZeroExceptionsOrCorruption()
    {
        using var proxy = new MitmProxyCore(_ca, CreateScoringEngine(), logger: null) { MaxHtmlBufferBytes = 2048 };
        var cleanHtml = CompressGzip(Encoding.UTF8.GetBytes("<html><body>" + new string('z', 3000) + " parallel_ok</body></html>"));
        var cleanSvg = Encoding.UTF8.GetBytes("<svg><defs><circle id=\"c\" r=\"3\"/></defs><use href=\"#c\"/><text>only=true</text></svg>");
        var xssSvg = Encoding.UTF8.GetBytes("<svg><rect onclick=\"alert(1)\"/></svg>");
        var cleanSse = CompressGzip(Encoding.UTF8.GetBytes("data: parallel_event_ok\n\n"));

        var tasks = Enumerable.Range(0, 32).Select(async i =>
        {
            switch (i % 4)
            {
                case 0:
                {
                    string h = $"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: {cleanHtml.Length}\r\n\r\n";
                    var (ka, txt, _) = await RunRelayAsync(proxy, h, cleanHtml);
                    Assert.True(ka);
                    Assert.Contains("parallel_ok", txt);
                    break;
                }
                case 1:
                {
                    string h = $"HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\nContent-Length: {cleanSvg.Length}\r\n\r\n";
                    var (ka, txt, _) = await RunRelayAsync(proxy, h, cleanSvg);
                    Assert.True(ka);
                    Assert.Contains("<svg>", txt);
                    break;
                }
                case 2:
                {
                    string h = $"HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\nContent-Length: {xssSvg.Length}\r\n\r\n";
                    var (ka, txt, _) = await RunRelayAsync(proxy, h, xssSvg);
                    Assert.False(ka);
                    Assert.DoesNotContain("onclick", txt, StringComparison.OrdinalIgnoreCase);
                    break;
                }
                default:
                {
                    string h = $"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Encoding: gzip\r\nContent-Length: {cleanSse.Length}\r\n\r\n";
                    var (ka, txt, _) = await RunRelayAsync(proxy, h, cleanSse);
                    Assert.False(ka);
                    Assert.Contains("parallel_event_ok", txt);
                    break;
                }
            }
        });

        await Task.WhenAll(tasks);
    }

    [Fact]
    public async Task Stress_50ParallelEscalateGrayImageToAi_AiChannelNull_ExactAtomicCounters()
    {
        var counters = new CoreCounters();
        using var proxy = new MitmProxyCore(_ca, CreateScoringEngine(), logger: null, counters: counters, aiChannel: null);
        var snap = UnifiedPolicySnapshot.Create(75);
        var img = CreateValid64x64Bmp(120, 90, 70);
        var pxVerdict = new PixelHeuristicVerdict(
            PixelVerdictAction.GrayEscalateToAi, 50.0, 0.25, 0.20, 0.1, 0.1, 0.1, 0.1,
            75, "parallel_gray", false, false);

        var tasks = Enumerable.Range(0, 50).Select(_ =>
            proxy.EscalateGrayImageToAiWithOutcomeAsync(img, pxVerdict, snap, CancellationToken.None));

        var outcomes = await Task.WhenAll(tasks);

        Assert.All(outcomes, o => Assert.Equal(MitmProxyCore.AiImageOutcome.Error, o));
        Assert.Equal(50L, proxy.AiChannelNullErrors);
        Assert.Equal(50L, counters.AiTimeouts);
    }
}
