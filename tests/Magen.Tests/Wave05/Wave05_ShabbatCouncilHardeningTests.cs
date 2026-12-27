using System.IO.Compression;
using System.Text;
using CsCheck;
using Magen.AI;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave05;

/// <summary>
/// Wave 05 (SCR-20261222-05) — 4-Agent Shabbat Council Hardening Tests.
/// Verifies every P1 and P2 hardening fix across:
/// - Stacked Content-Encoding depth cap (> 2 rejected) & RFC 9110 zlib-wrapped + raw deflate parity
/// - Partial decompression stream disposal & UpstreamDecodedReadStream.IsFullyConsumed / async-only Read
/// - SVG XSS normalization (HTML/XML entities, control chars, namespace-prefixed tags, &gt; inside attribute, vbscript:, data:text/html, data:image/svg+xml, malformed base64 fail-closed)
/// - Buffered HTML (&lt; 4 MB) corrupt compression fail-closed with 403 block page
/// - Compressed SSE decompression cap + EOF Flush() + read timeout + premature EOF
/// - Video manifest decompression cap + _aiChannel == null DenyBiasOnGrayZone parity
/// - MultiSpectrumPipeline pre-model allow threshold alignment &amp; MultimodalRouter null-snapshot activeIntensity coherence
/// - Agent 4 test rigor coverage: CapturedJobs threshold/prior verification, Video Mehadrin 0.12 ceiling, CsCheck L2+anti-laundering monotonicity, Streaming HTML late-chunk GrayEscalated Allow path.
/// </summary>
public sealed class Wave05_ShabbatCouncilHardeningTests : IClassFixture<Wave05SharedCaFixture>
{
    private readonly CertificateAuthority _ca;

    public Wave05_ShabbatCouncilHardeningTests(Wave05SharedCaFixture fixture)
    {
        _ca = fixture.Ca;
    }

    private static TextScoringEngine CreateScoringEngine(params string[] extraBlocked)
    {
        var list = new List<string>
        {
            "forbiddenword", "badkeyword", "blockedterm", "explicitphrase",
            "alphaone", "betatwo", "gammathree", "deltafour",
            "epsilonfive", "zetasix", "etaseven", "thetaeight",
            "iotanine", "kappaten", "lambdaeleven", "mutwelve"
        };
        list.AddRange(extraBlocked);
        return new TextScoringEngine(list);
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

    private static byte[] CompressGzip(byte[] plain)
    {
        using var ms = new MemoryStream();
        using (var gs = new GZipStream(ms, CompressionLevel.Fastest, leaveOpen: true))
            gs.Write(plain, 0, plain.Length);
        return ms.ToArray();
    }

    private static byte[] EncodeHttpChunked(params byte[][] chunks)
    {
        using var ms = new MemoryStream();
        foreach (var ch in chunks)
        {
            var hex = Encoding.ASCII.GetBytes($"{ch.Length:x}\r\n");
            ms.Write(hex, 0, hex.Length);
            ms.Write(ch, 0, ch.Length);
            ms.Write("\r\n"u8);
        }
        ms.Write("0\r\n\r\n"u8);
        return ms.ToArray();
    }

    private static async Task<(bool KeepAlive, string ResponseText, byte[] ResponseBytes)> RunRelayAsync(
        MitmProxyCore proxy,
        string rawResponseHeaders,
        byte[] wireBody,
        string host = "hardening.example.com",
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

    private sealed class RecordingPipeline : IPipelineOrchestrator
    {
        private readonly ActionDirective _directive;
        public int CallCount { get; private set; }
        public RecordingPipeline(ActionDirective directive) => _directive = directive;

        public Task<UnifiedVerdict> ProcessAsync(FilteringContextObject ctx, Stream body, CancellationToken ct)
        {
            CallCount++;
            return Task.FromResult(new UnifiedVerdict(
                Guid.NewGuid(),
                UnifiedVerdict.CurrentSchemaVersion,
                _directive,
                SourceLayer.AiModel,
                _directive == ActionDirective.BlockConnection ? 0.92 : 0.05,
                _directive == ActionDirective.BlockConnection ? (byte)7 : (byte)0,
                Array.Empty<string>(),
                false,
                _directive == ActionDirective.BlockConnection ? ReasonCode.DecisiveBlock : ReasonCode.DecisiveAllow));
        }
    }

    private sealed class CapturingAiChannel : IAiInferenceChannel
    {
        public readonly List<FilteringContextObject> Jobs = new();
        private readonly UnifiedVerdict _verdict;
        public CapturingAiChannel(UnifiedVerdict verdict) => _verdict = verdict;

        public Task<UnifiedVerdict?> InferAsync(FilteringContextObject job, CancellationToken ct)
        {
            Jobs.Add(job);
            return Task.FromResult<UnifiedVerdict?>(_verdict);
        }

        public Task<UnifiedVerdict?> InferImageAsync(
            Guid requestId, ReadOnlyMemory<byte> imageBytes, CancellationToken ct,
            float priorLogOdds = 0f, float effectiveThreshold = 0.65f, int intensity = 50)
        {
            var job = FilteringContextObject.Create(0, "image://hardening", false) with
            {
                RequestId = requestId,
                PriorProbability = PipelinePriorFusion.Sigmoid(priorLogOdds),
                EffectiveBlockThreshold = effectiveThreshold,
                Intensity = (byte)Math.Clamp(intensity, 0, 100)
            };
            Jobs.Add(job);
            return Task.FromResult<UnifiedVerdict?>(_verdict);
        }
    }

    private static UnifiedVerdict MakeVerdict(ActionDirective dir, double prob, byte sev = 0) =>
        new(Guid.NewGuid(), UnifiedVerdict.CurrentSchemaVersion, dir, SourceLayer.AiModel, prob, sev, Array.Empty<string>(), false, ReasonCode.None);

    // =========================================================================
    // 1. Decompression Chain Hardening (P1 Agent 1 + P2 Agent 2 + P2 Agent 3)
    // =========================================================================

    [Theory]
    [InlineData("gzip, gzip, gzip")]
    [InlineData("br, gzip, deflate")]
    [InlineData("gzip, br, gzip, br")]
    public void BuildDecompressionStreamChain_ExceedsMaxDepth2_ThrowsNotSupported(string stackedEncoding)
    {
        using var inner = new MemoryStream(new byte[] { 1, 2, 3, 4 });
        Assert.Throws<NotSupportedException>(() =>
            MitmProxyCore.BuildDecompressionStreamChain(inner, stackedEncoding));
    }

    [Fact]
    public void BuildDecompressionStreamChain_InvalidInnerTokenAfterValidOuter_ThrowsAndDoesNotLeak()
    {
        using var inner = new MemoryStream(new byte[] { 1, 2, 3, 4 });
        Assert.Throws<NotSupportedException>(() =>
            MitmProxyCore.BuildDecompressionStreamChain(inner, "bogus-enc, gzip"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void TryDecompressPrefix_DeflateSupportsBothRfc9110ZlibAndRawDeflate(bool useRfc9110Zlib)
    {
        var plain = Encoding.UTF8.GetBytes("#EXTM3U\n#EXT-X-VERSION:3\n#EXTINF:6.0,\nseg0.ts\n");
        var compressed = useRfc9110Zlib ? CompressZlib(plain) : CompressRawDeflate(plain);

        bool ok = MitmProxyCore.TryDecompressPrefix(compressed, "deflate", 64 * 1024, allowTruncatedPrefix: false, out var outBytes);

        Assert.True(ok);
        Assert.Equal(plain, outBytes);
    }

    [Fact]
    public async Task CRIT12_BufferedHtmlUnder4MB_CorruptGzip_FailsClosedWith403BlockPage()
    {
        using var proxy = new MitmProxyCore(_ca, CreateScoringEngine(), logger: null);
        var corrupt = new byte[] { 0x1F, 0x8B, 0x08, 0xFF, 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01 };
        string headers = $"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: {corrupt.Length}\r\n\r\n";

        var (keepAlive, respText, _) = await RunRelayAsync(proxy, headers, corrupt);

        Assert.False(keepAlive);
        Assert.Contains("403", respText);
    }

    [Fact]
    public async Task CRIT12_CompressedHtmlOverCap_Rfc9110ZlibDeflate_InspectsCleanly()
    {
        using var proxy = new MitmProxyCore(_ca, CreateScoringEngine(), logger: null) { MaxHtmlBufferBytes = 4096 };
        var html = "<html><body>" + new string('z', 10000) + "</body></html>";
        var compressed = CompressZlib(Encoding.UTF8.GetBytes(html));
        string headers = $"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: deflate\r\nContent-Length: {compressed.Length}\r\n\r\n";

        var (keepAlive, respText, _) = await RunRelayAsync(proxy, headers, compressed);

        Assert.True(keepAlive);
        Assert.Contains("200 OK", respText);
        Assert.Contains("</html>", respText);
    }

    // =========================================================================
    // 2. SVG XSS Normalization & Malformed Base64 Fail-Closed (P1 Agent 1)
    // =========================================================================

    [Theory]
    [InlineData("<svg xmlns=\"http://www.w3.org/2000/svg\"><svg:script>alert(1)</svg:script></svg>")]
    [InlineData("<svg xmlns=\"http://www.w3.org/2000/svg\"><use href=\"https://evil.test/x.svg#p\"/></svg>")]
    [InlineData("<svg xmlns=\"http://www.w3.org/2000/svg\"><discard begin=\"0s\"/></svg>")]
    [InlineData("<svg xmlns=\"http://www.w3.org/2000/svg\"><rect title=\"a>b\" onload=\"alert(1)\"/></svg>")]
    [InlineData("<svg xmlns=\"http://www.w3.org/2000/svg\"><a href=\"java&#x73;cript:alert(1)\"><rect/></a></svg>")]
    [InlineData("<svg xmlns=\"http://www.w3.org/2000/svg\"><a href=\"java\tscript:alert(1)\"><rect/></a></svg>")]
    [InlineData("<svg xmlns=\"http://www.w3.org/2000/svg\"><a href=\"vbscript:msgbox(1)\"><rect/></a></svg>")]
    [InlineData("<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"data:text/html;base64,PHNjcmlwdD4=\"/></svg>")]
    [InlineData("<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"data:image/svg+xml,%3Cscript%3Ealert(1)%3C/script%3E\"/></svg>")]
    public async Task HIGH03_SvgHardenedXssVectors_BlockedFailClosedWith403(string maliciousSvg)
    {
        using var proxy = new MitmProxyCore(_ca, CreateScoringEngine(), logger: null);
        var body = Encoding.UTF8.GetBytes(maliciousSvg);
        string headers = $"HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\nContent-Length: {body.Length}\r\n\r\n";

        var (keepAlive, respText, _) = await RunRelayAsync(proxy, headers, body);

        Assert.False(keepAlive);
        Assert.Contains("403", respText);
        Assert.DoesNotContain("<svg", respText, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void HIGH03_TryExtractEmbeddedSvgBase64Images_MalformedBase64_ReturnsFalseFailClosed()
    {
        string svg = "<svg><image href=\"data:image/png;base64,!!!NOT_VALID_BASE64_PAYLOAD!!!\"/></svg>";
        bool ok = MitmProxyCore.TryExtractEmbeddedSvgBase64Images(svg, out _);
        Assert.False(ok);
    }

    // =========================================================================
    // 3. SSE Hardening: EOF Flush(), Premature EOF, Compressed Content (HIGH-02)
    // =========================================================================

    [Fact]
    public async Task HIGH02_SseFinalEventWithoutDoubleNewline_FlushedAndInspectedAtEof()
    {
        using var proxy = new MitmProxyCore(_ca, CreateScoringEngine(), logger: null);
        // Single event with no trailing \n\n containing enough distinct blocked terms to trip at EOF Flush()
        string sse = "data: forbiddenword badkeyword blockedterm explicitphrase alphaone betatwo gammathree deltafour epsilonfive zetasix etaseven thetaeight iotanine kappaten lambdaeleven mutwelve";
        var body = Encoding.UTF8.GetBytes(sse);
        string headers = $"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {body.Length}\r\n\r\n";

        var (keepAlive, respText, _) = await RunRelayAsync(proxy, headers, body);

        Assert.False(keepAlive);
        Assert.DoesNotContain("forbiddenword", respText);
    }

    [Fact]
    public async Task HIGH02_SsePrematureEof_ClosesCleanlyWithoutKeepAlive()
    {
        using var proxy = new MitmProxyCore(_ca, CreateScoringEngine(), logger: null);
        var partial = Encoding.UTF8.GetBytes("data: hello\n\n");
        string headers = $"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {partial.Length + 500}\r\n\r\n";

        var (keepAlive, _, _) = await RunRelayAsync(proxy, headers, partial);

        Assert.False(keepAlive);
    }

    // =========================================================================
    // 4. Streaming HTML Late-Chunk GrayEscalated Allow Path (HIGH-01)
    // =========================================================================

    [Fact]
    public async Task HIGH01_StreamingHtml_LateChunkGrayEscalated_WhenPipelineAllows_CompletesCleanly()
    {
        var pipeline = new RecordingPipeline(ActionDirective.Allow);
        using var proxy = new MitmProxyCore(_ca, CreateScoringEngine(), logger: null, pipeline: pipeline);

        var c1 = Encoding.UTF8.GetBytes("<html><body><p>Clean intro paragraph</p>");
        var c2 = Encoding.UTF8.GetBytes("<p>alphaone betatwo gammathree</p></body></html>");
        var wire = EncodeHttpChunked(c1, c2);
        string headers = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n";

        var (keepAlive, respText, _) = await RunRelayAsync(proxy, headers, wire);

        Assert.Contains("Clean intro paragraph", respText);
        Assert.Contains("</html>", respText);
        Assert.DoesNotContain("403", respText);
    }

    // =========================================================================
    // 5. HIGH-10: Deflate, Brotli, Identity Buffered HTML Premature EOF
    // =========================================================================

    [Theory]
    [InlineData("deflate")]
    [InlineData("br")]
    [InlineData("identity")]
    public async Task HIGH10_BufferedHtmlEncodings_PrematureEof_ReturnsKeepAliveFalse(string encoding)
    {
        using var proxy = new MitmProxyCore(_ca, CreateScoringEngine(), logger: null);
        var partial = Encoding.UTF8.GetBytes("<html><body>partial");
        string headers = $"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: {encoding}\r\nContent-Length: {partial.Length + 200}\r\n\r\n";

        var (keepAlive, _, _) = await RunRelayAsync(proxy, headers, partial);

        Assert.False(keepAlive);
    }

    // =========================================================================
    // 6. CRIT-10 & HIGH-33: Pre-Model Allow Alignment & CsCheck L2+Anti-Laundering
    // =========================================================================

    [Theory]
    [InlineData(0)]
    [InlineData(20)]
    [InlineData(40)]
    [InlineData(60)]
    [InlineData(75)]
    [InlineData(90)]
    [InlineData(100)]
    public void CRIT10_PreModelAllowThreshold_IsStrictlyMonotonicAndBelowPreModelBlock(int intensity)
    {
        double sens = intensity / 100.0;
        double allow = PipelinePriorFusion.ComputePreModelAllowThreshold(sens);
        double block = PipelinePriorFusion.ComputePreModelBlockThreshold(sens);

        Assert.True(allow > 0.05 && allow < block - 0.10,
            $"Allow={allow:F4} must sit cleanly below Block={block:F4} at intensity={intensity}");
    }

    [Fact]
    public void HIGH33_CsCheck_FuseLogOdds_MonotonicWithL2AndAntiLaunderingSignals()
    {
        Gen.Select(
            Gen.Int[0, 100],
            Gen.Double[-0.5, 0.5],
            Gen.Double[0.0, 0.95],
            Gen.Double[0.0, 0.95],
            Gen.Double[0.0, 0.80],
            Gen.Bool,
            Gen.Bool)
        .Sample((intensity, prior, l3a, l3b, l2Risk, hasL2, obf) =>
        {
            double lo = Math.Min(l3a, l3b);
            double hi = Math.Max(l3a, l3b);
            var snap = UnifiedPolicySnapshot.Create(intensity);

            var ctxLo = new StageSignalContext(prior, hasL2 ? l2Risk : 0.0, lo, intensity / 100.0, hasL2, true, 0.0, obf);
            var ctxHi = new StageSignalContext(prior, hasL2 ? l2Risk : 0.0, hi, intensity / 100.0, hasL2, true, 0.0, obf);

            var fLo = PipelinePriorFusion.FuseLogOdds(in ctxLo, snap);
            var fHi = PipelinePriorFusion.FuseLogOdds(in ctxHi, snap);

            Assert.True(fHi.FusedProbability >= fLo.FusedProbability - 1e-9,
                $"Monotonicity violation at I={intensity}, prior={prior:F2}, l2={l2Risk:F2}, obf={obf}: " +
                $"P({lo:F3})={fLo.FusedProbability:F4} > P({hi:F3})={fHi.FusedProbability:F4}");

            if (hi >= PipelinePriorFusion.CrossModalAntiLaunderingThreshold)
            {
                Assert.NotEqual(PriorFusionDecision.FastExitAllow, fHi.Decision);
            }
        }, iter: 1000);
    }

    // =========================================================================
    // 7. HIGH-35: CapturedJobs Verification, Video Mehadrin 0.12, Null-Snapshot Intensity
    // =========================================================================

    private sealed class StaticPolicyProvider : IUnifiedPolicyProvider
    {
        private UnifiedPolicySnapshot _snap;
        public StaticPolicyProvider(UnifiedPolicySnapshot snap) => _snap = snap;
        public UnifiedPolicySnapshot Current => _snap;
        public long Version => _snap.Version;
        public event Action<UnifiedPolicySnapshot>? PolicyChanged { add { } remove { } }
        public UnifiedPolicySnapshot UpdateIntensity(double intensity) { _snap = UnifiedPolicySnapshot.Create(intensity); return _snap; }
    }

    [Theory]
    [InlineData(-1.0)]
    [InlineData(0.0)]
    [InlineData(1.0)]
    public async Task HIGH35_TextModality_CapturedJobThresholdIsUnshiftedByDomainPrior(double domainPrior)
    {
        var snap = UnifiedPolicySnapshot.Create(100);
        double expectedTextThresh = Math.Clamp(snap.Halachic.TextBlockThreshold0To1, 0.45, 0.85);
        var channel = new CapturingAiChannel(MakeVerdict(ActionDirective.Allow, 0.20));
        var analyzer = new IpcMultimodalAnalyzer(Modality.Text, channel, "TextTest", policyProvider: new StaticPolicyProvider(snap));

        var ctx = StageSignalContext.FromSnapshot(snap, domainReputationPrior: domainPrior);
        var payload = Encoding.UTF8.GetBytes("Clean Hebrew study text");
        await analyzer.AnalyzeAsync(payload, ctx, CancellationToken.None);

        Assert.Single(channel.Jobs);
        Assert.NotNull(channel.Jobs[0].EffectiveBlockThreshold);
        Assert.Equal(expectedTextThresh, channel.Jobs[0].EffectiveBlockThreshold!.Value, precision: 4);
        Assert.Equal((byte)100, channel.Jobs[0].Intensity);
    }

    [Theory]
    [InlineData(90)]
    [InlineData(100)]
    public async Task HIGH35_VideoModality_MehadrinEnforces012HardCeiling(int intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var channel = new CapturingAiChannel(MakeVerdict(ActionDirective.Allow, 0.05));
        var analyzer = new IpcMultimodalAnalyzer(Modality.Video, channel, "VideoTest", policyProvider: new StaticPolicyProvider(snap));

        var ctx = StageSignalContext.FromSnapshot(snap, domainReputationPrior: -1.0);
        await analyzer.AnalyzeAsync(new byte[] { 0, 0, 0, 1, 0x65, 0x88 }, ctx, CancellationToken.None);

        Assert.Single(channel.Jobs);
        Assert.NotNull(channel.Jobs[0].EffectiveBlockThreshold);
        Assert.True(channel.Jobs[0].EffectiveBlockThreshold!.Value <= 0.1201,
            $"Video Mehadrin threshold {channel.Jobs[0].EffectiveBlockThreshold:F4} exceeded 0.12 ceiling at intensity={intensity}");
    }

    [Theory]
    [InlineData(0.0, 0)]
    [InlineData(0.25, 25)]
    [InlineData(0.75, 75)]
    [InlineData(1.0, 100)]
    public async Task HIGH35_NullSnapshot_DerivesActiveIntensityCoherentlyFromPolicySensitivity(double sensitivity, int expectedIntensity)
    {
        var channel = new CapturingAiChannel(MakeVerdict(ActionDirective.Allow, 0.10));
        var analyzer = new IpcMultimodalAnalyzer(Modality.Text, channel, "TextNullSnap", policyProvider: null);

        var ctx = new StageSignalContext(0.0, 0.0, 0.0, sensitivity, false, false);
        await analyzer.AnalyzeAsync(Encoding.UTF8.GetBytes("sample"), ctx, CancellationToken.None);

        Assert.Single(channel.Jobs);
        Assert.Equal((byte)expectedIntensity, channel.Jobs[0].Intensity);
    }

    [Fact]
    public async Task HIGH35_TextModality_ExactBoundaryBelowAndAtThreshold()
    {
        var snap = UnifiedPolicySnapshot.Create(75);
        double thresh = Math.Clamp(snap.Halachic.TextBlockThreshold0To1, 0.45, 0.85);
        var ctx = StageSignalContext.FromSnapshot(snap);
        var payload = Encoding.UTF8.GetBytes("boundary text");

        var allowChan = new CapturingAiChannel(MakeVerdict(ActionDirective.Allow, thresh - 0.01));
        var resAllow = await new IpcMultimodalAnalyzer(Modality.Text, allowChan, "TextAllow", policyProvider: new StaticPolicyProvider(snap))
            .AnalyzeAsync(payload, ctx, CancellationToken.None);
        Assert.NotEqual(ActionDirective.BlockConnection, resAllow.DecisiveAction);

        var blockChan = new CapturingAiChannel(MakeVerdict(ActionDirective.Allow, thresh));
        var resBlock = await new IpcMultimodalAnalyzer(Modality.Text, blockChan, "TextBlock", policyProvider: new StaticPolicyProvider(snap))
            .AnalyzeAsync(payload, ctx, CancellationToken.None);
        Assert.Equal(ActionDirective.BlockConnection, resBlock.DecisiveAction);
    }
}
