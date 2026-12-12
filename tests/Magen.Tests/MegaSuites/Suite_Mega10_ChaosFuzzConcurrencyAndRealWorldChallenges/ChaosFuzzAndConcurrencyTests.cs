using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;
using Magen.Core;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Interception;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.MegaSuites.Suite_Mega10_ChaosFuzzConcurrencyAndRealWorldChallenges;

[Trait("Suite", "Mega10")]
public sealed class ChaosFuzzAndConcurrencyTests
{
    // =========================================================================
    // Deterministic Payload Generators
    // =========================================================================

    private static byte[] GenerateSeededBytes(int seed, int length)
    {
        var rng = new Random(seed);
        var buf = new byte[length];
        rng.NextBytes(buf);
        return buf;
    }

    private static byte[] GenerateFuzzedMediaHeader(int seed, int variant)
    {
        var rng = new Random(seed * 31 + variant);
        int len = rng.Next(0, 512);
        var buf = new byte[len];
        rng.NextBytes(buf);

        if (len >= 8)
        {
            switch (variant % 4)
            {
                case 0: // PNG magic prefix with random/corrupt chunks
                    buf[0] = 0x89; buf[1] = 0x50; buf[2] = 0x4E; buf[3] = 0x47;
                    buf[4] = 0x0D; buf[5] = 0x0A; buf[6] = 0x1A; buf[7] = 0x0A;
                    break;
                case 1: // JPEG SOI + APP0 prefix with corrupt body
                    buf[0] = 0xFF; buf[1] = 0xD8; buf[2] = 0xFF; buf[3] = 0xE0;
                    break;
                case 2: // GIF89a prefix with corrupt logical screen descriptor
                    buf[0] = (byte)'G'; buf[1] = (byte)'I'; buf[2] = (byte)'F';
                    buf[3] = (byte)'8'; buf[4] = (byte)'9'; buf[5] = (byte)'a';
                    break;
                case 3: // WebP RIFF prefix with random payload
                    buf[0] = (byte)'R'; buf[1] = (byte)'I'; buf[2] = (byte)'F'; buf[3] = (byte)'F';
                    break;
            }
        }
        return buf;
    }

    private static byte[] GenerateFuzzedTlsRecord(int seed, int variant)
    {
        var rng = new Random(seed * 37 + variant);
        int len = rng.Next(0, 320);
        var buf = new byte[len];
        rng.NextBytes(buf);

        if (len >= 6 && (variant % 2 == 0))
        {
            buf[0] = 0x16; // Handshake
            buf[1] = 0x03;
            buf[2] = (byte)(variant % 5); // 0x00..0x04
            buf[5] = 0x01; // ClientHello
        }
        return buf;
    }

    private static byte[] GenerateFuzzedHttpHead(int seed, int variant)
    {
        var rng = new Random(seed * 41 + variant);
        if (variant % 2 == 0)
        {
            int len = rng.Next(0, 400);
            var buf = new byte[len];
            rng.NextBytes(buf);
            return buf;
        }
        string verb = (variant % 4 == 1) ? "GET" : "POST";
        string fuzzHeader = Encoding.Latin1.GetString(GenerateSeededBytes(seed + variant, rng.Next(1, 128)));
        return Encoding.Latin1.GetBytes($"{verb} /path?q={seed} HTTP/1.1\r\nHost: host{seed}.example\r\nX-Fuzz: {fuzzHeader}\r\n\r\n");
    }

    private static byte[] GenerateFuzzedDnsPacket(int seed, int variant)
    {
        var rng = new Random(seed * 43 + variant);
        int len = rng.Next(0, 256);
        var buf = new byte[len];
        rng.NextBytes(buf);
        if (len >= 16 && variant % 2 == 0)
        {
            // Force QDCOUNT = 1 to exercise deep wire label parser & pointer loop guards
            buf[4] = 0x00;
            buf[5] = 0x01;
        }
        return buf;
    }

    private static byte[] CreateSolidRgba64x64(byte r, byte g, byte b, byte a = 255)
    {
        var buf = new byte[64 * 64 * 4];
        for (int i = 0; i < buf.Length; i += 4)
        {
            buf[i] = r;
            buf[i + 1] = g;
            buf[i + 2] = b;
            buf[i + 3] = a;
        }
        return buf;
    }

    // =========================================================================
    // SECTION 1: EXTREME INPUT SIZES (0B / 1B / 1MB / 2MB) & MALFORMED ENCODINGS
    // =========================================================================

    [Theory]
    [Trait("TestId", "M10-001")]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(16)]
    [InlineData(4096)]
    [InlineData(65536)]
    [InlineData(1_048_576)]
    [InlineData(2_097_152)]
    public void M10_001_ExtremeBufferSizes_AllCoreParsersHandleZeroByteToTwoMegabytesSafely(int sizeBytes)
    {
        byte[] raw = sizeBytes == 0 ? Array.Empty<byte>() : new byte[sizeBytes];
        if (sizeBytes > 0)
        {
            Array.Fill(raw, (byte)'a');
        }

        string text = sizeBytes == 0 ? string.Empty : new string('a', Math.Min(sizeBytes, 1_048_576));
        var scoring = new TextScoringEngine(new[] { "blockedterm" });
        var pixel = new PixelHeuristicsEngine();

        var textResult = scoring.AnalyzeText(text);
        int headerEnd = Http11.FindHeaderEnd(raw);
        bool sniOk = SniExtractor.TryExtractSniStrict(raw, out _, out _);
        string? dnsName = DnsSinkholeResponder.ParseQueryDomain(raw);
        var pixelResult = pixel.Analyze(raw);

        // Expected: Across 0B..2MB inputs, TextScoringEngine, Http11, SniExtractor, DnsSinkholeResponder, and PixelHeuristicsEngine never throw and return safe non-matching/null outputs.
        Assert.Equal(0, textResult.TotalHits);
        Assert.Equal(-1, headerEnd);
        Assert.False(sniOk);
        Assert.Null(dnsName);
        Assert.Null(pixelResult);
    }

    [Fact]
    [Trait("TestId", "M10-002")]
    public void M10_002_DomTreeSurgicalFilter_TwoMegabyteHtmlCompletesWithinSla()
    {
        var filter = new DomTreeSurgicalFilter();
        var snap = UnifiedPolicySnapshot.Create(55);

        var sb = new StringBuilder(2_100_000);
        sb.Append("<html><body>");
        for (int i = 0; i < 20_000; i++)
        {
            sb.Append("<div class=\"card\"><p>Clean paragraph content number ");
            sb.Append(i);
            sb.Append(".</p><img src=\"https://cdn.example/img");
            sb.Append(i);
            sb.Append(".jpg\"></div>");
        }
        sb.Append("</body></html>");
        string hugeHtml = sb.ToString();

        var sw = Stopwatch.StartNew();
        var result = filter.FilterHtml(hugeHtml, snap);
        sw.Stop();

        // Expected: DomTreeSurgicalFilter processes >2MB HTML with 20,000 <img> tags in a single O(n) pass under 3000ms without OOM or crash.
        Assert.True(hugeHtml.Length >= 2_000_000);
        Assert.True(result.ElementsInspected >= 20_000);
        Assert.True(sw.ElapsedMilliseconds < 3000, $"2MB DOM filter took {sw.ElapsedMilliseconds}ms");
    }

    [Fact]
    [Trait("TestId", "M10-003")]
    public void M10_003_MalformedUtf16SurrogatesAndNulBytes_NeverCrashTextDomDnsOrUrlLayers()
    {
        string loneHigh = "prefix\uD800suffix";
        string loneLow = "prefix\uDFFFsuffix";
        string reversed = "\uDC00\uD800\0\0<img src=\"\uD800.jpg\">\0";
        string combined = loneHigh + loneLow + reversed;

        var scoring = new TextScoringEngine(new[] { "badword" });
        var dom = new DomTreeSurgicalFilter();
        var snap = UnifiedPolicySnapshot.Create(60);
        using var urlStore = new UrlPrefixRuleStore();

        var textAnalysis = scoring.AnalyzeText(combined);
        var domResult = dom.FilterHtml(combined, snap);
        var dnsResult = DnsHeuristicAnalyzer.Analyze(loneHigh + ".com", 50);
        urlStore.AddRule("example.com/" + loneHigh, ActionDirective.BlockConnection, 50);
        bool urlMatched = urlStore.TryEvaluate("example.com", "/" + loneHigh, 50, out _);

        // Expected: Lone UTF-16 surrogates, reversed surrogate pairs, and NUL chars are handled gracefully without throwing across Text, DOM, DNS, and URL layers.
        Assert.Equal(0, textAnalysis.TotalHits);
        Assert.NotNull(domResult.Html);
        Assert.True(Enum.IsDefined(dnsResult.Verdict));
        _ = urlMatched;
        Assert.True(domResult.ElementsInspected >= 0);
    }

    [Fact]
    [Trait("TestId", "M10-004")]
    public void M10_004_InvalidUtf8ByteSequences_HandledSafelyAcrossProtocolParsers()
    {
        byte[][] invalidSeqs =
        [
            [0xFF, 0xFE, 0xFD, 0xFC, 0x00, 0x01],
            [0xC0, 0xAF, 0xE0, 0x80, 0xAF],          // Overlong encodings
            [0xF0, 0x90, 0x80],                       // Truncated 4-byte sequence
            [0xED, 0xA0, 0x80, 0xED, 0xBF, 0xBF],    // UTF-8 encoded UTF-16 surrogates
        ];

        // Expected: Invalid UTF-8 byte sequences never cause unhandled exceptions in Http11, SniExtractor, DnsSinkholeResponder, or ChunkedDecoder.
        foreach (var seq in invalidSeqs)
        {
            _ = Http11.ValidateRequestFraming(seq);
            _ = Http11.ValidateResponseFraming(seq);
            _ = Http11.SniffMagicMediaKind(seq);
            _ = SniExtractor.TryExtractSniStrict(seq, out _, out bool malformed);
            Assert.True(malformed);
            Assert.Null(DnsSinkholeResponder.ParseQueryDomain(seq));
            byte[] sinkhole = DnsSinkholeResponder.CreateSinkholeResponse(seq);
            Assert.NotNull(sinkhole);
        }
    }

    // =========================================================================
    // SECTION 2: ReDoS / QUADRATIC-TIME SLAs & 10,000+ NESTED DOM TAGS
    // =========================================================================

    [Theory]
    [Trait("TestId", "M10-005")]
    [InlineData("zalgo")]
    [InlineData("repeated_delimiters")]
    [InlineData("html_entities")]
    [InlineData("unclosed_tags")]
    [InlineData("nested_comments")]
    [InlineData("zero_width_flood")]
    public void M10_005_ReDoSAndPathologicalPayloads_CompleteWithinLinearTimeSla(string payloadKind)
    {
        string payload = payloadKind switch
        {
            "zalgo" => string.Concat(Enumerable.Repeat("a\u0300\u0301\u0302\u0303\u0304\u0305\u0306\u0307", 12_000)),
            "repeated_delimiters" => string.Concat(Enumerable.Repeat("x|y;z:w,", 12_500)),
            "html_entities" => string.Concat(Enumerable.Repeat("&amp;&lt;&gt;&#x41;&#65;", 4_000)),
            "unclosed_tags" => string.Concat(Enumerable.Repeat("<div data-x=\"unclosed ", 2_500)),
            "nested_comments" => string.Concat(Enumerable.Repeat("<!--<!--", 6_000)) + "-->",
            _ => string.Concat(Enumerable.Repeat("a\u200B\u200C\u200D\uFEFF", 12_000)),
        };

        var scoring = new TextScoringEngine(new[] { "triggerword", "explicit" });
        var dom = new DomTreeSurgicalFilter();
        var snap = UnifiedPolicySnapshot.Create(50);

        var sw = Stopwatch.StartNew();
        var textAnalysis = scoring.AnalyzeText(payload);
        var domResult = dom.FilterHtml(payload, snap);
        sw.Stop();

        // Expected: Pathological ReDoS/Zalgo/entity/delimiter/unclosed-tag payloads run in linear time (< 1500ms) with zero catastrophic backtracking.
        Assert.True(sw.ElapsedMilliseconds < 1500, $"Pathological payload '{payloadKind}' took {sw.ElapsedMilliseconds}ms");
        Assert.NotNull(domResult.Html);
        Assert.True(textAnalysis.TotalHits >= 0);
    }

    [Fact]
    [Trait("TestId", "M10-006")]
    public void M10_006_TenThousandNestedDivTags_FilteredWithoutStackOverflow()
    {
        const int depth = 10_500;
        var sb = new StringBuilder(depth * 11 + 64);
        for (int i = 0; i < depth; i++) sb.Append("<div>");
        sb.Append("<img src=\"https://media.example/deep.jpg\">");
        for (int i = 0; i < depth; i++) sb.Append("</div>");

        var filter = new DomTreeSurgicalFilter();
        var snap = UnifiedPolicySnapshot.Create(50);

        var sw = Stopwatch.StartNew();
        var res = filter.FilterHtml(sb.ToString(), snap);
        sw.Stop();

        // Expected: 10,500 nested <div> tags containing an <img> are processed iteratively without StackOverflowException within 1500ms.
        Assert.True(sw.ElapsedMilliseconds < 1500, $"10,500 nested divs took {sw.ElapsedMilliseconds}ms");
        Assert.Equal(1, res.ElementsInspected);
        Assert.Equal(1, res.ElementsBlurred);
    }

    [Fact]
    [Trait("TestId", "M10-007")]
    public void M10_007_TenThousandNestedSvgTags_FilteredWithoutStackOverflowAtHarediTier()
    {
        const int depth = 10_000;
        var sb = new StringBuilder(depth * 11 + 32);
        for (int i = 0; i < depth; i++) sb.Append("<svg>");
        for (int i = 0; i < depth; i++) sb.Append("</svg>");

        var filter = new DomTreeSurgicalFilter();
        var snap = UnifiedPolicySnapshot.Create(80); // HarediMehadrin: PlaceholderReplace on SVG

        var sw = Stopwatch.StartNew();
        var res = filter.FilterHtml(sb.ToString(), snap);
        sw.Stop();

        // Expected: 10,000 nested <svg> tags complete cleanly without StackOverflowException and apply Haredi SVG placeholder policy.
        Assert.True(sw.ElapsedMilliseconds < 1500, $"10,000 nested svgs took {sw.ElapsedMilliseconds}ms");
        Assert.True(res.ElementsInspected >= 1);
        Assert.True(res.ElementsReplaced >= 1);
    }

    // =========================================================================
    // SECTION 3: 200 DETERMINISTIC FUZZED BINARY SEEDS (IMAGE / VIDEO / TLS / HTTP / DNS)
    // =========================================================================

    [Theory]
    [Trait("TestId", "M10-008")]
    [InlineData(0)]
    [InlineData(4)]
    [InlineData(8)]
    [InlineData(12)]
    [InlineData(16)]
    [InlineData(20)]
    [InlineData(24)]
    [InlineData(28)]
    [InlineData(32)]
    [InlineData(36)]
    public void M10_008_FuzzedImageHeaders_40DeterministicSeedsNeverCrashPixelHeuristics(int baseSeed)
    {
        var engine = new PixelHeuristicsEngine();

        // Expected: 40 deterministic fuzzed image headers (PNG/JPEG/GIF/WebP) never throw unhandled exceptions in PixelHeuristicsEngine.Analyze or AnalyzeWithIntensity.
        for (int offset = 0; offset < 4; offset++)
        {
            int seed = baseSeed + offset;
            byte[] data = GenerateFuzzedMediaHeader(seed, offset);
            var res = engine.Analyze(data);
            var verdict = engine.AnalyzeWithIntensity(data, (seed * 7) % 101);
            Assert.True(res is null || (res.Value.SkinPercent >= 0.0 && res.Value.SkinPercent <= 100.0));
            Assert.True(verdict is null || Enum.IsDefined(verdict.Value.Action));
        }
    }

    [Theory]
    [Trait("TestId", "M10-009")]
    [InlineData(40)]
    [InlineData(44)]
    [InlineData(48)]
    [InlineData(52)]
    [InlineData(56)]
    [InlineData(60)]
    [InlineData(64)]
    [InlineData(68)]
    [InlineData(72)]
    [InlineData(76)]
    public void M10_009_FuzzedVideoFrames_40DeterministicSeedsNeverCrashFastVideoFrameScanner(int baseSeed)
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(50);

        // Expected: 40 deterministic fuzzed encoded video frames never crash FastVideoFrameScanner.ScanEncodedFrame.
        for (int offset = 0; offset < 4; offset++)
        {
            int seed = baseSeed + offset;
            byte[] data = GenerateFuzzedMediaHeader(seed, offset);
            var verdict = scanner.ScanEncodedFrame(data, timestampMs: (offset + 1) * 1000L, isKeyFrame: offset % 2 == 0, profile);
            Assert.True(verdict is null || Enum.IsDefined(verdict.Value.Action));
        }
    }

    [Theory]
    [Trait("TestId", "M10-010")]
    [InlineData(80)]
    [InlineData(84)]
    [InlineData(88)]
    [InlineData(92)]
    [InlineData(96)]
    [InlineData(100)]
    [InlineData(104)]
    [InlineData(108)]
    [InlineData(112)]
    [InlineData(116)]
    public void M10_010_FuzzedTlsClientHellos_40DeterministicSeedsNeverCrashSniExtractor(int baseSeed)
    {
        // Expected: 40 deterministic fuzzed TLS ClientHello buffers never throw or recurse infinitely in SniExtractor.
        for (int offset = 0; offset < 4; offset++)
        {
            int seed = baseSeed + offset;
            byte[] data = GenerateFuzzedTlsRecord(seed, offset);
            bool ok = SniExtractor.TryExtractSniStrict(data, out string? sni, out bool isMalformed);
            string? quick = SniExtractor.ExtractSni(data);
            Assert.True(!ok || !isMalformed);
            Assert.True(sni is null || sni.Length <= 255);
            Assert.True(quick is null || quick.Length <= 255);
        }
    }

    [Theory]
    [Trait("TestId", "M10-011")]
    [InlineData(120)]
    [InlineData(124)]
    [InlineData(128)]
    [InlineData(132)]
    [InlineData(136)]
    [InlineData(140)]
    [InlineData(144)]
    [InlineData(148)]
    [InlineData(152)]
    [InlineData(156)]
    public void M10_011_FuzzedHttpHeaders_40DeterministicSeedsNeverCrashHttp11Parsers(int baseSeed)
    {
        // Expected: 40 deterministic fuzzed HTTP/1.1 header buffers never throw in ValidateRequestFraming, ValidateResponseFraming, SniffMagicMediaKind, or TryGetHostHeader.
        for (int offset = 0; offset < 4; offset++)
        {
            int seed = baseSeed + offset;
            byte[] data = GenerateFuzzedHttpHead(seed, offset);
            var reqFraming = Http11.ValidateRequestFraming(data);
            var respFraming = Http11.ValidateResponseFraming(data);
            var mediaKind = Http11.SniffMagicMediaKind(data);
            _ = Http11.TryGetHostHeader(data, out _);
            Assert.True(Enum.IsDefined(reqFraming.Kind));
            Assert.True(Enum.IsDefined(respFraming.Kind));
            Assert.True(Enum.IsDefined(mediaKind));
        }
    }

    [Theory]
    [Trait("TestId", "M10-012")]
    [InlineData(160)]
    [InlineData(164)]
    [InlineData(168)]
    [InlineData(172)]
    [InlineData(176)]
    [InlineData(180)]
    [InlineData(184)]
    [InlineData(188)]
    [InlineData(192)]
    [InlineData(196)]
    public void M10_012_FuzzedDnsPackets_40DeterministicSeedsNeverCrashDnsSinkholeResponder(int baseSeed)
    {
        // Expected: 40 deterministic fuzzed DNS wire packets (including compression pointer chaos) never throw in ParseQueryDomain, CreateSinkholeResponse, or ExtractAnswerCnames.
        for (int offset = 0; offset < 4; offset++)
        {
            int seed = baseSeed + offset;
            byte[] data = GenerateFuzzedDnsPacket(seed, offset);
            string? domain = DnsSinkholeResponder.ParseQueryDomain(data);
            byte[] sinkhole = DnsSinkholeResponder.CreateSinkholeResponse(data);
            var cnames = DnsSinkholeResponder.ExtractAnswerCnames(data);
            Assert.NotNull(sinkhole);
            Assert.NotNull(cnames);
            Assert.True(domain is null || domain.Length <= 255);
        }
    }

    [Theory]
    [Trait("TestId", "M10-013")]
    [InlineData("empty_chunk_size", "\r\n", true)]
    [InlineData("oversized_hex_chunk", "2000000\r\nhello\r\n0\r\n\r\n", true)]
    [InlineData("bad_hex_char", "ZZ\r\nhello\r\n0\r\n\r\n", true)]
    [InlineData("missing_lf_after_cr", "5\rhello\r\n0\r\n\r\n", true)]
    [InlineData("valid_single_byte_split", "5\r\nHello\r\n6\r\n World\r\n0\r\n\r\n", false)]
    [InlineData("trailing_smuggled_bytes", "4\r\nTest\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\n\r\n", false)]
    public void M10_013_ChunkedDecoder_RejectsMalformedFramingAndStopsAtExactTerminalBoundary(
        string scenario, string wirePayload, bool expectException)
    {
        byte[] bytes = Encoding.ASCII.GetBytes(wirePayload);
        var decoder = new ChunkedDecoder();
        var emitted = new MemoryStream();

        if (expectException)
        {
            // Expected: Malformed or oversized chunked framing throws InvalidDataException (fail-closed against HTTP request smuggling).
            Assert.Throws<InvalidDataException>(() =>
                decoder.Feed(bytes, span => emitted.Write(span), out _));
            return;
        }

        int totalConsumed = 0;
        if (scenario == "valid_single_byte_split")
        {
            for (int i = 0; i < bytes.Length; i++)
            {
                decoder.Feed(bytes.AsSpan(i, 1), span => emitted.Write(span), out int c);
                totalConsumed += c;
            }
            // Expected: Byte-by-byte feeding decodes "Hello World" cleanly and sets Done=true.
            Assert.True(decoder.Done);
            Assert.Equal("Hello World", Encoding.ASCII.GetString(emitted.ToArray()));
            Assert.Equal(bytes.Length, totalConsumed);
        }
        else
        {
            decoder.Feed(bytes, span => emitted.Write(span), out int consumed);
            // Expected: Decoder terminates at exact 0\r\n\r\n boundary without consuming trailing smuggled HTTP bytes.
            Assert.True(decoder.Done);
            Assert.Equal("Test", Encoding.ASCII.GetString(emitted.ToArray()));
            Assert.True(consumed < bytes.Length);
        }
    }

    // =========================================================================
    // SECTION 4: NaN / INFINITY / NEGATIVE / EXTREME PROBABILITIES & EDGE INPUTS
    // =========================================================================

    [Theory]
    [Trait("TestId", "M10-014")]
    [InlineData(double.NaN)]
    [InlineData(double.PositiveInfinity)]
    [InlineData(double.NegativeInfinity)]
    [InlineData(-1e300)]
    [InlineData(1e300)]
    [InlineData(-0.0)]
    [InlineData(double.Epsilon)]
    [InlineData(double.MaxValue)]
    [InlineData(double.MinValue)]
    public void M10_014_PipelinePriorFusion_ExtremeAndNonFiniteInputsAlwaysProduceFiniteClampedOutputs(double extreme)
    {
        var ctx = new StageSignalContext(
            domainReputationPrior: extreme,
            l2TextRiskScore: extreme,
            l3VisualHeuristicScore: extreme,
            policySensitivity: extreme,
            hasL2Signal: true,
            hasL3Signal: true,
            l2PositiveContextScore: extreme,
            hasL2ObfuscationWarning: false);

        var fusion = PipelinePriorFusion.FuseLogOdds(in ctx, baseBlockThreshold: extreme, baseAllowThreshold: extreme);
        double eff = PipelinePriorFusion.ComputeEffectiveThreshold(extreme, in ctx);
        double vis = PipelinePriorFusion.ComputeVisionBlockThreshold(in ctx, snapshot: null);
        double logit = PipelinePriorFusion.Logit(extreme);
        double sigmoid = PipelinePriorFusion.Sigmoid(extreme);
        var band = PipelinePriorFusion.ClassifySpectrumBand(in fusion);

        // Expected: All PipelinePriorFusion math functions clamp extreme/NaN/Infinity inputs to finite, valid ranges without throwing.
        Assert.True(double.IsFinite(fusion.FusedProbability));
        Assert.InRange(fusion.FusedProbability, 0.0, 1.0);
        Assert.True(double.IsFinite(fusion.FusedLogOdds));
        Assert.True(double.IsFinite(eff));
        Assert.InRange(eff, 0.05, 0.95);
        Assert.True(double.IsFinite(vis));
        Assert.InRange(vis, Constants.VisionThresholdHardFloor, Constants.VisionThresholdHardCeiling);
        Assert.True(double.IsFinite(logit));
        Assert.True(double.IsFinite(sigmoid));
        Assert.InRange(sigmoid, 0.0, 1.0);
        Assert.True(Enum.IsDefined(band));
    }

    [Theory]
    [Trait("TestId", "M10-015")]
    [InlineData(double.NaN, 50.0, HalachicTier.ReligiousNational)]
    [InlineData(double.PositiveInfinity, 100.0, HalachicTier.MehadrinAbsolute)]
    [InlineData(double.NegativeInfinity, 0.0, HalachicTier.BasicSafe)]
    [InlineData(-999999.0, 0.0, HalachicTier.BasicSafe)]
    [InlineData(999999.0, 100.0, HalachicTier.MehadrinAbsolute)]
    [InlineData(-0.0001, 0.0, HalachicTier.BasicSafe)]
    [InlineData(100.0001, 100.0, HalachicTier.MehadrinAbsolute)]
    public void M10_015_HalachicModestyProfile_ExtremeAndNonFiniteIntensitiesClampSafely(
        double rawIntensity, double expectedClamped, HalachicTier expectedTier)
    {
        var profile = HalachicModestyProfile.FromIntensity(rawIntensity);
        var tier = HalachicModestyProfile.ResolveTier(rawIntensity);
        var snap = UnifiedPolicySnapshot.Create(rawIntensity);
        double vThresh = HalachicModestyProfile.ComputeCanonicalVisionThreshold0To1(rawIntensity);
        double tThresh = HalachicModestyProfile.ComputeCanonicalTextThreshold0To1(rawIntensity);

        // Expected: Extreme and non-finite intensities clamp safely (NaN -> neutral 50.0), set WasClamped=true, and produce finite Vision/Text thresholds.
        Assert.Equal(expectedClamped, profile.Intensity);
        Assert.Equal(expectedTier, profile.Tier);
        Assert.Equal(expectedTier, tier);
        Assert.True(profile.WasClamped);
        Assert.True(snap.WasClamped);
        Assert.InRange(vThresh, 0.105, 0.880);
        Assert.InRange(tThresh, 0.45, 0.85);
    }

    [Theory]
    [Trait("TestId", "M10-016")]
    [InlineData("", 50.0)]
    [InlineData(".", 50.0)]
    [InlineData("a..b...c", 50.0)]
    [InlineData("xn--bcher-kva.example", 50.0)]
    [InlineData("q8z9x7w6v5u4t3s2r1p0n9m8k7j6.xyz", 80.0)]
    [InlineData("safe.example.com", double.NaN)]
    [InlineData("safe.example.com", double.PositiveInfinity)]
    public void M10_016_DnsHeuristicAnalyzer_EdgeDomainsAndNonFiniteIntensityNeverThrow(
        string domain, double intensity)
    {
        var decision = DnsHeuristicAnalyzer.Analyze(domain, intensity);

        // Expected: DnsHeuristicAnalyzer handles empty/malformed/punycode/high-entropy domains and non-finite intensities without throwing.
        Assert.True(Enum.IsDefined(decision.Verdict));
        Assert.True(double.IsFinite(decision.RiskScore));
        Assert.InRange(decision.RiskScore, 0.0, 1.0);
    }

    [Theory]
    [Trait("TestId", "M10-017")]
    [InlineData("com", false)]
    [InlineData("co.il", false)]
    [InlineData("gov.il", false)]
    [InlineData("example.com/../../etc/passwd", true)]
    [InlineData("sub.example.com/path/to/section", true)]
    [InlineData("", false)]
    public void M10_017_UrlPrefixRuleStore_RejectsBarePublicSuffixesAndHandlesAdversarialPaths(
        string rulePattern, bool expectStoredMatch)
    {
        using var store = new UrlPrefixRuleStore();
        store.AddRule(rulePattern, ActionDirective.BlockConnection, intensityBucket: 255);

        // Clamped intensityBucket=100 enforces intensity monotonicity: must NOT match below 100, MUST match at 100.
        bool matchedBelow = store.TryEvaluateUrl("https://" + rulePattern, activeIntensity: 99, out _);
        bool matchedAt100 = store.TryEvaluateUrl("https://" + rulePattern, activeIntensity: 100, out var directive);

        // Expected: Bare TLDs and 2-label public suffixes (.co.il, .gov.il) are refused; valid host+path rules clamp intensityBucket=255 to 100 and match only at activeIntensity==100.
        Assert.False(matchedBelow);
        Assert.Equal(expectStoredMatch, matchedAt100);
        if (expectStoredMatch)
        {
            Assert.Equal(ActionDirective.BlockConnection, directive);
        }
    }

    [Theory]
    [Trait("TestId", "M10-018")]
    [InlineData("gzip")]
    [InlineData("deflate")]
    [InlineData("br")]
    [InlineData("gzip, deflate, br")]
    public void M10_018_Http11DecompressContentEncoding_RejectsCorruptStreamsAndExcessiveStackedEncodings(string encoding)
    {
        byte[] garbage = [0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x01, 0x02, 0x03, 0xDE, 0xAD, 0xBE, 0xEF];

        // Expected: Corrupt compressed streams or >2 stacked Content-Encoding headers throw a bounded exception rather than hanging or allocating unbounded memory.
        var ex = Record.Exception(() => Http11.DecompressContentEncoding(garbage, encoding, maxOutputBytes: 4096));
        Assert.NotNull(ex);
    }

    [Theory]
    [Trait("TestId", "M10-019")]
    [InlineData(0)]
    [InlineData(20)]
    [InlineData(35)]
    [InlineData(50)]
    [InlineData(65)]
    [InlineData(80)]
    [InlineData(100)]
    public void M10_019_FastVideoFrameScanner_Rgba64x64AcrossAll7TiersAndRewindTimestamps(double intensity)
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(intensity);
        byte[] blackFrame = CreateSolidRgba64x64(10, 10, 10);
        byte[] warmFrame = CreateSolidRgba64x64(215, 165, 135);

        var v1 = scanner.ScanRgba64x64Frame(blackFrame, timestampMs: 1000, isKeyFrame: true, profile);
        var v2 = scanner.ScanRgba64x64Frame(warmFrame, timestampMs: 2000, isKeyFrame: true, profile);
        // Non-monotonic rewind timestamp (seek backwards)
        var v3 = scanner.ScanRgba64x64Frame(blackFrame, timestampMs: 500, isKeyFrame: true, profile);
        scanner.ResetStream();

        // Expected: FastVideoFrameScanner handles solid dark, warm skin-like, and backwards-seek RGBA64x64 frames across all 7 intensities and resets cleanly.
        Assert.Equal(PixelVerdictAction.Allow, v1.Action);
        Assert.True(Enum.IsDefined(v2.Action));
        Assert.True(Enum.IsDefined(v3.Action));
        Assert.Equal(0, scanner.TotalFramesProcessed);
    }

    [Theory]
    [Trait("TestId", "M10-020")]
    [InlineData("default-src 'self'; style-src 'self'; report-uri https://evil.example/csp")]
    [InlineData("style-src-elem 'self'; report-to csp-endpoint")]
    [InlineData("default-src 'none'")]
    [InlineData("")]
    public void M10_020_DomTreeSurgicalFilter_RewriteCspHeaderStripsReportDirectivesAndInjectsNonce(string rawCsp)
    {
        string nonce = DomTreeSurgicalFilter.GeneratePageNonce();
        string rewritten = DomTreeSurgicalFilter.RewriteCspHeaderForNonce(rawCsp, nonce);

        // Expected: RewriteCspHeaderForNonce strips report-uri/report-to telemetry leaks and authorizes the generated 128-bit CSP nonce on non-empty headers.
        Assert.DoesNotContain("report-uri", rewritten, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("report-to", rewritten, StringComparison.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(rawCsp))
        {
            Assert.Contains($"'nonce-{nonce}'", rewritten, StringComparison.Ordinal);
        }
    }

    // =========================================================================
    // SECTION 5: HIGH-CONCURRENCY STRESS (8-16 THREADS) & MIXED-PROTOCOL CHAOS
    // =========================================================================

    [Fact]
    [Trait("TestId", "M10-021")]
    public async Task M10_021_VerdictCache_12ThreadConcurrentStoreGetEvictInvalidateStress()
    {
        using var cache = new VerdictCache(capacity: 512);
        var errors = new ConcurrentQueue<Exception>();

        // Expected: 12 concurrent threads executing 3,000+ Store/TryGet/Evict/Invalidate operations on VerdictCache complete with zero exceptions or lock corruption, and cache hits report SourceLayer.CacheHit.
        var tasks = Enumerable.Range(0, 12).Select(tid => Task.Run(() =>
        {
            try
            {
                var rng = new Random(1000 + tid);
                for (int i = 0; i < 250; i++)
                {
                    string host = $"host{rng.Next(0, 64)}.example";
                    string hash = $"h{rng.Next(0, 32)}";
                    uint epoch = (uint)(rng.Next(1, 3));
                    var v = (i % 2 == 0)
                        ? UnifiedVerdict.CreateAllow(Guid.NewGuid(), SourceLayer.HeuristicHIL, 0.1)
                        : UnifiedVerdict.CreateBlock(Guid.NewGuid(), SourceLayer.AiModel, 0.95, 7, ReasonCode.ThresholdBlock);

                    cache.Store(isHeadless: (i & 1) == 1, host, hash, epoch, v);
                    var hit = cache.TryGet((i & 1) == 1, host, hash, epoch, Guid.NewGuid());
                    if (hit is not null)
                    {
                        Assert.Equal(SourceLayer.CacheHit, hit.Source);
                    }
                    if (i % 25 == 0) cache.EvictExpired();
                    if (i % 40 == 0) cache.InvalidateHost(host);
                }
            }
            catch (Exception ex)
            {
                errors.Enqueue(ex);
            }
        }, TestContext.Current.CancellationToken)).ToArray();

        await Task.WhenAll(tasks);

        // Expected: 12 concurrent threads executing 3,000+ Store/TryGet/Evict/Invalidate operations on VerdictCache complete with zero exceptions or lock corruption.
        Assert.Empty(errors);
    }

    [Fact]
    [Trait("TestId", "M10-022")]
    public async Task M10_022_ShardedDiskVerdictStore_RamOnly12ThreadConcurrentPutGetEpochStress()
    {
        string nonExistentDir = Path.Combine(Path.GetTempPath(), $"magen_ramonly_{Guid.NewGuid():N}");
        using var store = new ShardedDiskVerdictStore(
            directory: nonExistentDir,
            maxDiskBytes: Constants.VerdictStoreDisabledDiskBytes);

        var errors = new ConcurrentQueue<Exception>();
        var tasks = Enumerable.Range(0, 12).Select(tid => Task.Run(() =>
        {
            try
            {
                for (int i = 0; i < 200; i++)
                {
                    ulong key = ShardedDiskVerdictStore.HashStringKey($"https://site{tid}.example/p{i % 40}");
                    var dir = (i % 3 == 0) ? ActionDirective.BlockConnection : ActionDirective.Allow;
                    store.Put(VerdictNamespace.UrlPrefix, key, dir, intensityBucket: 50, TimeSpan.FromMinutes(10));
                    _ = store.TryGet(VerdictNamespace.UrlPrefix, key, activeIntensity: 50, out _);
                    if (tid == 0 && i % 50 == 0)
                    {
                        store.AdvancePolicyEpoch();
                    }
                }
            }
            catch (Exception ex)
            {
                errors.Enqueue(ex);
            }
        }, TestContext.Current.CancellationToken)).ToArray();

        await Task.WhenAll(tasks);

        // Expected: 0 GB RAM-only ShardedDiskVerdictStore handles 12-thread Put/TryGet/EpochAdvance concurrency with zero exceptions and creates zero files/directories on disk.
        Assert.Empty(errors);
        Assert.False(store.IsDiskEnabled);
        Assert.False(Directory.Exists(nonExistentDir));
    }

    [Fact]
    [Trait("TestId", "M10-023")]
    public async Task M10_023_ShardedDiskVerdictStore_EncryptedDisk8ThreadConcurrentPutGetFlushStress()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"magen_encdisk_{Guid.NewGuid():N}");
        try
        {
            using var store = new ShardedDiskVerdictStore(
                directory: tempDir,
                maxDiskBytes: Constants.VerdictStoreMinDiskBytes,
                shardCount: 4,
                bloomBytes: Constants.VerdictStoreMinBloomBytes,
                hotLruCapacity: 128,
                enableEncryption: true);

            var errors = new ConcurrentQueue<Exception>();
            // Expected: Encrypted AES-256-GCM ShardedDiskVerdictStore sustains 8-thread concurrent Put/TryGet/Flush with zero exceptions, matching directives, and zero tamper faults.
            var tasks = Enumerable.Range(0, 8).Select(tid => Task.Run(() =>
            {
                try
                {
                    for (int i = 0; i < 60; i++)
                    {
                        var (lo, hi) = store.ComputeBlindKey(VerdictNamespace.Domain, $"t{tid}-item{i}.example");
                        store.Put(VerdictNamespace.Domain, lo, ActionDirective.BlockConnection, 60, TimeSpan.FromHours(1), secondaryHash64: hi);
                        bool found = store.TryGet(VerdictNamespace.Domain, lo, 60, out var entry, secondaryHash64: hi);
                        if (found)
                        {
                            Assert.Equal(ActionDirective.BlockConnection, entry.Directive);
                        }
                    }
                }
                catch (Exception ex)
                {
                    errors.Enqueue(ex);
                }
            }, TestContext.Current.CancellationToken)).ToArray();

            await Task.WhenAll(tasks);
            store.Flush();

            // Expected: Encrypted AES-256-GCM ShardedDiskVerdictStore sustains 8-thread concurrent Put/TryGet/Flush with zero exceptions and zero tamper faults.
            Assert.Empty(errors);
            Assert.True(store.IsDiskEnabled);
            Assert.True(store.IsEncryptionEnabled);
            Assert.Equal(0L, store.TamperDetectedCount);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { /* best-effort temp cleanup */ }
            }
        }
    }

    [Fact]
    [Trait("TestId", "M10-024")]
    public async Task M10_024_ReverseNatTable_16ThreadConcurrentRecordResolveRemoveEvictUnderCap()
    {
        const int cap = 256;
        using var nat = new ReverseNatTable(
            ttl: TimeSpan.FromSeconds(5),
            capacity: cap,
            sweepInterval: Timeout.InfiniteTimeSpan);

        var errors = new ConcurrentQueue<Exception>();
        long baseTicks = DateTimeOffset.UtcNow.UtcTicks;

        var tasks = Enumerable.Range(0, 16).Select(tid => Task.Run(() =>
        {
            try
            {
                for (int i = 0; i < 300; i++)
                {
                    uint srcIp = (uint)(0x0A000001 + tid);
                    ushort srcPort = (ushort)(10000 + (i % 128));
                    long now = baseTicks + (i * TimeSpan.TicksPerMillisecond * 20);
                    nat.Record(srcIp, srcPort, 6, 0x01010101u, 443, now);
                    _ = nat.TryResolve(srcIp, srcPort, 6, now, out _, out _);
                    if (i % 17 == 0) nat.Remove(srcIp, srcPort, 6);
                    if (i % 31 == 0) nat.EvictExpired(now + TimeSpan.TicksPerSecond * 10);
                }
            }
            catch (Exception ex)
            {
                errors.Enqueue(ex);
            }
        }, TestContext.Current.CancellationToken)).ToArray();

        await Task.WhenAll(tasks);

        // Expected: 16 concurrent threads hammering ReverseNatTable complete with zero exceptions and strictly enforce capacity <= 256.
        Assert.Empty(errors);
        Assert.InRange(nat.Count, 0, cap);
    }

    [Fact]
    [Trait("TestId", "M10-025")]
    public async Task M10_025_UrlPrefixRuleStore_12ThreadConcurrentAddAndEvaluateStress()
    {
        using var store = new UrlPrefixRuleStore();
        var errors = new ConcurrentQueue<Exception>();

        var tasks = Enumerable.Range(0, 12).Select(tid => Task.Run(() =>
        {
            try
            {
                for (int i = 0; i < 150; i++)
                {
                    string host = $"tenant{tid}.example.org";
                    string path = $"/section{i % 20}/item";
                    store.AddRule(host + path, (i % 2 == 0) ? ActionDirective.BlockConnection : ActionDirective.Allow, 50);
                    _ = store.TryEvaluate(host, path + "/leaf", 50, out _);
                    _ = store.TryEvaluateUrl($"https://{host}{path}/leaf?x=1", 50, out _);
                }
            }
            catch (Exception ex)
            {
                errors.Enqueue(ex);
            }
        }, TestContext.Current.CancellationToken)).ToArray();

        await Task.WhenAll(tasks);

        // Expected: 12 concurrent threads adding and evaluating trie rules on UrlPrefixRuleStore complete with zero reader/writer lock exceptions.
        Assert.Empty(errors);
    }

    [Fact]
    [Trait("TestId", "M10-026")]
    public async Task M10_026_TamperEvidentAuditChain_12ThreadConcurrentAppendAcrossRingWrapPreservesHmacIntegrity()
    {
        var chain = new TamperEvidentAuditChain();
        var errors = new ConcurrentQueue<Exception>();

        // Expected: Concurrent appends across the 500-entry ring buffer preserve an unbroken HMAC-SHA256 chain (Valid=true, Count=500, strictly descending recent Seq).
        // 12 threads x 55 appends = 660 entries (> MaxEntries 500 -> exercises ring wrap under lock)
        var tasks = Enumerable.Range(0, 12).Select(tid => Task.Run(() =>
        {
            try
            {
                for (int i = 0; i < 55; i++)
                {
                    chain.Append("ChaosTest", $"Action_{tid}", $"Detail_{i}");
                    if (i % 15 == 0)
                    {
                        _ = chain.GetRecent(20);
                        var (valid, _, _) = chain.VerifyChain();
                        Assert.True(valid);
                    }
                }
            }
            catch (Exception ex)
            {
                errors.Enqueue(ex);
            }
        }, TestContext.Current.CancellationToken)).ToArray();

        await Task.WhenAll(tasks);
        var finalCheck = chain.VerifyChain();
        var recent = chain.GetRecent(500);

        // Expected: Concurrent appends across the 500-entry ring buffer preserve an unbroken HMAC-SHA256 chain (Valid=true, Count=500, strictly descending recent Seq).
        Assert.Empty(errors);
        Assert.True(finalCheck.Valid, finalCheck.FailureReason);
        Assert.Equal(500, finalCheck.Count);
        Assert.Equal(500, recent.Count);
        for (int i = 1; i < recent.Count; i++)
        {
            Assert.True(recent[i - 1].Seq > recent[i].Seq);
        }
    }

    [Fact]
    [Trait("TestId", "M10-027")]
    public async Task M10_027_UnifiedPolicyCoordinator_16ThreadConcurrentHotReloadAndLockFreeReads()
    {
        var coordinator = new UnifiedPolicyCoordinator(50.0);
        var errors = new ConcurrentQueue<Exception>();

        // Expected: 4 concurrent writers + 12 concurrent lock-free readers on UnifiedPolicyCoordinator never observe torn snapshots and reach Version == 1 + 4*250 = 1001.
        var tasks = Enumerable.Range(0, 16).Select(tid => Task.Run(() =>
        {
            try
            {
                for (int i = 0; i < 250; i++)
                {
                    if (tid < 4)
                    {
                        coordinator.UpdateIntensity((tid * 25 + i) % 101);
                    }
                    else
                    {
                        var snap = coordinator.Current;
                        Assert.True(snap.Version >= 1);
                        Assert.InRange(snap.Intensity, 0.0, 100.0);
                        Assert.InRange(snap.VisionModelBlockThreshold0To1, 0.105, 0.880);
                        Assert.InRange(snap.Halachic.TextBlockThreshold0To1, 0.45, 0.85);
                        Assert.Equal(HalachicModestyProfile.ResolveTier(snap.Intensity), snap.Halachic.Tier);
                    }
                }
            }
            catch (Exception ex)
            {
                errors.Enqueue(ex);
            }
        }, TestContext.Current.CancellationToken)).ToArray();

        await Task.WhenAll(tasks);

        // Expected: 4 concurrent writers + 12 concurrent lock-free readers on UnifiedPolicyCoordinator never observe torn snapshots and reach Version == 1 + 4*250 = 1001.
        Assert.Empty(errors);
        Assert.Equal(1001L, coordinator.Version);
    }

    [Fact]
    [Trait("TestId", "M10-028")]
    public async Task M10_028_EndToEndMixedProtocolChaos_8ThreadsAcrossAllInspectionAndFastPathLayers()
    {
        var scoring = new TextScoringEngine(new[] { "badword", "gamble" });
        var dom = new DomTreeSurgicalFilter();
        var pixel = new PixelHeuristicsEngine();
        var coordinator = new UnifiedPolicyCoordinator(50.0);
        using var cache = new VerdictCache(capacity: 256);
        using var nat = new ReverseNatTable(capacity: 256, sweepInterval: Timeout.InfiniteTimeSpan);
        using var urlRules = new UrlPrefixRuleStore();
        var audit = new TamperEvidentAuditChain();

        var errors = new ConcurrentQueue<Exception>();
        var tasks = Enumerable.Range(0, 8).Select(tid => Task.Run(() =>
        {
            try
            {
                for (int i = 0; i < 60; i++)
                {
                    int seed = tid * 100 + i;
                    var snap = coordinator.Current;

                    // 1. Text & DOM chaos
                    string html = $"<div><p>Seed {seed} text</p><img src=\"x{seed}.jpg\"></div>";
                    _ = scoring.AnalyzeText(html);
                    _ = dom.FilterHtml(html, snap);

                    // 2. Binary HTTP / TLS / DNS / Image chaos
                    _ = Http11.ValidateRequestFraming(GenerateFuzzedHttpHead(seed, i));
                    _ = SniExtractor.TryExtractSniStrict(GenerateFuzzedTlsRecord(seed, i), out _, out _);
                    _ = DnsSinkholeResponder.ParseQueryDomain(GenerateFuzzedDnsPacket(seed, i));
                    _ = DnsHeuristicAnalyzer.Analyze($"s{seed}.example.com", snap.Intensity);
                    _ = pixel.Analyze(GenerateFuzzedMediaHeader(seed, i));

                    // 3. Prior fusion + caches + NAT + URL + Audit
                    var ctx = StageSignalContext.FromPolicy(snap, (i % 3 - 1) * 0.4).WithL2Score((i % 10) / 10.0);
                    var fused = PipelinePriorFusion.FuseLogOdds(in ctx, snap);
                    var v = fused.Decision == PriorFusionDecision.FastExitBlock
                        ? UnifiedVerdict.CreateBlock(Guid.NewGuid(), SourceLayer.HeuristicHIL, fused.FusedProbability, 7, ReasonCode.ThresholdBlock)
                        : UnifiedVerdict.CreateAllow(Guid.NewGuid(), SourceLayer.HeuristicHIL, fused.FusedProbability);

                    cache.Store(false, $"chaos{tid}.example", $"h{i}", 1, v);
                    _ = cache.TryGet(false, $"chaos{tid}.example", $"h{i}", 1, Guid.NewGuid());
                    nat.Record((uint)(0x0A000001 + tid), (ushort)(20000 + i), 6, 0x08080808u, 443, DateTimeOffset.UtcNow.UtcTicks);
                    urlRules.AddRule($"chaos{tid}.example/p{i}", v.Directive, (byte)snap.Intensity);
                    if (i % 10 == 0) audit.Append("MixedChaos", "Step", $"t={tid},i={i}");
                    if (tid == 0 && i % 15 == 0) coordinator.UpdateIntensity((i * 3) % 101);
                }
            }
            catch (Exception ex)
            {
                errors.Enqueue(ex);
            }
        }, TestContext.Current.CancellationToken)).ToArray();

        await Task.WhenAll(tasks);
        var auditCheck = audit.VerifyChain();

        // Expected: 8 concurrent threads exercising all protocol, DOM, text, pixel, fusion, cache, NAT, URL, policy, and audit layers simultaneously finish with zero exceptions and an intact audit chain.
        Assert.Empty(errors);
        Assert.True(auditCheck.Valid, auditCheck.FailureReason);
    }

    [Fact]
    [Trait("TestId", "M10-029")]
    public void M10_029_CachedVerdictEntry_Crc32CRejectsSingleBitTamperAcrossAll32WireBytes()
    {
        var entry = CachedVerdictEntry.CreateCostAware(
            keyHash64: 0x1234_5678_9ABC_DEF0UL,
            ns: VerdictNamespace.UrlPrefix,
            verdict: ActionDirective.BlockConnection,
            intensityBucket: 75,
            policyEpoch: 3,
            ttlExpiryUnix: 2_000_000_000u,
            costTier: ComputeCostTier.L4OnnxText,
            isGraylist: false,
            secondaryHash64: 0x0FED_CBA9_8765_4321UL,
            riskScore: 0.91);

        byte[] wire = new byte[Constants.VerdictSlotSizeBytes];
        entry.WriteTo(wire);

        Assert.True(CachedVerdictEntry.TryRead(wire, out var roundTripped));
        Assert.Equal(ActionDirective.BlockConnection, roundTripped.Directive);
        Assert.True(roundTripped.VerifyCrc32());

        // Expected: Flipping any single bit in any of the 32 serialized wire bytes is caught by Castagnoli CRC32C and rejected by TryRead.
        for (int byteIdx = 0; byteIdx < wire.Length; byteIdx++)
        {
            byte[] mutated = (byte[])wire.Clone();
            mutated[byteIdx] ^= 0x01;
            Assert.False(CachedVerdictEntry.TryRead(mutated, out _), $"Tamper at wire byte {byteIdx} was not rejected.");
        }
    }

    [Fact]
    [Trait("TestId", "M10-030")]
    public async Task M10_030_InspectionPipelineOrchestrator_12ThreadConcurrentMixedChaosAndHotReload()
    {
        var scoring = new TextScoringEngine(new[] { "graytriggerone", "graytriggertwo", "badwordthree" });
        var coordinator = new UnifiedPolicyCoordinator(50.0);
        var orchestrator = new InspectionPipelineOrchestrator(
            scoring,
            aiChannel: null,
            policyProvider: () => coordinator.Current);

        var errors = new ConcurrentQueue<Exception>();
        var tasks = Enumerable.Range(0, 12).Select(tid => Task.Run(async () =>
        {
            try
            {
                for (int i = 0; i < 40; i++)
                {
                    if (tid == 0 && i % 5 == 0)
                    {
                        coordinator.UpdateIntensity((i * 11) % 101);
                    }

                    string body = (i % 3) switch
                    {
                        0 => "Clean article with zero hits.",
                        1 => "Gray article with graytriggerone and graytriggertwo.",
                        _ => new string('a', 100) + " graytriggerone graytriggertwo badwordthree",
                    };
                    string url = (i % 2 == 0)
                        ? $"https://reddit.com/r/test{tid}/p{i}"
                        : $"https://single{tid}.example/p{i}";

                    var ctx = FilteringContextObject.Create((uint)(1000 + tid), url, isHeadless: (i & 1) == 1, prior: 0.55);
                    using var stream = new MemoryStream(Encoding.UTF8.GetBytes(body));
                    var verdict = await orchestrator.ProcessAsync(ctx, stream, TestContext.Current.CancellationToken);

                    Assert.True(Enum.IsDefined(verdict.Directive));
                    Assert.True(double.IsFinite(verdict.ProbabilityScore));
                    Assert.InRange(verdict.ProbabilityScore, 0.0, 1.0);
                }
            }
            catch (Exception ex)
            {
                errors.Enqueue(ex);
            }
        }, TestContext.Current.CancellationToken)).ToArray();

        await Task.WhenAll(tasks);

        // Expected: 12 concurrent threads running InspectionPipelineOrchestrator.ProcessAsync alongside live UnifiedPolicyCoordinator hot-reloads finish with zero exceptions and finite verdicts.
        Assert.Empty(errors);
    }
}
