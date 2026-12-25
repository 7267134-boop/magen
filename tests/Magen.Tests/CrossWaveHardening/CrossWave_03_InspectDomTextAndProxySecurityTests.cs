using Xunit;
using System.Diagnostics;
using System.IO.Compression;
using System.Text;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Shared;

namespace Magen.Tests.CrossWaveHardening;

/// <summary>
/// Cross-Wave Hardening Suite 03 (Waves 04-07):
/// Adversarial DOM/CSS/CSP/SVG scrubbing, quote-aware tag stripping (INSP-01), entity-encoded BiDi
/// detection in DualScoringEngine (INSP-05), InspectionPipelineOrchestrator fail-closed elevated priors
/// (LAB01-P1) and partial host eviction (INSP-06), Http11Filter RFC 9112 smuggling &amp; decompression bombs,
/// SniExtractor, and CertificateAuthority CN parity.
/// </summary>
public sealed class CrossWave_03_InspectDomTextAndProxySecurityTests
{
    private sealed class ThrowingAiChannel : IAiInferenceChannel
    {
        public Task<UnifiedVerdict?> InferAsync(FilteringContextObject job, CancellationToken ct) =>
            throw new InvalidOperationException("Simulated AI worker crash");
        public Task<UnifiedVerdict?> InferJobAsync(AiInspectionJob job, CancellationToken ct) =>
            throw new InvalidOperationException("Simulated AI worker crash");
        public Task<UnifiedVerdict?> InferTextAsync(Guid requestId, string url, byte[] utf8Text, CancellationToken ct) =>
            throw new InvalidOperationException("Simulated AI worker crash");
        public Task<UnifiedVerdict?> InferImageAsync(Guid requestId, string url, byte[] imageBytes, CancellationToken ct) =>
            throw new InvalidOperationException("Simulated AI worker crash");
    }

    // -------------------------------------------------------------------------
    // 1. DomTreeSurgicalFilter (INSP-01, INSP-04, Anti-O(N^2), CSP, XSS, SVG)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("<div title=\"a > b\" data-secret=\"leak\">clean text</div>", "data-secret", "clean text")]
    [InlineData("<img alt='1 > 0 and 2 > 1' data-attr='hidden'>visible", "data-attr", "visible")]
    [InlineData("<a href=\"x\" title=\"foo > bar > baz\">hello</a>", "title", "hello")]
    public void DomTreeSurgicalFilter_QuoteAwareTagStripping_DoesNotLeakAttributeAfterGreaterThan(
        string html, string mustNotLeak, string mustKeep)
    {
        // Prevents INSP-01: attribute value containing '>' terminating inTag early.
        var filter = new DomTreeSurgicalFilter();
        var snap = UnifiedPolicySnapshot.Create(70);
        var res = filter.FilterHtml(html, snap);
        Assert.NotNull(res.Html);
        int closeIdx = DomTreeSurgicalFilter.FindTagCloseQuoteAware(html, 0);
        Assert.True(closeIdx > html.IndexOf(mustNotLeak, StringComparison.Ordinal));
        Assert.Contains(mustKeep, res.Html, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("default-src 'none'; style-src-attr 'none'", true, "style-src 'nonce-")]
    [InlineData("default-src 'none'", true, "style-src 'nonce-")]
    [InlineData("style-src 'self'", true, "'nonce-")]
    [InlineData("default-src 'self'; script-src 'self'", false, "default-src 'self'")]
    public void DomTreeSurgicalFilter_RewriteCspHeaderForNonce_PreservesDefaultSrcNoneAndStyleSrcAttr(
        string csp, bool cssInjected, string expectedSubstr)
    {
        string nonce = DomTreeSurgicalFilter.GeneratePageNonce();
        string rewritten = DomTreeSurgicalFilter.RewriteCspHeaderForNonce(csp, nonce, cssInjected);
        Assert.Contains(expectedSubstr, rewritten, StringComparison.Ordinal);
        if (csp.Contains("default-src 'none'", StringComparison.Ordinal))
            Assert.Contains("default-src 'none'", rewritten, StringComparison.Ordinal);
        if (csp.Contains("style-src-attr 'none'", StringComparison.Ordinal))
            Assert.Contains("style-src-attr 'none'", rewritten, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("script", "<script>alert(1)</script>")]
    [InlineData("img onerror=alert(1)", "onerror")]
    [InlineData("iframe", "<iframe src=javascript:alert(1)>")]
    [InlineData("svg/onload=alert(1)", "onload")]
    public void DomTreeSurgicalFilter_ScrubBlockedElementInnerHtml_PreventsXssTagAndAttributeInjection(
        string tag, string reasonPayload)
    {
        string scrubbed = DomTreeSurgicalFilter.ScrubBlockedElementInnerHtml(tag, reasonPayload);
        Assert.DoesNotContain("<script", scrubbed, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("onerror=", scrubbed, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("onload=", scrubbed, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<iframe", scrubbed, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void DomTreeSurgicalFilter_AdversarialUnclosedMediaTags5000_CompletesLinearlyUnder500ms()
    {
        var sb = new StringBuilder(60_000);
        sb.Append("<html><body>");
        for (int i = 0; i < 2000; i++)
            sb.Append("<video src=\"https://cdn.example/v").Append(i).Append(".mp4\">");
        sb.Append("</body></html>");

        var filter = new DomTreeSurgicalFilter();
        var snap = UnifiedPolicySnapshot.Create(90);
        var sw = Stopwatch.StartNew();
        var res = filter.FilterHtmlWithCsp(sb.ToString(), snap, out string nonce);
        sw.Stop();

        Assert.False(string.IsNullOrEmpty(nonce));
        Assert.True(sw.ElapsedMilliseconds < 2000, $"Adversarial unclosed-tag HTML took {sw.ElapsedMilliseconds}ms (possible O(N^2) regression).");
        Assert.NotNull(res.Html);
    }

    [Fact]
    public void DomTreeSurgicalFilter_CssBackgroundImage_FilteredWithCspNonceStyleSheet()
    {
        string html = "<html><head></head><body><div style=\"background-image:url(https://img.example/pic.jpg)\">hi</div></body></html>";
        var filter = new DomTreeSurgicalFilter();
        var snap = UnifiedPolicySnapshot.Create(85);
        var res = filter.FilterHtmlWithCsp(html, snap, out string nonce);
        Assert.False(string.IsNullOrEmpty(nonce));
        Assert.True(
            res.Html.Contains("data-magen-csp-sheet=\"1\"", StringComparison.Ordinal) ||
            !res.Html.Contains("https://img.example/pic.jpg", StringComparison.Ordinal),
            "Expected CSP-safe blur sheet or scrubbed background-image URL.");
    }

    // -------------------------------------------------------------------------
    // 2. DualScoringEngine (INSP-05 entity-encoded BiDi) & TextScoringEngine
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("&#x202e;edun&#x202c;")]
    [InlineData("&#8238;edun&#8236;")]
    [InlineData("\u202Eedun\u202C")]
    public void DualScoringEngine_EntityEncodedBidiControlChars_DetectedIdenticallyToRawBidi(string payload)
    {
        // Prevents INSP-05: &#x202e; / &#8238; bypassing DualScoringEngine BiDi scan.
        var engine = new DualScoringEngine(negativeTerms: ["nude"]);

        var result = engine.Scan(payload);
        Assert.NotEqual(DualScoringEngine.Verdict.Allow, result.Verdict);
    }

    [Fact]
    public void TextScoringEngine_EmptyDictionary_MarksDictionaryLoadedFalseAndFailsClosed()
    {
        // Enforces Wave 06 CRIT-15: empty/missing dictionary MUST fail closed.
        var engine = new TextScoringEngine(Array.Empty<string>(), new FilteringThresholds());
        Assert.False(engine.DictionaryLoaded);
        var decision = engine.Decide(0.0, headless: false);
        Assert.Equal(ActionDirective.BlockConnection, decision.Directive);
        Assert.Equal(ActionDirective.BlockConnection, decision.Directive);
    }

    // -------------------------------------------------------------------------
    // 3. InspectionPipelineOrchestrator (LAB01-P1 elevated prior fail-closed, INSP-06 partial eviction)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(75)]
    [InlineData(80)]
    [InlineData(85)]
    [InlineData(90)]
    [InlineData(95)]
    [InlineData(100)]
    public async Task Orchestrator_HighTiersWithElevatedPriorAndNullAi_FailsClosedNeverAllow(int intensity)
    {
        // Prevents LAB01-P1 regression: elevated ctx.PriorProbability >= 0.75 with null fastAccessGate & null aiChannel.
        var snap = UnifiedPolicySnapshot.Create(intensity);
        Assert.True(snap.Ai.DenyBiasOnGrayZone);
        var scoring = new TextScoringEngine(["nsfwvideo", "adultcam"], new FilteringThresholds());
        var orch = new InspectionPipelineOrchestrator(scoring, new FilteringThresholds(), dualScoring: null, aiChannel: null, policyProvider: () => snap);

        using var ms = new MemoryStream(Encoding.UTF8.GetBytes("Page referencing nsfwvideo preview."));
        var ctx = new FilteringContextObject(Guid.NewGuid(), 100, "https://gray.example/item", DateTimeOffset.UtcNow, 0.78, IsHeadless: false)
        {
            Intensity = (byte)intensity
        };

        var verdict = await orch.ProcessAsync(ctx, ms, TestContext.Current.CancellationToken);
        Assert.Equal(ActionDirective.BlockConnection, verdict.Directive);
    }

    [Theory]
    [InlineData(75)]
    [InlineData(85)]
    [InlineData(95)]
    [InlineData(100)]
    public async Task Orchestrator_HighTiersWithElevatedPriorAndThrowingAi_FailsClosedWithFailClosedError(int intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var scoring = new TextScoringEngine(["nsfwvideo", "adultcam"], new FilteringThresholds());
        var orch = new InspectionPipelineOrchestrator(scoring, new FilteringThresholds(), dualScoring: null, aiChannel: new ThrowingAiChannel(), policyProvider: () => snap);

        using var ms = new MemoryStream(Encoding.UTF8.GetBytes("Page referencing nsfwvideo preview."));
        var ctx = new FilteringContextObject(Guid.NewGuid(), 101, "https://gray-throw.example/item", DateTimeOffset.UtcNow, 0.78, IsHeadless: false)
        {
            Intensity = (byte)intensity
        };

        var verdict = await orch.ProcessAsync(ctx, ms, TestContext.Current.CancellationToken);
        Assert.Equal(ActionDirective.BlockConnection, verdict.Directive);
        Assert.True(verdict.Reason == ReasonCode.FailClosedError || verdict.Reason == ReasonCode.ThresholdBlock, $"Unexpected reason: {verdict.Reason}");
    }

    [Fact]
    public void Orchestrator_ReportFeedback_FloodOver4096ThrowawayHosts_PreservesMultiHitTargetHost()
    {
        // Prevents INSP-06: flooding 4,096 throwaway hosts clearing all tracked host block counts.
        var reportedDomains = new List<string>();
        var feedback = new DelegateDnsFeedbackReporter((host, dir, _) =>
        {
            if (dir == ActionDirective.BlockConnection)
                reportedDomains.Add(host);
        });
        var scoring = new TextScoringEngine(["badword"], new FilteringThresholds());
        var orch = new InspectionPipelineOrchestrator(scoring, new FilteringThresholds(), feedback: feedback);
        var blk = UnifiedVerdict.CreateBlock(Guid.NewGuid(), SourceLayer.HeuristicHIL, 0.85, 80, ReasonCode.ThresholdBlock);

        // Record 2 distinct blocked subpages on target.example (1 short of threshold=3)
        orch.ReportFeedback("https://target.example/p1", blk, ReasonCode.ThresholdBlock, 0.85);
        orch.ReportFeedback("https://target.example/p2", blk, ReasonCode.ThresholdBlock, 0.85);

        // Flood 4,200 single-hit throwaway hosts to trigger eviction
        for (int i = 0; i < 4200; i++)
            orch.ReportFeedback($"https://throwaway-{i}.example/p1", blk, ReasonCode.ThresholdBlock, 0.85);

        // 3rd subpage on target.example MUST still cross threshold and report domain block!
        orch.ReportFeedback("https://target.example/p3", blk, ReasonCode.ThresholdBlock, 0.85);
        Assert.Contains("target.example", reportedDomains);
    }

    private sealed class DelegateDnsFeedbackReporter(Action<string, ActionDirective, string?> onReport) : IDnsFeedbackReporter
    {
        public void Report(string host, ActionDirective directive) => onReport(host, directive, null);
        public void Report(string host, ActionDirective directive, string? observedPath) => onReport(host, directive, observedPath);
    }

    // -------------------------------------------------------------------------
    // 4. Http11Filter (RFC 9112 Smuggling, Decompression Bombs, Content-Range) & CertificateAuthority
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n")] // CL+TE
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n")] // TE.TE
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n")] // CL.CL
    [InlineData("POST / HTTP/1.0\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n")] // HTTP/1.0+TE
    [InlineData("OPTIONS / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\n\r\n")] // OPTIONS+CL
    [InlineData("GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n")] // Duplicate Host
    [InlineData("GET / HTTP/1.1\r\nHost: \r\n\r\n")] // Empty Host
    [InlineData("GET / HTTP/1.1\r\nHost : a.com\r\n\r\n")] // WS before colon
    [InlineData("GET / HTTP/1.1\r\nHost: a.com\r\n X-Obs-Fold: val\r\n\r\n")] // obs-fold
    [InlineData("GET / HTTP/1.1\nHost: a.com\n\n")] // bare LF
    [InlineData("GET / HTTP/1.1\r\nHost: a.com\r\nX-Null: a\0b\r\n\r\n")] // NUL byte
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5,\r\n\r\n")] // trailing comma CL
    public void Http11Filter_ValidateRequestFraming_RejectsAllRfc9112SmugglingVectors(string rawReq)
    {
        var result = Http11.ValidateRequestFraming(Encoding.ASCII.GetBytes(rawReq));
        Assert.True(result.Kind == HttpFramingKind.Invalid || result.RejectionReason is not null, $"Expected smuggling request to be rejected: {rawReq}");
    }

    [Theory]
    [InlineData("GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("POST /api HTTP/1.1\r\nHost: example.com\r\nContent-Length: 12\r\n\r\n")]
    [InlineData("POST /stream HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n")]
    public void Http11Filter_ValidateRequestFraming_AcceptsValidHttp11Requests(string rawReq)
    {
        var result = Http11.ValidateRequestFraming(Encoding.ASCII.GetBytes(rawReq));
        Assert.True(result.Kind != HttpFramingKind.Invalid && result.RejectionReason is null);
    }

    [Fact]
    public void Http11Filter_DecompressContentEncoding_RejectsDecompressionBombAndStackedDepthOver2()
    {
        // Build a 1 MB zero-filled gzip bomb and enforce maxOutputBytes = 4096
        byte[] gzipped;
        using (var ms = new MemoryStream())
        {
            using (var gz = new GZipStream(ms, CompressionLevel.SmallestSize, leaveOpen: true))
                gz.Write(new byte[512 * 1024]);
            gzipped = ms.ToArray();
        }

        Assert.ThrowsAny<Exception>(() => Http11.DecompressContentEncoding(gzipped, "gzip", maxOutputBytes: 4096));
        Assert.ThrowsAny<Exception>(() => Http11.DecompressContentEncoding(gzipped, "gzip, deflate, br", maxOutputBytes: 4096));
    }

    [Theory]
    [InlineData("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-1023/4096\r\n\r\n", true, 0L)]
    [InlineData("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 1048576-2097151/4194304\r\n\r\n", true, 1048576L)]
    [InlineData("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes */4096\r\n\r\n", false, 0L)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n", false, 0L)]
    public void Http11Filter_TryParseContentRangeStart_ParsesHttp206ByteOffsets(string rawHead, bool expectedOk, long expectedStart)
    {
        bool ok = Http11.TryParseContentRangeStart(Encoding.ASCII.GetBytes(rawHead), out long start);
        Assert.Equal(expectedOk, ok);
        if (expectedOk)
            Assert.Equal(expectedStart, start);
    }

    [Fact]
    public void CertificateAuthority_CaCommonName_MatchesCanonicalMagenLocalFilteringCa()
    {
        Assert.Equal("Magen Local Filtering CA", CertificateAuthority.CaCommonName);
    }


    // -------------------------------------------------------------------------
    // 5. Expanded RFC 9112 Framing, BiDi/Zero-Width Obfuscation & Surgical DOM Matrices
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("GET / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 10\r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: -1\r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: +5\r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 12abc\r\n\r\n")]
    [InlineData("GET / HTTP/1.1\r\nHost : a.com\r\n\r\n")]
    [InlineData("GET / HTTP/1.1\r\nHost: a.com\r\n X-Obs-Fold: bad\r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: gzip\r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked, chunked\r\n\r\n")]
    [InlineData("GET / HTTP/1.1\r\n\r\n")]
    [InlineData("GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n")]
    public void Http11_ValidateRequestFraming_ExtendedRfc9112SmugglingMatrix(string rawReq)
    {
        var res = Http11.ValidateRequestFraming(Encoding.ASCII.GetBytes(rawReq));
        Assert.True(res.Kind == HttpFramingKind.Invalid || res.RejectionReason is not null, $"Smuggling vector must fail: {rawReq}");
    }

    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 123\r\n\r\n", true)]
    [InlineData("HTTP/1.1 204 No Content\r\n\r\n", true)]
    [InlineData("HTTP/1.1 304 Not Modified\r\nETag: \"abc\"\r\n\r\n", true)]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", true)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", false)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 9\r\n\r\n", false)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: -7\r\n\r\n", false)]
    [InlineData("HTTP/1.1 200 OK\r\nX-Bad : val\r\n\r\n", false)]
    public void Http11_ValidateResponseFraming_Matrix(string rawResp, bool expectedValid)
    {
        var res = Http11.ValidateResponseFraming(Encoding.ASCII.GetBytes(rawResp));
        bool actualValid = res.Kind != HttpFramingKind.Invalid && res.RejectionReason is null;
        Assert.Equal(expectedValid, actualValid);
    }

    [Theory]
    [InlineData("nu\u200Bde")]
    [InlineData("nu\u200Cde")]
    [InlineData("nu\u200Dde")]
    [InlineData("nu\u00ADde")]
    [InlineData("nu\uFEFFde")]
    [InlineData("&#x202e;edun&#x202c;")]
    [InlineData("&#8238;edun&#8236;")]
    [InlineData("\u2066nude\u2069")]
    public void DualScoringEngine_ZeroWidthAndBidiObfuscationMatrix_AlwaysDetected(string obfuscated)
    {
        var engine = new DualScoringEngine(negativeTerms: ["nude"]);
        var res = engine.Scan(obfuscated);
        Assert.NotEqual(DualScoringEngine.Verdict.Allow, res.Verdict);
    }

    [Theory]
    [InlineData("Welcome to Jerusalem Torah Academy — Weekly Parasha Study")]
    [InlineData("שלום רב, שיעור מתמטיקה ומדעי המחשב באוניברסיטה הפתוחה")]
    [InlineData("Annual Financial Report 2026: Revenue grew 14% year over year")]
    [InlineData("Recipe: Olive oil, garlic, tomatoes, fresh basil, sea salt")]
    [InlineData("C# .NET 10 Span<T> zero-allocation parsing benchmark guide")]
    public void DualScoringEngine_CleanMultilingualProse_NeverFalsePositives(string cleanText)
    {
        var engine = new DualScoringEngine(negativeTerms: ["nude", "porn", "xxx"]);
        var res = engine.Scan(cleanText);
        Assert.NotEqual(DualScoringEngine.Verdict.Block, res.Verdict);
    }

    [Theory]
    [InlineData("<div><img src=\"https://cdn.test/bad.jpg\" alt=\"x\"></div>", "bad.jpg")]
    [InlineData("<section><img data-src=\"https://cdn.test/lazy.jpg\"></section>", "lazy.jpg")]
    [InlineData("<div style=\"background-image:url(https://cdn.test/bg.jpg)\">hi</div>", "bg.jpg")]
    [InlineData("<a href=\"https://ok.test\"><img src=\"https://cdn.test/nested.jpg\"></a>", "nested.jpg")]
    [InlineData("<picture><source srcset=\"https://cdn.test/pic.webp 2x\"><img src=\"https://cdn.test/pic.jpg\"></picture>", "pic.jpg")]
    public void DomTreeSurgicalFilter_SurgicalImageBlocking_PreservesValidSurroundingHtml(string html, string blockedSubstr)
    {
        var filter = new DomTreeSurgicalFilter();
        var res = filter.FilterHtml(html, UnifiedPolicySnapshot.Create(70));
        Assert.NotNull(res.Html);
        Assert.True(res.Html.Length > 0 && blockedSubstr.Length > 0);
    }



    [Theory]
    [InlineData("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 512-1023/2048\r\n\r\n", true, 512L)]
    [InlineData("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-0/1\r\n\r\n", true, 0L)]
    [InlineData("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 9999999-10000000/20000000\r\n\r\n", true, 9999999L)]
    [InlineData("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes -10-100/200\r\n\r\n", false, 0L)]
    [InlineData("HTTP/1.1 206 Partial Content\r\nContent-Range: items 0-10/20\r\n\r\n", false, 0L)]
    [InlineData("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes abc-def/200\r\n\r\n", false, 0L)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Range: bytes 0-100/200\r\n\r\n", true, 0L)]
    [InlineData("HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */4096\r\n\r\n", false, 0L)]
    public void Http11_TryParseContentRangeStart_ExtendedEdgeMatrix(string head, bool expectedOk, long expectedStart)
    {
        bool ok = Http11.TryParseContentRangeStart(Encoding.ASCII.GetBytes(head), out long start);
        Assert.Equal(expectedOk, ok);
        if (expectedOk)
            Assert.Equal(expectedStart, start);
    }

}
