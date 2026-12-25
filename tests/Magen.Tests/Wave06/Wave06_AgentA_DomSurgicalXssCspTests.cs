namespace Magen.Tests.Wave06;

using Magen.Inspect;
using Magen.Shared;
using Xunit;

/// <summary>
/// Wave 06 (SCR-20261222-06) Agent A — DomTreeSurgicalFilter Security &amp; Hardening Tests:
/// Covers HIGH-61 (XSS/attr injection in ScrubBlockedElementInnerHtml),
/// HIGH-62 (CSP rewrite preserving default-src 'none', 'unsafe-inline', cssInjected=false, single-quoted meta),
/// HIGH-63 (unclosed/nested media tags preserving RemoveElement/PlaceholderReplace, raw-text iframe, script/style skip),
/// HIGH-64 (CSS comments/hex escapes/entities in style blocks &amp; inline styles, quote-aware IndexOfStyleAttr,
/// iframe trailing dot &amp; control chars, StripLazyImageAttributes, WhitelistOnlyMedia, object/embed stricter action).
/// </summary>
public sealed class Wave06_AgentA_DomSurgicalXssCspTests
{
    private static DomElementPolicy MakePolicy(
        DomElementAction img = DomElementAction.BlurCss,
        DomElementAction vid = DomElementAction.RemoveElement,
        DomElementAction iframe = DomElementAction.RemoveElement,
        DomElementAction svg = DomElementAction.RemoveElement,
        DomElementAction canvas = DomElementAction.RemoveElement,
        DomElementAction cssBg = DomElementAction.PlaceholderReplace,
        int blurPx = 18,
        bool stripLazy = true,
        bool neutralizeAutoplay = true,
        bool whitelistOnly = false) =>
        new(img, vid, iframe, svg, canvas, cssBg, blurPx, stripLazy, neutralizeAutoplay, whitelistOnly);

    // =========================================================================
    // HIGH-61: ScrubBlockedElementInnerHtml XSS & Attribute Injection
    // =========================================================================

    [Theory]
    [InlineData("div", "<div ")]
    [InlineData("span", "<span ")]
    [InlineData("p", "<p ")]
    [InlineData("section", "<section ")]
    [InlineData("article", "<article ")]
    [InlineData("aside", "<aside ")]
    [InlineData("header", "<header ")]
    [InlineData("footer", "<footer ")]
    [InlineData("main", "<main ")]
    [InlineData("nav", "<nav ")]
    [InlineData("li", "<li ")]
    [InlineData("td", "<td ")]
    [InlineData("custom-card", "<custom-card ")]
    [InlineData("DIV", "<div ")]
    [InlineData("  Section  ", "<section ")]
    public void W06A_001_ScrubBlockedElement_AllowsSafeLowercasedTags(string tag, string expectedPrefix)
    {
        string html = DomTreeSurgicalFilter.ScrubBlockedElementInnerHtml(tag, "Blocked");
        Assert.StartsWith(expectedPrefix, html, StringComparison.Ordinal);
        Assert.Contains("data-magen-filtered=\"1\"", html);
        Assert.Contains("data-magen-action=\"scrub\"", html);
    }

    [Theory]
    [InlineData("script")]
    [InlineData("SCRIPT")]
    [InlineData("style")]
    [InlineData("iframe")]
    [InlineData("object")]
    [InlineData("embed")]
    [InlineData("svg")]
    [InlineData("math")]
    [InlineData("template")]
    [InlineData("textarea")]
    [InlineData("title")]
    [InlineData("xmp")]
    [InlineData("noscript")]
    [InlineData("base")]
    [InlineData("meta")]
    [InlineData("link")]
    public void W06A_002_ScrubBlockedElement_RejectsExecutableOrRawTextTagsToDiv(string dangerousTag)
    {
        string html = DomTreeSurgicalFilter.ScrubBlockedElementInnerHtml(dangerousTag, "Filtered");
        Assert.StartsWith("<div ", html, StringComparison.Ordinal);
        Assert.EndsWith("</div>", html, StringComparison.Ordinal);
        Assert.DoesNotContain($"<{dangerousTag.ToLowerInvariant()}", html, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("div onmouseover=alert(1)")]
    [InlineData("div><script>alert(1)</script><div")]
    [InlineData("img src=x onerror=alert(1)")]
    [InlineData("123invalid")]
    [InlineData("-leadingdash")]
    [InlineData("div/onload=alert(1)")]
    [InlineData("div\" onclick=\"alert(1)")]
    [InlineData("div' onclick='alert(1)")]
    [InlineData("a\nb")]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
    public void W06A_003_ScrubBlockedElement_RejectsMalformedOrXssTagInjection(string maliciousTag)
    {
        string html = DomTreeSurgicalFilter.ScrubBlockedElementInnerHtml(maliciousTag, "Safe");
        Assert.StartsWith("<div class=\"magen-scrubbed\"", html, StringComparison.Ordinal);
        Assert.EndsWith("</div>", html, StringComparison.Ordinal);
        Assert.DoesNotContain("alert(1)", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<script>", html, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("\" onmouseover=\"alert(1)")]
    [InlineData("\"><script>alert(1)</script><span x=\"")]
    [InlineData("a & b < c > d \"e\" 'f'")]
    [InlineData("Filtered \"quoted\" & <injected>")]
    [InlineData("'><img src=x onerror=alert(1)>")]
    public void W06A_004_ScrubBlockedElement_HtmlEncodesReasonAttribute(string maliciousReason)
    {
        string html = DomTreeSurgicalFilter.ScrubBlockedElementInnerHtml("div", maliciousReason);
        Assert.StartsWith("<div class=\"magen-scrubbed\" data-magen-filtered=\"1\" data-magen-action=\"scrub\" aria-label=\"", html);
        Assert.EndsWith("\"></div>", html);
        Assert.DoesNotContain("<script>", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<img", html, StringComparison.OrdinalIgnoreCase);
        // Ensure no unescaped quote broke out of aria-label="..."
        int labelStart = html.IndexOf("aria-label=\"", StringComparison.Ordinal) + "aria-label=\"".Length;
        int labelEnd = html.LastIndexOf("\"></div>", StringComparison.Ordinal);
        string innerAttr = html.Substring(labelStart, labelEnd - labelStart);
        Assert.DoesNotContain("\"", innerAttr);
        Assert.DoesNotContain("<", innerAttr);
        Assert.DoesNotContain(">", innerAttr);
    }

    // =========================================================================
    // HIGH-62: CSP Rewrite & Single-Quoted <meta> Hardening
    // =========================================================================

    [Fact]
    public void W06A_005_RewriteCsp_DefaultSrcNone_NeverAddsSelf()
    {
        string csp = "default-src 'none'; img-src https:";
        string rewritten = DomTreeSurgicalFilter.RewriteCspHeaderForNonce(csp, "abc123XYZ_-", cssInjected: true);
        Assert.Contains("default-src 'none'", rewritten);
        Assert.Contains("style-src 'nonce-abc123XYZ_-'", rewritten);
        Assert.DoesNotContain("style-src 'self'", rewritten);
    }

    [Fact]
    public void W06A_006_RewriteCsp_DefaultSrcHttps_InheritsWithoutWeakening()
    {
        string csp = "default-src https://cdn.example.com";
        string rewritten = DomTreeSurgicalFilter.RewriteCspHeaderForNonce(csp, "nonce99", cssInjected: true);
        Assert.Contains("style-src https://cdn.example.com 'nonce-nonce99'", rewritten);
        Assert.DoesNotContain("'self'", rewritten);
    }

    [Theory]
    [InlineData("default-src 'self'; style-src 'self' 'unsafe-inline'")]
    [InlineData("style-src 'unsafe-inline' https://fonts.googleapis.com")]
    [InlineData("style-src-elem 'unsafe-inline' 'self'")]
    [InlineData("default-src 'self' 'unsafe-inline'")]
    public void W06A_007_RewriteCsp_PreservesUnsafeInlineWithoutInjectingBreakingNonce(string csp)
    {
        string rewritten = DomTreeSurgicalFilter.RewriteCspHeaderForNonce(csp, "abc123", cssInjected: true);
        Assert.Contains("'unsafe-inline'", rewritten);
        Assert.DoesNotContain("'nonce-abc123'", rewritten);
    }

    [Fact]
    public void W06A_008_RewriteCsp_StyleSrcWithExistingNonceAndUnsafeInline_AppendsNonce()
    {
        string csp = "style-src 'unsafe-inline' 'nonce-origin123'";
        string rewritten = DomTreeSurgicalFilter.RewriteCspHeaderForNonce(csp, "magen456", cssInjected: true);
        Assert.Contains("'nonce-origin123'", rewritten);
        Assert.Contains("'nonce-magen456'", rewritten);
    }

    [Fact]
    public void W06A_009_RewriteCsp_StyleSrcWithSha256AndUnsafeInline_AppendsNonce()
    {
        string csp = "style-src 'unsafe-inline' 'sha256-deadbeef'";
        string rewritten = DomTreeSurgicalFilter.RewriteCspHeaderForNonce(csp, "magen789", cssInjected: true);
        Assert.Contains("'nonce-magen789'", rewritten);
    }

    [Fact]
    public void W06A_010_RewriteCsp_StyleSrcNone_ReplacesNoneWithNonce()
    {
        string csp = "default-src 'none'; style-src 'none'";
        string rewritten = DomTreeSurgicalFilter.RewriteCspHeaderForNonce(csp, "n123", cssInjected: true);
        Assert.Contains("style-src 'nonce-n123'", rewritten);
        Assert.DoesNotContain("style-src 'none'", rewritten);
    }

    [Fact]
    public void W06A_011_RewriteCsp_CssInjectedFalse_OnlyStripsReporting()
    {
        string csp = "default-src 'none'; style-src 'self'; report-uri https://evil.test/r; report-to grp";
        string rewritten = DomTreeSurgicalFilter.RewriteCspHeaderForNonce(csp, "n123", cssInjected: false);
        Assert.DoesNotContain("report-uri", rewritten, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("report-to", rewritten, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("'nonce-n123'", rewritten);
        Assert.Equal("default-src 'none'; style-src 'self'", rewritten);
    }

    [Theory]
    [InlineData("abc; script-src 'unsafe-eval'")]
    [InlineData("abc' 'unsafe-inline")]
    [InlineData("abc\r\nX-Evil: 1")]
    [InlineData("abc def")]
    [InlineData("<script>")]
    public void W06A_012_RewriteCsp_RejectsInvalidNonceCharset(string badNonce)
    {
        string csp = "default-src 'self'; style-src 'self'";
        string rewritten = DomTreeSurgicalFilter.RewriteCspHeaderForNonce(csp, badNonce, cssInjected: true);
        Assert.Equal(csp, rewritten);
    }

    [Fact]
    public void W06A_013_MetaCsp_SingleQuotedContent_EmitsValidDoubleQuotedAttr()
    {
        var filter = new DomTreeSurgicalFilter();
        string html = "<head><meta http-equiv='Content-Security-Policy' content='default-src \"none\"; style-src https://a.test'></head><body><img src='x.jpg'></body>";
        var res = filter.FilterHtmlWithCsp(html, UnifiedPolicySnapshot.Create(50), out string nonce);
        Assert.Contains($"content=\"default-src &quot;none&quot;; style-src https://a.test 'nonce-{nonce}'\"", res.Html);
        Assert.DoesNotContain("content='default-src", res.Html);
    }

    [Fact]
    public void W06A_014_MetaNonCsp_WithCspInDataAttr_NotCorrupted()
    {
        var filter = new DomTreeSurgicalFilter();
        string html = "<head><meta name=\"description\" data-note=\"Content-Security-Policy\" content=\"hello world\"></head>";
        var res = filter.FilterHtml(html, MakePolicy());
        Assert.Contains("content=\"hello world\"", res.Html);
        Assert.DoesNotContain("nonce-", res.Html);
    }

    // =========================================================================
    // HIGH-63: Unclosed/Nested Media Tags & Raw-Text <iframe> & <script>/<style> Skip
    // =========================================================================

    [Theory]
    [InlineData("<svg width=\"100\"><circle r=\"10\">", DomElementAction.RemoveElement, 0, 0, 1)]
    [InlineData("<svg width=\"100\"><circle r=\"10\">", DomElementAction.PlaceholderReplace, 0, 1, 0)]
    [InlineData("<svg width=\"100\"><circle r=\"10\">", DomElementAction.BlurCss, 1, 0, 0)]
    public void W06A_015_UnclosedSvg_RespectsConfiguredActionWithoutDowngrade(
        string html, DomElementAction action, int expBlur, int expRep, int expRem)
    {
        var filter = new DomTreeSurgicalFilter();
        var res = filter.FilterHtml(html, MakePolicy(svg: action));
        Assert.Equal(expBlur, res.ElementsBlurred);
        Assert.Equal(expRep, res.ElementsReplaced);
        Assert.Equal(expRem, res.ElementsRemoved);
        if (action == DomElementAction.RemoveElement)
            Assert.DoesNotContain("<svg", res.Html, StringComparison.OrdinalIgnoreCase);
        if (action == DomElementAction.PlaceholderReplace)
            Assert.Contains("data-magen-action=\"placeholder\"", res.Html);
    }

    [Theory]
    [InlineData("<video src=\"bad.mp4\">", DomElementAction.RemoveElement, 0, 0, 1)]
    [InlineData("<video src=\"bad.mp4\">", DomElementAction.PlaceholderReplace, 0, 1, 0)]
    [InlineData("<video src=\"bad.mp4\">", DomElementAction.BlurCss, 1, 0, 0)]
    [InlineData("<picture><source srcset=\"a.webp\">", DomElementAction.RemoveElement, 0, 0, 2)]
    [InlineData("<canvas id=\"c1\">", DomElementAction.RemoveElement, 0, 0, 1)]
    [InlineData("<canvas id=\"c1\">", DomElementAction.PlaceholderReplace, 0, 1, 0)]
    [InlineData("<object data=\"bad.swf\">", DomElementAction.RemoveElement, 0, 0, 1)]
    [InlineData("<iframe src=\"https://www.youtube.com/embed/abc\">", DomElementAction.RemoveElement, 0, 0, 1)]
    [InlineData("<iframe src=\"https://www.youtube.com/embed/abc\">", DomElementAction.PlaceholderReplace, 0, 1, 0)]
    public void W06A_016_UnclosedPairedMedia_RespectsActionWithoutDowngrade(
        string html, DomElementAction action, int expBlur, int expRep, int expRem)
    {
        var filter = new DomTreeSurgicalFilter();
        var res = filter.FilterHtml(html, MakePolicy(img: action, vid: action, iframe: action, canvas: action));
        Assert.Equal(expBlur, res.ElementsBlurred);
        Assert.Equal(expRep, res.ElementsReplaced);
        Assert.Equal(expRem, res.ElementsRemoved);
    }

    [Fact]
    public void W06A_017_IframeRawText_NestedIframeTokenInsideBodyDoesNotBreakClose()
    {
        var filter = new DomTreeSurgicalFilter();
        string html = "<iframe src=\"https://youtube.com/embed/1\"><iframe src=\"fake\">fallback</iframe><p>Safe After</p>";
        var res = filter.FilterHtml(html, MakePolicy(iframe: DomElementAction.RemoveElement));
        Assert.Equal(1, res.ElementsRemoved);
        Assert.DoesNotContain("youtube.com", res.Html);
        Assert.Contains("<p>Safe After</p>", res.Html);
    }

    [Fact]
    public void W06A_018_FindBalancedClosingTag_SkipsScriptContainingFakeClosingTag()
    {
        var filter = new DomTreeSurgicalFilter();
        string html = "<svg><script>var s = '</svg>';</script><circle r='5'/></svg><p>AfterSvg</p>";
        var res = filter.FilterHtml(html, MakePolicy(svg: DomElementAction.RemoveElement));
        Assert.Equal(1, res.ElementsRemoved);
        Assert.DoesNotContain("<circle", res.Html);
        Assert.Contains("<p>AfterSvg</p>", res.Html);
    }

    [Fact]
    public void W06A_019_FindBalancedClosingTag_SkipsStyleContainingFakeClosingTag()
    {
        var filter = new DomTreeSurgicalFilter();
        string html = "<video src=\"v.mp4\"><style>/* </video> */ .x{color:red}</style><source src=\"a.mp4\"></video><p>AfterVid</p>";
        var res = filter.FilterHtml(html, MakePolicy(vid: DomElementAction.RemoveElement));
        Assert.Equal(1, res.ElementsRemoved);
        Assert.DoesNotContain("a.mp4", res.Html);
        Assert.Contains("<p>AfterVid</p>", res.Html);
    }

    // =========================================================================
    // HIGH-64: CSS Escapes/Comments/Entities, Quote-Aware Style Attr, Iframe Host,
    // StripLazyImageAttributes, WhitelistOnlyMedia, Object/Embed Stricter Action
    // =========================================================================

    [Theory]
    [InlineData("<style>.a { background: \\75\\72\\6c (data:image/png;base64,AAAA); }</style>")]
    [InlineData("<style>.a { background: u/*comment*/rl(data:image/jpeg;base64,BBBB); }</style>")]
    [InlineData("<style>@\\69 mport 'https://evil.test/x.css';</style>")]
    [InlineData("<style>@imp/*x*/ort url('https://evil.test/y.css');</style>")]
    [InlineData("<style>.a { background: image-set (url(a.png) 1x); }</style>")]
    [InlineData("<style>.a { background: \\69 mage-set(url(a.png) 1x); }</style>")]
    public void W06A_020_StyleBlock_CatchesCssHexEscapesCommentsAndSpacedImageSet(string html)
    {
        var filter = new DomTreeSurgicalFilter();
        var res = filter.FilterHtml(html, MakePolicy(cssBg: DomElementAction.BlurCss));
        Assert.Equal(1, res.CssBackgroundsFiltered);
        Assert.DoesNotContain("data:image/", res.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("evil.test", res.Html, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void W06A_021_StyleBlock_RemoteUrlPreservedOnBlurCss_StrippedOnPlaceholderReplace()
    {
        var filter = new DomTreeSurgicalFilter();
        string html = "<style>.hero { background-image: url(https://cdn.example/bg.png); }</style>";

        var blurRes = filter.FilterHtml(html, MakePolicy(cssBg: DomElementAction.BlurCss));
        Assert.Contains("https://cdn.example/bg.png", blurRes.Html);

        var repRes = filter.FilterHtml(html, MakePolicy(cssBg: DomElementAction.PlaceholderReplace));
        Assert.Equal(1, repRes.CssBackgroundsFiltered);
        Assert.DoesNotContain("https://cdn.example/bg.png", repRes.Html);
        Assert.Contains("url(about:blank)", repRes.Html);

        var remRes = filter.FilterHtml(html, MakePolicy(cssBg: DomElementAction.RemoveElement));
        Assert.Equal(1, remRes.CssBackgroundsFiltered);
        Assert.DoesNotContain("https://cdn.example/bg.png", remRes.Html);
    }

    [Theory]
    [InlineData("<div style=\"background-image: &#117;rl(https://evil.test/1.jpg)\"></div>")]
    [InlineData("<div style=\"background: &#x75;rl(https://evil.test/2.jpg)\"></div>")]
    [InlineData("<div style=\"background-image: \\75 rl(https://evil.test/3.jpg)\"></div>")]
    [InlineData("<div style=\"background-image: u/*c*/rl(https://evil.test/4.jpg)\"></div>")]
    [InlineData("<div style=\"back/*c*/ground-image: url(https://evil.test/5.jpg)\"></div>")]
    [InlineData("<div style=\"mask-image: \\75\\72\\6c(https://evil.test/6.png)\"></div>")]
    public void W06A_022_InlineStyle_CatchesHtmlEntitiesCssCommentsAndHexEscapes(string html)
    {
        var filter = new DomTreeSurgicalFilter();
        var res = filter.FilterHtml(html, MakePolicy(cssBg: DomElementAction.PlaceholderReplace));
        Assert.Equal(1, res.CssBackgroundsFiltered);
        Assert.DoesNotContain("evil.test", res.Html);
        Assert.Contains("none", res.Html);
    }

    [Fact]
    public void W06A_023_QuoteAwareIndexOfStyleAttr_IgnoresFakeStyleInsidePrecedingAttribute()
    {
        var filter = new DomTreeSurgicalFilter();
        string html = "<div data-info=\"style=background:url(fake.jpg)\" style=\"background-image:url(https://real.test/pic.jpg)\"></div>";
        var res = filter.FilterHtml(html, MakePolicy(cssBg: DomElementAction.PlaceholderReplace));
        Assert.Equal(1, res.CssBackgroundsFiltered);
        Assert.Contains("data-info=\"style=background:url(fake.jpg)\"", res.Html);
        Assert.DoesNotContain("real.test", res.Html);
    }

    [Theory]
    [InlineData("src=\"https://www.youtube.com./embed/abc\"")]
    [InlineData("src=\"https://youtu.be./xyz\"")]
    [InlineData("src=\"https://player.vimeo.com./video/123\"")]
    [InlineData("src=\"https://you\ttube.com/embed/abc\"")]
    [InlineData("src=\"https://youtube.com\r\n/embed/abc\"")]
    [InlineData("src=\"java\tscript:alert(1)\"")]
    [InlineData("src=\"da\nta:text/html,<h1>x</h1>\"")]
    [InlineData("src=\"&#104;ttps://youtube.com./embed/1\"")]
    public void W06A_024_IsVideoIframe_NormalizesTrailingDotAndControlChars(string attrs)
    {
        Assert.True(DomTreeSurgicalFilter.IsVideoIframe(attrs));
    }

    [Theory]
    [InlineData("src=\"https://notyoutube.com/embed/abc\"")]
    [InlineData("src=\"https://example.org/page\"")]
    [InlineData("src=\"https://safe.gov.il/doc\"")]
    public void W06A_025_IsVideoIframe_DoesNotFalsePositiveOnNonVideoHosts(string attrs)
    {
        Assert.False(DomTreeSurgicalFilter.IsVideoIframe(attrs));
    }

    [Fact]
    public void W06A_026_StripLazyImageAttributes_RemovesLazyAttrsWhenEnabled()
    {
        var filter = new DomTreeSurgicalFilter();
        string html = "<img src=\"thumb.jpg\" data-src=\"real.jpg\" data-srcset=\"real2x.jpg 2x\" data-lazy-src=\"lazy.jpg\" data-original=\"orig.jpg\" loading=\"lazy\" alt=\"pic\">";
        var res = filter.FilterHtml(html, MakePolicy(img: DomElementAction.BlurCss, stripLazy: true));
        Assert.Equal(1, res.ElementsBlurred);
        Assert.DoesNotContain("data-src=", res.Html);
        Assert.DoesNotContain("data-srcset=", res.Html);
        Assert.DoesNotContain("data-lazy-src=", res.Html);
        Assert.DoesNotContain("data-original=", res.Html);
        Assert.DoesNotContain("loading=", res.Html);
        Assert.Contains("alt=\"pic\"", res.Html);
    }

    [Fact]
    public void W06A_027_StripLazyImageAttributes_PreservesLazyAttrsWhenDisabled()
    {
        var filter = new DomTreeSurgicalFilter();
        string html = "<img src=\"thumb.jpg\" data-src=\"real.jpg\" loading=\"lazy\">";
        var res = filter.FilterHtml(html, MakePolicy(img: DomElementAction.BlurCss, stripLazy: false));
        Assert.Contains("data-src=\"real.jpg\"", res.Html);
        Assert.Contains("loading=\"lazy\"", res.Html);
    }

    [Fact]
    public void W06A_028_WhitelistOnlyMedia_TargetsAllIframesEvenNonVideoAndNoSrc()
    {
        var filter = new DomTreeSurgicalFilter();
        string html = "<iframe src=\"https://example.org/widget\"></iframe><iframe id=\"empty\"></iframe>";
        var res = filter.FilterHtml(html, MakePolicy(iframe: DomElementAction.RemoveElement, whitelistOnly: true));
        Assert.Equal(2, res.ElementsRemoved);
        Assert.DoesNotContain("<iframe", res.Html);
    }

    [Theory]
    [InlineData(DomElementAction.Allow, DomElementAction.RemoveElement, 0, 0, 1)]
    [InlineData(DomElementAction.RemoveElement, DomElementAction.Allow, 0, 0, 1)]
    [InlineData(DomElementAction.BlurCss, DomElementAction.PlaceholderReplace, 0, 1, 0)]
    [InlineData(DomElementAction.PlaceholderReplace, DomElementAction.BlurCss, 0, 1, 0)]
    public void W06A_029_ObjectAndEmbed_UseStricterOfImageAndVideoAction(
        DomElementAction imgAct, DomElementAction vidAct, int expBlur, int expRep, int expRem)
    {
        var filter = new DomTreeSurgicalFilter();
        var pol = MakePolicy(img: imgAct, vid: vidAct);

        var objRes = filter.FilterHtml("<object data=\"clip.mp4\"></object>", pol);
        Assert.Equal(expBlur, objRes.ElementsBlurred);
        Assert.Equal(expRep, objRes.ElementsReplaced);
        Assert.Equal(expRem, objRes.ElementsRemoved);

        var embRes = filter.FilterHtml("<embed src=\"clip.swf\">", pol);
        Assert.Equal(expBlur, embRes.ElementsBlurred);
        Assert.Equal(expRep, embRes.ElementsReplaced);
        Assert.Equal(expRem, embRes.ElementsRemoved);
    }

    [Theory]
    [InlineData("\\75 rl(a.png)", "url(a.png)")]
    [InlineData("\\000075rl(a.png)", "url(a.png)")]
    [InlineData("u/*hide*/r/*me*/l(a.png)", "url(a.png)")]
    [InlineData("&#117;&#114;&#108;(a.png)", "url(a.png)")]
    [InlineData("\\64\\61\\74\\61:image/png", "data:image/png")]
    public void W06A_030_NormalizeCssForInspection_DecodesHexCommentsAndEntities(string input, string expected)
    {
        string norm = DomTreeSurgicalFilter.NormalizeCssForInspection(input.AsSpan(), decodeHtmlEntities: true);
        Assert.Equal(expected, norm);
    }
}
