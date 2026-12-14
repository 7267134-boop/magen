using System.Diagnostics;
using System.IO.Compression;
using System.Text;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave43;

/// <summary>
/// Wave 43 — Suite 02: DOM Tree Surgical Filter (HTML5 abrupt/bogus comments, raw-text end tags,
/// SVG nested inspection, CSS O(N) &amp; unclosed comment escaping, meta-CSP) and HTTP/1.1 Smuggling Hardening.
/// </summary>
public sealed class Wave43_02_DomCssAndHttpSmugglingTests
{
    private static readonly DomElementPolicy BlurImagesRemoveVideoPolicy = new(
        ImageAction: DomElementAction.BlurCss,
        VideoAction: DomElementAction.RemoveElement,
        VideoIframeAction: DomElementAction.PlaceholderReplace,
        SvgAction: DomElementAction.Allow,
        CanvasAction: DomElementAction.BlurCss,
        CssBackgroundImageAction: DomElementAction.BlurCss,
        BlurRadiusPx: 20,
        StripLazyImageAttributes: true,
        NeutralizeVideoAutoplay: true,
        WhitelistOnlyMedia: false);

    [Fact]
    public void Wave43_02_01_DomFilter_Html5AbruptComments_DoNotSwallowTrailingMedia()
    {
        var cache = new DomBlockFingerprintCache();
        var filter = new DomTreeSurgicalFilter(cache);

        string html = "<!--><img src=\"a.jpg\"><!---><img src=\"b.jpg\"><!-- x --!><img src=\"c.jpg\">";
        var res = filter.FilterHtml(html, BlurImagesRemoveVideoPolicy);
        Assert.True(res.ElementsBlurred >= 3,
            $"Expected all 3 images after abrupt/bang comments to be blurred, got {res.ElementsBlurred}.");

        string scoringHtml = "<!--><p>porn hardcore explicit</p><!---><p>adultxxx</p>";
        string unseen = filter.ExtractUnseenBlocksForScoring(scoringHtml, 50, out _, out _, out _);
        Assert.Contains("porn hardcore explicit", unseen, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("adultxxx", unseen, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Wave43_02_02_DomFilter_BogusCommentsWithQuotes_DoNotHideFollowingTags()
    {
        var filter = new DomTreeSurgicalFilter();
        string html = "<!'><img src=\"a.jpg\"><?'><img src=\"b.jpg\"></'><video src=\"v.mp4\"></video>";

        var res = filter.FilterHtml(html, BlurImagesRemoveVideoPolicy);

        Assert.True(res.ElementsBlurred >= 2, $"Expected >=2 blurred images after bogus comments, got {res.ElementsBlurred}.");
        Assert.True(res.ElementsRemoved >= 1, $"Expected >=1 removed video after bogus comment, got {res.ElementsRemoved}.");
    }

    [Fact]
    public void Wave43_02_03_DomFilter_RawTextSlashAndSpaceEndTags_AndLinearFlood()
    {
        var filter = new DomTreeSurgicalFilter();

        string rawSlashHtml = "<script>var x=1;</script/><img src=\"a.jpg\"><style>body{}</style/><img src=\"b.jpg\"><script>1</script x><img src=\"c.jpg\">";
        var res1 = filter.FilterHtml(rawSlashHtml, BlurImagesRemoveVideoPolicy);
        Assert.True(res1.ElementsBlurred >= 3,
            $"Expected all 3 images after </script/>, </style/>, </script x> to be blurred, got {res1.ElementsBlurred}.");

        string flood = "<script>" + string.Concat(Enumerable.Repeat("</scriptx", 20_000)) + "</script><img src=\"d.jpg\">";
        var sw = Stopwatch.StartNew();
        var res2 = filter.FilterHtml(flood, BlurImagesRemoveVideoPolicy);
        sw.Stop();

        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5),
            $"20k raw-text flood took {sw.Elapsed.TotalMilliseconds:F0} ms (expected linear < 5000 ms).");
        Assert.True(res2.ElementsBlurred >= 1, "Image after </script> must be blurred.");
    }

    [Fact]
    public void Wave43_02_04_DomFilter_SvgAllowStillFiltersNestedImageAndForeignObject()
    {
        var filter = new DomTreeSurgicalFilter();
        string svgHtml = "<svg width=\"100\" height=\"100\"><image href=\"a.jpg\"/><foreignObject><img src=\"b.jpg\"/></foreignObject></svg>";

        var res = filter.FilterHtml(svgHtml, BlurImagesRemoveVideoPolicy);

        Assert.Equal(2, res.ElementsBlurred);
        Assert.Contains("data-magen-filtered=\"1\"", res.Html, StringComparison.Ordinal);
    }

    [Fact]
    public void Wave43_02_05_DomFilter_StyleSanitizer_LinearOnImportFlood_AndNeverSwallowsCloseStyle()
    {
        var filter = new DomTreeSurgicalFilter();

        // 1) O(N) @import flood must complete rapidly without quadratic backtracking
        string importFlood = "<style>" + string.Concat(Enumerable.Repeat("@import;", 15_000)) + "</style><img src=\"ok.jpg\">";
        var sw = Stopwatch.StartNew();
        var floodRes = filter.FilterHtml(importFlood, BlurImagesRemoveVideoPolicy);
        sw.Stop();
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5),
            $"15k @import flood took {sw.Elapsed.TotalMilliseconds:F0} ms (expected < 5000 ms).");
        Assert.True(floodRes.ElementsBlurred >= 1);

        // 2) Unterminated @import and image-set( without ';' before </style> must never swallow </style>
        string unterminatedHtml =
            "<style>@import url(\"https://evil.test/x.css\")\nbody{background:image-set(url(a.jpg) 1x</style><img src=\"after.jpg\">";
        var termRes = filter.FilterHtml(unterminatedHtml, BlurImagesRemoveVideoPolicy);
        Assert.Contains("</style>", termRes.Html, StringComparison.OrdinalIgnoreCase);
        Assert.True(termRes.ElementsBlurred >= 2,
            $"Expected sanitized <style> plus blurred trailing <img>, got blurred={termRes.ElementsBlurred}.");

        // 3) Balanced image-set(url(...) 1x, url(...) 2x) preserves subsequent declarations
        string balancedHtml = "<style>div{background-image:image-set(url(a.jpg) 1x, url(b.jpg) 2x);color:red;}</style>";
        var balRes = filter.FilterHtml(balancedHtml, BlurImagesRemoveVideoPolicy);
        Assert.DoesNotContain("a.jpg", balRes.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("b.jpg", balRes.Html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("color:red;", balRes.Html, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Wave43_02_06_DomFilter_WriteBlurredElement_DefeatsAttrSubstringAndUnclosedCssComment()
    {
        var filter = new DomTreeSurgicalFilter();
        string craftedImg = "<img src=\"a.jpg\" alt=\"data-magen-filtered\" style=\"/*\">";

        var res = filter.FilterHtml(craftedImg, BlurImagesRemoveVideoPolicy);

        Assert.Equal(1, res.ElementsBlurred);
        Assert.Contains("data-magen-filtered=\"1\"", res.Html, StringComparison.Ordinal);
        int imgIdx = res.Html.IndexOf("<img", StringComparison.Ordinal);
        Assert.True(imgIdx >= 0, $"Expected <img> in filtered HTML={res.Html}");
        int commentClose = res.Html.IndexOf("*/", imgIdx, StringComparison.Ordinal);
        int blurIdx = res.Html.IndexOf("filter:blur(", imgIdx, StringComparison.Ordinal);
        Assert.True(commentClose >= 0 && blurIdx > commentClose,
            $"Expected unclosed CSS comment '/*' inside <img> style to be closed before filter:blur(...), HTML={res.Html}");
    }

    [Fact]
    public void Wave43_02_07_DomFilter_MetaCsp_ExactContentAttribute_NotConfusedByPriorEquals()
    {
        var filter = new DomTreeSurgicalFilter();
        var snapshot = UnifiedPolicySnapshot.Create(50.0);
        string html = "<html><head><meta http-equiv=\"Content-Security-Policy\" data-a=\"x=y\" content=\"style-src 'self'\"></head><body><img src=\"a.jpg\"></body></html>";

        var res = filter.FilterHtmlWithCsp(html, snapshot, out string nonce);

        Assert.False(string.IsNullOrWhiteSpace(nonce));
        Assert.Contains("data-a=\"x=y\"", res.Html, StringComparison.Ordinal);
        Assert.Contains($"'nonce-{nonce}'", res.Html, StringComparison.Ordinal);
    }

    [Fact]
    public void Wave43_02_08_Http11_TryParseContentRangeStart_RejectsUInt64Overflow_AcceptsValidZero()
    {
        byte[] overflowHead = Encoding.ASCII.GetBytes(
            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 18446744073709551616-18446744073709551617/18446744073709551618\r\n\r\n");
        Assert.False(Http11.TryParseContentRangeStart(overflowHead, out _));

        byte[] validHead = Encoding.ASCII.GetBytes(
            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-99/100\r\n\r\n");
        Assert.True(Http11.TryParseContentRangeStart(validHead, out long start));
        Assert.Equal(0L, start);
    }

    [Fact]
    public void Wave43_02_09_Http11_ValidateRequestFraming_RejectsTrailingCommaCl_AndHttp10ChunkedWithTrailingSpace()
    {
        byte[] trailingCommaCl = Encoding.ASCII.GetBytes(
            "POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 10,\r\n\r\n");
        Assert.Equal(HttpFramingKind.Invalid, Http11.ValidateRequestFraming(trailingCommaCl).Kind);

        byte[] http10TrailingSpace = Encoding.ASCII.GetBytes(
            "POST / HTTP/1.0 \r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n");
        Assert.Equal(HttpFramingKind.Invalid, Http11.ValidateRequestFraming(http10TrailingSpace).Kind);

        byte[] emptyHost = Encoding.ASCII.GetBytes(
            "GET / HTTP/1.1\r\nHost:   \r\n\r\n");
        Assert.Equal(HttpFramingKind.Invalid, Http11.ValidateRequestFraming(emptyHost).Kind);
    }

    [Fact]
    public void Wave43_02_10_ChunkedDecoder_RejectsSizeBwsGarbage_AndTrailerBareLfOrNul_AcceptsValidExt()
    {
        // 1) Malformed garbage after chunk-size BWS
        var d1 = new ChunkedDecoder();
        byte[] garbageChunk = Encoding.ASCII.GetBytes("5 garbage\r\nhello\r\n0\r\n\r\n");
        Assert.Throws<InvalidDataException>(() => d1.Feed(garbageChunk, _ => { }));

        // 2) Bare LF in trailer
        var d2 = new ChunkedDecoder();
        byte[] bareLfTrailer = Encoding.ASCII.GetBytes("0\r\nX-Foo: bar\n\r\n");
        Assert.Throws<InvalidDataException>(() => d2.Feed(bareLfTrailer, _ => { }));

        // 3) NUL byte in trailer
        var d3 = new ChunkedDecoder();
        byte[] nulTrailer = Encoding.ASCII.GetBytes("0\r\nX-Foo: a\0b\r\n\r\n");
        Assert.Throws<InvalidDataException>(() => d3.Feed(nulTrailer, _ => { }));

        // 4) Valid BWS + semicolon extension
        var d4 = new ChunkedDecoder();
        byte[] validExt = Encoding.ASCII.GetBytes("5 ;ext=1\r\nhello\r\n0\r\n\r\n");
        var emitted = new MemoryStream();
        bool done = d4.Feed(validExt, span => emitted.Write(span), out int consumed);
        Assert.True(done);
        Assert.Equal(validExt.Length, consumed);
        Assert.Equal("hello", Encoding.ASCII.GetString(emitted.ToArray()));
    }

    [Fact]
    public void Wave43_02_11_Http11_DecompressContentEncoding_ZlibBombRespectsCapWithoutRawRetry()
    {
        using var ms = new MemoryStream();
        using (var zlib = new ZLibStream(ms, CompressionLevel.Fastest, leaveOpen: true))
        {
            byte[] zeros = new byte[256 * 1024];
            zlib.Write(zeros, 0, zeros.Length);
        }
        byte[] compressed = ms.ToArray();

        var ex = Assert.Throws<InvalidDataException>(() =>
            Http11.DecompressContentEncoding(compressed, "deflate", maxOutputBytes: 4096));
        Assert.Contains("exceeded safety cap", ex.Message, StringComparison.OrdinalIgnoreCase);
    }
}
