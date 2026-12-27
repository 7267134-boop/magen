using System.Text;
using Magen.FastPath;
using Magen.Inspect;
using Xunit;

namespace Magen.Tests.Wave15;

/// <summary>
/// Wave 15 (SCR-20261225-15) — Agent D verification suite:
/// MED-88: Nested SPA &lt;script&gt; inside &lt;div&gt;, quote-aware '&gt;' inside attributes,
/// short single-word SPA JSON values (skipping keys/URLs), and never caching media-only blocks as clean.
/// </summary>
public sealed class Wave15_AgentD_DomSpaAndQuotedAttrTests
{
    [Fact]
    public void Med88_NestedSpaScriptInsideDiv_IsExtractedForScoring()
    {
        var sb = new StringBuilder();
        var nested = "<div class=\"app\"><p>Intro text</p><script type=\"application/json\">{\"title\":\"casino\",\"url\":\"https://example.com/safe\",\"body\":\"clean news article description text\"}</script></div>";
        DomTreeSurgicalFilter.AppendStrippedAndDecodedBlock(nested.AsSpan(), sb);
        var extracted = sb.ToString();

        Assert.Contains("Intro text", extracted, StringComparison.Ordinal);
        Assert.Contains("casino", extracted, StringComparison.Ordinal);
        Assert.Contains("clean news article description text", extracted, StringComparison.Ordinal);
        Assert.DoesNotContain("https://example.com/safe", extracted, StringComparison.Ordinal);
    }

    [Fact]
    public void Med88_QuotedGtInsideAttributes_DoesNotLeakOrCorruptExtraction()
    {
        var sb = new StringBuilder();
        var html = "<span title=\"a > b\" data-x='c > d'>Visible clean text</span><p data-attr=\"1>2\">Second text</p>";
        DomTreeSurgicalFilter.AppendStrippedAndDecodedBlock(html.AsSpan(), sb);
        var extracted = sb.ToString();

        Assert.Contains("Visible clean text", extracted, StringComparison.Ordinal);
        Assert.Contains("Second text", extracted, StringComparison.Ordinal);
        Assert.DoesNotContain("data-x", extracted, StringComparison.Ordinal);
    }

    [Fact]
    public void Med88_ExtractSpaJsonStrings_SkipsObjectKeys_IncludesShortValues()
    {
        var sb = new StringBuilder();
        var script = "<script id=\"__NEXT_DATA__\" type=\"application/json\">{\"casino\":\"safe\",\"label\":\"פורנו\",\"href\":\"https://cdn.example/x\"}</script>";
        DomTreeSurgicalFilter.ExtractSpaJsonStrings(script.AsSpan(), sb);
        var result = sb.ToString();

        Assert.DoesNotContain("casino", result, StringComparison.Ordinal); // object KEY skipped
        Assert.Contains("safe", result, StringComparison.Ordinal);
        Assert.Contains("פורנו", result, StringComparison.Ordinal);
        Assert.DoesNotContain("https://cdn.example/x", result, StringComparison.Ordinal);
    }

    [Fact]
    public void Med88_MediaOnlyBlock_IsNeverFingerprintedAsCleanTextBlock()
    {
        var cache = new DomBlockFingerprintCache();
        var filter = new DomTreeSurgicalFilter(cache);
        var mediaOnlyHtml = "<html><body><div><img src=\"https://cdn.example/very-long-media-only-gallery-photo-0123456789.jpg\" alt=\"\" /></div></body></html>";

        _ = filter.ExtractUnseenBlocksForScoring(mediaOnlyHtml, 50, out var skipped, out var blocked, out var unseen);
        Assert.Equal(0, skipped);
        Assert.False(blocked);
        Assert.Empty(unseen);
    }
}
