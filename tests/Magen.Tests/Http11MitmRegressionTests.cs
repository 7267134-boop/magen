namespace Magen.Tests;

using System.Text;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Shared;
using Xunit;

// ============================================================================
// HTTP/1.1 MITM REGRESSION SUITE (Magen 2.1)
// Verifies:
// 1. Http11 header rewriters NEVER emit double \r\n between headers
// 2. ChunkedDecoder handles multi-chunk Hebrew UTF-8 split mid-codepoint
//    without byte corruption or U+FFFD replacement characters
// 3. HtmlBodyInspector trips Block on dense explicit text under DEFAULT thresholds
// ============================================================================
public class Http11MitmRegressionTests
{
    [Fact]
    public void RewriteRequestHeaders_DoesNotEmit_DoubleCrlf_BetweenHeaders()
    {
        var req = Encoding.ASCII.GetBytes(
            "GET /article HTTP/1.1\r\n" +
            "Host: example.com\r\n" +
            "Accept-Encoding: gzip, deflate, br\r\n" +
            "User-Agent: MagenTest/2.1\r\n" +
            "Cookie: sid=abc123\r\n\r\n");

        var rewritten = Encoding.ASCII.GetString(Http11.RewriteRequestHeaders(req));

        Assert.EndsWith("\r\n\r\n", rewritten, StringComparison.Ordinal);
        // The ONLY \r\n\r\n sequence must be the final header terminator.
        Assert.Equal(rewritten.Length - 4, rewritten.IndexOf("\r\n\r\n", StringComparison.Ordinal));
        var headerBlock = rewritten[..^4];
        Assert.DoesNotContain("\r\r\n", headerBlock, StringComparison.Ordinal);
        Assert.DoesNotContain("\n\r\n", headerBlock, StringComparison.Ordinal);

        Assert.Contains("Host: example.com\r\n", rewritten, StringComparison.Ordinal);
        Assert.Contains("User-Agent: MagenTest/2.1\r\n", rewritten, StringComparison.Ordinal);
        Assert.Contains("Accept-Encoding: identity\r\n", rewritten, StringComparison.Ordinal);
        Assert.Contains("Connection: close\r\n\r\n", rewritten, StringComparison.Ordinal);
    }

    [Fact]
    public void RewriteResponseHeadersForInspection_DoesNotEmit_DoubleCrlf_BetweenHeaders()
    {
        var resp = Encoding.ASCII.GetBytes(
            "HTTP/1.1 200 OK\r\n" +
            "Content-Type: text/html; charset=utf-8\r\n" +
            "Content-Length: 4096\r\n" +
            "Cache-Control: no-store\r\n" +
            "Connection: keep-alive\r\n\r\n");

        var rewritten = Encoding.ASCII.GetString(Http11.RewriteResponseHeadersForInspection(resp));

        Assert.EndsWith("\r\n\r\n", rewritten, StringComparison.Ordinal);
        Assert.Equal(rewritten.Length - 4, rewritten.IndexOf("\r\n\r\n", StringComparison.Ordinal));
        var headerBlock = rewritten[..^4];
        Assert.DoesNotContain("\r\r\n", headerBlock, StringComparison.Ordinal);
        Assert.DoesNotContain("\n\r\n", headerBlock, StringComparison.Ordinal);

        Assert.Contains("Content-Type: text/html; charset=utf-8\r\n", rewritten, StringComparison.Ordinal);
        Assert.Contains("Cache-Control: no-store\r\n", rewritten, StringComparison.Ordinal);
        Assert.DoesNotContain("Content-Length:", rewritten, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Connection: close\r\n\r\n", rewritten, StringComparison.Ordinal);
    }

    [Fact]
    public void ChunkedDecoder_MultiChunk_HebrewUtf8_SplitMidCodepoint_DecodesIntact()
    {
        const string expectedHebrew =
            "שלום עולם — בדיקת סינון תוכן בעברית תחת קידוד חתוך ללא שיבוש תווים!";
        var utf8Bytes = Encoding.UTF8.GetBytes(expectedHebrew);

        // Slice into 3-byte chunks so 2-byte Hebrew UTF-8 codepoints are deliberately
        // split across HTTP chunk boundaries.
        using var wireStream = new MemoryStream();
        for (var offset = 0; offset < utf8Bytes.Length; offset += 3)
        {
            var len = Math.Min(3, utf8Bytes.Length - offset);
            var sizeHeader = Encoding.ASCII.GetBytes($"{len:X}\r\n");
            wireStream.Write(sizeHeader);
            wireStream.Write(utf8Bytes, offset, len);
            wireStream.Write("\r\n"u8);
        }
        wireStream.Write("0\r\n\r\n"u8);

        var wireBytes = wireStream.ToArray();
        var decoder = new ChunkedDecoder();
        using var decoded = new MemoryStream();

        // Feed in 5-byte transport fragments to stress both chunk-framing and UTF-8 boundaries.
        for (var pos = 0; pos < wireBytes.Length; pos += 5)
        {
            var count = Math.Min(5, wireBytes.Length - pos);
            decoder.Feed(wireBytes.AsSpan(pos, count), slice => decoded.Write(slice));
        }

        Assert.True(decoder.Done);
        var actualHebrew = Encoding.UTF8.GetString(decoded.ToArray());
        Assert.Equal(expectedHebrew, actualHebrew);
        Assert.DoesNotContain('\uFFFD', actualHebrew);
    }

    [Fact]
    public void HtmlBodyInspector_Trips_Block_On_DenseExplicitText_WithDefaultThresholds()
    {
        // Use DEFAULT FilteringThresholds (no artificially lowered test threshold).
        var flaggedDictionary = new[]
        {
            "explicit_alpha", "explicit_beta", "explicit_gamma", "explicit_delta",
            "explicit_epsilon", "explicit_zeta", "explicit_eta", "explicit_theta",
            "explicit_iota", "explicit_kappa",
        };
        var engine = new TextScoringEngine(flaggedDictionary);
        var inspector = new HtmlBodyInspector(engine, new StreamingRewriter(null));

        var sb = new StringBuilder("<html><body><main>");
        for (var i = 0; i < 20; i++)
        {
            sb.Append("explicit_alpha explicit_beta explicit_gamma explicit_delta ");
            sb.Append("explicit_epsilon explicit_zeta explicit_eta explicit_theta ");
            sb.Append("explicit_iota explicit_kappa ");
        }
        sb.Append("</main></body></html>");

        inspector.ProcessChunk(Encoding.UTF8.GetBytes(sb.ToString()));

        Assert.True(inspector.BytesSeen > 1024);
        Assert.True(inspector.Tripped,
            "Dense explicit HTML text must trip Block under default FilteringThresholds");
    }

    [Fact]
    public void HtmlBodyInspector_DoesNotTrip_On_BenignHebrewAndEnglishHtml()
    {
        var engine = new TextScoringEngine(new[] { "explicit_alpha", "explicit_beta" });
        var inspector = new HtmlBodyInspector(engine, new StreamingRewriter(null));

        var html = "<html><body><h1>שיעור תורה והיסטוריה</h1><p>Educational study notes.</p></body></html>";
        var output = inspector.ProcessChunk(Encoding.UTF8.GetBytes(html));

        Assert.False(inspector.Tripped);
        Assert.Equal(html, Encoding.UTF8.GetString(output));
    }
}
