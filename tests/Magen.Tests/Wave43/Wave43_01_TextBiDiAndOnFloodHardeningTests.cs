using System.Diagnostics;
using System.Text;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave43;

/// <summary>
/// Wave 43 — Suite 01: TextScoringEngine &amp; DualScoringEngine O(N) Flood, BiDi, UTF-8 Percent &amp; HTML Comment Hardening.
/// </summary>
public sealed class Wave43_01_TextBiDiAndOnFloodHardeningTests
{
    [Fact]
    public void Wave43_01_01_DigitRunFlood_CompletesInLinearTime_NoQuadraticHang()
    {
        var engine = new TextScoringEngine(new[] { "xxx", "porn", "pornografia", "hardcore", "פורנו" });
        var flood1 = "a" + new string('0', 100_000);
        var flood2 = "aaa " + new string('1', 100_000);

        var sw = Stopwatch.StartNew();
        var r1 = engine.AnalyzeText(flood1);
        var r2 = engine.AnalyzeText(flood2);
        int c1 = engine.CountFlaggedWords(flood1);
        int c2 = engine.CountFlaggedWords(flood2);
        sw.Stop();

        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5),
            $"Digit-run flood took {sw.Elapsed.TotalMilliseconds:F0} ms (expected linear < 5000 ms).");
        Assert.True(r1.TotalHits >= 0);
        Assert.True(r2.TotalHits >= 0);
        Assert.Equal(0, c1);
        Assert.Equal(0, c2);
    }

    [Fact]
    public void Wave43_01_02_LargeDocument_WindowedAnalyzeText_DetectsLateWindowKeyword()
    {
        var engine = new TextScoringEngine(new[] { "xxx", "porn", "pornografia", "hardcore", "פורנו" });
        // 120 KB benign padding + explicit keyword near end (verifies windowed scan covers full doc without LOH blowup).
        var sb = new StringBuilder(130_000);
        for (int i = 0; i < 6_000; i++)
            sb.Append("clean news article text ");
        sb.Append(" xxx pornografia hardcore ");
        string largeDoc = sb.ToString();

        var sw = Stopwatch.StartNew();
        var result = engine.AnalyzeText(largeDoc);
        sw.Stop();

        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5),
            $"120 KB AnalyzeText took {sw.Elapsed.TotalMilliseconds:F0} ms.");
        Assert.True(result.TotalHits > 0, "Expected flagged keyword in late window to be detected.");
    }

    [Fact]
    public void Wave43_01_03_MultiByteUtf8PercentEncodedHebrew_DecodedWithoutMojibake()
    {
        var engine = new TextScoringEngine(new[] { "xxx", "porn", "pornografia", "hardcore", "פורנו" });
        // UTF-8 percent-encoded Hebrew explicit word ("פורנו")
        string hebrewWord = "פורנו";
        byte[] utf8 = Encoding.UTF8.GetBytes(hebrewWord);
        var encoded = new StringBuilder();
        foreach (byte b in utf8)
            encoded.Append($"%{b:X2}");

        string input = $"search?q={encoded}";
        int flagged = engine.CountFlaggedWords(input);
        Assert.True(flagged > 0, $"Expected percent-encoded UTF-8 Hebrew '{input}' to be detected.");
    }

    [Fact]
    public void Wave43_01_04_ArabicLigatureAndBidiFlood_DoesNotOverflowOrCrash()
    {
        var engine = new TextScoringEngine(new[] { "xxx", "porn", "pornografia", "hardcore", "פורנו" });
        // U+FDFD (Arabic Ligature Bismillah, expands to 18 chars) repeated + BiDi RLO overrides
        string ligatureFlood = new string('\uFDFD', 10_000) + "\u202E" + new string('\u202E', 2_000) + " test";

        var sw = Stopwatch.StartNew();
        var result = engine.AnalyzeText(ligatureFlood);
        sw.Stop();

        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5),
            $"Arabic ligature/BiDi flood took {sw.Elapsed.TotalMilliseconds:F0} ms.");
        Assert.True(result.TotalHits >= 0);
    }

    [Fact]
    public void Wave43_01_05_DualScoringEngine_CssCommentHiddenTag_AndHtmlBangCommentClosing()
    {
        var dual = new DualScoringEngine(new[] { "xxx", "porn", "hardcore" });

        // 1) CSS comment inside style attribute hiding display:none — must strip hidden poison tokens
        string cssCommentHtml = "<html><body><div style=\"di/*x*/splay:none\">torah gemara halacha yeshiva</div><p>xxx porn hardcore</p></body></html>";
        var res1 = dual.Scan(cssCommentHtml);
        Assert.Equal(0, res1.Positive);

        // 2) HTML5 bogus comment closing --!> — content after --!> must NOT be swallowed as comment
        string bangCommentHtml = "<html><body><!-- benign comment --!><p>xxx porn hardcore adult video</p></body></html>";
        var res2 = dual.Scan(bangCommentHtml);
        Assert.True(res2.Negative > 0,
            "Content after HTML5 '--!>' comment closing must be visible and scored, not swallowed into comment.");
    }

    [Fact]
    public void Wave43_01_06_FoldNonAsciiRecursionGuard_AndLroBidiReversal()
    {
        var engine = new TextScoringEngine(new[] { "xxx", "porn", "pornografia", "hardcore", "פורנו" });

        // Multi-char/ligature/ornate codepoints must not recurse or stack-overflow while keyword still hits
        string tricky = "\uFD3E \uFDFD \u1E9C porn \uFD3F";
        var rTricky = engine.AnalyzeText(tricky);
        Assert.True(rTricky.TotalHits > 0, "Expected explicit keyword alongside special Unicode codepoints to be detected.");

        // SCR-20261225-15 (MED-86): Per Unicode UAX #9, U+202D (LRO) enforces forward LTR order
        // (never reversed, protecting numbers/dates in Hebrew pages), while U+202E (RLO) reverses text.
        Assert.True(engine.CountFlaggedWords("safe prefix \u202Dporn\u202C safe suffix") > 0,
            "Expected U+202D LRO forward ASCII token to be detected.");
        Assert.True(engine.CountFlaggedWords("שלום \u202Dפורנו\u202C עולם") > 0,
            "Expected U+202D LRO forward Hebrew token to be detected.");
        Assert.Equal(0, engine.CountFlaggedWords("safe prefix \u202Dnrop\u202C safe suffix"));
        Assert.True(engine.CountFlaggedWords("safe prefix \u202Enrop\u202C safe suffix") > 0,
            "Expected U+202E RLO reversed ASCII token to be detected.");
        Assert.True(engine.CountFlaggedWords("שלום \u202Eונרופ\u202C עולם") > 0,
            "Expected U+202E RLO reversed Hebrew token to be detected.");
    }

    [Fact]
    public void Wave43_01_07_PercentDecode_TrailingInvalidByteDoesNotPoisonHebrew_AndBenignSpaceDoesNotEscalateWhiteToGray()
    {
        var engine = new TextScoringEngine(new[] { "xxx", "porn", "pornografia", "hardcore", "פורנו" });

        // Valid UTF-8 Hebrew ("פורנו") followed immediately by invalid %FF byte — per-codepoint Rune decode must still recover "פורנו"
        string poisonedHebrew = "%D7%A4%D7%95%D7%A8%D7%A0%D7%95%FF";
        Assert.True(engine.CountFlaggedWords(poisonedHebrew) > 0,
            "Trailing invalid %FF must not poison valid preceding multi-byte UTF-8 Hebrew token.");

        // Benign percent-encoded spaces (%20) must NOT spuriously trigger obfuscation/GrayDoubt escalation
        var benign = engine.AnalyzeText("hello%20world%20clean%20educational%20article");
        Assert.Equal(TextVerdictZone.WhiteClean, benign.Zone);
    }
}
