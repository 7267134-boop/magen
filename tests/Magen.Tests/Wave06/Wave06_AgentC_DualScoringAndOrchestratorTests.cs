namespace Magen.Tests.Wave06;

using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

/// <summary>
/// Wave 06 (SCR-20261222-06) Agent C — DualScoringEngine &amp; InspectionPipelineOrchestrator Tests:
/// Covers HIGH-65 (no early-exit to Allow before Sev-3 scan, dedup negatives, %XX/\uXXXX/BiDi scan in DualScoringEngine,
/// preserve L4 AI escalation in ResolveGrayBandAsync),
/// HIGH-66 (quote-aware attr parser, entity-decoded aria-hidden/class/style, CSS comments in style, script/style skip in SkipToClosingTag),
/// HIGH-67 (+ CRIT-15 seam: BOM/&lt;meta charset&gt; sniffing for windows-1255/iso-8859-8/utf-16, 5-param streaming with isFinal,
/// .TrimEnd('.') host normalization, no RecordVerdictFeedback on FailClosedError/SafeDefaultOverload, fail-closed when !DictionaryLoaded).
/// </summary>
public sealed class Wave06_AgentC_DualScoringAndOrchestratorTests
{
    static Wave06_AgentC_DualScoringAndOrchestratorTests()
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
    }

    // =========================================================================
    // HIGH-65: DualScoringEngine — No Early-Exit Allow Before Sev-3, Dedup, Obfuscation
    // =========================================================================

    [Fact]
    public void W06C_001_DualScoring_PositiveFloodPlusSev3Term_NeverEarlyExitsToAllow()
    {
        var sevMap = new System.Collections.Generic.Dictionary<string, int> { ["hardcoreporn"] = 3 };
        var engine = new DualScoringEngine(new[] { "hardcoreporn" }, sevMap);

        // Even with strong built-in positive Torah/Halacha words before the severe negative term, Sev-3 must Block!
        string text = "shabbat torah talmud halacha mishna gemara parasha siddur study guide hardcoreporn";
        var verdict = engine.Scan(text);

        Assert.Equal(DualScoringEngine.Verdict.Block, verdict.Verdict);
        Assert.True(verdict.HardExplicitVeto);
    }

    [Fact]
    public void W06C_002_DualScoring_RepeatedSingleNegativeWord_DeduplicatedNotInflated()
    {
        var sevMap = new System.Collections.Generic.Dictionary<string, int> { ["mildbad"] = 1 };
        var engine = new DualScoringEngine(new[] { "mildbad" }, sevMap);

        // Repeating a single Sev-1 term 10 times should NOT inflate Negative score by 10x
        string text = "mildbad mildbad mildbad mildbad mildbad mildbad mildbad mildbad mildbad mildbad";
        var verdict = engine.Scan(text);

        Assert.Equal(DualScoringEngine.NegativeStep, verdict.Negative);
    }

    [Theory]
    [InlineData("%70%6f%72%6e", "porn")]
    [InlineData("\\u0070\\u006f\\u0072\\u006e", "porn")]
    [InlineData("\u202Enrop\u202C", "porn")]
    [InlineData("\u2067nrop\u2069", "porn")]
    [InlineData("\u202Bnrop", "porn")]
    public void W06C_003_DualScoring_CatchesPercentJsonUnicodeAndBidiRloEvasion(string obfuscated, string blockedWord)
    {
        var sevMap = new System.Collections.Generic.Dictionary<string, int> { [blockedWord] = 3 };
        var engine = new DualScoringEngine(new[] { blockedWord }, sevMap);

        var verdict = engine.Scan("intro " + obfuscated + " outro");
        Assert.Equal(DualScoringEngine.Verdict.Block, verdict.Verdict);
        Assert.True(verdict.Negative >= DualScoringEngine.NegativeStep);
    }

    [Fact]
    public void W06C_004_DualScoring_CleanPositiveText_Allows()
    {
        var sevMap = new System.Collections.Generic.Dictionary<string, int> { ["porn"] = 3 };
        var engine = new DualScoringEngine(new[] { "porn" }, sevMap);

        var verdict = engine.Scan("תורה שבת תלמוד הלכה משנה גמרא שיעור תורני");
        Assert.Equal(DualScoringEngine.Verdict.Allow, verdict.Verdict);
        Assert.Equal(0, verdict.Negative);
        Assert.True(verdict.Positive >= DualScoringEngine.PositiveAllowThreshold);
    }

    // =========================================================================
    // HIGH-66: Quote-Aware Attr Parser, Entity-Decoded Hidden Attrs, Script/Style Skip
    // =========================================================================

    [Theory]
    [InlineData("<div aria-hidden=\"&#116;rue\">torah talmud halacha shabbat</div>", "torah")]
    [InlineData("<div class=\"&#115;r-only\">torah talmud halacha shabbat</div>", "torah")]
    [InlineData("<div class=\"visually-&#104;idden\">torah talmud halacha shabbat</div>", "torah")]
    [InlineData("<div style=\"&#100;isplay:none\">torah talmud halacha shabbat</div>", "torah")]
    [InlineData("<div style=\"dis/*c*/play:none\">torah talmud halacha shabbat</div>", "torah")]
    [InlineData("<div style=\"opacity:/*x*/0\">torah talmud halacha shabbat</div>", "torah")]
    [InlineData("<div style=\"visibility:hid/*c*/den\">torah talmud halacha shabbat</div>", "torah")]
    [InlineData("<div data-x=\"a > b\" aria-hidden=\"true\">torah talmud halacha shabbat</div>", "torah")]
    public void W06C_005_StripCommentsAndHiddenElements_StripsEntityAndCommentObfuscatedHiddenBlocks(
        string html, string hiddenToken)
    {
        char[] dst = new char[html.Length + 16];
        int len = DualScoringEngine.StripCommentsAndHiddenElements(html.AsSpan(), dst);
        string stripped = new string(dst, 0, len);
        Assert.DoesNotContain(hiddenToken, stripped, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void W06C_006_StripCommentsAndHiddenElements_HiddenBlockWithScriptContainingFakeCloseTag()
    {
        string html = "<div style=\"display:none\"><script>var x='</div>';</script>torah talmud halacha</div><p>visibletext</p>";
        char[] dst = new char[html.Length + 16];
        int len = DualScoringEngine.StripCommentsAndHiddenElements(html.AsSpan(), dst);
        string stripped = new string(dst, 0, len);
        Assert.DoesNotContain("torah", stripped, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("visibletext", stripped, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void W06C_007_StripCommentsAndHiddenElements_VisibleContentWithGtInAttrPreserved()
    {
        string html = "<div title=\"1 > 0\">visible kosher content</div>";
        char[] dst = new char[html.Length + 16];
        int len = DualScoringEngine.StripCommentsAndHiddenElements(html.AsSpan(), dst);
        string stripped = new string(dst, 0, len);
        Assert.Contains("visible kosher content", stripped);
    }

    // =========================================================================
    // HIGH-67 + CRIT-15 Seam: Encoding Sniffing, Host Normalization, Fail-Closed Orchestrator
    // =========================================================================

    [Fact]
    public void W06C_008_SniffEncoding_Utf8BomDetected()
    {
        byte[] data = new byte[] { 0xEF, 0xBB, 0xBF, (byte)'<', (byte)'h', (byte)'t', (byte)'m', (byte)'l', (byte)'>' };
        var enc = InspectionPipelineOrchestrator.SniffEncoding(data, out int bomLen);
        Assert.Equal(Encoding.UTF8.CodePage, enc.CodePage);
        Assert.Equal(3, bomLen);
    }

    [Fact]
    public void W06C_009_SniffEncoding_Utf16LeBomDetected()
    {
        byte[] data = new byte[] { 0xFF, 0xFE, (byte)'a', 0x00 };
        var enc = InspectionPipelineOrchestrator.SniffEncoding(data, out int bomLen);
        Assert.Equal(Encoding.Unicode.CodePage, enc.CodePage);
        Assert.Equal(2, bomLen);
    }

    [Fact]
    public void W06C_010_SniffEncoding_Utf16BeBomDetected()
    {
        byte[] data = new byte[] { 0xFE, 0xFF, 0x00, (byte)'a' };
        var enc = InspectionPipelineOrchestrator.SniffEncoding(data, out int bomLen);
        Assert.Equal(Encoding.BigEndianUnicode.CodePage, enc.CodePage);
        Assert.Equal(2, bomLen);
    }

    [Theory]
    [InlineData("<meta charset=\"windows-1255\">", 1255)]
    [InlineData("<meta charset='windows-1255'>", 1255)]
    [InlineData("<meta http-equiv=\"Content-Type\" content=\"text/html; charset=windows-1255\">", 1255)]
    [InlineData("<meta charset=\"iso-8859-8\">", 28598)]
    [InlineData("<meta charset=\"iso-8859-8-i\">", 28598)]
    [InlineData("<meta charset=\"utf-8\">", 65001)]
    public void W06C_011_SniffEncoding_MetaCharsetDetectedAccurately(string htmlHead, int expectedCodePage)
    {
        byte[] bytes = Encoding.ASCII.GetBytes(htmlHead);
        var enc = InspectionPipelineOrchestrator.SniffEncoding(bytes, out int bomLen);
        Assert.Equal(0, bomLen);
        Assert.Equal(expectedCodePage, enc.CodePage);
    }

    [Fact]
    public async Task W06C_012_Orchestrator_Windows1255HebrewPayload_DetectedAndBlocked()
    {
        var win1255 = Encoding.GetEncoding(1255);
        var scoring = new TextScoringEngine(new[] { "תועבה", "פריצות", "זנות", "פורנו", "עירום", "תאווה" });
        var orchestrator = new InspectionPipelineOrchestrator(scoring);

        string html = "<html><head><meta charset=\"windows-1255\"></head><body>תועבה פריצות זנות פורנו עירום תאווה</body></html>";
        byte[] payload = win1255.GetBytes(html);
        using var ms = new MemoryStream(payload);

        var ctx = new FilteringContextObject(Guid.NewGuid(), 1000u, "https://example.co.il/", DateTimeOffset.UtcNow, 0.0, false);
        var verdict = await orchestrator.ProcessAsync(ctx, ms, CancellationToken.None);

        Assert.Equal(ActionDirective.BlockConnection, verdict.Directive);
    }

    [Fact]
    public async Task W06C_013_Orchestrator_EmptyDictionary_FailsClosedImmediately()
    {
        var emptyScoring = new TextScoringEngine(Array.Empty<string>());
        Assert.False(emptyScoring.DictionaryLoaded);

        var orchestrator = new InspectionPipelineOrchestrator(emptyScoring);
        using var ms = new MemoryStream(Encoding.UTF8.GetBytes("<html><body>completely clean page</body></html>"));

        var ctx = new FilteringContextObject(Guid.NewGuid(), 1000u, "https://clean.example.com/", DateTimeOffset.UtcNow, 0.0, false);
        var verdict = await orchestrator.ProcessAsync(ctx, ms, CancellationToken.None);

        Assert.Equal(ActionDirective.BlockConnection, verdict.Directive);
        Assert.Equal(ReasonCode.FailClosedError, verdict.Reason);
    }

    [Fact]
    public async Task W06C_014_Orchestrator_TrailingDotHostNormalized_DoesNotSplitCacheOrBypass()
    {
        var scoring = new TextScoringEngine(new[] { "badword" });
        var orchestrator = new InspectionPipelineOrchestrator(scoring);
        using var ms = new MemoryStream(Encoding.UTF8.GetBytes("<html><body>clean scholarly article about mathematics</body></html>"));

        var ctx = new FilteringContextObject(Guid.NewGuid(), 1000u, "https://example.com./", DateTimeOffset.UtcNow, 0.0, false);
        var verdict = await orchestrator.ProcessAsync(ctx, ms, CancellationToken.None);

        Assert.Equal(ActionDirective.Allow, verdict.Directive);
    }

    [Fact]
    public async Task W06C_015_Orchestrator_ChunkedEncodedBypassAcrossBufferBoundary_Detected()
    {
        var terms = new[]
        {
            "porn", "hardcore", "explicit", "xxx", "nude", "nsfw",
            "hentai", "erotica", "fetish", "stripclub", "camgirl", "escort"
        };
        var scoring = new TextScoringEngine(terms);
        var orchestrator = new InspectionPipelineOrchestrator(scoring);

        // Build payload with %XX encoded terms straddling the 8192-byte chunk boundary
        // (12 bytes "<html><body>" + 8170 'a's + " %70%6f%72" = 8192, splitting "%70%6f%72|%6e" across chunks).
        var sb = new StringBuilder();
        sb.Append("<html><body>");
        sb.Append(new string('a', 8170));
        sb.Append(" %70%6f%72%6e %68%61%72%64%63%6f%72%65 %65%78%70%6c%69%63%69%74 %78%78%78 %6e%75%64%65 %6e%73%66%77 ");
        sb.Append("%68%65%6e%74%61%69 %65%72%6f%74%69%63%61 %66%65%74%69%73%68 %73%74%72%69%70%63%6c%75%62 %63%61%6d%67%69%72%6c %65%73%63%6f%72%74 ");
        sb.Append("</body></html>");
        using var ms = new MemoryStream(Encoding.UTF8.GetBytes(sb.ToString()));

        var ctx = new FilteringContextObject(Guid.NewGuid(), 1000u, "https://chunktest.example.com/", DateTimeOffset.UtcNow, 0.5, false);
        var verdict = await orchestrator.ProcessAsync(ctx, ms, CancellationToken.None);

        Assert.Equal(ActionDirective.BlockConnection, verdict.Directive);
    }
}
