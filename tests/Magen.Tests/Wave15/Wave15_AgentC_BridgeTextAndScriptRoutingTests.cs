using Magen.Inspect;
using Magen.Shared;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Magen.Tests.Wave15;

/// <summary>
/// Wave 15 (SCR-20261225-15) — Agent C verification suite:
/// MED-83: MagenInspectV3Bridge no longer leaks via Root IServiceProvider; Dispose() safe against active calls.
/// MED-84: ComputeFrameTimestampMs never overflows to negative on malicious MP4 mvhd DurationUnits.
/// MED-85: Pure Russian words ("рот", "пот", "кот") are NOT folded to English inside HTML pages.
/// MED-86: LRO (\u202D) stays LTR, mixed/repeated/2-char depunct, semicolon-less numeric &amp; Latin named HTML entities.
/// MED-87: ScriptDetector skips &lt;script&gt;/&lt;style&gt; &gt;4 KB, exact 30% ratio, Arabic/Cyrillic/Greek analyzers, multi-word phrases.
/// </summary>
public sealed class Wave15_AgentC_BridgeTextAndScriptRoutingTests
{
    // ── MED-83: Bridge DI leak & Dispose safety ──────────────────────────────

    [Fact]
    public void Med83_DiContainer_RegistersAll6ScriptAnalyzers_AndBridgeFactoryIsUntracked()
    {
        var services = new ServiceCollection();
        services.AddMagenInspection();
        using var sp = services.BuildServiceProvider();

        var analyzers = sp.GetServices<IScriptTextAnalyzer>().Select(a => a.Script).ToHashSet();
        Assert.Contains(ScriptTag.Latin, analyzers);
        Assert.Contains(ScriptTag.Hebrew, analyzers);
        Assert.Contains(ScriptTag.Arabic, analyzers);
        Assert.Contains(ScriptTag.Cyrillic, analyzers);
        Assert.Contains(ScriptTag.Greek, analyzers);
        Assert.Contains(ScriptTag.Cjk, analyzers);

        var depInj = File.ReadAllText(Path.Combine(FindRepoRoot(), "src", "Magen.Inspect", "DependencyInjection.cs"));
        Assert.DoesNotContain("videoBridgeFactory: () => sp.GetRequiredService<MagenInspectV3Bridge>()", depInj, StringComparison.Ordinal);
    }

    [Fact]
    public void Med83_BridgeDispose_IsIdempotent_AndRejectsSubsequentScans()
    {
        var bridge = new MagenInspectV3Bridge(
            new VideoStreamExtractor(),
            new FastVideoFrameScanner(new PixelHeuristicsEngine()),
            HalachicModestyPolicyBinder.CreateEmbeddedFallback(),
            50.0);

        bridge.Dispose();
        bridge.Dispose();
        Assert.Throws<ObjectDisposedException>(() => bridge.ScanBufferedSpan(ReadOnlySpan<byte>.Empty, cancellationToken: TestContext.Current.CancellationToken));
    }

    // ── MED-84: Overflow-safe MP4 mvhd timestamp calculation ─────────────────

    [Theory]
    [InlineData(ulong.MaxValue, 1u, 1, 1)]
    [InlineData(ulong.MaxValue, 1u, 10, 5)]
    [InlineData(1_000_000_000_000_000UL, 1u, 1, 100)]
    public void Med84_ComputeFrameTimestampMs_NeverOverflowsNegative(
        ulong durationUnits, uint timescale, int syncCount, int frameIndex)
    {
        var desc = new VideoFrameDescriptor(frameIndex, StreamOffset: 0, RawKeyframeLength: 100, IsSyncKeyframe: true, SourceTag: "mp4", RgbWidth: 64, RgbHeight: 64);
        var meta = default(VideoStreamMetadata) with
        {
            Format = VideoContainerFormat.Mp4,
            Width = 320,
            Height = 240,
            Timescale = timescale,
            DurationUnits = durationUnits,
            SyncSampleCount = syncCount
        };
        var profile = HalachicModestyPolicyBinder.CreateEmbeddedFallback().Resolve(50.0);

        var ts = MagenInspectV3Bridge.ComputeFrameTimestampMs(in desc, in meta, in profile);
        Assert.InRange(ts, 0L, long.MaxValue / 2);
    }

    // ── MED-85: Pure Russian words in HTML are NOT folded to English ─────────

    [Fact]
    public void Med85_PureRussianWordsInsideHtml_AreNeverFoldedToEnglish()
    {
        var engine = new TextScoringEngine(["pot", "kot", "rot", "porn"]);
        var html = "<html><head><title>News</title></head><body><p>Московский университет: рот и пот и кот в тексте</p></body></html>";
        Assert.Equal(0, engine.CountFlaggedWords(html));
        Assert.Equal(TextVerdictZone.WhiteClean, engine.AnalyzeText(html).Zone);
    }

    // ── MED-86: BiDi LRO LTR, depunct, HTML5 entities ────────────────────────

    [Fact]
    public void Med86_BuildBidiRloVisualOrder_KeepsLroLtr_ReversesRlo()
    {
        Span<char> buf = stackalloc char[64];
        var lro = "\u202D2026-12-25\u202C".AsSpan();
        var len = TextScoringEngine.BuildBidiRloVisualOrder(lro, buf);
        Assert.Equal("2026-12-25", new string(buf[..len]));

        var rlo = "\u202Enrop\u202C".AsSpan();
        var len2 = TextScoringEngine.BuildBidiRloVisualOrder(rlo, buf);
        Assert.Equal("porn", new string(buf[..len2]));
    }

    [Theory]
    [InlineData("p o.r n")]
    [InlineData("p..o..r..n")]
    [InlineData("po.rn")]
    [InlineData("&#112&#111&#114&#110")]
    [InlineData("&#x70&#x6f&#x72&#x6e")]
    public void Med86_ObfuscatedDepunctAndSemicolonLessEntities_AreDetected(string payload)
    {
        var engine = new TextScoringEngine(["porn", "sexy"]);
        Assert.True(engine.CountFlaggedWords(payload) > 0, $"Payload not detected: {payload}");
    }

    [Theory]
    [InlineData("&oacute;", "ó")]
    [InlineData("&eacute;", "é")]
    [InlineData("&ntilde;", "ñ")]
    [InlineData("&uuml;", "ü")]
    public void Med86_LatinAccentedNamedEntities_AreDecoded(string entity, string expected)
    {
        Span<char> dst = stackalloc char[16];
        var len = TextScoringEngine.DecodeHtmlEntitiesInPlace(entity.AsSpan(), dst);
        Assert.Equal(expected, new string(dst[..len]));
    }

    // ── MED-87: ScriptDetector >4KB head, 30% ratio, Arabic/Cyrillic/Greek & phrases ──

    [Fact]
    public void Med87_ScriptDetector_SkipsHugeEnglishHeadScript_DetectsHebrewBody()
    {
        var hugeHead = "<html><head><script>" + new string('a', 6000) + "</script><style>" + new string('b', 4000) + "</style></head>";
        var body = "<body><p>שלום עולם חדשות הטכנולוגיה והמדע בישראל היום בבוקר</p></body></html>";
        Assert.Equal(ScriptTag.Hebrew, ScriptDetector.Detect(hugeHead + body));
    }

    [Fact]
    public void Med87_ScriptDetector_UsesExact30PercentRatio()
    {
        // 2 Hebrew vs 10 Latin = 20% (< 30%) => Latin (previously wrongly Mixed!).
        Assert.Equal(ScriptTag.Latin, ScriptDetector.Detect("aa aa aa aa aa של"));
        // 3 Hebrew vs 10 Latin = 30% => Mixed.
        Assert.Equal(ScriptTag.Mixed, ScriptDetector.Detect("aa aa aa aa aa שלם"));
    }

    [Fact]
    public void Med87_ArabicCyrillicGreekAnalyzers_AndMultiWordPhrases_Work()
    {
        var ar = new ArabicScriptAnalyzer(["اباحي"]);
        Assert.True(ar.ScoreText("موقع إ\u0640ب\u0640ا\u0640ح\u0640ي") > 1.0);

        var cy = new CyrillicScriptAnalyzer(["порно"]);
        Assert.True(cy.ScoreText("Смотреть порно") > 1.0);

        var gr = new GreekScriptAnalyzer(["πορνογραφια"]);
        Assert.True(gr.ScoreText("πορνογραφία") > 1.0);

        var la = new LatinScriptAnalyzer(["explicit video"]);
        Assert.True(la.ScoreText("watch explicit video now") > 1.0);

        var he = new HebrewScriptAnalyzer(["תוכן אסור"]);
        Assert.True(he.ScoreText("דף עם תוכן אסור לגילאים") > 1.0);
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "src", "Magen.sln")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }
}
