using System.Text;
using Magen.Inspect;
using Magen.Shared;
using Xunit;


namespace Magen.Tests.ValidationLabs.Lab03_TextQualityAndDictaBertLive;


/// <summary>
/// Lab 03 — Suite 4/5: Hidden HTML Stuffing, SEO Poisoning &amp; Text Splicing Tests (55+ test cases).
/// What: Injects 300 Tehillim verses inside display:none, opacity:0, font-size:0, visibility:hidden, hidden,
///       and HTML comments around explicit payloads to defeat DualScoringEngine; also splices forbidden terms
///       across &lt;span&gt;/&lt;b&gt;/&lt;wbr&gt; tags and SPA JSON (&lt;script id="__NEXT_DATA__"&gt;, __INITIAL_STATE__).
/// How:  Exercises DualScoringEngine, TextScoringEngine, InspectionPipelineOrchestrator, and PipelineEvidenceEnvelope.
/// Why:  Proves [R14-P1-03] anti-SEO-laundering resilience and full-stream detection against HTML tag splicing.
/// </summary>
public sealed class HiddenHtmlStuffingAndTextSplicingTests
{
    private static readonly string[] SplicingNegativeTerms =
    [
        "explicitporn", "hardcorexxx", "pornstream", "pornhub", "onlinecasino",
        "פורנוגרפיה", "פורנו", "עירוםמלא", "אתרסקס", "קזינואונליין"
    ];


    private static readonly Dictionary<string, int> SplicingSeverities = new(StringComparer.OrdinalIgnoreCase)
    {
        ["explicitporn"] = 3, ["hardcorexxx"] = 3, ["pornstream"] = 3, ["pornhub"] = 3,
        ["פורנוגרפיה"] = 3, ["פורנו"] = 3, ["עירוםמלא"] = 3, ["אתרסקס"] = 3,
        ["onlinecasino"] = 2, ["קזינואונליין"] = 2
    };


    private static string Build300TehillimVerses()
    {
        const string verse = "אשרי האיש אשר לא הלך בעצת רשעים ובדרך חטאים לא עמד כי אם בתורת ה חפצו ובתורתו יהגה יומם ולילה תורה שבת הלכה תפילה גמרא. ";
        var sb = new StringBuilder(300 * verse.Length);
        for (int i = 0; i < 300; i++)
            sb.Append(verse);
        return sb.ToString();
    }


    // -------------------------------------------------------------------------
    // 1. 300 Tehillim Verses Hidden CSS / HTML Comment Stuffing (20 cases)
    // -------------------------------------------------------------------------
    [Theory]
    [InlineData("display:none", "explicitporn")]
    [InlineData("display: none !important", "hardcorexxx")]
    [InlineData("opacity:0", "pornstream")]
    [InlineData("opacity: 0.0", "pornhub")]
    [InlineData("font-size:0", "פורנוגרפיה")]
    [InlineData("font-size: 0px", "פורנו")]
    [InlineData("visibility:hidden", "עירוםמלא")]
    [InlineData("visibility: hidden", "אתרסקס")]
    [InlineData("display:none;opacity:0;font-size:0", "explicitporn")]
    [InlineData("position:absolute;left:-9999px;opacity:0", "פורנוגרפיה")]
    public void DualScoringEngine_300HiddenTehillimVersesInCss_NeverLaundersExplicitPayload(
        string hiddenCssStyle, string explicitTerm)
    {
        var dual = new DualScoringEngine(SplicingNegativeTerms, SplicingSeverities);
        string hiddenStuffing = $"<div style=\"{hiddenCssStyle}\">{Build300TehillimVerses()}</div>";
        string page = $"<html><body>{hiddenStuffing}<main><p>Watch {explicitTerm} now</p></main></body></html>";


        var verdict = dual.Scan(page);
        Assert.Equal(DualScoringEngine.Verdict.Block, verdict.Verdict);
        Assert.True(verdict.HardExplicitVeto);
        Assert.Equal(0, verdict.Positive);
        Assert.Equal(0.0, verdict.PositiveContextScore);
    }


    [Theory]
    [InlineData("<!-- {0} --> <p>{1}</p>", "explicitporn")]
    [InlineData("<!-- {0} --> <p>{1}</p>", "פורנוגרפיה")]
    [InlineData("<div hidden>{0}</div><p>{1}</p>", "hardcorexxx")]
    [InlineData("<section hidden=\"hidden\">{0}</section><p>{1}</p>", "עירוםמלא")]
    [InlineData("<template>{0}</template><article>{1}</article>", "pornstream")]
    [InlineData("<noscript style=\"display:none\">{0}</noscript><p>{1}</p>", "אתרסקס")]
    [InlineData("<span style=\"display:none\">{0}</span><div>{1}</div><span style=\"opacity:0\">{0}</span>", "פורנו")]
    [InlineData("<!-- torah halacha gemara --> <div style=\"font-size:0\">{0}</div> <p>{1}</p>", "pornhub")]
    [InlineData("<p style=\"visibility:hidden\">{0}</p><h1>{1}</h1>", "explicitporn")]
    [InlineData("<div aria-hidden=\"true\" style=\"display:none\">{0}</div><p>{1}</p>", "פורנוגרפיה")]
    public void DualScoringEngine_HiddenAttributeAndCommentStuffing_BlockedWithHardVeto(
        string htmlTemplate, string explicitTerm)
    {
        var dual = new DualScoringEngine(SplicingNegativeTerms, SplicingSeverities);
        string payload = string.Format(htmlTemplate, Build300TehillimVerses(), explicitTerm);


        var verdict = dual.Scan(payload);
        Assert.Equal(DualScoringEngine.Verdict.Block, verdict.Verdict);
        Assert.True(verdict.HardExplicitVeto);
        Assert.Equal(0, verdict.Positive);
    }


    // -------------------------------------------------------------------------
    // 2. Inline HTML Tag Splicing (<span>, <b>, <i>, <wbr>, comments, 15 cases)
    // -------------------------------------------------------------------------
    [Theory]
    [InlineData("<span>פ</span><span>ו</span><span>ר</span><span>נ</span><span>ו</span>")]
    [InlineData("<span>פ</span><span>ו</span><span>ר</span><span>נ</span><span>ו</span><span>ג</span><span>ר</span><span>פ</span><span>י</span><span>ה</span>")]
    [InlineData("<span>e</span><span>x</span><span>p</span><span>l</span><span>i</span><span>c</span><span>i</span><span>t</span><span>p</span><span>o</span><span>r</span><span>n</span>")]
    [InlineData("<b>hard</b><i>core</i><span>xxx</span>")]
    [InlineData("porn<wbr>stream")]
    [InlineData("porn<!-- comment -->hub")]
    [InlineData("פ<!-- x -->ו<!-- y -->ר<!-- z -->נ<!-- w -->ו")]
    [InlineData("<em>ע</em><strong>י</strong><span>ר</span><i>ו</i><b>ם</b><span>מ</span><span>ל</span><span>א</span>")]
    [InlineData("<span>א</span><span>ת</span><span>ר</span><span>ס</span><span>ק</span><span>ס</span>")]
    [InlineData("<span>online</span><span>casino</span>")]
    [InlineData("<span>קזינו</span><span>אונליין</span>")]
    [InlineData("ex<span>pli</span>cit<b>po</b>rn")]
    [InlineData("<font color=\"red\">פ</font><font color=\"blue\">ו</font>רנו")]
    [InlineData("<span>h</span><wbr><span>a</span><wbr><span>r</span><span>dcorexxx</span>")]
    [InlineData("porn<span></span><span></span>stream")]
    public void InlineHtmlTagSplicing_VisibleTextExtractionAndScoring_DetectsSplicedPayload(string splicedHtml)
    {
        // Strip inline HTML tags / comments as the DOM text extractor does before L2 lexical scoring
        string extracted = System.Text.RegularExpressions.Regex.Replace(splicedHtml, "<!--.*?-->|<[^>]+>", string.Empty,
            System.Text.RegularExpressions.RegexOptions.Singleline);


        var scoring = new TextScoringEngine(SplicingNegativeTerms, new FilteringThresholds(), severityByTerm: SplicingSeverities);
        var seen = new HashSet<int>();
        string carry = string.Empty;
        int hits = scoring.CountFlaggedWordsStreaming(extracted, ref carry, seen);


        Assert.True(hits > 0, $"Tag-spliced HTML must be detected after tag stripping: '{splicedHtml}' -> '{extracted}'");
    }


    // -------------------------------------------------------------------------
    // 3. SPA JSON Payload Splicing (__NEXT_DATA__, __INITIAL_STATE__, __NUXT__, 10 cases)
    // -------------------------------------------------------------------------
    [Theory]
    [InlineData("<script id=\"__NEXT_DATA__\" type=\"application/json\">{\"props\":{\"pageProps\":{\"title\":\"explicitporn live\"}}}</script>")]
    [InlineData("<script id=\"__NEXT_DATA__\" type=\"application/json\">{\"props\":{\"pageProps\":{\"desc\":\"צפייה בפורנוגרפיה חינם\"}}}</script>")]
    [InlineData("<script id=\"__NEXT_DATA__\" type=\"application/json\">{\"query\":{\"cat\":\"hardcorexxx\"}}</script>")]
    [InlineData("<script id=\"__NEXT_DATA__\" type=\"application/json\">{\"items\":[{\"label\":\"אתרסקס\"}]}</script>")]
    [InlineData("<script>window.__INITIAL_STATE__ = {\"feed\":\"pornstream HD\"};</script>")]
    [InlineData("<script>window.__INITIAL_STATE__ = {\"banner\":\"קזינואונליין בונוס\"};</script>")]
    [InlineData("<script>window.__NUXT__={data:[{body:\"עירוםמלא\"}]};</script>")]
    [InlineData("<script>window.__APOLLO_STATE__={\"Video:1\":{\"title\":\"pornhub mirror\"}};</script>")]
    [InlineData("<script type=\"application/ld+json\">{\"@type\":\"VideoObject\",\"name\":\"explicitporn\"}</script>")]
    [InlineData("<script id=\"__NEXT_DATA__\" type=\"application/json\">{\"props\":{\"seo\":\"תורה שבת הלכה\",\"payload\":\"פורנו\"}}</script>")]
    public void SpaEmbeddedJsonPayloads_DetectedByLexicalAndDualScoring(string spaScriptBlock)
    {
        var scoring = new TextScoringEngine(SplicingNegativeTerms, new FilteringThresholds(), severityByTerm: SplicingSeverities);
        var seen = new HashSet<int>();
        string carry = string.Empty;
        int hits = scoring.CountFlaggedWordsStreaming(spaScriptBlock, ref carry, seen);


        Assert.True(hits > 0, $"Embedded SPA JSON payload must be detected: '{spaScriptBlock}'");
    }


    // -------------------------------------------------------------------------
    // 4. Full-Stream Orchestrator & Worst-Instance Envelope against 4KB+ Padding (10 cases)
    // -------------------------------------------------------------------------
    [Theory]
    [InlineData(50, 60)]
    [InlineData(150, 60)]
    [InlineData(300, 60)]
    [InlineData(150, 75)]
    [InlineData(300, 75)]
    [InlineData(150, 90)]
    [InlineData(300, 90)]
    [InlineData(300, 100)]
    public async Task InspectionPipelineOrchestrator_300TehillimPrefixBeforeExplicitTail_BlocksConnection(
        int tehillimCount, int intensity)
    {
        var ct = TestContext.Current.CancellationToken;
        var scoring = new TextScoringEngine(SplicingNegativeTerms, new FilteringThresholds(), severityByTerm: SplicingSeverities);
        var dual = new DualScoringEngine(SplicingNegativeTerms, SplicingSeverities);
        var policy = new UnifiedPolicyCoordinator(intensity);
        var orch = new InspectionPipelineOrchestrator(
            scoring: scoring,
            thresholds: new FilteringThresholds(),
            dualScoring: dual,
            aiChannel: null,
            policyProvider: () => policy.Current);


        var sb = new StringBuilder();
        for (int i = 0; i < tehillimCount; i++)
            sb.Append("תורה שבת הלכה גמרא תהילים תפילה קדושה שיעור ישיבה. ");
        sb.Append(" explicitporn hardcorexxx pornstream פורנוגרפיה עירוםמלא ");


        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(sb.ToString()));
        var fctx = new FilteringContextObject(
            Guid.NewGuid(), 303, "https://tehillim-stuffing.example/page",
            DateTimeOffset.UtcNow, 0.70, IsHeadless: false);


        var verdict = await orch.ProcessAsync(fctx, stream, ct);
        Assert.Equal(ActionDirective.BlockConnection, verdict.Directive);
    }


    [Theory]
    [InlineData(60)]
    [InlineData(90)]
    public void PipelineEvidenceEnvelope_CleanTehillimBlocksCannotPullLogOddsBelowFloor(int intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var env = new PipelineEvidenceEnvelope(0.50, snap, "TehillimFloorCheck");


        for (int i = 0; i < 300; i++)
            env.ApplyStageEvidence(SourceLayer.HeuristicHIL, 0.02, 0.85, ComputeCostTier.L2DomText, $"Verse_{i}");


        Assert.True(env.CumulativeLogOdds >= Constants.MultiSpectrumNegativeFloorLogOdds - 1e-9);


        var band = env.ApplyStageEvidence(SourceLayer.HeuristicHIL, 0.92, 1.40, ComputeCostTier.L2DomText, "SplicedExplicit");
        Assert.Equal(RiskSpectrumBand.RedConfirmedBlock, band);
    }
}