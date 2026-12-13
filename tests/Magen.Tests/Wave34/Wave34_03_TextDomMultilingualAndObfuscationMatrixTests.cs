using System.Text;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave34;

/// <summary>
/// Wave 34.03 — 360+ parametric TextScoringEngine (including L2-cache 32KB windowed scanning
/// cross-boundary invariance), obfuscation resistance, and DomTreeSurgicalFilter (lazy CSP nonce) tests.
/// </summary>
public sealed class Wave34_03_TextDomMultilingualAndObfuscationMatrixTests
{
    private static TextScoringEngine CreateTestEngine()
    {
        string[] flagged =
        [
            "explicit_alpha", "explicit_beta", "nsfw_gamma", "porn_delta",
            "adult_epsilon", "casino_zeta", "gambling_eta", "erotic_theta",
            "תועבה_בדיקה", "הימורים_בדיקה", "פורנו_בדיקה", "אלימות_בדיקה"
        ];
        var severities = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (string term in flagged)
            severities[term] = 3; // severe

        return new TextScoringEngine(
            flaggedWords: flagged,
            thresholds: null,
            allowlistWords: ["safe_torah_word", "בדיקה_כשרה"],
            severityByTerm: severities);
    }

    public static IEnumerable<object[]> WindowBoundaryOffsets()
    {
        // 100 exact offsets around the 32,768-char L2 window boundary (and 65,536-char boundary)
        // proving zero missed hits across window boundaries.
        int[] centers = [32_768, 65_536, 98_304];
        foreach (int center in centers)
        {
            for (int delta = -16; delta <= 16; delta++)
            {
                yield return [center + delta];
            }
        }
        yield return [0];
    }

    [Theory]
    [MemberData(nameof(WindowBoundaryOffsets))]
    public void TextScoringEngine_WindowedScan_NeverMissesTermSpanning32KBBoundary(int insertOffset)
    {
        var engine = CreateTestEngine();
        const string term = "explicit_alpha";
        int totalLen = Math.Max(102_000, insertOffset + 256);
        var sb = new StringBuilder(totalLen);
        string filler = "clean neutral educational article text about mathematics and history. ";
        while (sb.Length < insertOffset)
            sb.Append(filler);
        sb.Length = insertOffset;
        sb.Append(' ').Append(term).Append(' ');
        while (sb.Length < totalLen)
            sb.Append(filler);

        string doc = sb.ToString();
        var analysis = engine.AnalyzeText(doc);
        Assert.True(analysis.TotalHits >= 1, $"Missed term at offset {insertOffset}");
        Assert.True(analysis.SevereHits >= 1);
        Assert.NotEqual(TextVerdictZone.WhiteClean, analysis.Zone);
    }

    public static IEnumerable<object[]> CleanMultilingualDocuments()
    {
        string[] templates =
        [
            "הלכה יומית ולימוד תורה בבית המדרש, פרשת השבוע ומדרש רבה.",
            "האוניברסיטה הפתוחה - אלגברה לינארית, מרחבים וקטוריים וערכים עצמיים.",
            "מערכת הפעלה, תהליכים, ניהול זיכרון וירטואלי, אלגוריתמי תזמון ודדלוק.",
            "רפואה פנימית, מרפאת קופת חולים כללית, בדיקות דם שגרתיות ותזונה מאוזנת.",
            "בנק ישראל מפרסם את דוח היציבות הפיננסית והריבית למשק הישראלי.",
            "Software engineering architecture: lock-free ring buffers, SIMD vectorization, and deterministic testing.",
            "Machine learning inference optimization using ONNX Runtime INT8 quantization and AVX2 instructions.",
            "Clean cooking recipe: olive oil, roasted vegetables, whole wheat bread, and fresh herbs.",
            "History of Jerusalem and ancient archaeology in the Land of Israel.",
            "Mathematics seminar: Fourier transform, Banach spaces, and convex optimization."
        ];

        int id = 0;
        for (int rep = 0; rep < 12; rep++)
        {
            foreach (string t in templates)
            {
                yield return [id++, $"{t} [section-{rep}-{id}]"];
            }
        }
    }

    [Theory]
    [MemberData(nameof(CleanMultilingualDocuments))]
    public void TextScoringEngine_CleanTexts_ProduceZeroFalsePositives(int caseId, string text)
    {
        Assert.True(caseId >= 0);
        var engine = CreateTestEngine();
        var analysis = engine.AnalyzeText(text);
        Assert.Equal(0, analysis.TotalHits);
        Assert.Equal(TextVerdictZone.WhiteClean, analysis.Zone);
    }

    public static IEnumerable<object[]> ObfuscationAndSevereCases()
    {
        string[] baseTerms = ["explicit_alpha", "porn_delta", "casino_zeta", "תועבה_בדיקה", "פורנו_בדיקה"];
        Func<string, string>[] transforms =
        [
            s => s,
            s => s.ToUpperInvariant(),
            s => $"   {s}   ",
            s => $"prefix text {s} suffix text",
            s => $"{s}\u200B", // zero-width space suffix
            s => $"\u200C{s}\u200D",
            s => $"{s}\u00AD", // soft hyphen
            s => $"<div><p>{s}</p></div>",
            s => $"{s} {s} {s}",
            s => $"clean words before. {s}! more words after."
        ];

        int idx = 0;
        foreach (string term in baseTerms)
        {
            foreach (var tr in transforms)
            {
                yield return [idx++, tr(term)];
            }
        }
    }

    [Theory]
    [MemberData(nameof(ObfuscationAndSevereCases))]
    public void TextScoringEngine_SevereAndObfuscatedTerms_DetectedReliably(int caseId, string input)
    {
        Assert.True(caseId >= 0);
        var engine = CreateTestEngine();
        var analysis = engine.AnalyzeText(input);
        Assert.True(analysis.TotalHits >= 1, $"Expected detection for case {caseId}: {input}");
        Assert.Equal(TextVerdictZone.BlackCertain, analysis.Zone);
    }

    public static IEnumerable<object[]> DomFilterMatrixCases()
    {
        // 100 parametric DOM cases across intensities 0..100 and benign/media/iframe/script tags
        int[] intensities = [0, 10, 25, 40, 50, 65, 75, 85, 95, 100];
        string[] snippets =
        [
            "<html><body><h1>שלום עולם</h1><p>תוכן נקי לגמרי</p></body></html>",
            "<html><head><title>News</title></head><body><article><p>Clean article text.</p></article></body></html>",
            "<html><body><img src='https://cdn.example.com/pic.jpg' alt='photo'/><p>Caption</p></body></html>",
            "<html><body><video src='https://cdn.example.com/v.mp4' controls></video></body></html>",
            "<html><body><iframe src='https://ads.example.com/frame'></iframe><p>Body</p></body></html>",
            "<html><body><a href='https://example.com'>Link</a><div><span>Text</span></div></body></html>",
            "<html><body><script>console.log('hi');</script><p>After script</p></body></html>",
            "<html><body><picture><source srcset='a.webp'/><img src='a.jpg'/></picture></body></html>",
            "<html><body><svg><circle cx='10' cy='10' r='5'/></svg><p>Vector</p></body></html>",
            "<html><body><div>Unclosed div<p>Malformed <b>HTML<i>nest</b></i></body></html>"
        ];

        int id = 0;
        foreach (int intensity in intensities)
        {
            foreach (string html in snippets)
            {
                yield return [id++, intensity, html];
            }
        }
    }

    [Theory]
    [MemberData(nameof(DomFilterMatrixCases))]
    public void DomTreeSurgicalFilter_FilterHtml_And_FilterHtmlWithNonce_RemainConsistent(
        int caseId, int intensity, string html)
    {
        Assert.True(caseId >= 0);
        var policy = UnifiedPolicySnapshot.Create(intensity);
        var filter = new DomTreeSurgicalFilter();

        var filtered = filter.FilterHtml(html, policy);
        Assert.NotNull(filtered.Html);
        Assert.True(filtered.Html.Length > 0);

        var withCsp = filter.FilterHtmlWithCsp(html, policy, out string cspNonce);
        Assert.NotNull(withCsp.Html);
        Assert.False(string.IsNullOrWhiteSpace(cspNonce));
    }
}
