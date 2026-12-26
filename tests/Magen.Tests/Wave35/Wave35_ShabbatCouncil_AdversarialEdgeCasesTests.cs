extern alias aiworker;
using System.Text;
using CanonicalMediaDecoder = aiworker::Magen.AI.Worker.MagenV35CanonicalMediaDecoder;
using MagenMediaFormat = aiworker::Magen.AI.Worker.MagenMediaFormat;
using WorkerMainRef = aiworker::Magen.AI.Worker.WorkerMain;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave35;

/// <summary>
/// Wave 35 — 5-Role Shabbat Council Adversarial Edge-Case Matrix (SCR-20261213-06):
/// 1. Inline iframe srcdoc / data: / javascript: / lazy-load DOM bypass prevention (all intensities)
/// 2. HTTP/3 QUIC Alt-Svc & Alt-Used header stripping (buffered & chunked streaming)
/// 3. Unsupported Content-Encoding (zstd) Fail-Closed guarantee
/// 4. SVG XXE/SSRF & magic-byte media header container edge cases (AVIF, HEIC, APNG, Animated WebP, GIF)
/// 5. False-Positive (Torah/Medical/Academic) vs False-Negative (BiDi/ZeroWidth/HTML-Entity) balance
/// 6. AI Worker Text & Vision model fallback ladder verification
/// </summary>
public sealed class Wave35_ShabbatCouncil_AdversarialEdgeCasesTests
{
    public static IEnumerable<object[]> InlineIframeBypassMatrix()
    {
        int[] intensities = [15, 25, 40, 50, 60, 70, 80, 90, 100];
        string[] payloads =
        [
            "<iframe srcdoc=\"<img src='https://cdn.example.test/raw.jpg'>\"></iframe>",
            "<iframe SRCDOC='<p>unfiltered inline html</p><video src=x.mp4></video>'></iframe>",
            "<iframe src=\"data:text/html,<img src='https://cdn.example.test/a.jpg'>\"></iframe>",
            "<iframe src=\"DATA:text/html;base64,PGltZyBzcmM9eD4=\"></iframe>",
            "<iframe src=\"javascript:document.write('<img src=x>')\"></iframe>",
            "<iframe data-lazy-src=\"https://www.youtube.com/embed/dQw4w9WgXcQ\"></iframe>",
            "<iframe data-original=\"https://player.vimeo.com/video/123456\"></iframe>",
            "<iframe data-src=\"data:text/html,<h1>bypass</h1>\"></iframe>"
        ];

        int id = 0;
        foreach (int intensity in intensities)
            foreach (string html in payloads)
                yield return [id++, intensity, $"<html><body>{html}</body></html>"];
    }

    [Theory]
    [MemberData(nameof(InlineIframeBypassMatrix))]
    public void DomTreeSurgicalFilter_InlineIframeSrcdocDataJsAndLazyVideo_AreAlwaysInspected(
        int caseId, int intensity, string html)
    {
        Assert.True(caseId >= 0);
        var policy = UnifiedPolicySnapshot.Create(intensity);
        var filter = new DomTreeSurgicalFilter();
        var result = filter.FilterHtml(html, policy);

        Assert.True(
            result.ElementsInspected >= 1,
            $"Iframe bypass escaped inspection at intensity {intensity}: {html}");
    }

    public static IEnumerable<object[]> AltSvcHeaderVariants()
    {
        string[] altSvcValues =
        [
            "Alt-Svc: h3=\":443\"; ma=86400",
            "alt-svc: h3=\":443\"; ma=2592000, h3-29=\":443\"; ma=2592000",
            "ALT-SVC: h3-Q050=\":443\"; ma=3600",
            "Alt-Used: www.cloudflare.com:443",
            "alt-used: youtube.com:443"
        ];

        int id = 0;
        foreach (string hdr in altSvcValues)
        {
            yield return [id++, hdr, false];
            yield return [id++, hdr, true];
        }
    }

    [Theory]
    [MemberData(nameof(AltSvcHeaderVariants))]
    public void Http11_ResponseHeaderRewriters_AlwaysStripAltSvcAndAltUsed(
        int caseId, string altHeader, bool chunkedStreaming)
    {
        Assert.True(caseId >= 0);
        string raw = $"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n{altHeader}\r\nContent-Length: 12\r\n\r\n";
        byte[] bytes = Encoding.ASCII.GetBytes(raw);

        byte[] rewritten = chunkedStreaming
            ? Http11.RewriteResponseHeadersForChunkedStreaming(bytes)
            : Http11.RewriteResponseHeadersForInspection(bytes, exactContentLength: 12);

        string outStr = Encoding.ASCII.GetString(rewritten);
        Assert.DoesNotContain("alt-svc:", outStr, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("alt-used:", outStr, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Content-Type: text/html", outStr, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("gzip, deflate, br, zstd")]
    [InlineData("x-unknown-codec")]
    public void Http11_DecompressPayload_UnknownOrExcessiveStackEncoding_FailsClosedWithNotSupportedException(string encoding)
    {
        byte[] payload = [0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x58, 0x00, 0x00];
        Assert.Throws<NotSupportedException>(() => Http11.DecompressContentEncoding(payload, encoding, maxOutputBytes: 1024 * 1024));
    }

    [Theory]
    [InlineData("zstd")]
    [InlineData("br, zstd")]
    public void Http11_DecompressPayload_CorruptZstdFrame_FailsClosedWithInvalidDataException(string encoding)
    {
        byte[] corrupt = [0x28, 0xB5, 0x2F, 0xFD, 0xFF, 0xFF, 0x00, 0x01]; // Truncated/corrupt Zstd frame
        Assert.Throws<InvalidDataException>(() => Http11.DecompressContentEncoding(corrupt, encoding, maxOutputBytes: 1024 * 1024));
    }

    [Theory]
    [InlineData("<svg xmlns='http://www.w3.org/2000/svg'><!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]></svg>")]
    [InlineData("<svg xmlns='http://www.w3.org/2000/svg'><image xlink:href='http://169.254.169.254/latest/meta-data/'/></svg>")]
    [InlineData("<svg xmlns='http://www.w3.org/2000/svg'><image href='https://evil.test/steal.png'/></svg>")]
    [InlineData("<svg xmlns='http://www.w3.org/2000/svg'><image href='file:///C:/Windows/win.ini'/></svg>")]
    public void CanonicalMediaDecoder_SvgWithXxeOrSsrfExternalHref_IsRejectedFailClosed(string svg)
    {
        byte[] raw = Encoding.UTF8.GetBytes(svg);
        var probe = CanonicalMediaDecoder.ProbeHeader(raw);
        Assert.Equal(MagenMediaFormat.Svg, probe.Format);
        Assert.False(probe.SafeHeader);
    }

    [Theory]
    [InlineData("ftypavif", MagenMediaFormat.Avif)]
    [InlineData("ftypheic", MagenMediaFormat.Heic)]
    [InlineData("ftypmif1", MagenMediaFormat.Heic)]
    public void CanonicalMediaDecoder_ModernIsoBmffContainers_DetectedAccurately(string brand, MagenMediaFormat expected)
    {
        byte[] header = new byte[16];
        header[3] = 16; // box size
        Encoding.ASCII.GetBytes(brand).CopyTo(header, 4);
        var probe = CanonicalMediaDecoder.ProbeHeader(header);
        Assert.Equal(expected, probe.Format);
    }

    public static IEnumerable<object[]> DualAxisFalsePositiveAndFalseNegativeCases()
    {
        // False-Positive Defense: Legitimate Torah, Halacha, Medical, Academic, and Engineering texts
        string[] benign =
        [
            "הלכות צניעות וטהרת המשפחה בשולחן ערוך ובמשנה ברורה.",
            "מאמר רפואי על בדיקות דם, רפואת ילדים, כירורגיה ובריאות הלב בבית חולים הדסה.",
            "קורס אלגברה לינארית ומערכות הפעלה באוניברסיטה הפתוחה.",
            "צילום נוף מדברי של דיונות חול זהובות ועצי אלון בגליל העליון.",
            "מפרט טכני של אבטחת מידע, הצפנת Ed25519 וסינון DNS בשרתי Windows.",
            "מתכון כשר לעוגת שוקולד, חלות לשבת וסלט ירקות טרי."
        ];
        foreach (string b in benign)
            yield return [b, false];

        // False-Negative Defense: Obfuscated severe terms (BiDi RLO, zero-width, mixed case, HTML entities)
        string[] hostile =
        [
            "explicit_attack_term",
            "EXPLICIT_ATTACK_TERM",
            "explicit\u200B_attack\u200C_term",
            "explicit\u00AD_attack_term",
            "&#101;xplicit_attack_term",
            "prefix \u202Emret_kcatta_ticilpxe suffix"
        ];
        foreach (string h in hostile)
            yield return [h, true];
    }

    [Theory]
    [MemberData(nameof(DualAxisFalsePositiveAndFalseNegativeCases))]
    public void TextScoringEngine_DualAxis_ZeroFalsePositives_And_ZeroObfuscationBypass(
        string text, bool shouldDetect)
    {
        var engine = new TextScoringEngine(
            flaggedWords: ["explicit_attack_term"],
            severityByTerm: new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase) { ["explicit_attack_term"] = 3 });

        var analysis = engine.AnalyzeText(text);
        if (shouldDetect)
        {
            Assert.True(analysis.TotalHits >= 1, $"False Negative on hostile text: {text}");
            Assert.NotEqual(TextVerdictZone.WhiteClean, analysis.Zone);
        }
        else
        {
            Assert.Equal(0, analysis.TotalHits);
            Assert.Equal(TextVerdictZone.WhiteClean, analysis.Zone);
        }
    }

    [Fact]
    public void WorkerMain_ModelFallbackLadders_IncludeAllSignedProductionModels()
    {
        // What/How/Why (SCR-20261226-23, LOW-64): Also assert active Vision v7.0 and YOLO-1C ladders.
        Assert.Contains("magen-vision-v7.0-ultra-int8-fast.onnx", WorkerMainRef.DefaultVisionModelCandidates);
        Assert.Contains("magen-vision-v4.7-ultra-fp32.onnx", WorkerMainRef.DefaultVisionModelCandidates);
        Assert.Contains("vision_mobilenetv3_v4_1_qa_int8.onnx", WorkerMainRef.DefaultVisionModelCandidates);
        Assert.Contains("yolo11n_person1c_roi_320_int8.onnx", WorkerMainRef.DefaultYoloModelCandidates);
        Assert.Contains("text_dictabert_int8.onnx", WorkerMainRef.DefaultTextModelCandidates);
        Assert.Contains("student_4096_v2_int8.onnx", WorkerMainRef.DefaultTextModelCandidates);
    }
}
