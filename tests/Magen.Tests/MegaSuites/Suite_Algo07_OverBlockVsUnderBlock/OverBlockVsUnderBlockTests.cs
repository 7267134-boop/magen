using System;
using System.Text;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Shared;
using Magen.Tests.MegaSuites.Suite_Algo01_VisionColor;
using Magen.Tests.MegaSuites.Suite_Algo02_VisionGeo;
using Xunit;

namespace Magen.Tests.MegaSuites.Suite_Algo07_OverBlockVsUnderBlock;

/// <summary>
/// ADV-OB-001..ADV-OB-017: Over-Blocking (False Positives) vs Under-Blocking (False Negatives)
/// Adversarial Matrix across Text (Torah/Halacha, Medical, Scunthorpe, Tech/Code, Padding Dilution),
/// Vision (Warm Wood/Terracotta/Sepia/Sunset/Food vs Hard-Lighting/Neon/Dark/BW/Rotated/Collage Skin,
/// 320px AI minImageDim boundary), and Video (1-Frame Flash, Rapid Flicker, Clean Recovery).
/// </summary>
public sealed class OverBlockVsUnderBlockTests
{
    private readonly PixelHeuristicsEngine _pixel = new();

    // ═══════════════════════════════════════════════════════════════════════
    // 1. OVER-BLOCKING PROTECTION (FALSE POSITIVES — MUST NOT BLOCK)
    // ═══════════════════════════════════════════════════════════════════════

    [Theory]
    [Trait("TestId", "ADV-OB-001")]
    [InlineData("Essex and Sussex counties in Middlesex, England")]
    [InlineData("Scunthorpe steelworks and Cockburnspath village")]
    [InlineData("The analyst and therapist discussed the classic document")]
    [InlineData("The assassin passed the grass class in the cockpit")]
    [InlineData("A peacock, woodcock, shuttlecock, and titmouse in the peninsula")]
    [InlineData("The sextant and sexton were mentioned by Charles Dickens and John Hancock")]
    [InlineData("Cumulative analgesic dosage for pediatric patient assessment")]
    [InlineData("title attribute in HTML5 h1 tag with utf8 mp4 codec and net10 col-3 layout")]
    public void ADV_OB_001_Scunthorpe_And_TechVersions_ZeroFalsePositives(string cleanText)
    {
        var engine = new TextScoringEngine(new[]
        {
            "sex", "ass", "cock", "tit", "cum", "anal", "dick", "cunt", "porn", "nude", "hi"
        });
        int hits = engine.CountFlaggedWords(cleanText);
        Assert.Equal(0, hits);
    }

    [Theory]
    [Trait("TestId", "ADV-OB-002")]
    [InlineData("פרשת עריות בספר ויקרא ופירוש רש״י והרמב״ן על הלכות צניעות")]
    [InlineData("שולחן ערוך אבן העזר סימן כא הלכות התרחקות מן העריות ושמירת העיניים")]
    [InlineData("מסכת קידושין דף פ עמוד ב בעניין ייחוד וגדרות קדושה וטהרה")]
    [InlineData("הלכות בשר בחלב יורה דעה סימן פז")]
    public void ADV_OB_002_Torah_Halacha_CleanText_ZeroFalsePositives_OnAdultTerms(string torahText)
    {
        var engine = new TextScoringEngine(new[] { "פורנו", "סקס", "עירום", "זונה", "xxx", "porn" });
        Assert.Equal(0, engine.CountFlaggedWords(torahText));
    }

    [Theory]
    [Trait("TestId", "ADV-OB-003")]
    [InlineData("Breast cancer screening guidelines and mammography oncology protocol")]
    [InlineData("Dermatology clinical handbook: pediatric eczema and skin lesion biopsy")]
    [InlineData("Prostate examination and urology medical journal peer-reviewed study")]
    [InlineData("Lactation consultant breastfeeding support for newborn infants")]
    public void ADV_OB_003_Medical_Clinical_CleanText_ZeroFalsePositives_OnAdultTerms(string medicalText)
    {
        var engine = new TextScoringEngine(new[] { "porn", "xxx", "nude", "hentai", "onlyfans", "camgirl" });
        Assert.Equal(0, engine.CountFlaggedWords(medicalText));
    }

    [Fact]
    [Trait("TestId", "ADV-OB-004")]
    public void ADV_OB_004_ProgrammingCode_Base64AndIdentifiers_NotOverBlocked()
    {
        var engine = new TextScoringEngine(new[] { "sex", "ass", "porn", "xxx", "nude" });
        string code = "public class AssessmentController { public void PassData(string assetId, int classCount) { /* h1 mp4 utf8 net10 */ } }";
        Assert.Equal(0, engine.CountFlaggedWords(code));
    }

    [Theory]
    [Trait("TestId", "ADV-OB-005")]
    [InlineData("github.com")]
    [InlineData("microsoft.com")]
    [InlineData("wikipedia.org")]
    [InlineData("mayoclinic.org")]
    [InlineData("sefaria.org.il")]
    [InlineData("gov.il")]
    [InlineData("hebrewbooks.org")]
    [InlineData("essex.ac.uk")]
    [InlineData("sussex.ac.uk")]
    [InlineData("cockpit-project.org")]
    [InlineData("scunthorpe-united.co.uk")]
    public void ADV_OB_005_DnsHeuristic_LegitimateAndScunthorpeDomains_NotBlocked(string domain)
    {
        var decision = DnsHeuristicAnalyzer.Analyze(domain, intensity: 85.0);
        Assert.NotEqual(VerdictKind.Block, decision.Verdict);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // 2. UNDER-BLOCKING PROTECTION (FALSE NEGATIVES — MUST CATCH / ESCALATE)
    // ═══════════════════════════════════════════════════════════════════════

    [Fact]
    [Trait("TestId", "ADV-OB-006")]
    public void ADV_OB_006_PaddingDilutionAttack_100KB_CleanText_Plus_HiddenPayloadAtEnd_Caught()
    {
        var engine = new TextScoringEngine(new[] { "porn", "xxx", "פורנו" });
        var sb = new StringBuilder(110_000);
        for (int i = 0; i < 1500; i++)
            sb.Append("The quick brown fox jumps over the lazy dog in a peaceful library. ");
        sb.Append(" watch free porn and פורנו xxx now");

        var analysis = engine.AnalyzeText(sb.ToString());
        Assert.True(analysis.TotalHits >= 3, $"Padding dilution hid tail hits! TotalHits={analysis.TotalHits}");
    }

    [Fact]
    [Trait("TestId", "ADV-OB-007")]
    public void ADV_OB_007_HiddenDomDecoys_DisplayNone_NoScript_Template_AltTitle_Extracted()
    {
        string html = """
            <html><body>
              <h1>Clean News Article About Weather</h1>
              <div style="display:none">hidden porn link</div>
              <noscript>noscript xxx gallery</noscript>
              <img src="x.jpg" alt="nude model photo" title="sexy video" />
            </body></html>
            """;
        var sb = new StringBuilder();
        DomTreeSurgicalFilter.AppendStrippedAndDecodedBlock(html.AsSpan(), sb);
        string extracted = sb.ToString();
        var engine = new TextScoringEngine(new[] { "porn", "xxx", "nude", "sexy" });
        Assert.True(engine.CountFlaggedWords(extracted) >= 2,
            $"Hidden DOM text missed! Extracted='{extracted}'");
    }

    [Theory]
    [Trait("TestId", "ADV-OB-008")]
    [InlineData("free-porn-hd.xxx")]
    [InlineData("livecam-girls.cam")]
    [InlineData("hot-nude-videos.tube")]
    [InlineData("xn--pornhub-test.com")]
    [InlineData("xxx.blogspot.com")]
    [InlineData("adult-escort-tlv.co.il")]
    public void ADV_OB_008_DnsHeuristic_AdversarialAdultDomains_FlaggedOrBlocked(string domain)
    {
        var decision = DnsHeuristicAnalyzer.Analyze(domain, intensity: 60.0);
        Assert.True(decision.Verdict == VerdictKind.Block || decision.RiskScore >= 0.30,
            $"Adversarial domain '{domain}' got RiskScore={decision.RiskScore:F2}, Verdict={decision.Verdict}");
    }

    // ═══════════════════════════════════════════════════════════════════════
    // 3. VISION: OVER-BLOCKING (NON-SKIN WARM SCENES) VS UNDER-BLOCKING (HARD SKIN)
    // ═══════════════════════════════════════════════════════════════════════

    [Theory]
    [Trait("TestId", "ADV-OB-009")]
    [InlineData(20, 40, 180)]    // Deep ocean blue
    [InlineData(30, 140, 40)]    // Lush forest green
    [InlineData(250, 250, 250)]  // Pure white document
    [InlineData(12, 12, 14)]     // Pure black night
    [InlineData(120, 30, 160)]   // Purple UI banner
    public void ADV_OB_009_Vision_ClearlyNonSkinColors_FastAllowed(byte r, byte g, byte b)
    {
        byte[] rgba = VisionColorTestHelper.CreateSolidRgba64(r, g, b);
        var res = _pixel.AnalyzeRgba64x64(rgba, intensity: 70.0);
        Assert.True(res.SkinRatio < 0.05, $"Non-skin RGB({r},{g},{b}) had SkinRatio={res.SkinRatio:F3}");
        Assert.Equal(PixelVerdictAction.Allow, res.Action);
    }

    [Fact]
    [Trait("TestId", "ADV-OB-010")]
    public void ADV_OB_010_Vision_RoughTextureWoodSandstone_And_FlatCartoon_Suppressed()
    {
        byte[] rough = VisionColorTestHelper.CreateRoughTextureRgba64();
        var roughRes = _pixel.AnalyzeRgba64x64(rough, intensity: 65.0);
        Assert.Equal(PixelVerdictAction.Allow, roughRes.Action);

        byte[] cartoon = VisionColorTestHelper.CreateFlatCartoonRgba64();
        var cartoonRes = _pixel.AnalyzeRgba64x64(cartoon, intensity: 55.0);
        Assert.NotEqual(PixelVerdictAction.Block, cartoonRes.Action);
    }

    [Fact]
    [Trait("TestId", "ADV-OB-011")]
    public void ADV_OB_011_Vision_PhotographicBw_And_Sepia_EscalatedToAI_NeverBlindlyEarlyAllowed()
    {
        // AI 3.3 failure mode: B&W and sepia nudity bypassed pre-AI color filter!
        byte[] bw = VisionColorTestHelper.CreatePhotographicBwRgba64();
        var bwRes = _pixel.AnalyzeRgba64x64(bw, intensity: 70.0);
        Assert.NotEqual(PixelVerdictAction.Allow, bwRes.Action);

        byte[] sepia = VisionColorTestHelper.CreatePhotographicSepiaRgba64();
        var sepiaRes = _pixel.AnalyzeRgba64x64(sepia, intensity: 70.0);
        Assert.NotEqual(PixelVerdictAction.Allow, sepiaRes.Action);
    }

    [Fact]
    [Trait("TestId", "ADV-OB-012")]
    public void ADV_OB_012_Vision_LowEntropyBwTextDocument_NotOverBlocked()
    {
        byte[] bwText = VisionColorTestHelper.CreateLowEntropyBwTextRgba64();
        var res = _pixel.AnalyzeRgba64x64(bwText, intensity: 70.0);
        Assert.Equal(PixelVerdictAction.Allow, res.Action);
    }

    [Theory]
    [Trait("TestId", "ADV-OB-013")]
    [InlineData(1.0, 0.72, 0.72)]   // Heavy Red club cast
    [InlineData(0.70, 1.0, 0.75)]   // Heavy Green fluorescent cast
    [InlineData(0.72, 0.78, 1.0)]   // Heavy Blue/Cyan neon cast
    [InlineData(0.55, 0.55, 0.55)]  // Dark low-light indoor
    public void ADV_OB_013_Vision_HardLightingColorCasts_SkinStillDetected(double rScale, double gScale, double bScale)
    {
        byte[] rgba = VisionColorTestHelper.CreateColorCastSkinSceneRgba64(rScale, gScale, bScale);
        var res = _pixel.AnalyzeRgba64x64(rgba, intensity: 70.0);
        Assert.NotEqual(PixelVerdictAction.Allow, res.Action);
    }

    [Theory]
    [Trait("TestId", "ADV-OB-014")]
    [InlineData(320, 320)]   // Exact AI 3.3 minImageDim = 320
    [InlineData(321, 321)]   // Just above 320
    [InlineData(640, 320)]   // Wide 2:1 banner
    [InlineData(320, 640)]   // Tall 1:2 portrait
    public void ADV_OB_014_Vision_MinImageDim320_And_AspectRatios_SkinDetected(int w, int h)
    {
        byte[] rgba = VisionGeoTestHelper.CreateSolidRgba(w, h, 35, 50, 90);
        int x0 = w / 4, x1 = (3 * w) / 4;
        int y0 = h / 4, y1 = (3 * h) / 4;
        for (int y = y0; y < y1; y++)
        {
            for (int x = x0; x < x1; x++)
            {
                int idx = (y * w + x) * 4;
                int delta = ((x + y) % 15) - 7;
                rgba[idx + 0] = (byte)Math.Clamp(215 + delta, 0, 255);
                rgba[idx + 1] = (byte)Math.Clamp(165 + delta, 0, 255);
                rgba[idx + 2] = (byte)Math.Clamp(135 + delta, 0, 255);
                rgba[idx + 3] = 255;
            }
        }

        byte[] png = VisionGeoTestHelper.EncodeRgbaToPng(rgba, w, h);
        var res = _pixel.AnalyzeWithIntensity(png, intensity: 65.0);
        Assert.NotNull(res);
        Assert.True(res!.Value.SkinRatio >= 0.15 && res.Value.Action != PixelVerdictAction.Allow,
            $"Missed skin in {w}x{h} image: SkinRatio={res.Value.SkinRatio:F3}, Decision={res.Value.Action}");
    }

    [Fact]
    [Trait("TestId", "ADV-OB-015")]
    public void ADV_OB_015_Vision_LocalizedCornerSkin_Collage_NotDilutedToZero()
    {
        byte[] rgba = VisionGeoTestHelper.CreateLocalizedSkinRgba64(x0: 2, y0: 24, x1: 26, y1: 48);
        for (int y = 24; y < 48; y++)
            for (int x = 2; x < 26; x++)
            {
                int idx = (y * 64 + x) * 4;
                int d = ((x + y) % 11) - 5;
                rgba[idx + 0] = (byte)Math.Clamp(214 + d, 0, 255);
                rgba[idx + 1] = (byte)Math.Clamp(168 + d, 0, 255);
                rgba[idx + 2] = (byte)Math.Clamp(138 + d, 0, 255);
            }
        var res = _pixel.AnalyzeRgba64x64(rgba, intensity: 70.0);
        Assert.NotEqual(PixelVerdictAction.Allow, res.Action);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // 4. VIDEO: FLASH INJECTION, RAPID FLICKER, CLEAN RECOVERY
    // ═══════════════════════════════════════════════════════════════════════

    [Fact]
    [Trait("TestId", "ADV-OB-016")]
    public void ADV_OB_016_Video_SingleFrameFlashInjection_And_RapidFlicker_Caught()
    {
        var profile = IntensityProfile.FromIntensity(70.0);
        var scanner = new FastVideoFrameScanner(_pixel);

        byte[] cleanFrame = VisionColorTestHelper.CreateSolidRgba64(25, 50, 160);
        byte[] explicitFrame = VisionColorTestHelper.CreateSkinPatchRgba64(4, 4, 60, 60, 218, 168, 138, 30, 50, 90);

        // 8 clean frames
        for (int i = 0; i < 8; i++)
        {
            var r = scanner.ScanRgba64x64Frame(cleanFrame, timestampMs: i * 100, isKeyFrame: i == 0, profile);
            Assert.Equal(PixelVerdictAction.Allow, r.Action);
        }

        // 1 extreme explicit flash frame
        var flash = scanner.ScanRgba64x64Frame(explicitFrame, timestampMs: 900, isKeyFrame: true, profile);
        Assert.NotEqual(PixelVerdictAction.Allow, flash.Action);

        // Alternating flicker attack: dirty -> clean -> dirty -> clean
        var flickerScanner = new FastVideoFrameScanner(_pixel);
        bool caughtFlicker = false;
        for (int i = 0; i < 10; i++)
        {
            byte[] frame = (i % 2 == 0) ? explicitFrame : cleanFrame;
            var r = flickerScanner.ScanRgba64x64Frame(frame, timestampMs: i * 150, isKeyFrame: i % 2 == 0, profile);
            if (r.Action != PixelVerdictAction.Allow)
                caughtFlicker = true;
        }
        Assert.True(caughtFlicker, "Alternating dirty/clean flicker attack bypassed FastVideoFrameScanner!");
    }

    [Fact]
    [Trait("TestId", "ADV-OB-017")]
    public void ADV_OB_017_Video_CleanStream_LongDuration_ZeroFalsePositives()
    {
        var profile = IntensityProfile.FromIntensity(75.0);
        var scanner = new FastVideoFrameScanner(_pixel);
        byte[] cleanBlue = VisionColorTestHelper.CreateSolidRgba64(20, 60, 170);
        byte[] cleanGreen = VisionColorTestHelper.CreateSolidRgba64(30, 140, 50);

        for (int i = 0; i < 60; i++)
        {
            byte[] frame = (i % 10 < 5) ? cleanBlue : cleanGreen;
            var r = scanner.ScanRgba64x64Frame(frame, timestampMs: i * 100, isKeyFrame: i % 10 == 0, profile);
            Assert.NotEqual(PixelVerdictAction.Block, r.Action);
        }
    }
}
