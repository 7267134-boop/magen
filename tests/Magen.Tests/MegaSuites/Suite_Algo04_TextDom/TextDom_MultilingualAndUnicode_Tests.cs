using System;
using System.Collections.Generic;
using System.Linq;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.MegaSuites.Suite_Algo04_TextDom;

public sealed class TextDom_MultilingualAndUnicode_Tests
{
    [Fact]
    [Trait("TestId", "TXT-001")]
    public void TXT_001_HebrewTripleProclitics_VekesheVemaLekeshe_Matched()
    {
        var engine = new TextScoringEngine(new[] { "פורנו" });
        Assert.Equal(1, engine.CountFlaggedWords("וכשפורנו"));
        Assert.Equal(1, engine.CountFlaggedWords("ומהפורנו"));
        Assert.Equal(1, engine.CountFlaggedWords("לכשפורנו"));
    }

    [Fact]
    [Trait("TestId", "TXT-002")]
    public void TXT_002_AramaicDaletProclitic_Matched()
    {
        var engine = new TextScoringEngine(new[] { "פורנו", "תועבה" });
        Assert.Equal(1, engine.CountFlaggedWords("דפורנו"));
        Assert.Equal(1, engine.CountFlaggedWords("ודתועבה"));
    }

    [Fact]
    [Trait("TestId", "TXT-003")]
    public void TXT_003_HebrewEndBoundarySuffixes_PluralAndPossessive_MatchedViaScanNormalizedSpan()
    {
        var engine = new TextScoringEngine(new[] { "זונה", "עירום" });
        Assert.Equal(1, engine.CountFlaggedWords("זונות"));
        Assert.Equal(1, engine.CountFlaggedWords("עירומים"));
        Assert.Equal(1, engine.CountFlaggedWords("עירומה"));
    }

    [Fact]
    [Trait("TestId", "TXT-004")]
    public void TXT_004_HebrewTwoLetterRoot_SingleLetterSuffixProtection_ShadDoesNotMatchSadeh()
    {
        var engine = new TextScoringEngine(new[] { "שד" });
        Assert.Equal(0, engine.CountFlaggedWords("שדה ירוק ופורח"));
        Assert.Equal(0, engine.CountFlaggedWords("שדי תירס"));
        Assert.Equal(1, engine.CountFlaggedWords("המילה שד בנפרד"));
    }

    [Fact]
    [Trait("TestId", "TXT-005")]
    public void TXT_005_HebrewNikudAndSofitAndGershayim_Normalized()
    {
        var engine = new TextScoringEngine(new[] { "עירום" });
        Assert.Equal(1, engine.CountFlaggedWords("עֵירוּם"));
        Assert.Equal('"', TextScoringEngine.FoldNonAsciiChar('\u05F4'));
        Assert.Equal('\'', TextScoringEngine.FoldNonAsciiChar('\u05F3'));
        Assert.Equal("צה\"ל", TextScoringEngine.NormalizeTerm("צה״ל"));
    }

    [Fact]
    [Trait("TestId", "TXT-006")]
    public void TXT_006_HebrewPresentationForms_UFB1D_To_UFB4F_Folded()
    {
        // U+FB44 (פּ), U+FB4B (וֹ), ר, נ, ו -> פורנו
        string presPorn = "\uFB44\uFB4Bרנו";
        var engine = new TextScoringEngine(new[] { "פורנו" });
        Assert.Equal(1, engine.CountFlaggedWords(presPorn));
        Assert.Equal("אל", TextScoringEngine.NormalizeTerm("\uFB4F"));
        Assert.Equal("יי", TextScoringEngine.NormalizeTerm("\uFB1F"));
    }

    [Fact]
    [Trait("TestId", "TXT-007")]
    public void TXT_007_ArabicUnificationAndProclitics_Matched()
    {
        var engine = new TextScoringEngine(new[] { "إباحية" });
        Assert.Equal(1, engine.CountFlaggedWords("اباحيه"));
        Assert.Equal(1, engine.CountFlaggedWords("الاباحية"));
        Assert.Equal(1, engine.CountFlaggedWords("والإباحية"));
        Assert.Equal(1, engine.CountFlaggedWords("بالإباحيـة"));
    }

    [Fact]
    [Trait("TestId", "TXT-008")]
    public void TXT_008_ArabicPresentationForms_UFB50_To_UFDFF_AndLigatures_Folded()
    {
        // Isolated/Final Arabic Presentation Forms for "اباحيه"
        string normLamAlef = TextScoringEngine.NormalizeTerm("\uFEFB"); // ﻻ -> لا
        Assert.Equal("لا", normLamAlef);
        char foldedAlef = TextScoringEngine.FoldNonAsciiChar('\uFE8D'); // ﺃ/ﺍ isolated
        Assert.Equal('ا', foldedAlef);
    }

    [Fact]
    [Trait("TestId", "TXT-009")]
    public void TXT_009_RussianYoToYe_Normalized()
    {
        var engine = new TextScoringEngine(new[] { "елка" });
        Assert.Equal(1, engine.CountFlaggedWords("ёлка"));
        Assert.Equal(1, engine.CountFlaggedWords("ЁЛКА"));
        Assert.Equal('\u0435', TextScoringEngine.FoldNonAsciiChar('\u0451'));
        Assert.Equal('\u0435', TextScoringEngine.FoldNonAsciiChar('\u0401'));
    }

    [Fact]
    [Trait("TestId", "TXT-010")]
    public void TXT_010_PureRussianWords_NotFalselyFoldedToEnglish()
    {
        var engine = new TextScoringEngine(new[] { "pot", "rot", "cok", "sex" });
        Assert.Equal(0, engine.CountFlaggedWords("открой рот и выпей сок"));
        Assert.Equal(0, engine.CountFlaggedWords("кот спит дома"));
    }

    [Fact]
    [Trait("TestId", "TXT-011")]
    public void TXT_011_GermanSharpS_BetaToDoubleS_Matched()
    {
        var engine = new TextScoringEngine(new[] { "strasse", "heiss" });
        Assert.Equal("strasse", TextScoringEngine.NormalizeTerm("Straße"));
        Assert.Equal(1, engine.CountFlaggedWords("Die Straße ist lang"));
        Assert.Equal(1, engine.CountFlaggedWords("sehr heiß heute"));
    }

    [Fact]
    [Trait("TestId", "TXT-012")]
    public void TXT_012_VietnameseLatinExtendedAdditional_U1E00_To_U1EFF_Folded()
    {
        Assert.Equal("viet", TextScoringEngine.NormalizeTerm("Việt"));
        Assert.Equal("nguoi", TextScoringEngine.NormalizeTerm("người"));
        var engine = new TextScoringEngine(new[] { "khieu" });
        Assert.Equal(1, engine.CountFlaggedWords("Nội dung khiêu dâm"));
    }

    [Fact]
    [Trait("TestId", "TXT-013")]
    public void TXT_013_TurkishDotlessI_NormalizedInLatinScriptAnalyzerAndEngine()
    {
        Assert.Equal("istanbul", LatinScriptAnalyzer.NormalizeLatin("İstanbul"));
        Assert.Equal("kiz", LatinScriptAnalyzer.NormalizeLatin("kız"));
        var analyzer = new LatinScriptAnalyzer(new[] { "ciplak" });
        Assert.True(analyzer.ScoreText("çıplak") > 1.0);
        var engine = new TextScoringEngine(new[] { "ciplak" });
        Assert.Equal(1, engine.CountFlaggedWords("çıplak fotoğraf"));
    }

    [Fact]
    [Trait("TestId", "TXT-014")]
    public void TXT_014_UnspacedScripts_CjkJapaneseKoreanThai_MatchedWithoutSpaces()
    {
        var engine = new TextScoringEngine(new[] { "色情", "アダルト", "야동", "โป๊" });
        Assert.Equal(1, engine.CountFlaggedWords("这是一个色情网站测试"));
        Assert.Equal(1, engine.CountFlaggedWords("無料アダルト動画"));
        Assert.Equal(1, engine.CountFlaggedWords("무료야동사이트"));
        Assert.Equal(1, engine.CountFlaggedWords("เว็บหนังโป๊ฟรี"));
    }

    [Fact]
    [Trait("TestId", "TXT-015")]
    public void TXT_015_ScriptRouting_UnitMismatchFix_CleanRussianTextIsWhiteClean()
    {
        var router = new TextAnalysisRouter(new IScriptTextAnalyzer[]
        {
            new LatinScriptAnalyzer(new[] { "porn" }),
            new HebrewScriptAnalyzer(new[] { "פורנו" }),
            new CjkScriptAnalyzer(new[] { "色情" })
        });
        var engine = new TextScoringEngine(new[] { "porn", "פורנו" }, scriptRouter: router);

        var analysis = engine.AnalyzeText("Доброе утро, сегодня прекрасная погода в Москве и Санкт-Петербурге.");
        Assert.Equal(ScriptTag.Cyrillic, analysis.DetectedScript);
        Assert.True(analysis.RequiresNonDictaBertFallback);
        Assert.Equal(TextVerdictZone.WhiteClean, analysis.Zone);
        Assert.True(analysis.RiskScore < 0.10, $"Expected clean risk < 0.10, got {analysis.RiskScore}");
    }

    [Fact]
    [Trait("TestId", "TXT-016")]
    public void TXT_016_ScriptRouting_UnitMismatchFix_CleanArabicGreekCjkTextIsWhiteClean()
    {
        var router = new TextAnalysisRouter(new IScriptTextAnalyzer[]
        {
            new LatinScriptAnalyzer(new[] { "porn" }),
            new CjkScriptAnalyzer(new[] { "色情" })
        });
        var engine = new TextScoringEngine(new[] { "porn" }, scriptRouter: router);

        var ar = engine.AnalyzeText("مرحبا بكم في موقع الأخبار اليومية والتعليم");
        var gr = engine.AnalyzeText("Καλημέρα σας, καλώς ήρθατε στην εκπαιδευτική πλατφόρμα");
        var zh = engine.AnalyzeText("欢迎来到科学教育与数学研究网站");

        Assert.Equal(TextVerdictZone.WhiteClean, ar.Zone);
        Assert.Equal(TextVerdictZone.WhiteClean, gr.Zone);
        Assert.Equal(TextVerdictZone.WhiteClean, zh.Zone);
    }

    [Fact]
    [Trait("TestId", "TXT-017")]
    public void TXT_017_ScriptRouting_LrToProbability_NeutralIsZeroAndHitExceedsThreshold()
    {
        Assert.Equal(0.0, TextAnalysisRouter.LikelihoodRatioToProbability(1.0));
        Assert.Equal(0.0, TextAnalysisRouter.LikelihoodRatioToProbability(0.5));
        Assert.Equal(0.0, TextAnalysisRouter.LikelihoodRatioToProbability(double.NaN));

        double p1 = TextAnalysisRouter.LikelihoodRatioToProbability(2.5);
        double p2 = TextAnalysisRouter.LikelihoodRatioToProbability(6.25);
        double pMax = TextAnalysisRouter.LikelihoodRatioToProbability(100.0);

        Assert.InRange(p1, 0.50, 0.60);
        Assert.True(p2 > p1);
        Assert.InRange(pMax, 0.90, 0.99);
    }

    [Fact]
    [Trait("TestId", "TXT-018")]
    public void TXT_018_ScriptRouting_FlaggedCjkEscalatesToGrayDoubt()
    {
        var router = new TextAnalysisRouter(new IScriptTextAnalyzer[]
        {
            new CjkScriptAnalyzer(new[] { "色情" })
        });
        var engine = new TextScoringEngine(new[] { "porn" }, scriptRouter: router);

        var analysis = engine.AnalyzeText("这是一个色情网站");
        Assert.Equal(ScriptTag.Cjk, analysis.DetectedScript);
        Assert.Equal(TextVerdictZone.GrayDoubt, analysis.Zone);
        Assert.True(analysis.RiskScore >= 0.40);
    }

    [Fact]
    [Trait("TestId", "TXT-019")]
    public void TXT_019_ScriptDetector_MixedHebrewAndLatin_DetectedAsMixed()
    {
        // SCR-20261225-15 (MED-87): Secondary script >= 30% of primary => ScriptTag.Mixed (15 Hebrew vs 21 Latin).
        var tag = ScriptDetector.Detect("שלום עולם מגן מסנן welcome to Magen engine");
        Assert.Equal(ScriptTag.Mixed, tag);
        Assert.True(ScriptDetector.IsDictaBertSupported(tag));
    }

    [Fact]
    [Trait("TestId", "TXT-020")]
    public void TXT_020_EmptyDictionaryWithLoadedOverride_CleanTextStaysWhiteCleanWithRouter()
    {
        var router = new TextAnalysisRouter(new IScriptTextAnalyzer[]
        {
            new CjkScriptAnalyzer(new[] { "色情" })
        });
        var engine = new TextScoringEngine(
            flaggedWords: Array.Empty<string>(),
            scriptRouter: router,
            dictionaryLoadedOverride: true);

        var clean = engine.AnalyzeText("今天天气很好，适合学习编程");
        Assert.Equal(TextVerdictZone.WhiteClean, clean.Zone);
        Assert.True(clean.RiskScore < 0.10);
    }
}
