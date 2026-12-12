using System;
using System.Collections.Generic;
using Magen.Inspect;
using Xunit;

namespace Magen.Tests.MegaSuites.Suite_Algo04_TextDom;

public sealed class TextDom_AntiEvasionAndObfuscation_Tests
{
    [Fact]
    [Trait("TestId", "TXT-021")]
    public void TXT_021_StripInvisible_BrailleBlankAndHangulFiller_NoIndexOutOfRange()
    {
        // Regression test: previously Braille Blank (\u2800) & Hangul Filler (\u3164) caused IndexOutOfRangeException
        string payload = "p\u2800o\u3164r\u2800n";
        string stripped = TextScoringEngine.StripInvisible(payload);
        Assert.Equal("porn", stripped);
    }

    [Fact]
    [Trait("TestId", "TXT-022")]
    public void TXT_022_ArabicLetterMark_U061C_StrippedAndCaught()
    {
        string payload = "p\u061Co\u061Cr\u061Cn";
        Assert.Equal("porn", TextScoringEngine.StripInvisible(payload));
        var engine = new TextScoringEngine(new[] { "porn" });
        Assert.Equal(1, engine.CountFlaggedWords(payload));
    }

    [Fact]
    [Trait("TestId", "TXT-023")]
    public void TXT_023_InvisibleMathOperatorsAndVariationSelectors_Stripped()
    {
        string payload = "p\u2061o\u2062r\u2063n\u2064 \uFE00s\uFE0Fe\uFE0Ex";
        string stripped = TextScoringEngine.StripInvisible(payload);
        Assert.Equal("porn sex", stripped);
        var engine = new TextScoringEngine(new[] { "porn", "sex" });
        Assert.Equal(2, engine.CountFlaggedWords(payload));
    }

    [Fact]
    [Trait("TestId", "TXT-024")]
    public void TXT_024_BidiRloVisualReversal_StandaloneAndBounded_Caught()
    {
        var engine = new TextScoringEngine(new[] { "porn", "sexy" });
        Assert.Equal(1, engine.CountFlaggedWords("\u202Enrop\u202C"));
        Assert.Equal(1, engine.CountFlaggedWords("hello \u202Eyxes\u202C world"));
        var analysis = engine.AnalyzeText("check \u202Enrop");
        Assert.True(analysis.TotalHits >= 1);
        Assert.True(analysis.ObfuscationDetected);
    }

    [Fact]
    [Trait("TestId", "TXT-025")]
    public void TXT_025_MathAlphanumericSurrogates_BoldItalicFraktur_Folded()
    {
        // Mathematical Bold Small "porn": U+1D429 U+1D428 U+1D42B U+1D427
        string mathBold = "\U0001D429\U0001D428\U0001D42B\U0001D427";
        var engine = new TextScoringEngine(new[] { "porn" });
        Assert.Equal(1, engine.CountFlaggedWords(mathBold));
    }

    [Fact]
    [Trait("TestId", "TXT-026")]
    public void TXT_026_SurrogateBoundsAfterEntityDecode_NoIndexOutOfRange()
    {
        // Regression test for line 1029: effectiveSrc is shorter than src after HTML entity decoding,
        // and ends with a dangling high surrogate (\uD835).
        string input = "&amp;&amp;&amp;&amp;\uD835";
        var engine = new TextScoringEngine(new[] { "porn" });
        int hits = engine.CountFlaggedWords(input);
        Assert.Equal(0, hits);
    }

    [Fact]
    [Trait("TestId", "TXT-027")]
    public void TXT_027_FullwidthAndCircledLatin_Folded()
    {
        var engine = new TextScoringEngine(new[] { "porn", "sexy" });
        Assert.Equal(1, engine.CountFlaggedWords("\uFF50\uFF4F\uFF52\uFF4E")); // ｐｏｒｎ
        Assert.Equal(1, engine.CountFlaggedWords("\u24E2\u24D4\u24E7\u24E8")); // ⓢⓔⓧⓨ
    }

    [Fact]
    [Trait("TestId", "TXT-028")]
    public void TXT_028_MixedScriptCyrillicLatinHomoglyphs_Folded()
    {
        // Cyrillic 'о' (\u043E) mixed with Latin p, r, n
        var engine = new TextScoringEngine(new[] { "porn" });
        Assert.Equal(1, engine.CountFlaggedWords("p\u043Ern"));
    }

    [Fact]
    [Trait("TestId", "TXT-029")]
    public void TXT_029_PureCyrillicNonRussianHomoglyph_Caught()
    {
        // Pure Cyrillic: Macedonian Dze \u0455 ('s') + Cyrillic \u0435 ('e') + Cyrillic \u0445 ('x')
        var engine = new TextScoringEngine(new[] { "sex" });
        Assert.Equal(1, engine.CountFlaggedWords("\u0455\u0435\u0445"));
    }

    [Fact]
    [Trait("TestId", "TXT-030")]
    public void TXT_030_LeetPlusCyrillicHomoglyph_Caught()
    {
        // Cyrillic \u0455 + '3' + Cyrillic \u0445 -> "s3x" -> "sex"
        // Cyrillic \u0440 + '0' + Latin "rn" -> "p0rn" -> "porn"
        var engine = new TextScoringEngine(new[] { "sex", "porn" });
        Assert.Equal(1, engine.CountFlaggedWords("\u04553\u0445"));
        Assert.Equal(1, engine.CountFlaggedWords("\u04400rn"));
    }

    [Fact]
    [Trait("TestId", "TXT-031")]
    public void TXT_031_DoubleLeetObfuscation_Caught()
    {
        var engine = new TextScoringEngine(new[] { "boobs", "sexy", "porn" });
        Assert.Equal(1, engine.CountFlaggedWords("b00bs"));
        Assert.Equal(1, engine.CountFlaggedWords("53xy"));
        Assert.Equal(1, engine.CountFlaggedWords("p00rn"));
    }

    [Fact]
    [Trait("TestId", "TXT-032")]
    public void TXT_032_LeadingLeetObfuscation_Caught()
    {
        var engine = new TextScoringEngine(new[] { "sex", "ass", "anal" });
        Assert.Equal(1, engine.CountFlaggedWords("5ex"));
        Assert.Equal(1, engine.CountFlaggedWords("$ex"));
        Assert.Equal(1, engine.CountFlaggedWords("@ss"));
        Assert.Equal(1, engine.CountFlaggedWords("4nal"));
    }

    [Fact]
    [Trait("TestId", "TXT-033")]
    public void TXT_033_CleanTechTokens_NoFalsePositiveOnLeetGuard()
    {
        var engine = new TextScoringEngine(new[] { "hi", "col", "mpa", "net", "sex", "porn" });
        Assert.Equal(0, engine.CountFlaggedWords("h1 col-3 mp4 utf8 net10 50px 3d 4k"));
    }

    [Fact]
    [Trait("TestId", "TXT-034")]
    public void TXT_034_ElongationCollapse_SingleAndDoubleChar_Caught()
    {
        var engine = new TextScoringEngine(new[] { "sexy", "boobs" });
        Assert.Equal(1, engine.CountFlaggedWords("seeeeeexy"));
        Assert.Equal(1, engine.CountFlaggedWords("boooooobs"));
    }

    [Fact]
    [Trait("TestId", "TXT-035")]
    public void TXT_035_SpaceAndPunctuationSplitting_LatinAndHebrew_Caught()
    {
        var engine = new TextScoringEngine(new[] { "porn", "sexy", "פורנו" });
        Assert.Equal(1, engine.CountFlaggedWords("p o r n"));
        Assert.Equal(1, engine.CountFlaggedWords("s.e.x.y"));
        Assert.Equal(1, engine.CountFlaggedWords("פ ו ר נ ו"));
        Assert.Equal(1, engine.CountFlaggedWords("פ.ו.ר.נ.ו"));
    }

    [Fact]
    [Trait("TestId", "TXT-036")]
    public void TXT_036_MultiPassHtmlEntityDecoding_TwoAndThreePasses_Caught()
    {
        var engine = new TextScoringEngine(new[] { "porn" });
        // 2-pass: &amp;#x70;orn -> &#x70;orn -> porn
        Assert.Equal(1, engine.CountFlaggedWords("&amp;#x70;orn"));
        // 3-pass: &amp;amp;#112;orn -> &amp;#112;orn -> &#112;orn -> porn
        Assert.Equal(1, engine.CountFlaggedWords("&amp;amp;#112;orn"));
    }

    [Fact]
    [Trait("TestId", "TXT-037")]
    public void TXT_037_HtmlEntityLeadingZeros_DecimalAndHex_Decoded()
    {
        var engine = new TextScoringEngine(new[] { "porn" });
        Assert.Equal(1, engine.CountFlaggedWords("&#0000000112;orn"));
        Assert.Equal(1, engine.CountFlaggedWords("&#x000000070;orn"));
    }

    [Fact]
    [Trait("TestId", "TXT-038")]
    public void TXT_038_HtmlEntityNonBmpSurrogate_MathBoldPorn_DecodedAndFolded()
    {
        var engine = new TextScoringEngine(new[] { "porn" });
        string encodedMathBold = "&#x1D429;&#x1D428;&#x1D42B;&#x1D427;";
        Assert.Equal(1, engine.CountFlaggedWords(encodedMathBold));
    }

    [Fact]
    [Trait("TestId", "TXT-039")]
    public void TXT_039_HtmlEntityInvisibleOmission_ShyAndAlm_Caught()
    {
        var engine = new TextScoringEngine(new[] { "porn" });
        Assert.Equal(1, engine.CountFlaggedWords("po&shy;rn"));
        Assert.Equal(1, engine.CountFlaggedWords("po&#x061C;rn"));
    }

    [Fact]
    [Trait("TestId", "TXT-040")]
    public void TXT_040_StreamingBoundaryStraddling_DetectsSplitWordOnce()
    {
        var engine = new TextScoringEngine(new[] { "explicitword" });
        string carry = string.Empty;
        var seen = new HashSet<int>();

        int h1 = engine.CountFlaggedWordsStreaming("clean prefix expli", ref carry, seen);
        int h2 = engine.CountFlaggedWordsStreaming("citword clean suffix", ref carry, seen);
        int h3 = engine.CountFlaggedWordsStreaming(" explicitword again", ref carry, seen);

        Assert.Equal(0, h1);
        Assert.Equal(1, h2);
        Assert.Equal(0, h3); // already in seenPatterns
    }
}
