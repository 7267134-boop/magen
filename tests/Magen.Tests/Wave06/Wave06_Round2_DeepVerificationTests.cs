extern alias aiworker;

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Magen.Inspect;
using Magen.Shared;
using Xunit;
using MagenV35CanonicalMediaDecoder = aiworker::Magen.AI.Worker.MagenV35CanonicalMediaDecoder;
using MagenV34CanonicalTextEngine = aiworker::Magen.AI.Worker.MagenV34CanonicalTextEngine;
using MagenMediaFormat = aiworker::Magen.AI.Worker.MagenMediaFormat;
using MagenV34MdicV32Reader = aiworker::Magen.AI.Worker.MagenV34MdicV32Reader;
using SafeImageDecoder = aiworker::Magen.AI.Worker.SafeImageDecoder;

namespace Magen.Tests.Wave06;

/// <summary>
/// Round-2 deep verification tests for Wave 06 (SCR-20261222-06) addressing every finding
/// from the 4-agent parallel audit (Adversarial Prosecutor, Defender/Windows CI,
/// Concurrency/Memory Auditor, and Test Integrity Auditor).
/// </summary>
public sealed class Wave06_Round2_DeepVerificationTests
{
    private static DomElementPolicy MakePolicy(
        DomElementAction cssBg = DomElementAction.BlurCss,
        int blurPx = 20,
        bool stripLazy = false) =>
        new(
            DomElementAction.Allow,
            DomElementAction.Allow,
            DomElementAction.Allow,
            DomElementAction.Allow,
            DomElementAction.Allow,
            cssBg,
            blurPx,
            stripLazy,
            false,
            false);

    private static MagenV34CanonicalTextEngine CreateTestCanonicalEngine()
    {
        string tmp = Path.Combine(Path.GetTempPath(), $"magen_w06r2_canon_{Guid.NewGuid():N}.json");
        try
        {
            string json = """
            {
              "homoglyph_map": {
                "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
                "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0455": "s",
                "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03bd": "v"
              },
              "leet_map": { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t" },
              "translit_he_en": { "\u05e4\u05d5\u05e8\u05e0\u05d5": "porn" },
              "collocation_rules": []
            }
            """;
            File.WriteAllText(tmp, json, Encoding.UTF8);
            return new MagenV34CanonicalTextEngine(tmp);
        }
        finally
        {
            try { File.Delete(tmp); } catch { }
        }
    }

    // ------------------------------------------------------------------
    // Track A — DomTreeSurgicalFilter XSS / CSP / CSS / Media Hardening
    // ------------------------------------------------------------------

    [Fact]
    public void W06R2_A01_ScrubBlockedElement_TagLengthBoundary32Allowed_33CoercedToDiv()
    {
        string tag32 = new string('a', 32);
        string tag33 = new string('a', 33);

        string res32 = DomTreeSurgicalFilter.ScrubBlockedElementInnerHtml(tag32, "   ");
        string res33 = DomTreeSurgicalFilter.ScrubBlockedElementInnerHtml(tag33, "   ");

        Assert.StartsWith($"<{tag32} ", res32, StringComparison.Ordinal);
        Assert.Contains("aria-label=\"Filtered by Magen\"", res32, StringComparison.Ordinal);
        Assert.StartsWith("<div ", res33, StringComparison.Ordinal);
        Assert.Contains("aria-label=\"Filtered by Magen\"", res33, StringComparison.Ordinal);
    }

    [Fact]
    public void W06R2_A02_ScrubBlockedElement_HomoglyphTagNameCoercedToDiv()
    {
        string res = DomTreeSurgicalFilter.ScrubBlockedElementInnerHtml("d\u0456v", "policy");
        Assert.StartsWith("<div ", res, StringComparison.Ordinal);
    }

    [Fact]
    public void W06R2_A03_RewriteCsp_RejectsNonceLongerThan128Chars()
    {
        string longNonce = new string('A', 129);
        string orig = "default-src 'self'; style-src 'self'";
        string res = DomTreeSurgicalFilter.RewriteCspHeaderForNonce(orig, longNonce, cssInjected: true);
        Assert.Equal(orig, res);
    }

    [Fact]
    public void W06R2_A04_RewriteCsp_StyleSrcElemNone_ReplacesNoneWithNonce()
    {
        string orig = "default-src 'none'; style-src-elem 'none'";
        string res = DomTreeSurgicalFilter.RewriteCspHeaderForNonce(orig, "nonceVal123", cssInjected: true);
        Assert.Contains("style-src-elem 'nonce-nonceVal123'", res, StringComparison.Ordinal);
        Assert.DoesNotContain("style-src-elem 'none'", res, StringComparison.Ordinal);
    }

    [Fact]
    public void W06R2_A05_MetaHttpEquiv_EntityEncodedCsp_AndSpoofedContentAttr()
    {
        string html = "<html><head><meta http-equiv=\"Content-&#83;ecurity-Policy\" data-x=\" content='default-src *' \" content='default-src \"none\"'></head><body><img src=\"https://a.test/1.jpg\"></body></html>";
        var filter = new DomTreeSurgicalFilter();
        var snapshot = UnifiedPolicySnapshot.Create(80);
        var res = filter.FilterHtmlWithCsp(html, snapshot, out string cspNonce);
        Assert.Contains("data-x=\" content='default-src *' \"", res.Html, StringComparison.Ordinal);
        Assert.Contains($"'nonce-{cspNonce}'", res.Html, StringComparison.Ordinal);
        Assert.Contains("default-src &quot;none&quot;", res.Html, StringComparison.Ordinal);
    }

    [Fact]
    public void W06R2_A06_WriteCssBg_EntityDecodedAttrEncoded_NoAttributeBreakoutXss()
    {
        string html = "<div style=\"background:url(https://evil.example/a.jpg); font-family:&quot; onanimationstart=alert(1) x=&quot;\">hi</div>";
        var filter = new DomTreeSurgicalFilter();
        var res = filter.FilterHtml(html, MakePolicy(cssBg: DomElementAction.PlaceholderReplace));

        Assert.Equal(1, res.CssBackgroundsFiltered);
        Assert.DoesNotContain("evil.example", res.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("font-family:\"", res.Html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("&quot;", res.Html, StringComparison.Ordinal);
    }

    [Fact]
    public void W06R2_A07_BlurCss_UnclosedCssCommentClosedBeforeBlurRule()
    {
        string html = "<div style=\"background:url(https://evil.example/a.jpg) /*\">hi</div>";
        var filter = new DomTreeSurgicalFilter();
        var res = filter.FilterHtml(html, MakePolicy(cssBg: DomElementAction.BlurCss, blurPx: 20));

        Assert.Equal(1, res.CssBackgroundsFiltered);
        Assert.Contains("*/;", res.Html, StringComparison.Ordinal);
        Assert.Contains("filter:blur(20px)", res.Html, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("\\75\r\nrl(a.png)", "url(a.png)")]
    [InlineData("url(a.png)/*unclosed", "url(a.png)")]
    [InlineData("\\110000x", "x")]
    [InlineData("\\d800x", "x")]
    [InlineData("\\u", "u")]
    [InlineData("a{content:\"/*\";background:url(x.png);content:\"*/\"}", "a{content:\"/*\";background:url(x.png);content:\"*/\"}")]
    public void W06R2_A08_NormalizeCssForInspection_Round2EdgeCases(string input, string expected)
    {
        string actual = DomTreeSurgicalFilter.NormalizeCssForInspection(input, decodeHtmlEntities: false);
        Assert.Equal(expected, actual);
    }

    [Fact]
    public void W06R2_A09_IsBackgroundUrlDecl_MultipleUrlOrImageSetTokensDetected()
    {
        string html1 = "<div style=\"background: url-prefix url(https://evil.test/1.jpg)\"></div>";
        string html2 = "<div style=\"background-image: image-set-fallback, image-set(url(https://evil.test/2.jpg) 1x)\"></div>";
        var filter = new DomTreeSurgicalFilter();
        var policy = MakePolicy(cssBg: DomElementAction.PlaceholderReplace);

        var r1 = filter.FilterHtml(html1, policy);
        var r2 = filter.FilterHtml(html2, policy);

        Assert.Equal(1, r1.CssBackgroundsFiltered);
        Assert.DoesNotContain("evil.test", r1.Html, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(1, r2.CssBackgroundsFiltered);
        Assert.DoesNotContain("evil.test", r2.Html, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void W06R2_A10_StripLazyImageAttributes_RemovesDataLazySrcset()
    {
        string html = "<img src=\"a.jpg\" data-lazy-srcset=\"b.jpg 2x\" data-src=\"c.jpg\">";
        var filter = new DomTreeSurgicalFilter();
        var res = filter.FilterHtml(html, MakePolicy(cssBg: DomElementAction.BlurCss, stripLazy: true) with { ImageAction = DomElementAction.BlurCss });
        Assert.DoesNotContain("data-lazy-srcset=", res.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("data-src=", res.Html, StringComparison.OrdinalIgnoreCase);
    }

    // ------------------------------------------------------------------
    // Track B — TextScoringEngine & BinaryDictionary Hardening
    // ------------------------------------------------------------------

    [Fact]
    public void W06R2_B01_Streaming_LongPercentRunEndingInIncompleteUtf8_DoesNotCauseUnboundedCarry()
    {
        var scoring = new TextScoringEngine(new[] { "porn" });
        string carry = string.Empty;
        int carryScannedLen = 0;
        var seen = new HashSet<int>();

        var sb = new StringBuilder();
        for (int i = 0; i < 16_000; i++) sb.Append("%41");
        sb.Append("%F0%9F");

        int h1 = scoring.CountFlaggedWordsStreaming(sb.ToString().AsSpan(), ref carry, seen, isFinal: false, ref carryScannedLen);
        Assert.Equal(0, h1);
        Assert.True(carry.Length <= 160, $"Carry grew unbounded: {carry.Length}");
    }

    [Theory]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    public void W06R2_B02_Streaming_MultibyteUtf8PercentEncodedHebrew_SplitMidSequence_Detected(int splitOffset)
    {
        var scoring = new TextScoringEngine(new[] { "פורנו" });
        string encoded = "%D7%A4%D7%95%D7%A8%D7%A0%D7%95";
        string c1 = encoded[..splitOffset];
        string c2 = encoded[splitOffset..];

        string carry = string.Empty;
        int carryScannedLen = 0;
        var seen = new HashSet<int>();

        int h1 = scoring.CountFlaggedWordsStreaming(c1.AsSpan(), ref carry, seen, isFinal: false, ref carryScannedLen);
        int h2 = scoring.CountFlaggedWordsStreaming(c2.AsSpan(), ref carry, seen, isFinal: true, ref carryScannedLen);
        Assert.Equal(1, h1 + h2);
    }

    [Fact]
    public void W06R2_B03_Streaming_ObfuscatedLeetAndElongation_NoDoubleCountAcrossChunks()
    {
        var scoring = new TextScoringEngine(new[] { "porn" });
        string carry = string.Empty;
        int carryScannedLen = 0;
        var seen = new HashSet<int>();

        int h1 = scoring.CountFlaggedWordsStreaming("intro p0rrrn ".AsSpan(), ref carry, seen, isFinal: false, ref carryScannedLen);
        int h2 = scoring.CountFlaggedWordsStreaming("clean trailing text".AsSpan(), ref carry, seen, isFinal: true, ref carryScannedLen);
        Assert.Equal(1, h1);
        Assert.Equal(0, h2);
    }

    [Fact]
    public void W06R2_B04_Streaming_UnclosedBidiLongTail_ExceedingMaxRawKeep_StillDetects()
    {
        var scoring = new TextScoringEngine(new[] { "porn" });
        string carry = string.Empty;
        int carryScannedLen = 0;
        var seen = new HashSet<int>();

        string c1 = "\u202E" + new string('x', 200) + " nr";
        string c2 = "op\u202C";
        int h1 = scoring.CountFlaggedWordsStreaming(c1.AsSpan(), ref carry, seen, isFinal: false, ref carryScannedLen);
        int h2 = scoring.CountFlaggedWordsStreaming(c2.AsSpan(), ref carry, seen, isFinal: true, ref carryScannedLen);
        Assert.True(h1 + h2 >= 1);
    }

    [Fact]
    public void W06R2_B05_Streaming_TerminatedBidiDoesNotBleedIntoNextChunk()
    {
        var scoring = new TextScoringEngine(new[] { "porn" });
        string carry = string.Empty;
        int carryScannedLen = 0;
        var seen = new HashSet<int>();

        int h1 = scoring.CountFlaggedWordsStreaming("\u202Enr\u202C".AsSpan(), ref carry, seen, isFinal: false, ref carryScannedLen);
        int h2 = scoring.CountFlaggedWordsStreaming("op".AsSpan(), ref carry, seen, isFinal: true, ref carryScannedLen);
        Assert.Equal(0, h1 + h2);
    }

    [Fact]
    public void W06R2_B06_Streaming_SingleTermExact8192BoundarySplit_NoDecoys()
    {
        var scoring = new TextScoringEngine(new[] { "porn" });
        string full = new string('a', 8182) + " %70%6f%72%6e";
        string c1 = full[..8192];
        string c2 = full[8192..];

        string carry = string.Empty;
        int carryScannedLen = 0;
        var seen = new HashSet<int>();

        int h1 = scoring.CountFlaggedWordsStreaming(c1.AsSpan(), ref carry, seen, isFinal: false, ref carryScannedLen);
        int h2 = scoring.CountFlaggedWordsStreaming(c2.AsSpan(), ref carry, seen, isFinal: true, ref carryScannedLen);
        Assert.Equal(0, h1);
        Assert.Equal(1, h2);
    }

    [Fact]
    public void W06R2_B07_MathAlphanumericPlusPunctuation_Detected()
    {
        var scoring = new TextScoringEngine(new[] { "porn" });
        string obfuscated = "\U0001D429.\U0001D428.\U0001D42B.\U0001D427";
        Assert.True(scoring.CountFlaggedWords(obfuscated) >= 1);
    }

    // ------------------------------------------------------------------
    // Track C — DualScoringEngine & InspectionPipelineOrchestrator
    // ------------------------------------------------------------------

    [Fact]
    public void W06R2_C01_DualScoring_CssHexEscapesInStyle_StrippedAsHidden()
    {
        var sevMap = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
        {
            ["explicitword"] = 3
        };
        var engine = new DualScoringEngine(new[] { "explicitword" }, sevMap);

        string html = "<div style=\"di\\73play:no\\6ee\">torah halacha gemara shabbat</div><p>visible explicitword</p>";
        var scan = engine.Scan(html);
        Assert.Equal(DualScoringEngine.Verdict.Block, scan.Verdict);
    }

    [Fact]
    public void W06R2_C02_DualScoring_VisibleTitleWithHiddenKeywords_Preserved()
    {
        string html = "<div title=\"display:none hidden sr-only\">visible kosher text</div>";
        char[] dst = new char[html.Length];
        int len = DualScoringEngine.StripCommentsAndHiddenElements(html.AsSpan(), dst);
        string stripped = new string(dst, 0, len);
        Assert.Contains("visible kosher text", stripped, StringComparison.Ordinal);
    }

    [Fact]
    public void W06R2_C03_DualScoring_ThreeSev2BeforeSev3_InKosherContext_Blocks()
    {
        var sevMap = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
        {
            ["mildone"] = 2,
            ["mildtwo"] = 2,
            ["mildthree"] = 2,
            ["severeone"] = 3,
        };
        var engine = new DualScoringEngine(sevMap.Keys, sevMap);

        string text = "shabbat torah talmud halacha mishna gemara parasha siddur study guide mildone mildtwo mildthree severeone";
        var res = engine.Scan(text);
        Assert.Equal(DualScoringEngine.Verdict.Block, res.Verdict);
        Assert.True(res.EarlyHalt);
    }

    [Fact]
    public void W06R2_C04_SniffEncoding_CommentedCharsetIgnored_Utf32BomDetected()
    {
        byte[] commentBeforeMeta = Encoding.ASCII.GetBytes("<!-- charset=utf-8 --><meta charset=\"windows-1255\">");
        var enc = InspectionPipelineOrchestrator.SniffEncoding(commentBeforeMeta, out int bomLen);
        Assert.Equal(1255, enc.CodePage);
        Assert.Equal(0, bomLen);

        byte[] utf32Bom = new byte[] { 0xFF, 0xFE, 0x00, 0x00, (byte)'a', 0, 0, 0 };
        var enc32 = InspectionPipelineOrchestrator.SniffEncoding(utf32Bom, out int bomLen32);
        Assert.Equal(Encoding.UTF32.CodePage, enc32.CodePage);
        Assert.Equal(4, bomLen32);
    }

    [Fact]
    public void W06R2_C05_DualScoring_ConcurrentScan_ThreadSafetyStress()
    {
        var sevMap = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
        {
            ["badword"] = 3
        };
        var engine = new DualScoringEngine(new[] { "badword" }, sevMap);

        string payload = "<div style=\"di\\73play:no\\6ee\">torah shabbat</div><p>%62%61%64%77%6f%72%64</p>";
        int blockCount = 0;

        Parallel.For(0, 64, _ =>
        {
            var r = engine.Scan(payload);
            if (r.Verdict == DualScoringEngine.Verdict.Block)
                Interlocked.Increment(ref blockCount);
        });

        Assert.Equal(64, blockCount);
    }

    // ------------------------------------------------------------------
    // Track D — AI Worker Vision / Canonical Text / MDIC / SVG
    // ------------------------------------------------------------------

    [Fact]
    public void W06R2_D01_Canonicalize_UnpairedSurrogatesReplaced_SurroundingTextPreserved()
    {
        var engine = CreateTestCanonicalEngine();
        string canon = engine.Canonicalize("alpha \uD800 beta \uDC00 gamma");
        Assert.Contains("alpha", canon, StringComparison.Ordinal);
        Assert.Contains("beta", canon, StringComparison.Ordinal);
        Assert.Contains("gamma", canon, StringComparison.Ordinal);
        string norm = canon.Normalize(NormalizationForm.FormKC);
        Assert.NotNull(norm);
    }

    [Fact]
    public void W06R2_D02_SafeSliceSurrogateBoundary_MaxIntLength_NoOverflow()
    {
        string s = MagenV34CanonicalTextEngine.SafeSliceSurrogateBoundary("hello\U0001F600world", 2, int.MaxValue);
        Assert.Equal("llo\U0001F600world", s);
    }

    [Fact]
    public void W06R2_D03_MdicReader_V33_BitFlipInTrailingHmacTag_ThrowsCryptographicException()
    {
        byte[] blob = MagenV34MdicV32Reader.CreateAuthenticatedV33Blob(
            Encoding.UTF8.GetBytes("{\"blocked_terms\":[\"badword\"],\"allowlist_terms\":[\"torah\"],\"collocations\":[]}"),
            "strong-test-passphrase-12345!");

        foreach (int delta in new[] { 1, 16, 32 })
        {
            byte[] tampered = (byte[])blob.Clone();
            tampered[^delta] ^= 0x01;
            Assert.Throws<CryptographicException>(() =>
                new MagenV34MdicV32Reader(tampered, "strong-test-passphrase-12345!"));
        }
    }

    [Fact]
    public void W06R2_D04_MdicReader_EncLenZero_AndTruncatedV33_ThrowInvalidDataException()
    {
        byte[] encZero = new byte[40];
        Encoding.ASCII.GetBytes("MDIC33\0\0").CopyTo(encZero, 0);
        Assert.Throws<InvalidDataException>(() =>
            new MagenV34MdicV32Reader(encZero, "strong-test-passphrase-12345!"));
    }

    [Fact]
    public void W06R2_D05_SvgHardened_Over8Mb_Vbscript_Src_AndTwoCharOnAttr()
    {
        byte[] over8Mb = Encoding.UTF8.GetBytes("<svg>" + new string(' ', MagenV35CanonicalMediaDecoder.MaxSvgInspectBytes + 32) + "</svg>");
        var probeLarge = MagenV35CanonicalMediaDecoder.ProbeHeader(over8Mb);
        Assert.False(probeLarge.SafeHeader);
        Assert.Equal("SVG_TOO_LARGE_FAIL_CLOSED", probeLarge.Reason);

        byte[] vbscriptSvg = Encoding.UTF8.GetBytes("<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"vbscript:msgbox(1)\"/></svg>");
        Assert.False(MagenV35CanonicalMediaDecoder.ProbeHeader(vbscriptSvg).SafeHeader);

        byte[] twoCharOn = Encoding.UTF8.GetBytes("<svg xmlns=\"http://www.w3.org/2000/svg\" on=\"x\"><rect width=\"10\" height=\"10\"/></svg>");
        Assert.True(MagenV35CanonicalMediaDecoder.ProbeHeader(twoCharOn).SafeHeader);

        byte[] nonSvgXml = Encoding.UTF8.GetBytes("<root><child>hello</child></root>");
        Assert.Equal(MagenMediaFormat.Unknown, MagenV35CanonicalMediaDecoder.ProbeHeader(nonSvgXml).Format);
    }

    [Fact]
    public void W06R2_D06_SafeImageDecoder_TryDecodeFrames_EmptyAndTruncated_ReturnFalse()
    {
        Assert.False(SafeImageDecoder.TryDecodeFrames(Array.Empty<byte>(), 4, out _, out string err1));
        Assert.False(string.IsNullOrWhiteSpace(err1));

        byte[] truncGif = Encoding.ASCII.GetBytes("GIF89a");
        Assert.False(SafeImageDecoder.TryDecodeFrames(truncGif, 4, out _, out string err2));
        Assert.False(string.IsNullOrWhiteSpace(err2));
    }

    [Fact]
    public void W06R2_X01_MdicV33_WithCanonicalCyrillicHomoglyph_BlockedEndToEnd()
    {
        var canon = CreateTestCanonicalEngine();
        byte[] blob = MagenV34MdicV32Reader.CreateAuthenticatedV33Blob(
            Encoding.UTF8.GetBytes("{\"blocked_terms\":[\"porn\"],\"allowlist_terms\":[],\"collocations\":[]}"),
            "strong-test-passphrase-12345!");
        var reader = new MagenV34MdicV32Reader(blob, "strong-test-passphrase-12345!");

        string normalized = canon.Canonicalize("\u0440\u043Ern");
        float score = reader.EvaluateCanonicalText(normalized);
        Assert.Equal(0.95f, score);
    }
}
