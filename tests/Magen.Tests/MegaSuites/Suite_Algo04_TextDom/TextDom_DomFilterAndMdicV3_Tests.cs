using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.MegaSuites.Suite_Algo04_TextDom;

public sealed class TextDom_DomFilterAndMdicV3_Tests
{
    private sealed class InMemoryBlockCache : IDomBlockFingerprintCache
    {
        private readonly Dictionary<ulong, ActionDirective> _map = new();

        public ulong ComputeBlockFingerprint(ReadOnlySpan<char> blockText)
        {
            ulong h = 14695981039346656037UL;
            for (int i = 0; i < blockText.Length; i++)
            {
                h ^= blockText[i];
                h *= 1099511628211UL;
            }
            return h == 0UL ? 1UL : h;
        }

        public bool TryGetVerdict(ulong blockFingerprint, byte activeIntensity, out ActionDirective directive)
            => _map.TryGetValue(blockFingerprint, out directive);

        public void RecordVerdict(ulong blockFingerprint, ActionDirective directive, byte intensityBucket, TimeSpan? ttl = null)
            => _map[blockFingerprint] = directive;
    }

    private static DomElementPolicy CreateStrictBlurPolicy() => new(
        ImageAction: DomElementAction.BlurCss,
        VideoAction: DomElementAction.BlurCss,
        VideoIframeAction: DomElementAction.PlaceholderReplace,
        SvgAction: DomElementAction.BlurCss,
        CanvasAction: DomElementAction.BlurCss,
        CssBackgroundImageAction: DomElementAction.PlaceholderReplace,
        BlurRadiusPx: 18,
        StripLazyImageAttributes: true,
        NeutralizeVideoAutoplay: true,
        WhitelistOnlyMedia: false);

    [Fact]
    [Trait("TestId", "TXT-081")]
    public void TXT_081_DomFilter_UnclosedObjectTags_LinearTimeViaUnclosedTagMask()
    {
        var filter = new DomTreeSurgicalFilter();
        var sb = new StringBuilder();
        for (int i = 0; i < 2000; i++)
            sb.Append("<object data=\"x.swf\">");
        string html = sb.ToString();

        var sw = Stopwatch.StartNew();
        var res = filter.FilterHtml(html, CreateStrictBlurPolicy());
        sw.Stop();

        Assert.Equal(2000, res.ElementsInspected);
        Assert.Equal(2000, res.ElementsBlurred);
        Assert.True(sw.ElapsedMilliseconds < 1500, $"Expected O(N) < 1500ms, took {sw.ElapsedMilliseconds}ms");
    }

    [Fact]
    [Trait("TestId", "TXT-082")]
    public void TXT_082_DomFilter_ExtractUnseenBlocks_UnclosedDivAndP_LinearTimeViaMask()
    {
        var cache = new InMemoryBlockCache();
        var filter = new DomTreeSurgicalFilter(cache);
        var sb = new StringBuilder();
        for (int i = 0; i < 2000; i++)
            sb.Append("<div><p>unclosed block content ");
        string html = sb.ToString();

        var sw = Stopwatch.StartNew();
        string extracted = filter.ExtractUnseenBlocksForScoring(html, 50, out _, out _, out _);
        sw.Stop();

        Assert.NotNull(extracted);
        Assert.True(sw.ElapsedMilliseconds < 1500, $"Expected O(N) < 1500ms, took {sw.ElapsedMilliseconds}ms");
    }

    [Fact]
    [Trait("TestId", "TXT-083")]
    public void TXT_083_DomFilter_ClosingPreTagDoesNotCloseParagraph()
    {
        var cache = new InMemoryBlockCache();
        var filter = new DomTreeSurgicalFilter(cache);
        string html = "<p>Paragraph start with long enough content <pre>code snippet here</pre> and trailing paragraph words after pre.</p>";

        string extracted = filter.ExtractUnseenBlocksForScoring(html, 50, out _, out _, out var fps);
        Assert.Contains("trailing paragraph words after pre", extracted);
        Assert.Single(fps);
    }

    [Fact]
    [Trait("TestId", "TXT-084")]
    public void TXT_084_DomFilter_InputTypeTextNamedImageTitle_NotFiltered()
    {
        var filter = new DomTreeSurgicalFilter();
        string html = "<form><input type=\"text\" name=\"image_title\" value=\"hello\"></form>";
        var res = filter.FilterHtml(html, CreateStrictBlurPolicy());

        Assert.Equal(0, res.ElementsInspected);
        Assert.Equal(0, res.ElementsBlurred);
        Assert.Contains("name=\"image_title\"", res.Html);
        Assert.DoesNotContain("data-magen-filtered", res.Html);
    }

    [Fact]
    [Trait("TestId", "TXT-085")]
    public void TXT_085_DomFilter_InputTypeImage_IsFiltered()
    {
        var filter = new DomTreeSurgicalFilter();
        string html = "<form><input type=\"image\" src=\"submit.png\" alt=\"go\"></form>";
        var res = filter.FilterHtml(html, CreateStrictBlurPolicy());

        Assert.Equal(1, res.ElementsInspected);
        Assert.Equal(1, res.ElementsBlurred);
        Assert.Contains("data-magen-filtered=\"1\"", res.Html);
    }

    [Fact]
    [Trait("TestId", "TXT-086")]
    public void TXT_086_DomFilter_ExtractSpaJsonStrings_DecodesUnicodeEscapes()
    {
        var sb = new StringBuilder();
        string script = "<script type=\"application/json\">{\"title\":\"\\u05E4\\u05D5\\u05E8\\u05E0\\u05D5 \\u05D7\\u05D9\\u05E0\\u05DD\"}</script>";
        DomTreeSurgicalFilter.ExtractSpaJsonStrings(script.AsSpan(), sb);

        string extracted = sb.ToString();
        Assert.Contains("פורנו חינם", extracted);
    }

    [Fact]
    [Trait("TestId", "TXT-087")]
    public void TXT_087_DomFilter_ExtractUnseenBlocks_NextJsFlightPushPayload_Extracted()
    {
        var cache = new InMemoryBlockCache();
        var filter = new DomTreeSurgicalFilter(cache);
        string html = "<script>self.__next_f.push([1,\"Welcome to Next.js streaming payload with \\u05E9\\u05DC\\u05D5\\u05DD\"])</script>";

        string extracted = filter.ExtractUnseenBlocksForScoring(html, 50, out _, out _, out _);
        Assert.Contains("Next.js streaming payload", extracted);
        Assert.Contains("שלום", extracted);
    }

    [Fact]
    [Trait("TestId", "TXT-088")]
    public void TXT_088_DomFilter_RewriteCspHeaderForNonce_AddsNonceAndStripsReportDirectives()
    {
        string csp = "default-src 'self'; style-src 'self'; report-uri https://evil.test/csp; report-to grp1";
        string rewritten = DomTreeSurgicalFilter.RewriteCspHeaderForNonce(csp, "abc123nonce");

        Assert.Contains("'nonce-abc123nonce'", rewritten);
        Assert.DoesNotContain("report-uri", rewritten, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("report-to", rewritten, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    [Trait("TestId", "TXT-089")]
    public void TXT_089_DomFilter_StyleBlockDataImageUrl_Sanitized()
    {
        var filter = new DomTreeSurgicalFilter();
        string html = "<style>.hero { background-image: url(data:image/png;base64,AAAA); }</style>";
        var res = filter.FilterHtml(html, CreateStrictBlurPolicy());

        Assert.Equal(1, res.CssBackgroundsFiltered);
        Assert.Contains("about:blank", res.Html);
        Assert.DoesNotContain("data:image/png", res.Html);
    }

    [Fact]
    [Trait("TestId", "TXT-090")]
    public void TXT_090_DomFilter_InlineCssBackgroundUrl_ReplacedWithNone()
    {
        var filter = new DomTreeSurgicalFilter();
        string html = "<div style=\"color:red; background-image: url('https://cdn.test/img.jpg');\">hi</div>";
        var res = filter.FilterHtml(html, CreateStrictBlurPolicy());

        Assert.Equal(1, res.CssBackgroundsFiltered);
        Assert.Equal(1, res.ElementsReplaced);
        Assert.Contains("background-image: none;", res.Html);
    }

    [Fact]
    [Trait("TestId", "TXT-091")]
    public void TXT_091_DomFilter_VideoIframeReplacedAndNonVideoAllowed()
    {
        var filter = new DomTreeSurgicalFilter();
        string html = "<iframe src=\"https://www.youtube.com/embed/abc\"></iframe><iframe src=\"https://docs.example.org/embed\"></iframe>";
        var res = filter.FilterHtml(html, CreateStrictBlurPolicy(), appliedIntensity: 50.0);

        Assert.Equal(1, res.ElementsInspected);
        Assert.Equal(1, res.ElementsReplaced);
        Assert.Contains("magen-placeholder", res.Html);
        Assert.Contains("https://docs.example.org/embed", res.Html);
    }

    [Fact]
    [Trait("TestId", "TXT-092")]
    public void TXT_092_DomFilter_BlockFingerprintCache_SkipsCleanAndFlagsBlocked()
    {
        var cache = new InMemoryBlockCache();
        var filter = new DomTreeSurgicalFilter(cache);
        string block = "<article>This is a recurring long article block used for L0.5 fingerprinting cache validation tests.</article>";

        string first = filter.ExtractUnseenBlocksForScoring(block, 50, out int skipped1, out bool blocked1, out var fps1);
        Assert.Equal(0, skipped1);
        Assert.False(blocked1);
        Assert.Single(fps1);
        Assert.Contains("recurring long article", first);

        filter.RecordBlockFingerprints(fps1, ActionDirective.Allow, 50);
        string second = filter.ExtractUnseenBlocksForScoring(block, 50, out int skipped2, out bool blocked2, out var fps2);
        Assert.Equal(1, skipped2);
        Assert.False(blocked2);
        Assert.Empty(fps2);

        filter.RecordBlockFingerprints(fps1, ActionDirective.BlockConnection, 50);
        _ = filter.ExtractUnseenBlocksForScoring(block, 50, out _, out bool blocked3, out _);
        Assert.True(blocked3);
    }

    [Fact]
    [Trait("TestId", "TXT-093")]
    public void TXT_093_DomFilter_ScrubBlockedElementInnerHtml_ProducesSafeEmptyShell()
    {
        string scrubbed = DomTreeSurgicalFilter.ScrubBlockedElementInnerHtml("section", "Blocked");
        Assert.Equal("<section class=\"magen-scrubbed\" data-magen-filtered=\"1\" data-magen-action=\"scrub\" aria-label=\"Blocked\"></section>", scrubbed);
    }

    [Fact]
    [Trait("TestId", "TXT-094")]
    public void TXT_094_BinaryDictionary_MdicV1_CompileAndOpenRoundTrip()
    {
        string path = Path.Combine(Path.GetTempPath(), $"magen_v1_{Guid.NewGuid():N}.mdic");
        try
        {
            BinaryDictionary.Compile(path, new[] { "porn", "פורנו", "sexy" });
            using var dict = BinaryDictionary.Open(path);
            Assert.Equal(1, dict.FormatVersion);
            Assert.Equal(3, dict.Count);
            Assert.Contains("פורנו", dict.Terms);
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    [Fact]
    [Trait("TestId", "TXT-095")]
    public void TXT_095_BinaryDictionary_MdicV2_CompileAndOpenWithObfuscationAndAllowlist()
    {
        string path = Path.Combine(Path.GetTempPath(), $"magen_v2_{Guid.NewGuid():N}.mdic");
        try
        {
            var entries = new[]
            {
                new BinaryDictionary.DictionaryEntry("porn", Severity: 3, ScriptAndFlags: 0x11),
                new BinaryDictionary.DictionaryEntry("mildterm", Severity: 1, ScriptAndFlags: 0x11),
                new BinaryDictionary.DictionaryEntry("scunthorpe", Severity: 0, ScriptAndFlags: 0x11)
            };
            BinaryDictionary.CompileV2(path, entries, obfuscate: true);

            // Obfuscated file must not contain plaintext "porn"
            byte[] raw = File.ReadAllBytes(path);
            Assert.DoesNotContain("porn", Encoding.ASCII.GetString(raw), StringComparison.OrdinalIgnoreCase);

            using var dict = BinaryDictionary.Open(path);
            Assert.Equal(2, dict.FormatVersion);
            Assert.Equal(2, dict.Count);
            Assert.Contains("scunthorpe", dict.AllowlistTerms);
            Assert.Equal(3, dict.SeverityByTerm["porn"]);
            Assert.Equal(1, dict.SeverityByTerm["mildterm"]);
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    [Fact]
    [Trait("TestId", "TXT-096")]
    public void TXT_096_BinaryDictionary_MdicV3_CompileAndOpenRoundTrip()
    {
        string path = Path.Combine(Path.GetTempPath(), $"magen_v3_{Guid.NewGuid():N}.mdic");
        try
        {
            var entries = new[]
            {
                new BinaryDictionary.DictionaryEntry("פורנו", Severity: 3, ScriptAndFlags: 0x32), // Hebrew(2) | WholeWordOnly(0x10) | PrefixAllowed(0x20)
                new BinaryDictionary.DictionaryEntry("שד", Severity: 2, ScriptAndFlags: 0x12),    // Hebrew(2) | WholeWordOnly(0x10)
                new BinaryDictionary.DictionaryEntry("סרטן השד", Severity: 0, ScriptAndFlags: 0x12)
            };
            BinaryDictionary.CompileV3(path, entries, obfuscate: true);

            using var dict = BinaryDictionary.Open(path);
            Assert.Equal(3, dict.FormatVersion);
            Assert.Equal(2, dict.Count);
            Assert.Single(dict.AllowlistTerms);
            Assert.Equal(3, dict.SeverityByTerm["פורנו"]);
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    [Fact]
    [Trait("TestId", "TXT-097")]
    public void TXT_097_BinaryDictionary_PreservesWholeWordOnlyAndPrefixAllowedFlags()
    {
        string path = Path.Combine(Path.GetTempPath(), $"magen_flags_{Guid.NewGuid():N}.mdic");
        try
        {
            var entries = new[]
            {
                new BinaryDictionary.DictionaryEntry("פורנו", Severity: 3, ScriptAndFlags: 0x32),
                new BinaryDictionary.DictionaryEntry("butt", Severity: 2, ScriptAndFlags: 0x11)
            };
            BinaryDictionary.CompileV3(path, entries, obfuscate: true);

            using var dict = BinaryDictionary.Open(path);
            var heb = dict.EntriesByTerm["פורנו"];
            Assert.Equal(2, heb.Script);
            Assert.True(heb.WholeWordOnly);
            Assert.True(heb.PrefixAllowed);

            var lat = dict.EntriesByTerm["butt"];
            Assert.Equal(1, lat.Script);
            Assert.True(lat.WholeWordOnly);
            Assert.False(lat.PrefixAllowed);
            Assert.Equal((byte)0x32, dict.FlagsByTerm["פורנו"]);
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    [Fact]
    [Trait("TestId", "TXT-098")]
    public void TXT_098_BinaryDictionary_DedupRule_AllowlistZeroWinsOverThree_AndMaxWinsAmongFlagged()
    {
        string path = Path.Combine(Path.GetTempPath(), $"magen_dedup_{Guid.NewGuid():N}.mdic");
        try
        {
            var entries = new[]
            {
                // Duplicate with Severity 0 and 3 -> Allowlist (0) MUST win
                new BinaryDictionary.DictionaryEntry("medterm", Severity: 3, ScriptAndFlags: 0x11),
                new BinaryDictionary.DictionaryEntry("medterm", Severity: 0, ScriptAndFlags: 0x11),
                // Duplicate with Severity 1, 2, 3 -> Max (3) MUST win
                new BinaryDictionary.DictionaryEntry("badterm", Severity: 1, ScriptAndFlags: 0x11),
                new BinaryDictionary.DictionaryEntry("badterm", Severity: 3, ScriptAndFlags: 0x21),
                new BinaryDictionary.DictionaryEntry("badterm", Severity: 2, ScriptAndFlags: 0x11)
            };
            BinaryDictionary.CompileV2(path, entries, obfuscate: true);

            using var dict = BinaryDictionary.Open(path);
            Assert.Contains("medterm", dict.AllowlistTerms);
            Assert.False(dict.SeverityByTerm.ContainsKey("medterm"));
            Assert.Equal(3, dict.SeverityByTerm["badterm"]);
            Assert.True(dict.EntriesByTerm["badterm"].PrefixAllowed);
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    [Fact]
    [Trait("TestId", "TXT-099")]
    public void TXT_099_BinaryDictionary_UnsignedV3RejectedWhenSignatureRequired()
    {
        string path = Path.Combine(Path.GetTempPath(), $"magen_unsig_{Guid.NewGuid():N}.mdic");
        try
        {
            BinaryDictionary.CompileV3(
                path,
                new[] { new BinaryDictionary.DictionaryEntry("porn", 3, 0x11) },
                obfuscate: true,
                ed25519Signer: null);

            Assert.Throws<InvalidDataException>(() => BinaryDictionary.Open(path, requireSignatureForV2: true));
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    [Fact]
    [Trait("TestId", "TXT-100")]
    public void TXT_100_BinaryDictionary_BadMagicAndUnsupportedVersionRejected()
    {
        string path = Path.Combine(Path.GetTempPath(), $"magen_bad_{Guid.NewGuid():N}.mdic");
        try
        {
            File.WriteAllBytes(path, new byte[24]); // zero magic
            Assert.Throws<InvalidDataException>(() => BinaryDictionary.Open(path));

            // Valid magic "MDIC" (LE) + unsupported version 99
            byte[] badVer = new byte[24];
            System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(badVer.AsSpan(0, 4), BinaryDictionary.MagicValue);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(badVer.AsSpan(4, 2), 99);
            File.WriteAllBytes(path, badVer);
            Assert.Throws<InvalidDataException>(() => BinaryDictionary.Open(path));
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }
}
