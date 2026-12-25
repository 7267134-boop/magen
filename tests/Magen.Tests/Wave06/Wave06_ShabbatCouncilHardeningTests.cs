extern alias aiworker;

namespace Magen.Tests.Wave06;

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
using CanonicalMediaDecoder = aiworker::Magen.AI.Worker.MagenV35CanonicalMediaDecoder;
using CanonicalTextEngine = aiworker::Magen.AI.Worker.MagenV34CanonicalTextEngine;
using MagenMediaFormat = aiworker::Magen.AI.Worker.MagenMediaFormat;
using MdicV32Reader = aiworker::Magen.AI.Worker.MagenV34MdicV32Reader;
using SafeImageDecoder = aiworker::Magen.AI.Worker.SafeImageDecoder;

/// <summary>
/// Wave 06 (SCR-20261222-06) Shabbat Council Cross-Track Red-Team Hardening &amp; Parametric Matrix Suite.
/// Exhaustively stress-tests every Wave 06 bug fix (CRIT-15, HIGH-44..47, HIGH-60..68) across
/// adversarial matrices, chunk-split boundaries, multi-tier DOM policies, and crypto/XML edge cases.
/// </summary>
public sealed class Wave06_ShabbatCouncilHardeningTests
{
    static Wave06_ShabbatCouncilHardeningTests()
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
    }

    public static IEnumerable<object[]> AllSevenHalachicIntensities()
    {
        for (int i = 0; i <= 100; i += 5)
            yield return new object[] { i };
    }

    [Theory]
    [MemberData(nameof(AllSevenHalachicIntensities))]
    public void W06SC_001_DomFilter_AllIntensities_NoCrashAndConsistentCounters(int intensity)
    {
        var filter = new DomTreeSurgicalFilter();
        var snap = UnifiedPolicySnapshot.Create(intensity);
        string html =
            "<html><head><meta http-equiv='Content-Security-Policy' content='default-src \"none\"'></head>" +
            "<body><img src=\"a.jpg\" data-src=\"lazy.jpg\"><video src=\"v.mp4\" autoplay><svg><circle r='1'/></svg>" +
            "<iframe src=\"https://youtube.com./embed/1\"></iframe>" +
            "<div style=\"background-image:\\75 rl(https://cdn.test/bg.jpg)\"></div>" +
            "<object data=\"o.swf\"></object><embed src=\"e.swf\"></body></html>";

        var res = filter.FilterHtmlWithCsp(html, snap, out string nonce);
        Assert.False(string.IsNullOrWhiteSpace(nonce));
        Assert.True(res.ElementsInspected >= 0);
        Assert.DoesNotContain("content='default-src", res.Html);
    }

    public static IEnumerable<object[]> XssScrubPayloads()
    {
        string[] tags = { "div", "span", "p", "script", "iframe", "svg", "div onload=1", "img/onerror=1", "123", "", "a<b>c", "object", "embed", "style", "meta", "base", "template", "textarea", "title", "math" };
        string[] reasons = { "Filtered", "\" onclick=\"alert(1)", "<script>x</script>", "'><svg/onload=1>", "A & B < C > D" };
        foreach (var t in tags)
            foreach (var r in reasons)
                yield return new object[] { t, r };
    }

    [Theory]
    [MemberData(nameof(XssScrubPayloads))]
    public void W06SC_002_ScrubBlockedElement_100Matrix_NeverEmitsRawExecutableHtml(string tag, string reason)
    {
        string html = DomTreeSurgicalFilter.ScrubBlockedElementInnerHtml(tag, reason);
        Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<iframe", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<svg", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<object", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<embed", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("onclick=\"alert(1)\"", html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("data-magen-filtered=\"1\"", html);
    }

    public static IEnumerable<object[]> StreamingChunkSplitIndices()
    {
        string[] payloads =
        {
            "clean prefix %70%6f%72%6e clean suffix",
            "clean prefix \\u0070\\u006f\\u0072\\u006e clean suffix",
            "clean prefix \u202Enrop\u202C clean suffix",
            "clean prefix \u2067nrop clean suffix",
            "clean prefix p0rrrn clean suffix",
        };
        int[] splits = { 10, 12, 13, 14, 15, 16, 17, 18, 19, 20, 22, 25 };
        foreach (var p in payloads)
            foreach (var s in splits)
                if (s < p.Length)
                    yield return new object[] { p, s };
    }

    [Theory]
    [MemberData(nameof(StreamingChunkSplitIndices))]
    public void W06SC_003_StreamingText_EveryByteSplitPositionDetectsObfuscatedTerm(string payload, int splitAt)
    {
        var engine = new TextScoringEngine(new[] { "porn" });
        string c1 = payload.Substring(0, splitAt);
        string c2 = payload.Substring(splitAt);
        string carry = string.Empty;
        var seen = new HashSet<int>();
        int carryScanned = 0;

        int h1 = engine.CountFlaggedWordsStreaming(c1.AsSpan(), ref carry, seen, isFinal: false, ref carryScanned);
        int h2 = engine.CountFlaggedWordsStreaming(c2.AsSpan(), ref carry, seen, isFinal: true, ref carryScanned);

        Assert.True(h1 + h2 >= 1, $"Missed 'porn' when split at {splitAt}: '{c1}' | '{c2}'");
    }

    public static IEnumerable<object[]> CspPolicyMatrix()
    {
        yield return new object[] { "default-src 'none'", true, true, false };
        yield return new object[] { "default-src 'none'; script-src 'self'", true, true, true };
        yield return new object[] { "default-src 'self'; style-src 'self'", true, true, true };
        yield return new object[] { "default-src 'self'; style-src 'unsafe-inline'", true, false, true };
        yield return new object[] { "style-src-elem 'unsafe-inline'", true, false, false };
        yield return new object[] { "default-src 'unsafe-inline'", true, false, false };
        yield return new object[] { "default-src 'none'; style-src 'none'", true, true, false };
        yield return new object[] { "default-src 'none'; style-src 'self'; report-uri /csp", false, false, true };
        yield return new object[] { "style-src 'self'; report-to ep1", false, false, true };
        yield return new object[] { "style-src 'unsafe-inline' 'nonce-orig'", true, true, false };
        yield return new object[] { "style-src 'unsafe-inline' 'sha256-abc'", true, true, false };
        yield return new object[] { "default-src https://a.test", true, true, false };
        yield return new object[] { "default-src https://a.test; img-src data:", true, true, false };
        yield return new object[] { "style-src-attr 'unsafe-inline'; default-src 'none'", true, true, false };
        yield return new object[] { "default-src 'none'; report-uri https://x.test; report-to g", true, true, false };
    }

    [Theory]
    [MemberData(nameof(CspPolicyMatrix))]
    public void W06SC_004_RewriteCspMatrix_ExactInvariants(
        string csp, bool cssInjected, bool expectNonce, bool expectSelfPresent)
    {
        const string nonce = "W06Nonce_1234";
        string rewritten = DomTreeSurgicalFilter.RewriteCspHeaderForNonce(csp, nonce, cssInjected);
        Assert.DoesNotContain("report-uri", rewritten, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("report-to", rewritten, StringComparison.OrdinalIgnoreCase);
        if (expectNonce)
            Assert.Contains($"'nonce-{nonce}'", rewritten);
        else
            Assert.DoesNotContain($"'nonce-{nonce}'", rewritten);

        if (!expectSelfPresent)
            Assert.DoesNotContain("'self'", rewritten);
    }

    public static IEnumerable<object[]> CssObfuscationMatrix()
    {
        string[] props = { "background", "background-image", "mask", "mask-image", "-webkit-mask-image", "border-image", "content", "list-style-image" };
        string[] forms =
        {
            "url(https://evil.test/1.jpg)",
            "\\75 rl(https://evil.test/2.jpg)",
            "\\75\\72\\6c(https://evil.test/3.jpg)",
            "u/*x*/rl(https://evil.test/4.jpg)",
            "&#117;rl(https://evil.test/5.jpg)",
            "image-set(url(https://evil.test/6.jpg) 1x)"
        };
        foreach (var p in props)
            foreach (var f in forms)
                yield return new object[] { p, f };
    }

    [Theory]
    [MemberData(nameof(CssObfuscationMatrix))]
    public void W06SC_005_InlineCssObfuscation_48Matrix_AllNeutralized(string prop, string val)
    {
        var filter = new DomTreeSurgicalFilter();
        var pol = new DomElementPolicy(
            DomElementAction.Allow, DomElementAction.Allow, DomElementAction.Allow,
            DomElementAction.Allow, DomElementAction.Allow, DomElementAction.PlaceholderReplace,
            18, false, false, false);
        string html = $"<div style=\"{prop}: {val}\"></div>";
        var res = filter.FilterHtml(html, pol);
        Assert.Equal(1, res.CssBackgroundsFiltered);
        Assert.DoesNotContain("evil.test", res.Html);
    }

    public static IEnumerable<object[]> AnimationChainMatrix()
    {
        for (int len = 1; len <= 32; len++)
            yield return new object[] { len };
    }

    [Theory]
    [MemberData(nameof(AnimationChainMatrix))]
    public void W06SC_006_AnimationCompositingChain_Lengths1To32_ExactOrder(int chainLen)
    {
        int[] req = new int[chainLen];
        req[0] = -1;
        for (int i = 1; i < chainLen; i++) req[i] = i - 1;

        Assert.True(SafeImageDecoder.TryBuildCompositingChain(req, chainLen - 1, 256, out var chain, out _));
        Assert.Equal(chainLen, chain.Length);
        for (int i = 0; i < chainLen; i++) Assert.Equal(i, chain[i]);
    }

    public static IEnumerable<object[]> SurrogateBoundaryPositions()
    {
        for (int pos = 0; pos <= 20; pos++)
            yield return new object[] { pos };
    }

    [Theory]
    [MemberData(nameof(SurrogateBoundaryPositions))]
    public void W06SC_007_SafeSliceSurrogateBoundary_NeverProducesLoneSurrogate(int cut)
    {
        string s = "a\U0001F600b\U0001D429c\U0001F680d\U0001D5FDe\U0001F4A9f";
        if (cut > s.Length) cut = s.Length;
        string left = CanonicalTextEngine.SafeSliceSurrogateBoundary(s, 0, cut);
        string right = CanonicalTextEngine.SafeSliceSurrogateBoundary(s, cut, s.Length - cut);

        // Neither slice may contain an unpaired surrogate (FormKC succeeds without throwing!)
        Assert.NotNull(left.Normalize(NormalizationForm.FormKC));
        Assert.NotNull(right.Normalize(NormalizationForm.FormKC));
    }

    public static IEnumerable<object[]> SvgMaliciousMatrix()
    {
        yield return new object[] { "<svg xmlns=\"http://www.w3.org/2000/svg\"><image xlink:href=\"http://evil.test/a.png\" xmlns:xlink=\"http://www.w3.org/1999/xlink\"/></svg>" };
        yield return new object[] { "<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"https://evil.test/a.png\"/></svg>" };
        yield return new object[] { "<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"file:///C:/Windows/win.ini\"/></svg>" };
        yield return new object[] { "<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"ftp://evil.test/a.png\"/></svg>" };
        yield return new object[] { "<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"//evil.test/a.png\"/></svg>" };
        yield return new object[] { "<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"&#x68;ttps://evil.test/a.png\"/></svg>" };
        yield return new object[] { "<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"javascript:alert(1)\"/></svg>" };
        yield return new object[] { "<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"java&#x09;script:alert(1)\"/></svg>" };
        yield return new object[] { "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>evil()</script></svg>" };
        yield return new object[] { "<svg xmlns=\"http://www.w3.org/2000/svg\"><foreignObject><body>bad</body></foreignObject></svg>" };
        yield return new object[] { "<svg xmlns=\"http://www.w3.org/2000/svg\" onclick=\"x()\"></svg>" };
        yield return new object[] { "<svg xmlns=\"http://www.w3.org/2000/svg\" onmouseover=\"x()\"></svg>" };
        yield return new object[] { "<!-- " + new string('Z', 16384) + " --><svg xmlns=\"http://www.w3.org/2000/svg\"><script>x()</script></svg>" };
        yield return new object[] { "<!-- " + new string('Z', 16384) + " --><!DOCTYPE svg><svg xmlns=\"http://www.w3.org/2000/svg\"></svg>" };
    }

    [Theory]
    [MemberData(nameof(SvgMaliciousMatrix))]
    public void W06SC_008_SvgHardenedProbe_BlocksAll14AttackVectors(string svg)
    {
        var probe = CanonicalMediaDecoder.ProbeHeader(Encoding.UTF8.GetBytes(svg));
        Assert.Equal(MagenMediaFormat.Svg, probe.Format);
        Assert.False(probe.SafeHeader);
    }

    public static IEnumerable<object[]> MdicV33TamperOffsets()
    {
        for (int offset = 0; offset < 40; offset += 2)
            yield return new object[] { offset };
    }

    [Theory]
    [MemberData(nameof(MdicV33TamperOffsets))]
    public void W06SC_009_MdicV33Authenticated_SingleBitFlipAtAnyHeaderOrBodyOffsetRejected(int byteOffset)
    {
        string json = "{\"blocked_terms\":[\"bad1\",\"bad2\"],\"allowlist_terms\":[\"good\"],\"collocation_rules\":[]}";
        byte[] blob = MdicV32Reader.CreateAuthenticatedV33Blob(Encoding.UTF8.GetBytes(json), "ShabbatCouncilKey2026!");
        if (byteOffset >= blob.Length) return;

        byte[] tampered = (byte[])blob.Clone();
        tampered[byteOffset] ^= 0x80;
        string tmp = Path.Combine(Path.GetTempPath(), $"magen_w06sc_t_{Guid.NewGuid():N}.mdic");
        try
        {
            File.WriteAllBytes(tmp, tampered);
            Assert.ThrowsAny<Exception>(() => new MdicV32Reader(tmp, "ShabbatCouncilKey2026!"));
        }
        finally
        {
            try { File.Delete(tmp); } catch { }
        }
    }

    public static IEnumerable<object[]> HiddenElementBypassMatrix()
    {
        yield return new object[] { "<div aria-hidden=\"&#116;&#114;&#117;&#101;\">torah</div>" };
        yield return new object[] { "<span class=\"&#115;&#114;-only\">torah</span>" };
        yield return new object[] { "<p style=\"display:&#110;one\">torah</p>" };
        yield return new object[] { "<p style=\"dis/*a*/play:/*b*/none\">torah</p>" };
        yield return new object[] { "<p style=\"visibility:/*x*/hidden\">torah</p>" };
        yield return new object[] { "<p style=\"opacity:/*x*/0\">torah</p>" };
        yield return new object[] { "<p style=\"font-size:/*x*/0\">torah</p>" };
        yield return new object[] { "<div data-a=\"1 > 2\" style=\"display:none\">torah</div>" };
        yield return new object[] { "<div style=\"display:none\"><style>/* </div> */</style>torah</div>" };
        yield return new object[] { "<div style=\"display:none\"><script>var a='</div>';</script>torah</div>" };
    }

    [Theory]
    [MemberData(nameof(HiddenElementBypassMatrix))]
    public void W06SC_010_DualScoringHiddenElementMatrix_AllStrippedCleanly(string html)
    {
        char[] dst = new char[html.Length + 16];
        int len = DualScoringEngine.StripCommentsAndHiddenElements(html.AsSpan(), dst);
        string outStr = new string(dst, 0, len);
        Assert.DoesNotContain("torah", outStr, StringComparison.OrdinalIgnoreCase);
    }

    public static IEnumerable<object[]> EncodingSniffMatrix()
    {
        yield return new object[] { "<meta charset=\"windows-1255\">", 1255 };
        yield return new object[] { "<META CHARSET=\"WINDOWS-1255\">", 1255 };
        yield return new object[] { "<meta charset=windows-1255>", 1255 };
        yield return new object[] { "<meta http-equiv=\"content-type\" content=\"text/html; charset=iso-8859-8\">", 28598 };
        yield return new object[] { "<meta http-equiv='content-type' content='text/html; charset=iso-8859-8-i'>", 28598 };
        yield return new object[] { "<meta charset=\"utf-8\">", 65001 };
        yield return new object[] { "<html><body>no meta charset</body></html>", 65001 };
    }

    [Theory]
    [MemberData(nameof(EncodingSniffMatrix))]
    public void W06SC_011_EncodingSniffMatrix_ExactCodePage(string html, int expectedCp)
    {
        var enc = InspectionPipelineOrchestrator.SniffEncoding(Encoding.ASCII.GetBytes(html), out int bomLen);
        Assert.Equal(0, bomLen);
        Assert.Equal(expectedCp, enc.CodePage);
    }

    [Fact]
    public async Task W06SC_012_Orchestrator_Iso88598HebrewPayload_DetectedAndBlocked()
    {
        var isoHebrew = Encoding.GetEncoding(28598);
        var scoring = new TextScoringEngine(new[] { "תועבה", "פריצות", "זנות", "פורנו", "עירום", "תאווה" });
        var orch = new InspectionPipelineOrchestrator(scoring);

        string html = "<html><head><meta charset=\"iso-8859-8\"></head><body>תועבה פריצות זנות פורנו עירום תאווה</body></html>";
        using var ms = new MemoryStream(isoHebrew.GetBytes(html));
        var ctx = new FilteringContextObject(Guid.NewGuid(), 1000u, "https://test.co.il./", DateTimeOffset.UtcNow, 0.0, false);
        var verdict = await orch.ProcessAsync(ctx, ms, CancellationToken.None);
        Assert.Equal(ActionDirective.BlockConnection, verdict.Directive);
    }
}
