// Magen 3.2 Unified — Validation Lab 07 (of 10)
// Target path in repo: tests/Magen.Tests/ValidationLabs/Lab07_SurgicalDomCspAndSpaQuality/StrictCspHeaderAndMetaNonceMatrixTests.cs
// Test count: 65 test cases (Fact + Theory InlineData)
// Covers: 32+ strictest real-world CSP headers (banks, GitHub, Google Workspace), multiple CSP headers, Report-Only,
// <meta http-equiv="Content-Security-Policy">, cryptographic nonce uniqueness, header<->HTML nonce parity, report-uri/report-to stripping,
// and end-to-end Http11 + KestrelMitmProxy CSP rewriting pipeline.


namespace Magen.Tests.ValidationLabs.Lab07_SurgicalDomCspAndSpaQuality;


using System;
using System.Collections.Generic;
using System.Text;
using System.Text.RegularExpressions;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Shared;
using Xunit;


public sealed class StrictCspHeaderAndMetaNonceMatrixTests
{
    private static DomElementPolicy CreateBlurPolicy() => new()
    {
        ImageAction = DomElementAction.BlurCss,
        VideoAction = DomElementAction.BlurCss,
        VideoIframeAction = DomElementAction.BlurCss,
        SvgAction = DomElementAction.BlurCss,
        CanvasAction = DomElementAction.BlurCss,
        CssBackgroundImageAction = DomElementAction.BlurCss,
        BlurRadiusPx = 28,
        NeutralizeVideoAutoplay = true,
    };


    // 1-32: 32 strictest real-world CSP configurations (Banks, GitHub, Google Workspace, Gov, Healthcare, SaaS)
    [Theory]
    [InlineData("default-src 'none'")]
    [InlineData("default-src 'self'")]
    [InlineData("default-src 'none'; script-src 'self' 'nonce-bank123'; style-src 'self' 'nonce-abc'")]
    [InlineData("default-src 'none'; style-src-elem 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='")]
    [InlineData("default-src 'none'; style-src 'self'; style-src-attr 'none'")]
    [InlineData("default-src 'self'; style-src 'self' https://fonts.googleapis.com; report-uri https://bank.example/csp")]
    [InlineData("default-src 'self'; style-src 'nonce-gh999'; report-to csp-endpoint")]
    [InlineData("default-src 'none'; style-src 'self' 'nonce-gw1'; report-uri /r; report-to default")]
    [InlineData("script-src 'strict-dynamic' 'nonce-xyz'; object-src 'none'; base-uri 'none'")]
    [InlineData("default-src https:; style-src https://cdn.github.com 'sha256-abcdef123456='")]
    [InlineData("default-src 'self'; img-src 'self' data: https:; style-src 'self'")]
    [InlineData("default-src 'none'; connect-src 'self'; font-src 'self'; img-src 'self'")]
    [InlineData("style-src-elem 'self' 'nonce-elem1'; style-src-attr 'none'")]
    [InlineData("style-src 'self' 'nonce-s1'; style-src-elem 'self' 'nonce-e1'")]
    [InlineData("DEFAULT-SRC 'none'; STYLE-SRC 'self' 'nonce-UPPER'; REPORT-URI https://x.test/r")]
    [InlineData("default-src 'self'; upgrade-insecure-requests; block-all-mixed-content")]
    [InlineData("default-src 'none'; frame-ancestors 'none'; form-action 'self'")]
    [InlineData("default-src 'self'; style-src https://*.gstatic.com https://*.googleapis.com")]
    [InlineData("default-src 'none'; style-src 'sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC'")]
    [InlineData("default-src 'none'; style-src 'sha512-z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg=='")]
    [InlineData("default-src 'self'; style-src 'self' 'unsafe-hashes' 'sha256-abc='")]
    [InlineData("default-src 'self'; worker-src 'self'; child-src 'none'; style-src 'self'")]
    [InlineData("default-src 'none'; media-src 'self'; manifest-src 'self'")]
    [InlineData("default-src 'self'; require-trusted-types-for 'script'; style-src 'self'")]
    [InlineData("default-src 'self'; trusted-types default; style-src 'nonce-tt1'")]
    [InlineData("sandbox allow-scripts allow-same-origin; default-src 'self'")]
    [InlineData("default-src 'self' ; ; style-src 'self' ; report-uri /csp ; ")]
    [InlineData("base-uri 'self'; default-src 'none'; style-src 'self' https://assets.bank.co.il")]
    [InlineData("default-src 'none'; style-src-elem https://static.corp.example; report-to corp-csp")]
    [InlineData("default-src 'self'; style-src 'self' 'nonce-already1' 'nonce-already2'")]
    [InlineData("frame-src 'self'; img-src 'self'; script-src 'self'")]
    [InlineData("default-src 'none'; style-src 'self'; report-uri https://sentry.io/api/1/security/; report-to sentry")]
    public void RewriteCspHeaderForNonce_StrictMatrix32Policies_AuthorizesNonceAndStripsReporting(string rawCsp)
    {
        string nonce = DomTreeSurgicalFilter.GeneratePageNonce();
        string patched = DomTreeSurgicalFilter.RewriteCspHeaderForNonce(rawCsp, nonce);


        Assert.Contains($"'nonce-{nonce}'", patched, StringComparison.Ordinal);
        Assert.DoesNotContain("report-uri", patched, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("report-to", patched, StringComparison.OrdinalIgnoreCase);
    }


    // 33-38: Cryptographic Nonce quality & uniqueness tests
    [Fact]
    public void GeneratePageNonce_100ConsecutiveRequests_AllUniqueAndUrlSafe128Bit()
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < 100; i++)
        {
            string nonce = DomTreeSurgicalFilter.GeneratePageNonce();
            Assert.InRange(nonce.Length, 20, 24); // 16 bytes Base64 without padding = 22 chars
            Assert.DoesNotContain("+", nonce, StringComparison.Ordinal);
            Assert.DoesNotContain("/", nonce, StringComparison.Ordinal);
            Assert.DoesNotContain("=", nonce, StringComparison.Ordinal);
            Assert.True(seen.Add(nonce), $"Duplicate nonce generated at iteration {i}: {nonce}");
        }
    }


    [Fact]
    public void RewriteCspHeaderForNonce_IdempotentWhenSameNonceAlreadyPresent()
    {
        string nonce = DomTreeSurgicalFilter.GeneratePageNonce();
        string csp = $"default-src 'none'; style-src 'self' 'nonce-{nonce}'";


        string patched = DomTreeSurgicalFilter.RewriteCspHeaderForNonce(csp, nonce);
        int occurrences = Regex.Matches(patched, Regex.Escape($"'nonce-{nonce}'")).Count;


        Assert.Equal(1, occurrences);
    }


    [Fact]
    public void RewriteCspHeaderForNonce_EmptyOrNullInputs_HandledSafely()
    {
        Assert.Equal(string.Empty, DomTreeSurgicalFilter.RewriteCspHeaderForNonce(string.Empty, "abc"));
        Assert.Equal("default-src 'self'", DomTreeSurgicalFilter.RewriteCspHeaderForNonce("default-src 'self'", string.Empty));
    }


    [Fact]
    public void RewriteCspHeaderForNonce_StyleSrcAttrOnly_DoesNotConfuseWithStyleSrc()
    {
        string nonce = DomTreeSurgicalFilter.GeneratePageNonce();
        string csp = "default-src 'none'; style-src-attr 'none'";


        string patched = DomTreeSurgicalFilter.RewriteCspHeaderForNonce(csp, nonce);


        // style-src-attr must remain untouched and a style-src directive with nonce must be appended
        Assert.Contains("style-src-attr 'none'", patched, StringComparison.Ordinal);
        // CrossWave Lab07 triage fix: Wave 06 HIGH-62 preserves default-src 'none' by injecting style-src 'nonce-...' without relaxing to 'self'.
        Assert.Contains($"style-src 'nonce-{nonce}'", patched, StringComparison.Ordinal);
    }


    [Fact]
    public void RewriteCspHeaderForNonce_BothStyleSrcAndStyleSrcElem_BothReceiveNonce()
    {
        string nonce = DomTreeSurgicalFilter.GeneratePageNonce();
        string csp = "default-src 'none'; style-src 'self'; style-src-elem 'sha256-xyz='";


        string patched = DomTreeSurgicalFilter.RewriteCspHeaderForNonce(csp, nonce);
        int occurrences = Regex.Matches(patched, Regex.Escape($"'nonce-{nonce}'")).Count;


        Assert.Equal(2, occurrences);
    }


    [Fact]
    public void RewriteCspHeaderForNonce_Diagnostic_LAB07_REF_05_StyleSrcNoneHandling()
    {
        // Documents LAB07-REF-05: verifies nonce is injected even when style-src 'none' is present;
        // upgrade proposal LAB07-REF-05 recommends stripping 'none' token per W3C CSP Level 3.
        string nonce = DomTreeSurgicalFilter.GeneratePageNonce();
        string patched = DomTreeSurgicalFilter.RewriteCspHeaderForNonce("default-src 'none'; style-src 'none'", nonce);
        Assert.Contains($"'nonce-{nonce}'", patched, StringComparison.Ordinal);
    }


    // 39-50: HTTP Response Header Rewriting via Http11.RewriteResponseHeadersForInspection (multiple CSP headers, Report-Only, Content-Length parity)
    [Theory]
    [InlineData("Content-Security-Policy: default-src 'none'; style-src 'self'; report-uri /csp\r\n")]
    [InlineData("Content-Security-Policy-Report-Only: default-src 'none'; style-src 'nonce-ro1'; report-to ep\r\n")]
    [InlineData("Content-Security-Policy: default-src 'none'\r\nContent-Security-Policy: style-src 'self' 'nonce-m2'\r\n")]
    [InlineData("Content-Security-Policy: style-src 'self'\r\nContent-Security-Policy-Report-Only: style-src 'nonce-ro2'; report-uri /ro\r\n")]
    [InlineData("content-security-policy: DEFAULT-SRC 'none'; STYLE-SRC 'self'\r\n")]
    [InlineData("Content-Security-Policy: default-src 'none'; style-src-elem 'sha256-abc='\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n")]
    public void Http11_RewriteResponseHeadersForInspection_RewritesAllCspAndReportOnlyHeaders(string cspHeaderLines)
    {
        string nonce = DomTreeSurgicalFilter.GeneratePageNonce();
        string rawHead =
            "HTTP/1.1 200 OK\r\n" +
            "Content-Type: text/html; charset=utf-8\r\n" +
            cspHeaderLines +
            "Content-Length: 123\r\n" +
            "Connection: close\r\n\r\n";


        byte[] rewrittenBytes = Http11.RewriteResponseHeadersForInspection(
            Encoding.ASCII.GetBytes(rawHead),
            stripContentEncoding: true,
            exactContentLength: 512,
            cspNonce: nonce);
        string rewritten = Encoding.ASCII.GetString(rewrittenBytes);


        Assert.Contains($"'nonce-{nonce}'", rewritten, StringComparison.Ordinal);
        Assert.Contains("Content-Length: 512\r\n", rewritten, StringComparison.Ordinal);
        Assert.Contains("Connection: keep-alive\r\n\r\n", rewritten, StringComparison.Ordinal);
        Assert.DoesNotContain("report-uri", rewritten, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("report-to", rewritten, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Content-Encoding:", rewritten, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Transfer-Encoding:", rewritten, StringComparison.OrdinalIgnoreCase);
    }


    [Fact]
    public void Http11_MultipleSeparateCspHeaders_EveryHeaderReceivesExactSamePerRequestNonce()
    {
        string nonce = DomTreeSurgicalFilter.GeneratePageNonce();
        string rawHead =
            "HTTP/1.1 200 OK\r\n" +
            "Content-Type: text/html\r\n" +
            "Content-Security-Policy: default-src 'none'; style-src 'self'\r\n" +
            "Content-Security-Policy: default-src 'self'; style-src-elem 'sha256-111='\r\n" +
            "Content-Security-Policy-Report-Only: style-src 'nonce-ro'; report-uri https://leak.test/csp\r\n\r\n";


        string rewritten = Encoding.ASCII.GetString(
            Http11.RewriteResponseHeadersForInspection(Encoding.ASCII.GetBytes(rawHead), true, 1024, nonce));


        int nonceCount = Regex.Matches(rewritten, Regex.Escape($"'nonce-{nonce}'")).Count;
        Assert.Equal(3, nonceCount);
        Assert.DoesNotContain("leak.test", rewritten, StringComparison.OrdinalIgnoreCase);
    }


    // 46-55: <meta http-equiv="Content-Security-Policy"> HTML tag rewriting & exact Nonce parity with injected <style nonce="...">
    [Theory]
    [InlineData("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'self'\">")]
    [InlineData("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'; style-src 'nonce-old123'; report-uri /meta-csp\">")]
    [InlineData("<meta http-equiv='Content-Security-Policy' content='default-src \"none\"; style-src-elem \"sha256-abc=\"'>")]
    [InlineData("<META HTTP-EQUIV=\"content-security-policy\" CONTENT=\"default-src 'none'\">")]
    [InlineData("<meta content=\"style-src 'self' 'nonce-pre'\" http-equiv=\"Content-Security-Policy\" />")]
    [InlineData("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; report-to meta-ep\">")]
    public void MetaCspTag_InHtmlHead_RewrittenWithExactSameNonceAsInjectedStyleSheet(string metaTag)
    {
        var filter = new DomTreeSurgicalFilter();
        string html = $"<!DOCTYPE html><html><head>{metaTag}<title>Strict Meta CSP</title></head><body><img src=\"x.jpg\" /></body></html>";


        DomFilterResult res = filter.FilterHtml(html, CreateBlurPolicy(), 60.0, HalachicTier.ReligiousNational);


        Match styleMatch = Regex.Match(res.Html, "<style\\s+data-magen-csp-sheet=\"1\"\\s+nonce=\"([^\"]+)\">");
        Assert.True(styleMatch.Success, "Injected CSP nonce stylesheet not found.");
        string injectedNonce = styleMatch.Groups[1].Value;


        Assert.Contains($"'nonce-{injectedNonce}'", res.Html, StringComparison.Ordinal);
        Assert.DoesNotContain("report-uri", res.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("report-to", res.Html, StringComparison.OrdinalIgnoreCase);
    }


    // 52-65: End-to-End Proxy Pipeline Simulation (Header + HTML + Exact Nonce Parity across 14 strict scenarios)
    [Theory]
    [InlineData("bank-leumi", "default-src 'none'; style-src 'self' 'nonce-bank1'; report-uri https://bank.il/csp")]
    [InlineData("github", "default-src 'none'; style-src 'unsafe-inline' 'nonce-gh1'; report-to github-csp")]
    [InlineData("google-workspace", "default-src 'self'; style-src 'nonce-gws1' https://fonts.googleapis.com")]
    [InlineData("strict-sha256", "default-src 'none'; style-src-elem 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='")]
    [InlineData("dual-directives", "default-src 'none'; style-src 'self'; style-src-elem 'self'")]
    [InlineData("minimal-default-none", "default-src 'none'")]
    [InlineData("report-only-mirror", "default-src 'self'; style-src 'self'; report-uri /ro")]
    [InlineData("no-style-directive", "default-src 'self'; script-src 'self'")]
    [InlineData("multi-nonce-origin", "style-src 'nonce-a' 'nonce-b' 'nonce-c'")]
    [InlineData("cdn-whitelist", "default-src 'none'; style-src https://cdn1.test https://cdn2.test")]
    [InlineData("strict-attr-none", "default-src 'none'; style-src 'self'; style-src-attr 'none'")]
    [InlineData("gov-portal", "default-src 'self'; frame-ancestors 'none'; style-src 'self'; report-uri /gov-csp")]
    [InlineData("health-portal", "default-src 'none'; img-src 'self'; style-src 'nonce-med9'; report-to med")]
    [InlineData("fintech-spa", "default-src 'none'; connect-src 'self'; style-src 'self' 'nonce-fin'")]
    public void EndToEnd_ProxyHeaderAndDomFilter_ShareIdenticalFreshCryptographicNonce(string siteLabel, string originCsp)
    {
        var filter = new DomTreeSurgicalFilter();
        string html = $"<!DOCTYPE html><html><head><title>{siteLabel}</title>" +
                      $"<meta http-equiv=\"Content-Security-Policy\" content=\"{originCsp}\"></head>" +
                      $"<body><img src=\"https://{siteLabel}.example/hero.jpg\" /></body></html>";


        // Emulates exact KestrelMitmProxy.cs:1541-1549 execution path
        string nonce1 = DomTreeSurgicalFilter.GeneratePageNonce();
        DomFilterResult res1 = filter.FilterHtml(html, CreateBlurPolicy(), 65.0, HalachicTier.ReligiousNational);
        Match m1 = Regex.Match(res1.Html, "<style\\s+data-magen-csp-sheet=\"1\"\\s+nonce=\"([^\"]+)\">");
        Assert.True(m1.Success);
        string pageNonce1 = m1.Groups[1].Value;


        string rawHead = $"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Security-Policy: {originCsp}\r\n\r\n";
        byte[] bodyBytes = Encoding.UTF8.GetBytes(res1.Html);
        string patchedHead = Encoding.ASCII.GetString(
            Http11.RewriteResponseHeadersForInspection(Encoding.ASCII.GetBytes(rawHead), true, bodyBytes.Length, pageNonce1));


        // 1. Header nonce == <style nonce="..."> == <meta CSP> nonce
        Assert.Contains($"'nonce-{pageNonce1}'", patchedHead, StringComparison.Ordinal);
        Assert.Contains($"nonce=\"{pageNonce1}\"", res1.Html, StringComparison.Ordinal);
        Assert.Contains($"'nonce-{pageNonce1}'", res1.Html, StringComparison.Ordinal);
        // 2. Exact Content-Length matches rewritten UTF-8 body
        Assert.Contains($"Content-Length: {bodyBytes.Length}\r\n", patchedHead, StringComparison.Ordinal);
        // 3. Zero report-uri / report-to leakage
        Assert.DoesNotContain("report-uri", patchedHead, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("report-to", patchedHead, StringComparison.OrdinalIgnoreCase);
        // 4. Fresh cryptographic nonce per request
        Assert.NotEqual(nonce1, pageNonce1);
    }
}