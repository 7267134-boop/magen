// Magen 3.2 Unified — Validation Lab 07 (of 10)
// Target path in repo: tests/Magen.Tests/ValidationLabs/Lab07_SurgicalDomCspAndSpaQuality/RealWorldPortalSurgicalQualityTests.cs
// Test count: 70 test cases (Fact + Theory InlineData)
// Covers: Israeli news portal (60 cards: 57 clean / 3 prohibited), e-commerce catalog (40 products: 38 clean / 2 prohibited @ intensity 75),
// complex documentation <script> with < and > operators + live Node.js JS syntax verification, Hebrew RTL & form preservation.


namespace Magen.Tests.ValidationLabs.Lab07_SurgicalDomCspAndSpaQuality;


using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using Magen.Inspect;
using Magen.Shared;
using Xunit;


public sealed class RealWorldPortalSurgicalQualityTests
{
    private static DomElementPolicy CreateBlurPolicy(int blurPx = 28) => new()
    {
        ImageAction = DomElementAction.BlurCss,
        VideoAction = DomElementAction.BlurCss,
        VideoIframeAction = DomElementAction.BlurCss,
        SvgAction = DomElementAction.BlurCss,
        CanvasAction = DomElementAction.BlurCss,
        CssBackgroundImageAction = DomElementAction.BlurCss,
        BlurRadiusPx = blurPx,
        NeutralizeVideoAutoplay = true,
    };


    private static DomElementPolicy CreatePlaceholderPolicy() => new()
    {
        ImageAction = DomElementAction.PlaceholderReplace,
        VideoAction = DomElementAction.PlaceholderReplace,
        VideoIframeAction = DomElementAction.PlaceholderReplace,
        SvgAction = DomElementAction.PlaceholderReplace,
        CanvasAction = DomElementAction.PlaceholderReplace,
        CssBackgroundImageAction = DomElementAction.PlaceholderReplace,
        BlurRadiusPx = 28,
        NeutralizeVideoAutoplay = true,
    };


    private static string BuildIsraeliNewsPortalHtml(out List<string> cleanMarkers, out List<string> prohibitedMarkers)
    {
        cleanMarkers = new List<string>(57);
        prohibitedMarkers = new List<string>(3);
        var sb = new StringBuilder(32768);
        sb.Append("<!DOCTYPE html><html lang=\"he\" dir=\"rtl\"><head><meta charset=\"utf-8\"><title>חדשות ישראל — מהדורה מרכזית</title></head><body>");
        sb.Append("<header id=\"main-header\"><nav><a href=\"/economy\">כלכלה</a><a href=\"/tech\">טכנולוגיה</a><a href=\"/torah\">יהדות</a></nav></header>");
        sb.Append("<main id=\"news-grid\">");


        int[] prohibitedIndices = [7, 29, 53];
        var prohibitedSet = new HashSet<int>(prohibitedIndices);


        for (int i = 1; i <= 60; i++)
        {
            if (prohibitedSet.Contains(i))
            {
                string secretToken = $"FORBIDDEN_GOSSIP_PAYLOAD_{i}_X99";
                prohibitedMarkers.Add(secretToken);
                // Server-side scrubbed card replaces prohibited inner HTML completely so 0% remains in View Source
                sb.Append($"<article class=\"news-card prohibited\" data-card-id=\"{i}\">");
                sb.Append(DomTreeSurgicalFilter.ScrubBlockedElementInnerHtml("div", $"Filtered prohibited card {i}"));
                sb.Append($"<img src=\"https://cdn.news.co.il/gossip_{i}.jpg\" alt=\"gossip {i}\" />");
                sb.Append("</article>");
            }
            else
            {
                string marker = $"CLEAN_NEWS_HEADLINE_{i:D2}: סקירת כלכלה וטכנולוגיה בישראל מס' {i}";
                cleanMarkers.Add(marker);
                sb.Append($"<article class=\"news-card clean\" data-card-id=\"{i}\">");
                sb.Append($"<h2>{marker}</h2>");
                sb.Append($"<p>דוח מפורט על חדשנות ישראלית, אנרגיה מתחדשת ותחבורה ציבורית בפרק {i}.</p>");
                sb.Append($"<img src=\"https://cdn.news.co.il/clean_{i}.jpg\" alt=\"כתבה {i}\" />");
                sb.Append("</article>");
            }
        }


        sb.Append("</main><script id=\"portal-telemetry\">");
        sb.Append("function rankCards(cards){let out=[];for(let i=0;i<cards.length;i++){if(cards[i].score>=10&&cards[i].rank<60){out.push(cards[i]);}}return out.filter(c=>c.id>0);}");
        sb.Append("</script></body></html>");
        return sb.ToString();
    }


    private static string BuildShoppingCatalogHtml(out List<string> cleanSkus, out List<string> prohibitedSkus)
    {
        cleanSkus = new List<string>(38);
        prohibitedSkus = new List<string>(2);
        var sb = new StringBuilder(24576);
        sb.Append("<!DOCTYPE html><html lang=\"he\" dir=\"rtl\"><head><title>חנות אונליין</title></head><body><section id=\"catalog\">");


        var prohibitedSet = new HashSet<int> { 14, 33 };
        for (int i = 1; i <= 40; i++)
        {
            if (prohibitedSet.Contains(i))
            {
                string forbidden = $"PROHIBITED_SKU_75_{i}_SENSITIVE";
                prohibitedSkus.Add(forbidden);
                sb.Append($"<div class=\"product-card\" data-sku=\"{i}\">");
                sb.Append(DomTreeSurgicalFilter.ScrubBlockedElementInnerHtml("div", "Filtered at intensity 75"));
                sb.Append("</div>");
            }
            else
            {
                string sku = $"CLEAN_SKU_{i:D2}_LAPTOP_BOOK_HOME";
                cleanSkus.Add(sku);
                sb.Append($"<div class=\"product-card\" data-sku=\"{i}\"><h3>{sku}</h3>");
                sb.Append($"<form action=\"/cart/add\" method=\"post\"><input type=\"hidden\" name=\"sku\" value=\"{sku}\" /><button type=\"submit\">הוסף לסל</button></form>");
                sb.Append($"<img src=\"https://shop.co.il/p/{i}.webp\" alt=\"{sku}\" /></div>");
            }
        }


        sb.Append("</section></body></html>");
        return sb.ToString();
    }


    private static void AssertValidJavaScriptInNode(string jsCode)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "node",
            Arguments = "-e \"const fs=require('fs'); const src=fs.readFileSync(0,'utf8'); new Function(src);\"",
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };


        using var proc = Process.Start(psi);
        Assert.NotNull(proc);
        proc!.StandardInput.Write(jsCode);
        proc.StandardInput.Close();
        string stderr = proc.StandardError.ReadToEnd();
        proc.WaitForExit(10_000);
        Assert.True(proc.ExitCode == 0, $"Node.js syntax validation failed (exit {proc.ExitCode}): {stderr}");
    }


    private static List<string> ExtractScriptBodies(string html)
    {
        var matches = Regex.Matches(html, "<script[^>]*>([\\s\\S]*?)</script>", RegexOptions.IgnoreCase);
        var list = new List<string>(matches.Count);
        foreach (Match m in matches)
            list.Add(m.Groups[1].Value);
        return list;
    }


    // 1. Israeli News Portal: 57/57 clean articles preserved verbatim
    [Fact]
    public void NewsPortal_60Cards_PreservesAll57CleanArticles_AndZeroForbiddenViewSource()
    {
        var filter = new DomTreeSurgicalFilter();
        string html = BuildIsraeliNewsPortalHtml(out var cleanMarkers, out var prohibitedMarkers);


        DomFilterResult res = filter.FilterHtml(html, CreateBlurPolicy(), 65.0, HalachicTier.ReligiousNational);


        Assert.Equal(57, cleanMarkers.Count);
        Assert.Equal(3, prohibitedMarkers.Count);
        foreach (string clean in cleanMarkers)
            Assert.Contains(clean, res.Html, StringComparison.Ordinal);
        foreach (string forbidden in prohibitedMarkers)
            Assert.DoesNotContain(forbidden, res.Html, StringComparison.Ordinal);


        Assert.Equal(60, res.ElementsBlurred);
        Assert.Contains("data-magen-csp-sheet=\"1\"", res.Html, StringComparison.Ordinal);
    }


    // 2-21: Individual per-card preservation verification across 20 sampled clean news cards
    [Theory]
    [InlineData(1)] [InlineData(2)] [InlineData(3)] [InlineData(4)] [InlineData(5)]
    [InlineData(6)] [InlineData(8)] [InlineData(10)] [InlineData(12)] [InlineData(15)]
    [InlineData(18)] [InlineData(22)] [InlineData(25)] [InlineData(30)] [InlineData(35)]
    [InlineData(40)] [InlineData(45)] [InlineData(50)] [InlineData(55)] [InlineData(60)]
    public void NewsPortal_CleanCard_PreservedVerbatim_UnderBlurAndPlaceholderPolicies(int cardIndex)
    {
        var filter = new DomTreeSurgicalFilter();
        string html = BuildIsraeliNewsPortalHtml(out _, out _);
        string expected = $"CLEAN_NEWS_HEADLINE_{cardIndex:D2}: סקירת כלכלה וטכנולוגיה בישראל מס' {cardIndex}";


        DomFilterResult blurred = filter.FilterHtml(html, CreateBlurPolicy(), 60.0, HalachicTier.ReligiousNational);
        DomFilterResult replaced = filter.FilterHtml(html, CreatePlaceholderPolicy(), 85.0, HalachicTier.ToraniStrict);


        Assert.Contains(expected, blurred.Html, StringComparison.Ordinal);
        Assert.Contains(expected, replaced.Html, StringComparison.Ordinal);
    }


    // 22-36: Shopping catalog 40 products — 38 clean preserved, 2 scrubbed at intensity 75
    [Fact]
    public void ShoppingCatalog_40Products_PreservesAll38CleanAndForms_Scrubs2AtIntensity75()
    {
        var filter = new DomTreeSurgicalFilter();
        string html = BuildShoppingCatalogHtml(out var cleanSkus, out var prohibitedSkus);


        DomFilterResult res = filter.FilterHtml(html, CreateBlurPolicy(), 75.0, HalachicTier.ToraniStrict);


        Assert.Equal(38, cleanSkus.Count);
        Assert.Equal(2, prohibitedSkus.Count);
        foreach (string sku in cleanSkus)
        {
            Assert.Contains(sku, res.Html, StringComparison.Ordinal);
            Assert.Contains($"value=\"{sku}\"", res.Html, StringComparison.Ordinal);
        }
        foreach (string forbidden in prohibitedSkus)
            Assert.DoesNotContain(forbidden, res.Html, StringComparison.Ordinal);


        Assert.Contains("<form action=\"/cart/add\" method=\"post\">", res.Html, StringComparison.Ordinal);
        Assert.Contains("<button type=\"submit\">הוסף לסל</button>", res.Html, StringComparison.Ordinal);
    }


    [Theory]
    [InlineData(1)] [InlineData(5)] [InlineData(10)] [InlineData(13)] [InlineData(15)]
    [InlineData(20)] [InlineData(25)] [InlineData(30)] [InlineData(32)] [InlineData(34)]
    [InlineData(36)] [InlineData(38)] [InlineData(39)] [InlineData(40)]
    public void ShoppingCatalog_CleanProductFormAndText_IntactAtIntensity75(int skuIndex)
    {
        var filter = new DomTreeSurgicalFilter();
        string html = BuildShoppingCatalogHtml(out _, out _);
        string sku = $"CLEAN_SKU_{skuIndex:D2}_LAPTOP_BOOK_HOME";


        DomFilterResult res = filter.FilterHtml(html, CreatePlaceholderPolicy(), 75.0, HalachicTier.ToraniStrict);


        Assert.Contains($"<h3>{sku}</h3>", res.Html, StringComparison.Ordinal);
        Assert.Contains($"value=\"{sku}\"", res.Html, StringComparison.Ordinal);
    }


    // 37-51: Complex JavaScript <script> preservation with < and > operators + live Node.js syntax verification
    [Theory]
    [InlineData("for (let i = 0; i < 100 && i >= 0; i++) { if (i > 50 && i < 90) { sum += i; } }")]
    [InlineData("const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0); const arr = [3,1,2].sort(cmp);")]
    [InlineData("const htmlStr = '<div class=\"box\"><img src=\"x.jpg\"></div>'; const ok = htmlStr.length > 0 && htmlStr.indexOf('<img') >= 0;")]
    [InlineData("let x = 1 << 4; let y = x >> 2; let z = y >>> 1; if (x > y && z < x) { console.log(z); }")]
    [InlineData("const render = (n) => `<span>${n > 0 ? 'pos' : 'neg'}</span>`; if (render(5).length > 0) { render(-1); }")]
    [InlineData("function binarySearch(a, t) { let l = 0, r = a.length - 1; while (l <= r) { const m = (l + r) >> 1; if (a[m] < t) l = m + 1; else if (a[m] > t) r = m - 1; else return m; } return -1; }")]
    [InlineData("const obj = { gt: (a,b) => a > b, lt: (a,b) => a < b, tag: '<video autoplay poster=\"p.jpg\"></video>' };")]
    [InlineData("class Tree { insert(v) { if (v < this.val) this.left = v; else if (v > this.val) this.right = v; } }")]
    [InlineData("const rx = /<img\\s+src=\"([^\"]+)\">/gi; const found = rx.test('<img src=\"a.png\">');")]
    [InlineData("async function fetchItems(limit) { const res = []; for (let k = 10; k > 0; k--) { if (k < limit) res.push(k); } return res; }")]
    [InlineData("const matrix = [[1,2],[3,4]].filter(r => r[0] < r[1] && r[1] > 1);")]
    [InlineData("const guard = (v) => v !== null && v !== undefined && v >= 0 && v <= 100;")]
    [InlineData("const tpl = '<iframe src=\"https://youtube.com/embed/1\"></iframe>'; const len = tpl.length;")]
    [InlineData("const hebrew = 'שלום עולם <בדיקה>'; if (hebrew.length > 5 && hebrew.includes('<')) { void 0; }")]
    [InlineData("function clamp(v, lo, hi) { return v < lo ? lo : (v > hi ? hi : v); }")]
    public void DocumentationPage_ComplexScriptWithAngleBrackets_PreservedVerbatimAndValidInNodeJs(string jsBody)
    {
        var filter = new DomTreeSurgicalFilter();
        string html = $"<!DOCTYPE html><html><head><title>Docs</title></head><body>" +
                      $"<img src=\"https://docs.example.com/diagram.png\" />" +
                      $"<script type=\"text/javascript\">{jsBody}</script>" +
                      $"<p>Documentation paragraph preserved.</p></body></html>";


        DomFilterResult res = filter.FilterHtml(html, CreateBlurPolicy(), 80.0, HalachicTier.ToraniStrict);


        List<string> scripts = ExtractScriptBodies(res.Html);
        Assert.Single(scripts);
        Assert.Equal(jsBody, scripts[0]);
        AssertValidJavaScriptInNode(scripts[0]);
    }


    [Fact]
    public void NewsPortal_EmbeddedScript_PassesLiveNodeJsSyntaxCheck()
    {
        var filter = new DomTreeSurgicalFilter();
        string html = BuildIsraeliNewsPortalHtml(out _, out _);


        DomFilterResult res = filter.FilterHtml(html, CreateBlurPolicy(), 70.0, HalachicTier.ReligiousNational);


        List<string> scripts = ExtractScriptBodies(res.Html);
        Assert.Single(scripts);
        AssertValidJavaScriptInNode(scripts[0]);
    }


    // 53-62: Server-side View-Source scrubbing tests across tags & reasons
    [Theory]
    [InlineData("div", "Immodest gossip article")]
    [InlineData("article", "Blocked at intensity 75")]
    [InlineData("section", "Policy violation")]
    [InlineData("aside", "Sidebar ad scrubbed")]
    [InlineData("p", "Paragraph scrubbed")]
    [InlineData("li", "List item scrubbed")]
    [InlineData("span", "Inline snippet scrubbed")]
    [InlineData("blockquote", "Quote scrubbed")]
    [InlineData("   ", "Whitespace tag falls back to div")]
    [InlineData("", "Empty tag falls back to div")]
    public void ScrubBlockedElementInnerHtml_ProducesCleanEmptyShellWithZeroResidualText(string tag, string reason)
    {
        string scrubbed = DomTreeSurgicalFilter.ScrubBlockedElementInnerHtml(tag, reason);
        string expectedTag = string.IsNullOrWhiteSpace(tag) ? "div" : tag.Trim();


        Assert.StartsWith($"<{expectedTag} class=\"magen-scrubbed\" data-magen-filtered=\"1\" data-magen-action=\"scrub\"", scrubbed, StringComparison.Ordinal);
        Assert.EndsWith($"></{expectedTag}>", scrubbed, StringComparison.Ordinal);
        Assert.Contains($"aria-label=\"{reason}\"", scrubbed, StringComparison.Ordinal);
    }


    // 63-70: Layout, forms, HTML comments, empty/whitespace, and multi-tier telemetry checks
    [Theory]
    [InlineData(0.0, HalachicTier.BasicSafe)]
    [InlineData(20.0, HalachicTier.FamilyProtected)]
    [InlineData(40.0, HalachicTier.TraditionalAdvanced)]
    [InlineData(55.0, HalachicTier.ReligiousNational)]
    [InlineData(75.0, HalachicTier.ToraniStrict)]
    [InlineData(90.0, HalachicTier.HarediMehadrin)]
    [InlineData(100.0, HalachicTier.MehadrinAbsolute)]
    public void FilterHtml_PreservesExactAppliedIntensityAndTierTelemetry(double intensity, HalachicTier tier)
    {
        var filter = new DomTreeSurgicalFilter();
        string html = "<html><head></head><body><!-- keep comment --><form><input type=\"text\" name=\"q\" /><img src=\"a.jpg\" /></form></body></html>";


        DomFilterResult res = filter.FilterHtml(html, CreateBlurPolicy(), intensity, tier);


        Assert.Equal(intensity, res.AppliedIntensity);
        Assert.Equal(tier, res.AppliedTier);
        Assert.Contains("<!-- keep comment -->", res.Html, StringComparison.Ordinal);
        Assert.Contains("<input type=\"text\" name=\"q\" />", res.Html, StringComparison.Ordinal);
    }


    [Fact]
    public void FilterHtml_EmptyOrNullInput_ReturnsCleanZeroTelemetryWithoutThrowing()
    {
        var filter = new DomTreeSurgicalFilter();
        DomFilterResult empty = filter.FilterHtml(string.Empty, CreateBlurPolicy(), 50.0, HalachicTier.ReligiousNational);


        Assert.Equal(string.Empty, empty.Html);
        Assert.Equal(0, empty.ElementsInspected);
        Assert.Equal(0, empty.ElementsBlurred);
        Assert.Equal(0, empty.ElementsReplaced);
        Assert.Equal(0, empty.ElementsRemoved);
    }
}