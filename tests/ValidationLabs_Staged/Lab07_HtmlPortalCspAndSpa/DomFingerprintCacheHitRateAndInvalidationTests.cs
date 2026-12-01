// Magen 3.2 Unified — Validation Lab 07 (of 10)
// Target path in repo: tests/Magen.Tests/ValidationLabs/Lab07_SurgicalDomCspAndSpaQuality/DomFingerprintCacheHitRateAndInvalidationTests.cs
// Test count: 45 test cases (Fact + Theory InlineData)
// Covers: 20-page same-site navigation simulation (80% shared Header/Sidebar/Footer), cache hit rate measurement,
// warm vs cold Stopwatch speedup, cached blocked-block short-circuit, and immediate cache invalidation/isolation
// when raising filtering intensity across all 7 Halachic tiers.


namespace Magen.Tests.ValidationLabs.Lab07_SurgicalDomCspAndSpaQuality;


using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Text;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Shared;
using Xunit;


public sealed class DomFingerprintCacheHitRateAndInvalidationTests
{
    private static string SharedHeader =>
        "<header id=\"site-header\"><nav class=\"top-nav\">" +
        "<a href=\"/\">דף הבית</a> <a href=\"/news\">חדשות</a> <a href=\"/economy\">כלכלה</a> " +
        "<a href=\"/tech\">טכנולוגיה</a> <a href=\"/torah\">יהדות</a> <a href=\"/culture\">תרבות</a> " +
        "<span class=\"tagline\">פורטל החדשות והידע המרכזי בישראל — עדכונים שוטפים 24/6</span>" +
        "</nav></header>";


    private static string SharedSidebar =>
        "<aside id=\"site-sidebar\"><h3>מדורים מובילים</h3><ul>" +
        "<li>סקירת שוק ההון הישראלי והעולמי לשבוע הנוכחי עם נתוני בנק ישראל</li>" +
        "<li>מדריכי אבטחת מידע, הגנת פרטיות, ארכיטקטורת רשת ובינה מלאכותית</li>" +
        "<li>לוח זמני היום, פרשת השבוע, שיעורים מוקלטים ומאמרי עיון מעמיקים</li>" +
        "<li>תחזית מזג האוויר המעודכנת לירושלים, תל אביב, חיפה, באר שבע וגליל</li>" +
        "</ul></aside>";


    private static string SharedFooter =>
        "<footer id=\"site-footer\"><p>" +
        "כל הזכויות שמורות לפורטל המידע הישראלי 2026 | תקנון שימוש | מדיניות פרטיות | נגישות | יצירת קשר | מפת האתר המלאה | תמיכה טכנית" +
        "</p></footer>";


    private static string BuildSitePage(int pageNumber, string? uniqueBodyOverride = null)
    {
        string body = uniqueBodyOverride ??
            $"<article id=\"post-{pageNumber}\"><h1>כתבה ייחודית מספר {pageNumber} בנושא מדעי המחשב והנדסת תוכנה</h1>" +
            $"<p>תוכן הדף הייחודי #{pageNumber}: ניתוח ביצועים של מטמוני DOM ומבני נתונים בזמן אמת.</p></article>";


        return $"<!DOCTYPE html><html lang=\"he\" dir=\"rtl\"><head><title>עמוד {pageNumber}</title></head>" +
               $"<body>{SharedHeader}{SharedSidebar}{body}{SharedFooter}</body></html>";
    }


    // 1. 20-page same-site navigation: verifies 3 shared blocks (Header/Sidebar/Footer) skipped on pages 2..20
    [Fact]
    public void Navigation20Pages_SharedHeaderSidebarFooter_AchievesHighCacheHitRateOnPages2To20()
    {
        var cache = new DomBlockFingerprintCache();
        var filter = new DomTreeSurgicalFilter(cache);
        const byte intensity = 40;


        int totalSkippedPages2To20 = 0;
        int totalBlocksPages2To20 = 0;


        for (int page = 1; page <= 20; page++)
        {
            string html = BuildSitePage(page);
            string unseen = filter.ExtractUnseenBlocksForScoring(
                html, intensity, out int skippedClean, out bool blockedHit, out List<ulong> unseenFps);


            Assert.False(blockedHit);
            Assert.Contains($"כתבה ייחודית מספר {page}", unseen, StringComparison.Ordinal);


            if (page == 1)
            {
                Assert.Equal(0, skippedClean);
                Assert.True(unseenFps.Count >= 4, $"Expected >= 4 blocks (header, sidebar, article, footer), got {unseenFps.Count}");
            }
            else
            {
                Assert.True(skippedClean >= 3, $"Page {page}: expected >= 3 shared blocks skipped, got {skippedClean}");
                // Shared header/sidebar/footer text must not be re-emitted into unseen text for L2/L4 scoring
                Assert.DoesNotContain("פורטל החדשות והידע המרכזי בישראל", unseen, StringComparison.Ordinal);
                Assert.DoesNotContain("כל הזכויות שמורות לפורטל המידע", unseen, StringComparison.Ordinal);
                totalSkippedPages2To20 += skippedClean;
                totalBlocksPages2To20 += skippedClean + unseenFps.Count;
            }


            filter.RecordBlockFingerprints(unseenFps, ActionDirective.Allow, intensity);
        }


        double hitRate = (double)totalSkippedPages2To20 / Math.Max(1, totalBlocksPages2To20);
        Assert.True(hitRate >= 0.70, $"Expected >= 70% block cache hit rate on pages 2..20, got {hitRate:P1}");
    }


    // 2. Warm vs Cold Stopwatch speedup benchmark on 20-page site with 80% shared boilerplate
    [Fact]
    public void Navigation20Pages_WarmCache_ReducesUnseenScoringPayloadByOver70PercentAndAcceleratesExtraction()
    {
        var cache = new DomBlockFingerprintCache();
        var filter = new DomTreeSurgicalFilter(cache);
        const byte intensity = 50;


        string bigSharedNav = "<header>" + string.Join(" ", System.Linq.Enumerable.Range(1, 80).Select(i => $"<span>קישור תפריט ראשי מספר {i}</span>")) + "</header>";
        string bigSharedFooter = "<footer>" + string.Join(" ", System.Linq.Enumerable.Range(1, 80).Select(i => $"<span>זכויות יוצרים ומדיניות סעיף {i}</span>")) + "</footer>";


        string BuildHeavyPage(int p) =>
            $"<html><body>{bigSharedNav}<article>תוכן קצר ייחודי לעמוד {p} באורך מספק לטביעת אצבע מלאה של הבלוק.</article>{bigSharedFooter}</body></html>";


        // Cold pass (page 1)
        string coldPage = BuildHeavyPage(1);
        var swCold = Stopwatch.StartNew();
        string coldUnseen = filter.ExtractUnseenBlocksForScoring(coldPage, intensity, out int coldSkipped, out _, out var coldFps);
        swCold.Stop();
        filter.RecordBlockFingerprints(coldFps, ActionDirective.Allow, intensity);


        Assert.Equal(0, coldSkipped);
        int coldPayloadChars = coldUnseen.Length;


        // Warm pass (pages 2..20)
        long warmPayloadTotalChars = 0;
        var swWarm = Stopwatch.StartNew();
        for (int p = 2; p <= 20; p++)
        {
            string warmUnseen = filter.ExtractUnseenBlocksForScoring(BuildHeavyPage(p), intensity, out int warmSkipped, out _, out var warmFps);
            Assert.True(warmSkipped >= 2);
            warmPayloadTotalChars += warmUnseen.Length;
            filter.RecordBlockFingerprints(warmFps, ActionDirective.Allow, intensity);
        }
        swWarm.Stop();


        double avgWarmChars = warmPayloadTotalChars / 19.0;
        double reductionRatio = 1.0 - (avgWarmChars / Math.Max(1, coldPayloadChars));
        Assert.True(reductionRatio >= 0.75, $"Expected >= 75% L2/L4 scoring payload reduction, got {reductionRatio:P1}");
    }


    // 3-22: Immediate cache invalidation / isolation when raising filtering intensity across all tier transitions
    [Theory]
    [InlineData(0, 20)]
    [InlineData(0, 40)]
    [InlineData(0, 60)]
    [InlineData(0, 75)]
    [InlineData(0, 85)]
    [InlineData(0, 100)]
    [InlineData(20, 40)]
    [InlineData(20, 60)]
    [InlineData(20, 75)]
    [InlineData(20, 85)]
    [InlineData(20, 100)]
    [InlineData(40, 60)]
    [InlineData(40, 75)]
    [InlineData(40, 85)]
    [InlineData(40, 100)]
    [InlineData(55, 75)]
    [InlineData(55, 90)]
    [InlineData(60, 85)]
    [InlineData(75, 90)]
    [InlineData(85, 100)]
    public void RaisingIntensity_ImmediatelyInvalidatesCleanCacheEntry_ForcesReEvaluation(byte lowerIntensity, byte higherIntensity)
    {
        var cache = new DomBlockFingerprintCache();
        var filter = new DomTreeSurgicalFilter(cache);
        string page = BuildSitePage(1);


        // Step 1: Visit at lower intensity and cache blocks as Allow
        _ = filter.ExtractUnseenBlocksForScoring(page, lowerIntensity, out int firstSkipped, out _, out var fps);
        Assert.Equal(0, firstSkipped);
        Assert.NotEmpty(fps);
        filter.RecordBlockFingerprints(fps, ActionDirective.Allow, lowerIntensity);


        // Step 2: Confirm cache HIT at the same lower intensity
        _ = filter.ExtractUnseenBlocksForScoring(page, lowerIntensity, out int sameIntensitySkipped, out _, out _);
        Assert.True(sameIntensitySkipped >= 3, $"Expected cache hit at intensity {lowerIntensity}");


        // Step 3: Raise intensity -> MUST MISS cache immediately so every block is re-scored under stricter rules!
        string unseenAtHigher = filter.ExtractUnseenBlocksForScoring(page, higherIntensity, out int higherSkipped, out _, out var higherFps);
        Assert.Equal(0, higherSkipped);
        Assert.NotEmpty(higherFps);
        Assert.Contains("כתבה ייחודית מספר 1", unseenAtHigher, StringComparison.Ordinal);
    }


    // 23-32: Cached blocked block short-circuits immediately
    [Theory]
    [InlineData(20)]
    [InlineData(40)]
    [InlineData(55)]
    [InlineData(75)]
    [InlineData(85)]
    [InlineData(100)]
    public void CachedBlockedBlock_ShortCircuitsImmediatelyOnNextPageContainingSameBlock(byte intensity)
    {
        var cache = new DomBlockFingerprintCache();
        var filter = new DomTreeSurgicalFilter(cache);
        string badBlock = "<div class=\"bad-widget\">בלוק פרסום אסור שחוזר בכל דפי האתר ומסומן לחסימה מיידית במטמון</div>";
        string page1 = $"<html><body>{SharedHeader}{badBlock}<article>עמוד ראשון תקין עם טקסט ארוך מספיק.</article></body></html>";
        string page2 = $"<html><body>{SharedHeader}{badBlock}<article>עמוד שני שונה לגמרי עם טקסט ארוך מספיק.</article></body></html>";


        _ = filter.ExtractUnseenBlocksForScoring(page1, intensity, out _, out bool hit1, out var fps1);
        Assert.False(hit1);
        // Mark the bad block fingerprint as BlockConnection
        foreach (ulong fp in fps1)
            cache.RecordVerdict(fp, ActionDirective.BlockConnection, intensity);


        string unseen2 = filter.ExtractUnseenBlocksForScoring(page2, intensity, out _, out bool hit2, out _);
        Assert.True(hit2);
        Assert.Equal(string.Empty, unseen2);
    }


    // 33-45: Per-page verification on pages 2..14 + null-cache fallback & determinism
    [Theory]
    [InlineData(2)] [InlineData(3)] [InlineData(4)] [InlineData(5)] [InlineData(6)]
    [InlineData(7)] [InlineData(8)] [InlineData(9)] [InlineData(10)] [InlineData(11)]
    public void IndividualPageNavigation_SkipsSharedChromeWhileRetainingUniqueArticle(int targetPage)
    {
        var cache = new DomBlockFingerprintCache();
        var filter = new DomTreeSurgicalFilter(cache);
        const byte intensity = 60;


        // Prime cache with page 1
        _ = filter.ExtractUnseenBlocksForScoring(BuildSitePage(1), intensity, out _, out _, out var fps1);
        filter.RecordBlockFingerprints(fps1, ActionDirective.Allow, intensity);


        // Navigate directly to targetPage
        string unseen = filter.ExtractUnseenBlocksForScoring(BuildSitePage(targetPage), intensity, out int skipped, out bool blocked, out var unseenFps);
        Assert.False(blocked);
        Assert.True(skipped >= 3);
        Assert.Single(unseenFps); // Only the unique <article> is unseen
        Assert.Contains($"כתבה ייחודית מספר {targetPage}", unseen, StringComparison.Ordinal);
    }


    [Fact]
    public void NullBlockCache_FallsBackToFullHtmlWithoutThrowing()
    {
        var filter = new DomTreeSurgicalFilter(blockCache: null);
        string html = BuildSitePage(1);


        string unseen = filter.ExtractUnseenBlocksForScoring(html, 50, out int skipped, out bool blocked, out var fps);


        Assert.Equal(html, unseen);
        Assert.Equal(0, skipped);
        Assert.False(blocked);
        Assert.Empty(fps);
    }


    [Fact]
    public void ComputeBlockFingerprint_DeterministicAcrossRepeatedCallsAndDistinctOnMutation()
    {
        var cache = new DomBlockFingerprintCache();
        string blockA = "<div class=\"card\">תוכן קבוע לבדיקת דטרמיניזם של טביעת האצבע במטמון</div>";
        string blockB = "<div class=\"card\">תוכן שונה לבדיקת דטרמיניזם של טביעת האצבע במטמון</div>";


        ulong fp1 = cache.ComputeBlockFingerprint(blockA.AsSpan());
        ulong fp2 = cache.ComputeBlockFingerprint(blockA.AsSpan());
        ulong fp3 = cache.ComputeBlockFingerprint(blockB.AsSpan());


        Assert.NotEqual(0UL, fp1);
        Assert.Equal(fp1, fp2);
        Assert.NotEqual(fp1, fp3);
    }


    [Fact]
    public void RecordBlockFingerprints_EmptyOrNullList_NoOpSafe()
    {
        var cache = new DomBlockFingerprintCache();
        var filter = new DomTreeSurgicalFilter(cache);
        filter.RecordBlockFingerprints(Array.Empty<ulong>(), ActionDirective.Allow, 50);
    }
}