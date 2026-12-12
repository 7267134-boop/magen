using System;
using System.IO;
using Magen.FastPath;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.MegaSuites.Suite_Algo05_FastPathFusion;

/// <summary>
/// SYS-001..SYS-016: UrlPrefixRuleStore specificity, percent-encoding/traversal normalization,
/// Public Suffix protection, and UnifiedFastAccessGate query-case / dynamic-path / intensity tests.
/// </summary>
public sealed class UrlPrefixAndFastAccessGateTests
{
    [Fact]
    public void SYS_001_UrlPrefix_ParentDeepPathBlock_OverridesSubdomainRootAllow()
    {
        using var store = new UrlPrefixRuleStore();
        store.AddRule("sub.example.com/", ActionDirective.Allow, intensityBucket: 100);
        store.AddRule("example.com/explicit-gallery/", ActionDirective.BlockConnection, intensityBucket: 0);

        bool hit = store.TryEvaluate("sub.example.com", "/explicit-gallery/img.jpg", activeIntensity: 50, out var dir);
        Assert.True(hit);
        Assert.Equal(ActionDirective.BlockConnection, dir);
    }

    [Fact]
    public void SYS_002_UrlPrefix_DeeperPathAllow_OverridesShallowerParentPathBlock()
    {
        using var store = new UrlPrefixRuleStore();
        store.AddRule("example.com/media/", ActionDirective.BlockConnection, intensityBucket: 0);
        store.AddRule("sub.example.com/media/kosher-docs/", ActionDirective.Allow, intensityBucket: 100);

        bool hit = store.TryEvaluate("sub.example.com", "/media/kosher-docs/lesson.pdf", activeIntensity: 50, out var dir);
        Assert.True(hit);
        Assert.Equal(ActionDirective.Allow, dir);
    }

    [Fact]
    public void SYS_003_UrlPrefix_EqualSpecificity_DenyBiasWins()
    {
        using var store = new UrlPrefixRuleStore();
        store.AddRule("example.com/section/", ActionDirective.Allow, intensityBucket: 100);
        store.AddRule("example.com/section/", ActionDirective.BlockConnection, intensityBucket: 0);

        bool hit = store.TryEvaluate("example.com", "/section/page.html", activeIntensity: 50, out var dir);
        Assert.True(hit);
        Assert.Equal(ActionDirective.BlockConnection, dir);
    }

    [Fact]
    public void SYS_004_UrlPrefix_PercentEncodingSinglePass_NormalizedAndMatched()
    {
        using var store = new UrlPrefixRuleStore();
        store.AddRule("example.com/explicit/", ActionDirective.BlockConnection, intensityBucket: 0);

        bool hit = store.TryEvaluate("example.com", "/%65xplicit/video.mp4", activeIntensity: 50, out var dir);
        Assert.True(hit);
        Assert.Equal(ActionDirective.BlockConnection, dir);
    }

    [Fact]
    public void SYS_005_UrlPrefix_MultiPassPercentEncoding_UpToThreePassesNormalized()
    {
        using var store = new UrlPrefixRuleStore();
        store.AddRule("example.com/explicit/", ActionDirective.BlockConnection, intensityBucket: 0);

        // Triple-encoded "/safe/%25252e%25252e/explicit/a.jpg" -> "/explicit/a.jpg"
        bool hit = store.TryEvaluate("example.com", "/safe/%25252e%25252e/explicit/a.jpg", activeIntensity: 50, out var dir);
        Assert.True(hit);
        Assert.Equal(ActionDirective.BlockConnection, dir);
    }

    [Fact]
    public void SYS_006_UrlPrefix_PathTraversalDotDot_NormalizedBeforeMatch()
    {
        using var store = new UrlPrefixRuleStore();
        store.AddRule("example.com/explicit/", ActionDirective.BlockConnection, intensityBucket: 0);

        bool hit = store.TryEvaluate("example.com", "/kosher/../explicit/img.jpg", activeIntensity: 50, out var dir);
        Assert.True(hit);
        Assert.Equal(ActionDirective.BlockConnection, dir);
    }

    [Fact]
    public void SYS_007_UrlPrefix_BackslashAndDotSegment_NormalizedBeforeMatch()
    {
        using var store = new UrlPrefixRuleStore();
        store.AddRule("example.com/explicit/", ActionDirective.BlockConnection, intensityBucket: 0);

        bool hit = store.TryEvaluate("example.com", @"\safe\.\..\explicit\clip.mp4", activeIntensity: 50, out var dir);
        Assert.True(hit);
        Assert.Equal(ActionDirective.BlockConnection, dir);
    }

    [Fact]
    public void SYS_008_UrlPrefix_PublicSuffixProtection_RejectsBareCoIlAcIlGovIl()
    {
        using var store = new UrlPrefixRuleStore();
        store.AddRule("co.il/", ActionDirective.Allow, intensityBucket: 100);
        store.AddRule("ac.il/", ActionDirective.BlockConnection, intensityBucket: 0);
        store.AddRule("gov.il/", ActionDirective.Allow, intensityBucket: 100);

        Assert.False(store.TryEvaluate("random.co.il", "/", activeIntensity: 50, out _));
        Assert.False(store.TryEvaluate("uni.ac.il", "/", activeIntensity: 50, out _));
        Assert.False(store.TryEvaluate("portal.gov.il", "/", activeIntensity: 50, out _));
    }

    [Fact]
    public void SYS_009_UrlPrefix_PublicSuffixProtection_AllowsRegistrableThreeLabelDomain()
    {
        using var store = new UrlPrefixRuleStore();
        store.AddRule("news.co.il/gossip/", ActionDirective.BlockConnection, intensityBucket: 0);

        bool hit = store.TryEvaluate("m.news.co.il", "/gossip/article1", activeIntensity: 50, out var dir);
        Assert.True(hit);
        Assert.Equal(ActionDirective.BlockConnection, dir);
    }

    [Fact]
    public void SYS_010_FastAccessGate_QueryValuesPreserveCase_KeysLowercased()
    {
        string k1 = UnifiedFastAccessGate.NormalizeUrlCacheKey("youtube.com", "/watch?V=dQw4w9WgXcQ&List=PL123AbC", out _);
        string k2 = UnifiedFastAccessGate.NormalizeUrlCacheKey("youtube.com", "/watch?v=dqw4w9wgxcq&list=pl123abc", out _);

        Assert.Equal("youtube.com/watch?v=dQw4w9WgXcQ&list=PL123AbC", k1);
        Assert.NotEqual(k1, k2);
    }

    [Fact]
    public void SYS_011_FastAccessGate_StripsTrackingParams_KeepsSemanticParams()
    {
        string key = UnifiedFastAccessGate.NormalizeUrlCacheKey(
            "example.com",
            "/search?utm_source=ads&Q=TorahStudy&fbclid=xyz123&gclid=abc#top",
            out bool isDynamic);

        Assert.Equal("example.com/search?q=TorahStudy", key);
        Assert.True(isDynamic);
    }

    [Fact]
    public void SYS_012_FastAccessGate_SlashS_DoesNotMatchStaticOrSettings()
    {
        Assert.True(UnifiedFastAccessGate.IsDynamicSearchPath("/s".AsSpan()));
        Assert.True(UnifiedFastAccessGate.IsDynamicSearchPath("/s/query".AsSpan()));
        Assert.False(UnifiedFastAccessGate.IsDynamicSearchPath("/static/app.js".AsSpan()));
        Assert.False(UnifiedFastAccessGate.IsDynamicSearchPath("/settings/profile".AsSpan()));
        Assert.False(UnifiedFastAccessGate.IsDynamicSearchPath("/sports/news".AsSpan()));
    }

    [Fact]
    public void SYS_013_FastAccessGate_LongUrlOver512Chars_NeverCollapsesToHostRoot()
    {
        string longQuery = "/watch?v=" + new string('A', 600);
        string key = UnifiedFastAccessGate.NormalizeUrlCacheKey("example.com", longQuery, out bool isDynamic);

        Assert.NotEqual("example.com/", key);
        Assert.Contains("?v=", key, StringComparison.Ordinal);
        Assert.True(isDynamic);
    }

    [Fact]
    public void SYS_014_FastAccessGate_PassesActiveIntensity_ToDomainVerdictEngine()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "magen_sys014_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            using var disk = new ShardedDiskVerdictStore(tempDir, enableEncryption: false);
            using var rules = new RadixRuleSet();
            using var dns = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, diskVerdictStore: disk);
            var rep = new SiteReputationStore();
            var gate = new UnifiedFastAccessGate(dns, disk, rep);

            // Gambling TLD ".casino" is unclear at intensity < 15, blocked at intensity >= 15.
            var lowDecision = gate.EvaluateDomainFast("lucky777.casino", activeIntensity: 5);
            var highDecision = gate.EvaluateDomainFast("lucky777.casino", activeIntensity: 60);

            Assert.NotEqual(VerdictKind.Block, lowDecision.DomainVerdict);
            Assert.Equal(VerdictKind.Block, highDecision.DomainVerdict);
            Assert.Equal("L1_DnsBlock", highDecision.SourceStage);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void SYS_015_FastAccessGate_L1DnsBlock_PrecedesUrlPrefixAllow()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "magen_sys015_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            using var disk = new ShardedDiskVerdictStore(tempDir, enableEncryption: false);
            using var rules = new RadixRuleSet();
            rules.Block("badsite.example");
            using var dns = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, diskVerdictStore: disk);
            using var prefixStore = new UrlPrefixRuleStore();
            prefixStore.AddRule("badsite.example/safe/", ActionDirective.Allow, intensityBucket: 100);
            var gate = new UnifiedFastAccessGate(dns, disk, new SiteReputationStore(), prefixStore);

            var decision = gate.EvaluateUrlFast("badsite.example", "/safe/page", activeIntensity: 50);
            Assert.True(decision.IsResolved);
            Assert.Equal(ActionDirective.BlockConnection, decision.Directive);
            Assert.Equal("L1_DnsBlock", decision.SourceStage);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void SYS_016_FastAccessGate_UrlGraylistDiskEntry_NeverPromotedToResolvedAllow()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "magen_sys016_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            using var disk = new ShardedDiskVerdictStore(tempDir, enableEncryption: false);
            using var rules = new RadixRuleSet();
            using var dns = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, diskVerdictStore: disk);
            var gate = new UnifiedFastAccessGate(dns, disk, new SiteReputationStore());

            string normKey = UnifiedFastAccessGate.NormalizeUrlCacheKey("grayhost.org", "/forum/thread1", out _);
            var (lo, hi) = disk.ComputeBlindKey(VerdictNamespace.UrlPrefix, normKey);
            disk.PutCostAware(
                VerdictNamespace.UrlPrefix, lo, ActionDirective.Allow, 50,
                ComputeCostTier.L4OnnxText, ContentVolatility.SemiStatic,
                isGraylist: true, secondaryHash64: hi, riskScore: 0.55);

            var decision = gate.EvaluateUrlFast("grayhost.org", "/forum/thread1", activeIntensity: 50);
            Assert.False(decision.IsResolved);
            Assert.Equal(SiteReputationState.Graylist, decision.ReputationState);
            Assert.Equal("L05_UrlGrayPrior", decision.SourceStage);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }
}
