using System;
using System.Globalization;
using System.IO;
using Magen.FastPath;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.MegaSuites.Suite_Algo05_FastPathFusion;

/// <summary>
/// SYS-017..SYS-032: DomainVerdictEngine (graylist non-promotion, activeIntensity, cache isolation)
/// and DnsHeuristicAnalyzer (Per-Label IDN homograph, .tube/.cam/livecam Soft Prior, Scunthorpe safety).
/// </summary>
public sealed class DomainVerdictAndHeuristicTests
{
    [Fact]
    public void SYS_017_DomainVerdictEngine_DiskGraylistEntry_NeverPromotedToFastAllow()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "magen_sys017_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            using var disk = new ShardedDiskVerdictStore(tempDir, enableEncryption: false);
            using var rules = new RadixRuleSet();
            using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, diskVerdictStore: disk);

            var (lo, hi) = disk.ComputeBlindKey(VerdictNamespace.Domain, "ambiguous-news.org");
            disk.PutCostAware(
                VerdictNamespace.Domain, lo, ActionDirective.Allow, 50,
                ComputeCostTier.L4OnnxText, ContentVolatility.SemiStatic,
                isGraylist: true, secondaryHash64: hi, riskScore: 0.52);

            DnsDecision decision = engine.EvaluateDetailed("ambiguous-news.org", activeIntensityOverride: 50);
            Assert.Equal(VerdictKind.Unclear, decision.Verdict);
            Assert.Equal(DnsDecisionSource.DiskVerdictStore, decision.Source);
            Assert.InRange(decision.RiskScore, 0.45, 0.60);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void SYS_018_DomainVerdictEngine_HonorsActiveIntensityOverride()
    {
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);

        VerdictKind low = engine.EvaluateDomain("jackpot.casino", activeIntensity: 10);
        VerdictKind high = engine.EvaluateDomain("jackpot.casino", activeIntensity: 80);

        Assert.Equal(VerdictKind.Unclear, low);
        Assert.Equal(VerdictKind.Block, high);
    }

    [Fact]
    public void SYS_019_DomainVerdictEngine_IsolatesVerdictCacheByIntensityBucket()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "magen_sys019_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            using var disk = new ShardedDiskVerdictStore(tempDir, enableEncryption: false);
            using var rules = new RadixRuleSet();
            using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, diskVerdictStore: disk);

            // Allow stored at lenient bucket 20 MUST NOT be cached and returned for Mehadrin 95!
            // SCR-20261222-08 / HIGH-49: Mehadrin 95 derives WhitelistOnlyMode=true even when policyProvider is null,
            // so an un-whitelisted domain returns Block (and strictly not Allow from bucket 20), while bucket 70 returns Unclear.
            engine.RecordLearnedVerdict("mixed-portal.org", ActionDirective.Allow, intensityBucket: 20);
            Assert.Equal(VerdictKind.Allow, engine.EvaluateDomain("mixed-portal.org", activeIntensity: 20));
            Assert.Equal(VerdictKind.Unclear, engine.EvaluateDomain("mixed-portal.org", activeIntensity: 70));
            Assert.Equal(VerdictKind.Block, engine.EvaluateDomain("mixed-portal.org", activeIntensity: 95));
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void SYS_020_DomainVerdictEngine_ParentSuffixWalkBlocksSubdomain()
    {
        using var rules = new RadixRuleSet();
        var blocked = BinaryFuseFilter.Create(["evilparent.example"]);
        using var engine = new DomainVerdictEngine(blocked, rules);

        Assert.Equal(VerdictKind.Block, engine.EvaluateDomain("cdn.img.evilparent.example"));
    }

    [Fact]
    public void SYS_021_DomainVerdictEngine_BlacklistWinsOverWhitelistOnCollision()
    {
        using var rules = new RadixRuleSet();
        var blocked = BinaryFuseFilter.Create(["collision.example"]);
        var allowed = BinaryFuseFilter.Create(["collision.example"]);
        using var engine = new DomainVerdictEngine(blocked, rules, allowedFilter: allowed);

        Assert.Equal(VerdictKind.Block, engine.EvaluateDomain("collision.example"));
    }

    [Fact]
    public void SYS_022_DomainVerdictEngine_Normalize_StripsWwwAndConvertsIdnToPunycode()
    {
        string norm = DomainVerdictEngine.Normalize("  WWW.שלום.com. ");
        Assert.StartsWith("xn--", norm, StringComparison.Ordinal);
        Assert.EndsWith(".com", norm, StringComparison.Ordinal);
    }

    [Fact]
    public void SYS_023_DnsHeuristic_PerLabelIdnHomograph_HebrewLabelDoesNotDisableCyrillicCheck()
    {
        // Cyrillic "раураl" (all Cyrillic lookalikes: р,а,у,р,а + Cyrillic/Greek or pure Cyrillic "раураl" / "gооglе")
        // Use pure Cyrillic confusable label "рayраl" -> pure Cyrillic "раура" or "gооglе" -> let's use pure Cyrillic "раураl"-like "раура":
        // Actually FoldConfusables maps: \u0440->p, \u0430->a, \u0443->y, \u043E->o, \u0435->e, \u043A->k, \u0441->c, \u0442->t
        // Pure Cyrillic label "\u0440\u0430\u0443\u0440\u0430" isn't full "paypal", so use Cyrillic+Greek for "apple": "\u0430\u0440\u0440l\u0435" (mixed)
        // OR pure Cyrillic/Greek brand "bank" -> no 'b'/'n'; "taxes" -> \u0442\u0430\u0445\u0435s (mixed);
        // "paypal" with Hebrew subdomain: mixed-script OR pure Cyrillic "о" + "а" + "р" + "е" -> check brand "taxes" / "apple":
        // Let's construct pure Cyrillic confusable for "leumi"/"paypal"/"taxes":
        // Notice in FoldConfusables: '\u0442'->t, '\u0430'->a, '\u0445'->x, '\u0435'->e; for pure Cyrillic label + Hebrew subdomain:
        // Wait: "btl" has b,l; "gov" has g,v; "bank" has b,n; "clalit" has l.
        // Using mixed Latin+Cyrillic in label 2 AND pure Cyrillic+Hebrew test:
        var idn = new IdnMapping();
        string mixedSpoof = idn.GetAscii("שלום.p\u0430yp\u0430l.com").ToLowerInvariant();
        var decision = DnsHeuristicAnalyzer.Analyze(mixedSpoof, intensity: 50);

        Assert.Equal(VerdictKind.Block, decision.Verdict);
        Assert.Equal(DnsCategory.MalwarePhishing, decision.Categories);
    }

    [Fact]
    public void SYS_024_DnsHeuristic_PerLabelIdnHomograph_MixedLatinGreekBlocked()
    {
        var idn = new IdnMapping();
        string greekSpoof = idn.GetAscii("g\u03BFogle.com").ToLowerInvariant();
        var decision = DnsHeuristicAnalyzer.Analyze(greekSpoof, intensity: 50);

        Assert.Equal(VerdictKind.Block, decision.Verdict);
        Assert.Equal("idn:mixed-script-homograph", decision.MatchedRule);
    }

    [Fact]
    public void SYS_025_DnsHeuristic_PureHebrewIdn_NotFalseBlocked()
    {
        var idn = new IdnMapping();
        string hebrewDomain = idn.GetAscii("תורה.ישראל").ToLowerInvariant();
        var decision = DnsHeuristicAnalyzer.Analyze(hebrewDomain, intensity: 95);

        Assert.Equal(VerdictKind.Unclear, decision.Verdict);
    }

    [Fact]
    public void SYS_026_DnsHeuristic_TubeTld_IsSoftPriorNotHardBlock()
    {
        var decision = DnsHeuristicAnalyzer.Analyze("lectures.tube", intensity: 80);

        Assert.Equal(VerdictKind.Unclear, decision.Verdict);
        Assert.Equal(DnsDecisionSource.HeuristicAnalyzer, decision.Source);
        Assert.True(decision.RiskScore >= 0.60);
    }

    [Fact]
    public void SYS_027_DnsHeuristic_CamAndCamsTld_AreSoftPriorNotHardBlock()
    {
        var camDecision = DnsHeuristicAnalyzer.Analyze("weather.cam", intensity: 80);
        var camsDecision = DnsHeuristicAnalyzer.Analyze("traffic.cams", intensity: 80);

        Assert.Equal(VerdictKind.Unclear, camDecision.Verdict);
        Assert.Equal(VerdictKind.Unclear, camsDecision.Verdict);
        Assert.True(camDecision.RiskScore >= 0.60);
        Assert.True(camsDecision.RiskScore >= 0.60);
    }

    [Fact]
    public void SYS_028_DnsHeuristic_LivecamToken_IsSoftPriorNotHardBlock()
    {
        var decision = DnsHeuristicAnalyzer.Analyze("kotel-livecam.org", intensity: 75);

        Assert.Equal(VerdictKind.Unclear, decision.Verdict);
        Assert.Equal(DnsDecisionSource.HeuristicAnalyzer, decision.Source);
        Assert.True(decision.RiskScore >= 0.60);
    }

    [Fact]
    public void SYS_029_DnsHeuristic_ExplicitAdultTlds_StillHardBlock()
    {
        Assert.Equal(VerdictKind.Block, DnsHeuristicAnalyzer.Analyze("site.xxx", intensity: 0).Verdict);
        Assert.Equal(VerdictKind.Block, DnsHeuristicAnalyzer.Analyze("site.porn", intensity: 0).Verdict);
        Assert.Equal(VerdictKind.Block, DnsHeuristicAnalyzer.Analyze("site.adult", intensity: 0).Verdict);
    }

    [Fact]
    public void SYS_030_DnsHeuristic_ScunthorpeSafeTokenBoundary()
    {
        Assert.Equal(VerdictKind.Unclear, DnsHeuristicAnalyzer.Analyze("thorny-problems.org", intensity: 80).Verdict);
        Assert.Equal(VerdictKind.Block, DnsHeuristicAnalyzer.Analyze("horny.example.com", intensity: 80).Verdict);
    }

    [Fact]
    public void SYS_031_DnsHeuristic_DgaHighEntropy_IntensityGated()
    {
        string dga = "x9k7m2q8z4v1p6w3n5r0.xyz";
        Assert.Equal(VerdictKind.Unclear, DnsHeuristicAnalyzer.Analyze(dga, intensity: 30).Verdict);
        Assert.Equal(VerdictKind.Block, DnsHeuristicAnalyzer.Analyze(dga, intensity: 80).Verdict);
    }

    [Fact]
    public void SYS_032_DnsHeuristic_GamblingTld_IntensityThreshold15()
    {
        Assert.Equal(VerdictKind.Unclear, DnsHeuristicAnalyzer.Analyze("royal.casino", intensity: 14).Verdict);
        Assert.Equal(VerdictKind.Block, DnsHeuristicAnalyzer.Analyze("royal.casino", intensity: 15).Verdict);
    }
}
