using System;
using System.Collections.Generic;
using System.IO;
using CsCheck;
using Magen.FastPath;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave08;

/// <summary>
/// Wave 08 Shabbat Council Red-Team Hardening & Seeded Property-Based Tests (SCR-20261222-08).
/// All CsCheck properties use deterministic fixed seeds and threads: 1 for 0-flake determinism.
/// </summary>
public sealed class Wave08_ShabbatCouncilHardeningTests : IDisposable
{
    private readonly string _tempDir;

    public Wave08_ShabbatCouncilHardeningTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "magen_w08_hardening_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
                Directory.Delete(_tempDir, recursive: true);
        }
        catch { /* best effort */ }
    }

    private static CategorizedDomainIndex BuildIndex(params (string Domain, DnsCategory Category)[] entries)
    {
        var list = new List<KeyValuePair<string, DnsCategory>>(entries.Length);
        foreach (var (d, c) in entries)
            list.Add(new KeyValuePair<string, DnsCategory>(d, c));
        return CategorizedDomainIndex.Build(list);
    }

    // =========================================================================
    // 1. Seeded CsCheck Property-Based Invariants (threads: 1)
    // =========================================================================

    [Fact]
    public void HARDEN_01_CsCheck_CategorizedDomainIndex_ParentBlockAlwaysPropagatesToNonProtectedSubdomains()
    {
        var labelGen = Gen.String[Gen.Char.AlphaNumeric, 2, 10];
        var blockCatGen = Gen.OneOfConst(
            DnsCategory.Adult,
            DnsCategory.Gambling,
            DnsCategory.MalwarePhishing,
            DnsCategory.DrugsViolence,
            DnsCategory.DualUseRequireDeepInspect);

        Gen.Select(labelGen, labelGen, blockCatGen).Sample((sub, root, cat) =>
        {
            string parent = $"{root.ToLowerInvariant()}.example";
            string child = $"{sub.ToLowerInvariant()}.{parent}";
            var idx = BuildIndex(
                (parent, cat),
                (child, DnsCategory.GlobalClean));

            Assert.True(idx.TryLookupWithSuffixes(child, out var resolved, out _));
            Assert.True((resolved & cat) == cat, $"Expected parent category {cat} to propagate to {child}, got {resolved}");
        }, iter: 120, seed: "W08_CAT_PROP_01", threads: 1);
    }

    [Fact]
    public void HARDEN_02_CsCheck_CategorizedDomainIndex_ProtectedAllowSubdomainExemptsParentBlock()
    {
        var labelGen = Gen.String[Gen.Char.AlphaNumeric, 2, 10];
        var blockCatGen = Gen.OneOfConst(
            DnsCategory.Adult,
            DnsCategory.Gambling,
            DnsCategory.SocialMedia);

        Gen.Select(labelGen, labelGen, blockCatGen).Sample((sub, root, cat) =>
        {
            string parent = $"{root.ToLowerInvariant()}.example";
            string child = $"{sub.ToLowerInvariant()}.{parent}";
            var idx = BuildIndex(
                (parent, cat),
                (child, DnsCategory.TorahEdu));

            Assert.True(idx.TryLookupWithSuffixes(child, out var resolved, out _));
            Assert.Equal(DnsCategory.TorahEdu, resolved);
            Assert.Equal(DnsCategory.None, resolved & cat);
        }, iter: 100, seed: "W08_CAT_EXEMPT_02", threads: 1);
    }

    [Fact]
    public void HARDEN_03_CsCheck_DnsHeuristicAnalyzer_MalformedPunycodeSiblingNeverMasksHomograph()
    {
        var prefixGen = Gen.OneOfConst("xn--!!!", "xn--zzz999invalid", "xn--", "xn--a-");
        var evilLabels = Gen.OneOfConst("xn--pple-43d", "xn--pypal-4ve", "xn--gogle-rce");

        Gen.Select(prefixGen, evilLabels).Sample((badLabel, evilLabel) =>
        {
            string domain = $"{badLabel}.{evilLabel}.com";
            var res = DnsHeuristicAnalyzer.Analyze(domain, intensity: 75);
            Assert.Equal(VerdictKind.Block, res.Verdict);
            Assert.NotEqual("idn:malformed-punycode", res.MatchedRule);
            Assert.True(res.RiskScore >= 0.95, $"Expected real homograph risk >= 0.95 for {domain}, got {res.RiskScore} ({res.MatchedRule})");
        }, iter: 80, seed: "W08_IDN_SIBLING_03", threads: 1);
    }

    [Fact]
    public void HARDEN_04_CsCheck_DomainVerdictEngine_IntensityOverride95AlwaysEnforcesWhitelistOnlyOnUnknown()
    {
        var labelGen = Gen.String[Gen.Char.AlphaNumeric, 3, 12];
        using var engine = new DomainVerdictEngine(
            blockedFilter: new DnsBlocklistProvider(),
            rules: new RadixRuleSet(),
            cache: new VerdictCache(),
            dynamicLists: new DynamicListStore(new ResourceGovernor(IntensityProfile.FromIntensity(50.0))));

        labelGen.Sample(label =>
        {
            string domain = $"{label.ToLowerInvariant()}.unlisted-w08.example";
            var mehadrin = engine.Evaluate(domain, (byte)95);
            var moderate = engine.Evaluate(domain, (byte)50);

            Assert.Equal(VerdictKind.Block, mehadrin);
            Assert.NotEqual(VerdictKind.Allow, moderate);
        }, iter: 100, seed: "W08_INTENSITY_04", threads: 1);
    }

    [Fact]
    public void HARDEN_05_CsCheck_SiteReputationStore_TierEscalationNeverAllowsLenientFastAllow()
    {
        var hostGen = Gen.String[Gen.Char.AlphaNumeric, 4, 10];
        Gen.Select(hostGen, Gen.Int[15, 30]).Sample((hostLabel, count) =>
        {
            uint now = 1_700_000_000u;
            var rep = new SiteReputationStore(() => now);
            string host = $"{hostLabel.ToLowerInvariant()}.tierprop.example";

            for (int i = 0; i < count; i++)
            {
                now += 900;
                rep.RecordObservationForIntensity(host, $"/p{i}", true, ComputeCostTier.L4OnnxText, 0.01, intensityBucket: 30);
            }

            var strict = rep.GetReputationForIntensity(host, "/", activeIntensity: 95);
            Assert.NotEqual(SiteReputationState.FastAllow, strict.State);
        }, iter: 40, seed: "W08_TIER_PROP_05", threads: 1);
    }

    [Fact]
    public void HARDEN_06_CsCheck_DnsAdaptiveLearningEngine_PartialSanitizationNeverPromotesClean()
    {
        var dirGen = Gen.OneOfConst(ActionDirective.RemoveNode, ActionDirective.BlurNode);
        var countGen = Gen.Int[1, 60];

        Gen.Select(dirGen, countGen).Sample((directive, n) =>
        {
            var cache = new DnsFeedbackCache();
            var engine = new DnsAdaptiveLearningEngine(cache);
            long t0 = new DateTime(2026, 12, 22, 12, 0, 0, DateTimeKind.Utc).Ticks;

            for (int i = 0; i < n; i++)
            {
                long ts = t0 + (i / 10) * DnsAdaptiveLearningEngine.CleanTimeWindowTicks;
                engine.RecordDownstreamVerdict("prop-partial.example", directive, 0.9, "partial", ts, $"/item/{i}");
            }

            Assert.Equal(0L, engine.CleanPromotions);
            Assert.False(cache.TryGet("prop-partial.example", t0 + 1, out var v) && v == VerdictKind.Allow);
        }, iter: 40, seed: "W08_PARTIAL_06", threads: 1);
    }

    // =========================================================================
    // 2. Cross-Track End-to-End Red-Team Scenarios
    // =========================================================================

    [Fact]
    public void HARDEN_07_CrossTrack_DualUsePlusHomepageBlock_NeverFastAllows()
    {
        string dir = Path.Combine(_tempDir, "ct07");
        uint now = 1_700_000_000u;

        var catProvider = new CategorizedDnsIndexProvider();
        catProvider.Swap(BuildIndex(("hybrid.example", DnsCategory.DualUseRequireDeepInspect)));

        var engine = new DomainVerdictEngine(
            blockedFilter: new DnsBlocklistProvider(),
            rules: new RadixRuleSet(),
            cache: new VerdictCache(),
            dynamicLists: new DynamicListStore(new ResourceGovernor(IntensityProfile.FromIntensity(50.0))),
            categorizedIndex: catProvider);

        using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0, shardCount: 2, nowUnixSeconds: () => now, enableEncryption: true);
        store.ResizeQuotaBytes(16L * 1024 * 1024);

        var rep = new SiteReputationStore(() => now);
        var gate = new UnifiedFastAccessGate(engine, store, rep);

        for (int i = 0; i < 25; i++)
        {
            now += 900;
            gate.RecordVerdictFeedback("hybrid.example", $"/safe/{i}", ActionDirective.Allow, 50, ComputeCostTier.L4OnnxText, ContentVolatility.SemiStatic, 0.01, isGraylist: true);
        }
        now += 60;
        gate.RecordVerdictFeedback("hybrid.example", "/", ActionDirective.BlockConnection, 50, ComputeCostTier.L4OnnxVision, ContentVolatility.Volatile, 0.95, isGraylist: true);

        var decision = gate.EvaluateUrlFast("hybrid.example", "/new-unseen", 50);
        Assert.False(decision.IsResolved);
        Assert.Equal("L1_DualUseRequireDeepInspect", decision.SourceStage);
        Assert.Equal(SiteReputationState.Graylist, decision.ReputationState);
        Assert.Equal(RiskSpectrumBand.AmberSuspicious, decision.SpectrumBand);
        Assert.NotEqual(SiteReputationState.FastAllow, rep.GetReputationForIntensity("hybrid.example", "/", 50).State);
        Assert.Equal(0L, store.TamperDetectedCount);
    }

    [Fact]
    public void HARDEN_08_CrossTrack_ZeroGbResize_AdaptiveLearning_FeedbackAndPersistence()
    {
        string dir = Path.Combine(_tempDir, "ct08");
        uint now = 1_700_000_000u;

        using (var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0, shardCount: 2, nowUnixSeconds: () => now, enableEncryption: true))
        {
            store.ResizeQuotaBytes(16L * 1024 * 1024);
            var cache = new DnsFeedbackCache();
            var rep = new SiteReputationStore(() => now);
            var adaptive = new DnsAdaptiveLearningEngine(cache, diskStore: store, reputationStore: rep);

            long t0 = new DateTime(2026, 12, 22, 12, 0, 0, DateTimeKind.Utc).Ticks;
            adaptive.RecordDownstreamVerdict("bad-site.example", ActionDirective.BlockConnection, 0.99, "bad", t0, "/a");
            adaptive.RecordDownstreamVerdict("bad-site.example", ActionDirective.BlockConnection, 0.99, "bad", t0 + DnsAdaptiveLearningEngine.CleanTimeWindowTicks, "/b");
            store.Flush();
        }

        using (var reopened = new ShardedDiskVerdictStore(dir, maxDiskBytes: 16L * 1024 * 1024, shardCount: 2, nowUnixSeconds: () => now + 60, enableEncryption: true))
        {
            var (lo, hi) = reopened.ComputeBlindKey(VerdictNamespace.Domain, "bad-site.example");
            Assert.True(reopened.TryGet(VerdictNamespace.Domain, lo, 50, out var entry, hi));
            Assert.Equal(ActionDirective.BlockConnection, (ActionDirective)entry.Verdict);
            Assert.Equal(0L, reopened.TamperDetectedCount);
        }
    }

    [Theory]
    [InlineData("xn--pple-43d.com")]       // Cyrillic а
    [InlineData("xn--gogle-rce.com")]      // Greek ο
    [InlineData("xn--80ak6aa92e.com")]     // Cyrillic apple
    [InlineData("xn--pypal-4ve.com")]      // Cyrillic а in paypal
    [InlineData("xn--amzon-3ve.com")]      // Cyrillic а in amazon
    [InlineData("xn--fcbook-2ve.com")]     // Cyrillic in facebook
    public void HARDEN_09_DomainVerdictEngine_HomographPhishingDomains_NotAllowed(string domain)
    {
        using var engine = new DomainVerdictEngine(
            blockedFilter: new DnsBlocklistProvider(),
            rules: new RadixRuleSet(),
            cache: new VerdictCache(),
            dynamicLists: new DynamicListStore(new ResourceGovernor(IntensityProfile.FromIntensity(50.0))));

        var res = DnsHeuristicAnalyzer.Analyze(domain, intensity: 75);
        Assert.Equal(VerdictKind.Block, res.Verdict);
        Assert.True(res.RiskScore >= 0.45, $"Expected homograph detection for {domain}, got {res.RiskScore}");
        var verdict = engine.Evaluate(domain, (byte)75);
        Assert.Equal(VerdictKind.Block, verdict);
    }

    [Theory]
    [InlineData("sub.adult-root.example", DnsCategory.Adult, DnsCategory.GlobalClean)]
    [InlineData("cdn.gambling-root.example", DnsCategory.Gambling, DnsCategory.None)]
    [InlineData("api.malware-root.example", DnsCategory.MalwarePhishing, DnsCategory.GlobalClean)]
    [InlineData("m.drugs-root.example", DnsCategory.DrugsViolence, DnsCategory.IlCommerceServices)]
    [InlineData("media.dual-root.example", DnsCategory.DualUseRequireDeepInspect, DnsCategory.GlobalClean)]
    public void HARDEN_10_CategorizedDomainIndex_ParentMaskOverridesWeakSubdomainCategory(
        string subdomain,
        DnsCategory parentCat,
        DnsCategory subCat)
    {
        string parent = subdomain[(subdomain.IndexOf('.') + 1)..];
        var idx = subCat == DnsCategory.None
            ? BuildIndex((parent, parentCat))
            : BuildIndex((parent, parentCat), (subdomain, subCat));

        Assert.True(idx.TryLookupWithSuffixes(subdomain, out var resolved, out _));
        Assert.True((resolved & parentCat) == parentCat);
    }
}
