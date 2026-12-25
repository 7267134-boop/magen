namespace Magen.Tests.Wave08;

using System.Globalization;
using Magen.FastPath;
using Magen.Shared;
using Xunit;

/// <summary>
/// SCR-20261222-08 / Wave 08 Agent B Tests:
/// Verifies HIGH-49 (activeIntensityOverride derives DnsFilteringPolicy flags including WhitelistOnlyMode,
/// BlockShortFormVideoDomains, BlockUnverifiedMediaCdn even when provider is lenient or null),
/// HIGH-51 (CategorizedDomainIndex propagates all tiered parent block/gray masks onto non-protected subdomains),
/// and HIGH-55 (per-label IDN punycode decoding, malformed xn-- fail-closed, and expanded Cyrillic Supplement /
/// Greek / Armenian / Cherokee / Latin Extended homograph detection).
/// </summary>
public sealed class Wave08_AgentB_DomainCategorizedAndHomographTests
{
    private sealed class FixedPolicyProvider(double intensity) : IUnifiedPolicyProvider
    {
        private long _version = 1;
        public UnifiedPolicySnapshot Current { get; private set; } = UnifiedPolicySnapshot.Create(intensity);
        public long Version => System.Threading.Volatile.Read(ref _version);
        public event Action<UnifiedPolicySnapshot>? PolicyChanged;
        public UnifiedPolicySnapshot UpdateIntensity(double newIntensity)
        {
            Set(newIntensity);
            return Current;
        }
        public void Set(double newIntensity)
        {
            Current = UnifiedPolicySnapshot.Create(newIntensity);
            System.Threading.Interlocked.Increment(ref _version);
            PolicyChanged?.Invoke(Current);
        }
    }

    private static string ToPunycode(string unicodeDomain) => new IdnMapping().GetAscii(unicodeDomain);

    // =========================================================================
    // HIGH-49: activeIntensityOverride updates DnsFilteringPolicy flags
    // =========================================================================

    [Theory]
    [InlineData(0, VerdictKind.Unclear)]
    [InlineData(10, VerdictKind.Unclear)]
    [InlineData(14, VerdictKind.Unclear)]
    [InlineData(15, VerdictKind.Unclear)]
    [InlineData(29, VerdictKind.Unclear)]
    [InlineData(30, VerdictKind.Unclear)]
    [InlineData(44, VerdictKind.Unclear)]
    [InlineData(45, VerdictKind.Block)]   // ReligiousNational -> BlockShortFormVideoDomains = true
    [InlineData(59, VerdictKind.Block)]
    [InlineData(60, VerdictKind.Block)]
    [InlineData(74, VerdictKind.Block)]
    [InlineData(75, VerdictKind.Block)]
    [InlineData(89, VerdictKind.Block)]
    [InlineData(90, VerdictKind.Block)]
    [InlineData(100, VerdictKind.Block)]
    public void W08B_001_ActiveIntensityOverride_ShortFormVideo_HonoredWithLenientProviderAndNullProvider(
        byte overrideIntensity, VerdictKind expected)
    {
        var lenientProvider = new FixedPolicyProvider(10.0);
        using var rules = new RadixRuleSet();
        using var engineWithProvider = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, policyProvider: lenientProvider);
        using var engineNullProvider = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, policyProvider: null);

        Assert.Equal(expected, engineWithProvider.EvaluateDomain("m.tiktok.com", overrideIntensity));
        Assert.Equal(expected, engineNullProvider.EvaluateDomain("m.tiktok.com", overrideIntensity));
    }

    [Theory]
    [InlineData("fbcdn.net", 74, VerdictKind.Unclear)]
    [InlineData("fbcdn.net", 75, VerdictKind.Block)]
    [InlineData("cdninstagram.com", 74, VerdictKind.Unclear)]
    [InlineData("cdninstagram.com", 75, VerdictKind.Block)]
    [InlineData("twimg.com", 74, VerdictKind.Unclear)]
    [InlineData("twimg.com", 75, VerdictKind.Block)]
    [InlineData("imgur.com", 74, VerdictKind.Unclear)]
    [InlineData("imgur.com", 75, VerdictKind.Block)]
    [InlineData("giphy.com", 74, VerdictKind.Unclear)]
    [InlineData("giphy.com", 75, VerdictKind.Block)]
    public void W08B_002_ActiveIntensityOverride_UnverifiedMediaCdn_HonoredAtHarediMehadrin(
        string domain, byte overrideIntensity, VerdictKind expected)
    {
        var lenientProvider = new FixedPolicyProvider(15.0);
        using var rules = new RadixRuleSet();
        using var engineWithProvider = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, policyProvider: lenientProvider);
        using var engineNullProvider = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, policyProvider: null);

        Assert.Equal(expected, engineWithProvider.EvaluateDomain(domain, overrideIntensity));
        Assert.Equal(expected, engineNullProvider.EvaluateDomain(domain, overrideIntensity));
    }

    [Theory]
    [InlineData(10, VerdictKind.Unclear)]
    [InlineData(50, VerdictKind.Unclear)]
    [InlineData(75, VerdictKind.Unclear)]
    [InlineData(89, VerdictKind.Unclear)]
    [InlineData(90, VerdictKind.Block)]
    [InlineData(95, VerdictKind.Block)]
    [InlineData(100, VerdictKind.Block)]
    public void W08B_003_ActiveIntensityOverride_WhitelistOnlyMode_EnforcedAt90PlusEvenWhenProviderLenientOrNull(
        byte overrideIntensity, VerdictKind expected)
    {
        var lenientProvider = new FixedPolicyProvider(10.0);
        using var rules = new RadixRuleSet();
        using var engineWithProvider = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, policyProvider: lenientProvider);
        using var engineNullProvider = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, policyProvider: null);

        var d1 = engineWithProvider.EvaluateDetailed("unlisted-random-site.org", overrideIntensity);
        var d2 = engineNullProvider.EvaluateDetailed("unlisted-random-site.org", overrideIntensity);

        Assert.Equal(expected, d1.Verdict);
        Assert.Equal(expected, d2.Verdict);
        if (expected == VerdictKind.Block)
        {
            Assert.Equal(DnsDecisionSource.UnifiedPolicy, d1.Source);
            Assert.Equal("whitelist-only", d1.MatchedRule);
            Assert.Equal(DnsDecisionSource.UnifiedPolicy, d2.Source);
        }
    }

    [Fact]
    public void W08B_004_ActiveIntensityOverride_DualUseCategorizedDomain_BlockedAt90PlusWithLenientProvider()
    {
        var idx = CategorizedDomainIndex.Build([
            new KeyValuePair<string, DnsCategory>("youtube.com", DnsCategory.DualUseRequireDeepInspect),
            new KeyValuePair<string, DnsCategory>("gov.il", DnsCategory.IlEssential),
        ]);
        var catProvider = new CategorizedDnsIndexProvider(); catProvider.Swap(idx);
        var lenientProvider = new FixedPolicyProvider(15.0);
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(
            BinaryFuseFilter.Create([]), rules, policyProvider: lenientProvider, categorizedIndex: catProvider);

        Assert.Equal(VerdictKind.Unclear, engine.EvaluateDomain("youtube.com", activeIntensity: 50));
        Assert.Equal(VerdictKind.Block, engine.EvaluateDomain("youtube.com", activeIntensity: 90));
        Assert.Equal(VerdictKind.Allow, engine.EvaluateDomain("gov.il", activeIntensity: 100));
    }

    // =========================================================================
    // HIGH-51: CategorizedDomainIndex tiered parent-domain block propagation
    // =========================================================================

    [Theory]
    [InlineData(DnsCategory.Gambling, 50, VerdictKind.Block)]
    [InlineData(DnsCategory.DrugsViolence, 50, VerdictKind.Block)]
    [InlineData(DnsCategory.DatingChat, 50, VerdictKind.Block)]
    [InlineData(DnsCategory.PiracyWarez, 50, VerdictKind.Block)]
    [InlineData(DnsCategory.ShortFormVideo, 50, VerdictKind.Block)]
    [InlineData(DnsCategory.SocialMedia, 80, VerdictKind.Block)]
    [InlineData(DnsCategory.DynDnsShortener, 75, VerdictKind.Block)]
    [InlineData(DnsCategory.DualUseRequireDeepInspect, 50, VerdictKind.Unclear)]
    [InlineData(DnsCategory.DualUseRequireDeepInspect, 90, VerdictKind.Block)]
    [InlineData(DnsCategory.AdsTrackers, 50, VerdictKind.Block)]
    [InlineData(DnsCategory.Adult, 10, VerdictKind.Block)]
    [InlineData(DnsCategory.MalwarePhishing, 10, VerdictKind.Block)]
    [InlineData(DnsCategory.DohVpnBypass, 10, VerdictKind.Block)]
    public void W08B_005_CategorizedIndex_ParentTieredBlockOverridesGlobalCleanSubdomain(
        DnsCategory parentCategory, byte intensity, VerdictKind expectedVerdict)
    {
        var idx = CategorizedDomainIndex.Build([
            new KeyValuePair<string, DnsCategory>("parent-target.org", parentCategory),
            new KeyValuePair<string, DnsCategory>("static.parent-target.org", DnsCategory.GlobalClean),
        ]);
        var catProvider = new CategorizedDnsIndexProvider(); catProvider.Swap(idx);
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(
            BinaryFuseFilter.Create([]), rules, categorizedIndex: catProvider);

        Assert.True(idx.TryLookupWithSuffixes("static.parent-target.org".AsSpan(), out var merged, out _));
        Assert.True((merged & parentCategory) != 0, $"Expected parent category {parentCategory} merged into {merged}");

        var decision = engine.EvaluateDetailed("static.parent-target.org", intensity);
        Assert.Equal(expectedVerdict, decision.Verdict);
    }

    [Theory]
    [InlineData(DnsCategory.IlCommerceServices, DnsCategory.Gambling)]
    [InlineData(DnsCategory.GlobalClean, DnsCategory.DrugsViolence)]
    [InlineData(DnsCategory.AdsTrackers, DnsCategory.DatingChat)]
    [InlineData(DnsCategory.GlobalClean, DnsCategory.PiracyWarez)]
    [InlineData(DnsCategory.IlCommerceServices, DnsCategory.DualUseRequireDeepInspect)]
    public void W08B_006_CategorizedIndex_DeepSubdomainInheritsGrandparentTieredBlock(
        DnsCategory subCat, DnsCategory grandparentCat)
    {
        var idx = CategorizedDomainIndex.Build([
            new KeyValuePair<string, DnsCategory>("casino-root.org", grandparentCat),
            new KeyValuePair<string, DnsCategory>("cdn.assets.casino-root.org", subCat),
        ]);

        Assert.True(idx.TryLookupWithSuffixes("cdn.assets.casino-root.org".AsSpan(), out var merged, out _));
        Assert.True((merged & grandparentCat) != 0);
    }

    [Theory]
    [InlineData(DnsCategory.IlEssential, DnsCategory.Gambling)]
    [InlineData(DnsCategory.TorahEdu, DnsCategory.SocialMedia)]
    [InlineData(DnsCategory.IlEssential, DnsCategory.DualUseRequireDeepInspect)]
    [InlineData(DnsCategory.TorahEdu, DnsCategory.ShortFormVideo)]
    public void W08B_007_CategorizedIndex_ExplicitProtectedAllowSubdomainExemptionPreserved(
        DnsCategory protectedSub, DnsCategory parentBlock)
    {
        var idx = CategorizedDomainIndex.Build([
            new KeyValuePair<string, DnsCategory>("mixed-corp.org", parentBlock),
            new KeyValuePair<string, DnsCategory>("torah.mixed-corp.org", protectedSub),
        ]);
        var catProvider = new CategorizedDnsIndexProvider(); catProvider.Swap(idx);
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(
            BinaryFuseFilter.Create([]), rules, categorizedIndex: catProvider);

        var decision = engine.EvaluateDetailed("torah.mixed-corp.org", activeIntensityOverride: 95);
        Assert.Equal(VerdictKind.Allow, decision.Verdict);
    }

    [Fact]
    public void W08B_008_CategorizedIndex_MultiTenantCloudPropagatesDualUseOverGlobalCleanSubdomain()
    {
        var idx = CategorizedDomainIndex.Build([
            new KeyValuePair<string, DnsCategory>("github.io", DnsCategory.GlobalClean | DnsCategory.DualUseRequireDeepInspect),
            new KeyValuePair<string, DnsCategory>("user123.github.io", DnsCategory.GlobalClean),
        ]);

        Assert.True(idx.TryLookupWithSuffixes("user123.github.io".AsSpan(), out var merged, out _));
        Assert.True((merged & DnsCategory.DualUseRequireDeepInspect) != 0);
    }

    // =========================================================================
    // HIGH-55: IDN Homograph — 40+ attack vectors + adjacent malformed xn-- + expanded scripts
    // =========================================================================

    [Theory]
    // Adjacent malformed xn-- labels paired with real Cyrillic/Greek/Armenian/Cherokee homographs (left, right, middle)
    [InlineData("xn--invalid999.xn--pple-43d.com")]
    [InlineData("xn--pple-43d.xn--invalid999.com")]
    [InlineData("sub.xn--bad!!!.xn--pple-43d.com")]
    [InlineData("xn--zzzzzz.xn--80ak6aa92e.com")]
    [InlineData("xn--80ak6aa92e.xn--zzzzzz.org")]
    [InlineData("xn--badlabel-000.xn--pypal-4ve.com")]
    [InlineData("xn--pypal-4ve.xn--badlabel-000.net")]
    [InlineData("xn--broken--.xn--gogle-1qa.com")]
    // Standalone malformed xn-- labels (fail-closed)
    [InlineData("xn--invalid999.com")]
    [InlineData("xn--bad!!!.org")]
    [InlineData("xn--999999999999.net")]
    [InlineData("sub.xn--9999999.example.org")]
    public void W08B_009_IdnHomograph_MalformedAdjacentXnLabelNeverBypassesDetection(string domain)
    {
        var d = DnsHeuristicAnalyzer.Analyze(domain, 50.0);
        Assert.Equal(VerdictKind.Block, d.Verdict);
        Assert.Equal(DnsCategory.MalwarePhishing, d.Categories);
        Assert.StartsWith("idn:", d.MatchedRule, StringComparison.Ordinal);
    }

    [Theory]
    // Cyrillic Supplement U+0500..U+052F (\u0501 = 'ԁ' -> 'd', \u051B = 'ԛ' -> 'q', \u051D = 'ԝ' -> 'w')
    [InlineData("\u0501iscord.com")]                 // Cyrillic Supplement ԁ + Latin
    [InlineData("pay\u0501al.com")]                  // Latin + Cyrillic Supplement ԁ
    [InlineData("\u051Disa.com")]                    // Cyrillic Supplement ԝ + Latin
    [InlineData("test\u051B.org")]                   // Latin + Cyrillic Supplement ԛ
    [InlineData("\u0501oogle.com")]                  // ԁ + Latin
    // Pure Cyrillic / Supplement brand spoofs
    [InlineData("\u0440\u0430\u0443\u0440\u0430\u04CF.com")]       // раураӏ (paypal)
    [InlineData("\u0430\u0440\u0440\u04CF\u0435.com")]             // аррӏе (apple)
    [InlineData("\u0430\u043C\u0430z\u043E\u043F.com")]            // mixed amazon
    [InlineData("\u0433\u043E\u043Egle.com")]                      // mixed google
    [InlineData("\u043C\u0456\u0441\u0440\u043E\u0455\u043Eft.com")] // mixed microsoft
    // Greek & Greek Extended
    [InlineData("\u03B1pple.com")]                   // Greek α + Latin
    [InlineData("g\u03BF\u03BFgle.com")]             // Greek ο + Latin
    [InlineData("p\u03B1yp\u03B1l.com")]             // Greek α + Latin
    [InlineData("\u03C1aypal.com")]                  // Greek ρ + Latin
    [InlineData("\u1F00pple.com")]                   // Greek Extended ἀ + Latin
    [InlineData("bank\u03BFfamerica.com")]           // Greek ο + Latin
    // Armenian U+0530..U+058F
    [InlineData("\u0561pple.com")]                   // Armenian ա + Latin
    [InlineData("g\u0585\u0585gle.com")]             // Armenian օ + Latin
    [InlineData("p\u0561ypal.com")]                  // Armenian ա + Latin
    [InlineData("le\u057Dm\u0575.co.il")]            // Armenian ս/յ + Latin
    [InlineData("\u0570apoalim.co.il")]              // Armenian հ + Latin
    [InlineData("faceb\u0585\u0585k.com")]           // Armenian օ + Latin
    [InlineData("\u0578etflix.com")]                 // Armenian ո + Latin
    // Cherokee U+13A0..U+13FF
    [InlineData("\u13AApple.com")]                   // Cherokee Ꭺ + Latin
    [InlineData("p\u13AAypal.com")]                  // Cherokee Ꭺ + Latin
    [InlineData("go\u13BEgle.com")]                  // Cherokee Ꮮ/Ꮎ + Latin
    [InlineData("\u13A0iscord.com")]                 // Cherokee Ꭰ + Latin
    [InlineData("\u13DFhase.com")]                   // Cherokee Ꮯ + Latin
    [InlineData("\u13E2aypal.com")]                  // Cherokee Ꮲ + Latin
    [InlineData("\u13B7icrosoft.com")]               // Cherokee Ꮇ + Latin
    [InlineData("\u13DApotify.com")]                 // Cherokee Ꮪ + Latin
    // Cross-script spoofs (Hebrew + Cyrillic/Greek/Armenian/Cherokee, Cyrillic + Greek, etc.)
    [InlineData("\u05E9\u05DC\u05D5\u05DD\u0430.co.il")] // Hebrew + Cyrillic
    [InlineData("\u05D1\u05E0\u05E7\u03B1.co.il")]       // Hebrew + Greek
    [InlineData("\u05D1\u05E0\u05E7\u0585.co.il")]       // Hebrew + Armenian
    [InlineData("\u05D1\u05E0\u05E7\u13AA.co.il")]       // Hebrew + Cherokee
    [InlineData("\u0430\u03BF\u0440.com")]               // Cyrillic + Greek
    [InlineData("\u0430\u0585\u0440.com")]               // Cyrillic + Armenian
    [InlineData("\u03B1\u13AA\u03BF.com")]               // Greek + Cherokee
    // Latin Extended brand spoofs (dotless i U+0131, script g U+0261, script a U+0251, stroke l U+0142)
    [InlineData("m\u0131crosoft.com")]               // Turkish dotless ı -> microsoft
    [InlineData("\u0261oo\u0261le.com")]             // script ɡ -> google
    [InlineData("p\u0251yp\u0251l.com")]             // script ɑ -> paypal
    [InlineData("app\u0142e.com")]                   // stroke ł -> apple
    [InlineData("leum\u0131.co.il")]                 // dotless ı -> leumi
    public void W08B_010_IdnHomograph_40PlusUnicodeSpoofVectors_Blocked(string unicodeDomain)
    {
        string punycode = ToPunycode(unicodeDomain);
        var d = DnsHeuristicAnalyzer.Analyze(punycode, 50.0);
        Assert.Equal(VerdictKind.Block, d.Verdict);
        Assert.Equal(DnsCategory.MalwarePhishing, d.Categories);
        Assert.StartsWith("idn:", d.MatchedRule, StringComparison.Ordinal);

        // Also verify with an adjacent malformed xn-- neighbor label!
        var withBadNeighbor = "xn--invalid999." + punycode;
        var d2 = DnsHeuristicAnalyzer.Analyze(withBadNeighbor, 50.0);
        Assert.Equal(VerdictKind.Block, d2.Verdict);
    }

    [Theory]
    [InlineData("b\u00FCcher.example")]
    [InlineData("caf\u00E9.example.fr")]
    [InlineData("m\u00FCnchen.de")]
    [InlineData("\u05D9\u05E9\u05E8\u05D0\u05DC.co.il")]
    [InlineData("\u05E9\u05DC\u05D5\u05DD.org.il")]
    [InlineData("t\u00F6r\u00F6k.example.hu")]
    [InlineData("esp\u00E1\u00F1a.example.es")]
    [InlineData("\u05EA\u05D5\u05E8\u05D4.co.il")]
    public void W08B_011_LegitimateNonSpoofedIdnDomains_ZeroFalsePositives(string unicodeDomain)
    {
        string punycode = ToPunycode(unicodeDomain);
        var d = DnsHeuristicAnalyzer.Analyze(punycode, 50.0);
        Assert.Equal(VerdictKind.Unclear, d.Verdict);
    }
}
