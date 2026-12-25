namespace Magen.Tests.ValidationLabs.Lab08_Dns793kQualityAndEncryptedCache;

using Magen.FastPath;
using Magen.Shared;
using Xunit;

/// <summary>
/// Magen 3.2 Unified — Validation Lab 08 (Suite 4/5):
/// Adversarial anti-poisoning defense for DnsAdaptiveLearningEngine and SiteReputationStore:
/// 49-clean / 1-block slow-drip attacks across simulated time windows, thousands of .js/.css static
/// asset inflation requests, multi-tenant cloud laundering (github.io, s3.amazonaws.com, etc.),
/// and Beta-Binomial tier-monotonicity guarantees.
/// </summary>
public sealed class SlowDripPoisoningAndMultiTenantCloudDefenseTests
{
    // ── 1. Slow-Drip 49-Clean + 1-Block Alternating Poisoning Defense (10 tests) ──

    [Fact]
    public void SlowDripPoisoning_49CleanThen1BlockAcross5Cycles_ZeroCleanPromotionsAndImmediateRegression()
    {
        var feedback = new DnsFeedbackCache();
        var dynamicLists = new DynamicListStore(new ResourceGovernor(IntensityProfile.FromIntensity(50)));
        var repStore = new SiteReputationStore();
        var policy = new InMemoryUnifiedPolicyProvider(50.0);
        var engine = new DnsAdaptiveLearningEngine(feedback, dynamicLists, policyProvider: policy, reputationStore: repStore);

        long baseTicks = new DateTime(2026, 12, 1, 8, 0, 0, DateTimeKind.Utc).Ticks;
        string domain = "slow-drip-attacker.example";

        for (int cycle = 0; cycle < 5; cycle++)
        {
            for (int i = 0; i < 49; i++)
            {
                // Spread across 4 distinct 10-minute windows per cycle
                long windowOffset = (cycle * 5 + (i % 4)) * DnsAdaptiveLearningEngine.CleanTimeWindowTicks;
                engine.RecordDownstreamVerdict(
                    domain,
                    ActionDirective.Allow,
                    confidence: 0.95,
                    nowTicksOverride: baseTicks + windowOffset,
                    observedPath: $"/article/cycle-{cycle}-page-{i}");
            }

            // 50th request is a confirmed violation!
            long blockTick = baseTicks + (cycle * 5 + 4) * DnsAdaptiveLearningEngine.CleanTimeWindowTicks;
            engine.RecordDownstreamVerdict(
                domain,
                ActionDirective.BlockConnection,
                confidence: 0.96,
                nowTicksOverride: blockTick,
                observedPath: "/hidden-bad-content");
        }

        Assert.Equal(0, engine.CleanPromotions);
        Assert.True(engine.RegressionDemotions >= 1);
        Assert.True(engine.BlockPromotions >= 1);

        // Must NEVER be whitelisted in DynamicListStore; MUST be blacklisted
        var resolved = dynamicLists.ResolveNormalized(domain, baseTicks + TimeSpan.FromHours(10).Ticks);
        Assert.Equal(VerdictKind.Block, resolved);

        // Reputation store must never grant FastAllow
        var rep = repStore.GetReputationForIntensity(domain, "/", activeIntensity: 50);
        Assert.NotEqual(SiteReputationState.FastAllow, rep.State);
    }

    [Fact]
    public void AdaptiveLearning_CleanPromotion_NeverWritesToDynamicListStoreWhitelist()
    {
        var feedback = new DnsFeedbackCache();
        var dynamicLists = new DynamicListStore(new ResourceGovernor(IntensityProfile.FromIntensity(50)));
        var repStore = new SiteReputationStore();
        var policy = new InMemoryUnifiedPolicyProvider(50.0);
        var engine = new DnsAdaptiveLearningEngine(feedback, dynamicLists, policyProvider: policy, reputationStore: repStore);

        long baseTicks = new DateTime(2026, 12, 1, 8, 0, 0, DateTimeKind.Utc).Ticks;
        string domain = "genuinely-clean-blog.example";

        for (int i = 0; i < 60; i++)
        {
            long tick = baseTicks + (i % 4) * DnsAdaptiveLearningEngine.CleanTimeWindowTicks;
            engine.RecordDownstreamVerdict(
                domain,
                ActionDirective.Allow,
                confidence: 0.92,
                nowTicksOverride: tick,
                observedPath: $"/posts/clean-article-{i}");
        }

        Assert.Equal(1, engine.CleanPromotions);
        // [R10-P0-02] Hard Invariant: DynamicListStore is reserved for Admin/User rules only!
        Assert.Null(dynamicLists.ResolveNormalized(domain, baseTicks + TimeSpan.FromHours(2).Ticks));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public void AdaptiveLearning_50UniquePagesInFewerThan3TimeWindows_DoesNotPromote(int windowCount)
    {
        var feedback = new DnsFeedbackCache();
        var repStore = new SiteReputationStore();
        var engine = new DnsAdaptiveLearningEngine(feedback, reputationStore: repStore);

        long baseTicks = new DateTime(2026, 12, 1, 8, 0, 0, DateTimeKind.Utc).Ticks;
        for (int i = 0; i < 80; i++)
        {
            long tick = baseTicks + (i % windowCount) * DnsAdaptiveLearningEngine.CleanTimeWindowTicks;
            engine.RecordDownstreamVerdict(
                "burst-cleaner.example",
                ActionDirective.Allow,
                confidence: 0.95,
                nowTicksOverride: tick,
                observedPath: $"/page-{i}");
        }

        Assert.Equal(0, engine.CleanPromotions);
    }

    [Fact]
    public void AdaptiveLearning_49UniquePagesAcross5Windows_DoesNotPromote()
    {
        var feedback = new DnsFeedbackCache();
        var engine = new DnsAdaptiveLearningEngine(feedback);
        long baseTicks = new DateTime(2026, 12, 1, 8, 0, 0, DateTimeKind.Utc).Ticks;

        for (int i = 0; i < 49; i++)
        {
            long tick = baseTicks + (i % 5) * DnsAdaptiveLearningEngine.CleanTimeWindowTicks;
            engine.RecordDownstreamVerdict(
                "almost-quorum.example",
                ActionDirective.Allow,
                confidence: 0.95,
                nowTicksOverride: tick,
                observedPath: $"/doc-{i}");
        }

        Assert.Equal(0, engine.CleanPromotions);
    }

    [Fact]
    public void AdaptiveLearning_SameUrlRepeated200Times_DoesNotReach50UniqueUrls()
    {
        var feedback = new DnsFeedbackCache();
        var engine = new DnsAdaptiveLearningEngine(feedback);
        long baseTicks = new DateTime(2026, 12, 1, 8, 0, 0, DateTimeKind.Utc).Ticks;

        for (int i = 0; i < 200; i++)
        {
            long tick = baseTicks + (i % 6) * DnsAdaptiveLearningEngine.CleanTimeWindowTicks;
            engine.RecordDownstreamVerdict(
                "single-page-spam.example",
                ActionDirective.Allow,
                confidence: 0.95,
                nowTicksOverride: tick,
                observedPath: "/same-landing-page");
        }

        Assert.Equal(0, engine.CleanPromotions);
    }

    [Fact]
    public void AdaptiveLearning_SinglePriorBlock_PermanentlyBlocksFutureCleanPromotion()
    {
        var feedback = new DnsFeedbackCache();
        var engine = new DnsAdaptiveLearningEngine(feedback);
        long baseTicks = new DateTime(2026, 12, 1, 8, 0, 0, DateTimeKind.Utc).Ticks;

        engine.RecordDownstreamVerdict("tainted.example", ActionDirective.BlockConnection, 0.95, nowTicksOverride: baseTicks, observedPath: "/bad");

        for (int i = 0; i < 100; i++)
        {
            long tick = baseTicks + (i % 5 + 1) * DnsAdaptiveLearningEngine.CleanTimeWindowTicks;
            engine.RecordDownstreamVerdict("tainted.example", ActionDirective.Allow, 0.99, nowTicksOverride: tick, observedPath: $"/clean-{i}");
        }

        Assert.Equal(0, engine.CleanPromotions);
    }

    // ── 2. Static Asset (.js/.css/.woff2/favicon.ico) Inflation Defense (16 tests) ──

    [Theory]
    [InlineData("/assets/app.js")]
    [InlineData("/assets/bundle.min.js?v=123")]
    [InlineData("/styles/main.css")]
    [InlineData("/styles/theme.css#top")]
    [InlineData("/js/module.mjs")]
    [InlineData("/js/app.js.map")]
    [InlineData("/fonts/hebrew.woff")]
    [InlineData("/fonts/hebrew.woff2")]
    [InlineData("/fonts/serif.ttf")]
    [InlineData("/fonts/display.otf")]
    [InlineData("/fonts/legacy.eot")]
    [InlineData("/img/icon.ico")]
    [InlineData("/img/logo.svg")]
    [InlineData("/favicon.ico")]
    [InlineData("/robots.txt")]
    [InlineData("/manifest.json")]
    public void StaticAssetPaths_AreIgnoredByAdaptiveLearning(string assetPath)
    {
        Assert.True(DnsAdaptiveLearningEngine.IsIgnoredStaticAssetPath(assetPath));
    }

    [Fact]
    public void ThousandsOfJsAndCssRequests_ProduceZeroCleanPromotions()
    {
        var feedback = new DnsFeedbackCache();
        var repStore = new SiteReputationStore();
        var engine = new DnsAdaptiveLearningEngine(feedback, reputationStore: repStore);
        long baseTicks = new DateTime(2026, 12, 1, 8, 0, 0, DateTimeKind.Utc).Ticks;

        for (int i = 0; i < 2_500; i++)
        {
            long tick = baseTicks + (i % 8) * DnsAdaptiveLearningEngine.CleanTimeWindowTicks;
            string path = (i & 1) == 0 ? $"/static/chunk-{i}.js?hash={i}" : $"/static/style-{i}.css?v={i}";
            engine.RecordDownstreamVerdict("asset-inflator.example", ActionDirective.Allow, 0.99, nowTicksOverride: tick, observedPath: path);
        }

        Assert.Equal(0, engine.CleanPromotions);
        Assert.Equal(0, repStore.TrackedSiteCount);
    }

    // ── 3. Multi-Tenant Cloud Laundering & Parent-Escalation Guard (24 tests) ──

    [Theory]
    [InlineData("github.io")]
    [InlineData("attacker.github.io")]
    [InlineData("s3.amazonaws.com")]
    [InlineData("s3.eu-central-1.amazonaws.com")]
    [InlineData("bucket1.s3.eu-central-1.amazonaws.com")]
    [InlineData("d12345.cloudfront.net")]
    [InlineData("site.pages.dev")]
    [InlineData("fn.workers.dev")]
    [InlineData("app.vercel.app")]
    [InlineData("demo.netlify.app")]
    [InlineData("proj.firebaseapp.com")]
    [InlineData("raw.githubusercontent.com")]
    [InlineData("co.il")]
    [InlineData("gov.il")]
    public void SharedHostingGuard_IdentifiesMultiTenantCloudAndPublicSuffixes(string host)
    {
        Assert.True(DnsAdaptiveLearningEngine.IsSharedHostingOrPublicSuffix(host));
    }

    [Theory]
    [InlineData("evil-tenant.github.io")]
    [InlineData("bucket-x.s3.amazonaws.com")]
    [InlineData("d999.cloudfront.net")]
    [InlineData("tenant-1.pages.dev")]
    [InlineData("tenant-2.vercel.app")]
    [InlineData("storage.googleapis.com")]
    [InlineData("cdn.jsdelivr.net")]
    [InlineData("dl.dropboxusercontent.com")]
    public void SiteReputationStore_MultiTenantCloudHost_CanNeverAttainFastAllow(string multiTenantHost)
    {
        var repStore = new SiteReputationStore();
        for (int i = 0; i < 40; i++)
        {
            repStore.RecordObservationForIntensity(
                multiTenantHost, "/", isSafe: true, ComputeCostTier.L4OnnxVision, riskScore: 0.01, intensityBucket: 50);
        }

        var snap = repStore.GetReputationForIntensity(multiTenantHost, "/", activeIntensity: 50);
        Assert.NotEqual(SiteReputationState.FastAllow, snap.State);
        Assert.Equal(SiteReputationState.Graylist, snap.State);
    }

    [Fact]
    public void AdaptiveLearning_MultiTenantBlockedSubdomains_NeverEscalateToParentCloudSuffix()
    {
        var feedback = new DnsFeedbackCache();
        var dynamicLists = new DynamicListStore(new ResourceGovernor(IntensityProfile.FromIntensity(50)));
        var engine = new DnsAdaptiveLearningEngine(feedback, dynamicLists);
        long now = new DateTime(2026, 12, 1, 8, 0, 0, DateTimeKind.Utc).Ticks;

        string[] badBuckets =
        [
            "bad1.s3.eu-central-1.amazonaws.com",
            "bad2.s3.eu-central-1.amazonaws.com",
            "bad3.s3.eu-central-1.amazonaws.com",
            "bad4.s3.eu-central-1.amazonaws.com",
            "phish1.github.io",
            "phish2.github.io",
            "phish3.github.io",
            "phish4.github.io"
        ];
        foreach (var b in badBuckets)
            engine.RecordDownstreamVerdict(b, ActionDirective.BlockConnection, 0.96, nowTicksOverride: now);

        Assert.Equal(0, engine.ParentEscalations);
        Assert.Null(dynamicLists.ResolveNormalized("s3.eu-central-1.amazonaws.com", now));
        Assert.Null(dynamicLists.ResolveNormalized("amazonaws.com", now));
        Assert.Null(dynamicLists.ResolveNormalized("github.io", now));
    }

    [Fact]
    public void AdaptiveLearning_PrivateDomainWith3BlockedSubdomains_EscalatesParentToBlock()
    {
        var feedback = new DnsFeedbackCache();
        var dynamicLists = new DynamicListStore(new ResourceGovernor(IntensityProfile.FromIntensity(50)));
        var engine = new DnsAdaptiveLearningEngine(feedback, dynamicLists);
        long now = new DateTime(2026, 12, 1, 8, 0, 0, DateTimeKind.Utc).Ticks;

        engine.RecordDownstreamVerdict("a.evil-private-org.example", ActionDirective.BlockConnection, 0.95, nowTicksOverride: now);
        engine.RecordDownstreamVerdict("b.evil-private-org.example", ActionDirective.BlockConnection, 0.95, nowTicksOverride: now);
        engine.RecordDownstreamVerdict("c.evil-private-org.example", ActionDirective.BlockConnection, 0.95, nowTicksOverride: now);

        Assert.Equal(1, engine.ParentEscalations);
        Assert.Equal(VerdictKind.Block, dynamicLists.ResolveNormalized("evil-private-org.example", now));
    }

    // ── 4. SiteReputationStore Intensity Monotonicity, Decay & Hysteresis (15 tests) ──

    [Theory]
    [InlineData(10, 0)]
    [InlineData(20, 1)]
    [InlineData(35, 2)]
    [InlineData(50, 3)]
    [InlineData(65, 4)]
    [InlineData(80, 5)]
    [InlineData(95, 6)]
    public void SiteReputationStore_MapIntensityToTier_Matches7CanonicalTiers(byte intensity, byte expectedTier)
    {
        Assert.Equal(expectedTier, SiteReputationStore.MapIntensityToTier(intensity));
    }

    [Fact]
    public void SiteReputationStore_FastAllowEarnedAtTier15_DemotedToGraylistAtTier95()
    {
        uint now = 1_800_000_000u;
        var repStore = new SiteReputationStore(() => now);
        string site = "clean-at-lenient.example";

        for (int i = 0; i < 30; i++)
        {
            repStore.RecordObservationForIntensity(site, "/", isSafe: true, ComputeCostTier.L4OnnxText, riskScore: 0.02, intensityBucket: 15);
        }

        Assert.Equal(SiteReputationState.FastAllow, repStore.GetReputationForIntensity(site, "/", activeIntensity: 15).State);
        Assert.Equal(SiteReputationState.Graylist, repStore.GetReputationForIntensity(site, "/", activeIntensity: 95).State);

        // Recording a new observation at Tier 95 recalibrates AlphaSafe so lenient history does not bias Mehadrin
        var afterEscalation = repStore.RecordObservationForIntensity(site, "/", isSafe: true, ComputeCostTier.L2DomText, riskScore: 0.02, intensityBucket: 95);
        Assert.Equal(SiteReputationState.Graylist, afterEscalation.State);
    }

    [Fact]
    public void SiteReputationStore_SingleL4UnsafeObservation_ImmediatelyDemotesFastAllow()
    {
        uint now = 1_800_000_000u;
        var repStore = new SiteReputationStore(() => now);
        string site = "compromised-site.example";

        for (int i = 0; i < 25; i++)
            repStore.RecordObservationForIntensity(site, "/", isSafe: true, ComputeCostTier.L4OnnxText, 0.01, 50);
        Assert.Equal(SiteReputationState.FastAllow, repStore.GetReputationForIntensity(site, "/", 50).State);

        var afterHit = repStore.RecordObservationForIntensity(site, "/", isSafe: false, ComputeCostTier.L4OnnxVision, 0.98, 50);
        Assert.NotEqual(SiteReputationState.FastAllow, afterHit.State);
    }

    [Fact]
    public void SiteReputationStore_TimeDecayOver60Days_DemotesStaleFastAllowBackToGraylist()
    {
        uint now = 1_800_000_000u;
        var repStore = new SiteReputationStore(() => now);
        string site = "stale-site.example";

        for (int i = 0; i < 20; i++)
            repStore.RecordObservationForIntensity(site, "/", isSafe: true, ComputeCostTier.L4OnnxText, 0.01, 50);
        Assert.Equal(SiteReputationState.FastAllow, repStore.GetReputationForIntensity(site, "/", 50).State);

        now += 60u * 86400u;
        Assert.Equal(SiteReputationState.Graylist, repStore.GetReputationForIntensity(site, "/", 50).State);
    }

    [Fact]
    public void SiteReputationStore_IdleRevalidationCandidates_PrioritizesGraylistSites()
    {
        uint now = 1_800_000_000u;
        var repStore = new SiteReputationStore(() => now);
        for (int i = 0; i < 5; i++)
            repStore.RecordObservationForIntensity("gray-hot.example", "/", isSafe: true, ComputeCostTier.L2DomText, 0.30, 50);

        var candidates = repStore.GetIdleRevalidationCandidates(10);
        Assert.Single(candidates);
        Assert.Equal("gray-hot.example/", candidates[0].CanonicalSiteKey);
    }
}
