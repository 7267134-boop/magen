using System;
using System.Collections.Generic;
using System.IO;
using Magen.FastPath;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave08;

/// <summary>
/// Wave 08 Track D (SCR-20261222-08):
/// - HIGH-56: UnifiedFastAccessGate.EvaluateUrlFast MUST NOT fall back to domain-level FastAllow when DualUseRequireDeepInspect is set.
/// - HIGH-57: SiteReputationStore root propagation MUST preserve Tier, EWMA, and PathSpread (no bypassing hysteresis gates).
/// - HIGH-58: Homepage "/" block MUST prevent domain-level Allow promotion; isGraylist=true MUST NOT promote domain Allow.
/// - HIGH-59: ShardedDiskVerdictStore 0 GB -> ResizeQuotaBytes(>0) -> Restart MUST persist and decrypt AES-GCM entries with TamperDetectedCount == 0.
/// </summary>
public sealed class Wave08_AgentD_FastGateReputationAndShardResizeTests : IDisposable
{
    private readonly string _tempDir;

    public Wave08_AgentD_FastGateReputationAndShardResizeTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "magen_w08_agentd_" + Guid.NewGuid().ToString("N"));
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

    private string NewSubDir(string name) =>
        Path.Combine(_tempDir, name + "_" + Guid.NewGuid().ToString("N")[..8]);

    private sealed class FixedPolicyProvider : IUnifiedPolicyProvider
    {
        private UnifiedPolicySnapshot _snap;
        private long _version = 1;
        public FixedPolicyProvider(byte intensity)
        {
            _snap = UnifiedPolicySnapshot.Create(intensity);
        }
        public UnifiedPolicySnapshot Current => _snap;
        public long Version => System.Threading.Volatile.Read(ref _version);
        public event Action<UnifiedPolicySnapshot>? PolicyChanged;
        public UnifiedPolicySnapshot UpdateIntensity(double intensity)
        {
            _snap = UnifiedPolicySnapshot.Create(intensity);
            System.Threading.Interlocked.Increment(ref _version);
            PolicyChanged?.Invoke(_snap);
            return _snap;
        }
    }

    private static CategorizedDomainIndex BuildIndex(params (string Domain, DnsCategory Category)[] entries)
    {
        var list = new List<KeyValuePair<string, DnsCategory>>(entries.Length);
        foreach (var (d, c) in entries)
            list.Add(new KeyValuePair<string, DnsCategory>(d, c));
        return CategorizedDomainIndex.Build(list);
    }

    private static (UnifiedFastAccessGate Gate, ShardedDiskVerdictStore Store, SiteReputationStore Rep, DomainVerdictEngine Engine)
        CreateFastGateStack(
            string dir,
            CategorizedDomainIndex? catIndex = null,
            byte intensity = 50,
            Func<uint>? clock = null,
            long maxDiskBytes = 0)
    {
        var catProvider = new CategorizedDnsIndexProvider();
        if (catIndex is not null)
            catProvider.Swap(catIndex);

        var engine = new DomainVerdictEngine(
            blockedFilter: new DnsBlocklistProvider(),
            rules: new RadixRuleSet(),
            cache: new VerdictCache(),
            dynamicLists: new DynamicListStore(new ResourceGovernor(IntensityProfile.FromIntensity(50.0))),
            policyProvider: new FixedPolicyProvider(intensity),
            categorizedIndex: catProvider);

        var store = new ShardedDiskVerdictStore(
            directory: dir,
            maxDiskBytes: maxDiskBytes,
            shardCount: 2,
            hotLruCapacity: 256,
            nowUnixSeconds: clock,
            enableEncryption: true);

        var rep = new SiteReputationStore(clock);
        var gate = new UnifiedFastAccessGate(engine, store, rep);
        return (gate, store, rep, engine);
    }

    // =========================================================================
    // HIGH-56: DualUseRequireDeepInspect in UnifiedFastAccessGate.EvaluateUrlFast
    // =========================================================================

    [Theory]
    [InlineData("reddit.com", DnsCategory.DualUseRequireDeepInspect, "/r/programming")]
    [InlineData("reddit.com", DnsCategory.DualUseRequireDeepInspect, "/r/nsfw_test")]
    [InlineData("x.com", DnsCategory.DualUseRequireDeepInspect, "/user/status/123")]
    [InlineData("medium.com", DnsCategory.DualUseRequireDeepInspect, "/@author/post")]
    [InlineData("vimeo.com", DnsCategory.DualUseRequireDeepInspect, "/123456789")]
    [InlineData("imgur.com", DnsCategory.DualUseRequireDeepInspect, "/gallery/abc")]
    [InlineData("pinterest.com", DnsCategory.DualUseRequireDeepInspect, "/pin/999")]
    [InlineData("tumblr.com", DnsCategory.DualUseRequireDeepInspect, "/blog/test")]
    [InlineData("dailymotion.com", DnsCategory.DualUseRequireDeepInspect, "/video/x1")]
    [InlineData("twitch.tv", DnsCategory.DualUseRequireDeepInspect, "/channel/live")]
    public void HIGH56_EvaluateUrlFast_DualUseDomain_NeverFallsBackToDomainFastAllow(
        string host,
        DnsCategory category,
        string path)
    {
        var idx = BuildIndex((host, category));
        uint now = 1_700_000_000u;
        var (gate, store, _, _) = CreateFastGateStack(NewSubDir("h56"), idx, intensity: 50, clock: () => now);
        using var disposableStore = store;

        // Even if a stale domain-level Allow was injected into the L0.5 disk store,
        // DualUseRequireDeepInspect MUST forbid domain-level FastAllow fallback on uncached URLs!
        var (domLo, domHi) = store.ComputeBlindKey(VerdictNamespace.Domain, host);
        store.PutCostAware(
            VerdictNamespace.Domain,
            domLo,
            ActionDirective.Allow,
            intensityBucket: 50,
            costTier: ComputeCostTier.L4OnnxVision,
            volatility: ContentVolatility.SemiStatic,
            baseTtlOverride: TimeSpan.FromDays(7),
            secondaryHash64: domHi);

        var decision = gate.EvaluateUrlFast(host, path, activeIntensity: 50);
        Assert.False(decision.IsResolved && decision.Directive == ActionDirective.Allow,
            $"Expected DualUseRequireDeepInspect host '{host}{path}' NOT to FastAllow via domain fallback.");
    }

    [Theory]
    [InlineData("reddit.com", "/r/safe-article", 50)]
    [InlineData("reddit.com", "/r/safe-article", 75)]
    [InlineData("medium.com", "/tech/csharp", 50)]
    [InlineData("vimeo.com", "/tutorial/1", 60)]
    public void HIGH56_EvaluateUrlFast_DualUseDomain_UrlSpecificCachedAllowStillWorks(
        string host,
        string path,
        byte intensity)
    {
        var idx = BuildIndex((host, DnsCategory.DualUseRequireDeepInspect));
        uint now = 1_700_000_000u;
        var (gate, store, _, _) = CreateFastGateStack(NewSubDir("h56_url"), idx, intensity: intensity, clock: () => now);
        using var disposableStore = store;

        // Exact URL-level verdict recorded for THIS specific path
        gate.RecordVerdictFeedback(
            host, path,
            ActionDirective.Allow,
            intensityBucket: intensity,
            costTier: ComputeCostTier.L4OnnxVision,
            volatility: ContentVolatility.SemiStatic,
            riskScore: 0.02,
            isGraylist: false);

        // Exact URL is cached and allowed; sibling uncached URL MUST still require full inspection!
        var exactDecision = gate.EvaluateUrlFast(host, path, intensity);
        Assert.True(exactDecision.IsResolved);
        Assert.Equal(ActionDirective.Allow, exactDecision.Directive);

        var siblingDecision = gate.EvaluateUrlFast(host, path + "-other", intensity);
        Assert.False(siblingDecision.IsResolved);
    }

    [Fact]
    public void HIGH56_EvaluateUrlFast_DualUseSubdomain_InheritsDeepInspectAndBlocksDomainFallback()
    {
        var idx = BuildIndex(("dualhost.example", DnsCategory.DualUseRequireDeepInspect));
        uint now = 1_700_000_000u;
        var (gate, store, _, _) = CreateFastGateStack(NewSubDir("h56_sub"), idx, intensity: 50, clock: () => now);
        using var disposableStore = store;

        var (domLo, domHi) = store.ComputeBlindKey(VerdictNamespace.Domain, "sub.dualhost.example");
        store.PutCostAware(
            VerdictNamespace.Domain, domLo, ActionDirective.Allow, 50,
            ComputeCostTier.L4OnnxText, ContentVolatility.SemiStatic,
            baseTtlOverride: TimeSpan.FromDays(1), secondaryHash64: domHi);

        var decision = gate.EvaluateUrlFast("sub.dualhost.example", "/feed", 50);
        Assert.False(decision.IsResolved);
    }

    [Fact]
    public void HIGH56_EvaluateUrlFast_CleanNonDualUseDomain_CanUseDomainFastAllow()
    {
        uint now = 1_700_000_000u;
        var (gate, store, _, _) = CreateFastGateStack(NewSubDir("h56_clean"), catIndex: null, intensity: 50, clock: () => now);
        using var disposableStore = store;

        var (domLo, domHi) = store.ComputeBlindKey(VerdictNamespace.Domain, "clean-docs.example");
        store.PutCostAware(
            VerdictNamespace.Domain, domLo, ActionDirective.Allow, 50,
            ComputeCostTier.L4OnnxText, ContentVolatility.SemiStatic,
            baseTtlOverride: TimeSpan.FromDays(1), secondaryHash64: domHi);

        var decision = gate.EvaluateUrlFast("clean-docs.example", "/guide/intro", 50);
        Assert.True(decision.IsResolved);
        Assert.Equal(ActionDirective.Allow, decision.Directive);
    }

    [Theory]
    [InlineData("/search?q=test")]
    [InlineData("/results?search_query=video")]
    [InlineData("/watch?v=abc")]
    public void HIGH56_EvaluateUrlFast_DynamicSearchPath_AllowTtlCappedAt60Seconds(string searchPath)
    {
        uint now = 1_700_000_000u;
        var (gate, store, _, _) = CreateFastGateStack(NewSubDir("h56_dyn"), catIndex: null, intensity: 50, clock: () => now);
        using var disposableStore = store;

        gate.RecordVerdictFeedback("portal.example", searchPath, ActionDirective.Allow, 50, ComputeCostTier.L4OnnxText, ContentVolatility.Volatile, 0.01);
        now += 65; // past 60s DynamicSearchAllowMaxTtl
        var decision = gate.EvaluateUrlFast("portal.example", searchPath, 50);
        Assert.False(decision.IsResolved);
    }

    // =========================================================================
    // HIGH-57: SiteReputationStore Root Propagation Preserves Tier / EWMA / PathSpread
    // =========================================================================

    [Theory]
    [InlineData(20, 90)] // Tier 1 observed -> queried at Tier 3 (Mehadrin)
    [InlineData(30, 80)] // Tier 1 observed -> queried at Tier 2
    [InlineData(50, 95)] // Tier 2 observed -> queried at Tier 3
    [InlineData(65, 85)] // Tier 2 observed -> queried at Tier 3
    public void HIGH57_RootPropagation_PreservesMinEvaluatedTier_StricterTierCannotBypass(
        byte observedIntensity,
        byte queriedIntensity)
    {
        uint now = 1_700_000_000u;
        var rep = new SiteReputationStore(() => now);

        for (int i = 0; i < 30; i++)
        {
            now += 900;
            rep.RecordObservationForIntensity(
                "strict-check.example",
                $"/section-{i}/page",
                isSafe: true,
                ComputeCostTier.L4OnnxText,
                riskScore: 0.01,
                intensityBucket: observedIntensity);
        }

        var lenientSnap = rep.GetReputationForIntensity("strict-check.example", "/", observedIntensity);
        Assert.Equal(SiteReputationState.FastAllow, lenientSnap.State);

        // At stricter intensity, root MUST NOT be FastAllow (MinEvaluatedTier was preserved!)
        var strictSnap = rep.GetReputationForIntensity("strict-check.example", "/", queriedIntensity);
        Assert.NotEqual(SiteReputationState.FastAllow, strictSnap.State);
        Assert.Equal(SiteReputationState.Graylist, strictSnap.State);
    }

    [Fact]
    public void HIGH57_RootPropagation_PreservesEwmaRisk_HighRiskSubpathsBlockFastAllow()
    {
        uint now = 1_700_000_000u;
        var rep = new SiteReputationStore(() => now);

        for (int i = 0; i < 35; i++)
        {
            now += 900;
            rep.RecordObservationForIntensity(
                "borderline-risk.example",
                $"/p{i}",
                isSafe: true,
                ComputeCostTier.L4OnnxText,
                riskScore: 0.45,
                intensityBucket: 75);
        }

        var rootSnap = rep.GetReputationForIntensity("borderline-risk.example", "/", 75);
        Assert.True(rootSnap.EwmaRisk > 0.25, $"Expected propagated EwmaRisk > 0.25, got {rootSnap.EwmaRisk}");
        Assert.NotEqual(SiteReputationState.FastAllow, rootSnap.State);
    }

    [Fact]
    public void HIGH57_RootPropagation_SingleSubpathSingleWindow_CannotPromoteRootToFastAllow()
    {
        uint now = 1_700_000_000u;
        var rep = new SiteReputationStore(() => now);

        for (int i = 0; i < 50; i++)
        {
            rep.RecordObservationForIntensity(
                "single-path.example",
                "/only-one-page",
                isSafe: true,
                ComputeCostTier.L4OnnxText,
                riskScore: 0.01,
                intensityBucket: 50);
        }

        var rootSnap = rep.GetReputationForIntensity("single-path.example", "/", 50);
        Assert.NotEqual(SiteReputationState.FastAllow, rootSnap.State);
    }

    [Fact]
    public void HIGH57_RootPropagation_TwoDistinctUnsafeSubpaths_TriggerFastBlockOnRoot()
    {
        uint now = 1_700_000_000u;
        var rep = new SiteReputationStore(() => now);

        rep.RecordObservationForIntensity("bad-spread.example", "/bad-1", isSafe: false, ComputeCostTier.L4OnnxVision, riskScore: 0.95, intensityBucket: 50);
        rep.RecordObservationForIntensity("bad-spread.example", "/bad-2", isSafe: false, ComputeCostTier.L4OnnxVision, riskScore: 0.95, intensityBucket: 50);
        rep.RecordObservationForIntensity("bad-spread.example", "/bad-3", isSafe: false, ComputeCostTier.L4OnnxVision, riskScore: 0.95, intensityBucket: 50);

        var rootSnap = rep.GetReputationForIntensity("bad-spread.example", "/", 50);
        Assert.Equal(SiteReputationState.FastBlock, rootSnap.State);
    }

    [Fact]
    public void HIGH57_RootPropagation_DistinctSubpathsAndTimeWindows_PromotesRootCleanly()
    {
        uint now = 1_700_000_000u;
        var rep = new SiteReputationStore(() => now);

        for (int i = 0; i < 25; i++)
        {
            now += 900;
            rep.RecordObservationForIntensity(
                "truly-clean.example",
                $"/doc-{i}",
                isSafe: true,
                ComputeCostTier.L4OnnxText,
                riskScore: 0.01,
                intensityBucket: 90);
        }

        var rootSnap = rep.GetReputationForIntensity("truly-clean.example", "/", 90);
        Assert.Equal(SiteReputationState.FastAllow, rootSnap.State);
        Assert.True(rootSnap.EwmaRisk < 0.15);
    }

    [Fact]
    public void HIGH57_RootPropagation_UnsafeSubpathPropagatesToRootAndBlocksFastAllow()
    {
        uint now = 1_700_000_000u;
        var rep = new SiteReputationStore(() => now);

        for (int i = 0; i < 25; i++)
        {
            now += 900;
            rep.RecordObservationForIntensity("mixed.example", $"/good-{i}", true, ComputeCostTier.L4OnnxText, 0.01, 50);
        }
        Assert.Equal(SiteReputationState.FastAllow, rep.GetReputationForIntensity("mixed.example", "/", 50).State);

        now += 60;
        rep.RecordObservationForIntensity("mixed.example", "/bad-section", false, ComputeCostTier.L4OnnxVision, 0.95, 50);

        var rootSnap = rep.GetReputationForIntensity("mixed.example", "/", 50);
        Assert.NotEqual(SiteReputationState.FastAllow, rootSnap.State);
    }

    [Theory]
    [InlineData("github.io")]
    [InlineData("pages.dev")]
    [InlineData("medium.com")]
    [InlineData("sites.google.com")]
    [InlineData("blogspot.com")]
    public void HIGH57_MultiTenantHost_SubpathSafeDoesNotPromoteRoot(string sharedHost)
    {
        uint now = 1_700_000_000u;
        var rep = new SiteReputationStore(() => now);

        for (int i = 0; i < 30; i++)
        {
            now += 900;
            rep.RecordObservationForIntensity(sharedHost, $"/user{i}/repo", true, ComputeCostTier.L4OnnxText, 0.01, 50);
        }

        var rootSnap = rep.GetReputationForIntensity(sharedHost, "/", 50);
        Assert.NotEqual(SiteReputationState.FastAllow, rootSnap.State);
    }

    // =========================================================================
    // HIGH-58: Homepage Block Never Promotes Domain Allow & isGraylist Gate
    // =========================================================================

    [Fact]
    public void HIGH58_HomepageBlock_AfterPriorCleanHistory_NeverPromotesDomainAllow()
    {
        uint now = 1_700_000_000u;
        var (gate, store, rep, _) = CreateFastGateStack(NewSubDir("h58_home"), catIndex: null, intensity: 50, clock: () => now);
        using var disposableStore = store;

        for (int i = 0; i < 25; i++)
        {
            now += 900;
            gate.RecordVerdictFeedback("news-portal.example", $"/article/{i}", ActionDirective.Allow, 50, ComputeCostTier.L4OnnxText, ContentVolatility.SemiStatic, 0.01);
        }
        Assert.Equal(SiteReputationState.FastAllow, rep.GetReputationForIntensity("news-portal.example", "/", 50).State);

        // Now homepage "/" is BLOCKED!
        now += 60;
        gate.RecordVerdictFeedback("news-portal.example", "/", ActionDirective.BlockConnection, 50, ComputeCostTier.L4OnnxVision, ContentVolatility.Volatile, 0.95);

        Assert.NotEqual(SiteReputationState.FastAllow, rep.GetReputationForIntensity("news-portal.example", "/", 50).State);

        var nextUrl = gate.EvaluateUrlFast("news-portal.example", "/brand-new-page", 50);
        Assert.False(nextUrl.IsResolved && nextUrl.Directive == ActionDirective.Allow);
    }

    [Theory]
    [InlineData(ActionDirective.BlockConnection)]
    [InlineData(ActionDirective.RemoveNode)]
    [InlineData(ActionDirective.BlurNode)]
    public void HIGH58_NonAllowDirectiveOnRoot_NeverWritesDomainLevelAllow(ActionDirective directive)
    {
        uint now = 1_700_000_000u;
        var (gate, store, _, _) = CreateFastGateStack(NewSubDir("h58_dir"), catIndex: null, intensity: 50, clock: () => now);
        using var disposableStore = store;

        for (int i = 0; i < 25; i++)
        {
            now += 900;
            gate.RecordVerdictFeedback("portal-dir.example", $"/safe/{i}", ActionDirective.Allow, 50, ComputeCostTier.L4OnnxText, ContentVolatility.SemiStatic, 0.01);
        }

        now += 60;
        gate.RecordVerdictFeedback("portal-dir.example", "/", directive, 50, ComputeCostTier.L4OnnxVision, ContentVolatility.Volatile, 0.85);

        var (domLo, domHi) = store.ComputeBlindKey(VerdictNamespace.Domain, "portal-dir.example");
        bool hasDom = store.TryGet(VerdictNamespace.Domain, domLo, 50, out var entry, domHi);
        if (hasDom)
            Assert.NotEqual(ActionDirective.Allow, (ActionDirective)entry.Verdict);
    }

    [Fact]
    public void HIGH58_IsGraylistTrue_NeverPromotesDomainLevelAllow()
    {
        uint now = 1_700_000_000u;
        var (gate, store, _, _) = CreateFastGateStack(NewSubDir("h58_gray"), catIndex: null, intensity: 50, clock: () => now);
        using var disposableStore = store;

        for (int i = 0; i < 30; i++)
        {
            now += 900;
            gate.RecordVerdictFeedback(
                "gray-forum.example",
                $"/thread/{i}",
                ActionDirective.Allow,
                intensityBucket: 50,
                costTier: ComputeCostTier.L4OnnxText,
                volatility: ContentVolatility.SemiStatic,
                riskScore: 0.01,
                isGraylist: true);
        }

        var (domLo, domHi) = store.ComputeBlindKey(VerdictNamespace.Domain, "gray-forum.example");
        Assert.False(store.TryGet(VerdictNamespace.Domain, domLo, 50, out var _, domHi));
        // Also verify root "/" with isGraylist=true never writes VerdictNamespace.Domain Allow
        now += 900;
        gate.RecordVerdictFeedback("gray-forum.example", "/", ActionDirective.Allow, 50, ComputeCostTier.L4OnnxText, ContentVolatility.SemiStatic, 0.01, isGraylist: true);
        Assert.False(store.TryGet(VerdictNamespace.Domain, domLo, 50, out var _, domHi));
    }

    // =========================================================================
    // HIGH-59: ShardedDiskVerdictStore 0 GB -> ResizeQuotaBytes -> Restart Persistence
    // =========================================================================

    [Theory]
    [InlineData(16L * 1024 * 1024, 1)]
    [InlineData(16L * 1024 * 1024, 2)]
    [InlineData(32L * 1024 * 1024, 4)]
    public void HIGH59_ZeroGb_To_ResizeQuota_To_Restart_PersistsAndDecryptsAesGcm(long newQuotaBytes, int shardCount)
    {
        string dir = NewSubDir("h59_persist");
        uint now = 1_700_000_000u;

        // 1. Start in 0 GB (Disabled) mode -> ZERO files/dirs on disk!
        using (var store = new ShardedDiskVerdictStore(
            directory: dir,
            maxDiskBytes: 0,
            shardCount: shardCount,
            hotLruCapacity: 256,
            nowUnixSeconds: () => now,
            enableEncryption: true))
        {
            Assert.False(store.IsDiskEnabled);
            Assert.False(Directory.Exists(dir));

            var (ephLo, ephHi) = store.ComputeBlindKey(VerdictNamespace.Domain, "ephemeral-before-resize.example");
            store.Put(VerdictNamespace.Domain, ephLo, ActionDirective.Allow, 50, TimeSpan.FromDays(1), ephHi);

            // 2. Resize 0 GB -> positive quota (must initialize persistent CacheKeyHierarchy + shards)
            store.ResizeQuotaBytes(newQuotaBytes);
            Assert.True(store.IsDiskEnabled);
            Assert.True(Directory.Exists(dir));
            Assert.True(File.Exists(Path.Combine(dir, "cache_master.key.sealed")));

            for (int i = 0; i < 25; i++)
            {
                string key = $"persisted-{i}.example.com";
                var (lo, hi) = store.ComputeBlindKey(VerdictNamespace.Domain, key);
                var directive = (i % 3 == 0) ? ActionDirective.BlockConnection : ActionDirective.Allow;
                store.PutCostAware(
                    VerdictNamespace.Domain,
                    lo,
                    directive,
                    intensityBucket: 50,
                    costTier: ComputeCostTier.L4OnnxVision,
                    volatility: ContentVolatility.SemiStatic,
                    baseTtlOverride: TimeSpan.FromDays(7),
                    secondaryHash64: hi);
            }
            store.Flush();
        }

        // 3. Reopen store on the SAME directory (simulating full process restart)
        using (var reopened = new ShardedDiskVerdictStore(
            directory: dir,
            maxDiskBytes: newQuotaBytes,
            shardCount: shardCount,
            hotLruCapacity: 256,
            nowUnixSeconds: () => now + 60,
            enableEncryption: true))
        {
            Assert.True(reopened.IsDiskEnabled);
            Assert.Equal(0L, reopened.TamperDetectedCount);

            for (int i = 0; i < 25; i++)
            {
                string key = $"persisted-{i}.example.com";
                var (lo, hi) = reopened.ComputeBlindKey(VerdictNamespace.Domain, key);
                var expected = (i % 3 == 0) ? ActionDirective.BlockConnection : ActionDirective.Allow;

                bool hit = reopened.TryGet(VerdictNamespace.Domain, lo, 50, out var entry, hi);
                Assert.True(hit, $"Expected persisted encrypted entry '{key}' to survive restart.");
                Assert.Equal(expected, (ActionDirective)entry.Verdict);
            }

            Assert.Equal(0L, reopened.TamperDetectedCount);
            Assert.True(reopened.DiskHitCount >= 25);
        }
    }

    [Fact]
    public void HIGH59_ZeroGb_To_ResizeQuota_ClearsEphemeralRamEntriesWithOldKey()
    {
        string dir = NewSubDir("h59_eph");
        uint now = 1_700_000_000u;

        using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0, shardCount: 2, nowUnixSeconds: () => now, enableEncryption: true);
        var (oldLo, oldHi) = store.ComputeBlindKey(VerdictNamespace.Domain, "old-ephemeral.example");
        store.Put(VerdictNamespace.Domain, oldLo, ActionDirective.Allow, 50, TimeSpan.FromDays(1), oldHi);
        Assert.True(store.TryGet(VerdictNamespace.Domain, oldLo, 50, out _, oldHi));

        store.ResizeQuotaBytes(16L * 1024 * 1024);

        var (newLo, newHi) = store.ComputeBlindKey(VerdictNamespace.Domain, "old-ephemeral.example");
        Assert.False(store.TryGet(VerdictNamespace.Domain, oldLo, 50, out _, oldHi));
        Assert.False(store.TryGet(VerdictNamespace.Domain, newLo, 50, out _, newHi));
    }

    [Fact]
    public void HIGH59_ResizeQuota_PositiveToZeroToPositive_PreservesPersistentKeyAndDecryptsCleanly()
    {
        string dir = NewSubDir("h59_toggle");
        uint now = 1_700_000_000u;

        using (var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0, shardCount: 2, nowUnixSeconds: () => now, enableEncryption: true))
        {
            store.ResizeQuotaBytes(16L * 1024 * 1024);
            var (lo1, hi1) = store.ComputeBlindKey(VerdictNamespace.UrlPrefix, "a.example/1");
            store.Put(VerdictNamespace.UrlPrefix, lo1, ActionDirective.Allow, 50, TimeSpan.FromDays(2), hi1);

            store.ResizeQuotaBytes(0);
            Assert.False(store.IsDiskEnabled);

            store.ResizeQuotaBytes(16L * 1024 * 1024);
            Assert.True(store.IsDiskEnabled);
            var (lo2, hi2) = store.ComputeBlindKey(VerdictNamespace.UrlPrefix, "b.example/2");
            store.Put(VerdictNamespace.UrlPrefix, lo2, ActionDirective.BlockConnection, 50, TimeSpan.FromDays(2), hi2);
            store.Flush();
        }

        using (var reopened = new ShardedDiskVerdictStore(dir, maxDiskBytes: 16L * 1024 * 1024, shardCount: 2, nowUnixSeconds: () => now + 10, enableEncryption: true))
        {
            var (lo2, hi2) = reopened.ComputeBlindKey(VerdictNamespace.UrlPrefix, "b.example/2");
            Assert.True(reopened.TryGet(VerdictNamespace.UrlPrefix, lo2, 50, out var entry, hi2));
            Assert.Equal(ActionDirective.BlockConnection, (ActionDirective)entry.Verdict);
            Assert.Equal(0L, reopened.TamperDetectedCount);
        }
    }

    [Fact]
    public void HIGH59_ZeroGb_To_ResizeQuota_AdvancePolicyEpoch_PersistsEpochAcrossRestart()
    {
        string dir = NewSubDir("h59_epoch");
        uint now = 1_700_000_000u;

        using (var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0, shardCount: 2, nowUnixSeconds: () => now, enableEncryption: true))
        {
            store.ResizeQuotaBytes(16L * 1024 * 1024);
            uint beforeEpoch = store.CurrentPolicyEpoch;
            store.AdvancePolicyEpoch();
            Assert.Equal(beforeEpoch + 1, store.CurrentPolicyEpoch);

            var (lo, hi) = store.ComputeBlindKey(VerdictNamespace.Domain, "epoch2.example");
            store.Put(VerdictNamespace.Domain, lo, ActionDirective.Allow, 50, TimeSpan.FromDays(2), hi);
            store.Flush();
        }

        using (var reopened = new ShardedDiskVerdictStore(dir, maxDiskBytes: 16L * 1024 * 1024, shardCount: 2, nowUnixSeconds: () => now + 5, enableEncryption: true))
        {
            Assert.True(reopened.CurrentPolicyEpoch >= 2u);
            var (lo, hi) = reopened.ComputeBlindKey(VerdictNamespace.Domain, "epoch2.example");
            Assert.True(reopened.TryGet(VerdictNamespace.Domain, lo, 50, out var entry, hi));
            Assert.Equal(ActionDirective.Allow, (ActionDirective)entry.Verdict);
            Assert.Equal(0L, reopened.TamperDetectedCount);
        }
    }

    [Fact]
    public void HIGH59_ZeroGb_To_ResizeQuota_MultipleNamespaces_AllDecryptCleanlyAfterRestart()
    {
        string dir = NewSubDir("h59_ns");
        uint now = 1_700_000_000u;
        var namespaces = new[]
        {
            VerdictNamespace.Domain,
            VerdictNamespace.UrlPrefix,
            VerdictNamespace.AssetHash,
            VerdictNamespace.DomBlock
        };

        using (var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0, shardCount: 2, nowUnixSeconds: () => now, enableEncryption: true))
        {
            store.ResizeQuotaBytes(16L * 1024 * 1024);
            foreach (var ns in namespaces)
            {
                var (lo, hi) = store.ComputeBlindKey(ns, $"item-{ns}.example");
                store.Put(ns, lo, ActionDirective.Allow, 75, TimeSpan.FromDays(3), hi);
            }
            store.Flush();
        }

        using (var reopened = new ShardedDiskVerdictStore(dir, maxDiskBytes: 16L * 1024 * 1024, shardCount: 2, nowUnixSeconds: () => now + 30, enableEncryption: true))
        {
            foreach (var ns in namespaces)
            {
                var (lo, hi) = reopened.ComputeBlindKey(ns, $"item-{ns}.example");
                Assert.True(reopened.TryGet(ns, lo, 75, out var entry, hi), $"Missing namespace {ns}");
                Assert.Equal(ActionDirective.Allow, (ActionDirective)entry.Verdict);
            }
            Assert.Equal(0L, reopened.TamperDetectedCount);
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(25)]
    [InlineData(50)]
    [InlineData(75)]
    [InlineData(100)]
    public void HIGH57_MapIntensityToTier_IsMonotonic(byte intensity)
    {
        byte tier = SiteReputationStore.MapIntensityToTier(intensity);
        Assert.InRange(tier, (byte)0, (byte)6);
        if (intensity > 0)
        {
            byte prev = SiteReputationStore.MapIntensityToTier((byte)(intensity - 1));
            Assert.True(tier >= prev);
        }
    }

    [Theory]
    [InlineData("EXAMPLE.COM", "/a/b?utm_source=x&id=1", "example.com/a/b?id=1")]
    [InlineData("example.com.", "/path/#frag", "example.com/path")]
    [InlineData("Sub.Example.COM", "/", "sub.example.com/")]
    [InlineData("example.com", "", "example.com/")]
    public void HIGH56_UrlCacheKeyNormalization_CanonicalAndDeterministic(string host, string path, string expectedPrefix)
    {
        string norm = UnifiedFastAccessGate.NormalizeUrlCacheKey(DomainVerdictEngine.Normalize(host), path, out bool isDyn);
        Assert.False(isDyn);
        Assert.StartsWith(expectedPrefix, norm, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("/search", true)]
    [InlineData("/results", true)]
    [InlineData("/search/images", true)]
    [InlineData("/articles/2026/news", false)]
    [InlineData("/docs/getting-started", false)]
    public void HIGH56_IsDynamicSearchPath_ClassifiesCorrectly(string path, bool expectedDynamic)
    {
        Assert.Equal(expectedDynamic, UnifiedFastAccessGate.IsDynamicSearchPath(path.AsSpan()));
    }
}
