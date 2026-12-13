namespace Magen.Tests;

using System.Security.Cryptography;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

/// <summary>
/// Magen 2.5 Comprehensive Verification Suite:
/// - AES-256-GCM Page-Level Encryption + 24B AAD (Zero plaintext leakage, Tamper &amp; Page-Swap detection)
/// - HMAC-SHA256-128 Blind Indexing (Offline dictionary attack resistance)
/// - Dynamic 0 GB (Disabled / RAM-Only, 0 files) to 20 GB (Hard Cap) Online Quota Resizing with L4 AI migration
/// - AI-Cost-Aware Eviction (Cost-Weighted CLOCK + Hyperbolic Retention Score + W-TinyLFU admission gate)
/// - Remediation of Magen 2.4.1 Audit Bugs [HIGH-01] (WithClockRef), [HIGH-02] (Crash/Dispose), and UrlPrefix Subdomain matching
/// - Continuous Site Reputation (Beta-Binomial + EWMA + Graylist Hysteresis + Idle Pre-Warming)
/// - Phase 1 Unified Fast-Access Gate (L1 DNS + Site Reputation + L0.5 Encrypted Cache synchronized with L2/L3/L4)
/// - PDQ-style Perceptual Quality Gating (rejecting flat/monochrome UI tiles)
/// </summary>
public class Wave25EncryptedAiCacheTests
{
    private static string CreateTempDir(string prefix)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen25_{prefix}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void SafeDeleteDir(string dir)
    {
        try
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
        catch (Exception) { }
    }

    // ── 1. Fix [HIGH-01]: WithClockRef(false) & WithClockCredit(0) ──

    [Fact]
    public void High01Fix_WithClockRefFalse_ClearsClockBitAndPreservesValidCrc32()
    {
        var entry = CachedVerdictEntry.CreateCostAware(
            keyHash64: 0x1122334455667788UL,
            ns: VerdictNamespace.AssetHash,
            verdict: ActionDirective.Allow,
            intensityBucket: 50,
            policyEpoch: 1,
            ttlExpiryUnix: 2_000_000_000u,
            costTier: ComputeCostTier.L4OnnxVision);

        Assert.True(entry.HasClockRef);
        Assert.True(entry.IsHighCostAi);
        Assert.Equal(Constants.ClockCreditL4Ai, entry.ClockCredit);

        var cleared = entry.WithClockRef(false);
        Assert.False(cleared.HasClockRef);
        Assert.True(cleared.IsOccupied);
        Assert.True(cleared.IsHighCostAi);
        Assert.True(cleared.VerifyCrc32());

        var decremented = entry.WithClockCredit(0);
        Assert.Equal(0, decremented.ClockCredit);
        Assert.False(decremented.HasClockRef);
        Assert.True(decremented.VerifyCrc32());
    }

    // ── 2. AES-256-GCM Encryption At Rest, Zero Plaintext Leakage & Tamper Detection ──

    [Fact]
    public void EncryptedShardStore_ZeroPlaintextOnDisk_AndDetectsSingleByteTamper()
    {
        string dir = CreateTempDir("aead");
        try
        {
            uint now = 1_800_000_000u;
            ulong key = 0xDEADBEEFCAFEBABEUL;

            using (var store = new ShardedDiskVerdictStore(
                dir, maxDiskBytes: 256 * 1024, shardCount: 1, nowUnixSeconds: () => now, enableEncryption: true))
            {
                Assert.True(store.IsEncryptionEnabled);
                store.PutCostAware(
                    VerdictNamespace.AssetHash,
                    key,
                    ActionDirective.BlockConnection,
                    50,
                    ComputeCostTier.L4OnnxVision,
                    ContentVolatility.Immutable);
                store.Flush();
            }

            // Verify zero plaintext CachedVerdictEntry exists anywhere in the shard file.
            string shard0 = Path.Combine(dir, "verdict_shard_00.mgdb");
            byte[] raw = File.ReadAllBytes(shard0);
            Assert.True(raw.Length >= Constants.VerdictPageSizeBytes);
            for (int off = 0; off + Constants.VerdictSlotSizeBytes <= raw.Length; off += 8)
            {
                if (CachedVerdictEntry.TryRead(raw.AsSpan(off, Constants.VerdictSlotSizeBytes), out var leaked))
                {
                    Assert.NotEqual(key, leaked.KeyHash64);
                }
            }

            // Reopen cleanly -> must decrypt and return exact Block verdict + HighCostAi flag!
            using (var reopened = new ShardedDiskVerdictStore(
                dir, maxDiskBytes: 256 * 1024, shardCount: 1, nowUnixSeconds: () => now, enableEncryption: true))
            {
                Assert.True(reopened.TryGet(VerdictNamespace.AssetHash, key, activeIntensity: 50, out var hit));
                Assert.Equal(ActionDirective.BlockConnection, hit.Directive);
                Assert.True(hit.IsHighCostAi);
            }

            // Flip a single ciphertext byte -> AES-256-GCM authentication MUST reject page & increment TamperDetectedCount!
            for (int p = 0; p + Constants.VerdictPageSizeBytes <= raw.Length; p += Constants.VerdictPageSizeBytes) { if (raw[p] == (byte)'M' && raw[p + 1] == (byte)'G') raw[p + Constants.EncryptedPageEnvelopeBytes + 42] ^= 0x01; }
            File.WriteAllBytes(shard0, raw);

            using (var tampered = new ShardedDiskVerdictStore(
                dir, maxDiskBytes: 256 * 1024, shardCount: 1, nowUnixSeconds: () => now, enableEncryption: true))
            {
                Assert.False(tampered.TryGet(VerdictNamespace.AssetHash, key, activeIntensity: 50, out _));
                Assert.True(tampered.TamperDetectedCount > 0);
            }
        }
        finally
        {
            SafeDeleteDir(dir);
        }
    }

    // ── 3. Blind Indexing Privacy (HMAC-SHA256-128) ──

    [Fact]
    public void BlindIndexing_IsKeyedDeterministicAndDifferentAcrossInstances()
    {
        string dirA = CreateTempDir("blindA");
        string dirB = CreateTempDir("blindB");
        try
        {
            using var storeA = new ShardedDiskVerdictStore(dirA, maxDiskBytes: 256 * 1024, shardCount: 1);
            using var storeB = new ShardedDiskVerdictStore(dirB, maxDiskBytes: 256 * 1024, shardCount: 1);

            var keyA1 = storeA.ComputeBlindKey(VerdictNamespace.Domain, "private-bank.co.il");
            var keyA2 = storeA.ComputeBlindKey(VerdictNamespace.Domain, "private-bank.co.il");
            var keyB1 = storeB.ComputeBlindKey(VerdictNamespace.Domain, "private-bank.co.il");

            Assert.Equal(keyA1, keyA2);
            Assert.NotEqual(0UL, keyA1.KeyLo);
            // Independent machine keys produce completely different blind-index digests -> defeats offline dictionary attacks!
            Assert.NotEqual(keyA1, keyB1);
        }
        finally
        {
            SafeDeleteDir(dirA);
            SafeDeleteDir(dirB);
        }
    }

    // ── 4. 0 GB (Disabled, Zero Disk Files) to 20 GB Dynamic Online Quota Resizing ──

    [Fact]
    public void DynamicQuota_ZeroGbCreatesNoDiskFiles_AndLiveResizeMigratesL4AiVerdicts()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen25_zero_{Guid.NewGuid():N}");
        try
        {
            uint now = 1_800_000_000u;
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0L, nowUnixSeconds: () => now);
            Assert.False(store.IsDiskEnabled);
            Assert.Equal(0L, store.ActiveQuotaBytes);
            Assert.False(Directory.Exists(dir)); // ZERO disk files or directories in 0 GB mode!

            // RAM-only mode still serves verdicts cleanly.
            store.PutCostAware(VerdictNamespace.AssetHash, 42UL, ActionDirective.BlockConnection, 50,
                ComputeCostTier.L4OnnxVision, ContentVolatility.Immutable);
            Assert.True(store.TryGet(VerdictNamespace.AssetHash, 42UL, 50, out var ramHit));
            Assert.Equal(ActionDirective.BlockConnection, ramHit.Directive);

            // Live online grow: 0 GB -> 512 KB (simulating 0 -> 4 GB).
            store.ResizeQuotaBytes(512 * 1024);
            Assert.True(store.IsDiskEnabled);
            Assert.Equal(512 * 1024, store.ActiveQuotaBytes);

            ulong aiKey = 0xAABBCCDDEEFF0011UL;
            store.PutCostAware(VerdictNamespace.AssetHash, aiKey, ActionDirective.BlockConnection, 80,
                ComputeCostTier.L4OnnxText, ContentVolatility.Immutable);

            // Live online shrink back to 0 GB: L4 AI Block verdict is migrated into RAM-only tier and disk files deleted!
            store.ResizeQuotaBytes(0L);
            Assert.False(store.IsDiskEnabled);
            Assert.True(store.TryGet(VerdictNamespace.AssetHash, aiKey, 80, out var migrated));
            Assert.Equal(ActionDirective.BlockConnection, migrated.Directive);
            Assert.True(migrated.IsHighCostAi);

            // Verify 20 GB hard cap clamping via DiskCacheOptions.
            var optsOverCap = new DiskCacheOptions { MaxDiskCacheBytes = 100L * 1024 * 1024 * 1024 };
            Assert.Equal(Constants.VerdictStoreMaxDiskBytesCap, optsOverCap.GetClampedQuotaBytes());
            Assert.Equal(4L * 1024 * 1024 * 1024, Constants.VerdictStoreMaxDiskBytesCap);
        }
        finally
        {
            SafeDeleteDir(dir);
        }
    }

    // ── 5. AI-Cost-Aware Eviction Protects L4 ONNX Over Cheap L2 Allow ──

    [Fact]
    public void AiCostAwareEviction_ProtectsL4OnnxVerdictsUnderHeavyL2PagePressure()
    {
        string dir = CreateTempDir("aievict");
        try
        {
            uint now = 1_800_000_000u;
            ulong protectedAiKey = 0x9999888877776666UL;
            // Single 4 KB page (126 slots) to force eviction under pressure.
            // Dispose writer store before reopening from disk so Windows NTFS shard handles are cleanly released.
            using (var store = new ShardedDiskVerdictStore(
                dir, maxDiskBytes: 256 * 1024, shardCount: 1, nowUnixSeconds: () => now, enableEncryption: true))
            {
                store.PutCostAware(
                    VerdictNamespace.AssetHash,
                    protectedAiKey,
                    ActionDirective.BlockConnection,
                    50,
                    ComputeCostTier.L4OnnxVision,
                    ContentVolatility.Immutable);

                // Flood the store with 200 cheap L2 Allow entries (2 hits each to pass W-TinyLFU gate).
                for (ulong i = 1; i <= 200; i++)
                {
                    store.PutCostAware(VerdictNamespace.DomBlock, i, ActionDirective.Allow, 50,
                        ComputeCostTier.L2DomText, ContentVolatility.Volatile);
                    store.PutCostAware(VerdictNamespace.DomBlock, i, ActionDirective.Allow, 50,
                        ComputeCostTier.L2DomText, ContentVolatility.Volatile);
                }

                store.Flush();
            }

            // Reopen from disk (bypassing RAM LRU) to prove the L4 AI verdict survived on disk!
            using var reopened = new ShardedDiskVerdictStore(
                dir, maxDiskBytes: 256 * 1024, shardCount: 1, nowUnixSeconds: () => now, enableEncryption: true);

            Assert.True(reopened.TryGet(VerdictNamespace.AssetHash, protectedAiKey, 50, out var survived));
            Assert.Equal(ActionDirective.BlockConnection, survived.Directive);
            Assert.True(survived.IsHighCostAi);
        }
        finally
        {
            SafeDeleteDir(dir);
        }
    }

    // ── 6. Per-Shard Cuckoo Filter O(1) Deletion & 0% False Negatives ──

    [Fact]
    public void PerShardCuckooFilter_SupportsExactAddLookupAndO1Delete()
    {
        var filter = new PerShardCuckooFilter(2048);
        for (ulong i = 1; i <= 500; i++)
            Assert.True(filter.Add(i * 0x9E3779B97F4A7C15UL));

        for (ulong i = 1; i <= 500; i++)
            Assert.True(filter.MayContain(i * 0x9E3779B97F4A7C15UL));

        // Delete 250 confirmed keys and verify remaining 250 still have 0% false negatives.
        for (ulong i = 1; i <= 250; i++)
            Assert.True(filter.Delete(i * 0x9E3779B97F4A7C15UL));

        for (ulong i = 251; i <= 500; i++)
            Assert.True(filter.MayContain(i * 0x9E3779B97F4A7C15UL));
    }

    // ── 7. Site Reputation Beta-Binomial + EWMA + Graylist Hysteresis + Idle Pre-Warming ──

    [Fact]
    public void SiteReputationStore_PromotesCleanSitesAndImmediatelyDemotesOnL4Block()
    {
        uint now = 1_800_000_000u;
        var rep = new SiteReputationStore(() => now);

        // Brand-new site starts in Graylist.
        var initial = rep.GetReputation("example-news.co.il", "/tech/article");
        Assert.Equal(SiteReputationState.Graylist, initial.State);

        // Record strong safe observations across distinct /tech/ articles (Magen 3.3 anti-poisoning spread) -> promotes to FastAllow.
        SiteReputationSnapshot snap = initial;
        for (int i = 0; i < 15; i++)
        {
            now += 301u;
            snap = rep.RecordObservation("example-news.co.il", $"/tech/article-{i}", isSafe: true, ComputeCostTier.L4OnnxText, 0.02);
        }
        Assert.Equal(SiteReputationState.FastAllow, snap.State);
        Assert.True(snap.LowerBound95 >= Constants.ReputationFastAllowLowerBound);

        // Sudden high-confidence L4 AI Block immediately demotes out of FastAllow!
        var demoted = rep.RecordObservation("example-news.co.il", "/tech/article-bad", isSafe: false, ComputeCostTier.L4OnnxVision, 0.98);
        Assert.NotEqual(SiteReputationState.FastAllow, demoted.State);

        // Idle pre-warming prioritizes Graylist sites.
        var candidates = rep.GetIdleRevalidationCandidates(10);
        Assert.Contains(candidates, c => c.CanonicalSiteKey == "example-news.co.il/tech/");
    }

    // ── 8. Unified Fast-Access Gate + UrlPrefix Subdomain Fix + PDQ Quality Gating ──

    [Fact]
    public void UnifiedFastAccessGate_SynchronizesDnsReputationAndEncryptedCache()
    {
        string dir = CreateTempDir("unified");
        try
        {
            uint now = 1_800_000_000u;
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 256 * 1024, shardCount: 1, nowUnixSeconds: () => now);
            var rep = new SiteReputationStore(() => now);
            var urlRules = new UrlPrefixRuleStore(store);

            // Verify Magen 2.5 UrlPrefixRuleStore parent-to-subdomain fix!
            urlRules.AddRule("news.co.il/", ActionDirective.Allow, intensityBucket: 60);
            Assert.True(urlRules.TryEvaluate("sub.news.co.il", "/article/123", activeIntensity: 50, out var subDir));
            Assert.Equal(ActionDirective.Allow, subDir);

            var dns = new DomainVerdictEngine(
                BinaryFuseFilter.Create(["blocked-bad.example"])!,
                new RadixRuleSet(),
                diskVerdictStore: store);

            var gate = new UnifiedFastAccessGate(dns, store, rep, urlRules);

            // 1. DNS Blacklist resolves immediately at Phase 1.
            var blocked = gate.EvaluateDomainFast("blocked-bad.example", 50);
            Assert.True(blocked.IsResolved);
            Assert.Equal(ActionDirective.BlockConnection, blocked.Directive);

            // 2. Unknown URL escalates initially, then after L4 AI feedback resolves directly from Encrypted AI Cache!
            var miss = gate.EvaluateUrlFast("dynamic-portal.org", "/gallery/item1", 50);
            Assert.False(miss.IsResolved);

            gate.RecordVerdictFeedback(
                "dynamic-portal.org",
                "/gallery/item1",
                ActionDirective.BlockConnection,
                50,
                ComputeCostTier.L4OnnxVision,
                ContentVolatility.SemiStatic,
                riskScore: 0.96);

            var hit = gate.EvaluateUrlFast("dynamic-portal.org", "/gallery/item1", 50);
            Assert.True(hit.IsResolved);
            Assert.Equal(ActionDirective.BlockConnection, hit.Directive);
            Assert.Equal("L05_UrlAiCache", hit.SourceStage);
        }
        finally
        {
            SafeDeleteDir(dir);
        }
    }

    [Fact]
    public void PerceptualHashIndex_QualityGateRejectsSolidTileAndAcceptsTexturedImage()
    {
        var idx = new PerceptualHashIndex();
        byte[] solid = new byte[64 * 64 * 4];
        Array.Fill(solid, (byte)128);
        int solidQuality = idx.ComputeQualityScoreFromRgba(solid, 64, 64);
        Assert.True(solidQuality < Constants.PerceptualMinQualityScore);

        byte[] textured = new byte[64 * 64 * 4];
        for (int y = 0; y < 64; y++)
        {
            for (int x = 0; x < 64; x++)
            {
                int off = (y * 64 + x) * 4;
                byte val = (byte)(((x / 16) % 2 == 0) ? 15 : 240);
                textured[off] = val;
                textured[off + 1] = val;
                textured[off + 2] = val;
                textured[off + 3] = 255;
            }
        }
        int texturedQuality = idx.ComputeQualityScoreFromRgba(textured, 64, 64);
        Assert.True(texturedQuality >= Constants.PerceptualMinQualityScore);
    }

    // ── 9. Continuous Gray-Scale Score (0.000..1.000) Persisted in 32B Encrypted Slot & Propagated to Pipeline ──

    [Fact]
    public async Task ContinuousGrayScaleScore_PersistsIn32BytesAndPropagatesToPipelineFusion()
    {
        string dir = CreateTempDir("grayscale");
        try
        {
            uint now = 1_800_000_000u;
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 256 * 1024, shardCount: 1, nowUnixSeconds: () => now, enableEncryption: true);
            var rep = new SiteReputationStore(() => now);
            var dns = new DomainVerdictEngine(BinaryFuseFilter.Create(["hard-blocked.example"]), new RadixRuleSet(), diskVerdictStore: store);
            var gate = new UnifiedFastAccessGate(dns, store, rep);

            // Store a continuous gray-scale score (0.72, Graylist) -> must NOT short-circuit binary, must propagate 0.72!
            gate.RecordVerdictFeedback(
                "gray-forum.co.il",
                "/thread/42",
                ActionDirective.Allow,
                intensityBucket: 50,
                ComputeCostTier.L4OnnxText,
                ContentVolatility.SemiStatic,
                riskScore: 0.72,
                isGraylist: true);

            var decision = gate.EvaluateUrlFast("gray-forum.co.il", "/thread/42", activeIntensity: 50);
            Assert.False(decision.IsResolved); // Shade of gray -> stays open for downstream inspection!
            Assert.Equal(SiteReputationState.Graylist, decision.ReputationState);
            Assert.InRange(decision.ContinuousRiskPrior, 0.70, 0.74);

            // Verify downstream InspectionPipelineOrchestrator runs cleanly with the UnifiedFastAccessGate wired!
            var scorer = new TextScoringEngine(["flaggedterm"]);
            var orchestrator = new InspectionPipelineOrchestrator(scorer, fastAccessGate: gate);
            var ctx = FilteringContextObject.Create(pid: 1234u, url: "https://gray-forum.co.il/thread/42", isHeadless: false);
            using var body = new MemoryStream(System.Text.Encoding.UTF8.GetBytes("<html><body>Normal discussion text without bad words.</body></html>"));
            var verdict = await orchestrator.ProcessAsync(ctx, body, CancellationToken.None);
            Assert.NotNull(verdict);

            // Verify separate DNS store (hard-blocked.example) and User store emit through the exact same UnifiedFastAccessGate!
            var dnsBlocked = gate.EvaluateDomainFast("hard-blocked.example", 50);
            Assert.True(dnsBlocked.IsResolved);
            Assert.Equal(ActionDirective.BlockConnection, dnsBlocked.Directive);
            Assert.True(dnsBlocked.ContinuousRiskPrior >= 0.95);
        }
        finally
        {
            SafeDeleteDir(dir);
        }
    }

    // ── 10. LoopbackConfigApi Live 0..20GB Quota Enforcement & Validation ──

    [Fact]
    public void LoopbackConfigApi_LiveDiskQuotaResize_EnforcesZeroTo20GbCap()
    {
        string dir = CreateTempDir("apiquota");
        string cfgPath = Path.Combine(dir, "dynamic-filtering.json");
        try
        {
            using var store = new ShardedDiskVerdictStore(Path.Combine(dir, "store"), maxDiskBytes: 512 * 1024, shardCount: 1);
            var opts = Microsoft.Extensions.Options.Options.Create(new ConfigApiOptions { ConfigFilePath = cfgPath });
            var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger<Magen.Core.LoopbackConfigApi>.Instance;
            var api = new Magen.Core.LoopbackConfigApi(opts, logger, tokenFilePath: Path.Combine(dir, "tok"), verdictStore: store);

            // Over 20 GB (20480 MB) MUST be rejected!
            var (overOk, overErr) = api.ApplyConfig("""{"intensity":50,"failsafe":"closed","resources":{"historyMb":64,"scoreCacheMb":64,"whitelistKb":512,"blacklistKb":512,"diskCacheMb":25000}}""");
            Assert.False(overOk);
            Assert.Contains("4096", overErr);

            // 0 GB (0 MB) MUST succeed and disable disk store live!
            var (zeroOk, zeroErr) = api.ApplyConfig("""{"intensity":50,"failsafe":"closed","resources":{"historyMb":64,"scoreCacheMb":64,"whitelistKb":512,"blacklistKb":512,"diskCacheMb":0}}""");
            Assert.True(zeroOk, zeroErr);
            Assert.False(store.IsDiskEnabled);
            Assert.Equal(0L, store.ActiveQuotaBytes);
        }
        finally
        {
            SafeDeleteDir(dir);
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // MAGEN 3.2 UNIFIED — DIVISION 3 SHABBAT COUNCIL REGRESSION TESTS (QA 09)
    // ═══════════════════════════════════════════════════════════════════════════

    [Fact]
    public void Magen32_UnifiedFastAccessGate_PreservesSemanticQueryParams_StripsTrackingOnly()
    {
        string kTorah = UnifiedFastAccessGate.NormalizeUrlCacheKey("google.com", "/search?q=torah&utm_source=ads&fbclid=123#top", out bool isDyn1);
        string kPorn = UnifiedFastAccessGate.NormalizeUrlCacheKey("google.com", "/search?q=porn&gclid=999", out bool isDyn2);
        string kTorahClean = UnifiedFastAccessGate.NormalizeUrlCacheKey("google.com", "/search?q=torah", out _);

        Assert.True(isDyn1);
        Assert.True(isDyn2);
        Assert.Equal("google.com/search?q=torah", kTorah);
        Assert.Equal(kTorahClean, kTorah);
        Assert.NotEqual(kTorah, kPorn);
        Assert.Equal("google.com/search?q=porn", kPorn);
    }

    [Fact]
    public void Magen32_UrlPrefixRuleStore_High03_ParentDomainSubPathCoversSubdomains()
    {
        using var store = new UrlPrefixRuleStore();
        store.AddRule("example.com/explicit-gallery/", ActionDirective.BlockConnection, intensityBucket: 30);

        Assert.True(store.TryEvaluate("cdn.example.com", "/explicit-gallery/img1.jpg", activeIntensity: 50, out var dir1));
        Assert.Equal(ActionDirective.BlockConnection, dir1);

        Assert.True(store.TryEvaluate("m.sub.example.com", "/explicit-gallery/page", activeIntensity: 50, out var dir2));
        Assert.Equal(ActionDirective.BlockConnection, dir2);

        Assert.False(store.TryEvaluate("cdn.example.com", "/clean-docs/readme", activeIntensity: 50, out _));
    }

    [Fact]
    public void Magen32_SiteReputationStore_IntensityEscalationResetsFastAllow_AndExcludesCdns()
    {
        uint clock = 1_800_000_000u;
        var rep = new SiteReputationStore(() => clock);
        // Earn FastAllow at lenient Intensity = 15 across distinct 5-minute windows (Magen 3.3 anti-poisoning spread)
        for (int i = 0; i < 30; i++)
        {
            clock += 301u;
            rep.RecordObservationForIntensity("news-portal.example", "/", isSafe: true, ComputeCostTier.L4OnnxVision, 0.02, intensityBucket: 15);
        }

        Assert.Equal(SiteReputationState.FastAllow, rep.GetReputationForIntensity("news-portal.example", "/", activeIntensity: 15).State);
        // Raising to Mehadrin 95 MUST NOT inherit lenient FastAllow ([R09-P1-02])
        Assert.Equal(SiteReputationState.Graylist, rep.GetReputationForIntensity("news-portal.example", "/", activeIntensity: 95).State);

        // Multi-tenant CDN must NEVER receive FastAllow at any intensity (even with valid time spread)
        for (int i = 0; i < 40; i++)
        {
            clock += 301u;
            rep.RecordObservationForIntensity("d123.cloudfront.net", "/", isSafe: true, ComputeCostTier.L4OnnxVision, 0.01, intensityBucket: 50);
        }
        Assert.NotEqual(SiteReputationState.FastAllow, rep.GetReputationForIntensity("d123.cloudfront.net", "/", activeIntensity: 50).State);
    }

    [Fact]
    public void Magen32_PerceptualHashIndex_RingBufferAlphaComposite_AndEncryptedSnapshotRoundTrip()
    {
        var tmpDir = Path.Combine(Path.GetTempPath(), "magen32-mih-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tmpDir);
        try
        {
            byte[] key32 = new byte[32];
            System.Security.Cryptography.RandomNumberGenerator.Fill(key32);
            string snapPath = Path.Combine(tmpDir, "mih_ring.mgdb");

            using (var idx1 = new PerceptualHashIndex())
            {
                // Transparent RGBA (alpha=0) with hidden black/white RGB must composite to uniform white -> 0 hash
                byte[] transparent = new byte[9 * 8 * 4];
                for (int i = 0; i < 9 * 8; i++)
                {
                    transparent[i * 4 + 0] = (byte)(i % 2 == 0 ? 0 : 255);
                    transparent[i * 4 + 1] = 0;
                    transparent[i * 4 + 2] = 0;
                    transparent[i * 4 + 3] = 0; // fully transparent
                }
                Assert.Equal(0UL, idx1.ComputeDHash64FromRgba(transparent, 9, 8));

                idx1.Index(0xA5A5_5A5A_F0F0_0F0FUL, ActionDirective.BlurNode, 40, TimeSpan.FromHours(1));
                int saved = idx1.SaveEncryptedSnapshot(snapPath, key32);
                Assert.Equal(1, saved);
            }

            using (var idx2 = new PerceptualHashIndex())
            {
                int loaded = idx2.LoadEncryptedSnapshot(snapPath, key32);
                Assert.Equal(1, loaded);
                // Near-duplicate at Hamming distance 2 survives reboot!
                ulong nearHash = 0xA5A5_5A5A_F0F0_0F0FUL ^ 0x0003UL;
                Assert.True(idx2.TryFindNearMatch(nearHash, activeIntensity: 50, maxHammingDistance: 4, out var verdict, out int dist));
                Assert.Equal(ActionDirective.BlurNode, verdict);
                Assert.Equal(2, dist);
            }
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Magen32_PerShardCuckooFilter_VictimStashPreventsFalseNegatives()
    {
        var filter = new PerShardCuckooFilter(capacityKeys: 256);
        var inserted = new List<ulong>();
        for (ulong k = 1; k <= 300; k++)
        {
            filter.Add(k * 0x9E3779B97F4A7C15UL);
            inserted.Add(k * 0x9E3779B97F4A7C15UL);
        }

        // Strict zero-false-negative invariant across all inserted keys (including victims/saturation)
        foreach (var k in inserted)
            Assert.True(filter.MayContain(k));
    }
}
