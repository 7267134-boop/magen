namespace Magen.Tests.MegaSuites.Suite_Mega08_FunnelSpeedAndEarlyExitBenchmarks;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Interception;
using Magen.Shared;
using Xunit;

/// <summary>
/// Suite Mega08 (M08-001..M08-120): Ultra-Funnel Speed &amp; Early-Exit Benchmarks (L0 -> L1 -> L2 -> L3 -> L4 AI).
/// Directly verifies that >= 80% of realistic mixed traffic exits pre-AI at L0/L1/L2/L3 with zero AI calls,
/// while 100% of genuinely ambiguous/gray payloads reach L4 AI within tight latency budgets.
/// </summary>
[Trait("Suite", "Mega08")]
public sealed class FunnelSpeedAndEarlyExitTests
{
    private const int Grid = PixelHeuristicsEngine.Grid;
    private const int RgbaLength = PixelHeuristicsEngine.TotalPixels * 4;

    private sealed class CountingAiInferenceChannel : IAiInferenceChannel
    {
        private readonly Func<AiInspectionJob, UnifiedVerdict?> _handler;
        private int _callCount;
        private int _imageCallCount;

        public int CallCount => Volatile.Read(ref _callCount);
        public int ImageCallCount => Volatile.Read(ref _imageCallCount);

        public CountingAiInferenceChannel(Func<AiInspectionJob, UnifiedVerdict?>? handler = null)
        {
            _handler = handler ?? (static job =>
                UnifiedVerdict.CreateAllow(job.RequestId, SourceLayer.AiModel, 0.18));
        }

        public Task<UnifiedVerdict?> InferAsync(FilteringContextObject job, CancellationToken ct)
        {
            Interlocked.Increment(ref _callCount);
            return Task.FromResult<UnifiedVerdict?>(
                UnifiedVerdict.CreateAllow(job.RequestId, SourceLayer.AiModel, 0.20));
        }

        public Task<UnifiedVerdict?> InferJobAsync(AiInspectionJob job, CancellationToken ct)
        {
            Interlocked.Increment(ref _callCount);
            return Task.FromResult(_handler(job));
        }

        public Task<UnifiedVerdict?> InferImageAsync(
            Guid requestId,
            ReadOnlyMemory<byte> imageBytes,
            CancellationToken ct,
            float priorLogOdds = 0f,
            float blockThreshold = 0.5f)
        {
            Interlocked.Increment(ref _imageCallCount);
            return Task.FromResult<UnifiedVerdict?>(
                UnifiedVerdict.CreateAllow(requestId, SourceLayer.AiModel, 0.15));
        }
    }

    private static string CreateTempDir(string prefix)
    {
        var dir = Path.Combine(Path.GetTempPath(), $"magen_m08_{prefix}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void TryDeleteDir(string dir)
    {
        try
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private static MemoryStream Utf8Stream(string text) => new(Encoding.UTF8.GetBytes(text));

    private static byte[] CreateSolidRgba64(byte r, byte g, byte b, byte a = 255)
    {
        var buf = new byte[RgbaLength];
        for (int i = 0; i < RgbaLength; i += 4)
        {
            buf[i] = r;
            buf[i + 1] = g;
            buf[i + 2] = b;
            buf[i + 3] = a;
        }
        return buf;
    }

    private static byte[] CreateLowEntropyBwTextRgba64()
    {
        var buf = CreateSolidRgba64(255, 255, 255, 255);
        for (int y = 8; y < 56; y += 8)
        {
            for (int x = 6; x < 58; x++)
            {
                int off = (y * Grid + x) * 4;
                buf[off] = 0;
                buf[off + 1] = 0;
                buf[off + 2] = 0;
            }
        }
        return buf;
    }

    private static byte[] CreatePhotographicBwRgba64()
    {
        var buf = new byte[RgbaLength];
        for (int y = 0; y < Grid; y++)
        {
            for (int x = 0; x < Grid; x++)
            {
                double dx = (x - 31.5) / 31.5;
                double dy = (y - 31.5) / 31.5;
                double rad = Math.Sqrt(dx * dx + dy * dy);
                double wave = 0.5 + 0.35 * Math.Cos(rad * Math.PI * 1.4) + 0.15 * Math.Sin((x * 0.18) + (y * 0.12));
                byte lum = (byte)Math.Clamp((int)Math.Round(16.0 + wave * 224.0), 0, 255);
                int off = (y * Grid + x) * 4;
                buf[off] = lum;
                buf[off + 1] = lum;
                buf[off + 2] = lum;
                buf[off + 3] = 255;
            }
        }
        return buf;
    }

    private static byte[] CreatePhotographicSepiaRgba64()
    {
        var buf = new byte[RgbaLength];
        for (int y = 0; y < Grid; y++)
        {
            for (int x = 0; x < Grid; x++)
            {
                double t = (x + y) / (double)(2 * (Grid - 1));
                double lum = 80.0 + t * 130.0;
                byte r = (byte)Math.Clamp((int)Math.Round(lum + 19.6), 0, 255);
                byte g = (byte)Math.Clamp((int)Math.Round(lum - 4.0), 0, 255);
                byte b = (byte)Math.Clamp((int)Math.Round(lum - 31.9), 0, 255);
                int off = (y * Grid + x) * 4;
                buf[off] = r;
                buf[off + 1] = g;
                buf[off + 2] = b;
                buf[off + 3] = 255;
            }
        }
        return buf;
    }

    private static byte[] CreateSkinPatchRgba64(int x0, int y0, int x1, int y1, byte skinR, byte skinG, byte skinB)
    {
        var buf = CreateSolidRgba64(30, 60, 120, 255);
        for (int y = Math.Clamp(y0, 0, Grid); y < Math.Clamp(y1, 0, Grid); y++)
        {
            for (int x = Math.Clamp(x0, 0, Grid); x < Math.Clamp(x1, 0, Grid); x++)
            {
                int delta = ((x + y) % 5) - 2;
                int off = (y * Grid + x) * 4;
                buf[off] = (byte)Math.Clamp(skinR + delta, 0, 255);
                buf[off + 1] = (byte)Math.Clamp(skinG + delta, 0, 255);
                buf[off + 2] = (byte)Math.Clamp(skinB + delta, 0, 255);
                buf[off + 3] = 255;
            }
        }
        return buf;
    }

    // ═══════════════════════════════════════════════════════════════════════
    // SECTION 1: L0 Membership Filters & Verdict Caches (M08-001..M08-026)
    // ═══════════════════════════════════════════════════════════════════════

    [Fact]
    public void M08_001_BinaryFuse_5000Domains_100PercentRecallZeroConfirmedFalsePositives()
    {
        var blocked = Enumerable.Range(0, 5000).Select(static i => $"blocked-{i}.bad.example").ToArray();
        var clean = Enumerable.Range(0, 5000).Select(static i => $"clean-{i}.good.example").ToArray();
        var filter = BinaryFuseFilter.Create(blocked);

        var sw = Stopwatch.StartNew();
        int hits = 0;
        foreach (var d in blocked)
            if (filter.ContainsConfirmed(d)) hits++;

        int fp = 0;
        foreach (var d in clean)
            if (filter.ContainsConfirmed(d)) fp++;
        sw.Stop();

        // Expected: L0 BinaryFuse confirms all 5000 blocked, 0 false positives on 5000 clean, 10k lookups < 2000ms (0 AI calls).
        Assert.Equal(5000, hits);
        Assert.Equal(0, fp);
        Assert.True(sw.ElapsedMilliseconds < 2000, $"Elapsed {sw.ElapsedMilliseconds}ms");
    }

    [Theory]
    [InlineData("M08-002", "ADULT-SITE.EXAMPLE")]
    [InlineData("M08-003", "www.adult-site.example")]
    [InlineData("M08-004", "adult-site.example.")]
    [InlineData("M08-005", "  WWW.ADULT-SITE.EXAMPLE.  ")]
    public void BinaryFuse_NormalizationInvariance_ResolvesAtL0(string testId, string query)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var filter = BinaryFuseFilter.Create(["adult-site.example"]);

        // Expected: L0 BinaryFuse normalizes case/www/trailing-dot and confirms hit with 0 AI calls.
        Assert.True(filter.MayContain(query));
        Assert.True(filter.ContainsConfirmed(query));
    }

    [Fact]
    public void M08_006_BloomFilter_2000Keys_ZeroFalseNegativesAndFastLookup()
    {
        var bloom = new BloomFilter(expectedItems: 2500, falsePositiveRate: 0.001);
        var keys = Enumerable.Range(0, 2000).Select(static i => $"host-{i}.block.test").ToArray();
        foreach (var k in keys) bloom.Add(k);

        var sw = Stopwatch.StartNew();
        int found = 0;
        foreach (var k in keys)
            if (bloom.MayContain(k)) found++;
        sw.Stop();

        // Expected: L0 BloomFilter guarantees 0 false negatives (2000/2000) and completes < 1000ms.
        Assert.Equal(2000, found);
        Assert.True(sw.ElapsedMilliseconds < 1000);
    }

    [Fact]
    public void M08_007_VerdictCache_AllowHit_ReturnsCacheHitAndRebindsRequestId()
    {
        using var cache = new VerdictCache();
        var origId = Guid.NewGuid();
        var reqId = Guid.NewGuid();
        cache.Store(false, "docs.microsoft.com", "hash-a", epoch: 1,
            UnifiedVerdict.CreateAllow(origId, SourceLayer.HeuristicHIL, 0.05));

        var sw = Stopwatch.StartNew();
        var hit = cache.TryGet(false, "DOCS.MICROSOFT.COM", "hash-a", epoch: 1, reqId);
        sw.Stop();

        // Expected: L0 VerdictCache hit returns Source=CacheHit, Allow, re-bound RequestId in sub-ms.
        Assert.NotNull(hit);
        Assert.Equal(SourceLayer.CacheHit, hit!.Source);
        Assert.Equal(ActionDirective.Allow, hit.Directive);
        Assert.Equal(reqId, hit.RequestId);
        Assert.True(sw.ElapsedMilliseconds < 50);
    }

    [Fact]
    public void M08_008_VerdictCache_BlockHit_ReturnsCacheHitBlock()
    {
        using var cache = new VerdictCache();
        var reqId = Guid.NewGuid();
        cache.Store(false, "evil.example", "hash-b", epoch: 2,
            UnifiedVerdict.CreateBlock(Guid.NewGuid(), SourceLayer.AiModel, 0.99,
                Constants.VerdictSeverityThresholdBlock, ReasonCode.ThresholdBlock));

        // Expected: L0 VerdictCache serves cached block with SourceLayer.CacheHit and 0 AI calls.
        var hit = cache.TryGet(false, "evil.example", "hash-b", epoch: 2, reqId);
        Assert.NotNull(hit);
        Assert.Equal(SourceLayer.CacheHit, hit!.Source);
        Assert.Equal(ActionDirective.BlockConnection, hit.Directive);
    }

    [Fact]
    public void M08_009_VerdictCache_EpochMismatch_ForcesMiss()
    {
        using var cache = new VerdictCache();
        cache.Store(false, "example.org", "hash-c", epoch: 1,
            UnifiedVerdict.CreateAllow(Guid.NewGuid(), SourceLayer.HeuristicHIL, 0.05));

        // Expected: Advancing policy epoch invalidates prior L0 VerdictCache entry (returns null).
        Assert.Null(cache.TryGet(false, "example.org", "hash-c", epoch: 2, Guid.NewGuid()));
    }

    [Fact]
    public void M08_010_VerdictCache_AsymmetricTtl_AllowExpiresBeforeBlock()
    {
        var now = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);
        using var cache = new VerdictCache(utcNow: () => now);
        cache.Store(false, "allow.example", "h1", 1, UnifiedVerdict.CreateAllow(Guid.NewGuid(), SourceLayer.HeuristicHIL, 0.05));
        cache.Store(false, "block.example", "h2", 1, UnifiedVerdict.CreateBlock(Guid.NewGuid(), SourceLayer.HeuristicHIL, 0.95, (byte)100, ReasonCode.ThresholdBlock));

        now = now.AddMinutes(90);

        // Expected: After 90min, Allow (60min TTL) has expired while Block (24h TTL) still hits L0 cache.
        Assert.Null(cache.TryGet(false, "allow.example", "h1", 1, Guid.NewGuid()));
        Assert.NotNull(cache.TryGet(false, "block.example", "h2", 1, Guid.NewGuid()));
    }

    [Theory]
    [InlineData("M08-011", false, "a.example", "h1", 1u)]
    [InlineData("M08-012", true, "b.example", "h2", 2u)]
    [InlineData("M08-013", false, "c.example", "h3", 3u)]
    [InlineData("M08-014", true, "d.example", "h4", 4u)]
    public void VerdictCache_InvalidateHost_RemovesOnlyTargetHost(
        string testId, bool headless, string targetHost, string contentHash, uint epoch)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        using var cache = new VerdictCache();
        cache.Store(headless, targetHost, contentHash, epoch, UnifiedVerdict.CreateAllow(Guid.NewGuid(), SourceLayer.StaticRules, 0.01));
        cache.Store(headless, "keep.example", contentHash, epoch, UnifiedVerdict.CreateAllow(Guid.NewGuid(), SourceLayer.StaticRules, 0.01));

        int removed = cache.InvalidateHost(targetHost);

        // Expected: Only targetHost is evicted; unrelated cached host remains a fast L0 hit.
        Assert.Equal(1, removed);
        Assert.Null(cache.TryGet(headless, targetHost, contentHash, epoch, Guid.NewGuid()));
        Assert.NotNull(cache.TryGet(headless, "keep.example", contentHash, epoch, Guid.NewGuid()));
    }

    [Fact]
    public void M08_015_ShardedDiskVerdictStore_RamOnlyMode_RoundTripsSubMillisecond()
    {
        var dir = CreateTempDir("store_ram");
        try
        {
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0, enableEncryption: false);
            ulong k = ShardedDiskVerdictStore.HashStringKey("wikipedia.org");
            store.Put(VerdictNamespace.Domain, k, ActionDirective.Allow, intensityBucket: 60, TimeSpan.FromHours(1));

            var sw = Stopwatch.StartNew();
            bool hit = store.TryGet(VerdictNamespace.Domain, k, activeIntensity: 50, out var entry);
            sw.Stop();

            // Expected: L0.5 RAM-only store resolves Allow in sub-ms without creating disk shards.
            Assert.True(hit);
            Assert.Equal(ActionDirective.Allow, entry.Directive);
            Assert.True(sw.ElapsedMilliseconds < 50);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M08_016_ShardedDiskVerdictStore_EncryptedDiskMode_RoundTripsAndVerifiesCrc()
    {
        var dir = CreateTempDir("store_disk");
        try
        {
            using var store = new ShardedDiskVerdictStore(
                dir, maxDiskBytes: 4 * 1024 * 1024, shardCount: 4, enableEncryption: true);
            ulong k = ShardedDiskVerdictStore.HashStringKey("torah.example.org");
            store.Put(VerdictNamespace.Domain, k, ActionDirective.Allow, intensityBucket: 80, TimeSpan.FromHours(2));
            store.Flush();

            bool hit = store.TryGet(VerdictNamespace.Domain, k, activeIntensity: 60, out var entry);

            // Expected: Encrypted L0.5 disk store retrieves Allow entry with valid CRC32C.
            Assert.True(hit);
            Assert.Equal(ActionDirective.Allow, entry.Directive);
            Assert.True(entry.VerifyCrc32());
        }
        finally { TryDeleteDir(dir); }
    }

    [Theory]
    [InlineData("M08-017", ActionDirective.Allow, 70, 50, true)]
    [InlineData("M08-018", ActionDirective.Allow, 70, 70, true)]
    [InlineData("M08-019", ActionDirective.Allow, 70, 90, false)]
    [InlineData("M08-020", ActionDirective.BlockConnection, 50, 50, true)]
    [InlineData("M08-021", ActionDirective.BlockConnection, 50, 85, true)]
    [InlineData("M08-022", ActionDirective.BlockConnection, 50, 20, false)]
    public void ShardedDiskVerdictStore_IntensityMonotonicity_EnforcedAtL05(
        string testId, ActionDirective storedDirective, byte storedIntensity, byte activeIntensity, bool expectedHit)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var dir = CreateTempDir("store_mono");
        try
        {
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0, enableEncryption: false);
            ulong k = ShardedDiskVerdictStore.HashStringKey($"mono-{testId}.example");
            store.Put(VerdictNamespace.Domain, k, storedDirective, storedIntensity, TimeSpan.FromHours(1));

            // Expected: Allow@I covers active<=I only; Block@I covers active>=I only.
            bool hit = store.TryGet(VerdictNamespace.Domain, k, activeIntensity, out _);
            Assert.Equal(expectedHit, hit);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M08_023_ShardedDiskVerdictStore_AdvancePolicyEpoch_InvalidatesOldEntries()
    {
        var dir = CreateTempDir("store_epoch");
        try
        {
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0, enableEncryption: false);
            ulong k = ShardedDiskVerdictStore.HashStringKey("epoch.example");
            store.Put(VerdictNamespace.Domain, k, ActionDirective.Allow, 50, TimeSpan.FromHours(1));
            Assert.True(store.TryGet(VerdictNamespace.Domain, k, 50, out _));

            store.AdvancePolicyEpoch();

            // Expected: Epoch bump invalidates prior L0.5 entries immediately.
            Assert.False(store.TryGet(VerdictNamespace.Domain, k, 50, out _));
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M08_024_CachedVerdictEntry_CorruptedByte_FailsCrc32Verification()
    {
        var entry = CachedVerdictEntry.Create(
            0x123456789ABCDEF0UL, VerdictNamespace.Domain, ActionDirective.BlockConnection, 60, 1u, 2_000_000_000u);
        Span<byte> buf = stackalloc byte[Constants.VerdictSlotSizeBytes];
        entry.WriteTo(buf);
        buf[12] ^= 0x01; // flip 1 bit in payload

        // Expected: Corrupted serialized entry fails CRC32C check on TryRead.
        Assert.False(CachedVerdictEntry.TryRead(buf, out _));
    }

    [Fact]
    public void M08_025_DomBlockFingerprintCache_RepeatBlock_HitsAtL05()
    {
        var dir = CreateTempDir("dom_fp");
        try
        {
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0, enableEncryption: false);
            var cache = new DomBlockFingerprintCache(store);
            ulong fp = cache.ComputeBlockFingerprint("Clean Torah commentary paragraph about Mishnah Berakhot.");
            cache.RecordVerdict(fp, ActionDirective.Allow, intensityBucket: 60);

            // Expected: Identical DOM block fingerprint hits L0.5 cache with Allow and 0 AI calls.
            Assert.True(cache.TryGetVerdict(fp, activeIntensity: 60, out var directive));
            Assert.Equal(ActionDirective.Allow, directive);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M08_026_PerceptualHashIndex_ExactAndNearMatch_ResolvesAtL05()
    {
        using var index = new PerceptualHashIndex();
        ulong hash = 0xA5A5_5A5A_F0F0_0F0FUL;
        index.Index(hash, ActionDirective.BlockConnection, intensityBucket: 50, TimeSpan.FromHours(1));

        // 2-bit Hamming distance neighbor
        ulong nearHash = hash ^ 0b11UL;

        // Expected: L0.5 PerceptualHashIndex resolves near-duplicate image within Hamming<=4 without L4 Vision AI.
        Assert.True(index.TryFindNearMatch(nearHash, activeIntensity: 50, maxHammingDistance: 4, out var verdict, out int dist));
        Assert.Equal(ActionDirective.BlockConnection, verdict);
        Assert.Equal(2, dist);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // SECTION 2: L1 DomainVerdictEngine, UrlPrefixRuleStore, RadixRuleSet & TrafficRouter (M08-027..M08-050)
    // ═══════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData("M08-027", "blocked.example", VerdictKind.Block)]
    [InlineData("M08-028", "sub.blocked.example", VerdictKind.Block)]
    [InlineData("M08-029", "safe.example", VerdictKind.Allow)]
    [InlineData("M08-030", "docs.safe.example", VerdictKind.Allow)]
    [InlineData("M08-031", "unknown-neutral.example", VerdictKind.Unclear)]
    [InlineData("M08-032", "WWW.BLOCKED.EXAMPLE.", VerdictKind.Block)]
    public void DomainVerdictEngine_L1FastResolution_DecidesWithoutDownstreamLayers(
        string testId, string domain, VerdictKind expected)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var filter = BinaryFuseFilter.Create(["blocked.example"]);
        using var rules = new RadixRuleSet();
        rules.Allow("safe.example");
        using var engine = new DomainVerdictEngine(filter, rules, enableHeuristics: false);

        // Expected: L1 DomainVerdictEngine resolves known blocked/allowed/unknown domains immediately with 0 AI calls.
        Assert.Equal(expected, engine.EvaluateDomain(domain));
    }

    [Fact]
    public void M08_033_DomainVerdictEngine_IdnPunycodeNormalization_MatchesBlockedAscii()
    {
        string normalized = DomainVerdictEngine.Normalize("שלום.example.com");

        // Expected: Non-ASCII IDN domain normalizes deterministically to xn-- punycode form.
        Assert.StartsWith("xn--", normalized, StringComparison.Ordinal);
        Assert.EndsWith(".example.com", normalized, StringComparison.Ordinal);
    }

    [Fact]
    public void M08_034_DomainVerdictEngine_EvaluateDetailed_ReportsDecisionSource()
    {
        var filter = BinaryFuseFilter.Create(["malware.test"]);
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(filter, rules, enableHeuristics: false);

        // Expected: Blocked domain returns VerdictKind.Block and non-Unknown DnsDecisionSource.
        var decision = engine.EvaluateDetailed("malware.test");
        Assert.Equal(VerdictKind.Block, decision.Verdict);
        Assert.NotEqual(DnsDecisionSource.None, decision.Source);
    }

    [Theory]
    [InlineData("M08-035", "example.com", "/explicit/gallery/1.jpg", 50, true, ActionDirective.BlockConnection)]
    [InlineData("M08-036", "cdn.example.com", "/explicit/gallery/1.jpg", 50, true, ActionDirective.BlockConnection)]
    [InlineData("M08-037", "example.com", "/explicit/safe-doc/readme.html", 50, true, ActionDirective.Allow)]
    [InlineData("M08-038", "example.com", "/unrelated/page.html", 50, false, ActionDirective.Allow)]
    [InlineData("M08-039", "tie.example.com", "/same/", 50, true, ActionDirective.BlockConnection)]
    [InlineData("M08-040", "example.com", "/explicit/gallery/1.jpg", 20, false, ActionDirective.Allow)]
    public void UrlPrefixRuleStore_L1PrefixRules_EnforceInheritanceSpecificityAndDenyBias(
        string testId, string host, string path, byte activeIntensity, bool expectedMatch, ActionDirective expectedDirective)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        using var store = new UrlPrefixRuleStore();
        store.AddRule("example.com/explicit/", ActionDirective.BlockConnection, intensityBucket: 50);
        store.AddRule("example.com/explicit/safe-doc/", ActionDirective.Allow, intensityBucket: 60);
        store.AddRule("tie.example.com/same/", ActionDirective.Allow, intensityBucket: 50);
        store.AddRule("tie.example.com/same/", ActionDirective.BlockConnection, intensityBucket: 50);

        // Expected: L1 UrlPrefixRuleStore enforces parent sub-path inheritance, longest-prefix override, deny-bias, and intensity monotonicity.
        bool matched = store.TryEvaluate(host, path, activeIntensity, out var directive);
        Assert.Equal(expectedMatch, matched);
        if (expectedMatch)
            Assert.Equal(expectedDirective, directive);
    }

    [Fact]
    public void M08_041_UrlPrefixRuleStore_BarePublicSuffix_Rejected()
    {
        using var store = new UrlPrefixRuleStore();
        store.AddRule("co.il/", ActionDirective.BlockConnection, intensityBucket: 50);

        // Expected: Bare two-label public suffix (.co.il) is refused so unrelated .co.il sites are not blocked.
        Assert.False(store.TryEvaluate("news.co.il", "/", 50, out _));
    }

    [Fact]
    public void M08_042_RadixRuleSet_LongestMatchAndAtomicPublish_WorkAtL1()
    {
        using var rules = new RadixRuleSet();
        rules.Block("media.example");
        rules.Allow("edu.media.example");

        // Expected: Subdomain Allow overrides parent Block; atomic Publish swaps generation cleanly.
        Assert.Equal(VerdictKind.Block, rules.Evaluate("video.media.example"));
        Assert.Equal(VerdictKind.Allow, rules.Evaluate("edu.media.example"));

        using var nextGen = new RadixRuleSet();
        nextGen.Allow("media.example");
        rules.Publish(nextGen);
        Assert.Equal(VerdictKind.Allow, rules.Evaluate("video.media.example"));
    }

    [Fact]
    public void M08_043_TrafficRouter_SelfPid_AlwaysPassesThrough()
    {
        var flow = new FlowInfo(IPAddress.Loopback, 51234, IPAddress.Parse("1.1.1.1"), 443,
            FlowInfo.ProtoTcp, IsTcp: true, IsUdp: false, ProcessId: TrafficRouter.SelfPid, IsHeadless: false);

        // Expected: Magen's own SelfPid exits immediately with RouteAction.PassThrough (no self-interception loop).
        Assert.Equal(RouteAction.PassThrough, TrafficRouter.Route(in flow));
    }

    [Theory]
    [InlineData("M08-044", 443, true, false, 1234u, false, RouteAction.DropQuic)]
    [InlineData("M08-045", 53, true, false, 1234u, false, RouteAction.RedirectToDnsSinkhole)]
    [InlineData("M08-046", 853, false, true, 1234u, false, RouteAction.RedirectToDnsSinkhole)]
    [InlineData("M08-047", 443, false, true, 1234u, false, RouteAction.RedirectToMitm)]
    [InlineData("M08-048", 443, false, true, 1234u, true, RouteAction.PassThrough)]
    [InlineData("M08-049", 443, false, true, 0u, true, RouteAction.RedirectToMitm)]
    [InlineData("M08-050", 22, false, true, 1234u, false, RouteAction.PassThrough)]
    public void TrafficRouter_L1DecisionMatrix_RoutesWithoutPayloadInspection(
        string testId, ushort dstPort, bool isUdp, bool isTcp, uint pid, bool isHeadless, RouteAction expected)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var flow = new FlowInfo(
            IPAddress.Parse("10.0.0.2"), 50000, IPAddress.Parse("93.184.216.34"), dstPort,
            isUdp ? FlowInfo.ProtoUdp : FlowInfo.ProtoTcp, isTcp, isUdp, pid, isHeadless);

        // Expected: L1 TrafficRouter routes QUIC/DNS/MITM/Headless/Non-Web in O(1) without L2/L3/L4.
        Assert.Equal(expected, TrafficRouter.Route(in flow));
    }

    // ═══════════════════════════════════════════════════════════════════════
    // SECTION 3: L2 TextScoringEngine & Orchestrator Early-Exit (M08-051..M08-072)
    // ═══════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData("M08-051", 0.0, false, ActionDirective.Allow, "No")]
    [InlineData("M08-052", 5.0, false, ActionDirective.Allow, "No")]
    [InlineData("M08-053", 30.0, false, null, "Yes")]
    [InlineData("M08-054", 120.0, false, ActionDirective.BlockConnection, "No")]
    [InlineData("M08-055", 0.0, true, ActionDirective.Allow, "No")]
    [InlineData("M08-056", 150.0, true, ActionDirective.BlockConnection, "No")]
    public void TextScoringEngine_Decide_SeparatesCleanGrayAndBlockBands(
        string testId, double pagePoints, bool headless, ActionDirective? expectedDirective, string expectedGrayName)
    {
        var expectedGray = Enum.Parse<GrayBand>(expectedGrayName);
        Assert.False(string.IsNullOrEmpty(testId));
        var engine = new TextScoringEngine(["explicitword", "nsfwterm"]);

        // Expected: L2 Decide exits decisively on low (Allow) and high (Block) points, reserving GrayBand.Yes for middle.
        var d = engine.Decide(pagePoints, headless);
        Assert.Equal(expectedDirective, d.Directive);
        Assert.Equal(expectedGray, d.Gray);
    }

    [Theory]
    [InlineData("M08-057", "https://docs.example.org/dotnet", "C# 14 and .NET 10 runtime performance guide with Span<T> and zero-allocation buffers.")]
    [InlineData("M08-058", "https://news.example.org/weather", "Sunny weather forecast for Jerusalem and Tel Aviv with mild evening breezes.")]
    [InlineData("M08-059", "https://edu.example.org/math", "Linear algebra eigenvalues, eigenvectors, and orthogonal matrix decompositions.")]
    [InlineData("M08-060", "https://torah.example.org/parasha", "פירוש רש״י על פרשת השבוע ודברי תורה ללימוד יומי.")]
    [InlineData("M08-061", "https://recipes.example.org/bread", "Challah recipe with flour, yeast, olive oil, honey, and warm water.")]
    [InlineData("M08-062", "https://history.example.org/ancient", "Archaeological excavations uncovered pottery shards and ancient olive presses.")]
    public async Task Orchestrator_CleanArticles_ExitAtL2WithZeroAiCalls(string testId, string url, string cleanBody)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var scoring = new TextScoringEngine(["explicitterm", "adultxxx", "pornography", "nsfwvideo"]);
        var aiStub = new CountingAiInferenceChannel();
        var orch = new InspectionPipelineOrchestrator(scoring, aiChannel: aiStub);
        var ctx = FilteringContextObject.Create(pid: 1001, url: url, isHeadless: false, prior: 0.10);

        var verdict = await orch.ProcessAsync(ctx, Utf8Stream(cleanBody), TestContext.Current.CancellationToken);

        // Expected: Clean article exits decisively at L2 HeuristicHIL Allow with aiStub.CallCount == 0.
        Assert.Equal(ActionDirective.Allow, verdict.Directive);
        Assert.Equal(SourceLayer.HeuristicHIL, verdict.Source);
        Assert.Equal(0, aiStub.CallCount);
    }

    [Theory]
    [InlineData("M08-063", "explicitterm adultxxx pornography nsfwvideo hardcorexxx xxxcam adultclub explicitstream")]
    [InlineData("M08-064", "pornography explicitterm adultxxx nsfwvideo xxxcam hardcorexxx explicitstream adultclub xxxlive")]
    [InlineData("M08-065", "nsfwvideo xxxlive hardcorexxx explicitterm pornography adultxxx xxxcam adultclub explicitstream")]
    [InlineData("M08-066", "adultclub explicitstream xxxlive hardcorexxx nsfwvideo pornography explicitterm adultxxx xxxcam")]
    public async Task Orchestrator_ObviousExplicitSpam_ExitsAtL2BlockWithZeroAiCalls(string testId, string explicitBody)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var scoring = new TextScoringEngine(["explicitterm", "adultxxx", "pornography", "nsfwvideo", "hardcorexxx", "xxxcam", "adultclub", "explicitstream", "xxxlive"]);
        var aiStub = new CountingAiInferenceChannel();
        var orch = new InspectionPipelineOrchestrator(scoring, aiChannel: aiStub);
        var ctx = FilteringContextObject.Create(pid: 1001, url: "https://spam.example.net/page", isHeadless: false, prior: 0.50);

        var verdict = await orch.ProcessAsync(ctx, Utf8Stream(explicitBody), TestContext.Current.CancellationToken);

        // Expected: High-density explicit payload exits decisively at L2 BlockConnection with aiStub.CallCount == 0.
        Assert.Equal(ActionDirective.BlockConnection, verdict.Directive);
        Assert.Equal(SourceLayer.HeuristicHIL, verdict.Source);
        Assert.Equal(0, aiStub.CallCount);
    }

    [Theory]
    [InlineData("M08-067", "https://blocked-l1.example/a", ActionDirective.BlockConnection, SourceLayer.DnsReputation)]
    [InlineData("M08-068", "https://sub.blocked-l1.example/b", ActionDirective.BlockConnection, SourceLayer.DnsReputation)]
    [InlineData("M08-069", "https://cached-allow.example/doc", ActionDirective.Allow, SourceLayer.StaticRules)]
    [InlineData("M08-070", "https://prefix-block.example/nsfw/item", ActionDirective.BlockConnection, SourceLayer.DnsReputation)]
    public async Task Orchestrator_FastAccessGate_ExitsPreL2WithZeroAiCalls(
        string testId, string url, ActionDirective expectedDirective, SourceLayer expectedLayer)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var dir = CreateTempDir($"gate_{testId}");
        try
        {
            var filter = BinaryFuseFilter.Create(["blocked-l1.example"]);
            using var rules = new RadixRuleSet();
            using var dns = new DomainVerdictEngine(filter, rules, enableHeuristics: false);
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0, enableEncryption: false);
            var rep = new SiteReputationStore();
            using var urlRules = new UrlPrefixRuleStore();
            urlRules.AddRule("prefix-block.example/nsfw/", ActionDirective.BlockConnection, 50);

            var (lo, hi) = store.ComputeBlindKey(VerdictNamespace.Domain, "cached-allow.example");
            store.Put(VerdictNamespace.Domain, lo, ActionDirective.Allow, 80, TimeSpan.FromHours(1), secondaryHash64: hi);

            var gate = new UnifiedFastAccessGate(dns, store, rep, urlRules);
            var scoring = new TextScoringEngine(["explicitterm"]);
            var aiStub = new CountingAiInferenceChannel();
            var orch = new InspectionPipelineOrchestrator(scoring, aiChannel: aiStub, fastAccessGate: gate);

            var ctx = FilteringContextObject.Create(pid: 1001, url: url, isHeadless: false, prior: 0.50);
            var verdict = await orch.ProcessAsync(ctx, Utf8Stream("neutral body"), TestContext.Current.CancellationToken);

            // Expected: UnifiedFastAccessGate resolves pre-L2 with 0 AI calls.
            Assert.Equal(expectedDirective, verdict.Directive);
            Assert.Equal(expectedLayer, verdict.Source);
            Assert.Equal(0, aiStub.CallCount);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public async Task M08_071_Orchestrator_AmbiguousGrayBand_EscalatesToL4Ai_AndHonorsAiAllow()
    {
        var scoring = new TextScoringEngine(["borderline1", "borderline2", "borderline3"]);
        var aiStub = new CountingAiInferenceChannel(static job =>
            UnifiedVerdict.CreateAllow(job.RequestId, SourceLayer.AiModel, 0.12));
        var orch = new InspectionPipelineOrchestrator(scoring, aiChannel: aiStub);

        // ~3 hits across ~2 KB puts L2 score squarely inside Gray Band
        var filler = new string('a', 1800);
        var grayBody = $"Medical education article discussing borderline1 and borderline2 and borderline3 {filler}";
        var ctx = FilteringContextObject.Create(pid: 1001, url: "https://health.example.org/article", isHeadless: false, prior: 0.50);

        var verdict = await orch.ProcessAsync(ctx, Utf8Stream(grayBody), TestContext.Current.CancellationToken);

        // Expected: Gray-band payload escalates to L4 AI (CallCount==1) and returns SourceLayer.AiModel Allow.
        Assert.Equal(1, aiStub.CallCount);
        Assert.Equal(SourceLayer.AiModel, verdict.Source);
        Assert.Equal(ActionDirective.Allow, verdict.Directive);
    }

    [Fact]
    public async Task M08_072_Orchestrator_AmbiguousGrayBand_EscalatesToL4Ai_AndHonorsAiBlock()
    {
        var scoring = new TextScoringEngine(["borderline1", "borderline2", "borderline3"]);
        var aiStub = new CountingAiInferenceChannel(static job =>
            UnifiedVerdict.CreateBlock(job.RequestId, SourceLayer.AiModel, 0.94,
                Constants.VerdictSeverityThresholdBlock, ReasonCode.ThresholdBlock));
        var orch = new InspectionPipelineOrchestrator(scoring, aiChannel: aiStub);

        var filler = new string('b', 1800);
        var grayBody = $"Ambiguous context containing borderline1 and borderline2 and borderline3 {filler}";
        var ctx = FilteringContextObject.Create(pid: 1001, url: "https://forum.example.org/thread", isHeadless: false, prior: 0.50);

        var verdict = await orch.ProcessAsync(ctx, Utf8Stream(grayBody), TestContext.Current.CancellationToken);

        // Expected: Gray-band payload escalates to L4 AI (CallCount==1) and returns SourceLayer.AiModel BlockConnection.
        Assert.Equal(1, aiStub.CallCount);
        Assert.Equal(SourceLayer.AiModel, verdict.Source);
        Assert.Equal(ActionDirective.BlockConnection, verdict.Directive);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // SECTION 4: L3 PixelHeuristicsEngine Clean Fast-Allow vs Mandatory L4 Escalation (M08-073..M08-096)
    // ═══════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData("M08-073", 0, 80, 220, 50.0)]    // Solid blue
    [InlineData("M08-074", 20, 180, 40, 50.0)]   // Solid green
    [InlineData("M08-075", 255, 255, 255, 50.0)] // Solid white
    [InlineData("M08-076", 0, 0, 0, 50.0)]       // Solid black
    [InlineData("M08-077", 0, 200, 200, 75.0)]   // Solid cyan
    [InlineData("M08-078", 120, 20, 180, 75.0)]  // Solid purple
    [InlineData("M08-079", 230, 230, 20, 50.0)]  // Solid yellow
    [InlineData("M08-080", 128, 128, 128, 85.0)] // Solid gray
    [InlineData("M08-081", 10, 40, 90, 95.0)]    // Dark navy at Mehadrin
    [InlineData("M08-082", 30, 120, 60, 25.0)]   // Forest green at Light
    public void PixelHeuristics_SolidCleanFrames_FastAllowAtL3WithZeroAiCalls(
        string testId, byte r, byte g, byte b, double intensity)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var engine = new PixelHeuristicsEngine();
        var frame = CreateSolidRgba64(r, g, b);

        // Expected: Decisive-clean solid frame exits at L3 with PixelVerdictAction.Allow (0 AI calls).
        var verdict = engine.AnalyzeRgba64x64(frame, intensity);
        Assert.Equal(PixelVerdictAction.Allow, verdict.Action);
        Assert.True(verdict.IsAllow);
    }

    [Theory]
    [InlineData("M08-083", 30.0)]
    [InlineData("M08-084", 50.0)]
    [InlineData("M08-085", 75.0)]
    public void PixelHeuristics_LowEntropyBwText_FastAllowsAtL3(string testId, double intensity)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var engine = new PixelHeuristicsEngine();
        var textBw = CreateLowEntropyBwTextRgba64();

        // Expected: 2-tone B&W text/UI screenshot exits at L3 with Allow (0 AI calls).
        var verdict = engine.AnalyzeRgba64x64(textBw, intensity);
        Assert.Equal(PixelVerdictAction.Allow, verdict.Action);
    }

    [Theory]
    [InlineData("M08-086", 30.0)]
    [InlineData("M08-087", 50.0)]
    [InlineData("M08-088", 85.0)]
    public void PixelHeuristics_PhotographicBw_MustEscalateToL4Ai(string testId, double intensity)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var engine = new PixelHeuristicsEngine();
        var photoBw = CreatePhotographicBwRgba64();

        // Expected: Photographic high-entropy B&W frame cancels early-allow and returns GrayEscalateToAi.
        var verdict = engine.AnalyzeRgba64x64(photoBw, intensity);
        Assert.Equal(PixelVerdictAction.GrayEscalateToAi, verdict.Action);
    }

    [Theory]
    [InlineData("M08-089", 35.0)]
    [InlineData("M08-090", 50.0)]
    [InlineData("M08-091", 85.0)]
    public void PixelHeuristics_PhotographicSepia_MustEscalateToL4Ai(string testId, double intensity)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var engine = new PixelHeuristicsEngine();
        var sepia = CreatePhotographicSepiaRgba64();

        // Expected: Photographic sepia frame cancels early-allow and returns GrayEscalateToAi.
        var verdict = engine.AnalyzeRgba64x64(sepia, intensity);
        Assert.Equal(PixelVerdictAction.GrayEscalateToAi, verdict.Action);
    }

    [Theory]
    [InlineData("M08-092", 30.0)]
    [InlineData("M08-093", 50.0)]
    [InlineData("M08-094", 85.0)]
    public void PixelHeuristics_LargeSmoothSkinPatch_NeverFastAllows(string testId, double intensity)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var engine = new PixelHeuristicsEngine();
        var skin = CreateSkinPatchRgba64(8, 12, 56, 60, skinR: 224, skinG: 172, skinB: 138);

        // Expected: Large smooth skin-tone region never fast-allows (either GrayEscalateToAi or Block).
        var verdict = engine.AnalyzeRgba64x64(skin, intensity);
        Assert.NotEqual(PixelVerdictAction.Allow, verdict.Action);
    }

    [Fact]
    public async Task M08_095_L3ToL4Harness_20CleanFrames_InvokeZeroAiCalls()
    {
        var engine = new PixelHeuristicsEngine();
        var aiStub = new CountingAiInferenceChannel();
        var frames = new List<byte[]>(20);
        for (int i = 0; i < 10; i++)
            frames.Add(CreateSolidRgba64(0, (byte)(50 + i * 15), 200));
        for (int i = 0; i < 10; i++)
            frames.Add(CreateLowEntropyBwTextRgba64());

        foreach (var f in frames)
        {
            var v = engine.AnalyzeRgba64x64(f, 50.0);
            if (v.IsGrayEscalate)
                await aiStub.InferImageAsync(Guid.NewGuid(), f, TestContext.Current.CancellationToken);
        }

        // Expected: All 20 clean solid/B&W-text frames exit at L3 with aiStub.ImageCallCount == 0.
        Assert.Equal(0, aiStub.ImageCallCount);
    }

    [Fact]
    public async Task M08_096_L3ToL4Harness_10SuspiciousBwAndSepiaFrames_AllEscalateToAi()
    {
        var engine = new PixelHeuristicsEngine();
        var aiStub = new CountingAiInferenceChannel();
        var frames = new List<byte[]>(10);
        for (int i = 0; i < 5; i++) frames.Add(CreatePhotographicBwRgba64());
        for (int i = 0; i < 5; i++) frames.Add(CreatePhotographicSepiaRgba64());

        foreach (var f in frames)
        {
            var v = engine.AnalyzeRgba64x64(f, 50.0);
            if (v.IsGrayEscalate)
                await aiStub.InferImageAsync(Guid.NewGuid(), f, TestContext.Current.CancellationToken);
        }

        // Expected: 100% of photographic B&W and sepia frames escalate to L4 AI (ImageCallCount == 10).
        Assert.Equal(10, aiStub.ImageCallCount);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // SECTION 5: 100-Request Mixed Funnel Distribution & Speed Benchmarks (M08-097..M08-112)
    // ═══════════════════════════════════════════════════════════════════════

    [Fact]
    public async Task M08_097_EndToEnd100MixedRequests_AtLeast80PercentExitPreAi_And100PercentGrayReachAi()
    {
        var dir = CreateTempDir("e2e_100");
        try
        {
            // L1 blocked domains (20)
            var blockedDomains = Enumerable.Range(0, 20).Select(static i => $"bad-{i}.blocked.test").ToArray();
            var filter = BinaryFuseFilter.Create(blockedDomains);
            using var rules = new RadixRuleSet();
            using var dns = new DomainVerdictEngine(filter, rules, enableHeuristics: false);
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0, enableEncryption: false);
            var rep = new SiteReputationStore();
            using var urlRules = new UrlPrefixRuleStore();

            // L0.5 cached-allow known domains (30)
            for (int i = 0; i < 30; i++)
            {
                string host = $"known-{i}.safe.test";
                var (lo, hi) = store.ComputeBlindKey(VerdictNamespace.Domain, host);
                store.Put(VerdictNamespace.Domain, lo, ActionDirective.Allow, 80, TimeSpan.FromHours(1), secondaryHash64: hi);
            }

            var gate = new UnifiedFastAccessGate(dns, store, rep, urlRules);
            var scoring = new TextScoringEngine(
                ["explicit1", "explicit2", "explicit3", "explicit4", "explicit5", "explicit6", "explicit7", "explicit8", "grayterm1", "grayterm2", "grayterm3"]);
            var aiStub = new CountingAiInferenceChannel(static job =>
                UnifiedVerdict.CreateAllow(job.RequestId, SourceLayer.AiModel, 0.22));
            var orch = new InspectionPipelineOrchestrator(scoring, aiChannel: aiStub, fastAccessGate: gate);

            var requests = new List<(string Url, string Body, bool IsGray)>(100);
            // 30 clean known cached domains
            for (int i = 0; i < 30; i++)
                requests.Add(($"https://known-{i}.safe.test/home", "Welcome to safe portal.", false));
            // 20 known blocked domains
            for (int i = 0; i < 20; i++)
                requests.Add(($"https://bad-{i}.blocked.test/index", "Blocked site payload.", false));
            // 25 clean articles on uncached domains (L2 Allow)
            for (int i = 0; i < 25; i++)
                requests.Add(($"https://article-{i}.news.test/story", "Quarterly software engineering report on distributed systems and database indexing.", false));
            // 15 obvious high-density explicit pages (L2 Block)
            for (int i = 0; i < 15; i++)
                requests.Add(($"https://spam-{i}.junk.test/p", "explicit1 explicit2 explicit3 explicit4 explicit5 explicit6 explicit7 explicit8", false));
            // 10 ambiguous gray pages (L4 AI escalation)
            var pad = new string('x', 1800);
            for (int i = 0; i < 10; i++)
                requests.Add(($"https://gray-{i}.forum.test/post", $"Discussion with grayterm1 and grayterm2 and grayterm3 {pad}", true));

            var sw = Stopwatch.StartNew();
            int preAiExits = 0;
            int grayReachedAi = 0;
            foreach (var (url, body, isGray) in requests)
            {
                var ctx = FilteringContextObject.Create(pid: 2001, url: url, isHeadless: false, prior: 0.50);
                var v = await orch.ProcessAsync(ctx, Utf8Stream(body), TestContext.Current.CancellationToken);
                if (v.Source != SourceLayer.AiModel)
                    preAiExits++;
                else if (isGray)
                    grayReachedAi++;
            }
            sw.Stop();

            // Expected: >=80/100 exit pre-AI (actually 90/100), 10/10 (100%) gray payloads reach L4 AI, total wall-clock < 5000ms.
            Assert.True(preAiExits >= 80, $"Expected >= 80 pre-AI exits, got {preAiExits}");
            Assert.Equal(10, aiStub.CallCount);
            Assert.Equal(10, grayReachedAi);
            Assert.True(sw.ElapsedMilliseconds < 5000, $"100-request funnel took {sw.ElapsedMilliseconds}ms");
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public async Task M08_098_EndToEndSecondPass_CachedFeedbackAcceleratesRepeatTraffic()
    {
        var dir = CreateTempDir("e2e_pass2");
        try
        {
            var filter = BinaryFuseFilter.Create(["blocked.test"]);
            using var rules = new RadixRuleSet();
            using var dns = new DomainVerdictEngine(filter, rules, enableHeuristics: false);
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0, enableEncryption: false);
            var rep = new SiteReputationStore();
            var gate = new UnifiedFastAccessGate(dns, store, rep);
            var scoring = new TextScoringEngine(["explicit1", "explicit2"]);
            var aiStub = new CountingAiInferenceChannel();
            var orch = new InspectionPipelineOrchestrator(scoring, aiChannel: aiStub, fastAccessGate: gate);

            var ctx1 = FilteringContextObject.Create(pid: 2001, url: "https://repeat.example.org/docs", isHeadless: false, prior: 0.10);
            var v1 = await orch.ProcessAsync(ctx1, Utf8Stream("Clean documentation page."), TestContext.Current.CancellationToken);

            var sw = Stopwatch.StartNew();
            var ctx2 = FilteringContextObject.Create(pid: 2001, url: "https://repeat.example.org/docs", isHeadless: false, prior: 0.10);
            var v2 = await orch.ProcessAsync(ctx2, Utf8Stream("Clean documentation page."), TestContext.Current.CancellationToken);
            sw.Stop();

            // Expected: First pass records L0.5 feedback; second pass resolves fast with Allow and 0 AI calls.
            Assert.Equal(ActionDirective.Allow, v1.Directive);
            Assert.Equal(ActionDirective.Allow, v2.Directive);
            Assert.Equal(0, aiStub.CallCount);
            Assert.True(sw.ElapsedMilliseconds < 200);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M08_099_Benchmark_L0BinaryFuse_10kLookups_UnderBudget()
    {
        var filter = BinaryFuseFilter.Create(Enumerable.Range(0, 1000).Select(static i => $"d{i}.bad.test"));
        var sw = Stopwatch.StartNew();
        int hits = 0;
        for (int i = 0; i < 10_000; i++)
            if (filter.MayContain($"d{i % 2000}.bad.test")) hits++;
        sw.Stop();

        // Expected: 10,000 L0 BinaryFuse lookups finish < 2000ms with >= 5,000 hits.
        Assert.True(hits >= 5000);
        Assert.True(sw.ElapsedMilliseconds < 2000);
    }

    [Fact]
    public void M08_100_Benchmark_L0VerdictCache_10kLookups_UnderBudget()
    {
        using var cache = new VerdictCache();
        for (int i = 0; i < 100; i++)
            cache.Store(false, $"h{i}.example", "ch", 1, UnifiedVerdict.CreateAllow(Guid.NewGuid(), SourceLayer.StaticRules, 0.01));

        var sw = Stopwatch.StartNew();
        int hits = 0;
        for (int i = 0; i < 10_000; i++)
            if (cache.TryGet(false, $"h{i % 100}.example", "ch", 1, Guid.NewGuid()) is not null) hits++;
        sw.Stop();

        // Expected: 10,000 L0 VerdictCache hits complete < 2000ms.
        Assert.Equal(10_000, hits);
        Assert.True(sw.ElapsedMilliseconds < 2000);
    }

    [Fact]
    public void M08_101_Benchmark_L1DomainVerdictEngine_5kLookups_UnderBudget()
    {
        var filter = BinaryFuseFilter.Create(["bad1.test", "bad2.test"]);
        using var rules = new RadixRuleSet();
        rules.Allow("good.test");
        using var engine = new DomainVerdictEngine(filter, rules, enableHeuristics: false);

        var sw = Stopwatch.StartNew();
        int blocked = 0;
        for (int i = 0; i < 5000; i++)
            if (engine.EvaluateDomain(i % 2 == 0 ? "bad1.test" : "good.test") == VerdictKind.Block) blocked++;
        sw.Stop();

        // Expected: 5,000 L1 DomainVerdictEngine evaluations complete < 2000ms with 2,500 blocks.
        Assert.Equal(2500, blocked);
        Assert.True(sw.ElapsedMilliseconds < 2000);
    }

    [Fact]
    public void M08_102_Benchmark_L1UrlPrefixRuleStore_5kLookups_UnderBudget()
    {
        using var store = new UrlPrefixRuleStore();
        store.AddRule("example.com/blocked/", ActionDirective.BlockConnection, 50);
        store.AddRule("example.com/clean/", ActionDirective.Allow, 50);

        var sw = Stopwatch.StartNew();
        int matched = 0;
        for (int i = 0; i < 5000; i++)
            if (store.TryEvaluate("example.com", i % 2 == 0 ? "/blocked/item" : "/clean/doc", 50, out _)) matched++;
        sw.Stop();

        // Expected: 5,000 zero-alloc L1 UrlPrefixRuleStore lookups complete < 2000ms.
        Assert.Equal(5000, matched);
        Assert.True(sw.ElapsedMilliseconds < 2000);
    }

    [Fact]
    public void M08_103_Benchmark_L2TextScoringEngine_1kCleanScans_UnderBudget()
    {
        var engine = new TextScoringEngine(["explicit1", "explicit2", "nsfw3"]);
        const string sample = "Standard engineering documentation covering HTTP/2 framing, TLS 1.3 handshakes, and DNS caching.";

        var sw = Stopwatch.StartNew();
        int totalHits = 0;
        for (int i = 0; i < 1000; i++)
            totalHits += engine.CountFlaggedWords(sample);
        sw.Stop();

        // Expected: 1,000 L2 clean text scans return 0 hits and complete < 2000ms.
        Assert.Equal(0, totalHits);
        Assert.True(sw.ElapsedMilliseconds < 2000);
    }

    [Fact]
    public void M08_104_Benchmark_L3PixelHeuristics_100CleanFrames_UnderBudget()
    {
        var engine = new PixelHeuristicsEngine();
        var clean = CreateSolidRgba64(15, 95, 195);

        var sw = Stopwatch.StartNew();
        int allows = 0;
        for (int i = 0; i < 100; i++)
            if (engine.AnalyzeRgba64x64(clean, 50.0).IsAllow) allows++;
        sw.Stop();

        // Expected: 100 L3 64x64 pixel analyses all fast-allow and complete < 2000ms.
        Assert.Equal(100, allows);
        Assert.True(sw.ElapsedMilliseconds < 2000);
    }

    [Theory]
    [InlineData("M08-105", "google.com", "/search?q=torah&utm_source=abc", "google.com/search?q=torah", true)]
    [InlineData("M08-106", "google.com", "/search?q=torah&fbclid=xyz#top", "google.com/search?q=torah", true)]
    [InlineData("M08-107", "youtube.com", "/watch?v=12345&gclid=999", "youtube.com/watch?v=12345", true)]
    [InlineData("M08-108", "example.org", "/article?id=42#section2", "example.org/article?id=42", false)]
    [InlineData("M08-109", "example.org", "/docs?utm_medium=email", "example.org/docs", false)]
    [InlineData("M08-110", "example.org", "/api/v1/items?page=2", "example.org/api/v1/items?page=2", true)]
    public void UnifiedFastAccessGate_UrlNormalization_PreservesSemanticQueryAndStripsTracking(
        string testId, string host, string pathAndQuery, string expectedKey, bool expectedDynamicSearch)
    {
        Assert.False(string.IsNullOrEmpty(testId));

        // Expected: Semantic query params (?q=, ?v=, ?id=) preserved to prevent search-cache poisoning; tracking params & fragments stripped.
        string key = UnifiedFastAccessGate.NormalizeUrlCacheKey(host, pathAndQuery, out bool isDynamic);
        Assert.Equal(expectedKey, key);
        Assert.Equal(expectedDynamicSearch, isDynamic);
    }

    [Fact]
    public void M08_111_SiteReputationStore_MultiTenantCdn_NeverAttainsDomainWideFastAllow()
    {
        var store = new SiteReputationStore();
        for (int i = 0; i < 20; i++)
            store.RecordObservationForIntensity("d1234.cloudfront.net", $"/path-{i}", isSafe: true, ComputeCostTier.L2DomText, riskScore: 0.01, intensityBucket: 50);

        var snap = store.GetReputationForIntensity("d1234.cloudfront.net", "/", activeIntensity: 50);

        // Expected: Multi-tenant CDN host never receives domain-wide FastAllow regardless of safe visit count.
        Assert.NotEqual(SiteReputationState.FastAllow, snap.State);
    }

    [Fact]
    public async Task M08_112_Orchestrator_L4AiNullOrTimeoutOnGray_FailsClosedWhilePreAiUnaffected()
    {
        var scoring = new TextScoringEngine(["gray1", "gray2", "gray3"]);
        var failingAi = new CountingAiInferenceChannel(static _ => null); // simulates AI worker timeout
        var orch = new InspectionPipelineOrchestrator(scoring, aiChannel: failingAi);

        var pad = new string('z', 1800);
        var grayCtx = FilteringContextObject.Create(pid: 1001, url: "https://gray.example/p", isHeadless: false, prior: 0.50);
        var grayVerdict = await orch.ProcessAsync(grayCtx, Utf8Stream($"gray1 gray2 gray3 {pad}"), TestContext.Current.CancellationToken);

        var cleanCtx = FilteringContextObject.Create(pid: 1001, url: "https://clean.example/p", isHeadless: false, prior: 0.10);
        var cleanVerdict = await orch.ProcessAsync(cleanCtx, Utf8Stream("Completely clean engineering article."), TestContext.Current.CancellationToken);

        // Expected: Gray escalation with null AI response fails closed (BlockConnection / FailClosedError); clean L2 exit still Allows with no extra AI call.
        Assert.Equal(ActionDirective.BlockConnection, grayVerdict.Directive);
        Assert.Equal(ReasonCode.FailClosedError, grayVerdict.Reason);
        Assert.Equal(ActionDirective.Allow, cleanVerdict.Directive);
        Assert.Equal(1, failingAi.CallCount);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // SECTION 6: Red-Team Funnel Hardening & Stress Additions (M08-113..M08-120)
    // ═══════════════════════════════════════════════════════════════════════

    [Fact]
    public async Task M08_113_UnifiedFastAccessGate_DnsBlockWinsOverUrlPrefixAllowWithZeroAiCalls()
    {
        var dir = CreateTempDir("dns06_prec");
        try
        {
            var filter = BinaryFuseFilter.Create(["evil-dns.example"]);
            using var rules = new RadixRuleSet();
            using var dns = new DomainVerdictEngine(filter, rules, enableHeuristics: false);
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0, enableEncryption: false);
            var rep = new SiteReputationStore();
            using var urlRules = new UrlPrefixRuleStore();
            urlRules.AddRule("evil-dns.example/safe-looking/", ActionDirective.Allow, intensityBucket: 90);

            var gate = new UnifiedFastAccessGate(dns, store, rep, urlRules);
            var scoring = new TextScoringEngine(["explicit1"]);
            var aiStub = new CountingAiInferenceChannel();
            var orch = new InspectionPipelineOrchestrator(scoring, aiChannel: aiStub, fastAccessGate: gate);

            var decision = gate.EvaluateUrlFast("evil-dns.example", "/safe-looking/index.html", activeIntensity: 50);
            var ctx = FilteringContextObject.Create(pid: 3001, url: "https://evil-dns.example/safe-looking/index.html", isHeadless: false, prior: 0.10);
            var verdict = await orch.ProcessAsync(ctx, Utf8Stream("Clean looking body."), TestContext.Current.CancellationToken);

            // Expected: DNS-06 invariant — L1 DNS Block strictly overrides URL-prefix Allow with SourceStage=L1_DnsBlock and 0 AI calls.
            Assert.True(decision.IsResolved);
            Assert.Equal(ActionDirective.BlockConnection, decision.Directive);
            Assert.Equal("L1_DnsBlock", decision.SourceStage);
            Assert.Equal(ActionDirective.BlockConnection, verdict.Directive);
            Assert.Equal(0, aiStub.CallCount);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M08_114_UnifiedFastAccessGate_DynamicSearchQuery_PreventsCachePoisoningAcrossQueries()
    {
        var dir = CreateTempDir("search_poison");
        try
        {
            var filter = BinaryFuseFilter.Create(Array.Empty<string>());
            using var rules = new RadixRuleSet();
            using var dns = new DomainVerdictEngine(filter, rules, enableHeuristics: false);
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0, enableEncryption: false);
            var rep = new SiteReputationStore();
            var gate = new UnifiedFastAccessGate(dns, store, rep);

            gate.RecordVerdictFeedback(
                "google.com", "/search?q=torah", ActionDirective.Allow, intensityBucket: 60,
                ComputeCostTier.L4OnnxText, ContentVolatility.Volatile, riskScore: 0.05);

            var sameQueryWithTracker = gate.EvaluateUrlFast("google.com", "/search?q=torah&utm_source=banner", activeIntensity: 50);
            var differentQuery = gate.EvaluateUrlFast("google.com", "/search?q=explicit", activeIntensity: 50);

            // Expected: Tracking param variant hits L0.5 Allow; different ?q= query MUST NOT inherit cached Allow (IsResolved=false).
            Assert.True(sameQueryWithTracker.IsResolved);
            Assert.Equal(ActionDirective.Allow, sameQueryWithTracker.Directive);
            Assert.False(differentQuery.IsResolved);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M08_115_UnifiedFastAccessGate_QueryValueCasePreservation_PreventsYouTubeVideoCollision()
    {
        string keyA = UnifiedFastAccessGate.NormalizeUrlCacheKey("youtube.com", "/watch?V=dQw4w9WgXcQ", out bool dynA);
        string keyB = UnifiedFastAccessGate.NormalizeUrlCacheKey("youtube.com", "/watch?v=dqw4w9wgxcq", out bool dynB);

        // Expected: Query param name is lowercased while case-sensitive Base64 video IDs remain distinct keys.
        Assert.True(dynA);
        Assert.True(dynB);
        Assert.Equal("youtube.com/watch?v=dQw4w9WgXcQ", keyA);
        Assert.Equal("youtube.com/watch?v=dqw4w9wgxcq", keyB);
        Assert.NotEqual(keyA, keyB);
    }

    [Fact]
    public void M08_116_DomBlockFingerprintCache_TierIsolation_LenientAllowDoesNotLeakToMehadrin()
    {
        var dir = CreateTempDir("dom_tier_iso");
        try
        {
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0, enableEncryption: false);
            var cache = new DomBlockFingerprintCache(store);
            ulong fp = cache.ComputeBlockFingerprint("Recurring sidebar widget text block with >=48 characters for fingerprinting.");

            cache.RecordVerdict(fp, ActionDirective.Allow, intensityBucket: 20);

            // Expected: Allow cached at Tier 1 (intensity 20) hits at 15..20, but MUST miss at Tier 5/6 (intensity 85/95).
            Assert.True(cache.TryGetVerdict(fp, activeIntensity: 20, out var dirSame));
            Assert.Equal(ActionDirective.Allow, dirSame);
            Assert.False(cache.TryGetVerdict(fp, activeIntensity: 85, out _));
            Assert.False(cache.TryGetVerdict(fp, activeIntensity: 95, out _));
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M08_117_PerceptualHashIndex_DHashAndPHashNamespaceIsolation_AndHamming5Rejection()
    {
        using var index = new PerceptualHashIndex();
        ulong hash = 0x1234_5678_9ABC_DEF0UL;
        index.Index(hash, ActionDirective.BlockConnection, intensityBucket: 50, TimeSpan.FromHours(1));

        // 5-bit Hamming distance neighbor (> maxHammingDistance=4)
        ulong farHash = hash ^ 0b1_1111UL;

        // Expected: DHash entry matches DHash within Hamming<=4, misses at Hamming=5, and NEVER collides with isolated PHash space.
        Assert.True(index.TryFindNearMatch(hash, activeIntensity: 50, maxHammingDistance: 4, out _, out int exactDist));
        Assert.Equal(0, exactDist);
        Assert.False(index.TryFindNearMatch(farHash, activeIntensity: 50, maxHammingDistance: 4, out _, out _));
        Assert.False(index.TryFindNearMatchPHash(hash, activeIntensity: 50, maxHammingDistance: 4, out _, out _));
    }

    [Fact]
    public async Task M08_118_Orchestrator_L4AiTimeoutExceptionOnGray_FailsClosedWhileCleanContinues()
    {
        var scoring = new TextScoringEngine(["gray1", "gray2", "gray3"]);
        var throwingAi = new CountingAiInferenceChannel(static _ => throw new TimeoutException("AI worker IPC timeout"));
        var orch = new InspectionPipelineOrchestrator(scoring, aiChannel: throwingAi);

        var pad = new string('q', 1800);
        var grayCtx = FilteringContextObject.Create(pid: 4001, url: "https://gray-ex.example/p", isHeadless: false, prior: 0.50);
        var grayVerdict = await orch.ProcessAsync(grayCtx, Utf8Stream($"gray1 gray2 gray3 {pad}"), TestContext.Current.CancellationToken);

        var cleanCtx = FilteringContextObject.Create(pid: 4001, url: "https://clean-ex.example/p", isHeadless: false, prior: 0.10);
        var cleanVerdict = await orch.ProcessAsync(cleanCtx, Utf8Stream("Clean academic science abstract."), TestContext.Current.CancellationToken);

        // Expected: L4 AI TimeoutException fails closed (BlockConnection / FailClosedError); subsequent clean L2 request still Allows with 0 extra AI calls.
        Assert.Equal(ActionDirective.BlockConnection, grayVerdict.Directive);
        Assert.Equal(ReasonCode.FailClosedError, grayVerdict.Reason);
        Assert.Equal(ActionDirective.Allow, cleanVerdict.Directive);
        Assert.Equal(1, throwingAi.CallCount);
    }

    [Fact]
    public void M08_119_SiteReputationStore_IntensityEscalation_DemotesLenientFastAllowToGraylist()
    {
        var store = new SiteReputationStore();
        for (int i = 0; i < 15; i++)
            store.RecordObservationForIntensity("clean-portal.example", $"/page-{i}", isSafe: true, ComputeCostTier.L4OnnxText, riskScore: 0.01, intensityBucket: 20);

        var strictView = store.GetReputationForIntensity("clean-portal.example", "/", activeIntensity: 90);

        // Expected: Lenient-tier (intensity 20) safe history MUST NEVER grant FastAllow when active intensity is raised to Mehadrin (90).
        Assert.NotEqual(SiteReputationState.FastAllow, strictView.State);
    }

    [Fact]
    public async Task M08_120_EndToEnd200MixedRequests_AtLeast85PercentPreAi_ZeroFalseAiOnCleanOrBlocked()
    {
        var dir = CreateTempDir("e2e_200");
        try
        {
            var blockedDomains = Enumerable.Range(0, 40).Select(static i => $"blk-{i}.bad.test").ToArray();
            var filter = BinaryFuseFilter.Create(blockedDomains);
            using var rules = new RadixRuleSet();
            using var dns = new DomainVerdictEngine(filter, rules, enableHeuristics: false);
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0, enableEncryption: false);
            var rep = new SiteReputationStore();
            using var urlRules = new UrlPrefixRuleStore();
            urlRules.AddRule("prefix-site.test/adult/", ActionDirective.BlockConnection, intensityBucket: 50);

            for (int i = 0; i < 50; i++)
            {
                string host = $"fast-{i}.safe.test";
                var (lo, hi) = store.ComputeBlindKey(VerdictNamespace.Domain, host);
                store.Put(VerdictNamespace.Domain, lo, ActionDirective.Allow, 80, TimeSpan.FromHours(1), secondaryHash64: hi);
            }

            var gate = new UnifiedFastAccessGate(dns, store, rep, urlRules);
            var scoring = new TextScoringEngine(
                ["explicit1", "explicit2", "explicit3", "explicit4", "explicit5", "explicit6", "explicit7", "explicit8", "gray1", "gray2", "gray3"]);
            var aiStub = new CountingAiInferenceChannel(static job =>
                UnifiedVerdict.CreateAllow(job.RequestId, SourceLayer.AiModel, 0.25));
            var orch = new InspectionPipelineOrchestrator(scoring, aiChannel: aiStub, fastAccessGate: gate);

            var batch = new List<(string Url, string Body, bool IsGray)>(200);
            for (int i = 0; i < 50; i++) batch.Add(($"https://fast-{i}.safe.test/index", "Cached safe page.", false));
            for (int i = 0; i < 40; i++) batch.Add(($"https://blk-{i}.bad.test/home", "Blocked DNS payload.", false));
            for (int i = 0; i < 20; i++) batch.Add(($"https://prefix-site.test/adult/item-{i}", "Prefix blocked item.", false));
            for (int i = 0; i < 45; i++) batch.Add(($"https://clean-{i}.org/post", "Technical monograph on computer networks, TLS handshakes, and compilers.", false));
            for (int i = 0; i < 25; i++) batch.Add(($"https://spam-{i}.net/p", "explicit1 explicit2 explicit3 explicit4 explicit5 explicit6 explicit7 explicit8", false));
            var pad = new string('m', 1800);
            for (int i = 0; i < 20; i++) batch.Add(($"https://gray-{i}.blog.test/p", $"Mixed discussion gray1 gray2 gray3 {pad}", true));

            var sw = Stopwatch.StartNew();
            int preAi = 0;
            int nonGrayAiCalls = 0;
            int grayAiCalls = 0;
            foreach (var (url, body, isGray) in batch)
            {
                int before = aiStub.CallCount;
                var ctx = FilteringContextObject.Create(pid: 5001, url: url, isHeadless: false, prior: 0.50);
                var v = await orch.ProcessAsync(ctx, Utf8Stream(body), TestContext.Current.CancellationToken);
                bool invokedAi = aiStub.CallCount > before;
                if (!invokedAi) preAi++;
                else if (isGray) grayAiCalls++;
                else nonGrayAiCalls++;
                Assert.True(v.Directive is ActionDirective.Allow or ActionDirective.BlockConnection);
            }
            sw.Stop();

            // Expected: >=170/200 (180/200 = 90%) exit pre-AI with 0 false AI calls on clean/blocked; 20/20 (100%) gray reach L4 AI under 6000ms.
            Assert.True(preAi >= 170, $"Expected >=170 pre-AI exits, got {preAi}");
            Assert.Equal(0, nonGrayAiCalls);
            Assert.Equal(20, grayAiCalls);
            Assert.Equal(20, aiStub.CallCount);
            Assert.True(sw.ElapsedMilliseconds < 6000, $"200-request funnel took {sw.ElapsedMilliseconds}ms");
        }
        finally { TryDeleteDir(dir); }
    }
}
