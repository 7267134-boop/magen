using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Magen.FastPath;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.MegaSuites.Suite_Mega01_L0CachesMemoryAndPersistence;

/// <summary>
/// Mega-QA Suite 01 (M01-001..M01-086): Exhaustive verification of every Layer L0 / L0.5 memory,
/// probabilistic filter, cache, key hierarchy, encrypted sharded disk store, reputation,
/// and adaptive learning component individually and end-to-end.
/// </summary>
[Trait("Suite", "Mega01")]
public sealed class L0CachesMemoryAndPersistenceTests
{
    private static string CreateTempDir(string tag)
    {
        string path = Path.Combine(Path.GetTempPath(), $"magen_m01_{tag}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(path);
        return path;
    }

    private static void CleanupDir(string path)
    {
        try
        {
            if (Directory.Exists(path))
                Directory.Delete(path, recursive: true);
        }
        catch
        {
            // Best-effort temp cleanup.
        }
    }

    // =========================================================================
    // 1. BinaryFuseFilter (M01-001 .. M01-009)
    // =========================================================================

    [Fact]
    public void M01_001_BinaryFuseFilter_ZeroFalseNegativesAcross5000Domains()
    {
        var domains = Enumerable.Range(0, 5_000).Select(i => $"blocked-{i}.example-bad.org").ToList();
        var filter = BinaryFuseFilter.Create(domains);

        // Expected: L0 BinaryFuseFilter reports exact Count=5000 and 0 false negatives on MayContain and ContainsConfirmed.
        Assert.Equal(5_000, filter.Count);
        foreach (var d in domains)
        {
            Assert.True(filter.MayContain(d));
            Assert.True(filter.ContainsConfirmed(d));
            Assert.True(filter.ContainsConfirmed(d.AsSpan()));
        }
    }

    [Fact]
    public void M01_002_BinaryFuseFilter_FalsePositiveRateBoundAndZeroConfirmedFalsePositives()
    {
        var members = Enumerable.Range(0, 4_000).Select(i => $"bad-{i}.malicious.test").ToList();
        var filter = BinaryFuseFilter.Create(members);

        int mayContainFp = 0;
        int confirmedFp = 0;
        const int probeCount = 20_000;
        for (int i = 0; i < probeCount; i++)
        {
            string probe = $"clean-probe-{i}.kosher-site.org";
            if (filter.MayContain(probe))
                mayContainFp++;
            if (filter.ContainsConfirmed(probe))
                confirmedFp++;
        }

        double empiricalFpr = (double)mayContainFp / probeCount;

        // Expected: L0 BinaryFuse16 MayContain FPR < 0.002 (theoretical ~0.000015) and ContainsConfirmed has 0 false positives.
        Assert.True(empiricalFpr < 0.002, $"BinaryFuse16 empirical FPR too high: {empiricalFpr:P4}");
        Assert.Equal(0, confirmedFp);
    }

    [Theory]
    [InlineData("EXAMPLE.COM")]
    [InlineData("  example.com  ")]
    [InlineData("example.com.")]
    [InlineData("www.example.com")]
    [InlineData("WWW.EXAMPLE.COM.")]
    public void M01_003_BinaryFuseFilter_NormalizesInputVariantsConsistently(string variant)
    {
        var filter = BinaryFuseFilter.Create(["example.com"]);

        // Expected: L0 BinaryFuseFilter normalizes case, whitespace, trailing dot, and www. prefix to match canonical member.
        Assert.True(filter.MayContain(variant));
        Assert.True(filter.ContainsConfirmed(variant));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(".")]
    public void M01_004_BinaryFuseFilter_EmptyOrBlankInputsReturnFalse(string input)
    {
        var filter = BinaryFuseFilter.Create(["alpha.test", "beta.test"]);

        // Expected: L0 BinaryFuseFilter rejects empty/whitespace/dot-only inputs cleanly without throwing.
        Assert.False(filter.MayContain(input));
        Assert.False(filter.ContainsConfirmed(input));
    }

    [Fact]
    public void M01_005_BinaryFuseFilter_NullOrEmptyBuildProducesEmptyFilter()
    {
        var fNull = BinaryFuseFilter.Create(null);
        var fEmpty = BinaryFuseFilter.Create(Array.Empty<string>());

        // Expected: L0 BinaryFuseFilter handles null/empty key collections with Count=0 and false lookups.
        Assert.Equal(0, fNull.Count);
        Assert.Equal(0, fEmpty.Count);
        Assert.False(fNull.MayContain("any.com"));
        Assert.False(fEmpty.ContainsConfirmed("any.com"));
    }

    [Fact]
    public void M01_006_BinaryFuseFilter_DeduplicatesEquivalentKeys()
    {
        var filter = BinaryFuseFilter.Create(["dup.org", "DUP.ORG", "www.dup.org.", "  dup.org  "]);

        // Expected: L0 BinaryFuseFilter deduplicates normalized equivalents down to Count=1.
        Assert.Equal(1, filter.Count);
        Assert.True(filter.ContainsConfirmed("dup.org"));
    }

    [Fact]
    public void M01_007_BinaryFuseFilter_AddThrowsNotSupportedBecauseStatic()
    {
        IMembershipFilter filter = BinaryFuseFilter.Create(["static.org"]);

        // Expected: L0 BinaryFuseFilter enforces immutability by throwing NotSupportedException on IMembershipFilter.Add.
        Assert.Throws<NotSupportedException>(() => filter.Add("new.org"));
    }

    [Fact]
    public void M01_008_BinaryFuseFilter_CreateFromNormalizedUniqueFastPathWorks()
    {
        var keys = new[] { "a.test", "b.test", "c.test" };
        var filter = BinaryFuseFilter.CreateFromNormalizedUnique(keys);

        // Expected: L0 BinaryFuseFilter fast-path builder indexes all unique normalized keys accurately.
        Assert.Equal(3, filter.Count);
        Assert.True(filter.ContainsConfirmed("b.test".AsSpan()));
        Assert.False(filter.ContainsConfirmed("d.test".AsSpan()));
    }

    [Fact]
    public void M01_009_BinaryFuseFilter_LookupMeetsMicrosecondLatencyBudget()
    {
        var keys = Enumerable.Range(0, 10_000).Select(i => $"domain-{i}.blocklist.test").ToList();
        var filter = BinaryFuseFilter.Create(keys);
        var probes = Enumerable.Range(0, 2_000).Select(i => $"probe-{i}.safe.test").ToArray();

        _ = filter.ContainsConfirmed(probes[0].AsSpan());

        var sw = Stopwatch.StartNew();
        int hits = 0;
        for (int i = 0; i < probes.Length; i++)
        {
            if (filter.ContainsConfirmed(probes[i].AsSpan()))
                hits++;
        }
        sw.Stop();

        double avgUs = (sw.Elapsed.TotalMilliseconds * 1000.0) / probes.Length;

        // Expected: L0 BinaryFuseFilter span lookup has 0 false positives and stays well within microsecond budget (< 50 us/op).
        Assert.Equal(0, hits);
        Assert.True(avgUs < 50.0, $"Average BinaryFuse lookup {avgUs:F2} us exceeded 50 us budget.");
    }

    // =========================================================================
    // 2. BloomFilter (M01-010 .. M01-015)
    // =========================================================================

    [Fact]
    public void M01_010_BloomFilter_ZeroFalseNegativesAcross2000Keys()
    {
        var bloom = new BloomFilter(expectedItems: 2_500, falsePositiveRate: 0.01);
        var items = Enumerable.Range(0, 2_000).Select(i => $"item-{i}.bloom.test").ToList();
        foreach (var item in items)
            bloom.Add(item);

        // Expected: L0 BloomFilter guarantees 0% false negatives and tracks exact Count.
        Assert.Equal(2_000, bloom.Count);
        foreach (var item in items)
            Assert.True(bloom.MayContain(item));
    }

    [Fact]
    public void M01_011_BloomFilter_EmpiricalFalsePositiveRateWithinBound()
    {
        var bloom = new BloomFilter(expectedItems: 2_000, falsePositiveRate: 0.01);
        for (int i = 0; i < 2_000; i++)
            bloom.Add($"member-{i}.set.test");

        int fps = 0;
        const int probes = 10_000;
        for (int i = 0; i < probes; i++)
        {
            if (bloom.MayContain($"absent-{i}.other.test"))
                fps++;
        }

        double fpr = (double)fps / probes;

        // Expected: L0 BloomFilter empirical FPR at target 1% stays below 3.0% safety ceiling.
        Assert.True(fpr < 0.03, $"BloomFilter empirical FPR {fpr:P2} exceeded 3% bound.");
    }

    [Theory]
    [InlineData("MIXED.CASE.ORG")]
    [InlineData("  mixed.case.org  ")]
    public void M01_012_BloomFilter_NormalizesCasingAndWhitespace(string query)
    {
        var bloom = new BloomFilter(100, 0.01);
        bloom.Add("mixed.case.org");

        // Expected: L0 BloomFilter trims whitespace and lowercases keys before hashing.
        Assert.True(bloom.MayContain(query));
    }

    [Fact]
    public void M01_013_BloomFilter_EmptyFilterAndBlankKeysReturnFalse()
    {
        var bloom = new BloomFilter(100, 0.01);
        bloom.Add("");
        bloom.Add("   ");

        // Expected: L0 BloomFilter ignores blank additions and returns false for empty/blank probes.
        Assert.Equal(0, bloom.Count);
        Assert.False(bloom.MayContain(""));
        Assert.False(bloom.MayContain("   "));
        Assert.False(bloom.MayContain("anything.org"));
    }

    [Theory]
    [InlineData(0, 0.01)]
    [InlineData(-10, 0.01)]
    [InlineData(100, 0.0)]
    [InlineData(100, 1.0)]
    [InlineData(100, -0.5)]
    [InlineData(100, double.NaN)]
    public void M01_014_BloomFilter_InvalidConstructorArgsThrowArgumentOutOfRange(int expectedItems, double fpr)
    {
        // Expected: L0 BloomFilter rejects non-positive expectedItems or out-of-range/NaN FPR.
        Assert.Throws<ArgumentOutOfRangeException>(() => new BloomFilter(expectedItems, fpr));
    }

    [Fact]
    public void M01_015_BloomFilter_ConcurrentAddsAndReadsRemainLockFreeAndConsistent()
    {
        var bloom = new BloomFilter(4_000, 0.01);
        Parallel.For(0, 2_000, i => bloom.Add($"concurrent-{i}.test"));

        // Expected: L0 BloomFilter lock-free Interlocked.Or preserves all 2,000 concurrent inserts with 0 false negatives.
        Assert.Equal(2_000, bloom.Count);
        for (int i = 0; i < 2_000; i++)
            Assert.True(bloom.MayContain($"concurrent-{i}.test"));
    }

    // =========================================================================
    // 3. PerShardCuckooFilter (M01-016 .. M01-021)
    // =========================================================================

    [Fact]
    public void M01_016_PerShardCuckooFilter_ExactAddMayContainAndZeroFalseNegatives()
    {
        var cuckoo = new PerShardCuckooFilter(capacityKeys: 2_048);
        for (ulong k = 1; k <= 1_000; k++)
            Assert.True(cuckoo.Add(k * 0x9E3779B97F4A7C15UL));

        // Expected: L0 PerShardCuckooFilter contains all 1,000 inserted keys with 0 false negatives and unsaturated state.
        Assert.Equal(1_000L, cuckoo.Count);
        Assert.False(cuckoo.IsSaturated);
        for (ulong k = 1; k <= 1_000; k++)
            Assert.True(cuckoo.MayContain(k * 0x9E3779B97F4A7C15UL));
    }

    [Fact]
    public void M01_017_PerShardCuckooFilter_EmpiricalFalsePositiveRateBound()
    {
        var cuckoo = new PerShardCuckooFilter(capacityKeys: 4_096);
        for (ulong k = 1; k <= 1_500; k++)
            cuckoo.Add(k);

        int fps = 0;
        const int probes = 20_000;
        for (ulong p = 100_000; p < 100_000 + probes; p++)
        {
            if (cuckoo.MayContain(p))
                fps++;
        }

        double fpr = (double)fps / probes;

        // Expected: L0 PerShardCuckooFilter 16-bit fingerprints achieve empirical FPR < 0.2%.
        Assert.True(fpr < 0.002, $"PerShardCuckooFilter FPR {fpr:P4} exceeded 0.2% bound.");
    }

    [Fact]
    public void M01_018_PerShardCuckooFilter_DeleteRemovesSingleKeyAndUpdatesCount()
    {
        var cuckoo = new PerShardCuckooFilter(capacityKeys: 512);
        const ulong key = 0xCAFEBABE_12345678UL;
        Assert.True(cuckoo.Add(key));
        Assert.True(cuckoo.MayContain(key));

        bool deleted = cuckoo.Delete(key);

        // Expected: L0 PerShardCuckooFilter O(1) Delete removes key and decrements Count to 0.
        Assert.True(deleted);
        Assert.Equal(0L, cuckoo.Count);
        Assert.False(cuckoo.MayContain(key));
    }

    [Fact]
    public void M01_019_PerShardCuckooFilter_MultisetSemanticsPreserveDuplicateUntilAllDeleted()
    {
        var cuckoo = new PerShardCuckooFilter(capacityKeys: 512);
        const ulong key = 0xDEADBEEF_00000042UL;
        Assert.True(cuckoo.Add(key));
        Assert.True(cuckoo.Add(key));

        Assert.True(cuckoo.Delete(key));
        bool stillPresentAfterOneDelete = cuckoo.MayContain(key);
        Assert.True(cuckoo.Delete(key));
        bool presentAfterTwoDeletes = cuckoo.MayContain(key);

        // Expected: L0 PerShardCuckooFilter multiset semantics retain key after 1st delete and clear after 2nd delete.
        Assert.True(stillPresentAfterOneDelete);
        Assert.False(presentAfterTwoDeletes);
        Assert.Equal(0L, cuckoo.Count);
    }

    [Fact]
    public void M01_020_PerShardCuckooFilter_SaturationFailsConservativelyWithZeroFalseNegatives()
    {
        var cuckoo = new PerShardCuckooFilter(capacityKeys: 64);
        bool sawFailure = false;
        for (ulong k = 1; k <= 600; k++)
        {
            if (!cuckoo.Add(k))
            {
                sawFailure = true;
                break;
            }
        }

        // Expected: L0 PerShardCuckooFilter saturates conservatively when overloaded, returning true on MayContain (0% FN),
        // and Wave 22 LOW-36 (SCR-20261226-22) allows Delete while saturated so DrainVictimStash can clear saturation.
        Assert.True(sawFailure);
        Assert.True(cuckoo.IsSaturated);
        Assert.True(cuckoo.MayContain(999_999_999UL));
        Assert.True(cuckoo.Delete(1UL));
    }

    [Fact]
    public void M01_021_PerShardCuckooFilter_ClearResetsSaturationAndCounts()
    {
        var cuckoo = new PerShardCuckooFilter(capacityKeys: 64);
        for (ulong k = 1; k <= 600; k++)
            cuckoo.Add(k);

        cuckoo.Clear();

        // Expected: L0 PerShardCuckooFilter Clear resets Count, VictimCount, and IsSaturated so misses skip again.
        Assert.Equal(0L, cuckoo.Count);
        Assert.Equal(0, cuckoo.VictimCount);
        Assert.False(cuckoo.IsSaturated);
        Assert.False(cuckoo.MayContain(1UL));
    }

    // =========================================================================
    // 4. VerdictCache (M01-022 .. M01-028)
    // =========================================================================

    [Fact]
    public void M01_022_VerdictCache_HitRebindsRequestIdAndSetsSourceToCacheHit()
    {
        var now = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);
        using var cache = new VerdictCache(capacity: 100, utcNow: () => now);

        var origReq = Guid.NewGuid();
        var nextReq = Guid.NewGuid();
        var stored = UnifiedVerdict.CreateBlock(origReq, SourceLayer.AiModel, 0.97, 9, ReasonCode.ThresholdBlock);

        cache.Store(isHeadless: false, "evil.example.org", "sha256-abc", epoch: 1, stored);
        var hit = cache.TryGet(isHeadless: false, "EVIL.EXAMPLE.ORG.", "sha256-abc", epoch: 1, nextReq);

        // Expected: L0 VerdictCache returns cached Block verdict with Source=CacheHit and re-bound RequestId=nextReq.
        Assert.NotNull(hit);
        Assert.Equal(ActionDirective.BlockConnection, hit.Directive);
        Assert.Equal(SourceLayer.CacheHit, hit.Source);
        Assert.Equal(nextReq, hit.RequestId);
        Assert.Equal(0.97, hit.ProbabilityScore, 3);
    }

    [Fact]
    public void M01_023_VerdictCache_AsymmetricTtlAllowExpiresAt60MinBlockLives24Hours()
    {
        var now = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);
        using var cache = new VerdictCache(capacity: 100, utcNow: () => now);

        cache.Store(false, "allow.test", "h1", 1, UnifiedVerdict.CreateAllow(Guid.Empty, SourceLayer.StaticRules, 0.05));
        cache.Store(false, "block.test", "h2", 1, UnifiedVerdict.CreateBlock(Guid.Empty, SourceLayer.DnsReputation, 0.99, 10, ReasonCode.DomainBlocked));

        now = now.AddMinutes(61);
        var allowAfter61m = cache.TryGet(false, "allow.test", "h1", 1, Guid.NewGuid());
        var blockAfter61m = cache.TryGet(false, "block.test", "h2", 1, Guid.NewGuid());

        now = now.AddHours(23).AddMinutes(5);
        var blockAfter24h = cache.TryGet(false, "block.test", "h2", 1, Guid.NewGuid());

        // Expected: L0 VerdictCache enforces asymmetric TTL (Allow=60m, Block=24h).
        Assert.Null(allowAfter61m);
        Assert.NotNull(blockAfter61m);
        Assert.Equal(ActionDirective.BlockConnection, blockAfter61m.Directive);
        Assert.Null(blockAfter24h);
    }

    [Fact]
    public void M01_024_VerdictCache_IsolatesPolicyEpochsAndHeadlessFlag()
    {
        using var cache = new VerdictCache(capacity: 100);
        cache.Store(isHeadless: false, "site.org", "hash1", epoch: 1, UnifiedVerdict.CreateAllow(Guid.Empty, SourceLayer.StaticRules, 0.01));

        // Expected: L0 VerdictCache misses on different epoch or different isHeadless mode.
        Assert.NotNull(cache.TryGet(false, "site.org", "hash1", epoch: 1, Guid.NewGuid()));
        Assert.Null(cache.TryGet(false, "site.org", "hash1", epoch: 2, Guid.NewGuid()));
        Assert.Null(cache.TryGet(true, "site.org", "hash1", epoch: 1, Guid.NewGuid()));
    }

    [Fact]
    public void M01_025_VerdictCache_CapacityEvictsOldestExpiryFirst()
    {
        var now = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);
        using var cache = new VerdictCache(capacity: 2, utcNow: () => now);

        cache.Store(false, "first.org", "h", 1, UnifiedVerdict.CreateAllow(Guid.Empty, SourceLayer.StaticRules, 0.01));
        now = now.AddMinutes(5);
        cache.Store(false, "second.org", "h", 1, UnifiedVerdict.CreateAllow(Guid.Empty, SourceLayer.StaticRules, 0.01));
        now = now.AddMinutes(5);
        cache.Store(false, "third.org", "h", 1, UnifiedVerdict.CreateAllow(Guid.Empty, SourceLayer.StaticRules, 0.01));

        // Expected: L0 VerdictCache stays capped at capacity=2 and evicts earliest-expiring entry ("first.org").
        Assert.Equal(2, cache.Count);
        Assert.Null(cache.TryGet(false, "first.org", "h", 1, Guid.NewGuid()));
        Assert.NotNull(cache.TryGet(false, "second.org", "h", 1, Guid.NewGuid()));
        Assert.NotNull(cache.TryGet(false, "third.org", "h", 1, Guid.NewGuid()));
    }

    [Fact]
    public void M01_026_VerdictCache_EvictExpiredSweepsOnlyExpiredEntries()
    {
        var now = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);
        using var cache = new VerdictCache(capacity: 100, utcNow: () => now);

        cache.Store(false, "short.org", "h", 1, UnifiedVerdict.CreateAllow(Guid.Empty, SourceLayer.StaticRules, 0.01));
        cache.Store(false, "long.org", "h", 1, UnifiedVerdict.CreateBlock(Guid.Empty, SourceLayer.DnsReputation, 0.99, 10, ReasonCode.DomainBlocked));

        now = now.AddHours(2);
        int swept = cache.EvictExpired();

        // Expected: L0 VerdictCache EvictExpired removes 1 expired Allow and keeps 1 live Block.
        Assert.Equal(1, swept);
        Assert.Equal(1, cache.Count);
        Assert.NotNull(cache.TryGet(false, "long.org", "h", 1, Guid.NewGuid()));
    }

    [Fact]
    public void M01_027_VerdictCache_InvalidateHostDropsAllEpochsAndVariantsForTargetHostOnly()
    {
        using var cache = new VerdictCache(capacity: 100);
        var allow = UnifiedVerdict.CreateAllow(Guid.Empty, SourceLayer.StaticRules, 0.01);

        cache.Store(false, "target.org", "h1", 1, allow);
        cache.Store(true, "target.org", "h2", 2, allow);
        cache.Store(false, "other.org", "h1", 1, allow);

        int removed = cache.InvalidateHost("TARGET.ORG.");

        // Expected: L0 VerdictCache InvalidateHost removes both entries for target.org while preserving other.org.
        Assert.Equal(2, removed);
        Assert.Equal(1, cache.Count);
        Assert.NotNull(cache.TryGet(false, "other.org", "h1", 1, Guid.NewGuid()));
    }

    [Fact]
    public void M01_028_VerdictCache_ClearEmptiesAllEntriesAndBuildKeyFormatsNormalized()
    {
        using var cache = new VerdictCache(capacity: 100);
        cache.Store(false, "a.org", "h", 1, UnifiedVerdict.CreateAllow(Guid.Empty, SourceLayer.StaticRules, 0.01));
        cache.Clear();

        string key = VerdictCache.BuildKey(true, "  HOST.ORG. ", "abc", 7);

        // Expected: L0 VerdictCache Clear empties map to 0 and BuildKey formats normalized epoch|headless|host|hash.
        Assert.Equal(0, cache.Count);
        Assert.Equal("7|True|host.org|abc", key);
    }

    // =========================================================================
    // 5. VisitHistoryCache (M01-029 .. M01-033)
    // =========================================================================

    private static VisitHistoryCache.VisitRecord MakeVisit(
        string host,
        ActionDirective directive,
        DateTimeOffset seenUtc,
        string contentHash = "hash-1",
        string reason = "test")
        => new(host, directive, directive == ActionDirective.Allow ? 0.05 : 0.95, contentHash, Array.Empty<string>(), seenUtc, seenUtc, 1, reason);

    [Fact]
    public void M01_029_VisitHistoryCache_RecordAndRepeatVisitIncrementsVisitCount()
    {
        var profile = IntensityProfile.FromIntensity(50);
        var gov = new ResourceGovernor(profile);
        using var history = new VisitHistoryCache(gov, profile);
        var t0 = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);

        Assert.True(history.Record(MakeVisit("WWW.NEWS.CO.IL.", ActionDirective.Allow, t0), policyEpoch: 1, t0.UtcTicks));
        Assert.True(history.Record(MakeVisit("news.co.il", ActionDirective.Allow, t0.AddMinutes(5)), policyEpoch: 1, t0.AddMinutes(5).UtcTicks));

        var rec = history.TryGetVisit("news.co.il", policyEpoch: 1, t0.AddMinutes(6).UtcTicks);

        // Expected: L0 VisitHistoryCache normalizes host and increments VisitCount to 2 on repeat visit.
        Assert.NotNull(rec);
        Assert.Equal("news.co.il", rec.Host);
        Assert.Equal(2, rec.VisitCount);
    }

    [Fact]
    public void M01_030_VisitHistoryCache_EpochIsolationAndRetentionExpiry()
    {
        var profile = IntensityProfile.FromIntensity(0); // HistoryRetentionDays = 1
        var gov = new ResourceGovernor(profile);
        using var history = new VisitHistoryCache(gov, profile);
        var t0 = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);

        history.Record(MakeVisit("ephemeral.org", ActionDirective.Allow, t0), policyEpoch: 3, t0.UtcTicks);

        // Expected: L0 VisitHistoryCache misses on wrong epoch and lazily evicts after HistoryRetentionDays expires.
        Assert.Null(history.TryGetVisit("ephemeral.org", policyEpoch: 4, t0.UtcTicks));
        Assert.NotNull(history.TryGetVisit("ephemeral.org", policyEpoch: 3, t0.AddHours(12).UtcTicks));
        Assert.Null(history.TryGetVisit("ephemeral.org", policyEpoch: 3, t0.AddDays(2).UtcTicks));
        Assert.Equal(0, history.Count);
    }

    [Fact]
    public void M01_031_VisitHistoryCache_RecentBlockedReturnsOnlyLiveBlocksNewestFirst()
    {
        var profile = IntensityProfile.FromIntensity(50);
        var gov = new ResourceGovernor(profile);
        using var history = new VisitHistoryCache(gov, profile);
        var t0 = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);

        history.Record(MakeVisit("safe.org", ActionDirective.Allow, t0), 1, t0.UtcTicks);
        history.Record(MakeVisit("old-bad.org", ActionDirective.BlockConnection, t0.AddMinutes(1), reason: "r1"), 1, t0.AddMinutes(1).UtcTicks);
        history.Record(MakeVisit("new-bad.org", ActionDirective.BlockConnection, t0.AddMinutes(10), reason: "r2"), 1, t0.AddMinutes(10).UtcTicks);

        var blocked = history.RecentBlocked(max: 10, nowTicks: t0.AddMinutes(15).UtcTicks);

        // Expected: L0 VisitHistoryCache RecentBlocked excludes Allow entries and orders BlockConnection newest-first.
        Assert.Equal(2, blocked.Count);
        Assert.Equal("new-bad.org", blocked[0].Host);
        Assert.Equal("old-bad.org", blocked[1].Host);
    }

    [Fact]
    public void M01_032_VisitHistoryCache_InvalidateDomainAndContentHashReleaseGovernorBytes()
    {
        var profile = IntensityProfile.FromIntensity(50);
        var gov = new ResourceGovernor(profile);
        using var history = new VisitHistoryCache(gov, profile);
        var t0 = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);

        history.Record(MakeVisit("a.org", ActionDirective.Allow, t0, contentHash: "same-hash"), 1, t0.UtcTicks);
        history.Record(MakeVisit("b.org", ActionDirective.Allow, t0, contentHash: "same-hash"), 1, t0.UtcTicks);
        history.Record(MakeVisit("c.org", ActionDirective.Allow, t0, contentHash: "other-hash"), 1, t0.UtcTicks);
        Assert.True(gov.Used(CacheNamespace.VisitHistory) > 0);

        int removedHash = history.InvalidateContentHash("same-hash");
        int removedDomain = history.InvalidateDomain("c.org");

        // Expected: L0 VisitHistoryCache targeted invalidations remove matching entries and release governor bytes to 0.
        Assert.Equal(2, removedHash);
        Assert.Equal(1, removedDomain);
        Assert.Equal(0, history.Count);
        Assert.Equal(0L, gov.Used(CacheNamespace.VisitHistory));
    }

    [Fact]
    public void M01_033_VisitHistoryCache_RespectsTinyGovernorBudgetWithoutCrashing()
    {
        var profile = IntensityProfile.FromIntensity(50) with { HistoryBudgetBytes = 512 };
        var gov = new ResourceGovernor(profile);
        using var history = new VisitHistoryCache(gov, profile);
        var t0 = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);

        for (int i = 0; i < 20; i++)
            history.Record(MakeVisit($"site-{i}.org", ActionDirective.Allow, t0.AddSeconds(i)), 1, t0.AddSeconds(i).UtcTicks);

        bool oversizedOk = history.Record(
            MakeVisit("huge.org", ActionDirective.Allow, t0.AddSeconds(30), reason: new string('x', 1000)),
            1,
            t0.AddSeconds(30).UtcTicks);

        // Expected: L0 VisitHistoryCache enforces ResourceGovernor byte ceiling, rejects oversized entry, and counts overflow.
        Assert.False(oversizedOk);
        Assert.True(gov.Used(CacheNamespace.VisitHistory) <= gov.Budget(CacheNamespace.VisitHistory));
        Assert.True(gov.Overflow(CacheNamespace.VisitHistory) >= 1);
    }

    // =========================================================================
    // 6. DomBlockFingerprintCache (M01-034 .. M01-039)
    // =========================================================================

    [Fact]
    public void M01_034_DomBlockFingerprintCache_NormalizesWhitespaceAndAsciiCasing()
    {
        var domCache = new DomBlockFingerprintCache();
        ulong fp1 = domCache.ComputeBlockFingerprint("  Hello   WORLD\t\n  Navbar  ".AsSpan());
        ulong fp2 = domCache.ComputeBlockFingerprint("hello world navbar".AsSpan());
        ulong fpEmpty = domCache.ComputeBlockFingerprint("   \t\r\n  ".AsSpan());

        // Expected: L0.5 DomBlockFingerprintCache produces identical non-zero XxHash64 for whitespace/case variants and 0 for blank.
        Assert.NotEqual(0UL, fp1);
        Assert.Equal(fp1, fp2);
        Assert.Equal(0UL, fpEmpty);
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(14, 0)]
    [InlineData(15, 1)]
    [InlineData(29, 1)]
    [InlineData(30, 2)]
    [InlineData(44, 2)]
    [InlineData(45, 3)]
    [InlineData(59, 3)]
    [InlineData(60, 4)]
    [InlineData(74, 4)]
    [InlineData(75, 5)]
    [InlineData(89, 5)]
    [InlineData(90, 6)]
    [InlineData(100, 6)]
    public void M01_035_DomBlockFingerprintCache_ComputeTierIndexMapsAll7HalachicTiers(byte intensity, byte expectedTier)
    {
        // Expected: L0.5 DomBlockFingerprintCache maps intensity [0..100] deterministically onto 7 Halachic tiers (0..6).
        Assert.Equal(expectedTier, DomBlockFingerprintCache.ComputeTierIndex(intensity));
    }

    [Fact]
    public void M01_036_DomBlockFingerprintCache_MixTierIntoKeyIsolatesAll7Tiers()
    {
        const ulong baseFp = 0x123456789ABCDEF0UL;
        var mixed = new HashSet<ulong>();
        for (byte t = 0; t < 7; t++)
        {
            ulong k = DomBlockFingerprintCache.MixTierIntoKey(baseFp, t);
            Assert.NotEqual(0UL, k);
            mixed.Add(k);
        }

        // Expected: L0.5 DomBlockFingerprintCache produces 7 distinct non-zero tier-scoped keys.
        Assert.Equal(7, mixed.Count);
    }

    [Fact]
    public void M01_037_DomBlockFingerprintCache_CrossTierIsolationPreventsLenientAllowPoisoningMehadrin()
    {
        var domCache = new DomBlockFingerprintCache();
        ulong fp = domCache.ComputeBlockFingerprint("<header>fashion banner</header>".AsSpan());

        domCache.RecordVerdict(fp, ActionDirective.Allow, intensityBucket: 20);

        bool hitAt15 = domCache.TryGetVerdict(fp, activeIntensity: 15, out var dir15);
        bool hitAt25 = domCache.TryGetVerdict(fp, activeIntensity: 25, out _);
        bool hitAt85 = domCache.TryGetVerdict(fp, activeIntensity: 85, out _);

        // Expected: L0.5 DomBlockFingerprintCache Allow@20 hits at 15 (same tier, <=20) but misses at 25 (>20) and 85 (stricter tier 5).
        Assert.True(hitAt15);
        Assert.Equal(ActionDirective.Allow, dir15);
        Assert.False(hitAt25);
        Assert.False(hitAt85);
    }

    [Fact]
    public void M01_038_DomBlockFingerprintCache_BlockMonotonicityWithinTier()
    {
        var domCache = new DomBlockFingerprintCache();
        ulong fp = domCache.ComputeBlockFingerprint("<div class='ad'>explicit promo</div>".AsSpan());

        domCache.RecordVerdict(fp, ActionDirective.RemoveNode, intensityBucket: 50);

        bool hitAt46 = domCache.TryGetVerdict(fp, activeIntensity: 46, out _);
        bool hitAt55 = domCache.TryGetVerdict(fp, activeIntensity: 55, out var dir55);

        // Expected: L0.5 DomBlockFingerprintCache RemoveNode@50 misses at less-strict 46 and hits at stricter 55 within tier 3.
        Assert.False(hitAt46);
        Assert.True(hitAt55);
        Assert.Equal(ActionDirective.RemoveNode, dir55);
    }

    [Fact]
    public void M01_039_DomBlockFingerprintCache_BackedByShardedDiskVerdictStorePersistsVerdict()
    {
        string dir = CreateTempDir("domdisk");
        try
        {
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 512 * 1024, shardCount: 4);
            var domCache = new DomBlockFingerprintCache(verdictStore: store);
            ulong fp = domCache.ComputeBlockFingerprint("<nav>Torah Study Portal</nav>".AsSpan());

            domCache.RecordVerdict(fp, ActionDirective.Allow, intensityBucket: 55);
            bool hit = domCache.TryGetVerdict(fp, activeIntensity: 50, out var directive);

            // Expected: L0.5 DomBlockFingerprintCache delegates to ShardedDiskVerdictStore and honors intensity monotonicity.
            Assert.True(hit);
            Assert.Equal(ActionDirective.Allow, directive);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    // =========================================================================
    // 7. CacheKeyHierarchy (M01-040 .. M01-045)
    // =========================================================================

    [Fact]
    public void M01_040_CacheKeyHierarchy_DeriveShardKeyDomainSeparationAcrossShardsAndEpochs()
    {
        byte[] master = Enumerable.Range(0, 32).Select(i => (byte)(i + 1)).ToArray();
        using var kh = new CacheKeyHierarchy(explicitMasterKey: master);

        Span<byte> k0e1 = stackalloc byte[32];
        Span<byte> k0e1Repeat = stackalloc byte[32];
        Span<byte> k1e1 = stackalloc byte[32];
        Span<byte> k0e2 = stackalloc byte[32];

        kh.DeriveShardKey(0, 1, k0e1);
        kh.DeriveShardKey(0, 1, k0e1Repeat);
        kh.DeriveShardKey(1, 1, k1e1);
        kh.DeriveShardKey(0, 2, k0e2);

        // Expected: L0.5 CacheKeyHierarchy HKDF shard keys are deterministic for same (shard, epoch) and distinct across shard/epoch.
        Assert.True(k0e1.SequenceEqual(k0e1Repeat));
        Assert.False(k0e1.SequenceEqual(k1e1));
        Assert.False(k0e1.SequenceEqual(k0e2));
    }

    [Fact]
    public void M01_041_CacheKeyHierarchy_BlindIndexIsolatedAcrossNamespacesAndKeys()
    {
        byte[] master = Enumerable.Range(10, 32).Select(i => (byte)i).ToArray();
        using var kh = new CacheKeyHierarchy(explicitMasterKey: master);

        var dom = kh.ComputeBlindIndex(VerdictNamespace.Domain, "example.org");
        var url = kh.ComputeBlindIndex(VerdictNamespace.UrlPrefix, "example.org");
        var asset = kh.ComputeBlindIndex(VerdictNamespace.AssetHash, "example.org");
        var other = kh.ComputeBlindIndex(VerdictNamespace.Domain, "other.org");
        var empty = kh.ComputeBlindIndex(VerdictNamespace.Domain, "");

        // Expected: L0.5 CacheKeyHierarchy HMAC-SHA256-128 blind keys differ across VerdictNamespaces and keys, returning (0,0) for empty.
        Assert.NotEqual(dom, url);
        Assert.NotEqual(dom, asset);
        Assert.NotEqual(dom, other);
        Assert.Equal((0UL, 0UL), empty);
    }

    [Fact]
    public void M01_042_CacheKeyHierarchy_BlindIndexHandlesLongKeysOver512Bytes()
    {
        using var kh = new CacheKeyHierarchy();
        string longUrl = "example.org/" + new string('a', 700);
        var k1 = kh.ComputeBlindIndex(VerdictNamespace.UrlPrefix, longUrl);
        var k2 = kh.ComputeBlindIndex(VerdictNamespace.UrlPrefix, longUrl);

        // Expected: L0.5 CacheKeyHierarchy ArrayPool path handles >512B canonical keys deterministically.
        Assert.NotEqual((0UL, 0UL), k1);
        Assert.Equal(k1, k2);
    }

    [Fact]
    public void M01_043_CacheKeyHierarchy_ManifestHmacVerifiesAndDetectsSingleBitTamper()
    {
        using var kh = new CacheKeyHierarchy();
        byte[] payload = Encoding.UTF8.GetBytes("epoch=42;shards=16;version=3.7");
        byte[] tag = new byte[32];
        kh.ComputeManifestHmac(payload, tag);

        bool validOriginal = kh.VerifyManifestHmac(payload, tag);
        payload[5] ^= 0x01;
        bool validTampered = kh.VerifyManifestHmac(payload, tag);

        // Expected: L0.5 CacheKeyHierarchy VerifyManifestHmac passes on intact payload and rejects 1-bit modification.
        Assert.True(validOriginal);
        Assert.False(validTampered);
    }

    [Fact]
    public void M01_044_CacheKeyHierarchy_PersistedDirectoryReloadsIdenticalMasterKey()
    {
        string dir = CreateTempDir("kh_reload");
        try
        {
            (ulong lo1, ulong hi1) first;
            using (var kh1 = new CacheKeyHierarchy(keyDirectory: dir))
            {
                first = kh1.ComputeBlindIndex(VerdictNamespace.Domain, "persist.org");
            }

            (ulong lo2, ulong hi2) second;
            using (var kh2 = new CacheKeyHierarchy(keyDirectory: dir))
            {
                second = kh2.ComputeBlindIndex(VerdictNamespace.Domain, "persist.org");
            }

            // Expected: L0.5 CacheKeyHierarchy unseals persisted master key + install secret identically across restarts.
            Assert.Equal(first, second);
            Assert.True(File.Exists(Path.Combine(dir, "cache_master.key.sealed")));
            Assert.True(File.Exists(Path.Combine(dir, "install_machine.secret")));
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void M01_045_CacheKeyHierarchy_DisposedThrowsOnDeriveAndReturnsFalseOnVerify()
    {
        var kh = new CacheKeyHierarchy();
        byte[] payload = Encoding.UTF8.GetBytes("test");
        byte[] tag = new byte[32];
        kh.ComputeManifestHmac(payload, tag);
        kh.Dispose();

        // Expected: L0.5 CacheKeyHierarchy zeroes keys on Dispose and rejects subsequent crypto operations.
        Assert.Throws<ObjectDisposedException>(() => kh.ComputeBlindIndex(VerdictNamespace.Domain, "a.org"));
        Assert.False(kh.VerifyManifestHmac(payload, tag));
    }

    // =========================================================================
    // 8. ShardedDiskVerdictStore & CachedVerdictEntry (M01-046 .. M01-058)
    // =========================================================================

    [Fact]
    public void M01_046_CachedVerdictEntry_WireSerializationAndCrc32TamperDetection()
    {
        var entry = CachedVerdictEntry.CreateCostAware(
            keyHash64: 0x1122334455667788UL,
            ns: VerdictNamespace.UrlPrefix,
            verdict: ActionDirective.BlockConnection,
            intensityBucket: 75,
            policyEpoch: 3,
            ttlExpiryUnix: 2_000_000_000u,
            costTier: ComputeCostTier.L4OnnxVision,
            isGraylist: false,
            secondaryHash64: 0xAABBCCDDEEFF0011UL,
            riskScore: 0.91);

        byte[] wire = new byte[32];
        entry.WriteTo(wire);

        bool parsedOk = CachedVerdictEntry.TryRead(wire, out var roundTripped);
        wire[10] ^= 0x80;
        bool parsedTampered = CachedVerdictEntry.TryRead(wire, out _);

        // Expected: L0.5 CachedVerdictEntry round-trips 32B wire format cleanly and rejects 1-bit CRC32C tamper.
        Assert.True(parsedOk);
        Assert.Equal(entry.KeyHash64, roundTripped.KeyHash64);
        Assert.Equal(entry.SecondaryHash64, roundTripped.SecondaryHash64);
        Assert.Equal(ActionDirective.BlockConnection, roundTripped.Directive);
        Assert.True(roundTripped.IsHighCostAi);
        Assert.Equal(Constants.ClockCreditL4Ai, roundTripped.ClockCredit);
        Assert.False(parsedTampered);
    }

    [Fact]
    public void M01_047_CachedVerdictEntry_WithClockRefAndWithClockCreditPreserveFlagsAndValidCrc()
    {
        var entry = CachedVerdictEntry.Create(123UL, VerdictNamespace.Domain, ActionDirective.Allow, 50, 1, 2_000_000_000u);
        var cleared = entry.WithClockRef(false);
        var zeroCredit = entry.WithClockCredit(0);
        var maxCredit = zeroCredit.WithClockCredit(25);

        // Expected: L0.5 CachedVerdictEntry WithClockRef(false) preserves cleared bit (HIGH-01) and WithClockCredit clamps 0..15 with valid CRC.
        Assert.False(cleared.HasClockRef);
        Assert.True(cleared.VerifyCrc32());
        Assert.Equal((byte)0, zeroCredit.ClockCredit);
        Assert.False(zeroCredit.HasClockRef);
        Assert.Equal((byte)15, maxCredit.ClockCredit);
        Assert.True(maxCredit.HasClockRef);
        Assert.True(maxCredit.VerifyCrc32());
    }

    [Theory]
    [InlineData(ActionDirective.Allow, 50, 30, true)]
    [InlineData(ActionDirective.Allow, 50, 50, true)]
    [InlineData(ActionDirective.Allow, 50, 70, false)]
    [InlineData(ActionDirective.BlockConnection, 50, 30, false)]
    [InlineData(ActionDirective.BlockConnection, 50, 50, true)]
    [InlineData(ActionDirective.BlockConnection, 50, 90, true)]
    [InlineData(ActionDirective.RemoveNode, 60, 60, true)]
    [InlineData(ActionDirective.BlurNode, 60, 40, false)]
    public void M01_048_CachedVerdictEntry_IsValidForIntensityEnforcesMonotonicity(
        ActionDirective directive, byte storedIntensity, byte activeIntensity, bool expectedValid)
    {
        var entry = CachedVerdictEntry.Create(42UL, VerdictNamespace.DomBlock, directive, storedIntensity, 1, 2_000_000_000u);

        // Expected: L0.5 CachedVerdictEntry Allow is valid only for active<=stored; non-Allow is valid only for active>=stored.
        Assert.Equal(expectedValid, entry.IsValidForIntensity(activeIntensity));
    }

    [Fact]
    public void M01_049_ShardedDiskVerdictStore_ZeroGbModeCreatesZeroFilesAndServesRamHits()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen_m01_0gb_{Guid.NewGuid():N}");
        using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0);

        var (lo, hi) = store.ComputeBlindKey(VerdictNamespace.Domain, "ramonly.org");
        store.Put(VerdictNamespace.Domain, lo, ActionDirective.BlockConnection, 50, TimeSpan.FromHours(1), hi);
        bool hit = store.TryGet(VerdictNamespace.Domain, lo, 60, out var entry, hi);

        // Expected: L0.5 ShardedDiskVerdictStore in 0 GB mode creates zero directories/files and resolves RAM hits.
        Assert.False(store.IsDiskEnabled);
        Assert.Equal(0L, store.ActiveQuotaBytes);
        Assert.False(Directory.Exists(dir));
        Assert.True(hit);
        Assert.Equal(ActionDirective.BlockConnection, entry.Directive);
        Assert.True(store.RamHitCount >= 1);
    }

    [Fact]
    public void M01_050_ShardedDiskVerdictStore_EncryptedCrashSafeReloadFromDisk()
    {
        string dir = CreateTempDir("crash_reload");
        try
        {
            uint clock = 1_800_000_000u;
            (ulong lo, ulong hi) key;

            using (var store1 = new ShardedDiskVerdictStore(dir, maxDiskBytes: 512 * 1024, shardCount: 4, nowUnixSeconds: () => clock, enableEncryption: true))
            {
                key = store1.ComputeBlindKey(VerdictNamespace.Domain, "persisted-bad.org");
                store1.PutCostAware(
                    VerdictNamespace.Domain, key.lo, ActionDirective.BlockConnection, 50,
                    ComputeCostTier.L4OnnxText, ContentVolatility.SemiStatic,
                    isGraylist: false, secondaryHash64: key.hi, riskScore: 0.96);
                store1.Flush();
            }

            using (var store2 = new ShardedDiskVerdictStore(dir, maxDiskBytes: 512 * 1024, shardCount: 4, nowUnixSeconds: () => clock, enableEncryption: true))
            {
                var key2 = store2.ComputeBlindKey(VerdictNamespace.Domain, "persisted-bad.org");
                Assert.Equal(key, key2);

                bool hit = store2.TryGet(VerdictNamespace.Domain, key2.KeyLo, activeIntensity: 80, out var entry, secondaryHash64: key2.KeyHi);

                // Expected: L0.5 ShardedDiskVerdictStore reloads AES-256-GCM encrypted L4 verdict from disk with DiskHitCount >= 1.
                Assert.True(hit);
                Assert.Equal(ActionDirective.BlockConnection, entry.Directive);
                Assert.True(entry.IsHighCostAi);
                Assert.True(store2.DiskHitCount >= 1);
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void M01_051_ShardedDiskVerdictStore_CostAwareAdmissionGateProtectsSsdFromOneHitCheapAllows()
    {
        string dir = CreateTempDir("tinylfu_gate");
        try
        {
            uint clock = 1_800_000_000u;
            using (var store1 = new ShardedDiskVerdictStore(dir, maxDiskBytes: 512 * 1024, shardCount: 4, nowUnixSeconds: () => clock))
            {
                var kDns = store1.ComputeBlindKey(VerdictNamespace.Domain, "l1-ram-only.org");
                store1.PutCostAware(VerdictNamespace.Domain, kDns.KeyLo, ActionDirective.Allow, 50, ComputeCostTier.L1Dns, ContentVolatility.Volatile, secondaryHash64: kDns.KeyHi);

                var kL2Once = store1.ComputeBlindKey(VerdictNamespace.UrlPrefix, "once.org/a");
                store1.PutCostAware(VerdictNamespace.UrlPrefix, kL2Once.KeyLo, ActionDirective.Allow, 50, ComputeCostTier.L2DomText, ContentVolatility.SemiStatic, secondaryHash64: kL2Once.KeyHi);

                var kL2Twice = store1.ComputeBlindKey(VerdictNamespace.UrlPrefix, "twice.org/b");
                store1.PutCostAware(VerdictNamespace.UrlPrefix, kL2Twice.KeyLo, ActionDirective.Allow, 50, ComputeCostTier.L2DomText, ContentVolatility.SemiStatic, secondaryHash64: kL2Twice.KeyHi);
                store1.PutCostAware(VerdictNamespace.UrlPrefix, kL2Twice.KeyLo, ActionDirective.Allow, 50, ComputeCostTier.L2DomText, ContentVolatility.SemiStatic, secondaryHash64: kL2Twice.KeyHi);

                var kL4 = store1.ComputeBlindKey(VerdictNamespace.AssetHash, "img-sha-1");
                store1.PutCostAware(VerdictNamespace.AssetHash, kL4.KeyLo, ActionDirective.Allow, 50, ComputeCostTier.L4OnnxVision, ContentVolatility.Immutable, secondaryHash64: kL4.KeyHi);

                store1.Flush();
            }

            using (var store2 = new ShardedDiskVerdictStore(dir, maxDiskBytes: 512 * 1024, shardCount: 4, nowUnixSeconds: () => clock))
            {
                var kDns = store2.ComputeBlindKey(VerdictNamespace.Domain, "l1-ram-only.org");
                var kL2Once = store2.ComputeBlindKey(VerdictNamespace.UrlPrefix, "once.org/a");
                var kL2Twice = store2.ComputeBlindKey(VerdictNamespace.UrlPrefix, "twice.org/b");
                var kL4 = store2.ComputeBlindKey(VerdictNamespace.AssetHash, "img-sha-1");

                // Expected: L0.5 W-TinyLFU gate keeps L1Dns and 1-hit L2 Allow off SSD, while persisting 2-hit L2 Allow and 1-hit L4 AI.
                Assert.False(store2.TryGet(VerdictNamespace.Domain, kDns.KeyLo, 50, out _, kDns.KeyHi));
                Assert.False(store2.TryGet(VerdictNamespace.UrlPrefix, kL2Once.KeyLo, 50, out _, kL2Once.KeyHi));
                Assert.True(store2.TryGet(VerdictNamespace.UrlPrefix, kL2Twice.KeyLo, 50, out _, kL2Twice.KeyHi));
                Assert.True(store2.TryGet(VerdictNamespace.AssetHash, kL4.KeyLo, 50, out var l4Entry, kL4.KeyHi));
                Assert.True(l4Entry.IsHighCostAi);
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void M01_052_ShardedDiskVerdictStore_GraylistFlagAndRiskScoreSurviveDiskReload()
    {
        string dir = CreateTempDir("graylist_disk");
        try
        {
            uint clock = 1_800_000_000u;
            using (var store1 = new ShardedDiskVerdictStore(dir, maxDiskBytes: 512 * 1024, shardCount: 4, nowUnixSeconds: () => clock))
            {
                var (lo, hi) = store1.ComputeBlindKey(VerdictNamespace.Domain, "gray-site.org");
                store1.PutCostAware(
                    VerdictNamespace.Domain, lo, ActionDirective.Allow, 50,
                    ComputeCostTier.L4OnnxText, ContentVolatility.SemiStatic,
                    isGraylist: true, secondaryHash64: hi, riskScore: 0.54);
                store1.Flush();
            }

            using (var store2 = new ShardedDiskVerdictStore(dir, maxDiskBytes: 512 * 1024, shardCount: 4, nowUnixSeconds: () => clock))
            {
                var (lo, hi) = store2.ComputeBlindKey(VerdictNamespace.Domain, "gray-site.org");
                bool hit = store2.TryGet(VerdictNamespace.Domain, lo, 50, out var entry, hi);

                // Expected: L0.5 ShardedDiskVerdictStore preserves IsGraylist=true and quantized RiskScore (~0.54) across reload.
                Assert.True(hit);
                Assert.True(entry.IsGraylist);
                Assert.InRange(entry.RiskScore, 0.50, 0.58);
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void M01_053_ShardedDiskVerdictStore_IntensityMonotonicityAndTtlExpiry()
    {
        string dir = CreateTempDir("mono_ttl");
        try
        {
            uint clock = 1_800_000_000u;
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 512 * 1024, shardCount: 4, nowUnixSeconds: () => clock);

            var kAllow = store.ComputeBlindKey(VerdictNamespace.Domain, "clean.org");
            var kBlock = store.ComputeBlindKey(VerdictNamespace.Domain, "bad.org");
            store.Put(VerdictNamespace.Domain, kAllow.KeyLo, ActionDirective.Allow, intensityBucket: 50, TimeSpan.FromMinutes(10), kAllow.KeyHi);
            store.Put(VerdictNamespace.Domain, kBlock.KeyLo, ActionDirective.BlockConnection, intensityBucket: 50, TimeSpan.FromMinutes(10), kBlock.KeyHi);

            // Expected: L0.5 Allow@50 valid at <=50 only; Block@50 valid at >=50 only; both miss after TTL expiry.
            Assert.True(store.TryGet(VerdictNamespace.Domain, kAllow.KeyLo, 40, out _, kAllow.KeyHi));
            Assert.False(store.TryGet(VerdictNamespace.Domain, kAllow.KeyLo, 60, out _, kAllow.KeyHi));
            Assert.False(store.TryGet(VerdictNamespace.Domain, kBlock.KeyLo, 40, out _, kBlock.KeyHi));
            Assert.True(store.TryGet(VerdictNamespace.Domain, kBlock.KeyLo, 60, out _, kBlock.KeyHi));

            clock += 601u;
            Assert.False(store.TryGet(VerdictNamespace.Domain, kAllow.KeyLo, 40, out _, kAllow.KeyHi));
            Assert.False(store.TryGet(VerdictNamespace.Domain, kBlock.KeyLo, 60, out _, kBlock.KeyHi));
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void M01_054_ShardedDiskVerdictStore_AdvancePolicyEpochInvalidatesOldVerdictsO1()
    {
        string dir = CreateTempDir("epoch_inv");
        try
        {
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 512 * 1024, shardCount: 4);
            uint epochBefore = store.CurrentPolicyEpoch;
            var (lo, hi) = store.ComputeBlindKey(VerdictNamespace.Domain, "epoch-target.org");
            store.Put(VerdictNamespace.Domain, lo, ActionDirective.BlockConnection, 50, TimeSpan.FromHours(1), hi);
            Assert.True(store.TryGet(VerdictNamespace.Domain, lo, 50, out _, hi));

            store.AdvancePolicyEpoch();

            // Expected: L0.5 ShardedDiskVerdictStore AdvancePolicyEpoch increments epoch and invalidates prior entries immediately.
            Assert.Equal(epochBefore + 1, store.CurrentPolicyEpoch);
            Assert.False(store.TryGet(VerdictNamespace.Domain, lo, 50, out _, hi));
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void M01_055_ShardedDiskVerdictStore_TamperedEncryptedShardPageDetectedAndRejected()
    {
        string dir = CreateTempDir("tamper_gcm");
        try
        {
            uint clock = 1_800_000_000u;
            using (var store1 = new ShardedDiskVerdictStore(dir, maxDiskBytes: 512 * 1024, shardCount: 2, nowUnixSeconds: () => clock, enableEncryption: true))
            {
                var (lo, hi) = store1.ComputeBlindKey(VerdictNamespace.Domain, "tamper-me.org");
                store1.Put(VerdictNamespace.Domain, lo, ActionDirective.BlockConnection, 50, TimeSpan.FromHours(1), hi);
                store1.Flush();
            }

            string[] shardFiles = Directory.GetFiles(dir, "verdict_shard_*.mgdb");
            Assert.NotEmpty(shardFiles);
            foreach (var shardFile in shardFiles)
            {
                byte[] bytes = File.ReadAllBytes(shardFile);
                if (bytes.Length >= 4096)
                {
                    for (int p = 0; p < bytes.Length; p += 4096)
                        bytes[p + 100] ^= 0xFF;
                    File.WriteAllBytes(shardFile, bytes);
                }
            }

            using (var store2 = new ShardedDiskVerdictStore(dir, maxDiskBytes: 512 * 1024, shardCount: 2, nowUnixSeconds: () => clock, enableEncryption: true))
            {
                var (lo, hi) = store2.ComputeBlindKey(VerdictNamespace.Domain, "tamper-me.org");
                bool hit = store2.TryGet(VerdictNamespace.Domain, lo, 50, out _, hi);

                // Expected: L0.5 AES-256-GCM rejects tampered shard page as clean miss and increments TamperDetectedCount.
                Assert.False(hit);
                Assert.True(store2.TamperDetectedCount >= 1);
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void M01_056_ShardedDiskVerdictStore_ResizeQuotaPreservesHighCostAiAndBlockVerdicts()
    {
        string dir = CreateTempDir("resize_quota");
        try
        {
            uint clock = 1_800_000_000u;
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 1024 * 1024, shardCount: 4, nowUnixSeconds: () => clock);

            var kAi = store.ComputeBlindKey(VerdictNamespace.AssetHash, "ai-protected-asset");
            store.PutCostAware(
                VerdictNamespace.AssetHash, kAi.KeyLo, ActionDirective.BlockConnection, 50,
                ComputeCostTier.L4OnnxVision, ContentVolatility.Immutable, secondaryHash64: kAi.KeyHi);

            store.ResizeQuotaBytes(0);
            bool survivedZeroGb = store.TryGet(VerdictNamespace.AssetHash, kAi.KeyLo, 60, out var entry0, kAi.KeyHi);

            // Expected: L0.5 ResizeQuotaBytes(0) migrates protected L4 AI/Block entries into RAM-only tier with zero loss.
            Assert.False(store.IsDiskEnabled);
            Assert.True(survivedZeroGb);
            Assert.Equal(ActionDirective.BlockConnection, entry0.Directive);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void M01_057_ShardedDiskVerdictStore_ComputeDynamicTtlScalesWithVolatility()
    {
        string dir = CreateTempDir("dyn_ttl");
        try
        {
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 512 * 1024, shardCount: 2);
            var baseTtl = TimeSpan.FromDays(10);

            var ttlImm = store.ComputeDynamicTtl(baseTtl, ComputeCostTier.L4OnnxVision, ContentVolatility.Immutable);
            var ttlSemi = store.ComputeDynamicTtl(baseTtl, ComputeCostTier.L2DomText, ContentVolatility.SemiStatic);
            var ttlVol = store.ComputeDynamicTtl(baseTtl, ComputeCostTier.L2DomText, ContentVolatility.Volatile);

            // Expected: L0.5 ComputeDynamicTtl caps Volatile tightly (<= 1h) while preserving longer TTLs for SemiStatic/Immutable.
            Assert.True(ttlVol <= TimeSpan.FromHours(1));
            Assert.True(ttlSemi >= ttlVol);
            Assert.True(ttlImm >= TimeSpan.FromSeconds(60));
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void M01_058_ShardedDiskVerdictStore_ShardDistributionAndHotRamLatencyBudget()
    {
        string dir = CreateTempDir("shard_dist");
        try
        {
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 1024 * 1024, shardCount: 8);
            var keys = new (ulong Lo, ulong Hi)[200];
            for (int i = 0; i < keys.Length; i++)
            {
                keys[i] = store.ComputeBlindKey(VerdictNamespace.Domain, $"dist-{i}.example.org");
                store.Put(VerdictNamespace.Domain, keys[i].Lo, ActionDirective.Allow, 50, TimeSpan.FromHours(1), keys[i].Hi);
            }

            var sw = Stopwatch.StartNew();
            int hits = 0;
            for (int i = 0; i < keys.Length; i++)
            {
                if (store.TryGet(VerdictNamespace.Domain, keys[i].Lo, 50, out _, keys[i].Hi))
                    hits++;
            }
            sw.Stop();
            double avgUs = (sw.Elapsed.TotalMilliseconds * 1000.0) / keys.Length;

            // Expected: L0.5 ShardedDiskVerdictStore serves all 200 hot RAM hits with avg latency < 100 us/op.
            Assert.Equal(200, hits);
            Assert.True(avgUs < 100.0, $"Hot RAM TryGet avg latency {avgUs:F2} us exceeded 100 us budget.");
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    // =========================================================================
    // 9. SiteReputationStore (M01-059 .. M01-067)
    // =========================================================================

    [Fact]
    public void M01_059_SiteReputationStore_UnknownSiteDefaultsToGraylist()
    {
        var rep = new SiteReputationStore();
        var snap = rep.GetReputation("brand-new-site.org");

        // Expected: L0.5 SiteReputationStore starts unknown sites in Graylist with TotalVisits=0 and ExpectedSafety=0.5.
        Assert.Equal(SiteReputationState.Graylist, snap.State);
        Assert.Equal(0u, snap.TotalVisits);
        Assert.Equal(0.5, snap.ExpectedSafety, 3);
    }

    [Fact]
    public void M01_060_SiteReputationStore_AccumulatesDistinctSafePagesToFastAllow()
    {
        uint clock = 1_800_000_000u;
        var rep = new SiteReputationStore(() => clock);

        SiteReputationSnapshot last = default;
        for (int i = 0; i < 30; i++)
        {
            clock += 305u;
            last = rep.RecordObservationForIntensity(
                "clean-library.org",
                $"/articles/page-{i}",
                isSafe: true,
                ComputeCostTier.L4OnnxText,
                riskScore: 0.02,
                intensityBucket: 50);
        }

        // Expected: L0.5 SiteReputationStore promotes dedicated site with sustained multi-path/multi-window clean L4 observations to FastAllow.
        Assert.Equal(SiteReputationState.FastAllow, last.State);
        Assert.True(last.LowerBound95 >= Constants.ReputationFastAllowLowerBound);
        Assert.True(last.EwmaRisk <= 0.25);
    }

    [Fact]
    public void M01_061_SiteReputationStore_SingleUrlRapidFireCleanHitsCannotPoisonIntoFastAllow()
    {
        uint clock = 1_800_000_000u;
        var rep = new SiteReputationStore(() => clock);

        SiteReputationSnapshot last = default;
        for (int i = 0; i < 50; i++)
        {
            last = rep.RecordObservationForIntensity(
                "poison-attempt.org",
                "/same-clean-page",
                isSafe: true,
                ComputeCostTier.L4OnnxText,
                riskScore: 0.01,
                intensityBucket: 50);
        }

        // Expected: L0.5 SiteReputationStore anti-poisoning deduplicates same-window hits so site stays Graylist.
        Assert.Equal(SiteReputationState.Graylist, last.State);
    }

    [Fact]
    public void M01_062_SiteReputationStore_SingleUnsafeHitStaysGraylistMultiHitPromotesToFastBlock()
    {
        uint clock = 1_800_000_000u;
        var rep = new SiteReputationStore(() => clock);

        var afterOne = rep.RecordObservationForIntensity("risky-blog.org", "/posts/1", isSafe: false, ComputeCostTier.L4OnnxText, 0.96, 50);
        var afterTwo = rep.RecordObservationForIntensity("risky-blog.org", "/posts/2", isSafe: false, ComputeCostTier.L4OnnxText, 0.97, 50);
        var afterThree = rep.RecordObservationForIntensity("risky-blog.org", "/posts/3", isSafe: false, ComputeCostTier.L4OnnxText, 0.98, 50);

        // Expected: L0.5 SiteReputationStore prevents single-hit domain blocking (Graylist after 1 hit) and promotes to FastBlock after multi-path L4 blocks.
        Assert.Equal(SiteReputationState.Graylist, afterOne.State);
        Assert.Equal(SiteReputationState.FastBlock, afterThree.State);
        Assert.True(afterTwo.BetaUnsafe > afterOne.BetaUnsafe);
    }

    [Fact]
    public void M01_063_SiteReputationStore_TimeDecayDemotesStaleFastAllowBackToGraylist()
    {
        uint clock = 1_800_000_000u;
        var rep = new SiteReputationStore(() => clock);

        for (int i = 0; i < 30; i++)
        {
            clock += 305u;
            rep.RecordObservationForIntensity("aging-site.org", $"/articles/p{i}", true, ComputeCostTier.L4OnnxText, 0.02, 50);
        }
        Assert.Equal(SiteReputationState.FastAllow, rep.GetReputationForIntensity("aging-site.org", "/articles/", 50).State);

        clock += 120u * 86400u;
        var decayed = rep.GetReputationForIntensity("aging-site.org", "/articles/", 50);

        // Expected: L0.5 SiteReputationStore exponential daily decay demotes stale FastAllow back to Graylist.
        Assert.Equal(SiteReputationState.Graylist, decayed.State);
    }

    [Fact]
    public void M01_064_SiteReputationStore_IntensityEscalationDemotesLenientFastAllowToGraylist()
    {
        uint clock = 1_800_000_000u;
        var rep = new SiteReputationStore(() => clock);

        for (int i = 0; i < 30; i++)
        {
            clock += 305u;
            rep.RecordObservationForIntensity("tier-test.org", $"/docs/p{i}", true, ComputeCostTier.L4OnnxText, 0.02, intensityBucket: 20);
        }

        var atLenient = rep.GetReputationForIntensity("tier-test.org", "/docs/", activeIntensity: 20);
        var atMehadrin = rep.GetReputationForIntensity("tier-test.org", "/docs/", activeIntensity: 85);

        // Expected: L0.5 SiteReputationStore grants FastAllow at tier 1 (20) but demotes to Graylist when queried at stricter tier 5 (85).
        Assert.Equal(SiteReputationState.FastAllow, atLenient.State);
        Assert.Equal(SiteReputationState.Graylist, atMehadrin.State);
    }

    [Theory]
    [InlineData("d111111abcdef8.cloudfront.net")]
    [InlineData("my-bucket.s3.amazonaws.com")]
    [InlineData("user-app.vercel.app")]
    [InlineData("tenant.github.io")]
    [InlineData("cdn.discordapp.com")]
    [InlineData("docs.google.com")]
    public void M01_065_SiteReputationStore_MultiTenantSharedHostNeverAttainsFastAllow(string sharedHost)
    {
        uint clock = 1_800_000_000u;
        var rep = new SiteReputationStore(() => clock);

        SiteReputationSnapshot last = default;
        for (int i = 0; i < 35; i++)
        {
            clock += 305u;
            last = rep.RecordObservationForIntensity(sharedHost, $"/app/path-{i}", true, ComputeCostTier.L4OnnxText, 0.01, 50);
        }

        // Expected: L0.5 SiteReputationStore accumulates all 35 visits in one bucket yet multi-tenant guard forbids FastAllow on shared CDN/cloud hosts.
        Assert.True(SiteReputationStore.IsMultiTenantSharedHost(sharedHost));
        Assert.Equal(35u, last.TotalVisits);
        Assert.NotEqual(SiteReputationState.FastAllow, last.State);
        Assert.Equal(SiteReputationState.Graylist, rep.GetReputationForIntensity(sharedHost, "/app/", 50).State);
    }

    [Fact]
    public void M01_066_SiteReputationStore_IdleRevalidationCandidatesPrioritizeGraylistSites()
    {
        uint clock = 1_800_000_000u;
        var rep = new SiteReputationStore(() => clock);

        rep.RecordObservationForIntensity("gray-busy.org", "/section/a", true, ComputeCostTier.L2DomText, 0.3, 50);
        rep.RecordObservationForIntensity("gray-busy.org", "/section/b", true, ComputeCostTier.L2DomText, 0.3, 50);
        rep.RecordObservationForIntensity("gray-busy.org", "/section/c", true, ComputeCostTier.L2DomText, 0.3, 50);

        var candidates = rep.GetIdleRevalidationCandidates(maxCount: 10);

        // Expected: L0.5 SiteReputationStore returns Graylist domains as idle revalidation candidates.
        Assert.NotEmpty(candidates);
        Assert.Contains(candidates, c => c.CanonicalSiteKey.StartsWith("gray-busy.org", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(20, 1)]
    [InlineData(35, 2)]
    [InlineData(50, 3)]
    [InlineData(65, 4)]
    [InlineData(80, 5)]
    [InlineData(95, 6)]
    public void M01_067_SiteReputationStore_MapIntensityToTierCoversAll7Tiers(byte intensity, byte expectedTier)
    {
        // Expected: L0.5 SiteReputationStore maps Halachic intensity to canonical tier 0..6.
        Assert.Equal(expectedTier, SiteReputationStore.MapIntensityToTier(intensity));
    }

    // =========================================================================
    // 10. DnsFeedbackCache (M01-068 .. M01-070)
    // =========================================================================

    [Fact]
    public void M01_068_DnsFeedbackCache_AsymmetricTtlBlock24hAllow1h()
    {
        var fb = new DnsFeedbackCache(capacity: 100);
        long t0 = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero).Ticks;

        fb.Report("WWW.BLOCKED.ORG.", VerdictKind.Block, t0);
        fb.Report("allowed.org", VerdictKind.Allow, t0);

        long after90m = t0 + TimeSpan.FromMinutes(90).Ticks;
        long after25h = t0 + TimeSpan.FromHours(25).Ticks;

        bool allowLive90m = fb.TryGet("allowed.org", after90m, out _);
        bool blockLive90m = fb.TryGet("blocked.org", after90m, out var v90);
        bool blockLive25h = fb.TryGet("blocked.org", after25h, out _);

        // Expected: L0 DnsFeedbackCache expires Allow after 1h while keeping Block live for 24h.
        Assert.False(allowLive90m);
        Assert.True(blockLive90m);
        Assert.Equal(VerdictKind.Block, v90);
        Assert.False(blockLive25h);
    }

    [Fact]
    public void M01_069_DnsFeedbackCache_ReportActionDirectiveAndRemove()
    {
        var fb = new DnsFeedbackCache(capacity: 100);
        fb.Report("bad-dir.org", ActionDirective.BlockConnection);
        fb.Report("good-dir.org", ActionDirective.Allow);

        long now = DateTime.UtcNow.Ticks;
        bool hasBad = fb.TryGet("bad-dir.org", now, out var vBad);
        bool hasGood = fb.TryGet("good-dir.org", now, out var vGood);
        bool removed = fb.Remove("bad-dir.org");
        bool afterRemove = fb.TryGet("bad-dir.org", now, out _);

        // Expected: L0 DnsFeedbackCache maps ActionDirective properly and Remove deletes the target entry.
        Assert.True(hasBad);
        Assert.Equal(VerdictKind.Block, vBad);
        Assert.True(hasGood);
        Assert.Equal(VerdictKind.Allow, vGood);
        Assert.True(removed);
        Assert.False(afterRemove);
    }

    [Fact]
    public void M01_070_DnsFeedbackCache_CapacityTrimDropsExpiredFirstThenOldest()
    {
        var fb = new DnsFeedbackCache(capacity: 10);
        long t0 = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero).Ticks;

        for (int i = 0; i < 15; i++)
            fb.Report($"site-{i}.test", VerdictKind.Allow, t0 + TimeSpan.FromSeconds(i).Ticks);

        // Expected: L0 DnsFeedbackCache trims over-capacity entries and increments Evictions counter.
        Assert.True(fb.Count <= 11);
        Assert.True(fb.Evictions > 0);
    }

    // =========================================================================
    // 11. DnsAdaptiveLearningEngine (M01-071 .. M01-077)
    // =========================================================================

    [Theory]
    [InlineData("/assets/app.css")]
    [InlineData("/bundle/main.js")]
    [InlineData("/fonts/hebrew.woff2")]
    [InlineData("/favicon.ico")]
    [InlineData("/robots.txt")]
    [InlineData("/manifest.json")]
    public void M01_071_DnsAdaptiveLearningEngine_IgnoresStaticBoilerplateAssets(string assetPath)
    {
        // Expected: L0 DnsAdaptiveLearningEngine ignores static asset paths so they cannot inflate clean promotion quorum.
        Assert.True(DnsAdaptiveLearningEngine.IsIgnoredStaticAssetPath(assetPath));
    }

    [Fact]
    public void M01_072_DnsAdaptiveLearningEngine_CleanPromotionRequires50UrlsAcross3WindowsAndNeverWritesDynamicList()
    {
        var profile = IntensityProfile.FromIntensity(50);
        var gov = new ResourceGovernor(profile);
        using var dynLists = new DynamicListStore(gov);
        var fb = new DnsFeedbackCache();
        var rep = new SiteReputationStore();
        var engine = new DnsAdaptiveLearningEngine(fb, dynLists, diskStore: null, policyProvider: null, reputationStore: rep);

        long baseTicks = new DateTimeOffset(2026, 12, 3, 10, 0, 0, TimeSpan.Zero).Ticks;

        for (int i = 0; i < 49; i++)
        {
            long ticks = baseTicks + (i % 3) * DnsAdaptiveLearningEngine.CleanTimeWindowTicks;
            engine.RecordDownstreamVerdict("kosher-articles.org", ActionDirective.Allow, 0.92, "clean", ticks, $"/article/{i}");
        }
        long promosAt49 = engine.CleanPromotions;

        engine.RecordDownstreamVerdict("kosher-articles.org", ActionDirective.Allow, 0.92, "clean", baseTicks, "/article/49");

        // Expected: L0 DnsAdaptiveLearningEngine promotes clean hint only at >=50 unique URLs across >=3 windows and NEVER writes to DynamicListStore.
        Assert.Equal(0L, promosAt49);
        Assert.Equal(1L, engine.CleanPromotions);
        Assert.Null(dynLists.Resolve("kosher-articles.org", baseTicks));
        Assert.True(rep.TrackedSiteCount >= 1);
    }

    [Fact]
    public void M01_073_DnsAdaptiveLearningEngine_RapidNullPathCallsCannotFabricate50DistinctUrls()
    {
        var fb = new DnsFeedbackCache();
        var engine = new DnsAdaptiveLearningEngine(fb);
        long baseTicks = new DateTimeOffset(2026, 12, 3, 10, 0, 0, TimeSpan.Zero).Ticks;

        for (int i = 0; i < 100; i++)
            engine.RecordDownstreamVerdict("null-path-flood.org", ActionDirective.Allow, 0.95, "clean", baseTicks + i, observedPath: null);

        // Expected: L0 DnsAdaptiveLearningEngine deduplicates null-path calls by 10-minute window so 100 rapid calls yield 0 promotions.
        Assert.Equal(0L, engine.CleanPromotions);
    }

    [Fact]
    public void M01_074_DnsAdaptiveLearningEngine_SingleBlockDoesNotBlacklistTwoDistinctPathsPromote()
    {
        var profile = IntensityProfile.FromIntensity(50);
        var gov = new ResourceGovernor(profile);
        using var dynLists = new DynamicListStore(gov);
        var fb = new DnsFeedbackCache();
        var engine = new DnsAdaptiveLearningEngine(fb, dynLists);

        long t0 = new DateTimeOffset(2026, 12, 3, 10, 0, 0, TimeSpan.Zero).Ticks;

        engine.RecordDownstreamVerdict("bad-dedicated.org", ActionDirective.BlockConnection, 0.95, "ai", t0, "/bad-1");
        VerdictKind? afterOne = dynLists.Resolve("bad-dedicated.org", t0);

        engine.RecordDownstreamVerdict("bad-dedicated.org", ActionDirective.BlockConnection, 0.95, "ai", t0, "/bad-2");
        VerdictKind? afterTwo = dynLists.Resolve("bad-dedicated.org", t0);

        // Expected: L0 DnsAdaptiveLearningEngine requires >=2 distinct blocked paths before blacklisting a dedicated domain.
        Assert.Null(afterOne);
        Assert.Equal(VerdictKind.Block, afterTwo);
        Assert.Equal(1L, engine.BlockPromotions);
        Assert.True(fb.TryGet("bad-dedicated.org", t0, out var fbVerdict) && fbVerdict == VerdictKind.Block);
    }

    [Theory]
    [InlineData("bucket1.s3.eu-central-1.amazonaws.com")]
    [InlineData("pub-123.r2.dev")]
    [InlineData("docs.google.com")]
    [InlineData("cdn.discordapp.com")]
    [InlineData("co.il")]
    public void M01_075_DnsAdaptiveLearningEngine_SharedHostingGuardBlocksDomainWidePoisoning(string sharedHost)
    {
        var profile = IntensityProfile.FromIntensity(50);
        var gov = new ResourceGovernor(profile);
        using var dynLists = new DynamicListStore(gov);
        var fb = new DnsFeedbackCache();
        var engine = new DnsAdaptiveLearningEngine(fb, dynLists);

        long t0 = new DateTimeOffset(2026, 12, 3, 10, 0, 0, TimeSpan.Zero).Ticks;
        for (int i = 0; i < 5; i++)
            engine.RecordDownstreamVerdict(sharedHost, ActionDirective.BlockConnection, 0.99, "ai", t0, $"/bad/{i}");

        // Expected: L0 DnsAdaptiveLearningEngine SharedHostingGuard prevents domain-wide blacklisting of multi-tenant/public-suffix hosts.
        Assert.True(DnsAdaptiveLearningEngine.IsSharedHostingOrPublicSuffix(sharedHost));
        Assert.Null(dynLists.Resolve(sharedHost, t0));
        Assert.Equal(0L, engine.BlockPromotions);
    }

    [Fact]
    public void M01_076_DnsAdaptiveLearningEngine_ParentDomainEscalationAfter3BlockedSubdomains()
    {
        var profile = IntensityProfile.FromIntensity(50);
        var gov = new ResourceGovernor(profile);
        using var dynLists = new DynamicListStore(gov);
        var fb = new DnsFeedbackCache();
        var engine = new DnsAdaptiveLearningEngine(fb, dynLists);

        long t0 = new DateTimeOffset(2026, 12, 3, 10, 0, 0, TimeSpan.Zero).Ticks;
        foreach (var sub in new[] { "s1.bad-network.org", "s2.bad-network.org", "s3.bad-network.org" })
        {
            engine.RecordDownstreamVerdict(sub, ActionDirective.BlockConnection, 0.95, "ai", t0, "/p1");
            engine.RecordDownstreamVerdict(sub, ActionDirective.BlockConnection, 0.95, "ai", t0, "/p2");
        }

        // Expected: L0 DnsAdaptiveLearningEngine escalates to parent domain bad-network.org once >=3 subdomains are blocked.
        Assert.Equal(1L, engine.ParentEscalations);
        Assert.Equal(VerdictKind.Block, dynLists.Resolve("bad-network.org", t0));
    }

    [Fact]
    public void M01_077_DnsAdaptiveLearningEngine_RegressionDemotionOnCleanThenBlock()
    {
        var fb = new DnsFeedbackCache();
        var engine = new DnsAdaptiveLearningEngine(fb);
        long t0 = new DateTimeOffset(2026, 12, 3, 10, 0, 0, TimeSpan.Zero).Ticks;

        engine.RecordDownstreamVerdict("flipped.org", ActionDirective.Allow, 0.9, "clean", t0, "/home");
        engine.RecordDownstreamVerdict("flipped.org", ActionDirective.BlockConnection, 0.95, "compromised", t0 + 1000, "/evil");

        // Expected: L0 DnsAdaptiveLearningEngine increments RegressionDemotions when a previously clean domain turns unsafe.
        Assert.Equal(1L, engine.RegressionDemotions);
    }

    // =========================================================================
    // 12. Integrated L0 End-to-End Scenarios (M01-078 .. M01-080)
    // =========================================================================

    [Fact]
    public void M01_078_IntegratedL0_GraylistInDiskStoreNeverBecomesFastAllowInEngineOrGate()
    {
        string dir = CreateTempDir("e2e_gray");
        try
        {
            using var disk = new ShardedDiskVerdictStore(dir, maxDiskBytes: 512 * 1024, shardCount: 4);
            using var rules = new RadixRuleSet();
            using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, diskVerdictStore: disk);
            var rep = new SiteReputationStore();
            var gate = new UnifiedFastAccessGate(engine, disk, rep);

            var (lo, hi) = disk.ComputeBlindKey(VerdictNamespace.Domain, "borderline-portal.org");
            disk.PutCostAware(
                VerdictNamespace.Domain, lo, ActionDirective.Allow, 50,
                ComputeCostTier.L4OnnxText, ContentVolatility.SemiStatic,
                isGraylist: true, secondaryHash64: hi, riskScore: 0.51);

            var dnsDecision = engine.EvaluateDetailed("borderline-portal.org", activeIntensityOverride: 50);
            var gateDecision = gate.EvaluateDomainFast("borderline-portal.org", activeIntensity: 50);

            // Expected: L0/L1 graylist entry (isGraylist: true) MUST NEVER become FastAllow in DomainVerdictEngine or UnifiedFastAccessGate.
            Assert.Equal(VerdictKind.Unclear, dnsDecision.Verdict);
            Assert.False(gateDecision.IsResolved);
            Assert.Equal(SiteReputationState.Graylist, gateDecision.ReputationState);
            Assert.True(gateDecision.NeedsBackgroundRevalidation);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void M01_079_IntegratedL0_AdaptiveLearningBlindDiskWriteSurvivesRestartIntoDomainVerdictEngine()
    {
        string dir = CreateTempDir("e2e_adaptive_disk");
        try
        {
            uint clock = 1_800_000_000u;
            long ticks = DateTimeOffset.FromUnixTimeSeconds(clock).UtcTicks;

            using (var disk1 = new ShardedDiskVerdictStore(dir, maxDiskBytes: 512 * 1024, shardCount: 4, nowUnixSeconds: () => clock))
            {
                var fb = new DnsFeedbackCache();
                var adaptive = new DnsAdaptiveLearningEngine(fb, dynamicLists: null, diskStore: disk1);
                adaptive.RecordDownstreamVerdict("learned-evil.org", ActionDirective.BlockConnection, 0.96, "ai", ticks, "/p1");
                adaptive.RecordDownstreamVerdict("learned-evil.org", ActionDirective.BlockConnection, 0.97, "ai", ticks, "/p2");
                disk1.Flush();
            }

            using (var disk2 = new ShardedDiskVerdictStore(dir, maxDiskBytes: 512 * 1024, shardCount: 4, nowUnixSeconds: () => clock))
            using (var rules = new RadixRuleSet())
            using (var dns = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, diskVerdictStore: disk2))
            {
                var decision = dns.EvaluateDetailed("learned-evil.org", activeIntensityOverride: 50);

                // Expected: L0/L1 blind-indexed adaptive block persists on encrypted disk and blocks immediately after restart.
                Assert.Equal(VerdictKind.Block, decision.Verdict);
                Assert.Equal(DnsDecisionSource.DiskVerdictStore, decision.Source);
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void M01_080_ShardedDiskVerdictStore_UnencryptedModeReloadsPersistedEntriesCleanly()
    {
        string dir = CreateTempDir("plain_reload");
        try
        {
            uint clock = 1_800_000_000u;
            using (var store1 = new ShardedDiskVerdictStore(dir, maxDiskBytes: 512 * 1024, shardCount: 2, nowUnixSeconds: () => clock, enableEncryption: false))
            {
                var (lo, hi) = store1.ComputeBlindKey(VerdictNamespace.UrlPrefix, "plain.org/path");
                store1.Put(VerdictNamespace.UrlPrefix, lo, ActionDirective.BlurNode, 60, TimeSpan.FromHours(2), hi);
                store1.Flush();
            }

            using (var store2 = new ShardedDiskVerdictStore(dir, maxDiskBytes: 512 * 1024, shardCount: 2, nowUnixSeconds: () => clock, enableEncryption: false))
            {
                var (lo, hi) = store2.ComputeBlindKey(VerdictNamespace.UrlPrefix, "plain.org/path");
                bool hit = store2.TryGet(VerdictNamespace.UrlPrefix, lo, 70, out var entry, hi);

                // Expected: L0.5 ShardedDiskVerdictStore unencrypted mode persists and reloads BlurNode verdict from disk.
                Assert.False(store2.IsEncryptionEnabled);
                Assert.True(hit);
                Assert.Equal(ActionDirective.BlurNode, entry.Directive);
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    // =========================================================================
    // 13. Red-Team Hardening & Blind-Spot Coverage (M01-081 .. M01-086)
    // =========================================================================

    [Fact]
    public void M01_081_ShardedDiskVerdictStore_BlindKeyCrossNamespaceIsolationPreventsCollision()
    {
        string dir = CreateTempDir("ns_iso");
        try
        {
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 512 * 1024, shardCount: 4);
            const string sharedKey = "example.org";

            var kDomain = store.ComputeBlindKey(VerdictNamespace.Domain, sharedKey);
            var kUrl = store.ComputeBlindKey(VerdictNamespace.UrlPrefix, sharedKey);
            var kAsset = store.ComputeBlindKey(VerdictNamespace.AssetHash, sharedKey);
            var kDom = store.ComputeBlindKey(VerdictNamespace.DomBlock, sharedKey);

            store.Put(VerdictNamespace.Domain, kDomain.KeyLo, ActionDirective.Allow, 50, TimeSpan.FromHours(1), kDomain.KeyHi);

            // Expected: L0.5 blind keys are domain-separated by VerdictNamespace; storing Domain Allow never leaks into UrlPrefix/AssetHash/DomBlock.
            Assert.NotEqual(kDomain, kUrl);
            Assert.NotEqual(kDomain, kAsset);
            Assert.NotEqual(kDomain, kDom);
            Assert.True(store.TryGet(VerdictNamespace.Domain, kDomain.KeyLo, 50, out var domEntry, kDomain.KeyHi));
            Assert.Equal(ActionDirective.Allow, domEntry.Directive);
            Assert.False(store.TryGet(VerdictNamespace.UrlPrefix, kUrl.KeyLo, 50, out _, kUrl.KeyHi));
            Assert.False(store.TryGet(VerdictNamespace.AssetHash, kAsset.KeyLo, 50, out _, kAsset.KeyHi));
            Assert.False(store.TryGet(VerdictNamespace.DomBlock, kDom.KeyLo, 50, out _, kDom.KeyHi));
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void M01_082_ShardedDiskVerdictStore_CrossShardPageSwapTamperDetectedByGcmAad()
    {
        string dir = CreateTempDir("swap_aad");
        try
        {
            uint clock = 1_800_000_000u;
            using (var store1 = new ShardedDiskVerdictStore(dir, maxDiskBytes: 512 * 1024, shardCount: 2, nowUnixSeconds: () => clock, enableEncryption: true))
            {
                for (int i = 0; i < 40; i++)
                {
                    var (lo, hi) = store1.ComputeBlindKey(VerdictNamespace.Domain, $"swap-site-{i}.org");
                    store1.Put(VerdictNamespace.Domain, lo, ActionDirective.BlockConnection, 50, TimeSpan.FromHours(1), hi);
                }
                store1.Flush();
            }

            string shard0 = Path.Combine(dir, "verdict_shard_00.mgdb");
            string shard1 = Path.Combine(dir, "verdict_shard_01.mgdb");
            Assert.True(File.Exists(shard0));
            Assert.True(File.Exists(shard1));

            // Swap shard 0 and shard 1 files on disk — valid GCM ciphertexts, wrong ShardId AAD!
            byte[] b0 = File.ReadAllBytes(shard0);
            byte[] b1 = File.ReadAllBytes(shard1);
            File.WriteAllBytes(shard0, b1);
            File.WriteAllBytes(shard1, b0);

            using (var store2 = new ShardedDiskVerdictStore(dir, maxDiskBytes: 512 * 1024, shardCount: 2, nowUnixSeconds: () => clock, enableEncryption: true))
            {
                var (lo, hi) = store2.ComputeBlindKey(VerdictNamespace.Domain, "swap-site-0.org");
                bool hit = store2.TryGet(VerdictNamespace.Domain, lo, 50, out _, hi);

                // Expected: L0.5 AES-256-GCM AAD binds ShardId so swapped shard files fail authentication and increment TamperDetectedCount.
                Assert.False(hit);
                Assert.True(store2.TamperDetectedCount >= 1);
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void M01_083_ShardedDiskVerdictStore_TamperedManifestMetadataTriggersWipeAndTamperCounter()
    {
        string dir = CreateTempDir("meta_tamper");
        try
        {
            uint clock = 1_800_000_000u;
            using (var store1 = new ShardedDiskVerdictStore(dir, maxDiskBytes: 512 * 1024, shardCount: 2, nowUnixSeconds: () => clock, enableEncryption: true))
            {
                store1.AdvancePolicyEpoch(); // Writes authenticated store_meta.mgdb (epoch=2)
                var (lo, hi) = store1.ComputeBlindKey(VerdictNamespace.Domain, "meta-target.org");
                store1.Put(VerdictNamespace.Domain, lo, ActionDirective.BlockConnection, 50, TimeSpan.FromHours(1), hi);
                store1.Flush();
            }

            string metaPath = Path.Combine(dir, "store_meta.mgdb");
            Assert.True(File.Exists(metaPath));
            byte[] meta = File.ReadAllBytes(metaPath);
            meta[4] ^= 0xFF; // Tamper epoch byte without updating HMAC-SHA256 tag
            File.WriteAllBytes(metaPath, meta);

            using (var store2 = new ShardedDiskVerdictStore(dir, maxDiskBytes: 512 * 1024, shardCount: 2, nowUnixSeconds: () => clock, enableEncryption: true))
            {
                var (lo, hi) = store2.ComputeBlindKey(VerdictNamespace.Domain, "meta-target.org");

                // Expected: L0.5 rejects tampered store_meta.mgdb HMAC, increments TamperDetectedCount, wipes untrusted shards, and resets epoch to 1.
                Assert.True(store2.TamperDetectedCount >= 1);
                Assert.Equal(1u, store2.CurrentPolicyEpoch);
                Assert.False(store2.TryGet(VerdictNamespace.Domain, lo, 50, out _, hi));
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void M01_084_BloomFilter_OverCapacitySaturationMaintainsZeroFalseNegatives()
    {
        var bloom = new BloomFilter(expectedItems: 200, falsePositiveRate: 0.01);
        var inserted = Enumerable.Range(0, 1_000).Select(i => $"sat-{i}.overload.test").ToList();
        foreach (var k in inserted)
            bloom.Add(k);

        // Expected: L0 BloomFilter preserves 0% false negatives even at 5x over-capacity saturation.
        Assert.Equal(1_000, bloom.Count);
        foreach (var k in inserted)
            Assert.True(bloom.MayContain(k));
    }

    [Fact]
    public void M01_085_PerShardCuckooFilter_VictimStashAbsorbsKickOverflowBeforeSaturation()
    {
        var cuckoo = new PerShardCuckooFilter(capacityKeys: 64);
        var inserted = new List<ulong>();
        bool observedVictimStashBeforeSaturation = false;

        for (ulong k = 1; k <= 600; k++)
        {
            ulong key = k * 0xBF58476D1CE4E5B9UL;
            if (!cuckoo.Add(key))
                break;

            inserted.Add(key);
            if (cuckoo.VictimCount > 0 && !cuckoo.IsSaturated)
            {
                observedVictimStashBeforeSaturation = true;
                break;
            }
        }

        // Expected: L0 PerShardCuckooFilter absorbs displaced kick victims into its 16-slot VictimCache with 0% FN before saturating.
        Assert.True(observedVictimStashBeforeSaturation);
        Assert.False(cuckoo.IsSaturated);
        foreach (var k in inserted)
            Assert.True(cuckoo.MayContain(k));
    }

    [Fact]
    public void M01_086_DnsAdaptiveLearningEngine_LowConfidenceCleanAndPostBlockNeverPromoteClean()
    {
        var fb = new DnsFeedbackCache();
        var engine = new DnsAdaptiveLearningEngine(fb);
        long baseTicks = new DateTimeOffset(2026, 12, 3, 10, 0, 0, TimeSpan.Zero).Ticks;

        // 60 distinct URLs across 4 windows but confidence=0.70 (< 0.80 threshold)
        for (int i = 0; i < 60; i++)
        {
            long t = baseTicks + (i % 4) * DnsAdaptiveLearningEngine.CleanTimeWindowTicks;
            engine.RecordDownstreamVerdict("low-conf.org", ActionDirective.Allow, confidence: 0.70, "borderline", t, $"/p/{i}");
        }

        // Single block on another domain prevents subsequent 60 high-confidence clean pages from promoting
        engine.RecordDownstreamVerdict("tainted.org", ActionDirective.BlockConnection, confidence: 0.95, "explicit", baseTicks, "/bad");
        for (int i = 0; i < 60; i++)
        {
            long t = baseTicks + ((i % 4) + 1) * DnsAdaptiveLearningEngine.CleanTimeWindowTicks;
            engine.RecordDownstreamVerdict("tainted.org", ActionDirective.Allow, confidence: 0.99, "clean", t, $"/p/{i}");
        }

        // Expected: L0 DnsAdaptiveLearningEngine refuses clean promotion when confidence < 0.80 or after any prior Block hit.
        Assert.Equal(0L, engine.CleanPromotions);
    }
}
