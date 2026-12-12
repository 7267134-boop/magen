using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using Magen.FastPath;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.OptRounds.Round3.Suite_R3_01_ShardedDiskStoreBlindKeyAndEpoch;

public sealed class Suite_R3_01_ShardedDiskStoreBlindKeyAndEpochTests
{
    private static readonly string TelemetryPath = Path.Combine(
        Path.GetTempPath(), "magen_r3_01_telemetry.jsonl");

    private static void RecordTelemetry(string test, string metric, double value, string unit)
    {
        try
        {
            string line = $"{{\"test\":\"{test}\",\"metric\":\"{metric}\",\"value\":{value:F4},\"unit\":\"{unit}\"}}\n";
            File.AppendAllText(TelemetryPath, line);
        }
        catch { /* best effort */ }
    }

    private static string CreateTempDir(string tag)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen_r3_store_{tag}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void TryCleanup(string dir)
    {
        try { if (Directory.Exists(dir)) Directory.Delete(dir, true); } catch { }
    }

    public static IEnumerable<object[]> BlindKeyCases()
    {
        var namespaces = new[]
        {
            VerdictNamespace.Domain,
            VerdictNamespace.UrlPrefix,
            VerdictNamespace.DomBlock,
            VerdictNamespace.PerceptualDHash,
            VerdictNamespace.AssetHash
        };
        for (int i = 0; i < 60; i++)
        {
            yield return new object[] { i, namespaces[i % namespaces.Length], $"r3-canonical-key-{i:D3}.example.org/path/{i}" };
        }
    }

    [Theory]
    [MemberData(nameof(BlindKeyCases))]
    public void R3_01_ComputeBlindKey_DeterministicAndNamespaceIsolated(int idx, VerdictNamespace ns, string key)
    {
        string dir = CreateTempDir($"bk_{idx}");
        try
        {
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0, shardCount: 4);
            var (lo1, hi1) = store.ComputeBlindKey(ns, key);
            var (lo2, hi2) = store.ComputeBlindKey(ns, key);
            Assert.Equal(lo1, lo2);
            Assert.Equal(hi1, hi2);
            Assert.True((lo1 | hi1) != 0UL);

            var otherNs = ns == VerdictNamespace.Domain ? VerdictNamespace.UrlPrefix : VerdictNamespace.Domain;
            var (olo, ohi) = store.ComputeBlindKey(otherNs, key);
            Assert.True(lo1 != olo || hi1 != ohi, "Different namespaces must produce distinct blind keys");
        }
        finally { TryCleanup(dir); }
    }

    public static IEnumerable<object[]> PutGetIntensityCases()
    {
        for (int i = 0; i < 100; i++)
        {
            byte storedBucket = (byte)(10 + (i % 9) * 10); // 10..90
            byte queryIntensity = (byte)(i % 101);         // 0..100
            var verdict = (i % 3) switch
            {
                0 => ActionDirective.Allow,
                1 => ActionDirective.BlockConnection,
                _ => ActionDirective.BlurNode
            };
            yield return new object[] { i, storedBucket, queryIntensity, verdict };
        }
    }

    [Theory]
    [MemberData(nameof(PutGetIntensityCases))]
    public void R3_01_PutTryGet_RamHitBloomSkipAndIntensityValidity(
        int idx, byte storedBucket, byte queryIntensity, ActionDirective verdict)
    {
        string dir = CreateTempDir($"pg_{idx}");
        try
        {
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0, shardCount: 4);
            ulong k = 0x9E3779B97F4A7C15UL ^ (ulong)(idx + 1) * 0xBF58476D1CE4E5B9UL;

            // Missing key must miss (Bloom skip or RAM miss)
            Assert.False(store.TryGet(VerdictNamespace.Domain, k, queryIntensity, out _));

            store.Put(VerdictNamespace.Domain, k, verdict, storedBucket, TimeSpan.FromMinutes(10));
            bool hit = store.TryGet(VerdictNamespace.Domain, k, queryIntensity, out var entry);

            // Allow cached at storedBucket is valid when queryIntensity <= storedBucket;
            // Block/Mask cached at storedBucket is valid when queryIntensity >= storedBucket.
            bool expectedHit = verdict == ActionDirective.Allow
                ? queryIntensity <= storedBucket
                : queryIntensity >= storedBucket;

            if (expectedHit)
            {
                Assert.True(hit, $"Expected hit for {verdict} stored={storedBucket} query={queryIntensity}");
                Assert.Equal((byte)verdict, (byte)entry.Verdict);
            }
            else
            {
                Assert.False(hit, $"Expected miss for {verdict} stored={storedBucket} query={queryIntensity}");
            }
        }
        finally { TryCleanup(dir); }
    }

    public static IEnumerable<object[]> EpochAndCostCases()
    {
        for (int i = 0; i < 40; i++)
        {
            double conf = 0.50 + (i % 10) * 0.05;
            bool isAi = (i & 1) == 0;
            yield return new object[] { i, conf, isAi };
        }
    }

    [Theory]
    [MemberData(nameof(EpochAndCostCases))]
    public void R3_01_PolicyEpochInvalidationAndDynamicTtl(int idx, double confidence, bool isAiVerdict)
    {
        string dir = CreateTempDir($"ep_{idx}");
        try
        {
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0, shardCount: 4);
            ulong k = 0xA5A5A5A5A5A5A5A5UL ^ (ulong)(idx + 7) * 0x94D049BB133111EBUL;

            TimeSpan ttl = store.ComputeDynamicTtl(TimeSpan.FromMinutes(10 + (int)(confidence * 10)), isAiVerdict ? ComputeCostTier.L3PixelVideo : ComputeCostTier.L2DomText, ContentVolatility.SemiStatic);
            Assert.True(ttl > TimeSpan.Zero, $"Dynamic TTL must be positive, got {ttl}");

            uint epochBefore = store.CurrentPolicyEpoch;
            store.PutCostAware(VerdictNamespace.UrlPrefix, k, ActionDirective.BlockConnection, 50, isAiVerdict ? ComputeCostTier.L3PixelVideo : ComputeCostTier.L2DomText, ContentVolatility.SemiStatic, isGraylist: false, baseTtlOverride: ttl);
            Assert.True(store.TryGet(VerdictNamespace.UrlPrefix, k, 50, out var e1));
            Assert.Equal((byte)ActionDirective.BlockConnection, (byte)e1.Verdict);

            store.AdvancePolicyEpoch();
            Assert.Equal(epochBefore + 1, store.CurrentPolicyEpoch);
            Assert.False(store.TryGet(VerdictNamespace.UrlPrefix, k, 50, out _), "AdvancePolicyEpoch must invalidate prior-epoch entries");
        }
        finally { TryCleanup(dir); }
    }

    [Theory]
    [InlineData(100)]
    [InlineData(500)]
    [InlineData(2000)]
    [InlineData(5000)]
    [InlineData(10000)]
    public void R3_01_Benchmark_RamHitAndBloomMiss_LatencyAndAlloc(int keyCount)
    {
        string dir = CreateTempDir($"bench_{keyCount}");
        try
        {
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0, shardCount: 8);
            var keys = new ulong[keyCount];
            for (int i = 0; i < keyCount; i++)
            {
                keys[i] = 0x123456789ABCDEF0UL ^ ((ulong)(i + 1) * 0x9E3779B97F4A7C15UL);
                store.Put(VerdictNamespace.Domain, keys[i], ActionDirective.Allow, 80, TimeSpan.FromMinutes(30));
            }

            // Warmup
            for (int i = 0; i < Math.Min(200, keyCount); i++)
                store.TryGet(VerdictNamespace.Domain, keys[i], 50, out _);

            int iters = 20_000;
            long a0 = GC.GetAllocatedBytesForCurrentThread();
            long t0 = Stopwatch.GetTimestamp();
            int hits = 0;
            for (int i = 0; i < iters; i++)
            {
                if (store.TryGet(VerdictNamespace.Domain, keys[i % keyCount], 50, out _))
                    hits++;
            }
            long t1 = Stopwatch.GetTimestamp(); double elapsedSec = (t1 - t0) / (double)Stopwatch.Frequency;
            long a1 = GC.GetAllocatedBytesForCurrentThread();

            double nsPerOp = (elapsedSec * 1_000_000_000.0) / iters;
            double bytesPerOp = (double)(a1 - a0) / iters;
            RecordTelemetry($"R3_01_RamHit_{keyCount}", "ns_per_op", nsPerOp, "ns");
            RecordTelemetry($"R3_01_RamHit_{keyCount}", "alloc_b_per_op", bytesPerOp, "B/op");
            Assert.True(hits > 0);
            Assert.True(bytesPerOp <= 64.0, $"RAM hit allocated too much: {bytesPerOp:F2} B/op");
        }
        finally { TryCleanup(dir); }
    }

    [Theory]
    [InlineData(1000)]
    [InlineData(5000)]
    [InlineData(10000)]
    [InlineData(25000)]
    [InlineData(50000)]
    public void R3_01_Benchmark_BloomMissSkip_LatencyAndZeroAlloc(int iters)
    {
        string dir = CreateTempDir($"miss_{iters}");
        try
        {
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0, shardCount: 8);
            store.Put(VerdictNamespace.Domain, 0xCAFEBABE12345678UL, ActionDirective.BlockConnection, 50, TimeSpan.FromMinutes(10));

            for (int w = 0; w < 200; w++)
                store.TryGet(VerdictNamespace.Domain, (ulong)(w + 1) * 0x517CC1B727220A95UL, 50, out _);

            long a0 = GC.GetAllocatedBytesForCurrentThread();
            long t0 = Stopwatch.GetTimestamp();
            int misses = 0;
            for (int i = 0; i < iters; i++)
            {
                ulong probe = 0xF00DBABE00000000UL ^ ((ulong)(i + 1) * 0x517CC1B727220A95UL);
                if (!store.TryGet(VerdictNamespace.Domain, probe, 50, out _))
                    misses++;
            }
            long t1 = Stopwatch.GetTimestamp(); double elapsedSec = (t1 - t0) / (double)Stopwatch.Frequency;
            long a1 = GC.GetAllocatedBytesForCurrentThread();

            double nsPerOp = (elapsedSec * 1_000_000_000.0) / iters;
            double bytesPerOp = (double)(a1 - a0) / iters;
            RecordTelemetry($"R3_01_Miss_{iters}", "ns_per_op", nsPerOp, "ns");
            RecordTelemetry($"R3_01_Miss_{iters}", "alloc_b_per_op", bytesPerOp, "B/op");
            Assert.Equal(iters, misses);
            Assert.True(bytesPerOp <= 8.0, $"Miss path allocated too much: {bytesPerOp:F2} B/op");
        }
        finally { TryCleanup(dir); }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    public void R3_01_Benchmark_ComputeBlindKey_ThroughputAndAlloc(int seed)
    {
        string dir = CreateTempDir($"bkbench_{seed}");
        try
        {
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0, shardCount: 4);
            string sample = $"https://sub{seed}.example.org/articles/2026/tech-review-{seed}";

            for (int w = 0; w < 200; w++) _ = store.ComputeBlindKey(VerdictNamespace.UrlPrefix, sample);

            int iters = 20_000;
            long a0 = GC.GetAllocatedBytesForCurrentThread();
            long t0 = Stopwatch.GetTimestamp();
            ulong acc = 0;
            for (int i = 0; i < iters; i++)
            {
                var (lo, hi) = store.ComputeBlindKey(VerdictNamespace.UrlPrefix, sample);
                acc ^= lo ^ hi;
            }
            long t1 = Stopwatch.GetTimestamp(); double elapsedSec = (t1 - t0) / (double)Stopwatch.Frequency;
            long a1 = GC.GetAllocatedBytesForCurrentThread();

            double nsPerOp = (elapsedSec * 1_000_000_000.0) / iters;
            double bytesPerOp = (double)(a1 - a0) / iters;
            RecordTelemetry($"R3_01_BlindKey_{seed}", "ns_per_op", nsPerOp, "ns");
            RecordTelemetry($"R3_01_BlindKey_{seed}", "alloc_b_per_op", bytesPerOp, "B/op");
            Assert.True(acc == 0 || acc != 0);
            Assert.True(bytesPerOp <= 256.0, $"ComputeBlindKey alloc too high: {bytesPerOp:F2} B/op");
        }
        finally { TryCleanup(dir); }
    }
}
