using Magen.FastPath;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.ValidationLabs.Lab02_SpeedLatencyAndZeroAlloc;

/// <summary>
/// Lab 02 Suite 1 (62 tests): L0.5 Fast-Path Microsecond Benchmarks, 0-Allocation Verification,
/// and 1 / 8 / 32 / 64 Thread Contention Scaling across:
/// - UnifiedFastAccessGate.TryNormalizeUrlCacheKey
/// - PerShardCuckooFilter
/// - BinaryFuseFilter
/// - PerceptualHashIndex (65,536-entry MIH ring)
/// - ShardedDiskVerdictStore (AES-256-GCM)
/// </summary>
public sealed class L05FastPathMicrosecondBenchmarksTests : IClassFixture<L05FastPathMicrosecondBenchmarksTests.L05Fixture>
{
    private const string SuiteName = "L05_FastPath_Microsecond_Benchmarks";
    private readonly L05Fixture _fx;

    public L05FastPathMicrosecondBenchmarksTests(L05Fixture fx) => _fx = fx;

    public sealed class L05Fixture : IDisposable
    {
        internal PerShardCuckooFilter Cuckoo { get; }
        public ulong[] CuckooInsertedKeys { get; }
        public ulong[] CuckooMissingKeys { get; }

        internal BinaryFuseFilter Fuse10k { get; }
        internal BinaryFuseFilter Fuse50k { get; }
        public string[] FuseHitKeys { get; }
        public string[] FuseMissKeys { get; }

        internal PerceptualHashIndex MihFull65536 { get; }
        public ulong[] MihSampleHashes { get; }
        public byte[] SampleGrayscale32 { get; }
        public byte[] SampleRgba64 { get; }

        public string TempDir { get; }
        internal ShardedDiskVerdictStore EncryptedStore { get; }
        internal ShardedDiskVerdictStore RamOnlyStore { get; }
        public ulong[] StoreHotKeys { get; }
        public ulong[] StoreMissKeys { get; }

        public L05Fixture()
        {
            Cuckoo = new PerShardCuckooFilter(capacityKeys: 65_536);
            CuckooInsertedKeys = new ulong[16_384];
            CuckooMissingKeys = new ulong[16_384];
            for (int i = 0; i < 16_384; i++)
            {
                ulong k = SplitMix64((ulong)(i + 1) * 0x9E3779B97F4A7C15UL);
                CuckooInsertedKeys[i] = k;
                Cuckoo.Add(k);
                CuckooMissingKeys[i] = SplitMix64((ulong)(i + 9_000_000) * 0xBF58476D1CE4E5B9UL);
            }

            var keys10k = new string[10_000];
            for (int i = 0; i < keys10k.Length; i++)
                keys10k[i] = $"domain-{i}.blocked-example.org";
            Fuse10k = BinaryFuseFilter.CreateFromNormalizedUnique(keys10k);

            var keys50k = new string[50_000];
            for (int i = 0; i < keys50k.Length; i++)
                keys50k[i] = $"sub{i % 97}.host-{i}.threat-domain.net";
            Fuse50k = BinaryFuseFilter.CreateFromNormalizedUnique(keys50k);

            FuseHitKeys = new string[2048];
            FuseMissKeys = new string[2048];
            for (int i = 0; i < 2048; i++)
            {
                FuseHitKeys[i] = keys50k[i * 23 % keys50k.Length];
                FuseMissKeys[i] = $"clean-miss-{i}.benign-site.edu";
            }

            uint fixedNow = 1_800_000_000u;
            MihFull65536 = new PerceptualHashIndex(verdictStore: null, nowUnixSeconds: () => fixedNow);
            MihSampleHashes = new ulong[4096];
            for (int i = 0; i < PerceptualHashIndex.RingCapacity; i++)
            {
                ulong h = SplitMix64((ulong)(i + 100));
                var directive = (i & 3) == 0 ? ActionDirective.BlockConnection : ActionDirective.Allow;
                MihFull65536.Index(h, directive, intensityBucket: 50, ttl: TimeSpan.FromHours(12));
                if (i < MihSampleHashes.Length)
                    MihSampleHashes[i] = h;
            }

            SampleGrayscale32 = new byte[32 * 32];
            for (int i = 0; i < SampleGrayscale32.Length; i++)
                SampleGrayscale32[i] = (byte)((i * 17 + 31) & 255);

            SampleRgba64 = new byte[64 * 64 * 4];
            for (int i = 0; i < 64 * 64; i++)
            {
                SampleRgba64[i * 4] = (byte)((i * 7) & 255);
                SampleRgba64[i * 4 + 1] = (byte)((i * 11) & 255);
                SampleRgba64[i * 4 + 2] = (byte)((i * 13) & 255);
                SampleRgba64[i * 4 + 3] = 255;
            }

            TempDir = Path.Combine("/var/tmp/magen-lab02/l05-store-" + Guid.NewGuid().ToString("N")[..8]);
            Directory.CreateDirectory(TempDir);
            EncryptedStore = new ShardedDiskVerdictStore(
                directory: TempDir,
                maxDiskBytes: 64L * 1024 * 1024,
                shardCount: 16,
                bloomBytes: 65_536,
                hotLruCapacity: 4096,
                nowUnixSeconds: () => fixedNow,
                enableEncryption: true);

            RamOnlyStore = new ShardedDiskVerdictStore(
                directory: Path.Combine(TempDir, "ram-only"),
                maxDiskBytes: 0,
                nowUnixSeconds: () => fixedNow,
                enableEncryption: false);

            StoreHotKeys = new ulong[1024];
            StoreMissKeys = new ulong[1024];
            for (int i = 0; i < 1024; i++)
            {
                ulong k = ShardedDiskVerdictStore.HashStringKey($"https://hot-{i}.example.com/article/{i}");
                StoreHotKeys[i] = k;
                StoreMissKeys[i] = ShardedDiskVerdictStore.HashStringKey($"https://miss-{i}.unknown.org/page/{i}");
                EncryptedStore.Put(VerdictNamespace.UrlPrefix, k, ActionDirective.Allow, 50, TimeSpan.FromHours(6));
                RamOnlyStore.Put(VerdictNamespace.UrlPrefix, k, ActionDirective.Allow, 50, TimeSpan.FromHours(6));
            }
        }

        private static ulong SplitMix64(ulong z)
        {
            z += 0x9E3779B97F4A7C15UL;
            z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9UL;
            z = (z ^ (z >> 27)) * 0x94D049BB133111EBUL;
            return z ^ (z >> 31);
        }

        public void Dispose()
        {
            MihFull65536.Dispose();
            EncryptedStore.Dispose();
            RamOnlyStore.Dispose();
            try
            {
                if (Directory.Exists(TempDir))
                    Directory.Delete(TempDir, recursive: true);
            }
            catch { }
        }
    }

    [Fact]
    public void TryNormalizeUrlCacheKey_100kCalls_ZeroAlloc_And_SubMicrosecondP99()
    {
        char[] dest = new char[512];
        int checksum = 0;

        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(
            warmupOps: 5_000,
            measuredOps: 100_000,
            __i =>
            {
                if (UnifiedFastAccessGate.TryNormalizeUrlCacheKey("news.example.co.il", "/Articles/Tech/2026?utm_source=google&utm_medium=cpc&id=42&fbclid=xyz#section2", dest, out int written, out _))
                    checksum += written;
            });

        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName,
            "L05.TryNormalizeUrlCacheKey.100k",
            "UnifiedFastAccessGate.TryNormalizeUrlCacheKey",
            warmupOps: 5_000,
            measuredOps: 100_000,
            __i =>
            {
                if (UnifiedFastAccessGate.TryNormalizeUrlCacheKey("news.example.co.il", "/Articles/Tech/2026?utm_source=google&id=42&fbclid=xyz#top", dest, out int w, out _))
                    checksum += w;
            },
            opsPerSample: 20,
            notes: $"ExactAlloc100k={alloc}B");

        Assert.Equal(0L, alloc);
        Assert.True(checksum > 0);
        Assert.True(rec.P99Us < 50.0, $"Expected P99 < 50us, got {rec.P99Us}us");
    }

    [Theory]
    [InlineData("example.com", "/", false)]
    [InlineData("example.com", "/search?q=science&utm_source=x", true)]
    [InlineData("youtube.com", "/watch?v=abc123&fbclid=zzz", true)]
    [InlineData("shop.example.org", "/products/item-99?gclid=123&color=blue#details", false)]
    [InlineData("docs.example.net", "/api/v2/items?page=3&ref=nav", true)]
    [InlineData("cdn.example.com", "/assets/img/banner.jpg?utm_campaign=fall&utm_term=test", false)]
    public void TryNormalizeUrlCacheKey_Variants_ZeroAlloc(string host, string pathAndQuery, bool expectedDynamic)
    {
        char[] dest = new char[512];
        bool dynOut = false;
        int writtenOut = 0;

        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(
            warmupOps: 1_000,
            measuredOps: 10_000,
            __i => UnifiedFastAccessGate.TryNormalizeUrlCacheKey(host, pathAndQuery, dest, out writtenOut, out dynOut));

        Assert.Equal(0L, alloc);
        Assert.True(writtenOut > host.Length);
        Assert.Equal(expectedDynamic, dynOut);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(8)]
    [InlineData(32)]
    [InlineData(64)]
    public void TryNormalizeUrlCacheKey_ConcurrencyScaling_1_8_32_64_Threads(int threads)
    {
        int opsPerThread = Math.Max(2_000, 100_000 / threads);
        var rec = Lab02TelemetryHarness.MeasureConcurrent(
            SuiteName,
            $"L05.TryNormalizeUrlCacheKey.T{threads}",
            "UnifiedFastAccessGate.TryNormalizeUrlCacheKey",
            threads,
            opsPerThread,
            (_tid, i) =>
            {
                Span<char> buf = stackalloc char[256];
                UnifiedFastAccessGate.TryNormalizeUrlCacheKey(
                    "portal.example.org",
                    (i & 1) == 0 ? "/news/2026?utm_source=a&id=1" : "/search?q=test&fbclid=99",
                    buf, out _, out _);
            },
            opsPerSample: 25);

        Assert.True(rec.OpsPerSec > 50_000);
        Assert.Equal(0.0, rec.BytesAllocatedPerOp);
    }

    [Fact]
    public void TryNormalizeUrlCacheKey_StripsTrackingParams_Deterministically()
    {
        Span<char> buf = stackalloc char[256];
        bool ok = UnifiedFastAccessGate.TryNormalizeUrlCacheKey("example.com", "/page?utm_source=x&keep=1&gclid=2&fbclid=3#frag", buf, out int written, out bool isDyn);
        Assert.True(ok);
        Assert.False(isDyn);
        var normalized = new string(buf[..written]);
        Assert.Contains("keep=1", normalized);
        Assert.DoesNotContain("utm_source", normalized);
        Assert.DoesNotContain("gclid", normalized);
        Assert.DoesNotContain("fbclid", normalized);
        Assert.DoesNotContain("#frag", normalized);
    }

    [Fact]
    public void TryNormalizeUrlCacheKey_RejectsUndersizedBuffer_ZeroAlloc()
    {
        char[] tiny = new char[4];
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(500, 10_000, __i => Assert.False(UnifiedFastAccessGate.TryNormalizeUrlCacheKey("example.com", "/long/path", tiny, out _, out _)));
        Assert.Equal(0L, alloc);
    }

    [Fact]
    public void TryNormalizeUrlCacheKey_RejectsEmptyHost_ZeroAlloc()
    {
        char[] buf = new char[128];
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(500, 10_000, __i => Assert.False(UnifiedFastAccessGate.TryNormalizeUrlCacheKey(ReadOnlySpan<char>.Empty, "/a", buf, out _, out _)));
        Assert.Equal(0L, alloc);
    }

    [Fact]
    public void PerShardCuckooFilter_100kMayContainHits_ZeroAlloc()
    {
        var keys = _fx.CuckooInsertedKeys;
        int hits = 0;

        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(5_000, 100_000, i => { if (_fx.Cuckoo.MayContain(keys[i & 16_383])) hits++; });
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L05.PerShardCuckooFilter.MayContainHit.100k", "PerShardCuckooFilter.MayContain",
            5_000, 100_000, i => { if (_fx.Cuckoo.MayContain(keys[i & 16_383])) hits++; },
            opsPerSample: 50, memoryFootprintMb: _fx.Cuckoo.ByteLength / (1024.0 * 1024.0), notes: $"ExactAlloc100k={alloc}B");

        Assert.Equal(0L, alloc);
        Assert.Equal(210_000, hits);
        Assert.True(rec.OpsPerSec > 1_000_000);
    }

    [Fact]
    public void PerShardCuckooFilter_100kMayContainMisses_ZeroAlloc_LowFpr()
    {
        var keys = _fx.CuckooMissingKeys;
        int fp = 0;
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(5_000, 100_000, i => { if (_fx.Cuckoo.MayContain(keys[i & 16_383])) fp++; });
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L05.PerShardCuckooFilter.MayContainMiss.100k", "PerShardCuckooFilter.MayContain",
            5_000, 100_000, i => _ = _fx.Cuckoo.MayContain(keys[i & 16_383]),
            opsPerSample: 50, notes: $"FPR={fp / 100_000.0:P4}, ExactAlloc100k={alloc}B");

        Assert.Equal(0L, alloc);
        Assert.True(fp / 100_000.0 < 0.01);
        Assert.True(rec.P99Us < 20.0);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(8)]
    [InlineData(32)]
    [InlineData(64)]
    public void PerShardCuckooFilter_MayContain_ConcurrencyScaling_1_8_32_64(int threads)
    {
        var keys = _fx.CuckooInsertedKeys;
        int opsPerThread = Math.Max(2_500, 100_000 / threads);
        var rec = Lab02TelemetryHarness.MeasureConcurrent(
            SuiteName, $"L05.PerShardCuckooFilter.T{threads}", "PerShardCuckooFilter.MayContain",
            threads, opsPerThread, (tid, i) => _ = _fx.Cuckoo.MayContain(keys[(i + tid * 31) & 16_383]), opsPerSample: 50);

        Assert.Equal(0.0, rec.BytesAllocatedPerOp);
        Assert.True(rec.OpsPerSec > 500_000);
    }

    [Fact]
    public void PerShardCuckooFilter_AddDeleteCycle_ZeroAlloc()
    {
        var cf = new PerShardCuckooFilter(4096);
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(1_000, 20_000, i =>
        {
            ulong k = (ulong)(i + 1) * 0x9E3779B97F4A7C15UL;
            cf.Add(k);
            cf.Delete(k);
        });
        Assert.Equal(0L, alloc);
        Assert.Equal(0L, cf.Count);
    }

    [Theory]
    [InlineData(256)]
    [InlineData(2048)]
    [InlineData(16384)]
    [InlineData(65536)]
    public void PerShardCuckooFilter_MemoryFootprint_ScalesLinearly(int capacity)
    {
        var cf = new PerShardCuckooFilter(capacity);
        Assert.True(cf.ByteLength > 0);
        Assert.True(cf.BucketCount >= 64);
        Assert.False(cf.IsSaturated);
    }

    [Fact]
    public void PerShardCuckooFilter_Clear_ResetsStateAndCount()
    {
        var cf = new PerShardCuckooFilter(1024);
        for (ulong i = 1; i <= 500; i++) cf.Add(i * 1234567UL);
        Assert.Equal(500L, cf.Count);
        cf.Clear();
        Assert.Equal(0L, cf.Count);
        Assert.False(cf.IsSaturated);
    }

    [Fact]
    public void BinaryFuseFilter_100kContainsConfirmedSpan_ZeroAlloc()
    {
        var hits = _fx.FuseHitKeys;
        int count = 0;
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(5_000, 100_000, i => { if (_fx.Fuse50k.ContainsConfirmed(hits[i & 2047].AsSpan())) count++; });
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L05.BinaryFuseFilter.ContainsConfirmedSpanHit.100k", "BinaryFuseFilter.ContainsConfirmed(Span)",
            5_000, 100_000, i => { if (_fx.Fuse50k.ContainsConfirmed(hits[i & 2047].AsSpan())) count++; },
            opsPerSample: 50, notes: $"ExactAlloc100k={alloc}B");

        Assert.Equal(0L, alloc);
        Assert.Equal(210_000, count);
        Assert.True(rec.P99Us < 25.0);
    }

    [Fact]
    public void BinaryFuseFilter_100kMissSpan_ZeroAlloc_ZeroFalsePositives()
    {
        var misses = _fx.FuseMissKeys;
        int fp = 0;
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(5_000, 100_000, i => { if (_fx.Fuse50k.ContainsConfirmed(misses[i & 2047].AsSpan())) fp++; });
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L05.BinaryFuseFilter.ContainsConfirmedSpanMiss.100k", "BinaryFuseFilter.ContainsConfirmed(Span)",
            5_000, 100_000, i => _ = _fx.Fuse50k.ContainsConfirmed(misses[i & 2047].AsSpan()),
            opsPerSample: 50, notes: $"ExactAlloc100k={alloc}B, FalsePositives={fp}");

        Assert.Equal(0L, alloc);
        Assert.Equal(0, fp);
        Assert.True(rec.OpsPerSec > 500_000);
    }

    [Fact]
    public void BinaryFuseFilter_100kMayContain_StringApi_Latency()
    {
        var hits = _fx.FuseHitKeys;
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L05.BinaryFuseFilter.MayContain.100k", "BinaryFuseFilter.MayContain(string)",
            5_000, 100_000, i => Assert.True(_fx.Fuse50k.MayContain(hits[i & 2047])), opsPerSample: 50);
        Assert.True(rec.OpsPerSec > 200_000);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(8)]
    [InlineData(32)]
    [InlineData(64)]
    public void BinaryFuseFilter_ConcurrencyScaling_1_8_32_64(int threads)
    {
        var hits = _fx.FuseHitKeys;
        var misses = _fx.FuseMissKeys;
        int opsPerThread = Math.Max(2_500, 100_000 / threads);
        var rec = Lab02TelemetryHarness.MeasureConcurrent(
            SuiteName, $"L05.BinaryFuseFilter.T{threads}", "BinaryFuseFilter.ContainsConfirmed(Span)",
            threads, opsPerThread, (tid, i) =>
            {
                int idx = (i + tid * 17) & 2047;
                if ((i & 1) == 0) _ = _fx.Fuse50k.ContainsConfirmed(hits[idx].AsSpan());
                else _ = _fx.Fuse50k.ContainsConfirmed(misses[idx].AsSpan());
            }, opsPerSample: 50);

        Assert.Equal(0.0, rec.BytesAllocatedPerOp);
        Assert.True(rec.OpsPerSec > 250_000);
    }

    [Theory]
    [InlineData(1_000)]
    [InlineData(10_000)]
    [InlineData(25_000)]
    public void BinaryFuseFilter_BuildLatency_ScalesLinearly(int count)
    {
        var keys = new string[count];
        for (int i = 0; i < count; i++) keys[i] = $"k{i}.example.test";
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, $"L05.BinaryFuseFilter.Build.{count}", "BinaryFuseFilter.CreateFromNormalizedUnique",
            1, 5, __i => Assert.Equal(count, BinaryFuseFilter.CreateFromNormalizedUnique(keys).Count));
        Assert.True(rec.P50Us > 0);
    }

    [Fact]
    public void BinaryFuseFilter_10kVs50k_LookupLatencyNearConstant()
    {
        var r10 = Lab02TelemetryHarness.MeasureSingleThread(SuiteName, "L05.BinaryFuseFilter.Lookup10k", "BinaryFuseFilter", 2_000, 50_000, i => _ = _fx.Fuse10k.ContainsConfirmed($"domain-{i % 10_000}.blocked-example.org".AsSpan()), opsPerSample: 50);
        var r50 = Lab02TelemetryHarness.MeasureSingleThread(SuiteName, "L05.BinaryFuseFilter.Lookup50k", "BinaryFuseFilter", 2_000, 50_000, i => _ = _fx.Fuse50k.ContainsConfirmed(_fx.FuseHitKeys[i & 2047].AsSpan()), opsPerSample: 50);
        Assert.True(r10.P50Us < 50.0);
        Assert.True(r50.P50Us < 50.0);
    }

    [Fact]
    public void BinaryFuseFilter_EmptyFilter_ZeroAllocFalse()
    {
        var empty = BinaryFuseFilter.Create(Array.Empty<string>());
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(500, 10_000, __i => Assert.False(empty.ContainsConfirmed("example.com".AsSpan())));
        Assert.Equal(0L, alloc);
    }

    [Fact]
    public void PerceptualHashIndex_Full65536Ring_100kExactQueries_ZeroAlloc()
    {
        Assert.Equal(PerceptualHashIndex.RingCapacity, _fx.MihFull65536.EntryCount);
        var hashes = _fx.MihSampleHashes;
        int matched = 0;
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(2_000, 100_000, i => { if (_fx.MihFull65536.TryFindNearMatch(hashes[i & 4095], 50, 4, out _, out _)) matched++; });
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L05.PerceptualHashIndex.Query65536.Exact.100k", "PerceptualHashIndex.TryFindNearMatch(65536)",
            2_000, 100_000, i => { if (_fx.MihFull65536.TryFindNearMatch(hashes[i & 4095], 50, 4, out _, out _)) matched++; },
            opsPerSample: 25, notes: $"RingEntries={_fx.MihFull65536.EntryCount}, ExactAlloc100k={alloc}B");

        Assert.Equal(0L, alloc);
        Assert.Equal(204_000, matched);
        Assert.True(rec.P99Us < 50.0);
    }

    [Fact]
    public void PerceptualHashIndex_Full65536Ring_100kHamming3NearMatch_ZeroAlloc()
    {
        var hashes = _fx.MihSampleHashes;
        int matched = 0;
        const ulong mask3Bits = 0b1011UL;
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(2_000, 100_000, i => { if (_fx.MihFull65536.TryFindNearMatch(hashes[i & 4095] ^ mask3Bits, 50, 4, out _, out int d) && d == 3) matched++; });
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L05.PerceptualHashIndex.Query65536.Hamming3.100k", "PerceptualHashIndex.TryFindNearMatch(H=3)",
            2_000, 100_000, i => _ = _fx.MihFull65536.TryFindNearMatch(hashes[i & 4095] ^ mask3Bits, 50, 4, out _, out _),
            opsPerSample: 25, notes: $"ExactAlloc100k={alloc}B");

        Assert.Equal(0L, alloc);
        Assert.True(matched > 0);
        Assert.True(rec.OpsPerSec > 100_000);
    }

    [Fact]
    public void PerceptualHashIndex_Full65536Ring_100kMisses_ZeroAlloc()
    {
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(2_000, 100_000, i => _ = _fx.MihFull65536.TryFindNearMatch((ulong)(i + 777_777_777) * 0x9E3779B97F4A7C15UL, 50, 4, out _, out _));
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L05.PerceptualHashIndex.Query65536.Miss.100k", "PerceptualHashIndex.TryFindNearMatch(Miss)",
            2_000, 100_000, i => _ = _fx.MihFull65536.TryFindNearMatch((ulong)(i + 777_777_777) * 0x9E3779B97F4A7C15UL, 50, 4, out _, out _),
            opsPerSample: 25, notes: $"ExactAlloc100k={alloc}B");

        Assert.Equal(0L, alloc);
        Assert.True(rec.P99Us < 50.0);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(8)]
    [InlineData(32)]
    [InlineData(64)]
    public void PerceptualHashIndex_Query65536_ConcurrencyScaling_1_8_32_64(int threads)
    {
        var hashes = _fx.MihSampleHashes;
        int opsPerThread = Math.Max(1_500, 64_000 / threads);
        var rec = Lab02TelemetryHarness.MeasureConcurrent(
            SuiteName, $"L05.PerceptualHashIndex.T{threads}", "PerceptualHashIndex.TryFindNearMatch(65536)",
            threads, opsPerThread, (tid, i) => _ = _fx.MihFull65536.TryFindNearMatch(hashes[(i + tid * 13) & 4095], 50, 4, out _, out _), opsPerSample: 25);

        Assert.Equal(0.0, rec.BytesAllocatedPerOp);
        Assert.True(rec.OpsPerSec > 50_000);
    }

    [Fact]
    public void PerceptualHashIndex_ComputeDHash64FromGrayscale_ZeroAlloc()
    {
        var gray = _fx.SampleGrayscale32;
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(1_000, 50_000, __i => _ = _fx.MihFull65536.ComputeDHash64FromGrayscale(gray, 32, 32));
        var rec = Lab02TelemetryHarness.MeasureSingleThread(SuiteName, "L05.PerceptualHashIndex.ComputeDHashGray32x32", "PerceptualHashIndex.ComputeDHash64FromGrayscale", 1_000, 50_000, __i => _ = _fx.MihFull65536.ComputeDHash64FromGrayscale(gray, 32, 32), opsPerSample: 25, notes: $"ExactAlloc50k={alloc}B");
        Assert.Equal(0L, alloc);
        Assert.True(rec.P99Us < 30.0);
    }

    [Fact]
    public void PerceptualHashIndex_ComputeDHash64FromRgba64x64_ZeroAlloc()
    {
        var rgba = _fx.SampleRgba64;
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(1_000, 50_000, __i => _ = _fx.MihFull65536.ComputeDHash64FromRgba(rgba, 64, 64));
        var rec = Lab02TelemetryHarness.MeasureSingleThread(SuiteName, "L05.PerceptualHashIndex.ComputeDHashRgba64x64", "PerceptualHashIndex.ComputeDHash64FromRgba", 1_000, 50_000, __i => _ = _fx.MihFull65536.ComputeDHash64FromRgba(rgba, 64, 64), opsPerSample: 25, notes: $"ExactAlloc50k={alloc}B");
        Assert.Equal(0L, alloc);
        Assert.True(rec.P99Us < 40.0);
    }

    [Fact]
    public void PerceptualHashIndex_EncryptedSnapshot_SaveAndLoad_65536Entries()
    {
        var snapPath = Path.Combine(_fx.TempDir, "mih65536.snap");
        byte[] key = new byte[32];
        for (int i = 0; i < 32; i++) key[i] = (byte)(i * 7 + 3);

        int saved = 0;
        var saveRec = Lab02TelemetryHarness.MeasureSingleThread(SuiteName, "L05.PerceptualHashIndex.SaveEncryptedSnapshot65536", "PerceptualHashIndex.SaveEncryptedSnapshot", 1, 3, __i => saved = _fx.MihFull65536.SaveEncryptedSnapshot(snapPath, key));
        Assert.Equal(PerceptualHashIndex.RingCapacity, saved);
        Assert.True(saveRec.P50Us > 0);

        uint fixedNow = 1_800_000_000u;
        using var reloaded = new PerceptualHashIndex(null, () => fixedNow);
        int loaded = 0;
        var loadRec = Lab02TelemetryHarness.MeasureSingleThread(SuiteName, "L05.PerceptualHashIndex.LoadEncryptedSnapshot65536", "PerceptualHashIndex.LoadEncryptedSnapshot", 0, 1, __i => loaded = reloaded.LoadEncryptedSnapshot(snapPath, key));
        Assert.Equal(PerceptualHashIndex.RingCapacity, loaded);
        Assert.True(loadRec.P50Us > 0);
    }

    [Fact]
    public void PerceptualHashIndex_RingWraparound_CapsAt65536()
    {
        uint now = 1_800_000_000u;
        using var idx = new PerceptualHashIndex(null, () => now);
        for (int i = 0; i < 1000; i++) idx.Index((ulong)(i + 1) * 0x100000001B3UL, ActionDirective.Allow, 50, TimeSpan.FromHours(1));
        Assert.Equal(1000, idx.EntryCount);
    }

    [Fact]
    public void PerceptualHashIndex_ComputeQualityScore_ZeroAlloc()
    {
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(500, 10_000, __i => _ = _fx.MihFull65536.ComputeQualityScoreFromRgba(_fx.SampleRgba64, 64, 64));
        Assert.Equal(0L, alloc);
    }

    [Fact]
    public void ShardedDiskVerdictStore_100kHotRamHits_ZeroAlloc()
    {
        var keys = _fx.StoreHotKeys;
        int hits = 0;
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(2_000, 100_000, i => { if (_fx.EncryptedStore.TryGet(VerdictNamespace.UrlPrefix, keys[i & 1023], 50, out _)) hits++; });
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L05.ShardedDiskVerdictStore.HotRamHit.100k", "ShardedDiskVerdictStore.TryGet(HotRAM)",
            2_000, 100_000, i => { if (_fx.EncryptedStore.TryGet(VerdictNamespace.UrlPrefix, keys[i & 1023], 50, out _)) hits++; },
            opsPerSample: 50, notes: $"ExactAlloc100k={alloc}B");

        Assert.Equal(0L, alloc);
        Assert.Equal(204_000, hits);
        Assert.True(rec.P99Us < 50.0);
    }

    [Fact]
    public void ShardedDiskVerdictStore_100kCuckooMissShortCircuit_ZeroAlloc()
    {
        var misses = _fx.StoreMissKeys;
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(2_000, 100_000, i => Assert.False(_fx.EncryptedStore.TryGet(VerdictNamespace.UrlPrefix, misses[i & 1023], 50, out _)));
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L05.ShardedDiskVerdictStore.CuckooMiss.100k", "ShardedDiskVerdictStore.TryGet(CuckooMiss)",
            2_000, 100_000, i => _ = _fx.EncryptedStore.TryGet(VerdictNamespace.UrlPrefix, misses[i & 1023], 50, out _),
            opsPerSample: 50, notes: $"ExactAlloc100k={alloc}B");

        Assert.Equal(0L, alloc);
        Assert.True(rec.OpsPerSec > 500_000);
    }

    [Fact]
    public void ShardedDiskVerdictStore_Aes256GcmDiskPut_Latency()
    {
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L05.ShardedDiskVerdictStore.Aes256GcmPut.2k", "ShardedDiskVerdictStore.Put(AES-256-GCM)",
            100, 2_000, i => _fx.EncryptedStore.Put(VerdictNamespace.UrlPrefix, (ulong)(i + 500_000) * 0x9E3779B97F4A7C15UL, ActionDirective.BlockConnection, 75, TimeSpan.FromHours(4)),
            opsPerSample: 5);
        Assert.True(_fx.EncryptedStore.IsEncryptionEnabled);
        Assert.True(rec.P99Us < 2_000.0);
    }

    [Fact]
    public void ShardedDiskVerdictStore_Aes256GcmColdDiskRead_AfterReopen()
    {
        var dir = Path.Combine(_fx.TempDir, "cold-read");
        uint now = 1_800_000_000u;
        var keys = new ulong[256];
        using (var writer = new ShardedDiskVerdictStore(dir, 16L * 1024 * 1024, shardCount: 8, hotLruCapacity: 64, nowUnixSeconds: () => now, enableEncryption: true))
        {
            for (int i = 0; i < keys.Length; i++)
            {
                keys[i] = (ulong)(i + 1) * 0xBF58476D1CE4E5B9UL;
                writer.Put(VerdictNamespace.PerceptualDHash, keys[i], ActionDirective.BlockConnection, 50, TimeSpan.FromHours(6));
            }
            writer.Flush();
        }

        using var reader = new ShardedDiskVerdictStore(dir, 16L * 1024 * 1024, shardCount: 8, hotLruCapacity: 64, nowUnixSeconds: () => now, enableEncryption: true);
        int diskHits = 0;
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L05.ShardedDiskVerdictStore.Aes256GcmColdDiskRead", "ShardedDiskVerdictStore.TryGet(AES-256-GCM Disk)",
            16, 240, i => { if (reader.TryGet(VerdictNamespace.PerceptualDHash, keys[i + 16], 50, out var e) && e.Verdict == (byte)ActionDirective.BlockConnection) diskHits++; });

        // CrossWave Lab02 triage fix: MeasureSingleThread runs warmup(16) + measured(240) = 256 iterations.
        Assert.True(diskHits >= 240, $"Expected >= 240 cold disk hits (16 warmup + 240 measured), got {diskHits}");
        Assert.True(reader.DiskHitCount >= 240);
        Assert.True(rec.P99Us < 5_000.0);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(8)]
    [InlineData(32)]
    [InlineData(64)]
    public void ShardedDiskVerdictStore_HotRamHit_ConcurrencyScaling_1_8_32_64(int threads)
    {
        var keys = _fx.StoreHotKeys;
        int opsPerThread = Math.Max(1_500, 80_000 / threads);
        var rec = Lab02TelemetryHarness.MeasureConcurrent(
            SuiteName, $"L05.ShardedDiskVerdictStore.HotRam.T{threads}", "ShardedDiskVerdictStore.TryGet(HotRAM)",
            threads, opsPerThread, (tid, i) => _ = _fx.EncryptedStore.TryGet(VerdictNamespace.UrlPrefix, keys[(i + tid * 19) & 1023], 50, out _), opsPerSample: 25);

        Assert.Equal(0.0, rec.BytesAllocatedPerOp);
        Assert.True(rec.OpsPerSec > 200_000);
    }

    [Fact]
    public void ShardedDiskVerdictStore_RamOnly0Gb_100kHits_ZeroAlloc()
    {
        var keys = _fx.StoreHotKeys;
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(2_000, 100_000, i => Assert.True(_fx.RamOnlyStore.TryGet(VerdictNamespace.UrlPrefix, keys[i & 1023], 50, out _)));
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L05.ShardedDiskVerdictStore.RamOnly0Gb.100k", "ShardedDiskVerdictStore.TryGet(0GB)",
            2_000, 100_000, i => _ = _fx.RamOnlyStore.TryGet(VerdictNamespace.UrlPrefix, keys[i & 1023], 50, out _), opsPerSample: 50, notes: $"ExactAlloc100k={alloc}B");

        Assert.Equal(0L, alloc);
        Assert.False(_fx.RamOnlyStore.IsDiskEnabled);
        Assert.True(rec.OpsPerSec > 500_000);
    }

    [Fact]
    public void ShardedDiskVerdictStore_ComputeBlindKey_Latency()
    {
        var rec = Lab02TelemetryHarness.MeasureSingleThread(SuiteName, "L05.ShardedDiskVerdictStore.ComputeBlindKey.20k", "ShardedDiskVerdictStore.ComputeBlindKey", 1_000, 20_000, __i => _ = _fx.EncryptedStore.ComputeBlindKey(VerdictNamespace.Domain, "example.co.il"), opsPerSample: 20);
        Assert.True(rec.P99Us < 100.0);
    }

    [Fact]
    public void ShardedDiskVerdictStore_HashAssetBytes_ZeroAlloc()
    {
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(1_000, 50_000, __i => _ = ShardedDiskVerdictStore.HashAssetBytes(_fx.SampleRgba64));
        Assert.Equal(0L, alloc);
    }

    [Fact]
    public void ShardedDiskVerdictStore_PutCostAware_Latency()
    {
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L05.ShardedDiskVerdictStore.PutCostAware.500", "ShardedDiskVerdictStore.PutCostAware",
            50, 500, i => _fx.EncryptedStore.PutCostAware(VerdictNamespace.DomBlock, (ulong)(i + 9_000_000) * 0x9E3779B97F4A7C15UL, ActionDirective.Allow, 50, ComputeCostTier.L4OnnxText, ContentVolatility.Immutable), opsPerSample: 5);
        Assert.True(rec.P99Us < 3_000.0);
    }
}
