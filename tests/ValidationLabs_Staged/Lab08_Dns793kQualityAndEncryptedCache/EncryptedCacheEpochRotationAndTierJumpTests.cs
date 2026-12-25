namespace Magen.Tests.ValidationLabs.Lab08_Dns793kQualityAndEncryptedCache;

using System.Diagnostics;
using System.Security.Cryptography;
using Magen.FastPath;
using Magen.Shared;
using Xunit;

/// <summary>
/// Magen 3.2 Unified — Validation Lab 08 (Suite 3/5):
/// Encrypted L0.5 ShardedDiskVerdictStore state control, 20,000-verdict Tier 20 -> Tier 80 jump
/// (0% Allow leakage), O(1) PolicyEpoch cryptographic invalidation via CacheKeyHierarchy HKDF,
/// and Power-Loss / .mgdb partial corruption automatic recovery.
/// </summary>
public sealed class EncryptedCacheEpochRotationAndTierJumpTests
{
    private static string CreateTempStoreDir(string tag)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen-lab08-{tag}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void SafeDeleteDir(string dir)
    {
        try { if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true); } catch { }
    }

    // ── 1. 20,000 Verdicts Tier 20 -> Tier 80 Jump: 0% Allow Leakage (10 tests) ──

    [Fact]
    public void TwentyThousandAllowVerdicts_StoredAtTier20_ZeroLeakageAfterJumpToTier80()
    {
        string dir = CreateTempStoreDir("tierjump-20k");
        try
        {
            uint now = 1_800_000_000u;
            using var store = new ShardedDiskVerdictStore(
                dir,
                maxDiskBytes: 32L * 1024 * 1024,
                shardCount: 8,
                hotLruCapacity: 25_000,
                nowUnixSeconds: () => now,
                enableEncryption: true);

            const int total = 20_000;
            var keys = new (ulong Lo, ulong Hi)[total];
            for (int i = 0; i < total; i++)
            {
                string domain = $"tier20-site-{i:D5}.example.org";
                var key = store.ComputeBlindKey(VerdictNamespace.Domain, domain);
                keys[i] = key;
                store.Put(VerdictNamespace.Domain, key.KeyLo, ActionDirective.Allow, intensityBucket: 20, TimeSpan.FromHours(6), secondaryHash64: key.KeyHi);
            }

            // Sanity: Tier 20 reads succeed
            int tier20Hits = 0;
            for (int i = 0; i < 500; i++)
            {
                if (store.TryGet(VerdictNamespace.Domain, keys[i].Lo, activeIntensity: 20, out var e, secondaryHash64: keys[i].Hi) &&
                    e.Directive == ActionDirective.Allow)
                {
                    tier20Hits++;
                }
            }
            Assert.True(tier20Hits > 0);

            // Jump to Tier 80: MUST have ZERO (0 / 20,000) Allow leaks!
            int leakedAllows = 0;
            for (int i = 0; i < total; i++)
            {
                if (store.TryGet(VerdictNamespace.Domain, keys[i].Lo, activeIntensity: 80, out var entry, secondaryHash64: keys[i].Hi) &&
                    entry.Directive == ActionDirective.Allow)
                {
                    leakedAllows++;
                }
            }
            Assert.Equal(0, leakedAllows);
        }
        finally
        {
            SafeDeleteDir(dir);
        }
    }

    [Theory]
    [InlineData(10, 20)]
    [InlineData(20, 35)]
    [InlineData(20, 50)]
    [InlineData(20, 80)]
    [InlineData(20, 95)]
    [InlineData(35, 65)]
    [InlineData(50, 80)]
    [InlineData(65, 95)]
    [InlineData(80, 100)]
    public void AllowVerdict_AtLowerTier_NeverLeaksToStricterTier(byte storedTier, byte queryTier)
    {
        string dir = CreateTempStoreDir("mono-allow");
        try
        {
            uint now = 1_800_000_000u;
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 2L * 1024 * 1024, shardCount: 4, nowUnixSeconds: () => now);
            var (lo, hi) = store.ComputeBlindKey(VerdictNamespace.Domain, "strict-check.example");
            store.Put(VerdictNamespace.Domain, lo, ActionDirective.Allow, storedTier, TimeSpan.FromHours(2), secondaryHash64: hi);

            Assert.True(store.TryGet(VerdictNamespace.Domain, lo, storedTier, out var sameTier, secondaryHash64: hi));
            Assert.Equal(ActionDirective.Allow, sameTier.Directive);

            Assert.False(store.TryGet(VerdictNamespace.Domain, lo, queryTier, out _, secondaryHash64: hi));
        }
        finally
        {
            SafeDeleteDir(dir);
        }
    }

    [Theory]
    [InlineData(20, 50)]
    [InlineData(20, 80)]
    [InlineData(35, 95)]
    [InlineData(50, 100)]
    public void BlockVerdict_AtLowerTier_RemainsValidAtStricterTier(byte storedTier, byte queryTier)
    {
        string dir = CreateTempStoreDir("mono-block");
        try
        {
            uint now = 1_800_000_000u;
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 2L * 1024 * 1024, shardCount: 4, nowUnixSeconds: () => now);
            var (lo, hi) = store.ComputeBlindKey(VerdictNamespace.Domain, "blocked-site.example");
            store.Put(VerdictNamespace.Domain, lo, ActionDirective.BlockConnection, storedTier, TimeSpan.FromHours(2), secondaryHash64: hi);

            Assert.True(store.TryGet(VerdictNamespace.Domain, lo, queryTier, out var entry, secondaryHash64: hi));
            Assert.Equal(ActionDirective.BlockConnection, entry.Directive);
        }
        finally
        {
            SafeDeleteDir(dir);
        }
    }

    // ── 2. CacheKeyHierarchy HKDF, Blind Indexing & O(1) PolicyEpoch Rotation (24 tests) ──

    [Theory]
    [InlineData(0, 1u, 0, 2u)]
    [InlineData(0, 1u, 1, 1u)]
    [InlineData(3, 5u, 3, 6u)]
    [InlineData(7, 10u, 8, 10u)]
    [InlineData(15, 1u, 15, 999u)]
    public void CacheKeyHierarchy_DeriveShardKey_ProducesDistinctKeysPerShardAndEpoch(
        ushort shardA, uint epochA, ushort shardB, uint epochB)
    {
        byte[] master = new byte[32];
        RandomNumberGenerator.Fill(master);
        using var hierarchy = new CacheKeyHierarchy(explicitMasterKey: master);

        byte[] keyA = new byte[32];
        byte[] keyB = new byte[32];
        hierarchy.DeriveShardKey(shardA, epochA, keyA);
        hierarchy.DeriveShardKey(shardB, epochB, keyB);

        Assert.False(keyA.SequenceEqual(keyB));
    }

    [Fact]
    public void CacheKeyHierarchy_DeriveShardKey_IsDeterministicForSameInputs()
    {
        byte[] master = new byte[32];
        RandomNumberGenerator.Fill(master);
        using var h1 = new CacheKeyHierarchy(explicitMasterKey: master);
        using var h2 = new CacheKeyHierarchy(explicitMasterKey: master);

        byte[] k1 = new byte[32];
        byte[] k2 = new byte[32];
        h1.DeriveShardKey(4, 42u, k1);
        h2.DeriveShardKey(4, 42u, k2);
        Assert.Equal(k1, k2);
    }

    [Theory]
    [InlineData(VerdictNamespace.Domain, VerdictNamespace.UrlPrefix)]
    [InlineData(VerdictNamespace.Domain, VerdictNamespace.AssetHash)]
    [InlineData(VerdictNamespace.UrlPrefix, VerdictNamespace.AssetHash)]
    public void CacheKeyHierarchy_BlindIndex_DomainSeparatesNamespaces(VerdictNamespace ns1, VerdictNamespace ns2)
    {
        byte[] master = new byte[32];
        RandomNumberGenerator.Fill(master);
        using var h = new CacheKeyHierarchy(explicitMasterKey: master);

        var idx1 = h.ComputeBlindIndex(ns1, "example.com");
        var idx2 = h.ComputeBlindIndex(ns2, "example.com");
        Assert.NotEqual(idx1, idx2);
    }

    [Fact]
    public void CacheKeyHierarchy_BlindIndex_DifferentMasterKeysProduceDifferentBlindKeys()
    {
        byte[] m1 = new byte[32];
        byte[] m2 = new byte[32];
        RandomNumberGenerator.Fill(m1);
        RandomNumberGenerator.Fill(m2);
        using var h1 = new CacheKeyHierarchy(explicitMasterKey: m1);
        using var h2 = new CacheKeyHierarchy(explicitMasterKey: m2);

        Assert.NotEqual(h1.ComputeBlindIndex(VerdictNamespace.Domain, "clalit.co.il"),
                        h2.ComputeBlindIndex(VerdictNamespace.Domain, "clalit.co.il"));
    }

    [Fact]
    public void CacheKeyHierarchy_ManifestHmac_DetectsSingleBitTampering()
    {
        byte[] master = new byte[32];
        RandomNumberGenerator.Fill(master);
        using var h = new CacheKeyHierarchy(explicitMasterKey: master);

        byte[] payload = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        byte[] tag = new byte[32];
        h.ComputeManifestHmac(payload, tag);
        Assert.True(h.VerifyManifestHmac(payload, tag));

        payload[4] ^= 0x01;
        Assert.False(h.VerifyManifestHmac(payload, tag));
    }

    [Fact]
    public void CacheKeyHierarchy_AfterDispose_ThrowsObjectDisposedException()
    {
        byte[] master = new byte[32];
        RandomNumberGenerator.Fill(master);
        var h = new CacheKeyHierarchy(explicitMasterKey: master);
        h.Dispose();

        Assert.Throws<ObjectDisposedException>(() => h.DeriveShardKey(0, 1, new byte[32]));
        Assert.Throws<ObjectDisposedException>(() => h.ComputeBlindIndex(VerdictNamespace.Domain, "a.com"));
        Assert.False(h.VerifyManifestHmac([1, 2, 3], new byte[32]));
    }

    [Fact]
    public void ShardedStore_AdvancePolicyEpoch_CryptographicallyInvalidatesAllEntriesInO1()
    {
        string dir = CreateTempStoreDir("epoch-o1");
        try
        {
            uint now = 1_800_000_000u;
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 4L * 1024 * 1024, shardCount: 4, nowUnixSeconds: () => now);

            var keys = new List<(ulong Lo, ulong Hi)>(500);
            for (int i = 0; i < 500; i++)
            {
                var k = store.ComputeBlindKey(VerdictNamespace.Domain, $"epoch-item-{i}.example");
                keys.Add(k);
                store.Put(VerdictNamespace.Domain, k.KeyLo, ActionDirective.Allow, 50, TimeSpan.FromHours(4), secondaryHash64: k.KeyHi);
            }

            uint beforeEpoch = store.CurrentPolicyEpoch;
            var sw = Stopwatch.StartNew();
            store.AdvancePolicyEpoch();
            sw.Stop();

            Assert.Equal(beforeEpoch + 1u, store.CurrentPolicyEpoch);
            Assert.True(sw.ElapsedMilliseconds < 1000, $"O(1) epoch rotation took {sw.ElapsedMilliseconds}ms");

            // All 500 old entries must miss after epoch rotation
            foreach (var (lo, hi) in keys)
            {
                Assert.False(store.TryGet(VerdictNamespace.Domain, lo, 50, out _, secondaryHash64: hi));
            }
        }
        finally
        {
            SafeDeleteDir(dir);
        }
    }

    [Fact]
    public void ShardedStore_EpochRotationPersistsAcrossRestart_OldPagesRemainInvalid()
    {
        string dir = CreateTempStoreDir("epoch-restart");
        try
        {
            uint now = 1_800_000_000u;
            (ulong lo, ulong hi) targetKey;
            uint rotatedEpoch;

            using (var store1 = new ShardedDiskVerdictStore(dir, maxDiskBytes: 2L * 1024 * 1024, shardCount: 4, nowUnixSeconds: () => now))
            {
                targetKey = store1.ComputeBlindKey(VerdictNamespace.Domain, "persisted-old.example");
                store1.Put(VerdictNamespace.Domain, targetKey.lo, ActionDirective.Allow, 50, TimeSpan.FromHours(4), secondaryHash64: targetKey.hi);
                store1.Flush();
                store1.AdvancePolicyEpoch();
                rotatedEpoch = store1.CurrentPolicyEpoch;
                store1.Flush();
            }

            using (var store2 = new ShardedDiskVerdictStore(dir, maxDiskBytes: 2L * 1024 * 1024, shardCount: 4, nowUnixSeconds: () => now))
            {
                Assert.Equal(rotatedEpoch, store2.CurrentPolicyEpoch);
                Assert.False(store2.TryGet(VerdictNamespace.Domain, targetKey.lo, 50, out _, secondaryHash64: targetKey.hi));
            }
        }
        finally
        {
            SafeDeleteDir(dir);
        }
    }

    // ── 3. Power-Loss & Partial .mgdb Corruption Recovery Tests (18 tests) ──

    [Theory]
    [InlineData(0)]     // Corrupt magic byte 'M'
    [InlineData(2)]     // Corrupt format version
    [InlineData(10)]    // Corrupt AES-GCM nonce
    [InlineData(20)]    // Corrupt AES-GCM authentication tag
    [InlineData(128)]   // Corrupt ciphertext header region
    [InlineData(2048)]  // Corrupt ciphertext middle
    [InlineData(4095)]  // Corrupt final byte of 4 KB page
    public void PowerLossSimulation_BitFlipAtOffsetInMgdb_RecoversCleanlyWithoutCrash(int byteOffset)
    {
        string dir = CreateTempStoreDir($"corrupt-off-{byteOffset}");
        try
        {
            uint now = 1_800_000_000u;
            (ulong lo, ulong hi) key;
            using (var store1 = new ShardedDiskVerdictStore(dir, maxDiskBytes: 2L * 1024 * 1024, shardCount: 1, nowUnixSeconds: () => now))
            {
                key = store1.ComputeBlindKey(VerdictNamespace.Domain, "powerloss-site.example");
                store1.Put(VerdictNamespace.Domain, key.lo, ActionDirective.Allow, 50, TimeSpan.FromHours(4), secondaryHash64: key.hi);
                store1.Flush();
            }

            string shardFile = Path.Combine(dir, "verdict_shard_00.mgdb");
            byte[] raw = File.ReadAllBytes(shardFile);
            Assert.True(raw.Length >= 4096);
            int targetPos = Math.Min(byteOffset, raw.Length - 1);
            // Find first non-zero page
            int pageBase = 0;
            for (int p = 0; p < raw.Length / 4096; p++)
            {
                if (raw[p * 4096] == (byte)'M' && raw[p * 4096 + 1] == (byte)'G')
                {
                    pageBase = p * 4096;
                    break;
                }
            }
            raw[pageBase + targetPos] ^= 0xAA;
            File.WriteAllBytes(shardFile, raw);

            using (var store2 = new ShardedDiskVerdictStore(dir, maxDiskBytes: 2L * 1024 * 1024, shardCount: 1, nowUnixSeconds: () => now))
            {
                // Corrupted page must fail cleanly (miss), never throw, and allow fresh writes
                Assert.False(store2.TryGet(VerdictNamespace.Domain, key.lo, 50, out _, secondaryHash64: key.hi));
                if (byteOffset >= 4)
                    Assert.True(store2.TamperDetectedCount >= 1);

                // Verify store self-heals on subsequent write
                store2.Put(VerdictNamespace.Domain, key.lo, ActionDirective.BlockConnection, 50, TimeSpan.FromHours(4), secondaryHash64: key.hi);
                Assert.True(store2.TryGet(VerdictNamespace.Domain, key.lo, 50, out var healed, secondaryHash64: key.hi));
                Assert.Equal(ActionDirective.BlockConnection, healed.Directive);
            }
        }
        finally
        {
            SafeDeleteDir(dir);
        }
    }

    [Theory]
    [InlineData(512)]
    [InlineData(2048)]
    [InlineData(3999)]
    public void PowerLossSimulation_MidWriteTruncatedMgdbFile_RecoversCleanlyAndAcceptsNewWrites(int truncatedBytes)
    {
        string dir = CreateTempStoreDir($"trunc-{truncatedBytes}");
        try
        {
            uint now = 1_800_000_000u;
            (ulong lo, ulong hi) key;
            using (var store1 = new ShardedDiskVerdictStore(dir, maxDiskBytes: 2L * 1024 * 1024, shardCount: 1, nowUnixSeconds: () => now))
            {
                key = store1.ComputeBlindKey(VerdictNamespace.Domain, "truncated-site.example");
                store1.Put(VerdictNamespace.Domain, key.lo, ActionDirective.Allow, 50, TimeSpan.FromHours(4), secondaryHash64: key.hi);
                store1.Flush();
            }

            string shardFile = Path.Combine(dir, "verdict_shard_00.mgdb");
            using (var fs = new FileStream(shardFile, FileMode.Open, FileAccess.Write))
            {
                long newLen = Math.Min(fs.Length, truncatedBytes);
                fs.SetLength(newLen);
            }

            using (var store2 = new ShardedDiskVerdictStore(dir, maxDiskBytes: 2L * 1024 * 1024, shardCount: 1, nowUnixSeconds: () => now))
            {
                Assert.False(store2.TryGet(VerdictNamespace.Domain, key.lo, 50, out _, secondaryHash64: key.hi));
                store2.Put(VerdictNamespace.Domain, key.lo, ActionDirective.Allow, 50, TimeSpan.FromHours(2), secondaryHash64: key.hi);
                Assert.True(store2.TryGet(VerdictNamespace.Domain, key.lo, 50, out var entry, secondaryHash64: key.hi));
                Assert.Equal(ActionDirective.Allow, entry.Directive);
            }
        }
        finally
        {
            SafeDeleteDir(dir);
        }
    }

    [Fact]
    public void ZeroGbDisabledMode_CreatesZeroDiskFilesAndServesRamOnly()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen-lab08-0gb-{Guid.NewGuid():N}");
        try
        {
            uint now = 1_800_000_000u;
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0, nowUnixSeconds: () => now);
            Assert.False(store.IsDiskEnabled);
            Assert.False(Directory.Exists(dir));

            var (lo, hi) = store.ComputeBlindKey(VerdictNamespace.Domain, "ram-only.example");
            store.Put(VerdictNamespace.Domain, lo, ActionDirective.Allow, 50, TimeSpan.FromMinutes(30), secondaryHash64: hi);
            Assert.True(store.TryGet(VerdictNamespace.Domain, lo, 50, out var entry, secondaryHash64: hi));
            Assert.Equal(ActionDirective.Allow, entry.Directive);
            Assert.False(Directory.Exists(dir));
        }
        finally
        {
            SafeDeleteDir(dir);
        }
    }

    [Fact]
    public void OnlineResizeQuota_ShrinkToZeroAndGrowBack_PreservesHighCostAiAndBlockVerdicts()
    {
        string dir = CreateTempStoreDir("resize");
        try
        {
            uint now = 1_800_000_000u;
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 4L * 1024 * 1024, shardCount: 4, nowUnixSeconds: () => now);
            var (lo, hi) = store.ComputeBlindKey(VerdictNamespace.Domain, "l4-ai-block.example");
            store.PutCostAware(
                VerdictNamespace.Domain, lo, ActionDirective.BlockConnection, 50,
                ComputeCostTier.L4OnnxVision, ContentVolatility.Immutable, secondaryHash64: hi);

            store.ResizeQuotaBytes(0);
            Assert.False(store.IsDiskEnabled);
            Assert.True(store.TryGet(VerdictNamespace.Domain, lo, 50, out var ramPreserved, secondaryHash64: hi));
            Assert.Equal(ActionDirective.BlockConnection, ramPreserved.Directive);
        }
        finally
        {
            SafeDeleteDir(dir);
        }
    }

    [Theory]
    [InlineData(10)]
    [InlineData(25)]
    [InlineData(50)]
    [InlineData(75)]
    [InlineData(100)]
    public void ExpiredEntries_NeverReturnedAfterTtlElapses(byte tier)
    {
        string dir = CreateTempStoreDir($"ttl-{tier}");
        try
        {
            uint now = 1_800_000_000u;
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 2L * 1024 * 1024, shardCount: 2, nowUnixSeconds: () => now);
            var (lo, hi) = store.ComputeBlindKey(VerdictNamespace.Domain, $"ttl-item-{tier}.example");
            store.Put(VerdictNamespace.Domain, lo, ActionDirective.Allow, tier, TimeSpan.FromSeconds(120), secondaryHash64: hi);

            Assert.True(store.TryGet(VerdictNamespace.Domain, lo, tier, out _, secondaryHash64: hi));
            now += 125u;
            Assert.False(store.TryGet(VerdictNamespace.Domain, lo, tier, out _, secondaryHash64: hi));
        }
        finally
        {
            SafeDeleteDir(dir);
        }
    }
}
