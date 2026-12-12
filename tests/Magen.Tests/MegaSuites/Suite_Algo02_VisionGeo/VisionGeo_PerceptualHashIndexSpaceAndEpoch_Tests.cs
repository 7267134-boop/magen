namespace Magen.Tests.MegaSuites.Suite_Algo02_VisionGeo;

using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Magen.FastPath;
using Magen.Shared;
using Xunit;

/// <summary>
/// VGEO-063..VGEO-090: PerceptualHashIndex dHash/pHash namespace separation, thread-safe PolicyEpoch locking,
/// encrypted snapshot persistence, dHash alpha compositing, and quality gating.
/// </summary>
public sealed class VisionGeo_PerceptualHashIndexSpaceAndEpoch_Tests
{
    [Fact]
    public void VGEO_063_DHashAndPHashSpaces_Identical64BitValueDoesNotCollide()
    {
        using var index = new PerceptualHashIndex();
        ulong sharedBits = 0xCAFE_BABE_DEAD_BEE0UL;

        index.Index(sharedBits, PerceptualHashSpace.DHash, ActionDirective.BlockConnection, 50, TimeSpan.FromMinutes(10));

        // Must hit DHash
        Assert.True(index.TryFindNearMatch(sharedBits, PerceptualHashSpace.DHash, 50, 4, out var vD, out int dD));
        Assert.Equal(ActionDirective.BlockConnection, vD);
        Assert.Equal(0, dD);

        // Must NOT hit PHash!
        Assert.False(index.TryFindNearMatch(sharedBits, PerceptualHashSpace.PHash, 50, 4, out _, out _));
    }

    [Fact]
    public void VGEO_064_PHashIndexed_DoesNotCollideWithDefaultDHashLookup()
    {
        using var index = new PerceptualHashIndex();
        ulong pHash = 0x1234_5678_9ABC_DEF0UL;

        index.IndexPHash(pHash, ActionDirective.BlockConnection, 40, TimeSpan.FromMinutes(10));

        Assert.True(index.TryFindNearMatchPHash(pHash, 60, 4, out var vP, out _));
        Assert.Equal(ActionDirective.BlockConnection, vP);

        // Legacy IPerceptualHashIndex default (DHash) must NOT match PHash entry
        Assert.False(index.TryFindNearMatch(pHash, 60, 4, out _, out _));
    }

    [Fact]
    public void VGEO_065_BothSpacesHoldDifferentVerdictsForSame64BitKeySimultaneously()
    {
        using var index = new PerceptualHashIndex();
        ulong bits = 0xA5A5_5A5A_F0F0_0F00UL;

        index.Index(bits, PerceptualHashSpace.DHash, ActionDirective.Allow, 80, TimeSpan.FromMinutes(10));
        index.Index(bits, PerceptualHashSpace.PHash, ActionDirective.BlockConnection, 30, TimeSpan.FromMinutes(10));

        Assert.Equal(2, index.EntryCount);

        Assert.True(index.TryFindNearMatch(bits, PerceptualHashSpace.DHash, 50, 0, out var vD, out _));
        Assert.Equal(ActionDirective.Allow, vD);

        Assert.True(index.TryFindNearMatch(bits, PerceptualHashSpace.PHash, 50, 0, out var vP, out _));
        Assert.Equal(ActionDirective.BlockConnection, vP);
    }

    [Theory]
    [InlineData("VGEO-066", 1)]
    [InlineData("VGEO-067", 2)]
    [InlineData("VGEO-068", 3)]
    [InlineData("VGEO-069", 4)]
    public void PHashSpace_HammingDistance1To4_MatchesStrictlyWithinPHashSpace(string testId, int flips)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        using var index = new PerceptualHashIndex();
        ulong baseHash = 0x5555_AAAA_3333_CCC0UL;
        index.IndexPHash(baseHash, ActionDirective.BlockConnection, 40, TimeSpan.FromMinutes(10));

        ulong mutated = baseHash;
        for (int i = 0; i < flips; i++)
            mutated ^= 1UL << (i * 16 + 3); // spread across distinct 16-bit partitions

        Assert.True(index.TryFindNearMatchPHash(mutated, 60, 4, out var verdict, out int dist));
        Assert.Equal(ActionDirective.BlockConnection, verdict);
        Assert.Equal(flips, dist);

        // Must NOT leak into DHash space
        Assert.False(index.TryFindNearMatch(mutated, PerceptualHashSpace.DHash, 60, 4, out _, out _));
    }

    [Fact]
    public void VGEO_070_HammingDistance5_OutsideMihRadiusReturnsFalse()
    {
        using var index = new PerceptualHashIndex();
        ulong baseHash = 0x5555_AAAA_3333_CCC0UL;
        index.IndexPHash(baseHash, ActionDirective.BlockConnection, 40, TimeSpan.FromMinutes(10));

        ulong dist5 = baseHash ^ (1UL << 1) ^ (1UL << 2) ^ (1UL << 18) ^ (1UL << 34) ^ (1UL << 50);
        Assert.False(index.TryFindNearMatchPHash(dist5, 60, 4, out _, out _));
    }

    [Fact]
    public void VGEO_071_InPlaceUpdateWithinSameSpace_DoesNotDuplicateEntryCount()
    {
        using var index = new PerceptualHashIndex();
        ulong h = 0x7777_8888_9999_AAA0UL;

        index.IndexPHash(h, ActionDirective.Allow, 80, TimeSpan.FromMinutes(5));
        index.IndexPHash(h, ActionDirective.BlockConnection, 40, TimeSpan.FromMinutes(10));

        Assert.Equal(1, index.EntryCount);
        Assert.True(index.TryFindNearMatchPHash(h, 60, 0, out var v, out _));
        Assert.Equal(ActionDirective.BlockConnection, v);
    }

    [Fact]
    public void VGEO_072_EncryptedSnapshot_PreservesDHashAndPHashNamespacesAcrossRestart()
    {
        var key = RandomNumberGenerator.GetBytes(Constants.CacheCryptoKeyBytes);
        var path = Path.Combine(Path.GetTempPath(), $"magen_vgeo072_{Guid.NewGuid():N}.mgdb");
        try
        {
            ulong dHash = 0x1111_2222_3333_4444UL;
            ulong pHash = 0x1111_2222_3333_4444UL; // Intentionally identical bits in different spaces

            using (var src = new PerceptualHashIndex())
            {
                src.Index(dHash, PerceptualHashSpace.DHash, ActionDirective.Allow, 90, TimeSpan.FromHours(1));
                src.IndexPHash(pHash, ActionDirective.BlockConnection, 20, TimeSpan.FromHours(1));
                Assert.Equal(2, src.SaveEncryptedSnapshot(path, key));
            }

            using (var dst = new PerceptualHashIndex())
            {
                Assert.Equal(2, dst.LoadEncryptedSnapshot(path, key));
                Assert.True(dst.TryFindNearMatch(dHash, PerceptualHashSpace.DHash, 50, 0, out var vD, out _));
                Assert.Equal(ActionDirective.Allow, vD);

                Assert.True(dst.TryFindNearMatchPHash(pHash, 50, 0, out var vP, out _));
                Assert.Equal(ActionDirective.BlockConnection, vP);
            }
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    [Fact]
    public void VGEO_073_EncryptedSnapshot_RejectsWrongKeySafely()
    {
        var key1 = RandomNumberGenerator.GetBytes(Constants.CacheCryptoKeyBytes);
        var key2 = RandomNumberGenerator.GetBytes(Constants.CacheCryptoKeyBytes);
        var path = Path.Combine(Path.GetTempPath(), $"magen_vgeo073_{Guid.NewGuid():N}.mgdb");
        try
        {
            using (var src = new PerceptualHashIndex())
            {
                src.IndexPHash(0xABCD_EF01_2345_6780UL, ActionDirective.BlockConnection, 50, TimeSpan.FromHours(1));
                Assert.Equal(1, src.SaveEncryptedSnapshot(path, key1));
            }

            using (var dst = new PerceptualHashIndex())
            {
                Assert.Equal(0, dst.LoadEncryptedSnapshot(path, key2));
                Assert.Equal(0, dst.EntryCount);
            }
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    [Fact]
    public void VGEO_074_EncryptedSnapshot_RejectsTamperedCiphertextSafely()
    {
        var key = RandomNumberGenerator.GetBytes(Constants.CacheCryptoKeyBytes);
        var path = Path.Combine(Path.GetTempPath(), $"magen_vgeo074_{Guid.NewGuid():N}.mgdb");
        try
        {
            using (var src = new PerceptualHashIndex())
            {
                src.Index(0x9999_8888_7777_6666UL, ActionDirective.BlockConnection, 50, TimeSpan.FromHours(1));
                src.SaveEncryptedSnapshot(path, key);
            }

            var bytes = File.ReadAllBytes(path);
            bytes[^1] ^= 0xFF; // flip last ciphertext byte
            File.WriteAllBytes(path, bytes);

            using (var dst = new PerceptualHashIndex())
            {
                Assert.Equal(0, dst.LoadEncryptedSnapshot(path, key));
            }
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    [Fact]
    public void VGEO_075_PolicyEpochAdvance_ImmediatelyInvalidatesTryFindNearMatch()
    {
        using var store = new VisionGeoTestHelper.InMemoryVerdictStoreDouble();
        using var index = new PerceptualHashIndex(store);

        ulong h = 0x2222_4444_6666_8880UL;
        index.IndexPHash(h, ActionDirective.BlockConnection, 40, TimeSpan.FromMinutes(10));
        Assert.True(index.TryFindNearMatchPHash(h, 60, 4, out _, out _));

        store.AdvancePolicyEpoch();

        // Thread-safe PolicyEpoch check inside read lock must reject stale epoch immediately
        Assert.False(index.TryFindNearMatchPHash(h, 60, 4, out _, out _));
    }

    [Fact]
    public void VGEO_076_PolicyEpochAdvance_ResetsRingOnNextIndex()
    {
        using var store = new VisionGeoTestHelper.InMemoryVerdictStoreDouble();
        using var index = new PerceptualHashIndex(store);

        ulong oldH = 0x1010_2020_3030_4040UL;
        ulong newH = 0x5050_6060_7070_8080UL;

        index.Index(oldH, ActionDirective.BlockConnection, 40, TimeSpan.FromMinutes(10));
        Assert.Equal(1, index.EntryCount);

        store.AdvancePolicyEpoch();
        index.Index(newH, ActionDirective.BlockConnection, 40, TimeSpan.FromMinutes(10));

        Assert.Equal(1, index.EntryCount);
        Assert.False(index.TryFindNearMatch(oldH, 60, 0, out _, out _));
        Assert.True(index.TryFindNearMatch(newH, 60, 0, out _, out _));
    }

    [Fact]
    public void VGEO_077_PolicyEpoch_DiskStoreFallbackDomainSeparatesDHashAndPHash()
    {
        using var store = new VisionGeoTestHelper.InMemoryVerdictStoreDouble();
        using var writer = new PerceptualHashIndex(store);
        using var reader = new PerceptualHashIndex(store);

        ulong sharedBits = 0xFEED_FACE_CAFE_BEE0UL;
        writer.IndexPHash(sharedBits, ActionDirective.BlockConnection, 40, TimeSpan.FromMinutes(10));

        // Reader has empty RAM ring -> falls back to disk store with domain-separated key
        Assert.True(reader.TryFindNearMatchPHash(sharedBits, 60, 0, out var vP, out _));
        Assert.Equal(ActionDirective.BlockConnection, vP);

        // DHash fallback must NOT see PHash disk entry!
        Assert.False(reader.TryFindNearMatch(sharedBits, PerceptualHashSpace.DHash, 60, 0, out _, out _));
    }

    [Fact]
    public void VGEO_078_LoadEncryptedSnapshot_RejectsStalePolicyEpochSnapshot()
    {
        var key = RandomNumberGenerator.GetBytes(Constants.CacheCryptoKeyBytes);
        var path = Path.Combine(Path.GetTempPath(), $"magen_vgeo078_{Guid.NewGuid():N}.mgdb");
        try
        {
            using var store = new VisionGeoTestHelper.InMemoryVerdictStoreDouble();
            using (var src = new PerceptualHashIndex(store))
            {
                src.Index(0x1111_1111_1111_1111UL, ActionDirective.BlockConnection, 50, TimeSpan.FromHours(1));
                Assert.Equal(1, src.SaveEncryptedSnapshot(path, key));
            }

            // Advance PolicyEpoch before restore
            store.AdvancePolicyEpoch();

            using (var dst = new PerceptualHashIndex(store))
            {
                Assert.Equal(0, dst.LoadEncryptedSnapshot(path, key));
                Assert.Equal(0, dst.EntryCount);
            }
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    [Fact]
    public void VGEO_079_ConcurrentMultiThreadedReadWriteAndEpochRotation_NoRaceOrException()
    {
        using var store = new VisionGeoTestHelper.InMemoryVerdictStoreDouble();
        using var index = new PerceptualHashIndex(store);

        var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(400));
        var tasks = new Task[4];

        // Writer 1 (DHash)
        tasks[0] = Task.Run(() =>
        {
            ulong i = 1;
            while (!cts.IsCancellationRequested)
            {
                index.Index(i * 0x9E3779B97F4A7C15UL, PerceptualHashSpace.DHash, ActionDirective.BlockConnection, 50, TimeSpan.FromMinutes(5));
                i++;
            }
        }, TestContext.Current.CancellationToken);

        // Writer 2 (PHash)
        tasks[1] = Task.Run(() =>
        {
            ulong i = 1;
            while (!cts.IsCancellationRequested)
            {
                index.IndexPHash(i * 0xBF58476D1CE4E5B9UL, ActionDirective.Allow, 70, TimeSpan.FromMinutes(5));
                i++;
            }
        }, TestContext.Current.CancellationToken);

        // Reader (both spaces)
        tasks[2] = Task.Run(() =>
        {
            ulong i = 1;
            while (!cts.IsCancellationRequested)
            {
                index.TryFindNearMatch(i * 0x9E3779B97F4A7C15UL, PerceptualHashSpace.DHash, 60, 4, out _, out _);
                index.TryFindNearMatchPHash(i * 0xBF58476D1CE4E5B9UL, 60, 4, out _, out _);
                i++;
            }
        }, TestContext.Current.CancellationToken);

        // Epoch rotator
        tasks[3] = Task.Run(() =>
        {
            while (!cts.IsCancellationRequested)
            {
                store.AdvancePolicyEpoch();
                Thread.Sleep(10);
            }
        }, TestContext.Current.CancellationToken);

        var ex = Record.Exception(() => Task.WaitAll(tasks, TestContext.Current.CancellationToken));
        Assert.Null(ex);
    }

    [Theory]
    [InlineData("VGEO-080", 40, 60, true)]   // Block at 40 applies to stricter activeIntensity 60
    [InlineData("VGEO-081", 60, 40, false)]  // Block at 60 does NOT apply to looser activeIntensity 40
    [InlineData("VGEO-082", 70, 50, true)]   // Allow at 70 applies to looser activeIntensity 50
    [InlineData("VGEO-083", 50, 70, false)]  // Allow at 50 does NOT apply to stricter activeIntensity 70
    public void MonotonicIntensityBucket_EnforcedCorrectly(
        string testId, byte indexedBucket, byte activeIntensity, bool expectedHit)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        using var index = new PerceptualHashIndex();
        bool isAllowCase = testId is "VGEO-082" or "VGEO-083";
        var directive = isAllowCase ? ActionDirective.Allow : ActionDirective.BlockConnection;

        ulong h = 0x3333_6666_9999_CCC0UL;
        index.IndexPHash(h, directive, indexedBucket, TimeSpan.FromMinutes(10));

        bool hit = index.TryFindNearMatchPHash(h, activeIntensity, 0, out var found, out _);
        Assert.Equal(expectedHit, hit);
        if (expectedHit)
            Assert.Equal(directive, found);
    }

    [Fact]
    public void VGEO_084_TtlExpiration_EvictsExpiredEntryFromLookup()
    {
        uint fakeClock = 1_700_000_000u;
        using var index = new PerceptualHashIndex(nowUnixSeconds: () => fakeClock);
        ulong h = 0x4444_5555_6666_7770UL;

        index.IndexPHash(h, ActionDirective.BlockConnection, 50, TimeSpan.FromSeconds(30));
        Assert.True(index.TryFindNearMatchPHash(h, 60, 0, out _, out _));

        fakeClock += 31u;
        Assert.False(index.TryFindNearMatchPHash(h, 60, 0, out _, out _));
    }

    [Fact]
    public void VGEO_085_ComputeDHash64FromGrayscale_HorizontalGradientProducesAllZeroBits()
    {
        using var index = new PerceptualHashIndex();
        // Strictly increasing left-to-right gradient -> grid[x] < grid[x+1] everywhere -> 0
        var gray = new byte[18 * 16];
        for (int y = 0; y < 16; y++)
            for (int x = 0; x < 18; x++)
                gray[y * 18 + x] = (byte)(x * 14);

        Assert.Equal(0UL, index.ComputeDHash64FromGrayscale(gray, 18, 16));
    }

    [Fact]
    public void VGEO_086_ComputeDHash64FromGrayscale_ReverseGradientProducesAllOneBits()
    {
        using var index = new PerceptualHashIndex();
        // Strictly decreasing left-to-right gradient -> grid[x] > grid[x+1] everywhere -> ulong.MaxValue
        var gray = new byte[18 * 16];
        for (int y = 0; y < 16; y++)
            for (int x = 0; x < 18; x++)
                gray[y * 18 + x] = (byte)(252 - x * 14);

        Assert.Equal(ulong.MaxValue, index.ComputeDHash64FromGrayscale(gray, 18, 16));
    }

    [Fact]
    public void VGEO_087_ComputeDHash64FromRgba_AlphaZeroHiddenGradientNeutralizedToWhite()
    {
        using var index = new PerceptualHashIndex();
        var rgba = new byte[18 * 16 * 4];
        for (int y = 0; y < 16; y++)
        {
            for (int x = 0; x < 18; x++)
            {
                int off = (y * 18 + x) * 4;
                rgba[off] = (byte)(252 - x * 14);
                rgba[off + 1] = (byte)(252 - x * 14);
                rgba[off + 2] = (byte)(252 - x * 14);
                rgba[off + 3] = 0; // Fully transparent -> composites to uniform 255 white!
            }
        }

        Assert.Equal(0UL, index.ComputeDHash64FromRgba(rgba, 18, 16));
    }

    [Fact]
    public void VGEO_088_ComputeQualityScoreFromRgba_FlatTileIsZero_HighContrastIsHigh()
    {
        using var index = new PerceptualHashIndex();
        var flat = VisionGeoTestHelper.CreateSolidRgba(32, 32, 128, 128, 128);
        Assert.Equal(0, index.ComputeQualityScoreFromRgba(flat, 32, 32));

        var pattern = VisionGeoTestHelper.CreateAsymmetricPatternRgba(32, 32);
        int q = index.ComputeQualityScoreFromRgba(pattern, 32, 32);
        Assert.True(q >= 30, $"Expected high quality score for asymmetric pattern, got {q}");
    }

    [Fact]
    public void VGEO_089_InvalidDimensionsReturnZeroSafely()
    {
        using var index = new PerceptualHashIndex();
        Assert.Equal(0UL, index.ComputeDHash64FromGrayscale(new byte[10], 0, 10));
        Assert.Equal(0UL, index.ComputeDHash64FromRgba(new byte[10], 10, 10));
        Assert.Equal(0, index.ComputeQualityScoreFromRgba(new byte[10], 1, 1));
    }

    [Fact]
    public void VGEO_090_PostDisposeOperationsAreSafeNoOps()
    {
        var index = new PerceptualHashIndex();
        index.IndexPHash(0x1234UL, ActionDirective.BlockConnection, 50, TimeSpan.FromMinutes(5));
        index.Dispose();
        index.Dispose(); // idempotent

        Assert.Equal(0, index.EntryCount);
        Assert.False(index.TryFindNearMatchPHash(0x1234UL, 50, 4, out _, out _));
        Assert.Equal(0, index.SaveEncryptedSnapshot("ignored.mgdb", new byte[32]));
        Assert.Equal(0, index.LoadEncryptedSnapshot("ignored.mgdb", new byte[32]));
    }
}
