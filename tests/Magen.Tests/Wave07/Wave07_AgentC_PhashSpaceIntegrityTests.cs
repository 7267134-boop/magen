using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Shared;
using SkiaSharp;
using Xunit;

namespace Magen.Tests.Wave07;

/// <summary>
/// Wave 07 Agent C (SCR-20261222-07): ImagePhashChannel Hash-Space Separation (HIGH-69) —
/// verifies strict isolation between PerceptualHashSpace.PHash (DCT) and PerceptualHashSpace.DHash,
/// mirror-invariant Block-dominates-Allow, real image resize/mirror/brightness recall, and concurrency.
/// </summary>
public sealed class Wave07_AgentC_PhashSpaceIntegrityTests
{
    private sealed class RecordingPerceptualHashIndex : IPerceptualHashIndex
    {
        public readonly List<(string Method, ulong Hash)> Calls = new();

        public int Count => 0;
        public long PolicyEpoch => 1;

        public void Index(ulong dHash64, ActionDirective directive, byte intensityBucket, TimeSpan ttl)
            => Calls.Add(("IndexDHash", dHash64));

        public void IndexPHash(ulong pHash64, ActionDirective directive, byte intensityBucket, TimeSpan ttl)
            => Calls.Add(("IndexPHash", pHash64));

        public bool TryFindNearMatch(ulong dHash64, byte activeIntensity, int maxHammingDistance, out ActionDirective verdict, out int matchedDistance)
        {
            Calls.Add(("FindDHash", dHash64));
            verdict = ActionDirective.Allow;
            matchedDistance = int.MaxValue;
            return false;
        }

        public bool TryFindNearMatchPHash(ulong pHash64, byte activeIntensity, int maxHammingDistance, out ActionDirective verdict, out int matchedDistance)
        {
            Calls.Add(("FindPHash", pHash64));
            verdict = ActionDirective.Allow;
            matchedDistance = int.MaxValue;
            return false;
        }

        public ulong ComputeDHash64FromGrayscale(ReadOnlySpan<byte> grayscale, int width, int height) => 0UL;
        public ulong ComputeDHash64FromRgba(ReadOnlySpan<byte> rgba, int width, int height) => 0UL;
        public void AdvancePolicyEpoch() { }
        public void Clear() { }
    }

    private static byte[] CreateAsymmetricSceneRgba64(int seed, bool flipHorizontal, int brightnessOffset = 0)
    {
        byte[] rgba = new byte[64 * 64 * 4];
        for (int y = 0; y < 64; y++)
        {
            for (int x = 0; x < 64; x++)
            {
                int sx = flipHorizontal ? (63 - x) : x;
                int v1 = ((sx * 3 + seed * 17) ^ (y * 5 + seed * 11)) & 0xFF;
                int v2 = ((sx * sx) / 20 + (y * 3)) & 0xFF;
                int r = Math.Clamp((v1 * 2 + v2) / 3 + brightnessOffset, 0, 255);
                int g = Math.Clamp(((sx * 4 + y * 2 + seed * 7) & 0xFF) + brightnessOffset, 0, 255);
                int b = Math.Clamp(((255 - sx * 3 + y * 2 + seed * 13) & 0xFF) + brightnessOffset, 0, 255);
                int off = (y * 64 + x) * 4;
                rgba[off] = (byte)r;
                rgba[off + 1] = (byte)g;
                rgba[off + 2] = (byte)b;
                rgba[off + 3] = 255;
            }
        }
        return rgba;
    }

    private static byte[] EncodeRgbaToPng(byte[] rgba, int width, int height)
    {
        var info = new SKImageInfo(width, height, SKColorType.Rgba8888, SKAlphaType.Opaque);
        using var bmp = new SKBitmap(info);
        rgba.AsSpan().CopyTo(bmp.GetPixelSpan());
        using var img = SKImage.FromBitmap(bmp);
        using var data = img.Encode(SKEncodedImageFormat.Png, 100);
        return data.ToArray();
    }

    // =========================================================================
    // GROUP 1: Direct PHash Space Routing (Zero DHash Calls)
    // =========================================================================

    [Fact]
    public void W07C_001_RecordingIndex_IndexAndLookupMirrorInvariant_CallsOnlyPHashMethods()
    {
        var rec = new RecordingPerceptualHashIndex();
        var channel = new ImagePhashChannel(perceptualHashIndex: rec);
        const ulong h = 0x1234_5678_9ABC_DEF0UL;
        const ulong m = 0x0FED_CBA9_8765_4320UL;

        channel.IndexMirrorInvariant(h, m, ActionDirective.BlockConnection, 50, TimeSpan.FromMinutes(10));
        channel.TryLookupMirrorInvariant(h, m, 50, out _, out _);

        Assert.Equal(4, rec.Calls.Count);
        Assert.Equal(("IndexPHash", h), rec.Calls[0]);
        Assert.Equal(("IndexPHash", m), rec.Calls[1]);
        Assert.Equal(("FindPHash", h), rec.Calls[2]);
        Assert.Equal(("FindPHash", m), rec.Calls[3]);
    }

    [Fact]
    public void W07C_002_RecordingIndex_SymmetricHash_CallsPHashOnceOnly()
    {
        var rec = new RecordingPerceptualHashIndex();
        var channel = new ImagePhashChannel(perceptualHashIndex: rec);
        const ulong sym = 0x3C3C_5A5A_6666_9990UL;

        channel.IndexMirrorInvariant(sym, sym, ActionDirective.BlockConnection, 50, TimeSpan.FromMinutes(10));
        channel.TryLookupMirrorInvariant(sym, sym, 50, out _, out _);

        Assert.Equal(2, rec.Calls.Count);
        Assert.Equal(("IndexPHash", sym), rec.Calls[0]);
        Assert.Equal(("FindPHash", sym), rec.Calls[1]);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    public void W07C_003_IndexPHashDirect_HitByImagePhashChannelAtHamming0To4(int bitFlips)
    {
        using var index = new PerceptualHashIndex();
        var channel = new ImagePhashChannel(perceptualHashIndex: index);
        const ulong baseHash = 0x5A3C_96A5_C35A_6930UL;
        const ulong mirrorHash = 0xA5C3_695A_3CA5_96C0UL;

        index.IndexPHash(baseHash, ActionDirective.BlockConnection, 40, TimeSpan.FromMinutes(10));

        ulong query = baseHash;
        for (int b = 0; b < bitFlips; b++)
            query ^= 1UL << (b * 15 + 1); // spread across partitions

        bool hit = channel.TryLookupMirrorInvariant(query, mirrorHash, activeIntensity: 60, out var verdict, out int dist);

        Assert.True(hit);
        Assert.Equal(ActionDirective.BlockConnection, verdict);
        Assert.Equal(bitFlips, dist);
    }

    [Fact]
    public void W07C_004_IndexMirrorInvariant_VisibleInPHashSpace_InvisibleInDHashSpace()
    {
        using var index = new PerceptualHashIndex();
        var channel = new ImagePhashChannel(perceptualHashIndex: index);
        const ulong h = 0x2468_ACE0_1357_9BD0UL;
        const ulong m = 0xDB97_5310_ECA8_6420UL;

        channel.IndexMirrorInvariant(h, m, ActionDirective.BlockConnection, 50, TimeSpan.FromMinutes(10));

        // PHash space MUST hit both
        Assert.True(index.TryFindNearMatchPHash(h, 50, 4, out var ph1, out int d1));
        Assert.True(index.TryFindNearMatchPHash(m, 50, 4, out var ph2, out int d2));
        Assert.Equal(ActionDirective.BlockConnection, ph1);
        Assert.Equal(ActionDirective.BlockConnection, ph2);
        Assert.Equal(0, d1);
        Assert.Equal(0, d2);

        // DHash space MUST miss both
        Assert.False(index.TryFindNearMatch(h, 50, 4, out _, out _));
        Assert.False(index.TryFindNearMatch(m, 50, 4, out _, out _));
    }

    [Fact]
    public void W07C_005_IndexOverride_RoutesToOverridePHashSpace()
    {
        using var primary = new PerceptualHashIndex();
        using var over = new PerceptualHashIndex();
        var channel = new ImagePhashChannel(perceptualHashIndex: primary);
        const ulong h = 0x7123_4567_89AB_CDE0UL;
        const ulong m = 0x1723_4567_89AB_CDE0UL;

        channel.IndexMirrorInvariant(h, m, ActionDirective.BlockConnection, 50, TimeSpan.FromMinutes(10), indexOverride: over);

        Assert.False(channel.TryLookupMirrorInvariant(h, m, 50, out _, out _));
        Assert.True(channel.TryLookupMirrorInvariant(h, m, 50, out var v, out _, indexOverride: over));
        Assert.Equal(ActionDirective.BlockConnection, v);
    }

    [Fact]
    public void W07C_006_NullIndex_ReturnsFalseAndNoOpsSafely()
    {
        var channel = new ImagePhashChannel(perceptualHashIndex: null);
        channel.IndexMirrorInvariant(0x1234_5678_9ABC_DEF0UL, 0x0FED_CBA9_8765_4320UL, ActionDirective.BlockConnection, 50, TimeSpan.FromMinutes(5));
        Assert.False(channel.TryLookupMirrorInvariant(0x1234_5678_9ABC_DEF0UL, 0x0FED_CBA9_8765_4320UL, 50, out _, out _));
    }

    // =========================================================================
    // GROUP 2: Cross-Space Collision Immunity (DHash vs PHash)
    // =========================================================================

    [Theory]
    [InlineData(0x5555_AAAA_3333_CCC0UL, 0)]
    [InlineData(0x5555_AAAA_3333_CCC0UL, 1)]
    [InlineData(0x5555_AAAA_3333_CCC0UL, 2)]
    [InlineData(0x5555_AAAA_3333_CCC0UL, 4)]
    [InlineData(0x0F0F_F0F0_1234_5670UL, 0)]
    [InlineData(0x9876_5432_10FE_DCA0UL, 0)]
    [InlineData(0x369C_F258_BE14_7AD0UL, 0)]
    [InlineData(0xCAFE_BABE_DEAD_BEE0UL, 0)]
    public void W07C_007_DHashBlockedEntry_NeverMatchesImagePhashChannelLookup(ulong sharedBits, int flipBits)
    {
        using var index = new PerceptualHashIndex();
        var channel = new ImagePhashChannel(perceptualHashIndex: index);

        // Index in DHash space ONLY
        index.Index(sharedBits, ActionDirective.BlockConnection, 10, TimeSpan.FromMinutes(10));

        ulong query = sharedBits;
        for (int i = 0; i < flipBits; i++) query ^= 1UL << (i * 16 + 2);

        // ImagePhashChannel queries PHash space -> MUST NOT collide!
        Assert.False(channel.TryLookupMirrorInvariant(query, query ^ 0xFF00UL, activeIntensity: 100, out _, out _));
        // DHash space itself MUST still match
        Assert.True(index.TryFindNearMatch(query, activeIntensity: 100, 4, out var dVerdict, out _));
        Assert.Equal(ActionDirective.BlockConnection, dVerdict);
    }

    [Theory]
    [InlineData(0x1111_2222_3333_4440UL, ActionDirective.Allow, ActionDirective.BlockConnection)]
    [InlineData(0x5555_6666_7777_8880UL, ActionDirective.BlockConnection, ActionDirective.Allow)]
    [InlineData(0x9999_AAAA_BBBB_CCC0UL, ActionDirective.Allow, ActionDirective.BlockConnection)]
    [InlineData(0xDDDD_EEEE_1234_5670UL, ActionDirective.BlockConnection, ActionDirective.Allow)]
    public void W07C_008_ConflictingVerdictsSameBitsInDHashAndPHash_RemainIndependent(
        ulong bits, ActionDirective dHashDir, ActionDirective pHashDir)
    {
        using var index = new PerceptualHashIndex();
        var channel = new ImagePhashChannel(perceptualHashIndex: index);

        index.Index(bits, dHashDir, 50, TimeSpan.FromMinutes(10));
        channel.IndexMirrorInvariant(bits, bits ^ 0x0000_0000_FFFF_0000UL, pHashDir, 50, TimeSpan.FromMinutes(10));

        Assert.True(index.TryFindNearMatch(bits, 50, 0, out var gotD, out _));
        Assert.True(channel.TryLookupMirrorInvariant(bits, bits ^ 0x0000_0000_FFFF_0000UL, 50, out var gotP, out _));

        Assert.Equal(dHashDir, gotD);
        Assert.Equal(pHashDir, gotP);
    }

    // =========================================================================
    // GROUP 3: Block Dominance & Hamming Boundary (0..5)
    // =========================================================================

    [Fact]
    public void W07C_009_Hamming5_MissesInPHashSpace()
    {
        using var index = new PerceptualHashIndex();
        var channel = new ImagePhashChannel(perceptualHashIndex: index);
        const ulong h = 0x5A5A_3C3C_6969_9690UL;
        const ulong m = 0xA5A5_C3C3_9696_6960UL;

        channel.IndexMirrorInvariant(h, m, ActionDirective.BlockConnection, 50, TimeSpan.FromMinutes(10));

        // Flip 5 bits -> outside Hamming <= 4
        ulong far = h ^ 0x0001_0001_0001_0006UL; // 5 bits
        Assert.False(channel.TryLookupMirrorInvariant(far, far ^ 0x0F0F_0F0F_0F0F_0F00UL, 50, out _, out _));
    }

    [Fact]
    public void W07C_010_BlockDominatesAllow_CanonicalVsMirror_ReturnsBlockDistance()
    {
        using var index = new PerceptualHashIndex();
        var channel = new ImagePhashChannel(perceptualHashIndex: index);
        const ulong h = 0x2468_1357_ACE0_BDF0UL;
        const ulong m = 0xFDB0_ECA7_5318_6420UL;

        index.IndexPHash(h, ActionDirective.Allow, 80, TimeSpan.FromMinutes(10));
        index.IndexPHash(m, ActionDirective.BlockConnection, 30, TimeSpan.FromMinutes(10));

        bool hit = channel.TryLookupMirrorInvariant(h, m ^ 0x4UL, activeIntensity: 50, out var v, out int dist);
        Assert.True(hit);
        Assert.Equal(ActionDirective.BlockConnection, v);
        Assert.Equal(1, dist);
    }

    // =========================================================================
    // GROUP 4: Real Image Pipeline — Mirror, Resize, Brightness, Uniform
    // =========================================================================

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    public void W07C_011_RealAsymmetricScene_HorizontalFlip_HitsPHashAndMissesDHash(int seed)
    {
        using var index = new PerceptualHashIndex();
        var channel = new ImagePhashChannel(perceptualHashIndex: index);

        byte[] origRgba = CreateAsymmetricSceneRgba64(seed, flipHorizontal: false);
        byte[] flipRgba = CreateAsymmetricSceneRgba64(seed, flipHorizontal: true);

        Assert.True(ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(origRgba, out ulong hOrig, out ulong hMirror));
        Assert.True(ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(flipRgba, out ulong fOrig, out ulong fMirror));
        Assert.NotEqual(0UL, hOrig);

        channel.IndexMirrorInvariant(hOrig, hMirror, ActionDirective.BlockConnection, 40, TimeSpan.FromMinutes(10));

        Assert.True(channel.TryLookupMirrorInvariant(fOrig, fMirror, 60, out var verdict, out int dist));
        Assert.Equal(ActionDirective.BlockConnection, verdict);
        Assert.True(dist <= 4);

        // Must NOT leak into DHash space
        Assert.False(index.TryFindNearMatch(fOrig, 60, 4, out _, out _));
    }

    [Fact]
    public void W07C_012_RealPngEncodeAndBrightnessShift_HitsPHashSpace()
    {
        using var index = new PerceptualHashIndex();
        var channel = new ImagePhashChannel(perceptualHashIndex: index);

        byte[] pngOrig = EncodeRgbaToPng(CreateAsymmetricSceneRgba64(7, false, 0), 64, 64);
        byte[] pngBright = EncodeRgbaToPng(CreateAsymmetricSceneRgba64(7, false, 15), 64, 64);

        Assert.True(ImagePhashChannel.TryComputeHashAndMirror(pngOrig, out ulong h1, out ulong m1));
        Assert.True(ImagePhashChannel.TryComputeHashAndMirror(pngBright, out ulong h2, out ulong m2));

        channel.IndexMirrorInvariant(h1, m1, ActionDirective.BlockConnection, 50, TimeSpan.FromMinutes(10));
        Assert.True(channel.TryLookupMirrorInvariant(h2, m2, 50, out var v, out int d));
        Assert.Equal(ActionDirective.BlockConnection, v);
        Assert.True(d <= 4);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(128)]
    [InlineData(255)]
    public void W07C_013_SolidUniformImage_ProducesZeroHashAndDoesNotPolluteIndex(byte gray)
    {
        using var index = new PerceptualHashIndex();
        var channel = new ImagePhashChannel(perceptualHashIndex: index);

        byte[] rgba = new byte[64 * 64 * 4];
        for (int i = 0; i < rgba.Length; i += 4)
        {
            rgba[i] = gray; rgba[i + 1] = gray; rgba[i + 2] = gray; rgba[i + 3] = 255;
        }

        Assert.True(ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(rgba, out ulong h, out ulong m));
        Assert.Equal(0UL, h);
        Assert.Equal(0UL, m);

        channel.IndexMirrorInvariant(h, m, ActionDirective.BlockConnection, 50, TimeSpan.FromMinutes(10));
        Assert.Equal(0, index.EntryCount);
        Assert.False(channel.TryLookupMirrorInvariant(h, m, 50, out _, out _));
    }

    // =========================================================================
    // GROUP 5: Intensity Monotonicity, PolicyEpoch, Snapshot & Concurrency
    // =========================================================================

    [Theory]
    [InlineData(40, 60, true)]  // Block @ 40 applies at 60
    [InlineData(60, 40, false)] // Block @ 60 does NOT apply at 40
    [InlineData(50, 50, true)]
    public void W07C_014_PHashBlockIntensityMonotonicity(byte bucket, byte active, bool expectedHit)
    {
        using var index = new PerceptualHashIndex();
        var channel = new ImagePhashChannel(perceptualHashIndex: index);
        const ulong h = 0x5A3C_F00F_1234_5670UL;
        const ulong m = 0xA5C3_0FF0_1234_5670UL;

        channel.IndexMirrorInvariant(h, m, ActionDirective.BlockConnection, bucket, TimeSpan.FromMinutes(10));
        bool hit = channel.TryLookupMirrorInvariant(h, m, active, out var v, out _);
        Assert.Equal(expectedHit, hit);
        if (expectedHit) Assert.Equal(ActionDirective.BlockConnection, v);
    }

    [Theory]
    [InlineData(80, 50, true)]  // Allow @ 80 applies at 50
    [InlineData(40, 80, false)] // Allow @ 40 does NOT apply at 80
    public void W07C_015_PHashAllowIntensityMonotonicity(byte bucket, byte active, bool expectedHit)
    {
        using var index = new PerceptualHashIndex();
        var channel = new ImagePhashChannel(perceptualHashIndex: index);
        const ulong h = 0x3333_CCCC_5555_AAA0UL;
        const ulong m = 0xCCCC_3333_AAAA_5550UL;

        channel.IndexMirrorInvariant(h, m, ActionDirective.Allow, bucket, TimeSpan.FromMinutes(10));
        bool hit = channel.TryLookupMirrorInvariant(h, m, active, out var v, out _);
        Assert.Equal(expectedHit, hit);
        if (expectedHit) Assert.Equal(ActionDirective.Allow, v);
    }

    [Fact]
    public void W07C_016_EncryptedSnapshotRoundtrip_PreservesPHashSpaceIsolation()
    {
        string tmp = Path.Combine(Path.GetTempPath(), $"magen_w07c_snap_{Guid.NewGuid():N}.bin");
        byte[] key = new byte[32];
        for (int i = 0; i < 32; i++) key[i] = (byte)(i * 7 + 13);
        const ulong h = 0x1357_9BDF_2468_ACE0UL;
        const ulong m = 0xECA8_6420_FDB9_7530UL;
        try
        {
            using (var writer = new PerceptualHashIndex())
            {
                var chW = new ImagePhashChannel(perceptualHashIndex: writer);
                chW.IndexMirrorInvariant(h, m, ActionDirective.BlockConnection, 50, TimeSpan.FromMinutes(10));
                int saved = writer.SaveEncryptedSnapshot(tmp, key);
                Assert.True(saved >= 2);
            }

            using (var reader = new PerceptualHashIndex())
            {
                int loaded = reader.LoadEncryptedSnapshot(tmp, key);
                Assert.True(loaded >= 2);
                var chR = new ImagePhashChannel(perceptualHashIndex: reader);
                Assert.True(chR.TryLookupMirrorInvariant(h, m, 50, out var v, out _));
                Assert.Equal(ActionDirective.BlockConnection, v);
                // Must NOT bleed into DHash space after reload
                Assert.False(reader.TryFindNearMatch(h, 50, out _));
            }
        }
        finally
        {
            if (File.Exists(tmp)) File.Delete(tmp);
        }
    }

    [Fact]
    public void W07C_017_ConcurrentPHashAndDHashOperations_ZeroCrossSpaceLeakage()
    {
        using var index = new PerceptualHashIndex();
        var channel = new ImagePhashChannel(perceptualHashIndex: index);

        const ulong pOnly = 0x5A3C_96A5_1122_3340UL;
        const ulong dOnly = 0xA5C3_695A_4433_2210UL;

        channel.IndexMirrorInvariant(pOnly, pOnly ^ 0xFF00_0000UL, ActionDirective.BlockConnection, 40, TimeSpan.FromMinutes(10));
        index.Index(dOnly, ActionDirective.BlockConnection, 40, TimeSpan.FromMinutes(10));

        Parallel.For(0, 8, worker =>
        {
            for (int i = 0; i < 150; i++)
            {
                ulong noise = 0x3C3C_5A5A_0000_0000UL ^ ((ulong)(worker + 1) << 16) ^ (ulong)(i << 1);
                if ((i & 1) == 0)
                    channel.IndexMirrorInvariant(noise, noise ^ 0x00F0UL, ActionDirective.Allow, 80, TimeSpan.FromMinutes(5));
                else
                    index.Index(noise, ActionDirective.BlockConnection, 40, TimeSpan.FromMinutes(5));

                Assert.True(channel.TryLookupMirrorInvariant(pOnly, pOnly ^ 0xFF00_0000UL, 60, out var pv, out _));
                Assert.Equal(ActionDirective.BlockConnection, pv);
                Assert.False(index.TryFindNearMatch(pOnly, 60, 0, out _, out _));

                Assert.True(index.TryFindNearMatch(dOnly, 60, 0, out var dv, out _));
                Assert.Equal(ActionDirective.BlockConnection, dv);
                Assert.False(channel.TryLookupMirrorInvariant(dOnly, dOnly ^ 0xFF00_0000UL, 60, out _, out _));
            }
        });
    }
}
