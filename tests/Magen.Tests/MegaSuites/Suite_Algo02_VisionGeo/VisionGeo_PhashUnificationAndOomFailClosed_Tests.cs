namespace Magen.Tests.MegaSuites.Suite_Algo02_VisionGeo;

using System;
using System.Collections.Generic;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

/// <summary>
/// VGEO-036..VGEO-062: Unified pHash space (AC-only median, DC excluded), 8,388,608-pixel OOM guard,
/// Fail-Closed Decide() on 8K/decompression bombs, and MIH mirror-invariant matching.
/// </summary>
public sealed class VisionGeo_PhashUnificationAndOomFailClosed_Tests
{
    [Fact]
    public void VGEO_036_ComputePhash_And_TryComputeHashAndMirror_ProduceExactSameHash()
    {
        var rgba = VisionGeoTestHelper.CreateAsymmetricPatternRgba(128, 128);
        var png = VisionGeoTestHelper.EncodeRgbaToPng(rgba, 128, 128);
        var channel = new ImagePhashChannel();

        ulong? ph1 = channel.ComputePhash(png);
        bool ok = ImagePhashChannel.TryComputeHashAndMirror(png, out ulong ph2, out _);

        Assert.True(ok);
        Assert.NotNull(ph1);
        Assert.Equal(ph1.Value, ph2);
        Assert.Equal(0, ImagePhashChannel.HammingDistance(ph1.Value, ph2));
    }

    [Fact]
    public void VGEO_037_ComputePhashFromRgba64x64_And_TryComputeHashAndMirrorFromRgba64x64_ExactMatch()
    {
        var rgba64 = VisionGeoTestHelper.CreateAsymmetricPatternRgba(64, 64);
        var channel = new ImagePhashChannel();

        ulong? ph1 = channel.ComputePhashFromRgba64x64(rgba64);
        bool ok = ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(rgba64, out ulong ph2, out _);

        Assert.True(ok);
        Assert.NotNull(ph1);
        Assert.Equal(ph1.Value, ph2);
    }

    [Fact]
    public void VGEO_038_PackDct64Hash_ExcludesDcCoefficient_Bit0IsAlwaysZero()
    {
        var dct = new float[64];
        dct[0] = 999999f; // Huge DC component must NEVER set bit 0
        for (int i = 1; i < 64; i++)
            dct[i] = i - 32f;

        ulong hash = ImagePhashChannel.PackDct64Hash(dct);
        Assert.Equal(0UL, hash & 1UL);
    }

    [Fact]
    public void VGEO_039_PackDct64Hash_UsesAcMedianThreshold_BalancedPopCount()
    {
        var dct = new float[64];
        dct[0] = 5000f;
        for (int i = 1; i < 64; i++)
            dct[i] = i; // Strictly increasing 1..63 -> median is 32 -> exactly 31 values > 32

        ulong hash = ImagePhashChannel.PackDct64Hash(dct);
        Assert.Equal(0UL, hash & 1UL);
        Assert.Equal(31, System.Numerics.BitOperations.PopCount(hash));
    }

    [Fact]
    public void VGEO_040_TryComputeHashAndMirror_DcBitZeroOnBothCanonicalAndMirror()
    {
        var rgba = VisionGeoTestHelper.CreateAsymmetricPatternRgba(64, 64);
        var png = VisionGeoTestHelper.EncodeRgbaToPng(rgba);

        Assert.True(ImagePhashChannel.TryComputeHashAndMirror(png, out ulong hash, out ulong mirror));
        Assert.Equal(0UL, hash & 1UL);
        Assert.Equal(0UL, mirror & 1UL);
    }

    [Fact]
    public void VGEO_041_O1MirrorHash_MatchesActuallyHorizontallyFlippedImage()
    {
        var origRgba = VisionGeoTestHelper.CreateAsymmetricPatternRgba(64, 64, mirrorHorizontally: false);
        var flipRgba = VisionGeoTestHelper.CreateAsymmetricPatternRgba(64, 64, mirrorHorizontally: true);

        Assert.True(ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(origRgba, out ulong origHash, out ulong o1Mirror));
        Assert.True(ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(flipRgba, out ulong flipHash, out _));

        Assert.NotEqual(origHash, o1Mirror);
        int dist = ImagePhashChannel.HammingDistance(o1Mirror, flipHash);
        Assert.True(dist <= 2, $"O(1) DCT mirror hash should match actual horizontal flip; Hamming={dist}");
    }

    [Fact]
    public void VGEO_042_O1MirrorHash_EncodedPng_MatchesFlippedPng()
    {
        var origPng = VisionGeoTestHelper.EncodeRgbaToPng(VisionGeoTestHelper.CreateAsymmetricPatternRgba(128, 128, false), 128, 128);
        var flipPng = VisionGeoTestHelper.EncodeRgbaToPng(VisionGeoTestHelper.CreateAsymmetricPatternRgba(128, 128, true), 128, 128);

        Assert.True(ImagePhashChannel.TryComputeHashAndMirror(origPng, out _, out ulong o1Mirror));
        var channel = new ImagePhashChannel();
        ulong? flipHash = channel.ComputePhash(flipPng);

        Assert.NotNull(flipHash);
        Assert.True(ImagePhashChannel.HammingDistance(o1Mirror, flipHash.Value) <= 4);
    }

    [Fact]
    public void VGEO_043_TransparentPng_ComputePhash_ConsistentWithWhiteCompositedMirror()
    {
        var rgba = VisionGeoTestHelper.CreateAsymmetricPatternRgba(64, 64);
        for (int i = 0; i < rgba.Length; i += 8)
            rgba[i + 3] = 0; // Half transparent

        var png = VisionGeoTestHelper.EncodeRgbaToPng(rgba);
        var channel = new ImagePhashChannel();
        ulong? ph1 = channel.ComputePhash(png);
        Assert.True(ImagePhashChannel.TryComputeHashAndMirror(png, out ulong ph2, out _));
        Assert.Equal(ph1, ph2);
    }

    [Fact]
    public void VGEO_044_ComputePhash_DeterministicAcrossRepeatedCalls()
    {
        var png = VisionGeoTestHelper.EncodeRgbaToPng(VisionGeoTestHelper.CreateAsymmetricPatternRgba(64, 64));
        var channel = new ImagePhashChannel();

        Assert.Equal(channel.ComputePhash(png), channel.ComputePhash(png));
    }

    [Fact]
    public void VGEO_045_ComputePhashFromRgba64x64_ReturnsNullOnUndersizedBuffer()
    {
        var channel = new ImagePhashChannel();
        Assert.Null(channel.ComputePhashFromRgba64x64(new byte[128]));
    }

    [Fact]
    public void VGEO_046_TryComputeHashAndMirror_ReturnsFalseOnEmptyInput()
    {
        Assert.False(ImagePhashChannel.TryComputeHashAndMirror(ReadOnlySpan<byte>.Empty, out _, out _));
        Assert.False(ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(new byte[64], out _, out _));
    }

    [Theory]
    [InlineData("VGEO-047", 7680, 4320)]   // 8K UHD (33.1M pixels > MaxDecodedPixels)
    [InlineData("VGEO-048", 20000, 2)]     // Single-axis strip bomb (> 16,384)
    [InlineData("VGEO-049", 2, 20000)]     // Vertical strip bomb (> 16,384)
    [InlineData("VGEO-050", 0, 100)]       // Zero width
    [InlineData("VGEO-051", 100, -5)]      // Negative height
    public void ComputePhash_And_Decide_RejectHeaderBombsFailClosed(string testId, int w, int h)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var bomb = VisionGeoTestHelper.CreateSyntheticPngHeaderBomb(w, h);
        var channel = new ImagePhashChannel();

        Assert.Null(channel.ComputePhash(bomb));
        Assert.False(ImagePhashChannel.TryComputeHashAndMirror(bomb, out _, out _));

        var decision = channel.Decide(bomb);
        Assert.NotEqual(ActionDirective.Allow, decision.Directive);
        Assert.Equal(ActionDirective.BlockConnection, decision.Directive);
        Assert.Equal(ReasonCode.FailClosedError, decision.Reason);
    }

    [Fact]
    public void VGEO_052_GifHeaderBomb_RejectedFailClosed()
    {
        var gifBomb = VisionGeoTestHelper.CreateSyntheticGifHeaderBomb(18000, 2000);
        var channel = new ImagePhashChannel();

        Assert.Null(channel.ComputePhash(gifBomb));
        var decision = channel.Decide(gifBomb);
        Assert.Equal(ActionDirective.BlockConnection, decision.Directive);
        Assert.Equal(ReasonCode.FailClosedError, decision.Reason);
    }

    [Fact]
    public void VGEO_053_Decide_CorruptOrEmptyBytes_NeverReturnsAllow_FailClosed()
    {
        var channel = new ImagePhashChannel(new HashSet<ulong> { 0x123456789ABCDEF0UL });

        var dEmpty = channel.Decide(ReadOnlySpan<byte>.Empty);
        Assert.NotEqual(ActionDirective.Allow, dEmpty.Directive);
        Assert.Equal(ReasonCode.FailClosedError, dEmpty.Reason);

        var dCorrupt = channel.Decide(new byte[] { 0x01, 0x02, 0x03, 0x04, 0x05 });
        Assert.NotEqual(ActionDirective.Allow, dCorrupt.Directive);
        Assert.Equal(ReasonCode.FailClosedError, dCorrupt.Reason);
    }

    [Fact]
    public void VGEO_054_MaxDecodedBufferPixels_ConstantIsExactly8388608()
    {
        Assert.Equal(8_388_608L, ImagePhashChannel.MaxDecodedBufferPixels);
    }

    [Fact]
    public void VGEO_055_MihIndex_Over32Hashes_ExactAndHamming1To4Recall100Percent()
    {
        var set = new HashSet<ulong>();
        ulong target = 0x5A5A_C3C3_9966_AA55UL & ~1UL;
        set.Add(target);
        for (ulong i = 1; i <= 64; i++)
            set.Add((i * 0x9E3779B97F4A7C15UL) & ~1UL);

        var channel = new ImagePhashChannel(set);

        Assert.True(channel.IsNearMatch(target, threshold: 0));
        // 1-bit flip
        Assert.True(channel.IsNearMatch(target ^ (1UL << 5), threshold: 1));
        // 4-bit flip across all 4 partitions (pigeonhole boundary case!)
        ulong dist4 = target ^ (1UL << 2) ^ (1UL << 18) ^ (1UL << 34) ^ (1UL << 50);
        Assert.True(channel.IsNearMatch(dist4, threshold: 4));
        Assert.False(channel.IsNearMatch(dist4, threshold: 3));
    }

    [Fact]
    public void VGEO_056_UnrolledPopcntPath_ThresholdGreaterThan4()
    {
        var set = new HashSet<ulong>();
        ulong target = 0xF0F0_0F0F_AAAA_5554UL;
        set.Add(target);
        for (ulong i = 1; i <= 40; i++)
            set.Add(i * 0x1111111111111110UL);

        var channel = new ImagePhashChannel(set);
        ulong dist8 = target ^ 0x0000_0000_0000_03FCUL; // 8 bits flipped
        Assert.True(channel.IsNearMatch(dist8, threshold: 8));
        Assert.False(channel.IsNearMatch(dist8, threshold: 7));
    }

    [Fact]
    public void VGEO_057_IsNearMatch_NegativeThresholdOrEmptySetReturnsFalse()
    {
        var empty = new ImagePhashChannel();
        Assert.False(empty.HasKnownHashes);
        Assert.False(empty.IsNearMatch(0x1234UL, 10));

        var loaded = new ImagePhashChannel(new HashSet<ulong> { 0x1234UL });
        Assert.False(loaded.IsNearMatch(0x1234UL, -1));
    }

    [Fact]
    public void VGEO_058_Decide_KnownBadImageReturnsDecisiveBlock()
    {
        var png = VisionGeoTestHelper.EncodeRgbaToPng(VisionGeoTestHelper.CreateAsymmetricPatternRgba(64, 64));
        var probe = new ImagePhashChannel();
        ulong hash = probe.ComputePhash(png)!.Value;

        var channel = new ImagePhashChannel(new HashSet<ulong> { hash });
        var decision = channel.Decide(png);

        Assert.Equal(ActionDirective.BlockConnection, decision.Directive);
        Assert.Equal(ReasonCode.DecisiveBlock, decision.Reason);
    }

    [Fact]
    public void VGEO_059_IsNearMatchMirrorInvariant_CatchesFlippedKnownBadImage()
    {
        var origPng = VisionGeoTestHelper.EncodeRgbaToPng(VisionGeoTestHelper.CreateAsymmetricPatternRgba(128, 128, false), 128, 128);
        var flipPng = VisionGeoTestHelper.EncodeRgbaToPng(VisionGeoTestHelper.CreateAsymmetricPatternRgba(128, 128, true), 128, 128);

        var probe = new ImagePhashChannel();
        ulong origHash = probe.ComputePhash(origPng)!.Value;

        var channel = new ImagePhashChannel(new HashSet<ulong> { origHash });
        bool matched = channel.IsNearMatchMirrorInvariant(flipPng, maxHammingDistance: 4, out ulong matchedHash);

        Assert.True(matched);
        Assert.NotEqual(0UL, matchedHash);
    }

    [Fact]
    public void VGEO_060_TryLookupMirrorInvariant_BlockDominatesAllowAcrossOrientations()
    {
        using var index = new PerceptualHashIndex();
        ulong origHash = 0x1122_3344_5566_7788UL;
        ulong mirrorHash = 0x8877_6655_4433_2210UL;

        index.IndexPHash(origHash, ActionDirective.Allow, intensityBucket: 80, TimeSpan.FromMinutes(10));
        index.IndexPHash(mirrorHash, ActionDirective.BlockConnection, intensityBucket: 40, TimeSpan.FromMinutes(10));

        var channel = new ImagePhashChannel(perceptualHashIndex: index);
        bool hit = channel.TryLookupMirrorInvariant(origHash, mirrorHash, activeIntensity: 60, out var verdict, out _);

        Assert.True(hit);
        Assert.Equal(ActionDirective.BlockConnection, verdict);
    }

    [Fact]
    public void VGEO_061_IndexMirrorInvariant_IndexesBothCanonicalAndMirror()
    {
        using var index = new PerceptualHashIndex();
        var channel = new ImagePhashChannel(perceptualHashIndex: index);
        ulong h = 0xAAAA_BBBB_CCCC_DDD0UL;
        ulong m = 0x1111_2222_3333_4440UL;

        channel.IndexMirrorInvariant(h, m, ActionDirective.BlockConnection, 50, TimeSpan.FromMinutes(5));

        Assert.True(index.TryFindNearMatchPHash(h, 50, 0, out var v1, out _));
        Assert.True(index.TryFindNearMatchPHash(m, 50, 0, out var v2, out _));
        Assert.Equal(ActionDirective.BlockConnection, v1);
        Assert.Equal(ActionDirective.BlockConnection, v2);
    }

    [Fact]
    public void VGEO_062_TryReadFastHeaderDimensions_ParsesPngAndGifAccurately()
    {
        var pngBomb = VisionGeoTestHelper.CreateSyntheticPngHeaderBomb(7680, 4320);
        Assert.True(ImagePhashChannel.TryReadFastHeaderDimensions(pngBomb, out int pw, out int ph));
        Assert.Equal(7680, pw);
        Assert.Equal(4320, ph);

        var gifBomb = VisionGeoTestHelper.CreateSyntheticGifHeaderBomb(12000, 9000);
        Assert.True(ImagePhashChannel.TryReadFastHeaderDimensions(gifBomb, out int gw, out int gh));
        Assert.Equal(12000, gw);
        Assert.Equal(9000, gh);
    }
}
