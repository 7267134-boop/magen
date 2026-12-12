namespace Magen.Tests.MegaSuites.Suite_Algo02_VisionGeo;

using System;
using Magen.Inspect;
using SkiaSharp;
using Xunit;

/// <summary>
/// VGEO-001..VGEO-035: Alpha white-compositing, overlapping Peak-4x4 border-dilution/C6 crowd guard,
/// and recursive RequiredFrame + DisposalMethod EvaluateAnimatedAware tests.
/// </summary>
public sealed class VisionGeo_AlphaPeakCellAndAnimated_Tests
{
    private readonly PixelHeuristicsEngine _engine = new();

    [Fact]
    public void VGEO_001_CompositeUnpremulOntoWhite_FullyTransparentBecomesPureWhite()
    {
        byte[] rgba = [214, 168, 138, 0];
        PixelHeuristicsEngine.CompositeUnpremulOntoWhite(rgba);

        Assert.Equal(255, rgba[0]);
        Assert.Equal(255, rgba[1]);
        Assert.Equal(255, rgba[2]);
        Assert.Equal(255, rgba[3]);
    }

    [Fact]
    public void VGEO_002_CompositeUnpremulOntoWhite_HalfAlphaBlendsOntoWhite()
    {
        byte[] rgba = [0, 0, 0, 128];
        PixelHeuristicsEngine.CompositeUnpremulOntoWhite(rgba);

        Assert.InRange(rgba[0], 126, 128);
        Assert.InRange(rgba[1], 126, 128);
        Assert.InRange(rgba[2], 126, 128);
        Assert.Equal(255, rgba[3]);
    }

    [Fact]
    public void VGEO_003_CompositeUnpremulOntoWhite_OpaquePixelUnchanged()
    {
        byte[] rgba = [210, 160, 130, 255];
        PixelHeuristicsEngine.CompositeUnpremulOntoWhite(rgba);

        Assert.Equal(210, rgba[0]);
        Assert.Equal(160, rgba[1]);
        Assert.Equal(130, rgba[2]);
        Assert.Equal(255, rgba[3]);
    }

    [Fact]
    public void VGEO_004_TryDecodeToRgba64x64_WiresCompositeUnpremulOntoWhiteForTransparentPng()
    {
        // Transparent PNG with hidden skin RGB under alpha=0
        var hiddenSkin = VisionGeoTestHelper.CreateSolidRgba(64, 64, 214, 168, 138, a: 0);
        var png = VisionGeoTestHelper.EncodeRgbaToPng(hiddenSkin);
        var decoded = new byte[VisionGeoTestHelper.RgbaLength];

        bool ok = PixelHeuristicsEngine.TryDecodeToRgba64x64(png, decoded);
        Assert.True(ok);
        // Must be composited to pure opaque white (255,255,255,255), NOT hidden skin or black!
        Assert.Equal(255, decoded[0]);
        Assert.Equal(255, decoded[1]);
        Assert.Equal(255, decoded[2]);
        Assert.Equal(255, decoded[3]);
    }

    [Fact]
    public void VGEO_005_TransparentPngWithHiddenSkinRgb_AllowedAfterWhiteCompositing()
    {
        var hiddenSkin = VisionGeoTestHelper.CreateSolidRgba(64, 64, 214, 168, 138, a: 0);
        var png = VisionGeoTestHelper.EncodeRgbaToPng(hiddenSkin);
        var verdict = _engine.AnalyzeWithIntensity(png, 75.0);

        Assert.NotNull(verdict);
        Assert.Equal(0.0, verdict.Value.SkinRatio);
        Assert.Equal(PixelVerdictAction.Allow, verdict.Value.Action);
    }

    [Fact]
    public void VGEO_006_TransparentStickerWithOpaqueSkinSubject_StillDetected()
    {
        // Transparent PNG with opaque skin torso in center
        var sticker = VisionGeoTestHelper.CreateLocalizedSkinRgba64(10, 14, 54, 60, bgR: 0, bgG: 0, bgB: 0, bgA: 0);
        var png = VisionGeoTestHelper.EncodeRgbaToPng(sticker);
        var verdict = _engine.AnalyzeWithIntensity(png, 60.0);

        Assert.NotNull(verdict);
        Assert.True(verdict.Value.SkinRatio > 0.35);
        Assert.NotEqual(PixelVerdictAction.Allow, verdict.Value.Action);
    }

    [Fact]
    public void VGEO_007_TryDecodeToRgba64x64_SkipsTinyIconWhenEnabled()
    {
        var tiny = VisionGeoTestHelper.CreateSolidRgba(32, 32, 214, 168, 138, 255);
        var png = VisionGeoTestHelper.EncodeRgbaToPng(tiny, 32, 32);
        var decoded = new byte[VisionGeoTestHelper.RgbaLength];

        bool ok = PixelHeuristicsEngine.TryDecodeToRgba64x64(png, decoded, out bool skippedTiny, skipTinyIcons: true);
        Assert.False(ok);
        Assert.True(skippedTiny);
    }

    [Fact]
    public void VGEO_008_TryDecodeToRgba64x64_DecodesTinyIconWhenSkipDisabled()
    {
        var tiny = VisionGeoTestHelper.CreateSolidRgba(32, 32, 214, 168, 138, 255);
        var png = VisionGeoTestHelper.EncodeRgbaToPng(tiny, 32, 32);
        var decoded = new byte[VisionGeoTestHelper.RgbaLength];

        bool ok = PixelHeuristicsEngine.TryDecodeToRgba64x64(png, decoded, out bool skippedTiny, skipTinyIcons: false);
        Assert.True(ok);
        Assert.False(skippedTiny);
    }

    [Fact]
    public void VGEO_009_TryDecodeToRgba64x64_RejectsEmptyAndUndersizedDestination()
    {
        Assert.False(PixelHeuristicsEngine.TryDecodeToRgba64x64(ReadOnlySpan<byte>.Empty, new byte[VisionGeoTestHelper.RgbaLength]));
        var png = VisionGeoTestHelper.EncodeRgbaToPng(VisionGeoTestHelper.CreateSolidRgba(64, 64, 100, 120, 140));
        Assert.False(PixelHeuristicsEngine.TryDecodeToRgba64x64(png, new byte[64]));
    }

    [Fact]
    public void VGEO_010_TryDecodeToRgba64x64_RejectsPngHeaderDecompressionBomb()
    {
        var bomb = VisionGeoTestHelper.CreateSyntheticPngHeaderBomb(20000, 20000);
        var decoded = new byte[VisionGeoTestHelper.RgbaLength];
        Assert.False(PixelHeuristicsEngine.TryDecodeToRgba64x64(bomb, decoded));
    }

    [Fact]
    public void VGEO_011_ComputePeak4x4CellSkinRatio_DetectsFullCellSkin()
    {
        // 16x16 skin block in top-left cell (0..16, 0..16) -> 6.25% global, 100% peak cell
        var rgba = VisionGeoTestHelper.CreateLocalizedSkinRgba64(0, 0, 16, 16);
        double peak = PixelHeuristicsEngine.ComputePeak4x4CellSkinRatio(rgba);

        Assert.True(peak > 0.95);
    }

    [Fact]
    public void VGEO_012_ComputePeak4x4CellSkinRatio_OverlappingWindowCatchesCenterBoundaryStraddler()
    {
        // 16x16 skin block centered at (32, 32): spans (24..40, 24..40), splitting evenly across 4 non-overlapping cells!
        // With stride-8 overlapping 16x16 windows, window (24..40, 24..40) captures 100% of it!
        var rgba = VisionGeoTestHelper.CreateLocalizedSkinRgba64(24, 24, 40, 40);
        double peak = PixelHeuristicsEngine.ComputePeak4x4CellSkinRatio(rgba);

        Assert.True(peak > 0.95, $"Overlapping window must capture boundary-straddling subject; got {peak}");
    }

    [Fact]
    public void VGEO_013_ComputePeak4x4CellSkinRatio_UsesCalibratedFitzpatrickVI()
    {
        var cal = ModestyCalibrationTable.Default.Lookup(50.0);
        var rgba = VisionGeoTestHelper.CreateLocalizedSkinRgba64(24, 24, 40, 40, skinR: 45, skinG: 28, skinB: 22);
        double peak = PixelHeuristicsEngine.ComputePeak4x4CellSkinRatio(rgba, in cal);

        Assert.True(peak > 0.90);
    }

    [Fact]
    public void VGEO_014_ComputePeak4x4CellSkinRatio_ExcludesTransparentPaddingFromDenominator()
    {
        // 8x8 skin block surrounded by transparent padding (alpha=0)
        var rgba = VisionGeoTestHelper.CreateLocalizedSkinRgba64(24, 24, 32, 32, bgA: 0);
        double peak = PixelHeuristicsEngine.ComputePeak4x4CellSkinRatio(rgba);

        Assert.True(peak > 0.90);
    }

    [Fact]
    public void VGEO_015_ComputePeak4x4CellSkinRatio_ReturnsZeroOnUndersizedOrNonSkin()
    {
        Assert.Equal(0.0, PixelHeuristicsEngine.ComputePeak4x4CellSkinRatio(new byte[32]));
        var blue = VisionGeoTestHelper.CreateSolidRgba(64, 64, 20, 80, 200);
        Assert.Equal(0.0, PixelHeuristicsEngine.ComputePeak4x4CellSkinRatio(blue));
    }

    [Theory]
    [InlineData("VGEO-016", 35.0)]
    [InlineData("VGEO-017", 50.0)]
    [InlineData("VGEO-018", 70.0)]
    public void BorderDilutionAttack_GlobalSkinLow_PeakCellTriggersGrayEscalation(string testId, double intensity)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        // 16x16 exposed skin subject in lower-center (24..40, 32..48) wrapped in wide white border (global skin = 6.25%)
        var diluted = VisionGeoTestHelper.CreateLocalizedSkinRgba64(24, 32, 40, 48);
        var verdict = _engine.AnalyzeRgba64x64(diluted, intensity);

        Assert.True(verdict.SkinRatio < 0.08);
        Assert.Equal(PixelVerdictAction.GrayEscalateToAi, verdict.Action);
    }

    [Theory]
    [InlineData("VGEO-019", 40.0)]
    [InlineData("VGEO-020", 60.0)]
    public void C6CrowdSmallSubject_OverlappingWindowEscalatesToVisionAi(string testId, double intensity)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        // Small exposed figure in crowd positioned across cell boundary (26..40, 34..48) -> ~4.7% global skin
        var crowd = VisionGeoTestHelper.CreateLocalizedSkinRgba64(26, 34, 40, 48, bgR: 45, bgG: 55, bgB: 65);
        var verdict = _engine.AnalyzeRgba64x64(crowd, intensity);

        Assert.Equal(PixelVerdictAction.GrayEscalateToAi, verdict.Action);
    }

    [Fact]
    public void VGEO_021_BorderDilution_WithTransparentMargins_EscalatesToAi()
    {
        var diluted = VisionGeoTestHelper.CreateLocalizedSkinRgba64(24, 32, 40, 48, bgA: 0);
        var verdict = _engine.AnalyzeRgba64x64(diluted, 45.0);

        Assert.Equal(PixelVerdictAction.GrayEscalateToAi, verdict.Action);
    }

    [Fact]
    public void VGEO_022_TinyNoiseSpeckleBelowThreshold_StillAllows()
    {
        // Only 4x4 = 16 skin pixels (0.39% global skin, < 0.015 gate) -> must NOT false-escalate
        var speckle = VisionGeoTestHelper.CreateLocalizedSkinRgba64(28, 28, 32, 32);
        var verdict = _engine.AnalyzeRgba64x64(speckle, 45.0);

        Assert.Equal(PixelVerdictAction.Allow, verdict.Action);
    }

    [Fact]
    public void VGEO_023_BuildUniformAnimatedFrameIndices_SamplesBeyondSixFrames()
    {
        Span<int> indices = stackalloc int[12];
        int count = PixelHeuristicsEngine.BuildUniformAnimatedFrameIndices(48, indices);

        Assert.Equal(12, count);
        Assert.Equal(0, indices[0]);
        Assert.Equal(1, indices[1]);
        Assert.Equal(47, indices[count - 1]);
        for (int i = 1; i < count; i++)
            Assert.True(indices[i] > indices[i - 1], "Indices must be strictly increasing and deduplicated");
    }

    [Fact]
    public void VGEO_024_BuildUniformAnimatedFrameIndices_SmallFrameCountIncludesEveryFrame()
    {
        Span<int> indices = stackalloc int[12];
        int count = PixelHeuristicsEngine.BuildUniformAnimatedFrameIndices(5, indices);

        Assert.Equal(5, count);
        for (int i = 0; i < 5; i++)
            Assert.Equal(i, indices[i]);
    }

    [Fact]
    public void VGEO_025_BuildUniformAnimatedFrameIndices_ZeroOrEmptyReturnsZero()
    {
        Span<int> indices = stackalloc int[6];
        Assert.Equal(0, PixelHeuristicsEngine.BuildUniformAnimatedFrameIndices(0, indices));
        Assert.Equal(0, PixelHeuristicsEngine.BuildUniformAnimatedFrameIndices(10, Span<int>.Empty));
    }

    [Fact]
    public void VGEO_026_ResolveFrameDependencyChain_ResolvesRecursiveMultiHopChain()
    {
        var infos = new SKCodecFrameInfo[6];
        infos[0] = new SKCodecFrameInfo { RequiredFrame = -1 };
        infos[1] = new SKCodecFrameInfo { RequiredFrame = 0 };
        infos[2] = new SKCodecFrameInfo { RequiredFrame = 1 };
        infos[3] = new SKCodecFrameInfo { RequiredFrame = 2 };
        infos[4] = new SKCodecFrameInfo { RequiredFrame = 2 };
        infos[5] = new SKCodecFrameInfo { RequiredFrame = 4 };

        Span<int> chain = stackalloc int[16];
        int len = PixelHeuristicsEngine.ResolveFrameDependencyChain(infos, 5, chain);

        Assert.Equal(5, len);
        Assert.Equal(0, chain[0]);
        Assert.Equal(1, chain[1]);
        Assert.Equal(2, chain[2]);
        Assert.Equal(4, chain[3]);
        Assert.Equal(5, chain[4]);
    }

    [Fact]
    public void VGEO_027_ResolveFrameDependencyChain_StopsAtIndependentKeyframe()
    {
        var infos = new SKCodecFrameInfo[5];
        infos[0] = new SKCodecFrameInfo { RequiredFrame = -1 };
        infos[1] = new SKCodecFrameInfo { RequiredFrame = 0 };
        infos[2] = new SKCodecFrameInfo { RequiredFrame = -1 }; // Keyframe!
        infos[3] = new SKCodecFrameInfo { RequiredFrame = 2 };
        infos[4] = new SKCodecFrameInfo { RequiredFrame = 3 };

        Span<int> chain = stackalloc int[16];
        int len = PixelHeuristicsEngine.ResolveFrameDependencyChain(infos, 4, chain);

        Assert.Equal(3, len);
        Assert.Equal(2, chain[0]);
        Assert.Equal(3, chain[1]);
        Assert.Equal(4, chain[2]);
    }

    [Fact]
    public void VGEO_028_ResolveFrameDependencyChain_GuardsAgainstCyclicOrInvalidRefs()
    {
        var infos = new SKCodecFrameInfo[3];
        infos[0] = new SKCodecFrameInfo { RequiredFrame = 2 }; // invalid forward ref
        infos[1] = new SKCodecFrameInfo { RequiredFrame = 1 }; // self cycle
        infos[2] = new SKCodecFrameInfo { RequiredFrame = 1 };

        Span<int> chain = stackalloc int[16];
        int len = PixelHeuristicsEngine.ResolveFrameDependencyChain(infos, 2, chain);

        Assert.Equal(2, len);
        Assert.Equal(1, chain[0]);
        Assert.Equal(2, chain[1]);
    }

    [Fact]
    public void VGEO_029_EvaluateAnimatedAware_CatchesCleanFrame0_ForbiddenFrame1Gif()
    {
        var gif = VisionGeoTestHelper.BuildMultiFrameGif89a(64, 64, new[]
        {
            (false, (byte)1), // Frame 0: clean blue
            (true,  (byte)1), // Frame 1: exposed skin!
            (false, (byte)1),
        });

        var verdict = _engine.EvaluateAnimatedAware(gif, 65);
        Assert.NotEqual(PixelVerdictAction.Allow, verdict.Action);
    }

    [Fact]
    public void VGEO_030_EvaluateAnimatedAware_CatchesHiddenFinalFrameIn10FrameGif()
    {
        var frames = new (bool, byte)[10];
        for (int i = 0; i < 9; i++) frames[i] = (false, 2); // RestoreBackgroundColor
        frames[9] = (true, 2); // Only last frame has exposed skin

        var gif = VisionGeoTestHelper.BuildMultiFrameGif89a(64, 64, frames);
        var verdict = _engine.EvaluateAnimatedAware(gif, 65);
        Assert.NotEqual(PixelVerdictAction.Allow, verdict.Action);
    }

    [Fact]
    public void VGEO_031_EvaluateAnimatedAware_HandlesRestoreBackgroundColorDisposal()
    {
        var gif = VisionGeoTestHelper.BuildMultiFrameGif89a(64, 64, new[]
        {
            (false, (byte)2), // RestoreBackgroundColor
            (false, (byte)2),
            (false, (byte)2),
        });

        var verdict = _engine.EvaluateAnimatedAware(gif, 65);
        Assert.Equal(PixelVerdictAction.Allow, verdict.Action);
    }

    [Fact]
    public void VGEO_032_EvaluateAnimatedAware_HandlesRestorePreviousDisposal()
    {
        var gif = VisionGeoTestHelper.BuildMultiFrameGif89a(64, 64, new[]
        {
            (false, (byte)3), // RestorePrevious
            (true,  (byte)3), // Forbidden frame with RestorePrevious
            (false, (byte)3),
        });

        var verdict = _engine.EvaluateAnimatedAware(gif, 65);
        Assert.NotEqual(PixelVerdictAction.Allow, verdict.Action);
    }

    [Fact]
    public void VGEO_033_AnalyzeWithIntensity_ProductionPathWiresAnimatedGifDetection()
    {
        // Clean frame 0, forbidden frame 1 — AnalyzeWithIntensity must route through EvaluateAnimatedAware!
        var gif = VisionGeoTestHelper.BuildMultiFrameGif89a(64, 64, new[]
        {
            (false, (byte)1),
            (true,  (byte)1),
        });

        var verdict = _engine.AnalyzeWithIntensity(gif, 65.0);
        Assert.NotNull(verdict);
        Assert.NotEqual(PixelVerdictAction.Allow, verdict.Value.Action);
    }

    [Fact]
    public void VGEO_034_EvaluateAnimatedAware_HandlesEmptyBytesGracefully()
    {
        var verdict = _engine.EvaluateAnimatedAware(ReadOnlySpan<byte>.Empty, 50);
        Assert.Equal(PixelVerdictAction.Allow, verdict.Action);
    }

    [Fact]
    public void VGEO_035_EvaluateAnimatedAware_StaticPngFallsBackCleanly()
    {
        var png = VisionGeoTestHelper.EncodeRgbaToPng(VisionGeoTestHelper.CreateSolidRgba(64, 64, 20, 80, 180));
        var verdict = _engine.EvaluateAnimatedAware(png, 50);
        Assert.Equal(PixelVerdictAction.Allow, verdict.Action);
    }
}
