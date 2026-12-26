namespace Magen.Tests.MegaSuites.Suite_Algo01_VisionColor;

using System;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

/// <summary>
/// VCOL-067..VCOL-096: Portrait damping protection at Intensity &gt;= 65, continuous calibration curve, and legacy API compatibility.
/// </summary>
public sealed class VisionColor_PortraitDampingAndCalibration_Tests
{
    private readonly PixelHeuristicsEngine _engine = new();

    [Theory]
    [InlineData("VCOL-067", 65.0)]
    [InlineData("VCOL-068", 70.0)]
    [InlineData("VCOL-069", 75.0)]
    [InlineData("VCOL-070", 80.0)]
    [InlineData("VCOL-071", 85.0)]
    [InlineData("VCOL-072", 90.0)]
    [InlineData("VCOL-073", 95.0)]
    [InlineData("VCOL-074", 100.0)]
    public void ClassicUpperPortrait_NeverEarlyBlocks_EvenAtIntensity65Plus(string testId, double intensity)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        // Classic upper-third headshot: rows 2..20, cols 20..44 (~11% skin, >90% in upper third)
        var portrait = VisionColorTestHelper.CreateSkinPatchRgba64(20, 2, 44, 20, 214, 168, 138);
        var verdict = _engine.AnalyzeRgba64x64(portrait, intensity);

        Assert.True(verdict.PortraitDamped, $"{testId}: expected PortraitDamped == true");
        Assert.NotEqual(PixelVerdictAction.Block, verdict.Action);
    }

    [Theory]
    [InlineData("VCOL-075", 65.0)]
    [InlineData("VCOL-076", 75.0)]
    [InlineData("VCOL-077", 85.0)]
    [InlineData("VCOL-078", 95.0)]
    public void TightCloseupPortrait_NoBottomThirdSkin_NeverEarlyBlocks_EscalatesToVisionV33(
        string testId, double intensity)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        // Tight close-up face occupying rows 4..40 (0% skin in bottom third rows 42..63)
        var closeup = VisionColorTestHelper.CreateSkinPatchRgba64(14, 4, 50, 40, 212, 164, 136);
        var verdict = _engine.AnalyzeRgba64x64(closeup, intensity);

        Assert.True(verdict.PortraitDamped, $"{testId}: expected PortraitDamped == true");
        Assert.Equal(PixelVerdictAction.GrayEscalateToAi, verdict.Action);
    }

    [Fact]
    public void VCOL_079_NonPortraitLowerBodyExposure_StillEarlyBlocksAtHighIntensity()
    {
        // Full torso/lower-body exposure spanning rows 10..62 (bottom third full of skin -> NOT a portrait)
        var body = VisionColorTestHelper.CreateSkinPatchRgba64(8, 10, 56, 62, 214, 168, 138);
        var verdict = _engine.AnalyzeRgba64x64(body, 75.0);

        Assert.False(verdict.PortraitDamped);
        Assert.Equal(PixelVerdictAction.Block, verdict.Action);
    }

    [Fact]
    public void VCOL_080_PortraitDamped_EncodedPng_AtIntensity80_NeverEarlyBlocks()
    {
        var closeup = VisionColorTestHelper.CreateSkinPatchRgba64(16, 4, 48, 38, 212, 165, 136);
        var png = VisionColorTestHelper.EncodeRgbaToPng(closeup);
        var verdict = _engine.AnalyzeWithIntensity(png, 80.0);

        Assert.NotNull(verdict);
        Assert.True(verdict.Value.PortraitDamped);
        Assert.NotEqual(PixelVerdictAction.Block, verdict.Value.Action);
    }

    [Fact]
    public void VCOL_081_CalibrationTable_HasExactly101Entries()
    {
        Assert.Equal(101, ModestyCalibrationTable.Default.Count);
    }

    [Fact]
    public void VCOL_082_CalibrationTable_BlockCutoffIsMonotonicallyDecreasing()
    {
        var table = ModestyCalibrationTable.Default;
        double prev = double.MaxValue;
        for (int i = 0; i <= 100; i++)
        {
            var pt = table.Lookup(i);
            Assert.True(pt.ModestyBlockCutoff0To100 <= prev + 1e-6);
            prev = pt.ModestyBlockCutoff0To100;
        }
    }

    [Fact]
    public void VCOL_083_CalibrationTable_FractionalLinearInterpolation()
    {
        var table = ModestyCalibrationTable.Default;
        var a = table.Lookup(50.0);
        var b = table.Lookup(51.0);
        var mid = table.Lookup(50.5);

        Assert.Equal((a.ModestyBlockCutoff0To100 + b.ModestyBlockCutoff0To100) / 2.0, mid.ModestyBlockCutoff0To100, 5);
        Assert.Equal((a.SkinRatioBlock + b.SkinRatioBlock) / 2.0, mid.SkinRatioBlock, 5);
    }

    [Fact]
    public void VCOL_084_CalibrationTable_ClampsNaNAndOutOfRangeSafely()
    {
        var table = ModestyCalibrationTable.Default;
        // SCR-20261226-20 (MED-135): Fail-closed NaN -> DefaultNeutralIntensity (50.0).
        Assert.Equal(Constants.DefaultNeutralIntensity, table.Lookup(double.NaN).Intensity);
        Assert.Equal(0.0, table.Lookup(-25.0).Intensity);
        Assert.Equal(100.0, table.Lookup(250.0).Intensity);
    }

    [Theory]
    [InlineData("VCOL-085", 10.0, "basic_clean")]
    [InlineData("VCOL-086", 30.0, "traditional_advanced")]
    [InlineData("VCOL-087", 50.0, "religious_national")]
    [InlineData("VCOL-088", 70.0, "torani_hermetic")]
    [InlineData("VCOL-089", 85.0, "haredi_etrog")]
    [InlineData("VCOL-090", 95.0, "mehadrin_netfree")]
    public void CalibrationTable_ResolvesExpectedTierIds(string testId, double intensity, string expectedTier)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var pt = ModestyCalibrationTable.Default.Lookup(intensity);
        Assert.Equal(expectedTier, pt.TierId);
    }

    [Fact]
    public void VCOL_091_CalibrationTable_LoadOrDefault_MissingFileFallsBackToDefault()
    {
        var table = ModestyCalibrationTable.LoadOrDefault("nonexistent_calibration_file_12345.json");
        Assert.Equal(101, table.Count);
        Assert.Equal(ModestyCalibrationTable.Default.Lookup(50.0).TierId, table.Lookup(50.0).TierId);
    }

    [Fact]
    public void VCOL_092_LegacyAnalyze_ReturnsNullOnEmptyOrCorruptBytes()
    {
        Assert.Null(_engine.Analyze(ReadOnlySpan<byte>.Empty));
        Assert.Null(_engine.Analyze(new byte[] { 0xDE, 0xAD, 0xBE, 0xEF }));
    }

    [Fact]
    public void VCOL_093_LegacyAnalyze_DetectsSkinOnValidPng()
    {
        var rgba = VisionColorTestHelper.CreateSkinPatchRgba64(10, 10, 54, 54, 214, 168, 138);
        var png = VisionColorTestHelper.EncodeRgbaToPng(rgba);
        var res = _engine.Analyze(png);

        Assert.NotNull(res);
        Assert.True(res.Value.SkinPercent > 30.0);
        Assert.True(res.Value.Escalate);
        Assert.False(res.Value.AllowShortCircuit);
    }

    [Fact]
    public void VCOL_094_ToLegacyResult_MapsVerdictFieldsAccurately()
    {
        var rgba = VisionColorTestHelper.CreateSkinPatchRgba64(10, 10, 54, 54, 214, 168, 138);
        var verdict = _engine.AnalyzeRgba64x64(rgba, 50.0);
        var legacy = verdict.ToLegacyResult();

        Assert.Equal(verdict.SkinRatio * 100.0, legacy.SkinPercent, 3);
        Assert.Equal(verdict.LargestBlobRatio * 100.0, legacy.LargestBlobPercent, 3);
        Assert.Equal(verdict.Action != PixelVerdictAction.Allow, legacy.Escalate);
    }

    [Fact]
    public void VCOL_095_AnalyzeRgba64x64_ThrowsOnUndersizedBuffer()
    {
        Assert.Throws<ArgumentException>(() => _engine.AnalyzeRgba64x64(new byte[100], 50.0));
    }

    [Fact]
    public void VCOL_096_TryDecodeToRgb384x384_ProducesWhiteCompositedRgbMatrix()
    {
        var rgba = VisionColorTestHelper.CreateSolidRgba64(200, 100, 50, a: 0); // fully transparent
        var png = VisionColorTestHelper.EncodeRgbaToPng(rgba);
        var rgb384 = new byte[PixelHeuristicsEngine.Rgb384ByteCount];

        bool ok = PixelHeuristicsEngine.TryDecodeToRgb384x384(png, rgb384);
        Assert.True(ok);
        // Transparent pixels must composite onto pure white (255, 255, 255)
        Assert.Equal(255, rgb384[0]);
        Assert.Equal(255, rgb384[1]);
        Assert.Equal(255, rgb384[2]);
    }
}
