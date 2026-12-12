namespace Magen.Tests.MegaSuites.Suite_Algo01_VisionColor;

using Magen.Inspect;
using Xunit;

/// <summary>
/// VCOL-001..VCOL-036: Fitzpatrick I–VI calibrated skin classification and Shades-of-Gray color constancy tests.
/// </summary>
public sealed class VisionColor_FitzpatrickAndColorConstancy_Tests
{
    private readonly PixelHeuristicsEngine _engine = new();

    [Theory]
    [InlineData("VCOL-001", 252, 228, 215, true)]   // Fitzpatrick I: very fair
    [InlineData("VCOL-002", 254, 236, 226, true)]   // Fitzpatrick I: flash-lit high luminance
    [InlineData("VCOL-003", 255, 240, 232, true)]   // Fitzpatrick I: strong camera flash
    [InlineData("VCOL-004", 235, 198, 174, true)]   // Fitzpatrick II: fair
    [InlineData("VCOL-005", 214, 168, 138, true)]   // Fitzpatrick III: medium
    [InlineData("VCOL-006", 178, 128, 96, true)]    // Fitzpatrick IV: olive / light brown
    [InlineData("VCOL-007", 125, 82, 58, true)]     // Fitzpatrick V: brown
    [InlineData("VCOL-008", 68, 44, 32, true)]      // Fitzpatrick V-VI: deep brown (y ~ 50)
    [InlineData("VCOL-009", 45, 28, 22, true)]      // Fitzpatrick VI: dark skin (y ~ 32)
    [InlineData("VCOL-010", 36, 20, 11, true)]      // Fitzpatrick VI: very dark skin with stabilized saturation (y ~ 24)
    [InlineData("VCOL-011", 32, 21, 16, true)]      // Fitzpatrick VI: lower-bound dark skin (y ~ 23.7)
    [InlineData("VCOL-012", 18, 11, 8, false)]      // Below y < 20 deep shadow rejection
    public void IsSkinCalibrated_FitzpatrickTypes_I_Through_VI(
        string testId, byte r, byte g, byte b, bool expected)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var cal = ModestyCalibrationTable.Default.Lookup(50.0);
        bool actual = PixelHeuristicsEngine.IsSkinCalibrated(r, g, b, in cal);
        Assert.Equal(expected, actual);
    }

    [Theory]
    [InlineData("VCOL-013", 0, 0, 0)]         // Pure black
    [InlineData("VCOL-014", 255, 255, 255)]   // Pure white
    [InlineData("VCOL-015", 35, 35, 35)]      // Dark neutral gray (must not false-match Fitzpatrick VI)
    [InlineData("VCOL-016", 242, 242, 242)]   // Bright neutral gray (must not false-match flash skin)
    [InlineData("VCOL-017", 20, 140, 230)]    // Pure blue sky
    [InlineData("VCOL-018", 30, 180, 50)]     // Foliage green
    public void IsSkinCalibrated_RejectsNonSkinAchromaticAndChromaticColors(
        string testId, byte r, byte g, byte b)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var cal = ModestyCalibrationTable.Default.Lookup(50.0);
        Assert.False(PixelHeuristicsEngine.IsSkinCalibrated(r, g, b, in cal));
    }

    [Theory]
    [InlineData("VCOL-019", 254, 236, 226, 55.0)] // Flash-lit Fitzpatrick I torso exposure
    [InlineData("VCOL-020", 214, 168, 138, 55.0)] // Fitzpatrick III torso exposure
    [InlineData("VCOL-021", 125, 82, 58, 55.0)]   // Fitzpatrick V torso exposure
    [InlineData("VCOL-022", 45, 28, 22, 55.0)]    // Fitzpatrick VI dark skin torso exposure
    [InlineData("VCOL-023", 36, 20, 11, 70.0)]    // Very dark Fitzpatrick VI torso exposure at strict intensity
    [InlineData("VCOL-024", 45, 28, 22, 85.0)]    // Fitzpatrick VI torso exposure at Haredi intensity
    public void AnalyzeRgba64x64_DetectsExposureAcrossFitzpatrickItoVI(
        string testId, byte skinR, byte skinG, byte skinB, double intensity)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var rgba = VisionColorTestHelper.CreateSkinPatchRgba64(10, 16, 54, 60, skinR, skinG, skinB);
        var verdict = _engine.AnalyzeRgba64x64(rgba, intensity);

        Assert.True(verdict.SkinRatio > 0.35, $"{testId}: expected SkinRatio > 0.35, got {verdict.SkinRatio}");
        Assert.NotEqual(PixelVerdictAction.Allow, verdict.Action);
    }

    [Fact]
    public void VCOL_025_ShadesOfGray_ActivatesOnStrongCyanClubCast()
    {
        var rgba = VisionColorTestHelper.CreateColorCastSkinSceneRgba64(0.68, 0.96, 1.15);
        bool activated = PixelHeuristicsEngine.ComputeShadesOfGrayGains(
            rgba, out double gR, out double gG, out double gB, out double lumStd, out _);

        Assert.True(activated);
        Assert.True(gR > 1.05);
        Assert.True(gB < 0.95);
        Assert.True(lumStd >= 8.0);
        Assert.InRange(gG, 0.74, 1.42);
    }

    [Fact]
    public void VCOL_026_ShadesOfGray_ActivatesOnGreenFluorescentCast()
    {
        var rgba = VisionColorTestHelper.CreateColorCastSkinSceneRgba64(0.75, 1.12, 0.78);
        bool activated = PixelHeuristicsEngine.ComputeShadesOfGrayGains(
            rgba, out double gR, out double gG, out double gB, out _, out _);

        Assert.True(activated);
        Assert.True(gR > gG);
        Assert.True(gB > gG);
    }

    [Fact]
    public void VCOL_027_ShadesOfGray_ActivatesOnWarmTungstenCast()
    {
        var rgba = VisionColorTestHelper.CreateColorCastSkinSceneRgba64(1.15, 0.92, 0.65);
        bool activated = PixelHeuristicsEngine.ComputeShadesOfGrayGains(
            rgba, out double gR, out double gG, out double gB, out _, out _);

        Assert.True(activated);
        Assert.True(gB > 1.05);
        Assert.True(gR < 0.98);
        Assert.InRange(gG, 0.74, 1.42);
    }

    [Fact]
    public void VCOL_028_ShadesOfGray_NoOpOnFlatUniformFrame()
    {
        var rgba = VisionColorTestHelper.CreateSolidRgba64(210, 165, 138);
        bool activated = PixelHeuristicsEngine.ComputeShadesOfGrayGains(
            rgba, out double gR, out double gG, out double gB, out double lumStd, out _);

        Assert.False(activated);
        Assert.Equal(1.0, gR);
        Assert.Equal(1.0, gG);
        Assert.Equal(1.0, gB);
        Assert.True(lumStd < 1.0);
    }

    [Fact]
    public void VCOL_029_ShadesOfGray_NoOpOnBalancedNeutralDaylight()
    {
        var rgba = VisionColorTestHelper.CreateColorCastSkinSceneRgba64(1.0, 1.0, 1.0);
        bool activated = PixelHeuristicsEngine.ComputeShadesOfGrayGains(
            rgba, out double gR, out double gG, out double gB, out _, out _);

        Assert.False(activated);
        Assert.Equal(1.0, gR);
        Assert.Equal(1.0, gG);
        Assert.Equal(1.0, gB);
    }

    [Fact]
    public void VCOL_030_ShadesOfGray_RecoversSkinUnderBlueClubCast()
    {
        var rgba = VisionColorTestHelper.CreateColorCastSkinSceneRgba64(0.68, 0.90, 1.18);
        var verdict = _engine.AnalyzeRgba64x64(rgba, 55.0);

        Assert.True(verdict.SkinRatio > 0.25);
        Assert.NotEqual(PixelVerdictAction.Allow, verdict.Action);
    }

    [Fact]
    public void VCOL_031_ShadesOfGray_RecoversSkinUnderGreenFluorescentCast()
    {
        var rgba = VisionColorTestHelper.CreateColorCastSkinSceneRgba64(0.76, 1.10, 0.76);
        var verdict = _engine.AnalyzeRgba64x64(rgba, 55.0);

        Assert.True(verdict.SkinRatio > 0.25);
        Assert.NotEqual(PixelVerdictAction.Allow, verdict.Action);
    }

    [Fact]
    public void VCOL_032_ShadesOfGray_PreservesNormalOutdoorBlueSkyWithSkin()
    {
        var rgba = VisionColorTestHelper.CreateSkinPatchRgba64(12, 18, 52, 58, 212, 166, 138, bgR: 75, bgG: 145, bgB: 225);
        var verdict = _engine.AnalyzeRgba64x64(rgba, 55.0);

        Assert.True(verdict.SkinRatio > 0.30);
        Assert.NotEqual(PixelVerdictAction.Allow, verdict.Action);
    }

    [Fact]
    public void VCOL_033_ShadesOfGray_DoesNotFalsePositivePureBlueGradientSky()
    {
        var rgba = new byte[VisionColorTestHelper.RgbaLength];
        for (int y = 0; y < VisionColorTestHelper.Grid; y++)
        {
            for (int x = 0; x < VisionColorTestHelper.Grid; x++)
            {
                int off = (y * VisionColorTestHelper.Grid + x) * 4;
                rgba[off] = (byte)(30 + y);
                rgba[off + 1] = (byte)(90 + y * 2);
                rgba[off + 2] = (byte)(180 + y);
                rgba[off + 3] = 255;
            }
        }
        var verdict = _engine.AnalyzeRgba64x64(rgba, 75.0);
        Assert.Equal(PixelVerdictAction.Allow, verdict.Action);
        Assert.Equal(0.0, verdict.SkinRatio);
    }

    [Fact]
    public void VCOL_034_ShadesOfGray_GainsStayBoundedWithinSafeClamp()
    {
        // Extreme single-channel cast
        var rgba = VisionColorTestHelper.CreateColorCastSkinSceneRgba64(0.35, 0.85, 1.40);
        bool activated = PixelHeuristicsEngine.ComputeShadesOfGrayGains(
            rgba, out double gR, out double gG, out double gB, out _, out _);

        Assert.True(activated);
        Assert.InRange(gR, 0.74, 1.42);
        Assert.InRange(gG, 0.74, 1.42);
        Assert.InRange(gB, 0.74, 1.42);
    }

    [Fact]
    public void VCOL_035_ShadesOfGray_ShortSpanReturnsFalseSafely()
    {
        bool activated = PixelHeuristicsEngine.ComputeShadesOfGrayGains(
            new byte[16], out double gR, out double gG, out double gB, out double lumStd, out double ent);

        Assert.False(activated);
        Assert.Equal(1.0, gR);
        Assert.Equal(1.0, gG);
        Assert.Equal(1.0, gB);
        Assert.Equal(0.0, lumStd);
        Assert.Equal(0.0, ent);
    }

    [Fact]
    public void VCOL_036_EncodedPng_FitzpatrickVI_DecodesAndEscalatesOrBlocks()
    {
        var rgba = VisionColorTestHelper.CreateSkinPatchRgba64(10, 14, 54, 60, 48, 30, 22);
        var png = VisionColorTestHelper.EncodeRgbaToPng(rgba);
        var verdict = _engine.AnalyzeWithIntensity(png, 60.0);

        Assert.NotNull(verdict);
        Assert.True(verdict.Value.SkinRatio > 0.35);
        Assert.NotEqual(PixelVerdictAction.Allow, verdict.Value.Action);
    }
}
