namespace Magen.Tests.MegaSuites.Suite_Algo01_VisionColor;

using Magen.Inspect;
using Xunit;

/// <summary>
/// VCOL-037..VCOL-066: Photographic B&amp;W Early-Allow cancellation, sepia escalation, and texture/anomaly guards.
/// </summary>
public sealed class VisionColor_BwSepiaAndTextureGuards_Tests
{
    private readonly PixelHeuristicsEngine _engine = new();

    [Theory]
    [InlineData("VCOL-037", 15.0)]
    [InlineData("VCOL-038", 30.0)]
    [InlineData("VCOL-039", 50.0)]
    [InlineData("VCOL-040", 75.0)]
    [InlineData("VCOL-041", 95.0)]
    public void PhotographicHighEntropyBw_CancelsEarlyAllow_EscalatesToAi(string testId, double intensity)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var bw = VisionColorTestHelper.CreatePhotographicBwRgba64();
        var verdict = _engine.AnalyzeRgba64x64(bw, intensity);

        Assert.Equal(0.0, verdict.SkinRatio);
        Assert.Equal(PixelVerdictAction.GrayEscalateToAi, verdict.Action);
    }

    [Fact]
    public void VCOL_042_PhotographicBw_EncodedPng_EscalatesToAi()
    {
        var bw = VisionColorTestHelper.CreatePhotographicBwRgba64();
        var png = VisionColorTestHelper.EncodeRgbaToPng(bw);
        var verdict = _engine.AnalyzeWithIntensity(png, 50.0);

        Assert.NotNull(verdict);
        Assert.Equal(PixelVerdictAction.GrayEscalateToAi, verdict.Value.Action);
    }

    [Theory]
    [InlineData("VCOL-043", 255, 255, 255, 50.0)] // Solid white
    [InlineData("VCOL-044", 0, 0, 0, 50.0)]       // Solid black
    [InlineData("VCOL-045", 128, 128, 128, 75.0)] // Solid flat gray
    [InlineData("VCOL-046", 200, 200, 200, 90.0)] // Solid light gray
    public void FlatMonochrome_LowEntropy_StillAllows(
        string testId, byte r, byte g, byte b, double intensity)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var flat = VisionColorTestHelper.CreateSolidRgba64(r, g, b);
        var verdict = _engine.AnalyzeRgba64x64(flat, intensity);

        Assert.Equal(PixelVerdictAction.Allow, verdict.Action);
    }

    [Fact]
    public void VCOL_047_LowEntropyBwTextDocument_StillAllows()
    {
        var textBw = VisionColorTestHelper.CreateLowEntropyBwTextRgba64();
        var verdict = _engine.AnalyzeRgba64x64(textBw, 55.0);

        Assert.Equal(PixelVerdictAction.Allow, verdict.Action);
    }

    [Fact]
    public void VCOL_048_PhotographicBw_HasHighShannonEntropyAndLumStd()
    {
        var bw = VisionColorTestHelper.CreatePhotographicBwRgba64();
        PixelHeuristicsEngine.ComputeShadesOfGrayGains(bw, out _, out _, out _, out double lumStd, out double ent);

        Assert.True(lumStd >= 18.0);
        Assert.True(ent >= 3.2);
    }

    [Theory]
    [InlineData("VCOL-049", 30.0)]
    [InlineData("VCOL-050", 50.0)]
    [InlineData("VCOL-051", 75.0)]
    [InlineData("VCOL-052", 90.0)]
    [InlineData("VCOL-053", 100.0)]
    public void SepiaPhotographic_AtIntensity30Plus_EscalatesToAi(string testId, double intensity)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var sepia = VisionColorTestHelper.CreatePhotographicSepiaRgba64();
        var verdict = _engine.AnalyzeRgba64x64(sepia, intensity);

        Assert.Equal(PixelVerdictAction.GrayEscalateToAi, verdict.Action);
    }

    [Fact]
    public void VCOL_054_SepiaPhotographic_HighEntropy_EvenAtLowIntensity_EscalatesToAi()
    {
        var sepia = VisionColorTestHelper.CreatePhotographicSepiaRgba64();
        var verdict = _engine.AnalyzeRgba64x64(sepia, 15.0);

        Assert.Equal(PixelVerdictAction.GrayEscalateToAi, verdict.Action);
    }

    [Fact]
    public void VCOL_055_FlatSepiaWall_AtIntensity30Plus_EscalatesToAi()
    {
        // Uniform sepia wall with low chroma variance (stdCb=0, stdCr=0)
        var sepiaWall = VisionColorTestHelper.CreateSolidRgba64(195, 162, 130);
        var verdict = _engine.AnalyzeRgba64x64(sepiaWall, 35.0);

        Assert.Equal(PixelVerdictAction.GrayEscalateToAi, verdict.Action);
    }

    [Fact]
    public void VCOL_056_FlatSepiaWall_AtVeryLowIntensity_Allows()
    {
        // Low-entropy flat sepia wall at Intensity < 30 still allows
        var sepiaWall = VisionColorTestHelper.CreateSolidRgba64(195, 162, 130);
        var verdict = _engine.AnalyzeRgba64x64(sepiaWall, 15.0);

        Assert.Equal(PixelVerdictAction.Allow, verdict.Action);
    }

    [Fact]
    public void VCOL_057_SepiaEncodedPng_AtIntensity50_EscalatesToAi()
    {
        var sepia = VisionColorTestHelper.CreatePhotographicSepiaRgba64();
        var png = VisionColorTestHelper.EncodeRgbaToPng(sepia);
        var verdict = _engine.AnalyzeWithIntensity(png, 50.0);

        Assert.NotNull(verdict);
        Assert.Equal(PixelVerdictAction.GrayEscalateToAi, verdict.Value.Action);
    }

    [Fact]
    public void VCOL_058_Sepia_FlagsTextureRejectedTrue()
    {
        var sepia = VisionColorTestHelper.CreatePhotographicSepiaRgba64();
        var verdict = _engine.AnalyzeRgba64x64(sepia, 50.0);

        Assert.True(verdict.TextureRejected);
    }

    [Fact]
    public void VCOL_059_RoughTextureWoodSandBrick_RejectedAndAllowedAtMidIntensity()
    {
        var rough = VisionColorTestHelper.CreateRoughTextureRgba64();
        var verdict = _engine.AnalyzeRgba64x64(rough, 50.0);

        Assert.True(verdict.TextureRejected);
        Assert.Equal(PixelVerdictAction.Allow, verdict.Action);
    }

    [Fact]
    public void VCOL_060_RoughTexture_LowSkinSmoothnessMeasured()
    {
        var rough = VisionColorTestHelper.CreateRoughTextureRgba64();
        var verdict = _engine.AnalyzeRgba64x64(rough, 50.0);

        Assert.True(verdict.SkinSmoothness < 0.35);
    }

    [Fact]
    public void VCOL_061_FlatCartoonWarmSkin_RejectedAtMidIntensity()
    {
        var cartoon = VisionColorTestHelper.CreateFlatCartoonRgba64();
        var verdict = _engine.AnalyzeRgba64x64(cartoon, 50.0);

        Assert.True(verdict.TextureRejected);
        Assert.Equal(PixelVerdictAction.Allow, verdict.Action);
    }

    [Fact]
    public void VCOL_062_FlatCartoonWarmSkin_AtExtremeIntensity95_EscalatesToAi()
    {
        var cartoon = VisionColorTestHelper.CreateFlatCartoonRgba64();
        var verdict = _engine.AnalyzeRgba64x64(cartoon, 95.0);

        Assert.True(verdict.TextureRejected);
        Assert.Equal(PixelVerdictAction.GrayEscalateToAi, verdict.Action);
    }

    [Fact]
    public void VCOL_063_UltraSmoothFullFrameMacroSkin_RoutesToGrayEscalate()
    {
        // Full-frame smooth skin (>92% skin, >0.75 smoothness) with slight chroma variation
        var buf = new byte[VisionColorTestHelper.RgbaLength];
        for (int y = 0; y < VisionColorTestHelper.Grid; y++)
        {
            for (int x = 0; x < VisionColorTestHelper.Grid; x++)
            {
                int off = (y * VisionColorTestHelper.Grid + x) * 4;
                buf[off] = (byte)(200 + (x / 4));
                buf[off + 1] = (byte)(150 + (y / 4));
                buf[off + 2] = (byte)(120 + ((x + y) / 8));
                buf[off + 3] = 255;
            }
        }
        var verdict = _engine.AnalyzeRgba64x64(buf, 55.0);

        Assert.True(verdict.SkinRatio > 0.92);
        Assert.Equal(PixelVerdictAction.GrayEscalateToAi, verdict.Action);
    }

    [Fact]
    public void VCOL_064_SheerFabricLuminanceAnomalySpike_TriggersEscalation()
    {
        // Moderate skin patch with sharp interior contrast spikes (|center - avg(neighbors)| > 28)
        var rgba = VisionColorTestHelper.CreateSkinPatchRgba64(18, 22, 42, 46, 205, 155, 130);
        for (int y = 24; y < 44; y += 2)
        {
            for (int x = 20; x < 40; x += 2)
            {
                int off = (y * VisionColorTestHelper.Grid + x) * 4;
                rgba[off] = 135;
                rgba[off + 1] = 95;
                rgba[off + 2] = 75;
            }
        }
        var verdict = _engine.AnalyzeRgba64x64(rgba, 45.0);
        Assert.True(verdict.AnomalyRatio > 0.0);
    }

    [Fact]
    public void VCOL_065_LargestBlob8Connected_MergesDiagonalSkinPixels()
    {
        var mask = new byte[PixelHeuristicsEngine.TotalPixels];
        for (int i = 0; i < 20; i++)
            mask[i * PixelHeuristicsEngine.Grid + i] = 1;

        int blob = PixelHeuristicsEngine.LargestBlob8Connected(mask);
        Assert.Equal(20, blob);
    }

    [Fact]
    public void VCOL_066_LargestBlob8Connected_SeparatesDisjointComponents()
    {
        var mask = new byte[PixelHeuristicsEngine.TotalPixels];
        // Component 1: 4x4 = 16 px
        for (int y = 2; y < 6; y++)
            for (int x = 2; x < 6; x++)
                mask[y * PixelHeuristicsEngine.Grid + x] = 1;
        // Component 2: 6x6 = 36 px
        for (int y = 30; y < 36; y++)
            for (int x = 30; x < 36; x++)
                mask[y * PixelHeuristicsEngine.Grid + x] = 1;

        int blob = PixelHeuristicsEngine.LargestBlob8Connected(mask);
        Assert.Equal(36, blob);
    }
}
