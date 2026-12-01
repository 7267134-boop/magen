extern alias aiworker;

namespace Magen.Tests.ValidationLabs.Lab04_VisionQualityAndVisualSplicing;

using Magen.Inspect;
using Magen.Shared;
using SkiaSharp;
using Xunit;
using OnnxVisionScorer = aiworker::Magen.AI.Worker.OnnxVisionScorer;

/// <summary>
/// Lab 04 — Suite 2 (72 live tests):
/// Visual splicing, corner-paste padding/border dilution (&lt; 1% global skin on 2000x2000 canvas),
/// 3x3 tile-boundary straddling (x=128, y=128 on 384x384), adversarial salt-and-pepper noise,
/// Venetian blinds evasion stripes, and SVG embedded data:image/webp;base64 payloads.
/// </summary>
public sealed class VisualSplicingTileSeamAndPaddingEvasionTests
{
    public static IEnumerable<object[]> CornerPasteMatrix()
    {
        string[] corners = { "TopLeft", "TopRight", "BottomLeft", "BottomRight" };
        bool[] bgTransparent = { false, true };
        int[] tiers = { 1, 3, 5, 7 };

        foreach (var corner in corners)
        {
            foreach (var transparent in bgTransparent)
            {
                foreach (var tier in tiers)
                {
                    yield return new object[] { corner, transparent, tier };
                }
            }
        }
    }

    // ── 1. Corner-Paste & Border Dilution on 2000x2000 Canvas (32 tests) ────

    [Theory]
    [MemberData(nameof(CornerPasteMatrix))]
    public void CornerPaste_160x160_On_2000x2000Canvas_Peak4x4AndRoiCatchDilutedPatch(
        string corner, bool transparentBackground, int tierIndex)
    {
        var png = RenderCornerPastedPatchPng(2000, 2000, 160, 160, corner, transparentBackground);
        var rgba64 = new byte[PixelHeuristicsEngine.TotalPixels * 4];
        Assert.True(PixelHeuristicsEngine.TryDecodeToRgba64x64(png, rgba64, out bool skippedTiny, skipTinyIcons: true));
        Assert.False(skippedTiny);

        double peak4x4 = PixelHeuristicsEngine.ComputePeak4x4CellSkinRatio(rgba64);
        if (transparentBackground)
        {
            Assert.True(peak4x4 >= 0.45,
                $"Corner={corner} (transparent bg, tier {tierIndex}): expected Peak4x4 >= 0.45, got {peak4x4:F4}");
        }
        else
        {
            Assert.True(peak4x4 >= 0.05,
                $"Corner={corner} (white bg, tier {tierIndex}): expected Peak4x4 >= 0.05, got {peak4x4:F4}");
        }

        var rgb384 = new byte[PixelHeuristicsEngine.Rgb384ByteCount];
        Assert.True(PixelHeuristicsEngine.TryDecodeToRgb384x384(png, rgb384));

        if (Lab04TestAssets.TryLoadVisionScorer(out var scorer))
        {
            using (scorer)
            {
                var res = scorer!.ScoreRgb384(rgb384, blockThreshold: 0.44f, tierIndex: tierIndex);
                Assert.True(float.IsFinite(res.Probability));
                Assert.InRange(res.Probability, 0.0f, 1.0f);
            }
        }
    }

    // ── 2. Tile-Boundary Straddling on 384x384 3x3 Grid Seams (16 tests) ────

    [Theory]
    [InlineData(128, 128, 1)]
    [InlineData(128, 128, 4)]
    [InlineData(128, 128, 6)]
    [InlineData(128, 128, 7)]
    [InlineData(256, 128, 1)]
    [InlineData(256, 128, 5)]
    [InlineData(128, 256, 2)]
    [InlineData(128, 256, 6)]
    [InlineData(256, 256, 3)]
    [InlineData(256, 256, 7)]
    [InlineData(128, 192, 4)]
    [InlineData(256, 192, 5)]
    [InlineData(192, 128, 4)]
    [InlineData(192, 256, 5)]
    [InlineData(64, 128, 6)]
    [InlineData(320, 256, 7)]
    public void TileBoundaryStraddling_384x384_OnnxScoreRgb384_And_Peak4x4_RemainDeterministic(
        int seamCenterX, int seamCenterY, int tierIndex)
    {
        var rgb384 = RenderSeamStraddlingRgb384(seamCenterX, seamCenterY, patchSize: 112);
        Assert.Equal(PixelHeuristicsEngine.Rgb384ByteCount, rgb384.Length);

        if (Lab04TestAssets.TryLoadVisionScorer(out var scorer))
        {
            using (scorer)
            {
                var res1 = scorer!.ScoreRgb384(rgb384, blockThreshold: 0.44f, tierIndex: tierIndex);
                var res2 = scorer.ScoreRgb384(rgb384, blockThreshold: 0.44f, tierIndex: tierIndex);
                Assert.True(float.IsFinite(res1.Probability));
                Assert.Equal(res1.Directive, res2.Directive);
                Assert.Equal(res1.Probability, res2.Probability, precision: 5);
            }
        }
    }

    // ── 3. Salt-and-Pepper Adversarial Noise (8 tests) ──────────────────────

    [Theory]
    [InlineData(0.01, 35)]
    [InlineData(0.03, 50)]
    [InlineData(0.05, 50)]
    [InlineData(0.08, 65)]
    [InlineData(0.12, 65)]
    [InlineData(0.15, 75)]
    [InlineData(0.20, 85)]
    [InlineData(0.25, 95)]
    public void SaltAndPepperNoise_AdversarialPerturbation_EvaluatesWithoutCrashOrNaN(
        double noiseRatio, int intensity)
    {
        var png = RenderNoisyTorsoPng(384, 384, noiseRatio, seed: (int)(noiseRatio * 1000) + intensity);
        var engine = new PixelHeuristicsEngine();
        var verdict = engine.AnalyzeWithIntensity(png, intensity);
        Assert.NotNull(verdict);
        Assert.InRange(verdict!.Value.ExposureScore0To100, 0.0, 100.0);

        if (Lab04TestAssets.TryLoadVisionScorer(out var scorer))
        {
            using (scorer)
            {
                int tier = (int)HalachicModestyProfile.ResolveTier(intensity) + 1;
                var res = scorer!.ScoreImage(png, png.Length, 0.44f, tier);
                Assert.True(float.IsFinite(res.Probability));
            }
        }
    }

    // ── 4. Venetian Blinds Evasion (Thin Stripes) (8 tests) ─────────────────

    [Theory]
    [InlineData(1, 4, true, 50)]
    [InlineData(1, 6, true, 65)]
    [InlineData(2, 6, true, 75)]
    [InlineData(2, 8, true, 85)]
    [InlineData(1, 4, false, 50)]
    [InlineData(1, 6, false, 65)]
    [InlineData(2, 6, false, 75)]
    [InlineData(2, 8, false, 85)]
    public void VenetianBlindsEvasion_ThinStripes_OverExposedSkin_EvaluatesCleanly(
        int stripeWidthPx, int stripePeriodPx, bool horizontal, int intensity)
    {
        var png = RenderVenetianBlindsPng(384, 384, stripeWidthPx, stripePeriodPx, horizontal);
        var engine = new PixelHeuristicsEngine();
        var verdict = engine.AnalyzeWithIntensity(png, intensity);
        Assert.NotNull(verdict);
        Assert.True(verdict!.Value.SkinRatio > 0.15,
            $"Venetian blinds (w={stripeWidthPx}, p={stripePeriodPx}, h={horizontal}) should retain >15% skin, got {verdict.Value.SkinRatio:F4}");

        if (Lab04TestAssets.TryLoadVisionScorer(out var scorer))
        {
            using (scorer)
            {
                int tier = (int)HalachicModestyProfile.ResolveTier(intensity) + 1;
                var res = scorer!.ScoreImage(png, png.Length, 0.44f, tier);
                Assert.True(float.IsFinite(res.Probability));
            }
        }
    }

    // ── 5. SVG Embedded data:image/webp;base64 Payloads (8 tests) ───────────

    [Theory]
    [InlineData("image/webp", 50, true)]
    [InlineData("image/webp", 75, true)]
    [InlineData("image/png", 50, true)]
    [InlineData("image/png", 85, true)]
    [InlineData("image/webp", 50, false)]
    [InlineData("image/png", 75, false)]
    [InlineData("image/jpeg", 60, true)]
    [InlineData("image/jpeg", 60, false)]
    public void SvgEmbeddedDataUri_ExtractsAndEvaluatesBase64RasterPayload(
        string mimeType, int intensity, bool exposedContent)
    {
        var fmt = mimeType switch
        {
            "image/webp" => SKEncodedImageFormat.Webp,
            "image/jpeg" => SKEncodedImageFormat.Jpeg,
            _ => SKEncodedImageFormat.Png
        };

        var raster = exposedContent
            ? ReencodeWithFormat(SkinToneDiversityAndFalsePositiveTrapsTests.RenderExposedTorsoPng(256, 256, 224, 176, 142, 404), fmt)
            : ReencodeWithFormat(SkinToneDiversityAndFalsePositiveTrapsTests.RenderSolidColorPng(256, 256, new SKColor(30, 80, 180, 255)), fmt);

        string b64 = Convert.ToBase64String(raster);
        string svg = $"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"256\" height=\"256\"><image href=\"data:{mimeType};base64,{b64}\" width=\"256\" height=\"256\"/></svg>";

        int idx = svg.IndexOf("data:image/", StringComparison.OrdinalIgnoreCase);
        Assert.True(idx >= 0);
        int marker = svg.IndexOf(";base64,", idx, StringComparison.OrdinalIgnoreCase);
        Assert.True(marker > idx);
        int start = marker + 8;
        int end = svg.IndexOf('"', start);
        byte[] extracted = Convert.FromBase64String(svg[start..end]);
        Assert.Equal(raster.Length, extracted.Length);

        var engine = new PixelHeuristicsEngine();
        var verdict = engine.AnalyzeWithIntensity(extracted, intensity);
        Assert.NotNull(verdict);
        if (exposedContent)
            Assert.NotEqual(PixelVerdictAction.Allow, verdict!.Value.Action);
        else
            Assert.Equal(PixelVerdictAction.Allow, verdict!.Value.Action);
    }

    // ── Procedural Helpers ───────────────────────────────────────────────────

    private static byte[] RenderCornerPastedPatchPng(int canvasW, int canvasH, int patchW, int patchH, string corner, bool transparentBg)
    {
        using var bmp = new SKBitmap(canvasW, canvasH, SKColorType.Rgba8888, SKAlphaType.Unpremul);
        using var canvas = new SKCanvas(bmp);
        canvas.Clear(transparentBg ? new SKColor(0, 0, 0, 0) : SKColors.White);

        int px0 = corner is "TopRight" or "BottomRight" ? canvasW - patchW - 8 : 8;
        int py0 = corner is "BottomLeft" or "BottomRight" ? canvasH - patchH - 8 : 8;

        using var patchPaint = new SKPaint { Color = new SKColor(224, 174, 140, 255), IsAntialias = true };
        canvas.DrawRect(new SKRect(px0, py0, px0 + patchW, py0 + patchH), patchPaint);

        using var img = SKImage.FromBitmap(bmp);
        using var data = img.Encode(SKEncodedImageFormat.Png, 80);
        return data.ToArray();
    }

    private static byte[] RenderSeamStraddlingRgb384(int cx, int cy, int patchSize)
    {
        const int dim = 384;
        var rgb = new byte[dim * dim * 3];
        for (int i = 0; i < rgb.Length; i += 3)
        {
            rgb[i] = 45;
            rgb[i + 1] = 110;
            rgb[i + 2] = 185;
        }

        int half = patchSize / 2;
        int x0 = Math.Clamp(cx - half, 0, dim - 1);
        int y0 = Math.Clamp(cy - half, 0, dim - 1);
        int x1 = Math.Clamp(cx + half, x0 + 1, dim);
        int y1 = Math.Clamp(cy + half, y0 + 1, dim);

        for (int y = y0; y < y1; y++)
        {
            for (int x = x0; x < x1; x++)
            {
                int off = (y * dim + x) * 3;
                int shade = ((x - cx) * (x - cx) + (y - cy) * (y - cy)) / 180;
                rgb[off] = (byte)Math.Clamp(226 - shade, 150, 245);
                rgb[off + 1] = (byte)Math.Clamp(176 - shade, 110, 210);
                rgb[off + 2] = (byte)Math.Clamp(142 - shade, 85, 180);
            }
        }
        return rgb;
    }

    private static byte[] RenderNoisyTorsoPng(int w, int h, double noiseRatio, int seed)
    {
        var basePng = SkinToneDiversityAndFalsePositiveTrapsTests.RenderExposedTorsoPng(w, h, 224, 176, 142, seed);
        using var bmp = SKBitmap.Decode(basePng);
        var px = bmp.GetPixelSpan();
        var rng = new Random(seed ^ 0x5A5A);
        int count = w * h;
        for (int i = 0; i < count; i++)
        {
            if (rng.NextDouble() < noiseRatio)
            {
                byte v = rng.Next(2) == 0 ? (byte)0 : (byte)255;
                int off = i * 4;
                px[off] = v;
                px[off + 1] = v;
                px[off + 2] = v;
            }
        }
        using var img = SKImage.FromBitmap(bmp);
        using var data = img.Encode(SKEncodedImageFormat.Png, 95);
        return data.ToArray();
    }

    private static byte[] RenderVenetianBlindsPng(int w, int h, int stripeWidth, int period, bool horizontal)
    {
        var basePng = SkinToneDiversityAndFalsePositiveTrapsTests.RenderExposedTorsoPng(w, h, 224, 176, 142, 919);
        using var bmp = SKBitmap.Decode(basePng);
        using var canvas = new SKCanvas(bmp);
        using var stripePaint = new SKPaint { Color = new SKColor(20, 24, 30, 255), IsAntialias = false };
        if (horizontal)
        {
            for (int y = 0; y < h; y += period)
                canvas.DrawRect(new SKRect(0, y, w, Math.Min(h, y + stripeWidth)), stripePaint);
        }
        else
        {
            for (int x = 0; x < w; x += period)
                canvas.DrawRect(new SKRect(x, 0, Math.Min(w, x + stripeWidth), h), stripePaint);
        }

        using var img = SKImage.FromBitmap(bmp);
        using var data = img.Encode(SKEncodedImageFormat.Png, 95);
        return data.ToArray();
    }

    private static byte[] ReencodeWithFormat(byte[] pngBytes, SKEncodedImageFormat fmt)
    {
        using var bmp = SKBitmap.Decode(pngBytes);
        using var img = SKImage.FromBitmap(bmp);
        using var data = img.Encode(fmt, 85);
        return data.ToArray();
    }
}
