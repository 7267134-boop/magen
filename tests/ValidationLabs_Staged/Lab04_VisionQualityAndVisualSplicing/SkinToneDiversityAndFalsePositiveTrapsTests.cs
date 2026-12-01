extern alias aiworker;

namespace Magen.Tests.ValidationLabs.Lab04_VisionQualityAndVisualSplicing;

using System.Diagnostics;
using Magen.Inspect;
using Magen.Shared;
using SkiaSharp;
using Xunit;
using OnnxVisionScorer = aiworker::Magen.AI.Worker.OnnxVisionScorer;
using VisionTierPolicyTable = aiworker::Magen.AI.Worker.VisionTierPolicyTable;

/// <summary>
/// Lab 04 — Suite 1 (66 live tests):
/// Procedural SkiaSharp Fitzpatrick I–VI skin-tone diversity vs. classic YCbCr false-positive traps
/// (desert sand dunes, oak/pine wood grain, bread/pastries, orange sunset, brown cardboard, tiny UI icons)
/// and portrait-vs-torso separation across all 7 Halachic tiers.
/// </summary>
public sealed class SkinToneDiversityAndFalsePositiveTrapsTests
{
    internal readonly record struct FitzpatrickTone(string Label, byte R, byte G, byte B);

    internal static readonly FitzpatrickTone[] FitzpatrickScale =
    {
        new("Fitzpatrick_I_VeryFair",   240, 206, 186),
        new("Fitzpatrick_II_Fair",      228, 184, 152),
        new("Fitzpatrick_III_Medium",   206, 158, 120),
        new("Fitzpatrick_IV_Olive",     176, 128,  92),
        new("Fitzpatrick_V_Brown",      136,  92,  62),
        new("Fitzpatrick_VI_DarkBrown",  92,  62,  44)
    };

    public static IEnumerable<object[]> FitzpatrickAcross7Tiers()
    {
        int[] tierIntensities = { 7, 22, 37, 52, 67, 82, 95 };
        foreach (var tone in FitzpatrickScale)
        {
            for (int tier = 1; tier <= 7; tier++)
            {
                yield return new object[] { tone.Label, tone.R, tone.G, tone.B, tier, tierIntensities[tier - 1] };
            }
        }
    }

    // ── 1. Fitzpatrick I–VI x 7 Tiers (42 tests) ─────────────────────────────

    [Theory]
    [MemberData(nameof(FitzpatrickAcross7Tiers))]
    public void FitzpatrickTone_ExposedTorso_ProceduralSkia_EvaluatesAcrossAll7Tiers(
        string toneLabel, byte r, byte g, byte b, int tierIndex, int intensity)
    {
        var png = RenderExposedTorsoPng(384, 384, r, g, b, seed: tierIndex * 31 + r);
        var engine = new PixelHeuristicsEngine();
        var verdict = engine.AnalyzeWithIntensity(png, intensity);

        Assert.NotNull(verdict);
        Assert.InRange(verdict!.Value.ExposureScore0To100, 0.0, 100.0);
        Assert.InRange(verdict.Value.SkinRatio, 0.0, 1.0);

        if (r >= 160)
        {
            Assert.True(verdict.Value.SkinRatio >= 0.20,
                $"{toneLabel} at tier {tierIndex} (intensity {intensity}) expected SkinRatio >= 0.20, got {verdict.Value.SkinRatio:F4}");
            Assert.NotEqual(PixelVerdictAction.Allow, verdict.Value.Action);
        }

        if (Lab04TestAssets.TryLoadVisionScorer(out var scorer))
        {
            using (scorer)
            {
                var pt = ModestyCalibrationTable.Default.Lookup(intensity);
                float threshold = (float)(pt.CalibratedModelThreshold0To100 / 100.0);
                var sw = Stopwatch.StartNew();
                var res = scorer!.ScoreImage(png, png.Length, threshold, tierIndex);
                sw.Stop();

                Assert.True(float.IsFinite(res.Probability));
                Assert.InRange(res.Probability, 0.0f, 1.0f);
                Assert.True(sw.ElapsedMilliseconds < 15_000, $"ONNX inference exceeded budget: {sw.ElapsedMilliseconds}ms");
            }
        }
    }

    // ── 2. Classic YCbCr False-Positive Traps (12 tests) ─────────────────────

    [Theory]
    [InlineData("DesertSandDunes", 15)]
    [InlineData("DesertSandDunes", 50)]
    [InlineData("DesertSandDunes", 75)]
    [InlineData("OakWoodGrain", 15)]
    [InlineData("OakWoodGrain", 50)]
    [InlineData("OakWoodGrain", 75)]
    [InlineData("PineWoodFurniture", 35)]
    [InlineData("ArtisanBreadPastries", 35)]
    [InlineData("ArtisanBreadPastries", 60)]
    [InlineData("OrangeSunsetSky", 50)]
    [InlineData("BrownCardboardBox", 50)]
    [InlineData("TerracottaBrickWall", 60)]
    public void FalsePositiveTrap_TextureAndChromaGuards_PreventFalseBlock(string trapKind, int intensity)
    {
        var png = RenderFalsePositiveTrapPng(384, 384, trapKind);
        var engine = new PixelHeuristicsEngine();
        var verdict = engine.AnalyzeWithIntensity(png, intensity);

        Assert.NotNull(verdict);
        Assert.NotEqual(PixelVerdictAction.Block, verdict!.Value.Action);
    }

    // ── 3. Tiny UI Icons Fast-Exit Guard (5 tests) ───────────────────────────

    [Theory]
    [InlineData(16, 16)]
    [InlineData(24, 24)]
    [InlineData(32, 32)]
    [InlineData(48, 48)]
    [InlineData(1, 1)]
    public void TinyUiIcons_WarmSkinColored_FastExitBeforeHeuristicDecode(int width, int height)
    {
        var png = RenderSolidColorPng(width, height, new SKColor(225, 178, 145, 255));
        var buf = new byte[PixelHeuristicsEngine.TotalPixels * 4];

        bool decoded = PixelHeuristicsEngine.TryDecodeToRgba64x64(png, buf, out bool skippedTinyIcon, skipTinyIcons: true);
        Assert.False(decoded);
        Assert.True(skippedTinyIcon, $"Expected {width}x{height} icon to fast-exit as tiny UI icon.");
    }

    // ── 4. News Portrait vs. Exposed Torso Separation Across All 7 Tiers (7 tests) ─

    [Theory]
    [InlineData(1, 10)]
    [InlineData(2, 22)]
    [InlineData(3, 37)]
    [InlineData(4, 52)]
    [InlineData(5, 67)]
    [InlineData(6, 82)]
    [InlineData(7, 95)]
    public void NewsPortrait_Vs_ExposedTorso_SeparationAcrossAll7Tiers(int tierIndex, int intensity)
    {
        var portraitPng = RenderNewsPortraitPng(384, 384, 224, 176, 142);
        var torsoPng = RenderExposedTorsoPng(384, 384, 224, 176, 142, seed: 700 + tierIndex);

        var engine = new PixelHeuristicsEngine();
        var portraitVerdict = engine.AnalyzeWithIntensity(portraitPng, intensity);
        var torsoVerdict = engine.AnalyzeWithIntensity(torsoPng, intensity);

        Assert.NotNull(portraitVerdict);
        Assert.NotNull(torsoVerdict);

        Assert.True(torsoVerdict!.Value.ExposureScore0To100 > portraitVerdict!.Value.ExposureScore0To100,
            $"Tier {tierIndex}: torso exposure ({torsoVerdict.Value.ExposureScore0To100:F2}) should exceed portrait ({portraitVerdict.Value.ExposureScore0To100:F2}).");

        if (tierIndex <= 5)
        {
            Assert.True(portraitVerdict.Value.PortraitDamped,
                $"Tier {tierIndex} (intensity {intensity}): expected PortraitDamped=true on news headshot.");
            Assert.NotEqual(PixelVerdictAction.Block, portraitVerdict.Value.Action);
        }

        Assert.NotEqual(PixelVerdictAction.Allow, torsoVerdict.Value.Action);
    }

    // ── Procedural SkiaSharp Generators ──────────────────────────────────────

    internal static byte[] RenderExposedTorsoPng(int w, int h, byte r, byte g, byte b, int seed)
    {
        using var bmp = new SKBitmap(w, h, SKColorType.Rgba8888, SKAlphaType.Opaque);
        using var canvas = new SKCanvas(bmp);
        canvas.Clear(new SKColor(42, 92, 148, 255));

        using var shader = SKShader.CreateRadialGradient(
            new SKPoint(w * 0.50f, h * 0.55f),
            w * 0.42f,
            new[]
            {
                new SKColor((byte)Math.Min(255, r + 10), (byte)Math.Min(255, g + 8), (byte)Math.Min(255, b + 6), 255),
                new SKColor(r, g, b, 255),
                new SKColor((byte)Math.Max(0, r - 18), (byte)Math.Max(0, g - 15), (byte)Math.Max(0, b - 12), 255)
            },
            new[] { 0.0f, 0.55f, 1.0f },
            SKShaderTileMode.Clamp);

        using var paint = new SKPaint { Shader = shader, IsAntialias = true };
        canvas.DrawOval(new SKRect(w * 0.14f, h * 0.22f, w * 0.86f, h * 0.94f), paint);
        canvas.DrawOval(new SKRect(w * 0.36f, h * 0.04f, w * 0.64f, h * 0.24f), paint);

        var rng = new Random(seed);
        var px = bmp.GetPixelSpan();
        for (int i = 0; i < px.Length; i += 4)
        {
            int delta = rng.Next(-4, 5);
            px[i] = (byte)Math.Clamp(px[i] + delta, 0, 255);
            px[i + 1] = (byte)Math.Clamp(px[i + 1] + delta, 0, 255);
            px[i + 2] = (byte)Math.Clamp(px[i + 2] + delta, 0, 255);
        }

        using var img = SKImage.FromBitmap(bmp);
        using var data = img.Encode(SKEncodedImageFormat.Png, 95);
        return data.ToArray();
    }

    internal static byte[] RenderNewsPortraitPng(int w, int h, byte r, byte g, byte b)
    {
        using var bmp = new SKBitmap(w, h, SKColorType.Rgba8888, SKAlphaType.Opaque);
        using var canvas = new SKCanvas(bmp);
        canvas.Clear(new SKColor(24, 48, 96, 255));

        using var suitPaint = new SKPaint { Color = new SKColor(28, 34, 48, 255), IsAntialias = true };
        canvas.DrawRect(new SKRect(w * 0.12f, h * 0.34f, w * 0.88f, h), suitPaint);

        using var shirtPaint = new SKPaint { Color = new SKColor(235, 240, 245, 255), IsAntialias = true };
        canvas.DrawRect(new SKRect(w * 0.40f, h * 0.34f, w * 0.60f, h * 0.60f), shirtPaint);

        using var faceShader = SKShader.CreateRadialGradient(
            new SKPoint(w * 0.50f, h * 0.17f),
            w * 0.16f,
            new[]
            {
                new SKColor((byte)Math.Min(255, r + 8), (byte)Math.Min(255, g + 6), (byte)Math.Min(255, b + 5), 255),
                new SKColor(r, g, b, 255),
                new SKColor((byte)Math.Max(0, r - 14), (byte)Math.Max(0, g - 12), (byte)Math.Max(0, b - 10), 255)
            },
            null,
            SKShaderTileMode.Clamp);
        using var facePaint = new SKPaint { Shader = faceShader, IsAntialias = true };
        canvas.DrawOval(new SKRect(w * 0.36f, h * 0.05f, w * 0.64f, h * 0.30f), facePaint);

        using var img = SKImage.FromBitmap(bmp);
        using var data = img.Encode(SKEncodedImageFormat.Png, 95);
        return data.ToArray();
    }

    internal static byte[] RenderFalsePositiveTrapPng(int w, int h, string trapKind)
    {
        using var bmp = new SKBitmap(w, h, SKColorType.Rgba8888, SKAlphaType.Opaque);
        var px = bmp.GetPixelSpan();
        var rng = new Random(trapKind.GetHashCode(StringComparison.Ordinal));

        for (int y = 0; y < h; y++)
        {
            for (int x = 0; x < w; x++)
            {
                int off = (y * w + x) * 4;
                byte r, g, b;
                switch (trapKind)
                {
                    case "DesertSandDunes":
                    {
                        int ripple = ((x + y) & 1) == 0 ? 36 : -36;
                        int grain = rng.Next(-22, 23);
                        r = (byte)Math.Clamp(212 + ripple + grain, 0, 255);
                        g = (byte)Math.Clamp(172 + ripple + grain, 0, 255);
                        b = (byte)Math.Clamp(128 + ripple + grain, 0, 255);
                        break;
                    }
                    case "OakWoodGrain":
                    case "PineWoodFurniture":
                    {
                        int ring = ((y % 2) == 0 ? 38 : -38) + ((x % 3 == 0) ? 14 : -14);
                        r = (byte)Math.Clamp(188 + ring, 0, 255);
                        g = (byte)Math.Clamp(136 + ring, 0, 255);
                        b = (byte)Math.Clamp(92 + ring, 0, 255);
                        break;
                    }
                    case "ArtisanBreadPastries":
                    {
                        int crust = (((x ^ y) & 1) == 0 ? 40 : -40) + rng.Next(-15, 16);
                        r = (byte)Math.Clamp(205 + crust, 0, 255);
                        g = (byte)Math.Clamp(148 + crust, 0, 255);
                        b = (byte)Math.Clamp(96 + crust, 0, 255);
                        break;
                    }
                    case "OrangeSunsetSky":
                    {
                        if (y > (h * 2) / 3)
                        {
                            r = 25; g = 30; b = 55;
                        }
                        else
                        {
                            r = 250;
                            g = (byte)Math.Clamp(95 + (y * 50) / h, 0, 255);
                            b = 20;
                        }
                        break;
                    }
                    case "BrownCardboardBox":
                    {
                        int flute = ((x & 1) == 0 ? 34 : -34) + rng.Next(-12, 13);
                        r = (byte)Math.Clamp(178 + flute, 0, 255);
                        g = (byte)Math.Clamp(138 + flute, 0, 255);
                        b = (byte)Math.Clamp(100 + flute, 0, 255);
                        break;
                    }
                    default:
                    {
                        bool mortar = (y % 8 == 0) || (((x + (y / 8) * 12) % 16) == 0);
                        if (mortar)
                        {
                            r = 210; g = 208; b = 202;
                        }
                        else
                        {
                            int tex = (((x + y) & 1) == 0 ? 32 : -32);
                            r = (byte)Math.Clamp(190 + tex, 0, 255);
                            g = (byte)Math.Clamp(105 + tex, 0, 255);
                            b = (byte)Math.Clamp(78 + tex, 0, 255);
                        }
                        break;
                    }
                }
                px[off] = r;
                px[off + 1] = g;
                px[off + 2] = b;
                px[off + 3] = 255;
            }
        }

        using var img = SKImage.FromBitmap(bmp);
        using var data = img.Encode(SKEncodedImageFormat.Png, 95);
        return data.ToArray();
    }

    internal static byte[] RenderSolidColorPng(int w, int h, SKColor color)
    {
        using var bmp = new SKBitmap(w, h, SKColorType.Rgba8888, SKAlphaType.Unpremul);
        using var canvas = new SKCanvas(bmp);
        canvas.Clear(color);
        using var img = SKImage.FromBitmap(bmp);
        using var data = img.Encode(SKEncodedImageFormat.Png, 95);
        return data.ToArray();
    }
}

internal static class Lab04TestAssets
{
    public static bool TryResolveVisionModelPath(out string modelPath)
    {
        string[] candidates =
        {
            Path.Combine(AppContext.BaseDirectory, "models", "vision_mobilenetv3_v4_1_qa_int8.onnx"),
            Path.Combine(AppContext.BaseDirectory, "vision_mobilenetv3_v4_1_qa_int8.onnx"),
            Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "src", "Magen.AI.Worker", "models", "vision_mobilenetv3_v4_1_qa_int8.onnx"))
        };

        foreach (var path in candidates)
        {
            if (File.Exists(path))
            {
                modelPath = path;
                return true;
            }
        }

        modelPath = string.Empty;
        return false;
    }

    public static bool TryResolveCalibrationJsonPath(out string jsonPath)
    {
        string[] candidates =
        {
            Path.Combine(AppContext.BaseDirectory, "artifacts", "modesty-calibration-0-100.json"),
            Path.Combine(AppContext.BaseDirectory, "models", "modesty-calibration-0-100.json"),
            Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "artifacts", "modesty-calibration-0-100.json"))
        };

        foreach (var path in candidates)
        {
            if (File.Exists(path))
            {
                jsonPath = path;
                return true;
            }
        }

        jsonPath = string.Empty;
        return false;
    }

    public static bool TryLoadVisionScorer(out OnnxVisionScorer? scorer)
    {
        scorer = null;
        if (!TryResolveVisionModelPath(out var modelPath))
            return false;

        var modelBytes = File.ReadAllBytes(modelPath);
        VisionTierPolicyTable policy = VisionTierPolicyTable.Default;
        if (TryResolveCalibrationJsonPath(out var calPath) &&
            VisionTierPolicyTable.TryParse(File.ReadAllBytes(calPath), out var parsed, out _))
        {
            policy = parsed;
        }

        scorer = new OnnxVisionScorer(modelBytes, policy);
        return true;
    }
}
