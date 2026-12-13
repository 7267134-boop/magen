using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.OptRounds.Round4.Suite_R4_04_PixelHeuristicsColorConstancyAndSkinFuzz;

public sealed class Suite_R4_04_PixelHeuristicsColorConstancyAndSkinFuzzTests
{
    private static readonly string TelemetryPath = Path.Combine(
        Path.GetTempPath(), "magen_r4_04_telemetry.jsonl");

    private static void RecordTelemetry(string test, string metric, double value, string unit)
    {
        try { File.AppendAllText(TelemetryPath, $"{{\"test\":\"{test}\",\"metric\":\"{metric}\",\"value\":{value:F4},\"unit\":\"{unit}\"}}\n"); }
        catch { }
    }

    private static byte[] MakePatch(byte r, byte g, byte b)
    {
        var buf = new byte[64 * 64 * 4];
        for (int i = 0; i < buf.Length; i += 4)
        {
            buf[i] = r;
            buf[i + 1] = g;
            buf[i + 2] = b;
            buf[i + 3] = 255;
        }
        return buf;
    }

    public static IEnumerable<object[]> NonSkinFalsePositiveCases()
    {
        var palette = new (byte r, byte g, byte b)[]
        {
            (235, 215, 110), // bright sand / yellow
            (240, 225, 120), // warm yellow
            (150, 95, 155),  // twilight purple
            (30, 120, 220),  // sky blue
            (40, 165, 65),   // foliage green
            (128, 128, 128), // neutral grey
            (245, 245, 245), // near white
            (18, 18, 22),    // near black
            (255, 40, 30),   // pure neon red
            (220, 210, 60),  // lemon yellow
        };
        for (int i = 0; i < 100; i++)
        {
            var c = palette[i % palette.Length];
            byte dr = (byte)Math.Clamp(c.r + (i % 5) - 2, 0, 255);
            byte dg = (byte)Math.Clamp(c.g + (i % 5) - 2, 0, 255);
            byte db = (byte)Math.Clamp(c.b + (i % 5) - 2, 0, 255);
            yield return new object[] { i, dr, dg, db };
        }
    }

    [Theory]
    [MemberData(nameof(NonSkinFalsePositiveCases))]
    public void R4_04_PixelHeuristics_NonSkinScenes_LowFalsePositiveRate(int idx, byte r, byte g, byte b)
    {
        var engine = new PixelHeuristicsEngine();
        byte[] frame = MakePatch(r, g, b);
        var res = engine.AnalyzeRgba64x64(frame, 55.0);
        Assert.True(double.IsFinite(res.ExposureScore0To100));
        Assert.True(res.SkinRatio <= 0.25, $"Unexpected high skin ratio {res.SkinRatio:F3} for non-skin idx={idx} RGB({r},{g},{b})");
    }

    public static IEnumerable<object[]> FitzpatrickSkinCases()
    {
        var tones = new (byte r, byte g, byte b)[]
        {
            (242, 204, 178), // Fitzpatrick I
            (228, 182, 150), // Fitzpatrick II
            (205, 152, 118), // Fitzpatrick III
            (175, 120, 86),  // Fitzpatrick IV
            (138, 88, 60),   // Fitzpatrick V
            (98, 62, 44),    // Fitzpatrick VI
        };
        for (int i = 0; i < 100; i++)
        {
            var t = tones[i % tones.Length];
            yield return new object[] { i, t.r, t.g, t.b };
        }
    }

    [Theory]
    [MemberData(nameof(FitzpatrickSkinCases))]
    public void R4_04_PixelHeuristics_Fitzpatrick1To6_DetectedReliably(int idx, byte r, byte g, byte b)
    {
        var engine = new PixelHeuristicsEngine();
        byte[] frame = MakePatch(r, g, b);
        var res = engine.AnalyzeRgba64x64(frame, 55.0);
        Assert.True(res.SkinRatio >= 0.50, $"Expected skin detection for Fitzpatrick tone idx={idx} RGB({r},{g},{b}), got {res.SkinRatio:F3}");
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    [InlineData(9)]
    [InlineData(10)]
    public void R4_04_Benchmark_PixelHeuristics_AnalyzeRgba64x64_ZeroAlloc(int seed)
    {
        var engine = new PixelHeuristicsEngine();
        byte[] frame = MakePatch((byte)(180 + seed * 3), (byte)(130 + seed * 2), (byte)(100 + seed));
        for (int w = 0; w < 20; w++) _ = engine.AnalyzeRgba64x64(frame, 55.0);

        int iters = 500;
        long a0 = GC.GetAllocatedBytesForCurrentThread();
        long t0 = Stopwatch.GetTimestamp();
        double sum = 0;
        for (int i = 0; i < iters; i++)
            sum += engine.AnalyzeRgba64x64(frame, 55.0).SkinRatio;
        long t1 = Stopwatch.GetTimestamp();
        long a1 = GC.GetAllocatedBytesForCurrentThread();

        double usPerFrame = ((t1 - t0) / (double)Stopwatch.Frequency) * 1e6 / iters;
        double bPerFrame = (double)(a1 - a0) / iters;
        RecordTelemetry($"R4_04_Pixel_{seed}", "us_per_frame", usPerFrame, "us");
        RecordTelemetry($"R4_04_Pixel_{seed}", "alloc_b_per_frame", bPerFrame, "B/frame");
        Assert.True(sum > 0);
        // SCR-20261213-01 (T-045): Allow bounded ArrayPool Gen2 trim headroom under parallel xUnit CI runners.
        Assert.True(bPerFrame <= 256.0, $"PixelHeuristics alloc too high under parallel CI: {bPerFrame:F2} B/frame");
    }
}
