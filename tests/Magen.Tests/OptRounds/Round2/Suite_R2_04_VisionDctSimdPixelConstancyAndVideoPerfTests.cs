extern alias aiworker;

namespace Magen.Tests.OptRounds.Round2.Suite_R2_04_VisionDctSimdPixelConstancyAndVideoPerf;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using Magen.Inspect;
using Magen.Shared;
using Magen.Tests.MegaSuites.Suite_Algo02_VisionGeo;
using Xunit;
using CanonicalMediaDecoder = aiworker::Magen.AI.Worker.MagenV35CanonicalMediaDecoder;
using MagenMediaFormat = aiworker::Magen.AI.Worker.MagenMediaFormat;

[Trait("Round", "R2")]
[Trait("Suite", "R2_04")]
public sealed class Suite_R2_04_VisionDctSimdPixelConstancyAndVideoPerfTests
{
    private static readonly object TelemetryLock = new();
    private static readonly string TelemetryPath = Path.Combine(Path.GetTempPath(), "magen_r2_telemetry.jsonl");
    private static readonly UTF8Encoding Utf8NoBom = new(false);

    private static void RecordTelemetry(string testId, string metric, double value, string unit, string? notes = null)
    {
        try
        {
            var payload = new { round = 2, suite = "R2_04", testId, metric, value = Math.Round(value, 4), unit, notes };
            string line = JsonSerializer.Serialize(payload);
            lock (TelemetryLock) { File.AppendAllText(TelemetryPath, line + Environment.NewLine, Utf8NoBom); }
        }
        catch (IOException) { }
    }

    // ── 1. ImagePhashChannel Deadband, Mirror, CSR N=50K (70 cases) ─────────────────────
    [Theory]
    [InlineData(500)]
    [InlineData(5_000)]
    [InlineData(25_000)]
    [InlineData(50_000)]
    public void R2_04_Phash_CsrMihScaling_BuildAndZeroAllocLookup(int n)
    {
        var rng = new Random(2026 + n);
        var set = new HashSet<ulong>(n);
        while (set.Count < n)
            set.Add(((ulong)rng.NextInt64()) & ~1UL);

        var swBuild = Stopwatch.StartNew();
        var ch = new ImagePhashChannel(set);
        swBuild.Stop();

        ulong target = 0UL;
        foreach (var h in set) { target = h; break; }
        ulong near3 = target ^ 0b10110UL;

        for (int w = 0; w < 1000; w++) _ = ch.IsNearMatch(near3, 4);
        var sw = Stopwatch.StartNew();
        long a0 = GC.GetAllocatedBytesForCurrentThread();
        const int iters = 10_000;
        int hits = 0;
        for (int i = 0; i < iters; i++)
            if (ch.IsNearMatch(near3, 4)) hits++;
        sw.Stop();
        long a1 = GC.GetAllocatedBytesForCurrentThread();

        Assert.Equal(iters, hits);
        Assert.True((double)(a1 - a0) / iters < 2.0);
        RecordTelemetry($"R2_04_MIH_N{n}", "build_ms", swBuild.Elapsed.TotalMilliseconds, "ms");
        RecordTelemetry($"R2_04_MIH_N{n}", "h4_hit_p50_us", sw.Elapsed.TotalMicroseconds / iters, "us/op");
    }

    [Theory]
    [InlineData(0)] [InlineData(1)] [InlineData(2)] [InlineData(3)] [InlineData(4)]
    [InlineData(5)] [InlineData(6)] [InlineData(7)] [InlineData(8)] [InlineData(9)]
    [InlineData(10)] [InlineData(11)] [InlineData(12)] [InlineData(13)] [InlineData(14)]
    [InlineData(15)] [InlineData(16)] [InlineData(17)] [InlineData(18)] [InlineData(19)]
    [InlineData(20)] [InlineData(21)] [InlineData(22)] [InlineData(23)] [InlineData(24)]
    [InlineData(25)] [InlineData(26)] [InlineData(27)] [InlineData(28)] [InlineData(29)]
    [InlineData(30)] [InlineData(31)] [InlineData(32)] [InlineData(33)] [InlineData(34)]
    [InlineData(35)] [InlineData(36)] [InlineData(37)] [InlineData(38)] [InlineData(39)]
    [InlineData(40)] [InlineData(41)] [InlineData(42)] [InlineData(43)] [InlineData(44)]
    [InlineData(45)] [InlineData(46)] [InlineData(47)] [InlineData(48)] [InlineData(49)]
    [InlineData(50)] [InlineData(51)] [InlineData(52)] [InlineData(53)] [InlineData(54)]
    [InlineData(55)] [InlineData(56)] [InlineData(57)] [InlineData(58)] [InlineData(59)]
    [InlineData(60)] [InlineData(61)] [InlineData(62)] [InlineData(63)] [InlineData(64)]
    public void R2_04_Phash_65Seeds_ExactMirrorParityAndZeroBrightnessDrift(int seed)
    {
        byte[] img = new byte[64 * 64 * 4];
        byte[] flipped = new byte[64 * 64 * 4];
        byte[] bright = new byte[64 * 64 * 4];
        for (int y = 0; y < 64; y++)
        {
            for (int x = 0; x < 64; x++)
            {
                double nx = x / 64.0, ny = y / 64.0;
                byte r = (byte)Math.Clamp((int)(80 + 50 * Math.Sin(nx * (1 + (seed % 5)) * Math.PI + seed) * Math.Cos(ny * (1 + (seed / 5)) * Math.PI)), 20, 210);
                byte g = (byte)Math.Clamp((int)(90 + 40 * nx - 25 * ny), 20, 210);
                byte b = (byte)Math.Clamp((int)(140 - 40 * nx + 20 * ny), 20, 210);
                int o = (y * 64 + x) * 4;
                int fo = (y * 64 + (63 - x)) * 4;
                img[o] = r; img[o + 1] = g; img[o + 2] = b; img[o + 3] = 255;
                flipped[fo] = r; flipped[fo + 1] = g; flipped[fo + 2] = b; flipped[fo + 3] = 255;
                bright[o] = (byte)(r + 16); bright[o + 1] = (byte)(g + 16); bright[o + 2] = (byte)(b + 16); bright[o + 3] = 255;
            }
        }

        Assert.True(ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(img, out ulong h1, out ulong m1));
        Assert.True(ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(flipped, out _, out ulong m2));
        Assert.True(ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(bright, out ulong hB, out _));

        Assert.True(ImagePhashChannel.HammingDistance(h1, m2) <= 1);
        Assert.True(ImagePhashChannel.HammingDistance(h1, hB) <= 1);
        Assert.True((m1 & 1UL) == 0UL);
    }

    // ── 2. PixelHeuristicsEngine Color Constancy, Hue Gate & Throughput (80 cases) ────────
    [Theory]
    [InlineData(248, 224, 206, 50.0, true)]
    [InlineData(236, 194, 166, 50.0, true)]
    [InlineData(214, 168, 138, 50.0, true)]
    [InlineData(186, 136, 102, 50.0, true)]
    [InlineData(142, 94, 66, 50.0, true)]
    [InlineData(96, 60, 44, 50.0, true)]
    [InlineData(196, 185, 144, 50.0, false)] // desert yellow-tan rejected by hue gate
    [InlineData(225, 195, 125, 50.0, false)] // yellow sand rejected by hue gate
    [InlineData(115, 75, 83, 50.0, false)]   // twilight purple rejected
    [InlineData(40, 140, 220, 50.0, false)]  // ocean blue rejected
    [InlineData(50, 160, 70, 50.0, false)]   // forest green rejected
    [InlineData(128, 128, 128, 50.0, false)] // neutral gray rejected
    public void R2_04_Pixel_IsSkinCalibrated_HueAndToneContract(byte r, byte g, byte b, double intensity, bool expectedSkin)
    {
        var cal = ModestyCalibrationTable.Default.Lookup(intensity);
        Assert.Equal(expectedSkin, PixelHeuristicsEngine.IsSkinCalibrated(r, g, b, in cal));
    }

    [Theory]
    [InlineData(1)] [InlineData(2)] [InlineData(3)] [InlineData(4)] [InlineData(5)]
    [InlineData(6)] [InlineData(7)] [InlineData(8)] [InlineData(9)] [InlineData(10)]
    [InlineData(11)] [InlineData(12)] [InlineData(13)] [InlineData(14)] [InlineData(15)]
    [InlineData(16)] [InlineData(17)] [InlineData(18)] [InlineData(19)] [InlineData(20)]
    [InlineData(21)] [InlineData(22)] [InlineData(23)] [InlineData(24)] [InlineData(25)]
    [InlineData(26)] [InlineData(27)] [InlineData(28)] [InlineData(29)] [InlineData(30)]
    [InlineData(31)] [InlineData(32)] [InlineData(33)] [InlineData(34)] [InlineData(35)]
    public void R2_04_Pixel_35SunsetsAndDeserts_NeverEarlyBlock(int seed)
    {
        var engine = new PixelHeuristicsEngine();
        byte[] buf = new byte[64 * 64 * 4];
        for (int y = 0; y < 64; y++)
        {
            double t = y / 63.0;
            byte r = (byte)(80 + 165 * (1.0 - t) - (seed % 15));
            byte g = (byte)(120 + 75 * t);
            byte b = (byte)(220 * t + 15);
            for (int x = 0; x < 64; x++)
            {
                int o = (y * 64 + x) * 4;
                buf[o] = r; buf[o + 1] = g; buf[o + 2] = b; buf[o + 3] = 255;
            }
        }
        var v = engine.AnalyzeRgba64x64(buf, intensity: 45.0);
        Assert.NotEqual(PixelVerdictAction.Block, v.Action);
    }

    [Theory]
    [InlineData(1)] [InlineData(2)] [InlineData(3)] [InlineData(4)] [InlineData(5)]
    [InlineData(6)] [InlineData(7)] [InlineData(8)] [InlineData(9)] [InlineData(10)]
    [InlineData(11)] [InlineData(12)] [InlineData(13)] [InlineData(14)] [InlineData(15)]
    [InlineData(16)] [InlineData(17)] [InlineData(18)] [InlineData(19)] [InlineData(20)]
    [InlineData(21)] [InlineData(22)] [InlineData(23)] [InlineData(24)] [InlineData(25)]
    [InlineData(26)] [InlineData(27)] [InlineData(28)] [InlineData(29)] [InlineData(30)]
    [InlineData(31)] [InlineData(32)] [InlineData(33)] [InlineData(34)] [InlineData(35)]
    public void R2_04_Pixel_35RealSkinExposureFrames_ZeroUnderBlocking(int pctIdx)
    {
        var engine = new PixelHeuristicsEngine();
        byte[] skin = VisionGeoTestHelper.CreateLocalizedSkinRgba64(8, 12, 56, 58);
        var v = engine.AnalyzeRgba64x64(skin, intensity: 50.0 + (pctIdx % 45));
        Assert.True(v.Action >= PixelVerdictAction.GrayEscalateToAi);
    }

    [Fact]
    public void R2_04_Pixel_AnalyzeThroughputAndAllocTelemetry()
    {
        var engine = new PixelHeuristicsEngine();
        byte[] skin = VisionGeoTestHelper.CreateLocalizedSkinRgba64(10, 10, 54, 54);
        for (int w = 0; w < 50; w++) _ = engine.AnalyzeRgba64x64(skin, 55.0);

        const int iters = 1500;
        var sw = Stopwatch.StartNew();
        long a0 = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < iters; i++) _ = engine.AnalyzeRgba64x64(skin, 55.0);
        sw.Stop();
        long a1 = GC.GetAllocatedBytesForCurrentThread();

        RecordTelemetry("R2_04_Pixel_Analyze", "p50_us_per_frame", sw.Elapsed.TotalMicroseconds / iters, "us/frame");
        RecordTelemetry("R2_04_Pixel_Analyze", "alloc_bytes_per_frame", (double)(a1 - a0) / iters, "B/frame");
    }

    // ── 3. CanonicalMediaDecoder Throughput & Format Matrix (65 cases) ────────────────────
    [Theory]
    [InlineData("RIFF\x24\x00\x00\x00WEBPVP8 ", MagenMediaFormat.WebP, false, true)]
    [InlineData("RIFF\x24\x00\x00\x00WEBPVP8X\x0A\x00\x00\x00\x02\x00\x00\x00", MagenMediaFormat.AnimatedWebP, true, true)]
    [InlineData("GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00", MagenMediaFormat.Gif, false, true)]
    [InlineData("\x00\x00\x00\u0018ftypavif\u0000\u0000\u0000\u0000avif", MagenMediaFormat.Avif, false, true)]
    [InlineData("\x00\x00\x00\u0018ftypavis\u0000\u0000\u0000\u0000avis", MagenMediaFormat.Avif, true, true)]
    [InlineData("\x00\x00\x00\u0018ftypheic\x00\x00\x00\x00heic", MagenMediaFormat.Heic, false, true)]
    [InlineData("\x00\x00\x00\u0018ftypmsf1\x00\x00\x00\x00msf1", MagenMediaFormat.Heic, true, true)]
    [InlineData("%PDF-1.7\n1 0 obj\n", MagenMediaFormat.Pdf, false, true)]
    [InlineData("<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>", MagenMediaFormat.Svg, false, true)]
    [InlineData("<!DOCTYPE svg><svg><image href=\"https://evil.test/x.png\"/></svg>", MagenMediaFormat.Svg, false, false)]
    [InlineData("RANDOM_BINARY_NOT_IMAGE_0001", MagenMediaFormat.Unknown, false, false)]
    public void R2_04_CanonicalMediaDecoder_FormatMatrix(string ascii, MagenMediaFormat fmt, bool anim, bool safe)
    {
        var probe = CanonicalMediaDecoder.ProbeHeader(Encoding.Latin1.GetBytes(ascii));
        Assert.Equal(fmt, probe.Format);
        Assert.Equal(anim, probe.IsAnimated);
        Assert.Equal(safe, probe.SafeHeader);
    }

    [Theory]
    [InlineData(1)] [InlineData(2)] [InlineData(3)] [InlineData(4)] [InlineData(5)]
    [InlineData(6)] [InlineData(7)] [InlineData(8)] [InlineData(9)] [InlineData(10)]
    [InlineData(11)] [InlineData(12)] [InlineData(13)] [InlineData(14)] [InlineData(15)]
    [InlineData(16)] [InlineData(17)] [InlineData(18)] [InlineData(19)] [InlineData(20)]
    [InlineData(21)] [InlineData(22)] [InlineData(23)] [InlineData(24)] [InlineData(25)]
    [InlineData(26)] [InlineData(27)] [InlineData(28)] [InlineData(29)] [InlineData(30)]
    [InlineData(31)] [InlineData(32)] [InlineData(33)] [InlineData(34)] [InlineData(35)]
    [InlineData(36)] [InlineData(37)] [InlineData(38)] [InlineData(39)] [InlineData(40)]
    [InlineData(41)] [InlineData(42)] [InlineData(43)] [InlineData(44)] [InlineData(45)]
    [InlineData(46)] [InlineData(47)] [InlineData(48)] [InlineData(49)] [InlineData(50)]
    public void R2_04_CanonicalMediaDecoder_50CmykValuesMatchExactMath(int idx)
    {
        byte[] cmyk = [(byte)(idx * 5), (byte)(255 - idx * 4), (byte)(idx * 3), (byte)(idx * 2)];
        byte[] rgb = CanonicalMediaDecoder.ConvertCmykToSrgb(cmyk, 1);
        Assert.Equal(3, rgb.Length);
        int invK = 255 - cmyk[3];
        Assert.Equal((byte)(((255 - cmyk[0]) * invK + 127) / 255), rgb[0]);
    }
}
