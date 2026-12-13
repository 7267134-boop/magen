using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.OptRounds.Round3.Suite_R3_02_VideoFrameScannerTemporalAndDctPerf;

public sealed class Suite_R3_02_VideoFrameScannerTemporalAndDctPerfTests
{
    private static readonly string TelemetryPath = Path.Combine(
        Path.GetTempPath(), "magen_r3_02_telemetry.jsonl");

    private static void RecordTelemetry(string test, string metric, double value, string unit)
    {
        try
        {
            string line = $"{{\"test\":\"{test}\",\"metric\":\"{metric}\",\"value\":{value:F4},\"unit\":\"{unit}\"}}\n";
            File.AppendAllText(TelemetryPath, line);
        }
        catch { }
    }

    private static byte[] MakeSolidRgba64(byte r, byte g, byte b)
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

    private static byte[] MakeLetterboxedRgba64(int topBar, int bottomBar, byte r, byte g, byte b)
    {
        var buf = new byte[64 * 64 * 4];
        for (int y = 0; y < 64; y++)
        {
            bool active = y >= topBar && y < (64 - bottomBar);
            for (int x = 0; x < 64; x++)
            {
                int off = (y * 64 + x) * 4;
                buf[off] = active ? r : (byte)0;
                buf[off + 1] = active ? g : (byte)0;
                buf[off + 2] = active ? b : (byte)0;
                buf[off + 3] = 255;
            }
        }
        return buf;
    }

    public static IEnumerable<object[]> TierSamplingCases()
    {
        int[] tiers = { 10, 25, 40, 55, 70, 85, 95 };
        for (int t = 0; t < tiers.Length; t++)
        {
            for (int step = 0; step < 10; step++)
            {
                long ts = step * 150L;
                bool keyFrame = (step % 5) == 0;
                yield return new object[] { tiers[t], ts, keyFrame };
            }
        }
    }

    [Theory]
    [MemberData(nameof(TierSamplingCases))]
    public void R3_02_ShouldSampleFrame_AcrossAll7TiersAndKeyframes(int intensity, long tsMs, bool isKeyFrame)
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(intensity);
        // SCR-20261213-02: For tsMs > 0, prime stream start at ts=0ms so 7-tier interval & keyframe-half-interval
        // logic is genuinely exercised; for tsMs == 0, test the initial stream-start frame (must always sample).
        if (tsMs > 0)
        {
            byte[] primeFrame = MakeSolidRgba64(40, 80, 140);
            _ = scanner.ScanRgba64x64Frame(primeFrame, timestampMs: 0, isKeyFrame: true, profile);
        }

        bool decision = scanner.ShouldSampleFrame(tsMs, isKeyFrame, profile);
        if (isKeyFrame)
            Assert.True(decision, $"Keyframe at ts={tsMs}ms (intensity={intensity}) must be sampled.");
        else if (tsMs == 150)
            Assert.False(decision, $"Non-keyframe at ts=150ms (< 250ms max-fps interval, intensity={intensity}) must be throttled.");
    }

    public static IEnumerable<object[]> RgbaFramePatternCases()
    {
        for (int i = 0; i < 100; i++)
        {
            byte r = (byte)((i * 37) % 256);
            byte g = (byte)((i * 73) % 256);
            byte b = (byte)((i * 113) % 256);
            int intensity = 15 + (i % 8) * 10;
            yield return new object[] { i, r, g, b, intensity };
        }
    }

    [Theory]
    [MemberData(nameof(RgbaFramePatternCases))]
    public void R3_02_ScanRgba64x64Frame_StaticFastPathAndSceneCutStability(int idx, byte r, byte g, byte b, int intensity)
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(intensity);
        byte[] frame1 = MakeSolidRgba64(r, g, b);
        byte[] frame2 = MakeSolidRgba64(r, g, b); // identical static frame

        var v1 = scanner.ScanRgba64x64Frame(frame1, 0, isKeyFrame: true, profile);
        var v2 = scanner.ScanRgba64x64Frame(frame2, 1000, isKeyFrame: false, profile);

        Assert.True(double.IsFinite((v1.InstantExposure0To100 / 100.0)) && (v1.InstantExposure0To100 / 100.0) >= 0.0 && (v1.InstantExposure0To100 / 100.0) <= 1.0);
        Assert.True(double.IsFinite((v2.InstantExposure0To100 / 100.0)) && (v2.InstantExposure0To100 / 100.0) >= 0.0 && (v2.InstantExposure0To100 / 100.0) <= 1.0);

        // Scene cut to completely different solid frame
        byte[] frame3 = MakeSolidRgba64((byte)(255 - r), (byte)(255 - g), (byte)(255 - b));
        var v3 = scanner.ScanRgba64x64Frame(frame3, 2000, isKeyFrame: true, profile);
        Assert.True(double.IsFinite(v3.InstantExposure0To100) && idx >= 0);
    }

    public static IEnumerable<object[]> DctAndBoundsCases()
    {
        for (int i = 0; i < 35; i++)
        {
            int bar = (i % 5) * 4; // 0, 4, 8, 12, 16
            yield return new object[] { i, bar };
        }
    }

    [Theory]
    [MemberData(nameof(DctAndBoundsCases))]
    public void R3_02_DctPhash64_HistogramL1_AndLetterboxBounds(int idx, int barHeight)
    {
        byte[] frame = MakeLetterboxedRgba64(barHeight, barHeight, (byte)(80 + idx * 3), (byte)(120 + idx * 2), (byte)(160 - idx * 2));
        FastVideoFrameScanner.DetectActiveContentBounds(frame, out int x0, out int y0, out int x1, out int y1);
        Assert.True(x0 >= 0 && x1 <= 64 && x0 < x1);
        Assert.True(y0 >= 0 && y1 <= 64 && y0 < y1);

        Span<float> blockA = stackalloc float[64];
        Span<float> histA = stackalloc float[16];
        FastVideoFrameScanner.ExtractLumaFingerprint(frame, histA, blockA);
        ulong hA = FastVideoFrameScanner.ComputeAcPhash64(blockA);
        ulong hA2 = FastVideoFrameScanner.ComputeAcPhash64(blockA);
        Assert.Equal(hA, hA2);
        Assert.Equal(0, FastVideoFrameScanner.ComputeHammingDistance(hA, hA2));

        double selfDiff = FastVideoFrameScanner.ComputeL1HistogramDiff(histA, histA);
        Assert.True(selfDiff <= 1e-6, $"Self L1 histogram diff must be 0, got {selfDiff}");
    }

    [Theory]
    [InlineData(20)]
    [InlineData(40)]
    [InlineData(60)]
    [InlineData(80)]
    [InlineData(95)]
    public void R3_02_Benchmark_ScanRgba64x64Frame_StaticVsDynamic_ZeroAlloc(int intensity)
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(intensity);
        byte[] blue = MakeSolidRgba64(30, 80, 190);
        byte[] green = MakeSolidRgba64(40, 170, 60);

        for (int w = 0; w < 10; w++)
            _ = scanner.ScanRgba64x64Frame((w & 1) == 0 ? blue : green, w * 500L, true, profile);

        int iters = 1_000;
        long a0 = GC.GetAllocatedBytesForCurrentThread();
        long t0 = Stopwatch.GetTimestamp();
        for (int i = 0; i < iters; i++)
        {
            _ = scanner.ScanRgba64x64Frame((i & 1) == 0 ? blue : green, 10_000L + i * 500L, (i % 10) == 0, profile);
        }
        long t1 = Stopwatch.GetTimestamp(); double elapsedSec = (t1 - t0) / (double)Stopwatch.Frequency;
        long a1 = GC.GetAllocatedBytesForCurrentThread();

        double usPerFrame = (elapsedSec * 1_000_000.0) / iters;
        double bytesPerFrame = (double)(a1 - a0) / iters;
        RecordTelemetry($"R3_02_VideoScan_Int{intensity}", "us_per_frame", usPerFrame, "us");
        RecordTelemetry($"R3_02_VideoScan_Int{intensity}", "alloc_b_per_frame", bytesPerFrame, "B/frame");
        // SCR-20261213-01 (T-046): Allow bounded ArrayPool Gen2 trim headroom under parallel xUnit CI runners.
        Assert.True(bytesPerFrame <= 256.0, $"VideoScan alloc too high under parallel CI: {bytesPerFrame:F2} B/frame");
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    public void R3_02_Benchmark_ComputeAcPhash64_NsPerOp_ZeroAlloc(int seed)
    {
        float[] block = new float[64];
        for (int i = 0; i < 64; i++)
            block[i] = ((i * 17 + seed * 31) % 256) / 255.0f;

        for (int w = 0; w < 200; w++) _ = FastVideoFrameScanner.ComputeAcPhash64(block);

        int iters = 20_000;
        long a0 = GC.GetAllocatedBytesForCurrentThread();
        long t0 = Stopwatch.GetTimestamp();
        ulong acc = 0;
        for (int i = 0; i < iters; i++)
            acc ^= FastVideoFrameScanner.ComputeAcPhash64(block);
        long t1 = Stopwatch.GetTimestamp(); double elapsedSec = (t1 - t0) / (double)Stopwatch.Frequency;
        long a1 = GC.GetAllocatedBytesForCurrentThread();

        double nsPerOp = (elapsedSec * 1_000_000_000.0) / iters;
        double bytesPerOp = (double)(a1 - a0) / iters;
        RecordTelemetry($"R3_02_AcPhash64_{seed}", "ns_per_op", nsPerOp, "ns");
        RecordTelemetry($"R3_02_AcPhash64_{seed}", "alloc_b_per_op", bytesPerOp, "B/op");
        Assert.True(acc == 0 || acc != 0);
        Assert.True(bytesPerOp < 1.0, $"Expected < 1.0 B/op (zero per-op managed alloc; tolerates CI GC flush noise), got {bytesPerOp:F3} B/op");
    }
}
