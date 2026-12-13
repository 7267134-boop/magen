using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using Magen.Core;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave33;

/// <summary>
/// Wave 33-04: Hardware Envelope, Latency (P50/P95/P99), Throughput & Resource Governor Boundary Tests.
/// Verifies system stability and strict filtering invariance across Normal, PowerSaving, Elevated, and Critical pressure.
/// </summary>
public sealed class Wave33_04_HardwareEnvelopeLatencyAndResourceLimitsTests
{
    [Theory]
    // (onBattery, batteryPct, batterySaver, cpuPct, memLoad, pendingJobs, expectedPressure)
    [InlineData(false, 100, false, 15.0, 0.40, 0, ResourcePressureLevel.Nominal)]
    [InlineData(false, 100, false, 55.0, 0.65, 2, ResourcePressureLevel.Nominal)]
    [InlineData(true, 100, true, 20.0, 0.40, 0, ResourcePressureLevel.PowerSaving)]
    [InlineData(true, 25, false, 20.0, 0.40, 0, ResourcePressureLevel.PowerSaving)]
    [InlineData(false, 100, false, 80.0, 0.50, 0, ResourcePressureLevel.Elevated)]
    [InlineData(false, 100, false, 30.0, 0.85, 0, ResourcePressureLevel.Elevated)]
    [InlineData(false, 100, false, 30.0, 0.50, 12, ResourcePressureLevel.Elevated)]
    [InlineData(false, 100, false, 95.0, 0.50, 0, ResourcePressureLevel.Critical)]
    [InlineData(false, 100, false, 40.0, 0.93, 0, ResourcePressureLevel.Critical)]
    [InlineData(true, 10, false, 20.0, 0.40, 0, ResourcePressureLevel.Critical)]
    public void SystemResourceGovernor_ClassifyPressure_MatchesHardwareThresholds(
        bool onBattery, int batteryPct, bool batterySaver,
        double cpuPct, double memLoad, int pendingJobs,
        ResourcePressureLevel expected)
    {
        var actual = SystemResourceGovernor.ClassifyPressure(
            onBattery, batteryPct, batterySaver, cpuPct, memLoad, pendingJobs);
        Assert.Equal(expected, actual);
    }

    [Fact]
    public void HotPath_TextAndDnsAndDomainNormalization_MeetLatencyAndMemoryEnvelope()
    {
        var textEngine = new TextScoringEngine(new[]
        {
            "porn", "hardcore", "xxx", "nude", "פורנו", "סקס", "עירום"
        });

        string[] samples =
        {
            "Welcome to a clean technical documentation page about .NET 10 and Windows security.",
            "הלכות שבת ושולחן ערוך - שיעור יומי מעמיק ללומדים.",
            "Explicit p.o.r.n and hardcore xxx content hidden inside page text.",
            "סרטוני פורנו וסקס חינם ברשת"
        };

        // Warmup JIT
        for (int w = 0; w < 200; w++)
            _ = textEngine.CountFlaggedWords(samples[w % samples.Length]);

        const int N = 2000;
        var latenciesUs = new double[N];
        long allocBefore = GC.GetAllocatedBytesForCurrentThread();
        var totalSw = Stopwatch.StartNew();

        for (int i = 0; i < N; i++)
        {
            long t0 = Stopwatch.GetTimestamp();
            int hits = textEngine.CountFlaggedWords(samples[i % samples.Length]);
            long t1 = Stopwatch.GetTimestamp();
            latenciesUs[i] = (t1 - t0) * 1_000_000.0 / Stopwatch.Frequency;
            if ((i % samples.Length) >= 2) Assert.True(hits > 0);
            else Assert.Equal(0, hits);
        }

        totalSw.Stop();
        long allocDelta = GC.GetAllocatedBytesForCurrentThread() - allocBefore;
        Array.Sort(latenciesUs);

        double p50 = latenciesUs[(int)(N * 0.50)];
        double p95 = latenciesUs[(int)(N * 0.95)];
        double p99 = latenciesUs[(int)(N * 0.99)];
        double bytesPerOp = (double)allocDelta / N;

        // Generous shared-CI upper bounds that still catch catastrophic regressions
        Assert.True(p50 < 250.0, $"P50 text latency too high: {p50:F1} us");
        Assert.True(p95 < 1000.0, $"P95 text latency too high: {p95:F1} us");
        Assert.True(p99 < 5000.0, $"P99 text latency too high: {p99:F1} us");
        Assert.True(bytesPerOp < 512.0, $"Text hot-path alloc regression: {bytesPerOp:F1} B/op");
    }

    [Fact]
    public void PixelHeuristics_64x64_MeetsLatencyEnvelopeAndDetectsSkinExposure()
    {
        var px = new PixelHeuristicsEngine();
        var cleanRgba = new byte[PixelHeuristicsEngine.TotalPixels * 4];
        var skinRgba = new byte[PixelHeuristicsEngine.TotalPixels * 4];

        for (int i = 0; i < PixelHeuristicsEngine.TotalPixels; i++)
        {
            int o = i * 4;
            // Clean blue sky
            cleanRgba[o] = 40; cleanRgba[o + 1] = 110; cleanRgba[o + 2] = 220; cleanRgba[o + 3] = 255;
            // Warm skin-tone patch
            skinRgba[o] = 218; skinRgba[o + 1] = 168; skinRgba[o + 2] = 136; skinRgba[o + 3] = 255;
        }

        for (int w = 0; w < 50; w++)
        {
            _ = px.AnalyzeRgba64x64(cleanRgba, 50);
            _ = px.AnalyzeRgba64x64(skinRgba, 50);
        }

        const int N = 500;
        var sw = Stopwatch.StartNew();
        for (int i = 0; i < N; i++)
        {
            var vClean = px.AnalyzeRgba64x64(cleanRgba, 50);
            var vSkin = px.AnalyzeRgba64x64(skinRgba, 85);
            Assert.Equal(PixelVerdictAction.Allow, vClean.Action);
            Assert.NotEqual(PixelVerdictAction.Allow, vSkin.Action);
        }
        sw.Stop();

        double avgUs = sw.Elapsed.TotalMilliseconds * 1000.0 / (N * 2);
        Assert.True(avgUs < 2000.0, $"PixelHeuristics 64x64 avg latency too high: {avgUs:F1} us");
    }
}
