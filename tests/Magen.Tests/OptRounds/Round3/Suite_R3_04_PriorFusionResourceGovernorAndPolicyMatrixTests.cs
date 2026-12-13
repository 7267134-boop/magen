using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Threading.Tasks;
using Magen.FastPath;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.OptRounds.Round3.Suite_R3_04_PriorFusionResourceGovernorAndPolicyMatrix;

public sealed class Suite_R3_04_PriorFusionResourceGovernorAndPolicyMatrixTests
{
    private static readonly string TelemetryPath = Path.Combine(
        Path.GetTempPath(), "magen_r3_04_telemetry.jsonl");

    private static void RecordTelemetry(string test, string metric, double value, string unit)
    {
        try
        {
            string line = $"{{\"test\":\"{test}\",\"metric\":\"{metric}\",\"value\":{value:F4},\"unit\":\"{unit}\"}}\n";
            File.AppendAllText(TelemetryPath, line);
        }
        catch { }
    }

    public static IEnumerable<object[]> All101Intensities()
    {
        for (int i = 0; i <= 100; i++)
            yield return new object[] { i };
    }

    [Theory]
    [MemberData(nameof(All101Intensities))]
    public void R3_04_PipelinePriorFusion_All101Intensities_FiniteAndMonotonic(int intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var lowCtx = new StageSignalContext
        {
            DomainReputationPrior = -0.60,
            L2TextRiskScore = 0.05,
            L3VisualHeuristicScore = 0.05
        };
        var highCtx = new StageSignalContext
        {
            DomainReputationPrior = 0.75,
            L2TextRiskScore = 0.90,
            L3VisualHeuristicScore = 0.85
        };

        var rLow = PipelinePriorFusion.FuseLogOdds(in lowCtx, snap);
        var rHigh = PipelinePriorFusion.FuseLogOdds(in highCtx, snap);

        Assert.True(double.IsFinite(rLow.FusedProbability) && rLow.FusedProbability >= 0.0 && rLow.FusedProbability <= 1.0);
        Assert.True(double.IsFinite(rHigh.FusedProbability) && rHigh.FusedProbability >= 0.0 && rHigh.FusedProbability <= 1.0);
        Assert.True(rHigh.FusedProbability > rLow.FusedProbability);

        var bandLow = PipelinePriorFusion.ClassifySpectrumBand(in rLow);
        var bandHigh = PipelinePriorFusion.ClassifySpectrumBand(in rHigh);
        _ = PipelinePriorFusion.ComputeAdaptiveBudget(bandLow);
        _ = PipelinePriorFusion.ComputeAdaptiveBudget(bandHigh);
    }

    public static IEnumerable<object[]> LogitSigmoidCases()
    {
        double[] probs =
        {
            0.001, 0.01, 0.05, 0.10, 0.15, 0.20, 0.25, 0.30, 0.35, 0.40,
            0.50, 0.60, 0.65, 0.70, 0.75, 0.80, 0.85, 0.90, 0.95, 0.99
        };
        foreach (double p in probs)
            yield return new object[] { p };
    }

    [Theory]
    [MemberData(nameof(LogitSigmoidCases))]
    public void R3_04_LogitSigmoid_RoundTripPrecision(double p)
    {
        double lo = PipelinePriorFusion.Logit(p);
        double back = PipelinePriorFusion.Sigmoid(lo);
        Assert.True(Math.Abs(back - p) < 1e-6, $"Logit/Sigmoid roundtrip drift for {p}: got {back}");
    }

    public static IEnumerable<object[]> ResourceGovernorCases()
    {
        var namespaces = Enum.GetValues<CacheNamespace>();
        for (int i = 0; i < 60; i++)
        {
            var ns = namespaces[i % namespaces.Length];
            int payload = 64 + (i * 128);
            int intensity = 10 + (i % 9) * 10;
            yield return new object[] { i, i % namespaces.Length, payload, intensity };
        }
    }

    [Theory]
    [MemberData(nameof(ResourceGovernorCases))]
    public void R3_04_ResourceGovernor_ReserveCommitReleaseAccounting(int idx, int nsIdx, int payloadBytes, int intensity)
    {
        var ns = Enum.GetValues<CacheNamespace>()[nsIdx];
        var profile = IntensityProfile.FromIntensity(intensity);
        var gov = new ResourceGovernor(profile);

        long budget = gov.Budget(ns);
        Assert.True(budget >= 0);

        if (payloadBytes <= budget)
        {
            Assert.True(gov.TryReserveAndCommit(ns, payloadBytes));
            Assert.Equal(payloadBytes + 96, gov.Used(ns));
            gov.Release(ns, payloadBytes);
            Assert.Equal(0, gov.Used(ns));
        }
        else
        {
            Assert.False(gov.TryReserveAndCommit(ns, payloadBytes));
        }

        // Release below zero must clamp safely to 0
        gov.Release(ns, payloadBytes * 2);
        Assert.Equal(0, gov.Used(ns));
        Assert.True(idx >= 0);
    }

    public static IEnumerable<object[]> IntensityMonotonicPairs()
    {
        for (int i = 0; i < 20; i++)
        {
            int low = i * 4;
            int high = Math.Min(100, low + 20);
            yield return new object[] { low, high };
        }
    }

    [Theory]
    [MemberData(nameof(IntensityMonotonicPairs))]
    public void R3_04_IntensityProfile_MonotonicStrictness(int lowIntensity, int highIntensity)
    {
        var pLow = IntensityProfile.FromIntensity(lowIntensity);
        var pHigh = IntensityProfile.FromIntensity(highIntensity);

        // Higher intensity must never have a more permissive (higher) vision threshold than lower intensity
        Assert.True(pHigh.CalibratedVisionBlockThreshold0To1 <= pLow.CalibratedVisionBlockThreshold0To1 + 1e-9,
            $"CalibratedVisionBlockThreshold0To1 not monotonic: int={lowIntensity} ({pLow.CalibratedVisionBlockThreshold0To1}) vs int={highIntensity} ({pHigh.CalibratedVisionBlockThreshold0To1})");
    }

    [Theory]
    [InlineData(20)]
    [InlineData(40)]
    [InlineData(60)]
    [InlineData(80)]
    [InlineData(95)]
    public void R3_04_Benchmark_FuseLogOdds_NsPerOp_ZeroAlloc(int intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var ctx = new StageSignalContext
        {
            DomainReputationPrior = 0.35,
            L2TextRiskScore = 0.48,
            L3VisualHeuristicScore = 0.40
        };

        for (int w = 0; w < 500; w++) _ = PipelinePriorFusion.FuseLogOdds(in ctx, snap);

        int iters = 100_000;
        long a0 = GC.GetAllocatedBytesForCurrentThread();
        long t0 = Stopwatch.GetTimestamp();
        double sum = 0;
        for (int i = 0; i < iters; i++)
            sum += PipelinePriorFusion.FuseLogOdds(in ctx, snap).FusedProbability;
        long t1 = Stopwatch.GetTimestamp(); double elapsedSec = (t1 - t0) / (double)Stopwatch.Frequency;
        long a1 = GC.GetAllocatedBytesForCurrentThread();

        double nsPerOp = (elapsedSec * 1_000_000_000.0) / iters;
        double bytesPerOp = (double)(a1 - a0) / iters;
        RecordTelemetry($"R3_04_FuseLogOdds_Int{intensity}", "ns_per_op", nsPerOp, "ns");
        RecordTelemetry($"R3_04_FuseLogOdds_Int{intensity}", "alloc_b_per_op", bytesPerOp, "B/op");
        Assert.True(sum > 0);
        Assert.True(bytesPerOp < 1.0, $"Expected < 1.0 B/op (zero per-op managed alloc; tolerates CI GC flush noise), got {bytesPerOp:F3} B/op");
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    public void R3_04_Benchmark_ResourceGovernor_ReserveRelease_ZeroAlloc(int seed)
    {
        var gov = new ResourceGovernor(IntensityProfile.FromIntensity(55));
        int bytes = 128 * seed;

        for (int w = 0; w < 500; w++)
        {
            if (gov.TryReserveAndCommit(CacheNamespace.ScoreCache, bytes))
                gov.Release(CacheNamespace.ScoreCache, bytes);
        }

        int iters = 50_000;
        long a0 = GC.GetAllocatedBytesForCurrentThread();
        long t0 = Stopwatch.GetTimestamp();
        int ok = 0;
        for (int i = 0; i < iters; i++)
        {
            if (gov.TryReserveAndCommit(CacheNamespace.ScoreCache, bytes))
            {
                ok++;
                gov.Release(CacheNamespace.ScoreCache, bytes);
            }
        }
        long t1 = Stopwatch.GetTimestamp(); double elapsedSec = (t1 - t0) / (double)Stopwatch.Frequency;
        long a1 = GC.GetAllocatedBytesForCurrentThread();

        double nsPerOp = (elapsedSec * 1_000_000_000.0) / iters;
        double bytesPerOp = (double)(a1 - a0) / iters;
        RecordTelemetry($"R3_04_ResGov_{seed}", "ns_per_op", nsPerOp, "ns");
        RecordTelemetry($"R3_04_ResGov_{seed}", "alloc_b_per_op", bytesPerOp, "B/op");
        Assert.Equal(iters, ok);
        Assert.True(bytesPerOp < 1.0, $"Expected < 1.0 B/op (zero per-op managed alloc; tolerates CI GC flush noise), got {bytesPerOp:F3} B/op");
    }
}
