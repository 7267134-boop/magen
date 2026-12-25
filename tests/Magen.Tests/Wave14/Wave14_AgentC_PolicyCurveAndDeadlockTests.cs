using System.Text.Json;
using System.Text.Json.Nodes;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave14;

/// <summary>
/// Wave 14 (SCR-20261225-14) — Agent C verification suite:
/// MED-43: Embedded fallback curve aligns to v2 (88.0..10.5) matching ComputeCanonicalVisionThreshold0To1 &amp; ModestyCalibrationTable.
/// MED-44: BuildFromDocument preserves ObjectBlockThreshold (0.80..0.68) instead of overwriting with OnnxBlockProbabilityThreshold.
/// MED-46: Constants.PageAllowThresholdHeadless (0.08) is strictly stricter than GUI (0.10).
/// MED-52: UnifiedPolicyCoordinator.UpdateIntensity invokes PolicyChanged outside _updateLock (32-thread re-entrant deadlock test).
/// MED-53: Fractional [89.5, 90.0) enforces Mehadrin 0.12 ceiling; videoSampleFps preserved; BuildFromDocument rejects invalid bounds &amp; duplicates.
/// </summary>
public sealed class Wave14_AgentC_PolicyCurveAndDeadlockTests
{
    private static string ResolveCalibrationJsonPath()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "artifacts", "modesty-calibration-0-100.json")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        return Path.Combine(dir!.FullName, "artifacts", "modesty-calibration-0-100.json");
    }

    // ── MED-43: Fallback curve v2 alignment (88.0..10.5) ────────────────────

    [Fact]
    public void Med43_EmbeddedFallback_MatchesCanonicalV2VisionCurveAcrossAll101Points()
    {
        var fallback = HalachicModestyPolicyBinder.CreateEmbeddedFallback();
        Assert.Equal(88.0, fallback.GetAt(0).ModestyBlockCutoff0To100, precision: 2);
        Assert.Equal(10.5, fallback.GetAt(100).ModestyBlockCutoff0To100, precision: 2);

        for (var i = 0; i <= 100; i++)
        {
            var pt = fallback.GetAt(i);
            var expected = Math.Round(HalachicModestyProfile.ComputeCanonicalVisionThreshold0To1(i) * 100.0, 2);
            Assert.Equal(expected, pt.ModestyBlockCutoff0To100, precision: 2);
            Assert.Equal(expected, pt.CalibratedModelThreshold0To100, precision: 2);
            Assert.Equal(pt.ModestyBlockCutoff0To100, ModestyCalibrationTable.Default.Lookup(i).ModestyBlockCutoff0To100, precision: 2);
            if (i > 0)
            {
                Assert.True(pt.ModestyBlockCutoff0To100 < fallback.GetAt(i - 1).ModestyBlockCutoff0To100);
                Assert.True(pt.ModestyGrayCutoff0To100 < fallback.GetAt(i - 1).ModestyGrayCutoff0To100);
            }
        }
    }

    // ── MED-44: ObjectBlockThreshold preserved (0.80..0.68) ─────────────────

    [Theory]
    [InlineData(0, 0.80)]
    [InlineData(25, 0.77)]
    [InlineData(50, 0.74)]
    [InlineData(75, 0.71)]
    [InlineData(100, 0.68)]
    public void Med44_BuildFromDocument_RealV2Json_PreservesObjectBlockThreshold(int intensity, double expectedObjBlock)
    {
        var binder = HalachicModestyPolicyBinder.LoadFromFile(ResolveCalibrationJsonPath(), out var status);
        Assert.Equal(HalachicCalibrationLoadStatus.LoadedFromFile, status);

        var loaded = binder.GetAt(intensity);
        var fallback = HalachicModestyPolicyBinder.CreateEmbeddedFallback().GetAt(intensity);
        Assert.Equal(expectedObjBlock, loaded.ObjectBlockThreshold, precision: 3);
        Assert.Equal(fallback.ObjectBlockThreshold, loaded.ObjectBlockThreshold, precision: 3);
        // Ensure Mehadrin ONNX vision threshold (0.105) never leaked into ObjectBlockThreshold (0.68)!
        if (intensity == 100)
            Assert.True(loaded.ObjectBlockThreshold > 0.60);
    }

    // ── MED-46: Headless allow threshold stricter than GUI ──────────────────

    [Fact]
    public void Med46_Constants_PageAllowThresholdHeadless_IsStricterThanGui()
    {
        Assert.True(Constants.PageAllowThresholdHeadless < Constants.PageAllowThresholdGui);
        Assert.Equal(0.08, Constants.PageAllowThresholdHeadless, precision: 3);
        Assert.Equal(Constants.PageAllowThresholdHeadless, IntensityProfile.FromIntensity(0).PageAllowThresholdHeadless, precision: 3);

        for (var i = 0; i <= 100; i += 5)
        {
            var p = IntensityProfile.FromIntensity(i);
            Assert.True(p.PageAllowThresholdHeadless <= p.PageAllowThresholdGui);
        }
    }

    // ── MED-52: Re-entrant PolicyChanged deadlock torture test ──────────────

    [Fact]
    public async Task Med52_UnifiedPolicyCoordinator_32ThreadReentrantPolicyChanged_NoDeadlock()
    {
        var coord = new UnifiedPolicyCoordinator(50.0);
        var ct = TestContext.Current.CancellationToken;
        var reentrantCount = 0;
        var reentrantGuard = 0;
        var thrownInSubscriber = 0;

        coord.PolicyChanged += snap =>
        {
            // Read back Current & Version inside callback (would deadlock if a lock were held with external mutex).
            _ = coord.Current.Version;
            _ = coord.Version;
            if (Interlocked.CompareExchange(ref reentrantGuard, 1, 0) == 0)
            {
                try
                {
                    coord.UpdateIntensity(Math.Clamp(snap.Intensity + 1.0, 0.0, 100.0));
                    Interlocked.Increment(ref reentrantCount);
                }
                finally
                {
                    Volatile.Write(ref reentrantGuard, 0);
                }
            }
        };
        coord.PolicyChanged += _ =>
        {
            Interlocked.Increment(ref thrownInSubscriber);
            throw new InvalidOperationException("faulty subscriber must be isolated");
        };

        var externalLock = new object();
        coord.PolicyChanged += snap =>
        {
            // Classic lock-inversion test: if UpdateIntensity held _updateLock while invoking this,
            // another thread acquiring externalLock -> UpdateIntensity would deadlock!
            lock (externalLock)
            {
                _ = snap.Version + coord.Version;
            }
        };

        var tasks = new Task[32];
        for (var t = 0; t < tasks.Length; t++)
        {
            var tid = t;
            tasks[t] = Task.Run(() =>
            {
                for (var iter = 0; iter < 50; iter++)
                {
                    if ((tid + iter) % 2 == 0)
                    {
                        lock (externalLock)
                        {
                            coord.UpdateIntensity((tid * 7 + iter * 3) % 101);
                        }
                    }
                    else
                    {
                        coord.UpdateIntensity((tid * 11 + iter * 5) % 101);
                    }
                }
            }, ct);
        }

        await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(15), ct);
        Assert.True(coord.Version >= 1600);
        Assert.True(thrownInSubscriber >= 1600);
        Assert.True(reentrantCount > 0);
    }

    // ── MED-53: Fractional Mehadrin [89.5, 90.0), videoSampleFps & validation ──

    [Theory]
    [InlineData(89.5)]
    [InlineData(89.6)]
    [InlineData(89.9)]
    [InlineData(89.99)]
    [InlineData(90.0)]
    [InlineData(95.0)]
    [InlineData(100.0)]
    public void Med53_FractionalMehadrinBoundary_Enforces012HardCeiling(double intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        Assert.Equal(HalachicTier.MehadrinAbsolute, snap.Halachic.Tier);
        var trustedCtx = StageSignalContext.FromSnapshot(snap, domainReputationPrior: -1.0, l2PositiveContextScore: 1.0);
        var cutoff = PipelinePriorFusion.ComputeVisionBlockThreshold(in trustedCtx, snap);
        Assert.InRange(cutoff, Constants.VisionThresholdHardFloor, Constants.VisionThresholdMehadrinHardCeiling);
    }

    [Fact]
    public void Med53_FractionalResolve_PreservesLoadedVideoSampleFps()
    {
        var root = JsonNode.Parse(File.ReadAllText(ResolveCalibrationJsonPath()))!.AsObject();
        var curve = root["curve0To100"]!.AsArray();
        curve[40]!["videoSampleFps"] = 8.0;
        curve[41]!["videoSampleFps"] = 10.0;

        var binder = HalachicModestyPolicyBinder.LoadFromJson(root.ToJsonString(), out var status);
        Assert.Equal(HalachicCalibrationLoadStatus.LoadedFromJson, status);

        var mid = binder.Resolve(40.5);
        Assert.Equal(9.0, mid.VideoSampling.SampleRateFps, precision: 2);
        Assert.Equal(111, mid.VideoSampling.SampleIntervalMs);
    }

    [Theory]
    [InlineData("negativeBlockCutoff")]
    [InlineData("zeroBlockCutoff")]
    [InlineData("grayAboveBlock")]
    [InlineData("tinyOverflowFps")]
    [InlineData("hugeFps")]
    [InlineData("duplicateTier")]
    [InlineData("invertedTierRange")]
    [InlineData("negativePerClassCap")]
    public void Med53_BuildFromDocument_RejectsInvalidCalibrationJson(string fault)
    {
        var root = JsonNode.Parse(File.ReadAllText(ResolveCalibrationJsonPath()))!.AsObject();
        var curve = root["curve0To100"]!.AsArray();
        var tiers = root["tiers"]!.AsArray();

        switch (fault)
        {
            case "negativeBlockCutoff":
                curve[10]!["worstInstanceSeverityBlockCutoff"] = -5.0;
                break;
            case "zeroBlockCutoff":
                curve[10]!["worstInstanceSeverityBlockCutoff"] = 0.0;
                break;
            case "grayAboveBlock":
                curve[10]!["worstInstanceSeverityGrayCutoff"] = 99.0;
                break;
            case "tinyOverflowFps":
                curve[10]!["videoSampleFps"] = 1e-12;
                break;
            case "hugeFps":
                curve[10]!["videoSampleFps"] = 120.0;
                break;
            case "duplicateTier":
                tiers[1]!["id"] = tiers[0]!["id"]!.GetValue<string>();
                break;
            case "invertedTierRange":
                tiers[2]!["range"] = new JsonArray(44, 30);
                break;
            case "negativePerClassCap":
                var caps = tiers[0]!["perClassMaxProb"]!.AsArray();
                caps[7] = -0.1;
                break;
        }

        var binder = HalachicModestyPolicyBinder.LoadFromJson(root.ToJsonString(), out var status);
        Assert.Equal(HalachicCalibrationLoadStatus.FallbackSchemaMismatch, status);
        Assert.NotNull(binder.FallbackReason);
    }
}
