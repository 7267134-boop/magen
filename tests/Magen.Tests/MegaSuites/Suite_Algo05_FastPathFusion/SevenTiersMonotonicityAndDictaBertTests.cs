using System;
using System.IO;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.MegaSuites.Suite_Algo05_FastPathFusion;

/// <summary>
/// SYS-067..SYS-080: 7-Tier Halachic calibration monotonicity across all 101 points (0..100),
/// i=89 -> i=90 inversion fix, textMinSeverityToBlock deserialization, and 6-head DictaBERT v3.1 mapping.
/// </summary>
public sealed class SevenTiersMonotonicityAndDictaBertTests
{
    private static string ResolveCalibrationJsonPath()
    {
        string dir = AppContext.BaseDirectory;
        for (int i = 0; i < 8; i++)
        {
            string candidate = Path.Combine(dir, "artifacts", "modesty-calibration-0-100.json");
            if (File.Exists(candidate))
                return candidate;
            string? parent = Directory.GetParent(dir)?.FullName;
            if (parent is null) break;
            dir = parent;
        }
        return Path.Combine("artifacts", "modesty-calibration-0-100.json");
    }

    [Fact]
    public void SYS_067_CalibrationJson_LoadsSuccessfullyWith101Points()
    {
        string path = ResolveCalibrationJsonPath();
        var binder = HalachicModestyPolicyBinder.LoadFromFile(path, out var status);

        Assert.Equal(HalachicCalibrationLoadStatus.LoadedFromFile, status);
        Assert.Equal(101, binder.Curve.Length);
        Assert.Equal(7, binder.Tiers.Length);
    }

    [Fact]
    public void SYS_068_CalibrationJson_ModestyBlockCutoff_StrictlyMonotonicDecreasing0To100()
    {
        var binder = HalachicModestyPolicyBinder.LoadFromFile(ResolveCalibrationJsonPath(), out _);
        for (int i = 0; i < 100; i++)
        {
            double curr = binder.GetAt(i).ModestyBlockCutoff0To100;
            double next = binder.GetAt(i + 1).ModestyBlockCutoff0To100;
            Assert.True(next < curr, $"BlockCutoff inversion at i={i}->{i + 1}: {curr} -> {next}");
        }
    }

    [Fact]
    public void SYS_069_CalibrationJson_ModestyGrayCutoff_StrictlyMonotonicDecreasingIncluding89To90()
    {
        var binder = HalachicModestyPolicyBinder.LoadFromFile(ResolveCalibrationJsonPath(), out _);
        for (int i = 0; i < 100; i++)
        {
            double curr = binder.GetAt(i).ModestyGrayCutoff0To100;
            double next = binder.GetAt(i + 1).ModestyGrayCutoff0To100;
            Assert.True(next < curr, $"GrayCutoff inversion at i={i}->{i + 1}: {curr} -> {next}");
        }

        // Explicit regression check for the former i=89 (4.34) -> i=90 (9.22) inversion bug.
        Assert.True(binder.GetAt(90).ModestyGrayCutoff0To100 < binder.GetAt(89).ModestyGrayCutoff0To100);
    }

    [Fact]
    public void SYS_070_EmbeddedFallback_StrictlyMonotonicDecreasingAcrossAll101Points()
    {
        var fallback = HalachicModestyPolicyBinder.CreateEmbeddedFallback();
        for (int i = 0; i < 100; i++)
        {
            Assert.True(fallback.GetAt(i + 1).ModestyBlockCutoff0To100 < fallback.GetAt(i).ModestyBlockCutoff0To100);
            Assert.True(fallback.GetAt(i + 1).ModestyGrayCutoff0To100 < fallback.GetAt(i).ModestyGrayCutoff0To100);
        }
    }

    [Fact]
    public void SYS_071_CanonicalVisionThreshold_StrictlyMonotonic0To100()
    {
        for (int i = 0; i < 100; i++)
        {
            double curr = HalachicModestyProfile.ComputeCanonicalVisionThreshold0To1(i);
            double next = HalachicModestyProfile.ComputeCanonicalVisionThreshold0To1(i + 1);
            Assert.True(next < curr, $"Vision threshold inversion at {i}->{i + 1}: {curr} -> {next}");
        }
        Assert.Equal(0.880, HalachicModestyProfile.ComputeCanonicalVisionThreshold0To1(0), precision: 3);
        Assert.Equal(0.105, HalachicModestyProfile.ComputeCanonicalVisionThreshold0To1(100), precision: 3);
    }

    [Fact]
    public void SYS_072_CanonicalTextThreshold_StrictlyMonotonicAndDecoupledFromVision0105()
    {
        for (int i = 0; i < 100; i++)
        {
            double curr = HalachicModestyProfile.ComputeCanonicalTextThreshold0To1(i);
            double next = HalachicModestyProfile.ComputeCanonicalTextThreshold0To1(i + 1);
            Assert.True(next < curr, $"Text threshold inversion at {i}->{i + 1}: {curr} -> {next}");
        }

        double mehadrinText = HalachicModestyProfile.ComputeCanonicalTextThreshold0To1(100);
        double mehadrinVision = HalachicModestyProfile.ComputeCanonicalVisionThreshold0To1(100);
        Assert.Equal(0.45, mehadrinText, precision: 3);
        Assert.True(mehadrinText > mehadrinVision + 0.30);
    }

    [Fact]
    public void SYS_073_TextMinSeverityToBlock_DeserializedMonotonicallyAcrossAll7Tiers()
    {
        var binder = HalachicModestyPolicyBinder.LoadFromFile(ResolveCalibrationJsonPath(), out _);
        Assert.Equal(3, binder.GetAt(0).TextMinSeverityToBlock);
        Assert.Equal(3, binder.GetAt(20).TextMinSeverityToBlock);
        Assert.Equal(2, binder.GetAt(50).TextMinSeverityToBlock);
        Assert.Equal(1, binder.GetAt(80).TextMinSeverityToBlock);
        Assert.Equal(1, binder.GetAt(100).TextMinSeverityToBlock);

        for (int i = 0; i < 100; i++)
        {
            Assert.True(binder.GetAt(i + 1).TextMinSeverityToBlock <= binder.GetAt(i).TextMinSeverityToBlock);
        }
    }

    [Fact]
    public void SYS_074_DictaBertV31_SixHeadsEnumAndMaskDefinedCorrectly()
    {
        Assert.Equal(6, Enum.GetValues<DictaBertV31Head>().Length);
        Assert.Equal((byte)0, (byte)DictaBertV31Head.ExplicitSexual);
        Assert.Equal((byte)5, (byte)DictaBertV31Head.KosherHalachicContext);
    }

    [Fact]
    public void SYS_075_DictaBertV31_BlockedHeadsExpandMonotonicallyAcrossTiers()
    {
        var basic = HalachicModestyProfile.GetBlockedDictaBertV31Heads(HalachicTier.BasicSafe, 3);
        var family = HalachicModestyProfile.GetBlockedDictaBertV31Heads(HalachicTier.FamilyProtected, 3);
        var national = HalachicModestyProfile.GetBlockedDictaBertV31Heads(HalachicTier.ReligiousNational, 2);
        var mehadrin = HalachicModestyProfile.GetBlockedDictaBertV31Heads(HalachicTier.MehadrinAbsolute, 1);

        Assert.True((basic & family) == basic);
        Assert.True((family & national) == family);
        Assert.True((national & mehadrin) == national);
        Assert.False(mehadrin.HasFlag(DictaBertV31HeadMask.KosherHalachicContext));
        Assert.True(mehadrin.HasFlag(DictaBertV31HeadMask.ProfanityVulgarity));
    }

    [Fact]
    public void SYS_076_PolicyBinder_FractionalInterpolationPreservesMonotonicityAndTextSeverity()
    {
        var binder = HalachicModestyPolicyBinder.LoadFromFile(ResolveCalibrationJsonPath(), out _);
        var p89 = binder.Resolve(89.0);
        var p895 = binder.Resolve(89.5);
        var p90 = binder.Resolve(90.0);

        Assert.True(p895.ModestyGrayCutoff0To100 < p89.ModestyGrayCutoff0To100);
        Assert.True(p90.ModestyGrayCutoff0To100 < p895.ModestyGrayCutoff0To100);
        Assert.Equal(1, p895.TextMinSeverityToBlock);
    }

    [Fact]
    public void SYS_077_ClampIntensity_NaNFallsBackToNeutral50AndBoundsClamped()
    {
        var nanProfile = HalachicModestyProfile.FromIntensity(double.NaN);
        var negProfile = HalachicModestyProfile.FromIntensity(-25.0);
        var overProfile = HalachicModestyProfile.FromIntensity(150.0);

        Assert.Equal(50.0, nanProfile.Intensity);
        Assert.True(nanProfile.WasClamped);
        Assert.Equal(0.0, negProfile.Intensity);
        Assert.Equal(100.0, overProfile.Intensity);
    }

    [Fact]
    public void SYS_078_BlockedVisionClassMask_MonotonicAcrossAll7Tiers()
    {
        HalachicTier[] tiers =
        [
            HalachicTier.BasicSafe, HalachicTier.FamilyProtected, HalachicTier.TraditionalAdvanced,
            HalachicTier.ReligiousNational, HalachicTier.ToraniStrict, HalachicTier.HarediMehadrin,
            HalachicTier.MehadrinAbsolute
        ];

        for (int i = 0; i < tiers.Length - 1; i++)
        {
            byte curr = HalachicModestyProfile.GetBlockedVisionClassMask(tiers[i]);
            byte next = HalachicModestyProfile.GetBlockedVisionClassMask(tiers[i + 1]);
            Assert.True((curr & next) == curr, $"Vision mask regression between {tiers[i]} and {tiers[i + 1]}");
        }
    }

    [Fact]
    public void SYS_079_VideoSamplingFps_MonotonicNonDecreasing0To100()
    {
        var binder = HalachicModestyPolicyBinder.LoadFromFile(ResolveCalibrationJsonPath(), out _);
        for (int i = 0; i < 100; i++)
        {
            Assert.True(binder.GetAt(i + 1).VideoSampleRateFps >= binder.GetAt(i).VideoSampleRateFps);
        }
    }

    [Fact]
    public void SYS_080_PixelHeuristicsSkinRatioBlock_MonotonicNonIncreasing0To100()
    {
        var binder = HalachicModestyPolicyBinder.LoadFromFile(ResolveCalibrationJsonPath(), out _);
        for (int i = 0; i < 100; i++)
        {
            Assert.True(binder.GetAt(i + 1).SkinRatioBlock <= binder.GetAt(i).SkinRatioBlock);
        }
    }
}
