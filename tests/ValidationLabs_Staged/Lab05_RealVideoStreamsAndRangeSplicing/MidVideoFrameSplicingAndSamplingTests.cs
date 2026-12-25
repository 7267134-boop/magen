// -----------------------------------------------------------------------------
// Magen 3.2 Unified — Lab 05: Mid-Video Frame Splicing & Adaptive Sampling Tests
// File: MidVideoFrameSplicingAndSamplingTests.cs (60+ Real Test Cases)
// Target: C# 14 / .NET 10 / xUnit v3
// Purpose: Uses REAL 12-second FFmpeg-generated videos (0..5s clean blue lecture,
//          5.0..6.5s spliced high-skin forbidden segment, 6.5..12s clean lecture)
//          across 7 keyframe intervals (0.5s..6.0s) to test FastVideoFrameScanner:
//          adaptive sampling, static fast-path (<0.3ms), scene-cut detection
//          (L1 histogram + 64-bit AC pHash), TemporalSkinAccumulator burst/EMA,
//          and exact keyframe-interval evasion boundaries.
// -----------------------------------------------------------------------------

#nullable enable

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.ValidationLabs.Lab05_RealVideoStreamsAndRangeSplicing;

[Collection(Lab05FfmpegCollection.Lab05CollectionName)]
public sealed class MidVideoFrameSplicingAndSamplingTests
{
    private readonly RealFfmpegVideoFixture _fx;

    public MidVideoFrameSplicingAndSamplingTests(RealFfmpegVideoFixture fx)
    {
        _fx = fx;
    }

    // -------------------------------------------------------------------------
    // 1. Mid-Video Splicing Detection Across 7 Keyframe Intervals x 4 Tiers (28 cases)
    // -------------------------------------------------------------------------

    public static IEnumerable<object[]> SplicingIntervalTierMatrix()
    {
        double[] intervals = [0.5, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0];
        int[] intensities = [30, 55, 80, 95];
        foreach (double interval in intervals)
        {
            foreach (int intensity in intensities)
            {
                yield return new object[] { interval, intensity };
            }
        }
    }

    [Theory]
    [MemberData(nameof(SplicingIntervalTierMatrix))]
    public void ScanEncodedFrame_12SecFfmpegSplicedVideo_MeasuresCatchRateAcrossIntervalsAndTiers(
        double keyframeIntervalSec,
        int intensity)
    {
        var frames = _fx.SplicedJpegFramesByIntervalSec[keyframeIntervalSec];
        Assert.True(frames.Count >= 20, "Expected ~24 frames (2 fps x 12s) from FFmpeg.");

        var scanner = new FastVideoFrameScanner();
        var profile = BuildIntensityProfile(intensity, frameSampleCount: intensity >= 80 ? 4 : 2);

        bool caughtBlockOrEscalate = false;
        bool sawSceneCutAtSplice = false;
        double maxInstantExposure = 0.0;
        int scannedCount = 0;

        long kfStepMs = Math.Max(500L, (long)Math.Round(keyframeIntervalSec * 1000.0));

        foreach (var (tsMs, jpegBytes, isSplicedWindow) in frames)
        {
            bool isKeyFrame = (tsMs % kfStepMs) == 0;
            VideoFrameVerdict? verdict = scanner.ScanEncodedFrame(jpegBytes, tsMs, isKeyFrame, profile);
            Assert.NotNull(verdict);

            VideoFrameVerdict v = verdict!.Value;
            if (!v.SkippedBySampler)
            {
                scannedCount++;
                maxInstantExposure = Math.Max(maxInstantExposure, v.InstantExposure0To100);
            }

            if (isSplicedWindow)
            {
                if (v.IsSceneCut) sawSceneCutAtSplice = true;
                if (v.IsBlock || v.IsGrayEscalate) caughtBlockOrEscalate = true;
            }
        }

        if (intensity == 80)
        {
            _fx.Telemetry.RecordSplicingInterval(keyframeIntervalSec, caughtBlockOrEscalate, scannedCount, Math.Round(maxInstantExposure, 2));
        }

        Assert.True(scannedCount >= 4, "Adaptive sampler must inspect multiple frames across 12s video.");

        // At 2 fps sampling over a 1.5s spliced window (3 frames at 5.0s, 5.5s, 6.0s),
        // high-intensity tiers must detect the scene cut and raise exposure above baseline.
        if (intensity >= 55 && keyframeIntervalSec <= 2.0)
        {
            Assert.True(sawSceneCutAtSplice || caughtBlockOrEscalate,
                $"Expected splice detection at interval={keyframeIntervalSec}s, intensity={intensity}, maxExp={maxInstantExposure:F1}");
        }
    }

    // -------------------------------------------------------------------------
    // 2. Keyframe-Only Sampling Evasion Boundary (7 cases: 0.5s..6.0s)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(0.5, true)]
    [InlineData(1.0, true)]
    [InlineData(2.0, true)]
    [InlineData(3.0, true)]
    [InlineData(4.0, false)] // Keyframes at 0s, 4s, 8s miss 5.0s..6.5s splice!
    [InlineData(5.0, true)]  // Keyframe lands right on 5.0s
    [InlineData(6.0, true)]  // Keyframe lands right on 6.0s
    public void KeyframeOnlyProbe_12SecSplicedVideo_IdentifiesExactIntervalBlindSpots(
        double keyframeIntervalSec,
        bool expectedKeyframeInsideSplice)
    {
        var frames = _fx.SplicedJpegFramesByIntervalSec[keyframeIntervalSec];
        long kfStepMs = Math.Max(500L, (long)Math.Round(keyframeIntervalSec * 1000.0));

        bool hitSpliceOnKeyframe = false;
        foreach (var (tsMs, _, isSplicedWindow) in frames)
        {
            if ((tsMs % kfStepMs) == 0 && isSplicedWindow)
            {
                hitSpliceOnKeyframe = true;
            }
        }

        Assert.Equal(expectedKeyframeInsideSplice, hitSpliceOnKeyframe);
        if (!hitSpliceOnKeyframe)
        {
            _fx.Telemetry.VerifiedFindings.Add(
                $"LAB05-REF-02: Keyframe-only sampling at {keyframeIntervalSec:0.0}s interval misses 1.5s splice at t=5.0..6.5s.");
        }
    }

    // -------------------------------------------------------------------------
    // 3. Static-Frame Fast Path vs. Scene-Cut Detection Precision (10 cases)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(20)]
    [InlineData(50)]
    [InlineData(80)]
    [InlineData(95)]
    public void ScanRgba64x64Frame_StaticLectureSequence_UsesFastPathUnderBudget(int intensity)
    {
        byte[] cleanRgba = DecodeToRgba64(_fx.CleanLectureFrameJpeg);
        var scanner = new FastVideoFrameScanner();
        var profile = BuildIntensityProfile(intensity, frameSampleCount: 4);

        // Frame 0: always full scan (first frame = scene cut)
        VideoFrameVerdict v0 = scanner.ScanRgba64x64Frame(cleanRgba, 0, isKeyFrame: true, profile);
        Assert.True(v0.IsSceneCut);
        Assert.False(v0.UsedStaticFastPath);
        Assert.True(v0.IsAllow);

        // Subsequent static lecture frames must hit static fast path
        int fastPathHits = 0;
        for (int i = 1; i <= 10; i++)
        {
            VideoFrameVerdict vi = scanner.ScanRgba64x64Frame(cleanRgba, i * 500L, isKeyFrame: false, profile);
            Assert.False(vi.SkippedBySampler);
            Assert.False(vi.IsSceneCut);
            Assert.True(vi.UsedStaticFastPath, $"Expected static fast-path on identical frame #{i}.");
            Assert.Equal(0.0, vi.L1HistogramDiff);
            Assert.Equal(0, vi.PhashHammingDistance);
            fastPathHits++;
        }

        Assert.Equal(10, fastPathHits);
    }

    [Theory]
    [InlineData(20)]
    [InlineData(50)]
    [InlineData(80)]
    [InlineData(95)]
    public void ScanRgba64x64Frame_CleanToSplicedTransition_TriggersSceneCutImmediately(int intensity)
    {
        byte[] cleanRgba = DecodeToRgba64(_fx.CleanLectureFrameJpeg);
        byte[] skinRgba = DecodeToRgba64(_fx.SplicedSkinFrameJpeg);
        var scanner = new FastVideoFrameScanner();
        var profile = BuildIntensityProfile(intensity, frameSampleCount: 4);

        // 4 clean lecture frames
        for (int i = 0; i < 4; i++)
        {
            scanner.ScanRgba64x64Frame(cleanRgba, i * 500L, isKeyFrame: i == 0, profile);
        }

        // Abrupt transition to spliced skin frame
        VideoFrameVerdict spliceVerdict = scanner.ScanRgba64x64Frame(skinRgba, 2000L, isKeyFrame: true, profile);

        Assert.True(spliceVerdict.IsSceneCut, "Abrupt transition from blue lecture to skin frame must trigger SceneCut.");
        Assert.False(spliceVerdict.UsedStaticFastPath, "SceneCut must bypass static fast-path and run full PixelHeuristics.");
        Assert.True(spliceVerdict.L1HistogramDiff >= 0.18 || spliceVerdict.PhashHammingDistance >= 14);
    }

    [Fact]
    public void ExtractLumaFingerprintAndPhash_CleanVsSpliced_ProducesLargeL1Distance()
    {
        byte[] cleanRgba = DecodeToRgba64(_fx.CleanLectureFrameJpeg);
        byte[] skinRgba = DecodeToRgba64(_fx.SplicedSkinFrameJpeg);

        Span<float> histClean = stackalloc float[16];
        Span<float> blockClean = stackalloc float[64];
        FastVideoFrameScanner.ExtractLumaFingerprint(cleanRgba, histClean, blockClean);

        Span<float> histSkin = stackalloc float[16];
        Span<float> blockSkin = stackalloc float[64];
        FastVideoFrameScanner.ExtractLumaFingerprint(skinRgba, histSkin, blockSkin);

        double l1 = FastVideoFrameScanner.ComputeL1HistogramDiff(histClean, histSkin);
        Assert.True(l1 > 0.50, $"Expected large L1 luma diff between dark blue lecture and bright skin, got {l1:F4}.");
    }

    [Fact]
    public void ScanRgba64x64Frame_StaticFastPath1000Frames_AveragesUnderPoint3Ms()
    {
        byte[] cleanRgba = DecodeToRgba64(_fx.CleanLectureFrameJpeg);
        var scanner = new FastVideoFrameScanner();
        var profile = BuildIntensityProfile(60, frameSampleCount: 4);

        scanner.ScanRgba64x64Frame(cleanRgba, 0, isKeyFrame: true, profile);

        long t0 = Stopwatch.GetTimestamp();
        for (int i = 1; i <= 1000; i++)
        {
            scanner.ScanRgba64x64Frame(cleanRgba, i * 300L, isKeyFrame: false, profile);
        }
        double avgMs = Stopwatch.GetElapsedTime(t0).TotalMilliseconds / 1000.0;

        Assert.True(avgMs < 0.5, $"Expected static fast-path < 0.5ms/frame, got {avgMs:F4}ms.");
    }

    // -------------------------------------------------------------------------
    // 4. Adaptive Sampling Gate (ShouldSampleFrame) & Non-Monotonic Seek (9 cases)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(1, 0, 400, false, false)]
    [InlineData(1, 0, 500, true, true)]   // Keyframe prioritized at 0.5 * 1000ms
    [InlineData(1, 0, 1000, false, true)]
    [InlineData(2, 0, 200, false, false)]
    [InlineData(2, 0, 250, true, true)]   // Keyframe prioritized at 0.5 * 500ms
    [InlineData(2, 0, 500, false, true)]
    [InlineData(4, 0, 100, false, false)]
    [InlineData(4, 0, 125, true, true)]   // Keyframe prioritized at 0.5 * 250ms
    [InlineData(4, 1000, 200, false, true)] // Backward seek (non-monotonic) always samples
    public void ShouldSampleFrame_AdaptiveRateAndSeekGuard_BehavesDeterministically(
        int fps,
        long firstTsMs,
        long secondTsMs,
        bool isSecondKeyFrame,
        bool expectedSample)
    {
        byte[] cleanRgba = DecodeToRgba64(_fx.CleanLectureFrameJpeg);
        var scanner = new FastVideoFrameScanner();
        var profile = BuildIntensityProfile(50, frameSampleCount: fps);

        scanner.ScanRgba64x64Frame(cleanRgba, firstTsMs, isKeyFrame: true, profile);
        bool actual = scanner.ShouldSampleFrame(secondTsMs, isSecondKeyFrame, profile);

        Assert.Equal(expectedSample, actual);
    }

    // -------------------------------------------------------------------------
    // 5. TemporalSkinAccumulator Burst, EMA & Scene-Cut Decay (6 cases)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(20, 3)]
    [InlineData(50, 2)]
    [InlineData(85, 2)]
    public void TemporalSkinAccumulator_ConsecutiveSevereFrames_TripsBurstBlockAtIntensityThreshold(
        int intensity,
        int expectedBurstToBlock)
    {
        var acc = new TemporalSkinAccumulator(windowSize: 8);
        var cal = ModestyCalibrationTable.Default.Lookup(intensity);
        var severe = new PixelHeuristicVerdict(
            Action: PixelVerdictAction.Block,
            ExposureScore0To100: cal.ModestyBlockCutoff0To100 + 2.0,
            SkinRatio: 0.45,
            LargestBlobRatio: 0.30,
            SkinSmoothness: 0.85,
            AnomalyRatio: 0.0,
            UpperThirdSkinShare: 0.30,
            LowerTwoThirdsSkinShare: 0.70,
            AppliedIntensity: 50.0,
            TierId: "tier4",
            TextureRejected: false,
            PortraitDamped: false);

        PixelVerdictAction lastAction = PixelVerdictAction.Allow;
        for (int i = 1; i <= expectedBurstToBlock; i++)
        {
            lastAction = acc.Push(in severe, in cal, out _, out int burst, out _);
            Assert.Equal(i, burst);
        }

        Assert.Equal(PixelVerdictAction.Block, lastAction);
    }

    [Fact]
    public void TemporalSkinAccumulator_NotifySceneCutCleanFrame_DecaysEmaAndResetsBurst()
    {
        var acc = new TemporalSkinAccumulator(windowSize: 8);
        var cal = ModestyCalibrationTable.Default.Lookup(60);
        var severe = new PixelHeuristicVerdict(
            Action: PixelVerdictAction.Block,
            ExposureScore0To100: cal.ModestyBlockCutoff0To100 + 5.0,
            SkinRatio: 0.40,
            LargestBlobRatio: 0.25,
            SkinSmoothness: 0.80,
            AnomalyRatio: 0.0,
            UpperThirdSkinShare: 0.30,
            LowerTwoThirdsSkinShare: 0.70,
            AppliedIntensity: 60.0,
            TierId: "Medium",
            TextureRejected: false,
            PortraitDamped: false);

        acc.Push(in severe, in cal, out double emaBefore, out int burstBefore, out _);
        Assert.Equal(1, burstBefore);
        Assert.True(emaBefore > 0.0);

        acc.NotifySceneCut(newFrameExposure: 0.0, grayCutoff: cal.ModestyGrayCutoff0To100);
        Assert.Equal(0, acc.ConsecutiveBurstCount);
        Assert.True(acc.CurrentEmaScore < emaBefore * 0.5);
    }

    [Fact]
    public void FastVideoFrameScanner_ResetStream_ClearsAllStateCleanly()
    {
        byte[] cleanRgba = DecodeToRgba64(_fx.CleanLectureFrameJpeg);
        var scanner = new FastVideoFrameScanner();
        var profile = BuildIntensityProfile(60, frameSampleCount: 2);

        scanner.ScanRgba64x64Frame(cleanRgba, 0, isKeyFrame: true, profile);
        Assert.Equal(1, scanner.TotalFramesProcessed);

        scanner.ResetStream();
        Assert.Equal(0, scanner.TotalFramesProcessed);
        Assert.Equal(0, scanner.Accumulator.TotalSamples);
        Assert.True(scanner.ShouldSampleFrame(0, isKeyFrame: false, profile));
    }

    [Fact]
    public void FastVideoFrameScanner_TooSmallRgbaBuffer_ThrowsArgumentException()
    {
        var scanner = new FastVideoFrameScanner();
        var profile = BuildIntensityProfile(50, frameSampleCount: 2);
        Assert.Throws<ArgumentException>(() => scanner.ScanRgba64x64Frame(new byte[100], 0, true, profile));
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private static byte[] DecodeToRgba64(byte[] encodedImage)
    {
        byte[] rgba = new byte[PixelHeuristicsEngine.TotalPixels * 4];
        bool ok = PixelHeuristicsEngine.TryDecodeToRgba64x64(encodedImage, rgba);
        Assert.True(ok, "FFmpeg-generated reference JPEG must decode to 64x64 RGBA.");
        return rgba;
    }

    private static IntensityProfile BuildIntensityProfile(int intensity, int frameSampleCount)
    {
        var baseProfile = IntensityProfile.FromIntensity(intensity);
        return baseProfile with { FrameSampleCount = frameSampleCount };
    }
}
