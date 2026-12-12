#nullable enable

using System;
using Magen.Inspect;
using Magen.Shared;
using Xunit;
using static Magen.Tests.MegaSuites.Suite_Algo03_VideoStream.VideoBinaryFixtureBuilder;

namespace Magen.Tests.MegaSuites.Suite_Algo03_VideoStream;

/// <summary>
/// L3 Video MegaSuite Part 3 (VID-041 .. VID-060):
/// FastVideoFrameScanner Auto-Letterbox-Crop, Static Fast Path defense,
/// TemporalSkinAccumulator PeakScore Hysteresis, Flash+SceneCut attack defense,
/// and adaptive sampling / intensity thresholds.
/// </summary>
public sealed class Vid041_060_ScannerLetterboxHysteresisTests
{
    private static PixelCalibrationPoint CalAt(double intensity) =>
        ModestyCalibrationTable.Default.Lookup(IntensityProfile.FromIntensity(intensity));

    private static PixelHeuristicVerdict Verdict(PixelVerdictAction action, double exposure, double smoothness = 0.85, double blob = 0.45, bool texReject = false) =>
        new(
            Action: action,
            ExposureScore0To100: exposure,
            SkinRatio: exposure / 100.0,
            LargestBlobRatio: blob,
            SkinSmoothness: smoothness,
            AnomalyRatio: 0.0,
            UpperThirdSkinShare: 0.2,
            LowerTwoThirdsSkinShare: 0.8,
            AppliedIntensity: 60.0,
            TierId: "torani",
            TextureRejected: texReject,
            PortraitDamped: false);

    [Fact]
    public void VID_041_AutoLetterboxCrop_FullActiveFrameKeepsFullBounds()
    {
        byte[] frame = CreateLetterboxedRgba64x64(0, 0, 63, 63, 0, 0, 0,
            (x, y) => ((byte)((x * 4) & 255), (byte)((y * 4) & 255), (byte)(((x + y) * 3) & 255)));

        FastVideoFrameScanner.DetectActiveContentBounds(frame, out int l, out int t, out int r, out int b);

        Assert.Equal(0, l);
        Assert.Equal(0, t);
        Assert.Equal(63, r);
        Assert.Equal(63, b);
    }

    [Fact]
    public void VID_042_AutoLetterboxCrop_DetectsTopAndBottomBlackBars()
    {
        byte[] frame = CreateLetterboxedRgba64x64(0, 16, 63, 47, 0, 0, 0,
            (x, y) => ((byte)((x * 5) & 255), (byte)((y * 5) & 255), 180));

        FastVideoFrameScanner.DetectActiveContentBounds(frame, out int l, out int t, out int r, out int b);

        Assert.Equal(0, l);
        Assert.Equal(16, t);
        Assert.Equal(63, r);
        Assert.Equal(47, b);
    }

    [Fact]
    public void VID_043_AutoLetterboxCrop_DetectsLeftAndRightPillarboxBars()
    {
        byte[] frame = CreateLetterboxedRgba64x64(14, 0, 49, 63, 0, 0, 0,
            (x, y) => ((byte)((x * 7) & 255), (byte)((y * 3) & 255), 200));

        FastVideoFrameScanner.DetectActiveContentBounds(frame, out int l, out int t, out int r, out int b);

        Assert.Equal(14, l);
        Assert.Equal(0, t);
        Assert.Equal(49, r);
        Assert.Equal(63, b);
    }

    [Fact]
    public void VID_044_AutoLetterboxCrop_DetectsCombinedWindowboxMargins()
    {
        byte[] frame = CreateLetterboxedRgba64x64(20, 20, 43, 43, 0, 0, 0,
            (x, y) => ((byte)(((x - 20) * 10) & 255), (byte)(((y - 20) * 10) & 255), 140));

        FastVideoFrameScanner.DetectActiveContentBounds(frame, out int l, out int t, out int r, out int b);

        Assert.Equal(20, l);
        Assert.Equal(20, t);
        Assert.Equal(43, r);
        Assert.Equal(43, b);
    }

    [Fact]
    public void VID_045_AutoLetterboxCrop_DetectsUniformWhitePaddingMargins()
    {
        byte[] frame = CreateLetterboxedRgba64x64(16, 16, 47, 47, 250, 250, 250,
            (x, y) => ((byte)((x * 8) & 255), 40, (byte)((y * 8) & 255)));

        FastVideoFrameScanner.DetectActiveContentBounds(frame, out int l, out int t, out int r, out int b);

        Assert.Equal(16, l);
        Assert.Equal(16, t);
        Assert.Equal(47, r);
        Assert.Equal(47, b);
    }

    [Fact]
    public void VID_046_AutoLetterboxCrop_SolidUniformFrameRevertsToFull64x64()
    {
        byte[] solid = CreateSolidRgba64x64(120, 120, 120);

        FastVideoFrameScanner.DetectActiveContentBounds(solid, out int l, out int t, out int r, out int b);

        Assert.Equal(0, l);
        Assert.Equal(0, t);
        Assert.Equal(63, r);
        Assert.Equal(63, b);
    }

    [Fact]
    public void VID_047_LetterboxEvasion_SmallActiveChangeDoesNotTriggerStaticFastPath()
    {
        // Only a 16x16 region (6.25% of total 64x64 frame) changes from dark blue to bright warm skin-like luma.
        // Without Auto-Letterbox-Crop, L1 diff would be <= 0.0625 (or <= 0.035 on 12x12) and trigger Static Fast Path!
        byte[] frameA = CreateLetterboxedRgba64x64(24, 24, 39, 39, 0, 0, 0,
            (x, y) => ((byte)(20 + (x - 24) * 2), 30, 60));
        byte[] frameB = CreateLetterboxedRgba64x64(24, 24, 39, 39, 0, 0, 0,
            (x, y) => ((byte)(220 - (x - 24) * 2), 185, 160));

        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(60.0);

        var v1 = scanner.ScanRgba64x64Frame(frameA, 0, isKeyFrame: true, profile);
        var v2 = scanner.ScanRgba64x64Frame(frameB, 1000, isKeyFrame: false, profile);

        Assert.True(v1.IsSceneCut);
        Assert.False(v2.UsedStaticFastPath);
        Assert.True(v2.L1HistogramDiff > 0.50);
        Assert.True(v2.IsSceneCut);
    }

    [Fact]
    public void VID_048_LetterboxStaticFrame_StillUsesStaticFastPathWhenUnchanged()
    {
        byte[] frame = CreateLetterboxedRgba64x64(16, 16, 47, 47, 0, 0, 0,
            (x, y) => ((byte)((x * 5) & 255), (byte)((y * 5) & 255), 100));

        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(50.0);

        _ = scanner.ScanRgba64x64Frame(frame, 0, isKeyFrame: true, profile);
        var v2 = scanner.ScanRgba64x64Frame(frame, 1000, isKeyFrame: false, profile);

        Assert.True(v2.UsedStaticFastPath);
        Assert.False(v2.IsSceneCut);
        Assert.Equal(0.0, v2.L1HistogramDiff);
        Assert.Equal(0, v2.PhashHammingDistance);
    }

    [Fact]
    public void VID_049_NotifySceneCut_PreservesPeakScoreAndDoesNotSlashEmaBy65Percent()
    {
        var acc = new TemporalSkinAccumulator(8);
        var cal = CalAt(60.0);

        acc.Push(Verdict(PixelVerdictAction.Block, 85.0), in cal, out double emaBefore, out _, out _);
        Assert.Equal(85.0, acc.PeakScore);

        acc.NotifySceneCut(newFrameExposure: 0.0, grayCutoff: cal.ModestyGrayCutoff0To100);

        // Must preserve PeakScore and keep EMA well above the old 35% (0.35 * 85 = 29.75) wipe
        Assert.Equal(85.0, acc.PeakScore);
        Assert.True(acc.CurrentEmaScore >= emaBefore * 0.70 - 0.01);
    }

    [Fact]
    public void VID_050_FlashPlusSceneCutAttack_AlternatingHighRiskAndWhiteFlashStillBlocks()
    {
        var acc = new TemporalSkinAccumulator(8);
        var cal = CalAt(60.0);

        // Frame 1: Immodest frame (85)
        var d1 = acc.Push(Verdict(PixelVerdictAction.Block, 85.0), in cal, out _, out _, out _);
        Assert.NotEqual(PixelVerdictAction.Allow, d1);

        // Frame 2: Clean white flash triggering scene cut
        acc.NotifySceneCut(0.0, cal.ModestyGrayCutoff0To100);
        var d2 = acc.Push(Verdict(PixelVerdictAction.Allow, 0.0), in cal, out _, out _, out int highRiskAfterFlash);
        // Hysteresis must keep risk alive (not Allow!) and preserve the pre-cut Block hit in the ring buffer
        Assert.NotEqual(PixelVerdictAction.Allow, d2);
        Assert.True(highRiskAfterFlash >= 1);

        // Frame 3: Second immodest frame after flash -> MUST Block!
        var d3 = acc.Push(Verdict(PixelVerdictAction.Block, 85.0), in cal, out _, out _, out int highRisk3);
        Assert.Equal(PixelVerdictAction.Block, d3);
        Assert.True(highRisk3 >= 2);
    }

    [Fact]
    public void VID_051_SustainedCleanScene_EventuallyRecoversToAllowViaHysteresisDecay()
    {
        var acc = new TemporalSkinAccumulator(4);
        var cal = CalAt(50.0);

        // Initial moderate gray frame
        acc.Push(Verdict(PixelVerdictAction.GrayEscalateToAi, cal.ModestyGrayCutoff0To100 + 2.0), in cal, out _, out _, out _);

        PixelVerdictAction last = PixelVerdictAction.GrayEscalateToAi;
        for (int i = 0; i < 12; i++)
        {
            last = acc.Push(Verdict(PixelVerdictAction.Allow, 0.0), in cal, out _, out _, out _);
        }

        Assert.Equal(PixelVerdictAction.Allow, last);
    }

    [Fact]
    public void VID_052_BasicIntensity_RequiresThreeConsecutiveBurstFramesToBlock()
    {
        var acc = new TemporalSkinAccumulator(8);
        var cal = CalAt(25.0);
        var moderateBlock = Verdict(PixelVerdictAction.Block, cal.ModestyBlockCutoff0To100 + 1.0, smoothness: 0.1, blob: 0.1);

        var d1 = acc.Push(moderateBlock, in cal, out _, out int b1, out _);
        Assert.Equal(1, b1);
        Assert.NotEqual(PixelVerdictAction.Block, d1);

        var d2 = acc.Push(moderateBlock, in cal, out _, out int b2, out _);
        Assert.Equal(2, b2);

        var d3 = acc.Push(moderateBlock, in cal, out _, out int b3, out _);
        Assert.Equal(3, b3);
        Assert.Equal(PixelVerdictAction.Block, d3);
    }

    [Fact]
    public void VID_053_MehadrinIntensity_ExtremeSingleFrameBlocksImmediately()
    {
        var acc = new TemporalSkinAccumulator(8);
        var cal = CalAt(90.0);
        var extreme = Verdict(PixelVerdictAction.Block, cal.ModestyBlockCutoff0To100 + 20.0,
            smoothness: cal.SkinSmoothnessMin + 0.1, blob: cal.LargestBlobBlock + 0.1);

        var decision = acc.Push(extreme, in cal, out _, out _, out _);
        Assert.Equal(PixelVerdictAction.Block, decision);
    }

    [Fact]
    public void VID_054_TextureRejectedFrame_DoesNotIncrementBurstCounter()
    {
        var acc = new TemporalSkinAccumulator(8);
        var cal = CalAt(60.0);
        var noisy = Verdict(PixelVerdictAction.Block, 90.0, texReject: true);

        acc.Push(noisy, in cal, out _, out int burst, out _);
        Assert.Equal(0, burst);
    }

    [Fact]
    public void VID_055_Sampler_ThrottlesNonKeyframesWithinInterval()
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(10.0); // ~1 fps -> 1000ms interval
        byte[] frame = CreateSolidRgba64x64(30, 80, 120);

        var v1 = scanner.ScanRgba64x64Frame(frame, 0, isKeyFrame: true, profile);
        var v2 = scanner.ScanRgba64x64Frame(frame, 100, isKeyFrame: false, profile);

        Assert.False(v1.SkippedBySampler);
        Assert.True(v2.SkippedBySampler);
    }

    [Fact]
    public void VID_056_Sampler_PrioritizesKeyframeAtHalfInterval()
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(0.0); // 1 fps -> 1000ms interval, keyframe >= 500ms
        byte[] frame = CreateSolidRgba64x64(30, 80, 120);

        scanner.ScanRgba64x64Frame(frame, 0, isKeyFrame: true, profile);
        Assert.False(scanner.ShouldSampleFrame(400, isKeyFrame: true, profile));
        Assert.True(scanner.ShouldSampleFrame(500, isKeyFrame: true, profile));
    }

    [Fact]
    public void VID_057_Sampler_NonMonotonicSeekTimestampAlwaysSamples()
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(50.0);
        byte[] frame = CreateSolidRgba64x64(40, 90, 130);

        scanner.ScanRgba64x64Frame(frame, 5000, isKeyFrame: true, profile);
        Assert.True(scanner.ShouldSampleFrame(1000, isKeyFrame: false, profile));
    }

    [Fact]
    public void VID_058_ResetStream_ClearsAllTemporalAndPeakState()
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(70.0);
        byte[] frame = CreateSolidRgba64x64(100, 100, 100);

        scanner.ScanRgba64x64Frame(frame, 0, isKeyFrame: true, profile);
        Assert.Equal(1, scanner.TotalFramesProcessed);

        scanner.ResetStream();

        Assert.Equal(0, scanner.TotalFramesProcessed);
        Assert.Equal(0.0, scanner.Accumulator.PeakScore);
        Assert.Equal(0.0, scanner.Accumulator.CurrentEmaScore);
        Assert.Equal(0, scanner.Accumulator.TotalSamples);
    }

    [Fact]
    public void VID_059_ComputeL1HistogramDiff_BoundsZeroAndOne()
    {
        float[] a = new float[16];
        float[] b = new float[16];
        a[0] = 1.0f;
        b[15] = 1.0f;

        Assert.Equal(0.0, FastVideoFrameScanner.ComputeL1HistogramDiff(a, a), 6);
        Assert.Equal(1.0, FastVideoFrameScanner.ComputeL1HistogramDiff(a, b), 6);
    }

    [Fact]
    public void VID_060_ComputeHammingDistance_PopCountExact()
    {
        Assert.Equal(0, FastVideoFrameScanner.ComputeHammingDistance(0xAAAAAAAAAAAAAAAAUL, 0xAAAAAAAAAAAAAAAAUL));
        Assert.Equal(64, FastVideoFrameScanner.ComputeHammingDistance(0UL, ulong.MaxValue));
        Assert.Equal(4, FastVideoFrameScanner.ComputeHammingDistance(0x0000UL, 0x000FUL));
    }
}
