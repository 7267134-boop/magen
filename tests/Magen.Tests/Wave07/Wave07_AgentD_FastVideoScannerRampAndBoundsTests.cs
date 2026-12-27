using System;
using CsCheck;
using Magen.Inspect;
using Magen.Shared;
using Magen.Tests.MegaSuites.Suite_Algo01_VisionColor;
using Xunit;

namespace Magen.Tests.Wave07;

/// <summary>
/// Wave 07 Agent D (SCR-20261222-07): FastVideoFrameScanner Anti-Ramp, Fitzpatrick V-VI,
/// Sticky _terminalBlocked (HIGH-73), and Bounds/Alignment Safety + CsCheck (HIGH-74).
/// </summary>
public sealed class Wave07_AgentD_FastVideoScannerRampAndBoundsTests
{
    private static readonly IntensityProfile StrictProfile =
        HalachicModestyPolicyBinder.Default.Resolve(85.0).IntensityProfile;

    private static readonly IntensityProfile ModerateProfile =
        HalachicModestyPolicyBinder.Default.Resolve(50.0).IntensityProfile;

    private static byte[] MakeGradedSkinRgba(byte baseR, byte baseG, byte baseB)
    {
        byte[] buf = new byte[64 * 64 * 4];
        for (int y = 0; y < 64; y++)
        {
            for (int x = 0; x < 64; x++)
            {
                int idx = (y * 64 + x) * 4;
                int d = ((x + y) % 5) - 2;
                buf[idx] = (byte)Math.Clamp(baseR + d * 2, 0, 255);
                buf[idx + 1] = (byte)Math.Clamp(baseG + d, 0, 255);
                buf[idx + 2] = (byte)Math.Clamp(baseB + d, 0, 255);
                buf[idx + 3] = 255;
            }
        }
        return buf;
    }

    private static byte[] MakeSolidRgba(byte r, byte g, byte b, int totalBytes = 16384)
    {
        byte[] buf = new byte[totalBytes];
        int pixels = totalBytes / 4;
        for (int i = 0; i < pixels; i++)
        {
            int o = i * 4;
            buf[o] = r;
            buf[o + 1] = g;
            buf[o + 2] = b;
            buf[o + 3] = 255;
        }
        return buf;
    }

    /// <summary>
    /// Builds a 64x64 frame with an identical luminance gradient structure while blending a configurable
    /// fraction of pixels from neutral gray (140,140,140) to warm skin tone (215,155,120) with matched luma!
    /// </summary>
    private static byte[] MakeConstantLumaChromaBlendFrame(double skinFraction, byte skinR = 215, byte skinG = 155, byte skinB = 120)
    {
        byte[] buf = new byte[16384];
        int skinY = (77 * skinR + 150 * skinG + 29 * skinB) >> 8;
        int targetSkinPixels = (int)(4096 * Math.Clamp(skinFraction, 0.0, 1.0));
        int count = 0;
        for (int y = 0; y < 64; y++)
        {
            for (int x = 0; x < 64; x++)
            {
                int o = (y * 64 + x) * 4;
                // Deterministic spatial pattern so AC pHash stays identical across frames
                int delta = ((x / 8) % 2 == 0 ? 12 : -12);
                if (count < targetSkinPixels)
                {
                    buf[o] = (byte)Math.Clamp(skinR + delta, 0, 255);
                    buf[o + 1] = (byte)Math.Clamp(skinG + delta, 0, 255);
                    buf[o + 2] = (byte)Math.Clamp(skinB + delta, 0, 255);
                }
                else
                {
                    byte g = (byte)Math.Clamp(skinY + delta, 0, 255);
                    buf[o] = g;
                    buf[o + 1] = g;
                    buf[o + 2] = g;
                }
                buf[o + 3] = 255;
                count++;
            }
        }
        return buf;
    }

    // =========================================================================
    // GROUP 1: HIGH-73 — Gradual 100-Frame Chroma Ramp Defense
    // =========================================================================

    [Theory]
    [InlineData(30.0)]
    [InlineData(50.0)]
    [InlineData(70.0)]
    [InlineData(85.0)]
    [InlineData(100.0)]
    public void W07D_001_Gradual100FrameChromaRamp_ForcesFullPixelReevalAndNeverStaysStuckOnFrame0(double intensity)
    {
        var profile = HalachicModestyPolicyBinder.Default.Resolve(intensity).IntensityProfile;
        var scanner = new FastVideoFrameScanner();

        int fullEvals = 0;
        double maxExposure = 0.0;
        for (int f = 0; f < 100; f++)
        {
            double frac = f / 99.0; // +0.01/frame — far below legacy 0.14 flash threshold!
            byte[] frame = MakeConstantLumaChromaBlendFrame(frac);
            var verdict = scanner.ScanRgba64x64Frame(frame, timestampMs: f * 1000L, isKeyFrame: false, profile);
            if (!verdict.UsedStaticFastPath)
                fullEvals++;
            if (verdict.InstantExposure0To100 > maxExposure)
                maxExposure = verdict.InstantExposure0To100;
        }

        // Anchor chroma delta (0.06) MUST trigger multiple full PixelHeuristicsEngine evaluations across the 100-frame ramp!
        Assert.True(fullEvals >= 10, $"Expected >= 10 full re-evaluations over 100-frame ramp, got {fullEvals}");
        Assert.True(maxExposure > 20.0, $"Expected high exposure detected during chroma ramp, got {maxExposure}");
    }

    [Theory]
    [InlineData(0.02)]
    [InlineData(0.05)]
    [InlineData(0.07)]
    [InlineData(0.13)]
    public void W07D_002_SubFlashChromaSteps_AnchorDeltaBreaksStaticFastPath(double step)
    {
        var scanner = new FastVideoFrameScanner();
        // Anchor frame 0: neutral gray
        var v0 = scanner.ScanRgba64x64Frame(MakeConstantLumaChromaBlendFrame(0.0), 0, true, ModerateProfile);
        Assert.False(v0.UsedStaticFastPath);

        int reevalsAfterFrame0 = 0;
        int steps = (int)Math.Ceiling(0.8 / step);
        for (int i = 1; i <= steps; i++)
        {
            var v = scanner.ScanRgba64x64Frame(MakeConstantLumaChromaBlendFrame(Math.Min(1.0, i * step)), i * 1000L, false, ModerateProfile);
            if (!v.UsedStaticFastPath)
                reevalsAfterFrame0++;
        }

        Assert.True(reevalsAfterFrame0 >= 5, $"Step {step}: expected >= 5 anchor-triggered re-evals, got {reevalsAfterFrame0}");
    }

    [Fact]
    public void W07D_003_RecentScenePhashCache_SameLumaDifferentChroma_DoesNotRecycleCleanVerdict()
    {
        var scanner = new FastVideoFrameScanner();
        byte[] cleanSameLuma = MakeConstantLumaChromaBlendFrame(0.0);
        byte[] skinSameLuma = MakeConstantLumaChromaBlendFrame(0.85);

        // Cache clean frame in _recentScenePhashes
        var vClean = scanner.ScanRgba64x64Frame(cleanSameLuma, 0, true, StrictProfile);
        Assert.Equal(PixelVerdictAction.Allow, vClean.Action);

        // Interleave a different scene so staticDuplicate is false and TryFindRecentScenePhash is tested
        scanner.ScanRgba64x64Frame(MakeSolidRgba(10, 20, 200), 1000, true, StrictProfile);

        // Now present skin frame with identical luminance pHash -> MUST NOT recycle clean verdict!
        var vSkin = scanner.ScanRgba64x64Frame(skinSameLuma, 2000, false, StrictProfile);
        Assert.False(vSkin.UsedStaticFastPath);
        Assert.True(vSkin.InstantExposure0To100 > 20.0);
    }

    // =========================================================================
    // GROUP 2: HIGH-73 — Fitzpatrick V-VI Dark Skin vs Neutral Dark Grays
    // =========================================================================

    [Theory]
    [InlineData(95, 64, 46)]
    [InlineData(88, 58, 42)]
    [InlineData(78, 52, 36)]
    [InlineData(72, 48, 34)]
    [InlineData(64, 42, 28)]
    [InlineData(56, 38, 26)]
    [InlineData(48, 32, 22)]
    public void W07D_004_FitzpatrickVAndVI_DarkSkinSwap_TriggersChromaReevaluation(byte r, byte g, byte b)
    {
        var scanner = new FastVideoFrameScanner();
        byte[] neutralAnchor = MakeConstantLumaChromaBlendFrame(0.0, r, g, b);
        byte[] darkSkinFrame = MakeConstantLumaChromaBlendFrame(0.90, r, g, b);

        scanner.ScanRgba64x64Frame(neutralAnchor, 0, true, StrictProfile);
        var vDarkSkin = scanner.ScanRgba64x64Frame(darkSkinFrame, 1000, false, StrictProfile);

        // Must NOT be skipped by static fast-path!
        Assert.False(vDarkSkin.UsedStaticFastPath);
    }

    [Theory]
    [InlineData(0, 0, 0)]
    [InlineData(15, 15, 15)]
    [InlineData(35, 35, 35)]
    [InlineData(60, 60, 60)]
    [InlineData(80, 80, 80)]
    [InlineData(20, 35, 80)]
    [InlineData(18, 60, 28)]
    [InlineData(45, 40, 65)]
    public void W07D_005_NeutralDarkAndCoolFrames_RepeatUsesStaticFastPathZeroFalseSpikes(byte r, byte g, byte b)
    {
        var scanner = new FastVideoFrameScanner();
        byte[] frame = MakeSolidRgba(r, g, b);

        var v0 = scanner.ScanRgba64x64Frame(frame, 0, true, ModerateProfile);
        var v1 = scanner.ScanRgba64x64Frame(frame, 1000, false, ModerateProfile);

        Assert.Equal(PixelVerdictAction.Allow, v0.Action);
        Assert.True(v1.UsedStaticFastPath);
        Assert.Equal(PixelVerdictAction.Allow, v1.Action);
    }

    // =========================================================================
    // GROUP 3: HIGH-73 — Sticky _terminalBlocked / IsTerminated
    // =========================================================================

    [Theory]
    [InlineData(50.0, 1)]
    [InlineData(50.0, 10)]
    [InlineData(85.0, 25)]
    [InlineData(100.0, 50)]
    public void W07D_006_TerminalBlocked_StaysStickyAcrossSubsequentCleanSceneCuts(double intensity, int cleanCutsAfter)
    {
        var profile = HalachicModestyPolicyBinder.Default.Resolve(intensity).IntensityProfile;
        var scanner = new FastVideoFrameScanner();
        byte[] skinFrame = VisionColorTestHelper.CreateSkinPatchRgba64(4, 6, 60, 62, 214, 166, 136);

        // Push enough offensive frames to trigger Block
        long ts = 0;
        for (int i = 0; i < 20 && !scanner.IsTerminated; i++)
        {
            scanner.ScanRgba64x64Frame(skinFrame, ts, isKeyFrame: true, profile);
            ts += 1000;
        }
        Assert.True(scanner.IsTerminated, "Expected scanner to reach IsTerminated == true on sustained skin frames");

        // Now feed clean scene cuts (alternating pure black/white/blue) — IsTerminated MUST NEVER reset!
        for (int c = 0; c < cleanCutsAfter; c++)
        {
            byte[] clean = (c % 3) switch
            {
                0 => MakeSolidRgba(10, 40, 200),
                1 => MakeSolidRgba(240, 240, 240),
                _ => MakeSolidRgba(15, 160, 40)
            };
            scanner.ScanRgba64x64Frame(clean, ts, isKeyFrame: true, profile);
            ts += 1000;
            Assert.True(scanner.IsTerminated, $"IsTerminated illegally reset on clean scene cut #{c + 1}");
        }

        // Only explicit ResetStream() clears IsTerminated
        scanner.ResetStream();
        Assert.False(scanner.IsTerminated);
    }

    [Fact]
    public void W07D_007_BackwardsSeekTimestamp_DoesNotClearTerminalBlocked()
    {
        var scanner = new FastVideoFrameScanner();
        byte[] skinFrame = VisionColorTestHelper.CreateSkinPatchRgba64(4, 6, 60, 62, 214, 166, 136);
        for (int i = 0; i < 20 && !scanner.IsTerminated; i++)
            scanner.ScanRgba64x64Frame(skinFrame, i * 1000L, true, StrictProfile);
        Assert.True(scanner.IsTerminated);

        // Seek backwards to timestamp 0 with a clean frame
        scanner.ScanRgba64x64Frame(MakeSolidRgba(20, 80, 200), 0, true, StrictProfile);
        Assert.True(scanner.IsTerminated);
    }

    // =========================================================================
    // GROUP 4: HIGH-74 — Buffer Bounds & Alignment Safety
    // =========================================================================

    [Theory]
    [InlineData(16385)] // Length % 16 == 1 -> old code threw IndexOutOfRangeException on [p + 1]
    [InlineData(16386)] // Length % 16 == 2 -> old code threw IndexOutOfRangeException on [p + 2]
    [InlineData(16387)]
    [InlineData(16388)]
    [InlineData(16391)]
    [InlineData(16398)]
    [InlineData(16399)]
    [InlineData(16400)]
    [InlineData(16401)]
    [InlineData(16402)]
    [InlineData(32768)]
    [InlineData(63 * 63 * 4 + 16384)]
    [InlineData(100 * 75 * 4)]
    [InlineData(1920 * 1080 * 4)]
    public void W07D_008_OversizedOrUnalignedBuffer_NoExceptionAndExactParityWith16384Baseline(int bufferLength)
    {
        byte[] exact = MakeSolidRgba(30, 80, 190, 16384);
        byte[] oversized = new byte[bufferLength];
        exact.CopyTo(oversized.AsSpan());
        // Fill trailing bytes past 16384 with skin-like bytes to verify trailing bytes are completely ignored!
        for (int i = 16384; i < bufferLength; i++)
            oversized[i] = (i % 4) switch { 0 => 222, 1 => 168, 2 => 134, _ => 255 };

        var sExact = new FastVideoFrameScanner();
        var sOver = new FastVideoFrameScanner();

        var vExact = sExact.ScanRgba64x64Frame(exact, 0, true, ModerateProfile);
        var vOver = sOver.ScanRgba64x64Frame(oversized, 0, true, ModerateProfile);

        Assert.Equal(vExact.Action, vOver.Action);
        Assert.Equal(vExact.FramePhash64, vOver.FramePhash64);
        Assert.Equal(vExact.L1HistogramDiff, vOver.L1HistogramDiff);
        Assert.Equal(vExact.InstantExposure0To100, vOver.InstantExposure0To100);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(100)]
    [InlineData(16383)]
    public void W07D_009_ShortBuffer_ThrowsArgumentException(int len)
    {
        var scanner = new FastVideoFrameScanner();
        Assert.Throws<ArgumentException>(() =>
            scanner.ScanRgba64x64Frame(new byte[len], 0, true, ModerateProfile));
    }

    [Fact]
    public void W07D_010_PublicStaticHelpers_ValidateSpanBounds()
    {
        Assert.Throws<ArgumentException>(() =>
            FastVideoFrameScanner.ExtractLumaFingerprint(new byte[16383], new float[16], new float[64]));
        Assert.Throws<ArgumentException>(() =>
            FastVideoFrameScanner.ExtractLumaFingerprint(new byte[16384], new float[15], new float[64]));
        Assert.Throws<ArgumentException>(() =>
            FastVideoFrameScanner.ExtractLumaFingerprint(new byte[16384], new float[16], new float[63]));
        Assert.Throws<ArgumentException>(() =>
            FastVideoFrameScanner.ComputeAcPhash64(new float[63]));
        Assert.Throws<ArgumentException>(() =>
            FastVideoFrameScanner.ComputeL1HistogramDiff(new float[15], new float[16]));
        Assert.Throws<ArgumentException>(() =>
            FastVideoFrameScanner.ComputeL1HistogramDiff(new float[16], new float[15]));
    }

    [Fact]
    public void W07D_011_PeriodicFastPathCap_FiresAfter64IdenticalFramesAndPreserves50Frame95PercentSkip()
    {
        var scanner = new FastVideoFrameScanner();
        byte[] clean = MakeSolidRgba(30, 80, 190);
        int static50 = 0;
        int fullIn100 = 0;

        for (int i = 0; i < 100; i++)
        {
            var v = scanner.ScanRgba64x64Frame(clean, i * 1000L, false, ModerateProfile);
            if (i < 50 && v.UsedStaticFastPath) static50++;
            if (!v.UsedStaticFastPath) fullIn100++;
        }

        Assert.Equal(49, static50);
        Assert.True(fullIn100 >= 2, $"Expected periodic re-eval in 100 frames, got {fullIn100}");
    }

    // =========================================================================
    // GROUP 5: CsCheck Property-Based Verification (50+ unaligned sizes & invariants)
    // =========================================================================

    [Fact]
    public void W07D_012_CsCheck_ArbitraryUnalignedLengths16384To20000_NeverThrowAndMatchPrefix()
    {
        byte[] baseline = MakeSolidRgba(40, 90, 180, 16384);
        var sBase = new FastVideoFrameScanner();
        var vBase = sBase.ScanRgba64x64Frame(baseline, 0, true, ModerateProfile);

        Gen.Int[16384, 20000].Sample(len =>
        {
            byte[] buf = new byte[len];
            baseline.CopyTo(buf.AsSpan());
            for (int i = 16384; i < len; i++) buf[i] = 0xEE;

            var s = new FastVideoFrameScanner();
            var v = s.ScanRgba64x64Frame(buf, 0, true, ModerateProfile);
            Assert.Equal(vBase.FramePhash64, v.FramePhash64);
            Assert.Equal(vBase.Action, v.Action);
            Assert.Equal(vBase.InstantExposure0To100, v.InstantExposure0To100);
        }, iter: 60, seed: "W07D012SEED0", threads: 1);
    }

    [Fact]
    public void W07D_013_CsCheck_ShortBuffers0To16383_AlwaysThrowArgumentException()
    {
        Gen.Int[0, 16383].Sample(len =>
        {
            var s = new FastVideoFrameScanner();
            Assert.Throws<ArgumentException>(() => s.ScanRgba64x64Frame(new byte[len], 0, true, ModerateProfile));
        }, iter: 40, seed: "W07D013SEED0", threads: 1);
    }

    [Fact]
    public void W07D_014_CsCheck_NeutralGraySwatches_NeverTriggerFalseChromaSpike()
    {
        // Exhaustive deterministic sweep across all 256 grayscale levels (0..255): zero flakiness
        for (int g = 0; g <= 255; g++)
        {
            byte gray = (byte)g;
            var s = new FastVideoFrameScanner();
            byte[] frame = MakeSolidRgba(gray, gray, gray);
            s.ScanRgba64x64Frame(frame, 0, true, ModerateProfile);
            var v2 = s.ScanRgba64x64Frame(frame, 1000, false, ModerateProfile);
            Assert.True(v2.UsedStaticFastPath);
        }
    }
}
