using Magen.Inspect;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave18;

/// <summary>
/// Wave 18 Agent D (SCR-20261226-18): TemporalSkinAccumulator PortraitDamped &amp; staticDuplicate intensity guard.
/// Covers MED-99.
/// </summary>
public sealed class Wave18_AgentD_TemporalSkinAndEscalationTests
{
    [Fact]
    public void MED99_TemporalSkinAccumulator_NeverEarlyBlocksPortraitDampedFrames()
    {
        var acc = new TemporalSkinAccumulator(windowSize: 8);
        var cal = ModestyCalibrationTable.Default.Lookup(90.0);
        var portraitVerdict = new PixelHeuristicVerdict(
            Action: PixelVerdictAction.GrayEscalateToAi,
            ExposureScore0To100: 95.0,
            SkinRatio: 0.45,
            LargestBlobRatio: 0.35,
            SkinSmoothness: 0.85,
            AnomalyRatio: 0.05,
            UpperThirdSkinShare: 0.72,
            LowerTwoThirdsSkinShare: 0.28,
            AppliedIntensity: 90.0,
            TierId: cal.TierId,
            TextureRejected: false,
            PortraitDamped: true);

        for (int i = 0; i < 6; i++)
        {
            var action = acc.Push(in portraitVerdict, in cal, out _, out int burst, out int highRisk);
            Assert.NotEqual(PixelVerdictAction.Block, action);
            Assert.Equal(0, burst);
            Assert.Equal(0, highRisk);
        }
    }

    [Fact]
    public void MED99_FastVideoFrameScanner_ReevaluatesAndEscalatesWhenIntensityIncreasesOnStaticFrames()
    {
        var frame = new byte[64 * 64 * 4];
        // Moderate skin frame: Allow at low intensity (10), escalates/blocks at high intensity (95)
        Array.Fill(frame, (byte)245);
        for (int y = 20; y < 44; y++)
        {
            for (int x = 20; x < 44; x++)
            {
                int off = (y * 64 + x) * 4;
                frame[off] = 222;
                frame[off + 1] = 170;
                frame[off + 2] = 136;
                frame[off + 3] = 255;
            }
        }

        var scanner = new FastVideoFrameScanner();
        var lowProfile = IntensityProfile.FromIntensity(10);
        var highProfile = IntensityProfile.FromIntensity(95);

        var first = scanner.ScanRgba64x64Frame(frame, timestampMs: 0, isKeyFrame: true, lowProfile);
        Assert.Equal(PixelVerdictAction.Allow, first.Action);

        var second = scanner.ScanRgba64x64Frame(frame, timestampMs: 2000, isKeyFrame: true, highProfile);
        Assert.False(second.UsedStaticFastPath);
        Assert.NotEqual(PixelVerdictAction.Allow, second.Action);
    }
}
