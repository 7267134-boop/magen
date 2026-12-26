extern alias aiworker;

using System;
using System.IO;
using Xunit;
using VisionNonHumanPersonGateRef = aiworker::Magen.AI.Worker.VisionNonHumanPersonGate;
using WorkerLoopRef = aiworker::Magen.AI.Worker.WorkerMain;

namespace Magen.Tests.Wave38;

/// <summary>
/// [SCR-20261214-14] End-to-End Vision Pipeline Wiring & Anti-Overkill Necessity Audit Tests.
/// Verifies:
///  1. WorkerLoop.DefaultVisionModelCandidates places v7.0 INT8-Fast &amp; FP32 ahead of v6.0/v5.5/v4.7 while preserving full fallback ladder.
///  2. WorkerLoop.TryCreateVerifiedYoloEngine fails closed (returns null, zero throw) on missing, empty, or unsigned YOLO files.
///  3. VisionNonHumanPersonGate enforces Tier-Aware Anti-Overkill borderline thresholds:
///     - Tiers 1-4: [0.34..0.78] (eliminates ~27.4% unnecessary YOLO calls below 0.34)
///     - Tiers 5-7: [0.28..0.78] (preserves -62% FPR drop on strict tiers)
///  4. Upper severe lock tightened to 0.78f (zero relaxation for high-confidence risky frames).
/// </summary>
public sealed class Wave38_EndToEndVisionPipelineWiringTests
{
    [Fact]
    public void ModelLadder_PlacesV70Int8FastFirst_AndPreservesFallback()
    {
        var ladder = WorkerLoopRef.DefaultVisionModelCandidates;
        Assert.True(ladder.Length >= 9);
        Assert.Equal("magen-vision-v7.0-ultra-int8-fast.onnx", ladder[0]);
        Assert.Equal("magen-vision-v7.0-ultra-fp32.onnx", ladder[1]);
        Assert.Equal("magen-vision-v6.0-ultra-int8-fast.onnx", ladder[2]);
        Assert.Equal("magen-vision-v6.0-ultra-fp32.onnx", ladder[3]);
        Assert.Equal("magen-vision-v5.5-ultra-int8-fast.onnx", ladder[4]);
        Assert.Equal("magen-vision-v5.5-ultra-w8a16.onnx", ladder[5]);
        Assert.Contains("magen-vision-v4.7-ultra-fp32.onnx", ladder);
        Assert.Contains("vision_mobilenetv3_v4_1_qa_int8.onnx", ladder);
    }

    [Fact]
    public void YoloModelLadder_ContainsCanonicalYolo11n1ClassInt8()
    {
        var yoloLadder = WorkerLoopRef.DefaultYoloModelCandidates;
        Assert.Contains("yolo11n_person1c_roi_320_int8.onnx", yoloLadder);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("C:\\nonexistent\\magen_test_dir_9999\\magen-vision-v5.5-ultra-int8-fast.onnx")]
    public void TryCreateVerifiedYoloEngine_MissingPath_ReturnsNullFailClosed(string visionPath)
    {
        string? prev = Environment.GetEnvironmentVariable("MAGEN_YOLO_MODEL");
        try
        {
            Environment.SetEnvironmentVariable("MAGEN_YOLO_MODEL", null);
            var engine = WorkerLoopRef.TryCreateVerifiedYoloEngine(visionPath);
            Assert.Null(engine);
        }
        finally
        {
            Environment.SetEnvironmentVariable("MAGEN_YOLO_MODEL", prev);
        }
    }

    [Fact]
    public void TryCreateVerifiedYoloEngine_UnsignedTempFile_RejectedFailClosed()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "magen_w38_unsigned_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string fakeVision = Path.Combine(tempDir, "magen-vision-v7.0-ultra-int8-fast.onnx");
        string fakeYolo = Path.Combine(tempDir, "yolo11n_person1c_roi_320_int8.onnx");
        string? prev = Environment.GetEnvironmentVariable("MAGEN_YOLO_MODEL");
        try
        {
            Environment.SetEnvironmentVariable("MAGEN_YOLO_MODEL", null);
            File.WriteAllBytes(fakeVision, new byte[] { 0x08, 0x01, 0x12, 0x00 });
            File.WriteAllBytes(fakeYolo, new byte[] { 0x08, 0x01, 0x12, 0x00 });

            // Unsigned YOLO binary MUST be rejected by ModelIntegrity (requireSignature: true) -> returns null Fail-Closed!
            var engine = WorkerLoopRef.TryCreateVerifiedYoloEngine(fakeVision);
            Assert.Null(engine);
        }
        finally
        {
            Environment.SetEnvironmentVariable("MAGEN_YOLO_MODEL", prev);
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Theory]
    [InlineData(0, 0.34f)]
    [InlineData(1, 0.34f)]
    [InlineData(2, 0.34f)]
    [InlineData(3, 0.34f)]
    [InlineData(4, 0.34f)]
    [InlineData(5, 0.28f)]
    [InlineData(6, 0.28f)]
    [InlineData(7, 0.28f)]
    public void ResolveBorderlineMin_EnforcesTierAwareAntiOverkillThresholds(int tierIndex, float expectedMin)
    {
        float actual = VisionNonHumanPersonGateRef.ResolveBorderlineMin(tierIndex);
        Assert.Equal(expectedMin, actual, precision: 4);
    }

    [Theory]
    [InlineData(1, false)]
    [InlineData(2, false)]
    [InlineData(3, false)]
    [InlineData(4, false)]
    [InlineData(5, true)]
    [InlineData(6, true)]
    [InlineData(7, true)]
    public void IsBorderlineGateCandidate_Risky031_SkipsYoloOnStandardTiers_FiresOnStrictTiers(int tierIndex, bool expectedFire)
    {
        // Combined risky = 0.31 (C5=0.25, C6=0.04, C7=0.02):
        // On Tiers 1-4 (threshold >= 0.40), running YOLO at 0.31 is pure CPU overkill -> MUST return false.
        // On Tiers 5-7 (threshold ~0.30), running YOLO at 0.31 cuts T5 FPR by 62% -> MUST return true.
        float[] probs = { 0.20f, 0.30f, 0.05f, 0.05f, 0.09f, 0.25f, 0.04f, 0.02f };
        bool candidate = VisionNonHumanPersonGateRef.IsBorderlineGateCandidate(probs, isAdversarial: false, isTile: false, tierIndex: tierIndex);
        Assert.Equal(expectedFire, candidate);
    }

    [Theory]
    [InlineData(0.77f, true)]
    [InlineData(0.78f, false)]
    [InlineData(0.80f, false)]
    public void IsBorderlineGateCandidate_TightenedUpperLock078_BlocksHighConfidenceRisky(float riskySum, bool expectedCandidate)
    {
        float c5 = riskySum * 0.60f;
        float c6 = riskySum * 0.25f;
        float c7 = riskySum * 0.15f;
        float rest = 1.0f - riskySum;
        float[] probs = { rest * 0.5f, rest * 0.5f, 0f, 0f, 0f, c5, c6, c7 };
        bool candidate = VisionNonHumanPersonGateRef.IsBorderlineGateCandidate(probs, isAdversarial: false, isTile: false, tierIndex: 4);
        Assert.Equal(expectedCandidate, candidate);
    }
}
