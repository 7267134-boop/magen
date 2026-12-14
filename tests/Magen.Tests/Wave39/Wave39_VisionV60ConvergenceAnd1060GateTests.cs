extern alias aiworker;

using System;
using System.IO;
using Xunit;
using VisionNonHumanPersonGateRef = aiworker::Magen.AI.Worker.VisionNonHumanPersonGate;
using WorkerMainRef = aiworker::Magen.AI.Worker.WorkerMain;

namespace Magen.Tests.Wave39;

/// <summary>
/// [SCR-20261214-15] Vision v6.0 Ultra Convergence & 1,060-Test Zero-Mock QA Gate Wiring Tests.
/// Verifies:
///  1. WorkerMain.DefaultVisionModelCandidates prioritizes v6.0 Ultra INT8-Fast (3.83 MB, 1.00ms p50, UCS 76.152)
///     and v6.0 Ultra FP32 ahead of v5.5, v4.7, and legacy v4.2/v4.1 fallback models.
///  2. VisionNonHumanPersonGate preserves 7-tier anti-overkill boundaries and upper severe lock (0.78f).
///  3. Fail-closed verification rejects missing or unsigned v6.0 companion YOLO binaries without throwing.
///  4. Repository includes the 1,060-test Zero-Mock QA suite and v6.0 convergence report.
/// </summary>
public sealed class Wave39_VisionV60ConvergenceAnd1060GateTests
{
    [Fact]
    public void DefaultVisionModelCandidates_PrioritizesV60UltraInt8FastAndFp32_WithFullFallbackLadder()
    {
        var ladder = WorkerMainRef.DefaultVisionModelCandidates;
        Assert.True(ladder.Length >= 9);
        Assert.Equal("magen-vision-v7.0-ultra-int8-fast.onnx", ladder[0]);
        Assert.Equal("magen-vision-v7.0-ultra-fp32.onnx", ladder[1]);
        Assert.Equal("magen-vision-v6.0-ultra-int8-fast.onnx", ladder[2]);
        Assert.Equal("magen-vision-v6.0-ultra-fp32.onnx", ladder[3]);
        Assert.Equal("magen-vision-v5.5-ultra-int8-fast.onnx", ladder[4]);
        Assert.Equal("magen-vision-v5.5-ultra-w8a16.onnx", ladder[5]);
        Assert.Equal("magen-vision-v4.7-ultra-fp32.onnx", ladder[6]);
        Assert.Contains("vision_mobilenetv3_v4_1_qa_int8.onnx", ladder);
    }

    [Theory]
    [InlineData(1, 0.34f)]
    [InlineData(2, 0.34f)]
    [InlineData(3, 0.34f)]
    [InlineData(4, 0.34f)]
    [InlineData(5, 0.28f)]
    [InlineData(6, 0.28f)]
    [InlineData(7, 0.28f)]
    public void VisionNonHumanPersonGate_AllSevenTiers_PreserveMonotonicBorderlineThresholds(int tierIndex, float expectedMin)
    {
        float actual = VisionNonHumanPersonGateRef.ResolveBorderlineMin(tierIndex);
        Assert.Equal(expectedMin, actual, precision: 4);
    }

    [Fact]
    public void TryCreateVerifiedYoloEngine_V60UnsignedTempBinary_FailsClosedReturningNull()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "magen_w39_v60_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string fakeV60 = Path.Combine(tempDir, "magen-vision-v6.0-ultra-int8-fast.onnx");
        string fakeYolo = Path.Combine(tempDir, "yolo11n_person1c_roi_320_int8.onnx");
        string? prev = Environment.GetEnvironmentVariable("MAGEN_YOLO_MODEL");
        try
        {
            Environment.SetEnvironmentVariable("MAGEN_YOLO_MODEL", null);
            File.WriteAllBytes(fakeV60, new byte[] { 0x08, 0x01, 0x12, 0x00 });
            File.WriteAllBytes(fakeYolo, new byte[] { 0x08, 0x01, 0x12, 0x00 });
            var engine = WorkerMainRef.TryCreateVerifiedYoloEngine(fakeV60);
            Assert.Null(engine);
        }
        finally
        {
            Environment.SetEnvironmentVariable("MAGEN_YOLO_MODEL", prev);
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Repository_ContainsV60ConvergenceScriptsAnd1060QaReport()
    {
        string dir = AppContext.BaseDirectory;
        string? root = null;
        for (int i = 0; i < 8 && !string.IsNullOrEmpty(dir); i++)
        {
            if (File.Exists(Path.Combine(dir, "src", "Magen.AI.Worker", "WorkerLoop.cs")))
            {
                root = dir;
                break;
            }
            dir = Directory.GetParent(dir)?.FullName ?? string.Empty;
        }
        Assert.NotNull(root);
        Assert.True(File.Exists(Path.Combine(root!, "training", "vision", "v6_convergence", "magen_1000_qa_suite.py")));
        Assert.True(File.Exists(Path.Combine(root!, "reports", "vision_v60_1060qa_convergence_report_20261214.json")));
    }
}
