extern alias aiworker;

using System.Security.Cryptography;
using System.Text;
using aiworker::Magen.AI.Worker;
using Magen.AI.Ipc;
using Microsoft.ML.OnnxRuntime.Tensors;
using Xunit;

namespace Magen.Tests.Wave02;

/// <summary>
/// Wave 02 / Agent D — Calibration Integrity, DictaBERT Sliding-Window Tail-Paste,
/// Student-4096 Compatibility, ONNX Output Logits Semantics &amp; Ring Capacity Bounds Tests.
/// Covers: CRIT-08, CRIT-09, HIGH-39, HIGH-40, HIGH-41 (SCR-20261221-02).
/// </summary>
public sealed class Wave02_AgentD_WorkerCalibrationTextAndLogitsTests : IDisposable
{
    private readonly List<string> _tempDirs = new();

    private string CreateTempDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"magen_w02d_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        _tempDirs.Add(dir);
        return dir;
    }

    public void Dispose()
    {
        foreach (var d in _tempDirs)
        {
            try { if (Directory.Exists(d)) Directory.Delete(d, recursive: true); } catch { }
        }
    }

    // -------------------------------------------------------------------------
    // CRIT-08: Calibration Digest Parity & Fail-Closed on Tampered Single Byte
    // -------------------------------------------------------------------------
    [Fact]
    public void Crit08_ValidateCalibrationDigestParity_PassesOnMatchingHash()
    {
        var dir = CreateTempDir();
        var jsonPath = Path.Combine(dir, "cal.json");
        var shaPath = Path.Combine(dir, "cal.json.sha256");
        var bytes = Encoding.UTF8.GetBytes("{\"tiers\":[]}\n");
        File.WriteAllBytes(jsonPath, bytes);
        var expected = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        File.WriteAllText(shaPath, $"{expected}  cal.json\n");

        Assert.True(WorkerMain.ValidateCalibrationDigestParity(jsonPath, shaPath, out var actual, out var exp, out var err));
        Assert.Equal(expected, actual);
        Assert.Equal(expected, exp);
        Assert.Empty(err);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(5)]
    [InlineData(11)]
    public void Crit08_ValidateCalibrationDigestParity_FailsClosedOnSingleByteTamper(int tamperIndex)
    {
        var dir = CreateTempDir();
        var jsonPath = Path.Combine(dir, "cal.json");
        var shaPath = Path.Combine(dir, "cal.json.sha256");
        var orig = Encoding.UTF8.GetBytes("{\"tiers\":[1,2,3]}\n");
        var expected = Convert.ToHexString(SHA256.HashData(orig)).ToLowerInvariant();
        File.WriteAllText(shaPath, $"{expected}  cal.json\n");

        orig[tamperIndex] ^= 0x01;
        File.WriteAllBytes(jsonPath, orig);

        Assert.False(WorkerMain.ValidateCalibrationDigestParity(jsonPath, shaPath, out var actual, out _, out var err));
        Assert.NotEqual(expected, actual);
        Assert.Contains("mismatch", err, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("short")]
    [InlineData("")]
    [InlineData("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz")]
    public void Crit08_ValidateCalibrationDigestParity_RejectsMalformedSidecar(string sidecarContent)
    {
        var dir = CreateTempDir();
        var jsonPath = Path.Combine(dir, "cal.json");
        var shaPath = Path.Combine(dir, "cal.json.sha256");
        File.WriteAllText(jsonPath, "{}");
        File.WriteAllText(shaPath, sidecarContent);

        Assert.False(WorkerMain.ValidateCalibrationDigestParity(jsonPath, shaPath, out _, out _, out var err));
        Assert.NotEmpty(err);
    }

    [Fact]
    public void Crit08_ValidateCalibrationDigestParity_DetectsMissingFiles()
    {
        var dir = CreateTempDir();
        Assert.False(WorkerMain.ValidateCalibrationDigestParity(
            Path.Combine(dir, "missing.json"), Path.Combine(dir, "missing.sha256"), out _, out _, out _));
    }

    // -------------------------------------------------------------------------
    // CRIT-09: DictaBERT MaxSeqLen=256 & Head+Tail+Sliding-Window Max-Pooling
    // -------------------------------------------------------------------------
    [Fact]
    public void Crit09_DefaultMaxSequenceLength_IsAtLeast256()
    {
        Assert.True(aiworker::OnnxTextScorer.DefaultMaxSequenceLength >= 256);
    }

    [Theory]
    [InlineData(10, 254)]
    [InlineData(100, 254)]
    [InlineData(200, 254)]
    [InlineData(254, 254)]
    public void Crit09_BuildSlidingWindowRanges_ShortTextUsesSingleWindow(int totalTokens, int maxContent)
    {
        var ranges = aiworker::OnnxTextScorer.BuildSlidingWindowRanges(totalTokens, maxContent);
        Assert.Single(ranges);
        Assert.Equal((0, totalTokens), ranges[0]);
    }

    [Theory]
    [InlineData(200, 126)]
    [InlineData(400, 126)]
    [InlineData(400, 254)]
    [InlineData(800, 254)]
    [InlineData(1200, 254)]
    [InlineData(2000, 254)]
    [InlineData(5000, 254)]
    public void Crit09_BuildSlidingWindowRanges_LongTextAlwaysCoversHeadAndTail(int totalTokens, int maxContent)
    {
        var ranges = aiworker::OnnxTextScorer.BuildSlidingWindowRanges(totalTokens, maxContent, maxWindows: 8);
        Assert.True(ranges.Count >= 2);
        Assert.True(ranges.Count <= 8);
        // Head starts at 0
        Assert.Equal(0, ranges[0].Start);
        // Tail ALWAYS reaches the exact end token (tail-paste cannot evade!)
        Assert.Equal(totalTokens, ranges[^1].Start + ranges[^1].Length);
        foreach (var r in ranges)
        {
            Assert.True(r.Start >= 0);
            Assert.True(r.Length > 0 && r.Length <= maxContent);
            Assert.True(r.Start + r.Length <= totalTokens);
        }
    }

    [Theory]
    [InlineData(new float[] { 0.05f, 0.92f }, 0.92f)]
    [InlineData(new float[] { 0.01f, 0.02f, 0.03f, 0.98f }, 0.98f)]
    [InlineData(new float[] { 0.77f, 0.11f }, 0.77f)]
    [InlineData(new float[] { 0.0f }, 0.0f)]
    public void Crit09_ComputeMaxPooledScore_PicksMaximumProbability(float[] scores, float expected)
    {
        Assert.Equal(expected, aiworker::OnnxTextScorer.ComputeMaxPooledScore(scores), 4);
    }

    [Theory]
    [InlineData(new float[] { 0.1f, float.NaN })]
    [InlineData(new float[] { float.PositiveInfinity, 0.2f })]
    [InlineData(new float[] { 0.3f, float.NegativeInfinity })]
    [InlineData(new float[] { })]
    public void Crit09_ComputeMaxPooledScore_FailClosedOnInvalidScores(float[] scores)
    {
        Assert.True(float.IsNaN(aiworker::OnnxTextScorer.ComputeMaxPooledScore(scores)));
    }

    // -------------------------------------------------------------------------
    // HIGH-39: student_4096_v2_int8.onnx Guard
    // -------------------------------------------------------------------------
    [Theory]
    [InlineData("text_dictabert_int8.onnx", true)]
    [InlineData("text_dictabert_v2_int8.onnx", true)]
    [InlineData("models/text_dictabert_int8.onnx", true)]
    [InlineData("student_4096_v2_int8.onnx", false)]
    [InlineData("v3.6-production/student_4096_v2_int8.onnx", false)]
    [InlineData("STUDENT_4096_V2_INT8.ONNX", false)]
    [InlineData("", false)]
    [InlineData("   ", false)]
    public void High39_IsCompatibleOnnxTextScorerCandidate_FiltersStudent4096(string path, bool expected)
    {
        Assert.Equal(expected, WorkerMain.IsCompatibleOnnxTextScorerCandidate(path));
    }

    // -------------------------------------------------------------------------
    // HIGH-40: ExtractBlockProbability Uses Output Name Semantics (NOT Range!)
    // -------------------------------------------------------------------------
    [Theory]
    [InlineData(0.0f, "logits", 0.5f)]
    [InlineData(0.1f, "logits", 0.5249792f)]
    [InlineData(0.3f, "logits", 0.5744425f)] // Previously misclassified as 0.30 Allow!
    [InlineData(0.49f, "logits", 0.6201064f)]
    [InlineData(0.5f, "logits", 0.6224593f)]
    [InlineData(1.0f, "logits", 0.7310586f)]
    [InlineData(-0.3f, "logits", 0.4255575f)]
    [InlineData(-2.0f, "logits", 0.1192029f)]
    [InlineData(0.3f, "raw_output", 0.5744425f)] // unknown/unnamed -> treat as logit (fail-safe)
    [InlineData(0.3f, "", 0.5744425f)]
    [InlineData(0.3f, null, 0.5744425f)]
    [InlineData(0.3f, "probabilities", 0.3f)] // explicit probability output -> keep as-is
    [InlineData(0.8f, "probs", 0.8f)]
    [InlineData(0.15f, "block_proba", 0.15f)]
    public void High40_ExtractBlockProbability_SingleOutput_UsesOutputNameSemantics(
        float val, string? outputName, float expected)
    {
        var t = new DenseTensor<float>(new[] { val }, new[] { 1, 1 });
        var actual = aiworker::OnnxTextScorer.ExtractBlockProbability(t, outputName);
        Assert.InRange(actual, expected - 1e-4f, expected + 1e-4f);
    }

    [Theory]
    [InlineData(0.4f, 0.6f, "logits", 0.549834f)] // sum=1.0, MUST still apply softmax when named "logits"!
    [InlineData(0.4f, 0.6f, "probabilities", 0.6f)] // sum=1.0, explicit probabilities -> direct p[1]
    [InlineData(0.0f, 0.0f, "logits", 0.5f)]
    [InlineData(-1.0f, 1.0f, "logits", 0.880797f)]
    [InlineData(1.0f, -1.0f, "logits", 0.119203f)]
    [InlineData(0.15f, 0.85f, "probs", 0.85f)]
    public void High40_ExtractBlockProbability_TwoClassOutput_UsesOutputNameSemantics(
        float v0, float v1, string outputName, float expected)
    {
        var t = new DenseTensor<float>(new[] { v0, v1 }, new[] { 1, 2 });
        var actual = aiworker::OnnxTextScorer.ExtractBlockProbability(t, outputName);
        Assert.InRange(actual, expected - 1e-4f, expected + 1e-4f);
    }

    [Theory]
    [InlineData(float.NaN, "logits")]
    [InlineData(float.PositiveInfinity, "logits")]
    [InlineData(float.NegativeInfinity, "probabilities")]
    public void High40_ExtractBlockProbability_RejectsNonFinite(float bad, string outputName)
    {
        var t = new DenseTensor<float>(new[] { bad }, new[] { 1 });
        Assert.True(float.IsNaN(aiworker::OnnxTextScorer.ExtractBlockProbability(t, outputName)));
    }

    // -------------------------------------------------------------------------
    // HIGH-41: WorkerMain.HasSufficientRingCapacity Bounds Check
    // -------------------------------------------------------------------------
    [Theory]
    [InlineData(1, 0, true)]
    [InlineData(1, -1, false)]
    [InlineData(16, 1, true)]
    [InlineData(16, 0, true)]
    [InlineData(16, -1, false)]
    [InlineData(16, -100, false)]
    [InlineData(0, 1, false)]
    [InlineData(-1, 1, false)]
    [InlineData(1024, 0, true)]
    [InlineData(1025, 0, false)]
    [InlineData(int.MaxValue, 0, false)]
    [InlineData(int.MinValue, 0, false)]
    public void High41_HasSufficientRingCapacity_GuardsAgainstUndersizedMmf(
        int slotCount, long capacityDelta, bool expected)
    {
        long capacity = slotCount > 0 && slotCount <= 1024
            ? RingProtocol.TotalBytes(slotCount) + capacityDelta
            : 1024;
        Assert.Equal(expected, WorkerMain.HasSufficientRingCapacity(capacity, slotCount));
    }

    // -------------------------------------------------------------------------
    // Additional FNV-1a & Feature Vector Consistency (Wave02 completeness)
    // -------------------------------------------------------------------------
    [Theory]
    [InlineData("שלום")]
    [InlineData("hello")]
    [InlineData("HELLO")]
    [InlineData("test123")]
    [InlineData("אתר")]
    [InlineData("בדיקה")]
    public void Wave02D_Fnv1aAndBuildFeatureVector_DeterministicAndNormalized(string word)
    {
        var h1 = aiworker::OnnxTextScorer.Fnv1a(word);
        var h2 = aiworker::OnnxTextScorer.Fnv1a(word.ToLowerInvariant());
        Assert.Equal(h1, h2);

        var vec = aiworker::OnnxTextScorer.BuildFeatureVector(word);
        Assert.Equal(128, vec.Length);
        double normSq = vec.Sum(v => (double)v * v);
        Assert.InRange(normSq, 0.99, 1.01);
    }
}
