extern alias aiworker;
using Xunit;
using System.Text.Json;
using CsCheck;
using aiworker::Magen.AI.Worker;

namespace Magen.Tests.CrossWaveHardening;

/// <summary>
/// Cross-Wave Hardening Suite 05 (Waves 06-10):
/// Exact numerical parity between artifacts/vision-policy-contract.json, OnnxVisionScorer.DownsampleRgb24Bilinear,
/// VisionTierPolicyTable, VisionNonHumanPersonGate (severe C6/C7 locks, dampening, mass conservation, fail-closed),
/// and WorkerMain.TryCreateVerifiedYoloEngine (YoloGateStatus, requireSignature: true).
/// </summary>
public sealed class CrossWave_05_VisionPolicyBilinearAndYoloGateTests : IDisposable
{
    private readonly string _tempDir;

    public CrossWave_05_VisionPolicyBilinearAndYoloGateTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"magen-cw05-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "src", "Magen.sln")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate repo root.");
    }

    // -------------------------------------------------------------------------
    // 1. Contract Parity: artifacts/vision-policy-contract.json <-> VisionTierPolicyTable
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    public void VisionPolicyContract_PerClassMaxProb_ExactParityAcrossAll7Tiers(int tier)
    {
        var contractPath = Path.Combine(FindRepoRoot(), "artifacts", "vision-policy-contract.json");
        using var doc = JsonDocument.Parse(File.ReadAllText(contractPath));
        var expectedMaxProb = doc.RootElement.GetProperty("tierPerClassMaxProb").GetProperty(tier.ToString()).EnumerateArray().Select(e => e.GetSingle()).ToArray();
        Assert.Equal(8, expectedMaxProb.Length);

        var table = VisionTierPolicyTable.Default;
        var rule = table.ResolveTier(tier, activeThreshold: 0.50f);
        Assert.Equal(tier, rule.TierIndex);
        for (int c = 0; c < 8; c++)
            Assert.Equal(expectedMaxProb[c], rule.PerClassMaxProb[c], precision: 5);
    }

    [Fact]
    public void VisionPolicyContract_PerClassMaxProb_MonotonicallyNonIncreasingFromTier1ToTier7()
    {
        var table = VisionTierPolicyTable.Default;
        for (int c = 0; c < 8; c++)
        {
            float prev = table.ResolveTier(1, 0.5f).PerClassMaxProb[c];
            for (int t = 2; t <= 7; t++)
            {
                float cur = table.ResolveTier(t, 0.5f).PerClassMaxProb[c];
                Assert.True(cur <= prev + 1e-6f, $"Class C{c} maxProb increased from Tier {t - 1} ({prev}) to Tier {t} ({cur})");
                prev = cur;
            }
        }
    }

    [Theory]
    [InlineData(0.85f, 1)]
    [InlineData(0.78f, 1)]
    [InlineData(0.70f, 2)]
    [InlineData(0.55f, 3)]
    [InlineData(0.40f, 4)]
    [InlineData(0.25f, 5)]
    [InlineData(0.13f, 6)]
    [InlineData(0.095f, 7)]
    [InlineData(0.05f, 7)]
    public void VisionTierPolicyTable_ResolveTierByThreshold_MatchesCanonical7TierBoundaries(float threshold, int expectedTier)
    {
        var rule = VisionTierPolicyTable.Default.ResolveTier(tierIndex: 0, activeThreshold: threshold);
        Assert.Equal(expectedTier, rule.TierIndex);
    }

    // -------------------------------------------------------------------------
    // 2. DownsampleRgb24Bilinear (Solid Bit-Exact, Monotonic Gradients, Seeded CsCheck)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(1920, 1080, 0, 0, 0)]
    [InlineData(1280, 720, 255, 255, 255)]
    [InlineData(500, 500, 245, 245, 245)]
    [InlineData(313, 257, 17, 128, 233)]
    [InlineData(64, 64, 42, 99, 201)]
    [InlineData(1, 1, 123, 45, 67)]
    [InlineData(384, 384, 200, 100, 50)]
    public void DownsampleRgb24Bilinear_SolidColorImages_AreBitExactAcrossAllResolutions(
        int srcW, int srcH, byte r, byte g, byte b)
    {
        const int dstW = 384, dstH = 384;
        var src = new byte[srcW * srcH * 3];
        for (int i = 0; i < src.Length; i += 3)
        {
            src[i] = r; src[i + 1] = g; src[i + 2] = b;
        }
        var dst = new byte[dstW * dstH * 3];
        OnnxVisionScorer.DownsampleRgb24Bilinear(src, srcW, srcH, dst, dstW, dstH);

        for (int i = 0; i < dst.Length; i += 3)
        {
            Assert.Equal(r, dst[i]);
            Assert.Equal(g, dst[i + 1]);
            Assert.Equal(b, dst[i + 2]);
        }
    }

    [Fact]
    public void DownsampleRgb24Bilinear_HorizontalGradient_RemainsMonotonicallyNonDecreasing()
    {
        const int srcW = 640, srcH = 480, dstW = 384, dstH = 384;
        var src = new byte[srcW * srcH * 3];
        for (int y = 0; y < srcH; y++)
            for (int x = 0; x < srcW; x++)
            {
                byte v = (byte)(x * 255 / (srcW - 1));
                int idx = (y * srcW + x) * 3;
                src[idx] = v; src[idx + 1] = v; src[idx + 2] = v;
            }

        var dst = new byte[dstW * dstH * 3];
        OnnxVisionScorer.DownsampleRgb24Bilinear(src, srcW, srcH, dst, dstW, dstH);

        int midRow = (dstH / 2) * dstW * 3;
        for (int x = 1; x < dstW; x++)
        {
            byte prev = dst[midRow + (x - 1) * 3];
            byte curr = dst[midRow + x * 3];
            Assert.True(curr >= prev, $"Gradient decreased at x={x}: {prev} -> {curr}");
        }
        Assert.Equal(0, dst[midRow]);
        Assert.Equal(255, dst[midRow + (dstW - 1) * 3]);
    }

    [Fact]
    public void CsCheck_DownsampleRgb24Bilinear_BoundedWithinSourceMinMaxAcrossRandomDimensions()
    {
        Gen.Select(Gen.Int[8, 96], Gen.Int[8, 96], Gen.Byte[10, 120], Gen.Byte[130, 245])
           .Sample((w, h, lo, hi) =>
           {
               var src = new byte[w * h * 3];
               for (int i = 0; i < src.Length; i++)
                   src[i] = (i % 2 == 0) ? lo : hi;
               var dst = new byte[32 * 32 * 3];
               OnnxVisionScorer.DownsampleRgb24Bilinear(src, w, h, dst, 32, 32);
               for (int i = 0; i < dst.Length; i++)
                   Assert.InRange(dst[i], lo, hi);
           }, iter: 80, seed: "cw05-bilinear", threads: 1);
    }

    // -------------------------------------------------------------------------
    // 3. VisionNonHumanPersonGate (Severe Locks, Dampening, Mass Conservation, Fail-Closed)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(0.00f, 0.45f, 0.00f)] // C7 >= 0.45 hard lock
    [InlineData(0.00f, 0.70f, 0.00f)] // C7 high
    [InlineData(0.50f, 0.00f, 0.00f)] // C6 >= 0.50 hard lock
    [InlineData(0.65f, 0.00f, 0.00f)] // C6 high
    [InlineData(0.30f, 0.25f, 0.25f)] // C5+C6+C7 >= 0.78 risky lock
    public void VisionNonHumanPersonGate_SevereC6C7AndRiskyLocks_NeverDampenEvenWhenZeroPersonDetected(
        float c6, float c7, float c5)
    {
        float rest = Math.Max(0f, 1f - (c5 + c6 + c7));
        float[] probs = [0f, rest, 0f, 0f, 0f, c5, c6, c7];
        float[] orig = (float[])probs.Clone();

        bool dampened = VisionNonHumanPersonGate.TryApplyNonHumanPersonGate(
            probs, personMaxConf: 0.0f, yoloAvailable: true, isAdversarial: false, isTile: false, tierIndex: 4);

        Assert.False(dampened);
        Assert.Equal(orig, probs);
    }

    [Theory]
    [InlineData(false, 0.0f, false, false)] // YOLO unavailable
    [InlineData(true, float.NaN, false, false)] // NaN person conf
    [InlineData(true, float.PositiveInfinity, false, false)] // +Inf
    [InlineData(true, float.NegativeInfinity, false, false)] // -Inf
    [InlineData(true, -0.01f, false, false)] // negative conf
    [InlineData(true, 0.0f, true, false)] // isAdversarial lock
    [InlineData(true, 0.0f, false, true)] // isTile lock
    [InlineData(true, 0.26f, false, false)] // person detected above Tier 4 threshold (0.25)
    public void VisionNonHumanPersonGate_FailClosedGuards_NeverDampenOnInvalidOrLockedInputs(
        bool yoloAvail, float personConf, bool isAdv, bool isTile)
    {
        float[] probs = [0.10f, 0.25f, 0.05f, 0.05f, 0.20f, 0.20f, 0.10f, 0.05f];
        float[] orig = (float[])probs.Clone();

        bool dampened = VisionNonHumanPersonGate.TryApplyNonHumanPersonGate(
            probs, yoloAvail, personConf, isAdv, isTile, tierIndex: 4);

        Assert.False(dampened);
        Assert.Equal(orig, probs);
    }

    [Theory]
    [InlineData(1, 0.24f, true)]
    [InlineData(4, 0.24f, true)]
    [InlineData(5, 0.20f, false)] // Tier 5-7 stricter person threshold (0.18): 0.20 is treated as person present!
    [InlineData(5, 0.17f, true)]
    [InlineData(7, 0.17f, true)]
    public void VisionNonHumanPersonGate_TierPersonThresholdsAndProbabilityMassConservation(
        int tier, float personConf, bool expectedDampened)
    {
        float[] probs = [0.05f, 0.20f, 0.05f, 0.05f, 0.25f, 0.25f, 0.10f, 0.05f];
        float origC4 = probs[4];

        bool dampened = VisionNonHumanPersonGate.TryApplyNonHumanPersonGate(
            probs, yoloAvailable: true, personMaxConf: personConf, isAdversarial: false, isTile: false, tierIndex: tier);

        Assert.Equal(expectedDampened, dampened);
        float sum = probs.Sum();
        Assert.InRange(sum, 0.9999f, 1.0001f);
        if (expectedDampened && tier <= 4)
            Assert.True(probs[4] < origC4, "Tier 1-4 should dampen C4");
    }

    // -------------------------------------------------------------------------
    // 4. WorkerMain.TryCreateVerifiedYoloEngine (requireSignature: true & YoloGateStatus)
    // -------------------------------------------------------------------------

    [Fact]
    public void WorkerMain_TryCreateVerifiedYoloEngine_MissingModel_ReportsMissingStatusFailClosed()
    {
        string fakeVision = Path.Combine(_tempDir, "missing-vision.onnx");
        var engine = WorkerMain.TryCreateVerifiedYoloEngine(fakeVision);
        Assert.Null(engine);
        Assert.True(
            WorkerMain.LastYoloGateStatus == aiworker::Magen.AI.Worker.WorkerMain.YoloGateStatus.MissingModel ||
            WorkerMain.LastYoloGateStatus == aiworker::Magen.AI.Worker.WorkerMain.YoloGateStatus.IntegrityFailure);
        Assert.False(string.IsNullOrWhiteSpace(WorkerMain.LastYoloGateDiagnostic));
    }

    [Fact]
    public void WorkerMain_TryCreateVerifiedYoloEngine_UnsignedOnnxFile_FailsClosedWithIntegrityFailure()
    {
        string visionPath = Path.Combine(_tempDir, "vision.onnx");
        string yoloPath = Path.Combine(_tempDir, "yolo11n_person1c_roi_320_int8.onnx");
        File.WriteAllBytes(visionPath, [1, 2, 3, 4]);
        File.WriteAllBytes(yoloPath, [5, 6, 7, 8]); // unsigned — no .sha256 / .sig!

        var engine = WorkerMain.TryCreateVerifiedYoloEngine(visionPath);
        Assert.Null(engine);
        Assert.Equal(aiworker::Magen.AI.Worker.WorkerMain.YoloGateStatus.IntegrityFailure, WorkerMain.LastYoloGateStatus);
        Assert.False(string.IsNullOrWhiteSpace(WorkerMain.LastYoloGateDiagnostic));
    }


    // -------------------------------------------------------------------------
    // 5. Full 7-Tier x 8-Class (56-Cell) Vision Policy & YOLO Gate Monotonicity Matrix
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(1, 0)]
    [InlineData(1, 1)]
    [InlineData(1, 2)]
    [InlineData(1, 3)]
    [InlineData(1, 4)]
    [InlineData(1, 5)]
    [InlineData(1, 6)]
    [InlineData(1, 7)]
    [InlineData(2, 0)]
    [InlineData(2, 1)]
    [InlineData(2, 2)]
    [InlineData(2, 3)]
    [InlineData(2, 4)]
    [InlineData(2, 5)]
    [InlineData(2, 6)]
    [InlineData(2, 7)]
    [InlineData(3, 0)]
    [InlineData(3, 1)]
    [InlineData(3, 2)]
    [InlineData(3, 3)]
    [InlineData(3, 4)]
    [InlineData(3, 5)]
    [InlineData(3, 6)]
    [InlineData(3, 7)]
    [InlineData(4, 0)]
    [InlineData(4, 1)]
    [InlineData(4, 2)]
    [InlineData(4, 3)]
    [InlineData(4, 4)]
    [InlineData(4, 5)]
    [InlineData(4, 6)]
    [InlineData(4, 7)]
    [InlineData(5, 0)]
    [InlineData(5, 1)]
    [InlineData(5, 2)]
    [InlineData(5, 3)]
    [InlineData(5, 4)]
    [InlineData(5, 5)]
    [InlineData(5, 6)]
    [InlineData(5, 7)]
    [InlineData(6, 0)]
    [InlineData(6, 1)]
    [InlineData(6, 2)]
    [InlineData(6, 3)]
    [InlineData(6, 4)]
    [InlineData(6, 5)]
    [InlineData(6, 6)]
    [InlineData(6, 7)]
    [InlineData(7, 0)]
    [InlineData(7, 1)]
    [InlineData(7, 2)]
    [InlineData(7, 3)]
    [InlineData(7, 4)]
    [InlineData(7, 5)]
    [InlineData(7, 6)]
    [InlineData(7, 7)]
    public void VisionPolicyTable_All56TierByClassCells_SatisfyBoundsAndMonotonicity(int tier, int cls)
    {
        var table = VisionTierPolicyTable.Default;
        var rule = table.ResolveTier(tier, 0.5f);
        Assert.Equal(tier, rule.TierIndex);
        Assert.Equal(8, rule.PerClassMaxProb.Length);

        float p = rule.PerClassMaxProb[cls];
        Assert.True(float.IsFinite(p) && p > 0f && p <= 1.0f, $"Tier {tier} C{cls} maxProb={p} out of bounds");

        // Monotonicity across tiers: stricter tier (tier+1) MUST have <= maxProb than tier
        if (tier < 7)
        {
            var stricter = table.ResolveTier(tier + 1, 0.5f);
            Assert.True(stricter.PerClassMaxProb[cls] <= p + 1e-6f,
                $"Non-monotonic PerClassMaxProb at C{cls}: Tier {tier} ({p}) < Tier {tier + 1} ({stricter.PerClassMaxProb[cls]})");
        }

        // Severe classes C6 & C7 MUST NEVER be dampened by YOLO gate even with personConf=0
        if (cls >= 6)
        {
            float[] probs = new float[8];
            probs[cls] = 0.85f;
            probs[0] = 0.15f;
            float[] orig = (float[])probs.Clone();
            bool dampened = VisionNonHumanPersonGate.TryApplyNonHumanPersonGate(
                probs, yoloAvailable: true, personMaxConf: 0.0f, isAdversarial: false, isTile: false, tierIndex: tier);
            Assert.False(dampened);
            Assert.Equal(orig, probs);
        }
    }

    [Theory]
    [InlineData(17, 13, 8, 8)]
    [InlineData(64, 32, 16, 16)]
    [InlineData(100, 100, 32, 32)]
    [InlineData(31, 47, 15, 19)]
    [InlineData(5, 5, 5, 5)]
    [InlineData(256, 128, 224, 224)]
    public void DownsampleRgb24Bilinear_SolidColorInvarianceAcrossOddAndNonSquareGeometries(int srcW, int srcH, int dstW, int dstH)
    {
        byte[] src = new byte[srcW * srcH * 3];
        for (int i = 0; i < src.Length; i += 3)
        {
            src[i] = 73;
            src[i + 1] = 149;
            src[i + 2] = 211;
        }
        byte[] dst = new byte[dstW * dstH * 3];
        OnnxVisionScorer.DownsampleRgb24Bilinear(src, srcW, srcH, dst, dstW, dstH);

        for (int i = 0; i < dst.Length; i += 3)
        {
            Assert.InRange(dst[i], (byte)72, (byte)74);
            Assert.InRange(dst[i + 1], (byte)148, (byte)150);
            Assert.InRange(dst[i + 2], (byte)210, (byte)212);
        }
    }

}
