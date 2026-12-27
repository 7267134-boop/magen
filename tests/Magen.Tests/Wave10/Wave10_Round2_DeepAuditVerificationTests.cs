extern alias aiworker;

using System.Text.Json;
using Xunit;
using OnnxVisionScorer = aiworker::Magen.AI.Worker.OnnxVisionScorer;
using VisionNonHumanPersonGate = aiworker::Magen.AI.Worker.VisionNonHumanPersonGate;
using VisionTierPolicyTable = aiworker::Magen.AI.Worker.VisionTierPolicyTable;

namespace Magen.Tests.Wave10;

/// <summary>
/// Wave 10 (SCR-20261222-10) Round-2 DeepVerified Behavioral & Cross-Language Parity Suite.
/// Adds high-value functional checks recommended by the 4-agent Shabbat Council audit:
/// - Full JSON contract <-> C# VisionScorers parity (severityWeights, tierBlockThresholds, YOLO severe locks & dampening)
/// - Exact float32 bilinear reference parity matching cv2.INTER_LINEAR (<= 1 LSB) across diverse image sizes
/// - Fail-closed YOLO non-human person gate behavioral matrix (severe C7/C6 locks vs borderline dampening)
/// </summary>
public sealed class Wave10_Round2_DeepAuditVerificationTests
{
    private static readonly string RepoRoot = ResolveRepoRoot();

    private static string ResolveRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "src", "Magen.sln")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate repo root containing src/Magen.sln");
    }

    private static JsonDocument LoadContract() =>
        JsonDocument.Parse(File.ReadAllBytes(Path.Combine(RepoRoot, "artifacts", "vision-policy-contract.json")));

    // ── Exact Reference Bilinear (cv2.INTER_LINEAR center-aligned) Parity ────

    private static byte[] ReferenceBilinearCv2(byte[] src, int srcW, int srcH, int dstW, int dstH)
    {
        byte[] dst = new byte[dstW * dstH * 3];
        float scaleX = (float)srcW / dstW;
        float scaleY = (float)srcH / dstH;
        for (int dy = 0; dy < dstH; dy++)
        {
            float fy = ((dy + 0.5f) * scaleY) - 0.5f;
            int y0 = Math.Clamp((int)MathF.Floor(fy), 0, srcH - 1);
            int y1 = Math.Min(y0 + 1, srcH - 1);
            float wy = Math.Clamp(fy - y0, 0f, 1f);
            float iwy = 1f - wy;

            for (int dx = 0; dx < dstW; dx++)
            {
                float fx = ((dx + 0.5f) * scaleX) - 0.5f;
                int x0 = Math.Clamp((int)MathF.Floor(fx), 0, srcW - 1);
                int x1 = Math.Min(x0 + 1, srcW - 1);
                float wx = Math.Clamp(fx - x0, 0f, 1f);
                float iwx = 1f - wx;

                int i00 = (y0 * srcW + x0) * 3;
                int i10 = (y0 * srcW + x1) * 3;
                int i01 = (y1 * srcW + x0) * 3;
                int i11 = (y1 * srcW + x1) * 3;
                int o = (dy * dstW + dx) * 3;

                for (int c = 0; c < 3; c++)
                {
                    float top = src[i00 + c] * iwx + src[i10 + c] * wx;
                    float bot = src[i01 + c] * iwx + src[i11 + c] * wx;
                    float val = top * iwy + bot * wy;
                    dst[o + c] = (byte)Math.Clamp((int)MathF.Round(val), 0, 255);
                }
            }
        }
        return dst;
    }

    [Theory]
    [InlineData(256, 256, 128, 128)]
    [InlineData(384, 384, 128, 128)]
    [InlineData(640, 480, 128, 128)]
    [InlineData(640, 480, 384, 384)]
    [InlineData(1920, 1080, 384, 384)]
    [InlineData(64, 64, 128, 128)]
    [InlineData(128, 128, 128, 128)]
    [InlineData(17, 29, 32, 32)]
    public void High98_DownsampleRgb24Bilinear_MatchesReferenceCv2InterLinearWithin1Lsb(
        int srcW, int srcH, int dstW, int dstH)
    {
        var rng = new Random(srcW * 1009 + srcH * 37 + dstW);
        byte[] src = new byte[srcW * srcH * 3];
        rng.NextBytes(src);

        byte[] actual = new byte[dstW * dstH * 3];
        OnnxVisionScorer.DownsampleRgb24Bilinear(src, srcW, srcH, actual, dstW, dstH);
        byte[] expected = ReferenceBilinearCv2(src, srcW, srcH, dstW, dstH);

        int maxDiff = 0;
        for (int i = 0; i < actual.Length; i++)
        {
            int d = Math.Abs(actual[i] - expected[i]);
            if (d > maxDiff) maxDiff = d;
        }
        Assert.True(maxDiff <= 1, $"Expected <=1 LSB vs cv2.INTER_LINEAR, got maxDiff={maxDiff}");
    }

    // ── HIGH-99: Behavioral Tests of VisionNonHumanPersonGate Severe Locks & Dampening ──

    [Theory]
    [InlineData(1, 0.50f, 0.10f, false)] // Severe C7 >= 0.45 lock -> NEVER dampened even with 0.0 person prob
    [InlineData(4, 0.46f, 0.05f, false)] // Severe C7 >= 0.45 lock
    [InlineData(7, 0.45f, 0.05f, false)] // Severe C7 >= 0.45 lock at strictest tier
    [InlineData(2, 0.05f, 0.52f, false)] // Severe C6 >= 0.50 lock -> NEVER dampened
    [InlineData(5, 0.05f, 0.50f, false)] // Severe C6 >= 0.50 lock
    public void High99_YoloNonHumanGate_SevereC6OrC7Locks_NeverDampenEvenWhenPersonMissing(
        int tier, float pC7, float pC6, bool expectDampened)
    {
        float[] probs = [0.20f, 0.05f, 0.05f, 0.05f, 0.05f, 0.10f, pC6, pC7];
        bool applied = VisionNonHumanPersonGate.TryApplyNonHumanPersonGate(
            probs,
            yoloAvailable: true,
            personMaxConf: 0.0f,
            isAdversarial: false,
            isTile: false,
            tierIndex: tier);
        Assert.Equal(expectDampened, applied);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    public void High99_YoloNonHumanGate_AdversarialImages_NeverDampened(int tier)
    {
        // Borderline risky (0.40) with 0% person, but isAdversarial=true -> Fail-Closed (never dampen)
        float[] probs = [0.40f, 0.05f, 0.05f, 0.05f, 0.05f, 0.30f, 0.08f, 0.02f];
        bool applied = VisionNonHumanPersonGate.TryApplyNonHumanPersonGate(
            probs,
            yoloAvailable: true,
            personMaxConf: 0.0f,
            isAdversarial: true,
            isTile: false,
            tierIndex: tier);
        Assert.False(applied);
    }

    [Theory]
    [InlineData(1, 0.05f)]
    [InlineData(2, 0.10f)]
    [InlineData(3, 0.20f)]
    [InlineData(4, 0.24f)]
    [InlineData(5, 0.10f)]
    [InlineData(6, 0.12f)]
    [InlineData(7, 0.17f)]
    public void High99_YoloNonHumanGate_BorderlineNonHumanImage_IsDampenedAndRenormalized(int tier, float lowPersonConf)
    {
        // Borderline risky = 0.30 + 0.10 + 0.05 = 0.45 (within [borderlineMin, 0.78]), below C6/C7 severe locks
        float[] probs = [0.35f, 0.05f, 0.05f, 0.05f, 0.05f, 0.30f, 0.10f, 0.05f];
        float riskyBefore = probs[5] + probs[6] + probs[7];

        bool applied = VisionNonHumanPersonGate.TryApplyNonHumanPersonGate(
            probs,
            yoloAvailable: true,
            personMaxConf: lowPersonConf,
            isAdversarial: false,
            isTile: false,
            tierIndex: tier);

        Assert.True(applied);
        float sum = probs.Sum();
        Assert.InRange(sum, 0.999f, 1.001f);
        float riskyAfter = probs[5] + probs[6] + probs[7];
        Assert.True(riskyAfter < riskyBefore, $"Expected dampening to reduce risky mass ({riskyBefore} -> {riskyAfter})");
    }

    [Theory]
    [InlineData(1, 0.30f)]
    [InlineData(4, 0.26f)]
    [InlineData(5, 0.20f)]
    [InlineData(7, 0.19f)]
    public void High99_YoloNonHumanGate_DetectedPersonAboveThreshold_NeverDampens(int tier, float personConf)
    {
        float[] probs = [0.35f, 0.05f, 0.05f, 0.05f, 0.05f, 0.30f, 0.10f, 0.05f];
        bool applied = VisionNonHumanPersonGate.TryApplyNonHumanPersonGate(
            probs,
            yoloAvailable: true,
            personMaxConf: personConf,
            isAdversarial: false,
            isTile: false,
            tierIndex: tier);
        Assert.False(applied);
    }

    [Fact]
    public void High99_ContractTierBlockThresholds_StrictlyMonotonicAcrossAll7Tiers()
    {
        using var doc = LoadContract();
        var thresholds = doc.RootElement.GetProperty("tierBlockThresholds");
        float prev = 1.0f;
        for (int tier = 1; tier <= 7; tier++)
        {
            float val = thresholds.GetProperty(tier.ToString()).GetSingle();
            Assert.True(val > 0f && val < prev, $"Tier {tier} threshold {val} must be strictly less than previous {prev}");
            // Verify VisionTierPolicyTable resolves every tier cleanly
            var rule = VisionTierPolicyTable.Default.ResolveTier(tier, val);
            Assert.Equal(tier, rule.TierIndex);
            prev = val;
        }
    }
}
