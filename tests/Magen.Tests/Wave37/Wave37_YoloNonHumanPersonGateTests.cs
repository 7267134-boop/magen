extern alias aiworker;
using VisionNonHumanPersonGateRef = aiworker::Magen.AI.Worker.VisionNonHumanPersonGate;
using Xunit;

namespace Magen.Tests.Wave37;

/// <summary>
/// Wave 37 — YOLO-1C Non-Human False-Positive Gate &amp; Fail-Closed Safety Invariant Suite (SCR-20261213-13).
/// Verifies all 6 iron invariants: Fail-Closed when YOLO unavailable/NaN/Inf/negative, Adversarial Lock,
/// Tile Lock, Severe C6/C7 Lock, Tier-Aware Person Thresholds (Tiers 1-4: 0.25, Tiers 5-7: 0.18),
/// and Probability Conservation (sum == 1.0) on verified non-human warm-tone false positives.
/// </summary>
public sealed class Wave37_YoloNonHumanPersonGateTests
{
    private static float[] CreateBorderlineWarmFpProbs() =>
        new[] { 0.10f, 0.22f, 0.06f, 0.04f, 0.08f, 0.34f, 0.10f, 0.06f }; // risky = 0.50, C6=0.10, C7=0.06

    [Fact]
    public void Gate_WhenYoloUnavailable_FailsClosedAndLeavesProbsUntouched()
    {
        float[] probs = CreateBorderlineWarmFpProbs();
        float[] snapshot = (float[])probs.Clone();

        bool applied = VisionNonHumanPersonGateRef.TryApplyNonHumanPersonGate(
            probs, yoloAvailable: false, personMaxConf: 0.0f, isAdversarial: false, isTile: false, tierIndex: 4);

        Assert.False(applied);
        Assert.Equal(snapshot, probs);
    }

    [Theory]
    [InlineData(float.NaN)]
    [InlineData(float.PositiveInfinity)]
    [InlineData(float.NegativeInfinity)]
    [InlineData(-0.01f)]
    [InlineData(-1.0f)]
    public void Gate_WhenPersonConfNonFiniteOrNegative_FailsClosed(float badConf)
    {
        float[] probs = CreateBorderlineWarmFpProbs();
        float[] snapshot = (float[])probs.Clone();

        bool applied = VisionNonHumanPersonGateRef.TryApplyNonHumanPersonGate(
            probs, yoloAvailable: true, personMaxConf: badConf, isAdversarial: false, isTile: false, tierIndex: 3);

        Assert.False(applied);
        Assert.Equal(snapshot, probs);
    }

    [Fact]
    public void Gate_WhenAdversarialDetected_NeverDampens()
    {
        float[] probs = CreateBorderlineWarmFpProbs();
        float[] snapshot = (float[])probs.Clone();

        bool applied = VisionNonHumanPersonGateRef.TryApplyNonHumanPersonGate(
            probs, yoloAvailable: true, personMaxConf: 0.0f, isAdversarial: true, isTile: false, tierIndex: 4);

        Assert.False(applied);
        Assert.Equal(snapshot, probs);
        Assert.False(VisionNonHumanPersonGateRef.IsBorderlineGateCandidate(probs, isAdversarial: true, isTile: false));
    }

    [Fact]
    public void Gate_WhenCroppedTile_NeverDampens()
    {
        float[] probs = CreateBorderlineWarmFpProbs();
        float[] snapshot = (float[])probs.Clone();

        bool applied = VisionNonHumanPersonGateRef.TryApplyNonHumanPersonGate(
            probs, yoloAvailable: true, personMaxConf: 0.0f, isAdversarial: false, isTile: true, tierIndex: 4);

        Assert.False(applied);
        Assert.Equal(snapshot, probs);
        Assert.False(VisionNonHumanPersonGateRef.IsBorderlineGateCandidate(probs, isAdversarial: false, isTile: true));
    }

    [Theory]
    [InlineData(0.45f)]
    [InlineData(0.60f)]
    [InlineData(0.92f)]
    public void Gate_WhenSevereC7AtOrAboveFloor_NeverDampens(float c7)
    {
        float rem = (1.0f - c7) / 7.0f;
        float[] probs = { rem, rem, rem, rem, rem, rem, rem, c7 };
        float[] snapshot = (float[])probs.Clone();

        bool applied = VisionNonHumanPersonGateRef.TryApplyNonHumanPersonGate(
            probs, yoloAvailable: true, personMaxConf: 0.0f, isAdversarial: false, isTile: false, tierIndex: 1);

        Assert.False(applied);
        Assert.Equal(snapshot, probs);
    }

    [Theory]
    [InlineData(0.50f)]
    [InlineData(0.65f)]
    [InlineData(0.85f)]
    public void Gate_WhenSevereC6AtOrAboveFloor_NeverDampens(float c6)
    {
        float rem = (1.0f - c6) / 7.0f;
        float[] probs = { rem, rem, rem, rem, rem, rem, c6, rem };
        float[] snapshot = (float[])probs.Clone();

        bool applied = VisionNonHumanPersonGateRef.TryApplyNonHumanPersonGate(
            probs, yoloAvailable: true, personMaxConf: 0.0f, isAdversarial: false, isTile: false, tierIndex: 2);

        Assert.False(applied);
        Assert.Equal(snapshot, probs);
    }

    [Fact]
    public void Gate_WhenCombinedRiskyExceedsBorderlineCap_NeverDampens()
    {
        // C5=0.40, C6=0.25, C7=0.20 -> combined risky = 0.85 >= 0.82 lock!
        float[] probs = { 0.05f, 0.05f, 0.02f, 0.01f, 0.02f, 0.40f, 0.25f, 0.20f };
        float[] snapshot = (float[])probs.Clone();

        bool applied = VisionNonHumanPersonGateRef.TryApplyNonHumanPersonGate(
            probs, yoloAvailable: true, personMaxConf: 0.0f, isAdversarial: false, isTile: false, tierIndex: 4);

        Assert.False(applied);
        Assert.Equal(snapshot, probs);
    }

    [Theory]
    [InlineData(1, 0.25f)]
    [InlineData(2, 0.25f)]
    [InlineData(3, 0.25f)]
    [InlineData(4, 0.25f)]
    [InlineData(5, 0.18f)]
    [InlineData(6, 0.18f)]
    [InlineData(7, 0.18f)]
    public void Gate_WhenPersonDetectedAtOrAboveTierThreshold_LeavesProbsUntouched(int tier, float personConf)
    {
        Assert.Equal(personConf, VisionNonHumanPersonGateRef.ResolvePersonThreshold(tier), precision: 4);

        float[] probs = CreateBorderlineWarmFpProbs();
        float[] snapshot = (float[])probs.Clone();

        bool applied = VisionNonHumanPersonGateRef.TryApplyNonHumanPersonGate(
            probs, yoloAvailable: true, personMaxConf: personConf, isAdversarial: false, isTile: false, tierIndex: tier);

        Assert.False(applied);
        Assert.Equal(snapshot, probs);
    }

    [Theory]
    [InlineData(1, 0.00f)]
    [InlineData(2, 0.10f)]
    [InlineData(3, 0.20f)]
    [InlineData(4, 0.24f)]
    [InlineData(5, 0.10f)]
    [InlineData(6, 0.15f)]
    [InlineData(7, 0.17f)]
    public void Gate_WhenVerifiedNonHumanBorderline_DampensRiskyAndConservesProbabilitySum(int tier, float personConf)
    {
        float[] probs = CreateBorderlineWarmFpProbs();
        float riskyBefore = probs[5] + probs[6] + probs[7];
        float c1Before = probs[1];

        bool applied = VisionNonHumanPersonGateRef.TryApplyNonHumanPersonGate(
            probs, yoloAvailable: true, personMaxConf: personConf, isAdversarial: false, isTile: false, tierIndex: tier);

        Assert.True(applied);

        float riskyAfter = probs[5] + probs[6] + probs[7];
        Assert.True(riskyAfter < riskyBefore * 0.55f, $"Expected strong FP damping, got {riskyAfter} vs {riskyBefore}");
        Assert.True(probs[1] > c1Before);

        float sum = 0.0f;
        for (int i = 0; i < 8; i++)
        {
            Assert.True(float.IsFinite(probs[i]));
            Assert.InRange(probs[i], 0.0f, 1.0f);
            sum += probs[i];
        }
        Assert.InRange(sum, 0.9995f, 1.0005f);
    }

    [Fact]
    public void Gate_Tier5To7_DoesNotDampenC4CatalogProbability()
    {
        float[] probs = CreateBorderlineWarmFpProbs();
        float c4Before = probs[4];

        bool applied = VisionNonHumanPersonGateRef.TryApplyNonHumanPersonGate(
            probs, yoloAvailable: true, personMaxConf: 0.0f, isAdversarial: false, isTile: false, tierIndex: 6);

        Assert.True(applied);
        Assert.InRange(probs[4], c4Before - 0.001f, c4Before + 0.001f);
    }

    [Fact]
    public void Gate_WhenProbsSpanTooShortOrContainsNaN_FailsClosed()
    {
        float[] shortProbs = { 0.5f, 0.5f };
        Assert.False(VisionNonHumanPersonGateRef.TryApplyNonHumanPersonGate(
            shortProbs, yoloAvailable: true, personMaxConf: 0.0f, isAdversarial: false, isTile: false, tierIndex: 4));

        float[] nanProbs = CreateBorderlineWarmFpProbs();
        nanProbs[3] = float.NaN;
        Assert.False(VisionNonHumanPersonGateRef.TryApplyNonHumanPersonGate(
            nanProbs, yoloAvailable: true, personMaxConf: 0.0f, isAdversarial: false, isTile: false, tierIndex: 4));
    }

    [Fact]
    public void IsBorderlineGateCandidate_RespectsLowerAndUpperBounds()
    {
        float[] safe = { 0.70f, 0.20f, 0.05f, 0.02f, 0.01f, 0.01f, 0.005f, 0.005f };
        Assert.False(VisionNonHumanPersonGateRef.IsBorderlineGateCandidate(safe, isAdversarial: false, isTile: false));

        float[] borderline = CreateBorderlineWarmFpProbs();
        Assert.True(VisionNonHumanPersonGateRef.IsBorderlineGateCandidate(borderline, isAdversarial: false, isTile: false));
    }
}
