namespace Magen.Shared;

/// <summary>
/// CONTINUOUS FILTERING-INTENSITY MODEL (Magen 3.2 Unified).
/// Preserves legacy fixture-locked page/object thresholds while exposing
/// <see cref="CalibratedVisionBlockThreshold0To1"/> synchronized to the 7-tier Vision v4.1/v4.2 curve ([R02-P1-02]).
/// </summary>
public sealed record IntensityProfile
{
    public const double Min = 0.0;
    public const double Max = 100.0;

    public double Intensity { get; init; }
    public bool WasClamped { get; init; }

    // ── Legacy confidence thresholds (fixture-locked for Wave24-28 compatibility) ──
    public double PageBlockThreshold { get; init; }
    public double PageAllowThresholdGui { get; init; }
    public double PageAllowThresholdHeadless { get; init; }
    public double ObjectBlockThreshold { get; init; }

    // ── Magen 3.2 7-tier Vision severity cutoff ([0.105..0.880], lower = stricter) ──
    public double CalibratedVisionBlockThreshold0To1 { get; init; }

    // ── Resource / depth knobs ──
    public int AiMaxInFlight { get; init; }
    public int SlowPathBudgetMs { get; init; }
    public int MaxHoldBytes { get; init; }
    public double DensityRuleHitsPerKb { get; init; }
    public int FrameSampleCount { get; init; }

    // ── Retention / storage knobs ──
    public int HistoryRetentionDays { get; init; }
    public long HistoryBudgetBytes { get; init; }
    public long WhitelistBudgetBytes { get; init; }
    public long BlacklistBudgetBytes { get; init; }
    public long ScoreCacheBudgetBytes { get; init; }
    public TimeSpan WhitelistTtl { get; init; }
    public TimeSpan BlacklistTtl { get; init; }

    /// <summary>Factory: clamps and derives every knob from one intensity value (NaN -> 50.0 fail-safe).</summary>
    public static IntensityProfile FromIntensity(double intensity)
    {
        var isNaN = double.IsNaN(intensity);
        var effective = isNaN ? Constants.DefaultNeutralIntensity : intensity;
        var clamped = Math.Clamp(effective, Min, Max);
        var wasClamped = isNaN || clamped != effective;
        var k = clamped / 100.0;

        return new IntensityProfile
        {
            Intensity = clamped,
            WasClamped = wasClamped,

            PageBlockThreshold = R3(0.85 + 0.14 * k),
            PageAllowThresholdGui = R3(0.10 - 0.08 * k),
            PageAllowThresholdHeadless = R3(Math.Max(0.01, 0.02 + 0.06 * (1 - k))),
            ObjectBlockThreshold = R3(0.80 + 0.12 * k),
            CalibratedVisionBlockThreshold0To1 = HalachicModestyProfile.ComputeCanonicalVisionThreshold0To1(clamped),

            AiMaxInFlight = 2 + (int)Math.Round(6 * k),
            SlowPathBudgetMs = (int)Math.Round(120 + 300 * k),
            MaxHoldBytes = (int)Math.Round(65536 + 3072 * clamped),
            DensityRuleHitsPerKb = R3(5 - 3 * k),
            FrameSampleCount = 1 + (int)Math.Round(3 * k),

            HistoryRetentionDays = 1 + (int)Math.Round(89 * k),
            HistoryBudgetBytes = 32L << 20,
            WhitelistBudgetBytes = 256L << 10,
            BlacklistBudgetBytes = 1L << 20,
            ScoreCacheBudgetBytes = 64L << 20,
            WhitelistTtl = TimeSpan.FromDays(30),
            BlacklistTtl = TimeSpan.FromDays(90),
        };
    }

    private static double R3(double v) => Math.Round(v, 3);

    public FilteringThresholds ToFilteringThresholds() => new(
        PageBlockGui: PageBlockThreshold,
        PageBlockHeadless: Math.Max(0.40, PageBlockThreshold - 0.15),
        PageAllowGui: PageAllowThresholdGui,
        PageAllowHeadless: PageAllowThresholdHeadless,
        ObjectBlock: ObjectBlockThreshold);
}
