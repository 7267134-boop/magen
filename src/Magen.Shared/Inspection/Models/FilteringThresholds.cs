namespace Magen.Shared.Inspection.Models;

/// <summary>
/// User-configurable certainty thresholds that control when the pipeline
/// can make an early exit decision.
/// </summary>
public sealed class FilteringThresholds
{
    public double PageBlockThreshold { get; set; } = 0.85;
    public double PageAllowThreshold { get; set; } = 0.10;
    public double PageBlockThresholdHeadless { get; set; } = 0.70;
    public double PageAllowThresholdHeadless { get; set; } = 0.15;
    public double ObjectBlockThreshold { get; set; } = 0.80;
    public double ObjectAllowThreshold { get; set; } = 0.15;
    public BorderlinePolicy DefaultBorderlinePolicy { get; set; } = BorderlinePolicy.AllowWithFlag;
    public double DampingFactor { get; set; } = 0.85;

    public double GetPageBlockThreshold(bool isHeadless) =>
        isHeadless ? PageBlockThresholdHeadless : PageBlockThreshold;

    public double GetPageAllowThreshold(bool isHeadless) =>
        isHeadless ? PageAllowThresholdHeadless : PageAllowThreshold;
}

/// <summary>
/// Determines behavior when the pipeline finishes all stages
/// but the probability remains in the uncertainty zone.
/// </summary>
public enum BorderlinePolicy : byte
{
    Block = 0,
    AllowWithFlag = 1,
    Allow = 2
}
