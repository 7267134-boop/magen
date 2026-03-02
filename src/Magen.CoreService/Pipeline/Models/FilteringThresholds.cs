namespace Magen.CoreService.Pipeline.Models;

/// <summary>
/// User-configurable certainty thresholds that control when the pipeline
/// can make an early exit decision. Both ALLOW and BLOCK directions are supported.
///
/// The "uncertainty zone" between AllowThreshold and BlockThreshold is the range
/// where the pipeline must continue to the next stage for more evidence.
///
/// Headless processes (background tasks, automation) use tighter thresholds
/// because they represent higher risk (no human oversight).
///
/// These values can be loaded from appsettings.json or a future UI settings panel.
/// </summary>
public sealed class FilteringThresholds
{
    // ── Page-Level Thresholds (UI processes) ──────────────────────────────

    /// <summary>
    /// If PageProbability exceeds this → BLOCK the entire page (early exit).
    /// Default 0.85 = 85% confidence that the page is dangerous.
    /// </summary>
    public double PageBlockThreshold { get; set; } = 0.85;

    /// <summary>
    /// If PageProbability drops below this → ALLOW the entire page (early exit).
    /// Default 0.10 = 90% confidence that the page is safe.
    /// </summary>
    public double PageAllowThreshold { get; set; } = 0.10;

    // ── Page-Level Thresholds (Headless processes) ────────────────────────

    /// <summary>
    /// Headless block threshold — stricter (lower) than UI processes.
    /// </summary>
    public double PageBlockThresholdHeadless { get; set; } = 0.70;

    /// <summary>
    /// Headless allow threshold — stricter (higher) than UI processes.
    /// More evidence required to approve background traffic.
    /// </summary>
    public double PageAllowThresholdHeadless { get; set; } = 0.15;

    // ── Object-Level Thresholds ──────────────────────────────────────────

    /// <summary>
    /// If an object's probability exceeds this → mark for surgical removal/blur.
    /// </summary>
    public double ObjectBlockThreshold { get; set; } = 0.80;

    /// <summary>
    /// If an object's probability drops below this → consider safe.
    /// </summary>
    public double ObjectAllowThreshold { get; set; } = 0.15;

    // ── End-of-Funnel Policy ─────────────────────────────────────────────

    /// <summary>
    /// When the pipeline completes all stages but the probability remains
    /// in the uncertainty zone (between AllowThreshold and BlockThreshold),
    /// this policy dictates the final action.
    /// </summary>
    public BorderlinePolicy DefaultBorderlinePolicy { get; set; } = BorderlinePolicy.AllowWithFlag;

    // ── Damping Factor ───────────────────────────────────────────────────

    /// <summary>
    /// Compensates for correlated evidence between stages.
    /// In strict Bayesian theory, evidence sources must be independent.
    /// DNS "porn site" + AI "nude images" are correlated, so naive multiplication
    /// over-estimates confidence. Damping: effectiveLR = LR^dampingFactor.
    /// Range: 0.5 (heavy damping) to 1.0 (no damping). Default 0.85.
    /// </summary>
    public double DampingFactor { get; set; } = 0.85;

    // ── Helper Methods ───────────────────────────────────────────────────

    /// <summary>
    /// Returns the effective block threshold based on headless status.
    /// </summary>
    public double GetPageBlockThreshold(bool isHeadless) =>
        isHeadless ? PageBlockThresholdHeadless : PageBlockThreshold;

    /// <summary>
    /// Returns the effective allow threshold based on headless status.
    /// </summary>
    public double GetPageAllowThreshold(bool isHeadless) =>
        isHeadless ? PageAllowThresholdHeadless : PageAllowThreshold;
}

/// <summary>
/// Determines behavior when the pipeline finishes all stages
/// but the probability remains in the uncertainty zone.
/// </summary>
public enum BorderlinePolicy : byte
{
    /// <summary>
    /// Conservative: if uncertain, block. Prioritizes safety over access.
    /// </summary>
    Block = 0,

    /// <summary>
    /// Default: allow the content but flag it for logging/review.
    /// Enables future learning without disrupting the user experience.
    /// </summary>
    AllowWithFlag = 1,

    /// <summary>
    /// Permissive: if uncertain, allow without flagging.
    /// </summary>
    Allow = 2
}
