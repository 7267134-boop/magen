namespace Magen.Inspection.Pipeline.Hil;

/// <summary>
/// Centralised tuning parameters for every HIL sub-analyser.
/// Loaded from appsettings.json ("Hil" section) and injectable via IOptions.
///
/// All thresholds carry sensible demo-defaults; production values are
/// expected to be supplied externally and may change without recompilation.
/// </summary>
internal sealed class HilConfiguration
{
    // ── Text / Aho-Corasick ───────────────────────────────────────────────

    /// <summary>
    /// Likelihood Ratio assigned to a DOM text-node when the Aho-Corasick
    /// matcher finds at least one blacklisted pattern inside it.
    /// Higher = stronger evidence toward danger.
    /// </summary>
    public double AcMatchLikelihoodRatio { get; set; } = 8.0;

    // ── Text / Naive Bayes ────────────────────────────────────────────────

    /// <summary>
    /// Fixed-point scale factor used during quantisation.
    /// logP is multiplied by this constant before rounding to int32.
    /// Must match the value used when the model data file was generated.
    /// </summary>
    public int NbcQuantisationScale { get; set; } = 1_000;

    /// <summary>
    /// Probability floor below which the NBC result is considered neutral
    /// (i.e. the text block is "safe enough" to not contribute evidence).
    /// </summary>
    public double NbcNeutralFloor { get; set; } = 0.30;

    // ── Text / Evidence Dampening ─────────────────────────────────────────

    /// <summary>
    /// Exponent applied to compound AC Likelihood Ratio when propagating
    /// it to the page-level LR.  Lower = more dampening.  Default 0.5 (√).
    /// </summary>
    public double AcToPageDampeningExponent { get; set; } = 0.5;

    /// <summary>
    /// Exponent applied to NBC Likelihood Ratio when propagating it to the
    /// page-level LR.  Lower = more dampening.  Default 0.3.
    /// </summary>
    public double NbcToPageDampeningExponent { get; set; } = 0.3;

    /// <summary>
    /// Maximum number of AC pattern matches within a single node that
    /// compound the LR.  Beyond this, additional matches do not increase
    /// the evidence further (prevents runaway from noisy nodes).
    /// </summary>
    public int AcMaxCompoundMatches { get; set; } = 3;

    // ── Image / Skin Detection ────────────────────────────────────────────

    /// <summary>Minimum Cb value in YCbCr space for skin classification.</summary>
    public int SkinCbMin { get; set; } = 77;
    /// <summary>Maximum Cb value in YCbCr space for skin classification.</summary>
    public int SkinCbMax { get; set; } = 127;
    /// <summary>Minimum Cr value in YCbCr space for skin classification.</summary>
    public int SkinCrMin { get; set; } = 133;
    /// <summary>Maximum Cr value in YCbCr space for skin classification.</summary>
    public int SkinCrMax { get; set; } = 173;

    /// <summary>Lower hue angle (degrees) for HSV skin detection.</summary>
    public double SkinHueMinLow { get; set; } = 0.0;
    /// <summary>Upper hue angle of the low band (degrees).</summary>
    public double SkinHueMaxLow { get; set; } = 25.0;
    /// <summary>Lower hue angle of the high band (degrees).</summary>
    public double SkinHueMinHigh { get; set; } = 335.0;
    /// <summary>Upper hue angle of the high band (degrees).</summary>
    public double SkinHueMaxHigh { get; set; } = 360.0;
    /// <summary>Minimum saturation (0-1) for HSV skin detection.</summary>
    public double SkinSatMin { get; set; } = 0.20;
    /// <summary>Maximum saturation (0-1) for HSV skin detection.</summary>
    public double SkinSatMax { get; set; } = 0.60;

    /// <summary>
    /// Skin pixel density above which an image is considered suspicious.
    /// </summary>
    public double SkinDensityThreshold { get; set; } = 0.40;

    // ── Image / Perceptual Hash ───────────────────────────────────────────

    /// <summary>
    /// Maximum Hamming distance (inclusive) between two pHashes for them
    /// to be considered a match against the blacklist.
    /// </summary>
    public int PHashHammingThreshold { get; set; } = 5;

    // ── Link / Bloom Filter ───────────────────────────────────────────────

    /// <summary>Target false-positive rate of the Bloom filter.</summary>
    public double BloomFalsePositiveRate { get; set; } = 0.01;

    /// <summary>Number of independent hash functions (k).</summary>
    public int BloomHashCount { get; set; } = 7;

    /// <summary>Size of the bit-array in bits.</summary>
    public int BloomBitCount { get; set; } = 10_000_000; // ~1.2 MB

    // ── Link / DOM Weighting ──────────────────────────────────────────────

    /// <summary>Weight multiplier for links inside &lt;nav&gt; elements.</summary>
    public double LinkWeightNav { get; set; } = 2.0;
    /// <summary>Weight multiplier for links inside &lt;main&gt; / general body.</summary>
    public double LinkWeightMain { get; set; } = 1.0;
    /// <summary>Weight multiplier for links inside &lt;footer&gt; elements.</summary>
    public double LinkWeightFooter { get; set; } = 0.3;

    // ── Video ─────────────────────────────────────────────────────────────

    /// <summary>Target analysis frame-rate (frames per second) after sub-sampling.</summary>
    public int VideoTargetFps { get; set; } = 3;

    /// <summary>
    /// SAD threshold (τ_diff). Frames whose sum-of-absolute-differences
    /// from the previous keyframe fall below this value are discarded.
    /// Normalised to 0-255 per pixel.
    /// </summary>
    public double VideoSadThreshold { get; set; } = 10.0;

    /// <summary>
    /// Shannon entropy threshold. Frames with entropy below this value
    /// (e.g. solid-colour transitions) are discarded as uninformative.
    /// </summary>
    public double VideoEntropyThreshold { get; set; } = 1.5;

    /// <summary>
    /// Length of the temporal sliding window (in seconds) for
    /// aggregating skin-density scores across keyframes.
    /// </summary>
    public double VideoWindowSeconds { get; set; } = 5.0;

    // ── Aggregation ───────────────────────────────────────────────────────

    /// <summary>
    /// Minimum probability score for an element to be considered "flagged"
    /// and included in per-object UVDM output. Below this → safe.
    /// </summary>
    public double AggregationFlagFloor { get; set; } = 0.10;
}
