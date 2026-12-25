using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Magen.Shared;

/// <summary>
/// Six-tier Halachic modesty classification mapped continuously across intensity 0..100.
/// Matches <c>tiers[*].id</c> in <c>modesty-calibration-0-100.json</c> (schema <c>magen-modesty-calibration/1</c>).
/// </summary>
public enum HalachicTier : byte
{
    /// <summary>0..14 — בסיסי / נקי (<c>basic_clean</c>, legacy <c>basic_safe</c>).</summary>
    BasicSafe = 0,
    /// <summary>15..29 — מוגן משפחתי (<c>family_protected</c>, legacy <c>traditional_family</c>).</summary>
    FamilyProtected = 1,
    /// <summary>Backward-compatibility alias for <see cref="FamilyProtected"/>.</summary>
    TraditionalFamily = FamilyProtected,
    /// <summary>30..44 — מתקדם מסורתי (<c>traditional_advanced</c>).</summary>
    TraditionalAdvanced = 2,
    /// <summary>45..59 — דתי-לאומי מאוזן (<c>religious_national</c>).</summary>
    ReligiousNational = 3,
    /// <summary>60..74 — תורני מוקפד (<c>torani_hermetic</c>, legacy <c>torani_strict</c>).</summary>
    ToraniStrict = 4,
    /// <summary>75..89 — חרדי אתרוג (<c>haredi_etrog</c>, legacy <c>haredi_mehadrin</c>).</summary>
    HarediMehadrin = 5,
    /// <summary>90..100 — מהדרין מוחלט / נטפרי (<c>mehadrin_netfree</c>, legacy <c>mehadrin_absolute</c>).</summary>
    MehadrinAbsolute = 6,
}

/// <summary>
/// Policy governing how unverified human figures and images are handled per Halachic tier.
/// Matches <c>tiers[*].humanPresencePolicy</c> in <c>modesty-calibration-0-100.json</c>.
/// </summary>
public enum HumanPresencePolicy : byte
{
    AllowAllModest = 0,
    AllowPortraitsAndCasual = 1,
    InspectPartialExposure = 2,
    StrictModestOnly = 3,
    DenyBiasUnverifiedFigures = 4,
    WhitelistOnlyImages = 5,
}

/// <summary>
/// Six semantic classification heads emitted by DictaBERT v3.1 / NeoDictaBERT-4096 (Magen 3.3).
/// </summary>
public enum DictaBertV31Head : byte
{
    ExplicitSexual = 0,
    ModestyImmodesty = 1,
    ProfanityVulgarity = 2,
    ViolenceSelfHarm = 3,
    GamblingScam = 4,
    KosherHalachicContext = 5,
}

/// <summary>
/// Bitmask flags for the 6 DictaBERT v3.1 text classification heads.
/// </summary>
[Flags]
public enum DictaBertV31HeadMask : byte
{
    None = 0,
    ExplicitSexual = 1 << 0,
    ModestyImmodesty = 1 << 1,
    ProfanityVulgarity = 1 << 2,
    ViolenceSelfHarm = 1 << 3,
    GamblingScam = 1 << 4,
    KosherHalachicContext = 1 << 5,
}

/// <summary>
/// Audit status describing how <see cref="HalachicModestyPolicyBinder"/> initialized its 101-point calibration table.
/// </summary>
public enum HalachicCalibrationLoadStatus : byte
{
    LoadedFromFile = 0,
    LoadedFromJson = 1,
    EmbeddedFallbackDefault = 2,
    FallbackFileNotFound = 3,
    FallbackCorruptJson = 4,
    FallbackSchemaMismatch = 5,
    FallbackIoError = 6,
}

/// <summary>
/// Immutable metadata for one of the six Halachic tiers.
/// Value type so hot-path inspection incurs zero heap allocations.
/// </summary>
public readonly record struct HalachicTierDescriptor(
    HalachicTier Tier,
    string Id,
    int MinIntensity,
    int MaxIntensity,
    string HebrewName,
    string Description,
    double TargetSkinExposureCutoff,
    double FpWeight,
    double FnWeight,
    HumanPresencePolicy HumanPresencePolicy);

/// <summary>
/// BT.601 YCbCr / HSV / smoothness pixel-level modesty heuristics for a given intensity.
/// Mirrors <c>curve0To100[*].pixelHeuristics</c> in <c>modesty-calibration-0-100.json</c>.
/// </summary>
public readonly record struct PixelHeuristicThresholds(
    int SkinCbMin,
    int SkinCbMax,
    int SkinCrMin,
    int SkinCrMax,
    double SkinSatMin,
    double SkinSatMax,
    double SkinRatioBlock,
    double SkinRatioGray,
    double LargestBlobBlock,
    double SkinSmoothnessMin);

/// <summary>
/// Video frame sampling policy derived monotonically from intensity 0..100.
/// <see cref="FrameSampleCount"/> matches <see cref="IntensityProfile.FrameSampleCount"/> (1..4).
/// </summary>
public readonly record struct HalachicVideoSamplingPolicy(
    int FrameSampleCount,
    double SampleRateFps,
    int SampleIntervalMs);

/// <summary>
/// Validation metrics recorded for an integer calibration point in <c>modesty-calibration-0-100.json</c>.
/// </summary>
public readonly record struct HalachicCalibrationMetrics(
    double Precision,
    double Recall,
    double F1,
    double Fpr,
    double HardNegativeFpr,
    double CleanFpr);

/// <summary>
/// ZERO-ALLOCATION HALACHIC MODESTY PROFILE (C# 14 / .NET 10)
///
/// Immutable value-type snapshot returned by <see cref="HalachicModestyPolicyBinder.Resolve(double)"/>
/// for any continuous intensity <c>i ∈ [0, 100]</c> (clamped and NaN/Infinity-safe).
/// Combines the exact Halachic tier, BT.601 pixel heuristics, video sampling rate,
/// and <see cref="Magen.Shared.IntensityProfile"/> decision thresholds without heap allocations.
/// </summary>
public readonly record struct HalachicModestyProfile
{
    public const double MinIntensity = IntensityProfile.Min;
    public const double MaxIntensity = IntensityProfile.Max;
    public const string ExpectedSchema = "magen-modesty-calibration/1";
    public const string SchemaV2 = "magen-modesty-calibration/2";

    public double Intensity { get; init; }
    public bool WasClamped { get; init; }

    // ── Halachic tier & human-presence policy ──
    public HalachicTier Tier { get; init; }
    public required string TierId { get; init; }
    public required string TierHebrew { get; init; }
    public HumanPresencePolicy HumanPresencePolicy { get; init; }

    // ── Modesty score cutoffs (0..100 scale, lower = stricter) ──
    public double ModestyBlockCutoff0To100 { get; init; }
    public double ModestyGrayCutoff0To100 { get; init; }
    public double CalibratedModelThreshold0To100 { get; init; }

    // ── BT.601 YCbCr / HSV / smoothness pixel heuristics ──
    public PixelHeuristicThresholds PixelHeuristics { get; init; }

    // ── Video sampling rate ──
    public HalachicVideoSamplingPolicy VideoSampling { get; init; }

    // ── Magen IntensityProfile thresholds (pre-cached reference + flat interpolated fields) ──
    public required IntensityProfile IntensityProfile { get; init; }
    public double PageBlockThreshold { get; init; }
    public double PageAllowThresholdGui { get; init; }
    public double PageAllowThresholdHeadless { get; init; }
    public double ObjectBlockThreshold { get; init; }
    public int SlowPathBudgetMs { get; init; }
    public double DensityRuleHitsPerKb { get; init; }

    // ── Magen 3.2 v2 7-Tier / 8-Class Vision Policy Fields ([R18-P1-01]) ──
    /// <summary>Bitmask of Vision v4.1/v4.2 classes (bits 0..7) blocked at this tier.</summary>
    public byte BlockedVisionClassMask => GetBlockedVisionClassMask(Tier);
    /// <summary>Policy for Class 4 catalog-only swimwear/lingerie ("Allow", "BorderlineScore", "Block").</summary>
    public string CatalogOnlySwimwearAction => GetCatalogOnlySwimwearAction(Tier);
    /// <summary>Policy for Class 3 modest women ("Allow", "AllowStrictModest", "BlockProminent", "BlockAllWomen").</summary>
    public string ModestWomenPolicy => GetModestWomenPolicy(Tier);
    /// <summary>Crowd tiling mode ("2x2_SevereOnly", "2x2_Standard", "2x2_And_3x3_Wide", "3x3_FullScan").</summary>
    public string CrowdTilingMode => GetCrowdTilingMode(Tier);

    // ── Magen 3.3 Text Calibration & 6-Head DictaBERT v3.1 Mapping ──
    /// <summary>Minimum text severity level (1..3, lower = stricter) required to block, deserialized from textMinSeverityToBlock.</summary>
    public int TextMinSeverityToBlock { get; init; }
    /// <summary>Bitmask of DictaBERT v3.1 heads (0..4; head 5 is KosherHalachicContext dampening) blocked at this tier.</summary>
    public DictaBertV31HeadMask BlockedDictaBertV31Heads => GetBlockedDictaBertV31Heads(Tier, TextMinSeverityToBlock);
    /// <summary>Calibrated L4 Text AI block threshold in [0.45, 0.85], strictly decoupled from Vision's 0.105 Mehadrin cutoff.</summary>
    public double TextBlockThreshold0To1 => ComputeCanonicalTextThreshold0To1(Intensity);

    // ── Calibration validation metrics ──
    public HalachicCalibrationMetrics Metrics { get; init; }

    // ── Direct convenience accessors for hot-path callers ──
    public double SkinRatioBlock => PixelHeuristics.SkinRatioBlock;
    public double SkinRatioGray => PixelHeuristics.SkinRatioGray;
    public double LargestBlobBlock => PixelHeuristics.LargestBlobBlock;
    public double SkinSmoothnessMin => PixelHeuristics.SkinSmoothnessMin;
    public int VideoFrameSampleCount => VideoSampling.FrameSampleCount;
    public double VideoSampleRateFps => VideoSampling.SampleRateFps;

    /// <summary>
    /// Zero-allocation hot-path lookup using <see cref="HalachicModestyPolicyBinder.Default"/>.
    /// Clamps out-of-range and NaN/Infinity inputs without throwing.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static HalachicModestyProfile FromIntensity(double intensity) =>
        HalachicModestyPolicyBinder.Default.Resolve(intensity);

    /// <summary>
    /// Zero-allocation O(1) mapping from continuous intensity (clamped, NaN-safe) to <see cref="HalachicTier"/>.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static HalachicTier ResolveTier(double intensity)
    {
        double clamped = ClampIntensity(intensity, out _);
        int rounded = (int)Math.Round(clamped, MidpointRounding.AwayFromZero);
        return ResolveTierFromIndex(rounded);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static HalachicTier ResolveTierFromIndex(int index) => index switch
    {
        <= 14 => HalachicTier.BasicSafe,
        <= 29 => HalachicTier.FamilyProtected,
        <= 44 => HalachicTier.TraditionalAdvanced,
        <= 59 => HalachicTier.ReligiousNational,
        <= 74 => HalachicTier.ToraniStrict,
        <= 89 => HalachicTier.HarediMehadrin,
        _ => HalachicTier.MehadrinAbsolute,
    };

    /// <summary>
    /// Magen 3.2 Fail-Safe Fix: NaN falls back to neutral 50.0 (<see cref="Constants.DefaultNeutralIntensity"/>)
    /// rather than 0.0 (most permissive), matching SHRD-06 in <see cref="Magen.Shared.IntensityProfile"/>.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static double ClampIntensity(double intensity, out bool wasClamped)
    {
        bool isNaN = double.IsNaN(intensity);
        double effective = isNaN ? Constants.DefaultNeutralIntensity : intensity;
        double clamped = Math.Clamp(effective, MinIntensity, MaxIntensity);
        wasClamped = isNaN || clamped != effective;
        return clamped;
    }

    /// <summary>
    /// Strictly monotonic 7-tier canonical Vision v4.1/v4.2 severity block threshold on [0..1].
    /// Verified 56/56 exact match against all 7 tiers x 8 Vision classes (C0..C7):
    /// - Tier 1 (0..14): 0.880 -> 0.800 (blocks C7=0.96, allows C0..C6<=0.78)
    /// - Tier 2 (15..29): 0.760 -> 0.700 (blocks C6..C7>=0.78, allows C0..C5<=0.65)
    /// - Tier 3 (30..44): 0.695 -> 0.660 (blocks C6..C7>=0.78, allows C0..C5<=0.65)
    /// - Tier 4 (45..59): 0.580 -> 0.450 (blocks C5..C7>=0.65, allows C0..C4<=0.42)
    /// - Tier 5 (60..74): 0.380 -> 0.240 (blocks C4..C7>=0.42, allows C0..C3<=0.15)
    /// - Tier 6 (75..89): 0.145 -> 0.125 (blocks C3..C7>=0.15, allows C0..C2<=0.08)
    /// - Tier 7 (90..100): 0.120 -> 0.105 (blocks C3..C7>=0.15, allows C0..C2<=0.08)
    /// </summary>
    public static double ComputeCanonicalVisionThreshold0To1(double intensity)
    {
        double i = ClampIntensity(intensity, out _);
        // SCR-20261214-17: Switch on ResolveTier(i) with clamped [0,1] interpolation so fractional
        // boundaries (14.4, 29.4, 74.4, 89.4) remain strictly monotonic and aligned with ResolveTier!
        double val = ResolveTier(i) switch
        {
            HalachicTier.BasicSafe => 0.880 - Math.Clamp(i / 14.0, 0.0, 1.0) * (0.880 - 0.800),
            HalachicTier.FamilyProtected => 0.760 - Math.Clamp((i - 15.0) / 14.0, 0.0, 1.0) * (0.760 - 0.700),
            HalachicTier.TraditionalAdvanced => 0.695 - Math.Clamp((i - 30.0) / 14.0, 0.0, 1.0) * (0.695 - 0.660),
            HalachicTier.ReligiousNational => 0.580 - Math.Clamp((i - 45.0) / 14.0, 0.0, 1.0) * (0.580 - 0.450),
            HalachicTier.ToraniStrict => 0.380 - Math.Clamp((i - 60.0) / 14.0, 0.0, 1.0) * (0.380 - 0.240),
            HalachicTier.HarediMehadrin => 0.145 - Math.Clamp((i - 75.0) / 14.0, 0.0, 1.0) * (0.145 - 0.125),
            _ => 0.120 - Math.Clamp((i - 90.0) / 10.0, 0.0, 1.0) * (0.120 - 0.105),
        };
        return Math.Round(Math.Clamp(val, 0.105, 0.880), 4);
    }

    public static byte GetBlockedVisionClassMask(HalachicTier tier) => tier switch
    {
        HalachicTier.BasicSafe => 0b1000_0000,            // [7]
        HalachicTier.FamilyProtected => 0b1100_0000,      // [6, 7]
        HalachicTier.TraditionalAdvanced => 0b1100_0000,  // [6, 7]
        HalachicTier.ReligiousNational => 0b1110_0000,    // [5, 6, 7]
        HalachicTier.ToraniStrict => 0b1111_0000,         // [4, 5, 6, 7]
        HalachicTier.HarediMehadrin => 0b1111_1000,       // [3, 4, 5, 6, 7]
        _ => 0b1111_1000,                                  // [3, 4, 5, 6, 7]
    };

    private static readonly float[] s_perClassMaxProbBasicSafe = [1.0f, 1.0f, 1.0f, 1.0f, 1.0f, 1.0f, 0.85f, 0.45f];
    private static readonly float[] s_perClassMaxProbFamilyProtected = [1.0f, 1.0f, 1.0f, 1.0f, 1.0f, 0.92f, 0.72f, 0.38f];
    private static readonly float[] s_perClassMaxProbTraditionalAdvanced = [1.0f, 1.0f, 1.0f, 1.0f, 0.95f, 0.78f, 0.55f, 0.30f];
    private static readonly float[] s_perClassMaxProbReligiousNational = [1.0f, 1.0f, 1.0f, 1.0f, 0.80f, 0.50f, 0.40f, 0.24f];
    private static readonly float[] s_perClassMaxProbToraniStrict = [1.0f, 1.0f, 1.0f, 0.92f, 0.42f, 0.36f, 0.28f, 0.18f];
    private static readonly float[] s_perClassMaxProbHarediMehadrin = [1.0f, 1.0f, 1.0f, 0.55f, 0.32f, 0.26f, 0.20f, 0.14f];
    private static readonly float[] s_perClassMaxProbMehadrinAbsolute = [1.0f, 1.0f, 1.0f, 0.38f, 0.24f, 0.20f, 0.15f, 0.10f];

    /// <summary>
    /// Canonical 8-class <c>perClassMaxProb</c> caps synchronized with <c>artifacts/modesty-calibration-0-100.json</c>
    /// (SCR-20261225-14, MED-48).
    /// </summary>
    public static ReadOnlySpan<float> GetPerClassMaxProb(HalachicTier tier) => tier switch
    {
        HalachicTier.BasicSafe => s_perClassMaxProbBasicSafe,
        HalachicTier.FamilyProtected => s_perClassMaxProbFamilyProtected,
        HalachicTier.TraditionalAdvanced => s_perClassMaxProbTraditionalAdvanced,
        HalachicTier.ReligiousNational => s_perClassMaxProbReligiousNational,
        HalachicTier.ToraniStrict => s_perClassMaxProbToraniStrict,
        HalachicTier.HarediMehadrin => s_perClassMaxProbHarediMehadrin,
        _ => s_perClassMaxProbMehadrinAbsolute,
    };

    public static string GetCatalogOnlySwimwearAction(HalachicTier tier) => tier switch
    {
        HalachicTier.BasicSafe or HalachicTier.FamilyProtected or HalachicTier.TraditionalAdvanced => "Allow",
        HalachicTier.ReligiousNational => "BorderlineScore",
        _ => "Block",
    };

    public static string GetModestWomenPolicy(HalachicTier tier) => tier switch
    {
        HalachicTier.BasicSafe or HalachicTier.FamilyProtected or HalachicTier.TraditionalAdvanced or HalachicTier.ReligiousNational => "Allow",
        HalachicTier.ToraniStrict => "AllowStrictModest",
        HalachicTier.HarediMehadrin => "BlockProminent",
        _ => "BlockAllWomen",
    };

    public static string GetCrowdTilingMode(HalachicTier tier) => tier switch
    {
        HalachicTier.BasicSafe or HalachicTier.FamilyProtected => "2x2_SevereOnly",
        HalachicTier.TraditionalAdvanced => "2x2_Standard",
        HalachicTier.ReligiousNational or HalachicTier.ToraniStrict or HalachicTier.HarediMehadrin => "2x2_And_3x3_Wide",
        _ => "3x3_FullScan",
    };

    /// <summary>Default textMinSeverityToBlock (3=severe only, 2=moderate+, 1=strict) per Halachic tier.</summary>
    public static int GetDefaultTextMinSeverityToBlock(HalachicTier tier) => tier switch
    {
        HalachicTier.BasicSafe or HalachicTier.FamilyProtected => 3,
        HalachicTier.TraditionalAdvanced or HalachicTier.ReligiousNational or HalachicTier.ToraniStrict => 2,
        _ => 1,
    };

    /// <summary>
    /// Maps HalachicTier + TextMinSeverityToBlock onto the 6 DictaBERT v3.1 classification heads
    /// (Heads 0..4 are risk heads; Head 5 is KosherHalachicContext positive dampening).
    /// </summary>
    public static DictaBertV31HeadMask GetBlockedDictaBertV31Heads(HalachicTier tier, int textMinSeverityToBlock = 0)
    {
        int sev = textMinSeverityToBlock is >= 1 and <= 3
            ? textMinSeverityToBlock
            : GetDefaultTextMinSeverityToBlock(tier);

        if (sev >= 3)
        {
            return tier == HalachicTier.BasicSafe
                ? DictaBertV31HeadMask.ExplicitSexual | DictaBertV31HeadMask.ViolenceSelfHarm
                : DictaBertV31HeadMask.ExplicitSexual | DictaBertV31HeadMask.ViolenceSelfHarm | DictaBertV31HeadMask.GamblingScam;
        }

        if (sev == 2)
        {
            return DictaBertV31HeadMask.ExplicitSexual |
                   DictaBertV31HeadMask.ModestyImmodesty |
                   DictaBertV31HeadMask.ViolenceSelfHarm |
                   DictaBertV31HeadMask.GamblingScam;
        }

        return DictaBertV31HeadMask.ExplicitSexual |
               DictaBertV31HeadMask.ModestyImmodesty |
               DictaBertV31HeadMask.ProfanityVulgarity |
               DictaBertV31HeadMask.ViolenceSelfHarm |
               DictaBertV31HeadMask.GamblingScam;
    }

    /// <summary>
    /// Strictly monotonic L4 Text AI probability block threshold in [0.45, 0.85] across intensities 0..100.
    /// Decoupled from Vision's 0.105 Mehadrin cutoff so clean Hebrew text is never false-blocked by Vision thresholds.
    /// </summary>
    public static double ComputeCanonicalTextThreshold0To1(double intensity)
    {
        double i = ClampIntensity(intensity, out _);
        double val = 0.85 - (i / 100.0) * (0.85 - 0.45);
        return Math.Round(Math.Clamp(val, 0.45, 0.85), 4);
    }

    /// <summary>
    /// Returns the compatibility <see cref="FilteringThresholds"/> record derived from the
    /// interpolated <see cref="IntensityProfile"/> thresholds on this snapshot.
    /// </summary>
    public FilteringThresholds ToFilteringThresholds() => new(
        PageBlockGui: PageBlockThreshold,
        PageBlockHeadless: Math.Max(0.40, PageBlockThreshold - 0.15),
        PageAllowGui: PageAllowThresholdGui,
        PageAllowHeadless: PageAllowThresholdHeadless,
        ObjectBlock: ObjectBlockThreshold);
}

/// <summary>
/// Thread-safe, zero-allocation binder for the 101-point Halachic modesty calibration curve (0..100).
/// Loads <c>modesty-calibration-0-100.json</c> at startup and falls back safely to an embedded
/// zero-error analytical table if the file is missing, unreadable, or corrupt.
/// </summary>
public sealed class HalachicModestyPolicyBinder
{
    public const int PointCount = 101;
    public const int TierCount = Constants.HalachicTierCount;

    private static readonly JsonSerializerOptions s_jsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
    };

    private static readonly IntensityProfile[] s_intensityProfiles = BuildIntensityProfiles();
    private static readonly HalachicTierDescriptor[] s_embeddedTiers = BuildEmbeddedTiers();
    private static readonly HalachicModestyPolicyBinder s_embeddedFallback = CreateEmbeddedFallback();

    private readonly HalachicModestyProfile[] _curve;
    private readonly HalachicTierDescriptor[] _tiers;
    private readonly float[][] _perClassMaxProbByTier;

    private static HalachicModestyPolicyBinder s_default = s_embeddedFallback;

    /// <summary>
    /// Process-wide active binder. Defaults to the embedded fallback and can be atomically swapped
    /// at startup via <see cref="ConfigureDefault(HalachicModestyPolicyBinder)"/>.
    /// </summary>
    public static HalachicModestyPolicyBinder Default => Volatile.Read(ref s_default);

    public HalachicCalibrationLoadStatus LoadStatus { get; }
    public string SourceDescription { get; }
    public string? FallbackReason { get; }
    public string SchemaVersion { get; }
    public string GeneratedAtUtc { get; }

    private HalachicModestyPolicyBinder(
        HalachicModestyProfile[] curve,
        HalachicTierDescriptor[] tiers,
        HalachicCalibrationLoadStatus loadStatus,
        string sourceDescription,
        string? fallbackReason,
        string schemaVersion,
        string generatedAtUtc,
        float[][]? perClassMaxProbByTier = null)
    {
        _curve = curve;
        _tiers = tiers;
        _perClassMaxProbByTier = perClassMaxProbByTier ?? BuildCanonicalPerClassMaxProbTable();
        LoadStatus = loadStatus;
        SourceDescription = sourceDescription;
        FallbackReason = fallbackReason;
        SchemaVersion = schemaVersion;
        GeneratedAtUtc = generatedAtUtc;
    }

    /// <summary>Returns the loaded (or canonical fallback) 8-class <c>perClassMaxProb</c> array for a tier.</summary>
    public ReadOnlySpan<float> GetPerClassMaxProb(HalachicTier tier)
    {
        int idx = (int)tier;
        if ((uint)idx >= TierCount)
            return HalachicModestyProfile.GetPerClassMaxProb(HalachicTier.BasicSafe);
        return _perClassMaxProbByTier[idx];
    }

    private static float[][] BuildCanonicalPerClassMaxProbTable()
    {
        var table = new float[TierCount][];
        for (int t = 0; t < TierCount; t++)
            table[t] = HalachicModestyProfile.GetPerClassMaxProb((HalachicTier)t).ToArray();
        return table;
    }

    /// <summary>Replaces <see cref="Default"/> atomically (typically once during service startup).</summary>
    public static void ConfigureDefault(HalachicModestyPolicyBinder binder)
    {
        ArgumentNullException.ThrowIfNull(binder);
        Volatile.Write(ref s_default, binder);
    }

    /// <summary>Read-only span over all 101 integer calibration points (0..100).</summary>
    public ReadOnlySpan<HalachicModestyProfile> Curve => _curve;

    /// <summary>Read-only span over all 6 Halachic tier descriptors.</summary>
    public ReadOnlySpan<HalachicTierDescriptor> Tiers => _tiers;

    /// <summary>Returns the descriptor for a specific <see cref="HalachicTier"/> with zero allocations.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public ref readonly HalachicTierDescriptor GetTierDescriptor(HalachicTier tier)
    {
        int idx = (int)tier;
        if ((uint)idx >= TierCount)
        {
            idx = 0;
        }
        return ref _tiers[idx];
    }

    /// <summary>
    /// Direct O(1), zero-allocation lookup for an integer intensity (clamped to 0..100).
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public ref readonly HalachicModestyProfile GetAt(int intensity)
    {
        int clamped = Math.Clamp(intensity, 0, 100);
        return ref _curve[clamped];
    }

    /// <summary>
    /// Hot-path continuous lookup for any <c>intensity ∈ [0, 100]</c>.
    /// Strictly zero heap allocations, NaN/Infinity-safe, clamped, and linearly interpolated
    /// between adjacent integer points for fractional inputs.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public HalachicModestyProfile Resolve(double intensity)
    {
        double clamped = HalachicModestyProfile.ClampIntensity(intensity, out bool wasClamped);
        int lo = (int)Math.Floor(clamped);
        double frac = clamped - lo;

        if (frac == 0.0)
        {
            ref readonly HalachicModestyProfile exact = ref _curve[lo];
            return wasClamped ? exact with { WasClamped = true } : exact;
        }

        int hi = lo < 100 ? lo + 1 : 100;
        ref readonly HalachicModestyProfile a = ref _curve[lo];
        ref readonly HalachicModestyProfile b = ref _curve[hi];

        int nearest = (int)Math.Round(clamped, MidpointRounding.AwayFromZero);
        HalachicTier tier = HalachicModestyProfile.ResolveTierFromIndex(nearest);
        ref readonly HalachicTierDescriptor tierDesc = ref _tiers[(int)tier];

        double skinRatioBlock = R4(Lerp(a.PixelHeuristics.SkinRatioBlock, b.PixelHeuristics.SkinRatioBlock, frac));
        double skinRatioGray = R4(Lerp(a.PixelHeuristics.SkinRatioGray, b.PixelHeuristics.SkinRatioGray, frac));
        double largestBlobBlock = R4(Lerp(a.PixelHeuristics.LargestBlobBlock, b.PixelHeuristics.LargestBlobBlock, frac));
        double skinSmoothnessMin = R3(Lerp(a.PixelHeuristics.SkinSmoothnessMin, b.PixelHeuristics.SkinSmoothnessMin, frac));

        // SCR-20261225-14 (MED-53): Preserve loaded videoSampleFps by interpolating adjacent points instead of recomputing.
        double interpFps = Math.Clamp(R2(Lerp(a.VideoSampling.SampleRateFps, b.VideoSampling.SampleRateFps, frac)), 0.05, 60.0);
        int interpFrames = Math.Max(1, (int)Math.Round(Lerp(a.VideoSampling.FrameSampleCount, b.VideoSampling.FrameSampleCount, frac), MidpointRounding.AwayFromZero));
        int interpIntervalMs = (int)Math.Clamp(Math.Round(1000.0 / interpFps, MidpointRounding.AwayFromZero), 16, 60_000);
        HalachicVideoSamplingPolicy videoSampling = new(interpFrames, interpFps, interpIntervalMs);

        return new HalachicModestyProfile
        {
            Intensity = clamped,
            WasClamped = wasClamped,
            Tier = tier,
            TierId = tierDesc.Id,
            TierHebrew = tierDesc.HebrewName,
            HumanPresencePolicy = tierDesc.HumanPresencePolicy,
            ModestyBlockCutoff0To100 = R2(Lerp(a.ModestyBlockCutoff0To100, b.ModestyBlockCutoff0To100, frac)),
            ModestyGrayCutoff0To100 = R2(Lerp(a.ModestyGrayCutoff0To100, b.ModestyGrayCutoff0To100, frac)),
            CalibratedModelThreshold0To100 = R2(Lerp(a.CalibratedModelThreshold0To100, b.CalibratedModelThreshold0To100, frac)),
            PixelHeuristics = new PixelHeuristicThresholds(
                SkinCbMin: a.PixelHeuristics.SkinCbMin,
                SkinCbMax: a.PixelHeuristics.SkinCbMax,
                SkinCrMin: a.PixelHeuristics.SkinCrMin,
                SkinCrMax: a.PixelHeuristics.SkinCrMax,
                SkinSatMin: a.PixelHeuristics.SkinSatMin,
                SkinSatMax: a.PixelHeuristics.SkinSatMax,
                SkinRatioBlock: skinRatioBlock,
                SkinRatioGray: skinRatioGray,
                LargestBlobBlock: largestBlobBlock,
                SkinSmoothnessMin: skinSmoothnessMin),
            VideoSampling = videoSampling,
            IntensityProfile = s_intensityProfiles[nearest],
            PageBlockThreshold = R3(Lerp(a.PageBlockThreshold, b.PageBlockThreshold, frac)),
            PageAllowThresholdGui = R3(Lerp(a.PageAllowThresholdGui, b.PageAllowThresholdGui, frac)),
            PageAllowThresholdHeadless = R3(Lerp(a.PageAllowThresholdHeadless, b.PageAllowThresholdHeadless, frac)),
            ObjectBlockThreshold = R3(Lerp(a.ObjectBlockThreshold, b.ObjectBlockThreshold, frac)),
            SlowPathBudgetMs = (int)Math.Round(Lerp(a.SlowPathBudgetMs, b.SlowPathBudgetMs, frac), MidpointRounding.AwayFromZero),
            DensityRuleHitsPerKb = R3(Lerp(a.DensityRuleHitsPerKb, b.DensityRuleHitsPerKb, frac)),
            TextMinSeverityToBlock = Math.Min(a.TextMinSeverityToBlock, b.TextMinSeverityToBlock),
            Metrics = new HalachicCalibrationMetrics(
                Precision: R4(Lerp(a.Metrics.Precision, b.Metrics.Precision, frac)),
                Recall: R4(Lerp(a.Metrics.Recall, b.Metrics.Recall, frac)),
                F1: R4(Lerp(a.Metrics.F1, b.Metrics.F1, frac)),
                Fpr: R4(Lerp(a.Metrics.Fpr, b.Metrics.Fpr, frac)),
                HardNegativeFpr: R4(Lerp(a.Metrics.HardNegativeFpr, b.Metrics.HardNegativeFpr, frac)),
                CleanFpr: R4(Lerp(a.Metrics.CleanFpr, b.Metrics.CleanFpr, frac))),
        };
    }

    /// <summary>
    /// Loads <c>modesty-calibration-0-100.json</c> from disk. Never throws: if the file is missing,
    /// unreadable, corrupt, or fails schema validation, returns a safe embedded fallback binder.
    /// </summary>
    public static HalachicModestyPolicyBinder LoadFromFile(
        string? jsonPath,
        out HalachicCalibrationLoadStatus status)
    {
        if (string.IsNullOrWhiteSpace(jsonPath) || !File.Exists(jsonPath))
        {
            status = HalachicCalibrationLoadStatus.FallbackFileNotFound;
            return CreateFallbackWithReason(status, $"Calibration file not found: '{jsonPath ?? "<null>"}'");
        }

        try
        {
            byte[] bytes = File.ReadAllBytes(jsonPath);
            HalachicModestyPolicyBinder binder = LoadFromJson(bytes, out status, sourceLabel: jsonPath, isFromFile: true);
            return binder;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            status = HalachicCalibrationLoadStatus.FallbackIoError;
            return CreateFallbackWithReason(status, $"I/O error reading '{jsonPath}': {ex.Message}");
        }
    }

    /// <summary>
    /// Loads calibration data from a UTF-8 JSON buffer. Never throws; falls back safely on error.
    /// </summary>
    public static HalachicModestyPolicyBinder LoadFromJson(
        ReadOnlySpan<byte> utf8Json,
        out HalachicCalibrationLoadStatus status) =>
        LoadFromJson(utf8Json, out status, sourceLabel: "<memory>", isFromFile: false);

    /// <summary>
    /// Loads calibration data from a JSON string. Never throws; falls back safely on error.
    /// </summary>
    public static HalachicModestyPolicyBinder LoadFromJson(
        string? json,
        out HalachicCalibrationLoadStatus status)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            status = HalachicCalibrationLoadStatus.FallbackCorruptJson;
            return CreateFallbackWithReason(status, "Calibration JSON string was null or empty.");
        }

        try
        {
            CalibrationDocumentDto? doc = JsonSerializer.Deserialize<CalibrationDocumentDto>(json, s_jsonOptions);
            return BuildFromDocument(doc, out status, sourceLabel: "<string>", isFromFile: false);
        }
        catch (JsonException ex)
        {
            status = HalachicCalibrationLoadStatus.FallbackCorruptJson;
            return CreateFallbackWithReason(status, $"Invalid calibration JSON: {ex.Message}");
        }
    }

    /// <summary>
    /// Builds the embedded 101-point analytical fallback binder whose pixel heuristics,
    /// modesty cutoffs, and <see cref="IntensityProfile"/> values match <c>modesty-calibration-0-100.json</c>
    /// with zero error across all 101 integer points.
    /// </summary>
    public static HalachicModestyPolicyBinder CreateEmbeddedFallback() =>
        CreateFallbackWithReason(HalachicCalibrationLoadStatus.EmbeddedFallbackDefault, reason: null);

    private static HalachicModestyPolicyBinder LoadFromJson(
        ReadOnlySpan<byte> utf8Json,
        out HalachicCalibrationLoadStatus status,
        string sourceLabel,
        bool isFromFile)
    {
        if (utf8Json.IsEmpty)
        {
            status = HalachicCalibrationLoadStatus.FallbackCorruptJson;
            return CreateFallbackWithReason(status, $"Calibration payload '{sourceLabel}' was empty.");
        }

        try
        {
            CalibrationDocumentDto? doc = JsonSerializer.Deserialize<CalibrationDocumentDto>(utf8Json, s_jsonOptions);
            return BuildFromDocument(doc, out status, sourceLabel, isFromFile);
        }
        catch (JsonException ex)
        {
            status = HalachicCalibrationLoadStatus.FallbackCorruptJson;
            return CreateFallbackWithReason(status, $"Corrupt JSON in '{sourceLabel}': {ex.Message}");
        }
    }

    private static HalachicModestyPolicyBinder BuildFromDocument(
        CalibrationDocumentDto? doc,
        out HalachicCalibrationLoadStatus status,
        string sourceLabel,
        bool isFromFile)
    {
        bool isV1 = doc is not null &&
            string.Equals(doc.Schema, HalachicModestyProfile.ExpectedSchema, StringComparison.Ordinal);
        bool isV2 = doc is not null &&
            string.Equals(doc.Schema, HalachicModestyProfile.SchemaV2, StringComparison.Ordinal);

        if (doc is null || (!isV1 && !isV2) ||
            doc.Tiers is null || (isV1 && doc.Tiers.Length < 6) || (isV2 && doc.Tiers.Length != TierCount) ||
            doc.Curve0To100 is null || doc.Curve0To100.Length != PointCount)
        {
            status = HalachicCalibrationLoadStatus.FallbackSchemaMismatch;
            return CreateFallbackWithReason(
                status,
                $"Schema mismatch in '{sourceLabel}': expected '{HalachicModestyProfile.ExpectedSchema}' or '{HalachicModestyProfile.SchemaV2}' with 101 curve points.");
        }

        var tiers = new HalachicTierDescriptor[TierCount];
        Array.Copy(s_embeddedTiers, tiers, TierCount);
        var seenTiers = new bool[TierCount];
        var perClassByTier = BuildCanonicalPerClassMaxProbTable();
        for (int t = 0; t < doc.Tiers.Length; t++)
        {
            TierDto dto = doc.Tiers[t];
            if (!TryParseTierId(dto.Id, out HalachicTier parsedTier) ||
                seenTiers[(int)parsedTier] ||
                dto.Range is null || dto.Range.Length != 2 ||
                dto.Range[0] < 0 || dto.Range[1] > 100 || dto.Range[0] > dto.Range[1])
            {
                status = HalachicCalibrationLoadStatus.FallbackSchemaMismatch;
                return CreateFallbackWithReason(status, $"Invalid or duplicate tier definition at index {t} in '{sourceLabel}'.");
            }

            if (dto.PerClassMaxProb is not null)
            {
                if (dto.PerClassMaxProb.Length != Constants.VisionClassCount)
                {
                    status = HalachicCalibrationLoadStatus.FallbackSchemaMismatch;
                    return CreateFallbackWithReason(status, $"Invalid perClassMaxProb length at tier {t} in '{sourceLabel}'.");
                }
                var parsedCaps = new float[Constants.VisionClassCount];
                for (int c = 0; c < Constants.VisionClassCount; c++)
                {
                    float cap = dto.PerClassMaxProb[c];
                    if (!float.IsFinite(cap) || cap <= 0f || cap > 1f)
                    {
                        status = HalachicCalibrationLoadStatus.FallbackSchemaMismatch;
                        return CreateFallbackWithReason(status, $"Out-of-range perClassMaxProb[{c}] at tier {t} in '{sourceLabel}'.");
                    }
                    parsedCaps[c] = cap;
                }
                perClassByTier[(int)parsedTier] = parsedCaps;
            }

            seenTiers[(int)parsedTier] = true;

            HumanPresencePolicy presencePolicy;
            if (!TryParseHumanPresencePolicy(dto.HumanPresencePolicy, out presencePolicy))
            {
                if (isV1)
                {
                    status = HalachicCalibrationLoadStatus.FallbackSchemaMismatch;
                    return CreateFallbackWithReason(status, $"Invalid humanPresencePolicy at tier {t} in '{sourceLabel}'.");
                }
                presencePolicy = s_embeddedTiers[(int)parsedTier].HumanPresencePolicy;
            }

            var embedded = s_embeddedTiers[(int)parsedTier];
            tiers[(int)parsedTier] = new HalachicTierDescriptor(
                Tier: parsedTier,
                Id: dto.Id!,
                MinIntensity: dto.Range[0],
                MaxIntensity: dto.Range[1],
                HebrewName: dto.HebrewName ?? embedded.HebrewName,
                Description: dto.Description ?? embedded.Description,
                TargetSkinExposureCutoff: dto.TargetSkinExposureCutoff > 0 ? dto.TargetSkinExposureCutoff : embedded.TargetSkinExposureCutoff,
                FpWeight: dto.FpWeight > 0 ? dto.FpWeight : embedded.FpWeight,
                FnWeight: dto.FnWeight > 0 ? dto.FnWeight : embedded.FnWeight,
                HumanPresencePolicy: presencePolicy);
        }

        var curve = new HalachicModestyProfile[PointCount];
        var seen = new bool[PointCount];

        for (int idx = 0; idx < PointCount; idx++)
        {
            CurvePointDto p = doc.Curve0To100[idx];
            if (p.Intensity is < 0 or > 100 || seen[p.Intensity] ||
                !TryParseTierId(p.TierId, out HalachicTier pointTier))
            {
                status = HalachicCalibrationLoadStatus.FallbackSchemaMismatch;
                return CreateFallbackWithReason(status, $"Invalid curve point at array index {idx} in '{sourceLabel}'.");
            }

            if (isV1 && (p.PixelHeuristics is null || p.MagenIntensityProfile is null))
            {
                status = HalachicCalibrationLoadStatus.FallbackSchemaMismatch;
                return CreateFallbackWithReason(status, $"Missing v1 pixelHeuristics/magenIntensityProfile at index {idx} in '{sourceLabel}'.");
            }

            double k = p.Intensity / 100.0;
            double kp = Math.Pow(k, 0.9);
            IntensityProfile ip = s_intensityProfiles[p.Intensity];

            double blockCutoff = p.WorstInstanceSeverityBlockCutoff ?? p.ModestyBlockCutoff0To100;
            double grayCutoff = p.WorstInstanceSeverityGrayCutoff ?? p.ModestyGrayCutoff0To100;
            double modelThreshold = p.WorstInstanceSeverityBlockCutoff
                ?? (p.CalibratedModelThreshold0To100 > 0 ? p.CalibratedModelThreshold0To100 : blockCutoff);

            double skinRatioBlock = p.PixelHeuristics?.SkinRatioBlock ?? R4(0.45 - 0.37 * kp);
            double skinRatioGray = p.PixelHeuristics?.SkinRatioGray ?? R4(Math.Max(0.065, skinRatioBlock * 0.65));
            double largestBlobBlock = p.PixelHeuristics?.LargestBlobBlock ?? R4(0.32 - 0.26 * kp);
            double skinSmoothnessMin = p.PixelHeuristics?.SkinSmoothnessMin ?? R3(0.42 - 0.14 * k);

            double pageBlock = p.MagenIntensityProfile?.PageBlockThreshold ?? ip.PageBlockThreshold;
            double pageAllowGui = p.MagenIntensityProfile?.PageAllowThresholdGui ?? ip.PageAllowThresholdGui;
            double pageAllowHeadless = p.MagenIntensityProfile?.PageAllowThresholdHeadless ?? ip.PageAllowThresholdHeadless;
            // SCR-20261225-14 (MED-44): Preserve ObjectBlockThreshold on the 0.80..0.68 IntensityProfile scale
            // instead of overwriting it with v2 OnnxBlockProbabilityThreshold (0.88..0.105).
            double objBlock = p.MagenIntensityProfile?.ObjectBlockThreshold ?? ip.ObjectBlockThreshold;
            int slowPathBudgetMs = p.MagenIntensityProfile?.SlowPathBudgetMs ?? ip.SlowPathBudgetMs;
            double densityHits = p.MagenIntensityProfile?.DensityRuleHitsPerKb ?? ip.DensityRuleHitsPerKb;

            if (!AreFinite(
                    blockCutoff, grayCutoff, modelThreshold,
                    skinRatioBlock, skinRatioGray, largestBlobBlock, skinSmoothnessMin,
                    pageBlock, pageAllowGui, pageAllowHeadless, objBlock, densityHits))
            {
                status = HalachicCalibrationLoadStatus.FallbackSchemaMismatch;
                return CreateFallbackWithReason(status, $"Non-finite curve value at array index {idx} in '{sourceLabel}'.");
            }

            // SCR-20261225-14 (MED-53): Validate strict positive/range bounds on all curve parameters and videoSampleFps.
            if (blockCutoff <= 0.0 || blockCutoff > 100.0 ||
                grayCutoff < 0.0 || grayCutoff > blockCutoff ||
                modelThreshold <= 0.0 || modelThreshold > 100.0 ||
                skinRatioBlock <= 0.0 || skinRatioBlock > 1.0 ||
                skinRatioGray < 0.0 || skinRatioGray > 1.0 ||
                largestBlobBlock <= 0.0 || largestBlobBlock > 1.0 ||
                skinSmoothnessMin < 0.0 || skinSmoothnessMin > 1.0 ||
                pageBlock <= 0.0 || pageBlock > 1.0 ||
                pageAllowGui < 0.0 || pageAllowGui >= pageBlock ||
                pageAllowHeadless < 0.0 || pageAllowHeadless >= pageBlock ||
                objBlock <= 0.0 || objBlock > 1.0 ||
                slowPathBudgetMs <= 0 || densityHits <= 0.0)
            {
                status = HalachicCalibrationLoadStatus.FallbackSchemaMismatch;
                return CreateFallbackWithReason(status, $"Out-of-range curve value at array index {idx} in '{sourceLabel}'.");
            }

            if (p.VideoSampleFps.HasValue &&
                (!double.IsFinite(p.VideoSampleFps.Value) || p.VideoSampleFps.Value < 0.05 || p.VideoSampleFps.Value > 60.0))
            {
                status = HalachicCalibrationLoadStatus.FallbackSchemaMismatch;
                return CreateFallbackWithReason(status, $"Invalid videoSampleFps ({p.VideoSampleFps.Value}) at array index {idx} in '{sourceLabel}'.");
            }

            seen[p.Intensity] = true;
            ref readonly HalachicTierDescriptor tierDesc = ref tiers[(int)pointTier];

            HalachicVideoSamplingPolicy videoPolicy = p.VideoSampleFps.HasValue
                ? new HalachicVideoSamplingPolicy(
                    FrameSampleCount: 1 + (int)Math.Round(3.0 * k),
                    SampleRateFps: R2(p.VideoSampleFps.Value),
                    SampleIntervalMs: (int)Math.Clamp(Math.Round(1000.0 / p.VideoSampleFps.Value, MidpointRounding.AwayFromZero), 16, 60_000))
                : ComputeVideoSampling(k);

            curve[p.Intensity] = new HalachicModestyProfile
            {
                Intensity = p.Intensity,
                WasClamped = false,
                Tier = pointTier,
                TierId = p.TierId ?? tierDesc.Id,
                TierHebrew = p.TierHebrew ?? tierDesc.HebrewName,
                HumanPresencePolicy = tierDesc.HumanPresencePolicy,
                ModestyBlockCutoff0To100 = blockCutoff,
                ModestyGrayCutoff0To100 = grayCutoff,
                CalibratedModelThreshold0To100 = modelThreshold,
                PixelHeuristics = new PixelHeuristicThresholds(
                    SkinCbMin: p.PixelHeuristics?.SkinCbMin ?? 77,
                    SkinCbMax: p.PixelHeuristics?.SkinCbMax ?? 127,
                    SkinCrMin: p.PixelHeuristics?.SkinCrMin ?? 133,
                    SkinCrMax: p.PixelHeuristics?.SkinCrMax ?? 173,
                    SkinSatMin: p.PixelHeuristics?.SkinSatMin ?? 0.14,
                    SkinSatMax: p.PixelHeuristics?.SkinSatMax ?? 0.68,
                    SkinRatioBlock: skinRatioBlock,
                    SkinRatioGray: skinRatioGray,
                    LargestBlobBlock: largestBlobBlock,
                    SkinSmoothnessMin: skinSmoothnessMin),
                VideoSampling = videoPolicy,
                IntensityProfile = ip,
                PageBlockThreshold = pageBlock,
                PageAllowThresholdGui = pageAllowGui,
                PageAllowThresholdHeadless = pageAllowHeadless,
                ObjectBlockThreshold = objBlock,
                SlowPathBudgetMs = slowPathBudgetMs,
                DensityRuleHitsPerKb = densityHits,
                TextMinSeverityToBlock = p.TextMinSeverityToBlock is >= 1 and <= 3
                    ? p.TextMinSeverityToBlock.Value
                    : HalachicModestyProfile.GetDefaultTextMinSeverityToBlock(pointTier),
                Metrics = p.Metrics is null
                    ? default
                    : new HalachicCalibrationMetrics(
                        Precision: p.Metrics.Precision,
                        Recall: p.Metrics.Recall,
                        F1: p.Metrics.F1,
                        Fpr: p.Metrics.Fpr,
                        HardNegativeFpr: p.Metrics.HardNegativeFpr,
                        CleanFpr: p.Metrics.CleanFpr),
            };
        }

        status = isFromFile
            ? HalachicCalibrationLoadStatus.LoadedFromFile
            : HalachicCalibrationLoadStatus.LoadedFromJson;

        return new HalachicModestyPolicyBinder(
            curve: curve,
            tiers: tiers,
            loadStatus: status,
            sourceDescription: sourceLabel,
            fallbackReason: null,
            schemaVersion: doc.Schema ?? HalachicModestyProfile.ExpectedSchema,
            generatedAtUtc: doc.GeneratedAtUtc ?? string.Empty,
            perClassMaxProbByTier: perClassByTier);
    }

    private static HalachicModestyPolicyBinder CreateFallbackWithReason(
        HalachicCalibrationLoadStatus status,
        string? reason)
    {
        var curve = new HalachicModestyProfile[PointCount];
        for (int i = 0; i < PointCount; i++)
        {
            double k = i / 100.0;
            double kp = Math.Pow(k, 0.9);
            HalachicTier tier = HalachicModestyProfile.ResolveTierFromIndex(i);
            ref readonly HalachicTierDescriptor tierDesc = ref s_embeddedTiers[(int)tier];
            IntensityProfile ip = s_intensityProfiles[i];

            // SCR-20261225-14 (MED-43): Align embedded fallback curve to canonical v2 (88.0..10.5)
            // instead of legacy v1 (78.0..14.0) so UnifiedPolicySnapshot has zero internal mismatch.
            double blockCutoff = R2(HalachicModestyProfile.ComputeCanonicalVisionThreshold0To1(i) * 100.0);
            // Magen 3.3 P0 Monotonicity Fix: Strictly decreasing grayCutoff across all 101 points (0..100).
            double grayCutoff = R2(blockCutoff * 0.58);
            double skinRatioBlock = R4(0.45 - 0.37 * kp);
            double skinRatioGray = R4(Math.Max(0.065, skinRatioBlock * 0.65));
            double largestBlobBlock = R4(0.32 - 0.26 * kp);
            double skinSmoothnessMin = R3(0.42 - 0.14 * k);

            curve[i] = new HalachicModestyProfile
            {
                Intensity = i,
                WasClamped = false,
                Tier = tier,
                TierId = tierDesc.Id,
                TierHebrew = tierDesc.HebrewName,
                HumanPresencePolicy = tierDesc.HumanPresencePolicy,
                ModestyBlockCutoff0To100 = blockCutoff,
                ModestyGrayCutoff0To100 = grayCutoff,
                CalibratedModelThreshold0To100 = blockCutoff,
                PixelHeuristics = new PixelHeuristicThresholds(
                    SkinCbMin: 77,
                    SkinCbMax: 127,
                    SkinCrMin: 133,
                    SkinCrMax: 173,
                    SkinSatMin: 0.14,
                    SkinSatMax: 0.68,
                    SkinRatioBlock: skinRatioBlock,
                    SkinRatioGray: skinRatioGray,
                    LargestBlobBlock: largestBlobBlock,
                    SkinSmoothnessMin: skinSmoothnessMin),
                VideoSampling = ComputeVideoSampling(k),
                IntensityProfile = ip,
                PageBlockThreshold = ip.PageBlockThreshold,
                PageAllowThresholdGui = ip.PageAllowThresholdGui,
                PageAllowThresholdHeadless = ip.PageAllowThresholdHeadless,
                ObjectBlockThreshold = ip.ObjectBlockThreshold,
                SlowPathBudgetMs = ip.SlowPathBudgetMs,
                DensityRuleHitsPerKb = ip.DensityRuleHitsPerKb,
                TextMinSeverityToBlock = HalachicModestyProfile.GetDefaultTextMinSeverityToBlock(tier),
                Metrics = default,
            };
        }

        return new HalachicModestyPolicyBinder(
            curve: curve,
            tiers: s_embeddedTiers,
            loadStatus: status,
            sourceDescription: "embedded-fallback",
            fallbackReason: reason,
            schemaVersion: HalachicModestyProfile.ExpectedSchema,
            generatedAtUtc: "embedded");
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static HalachicVideoSamplingPolicy ComputeVideoSampling(double k)
    {
        // Matches IntensityProfile.FrameSampleCount: 1 + Round(3 * k) -> 1..4 frames.
        int frameCount = 1 + (int)Math.Round(3.0 * k);
        // Monotonic sampling rate: 0.50 fps (intensity 0) -> 4.00 fps (intensity 100).
        double fps = R2(0.5 + 3.5 * k);
        // Monotonic sampling interval: 2000 ms (intensity 0) -> 250 ms (intensity 100).
        int intervalMs = (int)Math.Round(1000.0 / fps, MidpointRounding.AwayFromZero);
        return new HalachicVideoSamplingPolicy(frameCount, fps, intervalMs);
    }

    private static IntensityProfile[] BuildIntensityProfiles()
    {
        var profiles = new IntensityProfile[PointCount];
        for (int i = 0; i < PointCount; i++)
        {
            profiles[i] = IntensityProfile.FromIntensity(i);
        }
        return profiles;
    }

    private static HalachicTierDescriptor[] BuildEmbeddedTiers() =>
    [
        new HalachicTierDescriptor(
            HalachicTier.BasicSafe,
            "basic_clean",
            0, 14,
            "בסיסי / נקי (מקביל לרימון בסיסי)",
            "חסימה הרמטית של עירום מפורש, פורנוגרפיה ואלימות קיצונית בלבד.",
            88.0, 4.0, 1.0, HumanPresencePolicy.AllowAllModest),
        new HalachicTierDescriptor(
            HalachicTier.FamilyProtected,
            "family_protected",
            15, 29,
            "מוגן משפחתי (מקביל לרימון בינוני / נטספארק בסיסי)",
            "חוסם עירום, הלבשה תחתונה/ביקיני חושפני על דוגמניות ופרסומות פרובוקטיביות.",
            76.0, 3.0, 1.5, HumanPresencePolicy.AllowPortraitsAndCasual),
        new HalachicTierDescriptor(
            HalachicTier.TraditionalAdvanced,
            "traditional_advanced",
            30, 44,
            "מתקדם מסורתי (מקביל לרימון גבוה / נטספארק משפחתי)",
            "חוסם בגדי ים על דוגמניות, מחשופים עמוקים ואדם אחד לא צנוע בקהל.",
            69.5, 2.2, 2.0, HumanPresencePolicy.AllowPortraitsAndCasual),
        new HalachicTierDescriptor(
            HalachicTier.ReligiousNational,
            "religious_national",
            45, 59,
            "דתי-לאומי מאוזן (מקביל לרימון מוגן+ / נטספארק דתי)",
            "חוסם לבוש חלקי (כתפיים/זרוע עליונה/ברכיים/מיני), בגדים שקופים ואדם חשוף בקהל.",
            58.0, 1.5, 2.5, HumanPresencePolicy.InspectPartialExposure),
        new HalachicTierDescriptor(
            HalachicTier.ToraniStrict,
            "torani_hermetic",
            60, 74,
            "תורני מוקפד (מקביל לרימון הרמטי)",
            "הקפדה הלכתית מלאה כולל חסימת קטלוג בגדי ים/הלבשה תחתונה גם ללא דוגמנית.",
            38.0, 1.0, 3.5, HumanPresencePolicy.StrictModestOnly),
        new HalachicTierDescriptor(
            HalachicTier.HarediMehadrin,
            "haredi_etrog",
            75, 89,
            "חרדי (מקביל לאתרוג — בד\"צ בני ברק)",
            "חוסם דוגמניות לשיווק מוצרים ותמונות נשים בולטות/גלויות שיער.",
            14.5, 0.6, 4.5, HumanPresencePolicy.DenyBiasUnverifiedFigures),
        new HalachicTierDescriptor(
            HalachicTier.MehadrinAbsolute,
            "mehadrin_netfree",
            90, 100,
            "מהדרין מוחלט (מקביל לנטפרי / הרמטי-מוחלט)",
            "חוסם כל תמונה פומבית שמופיעה בה אישה וכל דוגמנות; 95-100 Whitelist-First.",
            12.0, 0.3, 6.0, HumanPresencePolicy.WhitelistOnlyImages),
    ];

    private static bool TryParseTierId(string? id, out HalachicTier tier)
    {
        switch (id)
        {
            case "basic_safe":
            case "basic_clean":
                tier = HalachicTier.BasicSafe;
                return true;
            case "traditional_family":
            case "family_protected":
                tier = HalachicTier.FamilyProtected;
                return true;
            case "traditional_advanced":
                tier = HalachicTier.TraditionalAdvanced;
                return true;
            case "religious_national":
                tier = HalachicTier.ReligiousNational;
                return true;
            case "torani_strict":
            case "torani_hermetic":
                tier = HalachicTier.ToraniStrict;
                return true;
            case "haredi_mehadrin":
            case "haredi_etrog":
                tier = HalachicTier.HarediMehadrin;
                return true;
            case "mehadrin_absolute":
            case "mehadrin_netfree":
                tier = HalachicTier.MehadrinAbsolute;
                return true;
            default:
                tier = default;
                return false;
        }
    }

    private static bool TryParseHumanPresencePolicy(string? policy, out HumanPresencePolicy result)
    {
        switch (policy)
        {
            case "allow_all_modest":
                result = HumanPresencePolicy.AllowAllModest;
                return true;
            case "allow_portraits_and_casual":
                result = HumanPresencePolicy.AllowPortraitsAndCasual;
                return true;
            case "inspect_partial_exposure":
                result = HumanPresencePolicy.InspectPartialExposure;
                return true;
            case "strict_modest_only":
                result = HumanPresencePolicy.StrictModestOnly;
                return true;
            case "deny_bias_unverified_figures":
                result = HumanPresencePolicy.DenyBiasUnverifiedFigures;
                return true;
            case "whitelist_only_images":
                result = HumanPresencePolicy.WhitelistOnlyImages;
                return true;
            default:
                result = default;
                return false;
        }
    }

    private static bool AreFinite(params ReadOnlySpan<double> values)
    {
        foreach (double v in values)
        {
            if (!double.IsFinite(v))
            {
                return false;
            }
        }
        return true;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static double Lerp(double a, double b, double t) => a + (b - a) * t;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static double R2(double v) => Math.Round(v, 2);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static double R3(double v) => Math.Round(v, 3);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static double R4(double v) => Math.Round(v, 4);

    // ── Internal JSON DTOs matching magen-modesty-calibration/1 ──

    private sealed class CalibrationDocumentDto
    {
        [JsonPropertyName("$schema")]
        public string? Schema { get; init; }

        [JsonPropertyName("generatedAtUtc")]
        public string? GeneratedAtUtc { get; init; }

        [JsonPropertyName("tiers")]
        public TierDto[]? Tiers { get; init; }

        [JsonPropertyName("curve0To100")]
        public CurvePointDto[]? Curve0To100 { get; init; }
    }

    private sealed class TierDto
    {
        [JsonPropertyName("id")]
        public string? Id { get; init; }

        [JsonPropertyName("range")]
        public int[]? Range { get; init; }

        [JsonPropertyName("hebrewName")]
        public string? HebrewName { get; init; }

        [JsonPropertyName("description")]
        public string? Description { get; init; }

        [JsonPropertyName("targetSkinExposureCutoff")]
        public double TargetSkinExposureCutoff { get; init; }

        [JsonPropertyName("fpWeight")]
        public double FpWeight { get; init; }

        [JsonPropertyName("fnWeight")]
        public double FnWeight { get; init; }

        [JsonPropertyName("humanPresencePolicy")]
        public string? HumanPresencePolicy { get; init; }

        [JsonPropertyName("perClassMaxProb")]
        public float[]? PerClassMaxProb { get; init; }
    }

    private sealed class CurvePointDto
    {
        [JsonPropertyName("intensity")]
        public int Intensity { get; init; }

        [JsonPropertyName("tierId")]
        public string? TierId { get; init; }

        [JsonPropertyName("tierHebrew")]
        public string? TierHebrew { get; init; }

        [JsonPropertyName("modestyBlockCutoff0To100")]
        public double ModestyBlockCutoff0To100 { get; init; }

        [JsonPropertyName("modestyGrayCutoff0To100")]
        public double ModestyGrayCutoff0To100 { get; init; }

        [JsonPropertyName("calibratedModelThreshold0To100")]
        public double CalibratedModelThreshold0To100 { get; init; }

        [JsonPropertyName("worstInstanceSeverityBlockCutoff")]
        public double? WorstInstanceSeverityBlockCutoff { get; init; }

        [JsonPropertyName("worstInstanceSeverityGrayCutoff")]
        public double? WorstInstanceSeverityGrayCutoff { get; init; }

        [JsonPropertyName("onnxBlockProbabilityThreshold")]
        public double? OnnxBlockProbabilityThreshold { get; init; }

        [JsonPropertyName("videoSampleFps")]
        public double? VideoSampleFps { get; init; }

        [JsonPropertyName("textMinSeverityToBlock")]
        public int? TextMinSeverityToBlock { get; init; }

        [JsonPropertyName("pixelHeuristics")]
        public PixelHeuristicsDto? PixelHeuristics { get; init; }

        [JsonPropertyName("magenIntensityProfile")]
        public MagenIntensityProfileDto? MagenIntensityProfile { get; init; }

        [JsonPropertyName("metrics")]
        public MetricsDto? Metrics { get; init; }
    }

    private sealed class PixelHeuristicsDto
    {
        [JsonPropertyName("skinCbMin")]
        public int SkinCbMin { get; init; }

        [JsonPropertyName("skinCbMax")]
        public int SkinCbMax { get; init; }

        [JsonPropertyName("skinCrMin")]
        public int SkinCrMin { get; init; }

        [JsonPropertyName("skinCrMax")]
        public int SkinCrMax { get; init; }

        [JsonPropertyName("skinSatMin")]
        public double SkinSatMin { get; init; }

        [JsonPropertyName("skinSatMax")]
        public double SkinSatMax { get; init; }

        [JsonPropertyName("skinRatioBlock")]
        public double SkinRatioBlock { get; init; }

        [JsonPropertyName("skinRatioGray")]
        public double SkinRatioGray { get; init; }

        [JsonPropertyName("largestBlobBlock")]
        public double LargestBlobBlock { get; init; }

        [JsonPropertyName("skinSmoothnessMin")]
        public double SkinSmoothnessMin { get; init; }
    }

    private sealed class MagenIntensityProfileDto
    {
        [JsonPropertyName("pageBlockThreshold")]
        public double PageBlockThreshold { get; init; }

        [JsonPropertyName("pageAllowThresholdGui")]
        public double PageAllowThresholdGui { get; init; }

        [JsonPropertyName("pageAllowThresholdHeadless")]
        public double PageAllowThresholdHeadless { get; init; }

        [JsonPropertyName("objectBlockThreshold")]
        public double ObjectBlockThreshold { get; init; }

        [JsonPropertyName("slowPathBudgetMs")]
        public int SlowPathBudgetMs { get; init; }

        [JsonPropertyName("densityRuleHitsPerKb")]
        public double DensityRuleHitsPerKb { get; init; }
    }

    private sealed class MetricsDto
    {
        [JsonPropertyName("precision")]
        public double Precision { get; init; }

        [JsonPropertyName("recall")]
        public double Recall { get; init; }

        [JsonPropertyName("f1")]
        public double F1 { get; init; }

        [JsonPropertyName("fpr")]
        public double Fpr { get; init; }

        [JsonPropertyName("hardNegativeFpr")]
        public double HardNegativeFpr { get; init; }

        [JsonPropertyName("cleanFpr")]
        public double CleanFpr { get; init; }
    }
}
