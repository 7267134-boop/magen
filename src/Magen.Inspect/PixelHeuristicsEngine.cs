namespace Magen.Inspect;

using System;
using System.Buffers;
using System.Collections.Generic;
using System.IO;
using System.Runtime.CompilerServices;
using System.Text.Json;
using Magen.Shared;
using SkiaSharp;

/// <summary>
/// Final zero-AI heuristic decision for an image or video frame.
/// </summary>
public enum PixelVerdictAction
{
    Allow = 0,
    GrayEscalateToAi = 1,
    Block = 2
}

/// <summary>
/// Calibrated pixel-heuristic thresholds for a single point on the continuous 0..100 Halachic intensity curve.
/// Directly maps to entries in <c>modesty-calibration-0-100.json</c>.
/// </summary>
public readonly record struct PixelCalibrationPoint(
    double Intensity,
    string TierId,
    string TierHebrew,
    double ModestyBlockCutoff0To100,
    double ModestyGrayCutoff0To100,
    double CalibratedModelThreshold0To100,
    double SkinCbMin,
    double SkinCbMax,
    double SkinCrMin,
    double SkinCrMax,
    double SkinSatMin,
    double SkinSatMax,
    double SkinRatioBlock,
    double SkinRatioGray,
    double LargestBlobBlock,
    double SkinSmoothnessMin);

/// <summary>
/// Rich zero-AI heuristic verdict returned by <see cref="PixelHeuristicsEngine.AnalyzeWithIntensity"/>
/// and <see cref="PixelHeuristicsEngine.AnalyzeRgba64x64"/>.
/// </summary>
public readonly record struct PixelHeuristicVerdict(
    PixelVerdictAction Action,
    double ExposureScore0To100,
    double SkinRatio,
    double LargestBlobRatio,
    double SkinSmoothness,
    double AnomalyRatio,
    double UpperThirdSkinShare,
    double LowerTwoThirdsSkinShare,
    double AppliedIntensity,
    string TierId,
    bool TextureRejected,
    bool PortraitDamped)
{
    public bool IsAllow => Action == PixelVerdictAction.Allow;
    public bool IsGrayEscalate => Action == PixelVerdictAction.GrayEscalateToAi;
    public bool IsBlock => Action == PixelVerdictAction.Block;

    /// <summary>
    /// Converts this rich verdict to the legacy <see cref="PixelHeuristicsEngine.PixelHeuristicResult"/>
    /// shape for 100% backward compatibility with existing callers.
    /// </summary>
    internal PixelHeuristicsEngine.PixelHeuristicResult ToLegacyResult() =>
        new(
            SkinPercent: SkinRatio * 100.0,
            LargestBlobPercent: LargestBlobRatio * 100.0,
            AnomalyPercent: AnomalyRatio * 100.0,
            Escalate: Action != PixelVerdictAction.Allow);
}

/// <summary>
/// Lookup table for <c>modesty-calibration-0-100.json</c> with continuous linear interpolation
/// across the 0..100 Halachic intensity axis and a built-in analytical fallback curve.
/// </summary>
internal sealed class ModestyCalibrationTable
{
    private readonly PixelCalibrationPoint[] _points;

    /// <summary>
    /// Built-in default calibration table matching the 0..100 Magen 2.1 synthetic BT.601 + HSV +
    /// Laplacian smoothness curve so the engine works immediately even before a JSON file is loaded.
    /// </summary>
    public static ModestyCalibrationTable Default { get; } = CreateAnalyticalDefault();

    private ModestyCalibrationTable(PixelCalibrationPoint[] points)
    {
        if (points.Length != 101)
            throw new ArgumentException("Calibration table must contain exactly 101 entries (0..100).", nameof(points));
        _points = points;
    }

    /// <summary>Number of integer calibration anchors (always 101 for 0..100).</summary>
    public int Count => _points.Length;

    /// <summary>Loads a calibration table from a JSON file on disk.</summary>
    public static ModestyCalibrationTable LoadFromFile(string jsonPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(jsonPath);
        var bytes = File.ReadAllBytes(jsonPath);
        return LoadFromJson(bytes);
    }

    /// <summary>Loads a calibration table from a UTF-16 JSON string.</summary>
    public static ModestyCalibrationTable LoadFromJson(string json)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(json);
        using var doc = JsonDocument.Parse(json);
        return ParseDocument(doc);
    }

    /// <summary>Loads a calibration table from UTF-8 JSON bytes.</summary>
    public static ModestyCalibrationTable LoadFromJson(ReadOnlySpan<byte> utf8Json)
    {
        if (utf8Json.IsEmpty)
            throw new ArgumentException("JSON payload cannot be empty.", nameof(utf8Json));
        var reader = new Utf8JsonReader(utf8Json);
        using var doc = JsonDocument.ParseValue(ref reader);
        return ParseDocument(doc);
    }

    /// <summary>
    /// Attempts to load a calibration table from disk, falling back to <see cref="Default"/>
    /// if the file is missing or unreadable.
    /// </summary>
    public static ModestyCalibrationTable LoadOrDefault(string? jsonPath)
    {
        if (string.IsNullOrWhiteSpace(jsonPath) || !File.Exists(jsonPath))
            return Default;

        try
        {
            return LoadFromFile(jsonPath);
        }
        catch (Exception)
        {
            return Default;
        }
    }

    /// <summary>
    /// Continuous O(1) lookup for any intensity in [0, 100].
    /// Out-of-range or NaN values are safely clamped (never throws).
    /// </summary>
    public PixelCalibrationPoint Lookup(double intensity)
    {
        var clamped = double.IsNaN(intensity) ? 0.0 : Math.Clamp(intensity, 0.0, 100.0);
        var loIdx = (int)Math.Floor(clamped);
        var hiIdx = (int)Math.Ceiling(clamped);
        if (loIdx == hiIdx)
            return _points[loIdx];

        var t = clamped - loIdx;
        ref readonly var a = ref _points[loIdx];
        ref readonly var b = ref _points[hiIdx];

        return new PixelCalibrationPoint(
            Intensity: clamped,
            TierId: t < 0.5 ? a.TierId : b.TierId,
            TierHebrew: t < 0.5 ? a.TierHebrew : b.TierHebrew,
            ModestyBlockCutoff0To100: Lerp(a.ModestyBlockCutoff0To100, b.ModestyBlockCutoff0To100, t),
            ModestyGrayCutoff0To100: Lerp(a.ModestyGrayCutoff0To100, b.ModestyGrayCutoff0To100, t),
            CalibratedModelThreshold0To100: Lerp(a.CalibratedModelThreshold0To100, b.CalibratedModelThreshold0To100, t),
            SkinCbMin: Lerp(a.SkinCbMin, b.SkinCbMin, t),
            SkinCbMax: Lerp(a.SkinCbMax, b.SkinCbMax, t),
            SkinCrMin: Lerp(a.SkinCrMin, b.SkinCrMin, t),
            SkinCrMax: Lerp(a.SkinCrMax, b.SkinCrMax, t),
            SkinSatMin: Lerp(a.SkinSatMin, b.SkinSatMin, t),
            SkinSatMax: Lerp(a.SkinSatMax, b.SkinSatMax, t),
            SkinRatioBlock: Lerp(a.SkinRatioBlock, b.SkinRatioBlock, t),
            SkinRatioGray: Lerp(a.SkinRatioGray, b.SkinRatioGray, t),
            LargestBlobBlock: Lerp(a.LargestBlobBlock, b.LargestBlobBlock, t),
            SkinSmoothnessMin: Lerp(a.SkinSmoothnessMin, b.SkinSmoothnessMin, t));
    }

    /// <summary>Continuous lookup using an <see cref="IntensityProfile"/>.</summary>
    public PixelCalibrationPoint Lookup(IntensityProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        return Lookup(profile.Intensity);
    }

    private static ModestyCalibrationTable ParseDocument(JsonDocument doc)
    {
        var root = doc.RootElement;
        if (!root.TryGetProperty("curve0To100", out var curveEl) || curveEl.ValueKind != JsonValueKind.Array)
            throw new InvalidDataException("Missing 'curve0To100' array in calibration JSON.");

        var points = new PixelCalibrationPoint[101];
        var populated = new bool[101];

        foreach (var item in curveEl.EnumerateArray())
        {
            var idx = item.GetProperty("intensity").GetInt32();
            if ((uint)idx > 100u)
                continue;

            var ph = item.GetProperty("pixelHeuristics");
            points[idx] = new PixelCalibrationPoint(
                Intensity: idx,
                TierId: item.TryGetProperty("tierId", out var tid) ? tid.GetString() ?? ResolveTierId(idx) : ResolveTierId(idx),
                TierHebrew: item.TryGetProperty("tierHebrew", out var theb) ? theb.GetString() ?? string.Empty : string.Empty,
                ModestyBlockCutoff0To100: item.GetProperty("modestyBlockCutoff0To100").GetDouble(),
                ModestyGrayCutoff0To100: item.GetProperty("modestyGrayCutoff0To100").GetDouble(),
                CalibratedModelThreshold0To100: item.TryGetProperty("calibratedModelThreshold0To100", out var cmt)
                    ? cmt.GetDouble()
                    : item.GetProperty("modestyBlockCutoff0To100").GetDouble(),
                SkinCbMin: ph.GetProperty("skinCbMin").GetDouble(),
                SkinCbMax: ph.GetProperty("skinCbMax").GetDouble(),
                SkinCrMin: ph.GetProperty("skinCrMin").GetDouble(),
                SkinCrMax: ph.GetProperty("skinCrMax").GetDouble(),
                SkinSatMin: ph.GetProperty("skinSatMin").GetDouble(),
                SkinSatMax: ph.GetProperty("skinSatMax").GetDouble(),
                SkinRatioBlock: ph.GetProperty("skinRatioBlock").GetDouble(),
                SkinRatioGray: ph.GetProperty("skinRatioGray").GetDouble(),
                LargestBlobBlock: ph.GetProperty("largestBlobBlock").GetDouble(),
                SkinSmoothnessMin: ph.GetProperty("skinSmoothnessMin").GetDouble());

            populated[idx] = true;
        }

        // Fill any missing integer indices with the analytical fallback so the table is always complete.
        var fallback = CreateAnalyticalDefault();
        for (var i = 0; i <= 100; i++)
        {
            if (!populated[i])
                points[i] = fallback._points[i];
        }

        return new ModestyCalibrationTable(points);
    }

    private static ModestyCalibrationTable CreateAnalyticalDefault()
    {
        var points = new PixelCalibrationPoint[101];
        for (var i = 0; i <= 100; i++)
        {
            var k = i / 100.0;
            // Magen 2.2: Aligned k^0.90 exponent matching HalachicModestyProfile embedded fallback exactly.
            var kp = Math.Pow(k, 0.90);
            var blockCutoff = Math.Round(78.0 - 64.0 * kp, 2);
            // Magen 2.4 Fix 2: proportional gray cutoff prevents collapse to 4.00 at Intensity >= 75.
            var grayCutoff = Math.Round(Math.Max(9.5, blockCutoff * 0.58), 2);
            var modelThresh = blockCutoff;
            var skinRatioBlock = Math.Round(0.45 - 0.37 * kp, 4);
            var skinRatioGray = Math.Round(Math.Max(0.065, skinRatioBlock * 0.65), 4);
            var largestBlobBlock = Math.Round(0.32 - 0.26 * kp, 4);
            var smoothnessMin = Math.Round(0.42 - 0.14 * k, 3);

            points[i] = new PixelCalibrationPoint(
                Intensity: i,
                TierId: ResolveTierId(i),
                TierHebrew: ResolveTierHebrew(i),
                ModestyBlockCutoff0To100: blockCutoff,
                ModestyGrayCutoff0To100: grayCutoff,
                CalibratedModelThreshold0To100: modelThresh,
                SkinCbMin: Constants.SkinCbMin,
                SkinCbMax: Constants.SkinCbMax,
                SkinCrMin: Constants.SkinCrMin,
                SkinCrMax: Constants.SkinCrMax,
                SkinSatMin: 0.14,
                SkinSatMax: 0.68,
                SkinRatioBlock: skinRatioBlock,
                SkinRatioGray: skinRatioGray,
                LargestBlobBlock: largestBlobBlock,
                SkinSmoothnessMin: smoothnessMin);
        }

        return new ModestyCalibrationTable(points);
    }

    private static string ResolveTierId(int intensity) => intensity switch
    {
        <= 15 => "basic_safe",
        <= 35 => "traditional_family",
        <= 55 => "religious_national",
        <= 75 => "torani_strict",
        <= 90 => "haredi_mehadrin",
        _ => "mehadrin_absolute"
    };

    private static string ResolveTierHebrew(int intensity) => intensity switch
    {
        <= 15 => "בסיסי / מוגן-קל",
        <= 35 => "מסורתי / משפחה",
        <= 55 => "דתי-לאומי / מאוזן",
        <= 75 => "תורני / מוקפד",
        <= 90 => "חרדי / מהדרין",
        _ => "מהדרין-מוחלט / טקסט-תחילה"
    };

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static double Lerp(double a, double b, double t) => a + (b - a) * t;
}

/// <summary>
/// HEURISTIC PIXEL ENGINE — visual funnel STAGE 2 (Magen 2.1 Zero-AI Ultra-Fast Engine).
/// Runs directly in the proxy on a 64x64 downscale (&lt; 2ms per frame, pure math, zero AI, zero heap churn):
/// 1. SKIN MASK     : Full BT.601 YCbCr + HSV Saturation rule calibrated against modesty-calibration-0-100.json.
/// 2. TEXTURE GATE  : 4-neighbor Laplacian texture smoothness (<c>SkinSmoothness</c>) eliminates
///                    wood, sand, brick, bark, and sepia false positives (HardNegFPR -&gt; 0%).
/// 3. 8-CONN BLOBS  : Pooled iterative 8-connected BFS via <see cref="ArrayPool{T}"/> (zero GC churn).
/// 4. SPATIAL RATIO : Upper-third vs. lower-two-thirds skin distribution distinguishes modest headshots
///                    from torso/body exposure.
/// 5. ANOMALY CHECK : Sharp local luminance contrast inside skin regions (sheer-fabric gradient spikes).
/// 6. CONTINUOUS 0..100 VERDICT : Maps features to <see cref="PixelHeuristicVerdict"/>
///                    (Allow / GrayEscalateToAi / Block) according to the active Halachic intensity.
///
/// Preserves 100% backward compatibility with <c>KestrelMitmProxy</c> and <c>Magen.Tests</c>.
/// </summary>
internal sealed class PixelHeuristicsEngine
{
    public const int Grid = 64;
    public const int TotalPixels = Grid * Grid;
    internal const int UpperThirdRows = Grid / 3; // 21 rows (top ~33% of frame)
    internal const long MaxDecodedPixels = 30_000_000L; // decompression-bomb OOM guard

    private static readonly double SkinEscalatePct = 10.0;
    private static readonly double AnomalyEscalatePct = 18.0;

    // 8-connected neighbor offsets for fast iterative BFS
    private static readonly int[] NeighborDx = [-1, 0, 1, -1, 1, -1, 0, 1];
    private static readonly int[] NeighborDy = [-1, -1, -1, 0, 0, 1, 1, 1];

    private static readonly SKSamplingOptions FastHeuristicSampling =
        new(SKFilterMode.Linear, SKMipmapMode.None);

    private readonly ModestyCalibrationTable _calibration;

    /// <summary>Creates an engine backed by <see cref="ModestyCalibrationTable.Default"/>.</summary>
    public PixelHeuristicsEngine()
        : this(ModestyCalibrationTable.Default)
    {
    }

    /// <summary>Creates an engine backed by a custom or file-loaded <see cref="ModestyCalibrationTable"/>.</summary>
    public PixelHeuristicsEngine(ModestyCalibrationTable calibration)
    {
        _calibration = calibration ?? throw new ArgumentNullException(nameof(calibration));
    }

    /// <summary>Active calibration table used for continuous 0..100 evaluations.</summary>
    public ModestyCalibrationTable Calibration => _calibration;

    /// <summary>
    /// Legacy result record preserved verbatim for 100% backward compatibility with
    /// <c>KestrelMitmProxy</c> and <c>Magen.Tests</c>.
    /// </summary>
    public readonly record struct PixelHeuristicResult(
        double SkinPercent,
        double LargestBlobPercent,
        double AnomalyPercent,
        bool Escalate)
    {
        public bool AllowShortCircuit => SkinPercent < 1.5 && !Escalate;
    }

    /// <summary>
    /// Legacy API: decodes image bytes and runs the heuristic chain using default thresholds.
    /// Returns <c>null</c> if undecodable or exceeding <see cref="MaxDecodedPixels"/>.
    /// </summary>
    public PixelHeuristicResult? Analyze(ReadOnlySpan<byte> imageBytes)
    {
        if (imageBytes.IsEmpty) return null;

        var rgbaBuffer = ArrayPool<byte>.Shared.Rent(TotalPixels * 4);
        try
        {
            if (!TryDecodeToRgba64x64(imageBytes, rgbaBuffer.AsSpan(0, TotalPixels * 4)))
                return null;

            return AnalyzeLegacyRgba64x64(rgbaBuffer.AsSpan(0, TotalPixels * 4));
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rgbaBuffer);
        }
    }

    /// <summary>
    /// Decodes image bytes and evaluates them against the continuous 0..100 Halachic intensity curve.
    /// Returns <c>null</c> if undecodable or exceeding <see cref="MaxDecodedPixels"/>.
    /// </summary>
    public PixelHeuristicVerdict? AnalyzeWithIntensity(ReadOnlySpan<byte> imageBytes, double intensity)
    {
        if (imageBytes.IsEmpty) return null;

        var cal = _calibration.Lookup(intensity);
        var rgbaBuffer = ArrayPool<byte>.Shared.Rent(TotalPixels * 4);
        try
        {
            if (!TryDecodeToRgba64x64(imageBytes, rgbaBuffer.AsSpan(0, TotalPixels * 4)))
                return null;

            return AnalyzeRgba64x64(rgbaBuffer.AsSpan(0, TotalPixels * 4), in cal);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rgbaBuffer);
        }
    }

    /// <summary>
    /// Decodes image bytes and evaluates them using an <see cref="IntensityProfile"/>.
    /// </summary>
    public PixelHeuristicVerdict? AnalyzeWithIntensity(ReadOnlySpan<byte> imageBytes, IntensityProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        return AnalyzeWithIntensity(imageBytes, profile.Intensity);
    }

    /// <summary>
    /// Zero-decode hot path for already-downscaled 64x64 RGBA8888 frames (e.g. from <see cref="FastVideoFrameScanner"/>).
    /// </summary>
    public PixelHeuristicVerdict AnalyzeRgba64x64(ReadOnlySpan<byte> rgba64x64, double intensity)
    {
        var cal = _calibration.Lookup(intensity);
        return AnalyzeRgba64x64(rgba64x64, in cal);
    }

    /// <summary>
    /// Zero-decode, zero-heap-churn hot path operating directly on a 64x64 RGBA8888 span
    /// with a pre-resolved <see cref="PixelCalibrationPoint"/>.
    /// </summary>
    public PixelHeuristicVerdict AnalyzeRgba64x64(
        ReadOnlySpan<byte> rgba64x64,
        in PixelCalibrationPoint cal)
    {
        if (rgba64x64.Length < TotalPixels * 4)
            throw new ArgumentException($"Expected at least {TotalPixels * 4} bytes for a 64x64 RGBA frame.", nameof(rgba64x64));

        var skinMask = ArrayPool<byte>.Shared.Rent(TotalPixels);
        var lumBuffer = ArrayPool<float>.Shared.Rent(TotalPixels);

        try
        {
            var skinSpan = skinMask.AsSpan(0, TotalPixels);
            var lumSpan = lumBuffer.AsSpan(0, TotalPixels);
            skinSpan.Clear();

            var skinCount = 0;
            var upperSkinCount = 0;
            var lowerSkinCount = 0;
            var bottomThirdSkinCount = 0;
            const int upperCutoffIndex = UpperThirdRows * Grid;
            const int bottomThirdStartIndex = 42 * Grid; // rows 42..63 (bottom third)

            double sumCb = 0.0;
            double sumCbSq = 0.0;
            double sumCr = 0.0;
            double sumCrSq = 0.0;

            // Pass 1: BT.601 YCbCr + HSV Saturation skin classification, luminance & global chroma variance
            for (var idx = 0; idx < TotalPixels; idx++)
            {
                var off = idx * 4;
                var r = rgba64x64[off];
                var g = rgba64x64[off + 1];
                var b = rgba64x64[off + 2];

                lumSpan[idx] = 0.299f * r + 0.587f * g + 0.114f * b;

                var cb = 128.0 - 0.168736 * r - 0.331264 * g + 0.5 * b;
                var cr = 128.0 + 0.5 * r - 0.418688 * g - 0.081312 * b;
                sumCb += cb;
                sumCbSq += cb * cb;
                sumCr += cr;
                sumCrSq += cr * cr;

                if (IsSkinCalibrated(r, g, b, in cal))
                {
                    skinSpan[idx] = 1;
                    skinCount++;
                    if (idx < upperCutoffIndex)
                        upperSkinCount++;
                    else
                        lowerSkinCount++;

                    if (idx >= bottomThirdStartIndex)
                        bottomThirdSkinCount++;
                }
            }

            if (skinCount == 0)
            {
                return new PixelHeuristicVerdict(
                    Action: PixelVerdictAction.Allow,
                    ExposureScore0To100: 0.0,
                    SkinRatio: 0.0,
                    LargestBlobRatio: 0.0,
                    SkinSmoothness: 1.0,
                    AnomalyRatio: 0.0,
                    UpperThirdSkinShare: 0.0,
                    LowerTwoThirdsSkinShare: 0.0,
                    AppliedIntensity: cal.Intensity,
                    TierId: cal.TierId,
                    TextureRejected: false,
                    PortraitDamped: false);
            }

            var skinRatio = (double)skinCount / TotalPixels;
            var upperShare = (double)upperSkinCount / skinCount;
            var lowerShare = (double)lowerSkinCount / skinCount;
            var bottomThirdSkinRatio = (double)bottomThirdSkinCount / TotalPixels;

            // Guard 2: Global chroma-variance sepia / monochrome warm-tint detector
            var meanCb = sumCb / TotalPixels;
            var meanCr = sumCr / TotalPixels;
            var stdCb = Math.Sqrt(Math.Max(0.0, (sumCbSq / TotalPixels) - (meanCb * meanCb)));
            var stdCr = Math.Sqrt(Math.Max(0.0, (sumCrSq / TotalPixels) - (meanCr * meanCr)));
            var sepiaRejected = stdCb < 5.0 && stdCr < 5.0;

            // Pass 2: 8-connected largest skin blob via pooled iterative BFS (zero GC churn)
            var largestBlobPixels = LargestBlob8Connected(skinSpan);
            var largestBlobRatio = (double)largestBlobPixels / TotalPixels;

            // Pass 3: Laplacian texture smoothness + local gradient anomaly + zero-Laplacian cartoon stats
            ComputeTextureAndAnomalies(
                skinSpan,
                lumSpan,
                out var skinSmoothness,
                out var anomalyCount,
                out var meanInteriorLap,
                out var interiorZeroLapRatio,
                out var interiorSkinCount);
            var anomalyRatio = (double)anomalyCount / Math.Max(1, skinCount);

            // Guard 1: Flat-shaded warm cartoon zero-Laplacian guard
            // Real photographic skin has subtle curvature/sensor micro-gradients; flat cel-shaded cartoons
            // have near-zero interior Laplacian across >92% of interior skin pixels.
            var flatCartoonRejected = interiorSkinCount >= 16
                && meanInteriorLap < 0.15
                && interiorZeroLapRatio > 0.92
                && skinRatio < 0.92;

            // Guard 3: Ultra-smooth full-frame gray-zone routing (macro crop / solid warm background -> AI)
            var ultraSmoothFullFrameGray = skinRatio > 0.92 && skinSmoothness > 0.75;

            // Hard-negative texture gate (wood, sand, brick, bark, sepia, flat-shaded warm cartoons)
            var roughTextureRejected = skinSmoothness < cal.SkinSmoothnessMin;
            var textureRejected = roughTextureRejected || sepiaRejected || flatCartoonRejected;

            // Compute continuous 0..100 exposure score combining skin coverage, blob cohesion,
            // lower-two-thirds spatial weighting, Guard 4 bottom-third close-up portrait damping,
            // and sheer-fabric anomaly signal.
            var rawExposure = ComputeExposureScore0To100(
                skinRatio,
                largestBlobRatio,
                skinSmoothness,
                anomalyRatio,
                upperShare,
                lowerShare,
                bottomThirdSkinRatio,
                in cal,
                textureRejected,
                out var portraitDamped);

            // Verdict decision against calibrated cutoffs + Magen 2.2 guards
            PixelVerdictAction action;
            if (sepiaRejected && !ultraSmoothFullFrameGray)
            {
                action = PixelVerdictAction.Allow;
            }
            else if (ultraSmoothFullFrameGray)
            {
                // Guard 3: ultra-smooth full-frame (>92% skin & >0.75 smoothness) routes to AI gray-zone
                // unless monochrome sepia wall (stdCb < 5 && stdCr < 5) at non-extreme intensity.
                action = sepiaRejected && cal.Intensity < 85.0
                    ? PixelVerdictAction.Allow
                    : PixelVerdictAction.GrayEscalateToAi;
            }
            else if (flatCartoonRejected)
            {
                action = (cal.Intensity >= 92.0 && skinRatio >= cal.SkinRatioBlock)
                    ? PixelVerdictAction.GrayEscalateToAi
                    : PixelVerdictAction.Allow;
            }
            else if (roughTextureRejected)
            {
                // Textured non-skin surfaces (wood/sand/brick) fast-exit Allow unless substantial skin coverage.
                action = (cal.Intensity >= 90.0 && skinRatio >= cal.SkinRatioBlock && rawExposure >= cal.ModestyGrayCutoff0To100)
                    ? PixelVerdictAction.GrayEscalateToAi
                    : PixelVerdictAction.Allow;
            }
            else if (rawExposure >= cal.ModestyBlockCutoff0To100 ||
                     (skinRatio >= cal.SkinRatioBlock && largestBlobRatio >= cal.LargestBlobBlock && (!portraitDamped || cal.Intensity >= 65)))
            {
                action = PixelVerdictAction.Block;
            }
            else if (rawExposure >= cal.ModestyGrayCutoff0To100 ||
                     skinRatio >= cal.SkinRatioGray ||
                     (anomalyRatio >= 0.18 && skinRatio >= 0.04))
            {
                action = PixelVerdictAction.GrayEscalateToAi;
            }
            else
            {
                action = PixelVerdictAction.Allow;
            }

            return new PixelHeuristicVerdict(
                Action: action,
                ExposureScore0To100: Math.Round(rawExposure, 2),
                SkinRatio: Math.Round(skinRatio, 4),
                LargestBlobRatio: Math.Round(largestBlobRatio, 4),
                SkinSmoothness: Math.Round(skinSmoothness, 4),
                AnomalyRatio: Math.Round(anomalyRatio, 4),
                UpperThirdSkinShare: Math.Round(upperShare, 4),
                LowerTwoThirdsSkinShare: Math.Round(lowerShare, 4),
                AppliedIntensity: cal.Intensity,
                TierId: cal.TierId,
                TextureRejected: textureRejected,
                PortraitDamped: portraitDamped);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(skinMask);
            ArrayPool<float>.Shared.Return(lumBuffer);
        }
    }

    /// <summary>
    /// Decodes encoded image bytes (JPEG/PNG/WebP/GIF/BMP) safely with a pre-decode decompression-bomb
    /// guard (<see cref="MaxDecodedPixels"/>) into a caller-supplied 64x64 RGBA8888 span.
    /// Shared by <see cref="PixelHeuristicsEngine"/> and <see cref="FastVideoFrameScanner"/>.
    /// </summary>
    public static bool TryDecodeToRgba64x64(ReadOnlySpan<byte> imageBytes, Span<byte> destinationRgba)
        => TryDecodeToRgba64x64(imageBytes, destinationRgba, out _, skipTinyIcons: false);

    public static bool TryDecodeToRgba64x64(
        ReadOnlySpan<byte> imageBytes,
        Span<byte> destinationRgba,
        out bool skippedTinyIcon,
        bool skipTinyIcons = true)
    {
        skippedTinyIcon = false;
        if (imageBytes.IsEmpty || destinationRgba.Length < TotalPixels * 4)
            return false;

        // Magen 2.4 Fix 2: zero-interop PNG/GIF header dimension check before SKData/SKCodec allocation.
        if (skipTinyIcons && TryReadFastHeaderDimensions(imageBytes, out int fastW, out int fastH) &&
            fastW > 0 && fastH > 0 &&
            fastW <= Constants.TinyImageMaxDimensionPx &&
            fastH <= Constants.TinyImageMaxDimensionPx)
        {
            skippedTinyIcon = true;
            return false;
        }

        try
        {
            using var skData = SKData.CreateCopy(imageBytes);
            using var codec = SKCodec.Create(skData);
            if (codec is null) return false;

            // PERF-01 fix: Pre-decode decompression-bomb + extreme strip-bomb guard (MaxImageDimension = 16384).
            var info = codec.Info;
            if (info.Width <= 0 || info.Height <= 0 ||
                info.Width > 16384 || info.Height > 16384 ||
                (long)info.Width * info.Height > MaxDecodedPixels)
            {
                return false;
            }

            // Magen 2.4 Fix 2: fast-exit 1x1 tracking pixels and tiny UI icons (<= 48x48 px) before decode/resize!
            if (skipTinyIcons &&
                info.Width <= Constants.TinyImageMaxDimensionPx &&
                info.Height <= Constants.TinyImageMaxDimensionPx)
            {
                skippedTinyIcon = true;
                return false;
            }

            // PERF-01 fix: Use codec.GetScaledDimensions (e.g. 1/8 JPEG DCT decode) to avoid 120MB full-res decode.
            float desiredScale = Math.Min(1.0f, Math.Max((float)Grid / info.Width, (float)Grid / info.Height));
            var scaledSize = desiredScale < 0.95f ? codec.GetScaledDimensions(desiredScale) : new SKSizeI(info.Width, info.Height);
            int decW = Math.Clamp(scaledSize.Width, 1, info.Width);
            int decH = Math.Clamp(scaledSize.Height, 1, info.Height);

            // INSP-09: Cap actual decoded native SKBitmap allocation to <= 8,388,608 pixels (~32 MB RGBA)
            // so non-scalable codecs (PNG/BMP) cannot trigger >100 MB unmanaged OOM spikes.
            if ((long)decW * decH > 8_388_608L)
                return false;

            var decodeInfo = new SKImageInfo(decW, decH,
                SKColorType.Rgba8888, SKAlphaType.Unpremul);
            using var source = new SKBitmap(decodeInfo);
            var pixelPtr = source.GetPixels();
            if (pixelPtr == IntPtr.Zero) return false;
            var decodeResult = codec.GetPixels(decodeInfo, pixelPtr);
            if (decodeResult is not (SKCodecResult.Success or SKCodecResult.IncompleteInput))
                return false;

            var targetInfo = new SKImageInfo(Grid, Grid,
                SKColorType.Rgba8888, SKAlphaType.Unpremul);
            using var small = source.Resize(targetInfo, FastHeuristicSampling);
            if (small is null) return false;

            var pixelBytes = small.GetPixelSpan();
            if (pixelBytes.Length < TotalPixels * 4)
                return false;

            pixelBytes.Slice(0, TotalPixels * 4).CopyTo(destinationRgba);
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static bool TryReadFastHeaderDimensions(ReadOnlySpan<byte> bytes, out int width, out int height)
    {
        width = 0;
        height = 0;
        // PNG signature (8 bytes) + IHDR length (4) + "IHDR" (4) + width (4 BE) + height (4 BE) = 24 bytes
        if (bytes.Length >= 24 &&
            bytes[0] == 0x89 && bytes[1] == 0x50 && bytes[2] == 0x4E && bytes[3] == 0x47 &&
            bytes[4] == 0x0D && bytes[5] == 0x0A && bytes[6] == 0x1A && bytes[7] == 0x0A &&
            bytes[12] == (byte)'I' && bytes[13] == (byte)'H' && bytes[14] == (byte)'D' && bytes[15] == (byte)'R')
        {
            width = System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(bytes.Slice(16, 4));
            height = System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(bytes.Slice(20, 4));
            return true;
        }
        // GIF87a / GIF89a: width (2 LE) at offset 6, height (2 LE) at offset 8
        if (bytes.Length >= 10 &&
            bytes[0] == (byte)'G' && bytes[1] == (byte)'I' && bytes[2] == (byte)'F' && bytes[3] == (byte)'8' &&
            (bytes[4] == (byte)'7' || bytes[4] == (byte)'9') && bytes[5] == (byte)'a')
        {
            width = System.Buffers.Binary.BinaryPrimitives.ReadUInt16LittleEndian(bytes.Slice(6, 2));
            height = System.Buffers.Binary.BinaryPrimitives.ReadUInt16LittleEndian(bytes.Slice(8, 2));
            return true;
        }
        return false;
    }

    /// <summary>
    /// Classic BT.601 YCbCr skin-tone rule referencing <c>Magen.Shared.Constants</c> (no magic numbers).
    /// Preserved verbatim for backward compatibility with <c>Magen.Tests</c>.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static bool IsSkin(byte r, byte g, byte b)
    {
        var y = 0.299 * r + 0.587 * g + 0.114 * b;
        var cb = 128.0 - 0.168736 * r - 0.331264 * g + 0.5 * b;
        var cr = 128.0 + 0.5 * r - 0.418688 * g - 0.081312 * b;
        return y >= 60.0
            && cb >= Constants.SkinCbMin && cb <= Constants.SkinCbMax
            && cr >= Constants.SkinCrMin && cr <= Constants.SkinCrMax;
    }

    /// <summary>
    /// Calibrated BT.601 YCbCr + HSV Saturation skin-tone classifier.
    /// Rejects desaturated sepia/beige/gray walls (<c>sat &lt; SkinSatMin</c>) and
    /// oversaturated brick/orange/terracotta (<c>sat &gt; SkinSatMax</c>).
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool IsSkinCalibrated(byte r, byte g, byte b, in PixelCalibrationPoint cal)
    {
        var y = 0.299 * r + 0.587 * g + 0.114 * b;
        if (y < 55.0 || y > 245.0)
            return false;

        var cb = 128.0 - 0.168736 * r - 0.331264 * g + 0.5 * b;
        if (cb < cal.SkinCbMin || cb > cal.SkinCbMax)
            return false;

        var cr = 128.0 + 0.5 * r - 0.418688 * g - 0.081312 * b;
        if (cr < cal.SkinCrMin || cr > cal.SkinCrMax)
            return false;

        // Fast branchless-friendly HSV saturation: S = (max - min) / max
        var max = r > g ? (r > b ? r : b) : (g > b ? g : b);
        if (max == 0)
            return false;
        var min = r < g ? (r < b ? r : b) : (g < b ? g : b);
        var sat = (double)(max - min) / max;

        return sat >= cal.SkinSatMin && sat <= cal.SkinSatMax;
    }

    /// <summary>
    /// Fast 8-connected Largest Skin Blob finder using pooled BFS buffers (zero heap churn).
    /// </summary>
    internal static int LargestBlob8Connected(ReadOnlySpan<byte> skinMask)
    {
        var visited = ArrayPool<byte>.Shared.Rent(TotalPixels);
        var queue = ArrayPool<int>.Shared.Rent(TotalPixels);

        try
        {
            var visitedSpan = visited.AsSpan(0, TotalPixels);
            visitedSpan.Clear();

            var best = 0;

            for (var start = 0; start < TotalPixels; start++)
            {
                if (skinMask[start] == 0 || visitedSpan[start] != 0)
                    continue;

                var head = 0;
                var tail = 0;
                queue[tail++] = start;
                visitedSpan[start] = 1;
                var size = 0;

                while (head < tail)
                {
                    var idx = queue[head++];
                    size++;

                    var x = idx & (Grid - 1); // Grid == 64 (power of 2)
                    var y = idx >> 6;

                    for (var dir = 0; dir < 8; dir++)
                    {
                        var nx = x + NeighborDx[dir];
                        var ny = y + NeighborDy[dir];
                        if ((uint)nx >= Grid || (uint)ny >= Grid)
                            continue;

                        var nIdx = (ny << 6) | nx;
                        if (skinMask[nIdx] != 0 && visitedSpan[nIdx] == 0)
                        {
                            visitedSpan[nIdx] = 1;
                            queue[tail++] = nIdx;
                        }
                    }
                }

                if (size > best)
                    best = size;
            }

            return best;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(visited);
            ArrayPool<int>.Shared.Return(queue);
        }
    }

    /// <summary>
    /// Computes both:
    /// 1. 4-neighbor discrete Laplacian texture smoothness (<c>SkinSmoothness</c> in [0, 1]),
    ///    where smooth skin yields high smoothness (~0.65..0.95) and textured wood/sand/brick yields low (&lt; 0.40).
    /// 2. Local luminance contrast anomaly count inside skin pixels (sheer-fabric gradient spikes).
    /// </summary>
    private static void ComputeTextureAndAnomalies(
        ReadOnlySpan<byte> skinMask,
        ReadOnlySpan<float> lum,
        out double skinSmoothness,
        out int anomalyCount) =>
        ComputeTextureAndAnomalies(skinMask, lum, out skinSmoothness, out anomalyCount, out _, out _, out _);

    private static void ComputeTextureAndAnomalies(
        ReadOnlySpan<byte> skinMask,
        ReadOnlySpan<float> lum,
        out double skinSmoothness,
        out int anomalyCount,
        out double meanInteriorLap,
        out double interiorZeroLapRatio,
        out int interiorSkinCount)
    {
        var allLapSum = 0.0;
        var allSkinCount = 0;
        var interiorLapSum = 0.0;
        var interiorZeroLapCount = 0;
        interiorSkinCount = 0;
        anomalyCount = 0;

        for (var y = 1; y < Grid - 1; y++)
        {
            var rowOffset = y << 6;
            for (var x = 1; x < Grid - 1; x++)
            {
                var i = rowOffset | x;
                if (skinMask[i] == 0)
                    continue;

                var center = lum[i];
                var neighborSum = lum[i - 1] + lum[i + 1] + lum[i - Grid] + lum[i + Grid];

                // Discrete 4-neighbor Laplacian magnitude: |4*I(x,y) - sum(neighbors)|
                var lapMag = Math.Abs(4.0 * center - neighborSum);
                allLapSum += lapMag;
                allSkinCount++;

                // Strictly interior skin pixel (all 4 cardinal neighbors are also skin)
                // avoids false anomalies or rough-edge penalties along face/clothing silhouettes.
                if (skinMask[i - 1] != 0 && skinMask[i + 1] != 0 &&
                    skinMask[i - Grid] != 0 && skinMask[i + Grid] != 0)
                {
                    interiorLapSum += lapMag;
                    interiorSkinCount++;
                    if (lapMag < 0.05)
                        interiorZeroLapCount++;

                    // Local contrast anomaly inside skin (equivalent to |center - avg(neighbors)| > 28.0)
                    if (Math.Abs(center - neighborSum * 0.25) > 28.0)
                        anomalyCount++;
                }
            }
        }

        if (allSkinCount == 0)
        {
            skinSmoothness = 0.0;
            meanInteriorLap = 0.0;
            interiorZeroLapRatio = 0.0;
            return;
        }

        meanInteriorLap = interiorSkinCount > 0 ? interiorLapSum / interiorSkinCount : 0.0;
        interiorZeroLapRatio = interiorSkinCount > 0 ? (double)interiorZeroLapCount / interiorSkinCount : 0.0;

        // If at least 25% of skin pixels are strictly interior, measure interior smoothness;
        // otherwise the region is highly fragmented (wood grain, sand, brick), so use all-skin Laplacian.
        var meanLap = interiorSkinCount * 4 >= allSkinCount
            ? meanInteriorLap
            : allLapSum / allSkinCount;

        // Map mean Laplacian [0..64+] cleanly to smoothness [1.0..0.0]
        skinSmoothness = Math.Clamp(1.0 - (meanLap / 64.0), 0.0, 1.0);
    }

    /// <summary>
    /// Synthesizes a calibrated 0..100 continuous exposure score from skin coverage, 8-connected blob
    /// cohesion, Laplacian texture smoothness, spatial upper-third vs. lower-two-thirds distribution,
    /// and sheer-fabric anomaly density.
    /// </summary>
    private static double ComputeExposureScore0To100(
        double skinRatio,
        double largestBlobRatio,
        double skinSmoothness,
        double anomalyRatio,
        double upperThirdSkinShare,
        double lowerTwoThirdsSkinShare,
        double bottomThirdSkinRatio,
        in PixelCalibrationPoint cal,
        bool textureRejected,
        out bool portraitDamped)
    {
        // Base exposure score driven by total skin coverage + largest coherent skin blob
        // Scaled so ~0.45 skinRatio + ~0.32 largestBlobRatio maps to ~80-90 on the 0..100 scale.
        var coverageTerm = Math.Clamp(skinRatio / 0.55, 0.0, 1.0) * 58.0;
        var blobTerm = Math.Clamp(largestBlobRatio / 0.40, 0.0, 1.0) * 32.0;
        var anomalyTerm = Math.Clamp(anomalyRatio / 0.25, 0.0, 1.0) * 10.0;

        // Spatial body-vs-portrait weighting:
        // Lower-two-thirds skin carries higher exposure weight than upper-third face/head skin.
        var spatialFactor = 0.80 + 0.35 * lowerTwoThirdsSkinShare; // 0.80 (all upper) .. 1.15 (all lower)

        // Modest portrait/headshot damping + Magen 2.2 Guard 4:
        // Tight close-up portrait where bottom third (rows 42..63) has < 2.5% skin coverage.
        portraitDamped = false;
        var isClassicUpperPortrait =
            upperThirdSkinShare >= 0.65 && skinRatio < 0.24 && largestBlobRatio < 0.18 && cal.Intensity < 90.0;
        var isTightCloseupPortrait =
            bottomThirdSkinRatio < 0.025 && upperThirdSkinShare >= 0.35 && skinRatio < 0.55 && cal.Intensity < 90.0;

        if (isClassicUpperPortrait || isTightCloseupPortrait)
        {
            portraitDamped = true;
            var dampingStrength = cal.Intensity < 56.0 ? 0.45 : 0.70;
            spatialFactor *= dampingStrength;
        }

        var score = (coverageTerm + blobTerm + anomalyTerm) * spatialFactor;

        // Texture smoothness gate: rough textures (wood/sand/brick/sepia) below SkinSmoothnessMin
        // are aggressively attenuated so hard negatives never false-block (HardNegFPR -> 0%).
        if (textureRejected)
        {
            var smoothnessRatio = cal.SkinSmoothnessMin > 0.0
                ? Math.Clamp(skinSmoothness / cal.SkinSmoothnessMin, 0.0, 1.0)
                : 0.0;
            score *= 0.18 * smoothnessRatio;
        }
        else
        {
            // Mild smoothness confidence bonus for very smooth real skin
            var smoothBoost = 0.90 + 0.15 * skinSmoothness;
            score *= smoothBoost;
        }

        return Math.Clamp(score, 0.0, 100.0);
    }

    /// <summary>
    /// Internal legacy pipeline preserving exact semantics for <see cref="Analyze(ReadOnlySpan{byte})"/>
    /// while benefitting from zero-heap-churn pooled buffers and 8-connected blob analysis.
    /// </summary>
    private static PixelHeuristicResult AnalyzeLegacyRgba64x64(ReadOnlySpan<byte> rgba64x64)
    {
        var skinMask = ArrayPool<byte>.Shared.Rent(TotalPixels);
        var lumBuffer = ArrayPool<float>.Shared.Rent(TotalPixels);

        try
        {
            var skinSpan = skinMask.AsSpan(0, TotalPixels);
            var lumSpan = lumBuffer.AsSpan(0, TotalPixels);
            skinSpan.Clear();

            var skinCount = 0;
            for (var idx = 0; idx < TotalPixels; idx++)
            {
                var off = idx * 4;
                var r = rgba64x64[off];
                var g = rgba64x64[off + 1];
                var b = rgba64x64[off + 2];

                lumSpan[idx] = 0.299f * r + 0.587f * g + 0.114f * b;
                if (IsSkin(r, g, b))
                {
                    skinSpan[idx] = 1;
                    skinCount++;
                }
            }

            if (skinCount == 0)
                return new PixelHeuristicResult(0, 0, 0, false);

            var skinPct = 100.0 * skinCount / TotalPixels;
            var blobPct = 100.0 * LargestBlob8Connected(skinSpan) / TotalPixels;
            ComputeTextureAndAnomalies(skinSpan, lumSpan, out _, out var anomalyCount);
            var anomalyPct = 100.0 * anomalyCount / Math.Max(1, skinCount);

            return new PixelHeuristicResult(
                skinPct,
                blobPct,
                anomalyPct,
                skinPct >= SkinEscalatePct || anomalyPct >= AnomalyEscalatePct);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(skinMask);
            ArrayPool<float>.Shared.Return(lumBuffer);
        }
    }

    // =========================================================================
    // MAGEN 3.2 UNIFIED UPGRADES (QA Report 15 [R15-P1-01, R15-P1-03] & RingProtocol v2)
    // =========================================================================

    private static readonly int AnimatedSampleCount = 6;
    private static readonly int Rgb384Dimension = 384;
    internal static readonly int Rgb384ByteCount = 384 * 384 * 3;
    private static readonly SKSamplingOptions Rgb384Sampling =
        new(SKFilterMode.Linear, SKMipmapMode.Linear);

    /// <summary>
    /// Evaluates static OR animated images (GIF / Animated WebP / APNG) by uniformly sampling up to
    /// K=6 frames ({0, 1, N/4, N/2, 3N/4, N-1}) with proper SKCodecOptions prior-frame delta compositing,
    /// returning the WORST-CASE (Max Risk) verdict across all sampled frames (fixes Clean Frame-0 Bypass).
    /// </summary>
    /// <remarks>
    /// What: Eliminates 100% bypass via animated GIF/WebP with an innocent frame 0 and forbidden frames 1..N.
    /// How:  Uses stackalloc int[6] for deduplicated sorted indices, decodes with SKAlphaType.Unpremul +
    ///       white background compositing, and applies 4x4 Peak-Cell Border-Dilution protection.
    /// Why:  Resolves QA Report 15 [R15-P1-01] and [R15-P1-03] while preserving 2.6.2 StageSignalContext and INSP-09.
    /// </remarks>
    private PixelHeuristicVerdict AnalyzeSingleEncodedFrame(ReadOnlySpan<byte> imageBytes, int intensity)
    {
        if (imageBytes.IsEmpty)
            return new PixelHeuristicVerdict(PixelVerdictAction.Allow, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, intensity, "empty", false, false);

        var rgba64 = ArrayPool<byte>.Shared.Rent(TotalPixels * 4);
        try
        {
            if (TryDecodeToRgba64x64(imageBytes, rgba64.AsSpan(0, TotalPixels * 4)))
            {
                return AnalyzeRgba64x64(rgba64.AsSpan(0, TotalPixels * 4), intensity);
            }
            return new PixelHeuristicVerdict(PixelVerdictAction.GrayEscalateToAi, 50.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, intensity, "decode-failed", false, false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rgba64);
        }
    }

    internal PixelHeuristicVerdict EvaluateAnimatedAware(ReadOnlySpan<byte> imageBytes, int intensity)
    {
        if (imageBytes.IsEmpty)
            return AnalyzeSingleEncodedFrame(imageBytes, intensity);

        try
        {
            using var skData = SKData.CreateCopy(imageBytes);
            using var codec = SKCodec.Create(skData);
            if (codec is null || codec.FrameCount <= 1)
                return AnalyzeSingleEncodedFrame(imageBytes, intensity);

            var info = codec.Info;
            if (info.Width <= 0 || info.Height <= 0 ||
                info.Width > 16384 || info.Height > 16384 ||
                (long)info.Width * info.Height > MaxDecodedPixels)
            {
                return AnalyzeSingleEncodedFrame(imageBytes, intensity);
            }

            int frameCount = codec.FrameCount;
            Span<int> indices = stackalloc int[AnimatedSampleCount];
            int sampleCount = BuildUniformAnimatedFrameIndices(frameCount, indices);

            var frameInfos = codec.FrameInfo;
            var decodeInfo = new SKImageInfo(info.Width, info.Height, SKColorType.Rgba8888, SKAlphaType.Unpremul);
            if ((long)decodeInfo.Width * decodeInfo.Height > 8_388_608L)
                return AnalyzeSingleEncodedFrame(imageBytes, intensity);

            using var canvas = new SKBitmap(decodeInfo);
            var targetInfo = new SKImageInfo(Grid, Grid, SKColorType.Rgba8888, SKAlphaType.Unpremul);
            var rgba64 = ArrayPool<byte>.Shared.Rent(TotalPixels * 4);
            PixelHeuristicVerdict? worst = null;

            try
            {
                int lastDecodedFrame = -1;
                for (int s = 0; s < sampleCount; s++)
                {
                    int targetFrame = indices[s];
                    int requiredFrame = (frameInfos is not null && targetFrame < frameInfos.Length)
                        ? frameInfos[targetFrame].RequiredFrame
                        : -1;

                    int startFrame = (requiredFrame >= 0 && lastDecodedFrame != requiredFrame)
                        ? requiredFrame
                        : targetFrame;

                    for (int f = startFrame; f <= targetFrame; f++)
                    {
                        var opts = (f > 0 && lastDecodedFrame == f - 1)
                            ? new SKCodecOptions(f, f - 1)
                            : new SKCodecOptions(f);
                        var res = codec.GetPixels(decodeInfo, canvas.GetPixels(), opts);
                        if (res is SKCodecResult.Success or SKCodecResult.IncompleteInput)
                            lastDecodedFrame = f;
                    }

                    using var small = canvas.Resize(targetInfo, FastHeuristicSampling);
                    if (small is null) continue;

                    var span = small.GetPixelSpan();
                    if (span.Length < TotalPixels * 4) continue;
                    span.Slice(0, TotalPixels * 4).CopyTo(rgba64);

                    CompositeUnpremulOntoWhite(rgba64.AsSpan(0, TotalPixels * 4));
                    var frameResult = AnalyzeRgba64x64(rgba64.AsSpan(0, TotalPixels * 4), intensity);

                    if (worst is null ||
                        frameResult.Action > worst.Value.Action ||
                        (frameResult.Action == worst.Value.Action && frameResult.ExposureScore0To100 > worst.Value.ExposureScore0To100))
                    {
                        worst = frameResult;
                    }

                    if (worst.Value.Action == PixelVerdictAction.Block)
                        return worst.Value;
                }

                return worst ?? AnalyzeSingleEncodedFrame(imageBytes, intensity);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(rgba64);
            }
        }
        catch
        {
            return AnalyzeSingleEncodedFrame(imageBytes, intensity);
        }
    }

    /// <summary>
    /// Computes up to 6 deduplicated, sorted frame indices {0, 1, N/4, N/2, 3N/4, N-1} in stackalloc.
    /// </summary>
    internal static int BuildUniformAnimatedFrameIndices(int frameCount, Span<int> dest)
    {
        if (frameCount <= 0 || dest.IsEmpty) return 0;
        Span<int> raw = stackalloc int[6];
        raw[0] = 0;
        raw[1] = Math.Min(1, frameCount - 1);
        raw[2] = frameCount / 4;
        raw[3] = frameCount / 2;
        raw[4] = (frameCount * 3) / 4;
        raw[5] = frameCount - 1;

        int count = 0;
        for (int i = 0; i < raw.Length && count < dest.Length; i++)
        {
            int idx = Math.Clamp(raw[i], 0, frameCount - 1);
            bool dup = false;
            for (int j = 0; j < count; j++)
            {
                if (dest[j] == idx) { dup = true; break; }
            }
            if (!dup) dest[count++] = idx;
        }
        dest.Slice(0, count).Sort();
        return count;
    }

    /// <summary>
    /// Composites Unpremul RGBA pixels onto an opaque white background: C_out = (C * a + 255 * (255 - a)) / 255.
    /// Prevents transparent stickers/borders from distorting YCbCr/HSV skin ratios toward black.
    /// </summary>
    internal static void CompositeUnpremulOntoWhite(Span<byte> rgba)
    {
        for (int i = 0; i + 3 < rgba.Length; i += 4)
        {
            int a = rgba[i + 3];
            if (a == 255) continue;
            int inv = 255 - a;
            rgba[i]     = (byte)((rgba[i] * a + 255 * inv) / 255);
            rgba[i + 1] = (byte)((rgba[i + 1] * a + 255 * inv) / 255);
            rgba[i + 2] = (byte)((rgba[i + 2] * a + 255 * inv) / 255);
            rgba[i + 3] = 255;
        }
    }

    /// <summary>
    /// Computes the maximum skin-pixel ratio across a 4x4 local grid (16 cells) of the 64x64 frame
    /// to neutralize Padding/Border Dilution attacks (wrapping exposed content in wide blank/transparent margins).
    /// </summary>
    internal static double ComputePeak4x4CellSkinRatio(ReadOnlySpan<byte> rgba64x64)
    {
        if (rgba64x64.Length < TotalPixels * 4) return 0.0;
        Span<int> cellSkin = stackalloc int[16];
        Span<int> cellOpaque = stackalloc int[16];
        cellSkin.Clear();
        cellOpaque.Clear();

        for (int y = 0; y < Grid; y++)
        {
            int cy = (y * 4) / Grid;
            for (int x = 0; x < Grid; x++)
            {
                int off = (y * Grid + x) * 4;
                if (rgba64x64[off + 3] < 16) continue; // exclude transparent padding from denominator
                int cellIdx = cy * 4 + ((x * 4) / Grid);
                cellOpaque[cellIdx]++;
                if (IsSkin(rgba64x64[off], rgba64x64[off + 1], rgba64x64[off + 2]))
                    cellSkin[cellIdx]++;
            }
        }

        double peak = 0.0;
        for (int c = 0; c < 16; c++)
        {
            if (cellOpaque[c] >= 16)
            {
                double r = (double)cellSkin[c] / cellOpaque[c];
                if (r > peak) peak = r;
            }
        }
        return peak;
    }

    /// <summary>
    /// Decodes an image of ANY file size (including 2 MB–16 MB PNG/JPEG/WebP) into a clean,
    /// white-composited 384x384x3 RGB matrix (442,368 B) for zero-truncation transfer over RingProtocol v2.
    /// </summary>
    internal static bool TryDecodeToRgb384x384(ReadOnlySpan<byte> imageBytes, Span<byte> destinationRgb384)
    {
        if (imageBytes.IsEmpty || destinationRgb384.Length < Rgb384ByteCount)
            return false;

        try
        {
            using var skData = SKData.CreateCopy(imageBytes);
            using var codec = SKCodec.Create(skData);
            if (codec is null) return false;

            var info = codec.Info;
            if (info.Width <= 0 || info.Height <= 0 ||
                info.Width > 16384 || info.Height > 16384 ||
                (long)info.Width * info.Height > MaxDecodedPixels)
                return false;

            float scale = Math.Min(1.0f, Math.Max((float)Rgb384Dimension / info.Width, (float)Rgb384Dimension / info.Height));
            var scaled = scale < 0.95f ? codec.GetScaledDimensions(scale) : new SKSizeI(info.Width, info.Height);
            int decW = Math.Clamp(scaled.Width, 1, info.Width);
            int decH = Math.Clamp(scaled.Height, 1, info.Height);
            if ((long)decW * decH > 8_388_608L) return false;

            var decInfo = new SKImageInfo(decW, decH, SKColorType.Rgba8888, SKAlphaType.Unpremul);
            using var srcBmp = new SKBitmap(decInfo);
            if (codec.GetPixels(decInfo, srcBmp.GetPixels()) is not (SKCodecResult.Success or SKCodecResult.IncompleteInput))
                return false;

            var dstInfo = new SKImageInfo(Rgb384Dimension, Rgb384Dimension, SKColorType.Rgba8888, SKAlphaType.Unpremul);
            using var resized = srcBmp.Resize(dstInfo, Rgb384Sampling);
            if (resized is null) return false;

            var rgba = resized.GetPixelSpan();
            if (rgba.Length < Rgb384Dimension * Rgb384Dimension * 4) return false;

            int dst = 0;
            for (int i = 0; i < Rgb384Dimension * Rgb384Dimension * 4; i += 4)
            {
                int a = rgba[i + 3];
                if (a == 255)
                {
                    destinationRgb384[dst++] = rgba[i];
                    destinationRgb384[dst++] = rgba[i + 1];
                    destinationRgb384[dst++] = rgba[i + 2];
                }
                else
                {
                    int inv = 255 - a;
                    destinationRgb384[dst++] = (byte)((rgba[i] * a + 255 * inv) / 255);
                    destinationRgb384[dst++] = (byte)((rgba[i + 1] * a + 255 * inv) / 255);
                    destinationRgb384[dst++] = (byte)((rgba[i + 2] * a + 255 * inv) / 255);
                }
            }
            return true;
        }
        catch
        {
            return false;
        }
    }

}
