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
        // What/How/Why (SCR-20261226-20, MED-135): Fail-closed NaN -> DefaultNeutralIntensity (50.0), matching HalachicModestyProfile.
        var clamped = double.IsNaN(intensity) ? Constants.DefaultNeutralIntensity : Math.Clamp(intensity, 0.0, 100.0);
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
            // INFO-10 (SCR-20261226-22): Accept decimal JSON intensity values (e.g., 50.0) without throwing.
            var intEl = item.GetProperty("intensity");
            int idx = intEl.TryGetInt32(out var exactIdx)
                ? exactIdx
                : (int)Math.Round(intEl.GetDouble());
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
            // SCR-20261225-14 (MED-43): Match canonical v2 HalachicModestyProfile curve (88.0..10.5).
            var blockCutoff = Math.Round(HalachicModestyProfile.ComputeCanonicalVisionThreshold0To1(i) * 100.0, 2);
            var grayCutoff = Math.Round(blockCutoff * 0.58, 2);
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

    // What/How/Why (SCR-20261226-20, MED-135): Canonical 7-tier Halachic spectrum matching artifacts/modesty-calibration-0-100.json.
    private static string ResolveTierId(int intensity) => intensity switch
    {
        <= 14 => "basic_clean",
        <= 29 => "family_protected",
        <= 44 => "traditional_advanced",
        <= 59 => "religious_national",
        <= 74 => "torani_hermetic",
        <= 89 => "haredi_etrog",
        _ => "mehadrin_netfree"
    };

    private static string ResolveTierHebrew(int intensity) => intensity switch
    {
        <= 14 => "בסיסי / נקי (מקביל לרימון בסיסי)",
        <= 29 => "מוגן משפחתי (מקביל לרימון בינוני / נטספארק בסיסי)",
        <= 44 => "מתקדם מסורתי (מקביל לרימון גבוה / נטספארק משפחתי)",
        <= 59 => "דתי-לאומי מאוזן (מקביל לרימון מוגן+ / נטספארק דתי)",
        <= 74 => "תורני מוקפד (מקביל לרימון הרמטי)",
        <= 89 => "חרדי (מקביל לאתרוג — בד\"צ בני ברק)",
        _ => "מהדרין מוחלט (מקביל לנטפרי / הרמטי-מוחלט)"
    };

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static double Lerp(double a, double b, double t) => a + (b - a) * t;
}

/// <summary>
/// HEURISTIC PIXEL ENGINE — visual funnel STAGE 2 (Magen 3.3 Hardened Zero-AI Ultra-Fast Engine).
/// Upgrades over Magen 3.2:
/// - Fitzpatrick I–VI calibrated skin model (y >= 20, dark-skin stabilized saturation, flash-lit fair expansion)
///   plus fast Shades-of-Gray (RMS) color-constancy normalization in AnalyzeRgba64x64.
/// - Eliminates B&amp;W photographic (high Shannon luminance entropy) and sepia Early-Allow bypasses by routing to GrayEscalateToAi.
/// - Protects portraitDamped even at Intensity >= 65 (never Early-Blocks portraits; routes to Vision v3.3 for C2 men/children).
/// - Production-wired Alpha white-compositing in TryDecodeToRgba64x64, overlapping 16x16 Peak-Cell border-dilution &amp; C6 crowd guard
///   in AnalyzeRgba64x64, and recursive RequiredFrame + DisposalMethod multi-frame EvaluateAnimatedAware.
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
    /// Decodes image bytes (including animated GIF/WebP/APNG via <see cref="EvaluateAnimatedAware"/>)
    /// and evaluates them against the continuous 0..100 Halachic intensity curve.
    /// Returns <c>null</c> if undecodable or exceeding <see cref="MaxDecodedPixels"/>.
    /// </summary>
    public PixelHeuristicVerdict? AnalyzeWithIntensity(ReadOnlySpan<byte> imageBytes, double intensity)
    {
        if (imageBytes.IsEmpty) return null;

        // Wire EvaluateAnimatedAware into the production path for animated container headers (GIF / WebP / APNG).
        if (MayBeAnimatedContainer(imageBytes) && TryEvaluateIfMultiFrame(imageBytes, intensity, out var animatedVerdict))
            return animatedVerdict;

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
    /// Fast Shades-of-Gray (p=2 RMS) illuminant estimator + luminance spread &amp; 32-bin Shannon entropy.
    /// Zero heap allocation (stackalloc histogram). Returns true when a strong illuminant color cast
    /// warrants bounded RGB gain normalization.
    /// </summary>
    internal static bool ComputeShadesOfGrayGains(
        ReadOnlySpan<byte> rgba64x64,
        out double gainR,
        out double gainG,
        out double gainB,
        out double lumStd,
        out double lumEntropy)
    {
        gainR = 1.0;
        gainG = 1.0;
        gainB = 1.0;
        lumStd = 0.0;
        lumEntropy = 0.0;

        if (rgba64x64.Length < TotalPixels * 4)
            return false;

        double sumRSq = 0.0;
        double sumGSq = 0.0;
        double sumBSq = 0.0;
        double sumLum = 0.0;
        double sumLumSq = 0.0;
        Span<int> hist = stackalloc int[32];
        hist.Clear();

        for (int idx = 0; idx < TotalPixels; idx++)
        {
            int off = idx << 2;
            CompositePixelOntoWhite(
                rgba64x64[off], rgba64x64[off + 1], rgba64x64[off + 2], rgba64x64[off + 3],
                out byte r, out byte g, out byte b);

            sumRSq += r * r;
            sumGSq += g * g;
            sumBSq += b * b;

            double lum = 0.299 * r + 0.587 * g + 0.114 * b;
            sumLum += lum;
            sumLumSq += lum * lum;
            int bin = Math.Clamp((int)(lum * (32.0 / 256.0)), 0, 31);
            hist[bin]++;
        }

        double meanLum = sumLum / TotalPixels;
        lumStd = Math.Sqrt(Math.Max(0.0, (sumLumSq / TotalPixels) - (meanLum * meanLum)));

        double ent = 0.0;
        const double invTotal = 1.0 / TotalPixels;
        for (int i = 0; i < 32; i++)
        {
            int c = hist[i];
            if (c > 0)
            {
                double p = c * invTotal;
                ent -= p * Math.Log2(p);
            }
        }
        lumEntropy = ent;

        double rmsR = Math.Sqrt(sumRSq * invTotal);
        double rmsG = Math.Sqrt(sumGSq * invTotal);
        double rmsB = Math.Sqrt(sumBSq * invTotal);
        double minRms = Math.Min(rmsR, Math.Min(rmsG, rmsB));
        double maxRms = Math.Max(rmsR, Math.Max(rmsG, rmsB));

        // Activate Shades-of-Gray only on non-flat images with a clear illuminant cast
        // (green/blue dominant cast or strong >=1.40 channel ratio, avoiding natural daylight skin scenes).
        bool hasCoolOrGreenCast = rmsG > rmsR * 1.05 || rmsB > rmsR * 1.05;
        if (lumStd < 8.0 || minRms < 15.0 || (!hasCoolOrGreenCast && (maxRms / minRms) < 1.40))
            return false;

        double grayTarget = (rmsR + rmsG + rmsB) / 3.0;
        double rawR = grayTarget / rmsR;
        double rawG = grayTarget / rmsG;
        double rawB = grayTarget / rmsB;

        gainR = Math.Clamp(rawR, 0.74, 1.42);
        gainG = Math.Clamp(rawG, 0.74, 1.42);
        gainB = Math.Clamp(rawB, 0.74, 1.42);
        return true;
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

            // Pre-pass: Fast Shades-of-Gray illuminant estimation + luminance entropy for B&W/sepia guard
            bool applyColorConstancy = ComputeShadesOfGrayGains(
                rgba64x64,
                out double gainR,
                out double gainG,
                out double gainB,
                out double lumStd,
                out double lumEntropy);

            var skinCount = 0;
            var rawSkinCount = 0;
            var upperSkinCount = 0;
            var lowerSkinCount = 0;
            var bottomThirdSkinCount = 0;
            const int upperCutoffIndex = UpperThirdRows * Grid;
            const int bottomThirdStartIndex = 42 * Grid; // rows 42..63 (bottom third)

            double sumCb = 0.0;
            double sumCbSq = 0.0;
            double sumCr = 0.0;
            double sumCrSq = 0.0;

            // Pass 1: BT.601 YCbCr + Fitzpatrick I-VI calibrated skin classification + Shades-of-Gray cast recovery
            for (var idx = 0; idx < TotalPixels; idx++)
            {
                var off = idx * 4;
                CompositePixelOntoWhite(
                    rgba64x64[off], rgba64x64[off + 1], rgba64x64[off + 2], rgba64x64[off + 3],
                    out byte r, out byte g, out byte b);

                lumSpan[idx] = 0.299f * r + 0.587f * g + 0.114f * b;

                var cb = 128.0 - 0.168736 * r - 0.331264 * g + 0.5 * b;
                var cr = 128.0 + 0.5 * r - 0.418688 * g - 0.081312 * b;
                sumCb += cb;
                sumCbSq += cb * cb;
                sumCr += cr;
                sumCrSq += cr * cr;

                bool isRawSkin = IsSkinCalibratedFromYCbCr(r, g, b, lumSpan[idx], cb, cr, in cal);
                bool isSkin = isRawSkin;
                if (isRawSkin)
                    rawSkinCount++;
                else if (applyColorConstancy)
                {
                    byte nr = (byte)Math.Clamp((int)Math.Round(r * gainR), 0, 255);
                    byte ng = (byte)Math.Clamp((int)Math.Round(g * gainG), 0, 255);
                    byte nb = (byte)Math.Clamp((int)Math.Round(b * gainB), 0, 255);
                    isSkin = IsSkinCalibrated(nr, ng, nb, in cal);
                }

                if (isSkin)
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

            var meanCb = sumCb / TotalPixels;
            var meanCr = sumCr / TotalPixels;
            var stdCb = Math.Sqrt(Math.Max(0.0, (sumCbSq / TotalPixels) - (meanCb * meanCb)));
            var stdCr = Math.Sqrt(Math.Max(0.0, (sumCrSq / TotalPixels) - (meanCr * meanCr)));

            if (skinCount == 0)
            {
                // Magen 3.3 P0: Cancel Early-Allow on photographic B&W images (high luminance entropy).
                // Flat/low-entropy monochrome UI/text still fast-exits Allow; photographic grayscale escalates to Vision AI.
                bool isMonochrome = stdCb < 3.0 && stdCr < 3.0;
                bool isPhotographicBw = isMonochrome
                    && lumStd >= 18.0
                    && (lumEntropy >= 3.2 || (cal.Intensity >= 30.0 && lumEntropy >= 2.8));

                if (isPhotographicBw)
                {
                    return new PixelHeuristicVerdict(
                        Action: PixelVerdictAction.GrayEscalateToAi,
                        ExposureScore0To100: Math.Round(Math.Max(cal.ModestyGrayCutoff0To100, 35.0), 2),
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
            var sepiaRejected = stdCb < 5.0 && stdCr < 5.0 && skinRatio >= 0.015;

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

            // Pass 4 (Magen 3.3 P0): Production-wired overlapping 16x16 Peak-Cell border-dilution & C6 crowd guard
            var peakCellSkinRatio = ComputePeak4x4CellSkinRatio(rgba64x64, in cal);

            // Guard 0a/0b (SCR-20261214-17) + SCR-20261226-18 (MED-95):
            // Never allow pure-solid or bimodal early-Allow guards to bypass peakCellSkinRatio concentration protection.
            double peakCellGuardThreshold = Math.Max(0.35, cal.SkinRatioBlock);
            bool isPureSolidTile = lumEntropy < 0.25 && skinRatio < 0.02 && peakCellSkinRatio < peakCellGuardThreshold;
            bool isBimodalDocument = lumEntropy < 1.65 && skinRatio < 0.015 && anomalyRatio < 0.02 && peakCellSkinRatio < peakCellGuardThreshold;

            // Guard 1: Flat-shaded warm cartoon zero-Laplacian guard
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

            // Verdict decision against calibrated cutoffs + Magen 3.3 P0 guards
            PixelVerdictAction action;
            if (isPureSolidTile || isBimodalDocument)
            {
                action = PixelVerdictAction.Allow;
            }
            else if (sepiaRejected && !ultraSmoothFullFrameGray && !roughTextureRejected)
            {
                // Magen 3.3 P0: Cancel Early-Allow on sepia at Intensity >= 30 or photographic high entropy -> GrayEscalateToAi.
                action = (cal.Intensity >= 30.0 || lumEntropy >= 3.2)
                    ? PixelVerdictAction.GrayEscalateToAi
                    : PixelVerdictAction.Allow;
            }
            else if (ultraSmoothFullFrameGray)
            {
                action = (sepiaRejected && cal.Intensity < 30.0 && lumEntropy < 3.2)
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
                     (skinRatio >= cal.SkinRatioBlock && largestBlobRatio >= cal.LargestBlobBlock))
            {
                // Magen 3.3 P0: Protect portraitDamped even at Intensity >= 65 — NEVER Early-Block portraits!
                // Also cap Shades-of-Gray-inflated frames & pure 1D horizon gradients at GrayEscalateToAi so Vision AI adjudicates.
                double rawSkinRatio = (double)rawSkinCount / TotalPixels;
                bool sogInflatedOnly = rawSkinCount < skinCount && rawSkinRatio < cal.SkinRatioBlock;
                bool isOneDimGradient = !sepiaRejected && !ultraSmoothFullFrameGray && IsOneDimensionalGradient(skinSpan, lumSpan);
                action = (portraitDamped || sogInflatedOnly || isOneDimGradient)
                    ? PixelVerdictAction.GrayEscalateToAi
                    : PixelVerdictAction.Block;
            }
            else if (rawExposure >= cal.ModestyGrayCutoff0To100 ||
                     skinRatio >= cal.SkinRatioGray ||
                     (anomalyRatio >= 0.18 && skinRatio >= 0.04))
            {
                action = PixelVerdictAction.GrayEscalateToAi;
            }
            else if (!portraitDamped &&
                     skinRatio >= 0.015 &&
                     peakCellSkinRatio >= Math.Max(0.35, cal.SkinRatioBlock))
            {
                // Magen 3.3 P0: Border-dilution & C6 crowd protection via overlapping 16x16 peak-cell density.
                action = PixelVerdictAction.GrayEscalateToAi;
                rawExposure = Math.Max(rawExposure, cal.ModestyGrayCutoff0To100);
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
    /// guard (<see cref="MaxDecodedPixels"/>) into a caller-supplied 64x64 RGBA8888 span, compositing
    /// transparent/unpremultiplied alpha onto opaque white (<see cref="CompositeUnpremulOntoWhite"/>).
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

            // What/How/Why (SCR-20261226-18, MED-97):
            // Apply EXIF EncodedOrigin strictly on the tiny 64x64 downscaled bitmap so UpperThirdRows
            // portrait damping and pHash never misorient rotated photos or spike memory.
            using var oriented = ApplyExifOrientation(small, codec.EncodedOrigin, out bool ownsOriented);
            var pixelBytes = (ownsOriented ? oriented : small).GetPixelSpan();
            if (pixelBytes.Length < TotalPixels * 4)
                return false;

            var destSlice = destinationRgba.Slice(0, TotalPixels * 4);
            pixelBytes.Slice(0, TotalPixels * 4).CopyTo(destSlice);

            // Magen 3.3 P0: Wire CompositeUnpremulOntoWhite into production decode path so transparent
            // PNG/WebP/GIF pixels composite cleanly onto white instead of leaking hidden RGB channels.
            CompositeUnpremulOntoWhite(destSlice);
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

    internal static bool IsPotentiallyAnimatedHeader(ReadOnlySpan<byte> bytes) => MayBeAnimatedContainer(bytes);

    private static bool MayBeAnimatedContainer(ReadOnlySpan<byte> bytes)
    {
        // GIF87a / GIF89a
        if (bytes.Length >= 6 &&
            bytes[0] == (byte)'G' && bytes[1] == (byte)'I' && bytes[2] == (byte)'F' && bytes[3] == (byte)'8' &&
            (bytes[4] == (byte)'7' || bytes[4] == (byte)'9') && bytes[5] == (byte)'a')
        {
            return true;
        }
        // RIFF....WEBP: check VP8X chunk animation flag bit (0x02) or ANIM chunk to avoid 3x decode on static WebP!
        if (bytes.Length >= 21 &&
            bytes[0] == (byte)'R' && bytes[1] == (byte)'I' && bytes[2] == (byte)'F' && bytes[3] == (byte)'F' &&
            bytes[8] == (byte)'W' && bytes[9] == (byte)'E' && bytes[10] == (byte)'B' && bytes[11] == (byte)'P')
        {
            bool isVp8x = bytes[12] == (byte)'V' && bytes[13] == (byte)'P' && bytes[14] == (byte)'8' && bytes[15] == (byte)'X';
            if (!isVp8x) return false;
            return (bytes[20] & 0x02) != 0 ||
                   bytes.Slice(16, Math.Min(48, bytes.Length - 16)).IndexOf("ANIM"u8) >= 0;
        }
        // What/How/Why (SCR-20261226-18, MED-96):
        // Walk PNG chunk headers from offset 8 until acTL (APNG) or IDAT/IEND instead of a fixed 128-byte scan,
        // so APNGs carrying large iCCP/tEXt/eXIf metadata chunks before acTL are detected properly.
        if (bytes.Length >= 33 &&
            bytes[0] == 0x89 && bytes[1] == 0x50 && bytes[2] == 0x4E && bytes[3] == 0x47 &&
            bytes[4] == 0x0D && bytes[5] == 0x0A && bytes[6] == 0x1A && bytes[7] == 0x0A)
        {
            int offset = 8;
            for (int chunks = 0; chunks < 256 && offset + 12 <= bytes.Length; chunks++)
            {
                uint chunkLen = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(bytes.Slice(offset, 4));
                byte t0 = bytes[offset + 4];
                byte t1 = bytes[offset + 5];
                byte t2 = bytes[offset + 6];
                byte t3 = bytes[offset + 7];

                if (t0 == (byte)'a' && t1 == (byte)'c' && t2 == (byte)'T' && t3 == (byte)'L')
                    return true;
                if ((t0 == (byte)'I' && t1 == (byte)'D' && t2 == (byte)'A' && t3 == (byte)'T') ||
                    (t0 == (byte)'I' && t1 == (byte)'E' && t2 == (byte)'N' && t3 == (byte)'D'))
                    return false;

                long next = (long)offset + 12L + chunkLen;
                if (next <= offset || next > bytes.Length)
                    return false;
                offset = (int)next;
            }
        }
        return false;
    }

    /// <summary>
    /// What/How/Why (SCR-20261226-18, MED-97):
    /// Applies all 8 EXIF <see cref="SKEncodedOrigin"/> orientations onto an already-downscaled small bitmap
    /// (zero large-frame allocation risk). Returns the original bitmap with <paramref name="ownsReturned"/>=false
    /// when origin is <see cref="SKEncodedOrigin.TopLeft"/> or <see cref="SKEncodedOrigin.Default"/>.
    /// </summary>
    internal static SKBitmap ApplyExifOrientation(SKBitmap source, SKEncodedOrigin origin, out bool ownsReturned)
    {
        if (origin is SKEncodedOrigin.Default or SKEncodedOrigin.TopLeft)
        {
            ownsReturned = false;
            return source;
        }

        int w = source.Width;
        int h = source.Height;
        bool swap = origin is SKEncodedOrigin.LeftTop or SKEncodedOrigin.RightTop or
            SKEncodedOrigin.RightBottom or SKEncodedOrigin.LeftBottom;
        int dstW = swap ? h : w;
        int dstH = swap ? w : h;

        var info = new SKImageInfo(dstW, dstH, source.ColorType, source.AlphaType);
        var target = new SKBitmap(info);
        using (var canvas = new SKCanvas(target))
        {
            canvas.Clear(SKColors.Transparent);
            switch (origin)
            {
                case SKEncodedOrigin.TopRight:
                    canvas.Translate(dstW, 0);
                    canvas.Scale(-1, 1);
                    break;
                case SKEncodedOrigin.BottomRight:
                    canvas.Translate(dstW, dstH);
                    canvas.RotateDegrees(180);
                    break;
                case SKEncodedOrigin.BottomLeft:
                    canvas.Translate(0, dstH);
                    canvas.Scale(1, -1);
                    break;
                case SKEncodedOrigin.LeftTop:
                    canvas.Translate(dstW, 0);
                    canvas.RotateDegrees(90);
                    canvas.Translate(0, h);
                    canvas.Scale(1, -1);
                    break;
                case SKEncodedOrigin.RightTop:
                    canvas.Translate(dstW, 0);
                    canvas.RotateDegrees(90);
                    break;
                case SKEncodedOrigin.RightBottom:
                    canvas.Translate(0, dstH);
                    canvas.RotateDegrees(270);
                    canvas.Translate(0, h);
                    canvas.Scale(1, -1);
                    break;
                case SKEncodedOrigin.LeftBottom:
                    canvas.Translate(0, dstH);
                    canvas.RotateDegrees(270);
                    break;
            }
            using var sourceImg = SKImage.FromBitmap(source);
            canvas.DrawImage(sourceImg, 0, 0, FastHeuristicSampling);
        }

        ownsReturned = true;
        return target;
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
    /// Calibrated BT.601 YCbCr + HSV Saturation skin-tone classifier supporting Fitzpatrick I–VI:
    /// - Lowers luminance floor to <c>y &gt;= 20</c> for Fitzpatrick V–VI with luminance-stabilized saturation
    ///   (<c>(max - min) / max(max, 64)</c>) and warm hue ordering to reject dark grays/blacks.
    /// - Expands upper luminance to <c>y &lt;= 252</c> with relaxed minimum saturation for Fitzpatrick I / flash-lit skin
    ///   while rejecting pure white and neutral highlights.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool IsSkinCalibrated(byte r, byte g, byte b, in PixelCalibrationPoint cal)
    {
        var y = 0.299 * r + 0.587 * g + 0.114 * b;
        if (y < 20.0 || y > 252.0)
            return false;

        var cb = 128.0 - 0.168736 * r - 0.331264 * g + 0.5 * b;
        if (cb < cal.SkinCbMin || cb > cal.SkinCbMax)
            return false;

        var cr = 128.0 + 0.5 * r - 0.418688 * g - 0.081312 * b;
        return IsSkinCalibratedFromYCbCr(r, g, b, y, cb, cr, in cal);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsSkinCalibratedFromYCbCr(
        byte r, byte g, byte b, double y, double cb, double cr, in PixelCalibrationPoint cal)
    {
        if (y < 20.0 || y > 252.0)
            return false;
        if (cb < cal.SkinCbMin || cb > cal.SkinCbMax)
            return false;

        var crMin = y < 55.0 ? cal.SkinCrMin - 3.0 : cal.SkinCrMin;
        if (cr < crMin || cr > cal.SkinCrMax)
            return false;

        var max = r > g ? (r > b ? r : b) : (g > b ? g : b);
        if (max == 0)
            return false;
        var min = r < g ? (r < b ? r : b) : (g < b ? g : b);
        var chroma = max - min;

        if (y < 75.0)
        {
            // LOW-41 (SCR-20261226-22): Apply HSV hue separation guard on dark skin path too (rejects olive/brown foliage & purple shadows).
            if (r <= g || g < b || (r - b) < 8)
                return false;
            int gbDark = (int)g - b;
            if (chroma > 0 && gbDark >= 0 && 6 * gbDark > 5 * chroma)
                return false;

            var darkSat = (double)chroma / Math.Max((int)max, 64);
            var darkSatMin = y < 55.0 ? Math.Min(cal.SkinSatMin, 0.10) : cal.SkinSatMin;
            return darkSat >= darkSatMin && darkSat <= cal.SkinSatMax;
        }

        if (y >= 215.0)
        {
            // LOW-41 (SCR-20261226-22): Apply HSV hue separation guard on bright skin path too.
            if (r <= g || g < b || (r - b) < 10)
                return false;
            int gbBright = (int)g - b;
            if (chroma > 0 && gbBright >= 0 && 6 * gbBright > 5 * chroma)
                return false;

            var brightSat = (double)chroma / max;
            var brightSatMin = Math.Min(cal.SkinSatMin, 0.06);
            return brightSat >= brightSatMin && brightSat <= cal.SkinSatMax;
        }

        var sat = (double)chroma / max;
        if (sat < cal.SkinSatMin || sat > cal.SkinSatMax)
            return false;

        // Mid-luminance HSV Hue gate (H <= 40 deg or H >= 340 deg without atan2) + R-G / R-B separation
        // rejects yellow-tan desert/sand and purple twilight false positives while preserving Fitzpatrick I-VI & rosy skin.
        if (chroma > 0 && max != r)
            return false;
        if (chroma > 0)
        {
            int gb = (int)g - b;
            if (gb >= 0)
            {
                if (6 * gb > 4 * chroma || (r - g) < 12)
                    return false;
            }
            else
            {
                if (6 * (-gb) > 2 * chroma || (r - b) < 38)
                    return false;
            }
        }
        return true;
    }

    private static bool IsOneDimensionalGradient(ReadOnlySpan<byte> skinMask, ReadOnlySpan<float> lum)
    {
        int interior = 0;
        int flatX = 0;
        int flatY = 0;
        for (int y = 1; y < Grid - 1; y++)
        {
            int row = y * Grid;
            for (int x = 1; x < Grid - 1; x++)
            {
                int idx = row + x;
                if (skinMask[idx] == 0) continue;
                interior++;
                if (MathF.Abs(lum[idx] - lum[idx - 1]) < 0.25f) flatX++;
                if (MathF.Abs(lum[idx] - lum[idx - Grid]) < 0.25f) flatY++;
            }
        }
        return interior >= 64 && (flatX * 20 >= interior * 19 || flatY * 20 >= interior * 19);
    }

    /// <summary>
    /// Fast 8-connected Largest Skin Blob finder using pooled BFS buffers (zero heap churn).
    /// </summary>
    internal static int LargestBlob8Connected(ReadOnlySpan<byte> skinMask)
    {
        Span<byte> visitedSpan = stackalloc byte[TotalPixels];
        Span<ushort> queue = stackalloc ushort[TotalPixels];
        visitedSpan.Clear();

        var best = 0;
        for (var start = 0; start < TotalPixels; start++)
        {
            if (skinMask[start] == 0 || visitedSpan[start] != 0)
                continue;

            var head = 0;
            var tail = 0;
            queue[tail++] = (ushort)start;
            visitedSpan[start] = 1;
            var size = 0;

            while (head < tail)
            {
                var idx = queue[head++];
                size++;

                var x = idx & (Grid - 1);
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
                        queue[tail++] = (ushort)nIdx;
                    }
                }
            }

            if (size > best)
                best = size;
        }

        return best;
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

        // Modest portrait/headshot damping + Magen 3.3 Guard 4:
        // Applies across all intensities (including >= 65) so portraits route to Vision v3.3 instead of Early-Block.
        portraitDamped = false;
        var isClassicUpperPortrait =
            upperThirdSkinShare >= 0.65 && skinRatio < 0.24 && largestBlobRatio < 0.18;
        var isTightCloseupPortrait =
            bottomThirdSkinRatio < 0.025 && upperThirdSkinShare >= 0.35 && skinRatio < 0.55;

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
    // MAGEN 3.3 UNIFIED UPGRADES (Animated Disposal/RequiredFrame, Alpha, Peak-Cell)
    // =========================================================================

    private static readonly int AnimatedSampleCount = 12; // Enhanced beyond fixed 6 frames
    // What/How/Why (SCR-20261222-07, HIGH-72):
    // Replace 64-frame dependency chain truncation with sequential forward compositing bounded by explicit DoS budgets.
    internal static readonly int MaxAnimatedFrameCount = 512;
    internal static readonly long MaxAnimatedCompositePixelBudget = 120_000_000L;
    private static readonly long MaxAnimatedSingleFramePixels = 8_388_608L;

    private static PixelHeuristicVerdict FailClosedAnimated(double intensity, string reason) =>
        new(PixelVerdictAction.GrayEscalateToAi, 50.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, intensity, reason, false, false);

    internal static SKRectI ResolveClampedFrameRect(
        SKCodecFrameInfo[]? frameInfos,
        int frameIndex,
        int canvasWidth,
        int canvasHeight)
    {
        var full = new SKRectI(0, 0, canvasWidth, canvasHeight);
        if (frameInfos is null || (uint)frameIndex >= (uint)frameInfos.Length)
            return full;

        var rect = frameInfos[frameIndex].FrameRect;
        if (rect.Width <= 0 || rect.Height <= 0)
            return full;

        rect.Intersect(full);
        return rect.Width > 0 && rect.Height > 0 ? rect : SKRectI.Empty;
    }
    private static readonly int Rgb384Dimension = 384;
    internal static readonly int Rgb384ByteCount = 384 * 384 * 3;
    private static readonly SKSamplingOptions Rgb384Sampling =
        new(SKFilterMode.Linear, SKMipmapMode.Linear);

    private PixelHeuristicVerdict AnalyzeSingleEncodedFrame(ReadOnlySpan<byte> imageBytes, double intensity)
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

    private bool TryEvaluateIfMultiFrame(ReadOnlySpan<byte> imageBytes, double intensity, out PixelHeuristicVerdict verdict)
    {
        verdict = default;
        try
        {
            using var skData = SKData.CreateCopy(imageBytes);
            using var codec = SKCodec.Create(skData);
            if (codec is null || codec.FrameCount <= 1)
                return false;

            verdict = EvaluateAnimatedCodec(codec, imageBytes, intensity);
            return true;
        }
        catch
        {
            // What/How/Why (SCR-20261222-07, HIGH-72):
            // Never fall back to frame-0 static decode when multi-frame animation decoding throws.
            verdict = FailClosedAnimated(intensity, "animated-decode-exception");
            return true;
        }
    }

    /// <summary>
    /// Evaluates static OR animated images (GIF / Animated WebP / APNG) by uniformly sampling up to
    /// K=12 frames with recursive <c>RequiredFrame</c> dependency chain resolution and full
    /// <see cref="SKCodecAnimationDisposalMethod"/> (<c>Keep</c> / <c>RestoreBackgroundColor</c> / <c>RestorePrevious</c>)
    /// compositing, returning the WORST-CASE (Max Risk) verdict across all sampled frames.
    /// </summary>
    internal PixelHeuristicVerdict EvaluateAnimatedAware(ReadOnlySpan<byte> imageBytes, int intensity)
        => EvaluateAnimatedAware(imageBytes, (double)intensity);

    internal PixelHeuristicVerdict EvaluateAnimatedAware(ReadOnlySpan<byte> imageBytes, double intensity)
    {
        if (imageBytes.IsEmpty)
            return AnalyzeSingleEncodedFrame(imageBytes, intensity);

        try
        {
            using var skData = SKData.CreateCopy(imageBytes);
            using var codec = SKCodec.Create(skData);
            if (codec is null || codec.FrameCount <= 1)
                return AnalyzeSingleEncodedFrame(imageBytes, intensity);

            return EvaluateAnimatedCodec(codec, imageBytes, intensity);
        }
        catch
        {
            // What/How/Why (SCR-20261222-07, HIGH-72): fail closed instead of silently falling back to frame 0.
            return FailClosedAnimated(intensity, "animated-decode-exception");
        }
    }

    private PixelHeuristicVerdict EvaluateAnimatedCodec(SKCodec codec, ReadOnlySpan<byte> imageBytes, double intensity)
    {
        _ = imageBytes;
        var info = codec.Info;
        long singleFramePixels = (long)info.Width * info.Height;
        if (info.Width <= 0 || info.Height <= 0 ||
            info.Width > 16384 || info.Height > 16384 ||
            singleFramePixels > MaxDecodedPixels ||
            singleFramePixels > MaxAnimatedSingleFramePixels)
        {
            // What/How/Why (SCR-20261222-07, HIGH-72): oversized multi-frame canvases fail closed instead of frame-0 fallback.
            return FailClosedAnimated(intensity, "animated-budget-exceeded");
        }

        int frameCount = codec.FrameCount;
        if (frameCount <= 0 || frameCount > MaxAnimatedFrameCount)
        {
            return FailClosedAnimated(intensity, "animated-budget-exceeded");
        }

        Span<int> indices = stackalloc int[AnimatedSampleCount];
        int sampleCount = BuildUniformAnimatedFrameIndices(frameCount, indices);
        if (sampleCount <= 0)
        {
            return FailClosedAnimated(intensity, "animated-no-evaluated-frame");
        }

        int maxTargetFrame = indices[sampleCount - 1];
        if (singleFramePixels * (maxTargetFrame + 1L) > MaxAnimatedCompositePixelBudget)
        {
            return FailClosedAnimated(intensity, "animated-budget-exceeded");
        }

        var frameInfos = codec.FrameInfo;
        var decodeInfo = new SKImageInfo(info.Width, info.Height, SKColorType.Rgba8888, SKAlphaType.Unpremul);

        using var canvas = new SKBitmap(decodeInfo);
        IntPtr canvasPtr = canvas.GetPixels();
        if (canvasPtr == IntPtr.Zero)
        {
            return FailClosedAnimated(intensity, "animated-alloc-failed");
        }
        canvas.Erase(SKColors.Transparent);

        int canvasByteCount = canvas.ByteCount;
        if (canvasByteCount <= 0)
        {
            return FailClosedAnimated(intensity, "animated-alloc-failed");
        }

        var targetInfo = new SKImageInfo(Grid, Grid, SKColorType.Rgba8888, SKAlphaType.Unpremul);
        var rgba64 = ArrayPool<byte>.Shared.Rent(TotalPixels * 4);
        byte[]? restoreBackup = null;
        PixelHeuristicVerdict? worst = null;

        try
        {
            // What/How/Why (SCR-20261222-07, HIGH-72):
            // Sequential forward compositing from frame 0 through maxTargetFrame eliminates the 64-frame
            // RequiredFrame truncation, enforces SKCodecResult error checks, and honors sub-rect RestoreBackgroundColor.
            int materializedFrame = -1;
            bool sawIncompleteInput = false;
            int samplePos = 0;

            for (int f = 0; f <= maxTargetFrame && samplePos < sampleCount; f++)
            {
                bool hasFrameInfo = frameInfos is not null && (uint)f < (uint)frameInfos.Length;
                var disposal = hasFrameInfo
                    ? frameInfos![f].DisposalMethod
                    : SKCodecAnimationDisposalMethod.Keep;
                int req = hasFrameInfo
                    ? frameInfos![f].RequiredFrame
                    : -1;

                if (req < -1 || req >= f)
                {
                    return FailClosedAnimated(intensity, "animated-invalid-req-frame");
                }

                // What/How/Why (SCR-20261222-07, HIGH-72 Round-2):
                // Capture RestorePrevious backup BEFORE clearing canvas on req == -1 so prior canvas state is preserved.
                bool hasRestoreBackup = false;
                int prevMaterializedFrame = materializedFrame;
                if (disposal == SKCodecAnimationDisposalMethod.RestorePrevious)
                {
                    restoreBackup ??= ArrayPool<byte>.Shared.Rent(canvasByteCount);
                    canvas.GetPixelSpan().Slice(0, canvasByteCount).CopyTo(restoreBackup);
                    hasRestoreBackup = true;
                }

                if (req == -1)
                {
                    canvas.Erase(SKColors.Transparent);
                    materializedFrame = -1;
                }

                var opts = (req >= 0 && materializedFrame == req)
                    ? new SKCodecOptions(f, req)
                    : new SKCodecOptions(f);

                var res = codec.GetPixels(decodeInfo, canvasPtr, opts);
                if (res == SKCodecResult.Success)
                {
                    materializedFrame = f;
                }
                else if (res == SKCodecResult.IncompleteInput)
                {
                    sawIncompleteInput = true;
                    materializedFrame = f;
                }
                else
                {
                    // Hard decode failure (ErrorInInput, InvalidInput, CouldNotRewind, etc.) — fail closed immediately.
                    return FailClosedAnimated(intensity, "animated-decode-failed");
                }

                // Evaluate the sampled frame BEFORE applying post-frame disposal.
                if (f == indices[samplePos])
                {
                    using var small = canvas.Resize(targetInfo, FastHeuristicSampling);
                    if (small is null)
                    {
                        return FailClosedAnimated(intensity, "animated-resize-failed");
                    }

                    using var oriented = ApplyExifOrientation(small, codec.EncodedOrigin, out _);
                    var span = oriented.GetPixelSpan();
                    if (span.Length < TotalPixels * 4)
                    {
                        return FailClosedAnimated(intensity, "animated-resize-failed");
                    }

                    var dest64 = rgba64.AsSpan(0, TotalPixels * 4);
                    span.Slice(0, TotalPixels * 4).CopyTo(dest64);
                    CompositeUnpremulOntoWhite(dest64);
                    var frameResult = AnalyzeRgba64x64(dest64, intensity);

                    if (worst is null ||
                        frameResult.Action > worst.Value.Action ||
                        (frameResult.Action == worst.Value.Action && frameResult.ExposureScore0To100 > worst.Value.ExposureScore0To100))
                    {
                        worst = frameResult;
                    }

                    if (worst.Value.Action == PixelVerdictAction.Block)
                        return worst.Value;

                    samplePos++;
                }

                if (samplePos >= sampleCount)
                    break;

                // Apply post-frame DisposalMethod for subsequent frames.
                if (disposal == SKCodecAnimationDisposalMethod.RestoreBackgroundColor)
                {
                    var rect = ResolveClampedFrameRect(frameInfos, f, decodeInfo.Width, decodeInfo.Height);
                    if (rect.Left == 0 && rect.Top == 0 && rect.Width == decodeInfo.Width && rect.Height == decodeInfo.Height)
                    {
                        canvas.Erase(SKColors.Transparent);
                        materializedFrame = -1;
                    }
                    else if (!rect.IsEmpty)
                    {
                        canvas.Erase(SKColors.Transparent, rect);
                        // Canvas retains prior pixels outside rect; keep materializedFrame aligned for delta compositing.
                    }
                }
                else if (disposal == SKCodecAnimationDisposalMethod.RestorePrevious && hasRestoreBackup && restoreBackup is not null)
                {
                    restoreBackup.AsSpan(0, canvasByteCount).CopyTo(canvas.GetPixelSpan().Slice(0, canvasByteCount));
                    materializedFrame = prevMaterializedFrame;
                }
            }

            if (worst is null)
                return FailClosedAnimated(intensity, "animated-no-evaluated-frame");

            if (sawIncompleteInput && worst.Value.Action == PixelVerdictAction.Allow)
                return FailClosedAnimated(intensity, "animated-incomplete-input");

            return worst.Value;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rgba64);
            if (restoreBackup is not null)
                ArrayPool<byte>.Shared.Return(restoreBackup);
        }
    }

    /// <summary>
    /// Resolves the recursive <c>RequiredFrame</c> dependency chain for <paramref name="targetFrame"/>
    /// in ascending decode order [rootKeyframe, ..., targetFrame], with cycle and depth guards.
    /// </summary>
    internal static int ResolveFrameDependencyChain(
        SKCodecFrameInfo[]? frameInfos,
        int targetFrame,
        Span<int> dest)
    {
        if (dest.IsEmpty || targetFrame < 0)
            return 0;

        if (frameInfos is null || targetFrame >= frameInfos.Length)
        {
            dest[0] = targetFrame;
            return 1;
        }

        int count = 0;
        int cur = targetFrame;
        while (cur >= 0 && count < dest.Length)
        {
            dest[count++] = cur;
            int req = cur < frameInfos.Length ? frameInfos[cur].RequiredFrame : -1;
            // Stop at independent keyframe or guard against invalid/cyclic back-references
            if (req < 0 || req >= cur)
                break;
            cur = req;
        }

        // Reverse in-place so root keyframe is at index 0 and targetFrame is last
        dest.Slice(0, count).Reverse();
        return count;
    }

    /// <summary>
    /// Resolves the <c>RequiredFrame</c> dependency chain and reports whether <paramref name="dest"/> truncated the chain.
    /// </summary>
    internal static bool TryResolveFrameDependencyChain(
        SKCodecFrameInfo[]? frameInfos,
        int targetFrame,
        Span<int> dest,
        out int count,
        out bool truncated)
    {
        count = 0;
        truncated = false;
        if (dest.IsEmpty || targetFrame < 0)
            return false;

        if (frameInfos is null || targetFrame >= frameInfos.Length)
        {
            dest[0] = targetFrame;
            count = 1;
            return true;
        }

        int cur = targetFrame;
        while (cur >= 0)
        {
            if (count >= dest.Length)
            {
                truncated = true;
                break;
            }
            dest[count++] = cur;
            int req = cur < frameInfos.Length ? frameInfos[cur].RequiredFrame : -1;
            if (req < 0 || req >= cur)
                break;
            cur = req;
        }

        dest.Slice(0, count).Reverse();
        return count > 0;
    }

    /// <summary>
    /// Computes up to <paramref name="dest"/>.Length deduplicated, sorted frame indices spanning
    /// [0, frameCount - 1] (always including {0, 1, N-1} plus uniform intermediate samples).
    /// Supports both legacy 6-slot spans and enhanced 12+ slot spans.
    /// </summary>
    internal static int BuildUniformAnimatedFrameIndices(int frameCount, Span<int> dest)
    {
        if (frameCount <= 0 || dest.IsEmpty) return 0;

        int maxSamples = Math.Min(frameCount, dest.Length);
        int count = 0;

        static void TryAddTo(Span<int> target, ref int targetCount, int totalFrames, int candidate)
        {
            if (targetCount >= target.Length) return;
            int idx = Math.Clamp(candidate, 0, totalFrames - 1);
            for (int j = 0; j < targetCount; j++)
            {
                if (target[j] == idx) return;
            }
            target[targetCount++] = idx;
        }

        if (frameCount <= dest.Length)
        {
            for (int i = 0; i < frameCount; i++)
                dest[count++] = i;
            return count;
        }

        // Always anchor frame 0, frame 1 (immediate clean-frame-0 bypass check), and final frame N-1.
        TryAddTo(dest, ref count, frameCount, 0);
        TryAddTo(dest, ref count, frameCount, 1);
        TryAddTo(dest, ref count, frameCount, frameCount - 1);

        // LOW-42 (SCR-20261226-22): 3 anchor frames (0, 1, N-1) are already placed, so interior slots = maxSamples - 3.
        int interiorSlots = maxSamples - 3;
        if (interiorSlots > 0)
        {
            for (int k = 1; k <= interiorSlots && count < maxSamples; k++)
            {
                int idx = (int)Math.Round((double)k * (frameCount - 1) / (interiorSlots + 1));
                TryAddTo(dest, ref count, frameCount, idx);
            }
        }

        dest.Slice(0, count).Sort();
        return count;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void CompositePixelOntoWhite(
        byte r, byte g, byte b, byte a,
        out byte outR, out byte outG, out byte outB)
    {
        if (a == 255)
        {
            outR = r;
            outG = g;
            outB = b;
            return;
        }
        int inv = 255 - a;
        outR = (byte)((r * a + 255 * inv) / 255);
        outG = (byte)((g * a + 255 * inv) / 255);
        outB = (byte)((b * a + 255 * inv) / 255);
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
    /// Computes the maximum skin-pixel ratio across overlapping 16x16 windows (stride 8, 7x7 = 49 windows,
    /// which is a strict superset of the 4x4 16-cell grid) using <see cref="IsSkinCalibrated"/>.
    /// Neutralizes Padding/Border Dilution attacks AND captures boundary-straddling subjects in C6 crowds.
    /// </summary>
    internal static double ComputePeak4x4CellSkinRatio(ReadOnlySpan<byte> rgba64x64)
    {
        var defaultCal = ModestyCalibrationTable.Default.Lookup(50.0);
        return ComputePeak4x4CellSkinRatio(rgba64x64, in defaultCal);
    }

    internal static double ComputePeak4x4CellSkinRatio(
        ReadOnlySpan<byte> rgba64x64,
        in PixelCalibrationPoint cal)
    {
        if (rgba64x64.Length < TotalPixels * 4) return 0.0;

        // Accumulate into an 8x8 sub-grid (each sub-cell is 8x8 pixels = 64 px),
        // then evaluate all 7x7 = 49 overlapping 2x2 sub-cell windows (= 16x16 px at stride 8) in O(1)!
        Span<int> subSkin = stackalloc int[64];
        Span<int> subOpaque = stackalloc int[64];
        subSkin.Clear();
        subOpaque.Clear();

        for (int y = 0; y < Grid; y++)
        {
            int sy = y >> 3; // 0..7
            int rowBase = y * Grid;
            for (int x = 0; x < Grid; x++)
            {
                int off = (rowBase + x) << 2;
                byte a = rgba64x64[off + 3];
                if (a < 16) continue; // exclude transparent padding from denominator

                int subIdx = (sy << 3) | (x >> 3);
                subOpaque[subIdx]++;

                CompositePixelOntoWhite(
                    rgba64x64[off], rgba64x64[off + 1], rgba64x64[off + 2], a,
                    out byte r, out byte g, out byte b);

                if (IsSkinCalibrated(r, g, b, in cal))
                    subSkin[subIdx]++;
            }
        }

        double peak = 0.0;
        for (int wy = 0; wy < 7; wy++)
        {
            for (int wx = 0; wx < 7; wx++)
            {
                int i00 = (wy << 3) | wx;
                int i01 = i00 + 1;
                int i10 = i00 + 8;
                int i11 = i10 + 1;

                int opaque = subOpaque[i00] + subOpaque[i01] + subOpaque[i10] + subOpaque[i11];
                if (opaque >= 16)
                {
                    int skin = subSkin[i00] + subSkin[i01] + subSkin[i10] + subSkin[i11];
                    double ratio = (double)skin / opaque;
                    if (ratio > peak) peak = ratio;
                }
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

            using var oriented = ApplyExifOrientation(resized, codec.EncodedOrigin, out _);
            var rgba = oriented.GetPixelSpan();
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
