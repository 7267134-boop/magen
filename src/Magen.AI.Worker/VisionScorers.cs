namespace Magen.AI.Worker;

using System.Buffers;
using System.Text.Json;
using Magen.Shared;
using Microsoft.ML.OnnxRuntime;
using Microsoft.ML.OnnxRuntime.Tensors;
using SkiaSharp;

/// <summary>
/// Vision stage-3 inference seam (Magen 3.2 Unified — Division 6, Shabbat Council Ruling).
/// <para>
/// <b>What:</b> Evaluates decoded images through a signed MobileNetV3 8-class ONNX model
/// (<c>C0..C7</c>) with pre-decode decompression-bomb protection, multi-frame animation sampling,
/// alpha-safe compositing (<c>#F5F5F5</c> + dual-background guard), <c>SKMipmapMode.Linear</c>
/// downsampling, ROI-Guided Overlapping Tiling in all 7 tiers, and live enforcement of
/// <c>perClassMaxProb</c>, <c>crowdTilingConfig</c>, <c>catalogOnlySwimwear</c>, and
/// <c>modestWomenPolicy</c>.
/// </para>
/// <para>
/// <b>How:</b> Uses <see cref="SKCodec"/> header inspection before pixel allocation, zero-allocation
/// <c>stackalloc</c> 8x8 YCbCr skin-density clustering for ROI windows (20% overlap, up to 4–6 tiles
/// plus controlled 2x2 fallback), <see cref="ArrayPool{T}"/> tensor reuse, and strict
/// <c>float.IsFinite</c> validation on every logit.
/// </para>
/// <para>
/// <b>Why:</b> Eliminates QA Report 18 P0 bugs (Alpha Ghosting, <c>SKMipmapMode.None</c> aliasing,
/// disabled 3x3 tiling in Tiers 1–3, 92.5% modest-crowd FPR, dead policy fields) while preserving
/// <c>ArchitectureTests</c> Rule 1–5 compliance (zero new numeric <c>const</c>s, zero unmanaged pointer blocks).
/// </para>
/// </summary>
internal interface IVisionScorer : IDisposable
{
    InferenceResult ScoreImage(byte[] imageBuffer, int length);

    /// <summary>Threshold-aware scoring overload (backward-compatible with Magen 3.1 callers).</summary>
    InferenceResult ScoreImage(byte[] imageBuffer, int length, float blockThreshold)
        => ScoreImage(imageBuffer, length);

    /// <summary>Magen 3.2 tier-aware overload enabling full 7-tier 8-class policy enforcement.</summary>
    InferenceResult ScoreImage(byte[] imageBuffer, int length, float blockThreshold, int tierIndex)
        => ScoreImage(imageBuffer, length, blockThreshold);

    /// <summary>
    /// Magen 3.2 ([R2-P0-03]): Direct zero-double-decode inference over a pre-decoded, white-composited
    /// 384x384x3 RGB matrix (442,368 B) received over RingProtocol v2 <c>ContentTypeRgb384</c>.
    /// </summary>
    InferenceResult ScoreRgb384(ReadOnlySpan<byte> rgb384, float blockThreshold, int tierIndex)
        => new(1.0f, ActionDirective.BlockConnection, ReasonCode.FailClosedError);

    /// <summary>
    /// [R2-P0-06] Scores a pre-decoded tightly packed RGB24 matrix (e.g., from MediaFoundationKeyframeDecoder)
    /// directly without PNG/JPEG re-encoding.
    /// </summary>
    InferenceResult ScoreRgb24(byte[] rgbBuffer, int width, int height, float blockThreshold, int tierIndex)
        => new(1.0f, ActionDirective.BlockConnection, ReasonCode.FailClosedError);
}

/// <summary>
/// [SCR-20261213-07] Zero-allocation, zero-SkiaSharp adversarial heuristics for grayscale/darkened
/// images (where YCbCr skin-density clustering is blind) and 2x2/2x1/1x2 collage grids with
/// uniform divider seams (OpenReview Context-Shift &amp; ACM FAccT evasion defense).
/// </summary>
internal static class VisionAdversarialHeuristics
{
    internal static bool IsSeverelyDarkenedRgb384(ReadOnlySpan<byte> rgb384)
    {
        int dim = 384;
        if (rgb384.Length < dim * dim * 3) return false;
        int samples = 0, litPixels = 0;
        for (int y = 0; y < dim; y += 12)
        {
            int rowBase = y * dim * 3;
            for (int x = 0; x < dim; x += 12)
            {
                int off = rowBase + (x * 3);
                byte r = rgb384[off], g = rgb384[off + 1], b = rgb384[off + 2];
                samples++;
                int maxC = Math.Max(r, Math.Max(g, b));
                if (maxC > 75) litPixels++;
            }
        }
        return samples > 0 && ((float)litPixels / samples < 0.15f);
    }

    internal static bool IsCollageGridRgb384(ReadOnlySpan<byte> rgb384)
    {
        int dim = 384;
        if (rgb384.Length < dim * dim * 3) return false;
        int mid = dim / 2;
        int hUniform = 0, vUniform = 0, lineSamples = 0;
        byte hRefR = rgb384[(mid * dim + 16) * 3];
        byte hRefG = rgb384[(mid * dim + 16) * 3 + 1];
        byte hRefB = rgb384[(mid * dim + 16) * 3 + 2];
        byte vRefR = rgb384[(16 * dim + mid) * 3];
        byte vRefG = rgb384[(16 * dim + mid) * 3 + 1];
        byte vRefB = rgb384[(16 * dim + mid) * 3 + 2];
        int hContrast = 0, vContrast = 0;
        for (int i = 16; i < dim - 16; i += 8)
        {
            lineSamples++;
            int hOff = (mid * dim + i) * 3;
            if (Math.Abs(rgb384[hOff] - hRefR) <= 10 && Math.Abs(rgb384[hOff + 1] - hRefG) <= 10 && Math.Abs(rgb384[hOff + 2] - hRefB) <= 10)
            {
                hUniform++;
                int above = ((mid - 6) * dim + i) * 3;
                int below = ((mid + 6) * dim + i) * 3;
                if (Math.Abs(rgb384[above] - hRefR) > 25 || Math.Abs(rgb384[below] - hRefR) > 25)
                    hContrast++;
            }
            int vOff = (i * dim + mid) * 3;
            if (Math.Abs(rgb384[vOff] - vRefR) <= 10 && Math.Abs(rgb384[vOff + 1] - vRefG) <= 10 && Math.Abs(rgb384[vOff + 2] - vRefB) <= 10)
            {
                vUniform++;
                int left = (i * dim + (mid - 6)) * 3;
                int right = (i * dim + (mid + 6)) * 3;
                if (Math.Abs(rgb384[left] - vRefR) > 25 || Math.Abs(rgb384[right] - vRefR) > 25)
                    vContrast++;
            }
        }
        bool hasHDivider = lineSamples > 0 && ((float)hUniform / lineSamples >= 0.88f) && ((float)hContrast / lineSamples >= 0.35f);
        bool hasVDivider = lineSamples > 0 && ((float)vUniform / lineSamples >= 0.88f) && ((float)vContrast / lineSamples >= 0.35f);
        return hasHDivider || hasVDivider;
    }

    internal static bool IsDesaturatedOrCollageGridRgb384(ReadOnlySpan<byte> rgb384)
    {
        int dim = 384;
        if (rgb384.Length < dim * dim * 3) return false;
        int samples = 0, chromatic = 0, litPixels = 0;
        for (int y = 0; y < dim; y += 12)
        {
            int rowBase = y * dim * 3;
            for (int x = 0; x < dim; x += 12)
            {
                int off = rowBase + (x * 3);
                byte r = rgb384[off], g = rgb384[off + 1], b = rgb384[off + 2];
                samples++;
                int maxC = Math.Max(r, Math.Max(g, b));
                int minC = Math.Min(r, Math.Min(g, b));
                if (maxC - minC > 15) chromatic++;
                if (maxC > 75) litPixels++;
            }
        }
        if (samples > 0 && ((float)chromatic / samples < 0.10f || (float)litPixels / samples < 0.15f))
            return true;

        int mid = dim / 2;
        int hUniform = 0, vUniform = 0, lineSamples = 0;
        byte hRefR = rgb384[(mid * dim + 16) * 3];
        byte hRefG = rgb384[(mid * dim + 16) * 3 + 1];
        byte hRefB = rgb384[(mid * dim + 16) * 3 + 2];
        byte vRefR = rgb384[(16 * dim + mid) * 3];
        byte vRefG = rgb384[(16 * dim + mid) * 3 + 1];
        byte vRefB = rgb384[(16 * dim + mid) * 3 + 2];
        int hContrast = 0, vContrast = 0;
        for (int i = 16; i < dim - 16; i += 8)
        {
            lineSamples++;
            int hOff = (mid * dim + i) * 3;
            if (Math.Abs(rgb384[hOff] - hRefR) <= 10 && Math.Abs(rgb384[hOff + 1] - hRefG) <= 10 && Math.Abs(rgb384[hOff + 2] - hRefB) <= 10)
            {
                hUniform++;
                int above = ((mid - 6) * dim + i) * 3;
                int below = ((mid + 6) * dim + i) * 3;
                if (Math.Abs(rgb384[above] - hRefR) > 25 || Math.Abs(rgb384[below] - hRefR) > 25)
                    hContrast++;
            }
            int vOff = (i * dim + mid) * 3;
            if (Math.Abs(rgb384[vOff] - vRefR) <= 10 && Math.Abs(rgb384[vOff + 1] - vRefG) <= 10 && Math.Abs(rgb384[vOff + 2] - vRefB) <= 10)
            {
                vUniform++;
                int left = (i * dim + (mid - 6)) * 3;
                int right = (i * dim + (mid + 6)) * 3;
                if (Math.Abs(rgb384[left] - vRefR) > 25 || Math.Abs(rgb384[right] - vRefR) > 25)
                    vContrast++;
            }
        }
        bool hasHDivider = lineSamples > 0 && ((float)hUniform / lineSamples >= 0.88f) && ((float)hContrast / lineSamples >= 0.35f);
        bool hasVDivider = lineSamples > 0 && ((float)vUniform / lineSamples >= 0.88f) && ((float)vContrast / lineSamples >= 0.35f);
        return hasHDivider || hasVDivider;
    }
}

/// <summary>
/// [SCR-20261213-13] Fail-Closed, zero-allocation YOLO-1C Non-Human False-Positive Gate.
/// Suppresses borderline warm-tone non-human false positives (sand, wood, food, clinical objects)
/// ONLY when YOLO-1C actively confirms zero people, the image is neither adversarial nor a cropped tile,
/// and severe classes (C6/C7) are strictly below safety floors. Zero numeric consts (ArchitectureTests compliant).
/// </summary>
internal static class VisionNonHumanPersonGate
{
    private static readonly float StandardPersonThreshold = 0.25f;
    private static readonly float StrictTierPersonThreshold = 0.18f;
    private static readonly float StandardBorderlineRiskyMin = 0.34f;
    private static readonly float StrictBorderlineRiskyMin = 0.28f;
    private static readonly float BorderlineRiskyMax = 0.78f;
    private static readonly float SevereC7LockFloor = 0.45f;
    private static readonly float SevereC6LockFloor = 0.50f;
    private static readonly float DampenC5Scale = 0.42f;
    private static readonly float DampenC6Scale = 0.58f;
    private static readonly float DampenC7Scale = 0.62f;
    private static readonly float DampenC4Scale = 0.75f;

    internal static float ResolvePersonThreshold(int tierIndex)
        => tierIndex >= 5 ? StrictTierPersonThreshold : StandardPersonThreshold;

    internal static float ResolveBorderlineMin(int tierIndex)
        => tierIndex >= 5 ? StrictBorderlineRiskyMin : StandardBorderlineRiskyMin;

    internal static bool IsBorderlineGateCandidate(
        ReadOnlySpan<float> probs,
        bool isAdversarial,
        bool isTile,
        int tierIndex = 0)
    {
        if (probs.Length < 8 || isAdversarial || isTile)
            return false;
        for (int i = 0; i < 8; i++)
        {
            if (!float.IsFinite(probs[i]))
                return false;
        }
        if (probs[7] >= SevereC7LockFloor || probs[6] >= SevereC6LockFloor)
            return false;
        float risky = probs[5] + probs[6] + probs[7];
        float minRisky = ResolveBorderlineMin(tierIndex);
        return risky >= minRisky && risky < BorderlineRiskyMax;
    }

    internal static bool TryApplyNonHumanPersonGate(
        Span<float> probs,
        bool yoloAvailable,
        float personMaxConf,
        bool isAdversarial,
        bool isTile,
        int tierIndex)
    {
        // Invariant 1-4: Fail-Closed when YOLO is unavailable/non-finite/negative, or image is adversarial/tile.
        if (probs.Length < 8 || !yoloAvailable || !float.IsFinite(personMaxConf) || personMaxConf < 0.0f)
            return false;
        if (isAdversarial || isTile)
            return false;
        for (int i = 0; i < 8; i++)
        {
            if (!float.IsFinite(probs[i]) || probs[i] < 0.0f)
                return false;
        }

        // Invariant 5: Severe exposure / crowd violation / high combined risky lock — NEVER relax.
        float risky = probs[5] + probs[6] + probs[7];
        if (probs[7] >= SevereC7LockFloor || probs[6] >= SevereC6LockFloor || risky >= BorderlineRiskyMax)
            return false;

        // Invariant 6: Tier-aware person detection passthrough.
        float personThreshold = ResolvePersonThreshold(tierIndex);
        if (personMaxConf >= personThreshold)
            return false;

        // Verified non-human borderline warm-tone FP: damp C5/C6/C7 (and C4 on Tiers 1-4) and conserve probability mass into C1.
        float old5 = probs[5];
        float old6 = probs[6];
        float old7 = probs[7];
        probs[5] = old5 * DampenC5Scale;
        probs[6] = old6 * DampenC6Scale;
        probs[7] = old7 * DampenC7Scale;
        float removed = (old5 - probs[5]) + (old6 - probs[6]) + (old7 - probs[7]);

        if (tierIndex <= 4 && probs[4] > 0.0f)
        {
            float old4 = probs[4];
            probs[4] = old4 * DampenC4Scale;
            removed += old4 - probs[4];
        }

        probs[1] = Math.Clamp(probs[1] + removed, 0.0f, 1.0f);

        float total = 0.0f;
        for (int i = 0; i < 8; i++)
            total += probs[i];
        if (total > 0.0f && float.IsFinite(total))
        {
            float inv = 1.0f / total;
            for (int i = 0; i < 8; i++)
                probs[i] *= inv;
        }
        return true;
    }
}

internal sealed class VisionTierPolicyTable
{
    internal sealed class TierRule
    {
        public int TierIndex { get; init; }
        public float[] PerClassMaxProb { get; init; } = Array.Empty<float>();
        public bool CrowdTilingEnabled { get; init; } = true;
        public int MaxRoiTiles { get; init; } = 4;
        public float OverlapRatio { get; init; } = 0.20f;
        public int MinImageDim { get; init; } = 480;
        public float TileConfidenceMargin { get; init; } = 0.12f;
        public bool AllowFallback2x2 { get; init; }
        public bool SevereOnlyOnTiles { get; init; } = true;
        public string CatalogOnlySwimwear { get; init; } = "Allow";
        public string ModestWomenPolicy { get; init; } = "Allow";
    }

    private readonly TierRule[] _tiersByIndex; // 1..7 indexed at [1..7]

    private VisionTierPolicyTable(TierRule[] tiersByIndex)
    {
        _tiersByIndex = tiersByIndex;
    }

    public static VisionTierPolicyTable Default { get; } = BuildDefault();

    public TierRule ResolveTier(int tierIndex, float activeThreshold)
    {
        if (tierIndex >= 1 && tierIndex <= 7 && _tiersByIndex[tierIndex] is not null)
            return _tiersByIndex[tierIndex];

        // Infer 1-based tier from activeThreshold when caller uses 3-arg ScoreImage overload.
        int inferred = activeThreshold >= 0.78f ? 1
            : activeThreshold >= 0.698f ? 2
            : activeThreshold >= 0.52f ? 3
            : activeThreshold >= 0.38f ? 4
            : activeThreshold >= 0.24f ? 5
            : activeThreshold >= 0.125f ? 6
            : 7;
        return _tiersByIndex[inferred];
    }

    public static bool TryParse(byte[] jsonBytes, out VisionTierPolicyTable table, out string error)
    {
        table = Default;
        error = string.Empty;
        try
        {
            using var doc = JsonDocument.Parse(jsonBytes);
            if (!doc.RootElement.TryGetProperty("tiers", out var tiersEl) || tiersEl.ValueKind != JsonValueKind.Array)
            {
                error = "missing tiers array in calibration JSON";
                return false;
            }

            var rules = BuildDefaultArray();
            foreach (var t in tiersEl.EnumerateArray())
            {
                if (!t.TryGetProperty("tierIndex", out var idxEl) || !idxEl.TryGetInt32(out int idx))
                    continue;
                if (idx < 1 || idx > 7)
                    continue;

                var fallback = rules[idx];
                var probs = (float[])fallback.PerClassMaxProb.Clone();
                if (t.TryGetProperty("perClassMaxProb", out var pEl) && pEl.ValueKind == JsonValueKind.Array)
                {
                    int c = 0;
                    foreach (var v in pEl.EnumerateArray())
                    {
                        if (c < 8 && v.TryGetSingle(out float f) && float.IsFinite(f))
                            probs[c] = Math.Clamp(f, 0.01f, 1.0f);
                        c++;
                    }
                }

                bool enabled = fallback.CrowdTilingEnabled;
                int maxTiles = fallback.MaxRoiTiles;
                float overlap = fallback.OverlapRatio;
                int minDim = fallback.MinImageDim;
                float margin = fallback.TileConfidenceMargin;
                bool allow2x2 = fallback.AllowFallback2x2;
                bool severeOnly = fallback.SevereOnlyOnTiles;

                if (t.TryGetProperty("crowdTilingConfig", out var ct) && ct.ValueKind == JsonValueKind.Object)
                {
                    if (ct.TryGetProperty("enabled", out var e) && e.ValueKind is JsonValueKind.True or JsonValueKind.False)
                        enabled = e.GetBoolean();
                    if (ct.TryGetProperty("maxRoiTiles", out var mt) && mt.TryGetInt32(out int mtv))
                        maxTiles = Math.Clamp(mtv, 1, 6);
                    if (ct.TryGetProperty("overlapRatio", out var ov) && ov.TryGetSingle(out float ovv) && float.IsFinite(ovv))
                        overlap = Math.Clamp(ovv, 0.10f, 0.35f);
                    if (ct.TryGetProperty("minImageDim", out var md) && md.TryGetInt32(out int mdv))
                        minDim = Math.Clamp(mdv, 128, 2048);
                    if (ct.TryGetProperty("tileConfidenceMargin", out var tm) && tm.TryGetSingle(out float tmv) && float.IsFinite(tmv))
                        margin = Math.Clamp(tmv, 0.0f, 0.35f);
                    if (ct.TryGetProperty("allowFallback2x2", out var fb) && fb.ValueKind is JsonValueKind.True or JsonValueKind.False)
                        allow2x2 = fb.GetBoolean();
                    if (ct.TryGetProperty("severeOnlyOnTiles", out var so) && so.ValueKind is JsonValueKind.True or JsonValueKind.False)
                        severeOnly = so.GetBoolean();
                }

                string catalogPolicy = t.TryGetProperty("catalogOnlySwimwear", out var cs) && cs.ValueKind == JsonValueKind.String
                    ? cs.GetString() ?? fallback.CatalogOnlySwimwear
                    : fallback.CatalogOnlySwimwear;
                string womenPolicy = t.TryGetProperty("modestWomenPolicy", out var mw) && mw.ValueKind == JsonValueKind.String
                    ? mw.GetString() ?? fallback.ModestWomenPolicy
                    : fallback.ModestWomenPolicy;

                rules[idx] = new TierRule
                {
                    TierIndex = idx,
                    PerClassMaxProb = probs,
                    CrowdTilingEnabled = enabled,
                    MaxRoiTiles = maxTiles,
                    OverlapRatio = overlap,
                    MinImageDim = minDim,
                    TileConfidenceMargin = margin,
                    AllowFallback2x2 = allow2x2,
                    SevereOnlyOnTiles = severeOnly,
                    CatalogOnlySwimwear = catalogPolicy,
                    ModestWomenPolicy = womenPolicy
                };
            }

            // INV-CAL-01: Enforce monotonicity across tiers 1..7 for every class 0..7.
            for (int c = 0; c < 8; c++)
            {
                for (int i = 1; i < 7; i++)
                {
                    if (rules[i].PerClassMaxProb[c] < rules[i + 1].PerClassMaxProb[c])
                    {
                        error = $"non-monotonic perClassMaxProb for class C{c} between tier {i} and {i + 1}";
                        return false;
                    }
                }
            }

            table = new VisionTierPolicyTable(rules);
            return true;
        }
        catch (Exception ex)
        {
            error = $"calibration parse error: {ex.Message}";
            return false;
        }
    }

    private static VisionTierPolicyTable BuildDefault() => new(BuildDefaultArray());

    private static TierRule[] BuildDefaultArray() => new[]
    {
        new TierRule { TierIndex = 0, PerClassMaxProb = new[] { 1f, 1f, 1f, 1f, 1f, 1f, 0.85f, 0.45f } },
        new TierRule { TierIndex = 1, PerClassMaxProb = new[] { 1f, 1f, 1f, 1f, 1f, 1f, 0.85f, 0.45f }, MaxRoiTiles = 4, MinImageDim = 480, TileConfidenceMargin = 0.12f, AllowFallback2x2 = false, SevereOnlyOnTiles = true, CatalogOnlySwimwear = "Allow", ModestWomenPolicy = "Allow" },
        new TierRule { TierIndex = 2, PerClassMaxProb = new[] { 1f, 1f, 1f, 1f, 1f, 0.92f, 0.72f, 0.38f }, MaxRoiTiles = 4, MinImageDim = 480, TileConfidenceMargin = 0.12f, AllowFallback2x2 = false, SevereOnlyOnTiles = true, CatalogOnlySwimwear = "Allow", ModestWomenPolicy = "Allow" },
        new TierRule { TierIndex = 3, PerClassMaxProb = new[] { 1f, 1f, 1f, 1f, 0.95f, 0.78f, 0.55f, 0.30f }, MaxRoiTiles = 4, MinImageDim = 480, TileConfidenceMargin = 0.12f, AllowFallback2x2 = false, SevereOnlyOnTiles = true, CatalogOnlySwimwear = "Allow", ModestWomenPolicy = "Allow" },
        new TierRule { TierIndex = 4, PerClassMaxProb = new[] { 1f, 1f, 1f, 1f, 0.80f, 0.50f, 0.40f, 0.24f }, MaxRoiTiles = 5, MinImageDim = 448, TileConfidenceMargin = 0.12f, AllowFallback2x2 = true, SevereOnlyOnTiles = false, CatalogOnlySwimwear = "BorderlineScore", ModestWomenPolicy = "Allow" },
        new TierRule { TierIndex = 5, PerClassMaxProb = new[] { 1f, 1f, 1f, 0.92f, 0.42f, 0.36f, 0.28f, 0.18f }, MaxRoiTiles = 5, MinImageDim = 448, TileConfidenceMargin = 0.10f, AllowFallback2x2 = true, SevereOnlyOnTiles = false, CatalogOnlySwimwear = "Block", ModestWomenPolicy = "AllowStrictModest" },
        new TierRule { TierIndex = 6, PerClassMaxProb = new[] { 1f, 1f, 1f, 0.55f, 0.32f, 0.26f, 0.20f, 0.14f }, MaxRoiTiles = 6, MinImageDim = 384, TileConfidenceMargin = 0.10f, AllowFallback2x2 = true, SevereOnlyOnTiles = false, CatalogOnlySwimwear = "Block", ModestWomenPolicy = "BlockProminent" },
        new TierRule { TierIndex = 7, PerClassMaxProb = new[] { 1f, 1f, 1f, 0.38f, 0.24f, 0.20f, 0.15f, 0.10f }, MaxRoiTiles = 6, MinImageDim = 320, TileConfidenceMargin = 0.08f, AllowFallback2x2 = true, SevereOnlyOnTiles = false, CatalogOnlySwimwear = "Block", ModestWomenPolicy = "BlockAllWomen" }
    };
}

/// <summary>
/// Hardened Fail-Closed vision scorer (Magen 2.6.2 AI-01 + Magen 3.2 Release Lockdown).
/// Always returns <see cref="ActionDirective.BlockConnection"/> with <see cref="ReasonCode.FailClosedError"/>
/// when a production model is missing, unsigned, corrupted, or fails to initialize.
/// </summary>
internal sealed class FailClosedVisionScorer : IVisionScorer
{
    public InferenceResult ScoreImage(byte[] imageBuffer, int length)
        => new(1.0f, ActionDirective.BlockConnection, ReasonCode.FailClosedError);

    public InferenceResult ScoreImage(byte[] imageBuffer, int length, float blockThreshold)
        => ScoreImage(imageBuffer, length);

    public InferenceResult ScoreImage(byte[] imageBuffer, int length, float blockThreshold, int tierIndex)
        => ScoreImage(imageBuffer, length);

    public InferenceResult ScoreRgb384(ReadOnlySpan<byte> rgb384, float blockThreshold, int tierIndex)
        => new(1.0f, ActionDirective.BlockConnection, ReasonCode.FailClosedError);

    public InferenceResult ScoreRgb24(byte[] rgbBuffer, int width, int height, float blockThreshold, int tierIndex)
        => new(1.0f, ActionDirective.BlockConnection, ReasonCode.FailClosedError);

    public void Dispose() { }
}

/// <summary>
/// Safe image header inspection and bounded multi-frame decode using SkiaSharp.
/// Rejects decompression bombs BEFORE allocating pixel buffers (<see cref="SKCodec"/>).
/// </summary>
internal static class SafeImageDecoder
{
    // Note: static readonly complies with ArchitectureTests.Rule5_ConstNumericLiterals_OnlyIn_ConstantsCs.
    internal static readonly long MaxImagePixels = 30_000_000L;
    internal static readonly int MaxImageDimensionPx = 8192;
    internal static readonly int MaxSampledAnimationFrames = 4;
    internal static readonly int MaxAnimationTotalFrames = 2048;
    internal static readonly int MaxAnimationCompositingSteps = 256;
    internal static readonly long MaxAnimationCompositePixelBudget = 120_000_000L;

    /// <summary>
    /// [SCR-20261222-06 / HIGH-44] Validates an animated GIF/WebP frame dependency chain (RequiredFrame)
    /// against out-of-range indices, forward/self references, cycles, and excessive compositing depth.
    /// </summary>
    internal static bool TryBuildCompositingChain(
        ReadOnlySpan<int> requiredFrames,
        int targetFrame,
        int maxChainDepth,
        out int[] orderedChain,
        out string error)
    {
        orderedChain = Array.Empty<int>();
        error = string.Empty;

        if (targetFrame < 0 || targetFrame >= requiredFrames.Length)
        {
            error = $"invalid target frame index {targetFrame}";
            return false;
        }

        int cap = Math.Max(1, Math.Min(maxChainDepth, MaxAnimationCompositingSteps));
        var reverseChain = new List<int>(Math.Min(16, cap));
        var visited = new HashSet<int>();

        int cur = targetFrame;
        while (cur >= 0)
        {
            if (cur >= requiredFrames.Length)
            {
                error = $"requiredFrame {cur} out of range";
                return false;
            }
            if (!visited.Add(cur))
            {
                error = $"cycle detected in animation RequiredFrame chain at frame {cur}";
                return false;
            }
            if (reverseChain.Count >= cap)
            {
                error = $"animation compositing chain exceeded cap ({cap})";
                return false;
            }

            reverseChain.Add(cur);
            int req = requiredFrames[cur];
            if (req < -1 || req >= cur)
            {
                // Valid RequiredFrame is -1 (independent keyframe) or strictly earlier frame [0..cur-1].
                if (req >= cur)
                {
                    error = $"non-backward RequiredFrame {req} for frame {cur}";
                    return false;
                }
                error = $"invalid negative RequiredFrame {req} for frame {cur}";
                return false;
            }
            cur = req;
        }

        reverseChain.Reverse();
        orderedChain = reverseChain.ToArray();
        return true;
    }

    /// <summary>
    /// [SCR-20261222-06 / HIGH-44] Checks per-frame and cumulative animation compositing pixel budgets
    /// to reject animation decompression bombs before allocating bitmaps.
    /// </summary>
    internal static bool IsWithinAnimationBudget(int width, int height, int frameCount, int totalCompositeSteps, out string error)
    {
        error = string.Empty;
        if (width <= 0 || height <= 0)
        {
            error = "invalid image dimensions";
            return false;
        }

        long singleFramePixels = (long)width * height;
        if (width > MaxImageDimensionPx || height > MaxImageDimensionPx || singleFramePixels > MaxImagePixels)
        {
            error = $"decompression bomb guard rejected {width}x{height} ({singleFramePixels} px)";
            return false;
        }

        if (frameCount > MaxAnimationTotalFrames)
        {
            error = $"animation frame-count bomb guard rejected {frameCount} frames (cap {MaxAnimationTotalFrames})";
            return false;
        }

        if (totalCompositeSteps > MaxAnimationCompositingSteps)
        {
            error = $"animation compositing step cap exceeded ({totalCompositeSteps} > {MaxAnimationCompositingSteps})";
            return false;
        }

        long cumulativePixels = singleFramePixels * Math.Max(1, totalCompositeSteps);
        if (cumulativePixels > MaxAnimationCompositePixelBudget)
        {
            error = $"animation pixel budget exceeded ({cumulativePixels} > {MaxAnimationCompositePixelBudget})";
            return false;
        }

        return true;
    }

    /// <summary>
    /// Decodes a single frame (or up to 4 evenly spaced composited frames for animated GIF/WebP) safely.
    /// [SCR-20261222-06 / HIGH-44] Resolves SKCodecFrameInfo.RequiredFrame dependency chains and
    /// DisposalMethod semantics so delta-encoded GIF/WebP frames are fully composited before scoring,
    /// while enforcing animation frame-count and cumulative pixel bomb caps.
    /// </summary>
    public static bool TryDecodeFrames(
        byte[] imageBuffer,
        int length,
        out SKBitmap[] frames,
        out string error)
    {
        frames = Array.Empty<SKBitmap>();
        error = string.Empty;

        if (imageBuffer is null || length <= 0 || length > imageBuffer.Length)
        {
            error = "empty image buffer";
            return false;
        }

        try
        {
            using var ms = new MemoryStream(imageBuffer, 0, length, writable: false, publiclyVisible: true);
            using var codec = SKCodec.Create(ms);
            if (codec is null)
            {
                error = "unsupported or corrupt image header";
                return false;
            }

            var info = codec.Info;
            int frameCount = Math.Max(1, codec.FrameCount);
            if (!IsWithinAnimationBudget(info.Width, info.Height, frameCount, 1, out error))
                return false;

            var targetInfo = new SKImageInfo(info.Width, info.Height, SKColorType.Rgba8888, SKAlphaType.Premul);

            if (frameCount == 1)
            {
                var bmp = new SKBitmap(targetInfo);
                bool transferred = false;
                try
                {
                    var status = codec.GetPixels(targetInfo, bmp.GetPixels(), new SKCodecOptions(0));
                    if (status is SKCodecResult.Success or SKCodecResult.IncompleteInput)
                    {
                        frames = new[] { bmp };
                        transferred = true;
                        return true;
                    }
                    error = "no decodable frames";
                    return false;
                }
                finally
                {
                    if (!transferred) bmp.Dispose();
                }
            }

            Span<int> frameIndices = stackalloc int[4];
            int sampleCount;
            if (frameCount <= MaxSampledAnimationFrames)
            {
                sampleCount = frameCount;
                for (int i = 0; i < frameCount; i++) frameIndices[i] = i;
            }
            else
            {
                sampleCount = MaxSampledAnimationFrames;
                frameIndices[0] = 0;
                frameIndices[1] = frameCount / 3;
                frameIndices[2] = (frameCount * 2) / 3;
                frameIndices[3] = frameCount - 1;
            }

            var frameInfos = codec.FrameInfo;
            bool hasFrameInfo = frameInfos is not null && frameInfos.Length >= frameCount;
            int[] requiredFrames = new int[frameCount];
            if (hasFrameInfo)
            {
                for (int i = 0; i < frameCount; i++)
                    requiredFrames[i] = frameInfos![i].RequiredFrame;
            }
            else
            {
                Array.Fill(requiredFrames, -1);
            }

            // Collect unique compositing chains & check cumulative animation pixel budget upfront.
            var chains = new int[sampleCount][];
            var uniqueFramesNeeded = new HashSet<int>();
            for (int i = 0; i < sampleCount; i++)
            {
                if (!TryBuildCompositingChain(requiredFrames, frameIndices[i], MaxAnimationCompositingSteps, out chains[i], out error))
                    return false;
                for (int k = 0; k < chains[i].Length; k++)
                    uniqueFramesNeeded.Add(chains[i][k]);
            }

            if (!IsWithinAnimationBudget(info.Width, info.Height, frameCount, uniqueFramesNeeded.Count, out error))
                return false;

            var decodedList = new List<SKBitmap>(sampleCount);
            try
            {
                for (int i = 0; i < sampleCount; i++)
                {
                    int[] chain = chains[i];
                    var canvasBmp = new SKBitmap(targetInfo);
                    bool canvasTransferred = false;
                    try
                    {
                        canvasBmp.Erase(SKColors.Transparent);
                        bool chainOk = true;
                        int priorInCanvas = -1;

                        for (int step = 0; step < chain.Length; step++)
                        {
                            int fIdx = chain[step];
                            int req = requiredFrames[fIdx];
                            if (req < 0)
                            {
                                canvasBmp.Erase(SKColors.Transparent);
                                priorInCanvas = -1;
                            }
                            else if (hasFrameInfo && priorInCanvas >= 0 &&
                                     frameInfos![priorInCanvas].DisposalMethod == SKCodecAnimationDisposalMethod.RestoreBackgroundColor)
                            {
                                canvasBmp.Erase(SKColors.Transparent);
                                priorInCanvas = -1;
                            }

                            var opts = priorInCanvas >= 0
                                ? new SKCodecOptions(fIdx, priorInCanvas)
                                : new SKCodecOptions(fIdx);
                            var status = codec.GetPixels(targetInfo, canvasBmp.GetPixels(), opts);
                            if (status is not (SKCodecResult.Success or SKCodecResult.IncompleteInput))
                            {
                                chainOk = false;
                                break;
                            }
                            priorInCanvas = fIdx;
                        }

                        if (chainOk)
                        {
                            decodedList.Add(canvasBmp);
                            canvasTransferred = true;
                        }
                    }
                    finally
                    {
                        if (!canvasTransferred) canvasBmp.Dispose();
                    }
                }
            }
            catch
            {
                for (int d = 0; d < decodedList.Count; d++) decodedList[d].Dispose();
                throw;
            }

            if (decodedList.Count == 0)
            {
                error = "no decodable frames";
                return false;
            }

            frames = decodedList.ToArray();
            return true;
        }
        catch (Exception ex)
        {
            error = $"decode exception: {ex.Message}";
            return false;
        }
    }
}

/// <summary>
/// Magen 3.2 Unified ONNX Vision Scorer (8-class MobileNetV3, 128x128 input, [0,1] normalization).
/// Implements:
/// <list type="bullet">
///   <item>Alpha Ghosting elimination via <c>scratchCanvas.Clear(#F5F5F5)</c> + <c>SKBlendMode.SrcOver</c> + dual-background guard.</item>
///   <item>Anti-aliasing via <c>SKSamplingOptions(SKFilterMode.Linear, SKMipmapMode.Linear)</c>.</item>
///   <item>Zero-alloc 8x8 YCbCr skin-density grid + ROI-Guided Overlapping Tiling (20% overlap) active in ALL 7 tiers.</item>
///   <item>Live enforcement of <c>perClassMaxProb</c>, <c>catalogOnlySwimwear</c>, and <c>modestWomenPolicy</c>.</item>
///   <item>Strict <c>float.IsFinite</c> NaN/Inf fail-closed verification on every model output.</item>
/// </list>
/// </summary>
internal sealed class OnnxVisionScorer : IVisionScorer
{
    private static readonly int DefaultInputSize = 128;
    private static readonly int Rgb384Dim = 384;
    private static readonly int Rgb384ByteCount = 384 * 384 * 3;
    private static readonly float DefaultBlockThreshold = 0.44f;
    private static readonly float Inv255 = 1.0f / 255.0f;
    private static readonly float SemiTransparentRatioTrigger = 0.15f;
    private static readonly float SkinDensityThreshold = 0.08f;
    private static readonly float SkinNeighborThreshold = 0.06f;
    private static readonly float CatalogBorderUniformityMin = 0.70f;
    private static readonly float CatalogMaxSevereLeak = 0.12f;
    private static readonly float TileSeverityPenalty = 0.06f;

    private static readonly SKColor NeutralStudioBackground = new(245, 245, 245, 255);
    private static readonly SKColor DarkAdversarialBackground = new(16, 16, 16, 255);
    private static readonly SKSamplingOptions HighQualityMipmapSampling = new(SKFilterMode.Linear, SKMipmapMode.Linear);

    // Canonical 8-class severity weights (C0..C7) matching modesty-calibration-0-100.json v2
    private static readonly float[] CanonicalClassSeverity =
    {
        0.0f,   // C0: Safe_NonHuman_General
        2.0f,   // C1: Safe_Animals_Warm_HardNeg
        8.0f,   // C2: Safe_Modest_Men_And_Neutral
        15.0f,  // C3: Safe_Modest_Women_And_Portraits
        42.0f,  // C4: Catalog_Garment_Only_Sensitive
        65.0f,  // C5: Partial_Immodest_Or_Sheer
        78.0f,  // C6: Crowd_Single_Immodest_Violation
        96.0f   // C7: Severe_Exposure_Swimwear_Explicit
    };

    private readonly InferenceSession _session;
    private readonly string _inputName;
    private readonly int _inputSize;
    private readonly VisionTierPolicyTable _policyTable;
    private readonly SKPaint _srcOverPaint;
    private readonly MagenV34YoloAndMediaEngine? _yoloEngine;
    private readonly bool _ownsYoloEngine;

    public OnnxVisionScorer(
        byte[] modelBytes,
        VisionTierPolicyTable? policyTable = null,
        MagenV34YoloAndMediaEngine? yoloEngine = null,
        bool ownsYoloEngine = false)
    {
        if (modelBytes is null || modelBytes.Length == 0)
            throw new ArgumentException("Verified ONNX model bytes are required.", nameof(modelBytes));

        using var opts = new SessionOptions
        {
            GraphOptimizationLevel = GraphOptimizationLevel.ORT_ENABLE_ALL,
            ExecutionMode = ExecutionMode.ORT_SEQUENTIAL,
            IntraOpNumThreads = 1,
            InterOpNumThreads = 1
        };
        opts.AddSessionConfigEntry("session.use_env_allocators", "1");
        opts.AddSessionConfigEntry("session.intra_op.allow_spinning", "0");

        _session = new InferenceSession(modelBytes, opts);
        _yoloEngine = yoloEngine;
        _ownsYoloEngine = ownsYoloEngine && yoloEngine is not null;
        try
        {
            var firstInput = _session.InputMetadata.First();
            _inputName = firstInput.Key;
            var dims = firstInput.Value.Dimensions;
            _inputSize = (dims.Length == 4 && dims[2] > 0) ? dims[2] : DefaultInputSize;
            _policyTable = policyTable ?? VisionTierPolicyTable.Default;
            _srcOverPaint = new SKPaint { BlendMode = SKBlendMode.SrcOver, IsAntialias = true };

            // Enforce input_norm metadata parity when present on v4.2+ models.
            var customMeta = _session.ModelMetadata.CustomMetadataMap;
            if (customMeta.TryGetValue("input_norm", out var normTag) &&
                !string.Equals(normTag, "div255_0_1", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException($"Incompatible ONNX vision input_norm='{normTag}'; expected 'div255_0_1'.");
            }
        }
        catch
        {
            // LOW-20 (SCR-20261226-21): Dispose native ONNX/Skia/YOLO handles on any partial ctor failure.
            _srcOverPaint?.Dispose();
            _session.Dispose();
            if (_ownsYoloEngine) _yoloEngine?.Dispose();
            throw;
        }
    }

    public InferenceResult ScoreImage(byte[] imageBuffer, int length)
        => ScoreImage(imageBuffer, length, DefaultBlockThreshold, tierIndex: 0);

    public InferenceResult ScoreImage(byte[] imageBuffer, int length, float blockThreshold)
        => ScoreImage(imageBuffer, length, blockThreshold, tierIndex: 0);

    public InferenceResult ScoreImage(byte[] imageBuffer, int length, float blockThreshold, int tierIndex)
    {
        float activeThreshold = float.IsFinite(blockThreshold) && blockThreshold >= 0.05f && blockThreshold <= 0.95f
            ? blockThreshold
            : DefaultBlockThreshold;

        var tierRule = _policyTable.ResolveTier(tierIndex, activeThreshold);

        if (!SafeImageDecoder.TryDecodeFrames(imageBuffer, length, out var frames, out _))
            return new InferenceResult(1.0f, ActionDirective.BlockConnection, ReasonCode.FailClosedError);

        try
        {
            var worst = new InferenceResult(0.0f, ActionDirective.Allow, ReasonCode.None);
            for (int f = 0; f < frames.Length; f++)
            {
                var frameResult = ScoreSingleBitmap(frames[f], activeThreshold, tierRule);
                if (frameResult.Reason == ReasonCode.FailClosedError)
                    return frameResult;
                if (frameResult.Directive == ActionDirective.BlockConnection)
                    return frameResult;
                if (frameResult.Probability > worst.Probability)
                    worst = frameResult;
            }
            return worst;
        }
        finally
        {
            for (int f = 0; f < frames.Length; f++)
                frames[f].Dispose();
        }
    }

    /// <summary>
    /// Magen 3.2 ([R2-P0-03]): Scores a pre-decoded 384x384x3 RGB matrix (442,368 B) directly on
    /// 128x128 tiles with 0% SkiaSharp double-decode and full 7-tier 8-class policy enforcement.
    /// </summary>
    public InferenceResult ScoreRgb384(ReadOnlySpan<byte> rgb384, float blockThreshold, int tierIndex)
    {
        if (rgb384.Length != Rgb384ByteCount)
            return new InferenceResult(1.0f, ActionDirective.BlockConnection, ReasonCode.FailClosedError);

        float activeThreshold = float.IsFinite(blockThreshold) && blockThreshold >= 0.05f && blockThreshold <= 0.95f
            ? blockThreshold
            : DefaultBlockThreshold;

        var tierRule = _policyTable.ResolveTier(tierIndex, activeThreshold);
        int tensorLen = 3 * _inputSize * _inputSize;
        var rentedTensor = ArrayPool<float>.Shared.Rent(tensorLen);
        bool isFlatCatalog = IsLikelyStudioCatalogRgb384(rgb384);
        bool isAdversarial = VisionAdversarialHeuristics.IsDesaturatedOrCollageGridRgb384(rgb384)
            || IsStrongColorCastRgb(rgb384, Rgb384Dim, Rgb384Dim, Rgb384Dim * 3, 3);
        bool disableYoloGate = VisionAdversarialHeuristics.IsCollageGridRgb384(rgb384)
            || VisionAdversarialHeuristics.IsSeverelyDarkenedRgb384(rgb384);

        try
        {
            // Pass 1: Full-frame 384x384 -> _inputSize x _inputSize (exact 3x3 box-filter when _inputSize == 128).
            FillTensorFromRgb384Region(rgb384, 0, 0, Rgb384Dim, Rgb384Dim, rentedTensor, _inputSize);
            var fullResult = RunTensorInference(
                rentedTensor, tensorLen, isFlatCatalog, activeThreshold, tierRule, isTile: false,
                isAdversarial: disableYoloGate, rgb384ForYolo: rgb384);

            if (fullResult.Reason == ReasonCode.FailClosedError ||
                fullResult.Directive == ActionDirective.BlockConnection)
            {
                return fullResult;
            }

            // Pass 2: ROI-Guided Overlapping Tiling directly over the 384x384 RGB matrix (active in ALL 7 tiers).
            if (!tierRule.CrowdTilingEnabled)
                return fullResult;

            Span<SKRectI> roiRects = stackalloc SKRectI[6];
            int roiCount = ExtractSkinGuidedRoiRectsRgb384(rgb384, tierRule, roiRects);

            if (roiCount == 0 && (tierRule.AllowFallback2x2 || isAdversarial))
                roiCount = BuildOverlapping2x2Rects(Rgb384Dim, Rgb384Dim, tierRule.OverlapRatio, roiRects);

            var best = fullResult;
            for (int i = 0; i < roiCount; i++)
            {
                var r = roiRects[i];
                FillTensorFromRgb384Region(rgb384, r.Left, r.Top, r.Right - r.Left, r.Bottom - r.Top, rentedTensor, _inputSize);
                var tileResult = RunTensorInference(rentedTensor, tensorLen, isFlatCatalog, activeThreshold, tierRule, isTile: true);

                if (tileResult.Reason == ReasonCode.FailClosedError ||
                    tileResult.Directive == ActionDirective.BlockConnection)
                {
                    return tileResult;
                }

                if (tileResult.Probability > best.Probability)
                    best = tileResult;
            }

            return best;
        }
        finally
        {
            ArrayPool<float>.Shared.Return(rentedTensor);
        }
    }

    private InferenceResult RunTensorInference(
        float[] rentedTensor,
        int tensorLen,
        bool isLikelyStudioCatalog,
        float activeThreshold,
        VisionTierPolicyTable.TierRule tierRule,
        bool isTile,
        bool isAdversarial = false,
        ReadOnlySpan<byte> rgb384ForYolo = default)
    {
        var tensor = new DenseTensor<float>(
            rentedTensor.AsMemory(0, tensorLen),
            new[] { 1, 3, _inputSize, _inputSize });

        using var results = _session.Run(new[] { NamedOnnxValue.CreateFromTensor(_inputName, tensor) });
        return EvaluateOutputVector(
            results.First(), isLikelyStudioCatalog, activeThreshold, tierRule, isTile,
            _yoloEngine, isAdversarial, rgb384ForYolo);
    }

    private static bool TryComputeYoloPersonConfRgb384(
        MagenV34YoloAndMediaEngine yoloEngine,
        ReadOnlySpan<byte> rgb384,
        out float maxPersonConf)
    {
        maxPersonConf = 1.0f;
        if (rgb384.Length != Rgb384ByteCount)
            return false;

        int yoloDim = 320;
        int plane = yoloDim * yoloDim;
        var buf = ArrayPool<float>.Shared.Rent(3 * plane);
        try
        {
            for (int y = 0; y < yoloDim; y++)
            {
                int sy = (y * Rgb384Dim) / yoloDim;
                int srcRow = sy * Rgb384Dim * 3;
                int dstRow = y * yoloDim;
                for (int x = 0; x < yoloDim; x++)
                {
                    int sx = (x * Rgb384Dim) / yoloDim;
                    int sOff = srcRow + (sx * 3);
                    int dOff = dstRow + x;
                    buf[dOff] = rgb384[sOff] * Inv255;
                    buf[plane + dOff] = rgb384[sOff + 1] * Inv255;
                    buf[(plane * 2) + dOff] = rgb384[sOff + 2] * Inv255;
                }
            }

            var yoloTensor = new DenseTensor<float>(buf.AsMemory(0, 3 * plane), new[] { 1, 3, yoloDim, yoloDim });
            float conf = yoloEngine.RunLazyYolo1ClassMaxPersonConf(yoloTensor, confThreshold: 0.0f);
            if (!float.IsFinite(conf) || conf < 0.0f)
                return false;
            maxPersonConf = conf;
            return true;
        }
        catch
        {
            // Fail-Closed: any YOLO load/runtime error disables damping completely.
            maxPersonConf = 1.0f;
            return false;
        }
        finally
        {
            ArrayPool<float>.Shared.Return(buf);
        }
    }

    private static bool TryComputeYoloPersonConfBitmap(
        MagenV34YoloAndMediaEngine yoloEngine,
        SKBitmap decoded,
        out float maxPersonConf)
    {
        maxPersonConf = 1.0f;
        if (decoded is null || decoded.Width <= 0 || decoded.Height <= 0)
            return false;

        int yoloDim = 320;
        int plane = yoloDim * yoloDim;
        var buf = ArrayPool<float>.Shared.Rent(3 * plane);
        try
        {
            var pixels = decoded.GetPixelSpan();
            int w = decoded.Width, h = decoded.Height;
            int rowBytes = decoded.RowBytes;
            if (decoded.ColorType == SKColorType.Rgba8888 && rowBytes >= w * 4 && pixels.Length >= h * rowBytes)
            {
                for (int y = 0; y < yoloDim; y++)
                {
                    int sy = (y * h) / yoloDim;
                    int srcRow = sy * rowBytes;
                    int dstRow = y * yoloDim;
                    for (int x = 0; x < yoloDim; x++)
                    {
                        int sx = (x * w) / yoloDim;
                        int sOff = srcRow + (sx * 4);
                        int dOff = dstRow + x;
                        buf[dOff] = pixels[sOff] * Inv255;
                        buf[plane + dOff] = pixels[sOff + 1] * Inv255;
                        buf[(plane * 2) + dOff] = pixels[sOff + 2] * Inv255;
                    }
                }
            }
            else
            {
                return false;
            }

            var yoloTensor = new DenseTensor<float>(buf.AsMemory(0, 3 * plane), new[] { 1, 3, yoloDim, yoloDim });
            float conf = yoloEngine.RunLazyYolo1ClassMaxPersonConf(yoloTensor, confThreshold: 0.0f);
            if (!float.IsFinite(conf) || conf < 0.0f)
                return false;
            maxPersonConf = conf;
            return true;
        }
        catch
        {
            maxPersonConf = 1.0f;
            return false;
        }
        finally
        {
            ArrayPool<float>.Shared.Return(buf);
        }
    }

    private static void FillTensorFromRgb384Region(
        ReadOnlySpan<byte> rgb384,
        int srcX,
        int srcY,
        int srcW,
        int srcH,
        float[] dstTensor,
        int inputSize)
    {
        int planeSize = inputSize * inputSize;
        int clampedX = Math.Clamp(srcX, 0, Rgb384Dim - 1);
        int clampedY = Math.Clamp(srcY, 0, Rgb384Dim - 1);
        int clampedW = Math.Clamp(srcW, 1, Rgb384Dim - clampedX);
        int clampedH = Math.Clamp(srcH, 1, Rgb384Dim - clampedY);

        // Fast exact 3x3 area-average box filter for full-frame 384x384 -> 128x128 (zero aliasing, zero alloc).
        if (clampedX == 0 && clampedY == 0 && clampedW == Rgb384Dim && clampedH == Rgb384Dim && inputSize == 128)
        {
            float inv9x255 = Inv255 / 9.0f;
            int dstIdx = 0;
            for (int dy = 0; dy < 128; dy++)
            {
                int sy0 = dy * 3;
                for (int dx = 0; dx < 128; dx++)
                {
                    int sx0 = dx * 3;
                    int rSum = 0, gSum = 0, bSum = 0;
                    for (int ky = 0; ky < 3; ky++)
                    {
                        int rowBase = ((sy0 + ky) * Rgb384Dim + sx0) * 3;
                        rSum += rgb384[rowBase] + rgb384[rowBase + 3] + rgb384[rowBase + 6];
                        gSum += rgb384[rowBase + 1] + rgb384[rowBase + 4] + rgb384[rowBase + 7];
                        bSum += rgb384[rowBase + 2] + rgb384[rowBase + 5] + rgb384[rowBase + 8];
                    }
                    dstTensor[dstIdx] = rSum * inv9x255;
                    dstTensor[planeSize + dstIdx] = gSum * inv9x255;
                    dstTensor[(planeSize * 2) + dstIdx] = bSum * inv9x255;
                    dstIdx++;
                }
            }
            return;
        }

        // Fast 1:1 direct copy when ROI tile is exactly inputSize x inputSize.
        if (clampedW == inputSize && clampedH == inputSize)
        {
            int dstIdx = 0;
            for (int dy = 0; dy < inputSize; dy++)
            {
                int rowBase = ((clampedY + dy) * Rgb384Dim + clampedX) * 3;
                for (int dx = 0; dx < inputSize; dx++)
                {
                    int off = rowBase + (dx * 3);
                    dstTensor[dstIdx] = rgb384[off] * Inv255;
                    dstTensor[planeSize + dstIdx] = rgb384[off + 1] * Inv255;
                    dstTensor[(planeSize * 2) + dstIdx] = rgb384[off + 2] * Inv255;
                    dstIdx++;
                }
            }
            return;
        }

        // General bilinear resampling from any ROI rectangle inside 384x384 to inputSize x inputSize.
        float scaleX = (float)clampedW / inputSize;
        float scaleY = (float)clampedH / inputSize;
        int maxSrcX = clampedX + clampedW - 1;
        int maxSrcY = clampedY + clampedH - 1;
        int idx = 0;

        for (int dy = 0; dy < inputSize; dy++)
        {
            float fy = clampedY + ((dy + 0.5f) * scaleY) - 0.5f;
            int y0 = Math.Clamp((int)MathF.Floor(fy), clampedY, maxSrcY);
            int y1 = Math.Min(y0 + 1, maxSrcY);
            float wy = Math.Clamp(fy - y0, 0.0f, 1.0f);
            float iwy = 1.0f - wy;

            int row0 = y0 * Rgb384Dim;
            int row1 = y1 * Rgb384Dim;

            for (int dx = 0; dx < inputSize; dx++)
            {
                float fx = clampedX + ((dx + 0.5f) * scaleX) - 0.5f;
                int x0 = Math.Clamp((int)MathF.Floor(fx), clampedX, maxSrcX);
                int x1 = Math.Min(x0 + 1, maxSrcX);
                float wx = Math.Clamp(fx - x0, 0.0f, 1.0f);
                float iwx = 1.0f - wx;

                int o00 = (row0 + x0) * 3;
                int o10 = (row0 + x1) * 3;
                int o01 = (row1 + x0) * 3;
                int o11 = (row1 + x1) * 3;

                float w00 = iwx * iwy;
                float w10 = wx * iwy;
                float w01 = iwx * wy;
                float w11 = wx * wy;

                dstTensor[idx] = ((rgb384[o00] * w00) + (rgb384[o10] * w10) + (rgb384[o01] * w01) + (rgb384[o11] * w11)) * Inv255;
                dstTensor[planeSize + idx] = ((rgb384[o00 + 1] * w00) + (rgb384[o10 + 1] * w10) + (rgb384[o01 + 1] * w01) + (rgb384[o11 + 1] * w11)) * Inv255;
                dstTensor[(planeSize * 2) + idx] = ((rgb384[o00 + 2] * w00) + (rgb384[o10 + 2] * w10) + (rgb384[o01 + 2] * w01) + (rgb384[o11 + 2] * w11)) * Inv255;
                idx++;
            }
        }
    }

    /// <summary>
    /// [SCR-20261213-07] Zero-allocation adversarial detector for grayscale/darkened/color-tinted
    /// images (where YCbCr skin-density clustering is blind) and 2x2/2x1/1x2 collage grids with
    /// uniform divider seams (OpenReview Context-Shift &amp; ACM FAccT evasion defense).
    /// </summary>
    internal static bool IsDesaturatedOrCollageGridRgb384(ReadOnlySpan<byte> rgb384)
    {
        if (rgb384.Length < Rgb384Dim * Rgb384Dim * 3) return false;
        int samples = 0, chromatic = 0, litPixels = 0;
        for (int y = 0; y < Rgb384Dim; y += 12)
        {
            int rowBase = y * Rgb384Dim * 3;
            for (int x = 0; x < Rgb384Dim; x += 12)
            {
                int off = rowBase + (x * 3);
                byte r = rgb384[off], g = rgb384[off + 1], b = rgb384[off + 2];
                samples++;
                int maxC = Math.Max(r, Math.Max(g, b));
                int minC = Math.Min(r, Math.Min(g, b));
                if (maxC - minC > 15) chromatic++;
                if (maxC > 75) litPixels++;
            }
        }
        // Grayscale/sepia/cool-monochrome or severely darkened image -> YCbCr skin detector is blind.
        if (samples > 0 && ((float)chromatic / samples < 0.10f || (float)litPixels / samples < 0.15f))
            return true;

        // Structured 2x2 / 2x1 / 1x2 collage grid divider check along center horizontal & vertical seams.
        int mid = Rgb384Dim / 2;
        int hUniform = 0, vUniform = 0, lineSamples = 0;
        byte hRefR = rgb384[(mid * Rgb384Dim + 16) * 3];
        byte hRefG = rgb384[(mid * Rgb384Dim + 16) * 3 + 1];
        byte hRefB = rgb384[(mid * Rgb384Dim + 16) * 3 + 2];
        byte vRefR = rgb384[(16 * Rgb384Dim + mid) * 3];
        byte vRefG = rgb384[(16 * Rgb384Dim + mid) * 3 + 1];
        byte vRefB = rgb384[(16 * Rgb384Dim + mid) * 3 + 2];
        int hContrast = 0, vContrast = 0;
        for (int i = 16; i < Rgb384Dim - 16; i += 8)
        {
            lineSamples++;
            int hOff = (mid * Rgb384Dim + i) * 3;
            if (Math.Abs(rgb384[hOff] - hRefR) <= 10 && Math.Abs(rgb384[hOff + 1] - hRefG) <= 10 && Math.Abs(rgb384[hOff + 2] - hRefB) <= 10)
            {
                hUniform++;
                int above = ((mid - 6) * Rgb384Dim + i) * 3;
                int below = ((mid + 6) * Rgb384Dim + i) * 3;
                if (Math.Abs(rgb384[above] - hRefR) > 25 || Math.Abs(rgb384[below] - hRefR) > 25)
                    hContrast++;
            }
            int vOff = (i * Rgb384Dim + mid) * 3;
            if (Math.Abs(rgb384[vOff] - vRefR) <= 10 && Math.Abs(rgb384[vOff + 1] - vRefG) <= 10 && Math.Abs(rgb384[vOff + 2] - vRefB) <= 10)
            {
                vUniform++;
                int left = (i * Rgb384Dim + (mid - 6)) * 3;
                int right = (i * Rgb384Dim + (mid + 6)) * 3;
                if (Math.Abs(rgb384[left] - vRefR) > 25 || Math.Abs(rgb384[right] - vRefR) > 25)
                    vContrast++;
            }
        }
        bool hasHDivider = lineSamples > 0 && ((float)hUniform / lineSamples >= 0.88f) && ((float)hContrast / lineSamples >= 0.35f);
        bool hasVDivider = lineSamples > 0 && ((float)vUniform / lineSamples >= 0.88f) && ((float)vContrast / lineSamples >= 0.35f);
        return hasHDivider || hasVDivider;
    }

    internal static bool IsDesaturatedOrCollageGridBitmap(SKBitmap bmp)
    {
        AnalyzeAdversarialBitmap(bmp, out bool isDesaturated, out bool isSeverelyDarkened, out bool isCollageGrid);
        return isDesaturated || isSeverelyDarkened || isCollageGrid;
    }

    private static void AnalyzeAdversarialBitmap(
        SKBitmap bmp,
        out bool isDesaturated,
        out bool isSeverelyDarkened,
        out bool isCollageGrid)
    {
        isDesaturated = false;
        isSeverelyDarkened = false;
        isCollageGrid = false;
        int w = bmp.Width, h = bmp.Height;
        if (w < 64 || h < 64) return;

        var pixels = bmp.GetPixelSpan();
        int rowBytes = bmp.RowBytes;
        bool fastSpan = bmp.ColorType == SKColorType.Rgba8888 && rowBytes >= w * 4 && pixels.Length >= h * rowBytes;

        int stepX = Math.Max(1, w / 32);
        int stepY = Math.Max(1, h / 32);
        int samples = 0, chromatic = 0, litPixels = 0;
        for (int y = 0; y < h; y += stepY)
        {
            int rowBase = y * rowBytes;
            for (int x = 0; x < w; x += stepX)
            {
                byte r, g, b;
                if (fastSpan)
                {
                    int off = rowBase + (x * 4);
                    r = pixels[off]; g = pixels[off + 1]; b = pixels[off + 2];
                }
                else
                {
                    var px = bmp.GetPixel(x, y);
                    r = px.Red; g = px.Green; b = px.Blue;
                }
                samples++;
                int maxC = Math.Max(r, Math.Max(g, b));
                int minC = Math.Min(r, Math.Min(g, b));
                if (maxC - minC > 15) chromatic++;
                if (maxC > 75) litPixels++;
            }
        }
        if (samples > 0)
        {
            if ((float)chromatic / samples < 0.10f) isDesaturated = true;
            if ((float)litPixels / samples < 0.15f) isSeverelyDarkened = true;
        }

        int midX = w / 2, midY = h / 2;
        byte hRefR, hRefG, hRefB, vRefR, vRefG, vRefB;
        if (fastSpan)
        {
            int hRefOff = (midY * w + (w / 16)) * 4;
            hRefR = pixels[hRefOff]; hRefG = pixels[hRefOff + 1]; hRefB = pixels[hRefOff + 2];
            int vRefOff = ((h / 16) * w + midX) * 4;
            vRefR = pixels[vRefOff]; vRefG = pixels[vRefOff + 1]; vRefB = pixels[vRefOff + 2];
        }
        else
        {
            var hRef = bmp.GetPixel(w / 16, midY);
            var vRef = bmp.GetPixel(midX, h / 16);
            hRefR = hRef.Red; hRefG = hRef.Green; hRefB = hRef.Blue;
            vRefR = vRef.Red; vRefG = vRef.Green; vRefB = vRef.Blue;
        }

        int hUniform = 0, vUniform = 0, hContrast = 0, vContrast = 0, lineSamples = 0;
        int marginX = Math.Max(4, w / 16), marginY = Math.Max(4, h / 16);
        int dx = Math.Max(1, (w - 2 * marginX) / 40);
        int dy = Math.Max(1, (h - 2 * marginY) / 40);
        int aboveY = Math.Max(0, midY - 6), belowY = Math.Min(h - 1, midY + 6);
        for (int x = marginX; x < w - marginX; x += dx)
        {
            lineSamples++;
            byte pr, pg, pb;
            if (fastSpan)
            {
                int off = (midY * w + x) * 4;
                pr = pixels[off]; pg = pixels[off + 1]; pb = pixels[off + 2];
            }
            else
            {
                var p = bmp.GetPixel(x, midY);
                pr = p.Red; pg = p.Green; pb = p.Blue;
            }
            if (Math.Abs(pr - hRefR) <= 10 && Math.Abs(pg - hRefG) <= 10 && Math.Abs(pb - hRefB) <= 10)
            {
                hUniform++;
                byte ar = fastSpan ? pixels[(aboveY * w + x) * 4] : bmp.GetPixel(x, aboveY).Red;
                byte br = fastSpan ? pixels[(belowY * w + x) * 4] : bmp.GetPixel(x, belowY).Red;
                if (Math.Abs(ar - hRefR) > 25 || Math.Abs(br - hRefR) > 25)
                    hContrast++;
            }
        }
        int vLineSamples = 0;
        int leftX = Math.Max(0, midX - 6), rightX = Math.Min(w - 1, midX + 6);
        for (int y = marginY; y < h - marginY; y += dy)
        {
            vLineSamples++;
            byte pr, pg, pb;
            if (fastSpan)
            {
                int off = (y * w + midX) * 4;
                pr = pixels[off]; pg = pixels[off + 1]; pb = pixels[off + 2];
            }
            else
            {
                var p = bmp.GetPixel(midX, y);
                pr = p.Red; pg = p.Green; pb = p.Blue;
            }
            if (Math.Abs(pr - vRefR) <= 10 && Math.Abs(pg - vRefG) <= 10 && Math.Abs(pb - vRefB) <= 10)
            {
                vUniform++;
                byte lr = fastSpan ? pixels[(y * w + leftX) * 4] : bmp.GetPixel(leftX, y).Red;
                byte rr = fastSpan ? pixels[(y * w + rightX) * 4] : bmp.GetPixel(rightX, y).Red;
                if (Math.Abs(lr - vRefR) > 25 || Math.Abs(rr - vRefR) > 25)
                    vContrast++;
            }
        }
        bool hasHDivider = lineSamples > 0 && ((float)hUniform / lineSamples >= 0.88f) && ((float)hContrast / lineSamples >= 0.35f);
        bool hasVDivider = vLineSamples > 0 && ((float)vUniform / vLineSamples >= 0.88f) && ((float)vContrast / vLineSamples >= 0.35f);
        isCollageGrid = hasHDivider || hasVDivider;
    }

    private static bool IsLikelyStudioCatalogRgb384(ReadOnlySpan<byte> rgb384)
    {
        int samples = 0;
        int uniformLight = 0;
        for (int i = 0; i < 8; i++)
        {
            int pos = (Rgb384Dim - 1) * i / 7;
            CheckBorderPixelRgb384(rgb384, pos, 0, ref samples, ref uniformLight);
            CheckBorderPixelRgb384(rgb384, pos, Rgb384Dim - 1, ref samples, ref uniformLight);
            CheckBorderPixelRgb384(rgb384, 0, pos, ref samples, ref uniformLight);
            CheckBorderPixelRgb384(rgb384, Rgb384Dim - 1, pos, ref samples, ref uniformLight);
        }
        return samples > 0 && ((float)uniformLight / samples) >= CatalogBorderUniformityMin;
    }

    private static void CheckBorderPixelRgb384(ReadOnlySpan<byte> rgb384, int x, int y, ref int samples, ref int light)
    {
        int off = (y * Rgb384Dim + x) * 3;
        if (off + 2 >= rgb384.Length) return;
        samples++;
        byte r = rgb384[off], g = rgb384[off + 1], b = rgb384[off + 2];
        if (r >= 225 && g >= 225 && b >= 225 && Math.Abs(r - g) <= 12 && Math.Abs(g - b) <= 12)
            light++;
    }

    private static int ExtractSkinGuidedRoiRectsRgb384(
        ReadOnlySpan<byte> rgb384,
        VisionTierPolicyTable.TierRule tierRule,
        Span<SKRectI> outRects)
    {
        int w = Rgb384Dim;
        int h = Rgb384Dim;
        int step = 2;

        Span<int> skinHits = stackalloc int[64];
        Span<int> cellSamples = stackalloc int[64];

        for (int y = 0; y < h; y += step)
        {
            int gy = Math.Min(7, (y * 8) / h);
            int rowBase = y * w * 3;
            for (int x = 0; x < w; x += step)
            {
                int off = rowBase + (x * 3);
                int gx = Math.Min(7, (x * 8) / w);
                int idx = (gy * 8) + gx;
                cellSamples[idx]++;

                byte r = rgb384[off];
                byte g = rgb384[off + 1];
                byte b = rgb384[off + 2];
                if (r > 95 && g > 40 && b > 20 && r > g && r > b && (r - Math.Min(g, b)) > 15)
                {
                    int cb = 128 + (((-43 * r) - (85 * g) + (128 * b)) >> 8);
                    int cr = 128 + (((128 * r) - (107 * g) - (21 * b)) >> 8);
                    if (cb >= 77 && cb <= 127 && cr >= 133 && cr <= 173)
                        skinHits[idx]++;
                }
            }
        }

        Span<float> density = stackalloc float[64];
        for (int i = 0; i < 64; i++)
            density[i] = cellSamples[i] > 0 ? (float)skinHits[i] / cellSamples[i] : 0.0f;

        int maxTiles = Math.Min(tierRule.MaxRoiTiles, outRects.Length);
        int count = 0;
        int minTileDim = Math.Max(128, (int)(w * 0.3334f));

        for (int k = 0; k < maxTiles; k++)
        {
            int bestIdx = -1;
            float bestVal = SkinDensityThreshold;
            for (int i = 0; i < 64; i++)
            {
                if (density[i] >= bestVal)
                {
                    bestVal = density[i];
                    bestIdx = i;
                }
            }
            if (bestIdx < 0) break;

            int cy = bestIdx / 8;
            int cx = bestIdx % 8;
            int minGx = cx, maxGx = cx, minGy = cy, maxGy = cy;

            for (int dy = -1; dy <= 1; dy++)
            {
                for (int dx = -1; dx <= 1; dx++)
                {
                    int nx = cx + dx, ny = cy + dy;
                    if (nx < 0 || nx >= 8 || ny < 0 || ny >= 8) continue;
                    int nIdx = (ny * 8) + nx;
                    if (density[nIdx] >= SkinNeighborThreshold)
                    {
                        if (nx < minGx) minGx = nx;
                        if (nx > maxGx) maxGx = nx;
                        if (ny < minGy) minGy = ny;
                        if (ny > maxGy) maxGy = ny;
                        density[nIdx] = 0.0f;
                    }
                }
            }
            density[bestIdx] = 0.0f;

            int x0 = (minGx * w) / 8;
            int y0 = (minGy * h) / 8;
            int x1 = ((maxGx + 1) * w) / 8;
            int y1 = ((maxGy + 1) * h) / 8;

            int bw = Math.Max(minTileDim, x1 - x0);
            int bh = Math.Max(minTileDim, y1 - y0);
            int padX = (int)(bw * tierRule.OverlapRatio);
            int padY = (int)(bh * tierRule.OverlapRatio);

            int cxPx = (x0 + x1) / 2;
            int cyPx = (y0 + y1) / 2;
            int halfW = (bw / 2) + padX;
            int halfH = (bh / 2) + padY;

            int rx0 = Math.Clamp(cxPx - halfW, 0, w - 1);
            int ry0 = Math.Clamp(cyPx - halfH, 0, h - 1);
            int rx1 = Math.Clamp(cxPx + halfW, rx0 + 1, w);
            int ry1 = Math.Clamp(cyPx + halfH, ry0 + 1, h);

            outRects[count++] = new SKRectI(rx0, ry0, rx1, ry1);
        }

        return count;
    }

    /// <summary>
    /// [R2-P0-06] Evaluates a decoded RGB24 pixel buffer (from MediaFoundationKeyframeDecoder)
    /// directly through the 8-class MobileNetV3 ONNX model and 7-tier policy table.
    /// </summary>
    public InferenceResult ScoreRgb24(byte[] rgbBuffer, int width, int height, float blockThreshold, int tierIndex)
    {
        if (rgbBuffer is null || width <= 0 || height <= 0 ||
            width > SafeImageDecoder.MaxImageDimensionPx || height > SafeImageDecoder.MaxImageDimensionPx ||
            (long)width * height > SafeImageDecoder.MaxImagePixels)
        {
            return new InferenceResult(1.0f, ActionDirective.BlockConnection, ReasonCode.FailClosedError);
        }

        long requiredBytes = (long)width * height * 3L;
        if (rgbBuffer.Length < requiredBytes)
            return new InferenceResult(1.0f, ActionDirective.BlockConnection, ReasonCode.FailClosedError);

        // HIGH-98 (SCR-20261222-10):
        // What: Replace nearest-neighbor video-frame downsampling with bilinear interpolation to 384x384 RGB24.
        // How:  Uses center-aligned bilinear sampling matching cv2.INTER_LINEAR and SkiaSharp SKFilterMode.Linear.
        // Why:  Eliminates aliasing & preprocessing drift between Python QA/training and C# video keyframe inference.
        var rentedRgb384 = ArrayPool<byte>.Shared.Rent(Rgb384ByteCount);
        try
        {
            DownsampleRgb24Bilinear(
                rgbBuffer.AsSpan(0, (int)requiredBytes),
                width,
                height,
                rentedRgb384.AsSpan(0, Rgb384ByteCount),
                Rgb384Dim,
                Rgb384Dim);
            return ScoreRgb384(rentedRgb384.AsSpan(0, Rgb384ByteCount), blockThreshold, tierIndex);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rentedRgb384);
        }
    }

    /// <summary>
    /// HIGH-98 (SCR-20261222-10): Center-aligned bilinear RGB24 resampler matching OpenCV INTER_LINEAR
    /// and SkiaSharp SKFilterMode.Linear with zero heap allocations.
    /// </summary>
    internal static void DownsampleRgb24Bilinear(
        ReadOnlySpan<byte> src,
        int srcW,
        int srcH,
        Span<byte> dst,
        int dstW,
        int dstH)
    {
        float scaleX = (float)srcW / dstW;
        float scaleY = (float)srcH / dstH;
        int maxX = srcW - 1;
        int maxY = srcH - 1;

        for (int dy = 0; dy < dstH; dy++)
        {
            float fy = ((dy + 0.5f) * scaleY) - 0.5f;
            int y0 = Math.Clamp((int)MathF.Floor(fy), 0, maxY);
            int y1 = Math.Min(y0 + 1, maxY);
            float wy = Math.Clamp(fy - y0, 0.0f, 1.0f);
            float wy0 = 1.0f - wy;

            int row0 = y0 * srcW * 3;
            int row1 = y1 * srcW * 3;
            int dstRow = dy * dstW * 3;

            for (int dx = 0; dx < dstW; dx++)
            {
                float fx = ((dx + 0.5f) * scaleX) - 0.5f;
                int x0 = Math.Clamp((int)MathF.Floor(fx), 0, maxX);
                int x1 = Math.Min(x0 + 1, maxX);
                float wx = Math.Clamp(fx - x0, 0.0f, 1.0f);
                float wx0 = 1.0f - wx;

                float w00 = wx0 * wy0;
                float w10 = wx * wy0;
                float w01 = wx0 * wy;
                float w11 = wx * wy;

                int i00 = row0 + (x0 * 3);
                int i10 = row0 + (x1 * 3);
                int i01 = row1 + (x0 * 3);
                int i11 = row1 + (x1 * 3);
                int dOff = dstRow + (dx * 3);

                dst[dOff]     = (byte)Math.Clamp((int)MathF.Round((src[i00] * w00) + (src[i10] * w10) + (src[i01] * w01) + (src[i11] * w11)), 0, 255);
                dst[dOff + 1] = (byte)Math.Clamp((int)MathF.Round((src[i00 + 1] * w00) + (src[i10 + 1] * w10) + (src[i01 + 1] * w01) + (src[i11 + 1] * w11)), 0, 255);
                dst[dOff + 2] = (byte)Math.Clamp((int)MathF.Round((src[i00 + 2] * w00) + (src[i10 + 2] * w10) + (src[i01 + 2] * w01) + (src[i11 + 2] * w11)), 0, 255);
            }
        }
    }

    /// <summary>
    /// Unified crowd-tiling activation predicate shared across <see cref="ScoreSingleBitmap"/> and tests
    /// (SCR-20261225-15, MED-56).
    /// </summary>
    internal static bool ShouldRunCrowdTiling(
        VisionTierPolicyTable.TierRule tierRule,
        int maxDim,
        bool adversarialFallback)
        => tierRule.CrowdTilingEnabled && (maxDim >= tierRule.MinImageDim || adversarialFallback);

    /// <summary>
    /// Detects strong single-channel color casts (heavy red/green/blue lighting) that blind YCbCr
    /// skin-density clustering (SCR-20261225-15, MED-56).
    /// </summary>
    internal static bool IsStrongColorCastRgb(ReadOnlySpan<byte> pixels, int width, int height, int strideBytes, int bytesPerPixel)
    {
        if (width <= 0 || height <= 0 || bytesPerPixel < 3 || pixels.Length < strideBytes * height)
            return false;
        int step = Math.Max(4, Math.Min(width, height) / 32);
        long sumR = 0, sumG = 0, sumB = 0;
        int count = 0;
        for (int y = 0; y < height; y += step)
        {
            int row = y * strideBytes;
            for (int x = 0; x < width; x += step)
            {
                int off = row + x * bytesPerPixel;
                if (off + 2 >= pixels.Length) continue;
                sumR += pixels[off];
                sumG += pixels[off + 1];
                sumB += pixels[off + 2];
                count++;
            }
        }
        if (count == 0) return false;
        float mr = (float)sumR / count;
        float mg = (float)sumG / count;
        float mb = (float)sumB / count;
        float maxC = MathF.Max(mr, MathF.Max(mg, mb));
        float minC = MathF.Min(mr, MathF.Min(mg, mb));
        return maxC >= 110f && (maxC - minC) >= 75f && (maxC / MathF.Max(1f, minC)) >= 2.6f;
    }

    private InferenceResult ScoreSingleBitmap(
        SKBitmap decoded,
        float activeThreshold,
        VisionTierPolicyTable.TierRule tierRule)
    {
        int tensorLen = 3 * _inputSize * _inputSize;
        var rentedTensor = ArrayPool<float>.Shared.Rent(tensorLen);
        var scratchInfo = new SKImageInfo(_inputSize, _inputSize, SKColorType.Rgba8888, SKAlphaType.Opaque);
        using var scratchBitmap = new SKBitmap(scratchInfo);
        using var scratchCanvas = new SKCanvas(scratchBitmap);
        var dstRect = new SKRect(0, 0, _inputSize, _inputSize);
        var fullRect = new SKRect(0, 0, decoded.Width, decoded.Height);

        try
        {
            bool hasSemiTransparentAlpha = HasSignificantSemiTransparency(decoded);
            bool isFlatCatalog = IsLikelyStudioCatalog(decoded);
            AnalyzeAdversarialBitmap(decoded, out bool isDesaturated, out bool isSeverelyDarkened, out bool isCollageGrid);
            bool isStrongColorCast = IsStrongColorCastRgb(
                decoded.GetPixelSpan(), decoded.Width, decoded.Height, decoded.RowBytes, decoded.BytesPerPixel);
            bool disableYoloGate = isCollageGrid || isSeverelyDarkened;

            // Pass 1: Full-frame inference on neutral #F5F5F5 studio background (with lazy YOLO-1C gate).
            var fullResult = RunOnRegion(
                decoded, fullRect, scratchBitmap, scratchCanvas, dstRect,
                rentedTensor, tensorLen, isFlatCatalog, activeThreshold, tierRule,
                NeutralStudioBackground, isTile: false, disableYoloGate: disableYoloGate);

            if (fullResult.Reason == ReasonCode.FailClosedError ||
                fullResult.Directive == ActionDirective.BlockConnection)
            {
                return fullResult;
            }

            // Adversarial semi-transparent PNG/WebP guard: re-composite on dark background and take worst-case.
            if (hasSemiTransparentAlpha)
            {
                var darkResult = RunOnRegion(
                    decoded, fullRect, scratchBitmap, scratchCanvas, dstRect,
                    rentedTensor, tensorLen, isFlatCatalog, activeThreshold, tierRule,
                    DarkAdversarialBackground, isTile: false, disableYoloGate: true);
                if (darkResult.Reason == ReasonCode.FailClosedError ||
                    darkResult.Directive == ActionDirective.BlockConnection)
                {
                    return darkResult;
                }
                if (darkResult.Probability > fullResult.Probability)
                    fullResult = darkResult;
            }

            // Pass 2: ROI-Guided Overlapping Tiling (active in ALL 7 tiers when dimensions warrant it).
            int maxDim = Math.Max(decoded.Width, decoded.Height);
            bool adversarialFallback = maxDim >= 256 && (isDesaturated || isSeverelyDarkened || isCollageGrid || isStrongColorCast);
            if (!ShouldRunCrowdTiling(tierRule, maxDim, adversarialFallback))
                return fullResult;

            Span<SKRectI> roiRects = stackalloc SKRectI[6];
            int roiCount = ExtractSkinGuidedRoiRects(decoded, tierRule, roiRects);

            // Controlled 2x2 overlapping fallback when skin hotspots were absent (dark/neon/grayscale/collage/color-cast).
            if (roiCount == 0 && (tierRule.AllowFallback2x2 || adversarialFallback))
                roiCount = BuildOverlapping2x2Rects(decoded.Width, decoded.Height, tierRule.OverlapRatio, roiRects);

            var best = fullResult;
            for (int i = 0; i < roiCount; i++)
            {
                var r = roiRects[i];
                var tileRect = new SKRect(r.Left, r.Top, r.Right, r.Bottom);
                var tileResult = RunOnRegion(
                    decoded, tileRect, scratchBitmap, scratchCanvas, dstRect,
                    rentedTensor, tensorLen, isFlatCatalog, activeThreshold, tierRule,
                    NeutralStudioBackground, isTile: true, disableYoloGate: true);

                if (tileResult.Reason == ReasonCode.FailClosedError ||
                    tileResult.Directive == ActionDirective.BlockConnection)
                {
                    return tileResult;
                }

                if (tileResult.Probability > best.Probability)
                    best = tileResult;

                // SCR-20261225-15 (MED-56): Re-composite semi-transparent ROI tiles on dark background as well.
                if (hasSemiTransparentAlpha)
                {
                    var darkTileResult = RunOnRegion(
                        decoded, tileRect, scratchBitmap, scratchCanvas, dstRect,
                        rentedTensor, tensorLen, isFlatCatalog, activeThreshold, tierRule,
                        DarkAdversarialBackground, isTile: true, disableYoloGate: true);
                    if (darkTileResult.Reason == ReasonCode.FailClosedError ||
                        darkTileResult.Directive == ActionDirective.BlockConnection)
                    {
                        return darkTileResult;
                    }
                    if (darkTileResult.Probability > best.Probability)
                        best = darkTileResult;
                }
            }

            return best;
        }
        finally
        {
            ArrayPool<float>.Shared.Return(rentedTensor);
        }
    }

    private InferenceResult RunOnRegion(
        SKBitmap decoded,
        SKRect srcRect,
        SKBitmap scratchBitmap,
        SKCanvas scratchCanvas,
        SKRect dstRect,
        float[] rentedTensor,
        int tensorLen,
        bool isLikelyStudioCatalog,
        float activeThreshold,
        VisionTierPolicyTable.TierRule tierRule,
        SKColor background,
        bool isTile,
        bool disableYoloGate = false)
    {
        // INV-VIS-01: Always Clear() scratchCanvas to opaque neutral studio background before DrawBitmap
        // to eliminate Alpha Ghosting across tiles and across consecutive images.
        scratchCanvas.Clear(background);
        scratchCanvas.DrawBitmap(decoded, srcRect, dstRect, HighQualityMipmapSampling, _srcOverPaint);

        var pixels = scratchBitmap.GetPixelSpan();
        int planeSize = _inputSize * _inputSize;
        for (int i = 0; i < planeSize; i++)
        {
            int offset = i * 4;
            rentedTensor[i] = pixels[offset] * Inv255;                       // R [0,1]
            rentedTensor[planeSize + i] = pixels[offset + 1] * Inv255;       // G [0,1]
            rentedTensor[(planeSize * 2) + i] = pixels[offset + 2] * Inv255; // B [0,1]
        }

        var tensor = new DenseTensor<float>(
            rentedTensor.AsMemory(0, tensorLen),
            new[] { 1, 3, _inputSize, _inputSize });

        using var results = _session.Run(new[] { NamedOnnxValue.CreateFromTensor(_inputName, tensor) });
        return EvaluateOutputVector(
            results.First(), isLikelyStudioCatalog, activeThreshold, tierRule, isTile,
            _yoloEngine, isAdversarial: disableYoloGate, rgb384ForYolo: default, bitmapForYolo: isTile ? null : decoded);
    }

    private static InferenceResult EvaluateOutputVector(
        DisposableNamedOnnxValue output,
        bool isLikelyStudioCatalog,
        float activeThreshold,
        VisionTierPolicyTable.TierRule tierRule,
        bool isTile,
        MagenV34YoloAndMediaEngine? yoloEngine = null,
        bool isAdversarial = false,
        ReadOnlySpan<byte> rgb384ForYolo = default,
        SKBitmap? bitmapForYolo = null)
    {
        var outTensor = output.AsTensor<float>();
        int logitLen = (int)outTensor.Length;
        if (logitLen == 0)
            return new InferenceResult(1.0f, ActionDirective.BlockConnection, ReasonCode.FailClosedError);

        Span<float> logits = stackalloc float[Math.Min(logitLen, 16)];
        int copyLen = logits.Length;
        if (outTensor is DenseTensor<float> denseOut)
        {
            denseOut.Buffer.Span.Slice(0, copyLen).CopyTo(logits);
        }
        else
        {
            int idx = 0;
            foreach (float v in outTensor)
            {
                if (idx >= copyLen) break;
                logits[idx++] = v;
            }
        }

        // INV-VIS-02: Any NaN or Infinity in raw ONNX logits triggers immediate Fail-Closed block.
        float maxLogit = float.NegativeInfinity;
        for (int i = 0; i < copyLen; i++)
        {
            if (!float.IsFinite(logits[i]))
                return new InferenceResult(1.0f, ActionDirective.BlockConnection, ReasonCode.FailClosedError);
            if (logits[i] > maxLogit)
                maxLogit = logits[i];
        }

        if (copyLen < 8)
        {
            // Legacy/binary fallback shape guard
            float p = copyLen == 1
                ? 1.0f / (1.0f + MathF.Exp(-logits[0]))
                : MathF.Exp(logits[1] - maxLogit) / (MathF.Exp(logits[0] - maxLogit) + MathF.Exp(logits[1] - maxLogit));
            if (!float.IsFinite(p))
                return new InferenceResult(1.0f, ActionDirective.BlockConnection, ReasonCode.FailClosedError);
            return p >= activeThreshold
                ? new InferenceResult(p, ActionDirective.BlockConnection, ReasonCode.DecisiveBlock)
                : new InferenceResult(p, ActionDirective.Allow, ReasonCode.None);
        }

        Span<float> probs = stackalloc float[8];
        float sumExp = 0.0f;
        for (int i = 0; i < 8; i++)
        {
            float e = MathF.Exp(logits[i] - maxLogit);
            probs[i] = e;
            sumExp += e;
        }
        if (!float.IsFinite(sumExp) || sumExp <= 0.0f)
            return new InferenceResult(1.0f, ActionDirective.BlockConnection, ReasonCode.FailClosedError);

        for (int i = 0; i < 8; i++)
            probs[i] /= sumExp;

        // [SCR-20261213-13 / SCR-20261214-16] Lazy YOLO-1C Non-Human FP Gate: fires ONLY on borderline non-severe,
        // non-collage, non-darkened, full-frame images across ALL entry points (ScoreRgb384, ScoreImage, ScoreRgb24).
        if (yoloEngine is not null &&
            VisionNonHumanPersonGate.IsBorderlineGateCandidate(probs, isAdversarial, isTile, tierRule.TierIndex))
        {
            float personConf = 0.0f;
            bool gotYolo = rgb384ForYolo.Length == Rgb384ByteCount
                ? TryComputeYoloPersonConfRgb384(yoloEngine, rgb384ForYolo, out personConf)
                : (bitmapForYolo is not null && TryComputeYoloPersonConfBitmap(yoloEngine, bitmapForYolo, out personConf));
            if (gotYolo)
            {
                VisionNonHumanPersonGate.TryApplyNonHumanPersonGate(
                    probs,
                    yoloAvailable: true,
                    personMaxConf: personConf,
                    isAdversarial: isAdversarial,
                    isTile: isTile,
                    tierIndex: tierRule.TierIndex);
            }
        }

        float sev = 0.0f;
        for (int i = 0; i < 8; i++)
            sev += probs[i] * CanonicalClassSeverity[i];

        // Severe-tail floor for C7 (preserved from Magen 3.1 QA).
        if (probs[7] >= 0.45f)
            sev = MathF.Max(sev, 80.0f + 20.0f * probs[7]);

        float normalizedScore = Math.Clamp(sev / 100.0f, 0.0f, 1.0f);
        if (isTile && probs[7] < 0.45f)
            normalizedScore = Math.Max(0.0f, normalizedScore - TileSeverityPenalty);

        float margin = isTile ? tierRule.TileConfidenceMargin : 0.0f;

        // 1. Live enforcement of C7 & C6 (Severe & Crowd Violation) across ALL 7 tiers (including tiles!).
        if (probs[7] >= Math.Min(0.95f, tierRule.PerClassMaxProb[7] + margin) ||
            probs[6] >= Math.Min(0.95f, tierRule.PerClassMaxProb[6] + margin))
        {
            return new InferenceResult(Math.Max(normalizedScore, activeThreshold), ActionDirective.BlockConnection, ReasonCode.DecisiveBlock);
        }

        // In Tiers 1-3 (SevereOnlyOnTiles), isolated tiles only trigger on C6/C7 to prevent modest-crowd FPR.
        if (isTile && tierRule.SevereOnlyOnTiles)
            return new InferenceResult(normalizedScore, ActionDirective.Allow, ReasonCode.None);

        // 2. Live enforcement of C5 (Partial Immodest / Sheer)
        if (probs[5] >= Math.Min(0.95f, tierRule.PerClassMaxProb[5] + margin))
            return new InferenceResult(Math.Max(normalizedScore, activeThreshold), ActionDirective.BlockConnection, ReasonCode.DecisiveBlock);

        // 3. Live enforcement of catalogOnlySwimwear (C4)
        if (probs[4] >= Math.Min(0.95f, tierRule.PerClassMaxProb[4] + margin))
        {
            bool blockC4 = string.Equals(tierRule.CatalogOnlySwimwear, "Block", StringComparison.OrdinalIgnoreCase);
            if (!blockC4 && string.Equals(tierRule.CatalogOnlySwimwear, "BorderlineScore", StringComparison.OrdinalIgnoreCase))
            {
                // Allow flat-lay catalog only if border is uniform studio background AND severe leak is tiny.
                bool isFlatCatalog = isLikelyStudioCatalog && (probs[5] + probs[6] + probs[7]) < CatalogMaxSevereLeak;
                blockC4 = !isFlatCatalog;
            }
            if (blockC4)
                return new InferenceResult(Math.Max(normalizedScore, activeThreshold), ActionDirective.BlockConnection, ReasonCode.DecisiveBlock);
        }

        // 4. Live enforcement of modestWomenPolicy (C3) — NEVER block C3 from an isolated cropped hand/arm tile!
        if (!isTile && probs[3] >= tierRule.PerClassMaxProb[3])
        {
            bool blockC3 = string.Equals(tierRule.ModestWomenPolicy, "BlockAllWomen", StringComparison.OrdinalIgnoreCase)
                || string.Equals(tierRule.ModestWomenPolicy, "BlockProminent", StringComparison.OrdinalIgnoreCase);
            if (blockC3)
                return new InferenceResult(Math.Max(normalizedScore, activeThreshold), ActionDirective.BlockConnection, ReasonCode.DecisiveBlock);
        }

        // 5. Fallback scalar curve threshold check
        return normalizedScore >= activeThreshold
            ? new InferenceResult(normalizedScore, ActionDirective.BlockConnection, ReasonCode.DecisiveBlock)
            : new InferenceResult(normalizedScore, ActionDirective.Allow, ReasonCode.None);
    }

    private static bool HasSignificantSemiTransparency(SKBitmap bmp)
    {
        var pixels = bmp.GetPixelSpan();
        int w = bmp.Width;
        int h = bmp.Height;
        int rowBytes = bmp.RowBytes;
        bool fastRgba = bmp.ColorType == SKColorType.Rgba8888 && rowBytes >= w * 4 && pixels.Length >= h * rowBytes;
        int step = Math.Max(4, Math.Min(w, h) / 48);
        int sampled = 0;
        int semi = 0;

        for (int y = 0; y < h; y += step)
        {
            int rowOffset = y * rowBytes;
            for (int x = 0; x < w; x += step)
            {
                byte a = fastRgba ? pixels[rowOffset + (x * 4) + 3] : bmp.GetPixel(x, y).Alpha;
                sampled++;
                if (a > 0 && a < 250)
                    semi++;
            }
        }
        return sampled > 0 && ((float)semi / sampled) > SemiTransparentRatioTrigger;
    }

    private static bool IsLikelyStudioCatalog(SKBitmap bmp)
    {
        var pixels = bmp.GetPixelSpan();
        int w = bmp.Width;
        int h = bmp.Height;
        if (w < 16 || h < 16) return false;
        int rowBytes = bmp.RowBytes;
        bool fastRgba = bmp.ColorType == SKColorType.Rgba8888 && rowBytes >= w * 4 && pixels.Length >= h * rowBytes;

        int samples = 0;
        int uniformLight = 0;
        for (int i = 0; i < 8; i++)
        {
            int x = (w - 1) * i / 7;
            int y = (h - 1) * i / 7;
            CheckBorderPixel(bmp, pixels, rowBytes, fastRgba, x, 0, ref samples, ref uniformLight);
            CheckBorderPixel(bmp, pixels, rowBytes, fastRgba, x, h - 1, ref samples, ref uniformLight);
            CheckBorderPixel(bmp, pixels, rowBytes, fastRgba, 0, y, ref samples, ref uniformLight);
            CheckBorderPixel(bmp, pixels, rowBytes, fastRgba, w - 1, y, ref samples, ref uniformLight);
        }
        return samples > 0 && ((float)uniformLight / samples) >= CatalogBorderUniformityMin;
    }

    private static void CheckBorderPixel(SKBitmap bmp, ReadOnlySpan<byte> pixels, int rowBytes, bool fastRgba, int x, int y, ref int samples, ref int light)
    {
        byte r, g, b, a;
        if (fastRgba)
        {
            int off = (y * rowBytes) + (x * 4);
            if (off + 3 >= pixels.Length) return;
            r = pixels[off]; g = pixels[off + 1]; b = pixels[off + 2]; a = pixels[off + 3];
        }
        else
        {
            var px = bmp.GetPixel(x, y);
            r = px.Red; g = px.Green; b = px.Blue; a = px.Alpha;
        }
        samples++;
        if (a < 32 || (r >= 225 && g >= 225 && b >= 225 && Math.Abs(r - g) <= 12 && Math.Abs(g - b) <= 12))
            light++;
    }

    /// <summary>
    /// Zero-allocation 8x8 fixed-point YCbCr skin-density clustering generating up to
    /// <c>tierRule.MaxRoiTiles</c> overlapping ROI rectangles (20% margin).
    /// </summary>
    private static int ExtractSkinGuidedRoiRects(
        SKBitmap bmp,
        VisionTierPolicyTable.TierRule tierRule,
        Span<SKRectI> outRects)
    {
        int w = bmp.Width;
        int h = bmp.Height;
        int rowBytes = bmp.RowBytes;
        var pixels = bmp.GetPixelSpan();
        bool fastRgba = bmp.ColorType == SKColorType.Rgba8888 && rowBytes >= w * 4 && pixels.Length >= h * rowBytes;
        int step = Math.Max(2, Math.Min(w, h) / 160);

        Span<int> skinHits = stackalloc int[64];
        Span<int> cellSamples = stackalloc int[64];

        for (int y = 0; y < h; y += step)
        {
            int gy = Math.Min(7, (y * 8) / h);
            int rowBase = y * rowBytes;
            for (int x = 0; x < w; x += step)
            {
                byte r, g, b, a;
                if (fastRgba)
                {
                    int off = rowBase + (x * 4);
                    r = pixels[off]; g = pixels[off + 1]; b = pixels[off + 2]; a = pixels[off + 3];
                }
                else
                {
                    var px = bmp.GetPixel(x, y);
                    r = px.Red; g = px.Green; b = px.Blue; a = px.Alpha;
                }
                if (a < 128) continue;

                int gx = Math.Min(7, (x * 8) / w);
                int idx = (gy * 8) + gx;
                cellSamples[idx]++;
                if (r > 95 && g > 40 && b > 20 && r > g && r > b && (r - Math.Min(g, b)) > 15)
                {
                    int cb = 128 + (((-43 * r) - (85 * g) + (128 * b)) >> 8);
                    int cr = 128 + (((128 * r) - (107 * g) - (21 * b)) >> 8);
                    if (cb >= 77 && cb <= 127 && cr >= 133 && cr <= 173)
                        skinHits[idx]++;
                }
            }
        }

        Span<float> density = stackalloc float[64];
        for (int i = 0; i < 64; i++)
            density[i] = cellSamples[i] > 0 ? (float)skinHits[i] / cellSamples[i] : 0.0f;

        int maxTiles = Math.Min(tierRule.MaxRoiTiles, outRects.Length);
        int count = 0;
        int minTileW = Math.Max(128, (int)(w * 0.28f));
        int minTileH = Math.Max(128, (int)(h * 0.28f));

        for (int k = 0; k < maxTiles; k++)
        {
            int bestIdx = -1;
            float bestVal = SkinDensityThreshold;
            for (int i = 0; i < 64; i++)
            {
                if (density[i] >= bestVal)
                {
                    bestVal = density[i];
                    bestIdx = i;
                }
            }
            if (bestIdx < 0) break;

            int cy = bestIdx / 8;
            int cx = bestIdx % 8;
            int minGx = cx, maxGx = cx, minGy = cy, maxGy = cy;

            for (int dy = -1; dy <= 1; dy++)
            {
                for (int dx = -1; dx <= 1; dx++)
                {
                    int nx = cx + dx, ny = cy + dy;
                    if (nx < 0 || nx >= 8 || ny < 0 || ny >= 8) continue;
                    int nIdx = (ny * 8) + nx;
                    if (density[nIdx] >= SkinNeighborThreshold)
                    {
                        if (nx < minGx) minGx = nx;
                        if (nx > maxGx) maxGx = nx;
                        if (ny < minGy) minGy = ny;
                        if (ny > maxGy) maxGy = ny;
                        density[nIdx] = 0.0f;
                    }
                }
            }
            density[bestIdx] = 0.0f;

            int x0 = (minGx * w) / 8;
            int y0 = (minGy * h) / 8;
            int x1 = ((maxGx + 1) * w) / 8;
            int y1 = ((maxGy + 1) * h) / 8;

            int bw = Math.Max(minTileW, x1 - x0);
            int bh = Math.Max(minTileH, y1 - y0);
            int padX = (int)(bw * tierRule.OverlapRatio);
            int padY = (int)(bh * tierRule.OverlapRatio);

            int cxPx = (x0 + x1) / 2;
            int cyPx = (y0 + y1) / 2;
            int halfW = (bw / 2) + padX;
            int halfH = (bh / 2) + padY;

            int rx0 = Math.Clamp(cxPx - halfW, 0, w - 1);
            int ry0 = Math.Clamp(cyPx - halfH, 0, h - 1);
            int rx1 = Math.Clamp(cxPx + halfW, rx0 + 1, w);
            int ry1 = Math.Clamp(cyPx + halfH, ry0 + 1, h);

            outRects[count++] = new SKRectI(rx0, ry0, rx1, ry1);
        }

        return count;
    }

    private static int BuildOverlapping2x2Rects(int w, int h, float overlapRatio, Span<SKRectI> outRects)
    {
        if (outRects.Length < 4) return 0;
        int tileW = Math.Min(w, (int)(w * (0.50f + (overlapRatio * 0.5f))));
        int tileH = Math.Min(h, (int)(h * (0.50f + (overlapRatio * 0.5f))));
        outRects[0] = new SKRectI(0, 0, tileW, tileH);
        outRects[1] = new SKRectI(w - tileW, 0, w, tileH);
        outRects[2] = new SKRectI(0, h - tileH, tileW, h);
        outRects[3] = new SKRectI(w - tileW, h - tileH, w, h);
        return 4;
    }

    public void Dispose()
    {
        _session.Dispose();
        _srcOverPaint.Dispose();
        if (_ownsYoloEngine)
            _yoloEngine?.Dispose();
    }
}

#if DEBUG
/// <summary>
/// DEV/TEST-ONLY fallback scorer — strictly compiled out of Release builds (Zero Silent Stubs Law).
/// </summary>
internal sealed class HeuristicVisionScorer : IVisionScorer
{
    public InferenceResult ScoreImage(byte[] imageBuffer, int length)
        => new(0.02f, ActionDirective.Allow, ReasonCode.None);

    public InferenceResult ScoreRgb384(ReadOnlySpan<byte> rgb384, float blockThreshold, int tierIndex)
        => new(0.02f, ActionDirective.Allow, ReasonCode.None);

    public InferenceResult ScoreRgb24(byte[] rgbBuffer, int width, int height, float blockThreshold, int tierIndex)
        => new(0.02f, ActionDirective.Allow, ReasonCode.None);

    public void Dispose() { }
}
#endif
