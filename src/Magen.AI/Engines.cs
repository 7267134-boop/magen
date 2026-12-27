namespace Magen.AI;

using Magen.Shared;

/// <summary>
/// MULTIMODAL ENGINE SHELL (Magen 2.1 QA-Verified).
/// Zeroed-default state machine shared by Text/Image/Video engines:
/// Empty -> WeightsLoaded -> Calibrated -> Serving
/// An engine that is NOT Serving emits NEUTRAL evidence (LR = 1.0) — the funnel's
/// correctness never depends on a loaded model.
/// </summary>
internal enum EngineState : byte { Empty = 0, WeightsLoaded = 1, Calibrated = 2, Serving = 3 }

internal sealed record EngineDescriptor(string Id, string Version, int RequiredWeightCount);

internal abstract class ScanEngineBase
{
    private readonly object _stateLock = new();
    private volatile EngineState _state = EngineState.Empty;

    public EngineDescriptor Descriptor { get; }
    public EngineState State => _state;
    public bool IsServing => _state == EngineState.Serving;

    protected ScanEngineBase(EngineDescriptor descriptor) => Descriptor = descriptor;

    /// <summary>
    /// Weight ingestion seam. Hash verification happens in the bundle store (03.6)
    /// BEFORE this method is called; here we only advance state.
    /// Zero/negative weights => remain Empty.
    /// Calibration data absent => stop at WeightsLoaded (degraded but visible).
    /// Calibration data present => advance to Calibrated (PromoteServing promotes to Serving).
    /// </summary>
    public void LoadWeights(int weightsProvided, bool calibrationDataPresent)
    {
        lock (_stateLock)
        {
            if (_state != EngineState.Empty && _state != EngineState.WeightsLoaded)
                throw new InvalidOperationException("LoadWeights is only valid pre-serving.");

            if (weightsProvided <= 0)
            {
                _state = EngineState.Empty;
                return;
            }

            _state = weightsProvided >= Descriptor.RequiredWeightCount
                ? (calibrationDataPresent ? EngineState.Calibrated : EngineState.WeightsLoaded)
                : EngineState.WeightsLoaded;
        }
    }

    /// <summary>Hot-swap pointer switch: promotes Calibrated engine to Serving atomically.</summary>
    public void PromoteServing()
    {
        lock (_stateLock)
        {
            if (_state == EngineState.Calibrated) _state = EngineState.Serving;
        }
    }

    /// <summary>Rollback / unload => back to Empty; funnel keeps running on heuristics alone.</summary>
    public void Unload()
    {
        lock (_stateLock)
        {
            _state = EngineState.Empty;
        }
    }
}

/// <summary>Concrete placeholder engines — structure ready for signed ONNX models.</summary>
internal sealed class TextEngine : ScanEngineBase
{
    public TextEngine() : base(new EngineDescriptor("text-distil", "0.0.0", RequiredWeightCount: 2)) { }
}

internal sealed class ImageEngine : ScanEngineBase
{
    /// <summary>Skin thresholds derived from single source of truth in Magen.Shared.Constants.</summary>
    public const double SkinCbMin = Constants.SkinCbMin, SkinCbMax = Constants.SkinCbMax;
    public const double SkinCrMin = Constants.SkinCrMin, SkinCrMax = Constants.SkinCrMax;
    public const double SkinHueMin = Constants.SkinHueMinLow, SkinHueMax = Constants.SkinHueMaxLow;
    public const double SkinHueWrapMin = Constants.SkinHueMinHigh, SkinHueWrapMax = Constants.SkinHueMaxHigh;
    public const double SkinSatMin = Constants.SkinSatMin, SkinSatMax = Constants.SkinSatMax;

    public ImageEngine() : base(new EngineDescriptor("vision-nsfw-yolo-n", "0.0.0", RequiredWeightCount: 1)) { }

    /// <summary>Dual-filter rule: pixel counts as skin ONLY if BOTH YCbCr and HSV pass.</summary>
    public static bool IsSkinPixel(double cb, double cr, double hue, double saturation)
        => cb >= SkinCbMin && cb <= SkinCbMax
        && cr >= SkinCrMin && cr <= SkinCrMax
        && ((hue >= SkinHueMin && hue <= SkinHueMax) || (hue >= SkinHueWrapMin && hue <= SkinHueWrapMax))
        && saturation >= SkinSatMin && saturation <= SkinSatMax;
}

internal sealed class VideoEngine(ImageEngine imageDelegate) : ScanEngineBase(new EngineDescriptor("vision-yolo-n", "0.0.0", RequiredWeightCount: 1))
{
    /// <summary>Frame sampling cap: first + mid frame default.</summary>
    public const int MaxSampledFrames = 2;

    public VideoEngine() : this(new ImageEngine()) { }

    /// <summary>Video inherits the vision modality's weights.</summary>
    public ImageEngine Vision => imageDelegate;
}
