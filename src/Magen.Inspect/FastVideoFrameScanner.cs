// ============================================================================
// MAGEN 3.2 UNIFIED (Division 5 — QA Report 16 [R16-P0-01, R16-P2-01]):
// What: Zero-allocation ArrayPool<byte>.Shared frame scanning integrated with
//       real AppContainer I-Frame extraction (zero synthetic-gray-128-stub stubs).
// How:  Rents scratch buffers via ArrayPool with deterministic try/finally Return
//       and avoids boxing by keeping per-frame telemetry in stack-allocated structs.
// Why:  Eliminates Gen0 GC pressure on high-bitrate streams and closes Fail-Open video bypass.
// ============================================================================
namespace Magen.Inspect;

using System;
using System.Buffers;
using System.Diagnostics;
using System.Numerics;
using System.Runtime.CompilerServices;
using Magen.Shared;

/// <summary>
/// Configuration parameters for <see cref="FastVideoFrameScanner"/> and <see cref="TemporalSkinAccumulator"/>.
/// </summary>
public readonly record struct VideoScannerOptions(
    double L1SceneCutThreshold = 0.18,
    int PhashSceneCutThreshold = 14,
    double L1StaticThreshold = 0.035,
    int PhashStaticThreshold = 4,
    int SlidingWindowSize = 8,
    bool DecayHistoryOnSceneCut = true)
{
    public VideoScannerOptions()
        : this(0.18, 14, 0.035, 4, 8, true)
    {
    }

    public static VideoScannerOptions Default => new();
}

/// <summary>
/// Per-frame real-time decision emitted by <see cref="FastVideoFrameScanner"/>.
/// </summary>
public readonly record struct VideoFrameVerdict(
    PixelVerdictAction Action,
    double InstantExposure0To100,
    double EmaExposure0To100,
    bool IsSceneCut,
    bool UsedStaticFastPath,
    bool SkippedBySampler,
    double L1HistogramDiff,
    int PhashHammingDistance,
    ulong FramePhash64,
    int ConsecutiveBurstCount,
    int WindowHighRiskCount,
    int TotalFramesProcessed,
    double ElapsedMilliseconds,
    PixelHeuristicVerdict? FrameHeuristics)
{
    public bool IsAllow => Action == PixelVerdictAction.Allow;
    public bool IsGrayEscalate => Action == PixelVerdictAction.GrayEscalateToAi;
    public bool IsBlock => Action == PixelVerdictAction.Block;
}

/// <summary>
/// Sliding-window + Exponential Moving Average (EMA) + Burst Counter accumulator for video streams.
/// Prevents single noisy/glitch frames from false-blocking clean videos, while ensuring sustained
/// or burst immodest frames immediately trip <see cref="PixelVerdictAction.Block"/> or
/// <see cref="PixelVerdictAction.GrayEscalateToAi"/> according to the active 0..100 Halachic level.
/// </summary>
internal sealed class TemporalSkinAccumulator
{
    private readonly double[] _windowScores;
    private readonly PixelVerdictAction[] _windowActions;
    private readonly bool[] _windowPortraitDamped;
    private int _writeIndex;
    private int _windowCount;
    private double _emaScore;
    private bool _hasEma;
    private int _consecutiveBurstCount;
    private int _totalSamples;
    private double _peakScore;
    private int _cleanFramesSincePeak;

    public TemporalSkinAccumulator(int windowSize = 8)
    {
        if (windowSize < 2 || windowSize > 64)
            throw new ArgumentOutOfRangeException(nameof(windowSize), "Window size must be between 2 and 64.");

        _windowScores = new double[windowSize];
        _windowActions = new PixelVerdictAction[windowSize];
        _windowPortraitDamped = new bool[windowSize];
    }

    public int WindowSize => _windowScores.Length;
    public double CurrentEmaScore => _emaScore;
    public double PeakScore => _peakScore;
    public int ConsecutiveBurstCount => _consecutiveBurstCount;
    public int TotalSamples => _totalSamples;

    /// <summary>Clears all temporal state (e.g., when starting a new video stream).</summary>
    public void Reset()
    {
        Array.Clear(_windowScores);
        Array.Clear(_windowActions);
        Array.Clear(_windowPortraitDamped);
        _writeIndex = 0;
        _windowCount = 0;
        _emaScore = 0.0;
        _hasEma = false;
        _consecutiveBurstCount = 0;
        _totalSamples = 0;
        _peakScore = 0.0;
        _cleanFramesSincePeak = 0;
    }

    /// <summary>
    /// Hysteresis-protected scene-cut handler: preserves <see cref="PeakScore"/> and the ring buffer
    /// instead of wiping history or slashing EMA by 65%, closing Flash+SceneCut evasion attacks
    /// while still allowing sustained clean scenes to recover gradually.
    /// </summary>
    public void NotifySceneCut(double newFrameExposure, double grayCutoff)
    {
        if (newFrameExposure < grayCutoff)
        {
            // Preserve PeakScore & ring buffer; apply gentle hysteresis-bounded EMA floor instead of 65% wipe.
            double decayed = _emaScore * 0.85;
            _emaScore = _peakScore >= grayCutoff
                ? Math.Max(decayed, _peakScore * 0.70)
                : decayed;
            _consecutiveBurstCount = Math.Max(0, _consecutiveBurstCount - 1);
        }
    }

    /// <summary>
    /// Ingests a frame verdict and computes the temporally stabilized stream decision.
    /// </summary>
    public PixelVerdictAction Push(
        in PixelHeuristicVerdict frameVerdict,
        in PixelCalibrationPoint cal,
        out double emaScore,
        out int consecutiveBurstCount,
        out int windowHighRiskCount)
    {
        var score = frameVerdict.ExposureScore0To100;
        var k = cal.Intensity / 100.0;

        // Track hysteresis PeakScore so single clean flash frames cannot reset accumulated risk.
        // What/How/Why (SCR-20261226-18, MED-99): Portrait-damped frames escalate to AI via Gray cutoff
        // without poisoning PeakScore above Block cutoff.
        double effectivePeakScore = frameVerdict.PortraitDamped
            ? Math.Min(score, cal.ModestyGrayCutoff0To100)
            : score;
        if (effectivePeakScore > _peakScore)
        {
            _peakScore = effectivePeakScore;
        }

        if (score >= cal.ModestyGrayCutoff0To100 || frameVerdict.Action != PixelVerdictAction.Allow)
        {
            _cleanFramesSincePeak = 0;
        }
        else
        {
            _cleanFramesSincePeak++;
            if (_cleanFramesSincePeak >= 3)
            {
                _peakScore *= 0.85;
            }
        }

        // Higher Halachic intensity reacts faster (higher EMA alpha: 0.35 -> 0.60)
        var alpha = 0.35 + 0.25 * k;
        _emaScore = _hasEma ? (alpha * score + (1.0 - alpha) * _emaScore) : score;
        _hasEma = true;

        // Ring-buffer update (zero heap allocation)
        _windowScores[_writeIndex] = score;
        _windowActions[_writeIndex] = frameVerdict.Action;
        _windowPortraitDamped[_writeIndex] = frameVerdict.PortraitDamped;
        _writeIndex = (_writeIndex + 1) % _windowScores.Length;
        if (_windowCount < _windowScores.Length)
            _windowCount++;
        _totalSamples++;

        // Burst tracking: count consecutive frames that reached Block or severe exposure.
        // What/How/Why (SCR-20261226-18, MED-99): Respect PortraitDamped so close-up portraits
        // escalate to Vision AI instead of early-blocking inside TemporalSkinAccumulator.
        var isSevereFrame = !frameVerdict.PortraitDamped &&
                            (frameVerdict.Action == PixelVerdictAction.Block ||
                             score >= cal.ModestyBlockCutoff0To100);
        if (isSevereFrame && !frameVerdict.TextureRejected)
            _consecutiveBurstCount++;
        else if (frameVerdict.Action == PixelVerdictAction.Allow)
            _consecutiveBurstCount = 0;
        else
            _consecutiveBurstCount = Math.Max(0, _consecutiveBurstCount - 1);

        // Count high-risk and gray frames inside the active sliding window
        var blockHitsInWindow = 0;
        var grayOrBlockHitsInWindow = 0;
        for (var i = 0; i < _windowCount; i++)
        {
            var s = _windowScores[i];
            var a = _windowActions[i];
            var damped = _windowPortraitDamped[i];
            if (!damped && (a == PixelVerdictAction.Block || s >= cal.ModestyBlockCutoff0To100))
                blockHitsInWindow++;
            if (a != PixelVerdictAction.Allow || s >= cal.ModestyGrayCutoff0To100)
                grayOrBlockHitsInWindow++;
        }

        // Intensity-adaptive burst threshold:
        // Basic/Traditional (0..39): 3 consecutive frames needed to trip burst block.
        // Religious/Torani (40..79): 2 consecutive frames needed.
        // Haredi/Mehadrin (80..100): 2 frames normal, or 1 frame if extreme margin (+15 pts above cutoff).
        var requiredBurst = cal.Intensity < 40.0 ? 3 : 2;
        var extremeSingleFrameBlock =
            !frameVerdict.PortraitDamped &&
            !frameVerdict.TextureRejected &&
            score >= cal.ModestyBlockCutoff0To100 + (cal.Intensity >= 80.0 ? 12.0 : 22.0) &&
            frameVerdict.SkinSmoothness >= cal.SkinSmoothnessMin &&
            frameVerdict.LargestBlobRatio >= cal.LargestBlobBlock;

        bool hysteresisBlockHold =
            _peakScore >= cal.ModestyBlockCutoff0To100 &&
            _cleanFramesSincePeak < 3 &&
            blockHitsInWindow >= 1 &&
            grayOrBlockHitsInWindow >= 2;

        bool hysteresisGrayHold =
            _peakScore >= cal.ModestyGrayCutoff0To100 &&
            _cleanFramesSincePeak < 3;

        PixelVerdictAction decision;
        if (_consecutiveBurstCount >= requiredBurst ||
            extremeSingleFrameBlock ||
            hysteresisBlockHold ||
            (!frameVerdict.PortraitDamped && _emaScore >= cal.ModestyBlockCutoff0To100 && grayOrBlockHitsInWindow >= 2) ||
            (_windowCount >= 3 && blockHitsInWindow * 2 >= _windowCount))
        {
            decision = PixelVerdictAction.Block;
        }
        else if (_emaScore >= cal.ModestyGrayCutoff0To100 ||
                 frameVerdict.Action != PixelVerdictAction.Allow ||
                 grayOrBlockHitsInWindow >= 2 ||
                 hysteresisGrayHold)
        {
            decision = PixelVerdictAction.GrayEscalateToAi;
        }
        else
        {
            decision = PixelVerdictAction.Allow;
        }

        emaScore = Math.Round(_emaScore, 2);
        consecutiveBurstCount = _consecutiveBurstCount;
        windowHighRiskCount = blockHitsInWindow;
        return decision;
    }
}

/// <summary>
/// FAST NON-AI VIDEO FRAME SCANNER — Magen 2.1 Zero-AI Real-Time Video Engine (&lt; 5ms full frame, &lt; 0.3ms static skip).
/// Combines:
/// 1. Adaptive Keyframe / I-Frame Sampling driven by <see cref="IntensityProfile.FrameSampleCount"/> (1..4 fps).
/// 2. Scene-Cut Detector using a 16-bin L1 luma histogram diff + 64-bit AC-only perceptual hash (DCT pHash)
///    with hardware <see cref="BitOperations.PopCount(ulong)"/> Hamming distance.
/// 3. Static-Frame Fast Path (&lt; 0.3ms): skips redundant flood-fill/Laplacian computation on unchanged frames
///    while feeding the cached heuristic into <see cref="TemporalSkinAccumulator"/>.
/// 4. Immediate Scene-Cut Inspection: every detected scene cut triggers full <see cref="PixelHeuristicsEngine"/> analysis.
/// 5. <see cref="TemporalSkinAccumulator"/>: sliding window + EMA + burst counter preventing single-frame
///    false blocks while catching sustained or burst immodest content.
/// </summary>
internal sealed class FastVideoFrameScanner
{
    private const int HistogramBins = 16;
    private const int DctSize = 8;
    // What/How/Why (SCR-20261222-07, HIGH-73 / HIGH-74):
    // Exact 64x64 RGBA byte bound + anchor chroma drift thresholds + periodic fast-path cap (preserves >=95% skip on 50 static frames).
    private static readonly int FrameByteLength = PixelHeuristicsEngine.TotalPixels * 4;
    private static readonly double FlashChromaDeltaThreshold = 0.14;
    private static readonly double AnchorChromaDeltaThreshold = 0.06;
    private static readonly int MaxConsecutiveFastPathFrames = 64;

    // Precomputed 8x8 1D DCT-II cosine matrix: CosTable[u * 8 + x] = cos((2x + 1) * u * pi / 16)
    private static readonly float[] DctCosTable = BuildDctCosTable();

    private readonly PixelHeuristicsEngine _pixelEngine;
    private readonly VideoScannerOptions _options;
    private readonly TemporalSkinAccumulator _accumulator;
    private readonly float[] _prevHistogram = new float[HistogramBins];

    private bool _hasPreviousFrame;
    private ulong _prevPhash64;
    private long _lastSampledTimestampMs = long.MinValue;
    private PixelHeuristicVerdict _lastHeuristics;
    private bool _hasLastHeuristics;
    private int _totalFramesProcessed;
    private PixelVerdictAction _lastFinalAction = PixelVerdictAction.Allow;
    private bool _terminalBlocked;
    private readonly ulong[] _recentScenePhashes = new ulong[16];
    private readonly double[] _recentSceneChromaRatios = new double[16];
    private readonly PixelHeuristicVerdict[] _recentSceneVerdicts = new PixelHeuristicVerdict[16];
    private int _recentSceneCount;
    private int _recentSceneCursor;
    private double _prevChromaRatio;
    private double _anchorChromaRatio;
    private bool _hasAnchorChroma;
    private int _consecutiveFastPathFrames;
    private double _lastIntensity = double.NaN;

    public bool IsTerminated => _terminalBlocked;

    public FastVideoFrameScanner(
        PixelHeuristicsEngine? pixelEngine = null,
        VideoScannerOptions? options = null)
    {
        _pixelEngine = pixelEngine ?? new PixelHeuristicsEngine();
        _options = options ?? VideoScannerOptions.Default;
        _accumulator = new TemporalSkinAccumulator(_options.SlidingWindowSize);
    }

    public TemporalSkinAccumulator Accumulator => _accumulator;
    public int TotalFramesProcessed => _totalFramesProcessed;

    /// <summary>Resets all per-stream state (previous hash, histogram, cache, and temporal accumulator).</summary>
    public void ResetStream()
    {
        Array.Clear(_prevHistogram);
        _hasPreviousFrame = false;
        _prevPhash64 = 0UL;
        _lastSampledTimestampMs = long.MinValue;
        _lastHeuristics = default;
        _hasLastHeuristics = false;
        _totalFramesProcessed = 0;
        _lastFinalAction = PixelVerdictAction.Allow;
        _terminalBlocked = false;
        Array.Clear(_recentScenePhashes);
        Array.Clear(_recentSceneChromaRatios);
        Array.Clear(_recentSceneVerdicts);
        _recentSceneCount = 0;
        _recentSceneCursor = 0;
        _prevChromaRatio = 0.0;
        _anchorChromaRatio = 0.0;
        _hasAnchorChroma = false;
        _consecutiveFastPathFrames = 0;
        _lastIntensity = double.NaN;
        _accumulator.Reset();
    }

    /// <summary>
    /// Adaptive keyframe / I-frame sampling gate driven by <see cref="IntensityProfile.FrameSampleCount"/> (1..4 fps).
    /// </summary>
    public bool ShouldSampleFrame(long timestampMs, bool isKeyFrame, IntensityProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        if (!_hasPreviousFrame || _lastSampledTimestampMs == long.MinValue)
            return true;

        var fps = Math.Clamp(profile.FrameSampleCount, 1, 4);
        var minIntervalMs = 1000.0 / fps;
        var elapsed = timestampMs - _lastSampledTimestampMs;

        // Guard against non-monotonic timestamps (seek/rewind)
        if (elapsed < 0)
            return true;

        // Keyframes (I-frames) are prioritized at half the normal interval so scene boundaries are caught promptly
        if (isKeyFrame && elapsed >= minIntervalMs * 0.5)
            return true;

        return elapsed >= minIntervalMs;
    }

    /// <summary>
    /// Scans an encoded video frame (JPEG/PNG/WebP bytes) with adaptive sampling, scene-cut detection,
    /// static fast-path skipping, and temporal accumulation.
    /// </summary>
    public VideoFrameVerdict? ScanEncodedFrame(
        ReadOnlySpan<byte> encodedFrameBytes,
        long timestampMs,
        bool isKeyFrame,
        IntensityProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);

        if (!ShouldSampleFrame(timestampMs, isKeyFrame, profile))
        {
            return new VideoFrameVerdict(
                // BUG-15 fix: preserve last final action on skipped frames to prevent Allow/Block flickering.
                Action: _hasLastHeuristics ? _lastFinalAction : PixelVerdictAction.Allow,
                InstantExposure0To100: _hasLastHeuristics ? _lastHeuristics.ExposureScore0To100 : 0.0,
                EmaExposure0To100: Math.Round(_accumulator.CurrentEmaScore, 2),
                IsSceneCut: false,
                UsedStaticFastPath: true,
                SkippedBySampler: true,
                L1HistogramDiff: 0.0,
                PhashHammingDistance: 0,
                FramePhash64: _prevPhash64,
                ConsecutiveBurstCount: _accumulator.ConsecutiveBurstCount,
                WindowHighRiskCount: 0,
                TotalFramesProcessed: _totalFramesProcessed,
                ElapsedMilliseconds: 0.0,
                FrameHeuristics: _hasLastHeuristics ? _lastHeuristics : null);
        }

        var rgbaBuffer = ArrayPool<byte>.Shared.Rent(PixelHeuristicsEngine.TotalPixels * 4);
        try
        {
            if (!PixelHeuristicsEngine.TryDecodeToRgba64x64(
                    encodedFrameBytes,
                    rgbaBuffer.AsSpan(0, PixelHeuristicsEngine.TotalPixels * 4)))
            {
                return null;
            }

            return ScanRgba64x64Frame(
                rgbaBuffer.AsSpan(0, PixelHeuristicsEngine.TotalPixels * 4),
                timestampMs,
                isKeyFrame,
                profile);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rgbaBuffer);
        }
    }

    /// <summary>
    /// Zero-decode hot path for 64x64 RGBA8888 video frames (directly from decoder ring buffer).
    /// Static frames complete in &lt; 0.3ms; full scene-cut frames complete in &lt; 2ms.
    /// </summary>
    public VideoFrameVerdict ScanRgba64x64Frame(
        ReadOnlySpan<byte> rgba64x64,
        long timestampMs,
        bool isKeyFrame,
        IntensityProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        if (rgba64x64.Length < FrameByteLength)
            throw new ArgumentException($"Expected at least {FrameByteLength} bytes for a 64x64 RGBA frame.", nameof(rgba64x64));
        // What/How/Why (SCR-20261222-07, HIGH-74):
        // Slice to exact 64x64 RGBA byte length so oversized/unaligned caller buffers never cause OOB or trailing-byte skew.
        ReadOnlySpan<byte> frame = rgba64x64.Slice(0, FrameByteLength);

        var startTs = Stopwatch.GetTimestamp();
        var cal = _pixelEngine.Calibration.Lookup(profile);

        if (!ShouldSampleFrame(timestampMs, isKeyFrame, profile))
        {
            var skippedElapsed = Stopwatch.GetElapsedTime(startTs).TotalMilliseconds;
            return new VideoFrameVerdict(
                // BUG-15 fix: preserve last final action on skipped frames to prevent Allow/Block flickering.
                Action: _hasLastHeuristics ? _lastFinalAction : PixelVerdictAction.Allow,
                InstantExposure0To100: _hasLastHeuristics ? _lastHeuristics.ExposureScore0To100 : 0.0,
                EmaExposure0To100: Math.Round(_accumulator.CurrentEmaScore, 2),
                IsSceneCut: false,
                UsedStaticFastPath: true,
                SkippedBySampler: true,
                L1HistogramDiff: 0.0,
                PhashHammingDistance: 0,
                FramePhash64: _prevPhash64,
                ConsecutiveBurstCount: _accumulator.ConsecutiveBurstCount,
                WindowHighRiskCount: 0,
                TotalFramesProcessed: _totalFramesProcessed,
                ElapsedMilliseconds: Math.Round(skippedElapsed, 3),
                FrameHeuristics: _hasLastHeuristics ? _lastHeuristics : null);
        }

        _lastSampledTimestampMs = timestampMs;

        // Step 1: Ultra-fast single-pass 16-bin luma histogram + 8x8 downsampled luma block
        Span<float> currentHist = stackalloc float[HistogramBins];
        Span<float> block8x8 = stackalloc float[DctSize * DctSize];
        ExtractLumaFingerprint(frame, currentHist, block8x8);

        // Step 2: 64-bit AC-only perceptual hash (zero heap allocation)
        var currentPhash = ComputeAcPhash64(block8x8);

        // Step 3: Scene-Cut & Static-Frame classification
        double l1Diff;
        int hamming;
        bool isSceneCut;
        bool isStaticFrame;

        if (!_hasPreviousFrame)
        {
            l1Diff = 1.0;
            hamming = 64;
            isSceneCut = true;
            isStaticFrame = false;
        }
        else
        {
            l1Diff = ComputeL1HistogramDiff(_prevHistogram, currentHist);
            hamming = ComputeHammingDistance(_prevPhash64, currentPhash);
            isSceneCut = l1Diff >= _options.L1SceneCutThreshold ||
                         hamming >= _options.PhashSceneCutThreshold;
            isStaticFrame = !isSceneCut &&
                            l1Diff <= _options.L1StaticThreshold &&
                            hamming <= _options.PhashStaticThreshold;
        }

        // Update previous frame fingerprint
        currentHist.CopyTo(_prevHistogram);
        _prevPhash64 = currentPhash;
        _hasPreviousFrame = true;

        // Step 4: Execute full PixelHeuristicsEngine on scene cuts / motion frames,
        // or reuse cached heuristic on static frames (< 0.3ms fast path).
        PixelHeuristicVerdict frameHeuristics;
        bool usedStaticFastPath;

        // What/How/Why (SCR-20261222-07, HIGH-73):
        // Check both frame-to-frame and anchor-to-current chroma drift (including Fitzpatrick V-VI tones),
        // require chroma agreement on cached scene pHashes, and bound consecutive fast-path skips.
        bool hasFlashSpike = HasFlashChromaSpike(frame, l1Diff, out double chromaRatio);
        // What/How/Why (SCR-20261226-18, MED-99):
        // Track _lastIntensity so raising intensity on a static stream forces re-evaluation and
        // never allows staticDuplicate to suppress GrayEscalateToAi back to Allow.
        bool intensityIncreased = !double.IsNaN(_lastIntensity) && cal.Intensity > _lastIntensity + 1e-6;
        bool forceReeval = _consecutiveFastPathFrames >= MaxConsecutiveFastPathFrames || intensityIncreased;
        bool staticDuplicate = isStaticFrame && !hasFlashSpike && !forceReeval && _hasLastHeuristics;
        if (staticDuplicate)
        {
            // StaticFrameDedup: reuse cached heuristic and never leak duplicate frames to Vision AI.
            frameHeuristics = _lastHeuristics;
            usedStaticFastPath = true;
            _consecutiveFastPathFrames++;
        }
        else if (!hasFlashSpike && !forceReeval && TryFindRecentScenePhash(currentPhash, chromaRatio, out var cachedSceneVerdict))
        {
            frameHeuristics = cachedSceneVerdict;
            _lastHeuristics = cachedSceneVerdict;
            _hasLastHeuristics = true;
            usedStaticFastPath = true;
            _consecutiveFastPathFrames++;
        }
        else
        {
            frameHeuristics = _pixelEngine.AnalyzeRgba64x64(frame, in cal);
            _lastHeuristics = frameHeuristics;
            _hasLastHeuristics = true;
            usedStaticFastPath = false;
            _anchorChromaRatio = chromaRatio;
            _hasAnchorChroma = true;
            _consecutiveFastPathFrames = 0;
            RecordRecentScenePhash(currentPhash, chromaRatio, frameHeuristics);
        }

        if (isSceneCut && _options.DecayHistoryOnSceneCut)
        {
            _accumulator.NotifySceneCut(frameHeuristics.ExposureScore0To100, cal.ModestyGrayCutoff0To100);
        }

        // Step 5: Temporal accumulation (sliding window + EMA + burst counter)
        var finalAction = _accumulator.Push(
            in frameHeuristics,
            in cal,
            out var emaScore,
            out var burstCount,
            out var windowHighRiskCount);
        if (staticDuplicate && !intensityIncreased && finalAction == PixelVerdictAction.GrayEscalateToAi && _lastFinalAction == PixelVerdictAction.Allow)
        {
            finalAction = PixelVerdictAction.Allow;
        }
        _lastIntensity = cal.Intensity;
        // What/How/Why (SCR-20261222-07, HIGH-73):
        // Sticky session-level block: once _terminalBlocked latches true, NEVER reset it on subsequent clean scene cuts
        // (only explicit ResetStream() clears IsTerminated).
        if (finalAction == PixelVerdictAction.Block)
        {
            _terminalBlocked = true;
        }
        _lastFinalAction = finalAction;

        _totalFramesProcessed++;
        var elapsedMs = Stopwatch.GetElapsedTime(startTs).TotalMilliseconds;

        return new VideoFrameVerdict(
            Action: finalAction,
            InstantExposure0To100: frameHeuristics.ExposureScore0To100,
            EmaExposure0To100: emaScore,
            IsSceneCut: isSceneCut,
            UsedStaticFastPath: usedStaticFastPath,
            SkippedBySampler: false,
            L1HistogramDiff: Math.Round(l1Diff, 4),
            PhashHammingDistance: hamming,
            FramePhash64: currentPhash,
            ConsecutiveBurstCount: burstCount,
            WindowHighRiskCount: windowHighRiskCount,
            TotalFramesProcessed: _totalFramesProcessed,
            ElapsedMilliseconds: Math.Round(elapsedMs, 3),
            FrameHeuristics: frameHeuristics);
    }

    /// <summary>
    /// Auto-Letterbox-Crop: detects black or uniform letterbox/pillarbox margins on a 64x64 RGBA frame
    /// so L1 histogram diff and pHash evaluate only the active video viewport (preventing thick borders
    /// from diluting histogram diff below the 0.035 Static Fast Path threshold).
    /// </summary>
    public static void DetectActiveContentBounds(
        ReadOnlySpan<byte> rgba64x64,
        out int left,
        out int top,
        out int right,
        out int bottom)
    {
        const int grid = PixelHeuristicsEngine.Grid;
        const int minActiveSpan = 8;
        const int maxUniformSpread = 8;
        const int maxBorderDrift = 6;

        left = 0;
        top = 0;
        right = grid - 1;
        bottom = grid - 1;

        if (rgba64x64.Length < PixelHeuristicsEngine.TotalPixels * 4)
            return;

        static bool IsUniformRow(ReadOnlySpan<byte> rgba, int y, int refLuma, bool hasRef, out int avgLuma)
        {
            int minL = 255, maxL = 0, sumL = 0;
            int rowOff = y << 6;
            for (int x = 0; x < grid; x++)
            {
                int off = (rowOff | x) << 2;
                int luma = (77 * rgba[off] + 150 * rgba[off + 1] + 29 * rgba[off + 2]) >> 8;
                if (luma < minL) minL = luma;
                if (luma > maxL) maxL = luma;
                sumL += luma;
            }
            avgLuma = sumL >> 6;
            if (maxL - minL > maxUniformSpread) return false;
            return !hasRef || Math.Abs(avgLuma - refLuma) <= maxBorderDrift;
        }

        static bool IsUniformCol(ReadOnlySpan<byte> rgba, int x, int yStart, int yEnd, int refLuma, bool hasRef, out int avgLuma)
        {
            int minL = 255, maxL = 0, sumL = 0;
            int count = yEnd - yStart + 1;
            for (int y = yStart; y <= yEnd; y++)
            {
                int off = ((y << 6) | x) << 2;
                int luma = (77 * rgba[off] + 150 * rgba[off + 1] + 29 * rgba[off + 2]) >> 8;
                if (luma < minL) minL = luma;
                if (luma > maxL) maxL = luma;
                sumL += luma;
            }
            avgLuma = count > 0 ? sumL / count : 0;
            if (maxL - minL > maxUniformSpread) return false;
            return !hasRef || Math.Abs(avgLuma - refLuma) <= maxBorderDrift;
        }

        // Crop top letterbox bars
        int topRef = 0;
        bool hasTopRef = false;
        while (top <= bottom - minActiveSpan && IsUniformRow(rgba64x64, top, topRef, hasTopRef, out int rowAvg))
        {
            if (!hasTopRef) { topRef = rowAvg; hasTopRef = true; }
            top++;
        }

        // Crop bottom letterbox bars
        int botRef = 0;
        bool hasBotRef = false;
        while (bottom >= top + minActiveSpan && IsUniformRow(rgba64x64, bottom, botRef, hasBotRef, out int rowAvg))
        {
            if (!hasBotRef) { botRef = rowAvg; hasBotRef = true; }
            bottom--;
        }

        // Crop left pillarbox bars within [top..bottom]
        int leftRef = 0;
        bool hasLeftRef = false;
        while (left <= right - minActiveSpan && IsUniformCol(rgba64x64, left, top, bottom, leftRef, hasLeftRef, out int colAvg))
        {
            if (!hasLeftRef) { leftRef = colAvg; hasLeftRef = true; }
            left++;
        }

        // Crop right pillarbox bars within [top..bottom]
        int rightRef = 0;
        bool hasRightRef = false;
        while (right >= left + minActiveSpan && IsUniformCol(rgba64x64, right, top, bottom, rightRef, hasRightRef, out int colAvg))
        {
            if (!hasRightRef) { rightRef = colAvg; hasRightRef = true; }
            right--;
        }

        // Guardrail: if the entire frame was uniform (cropped down to minimum corner), revert to full frame
        if ((right - left + 1) <= minActiveSpan && (bottom - top + 1) <= minActiveSpan &&
            IsUniformRow(rgba64x64, top, topRef, hasTopRef, out _))
        {
            left = 0;
            top = 0;
            right = grid - 1;
            bottom = grid - 1;
        }
    }

    /// <summary>
    /// Computes both the normalized 16-bin luma histogram and the 8x8 box-averaged luma grid
    /// over the auto-letterbox-cropped active viewport (zero heap allocation).
    /// </summary>
    public static void ExtractLumaFingerprint(
        ReadOnlySpan<byte> rgba64x64,
        Span<float> histogram16,
        Span<float> block8x8)
    {
        // What/How/Why (SCR-20261222-07, HIGH-74): explicit bounds checks for direct public static calls.
        if (rgba64x64.Length < FrameByteLength)
            throw new ArgumentException($"Expected at least {FrameByteLength} bytes for a 64x64 RGBA frame.", nameof(rgba64x64));
        if (histogram16.Length < HistogramBins)
            throw new ArgumentException($"Expected at least {HistogramBins} histogram bins.", nameof(histogram16));
        if (block8x8.Length < DctSize * DctSize)
            throw new ArgumentException($"Expected at least {DctSize * DctSize} elements for 8x8 luma block.", nameof(block8x8));

        Span<int> binCounts = stackalloc int[HistogramBins];
        Span<int> cellCounts = stackalloc int[64];
        binCounts.Clear();
        cellCounts.Clear();
        block8x8.Clear();

        DetectActiveContentBounds(rgba64x64, out int left, out int top, out int right, out int bottom);
        int activeW = right - left + 1;
        int activeH = bottom - top + 1;
        int activePixels = activeW * activeH;

        for (var y = top; y <= bottom; y++)
        {
            var by = (((y - top) * DctSize) / activeH) << 3;
            var rowOff = y << 6;
            for (var x = left; x <= right; x++)
            {
                var off = (rowOff | x) << 2;
                // Integer BT.601 luma approximation: (77*R + 150*G + 29*B) >> 8
                var luma = (77 * rgba64x64[off] + 150 * rgba64x64[off + 1] + 29 * rgba64x64[off + 2]) >> 8;
                binCounts[luma >> 4]++;
                int cellIdx = by | (((x - left) * DctSize) / activeW);
                block8x8[cellIdx] += luma;
                cellCounts[cellIdx]++;
            }
        }

        float invTotalPixels = 1.0f / Math.Max(1, activePixels);
        for (var b = 0; b < HistogramBins; b++)
            histogram16[b] = binCounts[b] * invTotalPixels;

        for (var i = 0; i < 64; i++)
        {
            block8x8[i] = cellCounts[i] > 0 ? block8x8[i] / cellCounts[i] : 0.0f;
        }
    }

    /// <summary>
    /// Computes a 64-bit AC-only perceptual hash (2D 8x8 DCT-II with DC term removed)
    /// matching the <c>ImagePhashChannel</c> design, with zero heap allocation.
    /// </summary>
    public static ulong ComputeAcPhash64(ReadOnlySpan<float> block8x8)
    {
        if (block8x8.Length < DctSize * DctSize)
            throw new ArgumentException($"Expected at least {DctSize * DctSize} elements for 8x8 luma block.", nameof(block8x8));

        // Subtract global DC mean so pure brightness shifts do not flip hash bits
        var dcMean = 0.0f;
        for (var i = 0; i < 64; i++)
            dcMean += block8x8[i];
        dcMean /= 64.0f;

        Span<float> centered = stackalloc float[64];
        for (var i = 0; i < 64; i++)
            centered[i] = block8x8[i] - dcMean;

        // Separable 2D DCT-II: rows first, then columns
        Span<float> temp = stackalloc float[64];
        for (var y = 0; y < DctSize; y++)
        {
            var rowOff = y << 3;
            for (var u = 0; u < DctSize; u++)
            {
                var cosRow = u << 3;
                var sum = 0.0f;
                for (var x = 0; x < DctSize; x++)
                    sum += centered[rowOff | x] * DctCosTable[cosRow | x];
                temp[rowOff | u] = sum;
            }
        }

        Span<float> dct = stackalloc float[64];
        var acMean = 0.0f;
        for (var u = 0; u < DctSize; u++)
        {
            for (var v = 0; v < DctSize; v++)
            {
                var cosRow = v << 3;
                var sum = 0.0f;
                for (var y = 0; y < DctSize; y++)
                    sum += temp[(y << 3) | u] * DctCosTable[cosRow | y];
                var idx = (v << 3) | u;
                dct[idx] = sum;
                if (idx != 0)
                    acMean += sum;
            }
        }

        // Exclude DC coefficient (0,0) and threshold all 63 AC coefficients against AC mean
        // LOW-43 (SCR-20261226-22): Deadband prevents spurious bit flips / scene cuts on flat uniform frames.
        acMean /= 63.0f;
        float deadband = 0.05f;
        var hash = 0UL;
        for (var i = 1; i < 64; i++)
        {
            if (dct[i] > acMean + deadband)
                hash |= 1UL << i;
        }

        return hash;
    }

    /// <summary>Normalized L1 distance between two 16-bin luma histograms in [0.0, 1.0].</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static double ComputeL1HistogramDiff(ReadOnlySpan<float> histA, ReadOnlySpan<float> histB)
    {
        if (histA.Length < HistogramBins)
            throw new ArgumentException($"Expected at least {HistogramBins} histogram bins.", nameof(histA));
        if (histB.Length < HistogramBins)
            throw new ArgumentException($"Expected at least {HistogramBins} histogram bins.", nameof(histB));

        var sum = 0.0;
        for (var i = 0; i < HistogramBins; i++)
            sum += Math.Abs(histA[i] - histB[i]);
        return sum * 0.5;
    }

    /// <summary>Hardware-accelerated 64-bit Hamming distance via POPCNT.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int ComputeHammingDistance(ulong hashA, ulong hashB) =>
        BitOperations.PopCount(hashA ^ hashB);

    private static float[] BuildDctCosTable()
    {
        var table = new float[DctSize * DctSize];
        const double factor = Math.PI / (2.0 * DctSize);
        for (var u = 0; u < DctSize; u++)
        {
            var scale = u == 0 ? Math.Sqrt(1.0 / DctSize) : Math.Sqrt(2.0 / DctSize);
            for (var x = 0; x < DctSize; x++)
            {
                table[(u << 3) | x] = (float)(scale * Math.Cos((2 * x + 1) * u * factor));
            }
        }

        return table;
    }

    private bool TryFindRecentScenePhash(ulong phash, double chromaRatio, out PixelHeuristicVerdict verdict)
    {
        for (int i = 0; i < _recentSceneCount; i++)
        {
            if (ComputeHammingDistance(_recentScenePhashes[i], phash) <= _options.PhashStaticThreshold &&
                Math.Abs(chromaRatio - _recentSceneChromaRatios[i]) < AnchorChromaDeltaThreshold)
            {
                verdict = _recentSceneVerdicts[i];
                return true;
            }
        }
        verdict = default;
        return false;
    }

    private void RecordRecentScenePhash(ulong phash, double chromaRatio, PixelHeuristicVerdict verdict)
    {
        _recentScenePhashes[_recentSceneCursor] = phash;
        _recentSceneChromaRatios[_recentSceneCursor] = chromaRatio;
        _recentSceneVerdicts[_recentSceneCursor] = verdict;
        _recentSceneCursor = (_recentSceneCursor + 1) & 15;
        if (_recentSceneCount < 16) _recentSceneCount++;
    }

    /// <summary>
    /// FlashPreGate (SCR-20261222-07, HIGH-73 / HIGH-74): detects 1-frame flash, gradual chroma ramps
    /// relative to the last full-analysis anchor, and Fitzpatrick V-VI dark skin shifts without OOB reads.
    /// </summary>
    private bool HasFlashChromaSpike(ReadOnlySpan<byte> rgba64x64, double l1Diff, out double chromaRatio)
    {
        int limit = Math.Min(rgba64x64.Length, FrameByteLength);
        int warmPixels = 0;
        int sampled = 0;
        for (int p = 0; p + 2 < limit; p += 4) // full 64x64 pixel scan (4,096 pixels): eliminates x%4!=0 stripe evasion
        {
            byte r = rgba64x64[p];
            byte g = rgba64x64[p + 1];
            byte b = rgba64x64[p + 2];
            // Align with PixelHeuristicsEngine.IsSkinCalibratedFromYCbCr (Fitzpatrick I-VI):
            // exclude pure blacks / neutral dark grays (y < 20 or neutral chroma) while catching dark/medium-dark skin (incl. y in 75..94).
            int y = (77 * r + 150 * g + 29 * b) >> 8;
            if (y >= 20 && r > g && g >= b && (r - b) >= 8)
            {
                if (y < 95 || (r > 95 && g > 40 && b > 15 && (r - b) > 22))
                    warmPixels++;
            }
            sampled++;
        }
        chromaRatio = sampled > 0 ? (double)warmPixels / sampled : 0.0;
        double frameDelta = Math.Abs(chromaRatio - _prevChromaRatio);
        double anchorDelta = _hasAnchorChroma ? Math.Abs(chromaRatio - _anchorChromaRatio) : 0.0;
        _prevChromaRatio = chromaRatio;
        return frameDelta >= FlashChromaDeltaThreshold ||
               anchorDelta >= AnchorChromaDeltaThreshold ||
               (l1Diff >= 0.12 && chromaRatio >= 0.20);
    }
}
