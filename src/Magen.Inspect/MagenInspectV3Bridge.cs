// ============================================================================
// MAGEN 3.2 UNIFIED (Division 5 — QA Report 16 [R16-P2-01]):
// What: Zero-boxing signal bridge synchronizing L3 PixelHeuristics (multi-frame GIF/WebP,
//       4x4 border-dilution guard), Mirror-Invariant AVX2 pHash, and L4 RingProtocol v2.
// How:  Passes readonly value-type signals without heap boxing or redundant intermediate arrays.
// Why:  Maintains single-source Bayesian log-odds calibration across L3 -> L4 seams.
// ============================================================================
// -----------------------------------------------------------------------------
// Magen 2.1 - v3 Integration Bridge (VideoStreamExtractor -> FastVideoFrameScanner)
// Namespace: Magen.Inspect
// Target: C# 14 / .NET 10
// Purpose: Implements IFastVideoFrameScannerSink to bridge live 64x64 RGB24
//          keyframes from VideoStreamExtractor directly into FastVideoFrameScanner
//          using the active HalachicModestyProfile (0..100), with zero heap churn
//          (reusable ArrayPool<byte> RGBA8888 conversion buffer) and clean
//          idempotent IDisposable lifecycle.
// -----------------------------------------------------------------------------

#nullable enable

using System;
using System.Buffers;
using System.IO;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using Magen.Shared;

namespace Magen.Inspect;

/// <summary>
/// Zero-heap-churn integration bridge connecting <see cref="VideoStreamExtractor"/>
/// to <see cref="FastVideoFrameScanner"/> under the active <see cref="HalachicModestyProfile"/> (0..100).
/// </summary>
internal sealed class MagenInspectV3Bridge : IFastVideoFrameScannerSink, IDisposable
{
    private const int Rgba64ByteLength = PixelHeuristicsEngine.TotalPixels * 4; // 16,384 bytes

    private readonly VideoStreamExtractor _extractor;
    private readonly FastVideoFrameScanner _scanner;
    private readonly HalachicModestyPolicyBinder _policyBinder;
    private readonly Lock _syncLock = new();
    private readonly SemaphoreSlim _scanGate = new(1, 1);

    private byte[]? _rgbaScratchBuffer;
    private HalachicModestyProfile _activeProfile;
    private VideoFrameVerdict? _lastVerdict;
    private int _disposed;
    private int _activeCalls;
    private int _gateDisposed;

    private void EnterActiveCall()
    {
        Interlocked.Increment(ref _activeCalls);
        if (Volatile.Read(ref _disposed) != 0)
        {
            ExitActiveCall();
            throw new ObjectDisposedException(nameof(MagenInspectV3Bridge));
        }
    }

    private void ExitActiveCall()
    {
        if (Interlocked.Decrement(ref _activeCalls) == 0 && Volatile.Read(ref _disposed) != 0)
            TryDisposeScanGate();
    }

    private void TryDisposeScanGate()
    {
        if (Interlocked.Exchange(ref _gateDisposed, 1) == 0)
        {
            try { _scanGate.Dispose(); } catch { }
        }
    }

    /// <summary>
    /// Creates a v3 video inspection bridge bound to the specified extractor, scanner,
    /// policy binder, and initial Halachic modesty profile.
    /// </summary>
    public MagenInspectV3Bridge(
        VideoStreamExtractor extractor,
        FastVideoFrameScanner scanner,
        HalachicModestyPolicyBinder policyBinder,
        HalachicModestyProfile initialProfile)
    {
        _extractor = extractor ?? throw new ArgumentNullException(nameof(extractor));
        _scanner = scanner ?? throw new ArgumentNullException(nameof(scanner));
        _policyBinder = policyBinder ?? throw new ArgumentNullException(nameof(policyBinder));
        _activeProfile = initialProfile.IntensityProfile is not null
            ? initialProfile
            : _policyBinder.Resolve(initialProfile.Intensity);
        _rgbaScratchBuffer = ArrayPool<byte>.Shared.Rent(Rgba64ByteLength);
    }

    /// <summary>
    /// Convenience constructor resolving the initial <see cref="HalachicModestyProfile"/>
    /// from a continuous 0..100 Halachic intensity value.
    /// </summary>
    public MagenInspectV3Bridge(
        VideoStreamExtractor extractor,
        FastVideoFrameScanner scanner,
        HalachicModestyPolicyBinder policyBinder,
        double initialIntensity = 50.0)
        : this(
            extractor,
            scanner,
            policyBinder,
            (policyBinder ?? throw new ArgumentNullException(nameof(policyBinder))).Resolve(initialIntensity))
    {
    }

    /// <summary>Currently active 0..100 Halachic modesty profile snapshot.</summary>
    public HalachicModestyProfile ActiveProfile
    {
        get
        {
            lock (_syncLock)
            {
                return _activeProfile;
            }
        }
    }

    /// <summary>Most recent per-frame verdict produced by <see cref="FastVideoFrameScanner"/>.</summary>
    public VideoFrameVerdict? LastVerdict
    {
        get
        {
            lock (_syncLock)
            {
                return _lastVerdict;
            }
        }
    }

    /// <summary>Underlying streaming container parser.</summary>
    public VideoStreamExtractor Extractor => _extractor;

    /// <summary>Underlying fast non-AI video frame scanner.</summary>
    public FastVideoFrameScanner Scanner => _scanner;

    /// <summary>
    /// Updates the active Halachic modesty profile to a new continuous intensity in [0, 100]
    /// with zero heap allocation. Out-of-range and NaN inputs are clamped safely.
    /// </summary>
    public HalachicModestyProfile UpdateIntensity(double intensity)
    {
        ThrowIfDisposed();
        HalachicModestyProfile resolved = _policyBinder.Resolve(intensity);
        lock (_syncLock)
        {
            _activeProfile = resolved;
        }
        return resolved;
    }

    /// <summary>
    /// Replaces the active profile directly with a pre-resolved <see cref="HalachicModestyProfile"/>.
    /// </summary>
    public void SetActiveProfile(in HalachicModestyProfile profile)
    {
        ThrowIfDisposed();
        HalachicModestyProfile validated = profile.IntensityProfile is not null
            ? profile
            : _policyBinder.Resolve(profile.Intensity);
        lock (_syncLock)
        {
            _activeProfile = validated;
        }
    }

    /// <summary>
    /// Resets per-stream temporal, pHash, and histogram state in <see cref="FastVideoFrameScanner"/>.
    /// </summary>
    public void ResetStream()
    {
        ThrowIfDisposed();
        lock (_syncLock)
        {
            _scanner.ResetStream();
            _lastVerdict = null;
        }
    }

    /// <summary>
    /// End-to-end zero-disk-write stream probe and scan using the currently active
    /// <see cref="HalachicModestyProfile"/>.
    /// </summary>
    /// <remarks>
    /// INSP-10 (What/How/Why): Serializes execution through <c>_scanGate</c> (matching the intensity
    /// overload and <see cref="ScanBufferedSpan"/>) so concurrent stream calls never interleave frames
    /// or race on <see cref="ResetStream"/>.
    /// </remarks>
    public async ValueTask<VideoBridgeScanReport> ScanStreamAsync(
        Stream networkStream,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(networkStream);
        // SCR-20261225-15 (MED-83): Ref-count active calls so Dispose() never tears down _scanGate mid-scan.
        EnterActiveCall();
        try
        {
            await _scanGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                ResetStream();
                // What/How/Why (SCR-20261222-07, CRIT-16):
                // Parity with ScanBufferedSpanCore: fail closed (Block) on zero-scanned compressed streams under strict policies.
                bool failClosedWhenUnscanned = ActiveProfile.HumanPresencePolicy is
                    HumanPresencePolicy.DenyBiasUnverifiedFigures or HumanPresencePolicy.WhitelistOnlyImages;
                return await _extractor.ExtractAndScanAsync(networkStream, this, failClosedWhenUnscanned, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _scanGate.Release();
            }
        }
        finally
        {
            ExitActiveCall();
        }
    }

    /// <summary>
    /// End-to-end zero-disk-write stream probe and scan using a specific 0..100 Halachic intensity.
    /// </summary>
    public async ValueTask<VideoBridgeScanReport> ScanStreamAsync(
        Stream networkStream,
        double intensity,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(networkStream);
        EnterActiveCall();
        try
        {
            await _scanGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                HalachicModestyProfile resolved = _policyBinder.Resolve(intensity);
                lock (_syncLock)
                {
                    _activeProfile = resolved;
                    _scanner.ResetStream();
                    _lastVerdict = null;
                }
                bool failClosedWhenUnscanned = resolved.HumanPresencePolicy is
                    HumanPresencePolicy.DenyBiasUnverifiedFigures or HumanPresencePolicy.WhitelistOnlyImages;
                return await _extractor.ExtractAndScanAsync(networkStream, this, failClosedWhenUnscanned, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _scanGate.Release();
            }
        }
        finally
        {
            ExitActiveCall();
        }
    }

    /// <summary>
    /// Synchronous zero-disk-write extraction and scan for an already-buffered HTTP response chunk
    /// (e.g., from <c>KestrelMitmProxy</c> response tee buffer).
    /// </summary>
    public VideoBridgeScanReport ScanBufferedSpan(
        ReadOnlySpan<byte> payload,
        double? intensityOverride = null,
        CancellationToken cancellationToken = default)
    {
        EnterActiveCall();
        try
        {
            _scanGate.Wait(cancellationToken);
            try
            {
                if (intensityOverride.HasValue)
                {
                    HalachicModestyProfile resolved = _policyBinder.Resolve(intensityOverride.Value);
                    lock (_syncLock)
                    {
                        _activeProfile = resolved;
                        _scanner.ResetStream();
                        _lastVerdict = null;
                    }
                }
                else
                {
                    ResetStream();
                }
                return ScanBufferedSpanCore(payload, cancellationToken);
            }
            finally
            {
                _scanGate.Release();
            }
        }
        finally
        {
            ExitActiveCall();
        }
    }

    private VideoBridgeScanReport ScanBufferedSpanCore(
        ReadOnlySpan<byte> payload,
        CancellationToken cancellationToken)
    {

        using VideoExtractionResult extraction = _extractor.ExtractFromSpan(payload, cancellationToken);
        if (extraction.IsEncryptedOrDrmProtected)
        {
            return new VideoBridgeScanReport(
                VideoScanDecision.Block,
                extraction.Status,
                extraction.Metadata,
                0,
                extraction.Elapsed,
                $"Encrypted/DRM video stream blocked ({extraction.DrmScheme ?? "drm"}).");
        }

        if (extraction.Frames.Count == 0)
        {
            // INSP-05 + Wave43 D1: Fail-closed on container DoS violations, and on malformed/timed-out streams
            // at strict Halachic profiles (preserving Skipped for benign/low-intensity profiles).
            bool isDosViolation = extraction.Status is
                VideoExtractionStatus.DoSMaxBoxSizeExceeded or
                VideoExtractionStatus.DoSMaxBoxCountExceeded or
                VideoExtractionStatus.DoSMaxDepthExceeded;
            bool isStrictFailure = (extraction.Status is
                VideoExtractionStatus.MalformedHeader or
                VideoExtractionStatus.TimedOut) &&
                ActiveProfile.HumanPresencePolicy is
                    HumanPresencePolicy.DenyBiasUnverifiedFigures or
                    HumanPresencePolicy.WhitelistOnlyImages;
            return new VideoBridgeScanReport(
                (isDosViolation || isStrictFailure) ? VideoScanDecision.Block : VideoScanDecision.Skipped,
                extraction.Status,
                extraction.Metadata,
                0,
                extraction.Elapsed,
                extraction.DiagnosticReason ?? "No keyframes extracted within probe window.");
        }

        int scanned = 0;
        for (int i = 0; i < extraction.Frames.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            PooledVideoFrame frame = extraction.Frames[i];
            if (frame.RequiresSandboxKeyframeDecode)
                continue;
            scanned++;

            VideoScanDecision decision = ScanRgb64SpanCore(
                frame.Rgb64Span,
                frame.Descriptor,
                extraction.Metadata);

            if (decision == VideoScanDecision.Block)
            {
                return new VideoBridgeScanReport(
                    VideoScanDecision.Block,
                    extraction.Status,
                    extraction.Metadata,
                    scanned,
                    extraction.Elapsed,
                    $"Blocked on frame #{frame.Descriptor.FrameIndex} ({frame.Descriptor.SourceTag}).");
            }
        }

        if (scanned == 0)
        {
            HalachicModestyProfile activeProfile = ActiveProfile;
            bool failClosed = activeProfile.HumanPresencePolicy is
                HumanPresencePolicy.DenyBiasUnverifiedFigures or
                HumanPresencePolicy.WhitelistOnlyImages;
            return new VideoBridgeScanReport(
                failClosed ? VideoScanDecision.Block : VideoScanDecision.Skipped,
                extraction.Status,
                extraction.Metadata,
                0,
                extraction.Elapsed,
                "Zero keyframes scanned (all extracted frames require sandbox keyframe decode).");
        }

        return new VideoBridgeScanReport(
            VideoScanDecision.Allow,
            extraction.Status,
            extraction.Metadata,
            scanned,
            extraction.Elapsed,
            null);
    }

    /// <inheritdoc />
    public ValueTask<VideoScanDecision> ScanRgb64FrameAsync(
        ReadOnlyMemory<byte> rgb64Frame,
        ReadOnlyMemory<byte> keyframeMetadata,
        VideoFrameDescriptor descriptor,
        VideoStreamMetadata streamMetadata,
        CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return ValueTask.FromCanceled<VideoScanDecision>(cancellationToken);
        }

        ThrowIfDisposed();

        VideoScanDecision decision = ScanRgb64SpanCore(rgb64Frame.Span, descriptor, streamMetadata);
        return ValueTask.FromResult(decision);
    }

    private VideoScanDecision ScanRgb64SpanCore(
        ReadOnlySpan<byte> rgb64Span,
        in VideoFrameDescriptor descriptor,
        in VideoStreamMetadata streamMetadata)
    {
        if (rgb64Span.Length < PooledVideoFrame.Rgb64ByteLength)
        {
            return VideoScanDecision.Skipped;
        }

        lock (_syncLock)
        {
            byte[]? rgbaBuffer = Volatile.Read(ref _rgbaScratchBuffer);
            ObjectDisposedException.ThrowIf(rgbaBuffer is null, this);

            if (descriptor.FrameIndex == 0 && _scanner.TotalFramesProcessed > 0)
            {
                _scanner.ResetStream();
                _lastVerdict = null;
            }

            HalachicModestyProfile profile = _activeProfile;
            Span<byte> rgbaSpan = rgbaBuffer.AsSpan(0, Rgba64ByteLength);
            ExpandRgb24ToRgba32(rgb64Span, rgbaSpan);

            long timestampMs = ComputeFrameTimestampMs(in descriptor, in streamMetadata, in profile);
            VideoFrameVerdict verdict = _scanner.ScanRgba64x64Frame(
                rgbaSpan,
                timestampMs,
                descriptor.IsSyncKeyframe,
                profile.IntensityProfile);

            _lastVerdict = verdict;
            return MapVerdictToDecision(in verdict, in profile);
        }
    }

    /// <summary>
    /// Converts a 64x64 RGB24 (12,288 bytes) span into a 64x64 RGBA8888 (16,384 bytes) span
    /// with opaque alpha (0xFF) and zero heap allocations.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    internal static void ExpandRgb24ToRgba32(ReadOnlySpan<byte> rgb24, Span<byte> rgba32)
    {
        int src = 0;
        int dst = 0;
        const int pixelCount = PixelHeuristicsEngine.TotalPixels;

        for (int p = 0; p < pixelCount; p++)
        {
            rgba32[dst] = rgb24[src];
            rgba32[dst + 1] = rgb24[src + 1];
            rgba32[dst + 2] = rgb24[src + 2];
            rgba32[dst + 3] = 0xFF;
            src += 3;
            dst += 4;
        }
    }

    /// <summary>
    /// Computes a monotonic overflow-safe synthetic timestamp (ms) aligned to the active profile's
    /// video sampling cadence so malicious MP4 <c>mvhd</c> headers never wrap to <c>long.MinValue</c>
    /// (SCR-20261225-15, MED-84).
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static long ComputeFrameTimestampMs(
        in VideoFrameDescriptor descriptor,
        in VideoStreamMetadata streamMetadata,
        in HalachicModestyProfile profile)
    {
        int fps = Math.Clamp(profile.IntensityProfile.FrameSampleCount, 1, 4);
        int scannerMinStepMs = (int)Math.Ceiling(1000.0 / fps);
        int stepMs = Math.Max(profile.VideoSampling.SampleIntervalMs, scannerMinStepMs);
        double maxSafeMs = long.MaxValue / 2.0;

        if (streamMetadata.Timescale > 0 && streamMetadata.DurationUnits > 0 && descriptor.FrameIndex > 0)
        {
            double durationMs = (double)streamMetadata.DurationUnits * 1000.0 / streamMetadata.Timescale;
            if (double.IsFinite(durationMs) && durationMs > 0.0)
            {
                double rawStep = Math.Max(stepMs, Math.Min(durationMs / Math.Max(1, streamMetadata.SyncSampleCount), maxSafeMs));
                double totalMs = (double)descriptor.FrameIndex * rawStep;
                if (!double.IsFinite(totalMs) || totalMs >= maxSafeMs)
                    return long.MaxValue / 2;
                return (long)totalMs;
            }
        }

        double fallbackMs = (double)Math.Max(0, descriptor.FrameIndex) * stepMs;
        return fallbackMs >= maxSafeMs ? long.MaxValue / 2 : (long)fallbackMs;
    }

    /// <summary>
    /// Maps <see cref="PixelVerdictAction"/> to <see cref="VideoScanDecision"/> honoring
    /// the active <see cref="HalachicModestyProfile.HumanPresencePolicy"/> (deny-bias for
    /// Haredi/Mehadrin tiers on gray-zone frames in zero-AI fast mode).
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static VideoScanDecision MapVerdictToDecision(
        in VideoFrameVerdict verdict,
        in HalachicModestyProfile profile)
    {
        return verdict.Action switch
        {
            PixelVerdictAction.Block => VideoScanDecision.Block,
            PixelVerdictAction.GrayEscalateToAi when profile.HumanPresencePolicy is
                HumanPresencePolicy.DenyBiasUnverifiedFigures or HumanPresencePolicy.WhitelistOnlyImages
                => VideoScanDecision.Block,
            _ => VideoScanDecision.Allow
        };
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
    }

    /// <summary>
    /// Idempotently returns the pooled 16 KiB RGBA8888 scratch buffer to <see cref="ArrayPool{T}.Shared"/>.
    /// </summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        lock (_syncLock)
        {
            byte[]? buffer = Interlocked.Exchange(ref _rgbaScratchBuffer, null);
            if (buffer is not null)
            {
                ArrayPool<byte>.Shared.Return(buffer, clearArray: false);
            }

            _scanner.ResetStream();
            _lastVerdict = null;
        }

        // SCR-20261225-15 (MED-83): Only dispose _scanGate once zero active calls remain.
        if (Volatile.Read(ref _activeCalls) == 0)
            TryDisposeScanGate();
    }
}
