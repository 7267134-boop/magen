namespace Magen.AI;

using System.Buffers;
using System.ComponentModel;
using System.Diagnostics;
using System.IO.MemoryMappedFiles;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Magen.AI.Ipc;
using Magen.Shared;
using Microsoft.Win32.SafeHandles;

/// <summary>
/// MMF-BACKED PRODUCER SIDE of the ring protocol (Magen 2.3 — 1C-BUG-05, 1C-BUG-06, PERF-03).
/// Fixes:
/// - Atomic Win32 CreateFileMappingW with SECURITY_ATTRIBUTES protected DACL (SYSTEM + owner +
///   MagenAiSandbox AppContainer SID) + checked WRITE_DAC SetSecurityInfo fallback (1C-BUG-05).
/// - Atomic CAS slot reclamation &amp; ResultJobTag verification to prevent cross-request
///   verdict poisoning (1C-BUG-06).
/// - Eliminates unnecessary FlushViewOfFile (_acc.Flush()) on Pagefile-backed MMF and avoids
///   per-request payload.ToArray() copies via MemoryMarshal/ArrayPool (PERF-03).
/// - Propagates PriorLogOdds &amp; BlockThreshold in RingProtocol slot header (1C-BUG-02).
/// </summary>
internal sealed class MmfRingBufferChannel : IAiInferenceChannel, IDisposable
{
    private static readonly TimeSpan WaitSlice = TimeSpan.FromMilliseconds(25);
    private static readonly long MinStaleInFlightTicks = TimeSpan.FromSeconds(5).Ticks;
    private static readonly int MinSlowPathBudgetMs = 10;
    private static readonly int MaxSlowPathBudgetMs = 60_000;

    private readonly int _slotCount;
    private readonly TimeSpan _deadline;
    private readonly string _ringName;
    private readonly string _effectiveKernelName;
    private readonly IRgb384ImageDecoder? _rgb384Decoder;
    private readonly MemoryMappedFile _mmf;
    private readonly MemoryMappedViewAccessor _acc;
    private readonly EventWaitHandle _jobReady;
    private readonly EventWaitHandle _resultReady;
    private readonly EventWaitHandle _shutdown;
    private readonly EventWaitHandle[] _slotEvents;
    private readonly object _slotClaimLock = new();
    private readonly bool[] _slotActive;
    private readonly long[] _slotSubmittedTicks;
    private int _nextSlot;
    private int _disposed;
    private int _activeOps;
    private int _handlesReleased;
    private long _droppedLateResults;
    private RingResultV2Metadata _lastReadV2Metadata;

    /// <summary>
    /// RingProtocol v2 response metadata captured during the most recent <see cref="ReadResult"/> call
    /// (SCR-20261225-14, MED-42).
    /// </summary>
    internal readonly record struct RingResultV2Metadata(
        int StatusCode,
        float CalibratedLogOddsDelta,
        uint PredictedClassBitmask,
        float MaxSeverityScore);

    internal RingResultV2Metadata LastReadV2Metadata => _lastReadV2Metadata;

    public MmfRingBufferChannel(
        int slotCount = 16,
        int slowPathBudgetMs = 200,
        string? ringName = null,
        IRgb384ImageDecoder? rgb384Decoder = null)
    {
        if (slotCount <= 0)
            throw new ArgumentOutOfRangeException(nameof(slotCount), "Slot count must be positive.");
        if (slowPathBudgetMs <= 0)
            throw new ArgumentOutOfRangeException(nameof(slowPathBudgetMs), "Slow-path budget must be positive.");

        _slotCount = slotCount;
        // AI-10: Clamp slow-path budget to [10ms, 60s] so grace/stale tick multiplication never overflows Int64.
        _deadline = TimeSpan.FromMilliseconds(Math.Clamp(slowPathBudgetMs, MinSlowPathBudgetMs, MaxSlowPathBudgetMs));
        var name = string.IsNullOrWhiteSpace(ringName) ? RingProtocol.RingName : ringName.Trim();
        // LOW-16 (SCR-20261226-21): Reject malformed/traversal kernel ring names.
        if (name.Length > 128 || name.Contains("..", StringComparison.Ordinal) ||
            name.IndexOfAny(['\\', '/', '\0', '\r', '\n']) >= 0)
        {
            throw new ArgumentException($"Invalid ring name '{name}'.", nameof(ringName));
        }
        _ringName = name;
        _rgb384Decoder = rgb384Decoder;
        _slotActive = new bool[slotCount];
        _slotSubmittedTicks = new long[slotCount];

        var appContainerSid = SandboxLauncher.TryGetAppContainerSid();
        var totalBytes = RingProtocol.TotalBytes(slotCount);

        // CRIT-05 / SCR-20261221-02: Qualify host-created MMF and Events into the shared
        // AppContainerNamedObjects namespace on Windows so host & worker resolve identical kernel objects.
        var effectiveKernelName = name;
        if (OperatingSystem.IsWindows() && appContainerSid is not null)
        {
            var nsPrefix = RingProtocol.ResolveAppContainerNamespacePrefix(
                Process.GetCurrentProcess().SessionId,
                appContainerSid.Value,
                isAppContainerWorker: false);
            effectiveKernelName = RingProtocol.QualifyObjectName(name, nsPrefix);
        }

        if (OperatingSystem.IsWindows())
        {
            try
            {
                _mmf = CreateHardenedMmfWindows(effectiveKernelName, totalBytes, appContainerSid);
            }
            catch (Win32Exception ex) when (
                !string.Equals(effectiveKernelName, name, StringComparison.Ordinal) &&
                ex.NativeErrorCode is 3 or 5) // ERROR_PATH_NOT_FOUND / ERROR_ACCESS_DENIED when AppContainer object dir is absent in current session
            {
                effectiveKernelName = name;
                _mmf = CreateHardenedMmfWindows(effectiveKernelName, totalBytes, appContainerSid);
            }
        }
        else
        {
            // Non-Windows CI/test fallback: create an anonymous/file-backed mapping in temp directory.
            var backingPath = Path.Combine(Path.GetTempPath(), $"magen_ring_{name}.mmf");
            var fs = new FileStream(backingPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.ReadWrite);
            if (fs.Length < totalBytes)
                fs.SetLength(totalBytes);
            _mmf = MemoryMappedFile.CreateFromFile(
                fs,
                mapName: null,
                capacity: totalBytes,
                MemoryMappedFileAccess.ReadWrite,
                HandleInheritability.None,
                leaveOpen: false);
        }
        _effectiveKernelName = effectiveKernelName;

        try
        {
            _acc = _mmf.CreateViewAccessor();
            // AI-05: Verify mapped capacity covers the full ring layout (guards against undersized pre-existing MMFs).
            if (_acc.Capacity < totalBytes)
            {
                throw new InvalidOperationException(
                    $"Shared-memory ring '{name}' capacity ({_acc.Capacity} B) is smaller than required {totalBytes} B.");
            }
            // HIGH-37 / SCR-20261221-02: Host Producer always clears stale OffShutdown & slots on restart.
            if (!RingProtocol.EnsureHeader(_acc, slotCount, resetForHostStart: true))
            {
                throw new InvalidOperationException(
                    $"Shared-memory ring '{name}' header schema/slot-count mismatch (expected schema v{RingProtocol.SchemaVersion}, slots={slotCount}).");
            }

            if (OperatingSystem.IsWindows())
            {
                var eventSecurity = BuildEventSecurity(appContainerSid);
                _jobReady = CreateHardenedEventWindows(RingProtocol.JobReadyEventName(effectiveKernelName), eventSecurity);
                _resultReady = CreateHardenedEventWindows(RingProtocol.ResultReadyEventName(effectiveKernelName), eventSecurity);
                _shutdown = CreateHardenedEventWindows(RingProtocol.ShutdownEventName(effectiveKernelName), eventSecurity);

                _slotEvents = new EventWaitHandle[slotCount];
                for (var i = 0; i < slotCount; i++)
                {
                    _slotEvents[i] = CreateHardenedEventWindows(RingProtocol.SlotResultEventName(effectiveKernelName, i), eventSecurity);
                }
            }
            else
            {
                _jobReady = new EventWaitHandle(false, EventResetMode.AutoReset);
                _resultReady = new EventWaitHandle(false, EventResetMode.AutoReset);
                _shutdown = new EventWaitHandle(false, EventResetMode.AutoReset);
                _slotEvents = new EventWaitHandle[slotCount];
                for (var i = 0; i < slotCount; i++)
                    _slotEvents[i] = new EventWaitHandle(false, EventResetMode.AutoReset);
            }
        }
        catch
        {
            if (_slotEvents is not null)
            {
                foreach (var ev in _slotEvents) ev?.Dispose();
            }
            _shutdown?.Dispose();
            _resultReady?.Dispose();
            _jobReady?.Dispose();
            _acc?.Dispose();
            _mmf.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Magen 3.2 ([R2-P0-03]): Evaluates <see cref="FilteringContextObject.TextSample"/> (falling back
    /// to <see cref="FilteringContextObject.Url"/> only when no body sample is present) using the
    /// caller's calibrated <see cref="FilteringContextObject.EffectiveBlockThreshold"/> and
    /// <see cref="FilteringContextObject.Intensity"/> rather than hardcoded 0.5f / 50.
    /// </summary>
    public Task<UnifiedVerdict?> InferAsync(FilteringContextObject job, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(job);
        var priorLogOdds = (float)PipelinePriorFusion.Logit(Math.Clamp(job.PriorProbability, 0.01, 0.99));
        var text = !string.IsNullOrWhiteSpace(job.TextSample) ? job.TextSample : job.Url;
        var threshold = job.EffectiveBlockThreshold.HasValue && double.IsFinite(job.EffectiveBlockThreshold.Value)
            ? (float)Math.Clamp(job.EffectiveBlockThreshold.Value, 0.05, 0.95)
            : 0.5f;
        var intensity = job.Intensity.HasValue ? Math.Clamp((int)job.Intensity.Value, 0, 100) : 50;
        return InferTextAsync(job.RequestId, text, ct, priorLogOdds, threshold, intensity);
    }

    /// <summary>
    /// Magen 3.2 ([R2-P0-03]): Direct zero-roundtrip RingProtocol v2 submission for <see cref="AiInspectionJob"/>
    /// carrying UTF-8 page body text, calibrated threshold, prior log-odds, and Halachic intensity.
    /// </summary>
    public Task<UnifiedVerdict?> InferJobAsync(AiInspectionJob job, CancellationToken ct)
    {
        ReadOnlyMemory<byte> textPayload = !job.Utf8TextSample.IsEmpty
            ? CapUtf8Bytes(job.Utf8TextSample, RingProtocol.MaxTextPayloadBytes)
            : EncodeUtf8Bounded(job.Url, RingProtocol.MaxTextPayloadBytes);

        return InferCoreV2Async(
            job.RequestId,
            RingProtocol.ContentTypeText,
            textPayload,
            ReadOnlyMemory<byte>.Empty,
            job.PriorLogOdds,
            job.EffectiveBlockThreshold,
            Math.Clamp((int)job.Intensity, 0, 100),
            mediaWidthOrCodec: 0,
            mediaHeightOrExtra: 0,
            ct);
    }

    /// <summary>
    /// Submits real UTF-8 page body text (RingJobKind.Text, up to 8,192 B covering 512 DictaBERT tokens)
    /// with dynamic calibrated threshold and Halachic intensity (Magen 3.2 RingProtocol v2).
    /// </summary>
    /// <remarks>
    /// What: Sends extracted UTF-8 page text instead of job.Url with dynamic threshold and intensity.
    /// How:  Encodes codepoint-safely up to RingProtocol.MaxTextPayloadBytes (8 KB) into slot text region.
    /// Why:  Fixes QA Report 17 [R17-P0-02] where DictaBERT previously received only URLs with hardcoded 0.5f cutoff.
    /// </remarks>
    public Task<UnifiedVerdict?> InferTextAsync(
        Guid requestId,
        string text,
        CancellationToken ct,
        float priorLogOdds = 0f,
        float blockThreshold = 0.5f,
        int intensity = 50)
    {
        var textPayload = EncodeUtf8Bounded(text, RingProtocol.MaxTextPayloadBytes);
        return InferCoreV2Async(
            requestId,
            RingProtocol.ContentTypeText,
            textPayload,
            ReadOnlyMemory<byte>.Empty,
            priorLogOdds,
            blockThreshold,
            intensity,
            mediaWidthOrCodec: 0,
            mediaHeightOrExtra: 0,
            ct);
    }

    /// <summary>
    /// Submits a binary image payload (up to 515,968 B in RingProtocol v2).
    /// Compressed images exceeding <see cref="RingProtocol.MaxMediaPayloadBytes"/> (e.g., 2 MB+ PNG/JPEG)
    /// are automatically decoded via <see cref="IRgb384ImageDecoder"/> into a 384x384 RGB matrix (442,368 B)
    /// and transmitted via <see cref="InferRgb384Async"/> with 0% truncation (Magen 3.2 [R2-P0-03]).
    /// </summary>
    public Task<UnifiedVerdict?> InferImageAsync(
        Guid requestId,
        ReadOnlyMemory<byte> imageBytes,
        CancellationToken ct,
        float priorLogOdds = 0f,
        float blockThreshold = 0.5f)
        => InferImageAsync(requestId, imageBytes, ct, priorLogOdds, blockThreshold, intensity: 50);

    /// <summary>
    /// Intensity-aware image inference entry point propagating Halachic intensity (0..100) into
    /// RingProtocol v2 and auto-converting oversized compressed images (&gt; 515,968 B) to RGB384.
    /// </summary>
    public Task<UnifiedVerdict?> InferImageAsync(
        Guid requestId,
        ReadOnlyMemory<byte> imageBytes,
        CancellationToken ct,
        float priorLogOdds,
        float blockThreshold,
        int intensity)
    {
        var clampedIntensity = Math.Clamp(intensity, 0, 100);

        if (imageBytes.Length == RingProtocol.Rgb384Bytes && !HasEncodedImageMagic(imageBytes.Span))
        {
            return InferRgb384Async(requestId, imageBytes, ct, priorLogOdds, blockThreshold, clampedIntensity);
        }

        if (imageBytes.Length > RingProtocol.MaxMediaPayloadBytes)
        {
            // Magen 3.2 [R2-P0-03]: Auto-decode oversized compressed images (> 504 KB) to 384x384 RGB
            // (442,368 B) instead of false-blocking! Fail closed only if no decoder is registered or decode fails.
            return InferOversizedImageAsRgb384Async(
                requestId, imageBytes, ct, priorLogOdds, blockThreshold, clampedIntensity);
        }

        return InferCoreV2Async(
            requestId,
            RingProtocol.ContentTypeImage,
            ReadOnlyMemory<byte>.Empty,
            imageBytes,
            priorLogOdds,
            blockThreshold,
            clampedIntensity,
            mediaWidthOrCodec: 0,
            mediaHeightOrExtra: 0,
            ct);
    }

    internal static bool HasEncodedImageMagic(ReadOnlySpan<byte> b) =>
        (b.Length >= 2 && b[0] == 0x42 && b[1] == 0x4D) || // BMP (INFO-04 SCR-20261226-21)
        (b.Length >= 4 && (
            (b[0] == 0x49 && b[1] == 0x49 && b[2] == 0x2A && b[3] == 0x00) || // TIFF LE
            (b[0] == 0x4D && b[1] == 0x4D && b[2] == 0x00 && b[3] == 0x2A) || // TIFF BE
            (b[0] == 0xFF && b[1] == 0xD8 && b[2] == 0xFF) ||                 // JPEG
            (b[0] == 0x89 && b[1] == 0x50 && b[2] == 0x4E && b[3] == 0x47) || // PNG
            (b[0] == (byte)'G' && b[1] == (byte)'I' && b[2] == (byte)'F' && b[3] == (byte)'8'))) || // GIF
        (b.Length >= 12 && (
            (b[0] == (byte)'R' && b[1] == (byte)'I' && b[2] == (byte)'F' && b[3] == (byte)'F' && b[8] == (byte)'W' && b[9] == (byte)'E') || // WebP
            (b[4] == (byte)'f' && b[5] == (byte)'t' && b[6] == (byte)'y' && b[7] == (byte)'p'))); // AVIF/HEIF ISO BMFF

    private async Task<UnifiedVerdict?> InferOversizedImageAsRgb384Async(
        Guid requestId,
        ReadOnlyMemory<byte> compressedImageBytes,
        CancellationToken ct,
        float priorLogOdds,
        float blockThreshold,
        int intensity)
    {
        if (_rgb384Decoder is null)
        {
            return UnifiedVerdict.CreateBlock(
                requestId, SourceLayer.AiModel, 1.0,
                Constants.VerdictSeverityFailClosed, ReasonCode.FailClosedError);
        }

        var rentedRgb = ArrayPool<byte>.Shared.Rent(RingProtocol.Rgb384Bytes);
        try
        {
            if (!_rgb384Decoder.TryDecodeToRgb384(
                    compressedImageBytes.Span,
                    rentedRgb.AsSpan(0, RingProtocol.Rgb384Bytes)))
            {
                return UnifiedVerdict.CreateBlock(
                    requestId, SourceLayer.AiModel, 1.0,
                    Constants.VerdictSeverityFailClosed, ReasonCode.FailClosedError);
            }

            // Await inside try/finally so rentedRgb is never returned to ArrayPool while IPC copy is in flight.
            return await InferRgb384Async(
                requestId,
                rentedRgb.AsMemory(0, RingProtocol.Rgb384Bytes),
                ct,
                priorLogOdds,
                blockThreshold,
                intensity).ConfigureAwait(false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rentedRgb);
        }
    }

    /// <summary>
    /// Submits a pre-decoded, white-composited 384x384x3 RGB matrix (exactly 442,368 B) produced by L3
    /// with 0% truncation for images of any original file size (2 MB, 10 MB, etc.).
    /// </summary>
    public Task<UnifiedVerdict?> InferRgb384Async(
        Guid requestId,
        ReadOnlyMemory<byte> rgb384Bytes,
        CancellationToken ct,
        float priorLogOdds = 0f,
        float blockThreshold = 0.5f,
        int intensity = 50)
    {
        if (rgb384Bytes.Length != RingProtocol.Rgb384Bytes)
            throw new ArgumentException($"Expected exactly {RingProtocol.Rgb384Bytes} RGB384 bytes.", nameof(rgb384Bytes));

        return InferCoreV2Async(
            requestId,
            RingProtocol.ContentTypeRgb384,
            ReadOnlyMemory<byte>.Empty,
            rgb384Bytes,
            priorLogOdds,
            blockThreshold,
            intensity,
            mediaWidthOrCodec: (ushort)RingProtocol.Rgb384Width,
            mediaHeightOrExtra: (ushort)RingProtocol.Rgb384Height,
            ct);
    }

    /// <summary>
    /// Submits combined UTF-8 page text (up to 8 KB) + pre-decoded 384x384 RGB matrix (432 KB) in a single
    /// 512 KB RingProtocol v2 slot (0% truncation, zero double-decode).
    /// </summary>
    public Task<UnifiedVerdict?> InferMultimodalAsync(
        Guid requestId,
        string pageBodyText,
        ReadOnlyMemory<byte> rgb384Bytes,
        CancellationToken ct,
        float priorLogOdds = 0f,
        float blockThreshold = 0.5f,
        int intensity = 50)
    {
        var textPayload = EncodeUtf8Bounded(pageBodyText, RingProtocol.MaxTextPayloadBytes);
        if (rgb384Bytes.Length > RingProtocol.MaxMediaPayloadBytes)
            throw new ArgumentException($"Media payload exceeds {RingProtocol.MaxMediaPayloadBytes} B.", nameof(rgb384Bytes));

        return InferCoreV2Async(
            requestId,
            RingProtocol.ContentTypeMultimodal,
            textPayload,
            rgb384Bytes,
            priorLogOdds,
            blockThreshold,
            intensity,
            mediaWidthOrCodec: rgb384Bytes.Length == RingProtocol.Rgb384Bytes ? (ushort)RingProtocol.Rgb384Width : (ushort)0,
            mediaHeightOrExtra: rgb384Bytes.Length == RingProtocol.Rgb384Bytes ? (ushort)RingProtocol.Rgb384Height : (ushort)0,
            ct);
    }

    /// <summary>
    /// Submits an extracted compressed video I-Frame ([CodecExtradata][IDR NALU], up to 515 KB) for isolated
    /// decoding and Vision scoring inside the MagenAiSandbox AppContainer (QA Report 16 [R16-P0-01]).
    /// </summary>
    public Task<UnifiedVerdict?> InferVideoKeyframeAsync(
        Guid requestId,
        ReadOnlyMemory<byte> extradataAndIdrNalu,
        ushort codecTag,
        ushort extradataLength,
        CancellationToken ct,
        float priorLogOdds = 0f,
        float blockThreshold = 0.5f,
        int intensity = 50)
    {
        if (extradataAndIdrNalu.IsEmpty || extradataAndIdrNalu.Length > RingProtocol.MaxMediaPayloadBytes)
        {
            return Task.FromResult<UnifiedVerdict?>(UnifiedVerdict.CreateBlock(
                requestId, SourceLayer.AiModel, 1.0,
                Constants.VerdictSeverityThresholdBlock, ReasonCode.ThresholdBlock));
        }

        return InferCoreV2Async(
            requestId,
            RingProtocol.ContentTypeVideoKeyframe,
            ReadOnlyMemory<byte>.Empty,
            extradataAndIdrNalu,
            priorLogOdds,
            blockThreshold,
            intensity,
            mediaWidthOrCodec: codecTag,
            mediaHeightOrExtra: extradataLength,
            ct);
    }

    private async Task<UnifiedVerdict?> InferCoreV2Async(
        Guid requestId,
        int contentType,
        ReadOnlyMemory<byte> textPayload,
        ReadOnlyMemory<byte> mediaPayload,
        float priorLogOdds,
        float blockThreshold,
        int intensity,
        ushort mediaWidthOrCodec,
        ushort mediaHeightOrExtra,
        CancellationToken ct)
    {
        // Wave43 F10: Ref-counted active operation prevents native MMF/EventWaitHandle use-after-free during Dispose().
        Interlocked.Increment(ref _activeOps);
        if (Volatile.Read(ref _disposed) != 0)
        {
            ReleaseActiveOp();
            throw new ObjectDisposedException(nameof(MmfRingBufferChannel));
        }

        // AI-09: Guard TryClaimSlot() inside try/catch(ObjectDisposedException) so concurrent Dispose() never throws unhandled.
        var slot = -1;
        var slotConsumed = false;
        try
        {
            // SCR-20261225-14 (MED-40): Propagate caller cancellation instead of returning null.
            ct.ThrowIfCancellationRequested();

            // ── Atomically claim an Empty slot under lock (prevents slot-claim race) ──
            slot = TryClaimSlot();
            if (slot < 0)
                return null; // ring full => admission refused

            var baseOffset = RingProtocol.StatusBase(slot);

            // ── Publish payload fields THEN status=Filled with memory barrier (zero FlushViewOfFile, PERF-03) ──
            var jobIdBytes = requestId.ToByteArray();
            _acc.WriteArray(baseOffset + RingProtocol.OffJobId, jobIdBytes, 0, 16);
            _acc.Write(baseOffset + RingProtocol.OffContentType, contentType);
            _acc.Write(baseOffset + RingProtocol.OffCompleteTicks, 0L);
            _acc.Write(baseOffset + RingProtocol.OffPriorLogOdds, float.IsFinite(priorLogOdds) ? priorLogOdds : 0f);
            _acc.Write(baseOffset + RingProtocol.OffBlockThreshold,
                float.IsFinite(blockThreshold) ? Math.Clamp(blockThreshold, 0.05f, 0.95f) : 0.5f);
            _acc.Write(baseOffset + RingProtocol.OffResultJobTag, 0L);

            // SCR-20261225-14 (MED-42): Clear stale RingProtocol v2 response fields before publishing Filled.
            _acc.Write(baseOffset + RingProtocol.OffCalibratedLogOddsDelta, 0f);
            _acc.Write(baseOffset + RingProtocol.OffPredictedClassBitmask, 0u);
            _acc.Write(baseOffset + RingProtocol.OffMaxSeverityScore, 0f);
            _acc.Write(baseOffset + RingProtocol.OffStatusCode, (int)RingStatusCode.Ok);

            var totalPayloadLen = textPayload.Length + mediaPayload.Length;
            _acc.Write(baseOffset + RingProtocol.OffPayloadLength, totalPayloadLen);
            _acc.Write(baseOffset + RingProtocol.OffTextPayloadLength, textPayload.Length);
            _acc.Write(baseOffset + RingProtocol.OffMediaPayloadLength, mediaPayload.Length);
            _acc.Write(baseOffset + RingProtocol.OffIntensity, Math.Clamp(intensity, 0, 100));
            _acc.Write(baseOffset + RingProtocol.OffMediaWidthOrCodec, mediaWidthOrCodec);
            _acc.Write(baseOffset + RingProtocol.OffMediaHeightOrExtra, mediaHeightOrExtra);
            _acc.Write(baseOffset + RingProtocol.OffFlags, 0u);

            if (textPayload.Length > 0)
                WriteMemoryToSlot(baseOffset + RingProtocol.OffPayload, textPayload);

            if (mediaPayload.Length > 0)
                WriteMemoryToSlot(baseOffset + RingProtocol.OffPayload + textPayload.Length, mediaPayload);

            // Full memory barrier guarantees visibility across processes on Pagefile-backed MMF
            // without incurring kernel FlushViewOfFile latency (PERF-03).
            Thread.MemoryBarrier();
            RingProtocol.WriteStatus(_acc, slot, (int)SlotStatus.Filled);
            _jobReady.Set();

            // ── Await worker completion within deadline using RegisterWaitForSingleObject ──
            var sw = Stopwatch.StartNew();
            while (!ct.IsCancellationRequested && Volatile.Read(ref _disposed) == 0)
            {
                if (RingProtocol.ReadStatus(_acc, slot) == (int)SlotStatus.Complete)
                {
                    slotConsumed = true;
                    return ReadResult(slot, requestId);
                }

                var remaining = _deadline - sw.Elapsed;
                if (remaining <= TimeSpan.Zero)
                    return null; // safe-default upstream

                var wait = remaining < WaitSlice ? remaining : WaitSlice;
                try
                {
                    // INFO-04 (SCR-20261226-21): Wait strictly on the per-slot event when available to avoid spurious wakeups.
                    var slotEvent = _slotEvents[slot];
                    if (slotEvent is not null)
                        await WaitSingleAsync(slotEvent, wait, ct).ConfigureAwait(false);
                    else
                        await WaitSingleAsync(_resultReady, wait, ct).ConfigureAwait(false);
                }
                catch (ObjectDisposedException) when (Volatile.Read(ref _disposed) != 0)
                {
                    return null;
                }
            }

            // SCR-20261225-14 (MED-40): Re-throw OCE when cancellation occurred between wait slices.
            ct.ThrowIfCancellationRequested();
            return null;
        }
        catch (ObjectDisposedException) when (Volatile.Read(ref _disposed) != 0)
        {
            return null;
        }
        finally
        {
            if (slot >= 0)
            {
                // SCR-20261225-14 (MED-41): Immediately roll back an unclaimed Filled slot to Empty
                // on timeout/cancellation via atomic CAS so 8 consecutive timeouts never wedge the ring for 5s.
                var reclaimedUnclaimed = false;
                if (!slotConsumed && Volatile.Read(ref _disposed) == 0)
                {
                    try
                    {
                        reclaimedUnclaimed = NativeRingAtomics.TryCompareExchangeStatus(
                            _acc, slot, (int)SlotStatus.Filled, (int)SlotStatus.Empty);
                    }
                    catch (ObjectDisposedException) when (Volatile.Read(ref _disposed) != 0)
                    {
                        reclaimedUnclaimed = false;
                    }
                }
                ReleaseSlotOwnership(slot, reclaimedUnclaimed);
            }
            ReleaseActiveOp();
        }
    }

    private int TryClaimSlot()
    {
        lock (_slotClaimLock)
        {
            ReclaimAbandonedSlotsLocked();

            for (var probe = 0; probe < _slotCount; probe++)
            {
                var candidate = (_nextSlot + probe) % _slotCount;
                if (_slotActive[candidate])
                    continue;

                if (RingProtocol.ReadStatus(_acc, candidate) == (int)SlotStatus.Empty)
                {
                    _slotActive[candidate] = true;
                    _slotSubmittedTicks[candidate] = DateTime.UtcNow.Ticks;
                    _nextSlot = (candidate + 1) % _slotCount;
                    return candidate;
                }
            }

            return -1;
        }
    }

    private void ReleaseSlotOwnership(int slot, bool resetSubmittedTicks = false)
    {
        lock (_slotClaimLock)
        {
            if (resetSubmittedTicks)
                _slotSubmittedTicks[slot] = 0;
            _slotActive[slot] = false;
        }
    }

    private void WriteMemoryToSlot(long offset, ReadOnlyMemory<byte> data)
    {
        if (MemoryMarshal.TryGetArray(data, out var segment) && segment.Array is not null)
        {
            _acc.WriteArray(offset, segment.Array, segment.Offset, segment.Count);
            return;
        }

        var rented = ArrayPool<byte>.Shared.Rent(data.Length);
        try
        {
            data.Span.CopyTo(rented);
            _acc.WriteArray(offset, rented, 0, data.Length);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    /// <summary>
    /// Reads verdict fields from a Complete slot ONLY after verifying BOTH OffJobId == expectedRequestId
    /// AND a non-zero matching ResultJobTag (AI-02), strictly validating byte-backed ActionDirective and
    /// ReasonCode enums across the AppContainer trust boundary (AI-08), then resets the slot to Empty.
    /// </summary>
    /// <remarks>
    /// What: Enforces exact ResultJobTag equality (rejecting 0L) and range-checked generic Enum.IsDefined validation.
    /// How: Checks byte bounds before casting int wire fields to byte-backed enums so Enum.IsDefined never throws ArgumentException.
    /// Why: Prevents cross-request verdict poisoning, runtime crashes, and fail-open Allow on RemoveNode/BlurNode directives.
    /// </remarks>
    private UnifiedVerdict? ReadResult(int slot, Guid expectedRequestId)
    {
        var baseOffset = RingProtocol.StatusBase(slot);

        var actualJobId = NativeRingAtomics.ReadJobId(_acc, slot);
        if (actualJobId != expectedRequestId)
        {
            // SCR-20261213-01 (F-062): Reset stale Complete slot to Empty on JobId mismatch so slots never leak.
            RingProtocol.WriteStatus(_acc, slot, (int)SlotStatus.Empty);
            Interlocked.Increment(ref _droppedLateResults);
            return null;
        }

        var resultTag = _acc.ReadInt64(baseOffset + RingProtocol.OffResultJobTag);
        if (resultTag != RingProtocol.ComputeJobTag(expectedRequestId))
        {
            // AI-02: Stale or unauthenticated worker verdict (including ResultJobTag == 0L).
            RingProtocol.WriteStatus(_acc, slot, (int)SlotStatus.Empty);
            Interlocked.Increment(ref _droppedLateResults);
            return null;
        }

        var rawScore = _acc.ReadSingle(baseOffset + RingProtocol.OffScore);
        var rawLogOddsDelta = _acc.ReadSingle(baseOffset + RingProtocol.OffCalibratedLogOddsDelta);
        var rawClassBitmask = _acc.ReadUInt32(baseOffset + RingProtocol.OffPredictedClassBitmask);
        var rawMaxSeverity = _acc.ReadSingle(baseOffset + RingProtocol.OffMaxSeverityScore);
        var rawDirective = _acc.ReadInt32(baseOffset + RingProtocol.OffDirective);
        var rawReason = _acc.ReadInt32(baseOffset + RingProtocol.OffReason);
        var rawStatusCode = _acc.ReadInt32(baseOffset + RingProtocol.OffStatusCode);

        _lastReadV2Metadata = new RingResultV2Metadata(
            rawStatusCode,
            rawLogOddsDelta,
            rawClassBitmask,
            rawMaxSeverity);

        RingProtocol.WriteStatus(_acc, slot, (int)SlotStatus.Empty);

        // SCR-20261225-14 (MED-42): Validate RingProtocol v2 status code, finite v2 floats, severity range,
        // and trust-boundary enums; reject contradictory Allow + FailClosedError combinations fail-closed.
        var enumInvalid =
            rawDirective is < byte.MinValue or > byte.MaxValue ||
            !Enum.IsDefined((ActionDirective)(byte)rawDirective) ||
            rawReason is < byte.MinValue or > byte.MaxValue ||
            !Enum.IsDefined((ReasonCode)(byte)rawReason);

        if (!float.IsFinite(rawScore) ||
            !float.IsFinite(rawLogOddsDelta) ||
            !float.IsFinite(rawMaxSeverity) ||
            rawMaxSeverity < 0f || rawMaxSeverity > 100.01f ||
            rawStatusCode != (int)RingStatusCode.Ok ||
            enumInvalid)
        {
            return UnifiedVerdict.CreateBlock(
                expectedRequestId,
                SourceLayer.AiModel,
                prob: 1.0,
                severity: Constants.VerdictSeverityFailClosed,
                reason: ReasonCode.FailClosedError);
        }

        var score = Math.Clamp(rawScore, 0.0f, 1.0f);
        var directive = (ActionDirective)(byte)rawDirective;
        var reason = (ReasonCode)(byte)rawReason;

        if (directive == ActionDirective.Allow && reason == ReasonCode.FailClosedError)
        {
            return UnifiedVerdict.CreateBlock(
                expectedRequestId,
                SourceLayer.AiModel,
                prob: 1.0,
                severity: Constants.VerdictSeverityFailClosed,
                reason: ReasonCode.FailClosedError);
        }

        if (directive == ActionDirective.Allow)
            return UnifiedVerdict.CreateAllow(expectedRequestId, SourceLayer.AiModel, score);

        var blockSeverity = reason == ReasonCode.FailClosedError
            ? Constants.VerdictSeverityFailClosed
            : Constants.VerdictSeverityThresholdBlock;

        return UnifiedVerdict.CreateBlock(
            expectedRequestId,
            SourceLayer.AiModel,
            score,
            blockSeverity,
            reason);
    }

    /// <summary>
    /// Reclaims Complete slots abandoned by earlier timeouts AND stale Filled/Processing slots
    /// orphaned by a worker crash while holding _slotClaimLock, using atomic CAS (1C-BUG-06).
    /// Never touches slots with an active reader (_slotActive[i] == true).
    /// </summary>
    private void ReclaimAbandonedSlotsLocked()
    {
        var graceTicks = (long)(_deadline.TotalMilliseconds * 2) * TimeSpan.TicksPerMillisecond;
        var staleInFlightTicks = Math.Max(_deadline.Ticks * 10, MinStaleInFlightTicks);
        var now = DateTime.UtcNow.Ticks;

        for (var i = 0; i < _slotCount; i++)
        {
            if (_slotActive[i]) continue;

            var status = RingProtocol.ReadStatus(_acc, i);
            if (status == (int)SlotStatus.Empty) continue;

            if (status == (int)SlotStatus.Complete)
            {
                var ticks = _acc.ReadInt64(RingProtocol.StatusBase(i) + RingProtocol.OffCompleteTicks);
                // SCR-20261213-01 (F-062): Bound OffCompleteTicks against untrusted future timestamps.
                if (ticks > 0 && ticks <= now + TimeSpan.TicksPerSecond && now - ticks <= graceTicks) continue; // within grace window

                if (NativeRingAtomics.TryCompareExchangeStatus(_acc, i, (int)SlotStatus.Complete, (int)SlotStatus.Empty))
                {
                    _slotSubmittedTicks[i] = 0;
                    Interlocked.Increment(ref _droppedLateResults);
                }
            }
            else if (status == (int)SlotStatus.Filled || status == (int)SlotStatus.Processing)
            {
                var submitted = _slotSubmittedTicks[i];
                if (submitted != 0 && now - submitted <= staleInFlightTicks) continue;

                if (NativeRingAtomics.TryCompareExchangeStatus(_acc, i, status, (int)SlotStatus.Empty))
                {
                    _slotSubmittedTicks[i] = 0;
                    Interlocked.Increment(ref _droppedLateResults);
                }
            }
            else if (status == (int)SlotStatus.Committing)
            {
                // HIGH-36 / SCR-20261221-02: Bound Committing reclaim horizon to [2s, 10s] instead of
                // up to 30 minutes so a compromised worker cannot permanently DoS the MMF ring.
                var submitted = _slotSubmittedTicks[i];
                var committingCrashTicks = ComputeCommittingReclaimTicks(_deadline);
                if (submitted != 0 && now - submitted <= committingCrashTicks) continue;

                if (NativeRingAtomics.TryCompareExchangeStatus(_acc, i, (int)SlotStatus.Committing, (int)SlotStatus.Empty))
                {
                    _slotSubmittedTicks[i] = 0;
                    Interlocked.Increment(ref _droppedLateResults);
                }
            }
            else
            {
                // HIGH-36 / SCR-20261221-02: Unknown/corrupted status written by a compromised worker (e.g. 5, -1, 99)
                // is immediately reclaimed to Empty via atomic CAS so slots can never be wedged permanently.
                if (NativeRingAtomics.TryCompareExchangeStatus(_acc, i, status, (int)SlotStatus.Empty))
                {
                    _slotSubmittedTicks[i] = 0;
                    Interlocked.Increment(ref _droppedLateResults);
                }
            }
        }
    }

    /// <summary>Computes a bounded Committing crash-reclaim horizon in ticks ([2s, 10s], HIGH-36).</summary>
    internal static long ComputeCommittingReclaimTicks(TimeSpan deadline)
    {
        var minTicks = TimeSpan.TicksPerSecond * 2;
        var maxTicks = TimeSpan.TicksPerSecond * 10;
        if (deadline == Timeout.InfiniteTimeSpan)
            return maxTicks;
        if (deadline.Ticks <= 0)
            return minTicks;
        var clampedHalf = Math.Min(deadline.Ticks, maxTicks / 2);
        return Math.Clamp(clampedHalf * 2, minTicks, maxTicks);
    }

    /// <summary>
    /// Validates whether an existing kernel object's owner SID is trusted (HIGH-38 / SCR-20261221-02).
    /// Returns true for newly created objects, or when owner SID matches LocalSystem or the current host user.
    /// </summary>
    internal static bool IsTrustedExistingObjectOwner(
        string? ownerSid,
        string? currentUserSid,
        bool createdNew)
    {
        if (createdNew)
            return true;
        if (string.IsNullOrWhiteSpace(ownerSid))
            return false;

        var trimmed = ownerSid.Trim();
        if (string.Equals(trimmed, "S-1-5-18", StringComparison.OrdinalIgnoreCase))
            return true;

        return !string.IsNullOrWhiteSpace(currentUserSid) &&
               string.Equals(trimmed, currentUserSid.Trim(), StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Non-blocking wait on two kernel EventWaitHandles using ThreadPool.RegisterWaitForSingleObject
    /// + TaskCompletionSource (zero ThreadPool thread starvation).
    /// </summary>
    private static async Task<bool> WaitSingleAsync(
        WaitHandle handle,
        TimeSpan timeout,
        CancellationToken ct)
    {
        if (timeout <= TimeSpan.Zero)
            return false;

        var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        RegisteredWaitHandle? reg = null;
        CancellationTokenRegistration ctr = default;

        try
        {
            reg = ThreadPool.RegisterWaitForSingleObject(
                handle,
                static (state, timedOut) => ((TaskCompletionSource<bool>)state!).TrySetResult(!timedOut),
                tcs,
                timeout,
                executeOnlyOnce: true);

            if (ct.CanBeCanceled)
            {
                ctr = ct.Register(
                    static state => ((TaskCompletionSource<bool>)state!).TrySetCanceled(),
                    tcs);
            }

            return await tcs.Task.ConfigureAwait(false);
        }
        finally
        {
            ctr.Dispose();
            reg?.Unregister(null);
        }
    }

    private static async Task<bool> WaitAnyAsync(
        WaitHandle first,
        WaitHandle second,
        TimeSpan timeout,
        CancellationToken ct)
    {
        if (timeout <= TimeSpan.Zero)
            return false;

        var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        RegisteredWaitHandle? regFirst = null;
        RegisteredWaitHandle? regSecond = null;
        CancellationTokenRegistration ctr = default;

        try
        {
            regFirst = ThreadPool.RegisterWaitForSingleObject(
                first,
                static (state, timedOut) => ((TaskCompletionSource<bool>)state!).TrySetResult(!timedOut),
                tcs,
                timeout,
                executeOnlyOnce: true);

            regSecond = ThreadPool.RegisterWaitForSingleObject(
                second,
                static (state, timedOut) => ((TaskCompletionSource<bool>)state!).TrySetResult(!timedOut),
                tcs,
                timeout,
                executeOnlyOnce: true);

            if (ct.CanBeCanceled)
            {
                ctr = ct.Register(
                    static state => ((TaskCompletionSource<bool>)state!).TrySetCanceled(),
                    tcs);
            }

            return await tcs.Task.ConfigureAwait(false);
        }
        finally
        {
            ctr.Dispose();
            regFirst?.Unregister(null);
            regSecond?.Unregister(null);
        }
    }

    /// <summary>
    /// Encodes a string as UTF-8 capped to maxBytes without ever splitting a multi-byte UTF-8 codepoint.
    /// </summary>
    internal static ReadOnlyMemory<byte> CapUtf8Bytes(ReadOnlyMemory<byte> utf8Bytes, int maxBytes)
    {
        if (utf8Bytes.IsEmpty || maxBytes <= 0)
            return ReadOnlyMemory<byte>.Empty;
        if (utf8Bytes.Length <= maxBytes)
            return utf8Bytes;

        var span = utf8Bytes.Span;
        var len = maxBytes;
        if ((span[len] & 0xC0) == 0x80)
        {
            while (len > 0 && (span[len - 1] & 0xC0) == 0x80)
                len--;
            if (len > 0)
                len--;
        }
        return utf8Bytes[..len];
    }

    internal static byte[] EncodeUtf8Bounded(string? text, int maxBytes)
    {
        if (string.IsNullOrEmpty(text) || maxBytes <= 0)
            return Array.Empty<byte>();

        int maxChars = Math.Min(text.Length, maxBytes);
        ReadOnlySpan<char> slice = text.AsSpan(0, maxChars);
        if (slice.Length > 0 && char.IsHighSurrogate(slice[^1]))
            slice = slice[..^1];

        int exactBytes = Encoding.UTF8.GetByteCount(slice);
        if (exactBytes <= maxBytes)
        {
            var result = new byte[exactBytes];
            Encoding.UTF8.GetBytes(slice, result);
            return result;
        }

        var buf = new byte[maxBytes];
        var status = System.Text.Unicode.Utf8.FromUtf16(
            slice,
            buf,
            out _,
            out int bytesUsed,
            replaceInvalidSequences: true,
            isFinalBlock: true);
        if (status == System.Buffers.OperationStatus.InvalidData || bytesUsed == 0)
            return Array.Empty<byte>();
        return bytesUsed == maxBytes ? buf : buf[..bytesUsed];
    }

    private const int SeKernelObject = 6;
    private const uint OwnerSecurityInformation = 0x00000001;
    private const uint DaclSecurityInformation = 0x00000004;
    private const uint ProtectedDaclSecurityInformation = 0x80000000;
    private const int FileMapAllAccess = 0x000F001F;
    private const int FileMapReadWrite = 0x00000006; // FILE_MAP_WRITE | FILE_MAP_READ
    private const uint PageReadWrite = 0x04;
    private const uint WriteDac = 0x00040000;
    private const uint FileMapWriteDacAccess = 0x00000006 | WriteDac;
    private const int ErrorAlreadyExists = 183;

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int nLength;
        public IntPtr lpSecurityDescriptor;
        [MarshalAs(UnmanagedType.Bool)]
        public bool bInheritHandle;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileMappingW", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeMemoryMappedFileHandle CreateFileMappingW(
        IntPtr hFile,
        ref SecurityAttributes lpFileMappingAttributes,
        uint flProtect,
        uint dwMaximumSizeHigh,
        uint dwMaximumSizeLow,
        string lpName);

    [DllImport("kernel32.dll", EntryPoint = "OpenFileMappingW", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeMemoryMappedFileHandle OpenFileMappingW(
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
        string lpName);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint SetSecurityInfo(
        SafeHandle handle,
        int objectType,
        uint securityInfo,
        IntPtr psidOwner,
        IntPtr psidGroup,
        byte[]? pDacl,
        IntPtr pSacl);

    /// <summary>
    /// Creates the shared-memory section atomically with its protected DACL via CreateFileMappingW
    /// (eliminating TOCTOU &amp; ERROR_ACCESS_DENIED from missing WRITE_DAC on MemoryMappedFile.CreateOrOpen,
    /// 1C-BUG-05). If the section already existed, re-opens with WRITE_DAC and enforces SetSecurityInfo
    /// with strict error checking (never discarding the return code).
    /// </summary>
    private static MemoryMappedFile CreateHardenedMmfWindows(
        string name,
        long capacity,
        SecurityIdentifier? appContainerSid)
    {
        var dacl = BuildProtectedMmfDacl(appContainerSid);
        var sd = new CommonSecurityDescriptor(
            isContainer: false,
            isDS: false,
            ControlFlags.DiscretionaryAclPresent | ControlFlags.DiscretionaryAclProtected,
            owner: null,
            group: null,
            systemAcl: null,
            discretionaryAcl: dacl);

        var sdBytes = new byte[sd.BinaryLength];
        sd.GetBinaryForm(sdBytes, 0);

        var sdHandle = GCHandle.Alloc(sdBytes, GCHandleType.Pinned);
        try
        {
            var sa = new SecurityAttributes
            {
                nLength = Marshal.SizeOf<SecurityAttributes>(),
                lpSecurityDescriptor = sdHandle.AddrOfPinnedObject(),
                bInheritHandle = false
            };

            var high = (uint)((ulong)capacity >> 32);
            var low = (uint)((ulong)capacity & 0xFFFFFFFFUL);
            var mappingHandle = CreateFileMappingW(
                new IntPtr(-1),
                ref sa,
                PageReadWrite,
                high,
                low,
                name);
            var lastErr = Marshal.GetLastWin32Error();

            if (mappingHandle.IsInvalid)
            {
                mappingHandle.Dispose();
                throw new Win32Exception(lastErr, $"CreateFileMappingW failed for shared ring '{name}'.");
            }

            // AI-05: Guarantee mappingHandle disposal even if ApplyMmfSecurityWithWriteDac throws.
            try
            {
                if (lastErr == ErrorAlreadyExists)
                {
                    // Section already existed (e.g. restart or potential name-squat):
                    // re-open with explicit WRITE_DAC and enforce our protected DACL with checked status.
                    ApplyMmfSecurityWithWriteDac(name, dacl);
                }

                // Wrap the already-hardened OS handle cleanly via OpenExisting (returns ReadWrite view).
                return MemoryMappedFile.OpenExisting(name, MemoryMappedFileRights.ReadWrite);
            }
            finally
            {
                mappingHandle.Dispose();
            }
        }
        finally
        {
            sdHandle.Free();
        }
    }

    private static DiscretionaryAcl BuildProtectedMmfDacl(SecurityIdentifier? appContainerSid)
    {
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var dacl = new DiscretionaryAcl(isContainer: false, isDS: false, capacity: 4);
        dacl.AddAccess(AccessControlType.Allow, systemSid, FileMapAllAccess, InheritanceFlags.None, PropagationFlags.None);

        using var currentIdentity = WindowsIdentity.GetCurrent();
        var currentUser = currentIdentity.User;
        if (currentUser is not null && currentUser != systemSid)
        {
            dacl.AddAccess(AccessControlType.Allow, currentUser, FileMapAllAccess, InheritanceFlags.None, PropagationFlags.None);
        }

        if (appContainerSid is not null)
        {
            dacl.AddAccess(AccessControlType.Allow, appContainerSid, FileMapReadWrite, InheritanceFlags.None, PropagationFlags.None);
        }

        return dacl;
    }

    private const uint ReadControl = 0x00020000;

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint GetSecurityInfo(
        SafeHandle handle,
        int objectType,
        uint securityInfo,
        out IntPtr ppsidOwner,
        out IntPtr ppsidGroup,
        out IntPtr ppDacl,
        out IntPtr ppSacl,
        out IntPtr ppSecurityDescriptor);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);

    private static void VerifyExistingMmfOwnerOrThrow(SafeHandle handle, string name)
    {
        var status = GetSecurityInfo(
            handle,
            SeKernelObject,
            OwnerSecurityInformation,
            out var ownerSidPtr,
            out _,
            out _,
            out _,
            out var sdPtr);
        if (status != 0)
        {
            throw new Win32Exception(unchecked((int)status),
                $"GetSecurityInfo(OWNER) failed with Win32 error {status} for existing ring '{name}'.");
        }

        try
        {
            var ownerSid = ownerSidPtr != IntPtr.Zero ? new SecurityIdentifier(ownerSidPtr).Value : null;
            using var currentIdentity = WindowsIdentity.GetCurrent();
            var currentUserSid = currentIdentity.User?.Value;
            if (!IsTrustedExistingObjectOwner(ownerSid, currentUserSid, createdNew: false))
            {
                throw new UnauthorizedAccessException(
                    $"Existing MMF ring '{name}' is owned by untrusted SID '{ownerSid ?? "<null>"}' (possible name-squatting attack).");
            }
        }
        finally
        {
            if (sdPtr != IntPtr.Zero)
                LocalFree(sdPtr);
        }
    }

    private static void ApplyMmfSecurityWithWriteDac(string name, DiscretionaryAcl dacl)
    {
        using var dacHandle = OpenFileMappingW(FileMapWriteDacAccess | ReadControl, bInheritHandle: false, name);
        if (dacHandle.IsInvalid)
        {
            var openErr = Marshal.GetLastWin32Error();
            throw new Win32Exception(openErr, $"OpenFileMappingW(WRITE_DAC) failed for ring '{name}' (possible name squatting or insufficient privilege).");
        }

        // HIGH-38 / SCR-20261221-02: Verify existing section owner SID before trusting or re-ACLing it.
        VerifyExistingMmfOwnerOrThrow(dacHandle, name);

        var daclBytes = new byte[dacl.BinaryLength];
        dacl.GetBinaryForm(daclBytes, 0);
        var status = SetSecurityInfo(
            dacHandle,
            SeKernelObject,
            DaclSecurityInformation | ProtectedDaclSecurityInformation,
            IntPtr.Zero,
            IntPtr.Zero,
            daclBytes,
            IntPtr.Zero);

        if (status != 0)
        {
            throw new Win32Exception(unchecked((int)status),
                $"SetSecurityInfo failed with Win32 error {status} while hardening MMF ring '{name}'.");
        }
    }

    /// <summary>
    /// Creates a named Windows EventWaitHandle with a protected DACL and re-applies the ACL
    /// if the event already existed (guards against session name-squatting, AI-05).
    /// </summary>
    private static EventWaitHandle CreateHardenedEventWindows(string eventName, EventWaitHandleSecurity eventSecurity)
    {
        var ev = EventWaitHandleAcl.Create(
            initialState: false,
            EventResetMode.AutoReset,
            eventName,
            out var createdNew,
            eventSecurity);

        if (!createdNew)
        {
            try
            {
                var existingSec = ev.GetAccessControl();
                var ownerSid = existingSec.GetOwner(typeof(SecurityIdentifier))?.Value;
                using var currentIdentity = WindowsIdentity.GetCurrent();
            var currentUserSid = currentIdentity.User?.Value;
                if (!IsTrustedExistingObjectOwner(ownerSid, currentUserSid, createdNew: false))
                {
                    throw new UnauthorizedAccessException(
                        $"Existing event '{eventName}' is owned by untrusted SID '{ownerSid ?? "<null>"}' (possible name-squatting attack).");
                }
                ev.SetAccessControl(eventSecurity);
            }
            catch
            {
                ev.Dispose();
                throw;
            }
        }

        return ev;
    }

    private static EventWaitHandleSecurity BuildEventSecurity(SecurityIdentifier? appContainerSid)
    {
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var security = new EventWaitHandleSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new EventWaitHandleAccessRule(
            systemSid,
            EventWaitHandleRights.FullControl,
            AccessControlType.Allow));

        using var currentIdentity = WindowsIdentity.GetCurrent();
        var currentUser = currentIdentity.User;
        if (currentUser is not null && currentUser != systemSid)
        {
            security.AddAccessRule(new EventWaitHandleAccessRule(
                currentUser,
                EventWaitHandleRights.FullControl,
                AccessControlType.Allow));
        }

        if (appContainerSid is not null)
        {
            security.AddAccessRule(new EventWaitHandleAccessRule(
                appContainerSid,
                EventWaitHandleRights.Modify | EventWaitHandleRights.Synchronize,
                AccessControlType.Allow));
        }

        return security;
    }

    /// <summary>Count of late or mismatched AI verdicts discarded unread.</summary>
    public long DroppedLateResults => Interlocked.Read(ref _droppedLateResults);
    internal string EffectiveKernelName => _effectiveKernelName;

    public string RingName => _ringName;

    private void ReleaseActiveOp()
    {
        if (Interlocked.Decrement(ref _activeOps) == 0 && Volatile.Read(ref _disposed) != 0)
            TryReleaseHandlesOnce();
    }

    private void TryReleaseHandlesOnce()
    {
        if (Interlocked.Exchange(ref _handlesReleased, 1) != 0)
            return;

        try { _acc.Dispose(); } catch { }
        try { _mmf.Dispose(); } catch { }
        try { _shutdown.Dispose(); } catch { }
        try { _jobReady.Dispose(); } catch { }
        try { _resultReady.Dispose(); } catch { }
        foreach (var e in _slotEvents)
        {
            try { e?.Dispose(); } catch { }
        }
    }

    public void Dispose()
    {
        Interlocked.Increment(ref _activeOps);
        try
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;

            try
            {
                Thread.MemoryBarrier();
                _acc.Write(RingProtocol.OffShutdown, 1);
                Thread.MemoryBarrier();
                _shutdown.Set();
                _resultReady.Set();
                foreach (var e in _slotEvents)
                {
                    try { e?.Set(); } catch { }
                }
            }
            catch
            {
                // Best-effort worker shutdown signal on dispose.
            }
        }
        finally
        {
            ReleaseActiveOp();
        }
    }
}
