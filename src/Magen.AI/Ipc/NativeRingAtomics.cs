namespace Magen.AI.Ipc;

using System.IO.MemoryMappedFiles;
using System.Threading;

/// <summary>
/// Atomic shared-memory CAS primitives for the MMF ring buffer (Wave-2B 1C-BUG-06 &amp; Magen 3.2 RingProtocol v2).
/// Placed exclusively in a *Native* file to comply with ArchitectureTests.Rule3.
/// Eliminates non-atomic slot claim races and cross-request verdict poisoning when
/// a timed-out slot is reclaimed while a worker is still computing a stale request.
/// </summary>
internal static class NativeRingAtomics
{
    /// <summary>
    /// Atomically transitions a slot's status word using Interlocked.CompareExchange directly
    /// on the mapped shared-memory view. Returns true iff the transition succeeded.
    /// </summary>
    public static unsafe bool TryCompareExchangeStatus(
        MemoryMappedViewAccessor acc,
        int slot,
        int expectedStatus,
        int desiredStatus)
    {
        byte* basePtr = null;
        acc.SafeMemoryMappedViewHandle.AcquirePointer(ref basePtr);
        try
        {
            var statusPtr = (int*)(basePtr + acc.PointerOffset + RingProtocol.StatusBase(slot) + RingProtocol.OffStatus);
            return Interlocked.CompareExchange(ref *statusPtr, desiredStatus, expectedStatus) == expectedStatus;
        }
        finally
        {
            if (basePtr != null)
                acc.SafeMemoryMappedViewHandle.ReleasePointer();
        }
    }

    /// <summary>
    /// Reads the 16-byte JobId from a slot immediately after claiming it.
    /// </summary>
    public static Guid ReadJobId(MemoryMappedViewAccessor acc, int slot)
    {
        var baseOffset = RingProtocol.StatusBase(slot);
        var buf = new byte[16];
        acc.ReadArray(baseOffset + RingProtocol.OffJobId, buf, 0, 16);
        return new Guid(buf);
    }

    /// <summary>
    /// Backward-compatible v1 signature delegating to <see cref="TryCommitVerdictV2"/>.
    /// </summary>
    public static bool TryCommitVerdict(
        MemoryMappedViewAccessor acc,
        int slot,
        Guid expectedJobId,
        float score,
        int directive,
        int reason,
        long completeTicks)
        => TryCommitVerdictV2(
            acc,
            slot,
            expectedJobId,
            score,
            calibratedLogOddsDelta: 0f,
            predictedClassBitmask: 0u,
            maxSeverityScore: score * 100f,
            directive,
            reason,
            statusCode: (int)RingStatusCode.Ok,
            completeTicks);

    /// <summary>
    /// Atomically reserves exclusive commit ownership (Processing -&gt; Committing), verifies
    /// <paramref name="expectedJobId"/> both before and after acquiring Committing, writes all
    /// RingProtocol v2 rich response fields with a full memory barrier, and publishes
    /// Committing -&gt; Complete (1C-BUG-06 / AI-02 / Magen 3.2).
    /// </summary>
    /// <remarks>
    /// What: Commits calibrated Bayesian delta, 8-class bitmask, worst-instance severity, and status code.
    /// How:  Uses two-phase CAS (Processing -&gt; Committing -&gt; Complete) with double JobId verification.
    /// Why:  Eliminates ABA verdict poisoning and guarantees atomic visibility across the AppContainer boundary.
    /// </remarks>
    public static unsafe bool TryCommitVerdictV2(
        MemoryMappedViewAccessor acc,
        int slot,
        Guid expectedJobId,
        float score,
        float calibratedLogOddsDelta,
        uint predictedClassBitmask,
        float maxSeverityScore,
        int directive,
        int reason,
        int statusCode,
        long completeTicks)
    {
        // CrossWave IPC-01: Reject Guid.Empty (matches zeroed slots) and sanitize non-finite/out-of-range floats.
        if (expectedJobId == Guid.Empty)
            return false;
        if (!float.IsFinite(score))
            score = 1.0f;
        else
            score = Math.Clamp(score, 0.0f, 1.0f);
        if (!float.IsFinite(calibratedLogOddsDelta))
            calibratedLogOddsDelta = 0.0f;
        if (!float.IsFinite(maxSeverityScore))
            maxSeverityScore = 100.0f;
        else
            maxSeverityScore = Math.Clamp(maxSeverityScore, 0.0f, 100.0f);

        var baseOffset = RingProtocol.StatusBase(slot);

        // Pre-check JobId before claiming exclusive Committing ownership.
        if (ReadJobId(acc, slot) != expectedJobId)
            return false;

        if (!TryCompareExchangeStatus(acc, slot, (int)SlotStatus.Processing, (int)SlotStatus.Committing))
            return false;

        // Re-verify JobId immediately after acquiring Committing to eliminate ABA across slot reuse.
        // HIGH-32 / SCR-20261221-02: Restore SlotStatus.Processing (NOT Empty) so a live job owned by
        // another worker is never clobbered back to Empty for premature producer overwrite.
        if (ReadJobId(acc, slot) != expectedJobId)
        {
            _ = TryCompareExchangeStatus(acc, slot, (int)SlotStatus.Committing, (int)SlotStatus.Processing);
            return false;
        }

        acc.Write(baseOffset + RingProtocol.OffScore, score);
        acc.Write(baseOffset + RingProtocol.OffCalibratedLogOddsDelta, calibratedLogOddsDelta);
        acc.Write(baseOffset + RingProtocol.OffPredictedClassBitmask, predictedClassBitmask);
        acc.Write(baseOffset + RingProtocol.OffMaxSeverityScore, maxSeverityScore);
        acc.Write(baseOffset + RingProtocol.OffDirective, directive);
        acc.Write(baseOffset + RingProtocol.OffReason, reason);
        acc.Write(baseOffset + RingProtocol.OffStatusCode, statusCode);
        acc.Write(baseOffset + RingProtocol.OffCompleteTicks, completeTicks);
        acc.Write(baseOffset + RingProtocol.OffResultJobTag, RingProtocol.ComputeJobTag(expectedJobId));
        Thread.MemoryBarrier();

        return TryCompareExchangeStatus(acc, slot, (int)SlotStatus.Committing, (int)SlotStatus.Complete);
    }
}
