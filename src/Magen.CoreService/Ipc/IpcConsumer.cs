namespace Magen.CoreService.Ipc;

using System;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Magen.CoreService.Ipc.Models;
using Magen.CoreService.Ipc.RingBuffer;

/// <summary>
/// Listens to the Shared Memory Ring Buffer for new data injected by the Proxy.
/// Continuously dequeues Unmanaged FCOs and acts as the entry-point for the Pipeline.
/// 
/// Purpose: Facilitates high-speed, zero-copy inter-process communication by reading
/// unmanaged structs from a memory-mapped file via pointers.
/// 
/// Dependencies:
///   - SharedRingBuffer
///   - FCO (FilteringContextObject struct)
/// 
/// Side Effects:
///   - Mutates read-pointers in the lock-free ring buffer array.
/// </summary>
public sealed class IpcConsumer
{
    private readonly ILogger<IpcConsumer> _logger;
    private readonly SharedRingBuffer _ringBuffer;

    public IpcConsumer(ILogger<IpcConsumer> logger, SharedRingBuffer ringBuffer)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _ringBuffer = ringBuffer;
    }

    /// <summary>
    /// Reads a single pending workload from the ring buffer.
    /// This is a non-blocking fast-path return.
    /// 
    /// Returns: An unsafe pointer to the leased FCO slot, or null if empty.
    /// </summary>
    public unsafe FCO* TryDequeueWorkload()
    {
        return _ringBuffer.TryDequeueForRead();
    }

    /// <summary>
    /// Safely decodes the UTF-8 HTML payload from the unmanaged memory slot.
    /// 
    /// Inputs:
    ///   - slot: Pointer to the memory slot.
    ///   - expectedGeneration: The ABA generation counter to prevent race conditions.
    /// Returns: The decoded string, or empty if invalid/stale.
    /// </summary>
    public unsafe string DecodePayload(FCO* slot, int expectedGeneration)
    {
        if (slot == null || slot->HtmlPayloadLength <= 0)
            return string.Empty;

        // Verify generation hasn't changed (Aggressive Recycling Race Condition Fix)
        if (slot->Generation != expectedGeneration)
            return string.Empty;

        // Apply bounds checking to prevent out-of-bounds Read (Guards against negative lengths causing DoS)
        int length = Math.Clamp(slot->HtmlPayloadLength, 0, 1024 * 1024);
        if (length == 0) return string.Empty;

        string payload = Encoding.UTF8.GetString(slot->HtmlPayloadBuffer, length);

        // Verify again after reading
        if (slot->Generation != expectedGeneration)
            return string.Empty;

        return payload;
    }

    /// <summary>
    /// Writes the final pipeline verdict back into the shared memory slot and commits the read.
    /// 
    /// Inputs:
    ///   - slot: Pointer to the memory slot.
    ///   - safetyScore: The aggregate Bayesian probability score.
    ///   - verdicts: The array of surgical UVDM actions.
    ///   - expectedGeneration: The ABA generation counter.
    /// Side Effects: Mutates the unmanaged memory slot and advances the ring buffer tail.
    /// </summary>
    public unsafe void CompleteWorkload(FCO* slot, float safetyScore, ReadOnlySpan<UvdmVerdict> verdicts, int expectedGeneration)
    {
        if (slot == null) return;

        // Verify generation hasn't changed
        if (slot->Generation != expectedGeneration)
            return;

        // Ensure we don't overflow the fixed buffer (max 32 UVDM entries = 1536 bytes)
        int count = Math.Min(verdicts.Length, 32);

        slot->GlobalSafetyScore = safetyScore;
        slot->UvdmCount = count;

        if (count > 0)
        {
            // Zero-copy transfer of struct array to Shared Memory
            var sourceSpan = verdicts.Slice(0, count);
            var destSpan = new Span<UvdmVerdict>(slot->UvdmVerdictsBuffer, count);
            sourceSpan.CopyTo(destSpan);
        }

        _ringBuffer.CommitRead(slot, success: true);
        
        _logger.LogTrace("Completed Workload {Id}. Safety: {Score:F2}. UVDMs: {Count}", 
            slot->RequestId, safetyScore, count);
    }
}
