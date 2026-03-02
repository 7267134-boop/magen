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
    /// </summary>
    public unsafe FCO* TryDequeueWorkload()
    {
        return _ringBuffer.TryDequeueForRead();
    }

    /// <summary>
    /// Extracts the raw UTF-8 HTML payload directly from the memory mapped file
    /// into a managed string for the C# DOM Parser (AngleSharp).
    /// </summary>
    public unsafe string DecodePayload(FCO* slot)
    {
        if (slot == null || slot->HtmlPayloadLength <= 0)
            return string.Empty;

        // Note: Creating a string from the byte* does allocate a C# string on the heap,
        // but it completely avoids serializing massive JSON objects or transferring memory
        // between processes over named pipes.
        return Encoding.UTF8.GetString(slot->HtmlPayloadBuffer, slot->HtmlPayloadLength);
    }

    /// <summary>
    /// Marks the FCO as fully analyzed and seals the verdict in the ring buffer.
    /// </summary>
    public unsafe void CompleteWorkload(FCO* slot, float safetyScore, ReadOnlySpan<UvdmVerdict> verdicts)
    {
        if (slot == null) return;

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
