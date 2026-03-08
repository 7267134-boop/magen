namespace Magen.CoreService.Ipc;

using System;
using System.Text;
using Microsoft.Extensions.Logging;
using Magen.CoreService.Ipc.Models;
using Magen.CoreService.Ipc.RingBuffer;

/// <summary>
/// Facilitates injecting payload data (e.g. from the Proxy) into the Shared Memory IPC.
/// Provides safe wrappers around the unmanaged pointer operations.
/// 
/// Purpose: Serves as the high-speed transit ingress into the analytical pipeline by 
/// encoding strings into unmanaged byte buffers within the Ring Buffer.
/// 
/// Dependencies:
///   - SharedRingBuffer
/// </summary>
public sealed class IpcProducer
{
    private readonly ILogger<IpcProducer> _logger;
    private readonly SharedRingBuffer _ringBuffer;

    public IpcProducer(ILogger<IpcProducer> logger, SharedRingBuffer ringBuffer)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _ringBuffer = ringBuffer;
    }

    /// <summary>
    /// Encodes a raw UTF-8 HTML payload into the Zero-Copy shared memory ring buffer.
    /// 
    /// Inputs:
    ///   - requestId: Unique identifier for the payload.
    ///   - sourcePid: The originating process ID.
    ///   - utf8HtmlPayload: The byte span of the payload.
    /// Returns: True if successfully queued, false if the buffer is full or payload exceeds 1MB.
    /// Side Effects: Leases a memory slot, overwrites memory, and commits the write.
    /// </summary>
    public unsafe bool TryEnqueuePayload(ulong requestId, uint sourcePid, ReadOnlySpan<byte> utf8HtmlPayload)
    {
        // Max payload size in the FCO struct is 1MB.
        if (utf8HtmlPayload.Length > 1024 * 1024)
        {
            _logger.LogWarning("Payload {Id} exceeds 1MB IPC limit. Size: {Bytes} bytes.", requestId, utf8HtmlPayload.Length);
            return false;
        }

        // Lock-free lease of an empty memory slot
        FCO* slot = _ringBuffer.TryLeaseForWrite();
        if (slot == null)
        {
            _logger.LogWarning("IPC Ring Buffer is FULL (Capacity: {Cap}). Dropping payload {Id}.", 
                _ringBuffer.Capacity, requestId);
            return false;
        }

        // Zero-copy direct memory assignment
        slot->RequestId = requestId;
        slot->SourcePid = sourcePid;
        slot->TimestampTicks = DateTime.UtcNow.Ticks;
        slot->HtmlPayloadLength = utf8HtmlPayload.Length;
        slot->GlobalSafetyScore = 0f;
        slot->UvdmCount = 0;

        // Copy HTML payload bytes into the fixed buffer using high-speed Span copy
        if (utf8HtmlPayload.Length > 0)
        {
            var destinationSpan = new Span<byte>(slot->HtmlPayloadBuffer, utf8HtmlPayload.Length);
            utf8HtmlPayload.CopyTo(destinationSpan);
        }

        // Advance ring buffer state atomics to wake up the consumer
        _ringBuffer.CommitWrite(slot);
        
        _logger.LogTrace("Enqueued Payload {Id} ({Len} bytes) to Zero-Copy IPC successfully.", 
            requestId, utf8HtmlPayload.Length);
            
        return true;
    }
}
