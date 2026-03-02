namespace Magen.CoreService.Ipc.RingBuffer;

using System;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Extensions.Logging;

/// <summary>
/// A lock-free, zero-copy Ring Buffer mapped directly over the SharedMemoryManager's unmanaged pointer.
/// 
/// Provides thread-safe methods to lease Memory slots for Writing (Proxy) and Reading (Pipeline).
/// Uses Interlocked primitives to manage Head/Tail cursors safely across process boundaries.
/// </summary>
public sealed unsafe class SharedRingBuffer
{
    private readonly ILogger<SharedRingBuffer> _logger;
    private readonly byte* _basePointer;
    private readonly int _capacity;

    // Header layout:
    // Offset 0: int32 Head (Write Cursor)
    // Offset 4: int32 Tail (Read Cursor)
    // Offset 8: Padding / Reserved (to 64 bytes)
    private int* HeadPtr => (int*)_basePointer;
    private int* TailPtr => (int*)(_basePointer + 4);

    // FCO Array starts at offset 64
    private FCO* FcoArray => (FCO*)(_basePointer + 64);

    public SharedRingBuffer(ILogger<SharedRingBuffer> logger, SharedMemoryManager manager)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _basePointer = manager.BasePointer;
        _capacity = manager.MaxElements;

        if (_basePointer == null)
            throw new InvalidOperationException("Cannot initialize RingBuffer on a null memory pointer.");

        // Optionally, reset cursors on cold start (only if we are the master process)
        // For fail-closed resiliency, we assume the table state is whatever it was left at.
        _logger.LogInformation("SharedRingBuffer active over unmanaged memory. Capacity: {Capacity} slots.", _capacity);
    }

    /// <summary>
    /// Attempts to lease an empty slot for the Proxy to write into.
    /// Thread-safe lock-free operation via CompareExchange.
    /// </summary>
    public FCO* TryLeaseForWrite()
    {
        int tail = Volatile.Read(ref *TailPtr);
        int head = Volatile.Read(ref *HeadPtr);

        // Check if full: Head is right behind Tail
        if ((head + 1) % _capacity == tail)
        {
            return null; // Buffer Full
        }

        // Reserve the head slot using atomic CMPXCHG
        int nextHead = (head + 1) % _capacity;
        if (Interlocked.CompareExchange(ref *HeadPtr, nextHead, head) == head)
        {
            FCO* slot = &FcoArray[head];
            
            // Re-verify the slot is truly empty (e.g. wasn't stuck in processing from a crash)
            if (slot->Status != FcoStatus.Empty && slot->Status != FcoStatus.Completed && slot->Status != FcoStatus.Error)
            {
                // Force reset stale slot
                slot->Status = FcoStatus.Empty;
            }

            return slot;
        }

        // Contention (another writer advanced Head)
        return null;
    }

    /// <summary>
    /// Returns the leased slot to the RingBuffer and advances the state so consumers can read it.
    /// </summary>
    public void CommitWrite(FCO* slot)
    {
        // Use memory barrier to ensure payload data is fully flushed to RAM
        // before flipping the status flag that wakes up the consumer.
        Thread.MemoryBarrier();
        slot->Status = FcoStatus.PendingAnalysis;
    }

    /// <summary>
    /// Scans from the Tail pointer looking for any slot marked PendingAnalysis.
    /// Advances the Tail pointer lock-free.
    /// </summary>
    public FCO* TryDequeueForRead()
    {
        int tail = Volatile.Read(ref *TailPtr);
        int head = Volatile.Read(ref *HeadPtr);

        // Empty?
        if (tail == head) return null;

        int nextTail = (tail + 1) % _capacity;
        
        FCO* slot = &FcoArray[tail];

        if (slot->Status == FcoStatus.PendingAnalysis)
        {
            // Atomically update Tail
            if (Interlocked.CompareExchange(ref *TailPtr, nextTail, tail) == tail)
            {
                slot->Status = FcoStatus.Processing;
                return slot;
            }
        }
        else
        {
            // Slot at tail is not pending (maybe still empty/writing), skip it for now
            // Cannot advance tail yet to preserve order.
        }

        return null; // Contention or nothing ready
    }

    /// <summary>
    /// Marks the payload as completed by the pipeline, allowing the proxy to read the verdict
    /// and eventually marking it empty for reuse.
    /// </summary>
    public void CommitRead(FCO* slot, bool success)
    {
        Thread.MemoryBarrier();
        slot->Status = success ? FcoStatus.Completed : FcoStatus.Error;
    }
}
