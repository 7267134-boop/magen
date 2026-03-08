namespace Magen.CoreService.Ipc.RingBuffer;

using System;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Extensions.Logging;

/// <summary>
/// A lock-free, zero-copy Ring Buffer mapped directly over the SharedMemoryManager's unmanaged pointer.
/// 
/// Provides thread-safe methods to lease Memory slots for Writing (Proxy) and Reading (Pipeline).
/// Uses atomic 64-bit packed (Head, Tail) cursors with CompareExchange to prevent ABA race conditions
/// that would occur if Head and Tail were updated independently.
/// </summary>
public sealed unsafe class SharedRingBuffer
{
    private readonly ILogger<SharedRingBuffer> _logger;
    private readonly byte* _basePointer;
    private readonly int _capacity;

    // Header layout:
    // Offset 0: int64 PackedCursors — high 32 bits = Head (Write), low 32 bits = Tail (Read)
    // Offset 8: Padding / Reserved (to 64 bytes)
    private long* PackedCursorsPtr => (long*)_basePointer;

    // FCO Array starts at offset 64
    private FCO* FcoArray => (FCO*)(_basePointer + 64);

    public int Capacity => _capacity;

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

    // ─── Packed cursor helpers ────────────────────────────────────────────
    private static long Pack(int head, int tail) => ((long)head << 32) | (uint)tail;
    private static int UnpackHead(long packed) => (int)(packed >> 32);
    private static int UnpackTail(long packed) => (int)(packed & 0xFFFFFFFF);

    /// <summary>
    /// Attempts to lease an empty slot for the Proxy to write into.
    /// Thread-safe lock-free operation via single atomic CAS on packed (Head, Tail) cursor.
    /// </summary>
    public FCO* TryLeaseForWrite()
    {
        // Single atomic read of both cursors eliminates ABA race
        long packed = Interlocked.Read(ref *PackedCursorsPtr);
        int head = UnpackHead(packed);
        int tail = UnpackTail(packed);

        // Check if full: Head is right behind Tail
        if ((head + 1) % _capacity == tail)
        {
            return null; // Buffer Full
        }

        // Reserve the head slot using atomic CMPXCHG on packed cursors
        int nextHead = (head + 1) % _capacity;
        long newPacked = Pack(nextHead, tail);
        if (Interlocked.CompareExchange(ref *PackedCursorsPtr, newPacked, packed) == packed)
        {
            FCO* slot = &FcoArray[head];
            
            // Re-verify the slot is truly empty (e.g. wasn't stuck in processing from a crash)
            if (slot->Status != FcoStatus.Empty && slot->Status != FcoStatus.Completed && slot->Status != FcoStatus.Error)
            {
                // Force reset stale slot
                slot->Status = FcoStatus.Empty;
            }

            // Increment Generation to gracefully abandon slow consumers (#9 Race Condition)
            slot->Generation++;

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
    /// Advances the Tail pointer lock-free using packed atomic CAS.
    /// </summary>
    public FCO* TryDequeueForRead()
    {
        // Single atomic read of both cursors eliminates ABA race
        long packed = Interlocked.Read(ref *PackedCursorsPtr);
        int head = UnpackHead(packed);
        int tail = UnpackTail(packed);

        // Empty?
        if (tail == head) return null;

        int nextTail = (tail + 1) % _capacity;
        
        FCO* slot = &FcoArray[tail];

        if (slot->Status == FcoStatus.PendingAnalysis)
        {
            // Atomically update Tail via packed CAS (Head stays unchanged)
            long newPacked = Pack(head, nextTail);
            if (Interlocked.CompareExchange(ref *PackedCursorsPtr, newPacked, packed) == packed)
            {
                slot->Status = FcoStatus.Processing;
                return slot;
            }
        }
        else
        {
            // Slot at tail is not pending (maybe still empty/writing), skip it for now
            // Cannot advance tail yet to preserve order.

            // FIX: Head-of-Line Blocking Resiliency
            // If the slot is stuck for >30 seconds (crashed producer), force advance Tail.
            long elapsedTicks = DateTime.UtcNow.Ticks - slot->TimestampTicks;
            if (elapsedTicks > TimeSpan.TicksPerSecond * 30)
            {
                _logger.LogWarning("[RingBuffer] Head-of-Line Blocking Detected. Evicting abandoned slot at Tail={Tail}.", tail);
                long newPacked = Pack(head, nextTail);
                if (Interlocked.CompareExchange(ref *PackedCursorsPtr, newPacked, packed) == packed)
                {
                    slot->Status = FcoStatus.Error; // Mark as Error so any delayed reader drops it
                }
            }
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
