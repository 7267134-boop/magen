namespace Magen.AI;

using System.Collections.Concurrent;
using System.Threading;
using Magen.Shared;

/// <summary>
/// MANAGED RING BUFFER CHANNEL (test/fallback seam for IAiInferenceChannel).
/// Supports both Text (FilteringContextObject) and Image (binary bytes) inference
/// requests with bounded slot capacity and deadline-driven TaskCompletionSource waits.
/// </summary>
internal sealed class RingBufferChannel : IAiInferenceChannel, IDisposable
{
    private readonly int _capacity;
    private readonly TimeSpan _deadline;
    private readonly ConcurrentDictionary<Guid, Slot> _slots = new();
    private int _inFlight;
    private int _disposed;

    /// <summary>Responder hook for text/URL inference jobs.</summary>
    internal Func<FilteringContextObject, UnifiedVerdict?>? InferenceCallback { get; set; }

    /// <summary>Responder hook for binary image inference jobs.</summary>
    internal Func<Guid, ReadOnlyMemory<byte>, UnifiedVerdict?>? ImageInferenceCallback { get; set; }

    public RingBufferChannel(int capacity = 8, int slowPathBudgetMs = 200)
    {
        // LOW-18 (SCR-20261226-21): Validate constructor bounds.
        if (capacity <= 0)
            throw new ArgumentOutOfRangeException(nameof(capacity), "Capacity must be positive.");
        if (slowPathBudgetMs <= 0)
            throw new ArgumentOutOfRangeException(nameof(slowPathBudgetMs), "Slow-path budget must be positive.");
        _capacity = capacity;
        _deadline = TimeSpan.FromMilliseconds(slowPathBudgetMs);
    }

    public Task<UnifiedVerdict?> InferAsync(
        FilteringContextObject job, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(job);
        return InferCoreAsync(
            job.RequestId,
            () => InferenceCallback?.Invoke(job),
            ct);
    }

    /// <summary>Submits a binary image payload through the managed ring channel.</summary>
    public Task<UnifiedVerdict?> InferImageAsync(
        Guid requestId,
        ReadOnlyMemory<byte> imageBytes,
        CancellationToken ct,
        float priorLogOdds = 0f,
        float blockThreshold = 0.5f)
    {
        _ = priorLogOdds;
        _ = blockThreshold;
        return InferCoreAsync(
            requestId,
            () => ImageInferenceCallback?.Invoke(requestId, imageBytes),
            ct);
    }

    private async Task<UnifiedVerdict?> InferCoreAsync(
        Guid requestId,
        Func<UnifiedVerdict?> callback,
        CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        // Wave43 F7: CAS-bounded admission so _inFlight never transiently exceeds _capacity.
        while (true)
        {
            int cur = Volatile.Read(ref _inFlight);
            if (cur >= _capacity)
                return null; // admission refused
            if (Interlocked.CompareExchange(ref _inFlight, cur + 1, cur) == cur)
                break;
        }

        Slot? slot = null;
        try
        {
            slot = new Slot(requestId);
            // AI-14: Reject duplicate in-flight RequestId instead of stranding the earlier caller's TCS.
            if (!_slots.TryAdd(requestId, slot))
            {
                slot = null;
                return null;
            }

            // Wave43 F7: Re-check _disposed after TryAdd so concurrent Dispose() never strands this slot.
            if (Volatile.Read(ref _disposed) != 0)
            {
                slot.TryComplete(null);
                return null;
            }

            var verdict = callback();
            if (verdict is not null)
            {
                slot.TryComplete(verdict);
                return verdict;
            }

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(_deadline);
            using var reg = timeoutCts.Token.Register(
                static state => ((Slot)state!).TryComplete(null),
                slot);

            return await slot.Completion.ConfigureAwait(false);
        }
        finally
        {
            if (slot is not null)
                _slots.TryRemove(new KeyValuePair<Guid, Slot>(requestId, slot));
            Interlocked.Decrement(ref _inFlight);
        }
    }

    /// <summary>Completes an in-flight slot externally (async responder seam).</summary>
    internal bool CompleteSlot(Guid requestId, UnifiedVerdict? verdict)
    {
        return _slots.TryGetValue(requestId, out var slot) && slot.TryComplete(verdict);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        foreach (var kv in _slots)
            kv.Value.TryComplete(null);
        _slots.Clear();
    }

    private sealed class Slot
    {
        private readonly TaskCompletionSource<UnifiedVerdict?> _tcs =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Slot(Guid jobId) => JobId = jobId;

        public Guid JobId { get; }
        public Task<UnifiedVerdict?> Completion => _tcs.Task;

        public bool TryComplete(UnifiedVerdict? verdict) => _tcs.TrySetResult(verdict);
    }
}
