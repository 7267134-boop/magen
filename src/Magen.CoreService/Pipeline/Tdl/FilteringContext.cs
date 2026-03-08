namespace Magen.CoreService.Pipeline.Tdl;

using System;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Magen.CoreService.Ipc;

/// <summary>
/// A managed wrapper bridging the synchronous Proxy sessions (Titanium) with the
/// asynchronous/unmanaged world of the Shared Memory IPC Ring Buffers.
/// 
/// Tracks the lifecycle of a single request from the moment it enters the 
/// Proxy's OnBeforeResponse, until the Pipeline completes its analysis and the 
/// TDL collapsed it into an ActionableDirective.
/// </summary>
public sealed class FilteringContext : IDisposable
{
    private readonly ulong _requestId;
    private readonly IpcProducer _logger; // Ideally IpcProducer, omitting true DI here due to scope limits
    
    // We retain a copy of the final directive once resolved.
    private ActionableDirective? _directive;
    
    // Unmanaged pointer to the leased RingBuffer slot.
    private unsafe FCO* _ringSlot;

    // Fast synchronization primitive to async-wait between the Proxy and the IPC Consumer
    private readonly TaskCompletionSource<ActionableDirective> _tcs = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public ulong RequestId => _requestId;

    public unsafe FilteringContext(ulong requestId, FCO* ringSlot)
    {
        _requestId = requestId;
        _ringSlot = ringSlot;
    }

    /// <summary>
    /// Called by the Pipeline/TDL once analysis completes and a decision is forged.
    /// Wakes up the Proxy thread that is suspended awaiting <see cref="WaitForDirectiveAsync"/>.
    /// </summary>
    public void SetDirective(ActionableDirective directive)
    {
        _directive = directive;
        _tcs.TrySetResult(directive);
    }

    /// <summary>
    /// Called by the Proxy to asynchronously wait for the Pipeline (running on another thread)
    /// to finish analyzing the payload inserted into the IPC buffer.
    /// Incorporates a rigorous 3000ms latency timeout to prevent infinite web hangs on pipeline crash.
    /// </summary>
    public async Task<ActionableDirective> WaitForDirectiveAsync(CancellationToken cancellationToken)
    {
        try
        {
            // Max allowed proxy delay is 3 seconds. If the pipeline is dead, we fail-closed.
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(3000);

            return await _tcs.Task.WaitAsync(timeoutCts.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // The linked timeout token fired (pipeline did not respond in 3s).
            // The parent cancellationToken is still alive, so this is a true timeout.
            return new ActionableDirective
            {
                PrimaryAction = ActionDirective.BlockConnection,
                BlockReason = "PIPELINE_LATENCY_TIMEOUT"
            };
        }
    }

    /// <summary>
    /// Retrieves the unmanaged slot pointer if still active.
    /// </summary>
    public unsafe FCO* GetSlotPointer() => _ringSlot;

    /// <summary>
    /// Prepares the slot for the next session.
    /// </summary>
    public unsafe void Dispose()
    {
        if (_ringSlot != null)
        {
            // Reset IPC memory status to Empty so RingBuffer can issue it to the next request.
            _ringSlot->Status = FcoStatus.Empty;
            _ringSlot = null;
        }
    }
}
