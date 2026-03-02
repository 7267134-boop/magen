namespace Magen.CoreService.SystemLayer;

using System;
using System.IO;
using System.IO.Pipes;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

/// <summary>
/// Connects to the Magen.WatchdogService using Named Pipes.
/// Emits constant "Heartbeat" messages. If it stops, the Watchdog will restart this service.
/// </summary>
public class HeartbeatEmitter : IDisposable
{
    private readonly ILogger<HeartbeatEmitter> _logger;
    private NamedPipeServerStream? _pipeServer;
    private StreamWriter? _writer;
    private CancellationTokenSource? _cts;
    private Task? _emitterTask;

    private const string PipeName = "MagenHeartbeatPipe";
    
    public HeartbeatEmitter(ILogger<HeartbeatEmitter> logger)
    {
        _logger = logger;
    }

    public void Start()
    {
        _cts = new CancellationTokenSource();
        _emitterTask = Task.Run(() => EmitterLoopAsync(_cts.Token), _cts.Token);
        _logger.LogInformation("Core Heartbeat Emitter Service started.");
    }

    private async Task EmitterLoopAsync(CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            try
            {
                // Create pipe with rights for Local SYSTEM (which is where Watchdog will run)
                _pipeServer = new NamedPipeServerStream(
                    PipeName, 
                    PipeDirection.Out, 
                    1, 
                    PipeTransmissionMode.Message, 
                    PipeOptions.Asynchronous);

                _logger.LogTrace("Heartbeat Emitter waiting for Watchdog connection...");
                await _pipeServer.WaitForConnectionAsync(token);
                _logger.LogInformation("Watchdog connected to Heartbeat Pipe.");

                _writer = new StreamWriter(_pipeServer) { AutoFlush = true };

                while (!token.IsCancellationRequested && _pipeServer.IsConnected)
                {
                    await _writer.WriteLineAsync($"HEARTBEAT|{DateTime.UtcNow:O}");
                    await Task.Delay(500, token); // Emit twice per second
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                if (!token.IsCancellationRequested)
                {
                    _logger.LogWarning(ex, "Heartbeat Emitter encountered an error. Recreating pipe.");
                }
            }
            finally
            {
                CleanupPipe();
                if (!token.IsCancellationRequested)
                {
                    // Brief pause before trying to recreate the server pipe.
                    // Wrapped in try/catch because the token can be signaled between
                    // the IsCancellationRequested check and the actual await.
                    try { await Task.Delay(1000, token); }
                    catch (OperationCanceledException) { /* Shutdown is fine */ }
                }
            }
        }
    }

    private void CleanupPipe()
    {
        _writer?.Dispose();
        _writer = null;
        _pipeServer?.Dispose();
        _pipeServer = null;
    }

    public void Dispose()
    {
        if (_cts != null && !_cts.IsCancellationRequested)
        {
            _cts.Cancel();
            _emitterTask?.Wait(2000);
            _cts.Dispose();
        }
        CleanupPipe();
    }
}
