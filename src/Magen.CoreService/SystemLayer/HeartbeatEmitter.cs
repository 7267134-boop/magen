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
/// 
/// Purpose: Proves to the Watchdog Service that the Core Service is alive and functioning.
/// Acts as the active signaling component of the Phase 5 Survivability architecture.
/// 
/// Dependencies:
///   - System.IO.Pipes
/// 
/// Side Effects:
///   - Creates a NamedPipeServerStream ("MagenHeartbeatPipe").
///   - Spawns a long-running background task publishing timestamps.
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

    /// <summary>
    /// Initializes the cancellation token and launches the background emitter hook.
    /// 
    /// Side Effects: Starts the pipeline loop on a ThreadPool thread.
    /// </summary>
    public void Start()
    {
        _cts = new CancellationTokenSource();
        _emitterTask = Task.Run(() => EmitterLoopAsync(_cts.Token), _cts.Token);
        _logger.LogInformation("Core Heartbeat Emitter Service started.");
    }

    /// <summary>
    /// The core loop that provisions the named pipe, waits for a client connection,
    /// and streams timestamps twice per second.
    /// 
    /// Inputs:
    ///   - token: Background cancellation token.
    /// Side Effects: Applies SDDL security to the named pipe restricting access to SYSTEM/Administrators.
    /// Errors/Exceptions: Catches disconnects and automatically attempts to recreate the pipe.
    /// </summary>
    private async Task EmitterLoopAsync(CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            try
            {
                var pipeSecurity = new System.IO.Pipes.PipeSecurity();
                pipeSecurity.AddAccessRule(new System.IO.Pipes.PipeAccessRule(
                    new System.Security.Principal.SecurityIdentifier(
                        System.Security.Principal.WellKnownSidType.LocalSystemSid, null),
                    System.IO.Pipes.PipeAccessRights.FullControl, 
                    System.Security.AccessControl.AccessControlType.Allow));
                pipeSecurity.AddAccessRule(new System.IO.Pipes.PipeAccessRule(
                    new System.Security.Principal.SecurityIdentifier(
                        System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid, null),
                    System.IO.Pipes.PipeAccessRights.FullControl,
                    System.Security.AccessControl.AccessControlType.Allow));

                // Create pipe with rights for Local SYSTEM and Administrators
                _pipeServer = NamedPipeServerStreamAcl.Create(
                    PipeName, 
                    PipeDirection.Out, 
                    1, 
                    PipeTransmissionMode.Message, 
                    PipeOptions.Asynchronous,
                    0, 0, pipeSecurity);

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
