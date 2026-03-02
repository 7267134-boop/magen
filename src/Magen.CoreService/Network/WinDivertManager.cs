namespace Magen.CoreService.Network;

using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

/// <summary>
/// Orchestrates the dual-handle architecture of WinDivert.
/// Manages the lifecycles of the Socket and Network interceptors cleanly.
/// </summary>
public class WinDivertManager : IDisposable
{
    private readonly ILogger<WinDivertManager> _logger;
    private readonly ContextInterceptor _contextInterceptor;
    private readonly NetworkInterceptor _networkInterceptor;
    
    private CancellationTokenSource? _cancellationTokenSource;
    private Task? _contextTask;
    private Task? _networkTask;

    public WinDivertManager(
        ILogger<WinDivertManager> logger, 
        ContextInterceptor contextInterceptor, 
        NetworkInterceptor networkInterceptor)
    {
        _logger = logger;
        _contextInterceptor = contextInterceptor;
        _networkInterceptor = networkInterceptor;
    }

    public void Start()
    {
        _logger.LogInformation("Starting WinDivert Manager Orchestrator...");
        _cancellationTokenSource = new CancellationTokenSource();
        CancellationToken token = _cancellationTokenSource.Token;

        // Start Context interceptor first to ensure we map PIDs BEFORE we start blocking connections.
        // Start() now opens the WinDivert handle (throwing on failure) and returns the capture loop Task.
        _contextTask = _contextInterceptor.Start(token);
        
        // Give the socket layer a tiny fraction of a second to hook
        Thread.Sleep(50);
        
        // Start Network interceptor
        _networkTask = _networkInterceptor.Start(token);
        
        _logger.LogInformation("WinDivert Dual-Handle Architecture is now active.");
    }

    public void Stop()
    {
        if (_cancellationTokenSource != null && !_cancellationTokenSource.IsCancellationRequested)
        {
            _logger.LogInformation("Stopping WinDivert Manager Orchestrator...");
            _cancellationTokenSource.Cancel();
            
            // Close WinDivert handles to unblock the blocking WinDivertRecv calls.
            // This is the canonical shutdown pattern — CancellationToken alone cannot
            // wake a thread stuck inside WinDivertRecv.
            _contextInterceptor.Stop();
            _networkInterceptor.Stop();
            
            // Wait for threads to finish after handles are closed
            if (_contextTask != null && _networkTask != null)
            {
                Task.WaitAll(new[] { _contextTask, _networkTask }, TimeSpan.FromSeconds(2));
            }
        }
    }

    public void Dispose()
    {
        Stop();
        _cancellationTokenSource?.Dispose();
        _contextInterceptor.Dispose();
        _networkInterceptor.Dispose();
    }
}
