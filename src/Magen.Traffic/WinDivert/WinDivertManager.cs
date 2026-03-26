namespace Magen.Traffic;

using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

/// <summary>
/// Orchestrates the dual-handle architecture of WinDivert.
/// Manages the lifecycles of the Socket and Network interceptors cleanly.
/// </summary>
internal class WinDivertManager : IDisposable
{
    private readonly ILogger<WinDivertManager> _logger;
    private readonly NetworkInterceptor _networkInterceptor;
    
    private CancellationTokenSource? _cancellationTokenSource;
    private Task? _networkTask;

    public WinDivertManager(
        ILogger<WinDivertManager> logger, 
        NetworkInterceptor networkInterceptor)
    {
        _logger = logger;
        _networkInterceptor = networkInterceptor;
    }

    public void Start()
    {
        _logger.LogInformation("Starting WinDivert Manager Orchestrator...");
        _cancellationTokenSource = new CancellationTokenSource();
        CancellationToken token = _cancellationTokenSource.Token;

        // Start Network interceptor
        _networkTask = _networkInterceptor.Start(token);
        
        _logger.LogInformation("WinDivert Single-Handle Architecture (1.4 API) is now active.");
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
            _networkInterceptor.Stop();
            
            // Wait for threads to finish after handles are closed
            if (_networkTask != null)
            {
                Task.WaitAll(new[] { _networkTask }, TimeSpan.FromSeconds(2));
            }
        }
    }

    public void Dispose()
    {
        Stop();
        _cancellationTokenSource?.Dispose();
        _networkInterceptor.Dispose();
    }
}
