namespace Magen.WatchdogService;

using System;
using System.IO.Pipes;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

public class Worker : BackgroundService
{
    private readonly ILogger<Worker> _logger;
    private const string PipeName = "MagenHeartbeatPipe";
    private readonly TimeSpan _heartbeatTimeout = TimeSpan.FromSeconds(2);
    private bool _initialConnection = true; // Track if this is the first connection attempt
    private const int InitialConnectTimeoutMs = 30_000; // 30s grace for Core startup
    private const int NormalConnectTimeoutMs = 5_000;    // 5s for subsequent reconnects
    
    // Injected via DI — monitors the Core process for termination (Phase 5)
    private readonly Magen.Shared.SystemLayer.WmiProcessMonitor _wmiMonitor;

    public Worker(ILogger<Worker> logger, Magen.Shared.SystemLayer.WmiProcessMonitor wmiMonitor)
    {
        _logger = logger;
        _wmiMonitor = wmiMonitor;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("Magen Watchdog Service started.");

        // Start WMI monitoring for instantaneous crash detection (Phase 5)
        _wmiMonitor.Start();

        // Start Named Pipe Heartbeat (Client)
        while (!stoppingToken.IsCancellationRequested)
        {
            await MonitorHeartbeatAsync(stoppingToken);
            
            // If we escaped the monitor loop without cancellation, the heartbeat failed
            if (!stoppingToken.IsCancellationRequested)
            {
                _logger.LogWarning("Heartbeat lost. Restarting Core Service...");
                RestartCoreService();
                
                // Wait a bit before trying to reconnect to the new instance
                await Task.Delay(2000, stoppingToken);
            }
        }
    }

    private async Task MonitorHeartbeatAsync(CancellationToken stoppingToken)
    {
        try
        {
            using var pipeClient = new NamedPipeClientStream(".", PipeName, PipeDirection.In);
            
            _logger.LogInformation("Waiting for Core Service pipe...");
            int connectTimeout = _initialConnection ? InitialConnectTimeoutMs : NormalConnectTimeoutMs;
            await pipeClient.ConnectAsync(connectTimeout, stoppingToken);
            _initialConnection = false; // After first successful connect, use normal timeouts
            _logger.LogInformation("Connected to Core Service pipe.");

            using var reader = new System.IO.StreamReader(pipeClient);
            while (!stoppingToken.IsCancellationRequested && pipeClient.IsConnected)
            {
                // We use ReadLineAsync with a CancellationToken timeout to detect hangs
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                cts.CancelAfter(_heartbeatTimeout);

                try
                {
                    string? msg = await reader.ReadLineAsync(cts.Token);
                    if (msg == null) break; // Pipe closed
                    
                    _logger.LogTrace("Received Heartbeat.");
                }
                catch (OperationCanceledException)
                {
                    if (!stoppingToken.IsCancellationRequested)
                    {
                        // The timeout triggered, meaning no heartbeat arrived in time
                        _logger.LogWarning("Heartbeat timeout exceeded.");
                        break; 
                    }
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning("Pipe connection error: {Message}", ex.Message);
        }
    }

    private void RestartCoreService()
    {
        try
        {
            using var controller = new System.ServiceProcess.ServiceController("MagenCore");
            
            if (controller.Status != System.ServiceProcess.ServiceControllerStatus.Stopped && 
                controller.Status != System.ServiceProcess.ServiceControllerStatus.StopPending)
            {
                _logger.LogInformation("Issuing Stop to MagenCore service...");
                controller.Stop();
            }

            _logger.LogInformation("Waiting for MagenCore to fully stop (high-stability mode)...");
            // Generous timeout because MagenCore might need to shut down cleanly to lift WFP
            controller.WaitForStatus(System.ServiceProcess.ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));

            _logger.LogInformation("Starting MagenCore service...");
            controller.Start();
            controller.WaitForStatus(System.ServiceProcess.ServiceControllerStatus.Running, TimeSpan.FromSeconds(15));
            
            _logger.LogInformation("Service restarted via SCM successfully.");
        }
        catch (System.ServiceProcess.TimeoutException)
        {
            _logger.LogError("Timeout while waiting for MagenCore to transition states.");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to restart Core service.");
        }
    }
}
