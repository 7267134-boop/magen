namespace Magen.WatchdogService;

using System;
using System.Diagnostics;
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
            await pipeClient.ConnectAsync(5000, stoppingToken);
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
            // First ensure it's fully killed
            var processes = Process.GetProcessesByName("MagenCore");
            foreach (var p in processes)
            {
                using (p) { p.Kill(); }
            }

            // Start via Windows Service Control Manager (SCM)
            var startInfo = new ProcessStartInfo
            {
                FileName = "sc.exe",
                Arguments = "start MagenCore",
                CreateNoWindow = true,
                UseShellExecute = false
            };
            using var proc = Process.Start(startInfo);
            _logger.LogInformation("Service start command issued.");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to restart Core service.");
        }
    }
}
