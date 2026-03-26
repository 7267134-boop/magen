namespace Magen.CoreService;

using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Magen.Traffic.Wfp;
using Magen.Traffic;
using Magen.Traffic.Proxy;
using Magen.CoreService.SystemLayer;
using Magen.Shared.SystemLayer;
using Magen.Shared.Traffic;

public class Worker : BackgroundService
{
    private readonly ILogger<Worker> _logger;
    private readonly ITrafficManager _trafficManager;
    private readonly SecurityDescriptorHelper _securityHelper;
    private readonly HeartbeatEmitter _heartbeatEmitter;
    private readonly WmiProcessMonitor _wmiProcessMonitor;
    private readonly IpcCommandListener _ipcCommandListener;
    private readonly ProcessAnalyzer _processAnalyzer;

    public Worker(
        ILogger<Worker> logger, 
        ITrafficManager trafficManager,
        SecurityDescriptorHelper securityHelper,
        HeartbeatEmitter heartbeatEmitter,
        WmiProcessMonitor wmiProcessMonitor,
        IpcCommandListener ipcCommandListener,
        ProcessAnalyzer processAnalyzer)
    {
        _logger = logger;
        _trafficManager = trafficManager;
        _securityHelper = securityHelper;
        _heartbeatEmitter = heartbeatEmitter;
        _wmiProcessMonitor = wmiProcessMonitor;
        _ipcCommandListener = ipcCommandListener;
        _processAnalyzer = processAnalyzer;
    }

    protected override Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("Magen Core Service starting.");
        
        try
        {
            // Phase 5: Harden BOTH Service SDDL entries early
            // Only works if the service is actually installed and running as a service, not in debug/console mode.
            if (!Environment.UserInteractive)
            {
                _securityHelper.HardenServiceSecurity("MagenCore");
                _securityHelper.HardenServiceSecurity("MagenWatchdog");
            }

            // Phase 5: Start IPC Heartbeat to Watchdog
            _heartbeatEmitter.Start();
            
            // Phase 5: Start WMI Monitor to watch the Watchdog
            _wmiProcessMonitor.Start();

            // Phase 6: Start IPC Command Listener (external commands, uninstall)
            _ipcCommandListener.Start(stoppingToken);

            // Phase 1, 2, 3, 7: Start all Traffic Interception
            _trafficManager.Start();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to initialize Magen Core Service.");
            throw;
        }

        // Keep running until cancellation requested
        var tcs = new TaskCompletionSource<bool>();
        stoppingToken.Register(() => tcs.SetResult(true));
        
        return tcs.Task;
    }

    /// <summary>
    /// Performs orderly shutdown of all subsystems.
    ///
    /// NOTE: All Stop()/Dispose() calls are synchronous because the underlying
    /// components (WinDivert, WFP, Named Pipes, WMI) expose only synchronous
    /// shutdown APIs. If any call blocks beyond the host's StopAsync timeout
    /// (default 5 seconds for BackgroundService), the host may force-terminate
    /// the process. This is acceptable because the WFP fail-closed architecture
    /// ensures safety even on abrupt termination.
    /// </summary>
    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        _logger.LogInformation("Magen Core Service stopping.");
        
        // Phase 5+6 cleanup
        _ipcCommandListener.Dispose();
        _wmiProcessMonitor.Stop();
        _heartbeatEmitter.Dispose();
        _processAnalyzer.Dispose();

        // Stop all traffic interception cleanly
        _trafficManager.Stop();
        
        await base.StopAsync(cancellationToken);
    }
}
