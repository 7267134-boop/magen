namespace Magen.CoreService;

using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Magen.CoreService.Wfp;
using Magen.CoreService.Network;
using Magen.CoreService.Proxy;
using Magen.CoreService.SystemLayer;
using Magen.Shared.SystemLayer;

public class Worker : BackgroundService
{
    private readonly ILogger<Worker> _logger;
    private readonly WfpManager _wfpManager;
    private readonly WinDivertManager _winDivertManager;
    private readonly ProxyManager _proxyManager;
    private readonly DnsProxyManager _dnsProxyManager;
    private readonly SecurityDescriptorHelper _securityHelper;
    private readonly HeartbeatEmitter _heartbeatEmitter;
    private readonly WmiProcessMonitor _wmiProcessMonitor;
    private readonly IpcCommandListener _ipcCommandListener;
    private readonly ProcessCorrelationTable _correlationTable;
    private readonly ProcessAnalyzer _processAnalyzer;

    public Worker(
        ILogger<Worker> logger, 
        WfpManager wfpManager, 
        WinDivertManager winDivertManager, 
        ProxyManager proxyManager,
        DnsProxyManager dnsProxyManager,
        SecurityDescriptorHelper securityHelper,
        HeartbeatEmitter heartbeatEmitter,
        WmiProcessMonitor wmiProcessMonitor,
        IpcCommandListener ipcCommandListener,
        ProcessCorrelationTable correlationTable,
        ProcessAnalyzer processAnalyzer)
    {
        _logger = logger;
        _wfpManager = wfpManager;
        _winDivertManager = winDivertManager;
        _proxyManager = proxyManager;
        _dnsProxyManager = dnsProxyManager;
        _securityHelper = securityHelper;
        _heartbeatEmitter = heartbeatEmitter;
        _wmiProcessMonitor = wmiProcessMonitor;
        _ipcCommandListener = ipcCommandListener;
        _correlationTable = correlationTable;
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

            // Phase 1: Fail-Closed WFP logic
            _wfpManager.Initialize();
            
            // Start Local MITM Proxy (Phase 3)
            _proxyManager.Start();
            
            // Start Local DNS Proxy (Phase 7)
            _dnsProxyManager.Start();
            
            // Start packet interception and correlation (Phase 2 & routing)
            _winDivertManager.Start();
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

        // Stop packet interception cleanly (also disposes child interceptors)
        _winDivertManager.Stop();
        
        // Stop the proxies
        _proxyManager.Stop();
        _dnsProxyManager.Stop();

        // Dispose correlation table and process analyzer timers
        _correlationTable.Dispose();
        _processAnalyzer.Dispose();
        
        // Let the dynamic session close cleanly, dropping permit filters
        _wfpManager.Dispose();
        
        await base.StopAsync(cancellationToken);
    }
}
