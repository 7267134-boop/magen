namespace Magen.Traffic;

using System;
using Magen.Shared.Traffic;
using Magen.Traffic.Proxy;
using Magen.Traffic.Wfp;
using Microsoft.Extensions.Logging;

internal sealed class TrafficManager : ITrafficManager, IDisposable
{
    private readonly ILogger<TrafficManager> _logger;
    private readonly WfpManager _wfpManager;
    private readonly WinDivertManager _winDivertManager;
    private readonly ProxyManager _proxyManager;
    private readonly DnsProxyManager _dnsProxyManager;
    private readonly ProcessCorrelationTable _correlationTable;

    public TrafficManager(
        ILogger<TrafficManager> logger,
        WfpManager wfpManager,
        WinDivertManager winDivertManager,
        ProxyManager proxyManager,
        DnsProxyManager dnsProxyManager,
        ProcessCorrelationTable correlationTable)
    {
        _logger = logger;
        _wfpManager = wfpManager;
        _winDivertManager = winDivertManager;
        _proxyManager = proxyManager;
        _dnsProxyManager = dnsProxyManager;
        _correlationTable = correlationTable;
    }

    public void Start()
    {
        _logger.LogInformation("Starting all traffic interception systems...");
        
        // Proxy handlers must start first to be ready to accept traffic
        _dnsProxyManager.Start();
        _proxyManager.Start();
        
        // Intercept native networking
        _winDivertManager.Start();
        
        // Finally, lock down the system (Fail-Closed firewall)
        _wfpManager.Initialize();
    }

    public void Stop()
    {
        _logger.LogInformation("Stopping traffic interception systems in reverse order...");
        
        // Lift firewall blocks first so existing connections drop safely
        _wfpManager.Dispose();
        
        _winDivertManager.Stop();
        _proxyManager.Stop();
        _dnsProxyManager.Stop();
        
        _correlationTable.Dispose();
    }

    public void CleanupPersistentFilters()
    {
        _wfpManager.CleanupPersistentFilters();
    }

    public void Dispose()
    {
        Stop();
    }
}
