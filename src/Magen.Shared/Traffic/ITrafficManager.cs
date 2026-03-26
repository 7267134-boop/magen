namespace Magen.Shared.Traffic;

/// <summary>
/// Public interface for controlling the Network Traffic Interception module.
/// Provides a clean boundary so the Host service (CoreService) can start/stop 
/// traffic analysis without directly coupling to internal WFP, WinDivert, or Proxy implementations.
/// </summary>
public interface ITrafficManager
{
    /// <summary>
    /// Starts all traffic interception components (WFP, WinDivert, HTTP/DNS Proxies).
    /// </summary>
    void Start();

    /// <summary>
    /// Gracefully stops all traffic interception, releasing handles and restoring native routing.
    /// </summary>
    void Stop();

    /// <summary>
    /// Flushes persistent boot-time firewall filters.
    /// Used when the system receives an uninstall/cleanup command via IPC.
    /// </summary>
    void CleanupPersistentFilters();
}
