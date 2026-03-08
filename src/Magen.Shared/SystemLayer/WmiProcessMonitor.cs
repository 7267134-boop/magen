namespace Magen.Shared.SystemLayer;

using System;
using System.Diagnostics;
using System.Management;
using Microsoft.Extensions.Logging;

/// <summary>
/// Subscribes to WMI Win32_ProcessStopTrace events to instantly detect process termination.
/// Used by both CoreService (watching Watchdog) and WatchdogService (watching Core)
/// as the second layer of the Dual-Service survivability architecture.
/// 
/// Purpose: Provides an immediate, kernel-assisted notification when the partner 
/// process is maliciously or accidentally terminated, triggering an instant restart.
/// 
/// Dependencies:
///   - System.Management (WMI)
/// 
/// Side Effects:
///   - Registers a WMI Event Watcher query.
///   - Executes `sc.exe start` to natively restart the fallen companion service.
/// </summary>
public class WmiProcessMonitor : IDisposable
{
    private readonly ILogger<WmiProcessMonitor> _logger;
    private ManagementEventWatcher? _watcher;
    private readonly string _targetProcessName;
    private readonly string _serviceToRestart;

    public WmiProcessMonitor(ILogger<WmiProcessMonitor> logger, string targetProcessName, string serviceToRestart)
    {
        _logger = logger;
        _targetProcessName = targetProcessName;
        _serviceToRestart = serviceToRestart;
    }

    /// <summary>
    /// Compiles the WQL query and starts listening for WMI events asynchronously.
    /// 
    /// Side Effects: Binds an event handler to WMI.
    /// Errors/Exceptions: Catches and logs WMI initialization errors (e.g., missing permissions).
    /// </summary>
    public void Start()
    {
        try
        {
            // WMI tracing requires Administrative privileges (SYSTEM account in production)
            // Escape single quotes to prevent WQL injection (defense-in-depth,
            // even though constructor values are currently hardcoded).
            string safeProcessName = _targetProcessName.Replace("'", "''");
            string query = $"SELECT * FROM Win32_ProcessStopTrace WHERE ProcessName = '{safeProcessName}'";
            _watcher = new ManagementEventWatcher(new WqlEventQuery(query));
            _watcher.EventArrived += OnProcessStopped;
            _watcher.Start();
            
            _logger.LogInformation("Started WMI monitoring for termination of {ProcessName}", _targetProcessName);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to start WMI Process Monitor for {ProcessName}", _targetProcessName);
        }
    }

    /// <summary>
    /// Event handler triggered when the target process exits.
    /// 
    /// Inputs:
    ///   - sender: The ManagementEventWatcher.
    ///   - e: The WMI event arguments containing the dropped PID.
    /// Side Effects: Invokes the RestartTargetService routine.
    /// </summary>
    private void OnProcessStopped(object sender, EventArrivedEventArgs e)
    {
        try
        {
            uint processId = (uint)e.NewEvent.Properties["ProcessID"].Value;
            _logger.LogWarning("CRITICAL: Monitored process '{ProcessName}' (PID {Pid}) was terminated! Restarting immediately.",
                _targetProcessName, processId);
            
            RestartTargetService();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error handling WMI process stop event.");
        }
    }

    /// <summary>
    /// Issues a shell command to restart the monitored service.
    /// 
    /// Side Effects: Spawns `sc.exe` as a child process.
    /// </summary>
    private void RestartTargetService()
    {
        try
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = @"C:\Windows\System32\sc.exe", // Absolute path prevents PATH hijacking
                Arguments = $"start {_serviceToRestart}",
                CreateNoWindow = true,
                UseShellExecute = false
            };
            Process.Start(startInfo);
            _logger.LogInformation("Service start command issued for {Service}.", _serviceToRestart);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to restart {Service} service.", _serviceToRestart);
        }
    }

    public void Stop()
    {
        if (_watcher != null)
        {
            _watcher.Stop();
            _watcher.EventArrived -= OnProcessStopped;
            _watcher.Dispose();
            _watcher = null;
        }
    }

    public void Dispose()
    {
        Stop();
    }
}
