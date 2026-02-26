namespace Magen.CoreService.SystemLayer;

using System;
using System.Diagnostics;
using System.Management;
using Microsoft.Extensions.Logging;

/// <summary>
/// Subscribes to WMI Win32_ProcessStopTrace events to instantly detect if the Watchdog is killed.
/// This acts as the second layer of the Dual-Service architecture.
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

    public void Start()
    {
        try
        {
            // Note: WMI tracing requires Administrative privileges
            string query = $"SELECT * FROM Win32_ProcessStopTrace WHERE ProcessName = '{_targetProcessName}'";
            _watcher = new ManagementEventWatcher(new WqlEventQuery(query));
            _watcher.EventArrived += OnProcessStopped;
            _watcher.Start();
            
            _logger.LogInformation($"Started WMI monitoring for termination of {_targetProcessName}");
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, $"Failed to start WMI Process Monitor for {_targetProcessName}");
        }
    }

    private void OnProcessStopped(object sender, EventArrivedEventArgs e)
    {
        try
        {
            uint processId = (uint)e.NewEvent.Properties["ProcessID"].Value;
            _logger.LogWarning($"CRITICAL: Monitored process '{_targetProcessName}' (PID {processId}) was terminated! Restarting it immediately.");
            
            RestartTargetService();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error handling WMI process stop event.");
        }
    }

    private void RestartTargetService()
    {
        try
        {
            // Start via Windows Service Control Manager (SCM)
            var startInfo = new ProcessStartInfo
            {
                FileName = "sc.exe",
                Arguments = $"start {_serviceToRestart}",
                CreateNoWindow = true,
                UseShellExecute = false
            };
            Process.Start(startInfo);
            _logger.LogInformation($"Service start command issued for {_serviceToRestart}.");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, $"Failed to restart {_serviceToRestart} service.");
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
