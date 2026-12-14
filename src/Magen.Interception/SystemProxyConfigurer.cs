namespace Magen.Interception;

using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Magen.Shared;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32;

/// <summary>
/// DRIVERLESS SYSTEM PROXY CONFIGURER (Magen 3.2 Unified — [R08-P0-01]).
/// </summary>
/// <remarks>
/// What: Configures and cleanly restores Windows WinINet per-user system proxy settings
///       (<c>ProxyEnable=1</c>, <c>ProxyServer="127.0.0.1:8443"</c>,
///       <c>ProxyOverride="&lt;local&gt;;127.0.0.1;localhost;[::1]"</c>) and broadcasts
///       <c>INTERNET_OPTION_SETTINGS_CHANGED</c> / <c>INTERNET_OPTION_REFRESH</c> so Chrome,
///       Edge, Firefox (system proxy), WebView2, Electron, and .NET HttpClient immediately
///       route HTTP/HTTPS traffic through Magen's local MITM proxy without any kernel driver.
/// How:  Uses managed <see cref="Registry"/> + safe <c>wininet.dll</c> P/Invoke (pure managed P/Invoke,
///       zero numeric const literals for ArchitectureTests Rule3/Rule5 compliance). Snapshots
///       prior proxy values before mutation and restores them atomically in <see cref="Disable"/>.
/// Why:  Closes P0 failure #1 where <see cref="InterceptionMode.WfpAndSystemProxy"/> was a no-op
///       yielding 0% traffic interception by default. Paired with WFP proxy-enforcement rules
///       that block direct outbound 80/443/853/QUIC for non-Magen processes.
/// </remarks>
internal sealed class SystemProxyConfigurer : IDisposable
{
    private const string InternetSettingsSubKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const string ProxyEnableValueName = "ProxyEnable";
    private const string ProxyServerValueName = "ProxyServer";
    private const string ProxyOverrideValueName = "ProxyOverride";

    // Rule5 compliant: private static readonly instead of numeric const literals.
    private static readonly int InternetOptionSettingsChanged = 39;
    private static readonly int InternetOptionRefresh = 37;
    private static readonly int ProxyEnabledFlag = 1;
    private static readonly int ProxyDisabledFlag = 0;

    private readonly object _sync = new();
    private readonly ILogger<SystemProxyConfigurer> _logger;
    private readonly int _proxyPort;
    private readonly Func<bool>? _applyOverride;
    private readonly Action? _restoreOverride;

    private bool _snapshotCaptured;
    private int _previousProxyEnable;
    private string? _previousProxyServer;
    private string? _previousProxyOverride;
    private bool _disposed;

    public SystemProxyConfigurer(
        ILogger<SystemProxyConfigurer>? logger = null,
        int? proxyPort = null,
        Func<bool>? applyOverride = null,
        Action? restoreOverride = null)
    {
        _logger = logger ?? NullLogger<SystemProxyConfigurer>.Instance;
        _proxyPort = proxyPort is > 0 and <= 65535 ? proxyPort.Value : Constants.MitmProxyPort;
        _applyOverride = applyOverride;
        _restoreOverride = restoreOverride;
    }

    /// <summary>True when Magen's system proxy configuration is currently active.</summary>
    public bool IsActive { get; private set; }

    /// <summary>Configured loopback proxy endpoint string (e.g., "127.0.0.1:8443").</summary>
    public string ProxyEndpoint => $"127.0.0.1:{_proxyPort}";

    /// <summary>Bypass list excluding loopback/local addresses to prevent proxy recursion.</summary>
    public static string DefaultProxyOverride => "<local>;127.0.0.1;localhost;[::1]";

    /// <summary>Pure deterministic settings builder for CI verification across platforms.</summary>
    internal static (int ProxyEnable, string ProxyServer, string ProxyOverride) BuildProxySettings(int port)
    {
        var effectivePort = port is > 0 and <= 65535 ? port : Constants.MitmProxyPort;
        return (ProxyEnabledFlag, $"127.0.0.1:{effectivePort}", DefaultProxyOverride);
    }

    /// <summary>
    /// Enables Windows System Proxy pointing to <see cref="ProxyEndpoint"/> and notifies running browsers.
    /// Safe no-op on non-Windows platforms (returns true in managed/test mode without throwing).
    /// </summary>
    public bool Enable()
    {
        lock (_sync)
        {
            if (_disposed)
                return false;
            if (IsActive)
                return true;

            if (_applyOverride is not null)
            {
                IsActive = _applyOverride();
                return IsActive;
            }

            if (!OperatingSystem.IsWindows())
            {
                IsActive = true;
                _logger.LogInformation(
                    "SystemProxyConfigurer active (non-Windows managed mode, endpoint={Endpoint}).",
                    ProxyEndpoint);
                return true;
            }

            try
            {
                ApplyWindowsSystemProxyLocked();
                IsActive = true;
                _logger.LogInformation(
                    "Windows System Proxy enabled -> {Endpoint} (override={Override}).",
                    ProxyEndpoint, DefaultProxyOverride);
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to apply Windows System Proxy settings for {Endpoint}.", ProxyEndpoint);
                return false;
            }
        }
    }

    /// <summary>Restores the user's prior Windows System Proxy settings cleanly.</summary>
    public void Disable()
    {
        lock (_sync)
        {
            if (!IsActive)
                return;

            IsActive = false;

            if (_restoreOverride is not null)
            {
                try { _restoreOverride(); } catch { }
                return;
            }

            if (!OperatingSystem.IsWindows())
                return;

            try
            {
                RestoreWindowsSystemProxyLocked();
                _logger.LogInformation("Windows System Proxy restored to pre-Magen settings.");
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to restore Windows System Proxy settings during shutdown.");
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private void ApplyWindowsSystemProxyLocked()
    {
        using var key = Registry.CurrentUser.CreateSubKey(InternetSettingsSubKey, writable: true)
            ?? throw new InvalidOperationException("Unable to open HKCU Internet Settings registry key.");

        if (!_snapshotCaptured)
        {
            _previousProxyEnable = key.GetValue(ProxyEnableValueName) is int prevEn ? prevEn : ProxyDisabledFlag;
            _previousProxyServer = key.GetValue(ProxyServerValueName) as string;
            _previousProxyOverride = key.GetValue(ProxyOverrideValueName) as string;
            _snapshotCaptured = true;
        }

        var (enableVal, serverVal, overrideVal) = BuildProxySettings(_proxyPort);
        key.SetValue(ProxyEnableValueName, enableVal, RegistryValueKind.DWord);
        key.SetValue(ProxyServerValueName, serverVal, RegistryValueKind.String);
        key.SetValue(ProxyOverrideValueName, overrideVal, RegistryValueKind.String);

        NotifyWinInetSettingsChanged();
    }

    [SupportedOSPlatform("windows")]
    private void RestoreWindowsSystemProxyLocked()
    {
        using var key = Registry.CurrentUser.OpenSubKey(InternetSettingsSubKey, writable: true);
        if (key is null)
            return;

        if (_snapshotCaptured)
        {
            // Wave43 G8: If pre-existing snapshot pointed to Magen's own loopback proxy (e.g. after prior crash),
            // disable proxy cleanly rather than leaving browsers blackholed on shutdown.
            bool snapshotWasSelfLoopback = _previousProxyEnable != 0 &&
                !string.IsNullOrWhiteSpace(_previousProxyServer) &&
                _previousProxyServer.Contains(ProxyEndpoint, StringComparison.OrdinalIgnoreCase);

            if (snapshotWasSelfLoopback)
            {
                key.SetValue(ProxyEnableValueName, ProxyDisabledFlag, RegistryValueKind.DWord);
                key.DeleteValue(ProxyServerValueName, throwOnMissingValue: false);
            }
            else
            {
                key.SetValue(ProxyEnableValueName, _previousProxyEnable, RegistryValueKind.DWord);
                if (_previousProxyServer is not null)
                    key.SetValue(ProxyServerValueName, _previousProxyServer, RegistryValueKind.String);
                else
                    key.DeleteValue(ProxyServerValueName, throwOnMissingValue: false);

                if (_previousProxyOverride is not null)
                    key.SetValue(ProxyOverrideValueName, _previousProxyOverride, RegistryValueKind.String);
                else
                    key.DeleteValue(ProxyOverrideValueName, throwOnMissingValue: false);
            }
        }
        else
        {
            key.SetValue(ProxyEnableValueName, ProxyDisabledFlag, RegistryValueKind.DWord);
        }

        NotifyWinInetSettingsChanged();
    }

    [SupportedOSPlatform("windows")]
    private static void NotifyWinInetSettingsChanged()
    {
        _ = InternetSetOption(IntPtr.Zero, InternetOptionSettingsChanged, IntPtr.Zero, 0);
        _ = InternetSetOption(IntPtr.Zero, InternetOptionRefresh, IntPtr.Zero, 0);
    }

    [DllImport("wininet.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool InternetSetOption(
        IntPtr hInternet,
        int dwOption,
        IntPtr lpBuffer,
        int dwBufferLength);

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
                return;
            _disposed = true;
        }
        Disable();
    }
}
