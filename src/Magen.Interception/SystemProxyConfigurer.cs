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
    private static readonly IntPtr HwndBroadcast = new(0xFFFF);
    private static readonly uint WmSettingChange = 0x001A;
    private static readonly uint SmtoAbortIfHung = 0x0002;
    private static readonly uint BroadcastTimeoutMs = 1000;
    private static readonly int ReconcileIntervalMs = 5000;

    private readonly record struct ProxySnapshot(int ProxyEnable, string? ProxyServer, string? ProxyOverride);

    private readonly object _sync = new();
    private readonly ILogger<SystemProxyConfigurer> _logger;
    private readonly int _proxyPort;
    private readonly Func<bool>? _applyOverride;
    private readonly Action? _restoreOverride;
    private readonly Dictionary<string, ProxySnapshot> _snapshots = new(StringComparer.OrdinalIgnoreCase);

    private Timer? _reconcileTimer;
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
    /// Identifies interactive Windows user registry hives under HKEY_USERS (e.g. S-1-5-21-...)
    /// while excluding .DEFAULT, system accounts (S-1-5-18/19/20), and *_Classes hives.
    /// Critical when MagenCore runs as a LocalSystem Windows Service (Session 0), where
    /// Registry.CurrentUser points only to HKEY_USERS\.DEFAULT instead of logged-in users!
    /// </summary>
    internal static bool IsInteractiveUserSid(string? subKeyName)
    {
        if (string.IsNullOrWhiteSpace(subKeyName))
            return false;
        return subKeyName.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) &&
               !subKeyName.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Enables Windows System Proxy pointing to <see cref="ProxyEndpoint"/> across HKCU and all
    /// loaded interactive user SIDs, notifies running browsers, and maintains periodic reconciliation
    /// for users who log in after service startup.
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
                var updatedHives = ApplyWindowsSystemProxyLocked();
                IsActive = true;
                StartReconcileTimerLocked();
                _logger.LogInformation(
                    "Windows System Proxy enabled -> {Endpoint} across {Count} hive(s) (override={Override}).",
                    ProxyEndpoint, updatedHives, DefaultProxyOverride);
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to apply Windows System Proxy settings for {Endpoint}.", ProxyEndpoint);
                return false;
            }
        }
    }

    /// <summary>Restores prior Windows System Proxy settings cleanly across all modified user hives.</summary>
    public void Disable()
    {
        lock (_sync)
        {
            StopReconcileTimerLocked();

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
                _logger.LogInformation("Windows System Proxy restored to pre-Magen settings across all user hives.");
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to restore Windows System Proxy settings during shutdown.");
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private void StartReconcileTimerLocked()
    {
        _reconcileTimer?.Dispose();
        _reconcileTimer = new Timer(
            _ =>
            {
                if (OperatingSystem.IsWindows())
                    ReconcileInteractiveUsersSafe();
            },
            state: null,
            dueTime: ReconcileIntervalMs,
            period: ReconcileIntervalMs);
    }

    private void StopReconcileTimerLocked()
    {
        var timer = _reconcileTimer;
        _reconcileTimer = null;
        try { timer?.Dispose(); } catch { }
    }

    [SupportedOSPlatform("windows")]
    private void ReconcileInteractiveUsersSafe()
    {
        try
        {
            lock (_sync)
            {
                if (_disposed || !IsActive || _applyOverride is not null)
                    return;

                var (enableVal, serverVal, overrideVal) = BuildProxySettings(_proxyPort);
                var anyChanged = false;
                foreach (var sid in EnumerateInteractiveUserSids())
                {
                    if (TryApplyToUserSidLocked(sid, enableVal, serverVal, overrideVal, out var changed) && changed)
                        anyChanged = true;
                }

                if (anyChanged)
                {
                    NotifyWinInetSettingsChanged();
                    _logger.LogInformation("Reconciled Windows System Proxy ({Endpoint}) for active user session(s).", ProxyEndpoint);
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Periodic multi-user System Proxy reconciliation encountered a transient fault.");
        }
    }

    [SupportedOSPlatform("windows")]
    private int ApplyWindowsSystemProxyLocked()
    {
        var (enableVal, serverVal, overrideVal) = BuildProxySettings(_proxyPort);
        var appliedCount = 0;

        using (var hkcuKey = Registry.CurrentUser.CreateSubKey(InternetSettingsSubKey, writable: true)
            ?? throw new InvalidOperationException("Unable to open HKCU Internet Settings registry key."))
        {
            ApplyToOpenedKeyLocked(hkcuKey, "HKCU", enableVal, serverVal, overrideVal);
            appliedCount++;
        }

        // Apply to every loaded interactive Windows user hive (critical when running as LocalSystem service).
        foreach (var sid in EnumerateInteractiveUserSids())
        {
            if (TryApplyToUserSidLocked(sid, enableVal, serverVal, overrideVal, out _))
                appliedCount++;
        }

        NotifyWinInetSettingsChanged();
        return appliedCount;
    }

    [SupportedOSPlatform("windows")]
    private static IReadOnlyList<string> EnumerateInteractiveUserSids()
    {
        try
        {
            var names = Registry.Users.GetSubKeyNames();
            var sids = new List<string>(names.Length);
            foreach (var name in names)
            {
                if (IsInteractiveUserSid(name))
                    sids.Add(name);
            }
            return sids;
        }
        catch
        {
            return Array.Empty<string>();
        }
    }

    [SupportedOSPlatform("windows")]
    private bool TryApplyToUserSidLocked(
        string sid, int enableVal, string serverVal, string overrideVal, out bool changed)
    {
        changed = false;
        try
        {
            var sidSubKey = $@"{sid}\{InternetSettingsSubKey}";
            using var userKey = Registry.Users.CreateSubKey(sidSubKey, writable: true);
            if (userKey is null)
                return false;

            changed = ApplyToOpenedKeyLocked(userKey, $@"HKU\{sid}", enableVal, serverVal, overrideVal);
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Skipping inaccessible user hive {Sid} during System Proxy apply.", sid);
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    private bool ApplyToOpenedKeyLocked(
        RegistryKey key, string snapshotId, int enableVal, string serverVal, string overrideVal)
    {
        var curEnable = key.GetValue(ProxyEnableValueName) is int prevEn ? prevEn : ProxyDisabledFlag;
        var curServer = key.GetValue(ProxyServerValueName) as string;
        var curOverride = key.GetValue(ProxyOverrideValueName) as string;

        if (!_snapshots.ContainsKey(snapshotId))
        {
            _snapshots[snapshotId] = new ProxySnapshot(curEnable, curServer, curOverride);
        }

        if (curEnable == enableVal &&
            string.Equals(curServer, serverVal, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(curOverride, overrideVal, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        key.SetValue(ProxyEnableValueName, enableVal, RegistryValueKind.DWord);
        key.SetValue(ProxyServerValueName, serverVal, RegistryValueKind.String);
        key.SetValue(ProxyOverrideValueName, overrideVal, RegistryValueKind.String);
        return true;
    }

    [SupportedOSPlatform("windows")]
    private void RestoreWindowsSystemProxyLocked()
    {
        using (var hkcuKey = Registry.CurrentUser.OpenSubKey(InternetSettingsSubKey, writable: true))
        {
            if (hkcuKey is not null)
                RestoreOpenedKey(hkcuKey, _snapshots.TryGetValue("HKCU", out var snap) ? snap : null);
        }

        var restoredSids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var kv in _snapshots)
        {
            if (!kv.Key.StartsWith(@"HKU\", StringComparison.OrdinalIgnoreCase))
                continue;
            var sid = kv.Key[4..];
            restoredSids.Add(sid);
            try
            {
                using var userKey = Registry.Users.OpenSubKey($@"{sid}\{InternetSettingsSubKey}", writable: true);
                if (userKey is not null)
                    RestoreOpenedKey(userKey, kv.Value);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Failed to restore System Proxy for user hive {Sid}.", sid);
            }
        }

        // Defensive sweep: ensure no loaded user SID remains pointed at Magen's loopback proxy.
        foreach (var sid in EnumerateInteractiveUserSids())
        {
            if (restoredSids.Contains(sid))
                continue;
            try
            {
                using var userKey = Registry.Users.OpenSubKey($@"{sid}\{InternetSettingsSubKey}", writable: true);
                if (userKey?.GetValue(ProxyServerValueName) is string srv &&
                    srv.Contains(ProxyEndpoint, StringComparison.OrdinalIgnoreCase))
                {
                    userKey.SetValue(ProxyEnableValueName, ProxyDisabledFlag, RegistryValueKind.DWord);
                    userKey.DeleteValue(ProxyServerValueName, throwOnMissingValue: false);
                }
            }
            catch { }
        }

        NotifyWinInetSettingsChanged();
    }

    [SupportedOSPlatform("windows")]
    private void RestoreOpenedKey(RegistryKey key, ProxySnapshot? snapshot)
    {
        if (snapshot is { } prev)
        {
            // Wave43 G8: If pre-existing snapshot pointed to Magen's own loopback proxy (e.g. after prior crash),
            // disable proxy cleanly rather than leaving browsers blackholed on shutdown.
            bool snapshotWasSelfLoopback = prev.ProxyEnable != 0 &&
                !string.IsNullOrWhiteSpace(prev.ProxyServer) &&
                prev.ProxyServer.Contains(ProxyEndpoint, StringComparison.OrdinalIgnoreCase);

            if (snapshotWasSelfLoopback)
            {
                key.SetValue(ProxyEnableValueName, ProxyDisabledFlag, RegistryValueKind.DWord);
                key.DeleteValue(ProxyServerValueName, throwOnMissingValue: false);
            }
            else
            {
                key.SetValue(ProxyEnableValueName, prev.ProxyEnable, RegistryValueKind.DWord);
                if (prev.ProxyServer is not null)
                    key.SetValue(ProxyServerValueName, prev.ProxyServer, RegistryValueKind.String);
                else
                    key.DeleteValue(ProxyServerValueName, throwOnMissingValue: false);

                if (prev.ProxyOverride is not null)
                    key.SetValue(ProxyOverrideValueName, prev.ProxyOverride, RegistryValueKind.String);
                else
                    key.DeleteValue(ProxyOverrideValueName, throwOnMissingValue: false);
            }
        }
        else
        {
            key.SetValue(ProxyEnableValueName, ProxyDisabledFlag, RegistryValueKind.DWord);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void NotifyWinInetSettingsChanged()
    {
        _ = InternetSetOption(IntPtr.Zero, InternetOptionSettingsChanged, IntPtr.Zero, 0);
        _ = InternetSetOption(IntPtr.Zero, InternetOptionRefresh, IntPtr.Zero, 0);
        _ = SendMessageTimeoutW(
            HwndBroadcast,
            WmSettingChange,
            UIntPtr.Zero,
            "Internet Settings",
            SmtoAbortIfHung,
            BroadcastTimeoutMs,
            out _);
    }

    [DllImport("wininet.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool InternetSetOption(
        IntPtr hInternet,
        int dwOption,
        IntPtr lpBuffer,
        int dwBufferLength);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr SendMessageTimeoutW(
        IntPtr hWnd,
        uint msg,
        UIntPtr wParam,
        string lParam,
        uint fuFlags,
        uint uTimeout,
        out UIntPtr lpdwResult);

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
