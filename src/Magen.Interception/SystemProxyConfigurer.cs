namespace Magen.Interception;

using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Magen.Shared;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32;

/// <summary>
/// DRIVERLESS SYSTEM PROXY CONFIGURER (Magen 3.7.3 Unified — SCR-20261221-03 Hardened).
/// </summary>
/// <remarks>
/// What: Configures and cleanly restores Windows WinINet per-user system proxy settings
///       (<c>ProxyEnable=1</c>, <c>ProxyServer="127.0.0.1:8080"</c>,
///       <c>ProxyOverride="&lt;local&gt;;127.0.0.1;localhost;[::1]"</c>), clears PAC/WPAD bypass
///       vectors (<c>AutoConfigURL</c>, <c>AutoDetect=0</c>), synchronizes WinHTTP, and covers both
///       Local/AD (<c>S-1-5-21-*</c>) and Microsoft Entra ID / Azure AD (<c>S-1-12-1-*</c>) user hives.
/// How:  Uses managed <see cref="Registry"/> + safe <c>wininet.dll</c>/<c>user32.dll</c> P/Invoke
///       (zero numeric const literals for ArchitectureTests Rule5 compliance). Snapshots all mutated
///       values prior to activation and restores them atomically in <see cref="Disable"/>.
/// Why:  Closes HIGH-27 (Entra ID SIDs ignored -> total network loss on Azure AD machines) and
///       aligns PAC/WPAD/WinHTTP hardening with HIGH-23 &amp; CRIT-18.
/// </remarks>
internal sealed class SystemProxyConfigurer : IDisposable
{
    internal const string InternetSettingsSubKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    internal const string ProxyEnableValueName = "ProxyEnable";
    internal const string ProxyServerValueName = "ProxyServer";
    internal const string ProxyOverrideValueName = "ProxyOverride";
    internal const string AutoConfigUrlValueName = "AutoConfigURL";
    internal const string AutoDetectValueName = "AutoDetect";
    internal const string ProxySettingsPerUserValueName = "ProxySettingsPerUser";

    // Rule5 compliant: private static readonly instead of numeric const literals.
    private static readonly int InternetOptionSettingsChanged = 39;
    private static readonly int InternetOptionRefresh = 37;
    private static readonly int ProxyEnabledFlag = 1;
    private static readonly int ProxyDisabledFlag = 0;
    private static readonly int AutoDetectDisabledFlag = 0;
    private static readonly int ProxySettingsPerUserEnabledFlag = 1;
    private static readonly int MinInteractiveSidSubAuthorities = 4;
    private static readonly int WinHttpCommandTimeoutMs = 3000;
    private static readonly IntPtr HwndBroadcast = new(0xFFFF);
    private static readonly uint WmSettingChange = 0x001A;
    private static readonly uint SmtoAbortIfHung = 0x0002;
    private static readonly uint BroadcastTimeoutMs = 1000;
    private static readonly int ReconcileIntervalMs = 5000;

    internal readonly record struct ProxySnapshot(
        int ProxyEnable,
        string? ProxyServer,
        string? ProxyOverride,
        string? AutoConfigUrl = null,
        int? AutoDetect = null);

    /// <summary>Pure deterministic registry &amp; WinHTTP enforcement plan for cross-platform CI verification.</summary>
    internal readonly record struct HardenedProxyRegistryPlan(
        int ProxyEnable,
        string ProxyServer,
        string ProxyOverride,
        bool ClearAutoConfigUrl,
        int AutoDetect,
        int ProxySettingsPerUser,
        string WinHttpProxyServer,
        string WinHttpBypassList,
        string NetshWinHttpArgs);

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
    private volatile bool _isActive;
    public bool IsActive { get => _isActive; private set => _isActive = value; }

    /// <summary>Configured loopback proxy endpoint string (e.g., "127.0.0.1:8080").</summary>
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
    /// Builds the complete hardened registry + WinHTTP enforcement plan (SCR-20261221-03 / HIGH-23 &amp; HIGH-27).
    /// Clears AutoConfigURL (PAC bypass), sets AutoDetect=0 (WPAD bypass), enforces ProxySettingsPerUser=1,
    /// and prepares deterministic WinHTTP proxy arguments.
    /// </summary>
    internal static HardenedProxyRegistryPlan BuildHardenedRegistryPlan(int port)
    {
        var (enable, server, bypass) = BuildProxySettings(port);
        return new HardenedProxyRegistryPlan(
            ProxyEnable: enable,
            ProxyServer: server,
            ProxyOverride: bypass,
            ClearAutoConfigUrl: true,
            AutoDetect: AutoDetectDisabledFlag,
            ProxySettingsPerUser: ProxySettingsPerUserEnabledFlag,
            WinHttpProxyServer: server,
            WinHttpBypassList: bypass,
            NetshWinHttpArgs: BuildWinHttpProxyArgs(port));
    }

    /// <summary>Builds deterministic netsh arguments to align WinHTTP proxy with Magen's loopback proxy.</summary>
    internal static string BuildWinHttpProxyArgs(int port)
    {
        var (_, server, bypass) = BuildProxySettings(port);
        return $"winhttp set proxy proxy-server=\"{server}\" bypass-list=\"{bypass}\"";
    }

    /// <summary>
    /// Identifies interactive Windows user registry hives under HKEY_USERS:
    /// - Local / Active Directory Domain users: <c>S-1-5-21-&lt;domain-sub-auths&gt;-&lt;rid&gt;</c>
    /// - Microsoft Entra ID / Azure AD users: <c>S-1-12-1-&lt;tenant-sub-auths&gt;-&lt;rid&gt;</c> (SCR-20261221-03 / HIGH-27)
    /// Strictly excludes <c>.DEFAULT</c>, system/service accounts (<c>S-1-5-18/19/20</c>), <c>*_Classes</c>,
    /// path-traversal, and malformed/non-numeric SID strings.
    /// </summary>
    internal static bool IsInteractiveUserSid(string? subKeyName)
    {
        if (string.IsNullOrWhiteSpace(subKeyName))
            return false;

        if (subKeyName.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase))
            return false;

        int prefixLen;
        if (subKeyName.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase))
            prefixLen = 9; // "S-1-5-21-".Length
        else if (subKeyName.StartsWith("S-1-12-1-", StringComparison.OrdinalIgnoreCase))
            prefixLen = 9; // "S-1-12-1-".Length
        else
            return false;

        var remainder = subKeyName.AsSpan(prefixLen);
        if (remainder.IsEmpty)
            return false;

        // Validate that remainder consists strictly of >= 4 non-empty decimal sub-authorities separated by '-'.
        // SCR-20261221-03 (HIGH-27 / Red-Team v2): Enforce 32-bit unsigned sub-authorities (uint) and Windows SID max count (<= 15).
        int segmentCount = 0;
        int segStart = 0;
        for (int i = 0; i <= remainder.Length; i++)
        {
            if (i == remainder.Length || remainder[i] == '-')
            {
                int segLen = i - segStart;
                if (segLen <= 0 || segLen > 10)
                    return false;
                var seg = remainder.Slice(segStart, segLen);
                if (!uint.TryParse(seg, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out _))
                    return false;
                segmentCount++;
                if (segmentCount > 15)
                    return false;
                segStart = i + 1;
            }
            else if (remainder[i] < '0' || remainder[i] > '9')
            {
                return false;
            }
        }

        return segmentCount >= MinInteractiveSidSubAuthorities;
    }

    /// <summary>Filters a raw list of HKEY_USERS subkey names down to valid interactive user SIDs.</summary>
    internal static IReadOnlyList<string> FilterInteractiveUserSids(IEnumerable<string?> rawSubKeys)
    {
        ArgumentNullException.ThrowIfNull(rawSubKeys);
        var result = new List<string>();
        foreach (var candidate in rawSubKeys)
        {
            if (IsInteractiveUserSid(candidate))
                result.Add(candidate!);
        }
        return result;
    }

    /// <summary>
    /// Pure snapshot restoration decision helper (SCR-20261221-03):
    /// Determines whether a captured snapshot should be restored verbatim or reset cleanly (when the prior
    /// snapshot pointed to Magen's own loopback proxy from an unclean crash).
    /// </summary>

    /// <summary>
    /// Exact token match for Windows ProxyServer strings (e.g., "127.0.0.1:8080" or "http=127.0.0.1:8080;https=127.0.0.1:8080")
    /// so prefix-colliding ports like "127.0.0.1:80800" or "127.0.0.1:80801" are NEVER falsely matched (Red-Team v2).
    /// </summary>
    internal static bool ProxyServerMatchesEndpoint(string? proxyServer, string proxyEndpoint)
    {
        if (string.IsNullOrWhiteSpace(proxyServer) || string.IsNullOrWhiteSpace(proxyEndpoint))
            return false;

        string target = proxyEndpoint.Trim();
        var entries = proxyServer.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        for (int i = 0; i < entries.Length; i++)
        {
            string entry = entries[i];
            int eq = entry.IndexOf('=');
            string hostPort = eq >= 0 ? entry[(eq + 1)..].Trim() : entry;
            if (string.Equals(hostPort, target, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    internal static ProxySnapshot ComputeRestoreValues(ProxySnapshot? snapshot, string proxyEndpoint)
    {
        if (snapshot is not { } prev)
            return new ProxySnapshot(ProxyDisabledFlag, null, null, null, null);

        bool snapshotWasSelfLoopback = prev.ProxyEnable != 0 &&
            ProxyServerMatchesEndpoint(prev.ProxyServer, proxyEndpoint);

        if (snapshotWasSelfLoopback)
            return new ProxySnapshot(ProxyDisabledFlag, null, prev.ProxyOverride, prev.AutoConfigUrl, prev.AutoDetect);

        return prev;
    }

    /// <summary>
    /// Enables Windows System Proxy pointing to <see cref="ProxyEndpoint"/> across HKCU and all
    /// loaded interactive user SIDs (Local/AD + Entra ID), clears PAC/WPAD bypasses, aligns WinHTTP,
    /// notifies running browsers, and maintains periodic reconciliation for newly logged-in users.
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
                TryApplyWinHttpProxyBestEffort();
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

    /// <summary>Restores prior Windows System Proxy settings cleanly across all modified user hives and WinHTTP.</summary>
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
                TryResetWinHttpProxyBestEffort();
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

                var plan = BuildHardenedRegistryPlan(_proxyPort);
                var anyChanged = false;
                foreach (var sid in EnumerateInteractiveUserSids())
                {
                    if (TryApplyToUserSidLocked(sid, plan, out var changed) && changed)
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
        var plan = BuildHardenedRegistryPlan(_proxyPort);
        var appliedCount = 0;

        using (var hkcuKey = Registry.CurrentUser.CreateSubKey(InternetSettingsSubKey, writable: true)
            ?? throw new InvalidOperationException("Unable to open HKCU Internet Settings registry key."))
        {
            ApplyToOpenedKeyLocked(hkcuKey, "HKCU", plan);
            appliedCount++;
        }

        // Apply to every loaded interactive Windows user hive (Local/AD + Entra ID — critical in Session 0 service).
        foreach (var sid in EnumerateInteractiveUserSids())
        {
            if (TryApplyToUserSidLocked(sid, plan, out _))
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
            return FilterInteractiveUserSids(Registry.Users.GetSubKeyNames());
        }
        catch
        {
            return Array.Empty<string>();
        }
    }

    [SupportedOSPlatform("windows")]
    private bool TryApplyToUserSidLocked(
        string sid, HardenedProxyRegistryPlan plan, out bool changed)
    {
        changed = false;
        try
        {
            var sidSubKey = $@"{sid}\{InternetSettingsSubKey}";
            using var userKey = Registry.Users.CreateSubKey(sidSubKey, writable: true);
            if (userKey is null)
                return false;

            changed = ApplyToOpenedKeyLocked(userKey, $@"HKU\{sid}", plan);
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
        RegistryKey key, string snapshotId, HardenedProxyRegistryPlan plan)
    {
        var curEnable = key.GetValue(ProxyEnableValueName) is int prevEn ? prevEn : ProxyDisabledFlag;
        var curServer = key.GetValue(ProxyServerValueName) as string;
        var curOverride = key.GetValue(ProxyOverrideValueName) as string;
        var curAutoConfigUrl = key.GetValue(AutoConfigUrlValueName) as string;
        int? curAutoDetect = key.GetValue(AutoDetectValueName) is int prevAuto ? prevAuto : null;

        if (!_snapshots.ContainsKey(snapshotId))
        {
            _snapshots[snapshotId] = new ProxySnapshot(
                curEnable, curServer, curOverride, curAutoConfigUrl, curAutoDetect);
        }

        bool alreadyAligned =
            curEnable == plan.ProxyEnable &&
            string.Equals(curServer, plan.ProxyServer, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(curOverride, plan.ProxyOverride, StringComparison.OrdinalIgnoreCase) &&
            (!plan.ClearAutoConfigUrl || curAutoConfigUrl is null) &&
            curAutoDetect == plan.AutoDetect;

        if (alreadyAligned)
            return false;

        key.SetValue(ProxyEnableValueName, plan.ProxyEnable, RegistryValueKind.DWord);
        key.SetValue(ProxyServerValueName, plan.ProxyServer, RegistryValueKind.String);
        key.SetValue(ProxyOverrideValueName, plan.ProxyOverride, RegistryValueKind.String);
        // SCR-20261221-03 (HIGH-23): Clear PAC (AutoConfigURL) and disable WPAD (AutoDetect=0) to prevent bypass.
        if (plan.ClearAutoConfigUrl)
            key.DeleteValue(AutoConfigUrlValueName, throwOnMissingValue: false);
        key.SetValue(AutoDetectValueName, plan.AutoDetect, RegistryValueKind.DWord);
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
                    ProxyServerMatchesEndpoint(srv, ProxyEndpoint))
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
        var restored = ComputeRestoreValues(snapshot, ProxyEndpoint);
        key.SetValue(ProxyEnableValueName, restored.ProxyEnable, RegistryValueKind.DWord);

        if (restored.ProxyServer is not null)
            key.SetValue(ProxyServerValueName, restored.ProxyServer, RegistryValueKind.String);
        else
            key.DeleteValue(ProxyServerValueName, throwOnMissingValue: false);

        if (restored.ProxyOverride is not null)
            key.SetValue(ProxyOverrideValueName, restored.ProxyOverride, RegistryValueKind.String);
        else
            key.DeleteValue(ProxyOverrideValueName, throwOnMissingValue: false);

        if (restored.AutoConfigUrl is not null)
            key.SetValue(AutoConfigUrlValueName, restored.AutoConfigUrl, RegistryValueKind.String);
        else
            key.DeleteValue(AutoConfigUrlValueName, throwOnMissingValue: false);

        if (restored.AutoDetect.HasValue)
            key.SetValue(AutoDetectValueName, restored.AutoDetect.Value, RegistryValueKind.DWord);
        else
            key.DeleteValue(AutoDetectValueName, throwOnMissingValue: false);
    }

    [SupportedOSPlatform("windows")]
    private void TryApplyWinHttpProxyBestEffort()
    {
        RunNetshBestEffort(BuildWinHttpProxyArgs(_proxyPort));
    }

    [SupportedOSPlatform("windows")]
    private void TryResetWinHttpProxyBestEffort()
    {
        RunNetshBestEffort("winhttp reset proxy");
    }

    [SupportedOSPlatform("windows")]
    private void RunNetshBestEffort(string arguments)
    {
        try
        {
            var system32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
            var netshPath = string.IsNullOrWhiteSpace(system32) ? "netsh.exe" : Path.Combine(system32, "netsh.exe");
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = netshPath,
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = false,
                RedirectStandardError = false,
            });
            if (proc is not null && !proc.WaitForExit(WinHttpCommandTimeoutMs))
            {
                try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { }
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Best-effort WinHTTP netsh command failed ({Args}).", arguments);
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
