namespace Magen.Interception;

using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.Json;
using Magen.Shared;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32;

/// <summary>
/// DRIVERLESS SYSTEM PROXY CONFIGURER (Magen 3.7.3 Unified — SCR-20261221-03 Hardened).
/// </summary>
/// <remarks>
/// What: Configures and cleanly restores Windows WinINet per-user system proxy settings
///       (<c>ProxyEnable=1</c>, <c>ProxyServer="127.0.0.1:8080"</c> [Constants.MitmProxyPort],
///       <c>ProxyOverride="&lt;local&gt;;127.0.0.1;localhost;[::1]"</c>), clears PAC/WPAD bypass
///       vectors (<c>AutoConfigURL</c>, <c>AutoDetect=0</c>), synchronizes WinHTTP, and covers both
///       Local/AD (<c>S-1-5-21-*</c>) and Microsoft Entra ID / Azure AD (<c>S-1-12-1-*</c>) user hives.
///       Alt-HTTPS port 8443 is blocked directly in WFP (WfpFailClosedManager.BlockDirectAlt8443*).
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

    /// <summary>Session-aware WinINet notification plan (SCR-20261225-13, MED-30).</summary>
    internal readonly record struct WinInetNotificationPlan(
        bool RunningInSession0,
        IReadOnlyList<uint> TargetInteractiveSessionIds,
        bool DirectWinInetBroadcast,
        bool RequiresPerSessionRefresh);

    /// <summary>Internal abstraction for crash-safe proxy apply/rollback verification without touching real registry (MED-31/MED-32).</summary>
    internal interface IProxyRegistryBackend
    {
        IReadOnlyList<string> EnumerateHiveIds();
        ProxySnapshot? Read(string hiveId);
        void Write(string hiveId, HardenedProxyRegistryPlan plan);
        void Restore(string hiveId, ProxySnapshot restored);
        void Notify(WinInetNotificationPlan plan);
    }

    private static readonly int WtsActiveState = 0;

    private readonly object _sync = new();
    private readonly ILogger<SystemProxyConfigurer> _logger;
    private readonly int _proxyPort;
    private readonly Func<bool>? _applyOverride;
    private readonly Action? _restoreOverride;
    private readonly string? _backupFilePath;
    private readonly Action<WinInetNotificationPlan>? _sessionNotifyCallback;
    private readonly IProxyRegistryBackend? _backend;
    private readonly Dictionary<string, ProxySnapshot> _snapshots = new(StringComparer.OrdinalIgnoreCase);

    private Timer? _reconcileTimer;
    private bool _disposed;

    public SystemProxyConfigurer(
        ILogger<SystemProxyConfigurer>? logger = null,
        int? proxyPort = null,
        Func<bool>? applyOverride = null,
        Action? restoreOverride = null,
        string? backupFilePath = null,
        Action<WinInetNotificationPlan>? sessionNotifyCallback = null)
        : this(logger, proxyPort, applyOverride, restoreOverride, backupFilePath, sessionNotifyCallback, backend: null)
    {
    }

    internal SystemProxyConfigurer(
        ILogger<SystemProxyConfigurer>? logger,
        int? proxyPort,
        Func<bool>? applyOverride,
        Action? restoreOverride,
        string? backupFilePath,
        Action<WinInetNotificationPlan>? sessionNotifyCallback,
        IProxyRegistryBackend? backend)
    {
        _logger = logger ?? NullLogger<SystemProxyConfigurer>.Instance;
        _proxyPort = proxyPort is > 0 and <= 65535 ? proxyPort.Value : Constants.MitmProxyPort;
        _applyOverride = applyOverride;
        _restoreOverride = restoreOverride;
        _backupFilePath = backupFilePath;
        _sessionNotifyCallback = sessionNotifyCallback;
        _backend = backend;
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

    /// <summary>
    /// Builds a Session-0-aware WinINet refresh plan (SCR-20261225-13, MED-30).
    /// When running inside Windows Service Session 0, marks direct HWND_BROADCAST ineffective
    /// and schedules per-session refresh across every active interactive session ID (&gt; 0).
    /// </summary>
    internal static WinInetNotificationPlan BuildWinInetNotificationPlan(
        int currentSessionId,
        IReadOnlyList<uint>? activeInteractiveSessions)
    {
        var targets = new List<uint>();
        if (activeInteractiveSessions is not null)
        {
            var seen = new HashSet<uint>();
            for (int i = 0; i < activeInteractiveSessions.Count; i++)
            {
                uint sid = activeInteractiveSessions[i];
                if (sid != 0 && seen.Add(sid))
                    targets.Add(sid);
            }
        }

        bool inSession0 = currentSessionId == 0;
        return new WinInetNotificationPlan(
            RunningInSession0: inSession0,
            TargetInteractiveSessionIds: targets,
            DirectWinInetBroadcast: !inSession0,
            RequiresPerSessionRefresh: inSession0 && targets.Count > 0);
    }

    internal static void PersistSnapshotsToDisk(string path, IReadOnlyDictionary<string, ProxySnapshot> snapshots)
    {
        if (string.IsNullOrWhiteSpace(path))
            return;
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrWhiteSpace(dir))
            Directory.CreateDirectory(dir);
        string tmp = path + ".tmp";
        var json = JsonSerializer.Serialize(snapshots);
        File.WriteAllText(tmp, json, new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.Move(tmp, path, overwrite: true);
    }

    internal static Dictionary<string, ProxySnapshot> LoadSnapshotsFromDisk(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            return new Dictionary<string, ProxySnapshot>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var json = File.ReadAllText(path, System.Text.Encoding.UTF8);
            var parsed = JsonSerializer.Deserialize<Dictionary<string, ProxySnapshot>>(json);
            return parsed is null
                ? new Dictionary<string, ProxySnapshot>(StringComparer.OrdinalIgnoreCase)
                : new Dictionary<string, ProxySnapshot>(parsed, StringComparer.OrdinalIgnoreCase);
        }
        catch
        {
            return new Dictionary<string, ProxySnapshot>(StringComparer.OrdinalIgnoreCase);
        }
    }

    internal static ProxySnapshot ComputeRestoreValues(ProxySnapshot? snapshot, string proxyEndpoint)
    {
        if (snapshot is not { } prev)
            return new ProxySnapshot(ProxyDisabledFlag, null, null, null, null);

        bool snapshotWasSelfLoopback = prev.ProxyEnable != 0 &&
            ProxyServerMatchesEndpoint(prev.ProxyServer, proxyEndpoint);

        if (snapshotWasSelfLoopback)
        {
            // SCR-20261225-13 (MED-31): Clear Magen's own ProxyOverride during self-loopback crash recovery.
            string? cleanedOverride =
                string.IsNullOrWhiteSpace(prev.ProxyOverride) ||
                string.Equals(prev.ProxyOverride.Trim(), DefaultProxyOverride, StringComparison.OrdinalIgnoreCase)
                    ? null
                    : prev.ProxyOverride;
            return new ProxySnapshot(ProxyDisabledFlag, null, cleanedOverride, prev.AutoConfigUrl, prev.AutoDetect);
        }

        return prev;
    }

    private string? GetEffectiveBackupPath()
    {
        if (!string.IsNullOrWhiteSpace(_backupFilePath))
            return _backupFilePath;
        if (_backend is not null || !OperatingSystem.IsWindows())
            return null;
        return Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Magen", "config", "proxy-backup.json");
    }

    private void LoadPersistedSnapshotsLocked()
    {
        var path = GetEffectiveBackupPath();
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            return;

        var loaded = LoadSnapshotsFromDisk(path);
        foreach (var kv in loaded)
        {
            if (!_snapshots.ContainsKey(kv.Key))
                _snapshots[kv.Key] = kv.Value;
        }
    }

    private void TryPersistSnapshotsLocked()
    {
        var path = GetEffectiveBackupPath();
        if (string.IsNullOrWhiteSpace(path))
            return;
        try
        {
            PersistSnapshotsToDisk(path, _snapshots);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Best-effort proxy backup persistence failed ({Path}).", path);
        }
    }

    private void TryDeletePersistedBackupLocked()
    {
        var path = GetEffectiveBackupPath();
        if (string.IsNullOrWhiteSpace(path))
            return;
        try
        {
            if (File.Exists(path))
                File.Delete(path);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Best-effort proxy backup cleanup failed ({Path}).", path);
        }
    }

    private bool HasPersistedBackupLocked()
    {
        var path = GetEffectiveBackupPath();
        return !string.IsNullOrWhiteSpace(path) && File.Exists(path);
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

            if (_backend is not null)
            {
                return EnableWithBackendLocked(_backend);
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
                LoadPersistedSnapshotsLocked();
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
                // SCR-20261225-13 (MED-32): Partial failure rollback so hives already modified are restored immediately.
                _logger.LogWarning(ex, "Failed to apply Windows System Proxy settings for {Endpoint}; rolling back partial changes.", ProxyEndpoint);
                try { RestoreWindowsSystemProxyLocked(); } catch { }
                IsActive = false;
                return false;
            }
        }
    }

    private bool EnableWithBackendLocked(IProxyRegistryBackend backend)
    {
        var plan = BuildHardenedRegistryPlan(_proxyPort);
        var mutatedHives = new List<string>();
        try
        {
            LoadPersistedSnapshotsLocked();
            var hives = backend.EnumerateHiveIds();
            for (int i = 0; i < hives.Count; i++)
            {
                string hive = hives[i];
                var current = backend.Read(hive);
                if (!_snapshots.ContainsKey(hive))
                {
                    if (current is { } curSnap)
                        _snapshots[hive] = curSnap;
                    else
                        _snapshots[hive] = new ProxySnapshot(ProxyDisabledFlag, null, null, null, null);
                }
            }

            TryPersistSnapshotsLocked();

            for (int i = 0; i < hives.Count; i++)
            {
                string hive = hives[i];
                backend.Write(hive, plan);
                mutatedHives.Add(hive);
            }

            var notifyPlan = BuildWinInetNotificationPlan(0, Array.Empty<uint>());
            backend.Notify(notifyPlan);
            _sessionNotifyCallback?.Invoke(notifyPlan);
            IsActive = true;
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Backend proxy Enable() failed after mutating {Count} hive(s); rolling back (MED-32).", mutatedHives.Count);
            for (int i = 0; i < mutatedHives.Count; i++)
            {
                string hive = mutatedHives[i];
                try
                {
                    _snapshots.TryGetValue(hive, out var snap);
                    backend.Restore(hive, ComputeRestoreValues(snap, ProxyEndpoint));
                }
                catch { }
            }
            IsActive = false;
            return false;
        }
    }

    /// <summary>Restores prior Windows System Proxy settings cleanly across all modified user hives and WinHTTP.</summary>
    public void Disable()
    {
        lock (_sync)
        {
            StopReconcileTimerLocked();

            // SCR-20261225-13 (MED-32): Restore even when IsActive==false if partial snapshots or crash backup exist.
            bool hasRecoveryState = IsActive || _snapshots.Count > 0 || HasPersistedBackupLocked();
            if (!hasRecoveryState)
                return;

            IsActive = false;

            if (_restoreOverride is not null)
            {
                try { _restoreOverride(); } catch { }
                return;
            }

            if (_backend is not null)
            {
                try
                {
                    LoadPersistedSnapshotsLocked();
                    foreach (var kv in _snapshots)
                        _backend.Restore(kv.Key, ComputeRestoreValues(kv.Value, ProxyEndpoint));
                    var notifyPlan = BuildWinInetNotificationPlan(0, Array.Empty<uint>());
                    _backend.Notify(notifyPlan);
                    _sessionNotifyCallback?.Invoke(notifyPlan);
                    _snapshots.Clear();
                    TryDeletePersistedBackupLocked();
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Failed to restore backend System Proxy settings during Disable().");
                }
                return;
            }

            if (!OperatingSystem.IsWindows())
                return;

            try
            {
                LoadPersistedSnapshotsLocked();
                RestoreWindowsSystemProxyLocked();
                TryResetWinHttpProxyBestEffort();
                _snapshots.Clear();
                TryDeletePersistedBackupLocked();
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
            // SCR-20261225-13 (MED-31): Persist original snapshot to disk BEFORE mutating registry values.
            TryPersistSnapshotsLocked();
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
                    // SCR-20261225-13 (MED-31): Also clean Magen's ProxyOverride value in defensive sweep.
                    if (userKey.GetValue(ProxyOverrideValueName) is string ov &&
                        string.Equals(ov.Trim(), DefaultProxyOverride, StringComparison.OrdinalIgnoreCase))
                    {
                        userKey.DeleteValue(ProxyOverrideValueName, throwOnMissingValue: false);
                    }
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
    private void NotifyWinInetSettingsChanged()
    {
        int currentSessionId = 0;
        try { currentSessionId = Process.GetCurrentProcess().SessionId; } catch { currentSessionId = 0; }

        var activeSessions = currentSessionId == 0 ? EnumerateActiveInteractiveSessionsWindows() : Array.Empty<uint>();
        var plan = BuildWinInetNotificationPlan(currentSessionId, activeSessions);
        _sessionNotifyCallback?.Invoke(plan);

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

        // SCR-20261225-13 (MED-30): Propagate WinINet refresh into each active user session when running in Session 0.
        if (plan.RequiresPerSessionRefresh)
        {
            for (int i = 0; i < plan.TargetInteractiveSessionIds.Count; i++)
                TryRefreshWinInetInSession(plan.TargetInteractiveSessionIds[i]);
        }
    }

    [SupportedOSPlatform("windows")]
    private static IReadOnlyList<uint> EnumerateActiveInteractiveSessionsWindows()
    {
        var result = new List<uint>();
        IntPtr pSessionInfo = IntPtr.Zero;
        try
        {
            if (!WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out pSessionInfo, out int count) || pSessionInfo == IntPtr.Zero)
                return result;

            int structSize = Marshal.SizeOf<WTS_SESSION_INFOW>();
            for (int i = 0; i < count; i++)
            {
                var info = Marshal.PtrToStructure<WTS_SESSION_INFOW>(IntPtr.Add(pSessionInfo, i * structSize));
                if (info.SessionId != 0 && info.State == WtsActiveState)
                    result.Add(info.SessionId);
            }
        }
        catch
        {
            // Best-effort enumeration.
        }
        finally
        {
            if (pSessionInfo != IntPtr.Zero)
                WTSFreeMemory(pSessionInfo);
        }
        return result;
    }

    [SupportedOSPlatform("windows")]
    private static void TryRefreshWinInetInSession(uint sessionId)
    {
        IntPtr userToken = IntPtr.Zero;
        bool impersonated = false;
        try
        {
            if (!WTSQueryUserToken(sessionId, out userToken) || userToken == IntPtr.Zero)
                return;
            if (!ImpersonateLoggedOnUser(userToken))
                return;
            impersonated = true;
            _ = InternetSetOption(IntPtr.Zero, InternetOptionSettingsChanged, IntPtr.Zero, 0);
            _ = InternetSetOption(IntPtr.Zero, InternetOptionRefresh, IntPtr.Zero, 0);
        }
        catch
        {
            // Non-SYSTEM callers lack SE_TCB_NAME; best-effort only.
        }
        finally
        {
            if (impersonated)
                _ = RevertToSelf();
            if (userToken != IntPtr.Zero)
                _ = CloseHandle(userToken);
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WTS_SESSION_INFOW
    {
        public uint SessionId;
        [MarshalAs(UnmanagedType.LPWStr)] public string pWinStationName;
        public int State;
    }

    [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSEnumerateSessionsW(
        IntPtr hServer, int reserved, int version, out IntPtr ppSessionInfo, out int pCount);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr pMemory);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSQueryUserToken(uint sessionId, out IntPtr phToken);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ImpersonateLoggedOnUser(IntPtr hToken);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool RevertToSelf();

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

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
