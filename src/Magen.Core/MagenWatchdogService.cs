namespace Magen.Core;

using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using Magen.Shared;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

/// <summary>
/// WATCHDOG SHADOW SERVICE (Magen 3.2 Unified — runs ONLY in Magen.Watchdog.exe).
/// • MagenHeartbeatPipe created via NamedPipeServerStreamAcl.Create with SYSTEM-only ACL + PIPE_REJECT_REMOTE_CLIENTS.
/// • Periodic 60s DACL tamper verification on MagenCore ([R06-P1-01]).
/// • Graded crash-loop backoff (1s -> 2s -> 5s -> 15s) via WatchdogArbiter ([R06-P2-01]).
/// </summary>
internal sealed class MagenWatchdogService : BackgroundService
{
    public const string CoreServiceName = "MagenCore";
    public const string CoreProcessName = "Magen.Core";
    public const string WatchdogServiceName = "MagenWatchdog";

    internal static readonly TimeSpan GracefulStopTimeout = TimeSpan.FromSeconds(5);
    // What/How/Why (SCR-20261222-11, MED-19):
    // Cold boot (793K DNS + WFP init) can exceed 6s; allow 30s initial connect & StartPending grace
    // to prevent Watchdog from entering a startup Kill-Loop on slower machines.
    internal static readonly TimeSpan InitialConnectGraceTimeout = TimeSpan.FromSeconds(30);
    internal static readonly TimeSpan StartPendingGraceTimeout = TimeSpan.FromSeconds(30);

    private readonly WatchdogArbiter _arbiter;
    private readonly ILogger<MagenWatchdogService> _logger;
    private readonly SecurityHardeningOptions _securityOptions;
    private readonly DpapiMachineSecretStore? _secrets;
    private readonly string _expectedCoreExePath;
    private int _trackedCorePid;
    private DateTimeOffset _lastDaclAuditUtc = DateTimeOffset.MinValue;
    private readonly object _replayLock = new();
    private readonly Dictionary<string, DateTimeOffset> _seenLeaseNonces = new(StringComparer.Ordinal);

    public MagenWatchdogService(
        ILogger<MagenWatchdogService> logger,
        WatchdogArbiter? arbiter = null,
        string? expectedCoreExePath = null,
        SecurityHardeningOptions? securityOptions = null,
        DpapiMachineSecretStore? secrets = null)
    {
        _logger = logger;
        _arbiter = arbiter ?? new WatchdogArbiter();
        _securityOptions = securityOptions ?? new SecurityHardeningOptions();
        _secrets = secrets;
        _expectedCoreExePath = Path.GetFullPath(
            expectedCoreExePath ?? Path.Combine(AppContext.BaseDirectory, "Magen.Core.exe"));
    }

    internal int TrackedCorePid => Volatile.Read(ref _trackedCorePid);
    internal void SetTrackedCorePid(int pid) => Volatile.Write(ref _trackedCorePid, pid > 0 ? pid : 0);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // What/How/Why (CRIT-04 / SCR-20261221-01): Run the Watchdog control pipe listener concurrently
        // with heartbeat supervision so Magen.Core can deliver authenticated ENTER_UPGRADE_WINDOW + ACK.
        var controlLoop = RunControlPipeLoopAsync(stoppingToken);
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    MaybeAuditCoreDacl();
                    await SuperviseOneConnectionAsync(stoppingToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "watchdog cycle failed; retrying after backoff.");
                    try { await Task.Delay(_arbiter.GetNextBackoffDelay(), stoppingToken).ConfigureAwait(false); }
                    catch (OperationCanceledException) { return; }
                }
            }
        }
        finally
        {
            try { await controlLoop.ConfigureAwait(false); } catch { }
        }
    }

    private async Task RunControlPipeLoopAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            NamedPipeServerStream? server = null;
            try
            {
                server = CreateSecuredControlPipe();
                await server.WaitForConnectionAsync(stoppingToken).ConfigureAwait(false);

                using var ioCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                ioCts.CancelAfter(Constants.WatchdogUpgradeAckTimeoutMs);
                using var reader = new StreamReader(server, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
                var line = await reader.ReadLineAsync(ioCts.Token).ConfigureAwait(false);
                var reply = HandleControlCommand(line, DateTimeOffset.UtcNow);
                var replyBytes = Encoding.UTF8.GetBytes(reply + "\n");
                await server.WriteAsync(replyBytes, ioCts.Token).ConfigureAwait(false);
                await server.FlushAsync(ioCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Watchdog control pipe cycle error; continuing.");
                try { await Task.Delay(250, stoppingToken).ConfigureAwait(false); }
                catch (OperationCanceledException) { return; }
            }
            finally
            {
                if (server is not null)
                    await server.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    internal string HandleControlCommand(string? commandLine, DateTimeOffset nowUtc)
    {
        if (string.IsNullOrWhiteSpace(commandLine))
            return "ERR|EMPTY_COMMAND";

        var parts = commandLine.Trim().Split('|', 3);
        if (parts.Length < 2 || !parts[0].Equals("ENTER_UPGRADE_WINDOW", StringComparison.Ordinal))
            return "ERR|UNKNOWN_COMMAND";

        if (!int.TryParse(parts[1], out var requestedSec) || requestedSec <= 0)
            return "ERR|INVALID_WINDOW";

        _ = Math.Min(requestedSec, Constants.UpgradeWindowSeconds);
        var leaseToken = parts.Length >= 3 ? parts[2] : string.Empty;
        var key = _secrets?.TryGetOrCreateAuditHmacKey32();
        if (key is null)
        {
            MagenTelemetry.Tamper("watchdog-control-key-unavailable");
            return "ERR|KEY_UNAVAILABLE";
        }

        if (!WatchdogUpgradeLease.TryVerifyLease(leaseToken, key, nowUtc, out var expiresUtc))
        {
            MagenTelemetry.Tamper("watchdog-control-invalid-upgrade-lease");
            return "ERR|INVALID_LEASE";
        }

        // Anti-replay: extract nonce (parts[3] of v1|issued|expires|nonce|mac) and reject replayed tokens.
        var leaseParts = leaseToken.Trim().Split('|');
        if (leaseParts.Length == 5)
        {
            var nonce = leaseParts[3];
            lock (_replayLock)
            {
                // CrossWave F-11: Evict ONLY expired nonces first so unexpired upgrade leases can never be replayed.
                if (_seenLeaseNonces.Count >= 1024)
                {
                    var expired = new List<string>();
                    foreach (var kv in _seenLeaseNonces)
                    {
                        if (kv.Value <= nowUtc)
                            expired.Add(kv.Key);
                    }
                    foreach (var k in expired)
                        _seenLeaseNonces.Remove(k);
                }
                if (_seenLeaseNonces.ContainsKey(nonce))
                {
                    MagenTelemetry.Tamper("watchdog-control-replayed-upgrade-lease");
                    return "ERR|REPLAYED_LEASE";
                }
                if (_seenLeaseNonces.Count >= 4096)
                {
                    // Hard cap under active-nonce flood: evict only the earliest-expiring entry, never clear all.
                    string? oldestKey = null;
                    DateTimeOffset oldestExp = DateTimeOffset.MaxValue;
                    foreach (var kv in _seenLeaseNonces)
                    {
                        if (kv.Value < oldestExp)
                        {
                            oldestExp = kv.Value;
                            oldestKey = kv.Key;
                        }
                    }
                    if (oldestKey is not null)
                        _seenLeaseNonces.Remove(oldestKey);
                }
                _seenLeaseNonces[nonce] = expiresUtc;
            }
        }

        var remaining = expiresUtc - nowUtc;
        _arbiter.EnterUpgradeWindow(nowUtc, remaining);
        return $"ACK|UPGRADE_WINDOW|{(int)Math.Ceiling(remaining.TotalSeconds)}";
    }

    internal bool TryHydrateUpgradeLeaseFromDisk(DateTimeOffset nowUtc)
    {
        if (_secrets is null)
            return false;
        var key = _secrets.TryGetOrCreateAuditHmacKey32();
        if (!WatchdogUpgradeLease.TryReadValidLeaseFromDisk(_secrets.SecretsDirectory, key, nowUtc, out var expiresUtc))
            return false;
        _arbiter.EnterUpgradeWindow(nowUtc, expiresUtc - nowUtc);
        return true;
    }

    /// <summary>
    /// Magen 3.2 ([R06-P1-01]): Audits MagenCore DACL every 60s when runtime hardening is enabled
    /// and re-applies hardened SDDL if tampered outside an authorized upgrade window.
    /// </summary>
    internal void MaybeAuditCoreDacl()
    {
        if (!OperatingSystem.IsWindows() || Environment.UserInteractive || !_securityOptions.EnableRuntimeServiceDaclLockdown)
            return;

        var now = DateTimeOffset.UtcNow;
        if (_arbiter.IsInUpgradeWindow(now) || TryHydrateUpgradeLeaseFromDisk(now))
            return;

        if ((now - _lastDaclAuditUtc).TotalSeconds < Constants.WatchdogDaclAuditIntervalSeconds)
            return;

        _lastDaclAuditUtc = now;
        try
        {
            if (ServiceSecurity.IsUninstallCredentialSeeded() && !ServiceSecurity.IsHardened(CoreServiceName))
            {
                MagenTelemetry.Tamper("watchdog-core-dacl-erosion-detected");
                _logger.LogWarning("Detected unauthorized DACL modification on {Service} — re-hardening.", CoreServiceName);
                ServiceSecurity.Harden(CoreServiceName);
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Periodic DACL audit skipped.");
        }
    }

    /// <summary>
    /// What/How/Why (CRIT-03 / SCR-20261221-01): Creates MagenHeartbeatPipe via SecuredNamedPipeFactory with
    /// Win32 PIPE_REJECT_REMOTE_CLIENTS (0x00000008) + SYSTEM-only ACL + Deny NetworkSid (S-1-5-2).
    /// </summary>
    internal static NamedPipeServerStream CreateSecuredHeartbeatPipe()
        => SecuredNamedPipeFactory.CreateSecuredServer(
            pipeName: Constants.HeartbeatPipeName,
            direction: PipeDirection.In,
            allowAdministrators: false,
            maxNumberOfServerInstances: 1);

    /// <summary>Creates MagenWatchdogControlPipe with SYSTEM-only ACL + PIPE_REJECT_REMOTE_CLIENTS (CRIT-04).</summary>
    internal static NamedPipeServerStream CreateSecuredControlPipe()
        => SecuredNamedPipeFactory.CreateSecuredServer(
            pipeName: Constants.WatchdogControlPipeName,
            direction: PipeDirection.InOut,
            allowAdministrators: false,
            maxNumberOfServerInstances: 1);

    internal async Task SuperviseOneConnectionAsync(CancellationToken ct)
    {
        var server = CreateSecuredHeartbeatPipe();

        await using (server.ConfigureAwait(false))
        {
            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            connectCts.CancelAfter(InitialConnectGraceTimeout);
            try
            {
                await server.WaitForConnectionAsync(connectCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                await OnSilenceAsync("first-connect grace expired", ct).ConfigureAwait(false);
                return;
            }

            using var reader = new StreamReader(server);
            while (!ct.IsCancellationRequested && server.IsConnected)
            {
                MaybeAuditCoreDacl();

                string? line;
                using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                readCts.CancelAfter(Constants.HeartbeatReadTimeout);
                try
                {
                    line = await reader.ReadLineAsync(readCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    await OnSilenceAsync("heartbeat read timeout", ct).ConfigureAwait(false);
                    return;
                }

                if (line is null)
                {
                    await OnSilenceAsync("core disconnected", ct).ConfigureAwait(false);
                    return;
                }

                if (HeartbeatCodec.TryDecode(line, out var ts, out var reportedPid))
                {
                    if (reportedPid.HasValue && reportedPid.Value > 0)
                        SetTrackedCorePid(reportedPid.Value);

                    var now = DateTimeOffset.UtcNow;
                    if (Math.Abs((now - ts).TotalSeconds) <= Constants.MaxHeartbeatSkewSeconds)
                    {
                        _arbiter.OnHealthyHeartbeat(now);
                    }
                    else
                    {
                        MagenTelemetry.Tamper("watchdog-stale-heartbeat-timestamp");
                        await OnSilenceAsync("stale or skewed heartbeat timestamp", ct).ConfigureAwait(false);
                        return;
                    }
                }
                else
                {
                    await OnSilenceAsync("corrupt heartbeat frame", ct).ConfigureAwait(false);
                    return;
                }
            }
        }
    }

    internal async Task OnSilenceAsync(string cause, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        if (_arbiter.IsInUpgradeWindow(now) || TryHydrateUpgradeLeaseFromDisk(now))
        {
            _logger.LogInformation("Watchdog silence ({Cause}) suppressed during authorized upgrade window.", cause);
            await Task.Delay(Constants.HeartbeatInterval * 2, ct).ConfigureAwait(false);
            return;
        }

        var allowed = _arbiter.OnServiceDied(now);
        MagenTelemetry.Watchdog(
            $"silence:{cause}",
            allowed ? Math.Max(0, WatchdogArbiter.BudgetMaxRestarts - _arbiter.RecentRestarts) : 0);
        _logger.LogWarning(
            "Watchdog silence ({Cause}); restart={Allowed}, consecutiveFailures={Failures}.",
            cause, allowed, _arbiter.ConsecutiveStartupFailures);

        if (!allowed)
        {
            if (_arbiter.InLockdown)
                MagenTelemetry.Tamper("watchdog-lockdown-active");
            await Task.Delay(_arbiter.GetNextBackoffDelay(), ct).ConfigureAwait(false);
            return;
        }

        var stoppedGracefully = await TryStopCoreGracefullyViaScmAsync(ct).ConfigureAwait(false);
        if (!stoppedGracefully)
        {
            ForceKillCore();
        }

        await RestartViaScmAsync(ct).ConfigureAwait(false);
        await Task.Delay(_arbiter.GetNextBackoffDelay(), ct).ConfigureAwait(false);
    }

    /// <summary>
    /// What/How/Why (SCR-20261222-11, MED-19):
    /// Pure, deterministic SCM stop state-machine that waits for StartPending to settle (up to
    /// <paramref name="startPendingGrace"/>) before issuing Stop(), avoiding startup Kill-Loops.
    /// </summary>
    internal static async Task<bool> EvaluateScmGracefulStopStateMachineAsync(
        Func<ServiceControllerStatus> getStatus,
        Action issueStop,
        TimeSpan startPendingGrace,
        TimeSpan stopGrace,
        TimeSpan pollInterval,
        CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var status = getStatus();
        if (status == ServiceControllerStatus.Stopped)
            return true;

        if (status == ServiceControllerStatus.StartPending)
        {
            var startDeadline = DateTimeOffset.UtcNow + startPendingGrace;
            while (!ct.IsCancellationRequested && status == ServiceControllerStatus.StartPending && DateTimeOffset.UtcNow < startDeadline)
            {
                await Task.Delay(pollInterval, ct).ConfigureAwait(false);
                status = getStatus();
            }

            ct.ThrowIfCancellationRequested();
            if (status == ServiceControllerStatus.Stopped)
                return true;
            if (status == ServiceControllerStatus.StartPending)
                return false; // Genuinely wedged in StartPending past grace window -> allow ForceKillCore
        }

        if (status is ServiceControllerStatus.Running or ServiceControllerStatus.Paused)
            issueStop();

        var deadline = DateTimeOffset.UtcNow + stopGrace;
        while (!ct.IsCancellationRequested && DateTimeOffset.UtcNow < deadline)
        {
            await Task.Delay(pollInterval, ct).ConfigureAwait(false);
            status = getStatus();
            if (status == ServiceControllerStatus.Stopped)
                return true;
        }

        ct.ThrowIfCancellationRequested();
        return false;
    }

    internal async Task<bool> TryStopCoreGracefullyViaScmAsync(CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return false;

        try
        {
            using var sc = new ServiceController(CoreServiceName);
            var stopped = await EvaluateScmGracefulStopStateMachineAsync(
                getStatus: () => { sc.Refresh(); return sc.Status; },
                issueStop: () => sc.Stop(),
                startPendingGrace: StartPendingGraceTimeout,
                stopGrace: GracefulStopTimeout,
                pollInterval: TimeSpan.FromMilliseconds(250),
                ct: ct).ConfigureAwait(false);

            if (stopped)
                Volatile.Write(ref _trackedCorePid, 0);
            return stopped;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception)
        {
            _logger.LogDebug(ex, "Graceful SCM stop deferred; will evaluate tracked PID fallback.");
        }

        return false;
    }

    /// <summary>
    /// What/How/Why (SCR-20261222-11, MED-20):
    /// Testable ForceKillCore orchestration: returns early ONLY when trackedPid was actually verified
    /// and terminated; otherwise falls through to verified process-name scan so a stale/exited/recycled
    /// PID never leaves a wedged Magen.Core.exe alive.
    /// </summary>
    internal int ForceKillCoreWithProbes(Func<int, bool> tryTerminateTrackedPid, Func<int> scanAndTerminateByName)
    {
        var trackedPid = Interlocked.Exchange(ref _trackedCorePid, 0);
        if (trackedPid > 0 && tryTerminateTrackedPid(trackedPid))
            return 1;

        return scanAndTerminateByName();
    }

    internal void ForceKillCore()
    {
        _ = ForceKillCoreWithProbes(
            tryTerminateTrackedPid: pid =>
            {
                try
                {
                    using var trackedProcess = Process.GetProcessById(pid);
                    return TryTerminateVerifiedCoreProcess(trackedProcess);
                }
                catch (ArgumentException) { return false; }
                catch (InvalidOperationException) { return false; }
            },
            scanAndTerminateByName: () =>
            {
                int killed = 0;
                foreach (var p in Process.GetProcessesByName(CoreProcessName))
                {
                    try
                    {
                        if (TryTerminateVerifiedCoreProcess(p))
                            killed++;
                    }
                    finally { p.Dispose(); }
                }
                return killed;
            });
    }

    private bool TryTerminateVerifiedCoreProcess(Process p)
    {
        try
        {
            string? actualPath;
            try { actualPath = p.MainModule?.FileName; }
            catch (Exception ex) when (ex is Win32Exception or InvalidOperationException)
            {
                _logger.LogWarning(ex, "Skipping process PID {Pid}: unable to verify executable path.", p.Id);
                return false;
            }

            if (string.IsNullOrWhiteSpace(actualPath) ||
                !string.Equals(Path.GetFullPath(actualPath), _expectedCoreExePath, StringComparison.OrdinalIgnoreCase))
            {
                MagenTelemetry.Tamper("watchdog-skipped-unverified-process");
                return false;
            }

            p.Kill(entireProcessTree: true);
            p.WaitForExit(3000);
            return true;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    internal async Task RestartViaScmAsync(CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return;

        try
        {
            using var sc = new ServiceController(CoreServiceName);
            sc.Refresh();
            if (sc.Status is not (ServiceControllerStatus.Running or ServiceControllerStatus.StartPending))
            {
                sc.Start();
                var deadline = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(30);
                while (!ct.IsCancellationRequested && DateTimeOffset.UtcNow < deadline)
                {
                    await Task.Delay(250, ct).ConfigureAwait(false);
                    sc.Refresh();
                    if (sc.Status == ServiceControllerStatus.Running)
                        return;
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception)
        {
            MagenTelemetry.Watchdog("scm-restart-deferred", 0);
        }
    }

    internal void RestartViaScm()
    {
        if (!OperatingSystem.IsWindows())
            return;
        try
        {
            using var sc = new ServiceController(CoreServiceName);
            sc.Refresh();
            if (sc.Status is not (ServiceControllerStatus.Running or ServiceControllerStatus.StartPending))
            {
                sc.Start();
                sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(30));
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception)
        {
            MagenTelemetry.Watchdog("scm-restart-deferred", 0);
        }
    }
}
