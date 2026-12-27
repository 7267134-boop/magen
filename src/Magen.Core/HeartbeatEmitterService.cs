namespace Magen.Core;

using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Magen.Shared;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

/// <summary>
/// HEARTBEAT PRODUCER (Magen 2.4).
/// Connects to Constants.HeartbeatPipeName (owned by MagenWatchdogService) and
/// streams HeartbeatCodec frames (including Core PID) every Constants.HeartbeatInterval.
/// Also performs reverse-direction supervision of MagenWatchdog via SCM using
/// Constants.HeartbeatFailuresBeforeRestart.
/// </summary>
internal sealed class HeartbeatEmitterService : BackgroundService
{
    private readonly ILogger<HeartbeatEmitterService> _logger;
    private readonly MutualSupervisionPolicy _policy = new();

    public HeartbeatEmitterService(ILogger<HeartbeatEmitterService> logger)
        => _logger = logger;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            NamedPipeClientStream? client = null;
            var connected = false;
            try
            {
                client = new NamedPipeClientStream(
                    ".",
                    Constants.HeartbeatPipeName,
                    PipeDirection.Out,
                    PipeOptions.Asynchronous);
                await client.ConnectAsync(5000, stoppingToken).ConfigureAwait(false);
                // What/How/Why (SCR-20261222-11, MED-17):
                // Verify the named-pipe server process runs as NT AUTHORITY\\SYSTEM (S-1-5-18) before
                // transmitting heartbeats so a local pipe-squatter cannot spoof MagenWatchdog.
                if (OperatingSystem.IsWindows() && !NamedPipeServerIdentityVerifier.VerifyPipeServerIsLocalSystem(client))
                {
                    MagenTelemetry.Tamper("heartbeat-pipe-server-not-system");
                    _logger.LogWarning("Rejected HeartbeatPipe server: peer process identity is not NT AUTHORITY\\SYSTEM.");
                    continue;
                }
                connected = true;
                _policy.OnConnectSucceeded(DateTimeOffset.UtcNow);

                await using var writer = new StreamWriter(
                    client, Encoding.ASCII, leaveOpen: true) { AutoFlush = true };

                while (!stoppingToken.IsCancellationRequested && client.IsConnected)
                {
                    await writer.WriteLineAsync(HeartbeatCodec.Encode(DateTimeOffset.UtcNow, Environment.ProcessId))
                        .ConfigureAwait(false);
                    await Task.Delay(Constants.HeartbeatInterval, stoppingToken)
                        .ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "heartbeat emitter reconnecting.");
            }
            finally
            {
                if (client is not null)
                    await client.DisposeAsync().ConfigureAwait(false);
            }

            if (!connected &&
                _policy.OnConnectFailed(DateTimeOffset.UtcNow, out var restartNow) &&
                restartNow)
            {
                _logger.LogWarning(
                    "Watchdog pipe unreachable {N} consecutive times - SCM-restarting MagenWatchdog.",
                    Constants.HeartbeatFailuresBeforeRestart);
                await RestartWatchdogViaScmAsync(stoppingToken).ConfigureAwait(false);
            }

            try { await Task.Delay(1000, stoppingToken).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
        }
    }

    /// <summary>Non-blocking async SCM start of the guardian service (BUG-25).</summary>
    internal async Task RestartWatchdogViaScmAsync(CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return;

        try
        {
            using var sc = new ServiceController(MagenWatchdogService.WatchdogServiceName);
            sc.Refresh();
            if (sc.Status is not (ServiceControllerStatus.Running
                               or ServiceControllerStatus.StartPending))
            {
                sc.Start();
                var deadline = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(15);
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
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "watchdog SCM restart deferred.");
        }
    }

    /// <summary>Best-effort SCM start of the guardian service (never raw exe).</summary>
    internal void RestartWatchdogViaScm()
    {
        try
        {
            using var sc = new ServiceController(MagenWatchdogService.WatchdogServiceName);
            sc.Refresh();
            if (sc.Status is not (ServiceControllerStatus.Running
                               or ServiceControllerStatus.StartPending))
            {
                sc.Start();
                sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(15));
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "watchdog SCM restart deferred.");
        }
    }
}

/// <summary>
/// Pure decision core for Core->Watchdog surveillance:
/// • Constants.HeartbeatFailuresBeforeRestart consecutive pipe-connect failures => one SCM restart
/// • rolling restart budget (5/min) — flap => stand down.
/// </summary>
internal sealed class MutualSupervisionPolicy
{
    public const int MaxRestartsPerWindow = 5;
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(1);

    private int _consecutiveFailures;
    private readonly Queue<DateTimeOffset> _recentRestarts = new();

    public bool OnConnectFailed(DateTimeOffset nowUtc, out bool restartNow)
    {
        restartNow = false;
        if (++_consecutiveFailures < Constants.HeartbeatFailuresBeforeRestart) return true;
        _consecutiveFailures = 0;

        TrimWindow(nowUtc);
        if (_recentRestarts.Count >= MaxRestartsPerWindow)
            return false;

        _recentRestarts.Enqueue(nowUtc);
        restartNow = true;
        return true;
    }

    public void OnConnectSucceeded(DateTimeOffset nowUtc) => _consecutiveFailures = 0;

    private void TrimWindow(DateTimeOffset nowUtc)
    {
        while (_recentRestarts.Count > 0 && nowUtc - _recentRestarts.Peek() > Window)
            _recentRestarts.Dequeue();
    }
}

/// <summary>
/// What/How/Why (SCR-20261222-11, MED-17):
/// Verifies via Win32 GetNamedPipeServerProcessId + OpenProcess + OpenProcessToken that the remote
/// end of a connected NamedPipeClientStream belongs strictly to NT AUTHORITY\\SYSTEM (S-1-5-18).
/// Prevents local pipe-hijacking attacks from stealing plaintext Admin passwords or spoofing Watchdog.
/// </summary>
internal static class NamedPipeServerIdentityVerifier
{
    internal const string LocalSystemSidString = "S-1-5-18";
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint TokenQuery = 0x0008;

    internal readonly record struct PipeServerIdentityProbeResult(
        bool Ok,
        uint ServerProcessId,
        string? UserSid);

    internal static bool IsLocalSystemSid(string? sid)
        => string.Equals(sid?.Trim(), LocalSystemSidString, StringComparison.OrdinalIgnoreCase);

    internal static bool VerifyPipeServerIsLocalSystem(
        NamedPipeClientStream client,
        Func<NamedPipeClientStream, PipeServerIdentityProbeResult>? probeOverride = null)
    {
        if (client is null)
            return false;

        if (probeOverride is not null)
        {
            var probe = probeOverride(client);
            return probe.Ok && probe.ServerProcessId > 0 && IsLocalSystemSid(probe.UserSid);
        }

        if (!OperatingSystem.IsWindows())
            return false;

        try
        {
            var handle = client.SafePipeHandle;
            if (handle is null || handle.IsInvalid || handle.IsClosed)
                return false;

            if (!GetNamedPipeServerProcessId(handle, out uint serverPid) || serverPid == 0)
                return false;

            var hProcess = OpenProcess(ProcessQueryLimitedInformation, bInheritHandle: false, serverPid);
            if (hProcess == IntPtr.Zero)
                return false;

            IntPtr hToken = IntPtr.Zero;
            try
            {
                if (!OpenProcessToken(hProcess, TokenQuery, out hToken) || hToken == IntPtr.Zero)
                    return false;

                using var identity = new WindowsIdentity(hToken);
                return identity.User is not null &&
                       identity.User.IsWellKnown(WellKnownSidType.LocalSystemSid);
            }
            finally
            {
                if (hToken != IntPtr.Zero)
                    CloseHandle(hToken);
                CloseHandle(hProcess);
            }
        }
        catch
        {
            return false;
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint serverProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);
}
