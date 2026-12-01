namespace Magen.Core;

using System.IO.Pipes;
using System.ServiceProcess;
using System.Text;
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
