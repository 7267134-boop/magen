namespace Magen.AI;

using System.Diagnostics;
using Magen.Shared;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// SANDBOX LAUNCH SUPERVISION (Magen 2.1 QA-Verified):
/// Starts the sandboxed Magen.AI.Worker.exe at boot and supervises it with a
/// budgeted restart policy. Entering lockdown waits out LockdownCooldown and
/// resumes supervision instead of terminating permanently; InLockdown is only
/// cleared after the worker survives the stability window.
/// </summary>
internal sealed class SandboxLauncherHostedService : BackgroundService
{
    private readonly SandboxLauncher _launcher;
    private readonly AiWorkerOptions _opts;
    private readonly ILogger<SandboxLauncherHostedService> _logger;
    private readonly SandboxRestartPolicy _policy = new();
    private int _isWorkerHealthy;

    /// <summary>True only while a sandboxed AI worker process is alive and not in lockdown (BUG-23).</summary>
    public bool IsWorkerHealthy => Volatile.Read(ref _isWorkerHealthy) != 0 && !_policy.InLockdown;

    public SandboxLauncherHostedService(
        SandboxLauncher launcher,
        IOptions<AiWorkerOptions> opts,
        ILogger<SandboxLauncherHostedService> logger)
    {
        _launcher = launcher;
        _opts = opts.Value;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!_opts.AutoLaunchWorker)
        {
            _logger.LogInformation("AI worker auto-launch disabled by config — slow-path stays on safe-default.");
            return;
        }

        var exePath = Path.Combine(AppContext.BaseDirectory, _opts.WorkerExeRelativePath);
        if (!File.Exists(exePath))
        {
            _logger.LogInformation(
                "AI worker payload not found at {Path}; AI slow-path dormant (safe-default block).",
                exePath);
            return;
        }

        // Magen 3.2 [R17-P0-04]: Pre-provision least-privilege ReadAndExecute ACLs for MagenAiSandbox.
        if (!_launcher.EnsureContainerAcls(exePath))
        {
            _logger.LogWarning("AppContainer ACL pre-provisioning reported a warning for {Path}.", exePath);
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            Process? worker;
            try
            {
                worker = _launcher.Launch(exePath, _opts.RingName);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Sandbox launch threw.");
                worker = null;
            }

            if (worker is null)
            {
                if (!_policy.OnLaunchFailed(DateTimeOffset.UtcNow))
                {
                    _logger.LogCritical(
                        "AI worker launch budget exhausted ({Max} attempts/window) — entering lockdown cooldown for {Cooldown}s; L4 stays on safe-default block.",
                        SandboxRestartPolicy.MaxLaunchesPerWindow,
                        SandboxRestartPolicy.LockdownCooldown.TotalSeconds);
                    await DelaySafe(SandboxRestartPolicy.LockdownCooldown, stoppingToken).ConfigureAwait(false);
                    continue;
                }

                await DelaySafe(TimeSpan.FromSeconds(2), stoppingToken).ConfigureAwait(false);
                continue;
            }

            var exitCode = 0;
            try
            {
                Volatile.Write(ref _isWorkerHealthy, 1);
                _logger.LogInformation("AI sandbox worker started (pid {Pid}).", worker.Id);

                using var stabilityCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                var exitTask = worker.WaitForExitAsync(stoppingToken);
                var stabilityTask = Task.Delay(SandboxRestartPolicy.StabilityWindow, stabilityCts.Token);
                var completed = await Task.WhenAny(exitTask, stabilityTask).ConfigureAwait(false);

                if (completed == stabilityTask && !stoppingToken.IsCancellationRequested)
                {
                    _policy.OnLaunchSucceeded();
                    _logger.LogInformation(
                        "AI sandbox worker (pid {Pid}) passed {Seconds}s stability window.",
                        worker.Id,
                        SandboxRestartPolicy.StabilityWindow.TotalSeconds);
                    await exitTask.ConfigureAwait(false);
                }
                else
                {
                    // Cancel stability delay timer immediately when worker exits early.
                    stabilityCts.Cancel();
                    await exitTask.ConfigureAwait(false);
                }

                exitCode = worker.ExitCode;
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                TerminateWorker(worker);
                return;
            }
            finally
            {
                Volatile.Write(ref _isWorkerHealthy, 0);
                if (stoppingToken.IsCancellationRequested)
                    TerminateWorker(worker);
                worker.Dispose();
            }

            _logger.LogWarning("AI worker exited code={Code} — evaluating restart budget.", exitCode);
            if (!_policy.OnWorkerExited(DateTimeOffset.UtcNow))
            {
                _logger.LogCritical(
                    "AI worker flapping — restart budget exhausted; entering lockdown cooldown for {Cooldown}s. L4 stays on safe-default block.",
                    SandboxRestartPolicy.LockdownCooldown.TotalSeconds);
                await DelaySafe(SandboxRestartPolicy.LockdownCooldown, stoppingToken).ConfigureAwait(false);
                continue;
            }

            await DelaySafe(TimeSpan.FromMilliseconds(500), stoppingToken).ConfigureAwait(false);
        }
    }

    private void TerminateWorker(Process worker)
    {
        try
        {
            if (!worker.HasExited)
            {
                _logger.LogInformation("Terminating AI sandbox worker (pid {Pid}) on host shutdown.", worker.Id);
                worker.Kill(entireProcessTree: true);
                worker.WaitForExit(2000);
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            // Worker already exited concurrently.
        }
    }

    private static async Task DelaySafe(TimeSpan d, CancellationToken ct)
    {
        try { await Task.Delay(d, ct).ConfigureAwait(false); }
        catch (OperationCanceledException) { /* shutting down */ }
    }
}

/// <summary>
/// Pure, testable launch-budget arbiter:
/// max Constants.SandboxMaxLaunchesPerWindow launches per rolling minute;
/// exhaustion enters lockdown until LockdownCooldown elapses.
/// </summary>
internal sealed class SandboxRestartPolicy
{
    public static int MaxLaunchesPerWindow => Constants.SandboxMaxLaunchesPerWindow;
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(1);
    public static readonly TimeSpan LockdownCooldown = TimeSpan.FromSeconds(30);
    public static readonly TimeSpan StabilityWindow = TimeSpan.FromSeconds(10);

    private readonly Queue<DateTimeOffset> _recent = new();
    private volatile bool _inLockdown;

    /// <summary>True while the restart policy is in lockdown cooldown (volatile for cross-thread IsWorkerHealthy reads, AI-12).</summary>
    public bool InLockdown
    {
        get => _inLockdown;
        private set => _inLockdown = value;
    }
    public DateTimeOffset? LockdownUntil { get; private set; }

    /// <summary>Returns true when another launch attempt may be made now.</summary>
    public bool OnLaunchFailed(DateTimeOffset nowUtc)
    {
        if (InLockdown)
        {
            if (nowUtc >= LockdownUntil)
            {
                InLockdown = false;
                LockdownUntil = null;
                _recent.Clear();
                // LOW-19 (SCR-20261226-21): Count the post-cooldown recovery attempt toward the fresh failure window.
                _recent.Enqueue(nowUtc);
                return true;
            }
            return false;
        }

        _recent.Enqueue(nowUtc);
        Trim(nowUtc);
        // LOW-19 (SCR-20261226-21): Lock down on exactly MaxLaunchesPerWindow (5), not 6.
        if (_recent.Count >= MaxLaunchesPerWindow)
        {
            InLockdown = true;
            LockdownUntil = nowUtc + LockdownCooldown;
            return false;
        }
        return true;
    }

    /// <summary>Called ONLY after the worker stays alive for StabilityWindow.</summary>
    public void OnLaunchSucceeded() => OnHealthyHeartbeat(DateTimeOffset.UtcNow);

    public bool OnWorkerExited(DateTimeOffset nowUtc) => OnLaunchFailed(nowUtc);

    public void OnHealthyHeartbeat(DateTimeOffset nowUtc)
    {
        InLockdown = false;
        LockdownUntil = null;
        while (_recent.Count > 0 && nowUtc - _recent.Peek() > Window * 2)
            _recent.Dequeue();
    }

    private void Trim(DateTimeOffset nowUtc)
    {
        while (_recent.Count > 0 && nowUtc - _recent.Peek() > Window)
            _recent.Dequeue();
    }
}
