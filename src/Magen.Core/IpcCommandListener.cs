namespace Magen.Core;

using System.Buffers.Binary;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using MessagePack;
using Magen.Interception.Native;
using Magen.Shared;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

/// <summary>
/// IPC COMMAND CONTROL PLANE (Magen 3.2 Unified — [R06-P1-02] Hardened).
/// • NamedPipeServerStreamAcl.Create with SYSTEM+Admins ACL + PIPE_REJECT_REMOTE_CLIENTS (0x20000000).
/// • In-memory rolling rate limiter (5 attempts / 60s + exponential backoff) on UNINSTALL &amp; PREPARE_UPGRADE.
/// • Supports PREPARE_UPGRADE for authenticated 120s maintenance window (--prepare-upgrade).
/// </summary>
internal sealed class IpcCommandListener : BackgroundService
{
    private const int MaxFrameBytes = 64 * 1024;

    private static readonly MessagePackSerializerOptions SafeMsgPackOptions =
        MessagePackSerializerOptions.Standard.WithSecurity(MessagePackSecurity.UntrustedData);

    private readonly Func<Worker> _ownerFactory;
    private readonly WfpFailClosedManager _wfp;
    private readonly IHostApplicationLifetime _lifetime;
    private readonly ILogger<IpcCommandListener> _logger;
    private readonly DpapiMachineSecretStore _secrets;
    private readonly WatchdogArbiter? _arbiter;
    private readonly object _rateLimitGate = new();
    private readonly Queue<DateTimeOffset> _authAttemptWindow = new();
    private DateTimeOffset _backoffUntilUtc = DateTimeOffset.MinValue;
    private int _consecutiveAuthFailures;
    private int _uninstalling;

    [ActivatorUtilitiesConstructor]
    public IpcCommandListener(
        IServiceProvider services,
        WfpFailClosedManager wfp,
        IHostApplicationLifetime lifetime,
        ILogger<IpcCommandListener> logger,
        DpapiMachineSecretStore secrets,
        WatchdogArbiter? arbiter = null)
    {
        _ownerFactory = () => services.GetRequiredService<Worker>();
        _wfp = wfp;
        _lifetime = lifetime;
        _logger = logger;
        _secrets = secrets;
        _arbiter = arbiter;
    }

    internal IpcCommandListener(
        Worker owner,
        WfpFailClosedManager wfp,
        IHostApplicationLifetime lifetime,
        ILogger<IpcCommandListener> logger,
        DpapiMachineSecretStore? secrets = null,
        WatchdogArbiter? arbiter = null)
    {
        _ownerFactory = () => owner;
        _wfp = wfp;
        _lifetime = lifetime;
        _logger = logger;
        _secrets = secrets ?? new DpapiMachineSecretStore();
        _arbiter = arbiter;
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe = null;
            bool pendingStop = false;
            try
            {
                pipe = CreateSecuredPipe();
                await pipe.WaitForConnectionAsync(ct).ConfigureAwait(false);

                using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                readCts.CancelAfter(TimeSpan.FromSeconds(5));
                var readCt = readCts.Token;

                var lenBuf = new byte[4];
                if (!await ReadExactAsync(pipe, lenBuf, readCt).ConfigureAwait(false)) continue;
                var frameLen = BinaryPrimitives.ReadInt32BigEndian(lenBuf);
                if (frameLen is < 1 or > MaxFrameBytes)
                    throw new InvalidDataException($"IPC frame out of bounds: {frameLen}");

                var frameBuf = new byte[frameLen];
                if (!await ReadExactAsync(pipe, frameBuf, readCt).ConfigureAwait(false)) continue;
                var frame = MessagePackSerializer.Deserialize<CommandFrame>(frameBuf, SafeMsgPackOptions);
                if (frame is null)
                    throw new InvalidDataException("Null IPC command frame.");

                var (response, stopAfterReply) = await DispatchInternalAsync(frame, ct).ConfigureAwait(false);
                pendingStop = stopAfterReply;

                var reply = MessagePackSerializer.Serialize(response, SafeMsgPackOptions, CancellationToken.None);
                if (reply.Length > MaxFrameBytes)
                    throw new InvalidDataException($"IPC reply exceeds max frame size: {reply.Length}");

                using var writeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                writeCts.CancelAfter(TimeSpan.FromSeconds(5));
                var writeCt = writeCts.Token;

                var replyLenBuf = new byte[4];
                BinaryPrimitives.WriteInt32BigEndian(replyLenBuf, reply.Length);
                await pipe.WriteAsync(replyLenBuf, writeCt).ConfigureAwait(false);
                await pipe.WriteAsync(reply, writeCt).ConfigureAwait(false);
                await pipe.FlushAsync(writeCt).ConfigureAwait(false);

                if (pendingStop)
                {
                    await Task.Delay(50, CancellationToken.None).ConfigureAwait(false);
                    _lifetime.StopApplication();
                    pendingStop = false;
                    break;
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (OperationCanceledException)
            {
                _logger.LogWarning("IPC client I/O timed out; continuing.");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "IPC loop fault; backing off 250ms before continuing.");
                try { await Task.Delay(250, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
            finally
            {
                if (pipe is not null)
                {
                    try { if (pipe.IsConnected) pipe.Disconnect(); } catch { }
                    await pipe.DisposeAsync().ConfigureAwait(false);
                }

                if (pendingStop)
                {
                    _lifetime.StopApplication();
                }
            }

            if (pendingStop) break;
        }
    }

    internal async Task<ResponseFrame> DispatchAsync(CommandFrame cmd, CancellationToken ct)
    {
        var (response, stopAfterReply) = await DispatchInternalAsync(cmd, ct).ConfigureAwait(false);
        if (stopAfterReply)
            _lifetime.StopApplication();
        return response;
    }

    private async Task<(ResponseFrame Response, bool StopAfterReply)> DispatchInternalAsync(CommandFrame cmd, CancellationToken ct)
    {
        switch (cmd.Op?.ToUpperInvariant())
        {
            case "STATUS":
            {
                var owner = _ownerFactory();
                return (new ResponseFrame
                {
                    Ok = true,
                    Detail = $"modules={owner.ModulesRunning}",
                    ModulesRunning = owner.ModulesRunning,
                    UptimeSeconds = (long)owner.Uptime.TotalSeconds,
                    FlowsProcessed = owner.FlowsProcessed,
                    AiJobsCompleted = owner.AiJobsCompleted,
                }, false);
            }

            case "PREPARE_UPGRADE":
            {
                if (!TryAcquirePrivilegedAuthSlot(out var retryAfter))
                {
                    MagenTelemetry.Tamper("ipc-upgrade-rate-limited");
                    return (new ResponseFrame
                    {
                        Ok = false,
                        Detail = $"LOCKED_OUT|{(int)Math.Ceiling(retryAfter.TotalSeconds)}"
                    }, false);
                }

                if (!_secrets.VerifyPassword(cmd.Password ?? string.Empty))
                {
                    RecordAuthFailure();
                    return (new ResponseFrame { Ok = false, Detail = "ACCESS_DENIED" }, false);
                }

                ResetAuthFailures();
                var window = TimeSpan.FromSeconds(Constants.UpgradeWindowSeconds);
                _arbiter?.EnterUpgradeWindow(DateTimeOffset.UtcNow, window);
                _logger.LogWarning("PREPARE_UPGRADE authorized — upgrade window active for {Seconds}s.", Constants.UpgradeWindowSeconds);
                return (new ResponseFrame
                {
                    Ok = true,
                    Detail = $"UPGRADE_WINDOW|{Constants.UpgradeWindowSeconds}"
                }, false);
            }

            case "UNINSTALL":
            {
                if (!TryAcquirePrivilegedAuthSlot(out var retryAfter))
                {
                    _logger.LogWarning("UNINSTALL rate-limited ({Seconds:F0}s remaining).", retryAfter.TotalSeconds);
                    MagenTelemetry.Tamper("ipc-uninstall-rate-limited");
                    return (new ResponseFrame
                    {
                        Ok = false,
                        Detail = $"LOCKED_OUT|{(int)Math.Ceiling(retryAfter.TotalSeconds)}"
                    }, false);
                }

                if (!_secrets.VerifyPassword(cmd.Password ?? string.Empty))
                {
                    RecordAuthFailure();
                    _logger.LogWarning("UNINSTALL attempt with invalid password — denied.");
                    if (_secrets.IsLockedOut(out var lockoutRemaining))
                    {
                        return (new ResponseFrame
                        {
                            Ok = false,
                            Detail = $"LOCKED_OUT|{(int)Math.Ceiling(lockoutRemaining.TotalSeconds)}"
                        }, false);
                    }
                    return (new ResponseFrame { Ok = false, Detail = "ACCESS_DENIED" }, false);
                }

                ResetAuthFailures();
                if (Interlocked.CompareExchange(ref _uninstalling, 1, 0) != 0)
                    return (new ResponseFrame { Ok = true, Detail = "UNINSTALLING" }, false);

                _logger.LogWarning("UNINSTALL authorized — beginning ordered teardown.");
                try { ServiceSecurity.Restore("MagenCore"); }
                catch (Exception ex) { _logger.LogWarning(ex, "MagenCore SDDL restore skipped."); }

                try { ServiceSecurity.Restore(MagenWatchdogService.WatchdogServiceName); }
                catch (Exception ex) { _logger.LogDebug(ex, "Watchdog SDDL restore skipped."); }

                try { _wfp.CleanupPersistentFilters(); }
                catch (Exception ex) { _logger.LogError(ex, "WFP cleanup fault."); }

                try { _ownerFactory().MarkAuthorizedUninstall(); } catch { }

                await Task.Run(() => StopServiceQuietly(MagenWatchdogService.WatchdogServiceName), CancellationToken.None)
                    .ConfigureAwait(false);

                return (new ResponseFrame { Ok = true, Detail = "UNINSTALLING" }, true);
            }

            default:
                return (new ResponseFrame { Ok = false, Detail = "ERR|UNKNOWN_OP" }, false);
        }
    }

    /// <summary>
    /// Enforces a hard rolling cap of <see cref="Constants.IpcMaxAuthAttemptsPerMinute"/> (5/min)
    /// plus exponential backoff (1s -> 2s -> 4s -> 8s -> 16s) on privileged IPC commands ([R06-P1-02]).
    /// </summary>
    private bool TryAcquirePrivilegedAuthSlot(out TimeSpan retryAfter)
    {
        if (_secrets.IsLockedOut(out retryAfter))
            return false;

        lock (_rateLimitGate)
        {
            var now = DateTimeOffset.UtcNow;
            if (now < _backoffUntilUtc)
            {
                retryAfter = _backoffUntilUtc - now;
                return false;
            }

            var window = TimeSpan.FromSeconds(Constants.IpcAuthRateWindowSeconds);
            while (_authAttemptWindow.Count > 0 && now - _authAttemptWindow.Peek() > window)
                _authAttemptWindow.Dequeue();

            if (_authAttemptWindow.Count >= Constants.IpcMaxAuthAttemptsPerMinute)
            {
                retryAfter = (_authAttemptWindow.Peek() + window) - now;
                if (retryAfter < TimeSpan.FromSeconds(1))
                    retryAfter = TimeSpan.FromSeconds(1);
                return false;
            }

            _authAttemptWindow.Enqueue(now);
            retryAfter = TimeSpan.Zero;
            return true;
        }
    }

    private void RecordAuthFailure()
    {
        lock (_rateLimitGate)
        {
            _consecutiveAuthFailures++;
            int shift = Math.Min(_consecutiveAuthFailures - 1, 4); // 1, 2, 4, 8, 16 seconds
            int delaySec = 1 << shift;
            _backoffUntilUtc = DateTimeOffset.UtcNow.AddSeconds(delaySec);
        }
    }

    private void ResetAuthFailures()
    {
        lock (_rateLimitGate)
        {
            _consecutiveAuthFailures = 0;
            _backoffUntilUtc = DateTimeOffset.MinValue;
        }
    }

    private static void StopServiceQuietly(string serviceName)
    {
        try
        {
            using var svc = new System.ServiceProcess.ServiceController(serviceName);
            if (svc.Status != System.ServiceProcess.ServiceControllerStatus.Stopped)
            {
                svc.Stop();
                svc.WaitForStatus(System.ServiceProcess.ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(15));
            }
        }
        catch { }
    }

    private static async Task<bool> ReadExactAsync(
        PipeStream stream, byte[] buffer, CancellationToken ct)
    {
        var off = 0;
        while (off < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(off), ct).ConfigureAwait(false);
            if (n <= 0) return false;
            off += n;
        }
        return true;
    }

    /// <summary>
    /// Creates the command pipe with SYSTEM + Administrators ACL and PIPE_REJECT_REMOTE_CLIENTS (0x20000000)
    /// atomically at creation time via NamedPipeServerStreamAcl.Create ([R06-P1-02]).
    /// </summary>
    internal static NamedPipeServerStream CreateSecuredPipe()
        => NamedPipeServerStreamAcl.Create(
            pipeName: Constants.CommandPipeName,
            direction: PipeDirection.InOut,
            maxNumberOfServerInstances: 1,
            transmissionMode: PipeTransmissionMode.Byte,
            options: PipeOptions.Asynchronous | (PipeOptions)Constants.PipeRejectRemoteClientsFlag,
            inBufferSize: 0,
            outBufferSize: 0,
            pipeSecurity: CreatePipeSecurity());

    private static PipeSecurity CreatePipeSecurity()
    {
        var ps = new PipeSecurity();
        var sidSystem = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var sidAdmins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        ps.AddAccessRule(new PipeAccessRule(sidSystem, PipeAccessRights.FullControl, AccessControlType.Allow));
        ps.AddAccessRule(new PipeAccessRule(sidAdmins, PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return ps;
    }
}

[MessagePackObject]
public sealed class CommandFrame
{
    [Key(0)] public string? Op { get; set; }
    [Key(1)] public string? Password { get; set; }
}

[MessagePackObject]
public sealed class ResponseFrame
{
    [Key(0)] public bool Ok { get; set; }
    [Key(1)] public string? Detail { get; set; }
    [Key(2)] public int ModulesRunning { get; set; }
    [Key(3)] public long UptimeSeconds { get; set; }
    [Key(4)] public long FlowsProcessed { get; set; }
    [Key(5)] public long AiJobsCompleted { get; set; }
}
