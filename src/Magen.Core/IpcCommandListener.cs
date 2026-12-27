namespace Magen.Core;

using System.Buffers.Binary;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;
using MessagePack;
using Magen.Interception.Native;
using Magen.Shared;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

/// <summary>
/// IPC COMMAND CONTROL PLANE (Magen 3.2 Unified — [R06-P1-02] Hardened).
/// • CreateNamedPipeW with Deny NetworkSid (S-1-5-2) + SYSTEM+Admins ACL + PIPE_REJECT_REMOTE_CLIENTS (0x00000008).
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
    private readonly Func<string?>? _uiSessionTokenProvider;
    private readonly Func<int, string, CancellationToken, Task<bool>> _watchdogUpgradeNotifier;
    private readonly string? _upgradeLeaseDirectory;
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
        _uiSessionTokenProvider = () => services.GetServices<IHostedService>()
            .OfType<LoopbackConfigApi>()
            .FirstOrDefault()?.SessionToken;
        _watchdogUpgradeNotifier = SendWatchdogUpgradeCommandAsync;
        _upgradeLeaseDirectory = null;
    }

    internal IpcCommandListener(
        Worker owner,
        WfpFailClosedManager wfp,
        IHostApplicationLifetime lifetime,
        ILogger<IpcCommandListener> logger,
        DpapiMachineSecretStore? secrets = null,
        WatchdogArbiter? arbiter = null,
        Func<string?>? uiSessionTokenProvider = null,
        Func<int, string, CancellationToken, Task<bool>>? watchdogUpgradeNotifier = null,
        string? upgradeLeaseDirectory = null)
    {
        _ownerFactory = () => owner;
        _wfp = wfp;
        _lifetime = lifetime;
        _logger = logger;
        _secrets = secrets ?? new DpapiMachineSecretStore();
        _arbiter = arbiter;
        _uiSessionTokenProvider = uiSessionTokenProvider;
        _watchdogUpgradeNotifier = watchdogUpgradeNotifier ?? SendWatchdogUpgradeCommandAsync;
        _upgradeLeaseDirectory = upgradeLeaseDirectory;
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

            case "GET_UI_SESSION_TOKEN":
            {
                // What/How/Why (CRIT-01 / SCR-20261221-01): Deliver the per-boot UI SessionToken exclusively
                // over the SYSTEM+Admins ACL-protected local Named Pipe instead of leaking it in GET /.
                var token = _uiSessionTokenProvider?.Invoke();
                if (string.IsNullOrWhiteSpace(token))
                    return (new ResponseFrame { Ok = false, Detail = "ERR|TOKEN_UNAVAILABLE" }, false);
                return (new ResponseFrame { Ok = true, Detail = token }, false);
            }

            case "VERIFY_UNINSTALL":
            {
                // What/How/Why (CRIT-02 / SCR-20261221-01): Broker --verify-uninstall through SYSTEM service
                // so secrets\ stays locked to LocalSystemSid without breaking legitimate Admin uninstalls.
                if (!TryAcquirePrivilegedAuthSlot(out var retryAfter))
                {
                    MagenTelemetry.Tamper("ipc-verify-uninstall-rate-limited");
                    return (new ResponseFrame
                    {
                        Ok = false,
                        Detail = $"LOCKED_OUT|{(int)Math.Ceiling(retryAfter.TotalSeconds)}"
                    }, false);
                }

                if (!_secrets.HasPassword())
                    return (new ResponseFrame { Ok = false, Detail = "ERR|NO_PASSWORD_CONFIGURED" }, false);

                if (!_secrets.VerifyPassword(cmd.Password ?? string.Empty))
                {
                    RecordAuthFailure();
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
                return (new ResponseFrame { Ok = true, Detail = "OK|VERIFIED" }, false);
            }

            case "PREPARE_UNINSTALL":
            {
                // What/How/Why (CRIT-02 & HIGH-22 / SCR-20261221-01): Broker --prepare-uninstall through SYSTEM
                // using Two-Phase Commit staging so password/recovery key are NEVER destroyed before commit.
                if (!TryAcquirePrivilegedAuthSlot(out var retryAfter))
                {
                    MagenTelemetry.Tamper("ipc-prepare-uninstall-rate-limited");
                    return (new ResponseFrame
                    {
                        Ok = false,
                        Detail = $"LOCKED_OUT|{(int)Math.Ceiling(retryAfter.TotalSeconds)}"
                    }, false);
                }

                if (!_secrets.HasPassword())
                    return (new ResponseFrame { Ok = true, Detail = "OK|UNSEEDED|" }, false);

                if (_secrets.TryStageUninstallAuthorization(cmd.Password ?? string.Empty, out var via, out var stageToken))
                {
                    ResetAuthFailures();
                    return (new ResponseFrame { Ok = true, Detail = $"OK|{via}|{stageToken}" }, false);
                }

                RecordAuthFailure();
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

            case "COMMIT_UNINSTALL":
            {
                // What/How/Why (HIGH-22 / SCR-20261221-01): Phase 2 commit — finalize recovery-key burn only after uninstall succeeds.
                var committed = _secrets.TryCommitUninstallAuthorization(cmd.Password ?? string.Empty);
                return (new ResponseFrame
                {
                    Ok = committed,
                    Detail = committed ? "OK|COMMITTED" : "ERR|INVALID_STAGE_TOKEN"
                }, false);
            }

            case "ROLLBACK_UNINSTALL":
            {
                // What/How/Why (HIGH-22 / SCR-20261221-01): Phase 2 rollback — preserve original password & offline recovery key.
                var rolledBack = _secrets.TryRollbackUninstallAuthorization(cmd.Password ?? string.Empty);
                return (new ResponseFrame
                {
                    Ok = rolledBack,
                    Detail = rolledBack ? "OK|ROLLED_BACK" : "ERR|INVALID_STAGE_TOKEN"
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
                var now = DateTimeOffset.UtcNow;
                var window = TimeSpan.FromSeconds(Constants.UpgradeWindowSeconds);
                var leaseKey = _secrets.TryGetOrCreateAuditHmacKey32();
                if (leaseKey is null)
                {
                    MagenTelemetry.Tamper("ipc-upgrade-lease-key-unavailable");
                    _logger.LogError("PREPARE_UPGRADE failed: HMAC signing key unavailable (fail-closed).");
                    return (new ResponseFrame
                    {
                        Ok = false,
                        Detail = "ERR|KEY_UNAVAILABLE"
                    }, false);
                }

                var leaseDir = _upgradeLeaseDirectory ?? _secrets.SecretsDirectory;
                var leaseToken = WatchdogUpgradeLease.CreateSignedLease(leaseKey, now, window);
                WatchdogUpgradeLease.TryWriteSignedLease(leaseDir, leaseToken);

                // What/How/Why (CRIT-04 / SCR-20261221-01): Transmit authenticated ENTER_UPGRADE_WINDOW to
                // the separate Magen.Watchdog.exe process and verify explicit ACK before returning OK.
                // Fail-closed: if Watchdog does not ACK, immediately purge the lease file so disk hydration cannot open the window.
                var watchdogAck = await _watchdogUpgradeNotifier(Constants.UpgradeWindowSeconds, leaseToken, ct)
                    .ConfigureAwait(false);
                if (!watchdogAck)
                {
                    WatchdogUpgradeLease.TryDeleteLeaseFile(leaseDir);
                    MagenTelemetry.Tamper("ipc-upgrade-watchdog-ack-failed");
                    _logger.LogError("PREPARE_UPGRADE failed: MagenWatchdog did not acknowledge upgrade window.");
                    return (new ResponseFrame
                    {
                        Ok = false,
                        Detail = "ERR|WATCHDOG_ACK_FAILED"
                    }, false);
                }

                _arbiter?.EnterUpgradeWindow(now, window);
                _logger.LogWarning("PREPARE_UPGRADE authorized & acknowledged by MagenWatchdog — upgrade window active for {Seconds}s.", Constants.UpgradeWindowSeconds);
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
        if (!OperatingSystem.IsWindows())
            return;
        StopServiceQuietlyWindows(serviceName);
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static void StopServiceQuietlyWindows(string serviceName)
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

    internal static async Task<bool> SendWatchdogUpgradeCommandAsync(int windowSeconds, string leaseToken, CancellationToken ct)
    {
        try
        {
            using var client = new NamedPipeClientStream(".", Constants.WatchdogControlPipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(Constants.WatchdogUpgradeAckTimeoutMs);
            await client.ConnectAsync(timeoutCts.Token).ConfigureAwait(false);

            // What/How/Why (SCR-20261222-11 v2, MED-17):
            // Verify WatchdogControlPipe server process is NT AUTHORITY\SYSTEM before transmitting upgrade leaseToken.
            if (OperatingSystem.IsWindows() && !NamedPipeServerIdentityVerifier.VerifyPipeServerIsLocalSystem(client))
            {
                MagenTelemetry.Tamper("watchdog-control-pipe-server-not-system");
                return false;
            }

            var payload = Encoding.UTF8.GetBytes($"ENTER_UPGRADE_WINDOW|{windowSeconds}|{leaseToken}\n");
            await client.WriteAsync(payload, timeoutCts.Token).ConfigureAwait(false);
            await client.FlushAsync(timeoutCts.Token).ConfigureAwait(false);

            using var reader = new StreamReader(client, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
            var ack = await reader.ReadLineAsync(timeoutCts.Token).ConfigureAwait(false);
            return ack is not null && ack.StartsWith("ACK|UPGRADE_WINDOW|", StringComparison.Ordinal);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// What/How/Why (CRIT-03 / SCR-20261221-01): Creates MagenCommandPipe via SecuredNamedPipeFactory using
    /// Win32 PIPE_REJECT_REMOTE_CLIENTS (0x00000008) + explicit Deny ACE for NetworkSid (S-1-5-2),
    /// without PipeOptions.CurrentUserOnly (0x20000000) so elevated local Administrators can connect.
    /// </summary>
    internal static NamedPipeServerStream CreateSecuredPipe()
        => SecuredNamedPipeFactory.CreateSecuredServer(
            pipeName: Constants.CommandPipeName,
            direction: PipeDirection.InOut,
            allowAdministrators: true,
            maxNumberOfServerInstances: 1);
}

/// <summary>
/// What/How/Why (CRIT-03 &amp; HIGH-17 / SCR-20261221-01): Pure Linux-testable Win32 Named Pipe flag &amp; ACL
/// builder plus safe P/Invoke CreateNamedPipeW wrapper enforcing PIPE_REJECT_REMOTE_CLIENTS (0x00000008)
/// and explicit Deny ACE for NetworkSid (S-1-5-2) atomically at creation time (zero TOCTOU, managed P/Invoke).
/// </summary>
internal static class SecuredNamedPipeFactory
{
    internal readonly record struct NativePipeFlags(
        uint OpenMode,
        uint PipeMode,
        PipeOptions ManagedOptions,
        bool RejectsRemoteClients,
        bool UsesCurrentUserOnly);

    internal readonly record struct PipeAclRuleSpec(
        string SidType,
        string AccessType,
        string Rights);

    internal static NativePipeFlags BuildNativeFlags(
        PipeDirection direction,
        bool singleInstance,
        bool allowAdministrators)
    {
        uint dirBits = direction switch
        {
            PipeDirection.In => Constants.PipeAccessInbound,
            PipeDirection.Out => Constants.PipeAccessOutbound,
            _ => Constants.PipeAccessDuplex
        };

        uint openMode = dirBits | Constants.FileFlagOverlapped;
        if (singleInstance)
            openMode |= Constants.FileFlagFirstPipeInstance;

        uint pipeMode = Constants.PipeTypeByte |
                        Constants.PipeReadModeByte |
                        Constants.PipeWait |
                        Constants.PipeRejectRemoteClientsNativeMode;

        // CRITICAL: Never set PipeOptions.CurrentUserOnly (0x20000000) when Administrators are permitted,
        // because MagenCore runs as LocalSystem and CurrentUserOnly rejects elevated Admin CLI clients.
        var managedOptions = PipeOptions.Asynchronous;
        bool rejectsRemote = (pipeMode & Constants.PipeRejectRemoteClientsNativeMode) == Constants.PipeRejectRemoteClientsNativeMode;
        bool usesCurrentUserOnly = (managedOptions & PipeOptions.CurrentUserOnly) != 0;

        return new NativePipeFlags(openMode, pipeMode, managedOptions, rejectsRemote, usesCurrentUserOnly);
    }

    internal static IReadOnlyList<PipeAclRuleSpec> BuildAclPlan(bool allowAdministrators)
    {
        var plan = new List<PipeAclRuleSpec>(allowAdministrators ? 3 : 2)
        {
            new("S-1-5-2", "Deny", "FullControl"),
            new("S-1-5-18", "Allow", "FullControl")
        };
        if (allowAdministrators)
            plan.Add(new("S-1-5-32-544", "Allow", "ReadWrite"));
        return plan;
    }

    internal static PipeSecurity BuildPipeSecurity(bool allowAdministrators)
    {
        var ps = new PipeSecurity();
        // Explicit Deny ACE for NetworkSid (S-1-5-2) FIRST to block remote SMB named-pipe sessions.
        ps.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Deny));
        ps.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        if (allowAdministrators)
        {
            ps.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                PipeAccessRights.ReadWrite,
                AccessControlType.Allow));
        }
        return ps;
    }

    internal static NamedPipeServerStream CreateSecuredServer(
        string pipeName,
        PipeDirection direction,
        bool allowAdministrators,
        int maxNumberOfServerInstances = 1)
    {
        var flags = BuildNativeFlags(direction, singleInstance: maxNumberOfServerInstances == 1, allowAdministrators);
        var pipeSecurity = BuildPipeSecurity(allowAdministrators);

        if (OperatingSystem.IsWindows())
        {
            var sdBytes = pipeSecurity.GetSecurityDescriptorBinaryForm();
            var sdPtr = Marshal.AllocHGlobal(sdBytes.Length);
            try
            {
                Marshal.Copy(sdBytes, 0, sdPtr, sdBytes.Length);
                var sa = new SECURITY_ATTRIBUTES
                {
                    nLength = Marshal.SizeOf<SECURITY_ATTRIBUTES>(),
                    lpSecurityDescriptor = sdPtr,
                    bInheritHandle = false
                };

                var fullName = BuildWindowsPipePath(pipeName);
                var handle = CreateNamedPipeW(
                    fullName,
                    flags.OpenMode,
                    flags.PipeMode,
                    (uint)Math.Clamp(maxNumberOfServerInstances, 1, 255),
                    (uint)Constants.PipeDefaultBufferBytes,
                    (uint)Constants.PipeDefaultBufferBytes,
                    0,
                    ref sa);

                if (!handle.IsInvalid)
                {
                    return new NamedPipeServerStream(direction, isAsync: true, isConnected: false, handle);
                }
                handle.Dispose();
            }
            finally
            {
                Marshal.FreeHGlobal(sdPtr);
            }
        }

        return NamedPipeServerStreamAcl.Create(
            pipeName: pipeName,
            direction: direction,
            maxNumberOfServerInstances: maxNumberOfServerInstances,
            transmissionMode: PipeTransmissionMode.Byte,
            options: flags.ManagedOptions,
            inBufferSize: 0,
            outBufferSize: 0,
            pipeSecurity: pipeSecurity);
    }

    internal static string BuildWindowsPipePath(string pipeName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);
        var trimmed = pipeName.Trim().TrimStart('\\');
        if (trimmed.StartsWith(".\\pipe\\", StringComparison.OrdinalIgnoreCase))
            return @"\\" + trimmed;
        return @"\\.\pipe\" + trimmed;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SECURITY_ATTRIBUTES
    {
        public int nLength;
        public IntPtr lpSecurityDescriptor;
        [MarshalAs(UnmanagedType.Bool)]
        public bool bInheritHandle;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateNamedPipeW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafePipeHandle CreateNamedPipeW(
        string lpName,
        uint dwOpenMode,
        uint dwPipeMode,
        uint nMaxInstances,
        uint nOutBufferSize,
        uint nInBufferSize,
        uint nDefaultTimeOut,
        ref SECURITY_ATTRIBUTES lpSecurityAttributes);
}

/// <summary>
/// What/How/Why (CRIT-04 / SCR-20261221-01): HMAC-SHA256 signed upgrade-window lease shared between
/// Magen.Core.exe and Magen.Watchdog.exe so upgrade windows survive cross-process restarts without
/// trusting unsigned files or allowing clock-skew window extension.
/// </summary>
internal static class WatchdogUpgradeLease
{
    internal static string CreateSignedLease(byte[] hmacKey32, DateTimeOffset issuedUtc, TimeSpan duration)
    {
        var clampedSec = Math.Clamp((int)Math.Ceiling(duration.TotalSeconds), 1, Constants.UpgradeWindowSeconds);
        var expiresUtc = issuedUtc.AddSeconds(clampedSec);
        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        var body = $"v1|{issuedUtc.UtcTicks}|{expiresUtc.UtcTicks}|{nonce}";
        var mac = ComputeMacHex(hmacKey32, body);
        return $"{body}|{mac}";
    }

    internal static bool TryVerifyLease(
        string? leaseToken,
        byte[] hmacKey32,
        DateTimeOffset nowUtc,
        out DateTimeOffset expiresUtc)
    {
        expiresUtc = DateTimeOffset.MinValue;
        if (string.IsNullOrWhiteSpace(leaseToken) || hmacKey32 is not { Length: 32 })
            return false;

        var parts = leaseToken.Trim().Split('|');
        if (parts.Length != 5 || parts[0] != "v1")
            return false;

        if (!long.TryParse(parts[1], out var issuedTicks) ||
            !long.TryParse(parts[2], out var expiresTicks) ||
            string.IsNullOrWhiteSpace(parts[3]) ||
            parts[4].Length != 64)
            return false;

        if (expiresTicks <= issuedTicks)
            return false;

        var issued = new DateTimeOffset(issuedTicks, TimeSpan.Zero);
        var expires = new DateTimeOffset(expiresTicks, TimeSpan.Zero);
        var span = expires - issued;
        if (span <= TimeSpan.Zero || span > TimeSpan.FromSeconds(Constants.UpgradeWindowSeconds))
            return false;
        if (issued > nowUtc.AddSeconds(30))
            return false;

        var body = $"{parts[0]}|{parts[1]}|{parts[2]}|{parts[3]}";
        var expectedMac = ComputeMacHex(hmacKey32, body);
        if (!CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(expectedMac),
                Encoding.ASCII.GetBytes(parts[4].ToLowerInvariant())))
            return false;

        if (nowUtc >= expires)
            return false;

        expiresUtc = expires;
        return true;
    }

    internal static void TryDeleteLeaseFile(string secretsDir)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(secretsDir))
                return;
            var path = Path.Combine(secretsDir, Constants.WatchdogUpgradeLeaseFileName);
            if (File.Exists(path))
                File.Delete(path);
        }
        catch
        {
            // Best-effort cleanup on fail-closed rollback.
        }
    }

    internal static bool TryWriteSignedLease(string secretsDir, string leaseToken)
    {
        try
        {
            Directory.CreateDirectory(secretsDir);
            var path = Path.Combine(secretsDir, Constants.WatchdogUpgradeLeaseFileName);
            var tmp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            File.WriteAllText(tmp, leaseToken, Encoding.UTF8);
            if (File.Exists(path))
                File.Replace(tmp, path, null);
            else
                File.Move(tmp, path);
            SecureDirectoryAcl.EnsureSystemOnlyFile(path);
            return true;
        }
        catch
        {
            return false;
        }
    }

    internal static bool TryReadValidLeaseFromDisk(
        string secretsDir,
        byte[]? hmacKey32,
        DateTimeOffset nowUtc,
        out DateTimeOffset expiresUtc)
    {
        expiresUtc = DateTimeOffset.MinValue;
        if (hmacKey32 is not { Length: 32 })
            return false;
        try
        {
            var path = Path.Combine(secretsDir, Constants.WatchdogUpgradeLeaseFileName);
            if (!File.Exists(path))
                return false;
            var token = File.ReadAllText(path, Encoding.UTF8);
            return TryVerifyLease(token, hmacKey32, nowUtc, out expiresUtc);
        }
        catch
        {
            return false;
        }
    }

    private static string ComputeMacHex(byte[] hmacKey32, string body)
    {
        using var hmac = new HMACSHA256(hmacKey32);
        var hash = hmac.ComputeHash(Encoding.UTF8.GetBytes("magen-watchdog-lease|" + body));
        return Convert.ToHexString(hash).ToLowerInvariant();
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
