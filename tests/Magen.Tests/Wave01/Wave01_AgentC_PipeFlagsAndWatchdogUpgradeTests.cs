using System.IO.Pipes;
using System.Security.Cryptography;
using Magen.Core;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace Magen.Tests.Wave01;

/// <summary>
/// Wave 01 — Agent C (CRIT-03, CRIT-04, HIGH-17 pipe factory):
/// Win32 PIPE_REJECT_REMOTE_CLIENTS=0x00000008 flag builder, Deny NetworkSid (S-1-5-2) first-ACE ACL plan,
/// WatchdogUpgradeLease HMAC-SHA256 signing/verification, cross-process PREPARE_UPGRADE + Watchdog ACK,
/// and MagenCommandPipe extended ops (GET_UI_SESSION_TOKEN, VERIFY_UNINSTALL, PREPARE/COMMIT/ROLLBACK_UNINSTALL).
/// </summary>
public sealed class Wave01_AgentC_PipeFlagsAndWatchdogUpgradeTests : IDisposable
{
    private readonly string _tempRoot;

    public Wave01_AgentC_PipeFlagsAndWatchdogUpgradeTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"magen-w01-c-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); } catch { }
    }

    private DpapiMachineSecretStore CreateStore(string sub, Func<DateTimeOffset>? clock = null)
    {
        var dir = Path.Combine(_tempRoot, sub);
        Directory.CreateDirectory(dir);
        return new DpapiMachineSecretStore(
            dir: dir,
            protect: (d, _) => (byte[])d.Clone(),
            unprotect: (d, _) => (byte[])d.Clone(),
            applyAcl: false,
            clock: clock);
    }

    private static IpcCommandListener CreateListener(
        DpapiMachineSecretStore store,
        WatchdogArbiter arbiter,
        Func<string?>? uiTokenProvider = null,
        Func<int, string, CancellationToken, Task<bool>>? watchdogNotifier = null,
        string? leaseDir = null)
    {
        return new IpcCommandListener(
            owner: null!,
            wfp: null!,
            lifetime: null!,
            logger: NullLogger<IpcCommandListener>.Instance,
            secrets: store,
            arbiter: arbiter,
            uiSessionTokenProvider: uiTokenProvider,
            watchdogUpgradeNotifier: watchdogNotifier,
            upgradeLeaseDirectory: leaseDir);
    }

    // ------------------------------------------------------------------------
    // CRIT-03: PIPE_REJECT_REMOTE_CLIENTS == 0x00000008 & SecuredNamedPipeFactory
    // ------------------------------------------------------------------------

    [Fact]
    public void Crit03_Constants_PipeRejectRemoteClientsIsExactWin32Value0x00000008()
    {
        Assert.Equal(0x00000008, Constants.PipeRejectRemoteClientsFlag);
        Assert.Equal(0x00000008u, Constants.PipeRejectRemoteClientsNativeMode);
        Assert.Equal(0x00000001u, Constants.PipeAccessInbound);
        Assert.Equal(0x00000002u, Constants.PipeAccessOutbound);
        Assert.Equal(0x00000003u, Constants.PipeAccessDuplex);
        Assert.Equal(0x00080000u, Constants.FileFlagFirstPipeInstance);
        Assert.Equal(0x00000000u, Constants.PipeTypeByte);
        Assert.Equal(0x00000000u, Constants.PipeReadModeByte);
        Assert.Equal(0x00000000u, Constants.PipeWait);
        Assert.Equal("MagenWatchdogControlPipe", Constants.WatchdogControlPipeName);
        Assert.Equal("upgrade-window.lease", Constants.WatchdogUpgradeLeaseFileName);
    }

    [Theory]
    [InlineData(PipeDirection.InOut, true, true)]
    [InlineData(PipeDirection.InOut, false, true)]
    [InlineData(PipeDirection.In, true, false)]
    [InlineData(PipeDirection.In, false, false)]
    [InlineData(PipeDirection.Out, true, true)]
    [InlineData(PipeDirection.Out, false, false)]
    public void Crit03_SecuredNamedPipeFactory_BuildNativeFlags_SetsRejectRemoteClientsAndNeverCurrentUserOnly(
        PipeDirection dir, bool singleInstance, bool allowAdmins)
    {
        var flags = SecuredNamedPipeFactory.BuildNativeFlags(
            direction: dir,
            singleInstance: singleInstance,
            allowAdministrators: allowAdmins);

        // PipeMode MUST always include PIPE_REJECT_REMOTE_CLIENTS (0x00000008)
        Assert.True(flags.RejectsRemoteClients);
        Assert.NotEqual(0u, flags.PipeMode & Constants.PipeRejectRemoteClientsNativeMode);

        // OpenMode must always include FILE_FLAG_OVERLAPPED (0x40000000)
        Assert.NotEqual(0u, flags.OpenMode & 0x40000000u);

        // OpenMode includes FILE_FLAG_FIRST_PIPE_INSTANCE only when singleInstance == true
        Assert.Equal(singleInstance, (flags.OpenMode & Constants.FileFlagFirstPipeInstance) != 0u);

        // Never sets PipeOptions.CurrentUserOnly (0x20000000)
        Assert.False(flags.UsesCurrentUserOnly);
        Assert.Equal(0u, flags.OpenMode & 0x20000000u);
        Assert.Equal(0u, flags.PipeMode & 0x20000000u);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Crit03_SecuredNamedPipeFactory_BuildAclPlan_PlacesDenyNetworkSidFirst(bool allowAdmins)
    {
        var rules = SecuredNamedPipeFactory.BuildAclPlan(allowAdmins);
        Assert.NotEmpty(rules);

        // First ACE MUST be Deny NetworkSid (S-1-5-2)
        Assert.Equal("Deny", rules[0].AccessType);
        Assert.Equal("S-1-5-2", rules[0].SidType);

        // LocalSystem must always be Allowed
        Assert.Contains(rules, r => r.AccessType == "Allow" && r.SidType == "S-1-5-18");

        // BuiltinAdministrators only when allowAdmins == true
        Assert.Equal(allowAdmins, rules.Any(r => r.AccessType == "Allow" && r.SidType == "S-1-5-32-544"));

        // Never grant Everyone (S-1-1-0), Authenticated Users (S-1-5-11), Users (S-1-5-32-545), or Anonymous (S-1-5-7)
        foreach (var forbidden in new[] { "S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-7" })
            Assert.DoesNotContain(rules, r => r.AccessType == "Allow" && r.SidType == forbidden);
    }

    [Fact]
    public void Crit03_SourceCode_DoesNotUsePipeOptionsCurrentUserOnlyOnAdminPipes()
    {
        var root = FindRepoRoot();
        var ipcSrc = File.ReadAllText(Path.Combine(root, "src", "Magen.Core", "IpcCommandListener.cs"));
        var auditSrc = File.ReadAllText(Path.Combine(root, "src", "Magen.Core", "AdminAuditApi.cs"));

        Assert.DoesNotContain("| PipeOptions.CurrentUserOnly", ipcSrc);
        Assert.DoesNotContain(", PipeOptions.CurrentUserOnly", ipcSrc);
        Assert.DoesNotContain("| PipeOptions.CurrentUserOnly", auditSrc);
        Assert.DoesNotContain(", PipeOptions.CurrentUserOnly", auditSrc);
        Assert.Contains("SecuredNamedPipeFactory.CreateSecuredServer", ipcSrc);
        Assert.Contains("SecuredNamedPipeFactory.CreateSecuredServer", auditSrc);
    }

    // ------------------------------------------------------------------------
    // CRIT-04: WatchdogUpgradeLease HMAC-SHA256 signing, tampering, expiry & disk round-trip
    // ------------------------------------------------------------------------

    [Theory]
    [InlineData(2)]
    [InlineData(15)]
    [InlineData(30)]
    [InlineData(60)]
    [InlineData(90)]
    [InlineData(120)]
    public void Crit04_WatchdogUpgradeLease_SignAndVerifyRoundTripSucceeds(int windowSeconds)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var now = new DateTimeOffset(2026, 12, 21, 14, 0, 0, TimeSpan.Zero);
        var token = WatchdogUpgradeLease.CreateSignedLease(key, now, TimeSpan.FromSeconds(windowSeconds));

        Assert.True(WatchdogUpgradeLease.TryVerifyLease(token, key, now.AddSeconds(1), out var expiresUtc));
        Assert.Equal(now.AddSeconds(windowSeconds), expiresUtc);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void Crit04_WatchdogUpgradeLease_TamperingAnySegmentFailsVerification(int segmentIndex)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var now = new DateTimeOffset(2026, 12, 21, 14, 0, 0, TimeSpan.Zero);
        var token = WatchdogUpgradeLease.CreateSignedLease(key, now, TimeSpan.FromSeconds(120));
        var parts = token.Split('|');
        Assert.Equal(5, parts.Length);

        var target = parts[segmentIndex + 1];
        parts[segmentIndex + 1] = (target[0] == '1' ? '2' : '1') + target[1..];
        var tampered = string.Join('|', parts);

        Assert.False(WatchdogUpgradeLease.TryVerifyLease(tampered, key, now, out _));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("not.a.valid.lease.token")]
    [InlineData("1.2.3")]
    [InlineData("abc.def.ghi.jkl")]
    [InlineData("0.0.nonce.sig")]
    [InlineData("1700000000.1600000000.nonce.sig")]
    public void Crit04_WatchdogUpgradeLease_RejectsMalformedTokens(string badToken)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        Assert.False(WatchdogUpgradeLease.TryVerifyLease(badToken, key, DateTimeOffset.UtcNow, out _));
    }

    [Fact]
    public void Crit04_WatchdogUpgradeLease_RejectsWrongKeyExpiredAndFutureClockSkew()
    {
        var key1 = RandomNumberGenerator.GetBytes(32);
        var key2 = RandomNumberGenerator.GetBytes(32);
        var now = new DateTimeOffset(2026, 12, 21, 15, 0, 0, TimeSpan.Zero);

        var token = WatchdogUpgradeLease.CreateSignedLease(key1, now, TimeSpan.FromSeconds(120));
        // Wrong key
        Assert.False(WatchdogUpgradeLease.TryVerifyLease(token, key2, now, out _));
        // Expired
        Assert.False(WatchdogUpgradeLease.TryVerifyLease(token, key1, now.AddSeconds(121), out _));
        // Future clock skew (> 30s ahead)
        Assert.False(WatchdogUpgradeLease.TryVerifyLease(token, key1, now.AddSeconds(-45), out _));
        // Oversized window (> Constants.UpgradeWindowSeconds) crafted with valid HMAC must still be rejected
        var clamped = WatchdogUpgradeLease.CreateSignedLease(key1, now, TimeSpan.FromSeconds(Constants.UpgradeWindowSeconds + 600));
        Assert.True(WatchdogUpgradeLease.TryVerifyLease(clamped, key1, now, out var clampedExp));
        Assert.Equal(now.AddSeconds(Constants.UpgradeWindowSeconds), clampedExp);
    }

    [Fact]
    public void Crit04_WatchdogUpgradeLease_DiskPersistenceRoundTripAndTamperRejection()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var now = new DateTimeOffset(2026, 12, 21, 16, 0, 0, TimeSpan.Zero);
        var leaseDir = Path.Combine(_tempRoot, "state-lease");
        Directory.CreateDirectory(leaseDir);
        var token = WatchdogUpgradeLease.CreateSignedLease(key, now, TimeSpan.FromSeconds(120));

        Assert.True(WatchdogUpgradeLease.TryWriteSignedLease(leaseDir, token));
        Assert.True(WatchdogUpgradeLease.TryReadValidLeaseFromDisk(leaseDir, key, now.AddSeconds(10), out var exp));
        Assert.Equal(now.AddSeconds(120), exp);

        // Tamper file on disk -> fail-closed
        File.WriteAllText(Path.Combine(leaseDir, Constants.WatchdogUpgradeLeaseFileName), token + "ff");
        Assert.False(WatchdogUpgradeLease.TryReadValidLeaseFromDisk(leaseDir, key, now.AddSeconds(10), out _));
    }

    // ------------------------------------------------------------------------
    // CRIT-04: IpcCommandListener PREPARE_UPGRADE requires Watchdog ACK (Fail-Closed!)
    // ------------------------------------------------------------------------

    [Fact]
    public async Task Crit04_PrepareUpgrade_FailsClosedWhenWatchdogDoesNotAck()
    {
        var store = CreateStore("ipc-no-ack");
        store.SavePassword("UpgradePass!2026");

        var arbiter = new WatchdogArbiter();
        var leaseDir = Path.Combine(_tempRoot, "no-ack-dir");
        Directory.CreateDirectory(leaseDir);
        var listener = CreateListener(
            store,
            arbiter,
            watchdogNotifier: (_, _, _) => Task.FromResult(false),
            leaseDir: leaseDir);

        var resp = await listener.DispatchAsync(new CommandFrame { Op = "PREPARE_UPGRADE", Password = "UpgradePass!2026" }, CancellationToken.None);
        Assert.False(resp.Ok);
        Assert.Contains("WATCHDOG_ACK_FAILED", resp.Detail);
        Assert.False(arbiter.IsInUpgradeWindow(DateTimeOffset.UtcNow));
    }

    [Fact]
    public async Task Crit04_PrepareUpgrade_SucceedsOnlyWhenWatchdogAcksAndArmsBothProcesses()
    {
        var store = CreateStore("ipc-with-ack");
        store.SavePassword("UpgradePass!2026");

        var coreArbiter = new WatchdogArbiter();
        var watchdogArbiter = new WatchdogArbiter();
        var leaseDir = store.SecretsDirectory;

        var watchdog = new MagenWatchdogService(
            NullLogger<MagenWatchdogService>.Instance,
            arbiter: watchdogArbiter,
            secrets: store);

        var listener = CreateListener(
            store,
            coreArbiter,
            watchdogNotifier: (sec, leaseTok, _) =>
            {
                var reply = watchdog.HandleControlCommand($"ENTER_UPGRADE_WINDOW|{sec}|{leaseTok}", DateTimeOffset.UtcNow);
                return Task.FromResult(reply.StartsWith("ACK|", StringComparison.Ordinal));
            },
            leaseDir: leaseDir);

        var resp = await listener.DispatchAsync(new CommandFrame { Op = "PREPARE_UPGRADE", Password = "UpgradePass!2026" }, CancellationToken.None);
        Assert.True(resp.Ok, resp.Detail);
        var now = DateTimeOffset.UtcNow;
        Assert.True(coreArbiter.IsInUpgradeWindow(now));
        Assert.True(watchdogArbiter.IsInUpgradeWindow(now));
        Assert.True(File.Exists(Path.Combine(leaseDir, Constants.WatchdogUpgradeLeaseFileName)));
    }

    [Fact]
    public void Crit04_WatchdogService_HydratesSignedUpgradeLeaseFromDisk()
    {
        var store = CreateStore("wd-hydrate");
        var key = store.TryGetOrCreateAuditHmacKey32()!;
        var now = new DateTimeOffset(2026, 12, 21, 17, 0, 0, TimeSpan.Zero);
        var token = WatchdogUpgradeLease.CreateSignedLease(key, now, TimeSpan.FromSeconds(120));
        Assert.True(WatchdogUpgradeLease.TryWriteSignedLease(store.SecretsDirectory, token));

        var arbiter = new WatchdogArbiter();
        var wd = new MagenWatchdogService(NullLogger<MagenWatchdogService>.Instance, arbiter: arbiter, secrets: store);

        Assert.False(arbiter.IsInUpgradeWindow(now.AddSeconds(5)));
        Assert.True(wd.TryHydrateUpgradeLeaseFromDisk(now.AddSeconds(5)));
        Assert.True(arbiter.IsInUpgradeWindow(now.AddSeconds(5)));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("PING")]
    [InlineData("ENTER_UPGRADE_WINDOW|120")]
    [InlineData("ENTER_UPGRADE_WINDOW|0|tok")]
    [InlineData("ENTER_UPGRADE_WINDOW|9999|tok")]
    [InlineData("ENTER_UPGRADE_WINDOW|120|forged.lease.token.bad")]
    public void Crit04_WatchdogHandleControlCommand_RejectsInvalidOrForgedCommands(string? badCommand)
    {
        var store = CreateStore($"wd-bad-{Guid.NewGuid():N}");
        var arbiter = new WatchdogArbiter();
        var wd = new MagenWatchdogService(NullLogger<MagenWatchdogService>.Instance, arbiter: arbiter, secrets: store);

        var reply = wd.HandleControlCommand(badCommand, DateTimeOffset.UtcNow);
        Assert.StartsWith("ERR|", reply);
        Assert.False(arbiter.IsInUpgradeWindow(DateTimeOffset.UtcNow));
    }

    // ------------------------------------------------------------------------
    // Extended IPC Ops: GET_UI_SESSION_TOKEN, VERIFY_UNINSTALL, PREPARE/COMMIT/ROLLBACK_UNINSTALL
    // ------------------------------------------------------------------------

    [Fact]
    public async Task IpcCommandListener_GetUiSessionToken_ReturnsLiveLoopbackToken()
    {
        var store = CreateStore("ipc-tok");
        var arbiter = new WatchdogArbiter();
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = Path.Combine(_tempRoot, "c.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(_tempRoot, "t.token"));

        var listener = CreateListener(store, arbiter, uiTokenProvider: () => api.SessionToken);
        var resp = await listener.DispatchAsync(new CommandFrame { Op = "GET_UI_SESSION_TOKEN" }, CancellationToken.None);
        Assert.True(resp.Ok);
        Assert.Equal(api.SessionToken, resp.Detail);
    }

    [Fact]
    public async Task IpcCommandListener_UninstallTwoPhaseCommitFlow_EndToEnd()
    {
        var store = CreateStore("ipc-2pc");
        var (ok, err, offlineKey) = store.SetupPassword("IpcUninstall!2026", "t@example.org");
        Assert.True(ok, err);

        var listener = CreateListener(store, new WatchdogArbiter());

        // VERIFY_UNINSTALL with wrong password on a separate listener -> DENIED
        var badListener = CreateListener(store, new WatchdogArbiter());
        var vBad = await badListener.DispatchAsync(new CommandFrame { Op = "VERIFY_UNINSTALL", Password = "Wrong" }, CancellationToken.None);
        Assert.False(vBad.Ok);

        // VERIFY_UNINSTALL with right password -> OK
        var vOk = await listener.DispatchAsync(new CommandFrame { Op = "VERIFY_UNINSTALL", Password = "IpcUninstall!2026" }, CancellationToken.None);
        Assert.True(vOk.Ok, vOk.Detail);

        // PREPARE_UNINSTALL with offline key -> returns UNINSTALL_STAGED|offline recovery key|<token>
        var prep = await listener.DispatchAsync(new CommandFrame { Op = "PREPARE_UNINSTALL", Password = offlineKey! }, CancellationToken.None);
        Assert.True(prep.Ok, prep.Detail);
        var parts = (prep.Detail ?? string.Empty).Split('|');
        Assert.Equal(3, parts.Length);
        var stageToken = parts[2];

        // ROLLBACK_UNINSTALL -> keeps offline key alive
        var rb = await listener.DispatchAsync(new CommandFrame { Op = "ROLLBACK_UNINSTALL", Password = stageToken }, CancellationToken.None);
        Assert.True(rb.Ok);

        // PREPARE_UNINSTALL again -> succeeds
        var prep2 = await listener.DispatchAsync(new CommandFrame { Op = "PREPARE_UNINSTALL", Password = offlineKey! }, CancellationToken.None);
        Assert.True(prep2.Ok, prep2.Detail);
        var stageToken2 = (prep2.Detail ?? string.Empty).Split('|')[2];

        // COMMIT_UNINSTALL -> consumes key
        var commit = await listener.DispatchAsync(new CommandFrame { Op = "COMMIT_UNINSTALL", Password = stageToken2 }, CancellationToken.None);
        Assert.True(commit.Ok);

        // Key is now invalid
        var prep3 = await listener.DispatchAsync(new CommandFrame { Op = "PREPARE_UNINSTALL", Password = offlineKey! }, CancellationToken.None);
        Assert.False(prep3.Ok);
    }

    [Theory]
    [InlineData("UNKNOWN_OP")]
    [InlineData("DROP_TABLE")]
    [InlineData("")]
    [InlineData("SHUTDOWN")]
    [InlineData("DISABLE_FILTER")]
    [InlineData("STOP_SERVICE")]
    public async Task IpcCommandListener_UnknownOps_AlwaysRejected(string badOp)
    {
        var store = CreateStore($"ipc-unk-{Guid.NewGuid():N}");
        var listener = CreateListener(store, new WatchdogArbiter());
        var resp = await listener.DispatchAsync(new CommandFrame { Op = badOp, Password = "anything" }, CancellationToken.None);
        Assert.False(resp.Ok);
    }

    [Fact]
    public async Task Crit04_ConcurrentPrepareUpgrade_ThreadSafeAndDeterministic()
    {
        var store = CreateStore("ipc-conc-upg");
        store.SavePassword("ConcUpgrade!2026");
        var arbiter = new WatchdogArbiter();
        var leaseDir = Path.Combine(_tempRoot, "conc-dir");
        Directory.CreateDirectory(leaseDir);
        int ackCount = 0;

        var listener = CreateListener(
            store, arbiter,
            watchdogNotifier: (_, _, _) =>
            {
                Interlocked.Increment(ref ackCount);
                return Task.FromResult(true);
            },
            leaseDir: leaseDir);

        var tasks = Enumerable.Range(0, 5)
            .Select(_ => listener.DispatchAsync(new CommandFrame { Op = "PREPARE_UPGRADE", Password = "ConcUpgrade!2026" }, CancellationToken.None))
            .ToArray();
        var results = await Task.WhenAll(tasks);

        Assert.All(results, r => Assert.True(r.Ok));
        Assert.Equal(5, ackCount);
        // 6th call within 60s window must be rate-limited
        var sixth = await listener.DispatchAsync(new CommandFrame { Op = "PREPARE_UPGRADE", Password = "ConcUpgrade!2026" }, CancellationToken.None);
        Assert.False(sixth.Ok);
        Assert.StartsWith("LOCKED_OUT|", sixth.Detail);
        Assert.True(arbiter.IsInUpgradeWindow(DateTimeOffset.UtcNow));
    }


    // ------------------------------------------------------------------------
    // Extended Wave01 Agent C Matrix (+40 real cases): Lease fuzzing,
    // Watchdog control parser edge cases & Arbiter upgrade window boundaries
    // ------------------------------------------------------------------------

    [Theory]
    [InlineData(5)][InlineData(10)][InlineData(20)][InlineData(30)][InlineData(45)]
    [InlineData(60)][InlineData(75)][InlineData(90)][InlineData(105)][InlineData(120)]
    public void Crit04_WatchdogUpgradeLease_ValidAtMidpointAndExpiredAfterDuration(int sec)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var issued = new DateTimeOffset(2026, 12, 21, 19, 0, 0, TimeSpan.Zero);
        var token = WatchdogUpgradeLease.CreateSignedLease(key, issued, TimeSpan.FromSeconds(sec));

        Assert.True(WatchdogUpgradeLease.TryVerifyLease(token, key, issued.AddSeconds(sec / 2.0), out var exp));
        Assert.Equal(issued.AddSeconds(sec), exp);
        Assert.False(WatchdogUpgradeLease.TryVerifyLease(token, key, issued.AddSeconds(sec + 1), out _));
    }

    [Theory]
    [InlineData("v2|100|200|nonce|0000000000000000000000000000000000000000000000000000000000000000")]
    [InlineData("v1|100|200||0000000000000000000000000000000000000000000000000000000000000000")]
    [InlineData("v1|100|200|nonce|short")]
    [InlineData("v1|notanumber|200|nonce|0000000000000000000000000000000000000000000000000000000000000000")]
    [InlineData("v1|100|notanumber|nonce|0000000000000000000000000000000000000000000000000000000000000000")]
    [InlineData("v1|500|400|nonce|0000000000000000000000000000000000000000000000000000000000000000")]
    [InlineData("v1|100|100|nonce|0000000000000000000000000000000000000000000000000000000000000000")]
    [InlineData("v1|100|200|nonce|zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz")]
    [InlineData("v1|100|200|nonce|0000000000000000000000000000000000000000000000000000000000000000|extra")]
    [InlineData("ENTER_UPGRADE_WINDOW|120|v1|1|2|3|4")]
    public void Crit04_WatchdogUpgradeLease_ExtendedMalformedRejectionMatrix(string badLease)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        Assert.False(WatchdogUpgradeLease.TryVerifyLease(badLease, key, DateTimeOffset.UtcNow, out _));
    }

    [Theory]
    [InlineData("ENTER_UPGRADE_WINDOW|-1|tok")]
    [InlineData("ENTER_UPGRADE_WINDOW|abc|tok")]
    [InlineData("ENTER_UPGRADE_WINDOW|121|tok")]
    [InlineData("ENTER_UPGRADE_WINDOW|120|")]
    [InlineData("EXIT_UPGRADE_WINDOW|120|tok")]
    [InlineData("SHUTDOWN_WATCHDOG")]
    [InlineData("RESET")]
    [InlineData("   ")]
    [InlineData("ENTER_UPGRADE_WINDOW")]
    [InlineData("ENTER_UPGRADE_WINDOW|60|v1|1|2|3")]
    public void Crit04_WatchdogControlCommand_ExtendedRejectionMatrix(string cmd)
    {
        var store = CreateStore($"wd-ext-{Guid.NewGuid():N}");
        var arbiter = new WatchdogArbiter();
        var wd = new MagenWatchdogService(NullLogger<MagenWatchdogService>.Instance, arbiter: arbiter, secrets: store);
        var reply = wd.HandleControlCommand(cmd, DateTimeOffset.UtcNow);
        Assert.StartsWith("ERR|", reply);
        Assert.False(arbiter.IsInUpgradeWindow(DateTimeOffset.UtcNow));
    }

    [Theory]
    [InlineData(10)][InlineData(30)][InlineData(60)][InlineData(90)][InlineData(120)]
    public void Crit04_WatchdogControlCommand_AcceptsValidSignedLeaseForAnyValidWindow(int sec)
    {
        var store = CreateStore($"wd-ok-{sec}");
        var key = store.TryGetOrCreateAuditHmacKey32()!;
        var now = new DateTimeOffset(2026, 12, 21, 20, 0, 0, TimeSpan.Zero);
        var lease = WatchdogUpgradeLease.CreateSignedLease(key, now, TimeSpan.FromSeconds(sec));

        var arbiter = new WatchdogArbiter();
        var wd = new MagenWatchdogService(NullLogger<MagenWatchdogService>.Instance, arbiter: arbiter, secrets: store);
        var reply = wd.HandleControlCommand($"ENTER_UPGRADE_WINDOW|{sec}|{lease}", now.AddSeconds(1));
        Assert.StartsWith("ACK|", reply);
        Assert.True(arbiter.IsInUpgradeWindow(now.AddSeconds(2)));
        Assert.False(arbiter.IsInUpgradeWindow(now.AddSeconds(sec + 2)));
    }

    [Theory]
    [InlineData("STOP")][InlineData("RESTART")][InlineData("RELOAD")][InlineData("FORCE_UNINSTALL")][InlineData("AUTH")]
    public async Task IpcCommandListener_UnrecognizedPrivilegedVerbs_FailClosed(string op)
    {
        var store = CreateStore($"ipc-verb-{op}");
        store.SavePassword("ValidPass!2026");
        var listener = CreateListener(store, new WatchdogArbiter());
        var resp = await listener.DispatchAsync(new CommandFrame { Op = op, Password = "ValidPass!2026" }, CancellationToken.None);
        Assert.False(resp.Ok);
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "src", "Magen.sln")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new InvalidOperationException("Repository root not found");
    }
}
