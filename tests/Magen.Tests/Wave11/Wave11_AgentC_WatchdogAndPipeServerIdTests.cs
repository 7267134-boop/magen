namespace Magen.Tests.Wave11;

using System.IO.Pipes;
using System.ServiceProcess;
using CsCheck;
using Magen.Core;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

/// <summary>
/// Wave 11 — Agent C (SCR-20261222-11):
/// Deep behavioral, state-machine, and security contract verification for:
/// MED-17 (NamedPipeServerIdentityVerifier — SYSTEM S-1-5-18 verification before sending password or heartbeat),
/// MED-19 (MagenWatchdogService 30s initial connect &amp; StartPending grace state machine — prevents cold-boot Kill-Loop),
/// MED-20 (MagenWatchdogService ForceKillCore falls through to verified process-name scan when trackedPid exited/recycled).
/// </summary>
public sealed class Wave11_AgentC_WatchdogAndPipeServerIdTests
{
    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "src", "Magen.sln")))
            dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("Could not locate repo root.");
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-17: NamedPipeServerIdentityVerifier (SYSTEM S-1-5-18 Enforcement)
    // ════════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData("S-1-5-18", true)]
    [InlineData("s-1-5-18", true)]
    [InlineData("  S-1-5-18  ", true)]
    [InlineData("S-1-5-32-544", false)] // Builtin Administrators (NOT SYSTEM)
    [InlineData("S-1-5-19", false)]     // LocalService
    [InlineData("S-1-5-20", false)]     // NetworkService
    [InlineData("S-1-1-0", false)]      // Everyone
    [InlineData("S-1-5-2", false)]      // Network
    [InlineData("S-1-5-21-3623811015-3361044348-30300820-1001", false)] // Standard local user
    [InlineData("S-1-5-180", false)]    // Prefix spoof
    [InlineData("S-1-5-18-1", false)]   // Suffix spoof
    [InlineData("", false)]
    [InlineData("   ", false)]
    [InlineData(null, false)]
    public void Med17_IsLocalSystemSid_AcceptsOnlyExactS1518(string? sid, bool expected)
    {
        Assert.Equal(expected, NamedPipeServerIdentityVerifier.IsLocalSystemSid(sid));
    }

    [Theory]
    [InlineData(true, 400U, "S-1-5-18", true)]
    [InlineData(true, 400U, "s-1-5-18", true)]
    [InlineData(false, 400U, "S-1-5-18", false)]     // Probe failed -> fail-closed
    [InlineData(true, 0U, "S-1-5-18", false)]        // PID 0 -> fail-closed
    [InlineData(true, 1234U, "S-1-5-32-544", false)] // Admin hijacker -> fail-closed
    [InlineData(true, 5678U, "S-1-5-21-1-2-3-1001", false)] // Unprivileged pipe squatter -> fail-closed
    [InlineData(true, 5678U, null, false)]           // Missing SID -> fail-closed
    public void Med17_VerifyPipeServerIsLocalSystem_FailsClosedOnNonSystemOrProbeError(
        bool probeOk, uint pid, string? sid, bool expected)
    {
        using var dummyClient = new NamedPipeClientStream(".", "magen_test_unused", PipeDirection.Out);
        var actual = NamedPipeServerIdentityVerifier.VerifyPipeServerIsLocalSystem(
            dummyClient,
            _ => new NamedPipeServerIdentityVerifier.PipeServerIdentityProbeResult(probeOk, pid, sid));
        Assert.Equal(expected, actual);
    }

    [Fact]
    public void Med17_VerifyPipeServerIsLocalSystem_NullClientFailsClosed()
    {
        Assert.False(NamedPipeServerIdentityVerifier.VerifyPipeServerIsLocalSystem(null!));
    }

    [Fact]
    public void Med17_SourceContract_PrepareUpgradeAndHeartbeatVerifySystemPipeServerBeforeSending()
    {
        var root = FindRepoRoot();
        var programSrc = File.ReadAllText(Path.Combine(root, "src", "Magen.Core", "Program.cs"));
        var heartbeatSrc = File.ReadAllText(Path.Combine(root, "src", "Magen.Core", "HeartbeatEmitterService.cs"));

        // Verify PrepareUpgradeAsync calls VerifyPipeServerIsLocalSystem BEFORE MessagePackSerializer.Serialize(CommandFrame)
        int prepStart = programSrc.IndexOf("internal static async Task<int> PrepareUpgradeAsync()", StringComparison.Ordinal);
        int verifyIdx = programSrc.IndexOf("VerifyPipeServerIsLocalSystem(client)", prepStart, StringComparison.Ordinal);
        int serializeIdx = programSrc.IndexOf("new CommandFrame { Op = \"PREPARE_UPGRADE\"", prepStart, StringComparison.Ordinal);
        Assert.True(prepStart > 0 && verifyIdx > prepStart && verifyIdx < serializeIdx,
            "PrepareUpgradeAsync must verify SYSTEM pipe server identity BEFORE serializing/sending Admin password.");

        // Verify HeartbeatEmitterService calls VerifyPipeServerIsLocalSystem BEFORE WriteLineAsync(HeartbeatCodec.Encode)
        int hbVerifyIdx = heartbeatSrc.IndexOf("VerifyPipeServerIsLocalSystem(client)", StringComparison.Ordinal);
        int hbSendIdx = heartbeatSrc.IndexOf("HeartbeatCodec.Encode", StringComparison.Ordinal);
        Assert.True(hbVerifyIdx > 0 && hbVerifyIdx < hbSendIdx,
            "HeartbeatEmitterService must verify SYSTEM pipe server identity BEFORE emitting heartbeats.");

        // Verify Win32 GetNamedPipeServerProcessId + OpenProcessToken P/Invoke present
        Assert.Contains("GetNamedPipeServerProcessId", heartbeatSrc, StringComparison.Ordinal);
        Assert.Contains("OpenProcessToken", heartbeatSrc, StringComparison.Ordinal);
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-19: Watchdog Initial Connect Grace (>= 30s) & StartPending State Machine
    // ════════════════════════════════════════════════════════════════════════

    [Fact]
    public void Med19_WatchdogTimeouts_ProvideAtLeast30SecondsColdBootGrace()
    {
        Assert.True(MagenWatchdogService.InitialConnectGraceTimeout >= TimeSpan.FromSeconds(30));
        Assert.True(MagenWatchdogService.StartPendingGraceTimeout >= TimeSpan.FromSeconds(30));
    }

    [Fact]
    public async Task Med19_ScmStateMachine_WaitsForStartPendingBeforeIssuingStop()
    {
        var ct = TestContext.Current.CancellationToken;
        var states = new Queue<ServiceControllerStatus>(new[]
        {
            ServiceControllerStatus.StartPending,
            ServiceControllerStatus.StartPending,
            ServiceControllerStatus.StartPending,
            ServiceControllerStatus.Running,
            ServiceControllerStatus.StopPending,
            ServiceControllerStatus.Stopped
        });

        ServiceControllerStatus current = ServiceControllerStatus.StartPending;
        int stopIssuedAtPoll = -1;
        int polls = 0;

        bool stopped = await MagenWatchdogService.EvaluateScmGracefulStopStateMachineAsync(
            getStatus: () =>
            {
                polls++;
                if (states.Count > 0) current = states.Dequeue();
                return current;
            },
            issueStop: () => stopIssuedAtPoll = polls,
            startPendingGrace: TimeSpan.FromSeconds(2),
            stopGrace: TimeSpan.FromSeconds(2),
            pollInterval: TimeSpan.FromMilliseconds(5),
            ct: ct);

        Assert.True(stopped);
        Assert.Equal(4, stopIssuedAtPoll); // Stop was ONLY issued after transitioning to Running!
    }

    [Fact]
    public async Task Med19_ScmStateMachine_ReturnsTrueImmediatelyWhenAlreadyStopped()
    {
        var ct = TestContext.Current.CancellationToken;
        bool stopCalled = false;
        bool stopped = await MagenWatchdogService.EvaluateScmGracefulStopStateMachineAsync(
            getStatus: () => ServiceControllerStatus.Stopped,
            issueStop: () => stopCalled = true,
            startPendingGrace: TimeSpan.FromMilliseconds(100),
            stopGrace: TimeSpan.FromMilliseconds(100),
            pollInterval: TimeSpan.FromMilliseconds(5),
            ct: ct);

        Assert.True(stopped);
        Assert.False(stopCalled);
    }

    [Fact]
    public async Task Med19_ScmStateMachine_ReturnsTrueWhenStartPendingTransitionsDirectlyToStopped()
    {
        var ct = TestContext.Current.CancellationToken;
        int n = 0;
        bool stopCalled = false;
        bool stopped = await MagenWatchdogService.EvaluateScmGracefulStopStateMachineAsync(
            getStatus: () => (++n < 3) ? ServiceControllerStatus.StartPending : ServiceControllerStatus.Stopped,
            issueStop: () => stopCalled = true,
            startPendingGrace: TimeSpan.FromSeconds(1),
            stopGrace: TimeSpan.FromSeconds(1),
            pollInterval: TimeSpan.FromMilliseconds(5),
            ct: ct);

        Assert.True(stopped);
        Assert.False(stopCalled);
    }

    [Fact]
    public async Task Med19_ScmStateMachine_ReturnsFalseWhenWedgedInStartPendingPastGrace()
    {
        var ct = TestContext.Current.CancellationToken;
        bool stopCalled = false;
        bool stopped = await MagenWatchdogService.EvaluateScmGracefulStopStateMachineAsync(
            getStatus: () => ServiceControllerStatus.StartPending,
            issueStop: () => stopCalled = true,
            startPendingGrace: TimeSpan.FromMilliseconds(40),
            stopGrace: TimeSpan.FromMilliseconds(40),
            pollInterval: TimeSpan.FromMilliseconds(10),
            ct: ct);

        Assert.False(stopped); // Wedged startup -> allow ForceKillCore fallback
        Assert.False(stopCalled);
    }

    [Fact]
    public async Task Med19_ScmStateMachine_ReturnsFalseWhenRunningRefusesToStopWithinGrace()
    {
        var ct = TestContext.Current.CancellationToken;
        bool stopCalled = false;
        bool stopped = await MagenWatchdogService.EvaluateScmGracefulStopStateMachineAsync(
            getStatus: () => ServiceControllerStatus.Running,
            issueStop: () => stopCalled = true,
            startPendingGrace: TimeSpan.FromMilliseconds(40),
            stopGrace: TimeSpan.FromMilliseconds(40),
            pollInterval: TimeSpan.FromMilliseconds(10),
            ct: ct);

        Assert.False(stopped);
        Assert.True(stopCalled);
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-20: ForceKillCore Falls Through To Process-Name Scan When trackedPid Exited
    // ════════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData(1234, true, 0, 1, false)]  // Tracked PID verified & killed -> skip name scan
    [InlineData(1234, false, 2, 2, true)]  // Tracked PID already exited -> MUST fall through to name scan!
    [InlineData(9999, false, 1, 1, true)]  // Tracked PID recycled to unrelated exe -> MUST fall through!
    [InlineData(0, false, 3, 3, true)]     // No tracked PID -> directly run name scan
    public void Med20_ForceKillCoreWithProbes_FallsThroughToNameScanUnlessTrackedPidActuallyKilled(
        int initialTrackedPid, bool trackedKillSucceeded, int nameScanKillCount, int expectedKilled, bool expectedNameScanInvoked)
    {
        using var wd = new MagenWatchdogService(NullLogger<MagenWatchdogService>.Instance);
        wd.SetTrackedCorePid(initialTrackedPid);

        bool nameScanInvoked = false;
        int killed = wd.ForceKillCoreWithProbes(
            tryTerminateTrackedPid: pid =>
            {
                Assert.Equal(initialTrackedPid, pid);
                return trackedKillSucceeded;
            },
            scanAndTerminateByName: () =>
            {
                nameScanInvoked = true;
                return nameScanKillCount;
            });

        Assert.Equal(expectedKilled, killed);
        Assert.Equal(expectedNameScanInvoked, nameScanInvoked);
        Assert.Equal(0, wd.TrackedCorePid); // Tracked PID is always atomically cleared
    }

    [Fact]
    public void Med17_Med20_CsCheck_SidAndForceKillInvariants_SeededDeterministic()
    {
        Gen.String[Gen.Char.AlphaNumeric, 0, 32]
            .Sample(randomSid =>
            {
                bool expected = string.Equals(randomSid.Trim(), "S-1-5-18", StringComparison.OrdinalIgnoreCase);
                Assert.Equal(expected, NamedPipeServerIdentityVerifier.IsLocalSystemSid(randomSid));
            }, iter: 80, seed: "Wave11-Med17-SidCheck", threads: 1);

        Gen.Int[0, 50000].Select(Gen.Bool, Gen.Int[0, 5])
            .Sample((pid, trackedOk, scanCount) =>
            {
                using var wd = new MagenWatchdogService(NullLogger<MagenWatchdogService>.Instance);
                wd.SetTrackedCorePid(pid);
                bool scanned = false;
                int res = wd.ForceKillCoreWithProbes(_ => trackedOk, () => { scanned = true; return scanCount; });
                if (pid > 0 && trackedOk)
                {
                    Assert.False(scanned);
                    Assert.Equal(1, res);
                }
                else
                {
                    Assert.True(scanned);
                    Assert.Equal(scanCount, res);
                }
                Assert.Equal(0, wd.TrackedCorePid);
            }, iter: 80, seed: "Wave11-Med20-ForceKill", threads: 1);
    }
}
