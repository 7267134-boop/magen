extern alias aiworker;

using System.Diagnostics;
using System.IO.MemoryMappedFiles;
using Magen.AI;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave14;

/// <summary>
/// Wave 14 (SCR-20261225-14) — Agent A verification suite:
/// MED-40: OperationCanceledException propagated (not swallowed to null) on caller cancellation.
/// MED-41: Unclaimed Filled slots atomically rolled back to Empty on timeout/cancellation (8 consecutive timeouts never wedge ring for 5s).
/// MED-42: ReadResult validates OffStatusCode, v2 floats, severity bounds, rejects Allow+FailClosedError, uses severity 8 on FailClosedError.
/// MED-51: SandboxLauncher _jobLock disposal guard, explicit working dir, fail-closed termination on job failure, PID identity check.
/// </summary>
public sealed class Wave14_AgentA_MmfV2RecoveryAndSandboxTests
{
    private static string UniqueRing() => $"MagenW14A_{Guid.NewGuid():N}"[..24];

    private static FilteringContextObject MakeJob(string url = "https://w14a.example") =>
        FilteringContextObject.Create(pid: 1, url: url, isHeadless: false);

    private static void WriteWorkerCompleteV2(
        MemoryMappedViewAccessor acc,
        int slot,
        Guid jobId,
        float score,
        ActionDirective directive,
        ReasonCode reason,
        int statusCode,
        float logOddsDelta = 0.25f,
        uint classBitmask = 0x01u,
        float maxSeverity = 15.0f)
    {
        var baseOffset = aiworker::Magen.AI.Ipc.RingProtocol.StatusBase(slot);
        acc.Write(baseOffset + aiworker::Magen.AI.Ipc.RingProtocol.OffScore, score);
        acc.Write(baseOffset + aiworker::Magen.AI.Ipc.RingProtocol.OffCalibratedLogOddsDelta, logOddsDelta);
        acc.Write(baseOffset + aiworker::Magen.AI.Ipc.RingProtocol.OffPredictedClassBitmask, classBitmask);
        acc.Write(baseOffset + aiworker::Magen.AI.Ipc.RingProtocol.OffMaxSeverityScore, maxSeverity);
        acc.Write(baseOffset + aiworker::Magen.AI.Ipc.RingProtocol.OffDirective, (int)directive);
        acc.Write(baseOffset + aiworker::Magen.AI.Ipc.RingProtocol.OffReason, (int)reason);
        acc.Write(baseOffset + aiworker::Magen.AI.Ipc.RingProtocol.OffStatusCode, statusCode);
        acc.Write(baseOffset + aiworker::Magen.AI.Ipc.RingProtocol.OffCompleteTicks, DateTime.UtcNow.Ticks);
        acc.Write(baseOffset + aiworker::Magen.AI.Ipc.RingProtocol.OffResultJobTag,
            aiworker::Magen.AI.Ipc.RingProtocol.ComputeJobTag(jobId));
        aiworker::Magen.AI.Ipc.RingProtocol.WriteStatus(acc, slot, (int)aiworker::Magen.AI.Ipc.SlotStatus.Complete);
    }

    private static async Task<int> WaitForFilledSlotAsync(MemoryMappedViewAccessor acc, int slotCount, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        while (sw.Elapsed < TimeSpan.FromSeconds(2))
        {
            for (var s = 0; s < slotCount; s++)
            {
                if (aiworker::Magen.AI.Ipc.RingProtocol.ReadStatus(acc, s) == (int)aiworker::Magen.AI.Ipc.SlotStatus.Filled)
                    return s;
            }
            await Task.Delay(5, ct);
        }
        throw new TimeoutException("No Filled slot appeared.");
    }

    // ── MED-40: OperationCanceledException preservation ──────────────────────

    [Fact]
    public async Task Med40_PreCanceledToken_ThrowsOperationCanceledException()
    {
        var ring = UniqueRing();
        using var channel = new MmfRingBufferChannel(slotCount: 2, slowPathBudgetMs: 200, ringName: ring);
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            channel.InferAsync(MakeJob(), cts.Token));
    }

    [Fact]
    public async Task Med40_CanceledMidFlight_ThrowsOperationCanceledException_AndRollsBackSlot()
    {
        var ring = UniqueRing();
        using var channel = new MmfRingBufferChannel(slotCount: 1, slowPathBudgetMs: 5000, ringName: ring);
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(60));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            channel.InferAsync(MakeJob("https://midflight-cancel.example"), cts.Token));

        using var mmf = MemoryMappedFile.OpenExisting(ring);
        using var acc = mmf.CreateViewAccessor();
        Assert.Equal((int)aiworker::Magen.AI.Ipc.SlotStatus.Empty,
            aiworker::Magen.AI.Ipc.RingProtocol.ReadStatus(acc, 0));
    }

    [Fact]
    public async Task Med40_Timeout_StillReturnsNull_NotException()
    {
        var ring = UniqueRing();
        using var channel = new MmfRingBufferChannel(slotCount: 1, slowPathBudgetMs: 30, ringName: ring);
        var verdict = await channel.InferAsync(MakeJob(), TestContext.Current.CancellationToken);
        Assert.Null(verdict);
    }

    // ── MED-41: Immediate unclaimed slot rollback on timeout ─────────────────

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(4)]
    [InlineData(8)]
    public async Task Med41_ConsecutiveTimeouts_NeverWedgeRing_SlotImmediatelyReusable(int slotCount)
    {
        var ring = UniqueRing();
        using var channel = new MmfRingBufferChannel(slotCount: slotCount, slowPathBudgetMs: 20, ringName: ring);
        var ct = TestContext.Current.CancellationToken;

        // Trigger more consecutive timeouts than slotCount (e.g. 12 on an 8-slot ring).
        var attempts = Math.Max(10, slotCount + 4);
        var sw = Stopwatch.StartNew();
        for (var i = 0; i < attempts; i++)
        {
            var res = await channel.InferAsync(MakeJob($"https://timeout-{i}.example"), ct);
            Assert.Null(res);
        }
        sw.Stop();
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(4), $"Consecutive timeouts stalled unexpectedly: {sw.Elapsed}");

        // Next request MUST immediately claim a slot and succeed (no 5-second stall!).
        using var mmf = MemoryMappedFile.OpenExisting(ring);
        using var acc = mmf.CreateViewAccessor();
        var job = MakeJob("https://recover.example");
        var pending = channel.InferAsync(job, ct);
        var slot = await WaitForFilledSlotAsync(acc, slotCount, ct);
        WriteWorkerCompleteV2(acc, slot, job.RequestId, 0.12f, ActionDirective.Allow, ReasonCode.None,
            (int)aiworker::Magen.AI.Ipc.RingStatusCode.Ok);
        using var ev = EventWaitHandle.OpenExisting(aiworker::Magen.AI.Ipc.RingProtocol.SlotResultEventName(ring, slot));
        ev.Set();

        var recovered = await pending;
        Assert.NotNull(recovered);
        Assert.Equal(ActionDirective.Allow, recovered!.Directive);
    }

    // ── MED-42: v2 status code, floats, contradictory Allow+FailClosed, severity 8 ──

    [Theory]
    [InlineData(1)] // DecodeFailed
    [InlineData(2)] // Timeout
    [InlineData(3)] // InternalError
    [InlineData(4)] // ModelUnavailable
    [InlineData(99)] // Unknown
    [InlineData(-1)] // Negative
    public async Task Med42_NonOkStatusCode_FailsClosedWithSeverity8(int statusCode)
    {
        var ring = UniqueRing();
        using var channel = new MmfRingBufferChannel(slotCount: 1, slowPathBudgetMs: 2000, ringName: ring);
        using var mmf = MemoryMappedFile.OpenExisting(ring);
        using var acc = mmf.CreateViewAccessor();
        var ct = TestContext.Current.CancellationToken;

        var job = MakeJob();
        var task = channel.InferAsync(job, ct);
        var slot = await WaitForFilledSlotAsync(acc, 1, ct);
        WriteWorkerCompleteV2(acc, slot, job.RequestId, 0.05f, ActionDirective.Allow, ReasonCode.None, statusCode);
        using var ev = EventWaitHandle.OpenExisting(aiworker::Magen.AI.Ipc.RingProtocol.SlotResultEventName(ring, slot));
        ev.Set();

        var verdict = await task;
        Assert.NotNull(verdict);
        Assert.Equal(ActionDirective.BlockConnection, verdict!.Directive);
        Assert.Equal(ReasonCode.FailClosedError, verdict.Reason);
        Assert.Equal(Constants.VerdictSeverityFailClosed, verdict.SeverityLevel);
        Assert.Equal(1.0, verdict.ProbabilityScore);
        Assert.Equal(statusCode, channel.LastReadV2Metadata.StatusCode);
    }

    [Fact]
    public async Task Med42_AllowWithFailClosedError_IsRejectedFailClosedSeverity8()
    {
        var ring = UniqueRing();
        using var channel = new MmfRingBufferChannel(slotCount: 1, slowPathBudgetMs: 2000, ringName: ring);
        using var mmf = MemoryMappedFile.OpenExisting(ring);
        using var acc = mmf.CreateViewAccessor();
        var ct = TestContext.Current.CancellationToken;

        var job = MakeJob();
        var task = channel.InferAsync(job, ct);
        var slot = await WaitForFilledSlotAsync(acc, 1, ct);
        WriteWorkerCompleteV2(acc, slot, job.RequestId, 0.02f, ActionDirective.Allow, ReasonCode.FailClosedError,
            (int)aiworker::Magen.AI.Ipc.RingStatusCode.Ok);
        using var ev = EventWaitHandle.OpenExisting(aiworker::Magen.AI.Ipc.RingProtocol.SlotResultEventName(ring, slot));
        ev.Set();

        var verdict = await task;
        Assert.NotNull(verdict);
        Assert.Equal(ActionDirective.BlockConnection, verdict!.Directive);
        Assert.Equal(ReasonCode.FailClosedError, verdict.Reason);
        Assert.Equal(Constants.VerdictSeverityFailClosed, verdict.SeverityLevel);
        Assert.Equal(1.0, verdict.ProbabilityScore);
    }

    [Theory]
    [InlineData(float.NaN, 10f)]
    [InlineData(float.PositiveInfinity, 10f)]
    [InlineData(float.NegativeInfinity, 10f)]
    [InlineData(0.5f, float.NaN)]
    [InlineData(0.5f, -0.5f)]
    [InlineData(0.5f, 105.0f)]
    public async Task Med42_InvalidV2FloatsOrSeverity_FailClosedSeverity8(float logOddsDelta, float maxSeverity)
    {
        var ring = UniqueRing();
        using var channel = new MmfRingBufferChannel(slotCount: 1, slowPathBudgetMs: 2000, ringName: ring);
        using var mmf = MemoryMappedFile.OpenExisting(ring);
        using var acc = mmf.CreateViewAccessor();
        var ct = TestContext.Current.CancellationToken;

        var job = MakeJob();
        var task = channel.InferAsync(job, ct);
        var slot = await WaitForFilledSlotAsync(acc, 1, ct);
        WriteWorkerCompleteV2(acc, slot, job.RequestId, 0.1f, ActionDirective.Allow, ReasonCode.None,
            (int)aiworker::Magen.AI.Ipc.RingStatusCode.Ok, logOddsDelta, 0x04u, maxSeverity);
        using var ev = EventWaitHandle.OpenExisting(aiworker::Magen.AI.Ipc.RingProtocol.SlotResultEventName(ring, slot));
        ev.Set();

        var verdict = await task;
        Assert.NotNull(verdict);
        Assert.Equal(ActionDirective.BlockConnection, verdict!.Directive);
        Assert.Equal(Constants.VerdictSeverityFailClosed, verdict.SeverityLevel);
    }

    [Fact]
    public async Task Med42_BlockWithFailClosedError_GetsSeverity8_WhileThresholdBlockGetsSeverity7()
    {
        var ring = UniqueRing();
        using var channel = new MmfRingBufferChannel(slotCount: 1, slowPathBudgetMs: 2000, ringName: ring);
        using var mmf = MemoryMappedFile.OpenExisting(ring);
        using var acc = mmf.CreateViewAccessor();
        var ct = TestContext.Current.CancellationToken;

        var job1 = MakeJob("https://fc.example");
        var t1 = channel.InferAsync(job1, ct);
        var s1 = await WaitForFilledSlotAsync(acc, 1, ct);
        WriteWorkerCompleteV2(acc, s1, job1.RequestId, 0.9f, ActionDirective.BlockConnection, ReasonCode.FailClosedError,
            (int)aiworker::Magen.AI.Ipc.RingStatusCode.Ok, 2.5f, 0x80u, 96.0f);
        using (var ev = EventWaitHandle.OpenExisting(aiworker::Magen.AI.Ipc.RingProtocol.SlotResultEventName(ring, s1)))
            ev.Set();
        var v1 = await t1;
        Assert.Equal(Constants.VerdictSeverityFailClosed, v1!.SeverityLevel);
        Assert.Equal(2.5f, channel.LastReadV2Metadata.CalibratedLogOddsDelta);
        Assert.Equal(0x80u, channel.LastReadV2Metadata.PredictedClassBitmask);
        Assert.Equal(96.0f, channel.LastReadV2Metadata.MaxSeverityScore);

        var job2 = MakeJob("https://tb.example");
        var t2 = channel.InferAsync(job2, ct);
        var s2 = await WaitForFilledSlotAsync(acc, 1, ct);
        WriteWorkerCompleteV2(acc, s2, job2.RequestId, 0.85f, ActionDirective.BlockConnection, ReasonCode.ThresholdBlock,
            (int)aiworker::Magen.AI.Ipc.RingStatusCode.Ok, 1.8f, 0x40u, 78.0f);
        using (var ev = EventWaitHandle.OpenExisting(aiworker::Magen.AI.Ipc.RingProtocol.SlotResultEventName(ring, s2)))
            ev.Set();
        var v2 = await t2;
        Assert.Equal(Constants.VerdictSeverityThresholdBlock, v2!.SeverityLevel);
    }

    // ── MED-51: SandboxLauncher CWD, JobObject lock/termination & PID identity ──

    [Theory]
    [InlineData(@"C:\Program Files\Magen\worker\Magen.AI.Worker.exe", @"C:\Program Files\Magen\worker")]
    [InlineData(@"C:\Apps\Magen\Magen.AI.Worker.exe", @"C:\Apps\Magen")]
    public void Med51_ResolveWorkerWorkingDirectory_ReturnsExecutableDirectory(string exePath, string expectedDir)
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.NotNull(SandboxLauncher.ResolveWorkerWorkingDirectory("/opt/magen/worker/Magen.AI.Worker"));
            return;
        }
        Assert.Equal(expectedDir, SandboxLauncher.ResolveWorkerWorkingDirectory(exePath));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Med51_ResolveWorkerWorkingDirectory_InvalidPath_ReturnsNull(string? path)
    {
        Assert.Null(SandboxLauncher.ResolveWorkerWorkingDirectory(path));
    }

    [Theory]
    [InlineData(true, 1000L, 1000L, true)]
    [InlineData(false, 1000L, 1000L, false)]
    [InlineData(true, 1000L, 2000L, false)]
    [InlineData(true, 0L, 0L, false)]
    public void Med51_VerifyProcessIdentity_DetectsExitAndPidReuse(
        bool active, long expectedTime, long observedTime, bool expectedMatch)
    {
        Assert.Equal(expectedMatch, SandboxLauncher.VerifyProcessIdentity(active, expectedTime, observedTime));
    }

    [Fact]
    public void Med51_AssignProcessToJobWithBackend_TerminatesOnDisposeRace()
    {
        using var launcher = new SandboxLauncher();
        launcher.Dispose();

        var terminated = false;
        var ok = launcher.AssignProcessToJobWithBackend(
            processHandle: new IntPtr(42),
            createJob: () => new IntPtr(99),
            configureJob: _ => true,
            assignToJob: (_, _) => true,
            closeHandle: _ => { },
            terminateProcess: _ => terminated = true);

        Assert.False(ok);
        Assert.True(terminated);
    }

    [Fact]
    public void Med51_AssignProcessToJobWithBackend_TerminatesOnAssignFailure_AndClosesJobOnConfigFailure()
    {
        using var launcher1 = new SandboxLauncher();
        var closed = false;
        var terminated1 = false;
        var ok1 = launcher1.AssignProcessToJobWithBackend(
            processHandle: new IntPtr(10),
            createJob: () => new IntPtr(20),
            configureJob: _ => false,
            assignToJob: (_, _) => true,
            closeHandle: _ => closed = true,
            terminateProcess: _ => terminated1 = true);
        Assert.False(ok1);
        Assert.True(closed);
        Assert.True(terminated1);

        using var launcher2 = new SandboxLauncher();
        var terminated2 = false;
        var ok2 = launcher2.AssignProcessToJobWithBackend(
            processHandle: new IntPtr(11),
            createJob: () => new IntPtr(21),
            configureJob: _ => true,
            assignToJob: (_, _) => false,
            closeHandle: _ => { },
            terminateProcess: _ => terminated2 = true);
        Assert.False(ok2);
        Assert.True(terminated2);
    }

    [Fact]
    public void Med51_LaunchAfterDispose_ThrowsObjectDisposedException()
    {
        var launcher = new SandboxLauncher();
        launcher.Dispose();
        Assert.Throws<ObjectDisposedException>(() => launcher.Launch("worker.exe", "MagenW14"));
    }
}
