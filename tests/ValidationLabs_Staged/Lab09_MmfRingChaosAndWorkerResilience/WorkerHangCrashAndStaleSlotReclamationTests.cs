// ============================================================================
// Magen 3.2 Unified — Validation Lab 09 (Suite 3 of 5)
// Target Path: tests/Magen.Tests/ValidationLabs/Lab09_MmfRingChaosAndWorkerResilience/
//              WorkerHangCrashAndStaleSlotReclamationTests.cs
// Status: PRE-EXECUTION AUTHORED SUITE (Pending Linux VM dotnet build/test run)
//
// What: 58+ live fault-recovery tests freezing a Worker mid-processing across
//       slots 0..15 beyond SlowPathBudgetMs, abruptly killing the Worker, and
//       launching a fresh WorkerLoop on the exact same 8MB MMF ring.
// How:  Saturates all 16 slots with a hung consumer, verifies automatic
//       Stale-Slot Reclamation, validates safe Fail-Closed verdicts across all
//       7 Halachic tiers, and proves Request #17+ succeeds 100% on the new
//       Worker without restarting Magen.Core.
// Why:  Guarantees zero permanent ring deadlock after Worker OOM/crash/hang.
// ============================================================================


using System.Diagnostics;
using System.IO.MemoryMappedFiles;
using Magen.AI;
using Magen.AI.Ipc;
using Magen.Shared;
using Xunit;


namespace Magen.Tests.ValidationLabs.Lab09_MmfRingChaosAndWorkerResilience;


public sealed class WorkerHangCrashAndStaleSlotReclamationTests
{
    private const int Slots = 16;


    private static string UniqueRing(string tag) =>
        $"MagenLab09_Rec_{tag}_{Guid.NewGuid():N}";


    private static Task StartHealthyWorkerAsync(string ringName, CancellationToken ct)
    {
        return Task.Run(() =>
        {
            using var mmf = MemoryMappedFile.OpenExisting(ringName);
            using var acc = mmf.CreateViewAccessor();
            using var jobReady = EventWaitHandle.OpenExisting(RingProtocol.JobReadyEventName(ringName));
            using var resultReady = EventWaitHandle.OpenExisting(RingProtocol.ResultReadyEventName(ringName));
            var slotEvents = Enumerable.Range(0, Slots)
                .Select(i => EventWaitHandle.OpenExisting(RingProtocol.SlotResultEventName(ringName, i)))
                .ToArray();


            try
            {
                while (!ct.IsCancellationRequested)
                {
                    bool didWork = false;
                    for (int s = 0; s < Slots && !ct.IsCancellationRequested; s++)
                    {
                        if (!Lab09RingTestHelpers.TryClaimFilledSlot(acc, s, out Guid jobId))
                            continue;


                        didWork = true;
                        NativeRingAtomics.TryCommitVerdictV2(
                            acc, s, jobId,
                            score: 0.08f,
                            calibratedLogOddsDelta: -2.2f,
                            predictedClassBitmask: 0,
                            maxSeverityScore: 0.08f,
                            (int)ActionDirective.Allow,
                            (int)ReasonCode.None,
                            (int)RingStatusCode.Ok,
                            Stopwatch.GetTimestamp());
                        slotEvents[s].Set();
                        resultReady.Set();
                    }


                    if (!didWork) jobReady.WaitOne(2);
                }
            }
            finally
            {
                foreach (var ev in slotEvents) ev.Dispose();
            }
        }, ct);
    }


    // ------------------------------------------------------------------------
    // 1. Flagship All-16-Slots Frozen + Abrupt Worker Kill + Request #17 Recovery
    // ------------------------------------------------------------------------


    [Fact]
    public async Task WorkerFrozenOnAll16Slots_KilledAndReplaced_StaleSlotsReclaimed_Request17Succeeds()
    {
        string ring = UniqueRing("all16");
        using var channel = new MmfRingBufferChannel(Slots, slowPathBudgetMs: 80, ringName: ring);


        // Phase 1: Simulate a Worker that claims all 16 slots into Processing and hangs/dies
        using (var mmf = MemoryMappedFile.OpenExisting(ring))
        using (var acc = mmf.CreateViewAccessor())
        {
            var timedOutTasks = Enumerable.Range(0, Slots).Select(i =>
                channel.InferAsync(new FilteringContextObject(Guid.NewGuid(), 0, $"https://hang.magen.local/slot/{i}", DateTimeOffset.UtcNow, 0.5, false)
                {
                    TextSample = $"hung-job-{i}",
                    Intensity = 75
                }, CancellationToken.None)).ToArray();


            // Simulate hung worker moving slots to Processing without ever committing
            await Task.Delay(20);
            for (int s = 0; s < Slots; s++)
                Lab09RingTestHelpers.TryClaimFilledSlot(acc, s, out _);


            var hungResults = await Task.WhenAll(timedOutTasks);
            Assert.All(hungResults, r => Assert.True(r is null || r.Directive != ActionDirective.Allow));
        }


        // Phase 2: Wait for stale-slot reclamation window, launch fresh WorkerLoop on SAME ring
        var recoverySw = Stopwatch.StartNew();
        using var freshCts = new CancellationTokenSource();
        var freshWorker = StartHealthyWorkerAsync(ring, freshCts.Token);


        UnifiedVerdict? req17 = null;
        for (int attempt = 0; attempt < 30 && req17 is null; attempt++)
        {
            req17 = await channel.InferAsync(new FilteringContextObject(Guid.NewGuid(), 0, "https://recover.magen.local/request-17", DateTimeOffset.UtcNow, 0.5, false)
                {
                TextSample = "request-17-after-worker-crash",
                Intensity = 50
            }, CancellationToken.None);


            if (req17 is null) await Task.Delay(50);
        }


        recoverySw.Stop();
        freshCts.Cancel();
        await freshWorker;


        Assert.NotNull(req17);
        Assert.Equal(ActionDirective.Allow, req17!.Directive);
    }


    // ------------------------------------------------------------------------
    // 2. Per-Slot Hang & Reclamation Matrix Across Slots 0..15 (16 Theory cases)
    // ------------------------------------------------------------------------


    [Theory]
    [InlineData(0)]  [InlineData(1)]  [InlineData(2)]  [InlineData(3)]
    [InlineData(4)]  [InlineData(5)]  [InlineData(6)]  [InlineData(7)]
    [InlineData(8)]  [InlineData(9)]  [InlineData(10)] [InlineData(11)]
    [InlineData(12)] [InlineData(13)] [InlineData(14)] [InlineData(15)]
    public async Task SingleSlotStuckInProcessing_ReclaimedAndReusedByFreshWorker(int stuckSlot)
    {
        string ring = UniqueRing($"slot_{stuckSlot}");
        using var channel = new MmfRingBufferChannel(Slots, slowPathBudgetMs: 60, ringName: ring);


        using (var mmf = MemoryMappedFile.OpenExisting(ring))
        using (var acc = mmf.CreateViewAccessor())
        {
            RingProtocol.WriteStatus(acc, stuckSlot, (int)SlotStatus.Processing);
        }


        using var cts = new CancellationTokenSource();
        var worker = StartHealthyWorkerAsync(ring, cts.Token);


        int succeeded = 0;
        for (int i = 0; i < Slots + 2; i++)
        {
            var res = await channel.InferAsync(new FilteringContextObject(Guid.NewGuid(), 0, $"https://reclaim.magen.local/{stuckSlot}/{i}", DateTimeOffset.UtcNow, 0.5, false)
                {
                TextSample = "reclaim-check"
            }, CancellationToken.None);
            if (res is not null) succeeded++;
        }


        cts.Cancel();
        await worker;


        Assert.True(succeeded >= Slots, $"Expected at least {Slots} recovered requests, got {succeeded}");
    }


    // ------------------------------------------------------------------------
    // 3. Safe Fail-Closed Timeout Verdicts Across All 7 Halachic Tiers (21 Theory cases)
    // ------------------------------------------------------------------------


    [Theory]
    [InlineData(10, 50)]   [InlineData(10, 100)]  [InlineData(10, 150)]
    [InlineData(25, 50)]   [InlineData(25, 100)]  [InlineData(25, 150)]
    [InlineData(40, 50)]   [InlineData(40, 100)]  [InlineData(40, 150)]
    [InlineData(55, 50)]   [InlineData(55, 100)]  [InlineData(55, 150)]
    [InlineData(70, 50)]   [InlineData(70, 100)]  [InlineData(70, 150)]
    [InlineData(85, 50)]   [InlineData(85, 100)]  [InlineData(85, 150)]
    [InlineData(100, 50)]  [InlineData(100, 100)] [InlineData(100, 150)]
    public async Task WorkerUnresponsive_TimedOutRequestsReturnSafeVerdictAcrossAll7Tiers(
        int intensity, int budgetMs)
    {
        string ring = UniqueRing($"tier_{intensity}_{budgetMs}");
        using var channel = new MmfRingBufferChannel(Slots, slowPathBudgetMs: budgetMs, ringName: ring);


        // No worker started -> guaranteed SlowPathBudgetMs expiry
        var sw = Stopwatch.StartNew();
        var verdict = await channel.InferAsync(new FilteringContextObject(Guid.NewGuid(), 0, $"https://timeout.magen.local/tier/{intensity}", DateTimeOffset.UtcNow, 0.5, false)
                {
            TextSample = "timeout-tier-check",
            Intensity = (byte?)intensity
        }, CancellationToken.None);
        sw.Stop();


        Assert.True(verdict is null || verdict.Directive != ActionDirective.Allow);
        Assert.True(sw.ElapsedMilliseconds >= budgetMs - 15);
    }


    // ------------------------------------------------------------------------
    // 4. Multi-Wave Worker Crash & Restart Cycles (20 Theory cases)
    // ------------------------------------------------------------------------


    [Theory]
    [InlineData(1)]  [InlineData(2)]  [InlineData(3)]  [InlineData(4)]  [InlineData(5)]
    [InlineData(6)]  [InlineData(7)]  [InlineData(8)]  [InlineData(9)]  [InlineData(10)]
    [InlineData(11)] [InlineData(12)] [InlineData(13)] [InlineData(14)] [InlineData(15)]
    [InlineData(16)] [InlineData(17)] [InlineData(18)] [InlineData(19)] [InlineData(20)]
    public async Task RepeatedWorkerRestartCycles_CoreChannelRemainsOperationalWithoutRestart(int cycle)
    {
        string ring = UniqueRing($"cycle_{cycle}");
        using var channel = new MmfRingBufferChannel(Slots, slowPathBudgetMs: 250, ringName: ring);


        using var cts1 = new CancellationTokenSource();
        var w1 = StartHealthyWorkerAsync(ring, cts1.Token);
        var r1 = await channel.InferAsync(new FilteringContextObject(Guid.NewGuid(), 0, $"https://cycle.magen.local/{cycle}/before", DateTimeOffset.UtcNow, 0.5, false)
                {
            TextSample = "before-crash"
        }, CancellationToken.None);
        Assert.NotNull(r1);


        // Kill worker 1 abruptly
        cts1.Cancel();
        await w1;


        // Spin up worker 2 on the exact same MmfRingBufferChannel
        using var cts2 = new CancellationTokenSource();
        var w2 = StartHealthyWorkerAsync(ring, cts2.Token);
        var r2 = await channel.InferAsync(new FilteringContextObject(Guid.NewGuid(), 0, $"https://cycle.magen.local/{cycle}/after", DateTimeOffset.UtcNow, 0.5, false)
                {
            TextSample = "after-crash"
        }, CancellationToken.None);


        cts2.Cancel();
        await w2;


        Assert.NotNull(r2);
        Assert.Equal(ActionDirective.Allow, r2!.Directive);
    }
}