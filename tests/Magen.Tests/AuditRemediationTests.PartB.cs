extern alias aiworker;

namespace Magen.Tests;

using System.IO.MemoryMappedFiles;
using Magen.AI;
using Magen.Shared;
using Xunit;

// ============================================================================
// AUDIT REMEDIATION REGRESSION SUITE (part B) - findings D-1/D-2:
// per-slot completion events + grace-based reclaim with audit counter.
// ============================================================================

public class RingChannelImprovementTests
{
    private static string UniqueRing() => $"MagenAiRingBuffer-fix-{Guid.NewGuid():N}";

    private static FilteringContextObject Job(string url) =>
        FilteringContextObject.Create(pid: 1, url: url, isHeadless: false);

    /// <summary>
    /// Simulates the sandboxed worker lifecycle accurately:
    /// claims a Filled slot (Filled -> Processing), writes verdict fields + completion ticks,
    /// marks Complete, and pulses the per-slot completion event.
    /// </summary>
    private static void CompleteAsWorker(string ring, MemoryMappedViewAccessor acc,
        float score, ActionDirective directive)
    {
        var slotCount = acc.ReadInt32(aiworker::Magen.AI.Ipc.RingProtocol.OffSlotCount);
        for (var s = 0; s < slotCount; s++)
        {
            if (aiworker::Magen.AI.Ipc.RingProtocol.ReadStatus(acc, s)
                != (int)aiworker::Magen.AI.Ipc.SlotStatus.Filled)
                continue;

            // Claim slot: Filled -> Processing (mirrors WorkerLoop.FindAndClaimFilledSlot).
            aiworker::Magen.AI.Ipc.RingProtocol.WriteStatus(acc, s,
                (int)aiworker::Magen.AI.Ipc.SlotStatus.Processing);
            Assert.Equal((int)aiworker::Magen.AI.Ipc.SlotStatus.Processing,
                aiworker::Magen.AI.Ipc.RingProtocol.ReadStatus(acc, s));

            var b = aiworker::Magen.AI.Ipc.RingProtocol.StatusBase(s);
            var jobId = aiworker::Magen.AI.Ipc.NativeRingAtomics.ReadJobId(acc, s);
            acc.Write(b + aiworker::Magen.AI.Ipc.RingProtocol.OffScore, score);
            acc.Write(b + aiworker::Magen.AI.Ipc.RingProtocol.OffDirective, (int)directive);
            acc.Write(b + aiworker::Magen.AI.Ipc.RingProtocol.OffReason, (int)ReasonCode.None);
            acc.Write(b + aiworker::Magen.AI.Ipc.RingProtocol.OffCompleteTicks,
                DateTime.UtcNow.Ticks);
            // SCR-20261213-01 (T-001): Write RingProtocol v2 OffResultJobTag required by AI-02 verification.
            acc.Write(b + aiworker::Magen.AI.Ipc.RingProtocol.OffResultJobTag,
                aiworker::Magen.AI.Ipc.RingProtocol.ComputeJobTag(jobId));
            acc.Flush();

            // Publish verdict: Processing -> Complete.
            aiworker::Magen.AI.Ipc.RingProtocol.WriteStatus(acc, s,
                (int)aiworker::Magen.AI.Ipc.SlotStatus.Complete);

            using var ev = new EventWaitHandle(false, EventResetMode.AutoReset,
                aiworker::Magen.AI.Ipc.RingProtocol.SlotResultEventName(ring, s));
            ev.Set();
            return;
        }
        Assert.Fail("no Filled slot found to claim");
    }

    [Fact]
    public async Task Per_Slot_Event_Wakes_Producer_With_Verdict()
    {
        var ring = UniqueRing();
        using var channel = new MmfRingBufferChannel(slotCount: 2, slowPathBudgetMs: 5000,
            ringName: ring);
        using var mmf = MemoryMappedFile.OpenExisting(ring);
        using var acc = mmf.CreateViewAccessor();

        var infer = channel.InferAsync(Job("https://slot-event.example"),
            CancellationToken.None);
        await Task.Delay(50, TestContext.Current.CancellationToken); // let the producer publish a Filled slot

        CompleteAsWorker(ring, acc, 0.75f, ActionDirective.Allow);

        var verdict = await infer; // per-slot event must release it
        Assert.NotNull(verdict);
        Assert.Equal(ActionDirective.Allow, verdict!.Directive);
        Assert.InRange(verdict.ProbabilityScore, 0.70, 0.80);
    }

    [Fact]
    public async Task Late_Verdict_Within_Grace_Is_Not_Counted_As_Dropped()
    {
        const int budgetMs = 120;
        var ring = UniqueRing();
        using var channel = new MmfRingBufferChannel(slotCount: 1, slowPathBudgetMs: budgetMs,
            ringName: ring);

        await channel.InferAsync(Job("https://late.example"), CancellationToken.None); // times out

        // Worker finishes LATE but within the grace window (2x budget).
        using var mmf = MemoryMappedFile.OpenExisting(ring);
        using var acc = mmf.CreateViewAccessor();
        acc.Write(aiworker::Magen.AI.Ipc.RingProtocol.StatusBase(0)
            + aiworker::Magen.AI.Ipc.RingProtocol.OffCompleteTicks,
            DateTime.UtcNow.Ticks);
        aiworker::Magen.AI.Ipc.RingProtocol.WriteStatus(acc, 0,
            (int)aiworker::Magen.AI.Ipc.SlotStatus.Complete);

        await channel.InferAsync(Job("https://second.example"), CancellationToken.None);
        Assert.Equal(0, channel.DroppedLateResults);
    }

    [Fact]
    public async Task Stale_Slot_Without_Timestamp_Is_Reclaimed_Immediately()
    {
        // Protocol-compat contract ⟲ AiWorkerIpcTests.Stale_Complete_Slots:
        // a Complete slot with ticks==0 must be reclaimable on the next call.
        var ring = UniqueRing();
        using var channel = new MmfRingBufferChannel(slotCount: 1, slowPathBudgetMs: 60,
            ringName: ring);

        await channel.InferAsync(Job("https://slow.example"), CancellationToken.None);

        using var mmf = MemoryMappedFile.OpenExisting(ring);
        using var acc = mmf.CreateViewAccessor();
        aiworker::Magen.AI.Ipc.RingProtocol.WriteStatus(acc, 0,
            (int)aiworker::Magen.AI.Ipc.SlotStatus.Complete); // no ticks stamped

        var second = await channel.InferAsync(Job("https://again.example"),
            CancellationToken.None);
        Assert.Null(second);
        // SCR-20261225-14 (MED-41): Stale Complete slot was reclaimed (+1 dropped) AND
        // the timed-out unclaimed Filled slot was atomically rolled back to Empty for immediate reuse.
        Assert.Equal(1, channel.DroppedLateResults);
        Assert.Equal((int)aiworker::Magen.AI.Ipc.SlotStatus.Empty,
            aiworker::Magen.AI.Ipc.RingProtocol.ReadStatus(acc, 0));
    }
}
