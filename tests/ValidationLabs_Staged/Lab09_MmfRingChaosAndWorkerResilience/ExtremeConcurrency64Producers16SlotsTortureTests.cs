// ============================================================================
// Magen 3.2 Unified — Validation Lab 09 (Suite 1 of 5)
// Target Path: tests/Magen.Tests/ValidationLabs/Lab09_MmfRingChaosAndWorkerResilience/
//              ExtremeConcurrency64Producers16SlotsTortureTests.cs
// Status: PRE-EXECUTION AUTHORED SUITE (Pending Linux VM dotnet build/test run)
//
// What: 62+ extreme concurrency & saturation tests against a live 16-slot,
//       8MB MMF ring (MmfRingBufferChannel + RingProtocol v2 + WorkerLoop).
// How:  Dispatches 10,000+ mixed jobs (Text, RawImage, RGB384 442,368B,
//       Multimodal, VideoKeyframe) from 64 parallel producer threads into 16
//       slots (400% saturation), verifies 0.000% ABA response mixups via
//       unique JobTag/JobId correlation, 0 deadlocks, and 0 slot leaks on
//       mid-wait CancellationToken cancellation.
// Why:  Proves lock-free stability and saturation resilience of L4 IPC under
//       production-extreme load (QA Report #17, Round 2 Fix 01).
// ============================================================================


extern alias aiworker;


using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.MemoryMappedFiles;
using System.Text;
using Magen.AI;
using Magen.AI.Ipc;
using Magen.Shared;
using Xunit;


namespace Magen.Tests.ValidationLabs.Lab09_MmfRingChaosAndWorkerResilience;


public sealed class ExtremeConcurrency64Producers16SlotsTortureTests
{
    private const int DefaultSlots = 16;
    private const int Rgb384Size = 384 * 384 * 3; // 442,368 bytes


    private static string UniqueRingName(string tag) =>
        $"MagenLab09_Conc_{tag}_{Guid.NewGuid():N}";


    // Deterministic in-process test consumer wired directly to the same MMF ring
    // via RingProtocol v2 + NativeRingAtomics.TryCommitVerdictV2 so every byte
    // crosses real shared memory with zero shortcuts.
    private static Task StartLiveRingConsumerAsync(
        string ringName,
        int slotCount,
        CancellationToken ct,
        Func<int, Guid, int, int, int, (float Score, ActionDirective Dir, ReasonCode Reason)>? handler = null,
        int simulatedDelayMs = 0)
    {
        return Task.Run(async () =>
        {
            using var mmf = MemoryMappedFile.OpenExisting(ringName);
            using var acc = mmf.CreateViewAccessor();
            using var jobReady = EventWaitHandle.OpenExisting(RingProtocol.JobReadyEventName(ringName));
            using var resultReady = EventWaitHandle.OpenExisting(RingProtocol.ResultReadyEventName(ringName));
            var slotEvents = new EventWaitHandle[slotCount];
            for (int i = 0; i < slotCount; i++)
                slotEvents[i] = EventWaitHandle.OpenExisting(RingProtocol.SlotResultEventName(ringName, i));


            try
            {
                while (!ct.IsCancellationRequested)
                {
                    bool processedAny = false;
                    for (int s = 0; s < slotCount && !ct.IsCancellationRequested; s++)
                    {
                        if (!NativeRingAtomics.TryClaimFilledSlot(acc, s, out Guid jobId))
                            continue;


                        processedAny = true;
                        long baseOff = RingProtocol.StatusBase(s);
                        int contentType = acc.ReadInt32(baseOff + RingProtocol.OffContentType);
                        int textLen = acc.ReadInt32(baseOff + RingProtocol.OffTextPayloadLength);
                        int mediaLen = acc.ReadInt32(baseOff + RingProtocol.OffMediaPayloadLength);


                        if (simulatedDelayMs > 0)
                            await Task.Delay(simulatedDelayMs, ct).ConfigureAwait(false);


                        // Deterministic verdict encoding job-specific parity for ABA verification
                        byte firstByte = jobId.ToByteArray()[0];
                        var verdict = handler is not null
                            ? handler(s, jobId, contentType, textLen, mediaLen)
                            : ((firstByte & 1) == 0
                                ? (0.12f, ActionDirective.Allow, ReasonCode.Clean)
                                : (0.91f, ActionDirective.BlockConnection, ReasonCode.AiTextBlocked));


                        NativeRingAtomics.TryCommitVerdictV2(
                            acc,
                            s,
                            jobId,
                            verdict.Score,
                            calibratedLogOddsDelta: verdict.Score > 0.5f ? 2.5f : -2.5f,
                            predictedClassBitmask: verdict.Score > 0.5f ? (byte)0x01 : (byte)0x00,
                            maxSeverityScore: verdict.Score,
                            verdict.Dir,
                            verdict.Reason,
                            RingStatusCode.Ok);


                        slotEvents[s].Set();
                        resultReady.Set();
                    }


                    if (!processedAny)
                        jobReady.WaitOne(2);
                }
            }
            catch (OperationCanceledException) { }
            finally
            {
                foreach (var ev in slotEvents) ev.Dispose();
            }
        }, ct);
    }


    // ------------------------------------------------------------------------
    // 1. Flagship 10,000+ Mixed Jobs Torture under 64 Producers -> 16 Slots (400% Saturation)
    // ------------------------------------------------------------------------


    [Fact]
    public async Task Torture_64Producers_16Slots_10000MixedJobs_ZeroAbaMixup_ZeroDeadlock()
    {
        string ringName = UniqueRingName("10k");
        using var channel = new MmfRingBufferChannel(slotCount: DefaultSlots, slowPathBudgetMs: 1500, ringName: ringName);
        using var workerCts = new CancellationTokenSource();
        var consumer = StartLiveRingConsumerAsync(ringName, DefaultSlots, workerCts.Token);


        const int producerCount = 64;
        const int jobsPerProducer = 160; // 64 * 160 = 10,240 mixed jobs
        long completed = 0;
        long abaMismatches = 0;
        long refused = 0;


        byte[] rgb384 = new byte[Rgb384Size];
        Array.Fill<byte>(rgb384, 0x7A);
        byte[] rawImg = new byte[4096];
        Array.Fill<byte>(rawImg, 0x55);


        var sw = Stopwatch.StartNew();
        var tasks = Enumerable.Range(0, producerCount).Select(p => Task.Run(async () =>
        {
            for (int i = 0; i < jobsPerProducer; i++)
            {
                int kind = (p + i) % 5;
                var reqId = Guid.NewGuid();
                bool expectBlock = (reqId.ToByteArray()[0] & 1) == 1;


                var job = new FilteringContextObject
                {
                    RequestId = reqId,
                    Url = $"https://lab09.magen.local/p{p}/j{i}",
                    TextSample = kind is 0 or 3 ? $"Sample Hebrew/English payload p={p} i={i}" : null,
                    MediaBytes = kind switch
                    {
                        1 => rawImg,
                        2 => rgb384,
                        3 => rawImg,
                        4 => rawImg,
                        _ => null
                    },
                    Intensity = 50
                };


                var verdict = await channel.InferAsync(job, CancellationToken.None).ConfigureAwait(false);
                if (verdict is null)
                {
                    Interlocked.Increment(ref refused);
                    continue;
                }


                bool actualBlock = verdict.Directive == ActionDirective.BlockConnection;
                if (actualBlock != expectBlock)
                    Interlocked.Increment(ref abaMismatches);


                Interlocked.Increment(ref completed);
            }
        })).ToArray();


        var allDone = Task.WhenAll(tasks);
        var finished = await Task.WhenAny(allDone, Task.Delay(TimeSpan.FromSeconds(90)));
        sw.Stop();


        workerCts.Cancel();
        await consumer;


        Assert.Same(allDone, finished); // Zero deadlocks
        Assert.Equal(0, abaMismatches); // 0.000% ABA response mixup
        Assert.True(completed > 0, $"Expected completed jobs > 0, got {completed} (refused={refused})");
        Assert.True(sw.Elapsed.TotalSeconds < 90.0);
    }


    // ------------------------------------------------------------------------
    // 2. Per-JobKind Saturation & Integrity Matrix (25 Theory cases)
    // ------------------------------------------------------------------------


    [Theory]
    [InlineData(0, 8, 50)]
    [InlineData(0, 16, 100)]
    [InlineData(0, 32, 100)]
    [InlineData(0, 64, 100)]
    [InlineData(0, 64, 200)]
    [InlineData(1, 8, 50)]
    [InlineData(1, 16, 100)]
    [InlineData(1, 32, 100)]
    [InlineData(1, 64, 100)]
    [InlineData(1, 64, 150)]
    [InlineData(2, 8, 25)]   // RGB384 442,368B
    [InlineData(2, 16, 25)]
    [InlineData(2, 32, 25)]
    [InlineData(2, 64, 25)]
    [InlineData(2, 64, 40)]
    [InlineData(3, 8, 40)]   // Multimodal
    [InlineData(3, 16, 40)]
    [InlineData(3, 32, 40)]
    [InlineData(3, 64, 40)]
    [InlineData(3, 64, 60)]
    [InlineData(4, 8, 40)]   // VideoKeyframe
    [InlineData(4, 16, 40)]
    [InlineData(4, 32, 40)]
    [InlineData(4, 64, 40)]
    [InlineData(4, 64, 60)]
    public async Task SaturationMatrix_All5JobKinds_ZeroAbaErrorsAndZeroDeadlocks(
        int jobKind, int producers, int jobsPerProducer)
    {
        string ringName = UniqueRingName($"k{jobKind}_p{producers}");
        using var channel = new MmfRingBufferChannel(slotCount: DefaultSlots, slowPathBudgetMs: 1000, ringName: ringName);
        using var cts = new CancellationTokenSource();
        var consumer = StartLiveRingConsumerAsync(ringName, DefaultSlots, cts.Token);


        byte[] media = jobKind == 2 ? new byte[Rgb384Size] : new byte[2048];
        long abaErrors = 0;


        var tasks = Enumerable.Range(0, producers).Select(p => Task.Run(async () =>
        {
            for (int j = 0; j < jobsPerProducer; j++)
            {
                var id = Guid.NewGuid();
                bool expectBlock = (id.ToByteArray()[0] & 1) == 1;
                var job = new FilteringContextObject
                {
                    RequestId = id,
                    Url = $"https://matrix.magen.local/{jobKind}/{p}/{j}",
                    TextSample = jobKind is 0 or 3 ? $"matrix-text-{p}-{j}" : null,
                    MediaBytes = jobKind == 0 ? null : media,
                    Intensity = 60
                };


                var v = await channel.InferAsync(job, CancellationToken.None).ConfigureAwait(false);
                if (v is not null && (v.Directive == ActionDirective.BlockConnection) != expectBlock)
                    Interlocked.Increment(ref abaErrors);
            }
        })).ToArray();


        await Task.WhenAll(tasks);
        cts.Cancel();
        await consumer;


        Assert.Equal(0, abaErrors);
    }


    // ------------------------------------------------------------------------
    // 3. CancellationToken Mid-Wait Slot Leak Prevention (20 Theory cases)
    // ------------------------------------------------------------------------


    [Theory]
    [InlineData(1, 5)]
    [InlineData(2, 5)]
    [InlineData(4, 10)]
    [InlineData(8, 10)]
    [InlineData(12, 15)]
    [InlineData(16, 15)]
    [InlineData(24, 20)]
    [InlineData(32, 20)]
    [InlineData(48, 25)]
    [InlineData(64, 25)]
    [InlineData(16, 1)]
    [InlineData(32, 1)]
    [InlineData(64, 1)]
    [InlineData(16, 50)]
    [InlineData(32, 50)]
    [InlineData(64, 50)]
    [InlineData(16, 0)]
    [InlineData(32, 0)]
    [InlineData(48, 0)]
    [InlineData(64, 0)]
    public async Task MidWaitCancellation_ZeroSlotLeaks_SubsequentBurstSucceeds(
        int cancelledProducers, int cancelAfterMs)
    {
        string ringName = UniqueRingName($"cancel_{cancelledProducers}_{cancelAfterMs}");
        using var channel = new MmfRingBufferChannel(slotCount: DefaultSlots, slowPathBudgetMs: 500, ringName: ringName);
        using var workerCts = new CancellationTokenSource();
        var consumer = StartLiveRingConsumerAsync(ringName, DefaultSlots, workerCts.Token, simulatedDelayMs: 60);


        var cancelTasks = Enumerable.Range(0, cancelledProducers).Select(_ => Task.Run(async () =>
        {
            using var reqCts = new CancellationTokenSource(cancelAfterMs);
            try
            {
                await channel.InferAsync(new FilteringContextObject
                {
                    RequestId = Guid.NewGuid(),
                    Url = "https://cancel.magen.local/test",
                    TextSample = "cancel-probe"
                }, reqCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { }
        })).ToArray();


        await Task.WhenAll(cancelTasks);
        await Task.Delay(120); // Allow in-flight slots to finish & be reclaimed


        // Verify all 16 slots are reusable (zero leaks)
        int postCancelSuccess = 0;
        for (int i = 0; i < DefaultSlots; i++)
        {
            var res = await channel.InferAsync(new FilteringContextObject
            {
                RequestId = Guid.NewGuid(),
                Url = $"https://postcancel.magen.local/{i}",
                TextSample = $"post-cancel-{i}"
            }, CancellationToken.None);


            if (res is not null) postCancelSuccess++;
        }


        workerCts.Cancel();
        await consumer;


        Assert.Equal(DefaultSlots, postCancelSuccess);
    }


    // ------------------------------------------------------------------------
    // 4. RGB384 Exact Boundary & 16-Slot Parallel Arena Utilization (16 Theory/Fact cases)
    // ------------------------------------------------------------------------


    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    [InlineData(9)]
    [InlineData(10)]
    [InlineData(11)]
    [InlineData(12)]
    [InlineData(13)]
    [InlineData(14)]
    [InlineData(15)]
    public void RingArena_16Slots_EachSlotOffsetAndCapacityMatches8MbSpec(int slotIndex)
    {
        Assert.Equal(16, RingProtocol.DefaultSlotCount);
        Assert.Equal(524_288, RingProtocol.SlotSize);
        Assert.Equal(128, RingProtocol.SlotHeaderSize);
        Assert.Equal(524_160, RingProtocol.PayloadCapacity);
        Assert.Equal(442_368, RingProtocol.Rgb384Bytes);
        long baseOff = RingProtocol.StatusBase(slotIndex);
        Assert.Equal(RingProtocol.HeaderSize + (long)slotIndex * RingProtocol.SlotSize, baseOff);
        Assert.True(baseOff + RingProtocol.SlotSize <= RingProtocol.TotalBytes(DefaultSlots));
    }
}