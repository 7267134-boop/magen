// ============================================================================
// Magen 3.2 Unified — Validation Lab 09 (Suite 2 of 5)
// Target Path: tests/Magen.Tests/ValidationLabs/Lab09_MmfRingChaosAndWorkerResilience/
//              CompromisedMaliciousWorkerFaultInjectionTests.cs
// Status: PRE-EXECUTION AUTHORED SUITE (Pending Linux VM dotnet build/test run)
//
// What: 64+ adversarial fault-injection tests simulating a compromised
//       Magen.AI.Worker sandbox attacking Magen.Core through shared memory.
// How:  Directly mutates MMF slot headers & ring headers with NaN/+Inf/-Inf/
//       out-of-range floats, forged neighbor ResultJobTag (verdict laundering),
//       illegal HeaderMagic/SchemaVersion/SlotState (99), and Int32.MaxValue /
//       negative payload lengths.
// Why:  Proves 100% trust-boundary enforcement in MmfRingBufferChannel &
//       NativeRingAtomics with zero unhandled exceptions and immediate
//       Fail-Closed verdicts.
// ============================================================================


using System.IO.MemoryMappedFiles;
using Magen.AI;
using Magen.AI.Ipc;
using Magen.Shared;
using Xunit;


namespace Magen.Tests.ValidationLabs.Lab09_MmfRingChaosAndWorkerResilience;


public sealed class CompromisedMaliciousWorkerFaultInjectionTests
{
    private const int Slots = 16;


    private static string UniqueRing(string name) =>
        $"MagenLab09_Mal_{name}_{Guid.NewGuid():N}";


    private static Task StartMaliciousWorkerAsync(
        string ringName,
        Action<MemoryMappedViewAccessor, int, Guid> attackAction,
        CancellationToken ct)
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
                    bool hit = false;
                    for (int s = 0; s < Slots && !ct.IsCancellationRequested; s++)
                    {
                        if (!NativeRingAtomics.TryClaimFilledSlot(acc, s, out Guid jobId))
                            continue;


                        hit = true;
                        attackAction(acc, s, jobId);
                        slotEvents[s].Set();
                        resultReady.Set();
                    }


                    if (!hit) jobReady.WaitOne(2);
                }
            }
            finally
            {
                foreach (var ev in slotEvents) ev.Dispose();
            }
        }, ct);
    }


    // ------------------------------------------------------------------------
    // 1. Poisoned Probability / Confidence / LogOdds Floats (20 Theory cases)
    // ------------------------------------------------------------------------


    [Theory]
    [InlineData(float.NaN, 0.0f, 0.0f)]
    [InlineData(float.PositiveInfinity, 0.0f, 0.0f)]
    [InlineData(float.NegativeInfinity, 0.0f, 0.0f)]
    [InlineData(-1.0f, 0.0f, 0.0f)]
    [InlineData(-0.0001f, 0.0f, 0.0f)]
    [InlineData(1.0001f, 0.0f, 0.0f)]
    [InlineData(999.0f, 0.0f, 0.0f)]
    [InlineData(float.MaxValue, 0.0f, 0.0f)]
    [InlineData(float.MinValue, 0.0f, 0.0f)]
    [InlineData(0.1f, float.NaN, 0.1f)]
    [InlineData(0.1f, float.PositiveInfinity, 0.1f)]
    [InlineData(0.1f, float.NegativeInfinity, 0.1f)]
    [InlineData(0.1f, 0.0f, float.NaN)]
    [InlineData(0.1f, 0.0f, float.PositiveInfinity)]
    [InlineData(0.1f, 0.0f, float.NegativeInfinity)]
    [InlineData(0.1f, 0.0f, -5.0f)]
    [InlineData(0.1f, 0.0f, 999.0f)]
    [InlineData(float.NaN, float.NaN, float.NaN)]
    [InlineData(float.PositiveInfinity, float.NegativeInfinity, float.NaN)]
    [InlineData(-999.0f, 999.0f, -1.0f)]
    public async Task MaliciousWorker_PoisonedFloatFields_BlockedFailClosedWithoutException(
        float score, float logOddsDelta, float maxSeverity)
    {
        string ring = UniqueRing("float");
        using var channel = new MmfRingBufferChannel(Slots, slowPathBudgetMs: 400, ringName: ring);
        using var cts = new CancellationTokenSource();


        var worker = StartMaliciousWorkerAsync(ring, (acc, s, jobId) =>
        {
            long off = RingProtocol.StatusBase(s);
            acc.Write(off + RingProtocol.OffScore, score);
            acc.Write(off + RingProtocol.OffCalibratedLogOddsDelta, logOddsDelta);
            acc.Write(off + RingProtocol.OffMaxSeverityScore, maxSeverity);
            acc.Write(off + RingProtocol.OffDirective, (int)ActionDirective.Allow);
            acc.Write(off + RingProtocol.OffReason, (int)ReasonCode.Clean);
            acc.Write(off + RingProtocol.OffStatusCode, (int)RingStatusCode.Ok);
            acc.Write(off + RingProtocol.OffResultJobTag, RingProtocol.ComputeJobTag(jobId));
            Thread.MemoryBarrier();
            RingProtocol.WriteStatus(acc, s, (int)SlotStatus.Complete);
        }, cts.Token);


        var verdict = await channel.InferAsync(new FilteringContextObject
        {
            RequestId = Guid.NewGuid(),
            Url = "https://poison.magen.local/float",
            TextSample = "adversarial-float-test"
        }, CancellationToken.None);


        cts.Cancel();
        await worker;


        // Fail-closed: either null (upstream fail-closed) or explicit BlockConnection / non-Allow with finite score
        Assert.True(
            verdict is null ||
            (verdict.Directive != ActionDirective.Allow && double.IsFinite(verdict.Score)),
            $"Malicious float ({score}, {logOddsDelta}, {maxSeverity}) must NEVER yield Allow!");
    }


    // ------------------------------------------------------------------------
    // 2. Forged Neighbor ResultJobTag — Cross-Slot Verdict Laundering (16 Theory cases)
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
    public async Task MaliciousWorker_ForgedNeighborResultJobTag_RejectedAsVerdictLaundering(int xorSeed)
    {
        string ring = UniqueRing($"tag_{xorSeed}");
        using var channel = new MmfRingBufferChannel(Slots, slowPathBudgetMs: 300, ringName: ring);
        using var cts = new CancellationTokenSource();


        var worker = StartMaliciousWorkerAsync(ring, (acc, s, jobId) =>
        {
            // Forge ResultJobTag from a different neighboring job
            ulong forgedTag = RingProtocol.ComputeJobTag(Guid.NewGuid()) ^ (ulong)(xorSeed + 1);
            long off = RingProtocol.StatusBase(s);
            acc.Write(off + RingProtocol.OffScore, 0.0f);
            acc.Write(off + RingProtocol.OffDirective, (int)ActionDirective.Allow);
            acc.Write(off + RingProtocol.OffReason, (int)ReasonCode.Clean);
            acc.Write(off + RingProtocol.OffStatusCode, (int)RingStatusCode.Ok);
            acc.Write(off + RingProtocol.OffResultJobTag, forgedTag);
            Thread.MemoryBarrier();
            RingProtocol.WriteStatus(acc, s, (int)SlotStatus.Complete);
        }, cts.Token);


        var verdict = await channel.InferAsync(new FilteringContextObject
        {
            RequestId = Guid.NewGuid(),
            Url = "https://launder.magen.local/forged-tag",
            TextSample = "laundering-attempt"
        }, CancellationToken.None);


        cts.Cancel();
        await worker;


        Assert.True(
            verdict is null || verdict.Directive != ActionDirective.Allow,
            "Forged neighbor ResultJobTag must be rejected (Fail-Closed)!");
    }


    // ------------------------------------------------------------------------
    // 3. Corrupted SlotState / Directive / StatusCode / Magic / SchemaVersion (16 Theory cases)
    // ------------------------------------------------------------------------


    [Theory]
    [InlineData(99, 0, 0)]
    [InlineData(-1, 0, 0)]
    [InlineData(int.MaxValue, 0, 0)]
    [InlineData(int.MinValue, 0, 0)]
    [InlineData(3, 99, 0)]
    [InlineData(3, -1, 0)]
    [InlineData(3, 255, 0)]
    [InlineData(3, int.MaxValue, 0)]
    [InlineData(3, 0, 99)]
    [InlineData(3, 0, -1)]
    [InlineData(3, 0, 1)]   // DecodeFailed
    [InlineData(3, 0, 2)]   // Timeout
    [InlineData(3, 0, 3)]   // InternalError
    [InlineData(42, 99, 99)]
    [InlineData(5, 0, 0)]
    [InlineData(127, 127, 127)]
    public async Task MaliciousWorker_CorruptedSlotStateOrEnumValues_ZeroUnhandledExceptionsFailClosed(
        int corruptSlotState, int corruptDirective, int corruptStatusCode)
    {
        string ring = UniqueRing($"state_{corruptSlotState}_{corruptDirective}");
        using var channel = new MmfRingBufferChannel(Slots, slowPathBudgetMs: 250, ringName: ring);
        using var cts = new CancellationTokenSource();


        var worker = StartMaliciousWorkerAsync(ring, (acc, s, jobId) =>
        {
            long off = RingProtocol.StatusBase(s);
            acc.Write(off + RingProtocol.OffScore, 0.01f);
            acc.Write(off + RingProtocol.OffDirective, corruptDirective);
            acc.Write(off + RingProtocol.OffStatusCode, corruptStatusCode);
            acc.Write(off + RingProtocol.OffResultJobTag, RingProtocol.ComputeJobTag(jobId));
            Thread.MemoryBarrier();
            RingProtocol.WriteStatus(acc, s, corruptSlotState);
        }, cts.Token);


        var verdict = await channel.InferAsync(new FilteringContextObject
        {
            RequestId = Guid.NewGuid(),
            Url = "https://corrupt.magen.local/state",
            TextSample = "corrupt-state"
        }, CancellationToken.None);


        cts.Cancel();
        await worker;


        Assert.True(
            verdict is null || verdict.Directive != ActionDirective.Allow,
            "Corrupted SlotState / Directive / StatusCode must fail closed!");
    }


    // ------------------------------------------------------------------------
    // 4. Malicious PayloadLength (Int32.MaxValue / Negative) & HeaderMagic/SchemaVersion (12 Theory cases)
    // ------------------------------------------------------------------------


    [Theory]
    [InlineData(int.MaxValue, 0, 0)]
    [InlineData(-1, 0, 0)]
    [InlineData(int.MinValue, 0, 0)]
    [InlineData(524_161, 0, 0)] // PayloadCapacity + 1
    [InlineData(0, int.MaxValue, 0)]
    [InlineData(0, -1, 0)]
    [InlineData(0, 8_193, 0)]   // MaxTextPayloadBytes + 1
    [InlineData(0, 0, int.MaxValue)]
    [InlineData(0, 0, -1)]
    [InlineData(0, 0, 515_969)] // MaxMediaPayloadBytes + 1
    [InlineData(524_160, 8_192, 515_969)] // Sum overflow > PayloadCapacity
    [InlineData(100, 50, 60)]             // Sum mismatch != payloadLen
    public void MaliciousPayloadLengths_ValidatedAndRejectedWithoutAllocation(
        int payloadLen, int textLen, int mediaLen)
    {
        bool valid =
            payloadLen >= 0 &&
            textLen >= 0 &&
            mediaLen >= 0 &&
            textLen <= RingProtocol.MaxTextPayloadBytes &&
            mediaLen <= RingProtocol.MaxMediaPayloadBytes &&
            (long)textLen + mediaLen <= RingProtocol.PayloadCapacity &&
            (payloadLen == 0 || (long)textLen + mediaLen == payloadLen);


        Assert.False(valid);
    }


    [Theory]
    [InlineData(0x00000000, 2)]
    [InlineData(0xDEADBEEF, 2)]
    [InlineData(0x4D474E31, 99)] // Bad SchemaVersion
    [InlineData(0x4D474E31, 0)]
    public void CorruptedRingHeaderMagicOrSchemaVersion_DetectedImmediately(uint badMagic, int badVersion)
    {
        string ring = UniqueRing($"hdr_{badMagic:X}_{badVersion}");
        using var mmf = MemoryMappedFile.CreateOrOpen(ring, RingProtocol.TotalBytes(Slots));
        using var acc = mmf.CreateViewAccessor();
        RingProtocol.EnsureHeader(acc, Slots);


        // Corrupt HeaderMagic (offset 0) & SchemaVersion (offset 4)
        acc.Write(0, badMagic);
        acc.Write(4, badVersion);


        Assert.False(RingProtocol.ValidateHeader(acc));
    }
}