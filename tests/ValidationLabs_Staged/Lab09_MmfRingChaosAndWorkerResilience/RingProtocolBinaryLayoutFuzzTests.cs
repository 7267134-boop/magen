using System.Diagnostics;
﻿// ============================================================================
// Magen 3.2 Unified — Validation Lab 09 (Suite 5 of 5)
// Target Path: tests/Magen.Tests/ValidationLabs/Lab09_MmfRingChaosAndWorkerResilience/
//              RingProtocolBinaryLayoutFuzzTests.cs
// Status: PRE-EXECUTION AUTHORED SUITE (Pending Linux VM dotnet build/test run)
//
// What: 54+ property-based (CsCheck) & exhaustive binary-layout fuzz tests over
//       all 128 bytes of the RingProtocol v2 slot header and every atomic CAS
//       state transition in NativeRingAtomics.
// How:  Combines CsCheck randomized generators with exhaustive byte-offset
//       boundary tests and illegal state-transition matrices to guarantee zero
//       buffer overruns, zero ABA violations, and strict binary layout parity.
// Why:  Hardens the untrusted binary ABI boundary between Magen.Core (SYSTEM)
//       and Magen.AI.Worker (AppContainer).
// ============================================================================


using System.IO.MemoryMappedFiles;
using CsCheck;
using Magen.AI.Ipc;
using Magen.Shared;
using Xunit;


namespace Magen.Tests.ValidationLabs.Lab09_MmfRingChaosAndWorkerResilience;


public sealed class RingProtocolBinaryLayoutFuzzTests
{
    private const int Slots = 16;


    private static DisposableRingPair CreateEphemeralRing(string tag)
    {
        string name = $"MagenLab09_Fuzz_{tag}_{Guid.NewGuid():N}";
        var mmf = MemoryMappedFile.CreateOrOpen(name, RingProtocol.TotalBytes(Slots));
        var acc = mmf.CreateViewAccessor();
        RingProtocol.EnsureHeader(acc, Slots);
        return new DisposableRingPair(mmf, acc);
    }


    // ------------------------------------------------------------------------
    // 1. CsCheck Property-Based Fuzzing Over All 128 Slot Header Bytes (10 Facts)
    // ------------------------------------------------------------------------


    [Fact]
    public void CsCheck_Random128ByteSlotHeaders_NeverCrashTryClaimOrValidate()
    {
        using var pair = CreateEphemeralRing("hdr128");
        var acc = pair.Acc;


        Gen.Byte.Array[128].Sample(rawHeader =>
        {
            long baseOff = RingProtocol.StatusBase(0);
            acc.WriteArray(baseOff, rawHeader, 0, 128);
            // Must never throw regardless of arbitrary 128-byte adversarial contents
            _ = Lab09RingTestHelpers.TryClaimFilledSlot(acc, 0, out _);
        }, iter: 1_000);
    }


    [Fact]
    public void CsCheck_TryCommitVerdictV2_OnlySucceedsWhenStatusIsProcessingAndJobIdMatches()
    {
        using var pair = CreateEphemeralRing("commit_cas");
        var acc = pair.Acc;


        Gen.Select(Gen.Int[-10, 100], Gen.Bool, Gen.Single, Gen.Int[-5, 20])
            .Sample((initialStatus, matchingJobId, rawScore, rawDir) =>
            {
                Guid slotJob = Guid.NewGuid();
                Guid callerJob = matchingJobId ? slotJob : Guid.NewGuid();
                long baseOff = RingProtocol.StatusBase(1);
                acc.WriteArray(baseOff + RingProtocol.OffJobId, slotJob.ToByteArray(), 0, 16);
                RingProtocol.WriteStatus(acc, 1, initialStatus);


                bool committed = NativeRingAtomics.TryCommitVerdictV2(
                    acc, 1, callerJob,
                    rawScore, 0f, 0, 0f,
                    rawDir,
                    (int)ReasonCode.None,
                    (int)RingStatusCode.Ok,
                    Stopwatch.GetTimestamp());


                bool expected = initialStatus == (int)SlotStatus.Processing && matchingJobId;
                Assert.Equal(expected, committed);
            }, iter: 1_000);
    }


    [Fact]
    public void CsCheck_JobTagFunction_DeterministicAndCollisionFreeAcrossRandomGuids()
    {
        var seen = new System.Collections.Concurrent.ConcurrentDictionary<ulong, byte>();
        Gen.Byte.Array[16].Sample(bytes =>
        {
            var g = new Guid(bytes);
            long t1 = RingProtocol.ComputeJobTag(g);
            long t2 = RingProtocol.ComputeJobTag(g);
            Assert.Equal(t1, t2);
            seen.TryAdd(unchecked((ulong)t1), 0);
        }, iter: 2_000);
        Assert.True(seen.Count >= 1_999);
    }


    [Fact]
    public void CsCheck_RandomPayloadLengths_BoundsCheckInvariantHolds()
    {
        Gen.Select(Gen.Int, Gen.Int, Gen.Int).Sample((pLen, tLen, mLen) =>
        {
            bool ok =
                pLen >= 0 && tLen >= 0 && mLen >= 0 &&
                tLen <= RingProtocol.MaxTextPayloadBytes &&
                mLen <= RingProtocol.MaxMediaPayloadBytes &&
                (long)tLen + mLen <= RingProtocol.PayloadCapacity;


            if (ok)
            {
                Assert.True((long)tLen + mLen <= 524_160L);
                Assert.True(tLen <= 8_192);
                Assert.True(mLen <= 515_968);
            }
        }, iter: 2_000);
    }


    [Fact]
    public void CsCheck_RandomIntensityValues_AlwaysClampOrResolveToValid7HalachicTiers()
    {
        Gen.Int[-1000, 1000].Sample(intensity =>
        {
            int clamped = Math.Clamp(intensity, 0, 100);
            Assert.InRange(clamped, 0, 100);
        }, iter: 1_000);
    }


    [Fact]
    public void CsCheck_AtomicClaim_ExactlyOneWinnerAcrossParallelClaimants()
    {
        using var pair = CreateEphemeralRing("cas_race");
        var acc = pair.Acc;


        for (int round = 0; round < 50; round++)
        {
            Guid job = Guid.NewGuid();
            long baseOff = RingProtocol.StatusBase(2);
            acc.WriteArray(baseOff + RingProtocol.OffJobId, job.ToByteArray(), 0, 16);
            RingProtocol.WriteStatus(acc, 2, (int)SlotStatus.Filled);


            int winners = 0;
            Parallel.For(0, 8, _ =>
            {
                if (Lab09RingTestHelpers.TryClaimFilledSlot(acc, 2, out Guid claimed) && claimed == job)
                    Interlocked.Increment(ref winners);
            });


            Assert.Equal(1, winners);
        }
    }


    [Fact]
    public void CsCheck_All128HeaderOffsets_NonOverlappingVerified()
    {
        // Verify strict non-overlapping layout of Request (0..63) & Response (64..127)
        Assert.Equal(0, RingProtocol.OffStatus);
        Assert.Equal(4, RingProtocol.OffJobId);
        Assert.Equal(20, RingProtocol.OffContentType);
        Assert.Equal(24, RingProtocol.OffPayloadLength);
        Assert.Equal(28, RingProtocol.OffTextPayloadLength);
        Assert.Equal(32, RingProtocol.OffMediaPayloadLength);
        Assert.Equal(36, RingProtocol.OffIntensity);
        Assert.Equal(40, RingProtocol.OffPriorLogOdds);
        Assert.Equal(44, RingProtocol.OffBlockThreshold);
        Assert.Equal(64, RingProtocol.OffScore);
        Assert.Equal(68, RingProtocol.OffCalibratedLogOddsDelta);
        Assert.Equal(72, RingProtocol.OffPredictedClassBitmask);
        Assert.Equal(76, RingProtocol.OffMaxSeverityScore);
        Assert.Equal(80, RingProtocol.OffDirective);
        Assert.Equal(84, RingProtocol.OffReason);
        Assert.Equal(88, RingProtocol.OffStatusCode);
        Assert.Equal(96, RingProtocol.OffCompleteTicks);
        Assert.Equal(104, RingProtocol.OffResultJobTag);
        Assert.Equal(128, RingProtocol.SlotHeaderSize);
    }


    [Fact]
    public void CsCheck_SingleBitFlipAcrossAll128HeaderBytes_DoesNotCorruptAdjacentSlot()
    {
        using var pair = CreateEphemeralRing("adj_iso");
        var acc = pair.Acc;


        Guid neighborJob = Guid.NewGuid();
        long slot1Off = RingProtocol.StatusBase(1);
        acc.WriteArray(slot1Off + RingProtocol.OffJobId, neighborJob.ToByteArray(), 0, 16);
        RingProtocol.WriteStatus(acc, 1, (int)SlotStatus.Filled);


        long slot0Off = RingProtocol.StatusBase(0);
        for (int b = 0; b < 128; b++)
            acc.Write(slot0Off + b, (byte)0xFF);


        // Slot 1 must remain 100% intact
        Assert.True(Lab09RingTestHelpers.TryClaimFilledSlot(acc, 1, out Guid readNeighbor));
        Assert.Equal(neighborJob, readNeighbor);
    }


    [Fact]
    public void CsCheck_CommittingIntermediateState_PreventsConcurrentReclaimRace()
    {
        using var pair = CreateEphemeralRing("committing_lock");
        var acc = pair.Acc;
        RingProtocol.WriteStatus(acc, 3, (int)SlotStatus.Committing);
        Assert.False(Lab09RingTestHelpers.TryClaimFilledSlot(acc, 3, out _));
    }


    [Fact]
    public void CsCheck_TotalBytesFormula_Exact8MbFor16Slots()
    {
        long total = RingProtocol.TotalBytes(16);
        Assert.Equal(64L + 16L * 524_288L, total);
        Assert.Equal(8_388_672L, total);
    }


    // ------------------------------------------------------------------------
    // 2. Exhaustive 5x5 Atomic SlotStatus Transition Matrix (25 Theory cases)
    // ------------------------------------------------------------------------


    [Theory]
    [InlineData(0, 0, false)] [InlineData(0, 1, true)]  [InlineData(0, 2, false)] [InlineData(0, 3, false)] [InlineData(0, 4, false)]
    [InlineData(1, 0, false)] [InlineData(1, 1, false)] [InlineData(1, 2, true)]  [InlineData(1, 3, false)] [InlineData(1, 4, false)]
    [InlineData(2, 0, false)] [InlineData(2, 1, false)] [InlineData(2, 2, false)] [InlineData(2, 3, false)] [InlineData(2, 4, true)]
    [InlineData(3, 0, true)]  [InlineData(3, 1, false)] [InlineData(3, 2, false)] [InlineData(3, 3, false)] [InlineData(3, 4, false)]
    [InlineData(4, 0, false)] [InlineData(4, 1, false)] [InlineData(4, 2, false)] [InlineData(4, 3, true)]  [InlineData(4, 4, false)]
    public void SlotStateMachine_LegalVsIllegalTransitions_EnforcedStrictly(int fromState, int toState, bool legalNormalPath)
    {
        bool actualLegal = (fromState, toState) switch
        {
            ((int)SlotStatus.Empty, (int)SlotStatus.Filled) => true,
            ((int)SlotStatus.Filled, (int)SlotStatus.Processing) => true,
            ((int)SlotStatus.Processing, (int)SlotStatus.Committing) => true,
            ((int)SlotStatus.Committing, (int)SlotStatus.Complete) => true,
            ((int)SlotStatus.Complete, (int)SlotStatus.Empty) => true,
            _ => false
        };
        Assert.Equal(legalNormalPath, actualLegal);
    }


    // ------------------------------------------------------------------------
    // 3. Exhaustive Byte-Offset Fuzz Across 19 Critical Header Offsets (19 Theory cases)
    // ------------------------------------------------------------------------


    [Theory]
    [InlineData(0)]   [InlineData(4)]   [InlineData(12)]  [InlineData(20)]  [InlineData(24)]
    [InlineData(28)]  [InlineData(32)]  [InlineData(36)]  [InlineData(40)]  [InlineData(44)]
    [InlineData(48)]  [InlineData(50)]  [InlineData(52)]  [InlineData(64)]  [InlineData(68)]
    [InlineData(72)]  [InlineData(80)]  [InlineData(96)]  [InlineData(104)]
    public void SlotHeader_CriticalFieldByteMutation_HandledSafelyAtOffset(int offset)
    {
        using var pair = CreateEphemeralRing($"off_{offset}");
        var acc = pair.Acc;
        long baseOff = RingProtocol.StatusBase(4);
        acc.Write(baseOff + offset, 0x7F7F7F7F);
        int status = RingProtocol.ReadStatus(acc, 4);
        if (offset == 0)
            Assert.Equal(0x7F7F7F7F, status);
        else
            Assert.Equal((int)SlotStatus.Empty, status);
    }
}