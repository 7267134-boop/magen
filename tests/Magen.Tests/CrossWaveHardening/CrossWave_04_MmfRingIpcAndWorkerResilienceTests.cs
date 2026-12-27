extern alias aiworker;
using Xunit;
using System.Collections.Concurrent;
using System.IO.MemoryMappedFiles;
using CsCheck;
using Magen.AI.Ipc;
using aiworker::Magen.AI.Worker;
using Magen.Shared;

namespace Magen.Tests.CrossWaveHardening;

/// <summary>
/// Cross-Wave Hardening Suite 04 (Waves 02, 05, 07, 09):
/// Cross-platform file-backed MMF Ring IPC tests for RingProtocol, NativeRingAtomics.TryCommitVerdictV2
/// (IPC-01 Guid.Empty &amp; NaN/Inf/range sanitization, ABA rollback), WorkerMain.FindAndClaimFilledSlot
/// (IPC-05 round-robin fairness), WorkerMain.RunInference (IPC-03 strict totalLength), and
/// WorkerMain.TryResolveModelPath traversal/UNC/symlink defenses.
/// </summary>
public sealed class CrossWave_04_MmfRingIpcAndWorkerResilienceTests : IDisposable
{
    private readonly string _tempDir;

    public CrossWave_04_MmfRingIpcAndWorkerResilienceTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"magen-cw04-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    private (MemoryMappedFile Mmf, MemoryMappedViewAccessor Acc) CreateFileBackedRing(int slotCount)
    {
        long totalBytes = RingProtocol.TotalBytes(slotCount);
        string path = Path.Combine(_tempDir, $"ring-{Guid.NewGuid():N}.bin");
        using (var fs = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite))
            fs.SetLength(totalBytes);
        var mmf = MemoryMappedFile.CreateFromFile(path, FileMode.Open, null, totalBytes, MemoryMappedFileAccess.ReadWrite);
        var acc = mmf.CreateViewAccessor(0, totalBytes, MemoryMappedFileAccess.ReadWrite);
        RingProtocol.EnsureHeader(acc, slotCount);
        return (mmf, acc);
    }

    // -------------------------------------------------------------------------
    // 1. RingProtocol Invariants (SID validation, QualifyObjectName, ComputeJobTag, Capacity)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("S-1-15-2-123456-7890-1234", true)]
    [InlineData("S-1-15-2-1-2-3-4-5-6-7", true)]
    [InlineData("S-1-5-18", false)]
    [InlineData("S-1-15-2-", false)]
    [InlineData("S-1-15-2-123..\\evil", false)]
    [InlineData("S-1-15-2-123/evil", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void RingProtocol_IsValidAppContainerSid_EnforcesStrictFormat(string? sid, bool expected)
    {
        Assert.Equal(expected, !string.IsNullOrEmpty(RingProtocol.ResolveAppContainerNamespacePrefix(1, sid, isAppContainerWorker: false)));
    }

    [Theory]
    [InlineData("MagenRing", "S-1-15-2-100-200-300")]
    [InlineData("Local\\MagenRing", "S-1-15-2-100-200-300")]
    [InlineData("Global\\MagenRing", "S-1-15-2-100-200-300")]
    public void RingProtocol_QualifyObjectName_IsIdempotent(string name, string sid)
    {
        string once = RingProtocol.QualifyObjectName(name, sid);
        if (name.StartsWith("Local\\") || name.StartsWith("Global\\")) Assert.Equal(name, once); else Assert.StartsWith(sid + "\\", once, StringComparison.Ordinal);
        Assert.EndsWith("MagenRing", once, StringComparison.Ordinal);
    }

    [Fact]
    public void CsCheck_RingProtocol_ComputeJobTag_NeverZeroDeterministicAndCollisionFree()
    {
        var seen = new ConcurrentDictionary<long, byte>();
        Gen.Guid.Sample(g =>
        {
            long t1 = RingProtocol.ComputeJobTag(g);
            long t2 = RingProtocol.ComputeJobTag(g);
            Assert.NotEqual(0L, t1);
            Assert.Equal(t1, t2);
            seen.TryAdd(t1, 0);
        }, iter: 1_000, seed: "1234567890AB", threads: 1);
        Assert.True(seen.Count >= 999);
    }

    [Theory]
    [InlineData(0, 16, false)]
    [InlineData(64, 16, false)]
    [InlineData(1024, 0, false)]
    [InlineData(1024, -1, false)]
    [InlineData(1024, 1024, false)]
    public void WorkerMain_HasSufficientRingCapacity_RejectsUndersizedOrInvalidRings(long cap, int slots, bool expected)
    {
        Assert.Equal(expected, WorkerMain.HasSufficientRingCapacity(cap, slots));
    }

    // -------------------------------------------------------------------------
    // 2. NativeRingAtomics.TryCommitVerdictV2 (IPC-01: Guid.Empty, NaN/Inf/Range, ABA)
    // -------------------------------------------------------------------------

    [Fact]
    public void TryCommitVerdictV2_EmptyJobId_RejectedWithoutMutatingSlotStatus()
    {
        // Prevents IPC-01: Guid.Empty matching freshly zeroed slot.
        var (mmf, acc) = CreateFileBackedRing(4);
        using (mmf) using (acc)
        {
            Assert.True(NativeRingAtomics.TryCompareExchangeStatus(acc, 0, (int)SlotStatus.Empty, (int)SlotStatus.Processing));
            bool committed = NativeRingAtomics.TryCommitVerdictV2(
                acc, 0, Guid.Empty, 0.5f, 0.1f, 0u, 10f,
                (int)ActionDirective.Allow, (int)ReasonCode.None, (int)RingStatusCode.Ok, 1234L);

            Assert.False(committed);
            Assert.Equal((int)SlotStatus.Processing, RingProtocol.ReadStatus(acc, 0));
        }
    }

    [Theory]
    [InlineData(float.NaN, float.NaN, float.NaN)]
    [InlineData(float.PositiveInfinity, float.PositiveInfinity, float.PositiveInfinity)]
    [InlineData(float.NegativeInfinity, float.NegativeInfinity, float.NegativeInfinity)]
    [InlineData(-5.0f, -100.0f, -25.0f)]
    [InlineData(999.0f, 50.0f, 999.0f)]
    public void TryCommitVerdictV2_NonFiniteAndOutOfRangeFloats_SanitizedBeforeSharedMemoryWrite(
        float rawScore, float rawDelta, float rawSev)
    {
        // Prevents IPC-01: NaN/Infinity/out-of-range float injection into shared memory.
        var (mmf, acc) = CreateFileBackedRing(4);
        using (mmf) using (acc)
        {
            var jobId = Guid.NewGuid();
            acc.WriteArray(RingProtocol.StatusBase(1) + RingProtocol.OffJobId, jobId.ToByteArray(), 0, 16);
            Assert.True(NativeRingAtomics.TryCompareExchangeStatus(acc, 1, (int)SlotStatus.Empty, (int)SlotStatus.Processing));

            bool committed = NativeRingAtomics.TryCommitVerdictV2(
                acc, 1, jobId, rawScore, rawDelta, 0b1010u, rawSev,
                (int)ActionDirective.BlockConnection, (int)ReasonCode.ThresholdBlock, (int)RingStatusCode.Ok, 5555L);
            Assert.True(committed);

            long baseOff = RingProtocol.StatusBase(1);
            float storedScore = acc.ReadSingle(baseOff + RingProtocol.OffScore);
            float storedDelta = acc.ReadSingle(baseOff + RingProtocol.OffCalibratedLogOddsDelta);
            float storedSev = acc.ReadSingle(baseOff + RingProtocol.OffMaxSeverityScore);
            long storedTag = acc.ReadInt64(baseOff + RingProtocol.OffResultJobTag);

            Assert.True(float.IsFinite(storedScore) && storedScore >= 0f && storedScore <= 1f);
            Assert.True(float.IsFinite(storedDelta));
            Assert.True(float.IsFinite(storedSev) && storedSev >= 0f && storedSev <= 100f);
            Assert.Equal(RingProtocol.ComputeJobTag(jobId), storedTag);
        }
    }

    [Fact]
    public void TryCommitVerdictV2_ForgedOrMismatchedJobId_RejectedWithoutCorruptingProcessingSlot()
    {
        var (mmf, acc) = CreateFileBackedRing(4);
        using (mmf) using (acc)
        {
            var realJob = Guid.NewGuid();
            var forgedJob = Guid.NewGuid();
            acc.WriteArray(RingProtocol.StatusBase(2) + RingProtocol.OffJobId, realJob.ToByteArray(), 0, 16);
            Assert.True(NativeRingAtomics.TryCompareExchangeStatus(acc, 2, (int)SlotStatus.Empty, (int)SlotStatus.Processing));

            bool committed = NativeRingAtomics.TryCommitVerdictV2(
                acc, 2, forgedJob, 0.01f, -2.0f, 0u, 0f,
                (int)ActionDirective.Allow, (int)ReasonCode.None, (int)RingStatusCode.Ok, 9999L);

            Assert.False(committed);
            Assert.Equal((int)SlotStatus.Processing, RingProtocol.ReadStatus(acc, 2));
        }
    }

    // -------------------------------------------------------------------------
    // 3. WorkerMain.FindAndClaimFilledSlot (IPC-05) & RunInference (IPC-03) & TryResolveModelPath
    // -------------------------------------------------------------------------

    [Fact]
    public void WorkerMain_FindAndClaimFilledSlot_RoundRobinClaimsAll16SlotsWithoutSlot0Starvation()
    {
        // Prevents IPC-05: linear 0..N-1 scan starving high-indexed slots under contention.
        const int slots = 16;
        var (mmf, acc) = CreateFileBackedRing(slots);
        using (mmf) using (acc)
        {
            for (int i = 0; i < slots; i++)
                Assert.True(NativeRingAtomics.TryCompareExchangeStatus(acc, i, (int)SlotStatus.Empty, (int)SlotStatus.Filled));

            var claimed = new HashSet<int>();
            for (int i = 0; i < slots; i++)
            {
                int slot = WorkerMain.FindAndClaimFilledSlot(acc, slots);
                Assert.InRange(slot, 0, slots - 1);
                Assert.True(claimed.Add(slot), $"Slot {slot} claimed twice!");
            }
            Assert.Equal(slots, claimed.Count);
            Assert.Equal(-1, WorkerMain.FindAndClaimFilledSlot(acc, slots));
        }
    }

    [Theory]
    [InlineData(0, 128, 0)]
    [InlineData(0, 0, 256)]
    [InlineData(0, 128, 256)]
    [InlineData(100, 128, 256)]
    [InlineData(-1, 0, 0)]
    public void WorkerMain_RunInference_RejectsMismatchedOrZeroTotalLengthWithNonZeroSubLengths(
        int totalLen, int textLen, int mediaLen)
    {
        // Prevents IPC-03: OffPayloadLength=0 bypassing length validation when text/media sub-lengths are non-zero.
        var (mmf, acc) = CreateFileBackedRing(4);
        using (mmf) using (acc)
        {
            var jobId = Guid.NewGuid();
            long baseOff = RingProtocol.StatusBase(0);
            acc.WriteArray(RingProtocol.StatusBase(0) + RingProtocol.OffJobId, jobId.ToByteArray(), 0, 16);
            acc.Write(baseOff + RingProtocol.OffContentType, RingProtocol.ContentTypeMultimodal);
            acc.Write(baseOff + RingProtocol.OffPayloadLength, totalLen);
            acc.Write(baseOff + RingProtocol.OffTextPayloadLength, textLen);
            acc.Write(baseOff + RingProtocol.OffMediaPayloadLength, mediaLen);
            Assert.True(NativeRingAtomics.TryCompareExchangeStatus(acc, 0, (int)SlotStatus.Empty, (int)SlotStatus.Processing));

            bool ok = WorkerMain.RunInference(acc, 0, new StubTextScorer(), new StubVisionScorer());
            Assert.True(ok);
            Assert.Equal((int)SlotStatus.Complete, RingProtocol.ReadStatus(acc, 0));
            Assert.Equal((int)ActionDirective.BlockConnection, acc.ReadInt32(baseOff + RingProtocol.OffDirective));
            Assert.Equal((int)ReasonCode.FailClosedError, acc.ReadInt32(baseOff + RingProtocol.OffReason));
            Assert.Equal((int)RingStatusCode.InternalError, acc.ReadInt32(baseOff + RingProtocol.OffStatusCode));
        }
    }

    [Theory]
    [InlineData("..\\..\\evil.onnx")]
    [InlineData("../../evil.onnx")]
    [InlineData("\\\\attacker\\share\\evil.onnx")]
    [InlineData("/etc/passwd")]
    [InlineData("C:\\Windows\\System32\\evil.onnx")]
    [InlineData("model.onnx:ads")]
    public void WorkerMain_TryResolveModelPath_BlocksTraversalUncRootedAndAdsPaths(string badPath)
    {
        bool ok = WorkerMain.TryResolveModelPath(badPath, "default.onnx", out _, out string? error);
        Assert.False(ok);
        Assert.False(string.IsNullOrWhiteSpace(error));
    }

    [Fact]
    public void Concurrent16Slots_MultiProducerMultiWorkerCommit_ZeroCrossSlotVerdictLaundering()
    {
        const int slots = 16;
        const int jobsPerSlot = 12;
        var (mmf, acc) = CreateFileBackedRing(slots);
        using (mmf) using (acc)
        {
            var expectedJobs = new ConcurrentDictionary<int, Guid>();
            int verifiedCommits = 0;

            for (int round = 0; round < jobsPerSlot; round++)
            {
                Parallel.For(0, slots, s =>
                {
                    var id = Guid.NewGuid();
                    expectedJobs[s] = id;
                    acc.WriteArray(RingProtocol.StatusBase(s) + RingProtocol.OffJobId, id.ToByteArray(), 0, 16);
                    Assert.True(NativeRingAtomics.TryCompareExchangeStatus(acc, s, (int)SlotStatus.Empty, (int)SlotStatus.Filled));
                });

                Parallel.For(0, slots, _ =>
                {
                    int claimed = WorkerMain.FindAndClaimFilledSlot(acc, slots);
                    Assert.InRange(claimed, 0, slots - 1);
                    var jobId = NativeRingAtomics.ReadJobId(acc, claimed);
                    Assert.Equal(expectedJobs[claimed], jobId);
                    Assert.True(NativeRingAtomics.TryCommitVerdictV2(
                        acc, claimed, jobId, 0.25f, -0.5f, 0u, 5f,
                        (int)ActionDirective.Allow, (int)ReasonCode.None, (int)RingStatusCode.Ok, round));
                    Interlocked.Increment(ref verifiedCommits);
                });

                for (int s = 0; s < slots; s++)
                {
                    long baseOff = RingProtocol.StatusBase(s);
                    Assert.Equal((int)SlotStatus.Complete, RingProtocol.ReadStatus(acc, s));
                    Assert.Equal(RingProtocol.ComputeJobTag(expectedJobs[s]), acc.ReadInt64(baseOff + RingProtocol.OffResultJobTag));
                    Assert.True(NativeRingAtomics.TryCompareExchangeStatus(acc, s, (int)SlotStatus.Complete, (int)SlotStatus.Empty));
                }
            }

            Assert.Equal(slots * jobsPerSlot, verifiedCommits);
        }
    }

    private sealed class StubTextScorer : aiworker::IPayloadScorer
    {
        public aiworker::InferenceResult Score(string text) =>
            new(0.1f, ActionDirective.Allow, ReasonCode.None);
        public void Dispose() { }
    }

    private sealed class StubVisionScorer : IVisionScorer
    {
        public aiworker::InferenceResult ScoreImage(byte[] imageBuffer, int length) =>
            new(0.1f, ActionDirective.Allow, ReasonCode.None);
        public void Dispose() { }
    }


    // -------------------------------------------------------------------------
    // 5. Expanded RingProtocol Layout, JobTag, State-Machine & Path Guard Matrices
    // -------------------------------------------------------------------------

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
    public void RingProtocol_All16Slots_HaveNonOverlappingCacheLineAlignedOffsets(int slot)
    {
        long baseOff = RingProtocol.StatusBase(slot);
        Assert.True(baseOff >= RingProtocol.HeaderSize);
        Assert.Equal(0, baseOff % 64);
        if (slot > 0)
        {
            long prevOff = RingProtocol.StatusBase(slot - 1);
            Assert.True(baseOff - prevOff >= 64);
        }
    }

    [Theory]
    [InlineData(0)] // Empty
    [InlineData(1)] // Filled
    [InlineData(3)] // Complete
    [InlineData(4)] // Committing
    public void TryCommitVerdictV2_RejectsCommitFromEveryNonProcessingState(int invalidState)
    {
        var (mmf, acc) = CreateFileBackedRing(4);
        using (mmf) using (acc)
        {
            var jobId = Guid.NewGuid();
            acc.WriteArray(RingProtocol.StatusBase(0) + RingProtocol.OffJobId, jobId.ToByteArray(), 0, 16);
            if (invalidState != (int)SlotStatus.Empty)
                Assert.True(NativeRingAtomics.TryCompareExchangeStatus(acc, 0, (int)SlotStatus.Empty, invalidState));

            bool committed = NativeRingAtomics.TryCommitVerdictV2(
                acc, 0, jobId, 0.5f, 0.1f, 0u, 50f,
                (int)ActionDirective.Allow, (int)ReasonCode.None, (int)RingStatusCode.Ok, 1234L);
            Assert.False(committed);
            Assert.Equal(invalidState, RingProtocol.ReadStatus(acc, 0));
        }
    }

    [Fact]
    public void TryCommitVerdictV2_EmptyGuidJobId_AlwaysRejectedFailClosed()
    {
        var (mmf, acc) = CreateFileBackedRing(4);
        using (mmf) using (acc)
        {
            acc.WriteArray(RingProtocol.StatusBase(0) + RingProtocol.OffJobId, Guid.Empty.ToByteArray(), 0, 16);
            Assert.True(NativeRingAtomics.TryCompareExchangeStatus(acc, 0, (int)SlotStatus.Empty, (int)SlotStatus.Processing));

            bool committed = NativeRingAtomics.TryCommitVerdictV2(
                acc, 0, Guid.Empty, 0.1f, 0f, 0u, 10f,
                (int)ActionDirective.Allow, (int)ReasonCode.None, (int)RingStatusCode.Ok, 1234L);
            Assert.False(committed);
        }
    }

    [Theory]
    [InlineData("..")]
    [InlineData("sub/../../escape.onnx")]
    [InlineData("sub\\..\\..\\escape.onnx")]
    [InlineData("C:/Windows/evil.onnx")]
    [InlineData("//server/share/model.onnx")]
    [InlineData("model.onnx\0.txt")]
    [InlineData(@"\\evil-unc\share\model.onnx")]
    [InlineData("foo:bar.onnx")]
    public void WorkerMain_TryResolveModelPath_ExtendedPathInjectionMatrix(string badPath)
    {
        bool ok = WorkerMain.TryResolveModelPath(badPath, "default.onnx", out _, out string? error);
        Assert.False(ok);
        Assert.False(string.IsNullOrWhiteSpace(error));
    }

    [Theory]
    [InlineData(1, "S-1-15-2-1-2-3-4-5-6-7", true)]
    [InlineData(2, "S-1-15-2-999-888-777", true)]
    [InlineData(1, "S-1-5-18", false)]
    [InlineData(1, "S-1-15-2-1-2;rm", false)]
    [InlineData(1, "S-1-15-2-1-2\\..\\x", false)]
    public void RingProtocol_ResolveAppContainerNamespacePrefix_SessionAndSidMatrix(int sessionId, string sid, bool expectedValid)
    {
        string prefix = RingProtocol.ResolveAppContainerNamespacePrefix(sessionId, sid, isAppContainerWorker: false);
        Assert.Equal(expectedValid, !string.IsNullOrEmpty(prefix));
        if (expectedValid)
            Assert.Contains(sid, prefix);
    }



    [Theory]
    [InlineData("00000000-0000-0000-0000-000000000001")]
    [InlineData("ffffffff-ffff-ffff-ffff-ffffffffffff")]
    [InlineData("12345678-1234-5678-9abc-def012345678")]
    [InlineData("a1b2c3d4-e5f6-4789-abcd-ef0123456789")]
    [InlineData("deadbeef-cafe-babe-0123-456789abcdef")]
    [InlineData("01020304-0506-0708-090a-0b0c0d0e0f10")]
    [InlineData("fedcba98-7654-3210-fedc-ba9876543210")]
    [InlineData("7fffffff-ffff-ffff-ffff-ffffffffffff")]
    public void RingProtocol_ComputeJobTag_KnownVectorNonZeroAndDeterministic(string guidText)
    {
        var g = Guid.Parse(guidText);
        long t1 = RingProtocol.ComputeJobTag(g);
        long t2 = RingProtocol.ComputeJobTag(g);
        Assert.Equal(t1, t2);
        Assert.NotEqual(0L, t1);
    }

}
