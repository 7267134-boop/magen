using System.IO.MemoryMappedFiles;
using Magen.AI;
using Magen.AI.Ipc;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave02;

/// <summary>
/// Wave 02 / Agent A — MMF Ring Protocol, Atomics, AppContainer Namespace, Anti-DoS &amp; Owner SID Security Tests.
/// Covers: CRIT-05, HIGH-32, HIGH-36, HIGH-37, HIGH-38 (SCR-20261221-02).
/// </summary>
public sealed class Wave02_AgentA_MmfRingAtomicsAndSecurityTests : IDisposable
{
    private readonly List<string> _tempFiles = new();

    private (MemoryMappedFile Mmf, MemoryMappedViewAccessor Acc) CreateTempRing(int slotCount)
    {
        var path = Path.Combine(Path.GetTempPath(), $"magen_w02a_{Guid.NewGuid():N}.mmf");
        _tempFiles.Add(path);
        var total = RingProtocol.TotalBytes(slotCount);
        var fs = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite);
        fs.SetLength(total);
        var mmf = MemoryMappedFile.CreateFromFile(
            fs, mapName: null, capacity: total, MemoryMappedFileAccess.ReadWrite,
            HandleInheritability.None, leaveOpen: false);
        var acc = mmf.CreateViewAccessor();
        Assert.True(RingProtocol.EnsureHeader(acc, slotCount, resetForHostStart: true));
        return (mmf, acc);
    }

    public void Dispose()
    {
        foreach (var f in _tempFiles)
        {
            try { if (File.Exists(f)) File.Delete(f); } catch { }
        }
    }

    // -------------------------------------------------------------------------
    // CRIT-05: AppContainer Kernel Object Namespace Qualification
    // -------------------------------------------------------------------------
    [Theory]
    [InlineData(0, "S-1-15-2-11111111-22222222-33333333-44444444", false, @"Sessions\0\AppContainerNamedObjects\S-1-15-2-11111111-22222222-33333333-44444444\")]
    [InlineData(1, "S-1-15-2-100-200-300", false, @"Sessions\1\AppContainerNamedObjects\S-1-15-2-100-200-300\")]
    [InlineData(2, "S-1-15-2-999-888", false, @"Sessions\2\AppContainerNamedObjects\S-1-15-2-999-888\")]
    [InlineData(0, "S-1-15-2-111-222", true, "")]
    [InlineData(1, "S-1-15-2-111-222", true, "")]
    [InlineData(0, null, false, "")]
    [InlineData(0, "", false, "")]
    [InlineData(0, "   ", false, "")]
    [InlineData(0, "S-1-5-18", false, "")]
    [InlineData(0, "S-1-5-21-12345", false, "")]
    [InlineData(-5, "S-1-15-2-1-2-3", false, @"Sessions\0\AppContainerNamedObjects\S-1-15-2-1-2-3\")]
    public void Crit05_ResolveAppContainerNamespacePrefix_MatchesContract(
        int sessionId, string? sid, bool isWorker, string expected)
    {
        var actual = RingProtocol.ResolveAppContainerNamespacePrefix(sessionId, sid, isWorker);
        Assert.Equal(expected, actual);
    }

    [Theory]
    [InlineData("MagenAiRingBuffer", @"Sessions\0\AppContainerNamedObjects\S-1-15-2-1\", @"Sessions\0\AppContainerNamedObjects\S-1-15-2-1\MagenAiRingBuffer")]
    [InlineData("MagenAiRingBuffer.JobReady", @"Sessions\0\AppContainerNamedObjects\S-1-15-2-1", @"Sessions\0\AppContainerNamedObjects\S-1-15-2-1\MagenAiRingBuffer.JobReady")]
    [InlineData(@"Global\MagenAiRingBuffer", @"Sessions\0\AppContainerNamedObjects\S-1-15-2-1\", @"Global\MagenAiRingBuffer")]
    [InlineData(@"Local\MagenAiRingBuffer", @"Sessions\0\AppContainerNamedObjects\S-1-15-2-1\", @"Local\MagenAiRingBuffer")]
    [InlineData(@"Sessions\0\AppContainerNamedObjects\S-1-15-2-1\Ring", @"Sessions\0\AppContainerNamedObjects\S-1-15-2-1\", @"Sessions\0\AppContainerNamedObjects\S-1-15-2-1\Ring")]
    [InlineData(@"AppContainerNamedObjects\S-1-15-2-1\Ring", @"Sessions\0\AppContainerNamedObjects\S-1-15-2-1\", @"AppContainerNamedObjects\S-1-15-2-1\Ring")]
    [InlineData("MagenAiRingBuffer", "", "MagenAiRingBuffer")]
    [InlineData("MagenAiRingBuffer", null, "MagenAiRingBuffer")]
    [InlineData("", @"Sessions\0\AppContainerNamedObjects\S-1-15-2-1\", "")]
    public void Crit05_QualifyObjectName_IsIdempotent(string name, string? prefix, string expected)
    {
        var once = RingProtocol.QualifyObjectName(name, prefix);
        var twice = RingProtocol.QualifyObjectName(once, prefix);
        Assert.Equal(expected, once);
        Assert.Equal(expected, twice);
    }

    [Theory]
    [InlineData("MagenAiRingBuffer", 1234, "abc123def456", "MagenAiRingBuffer_1234_abc123def456")]
    [InlineData("Ring", 0, "nonce1", "Ring_0_nonce1")]
    [InlineData("Ring", -99, "nonce2", "Ring_0_nonce2")]
    public void Crit05_GenerateSessionUniqueRingName_DeterministicWithNonce(
        string baseName, int pid, string nonce, string expected)
    {
        Assert.Equal(expected, RingProtocol.GenerateSessionUniqueRingName(baseName, pid, nonce));
    }

    [Fact]
    public void Crit05_GenerateSessionUniqueRingName_ProducesDistinctNames()
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < 32; i++)
            Assert.True(set.Add(RingProtocol.GenerateSessionUniqueRingName("MagenAiRingBuffer", 42)));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(7)]
    [InlineData(15)]
    public void Crit05_EventNames_PreserveQualifiedPrefix(int slot)
    {
        var qualified = RingProtocol.QualifyObjectName(
            RingProtocol.RingName,
            @"Sessions\0\AppContainerNamedObjects\S-1-15-2-1-2\");
        Assert.EndsWith(".JobReady", RingProtocol.JobReadyEventName(qualified));
        Assert.EndsWith(".ResultReady", RingProtocol.ResultReadyEventName(qualified));
        Assert.EndsWith(".Shutdown", RingProtocol.ShutdownEventName(qualified));
        Assert.EndsWith($".Result.{slot}", RingProtocol.SlotResultEventName(qualified, slot));
    }

    // -------------------------------------------------------------------------
    // HIGH-32: ABA Recovery Restores SlotStatus.Processing (NEVER Empty)
    // -------------------------------------------------------------------------
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void High32_TryCommitVerdictV2_OnAbaJobIdMismatch_DoesNotClobberToEmpty(int slot)
    {
        using var pair = new MmfHandle(CreateTempRing(4));
        var staleJobId = Guid.NewGuid();
        var activeJobId = Guid.NewGuid();
        var baseOffset = RingProtocol.StatusBase(slot);

        // Slot currently belongs to activeJobId in Processing state.
        pair.Acc.WriteArray(baseOffset + RingProtocol.OffJobId, activeJobId.ToByteArray(), 0, 16);
        RingProtocol.WriteStatus(pair.Acc, slot, (int)SlotStatus.Processing);

        // Stale worker attempts to commit staleJobId.
        var committed = NativeRingAtomics.TryCommitVerdictV2(
            pair.Acc, slot, staleJobId, 0.9f, 1.0f, 1u, 90f,
            (int)ActionDirective.BlockConnection, (int)ReasonCode.DecisiveBlock,
            (int)RingStatusCode.Ok, DateTime.UtcNow.Ticks);

        Assert.False(committed);
        // MUST remain Processing — never overwritten to Empty!
        Assert.Equal((int)SlotStatus.Processing, RingProtocol.ReadStatus(pair.Acc, slot));
        Assert.Equal(activeJobId, NativeRingAtomics.ReadJobId(pair.Acc, slot));
    }

    [Fact]
    public void High32_TryCommitVerdictV2_HappyPath_CommitsAndWritesNonZeroJobTag()
    {
        using var pair = new MmfHandle(CreateTempRing(4));
        var jobId = Guid.NewGuid();
        var baseOffset = RingProtocol.StatusBase(1);
        pair.Acc.WriteArray(baseOffset + RingProtocol.OffJobId, jobId.ToByteArray(), 0, 16);
        RingProtocol.WriteStatus(pair.Acc, 1, (int)SlotStatus.Processing);

        var ok = NativeRingAtomics.TryCommitVerdictV2(
            pair.Acc, 1, jobId, 0.87f, 1.9f, 0x80u, 87f,
            (int)ActionDirective.BlockConnection, (int)ReasonCode.DecisiveBlock,
            (int)RingStatusCode.Ok, DateTime.UtcNow.Ticks);

        Assert.True(ok);
        Assert.Equal((int)SlotStatus.Complete, RingProtocol.ReadStatus(pair.Acc, 1));
        Assert.Equal(RingProtocol.ComputeJobTag(jobId), pair.Acc.ReadInt64(baseOffset + RingProtocol.OffResultJobTag));
        Assert.InRange(pair.Acc.ReadSingle(baseOffset + RingProtocol.OffScore), 0.869f, 0.871f);
    }

    [Fact]
    public void High32_Concurrent64ProducerCas_NeverDoubleClaimsSameSlot()
    {
        using var pair = new MmfHandle(CreateTempRing(16));
        int claimedTotal = 0;

        for (int round = 0; round < 5; round++)
        {
            for (int s = 0; s < 16; s++)
                RingProtocol.WriteStatus(pair.Acc, s, (int)SlotStatus.Filled);

            int roundClaims = 0;
            Parallel.For(0, 64, i =>
            {
                int slot = i % 16;
                if (NativeRingAtomics.TryCompareExchangeStatus(
                    pair.Acc, slot, (int)SlotStatus.Filled, (int)SlotStatus.Processing))
                {
                    Interlocked.Increment(ref roundClaims);
                }
            });

            Assert.Equal(16, roundClaims);
            claimedTotal += roundClaims;
        }

        Assert.Equal(80, claimedTotal);
    }

    [Fact]
    public void High32_ComputeJobTag_NeverReturnsZero()
    {
        Assert.NotEqual(0L, RingProtocol.ComputeJobTag(Guid.Empty));
        Assert.NotEqual(0L, RingProtocol.ComputeJobTag(Guid.NewGuid()));
    }

    [Theory]
    [InlineData((int)SlotStatus.Empty, (int)SlotStatus.Filled, true)]
    [InlineData((int)SlotStatus.Filled, (int)SlotStatus.Processing, true)]
    [InlineData((int)SlotStatus.Processing, (int)SlotStatus.Committing, true)]
    [InlineData((int)SlotStatus.Committing, (int)SlotStatus.Complete, true)]
    [InlineData((int)SlotStatus.Complete, (int)SlotStatus.Empty, true)]
    [InlineData((int)SlotStatus.Empty, (int)SlotStatus.Processing, false)]
    [InlineData((int)SlotStatus.Filled, (int)SlotStatus.Complete, false)]
    public void High32_TryCompareExchangeStatus_StateTransitionMatrix(
        int expected, int desired, bool shouldSucceed)
    {
        using var pair = new MmfHandle(CreateTempRing(2));
        var actualInitial = shouldSucceed ? expected : (expected + 1) % 5;
        RingProtocol.WriteStatus(pair.Acc, 0, actualInitial);
        Assert.Equal(shouldSucceed, NativeRingAtomics.TryCompareExchangeStatus(pair.Acc, 0, expected, desired));
        Assert.Equal(shouldSucceed ? desired : actualInitial, RingProtocol.ReadStatus(pair.Acc, 0));
    }

    // -------------------------------------------------------------------------
    // HIGH-36: Anti-DoS Slot Reclaim & Bounded Committing Horizon
    // -------------------------------------------------------------------------
    [Theory]
    [InlineData(50, 2)]
    [InlineData(200, 2)]
    [InlineData(1000, 2)]
    [InlineData(2500, 5)]
    [InlineData(5000, 10)]
    [InlineData(10000, 10)]
    [InlineData(60000, 10)]
    [InlineData(0, 2)]
    [InlineData(-500, 2)]
    public void High36_ComputeCommittingReclaimTicks_AlwaysClampedBetween2And10Seconds(
        int deadlineMs, int expectedSeconds)
    {
        var ticks = MmfRingBufferChannel.ComputeCommittingReclaimTicks(TimeSpan.FromMilliseconds(deadlineMs));
        Assert.Equal(TimeSpan.TicksPerSecond * expectedSeconds, ticks);
        Assert.InRange(ticks, TimeSpan.TicksPerSecond * 2, TimeSpan.TicksPerSecond * 10);
    }

    [Theory]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(99)]
    [InlineData(-1)]
    [InlineData(int.MaxValue)]
    [InlineData(int.MinValue)]
    public async Task High36_InvalidSlotStatus_ReclaimedByChannelOnNextOperation(int corruptStatus)
    {
        var ringName = $"W02A_DoS_{Guid.NewGuid():N}";
        var backingPath = Path.Combine(Path.GetTempPath(), $"magen_ring_{ringName}.mmf");
        _tempFiles.Add(backingPath);

        using var ch = new MmfRingBufferChannel(slotCount: 4, slowPathBudgetMs: 25, ringName: ringName);
        MemoryMappedFile mmf;
        FileStream? fs = null;
        if (OperatingSystem.IsWindows())
        {
            mmf = MemoryMappedFile.OpenExisting(ch.EffectiveKernelName, MemoryMappedFileRights.ReadWrite);
        }
        else
        {
            fs = new FileStream(backingPath, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
            mmf = MemoryMappedFile.CreateFromFile(fs, null, RingProtocol.TotalBytes(4),
                MemoryMappedFileAccess.ReadWrite, HandleInheritability.None, leaveOpen: false);
        }
        using var _mmfGuard = mmf;
        using var _fsGuard = fs;
        using var view = mmf.CreateViewAccessor();

        // Simulate compromised worker poisoning ALL 4 slots with an invalid status value.
        for (int s = 0; s < 4; s++)
            RingProtocol.WriteStatus(view, s, corruptStatus);

        // Next inference triggers ReclaimAbandonedSlotsLocked() which MUST reclaim invalid slots immediately.
        var res = await ch.InferTextAsync(Guid.NewGuid(), "hello", CancellationToken.None);
        Assert.Null(res); // times out waiting for worker, but MUST NOT wedge with ring-full!
        Assert.True(ch.DroppedLateResults >= 4);
    }

    // -------------------------------------------------------------------------
    // HIGH-37: EnsureHeader Resets OffShutdown & Stale Slots on Host Restart
    // -------------------------------------------------------------------------
    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    [InlineData(8)]
    [InlineData(16)]
    public void High37_EnsureHeader_ResetForHostStart_ClearsShutdownAndStaleSlots(int slotCount)
    {
        using var pair = new MmfHandle(CreateTempRing(slotCount));
        pair.Acc.Write(RingProtocol.OffShutdown, 1);
        for (int i = 0; i < slotCount; i++)
        {
            RingProtocol.WriteStatus(pair.Acc, i, (int)SlotStatus.Complete);
            pair.Acc.Write(RingProtocol.StatusBase(i) + RingProtocol.OffResultJobTag, 0xDEADBEEF);
            pair.Acc.Write(RingProtocol.StatusBase(i) + RingProtocol.OffCompleteTicks, 123456789L);
        }

        var prevGen = pair.Acc.ReadInt64(RingProtocol.OffGeneration);
        Assert.True(RingProtocol.EnsureHeader(pair.Acc, slotCount, resetForHostStart: false));
        Assert.Equal(1, pair.Acc.ReadInt32(RingProtocol.OffShutdown)); // consumer must NOT clear shutdown

        Assert.True(RingProtocol.EnsureHeader(pair.Acc, slotCount, resetForHostStart: true));
        Assert.Equal(0, pair.Acc.ReadInt32(RingProtocol.OffShutdown));
        Assert.Equal(prevGen + 1, pair.Acc.ReadInt64(RingProtocol.OffGeneration));
        for (int i = 0; i < slotCount; i++)
        {
            Assert.Equal((int)SlotStatus.Empty, RingProtocol.ReadStatus(pair.Acc, i));
            Assert.Equal(0L, pair.Acc.ReadInt64(RingProtocol.StatusBase(i) + RingProtocol.OffResultJobTag));
            Assert.Equal(0L, pair.Acc.ReadInt64(RingProtocol.StatusBase(i) + RingProtocol.OffCompleteTicks));
        }
    }

    [Fact]
    public void High37_EnsureHeader_SchemaOrSlotCountMismatch_ReturnsFalse()
    {
        using var pair = new MmfHandle(CreateTempRing(8));
        Assert.False(RingProtocol.EnsureHeader(pair.Acc, slotCount: 4, resetForHostStart: true));
        Assert.False(RingProtocol.EnsureHeader(pair.Acc, slotCount: 16, resetForHostStart: false));
    }

    // -------------------------------------------------------------------------
    // HIGH-38: Existing Kernel Object Owner SID Trust Policy
    // -------------------------------------------------------------------------
    [Theory]
    [InlineData(null, null, true, true)]
    [InlineData("S-1-5-21-999-999", "S-1-5-21-111-111", true, true)]
    [InlineData("S-1-5-18", "S-1-5-21-111-111", false, true)]
    [InlineData("s-1-5-18", null, false, true)]
    [InlineData("S-1-5-21-111-111", "S-1-5-21-111-111", false, true)]
    [InlineData("S-1-5-21-999-999", "S-1-5-21-111-111", false, false)]
    [InlineData("S-1-15-2-999", "S-1-5-18", false, false)]
    [InlineData("", "S-1-5-18", false, false)]
    [InlineData(null, "S-1-5-18", false, false)]
    [InlineData("   ", "S-1-5-18", false, false)]
    public void High38_IsTrustedExistingObjectOwner_EnforcesSystemOrSelfSid(
        string? ownerSid, string? currentUserSid, bool createdNew, bool expectedTrusted)
    {
        Assert.Equal(expectedTrusted,
            MmfRingBufferChannel.IsTrustedExistingObjectOwner(ownerSid, currentUserSid, createdNew));
    }

    // -------------------------------------------------------------------------
    // Additional layout & UTF-8 boundary regression tests (batch completeness)
    // -------------------------------------------------------------------------
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(4)]
    [InlineData(8)]
    [InlineData(16)]
    [InlineData(32)]
    [InlineData(64)]
    public void RingProtocol_LayoutMath_TotalBytesAndStatusBaseConsistent(int slotCount)
    {
        Assert.Equal(64L + (long)slotCount * 524_288L, RingProtocol.TotalBytes(slotCount));
        Assert.Equal(RingProtocol.TotalBytes(slotCount) - RingProtocol.SlotSize, RingProtocol.StatusBase(slotCount - 1));
    }

    [Theory]
    [InlineData("שלום עולם", 4)]
    [InlineData("שלום עולם", 8)]
    [InlineData("שלום עולם", 16)]
    [InlineData("בדיקה אבגדהוזחטיכלמנסעפצקרשת", 15)]
    [InlineData("emoji 😀😀😀 test", 10)]
    [InlineData("", 16)]
    [InlineData("abc", 0)]
    public void MmfRingBufferChannel_EncodeUtf8Bounded_NeverSplitsCodepoints(string text, int maxBytes)
    {
        var bytes = MmfRingBufferChannel.EncodeUtf8Bounded(text, maxBytes);
        Assert.True(bytes.Length <= maxBytes);
        var decoded = System.Text.Encoding.UTF8.GetString(bytes);
        Assert.DoesNotContain('\uFFFD', decoded);
    }

    [Theory]
    [InlineData(0x00, 0x00, 0x00, 0x00, false)]
    [InlineData(0xFF, 0xD8, 0xFF, 0xE0, true)]
    [InlineData(0x89, 0x50, 0x4E, 0x47, true)]
    [InlineData(0x47, 0x49, 0x46, 0x38, true)]
    public void MmfRingBufferChannel_HasEncodedImageMagic_DetectsFormats(
        byte b0, byte b1, byte b2, byte b3, bool expected)
    {
        byte[] buf = new byte[12];
        buf[0] = b0; buf[1] = b1; buf[2] = b2; buf[3] = b3;
        Assert.Equal(expected, MmfRingBufferChannel.HasEncodedImageMagic(buf));
    }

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
    public void RingProtocol_SlotOffsets_StrictlyNonOverlappingAcross16Slots(int slot)
    {
        var start = RingProtocol.StatusBase(slot);
        var end = start + RingProtocol.SlotSize;
        Assert.True(start >= RingProtocol.HeaderSize);
        Assert.True(end <= RingProtocol.TotalBytes(16));
        Assert.Equal(0, start % 64);
    }

    private sealed class MmfHandle : IDisposable
    {
        public MemoryMappedFile Mmf { get; }
        public MemoryMappedViewAccessor Acc { get; }
        public MmfHandle((MemoryMappedFile Mmf, MemoryMappedViewAccessor Acc) pair)
        {
            Mmf = pair.Mmf;
            Acc = pair.Acc;
        }
        public void Dispose()
        {
            Acc.Dispose();
            Mmf.Dispose();
        }
    }
}
