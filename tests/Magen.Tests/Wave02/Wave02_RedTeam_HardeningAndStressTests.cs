extern alias aiworker;

using System.IO.MemoryMappedFiles;
using System.Security.Cryptography;
using System.Text;
using aiworker::Magen.AI.Worker;
using aiworker::Magen.AI.Worker.Native;
using Magen.AI;
using Magen.AI.Ipc;
using Microsoft.ML.OnnxRuntime.Tensors;
using Xunit;

namespace Magen.Tests.Wave02;

/// <summary>
/// Wave 02 Red-Team &amp; Adversarial Hardening Stress Suite (4-Agent Post-Council Verification).
/// Covers every edge case, overflow boundary, ABA concurrency race, COM vtable invariant,
/// tightly-packed vs padded 1080p NV12/IYUV, odd-width stride safety, Session 0 sandbox matrix,
/// calibration digest tampering, sliding-window bounds, and logit/probability semantics across all 14 bugs.
/// </summary>
public sealed class Wave02_RedTeam_HardeningAndStressTests : IDisposable
{
    private static readonly Guid MfVideoFormatNv12 = new("3231564E-0000-0010-8000-00AA00389B71");
    private static readonly Guid MfVideoFormatIyuv = new("56555949-0000-0010-8000-00AA00389B71");
    private static readonly Guid MfVideoFormatRgb24 = new("00000014-0000-0010-8000-00AA00389B71");

    private readonly List<string> _tempPaths = new();

    private (MemoryMappedFile Mmf, MemoryMappedViewAccessor Acc) CreateTempRing(int slotCount)
    {
        var path = Path.Combine(Path.GetTempPath(), $"magen_w02rt_{Guid.NewGuid():N}.mmf");
        _tempPaths.Add(path);
        var total = RingProtocol.TotalBytes(slotCount);
        var fs = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite);
        fs.SetLength(total);
        var mmf = MemoryMappedFile.CreateFromFile(
            fs, mapName: null, capacity: total, MemoryMappedFileAccess.ReadWrite,
            HandleInheritability.None, leaveOpen: false);
        var acc = mmf.CreateViewAccessor(0, total, MemoryMappedFileAccess.ReadWrite);
        Assert.True(RingProtocol.EnsureHeader(acc, slotCount, resetForHostStart: true));
        return (mmf, acc);
    }

    private string CreateTempDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"magen_w02rt_dir_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        _tempPaths.Add(dir);
        return dir;
    }

    public void Dispose()
    {
        foreach (var p in _tempPaths)
        {
            try
            {
                if (File.Exists(p)) File.Delete(p);
                else if (Directory.Exists(p)) Directory.Delete(p, recursive: true);
            }
            catch { }
        }
    }

    // =========================================================================
    // LANE A — MMF Ring Atomics, Reclaim, Naming & Owner Security
    // =========================================================================

    [Fact]
    public async Task LaneA_High32_64ProducerAbaStress_NeverClobbersLiveProcessingSlot()
    {
        const int slotCount = 16;
        using var ring = CreateTempRing(slotCount).Mmf;
        using var acc = ring.CreateViewAccessor(0, RingProtocol.TotalBytes(slotCount), MemoryMappedFileAccess.ReadWrite);
        Assert.True(RingProtocol.EnsureHeader(acc, slotCount, resetForHostStart: true));

        // Seed all 16 slots with active Processing jobs owned by distinct live Guids.
        var liveJobIds = new Guid[slotCount];
        for (int s = 0; s < slotCount; s++)
        {
            liveJobIds[s] = Guid.NewGuid();
            acc.WriteArray(RingProtocol.StatusBase(s) + RingProtocol.OffJobId, liveJobIds[s].ToByteArray(), 0, 16);
            RingProtocol.WriteStatus(acc, s, (int)SlotStatus.Processing);
        }

        // Launch 64 concurrent stale workers attempting TryCommitVerdict with wrong expectedJobIds.
        // Under HIGH-32, every mismatched ABA check MUST restore SlotStatus.Processing (NEVER Empty).
        int emptyClobbers = 0;
        var tasks = new Task[64];
        for (int w = 0; w < 64; w++)
        {
            int workerId = w;
            tasks[w] = Task.Run(() =>
            {
                for (int iter = 0; iter < 150; iter++)
                {
                    int slot = (workerId + iter) % slotCount;
                    bool committed = NativeRingAtomics.TryCommitVerdict(
                        acc, slot, Guid.NewGuid(), 0.9f, 1, 0, DateTime.UtcNow.Ticks);
                    Assert.False(committed);
                    int status = RingProtocol.ReadStatus(acc, slot);
                    if (status == (int)SlotStatus.Empty)
                        Interlocked.Increment(ref emptyClobbers);
                }
            }, TestContext.Current.CancellationToken);
        }

        await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken);
        Assert.Equal(0, emptyClobbers);
        for (int s = 0; s < slotCount; s++)
        {
            Assert.Equal((int)SlotStatus.Processing, RingProtocol.ReadStatus(acc, s));
            Assert.Equal(liveJobIds[s], NativeRingAtomics.ReadJobId(acc, s));
        }
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(5)]
    [InlineData(99)]
    [InlineData(int.MinValue)]
    [InlineData(int.MaxValue)]
    public void LaneA_High36_CorruptedSlotStatus_CanBeAtomicallyReclaimedToEmpty(int corruptedStatus)
    {
        var (mmf, acc) = CreateTempRing(4);
        using (mmf)
        using (acc)
        {
            RingProtocol.WriteStatus(acc, 2, corruptedStatus);
            Assert.Equal(corruptedStatus, RingProtocol.ReadStatus(acc, 2));
            bool reclaimed = NativeRingAtomics.TryCompareExchangeStatus(acc, 2, corruptedStatus, (int)SlotStatus.Empty);
            Assert.True(reclaimed);
            Assert.Equal((int)SlotStatus.Empty, RingProtocol.ReadStatus(acc, 2));
        }
    }

    [Theory]
    [InlineData((int)SlotStatus.Empty)]
    [InlineData((int)SlotStatus.Filled)]
    [InlineData((int)SlotStatus.Processing)]
    [InlineData((int)SlotStatus.Complete)]
    [InlineData((int)SlotStatus.Committing)]
    public void LaneA_High36_AllFiveValidSlotStatuses_RecognizedDistinctFromCorrupted(int validStatus)
    {
        Assert.True(Enum.IsDefined(typeof(SlotStatus), validStatus));
        Assert.InRange(validStatus, 0, 4);
    }

    [Theory]
    [InlineData(0, 2_000)]
    [InlineData(-5000, 2_000)]
    [InlineData(1, 2_000)]
    [InlineData(1_500, 3_000)]
    [InlineData(5_000, 10_000)]
    [InlineData(1_800_000, 10_000)]
    public void LaneA_High36_ComputeCommittingReclaimTicks_BoundsAndClampsCleanly(int deadlineMs, int expectedMs)
    {
        var ticks = MmfRingBufferChannel.ComputeCommittingReclaimTicks(TimeSpan.FromMilliseconds(deadlineMs));
        Assert.Equal(TimeSpan.FromMilliseconds(expectedMs).Ticks, ticks);
    }

    [Fact]
    public void LaneA_High36_ComputeCommittingReclaimTicks_MaxValueAndInfinite_NeverOverflowTo2s()
    {
        var maxTicks = TimeSpan.TicksPerSecond * 10;
        var minTicks = TimeSpan.TicksPerSecond * 2;
        Assert.Equal(maxTicks, MmfRingBufferChannel.ComputeCommittingReclaimTicks(TimeSpan.MaxValue));
        Assert.Equal(maxTicks, MmfRingBufferChannel.ComputeCommittingReclaimTicks(Timeout.InfiniteTimeSpan));
        Assert.Equal(minTicks, MmfRingBufferChannel.ComputeCommittingReclaimTicks(TimeSpan.MinValue));
        Assert.Equal(minTicks, MmfRingBufferChannel.ComputeCommittingReclaimTicks(TimeSpan.Zero));
    }

    [Theory]
    [InlineData(@"Local\magen_ring", @"Sessions\0\AppContainerNamedObjects\S-1-15-2-1\", @"Local\magen_ring")]
    [InlineData(@"Global\magen_ring", @"Sessions\0\AppContainerNamedObjects\S-1-15-2-1\", @"Global\magen_ring")]
    [InlineData(@"Sessions\1\magen_ring", @"Sessions\0\AppContainerNamedObjects\S-1-15-2-1\", @"Sessions\1\magen_ring")]
    [InlineData(@"AppContainerNamedObjects\S-1-15-2-1\magen_ring", @"Sessions\0\AppContainerNamedObjects\S-1-15-2-1\", @"AppContainerNamedObjects\S-1-15-2-1\magen_ring")]
    [InlineData("MagenAiRingBuffer", @"Sessions\0\AppContainerNamedObjects\S-1-15-2-1", @"Sessions\0\AppContainerNamedObjects\S-1-15-2-1\MagenAiRingBuffer")]
    [InlineData("MagenAiRingBuffer", @"Sessions\2\AppContainerNamedObjects\S-1-15-2-9\", @"Sessions\2\AppContainerNamedObjects\S-1-15-2-9\MagenAiRingBuffer")]
    [InlineData("MagenAiRingBuffer", "", "MagenAiRingBuffer")]
    [InlineData("MagenAiRingBuffer", null, "MagenAiRingBuffer")]
    public void LaneA_Crit05_QualifyObjectName_IdempotentAndNormalizesBackslash(string name, string? prefix, string expected)
    {
        Assert.Equal(expected, RingProtocol.QualifyObjectName(name, prefix));
    }

    [Theory]
    [InlineData(0, "S-1-5-18", false, "")]
    [InlineData(0, "S-1-1-0", false, "")]
    [InlineData(0, "S-1-15-2-", false, "")]
    [InlineData(0, @"S-1-15-2-1\..\evil", false, "")]
    [InlineData(0, "S-1-15-2-1/evil", false, "")]
    [InlineData(0, "S-1-15-2-1 abc", false, "")]
    [InlineData(0, "S-1-15-2-1-2-3-4", true, "")]
    [InlineData(-5, "S-1-15-2-1-2-3-4", false, @"Sessions\0\AppContainerNamedObjects\S-1-15-2-1-2-3-4\")]
    [InlineData(3, "  S-1-15-2-10-20-30  ", false, @"Sessions\3\AppContainerNamedObjects\S-1-15-2-10-20-30\")]
    public void LaneA_Crit05_ResolveAppContainerNamespacePrefix_RejectsInvalidAndTraversalSids(
        int sessionId, string sid, bool isWorker, string expected)
    {
        Assert.Equal(expected, RingProtocol.ResolveAppContainerNamespacePrefix(sessionId, sid, isWorker));
    }

    [Fact]
    public void LaneA_High37_EnsureHeader_RepeatedHostRestarts_MonotonicGenerationAndClearsJobIdAndShutdown()
    {
        var (mmf, acc) = CreateTempRing(4);
        using (mmf)
        using (acc)
        {
            long prevGen = acc.ReadInt64(RingProtocol.OffGeneration);
            for (int cycle = 0; cycle < 5; cycle++)
            {
                acc.Write(RingProtocol.OffShutdown, 1);
                for (int s = 0; s < 4; s++)
                {
                    acc.WriteArray(RingProtocol.StatusBase(s) + RingProtocol.OffJobId, Guid.NewGuid().ToByteArray(), 0, 16);
                    acc.Write(RingProtocol.StatusBase(s) + RingProtocol.OffResultJobTag, 999L);
                    acc.Write(RingProtocol.StatusBase(s) + RingProtocol.OffCompleteTicks, 123456L);
                    RingProtocol.WriteStatus(acc, s, (int)SlotStatus.Complete);
                }

                Assert.True(RingProtocol.EnsureHeader(acc, 4, resetForHostStart: true));
                long newGen = acc.ReadInt64(RingProtocol.OffGeneration);
                Assert.Equal(prevGen + 1, newGen);
                prevGen = newGen;
                Assert.Equal(0, acc.ReadInt32(RingProtocol.OffShutdown));
                for (int s = 0; s < 4; s++)
                {
                    Assert.Equal((int)SlotStatus.Empty, RingProtocol.ReadStatus(acc, s));
                    Assert.Equal(Guid.Empty, NativeRingAtomics.ReadJobId(acc, s));
                    Assert.Equal(0L, acc.ReadInt64(RingProtocol.StatusBase(s) + RingProtocol.OffResultJobTag));
                    Assert.Equal(0L, acc.ReadInt64(RingProtocol.StatusBase(s) + RingProtocol.OffCompleteTicks));
                }
            }
        }
    }

    [Theory]
    [InlineData(1, 4)]
    [InlineData(99, 4)]
    [InlineData(2, 8)]
    public void LaneA_High37_EnsureHeader_SchemaOrSlotMismatch_ReturnsFalseEvenOnHostReset(int badVersion, int badSlots)
    {
        var (mmf, acc) = CreateTempRing(4);
        using (mmf)
        using (acc)
        {
            acc.Write(RingProtocol.OffVersion, badVersion);
            acc.Write(RingProtocol.OffSlotCount, badSlots);
            Assert.False(RingProtocol.EnsureHeader(acc, 4, resetForHostStart: true));
        }
    }

    [Theory]
    [InlineData("S-1-5-18", "S-1-5-21-1-2-3-1001", false, true)]
    [InlineData("s-1-5-18", "S-1-5-21-1-2-3-1001", false, true)]
    [InlineData("  S-1-5-18  ", "S-1-5-21-1-2-3-1001", false, true)]
    [InlineData("S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1001", false, true)]
    [InlineData("s-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1001", false, true)]
    [InlineData(null, "S-1-5-21-1-2-3-1001", false, false)]
    [InlineData("", "S-1-5-21-1-2-3-1001", false, false)]
    [InlineData("   ", "S-1-5-21-1-2-3-1001", false, false)]
    [InlineData("S-1-1-0", "S-1-5-21-1-2-3-1001", false, false)]
    [InlineData("S-1-5-32-545", "S-1-5-21-1-2-3-1001", false, false)]
    [InlineData("S-1-5-21-9-9-9-1002", "S-1-5-21-1-2-3-1001", false, false)]
    [InlineData("S-1-5-18-extra", "S-1-5-21-1-2-3-1001", false, false)]
    [InlineData(@"S-1-5-18\evil", "S-1-5-21-1-2-3-1001", false, false)]
    [InlineData("S-1-1-0", "S-1-5-21-1-2-3-1001", true, true)]
    public void LaneA_High38_IsTrustedExistingObjectOwner_EnforcesLeastPrivilegeMatrix(
        string? ownerSid, string? currentUserSid, bool createdNew, bool expected)
    {
        Assert.Equal(expected, MmfRingBufferChannel.IsTrustedExistingObjectOwner(ownerSid, currentUserSid, createdNew));
    }

    // =========================================================================
    // LANE B — AppContainer SandboxLauncher Session 0 Full State-Machine Matrix
    // =========================================================================

    public static IEnumerable<object[]> SandboxStateMachineMatrix()
    {
        int[] hrs =
        {
            0,
            Native.HrAlreadyExists,
            Native.HrAccessDenied,
            Native.HrFileNotFound,
            unchecked((int)0x80004005), // E_FAIL
            unchecked((int)0x80070057), // E_INVALIDARG
            unchecked((int)0x80070490), // ERROR_NOT_FOUND
        };

        foreach (bool isSession0 in new[] { false, true })
        foreach (int hr in hrs)
        foreach (bool deriveOk in new[] { false, true })
        foreach (bool allowFallback in new[] { false, true })
        {
            yield return new object[] { isSession0, hr, deriveOk, allowFallback };
        }
    }

    [Theory]
    [MemberData(nameof(SandboxStateMachineMatrix))]
    public void LaneB_Crit06_ResolveLaunchPlan_Full56CellMatrix_NeverFailsOpen(
        bool isSessionZero, int createProfileHr, bool deriveSidSucceeded, bool allowLowIlFallback)
    {
        var plan = SandboxLauncher.ResolveLaunchPlan(
            isSessionZero, createProfileHr, deriveSidSucceeded, allowLowIlFallback);

        // Hard security invariants across ALL 56 combinations
        Assert.True(plan.UseJobObject);
        Assert.True(plan.EnforceLowIntegrity);
        Assert.True(plan.EnforceZeroNetwork);
        Assert.False(string.IsNullOrWhiteSpace(plan.DiagnosticReason));

        if (createProfileHr == 0)
            Assert.Equal(SandboxLauncher.SandboxLaunchMode.AppContainerProfile, plan.Mode);
        else if (deriveSidSucceeded)
            Assert.Equal(SandboxLauncher.SandboxLaunchMode.AppContainerDerivedSid, plan.Mode);
        else if (isSessionZero && allowLowIlFallback)
            Assert.Equal(SandboxLauncher.SandboxLaunchMode.LowIlRestrictedTokenJob, plan.Mode);
        else
            Assert.Equal(SandboxLauncher.SandboxLaunchMode.Denied, plan.Mode);
    }

    [Theory]
    [InlineData(unchecked((int)0x8000FFFF))] // E_UNEXPECTED
    [InlineData(unchecked((int)0x8007000E))] // E_OUTOFMEMORY
    [InlineData(unchecked((int)0x800706BA))] // RPC_S_SERVER_UNAVAILABLE
    [InlineData(int.MinValue)]
    public void LaneB_Crit06_ResolveLaunchPlan_UnexpectedHrWithoutDerive_NeverReturnsAppContainer(int unexpectedHr)
    {
        var plan = SandboxLauncher.ResolveLaunchPlan(
            isSessionZero: false,
            createProfileHr: unexpectedHr,
            deriveSidSucceeded: false,
            allowLowIlFallbackInSessionZero: true);

        Assert.Equal(SandboxLauncher.SandboxLaunchMode.Denied, plan.Mode);
        Assert.True(plan.UseJobObject && plan.EnforceLowIntegrity && plan.EnforceZeroNetwork);
    }

    // =========================================================================
    // LANE C — MediaFoundation COM Vtable, Codecs, Stride & Alignment
    // =========================================================================

    [Fact]
    public void LaneC_Crit07_All19ComVtableSlots_ExactUniqueAndAboveIUnknown()
    {
        int[] attrSlots =
        {
            MediaFoundationKeyframeDecoder.VtblAttributesGetUint32,
            MediaFoundationKeyframeDecoder.VtblAttributesGetUint64,
            MediaFoundationKeyframeDecoder.VtblAttributesGetGuid,
            MediaFoundationKeyframeDecoder.VtblAttributesSetUint32,
            MediaFoundationKeyframeDecoder.VtblAttributesSetUint64,
            MediaFoundationKeyframeDecoder.VtblAttributesSetGuid,
        };
        Assert.Equal(new[] { 7, 8, 10, 21, 22, 24 }, attrSlots);
        Assert.Equal(attrSlots.Length, attrSlots.Distinct().Count());
        Assert.All(attrSlots, s => Assert.True(s >= 3));

        int[] mftSlots =
        {
            MediaFoundationKeyframeDecoder.VtblImfTransformGetOutputStreamInfo,
            MediaFoundationKeyframeDecoder.VtblImfTransformGetOutputAvailableType,
            MediaFoundationKeyframeDecoder.VtblImfTransformSetInputType,
            MediaFoundationKeyframeDecoder.VtblImfTransformSetOutputType,
            MediaFoundationKeyframeDecoder.VtblImfTransformGetOutputCurrentType,
            MediaFoundationKeyframeDecoder.VtblImfTransformProcessMessage,
            MediaFoundationKeyframeDecoder.VtblImfTransformProcessInput,
            MediaFoundationKeyframeDecoder.VtblImfTransformProcessOutput,
        };
        Assert.Equal(new[] { 7, 14, 15, 16, 18, 23, 24, 25 }, mftSlots);
        Assert.Equal(mftSlots.Length, mftSlots.Distinct().Count());

        int[] sampleSlots =
        {
            MediaFoundationKeyframeDecoder.VtblImfSampleSetSampleTime,
            MediaFoundationKeyframeDecoder.VtblImfSampleSetSampleDuration,
            MediaFoundationKeyframeDecoder.VtblImfSampleConvertToContiguousBuffer,
            MediaFoundationKeyframeDecoder.VtblImfSampleAddBuffer,
        };
        Assert.Equal(new[] { 36, 38, 41, 42 }, sampleSlots);
        Assert.All(sampleSlots, s => Assert.True(s >= 33));

        int[] bufSlots =
        {
            MediaFoundationKeyframeDecoder.VtblImfMediaBufferLock,
            MediaFoundationKeyframeDecoder.VtblImfMediaBufferUnlock,
            MediaFoundationKeyframeDecoder.VtblImfMediaBufferSetCurrentLength,
        };
        Assert.Equal(new[] { 3, 4, 6 }, bufSlots);
    }

    [Theory]
    [InlineData(1080)]
    [InlineData(1088)]
    public void LaneC_High43_TightlyPacked1080pNv12_SucceedsEvenWhenAlignedHeight1088Passed(int requestedAlignedHeight)
    {
        const int w = 1920, h = 1080;
        byte[] surface = new byte[w * h + w * (h / 2)];
        // Fill Y=128, UV=128 (neutral gray)
        Array.Fill(surface, (byte)128);
        byte[] rgb = new byte[w * h * 3];

        bool ok = MediaFoundationKeyframeDecoder.ConvertDecodedSurfaceToRgb24(
            surface, w, h, MfVideoFormatNv12, rgb, rowStrideBytes: w, alignedHeight: requestedAlignedHeight);
        Assert.True(ok);
        // Bottom-right pixel should be near neutral gray (R~G~B)
        int lastOff = (w * h - 1) * 3;
        Assert.InRange(rgb[lastOff], (byte)115, (byte)145);
        Assert.InRange(rgb[lastOff + 1], (byte)115, (byte)145);
        Assert.InRange(rgb[lastOff + 2], (byte)115, (byte)145);
    }

    [Theory]
    [InlineData(1920, 1088)]
    [InlineData(2048, 1088)]
    public void LaneC_High43_Padded1080pNv12_ReadsBottomUvFromAlignedPlaneNotPaddingGap(int yStride, int alignedH)
    {
        const int w = 1920, h = 1080;
        int uvOff = yStride * alignedH;
        byte[] surface = new byte[uvOff + yStride * (h / 2)];
        // Fill Y=128 across active rows; fill padding rows 1080..1087 with sentinel 240 (would cause strong color shift if misread)
        Array.Fill(surface, (byte)128, 0, yStride * h);
        Array.Fill(surface, (byte)240, yStride * h, yStride * (alignedH - h));
        // Real UV plane is neutral 128
        Array.Fill(surface, (byte)128, uvOff, yStride * (h / 2));

        byte[] rgb = new byte[w * h * 3];
        bool ok = MediaFoundationKeyframeDecoder.ConvertDecodedSurfaceToRgb24(
            surface, w, h, MfVideoFormatNv12, rgb, rowStrideBytes: yStride, alignedHeight: alignedH);
        Assert.True(ok);
        int lastRowOff = ((h - 1) * w) * 3;
        Assert.InRange(Math.Abs(rgb[lastRowOff] - rgb[lastRowOff + 1]), 0, 5);
        Assert.InRange(Math.Abs(rgb[lastRowOff + 1] - rgb[lastRowOff + 2]), 0, 5);
    }

    [Theory]
    [InlineData(3, 3, true)]
    [InlineData(5, 3, true)]
    [InlineData(17, 5, true)]
    [InlineData(19, 17, true)]
    [InlineData(3, 3, false)]
    [InlineData(5, 3, false)]
    [InlineData(17, 5, false)]
    [InlineData(19, 17, false)]
    public void LaneC_High43_OddDimensionsNv12AndIyuv_NoIndexOutOfRange(int w, int h, bool isNv12)
    {
        Guid fmt = isNv12 ? MfVideoFormatNv12 : MfVideoFormatIyuv;
        int uvH = (h + 1) >> 1;
        int uvW = (w + 1) >> 1;
        int nv12UvStride = Math.Max(w, uvW * 2);
        int surfaceLen = isNv12
            ? (w * h) + (nv12UvStride * uvH)
            : (w * h) + (uvW * uvH * 2);
        byte[] surface = new byte[surfaceLen];
        Array.Fill(surface, (byte)128);
        byte[] rgb = new byte[w * h * 3];

        bool ok = MediaFoundationKeyframeDecoder.ConvertDecodedSurfaceToRgb24(
            surface, w, h, fmt, rgb, rowStrideBytes: w, alignedHeight: h);
        Assert.True(ok);
    }

    [Theory]
    [InlineData(-12, true)]
    [InlineData(-16, true)]
    [InlineData(int.MinValue, false)]
    [InlineData(-11, false)]
    public void LaneC_High43_NegativeAndMinValueRgb24Stride_HandlesBottomUpAndRejectsOverflow(int stride, bool expectSuccess)
    {
        const int w = 4, h = 2; // packedStride = 12
        int absStride = stride == int.MinValue ? 16 : Math.Abs(stride);
        byte[] surface = new byte[Math.Max(absStride, 16) * h];
        // Row 0 of surface (bottom row in bottom-up) = Red (255,0,0); Row 1 = Blue (0,0,255)
        surface[0] = 255;
        if (absStride * 1 + 2 < surface.Length) surface[absStride + 2] = 255;

        byte[] rgb = new byte[w * h * 3];
        bool ok = MediaFoundationKeyframeDecoder.ConvertDecodedSurfaceToRgb24(
            surface, w, h, MfVideoFormatRgb24, rgb, rowStrideBytes: stride, alignedHeight: h);
        Assert.Equal(expectSuccess, ok);
        if (expectSuccess)
        {
            // Top-down output row 0 must come from surface row 1 (Blue)
            Assert.Equal((byte)0, rgb[0]);
            Assert.Equal((byte)255, rgb[2]);
            // Output row 1 must come from surface row 0 (Red)
            Assert.Equal((byte)255, rgb[w * 3]);
        }
    }

    [Theory]
    [InlineData(0, 16)]
    [InlineData(16, 0)]
    [InlineData(-16, 16)]
    [InlineData(16, -16)]
    [InlineData(100_000, 100_000)]
    [InlineData(int.MaxValue, 2)]
    public void LaneC_High43_InvalidOrOverflowDimensions_ReturnsFalseWithoutThrowing(int w, int h)
    {
        byte[] surface = new byte[64];
        byte[] rgb = new byte[64];
        Assert.False(MediaFoundationKeyframeDecoder.ConvertDecodedSurfaceToRgb24(surface, w, h, MfVideoFormatNv12, rgb));
    }

    [Theory]
    [InlineData(0, false)]
    [InlineData(1, true)]   // H264
    [InlineData(2, true)]   // HEVC
    [InlineData(3, false)]  // VP8 rejected
    [InlineData(4, true)]   // VP9
    [InlineData(5, false)]  // AV1 rejected
    [InlineData(6, false)]
    [InlineData(7, false)]
    [InlineData(8, false)]
    [InlineData(9, false)]
    [InlineData(10, false)]
    [InlineData(11, false)]
    [InlineData(12, false)]
    [InlineData(13, false)]
    [InlineData(14, false)]
    [InlineData(15, false)]
    [InlineData(16, false)]
    [InlineData(17, false)]
    [InlineData(18, false)]
    [InlineData(19, false)]
    [InlineData(20, false)]
    [InlineData(ushort.MaxValue, false)]
    public void LaneC_High42_CodecAllowlist_ExhaustiveRange(ushort tag, bool expectedSupported)
    {
        Assert.Equal(expectedSupported, MediaFoundationKeyframeDecoder.IsDecoderSupported(tag));
        Assert.Equal(expectedSupported, MediaFoundationKeyframeDecoder.TryResolveDecoderClsid(tag, out var clsid));
        if (expectedSupported) Assert.NotEqual(Guid.Empty, clsid);
        else Assert.Equal(Guid.Empty, clsid);
    }

    // =========================================================================
    // LANE D — Calibration Integrity, Sliding Windows, Logits & Ring Capacity
    // =========================================================================

    [Theory]
    [InlineData("exact_lower", true)]
    [InlineData("exact_upper", true)]
    [InlineData("with_filename", true)]
    [InlineData("bit_flip", false)]
    [InlineData("trailing_newline", false)]
    [InlineData("utf8_bom", false)]
    [InlineData("missing_json", false)]
    [InlineData("missing_sha", false)]
    [InlineData("malformed_63", false)]
    [InlineData("malformed_65", false)]
    public void LaneD_Crit08_ValidateCalibrationDigestParity_DetectsEveryTamperAndDrift(string scenario, bool expectedOk)
    {
        var dir = CreateTempDir();
        var jsonPath = Path.Combine(dir, "cal.json");
        var shaPath = Path.Combine(dir, "cal.json.sha256");
        byte[] payload = Encoding.UTF8.GetBytes("{\"tiers\":[1,2,3]}");
        string hex = Convert.ToHexString(SHA256.HashData(payload)).ToLowerInvariant();

        switch (scenario)
        {
            case "exact_lower":
                File.WriteAllBytes(jsonPath, payload);
                File.WriteAllText(shaPath, hex);
                break;
            case "exact_upper":
                File.WriteAllBytes(jsonPath, payload);
                File.WriteAllText(shaPath, hex.ToUpperInvariant());
                break;
            case "with_filename":
                File.WriteAllBytes(jsonPath, payload);
                File.WriteAllText(shaPath, $"{hex}  cal.json\n");
                break;
            case "bit_flip":
                payload[0] ^= 0x01;
                File.WriteAllBytes(jsonPath, payload);
                File.WriteAllText(shaPath, hex);
                break;
            case "trailing_newline":
                File.WriteAllBytes(jsonPath, payload.Concat(new byte[] { (byte)'\n' }).ToArray());
                File.WriteAllText(shaPath, hex);
                break;
            case "utf8_bom":
                File.WriteAllBytes(jsonPath, new byte[] { 0xEF, 0xBB, 0xBF }.Concat(payload).ToArray());
                File.WriteAllText(shaPath, hex);
                break;
            case "missing_json":
                File.WriteAllText(shaPath, hex);
                break;
            case "missing_sha":
                File.WriteAllBytes(jsonPath, payload);
                break;
            case "malformed_63":
                File.WriteAllBytes(jsonPath, payload);
                File.WriteAllText(shaPath, hex[..63]);
                break;
            case "malformed_65":
                File.WriteAllBytes(jsonPath, payload);
                File.WriteAllText(shaPath, hex + "a");
                break;
        }

        bool ok = WorkerMain.ValidateCalibrationDigestParity(jsonPath, shaPath, out _, out _, out _);
        Assert.Equal(expectedOk, ok);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(100)]
    [InlineData(254)]
    [InlineData(255)]
    [InlineData(256)]
    [InlineData(400)]
    [InlineData(800)]
    [InlineData(2000)]
    [InlineData(10000)]
    public void LaneD_Crit09_BuildSlidingWindowRanges_CoversHeadTailAndStaysInBounds(int totalTokens)
    {
        var ranges = aiworker::OnnxTextScorer.BuildSlidingWindowRanges(totalTokens, maxContentTokens: 127, stride: 0, maxWindows: 8);
        if (totalTokens == 0)
        {
            Assert.Empty(ranges);
            return;
        }

        Assert.NotEmpty(ranges);
        Assert.True(ranges.Count <= 8);
        Assert.Equal(0, ranges[0].Start);
        Assert.Equal(totalTokens, ranges[^1].Start + ranges[^1].Length);
        foreach (var (start, len) in ranges)
        {
            Assert.True(start >= 0 && len > 0 && start + len <= totalTokens);
        }
    }

    [Fact]
    public void LaneD_Crit09_ComputeMaxPooledScore_FailsClosedWithNaNOnInvalidInputs()
    {
        Assert.True(float.IsNaN(aiworker::OnnxTextScorer.ComputeMaxPooledScore(ReadOnlySpan<float>.Empty)));
        Assert.True(float.IsNaN(aiworker::OnnxTextScorer.ComputeMaxPooledScore(new[] { float.NaN })));
        Assert.True(float.IsNaN(aiworker::OnnxTextScorer.ComputeMaxPooledScore(new[] { float.PositiveInfinity })));
        Assert.True(float.IsNaN(aiworker::OnnxTextScorer.ComputeMaxPooledScore(new[] { float.NegativeInfinity })));
        Assert.True(float.IsNaN(aiworker::OnnxTextScorer.ComputeMaxPooledScore(new[] { 0.1f, 0.9f, float.NaN })));
        Assert.Equal(0.87f, aiworker::OnnxTextScorer.ComputeMaxPooledScore(new[] { 0.12f, 0.87f, 0.45f }), 3);
    }

    [Theory]
    [InlineData("logits", true)]
    [InlineData("output", true)]
    [InlineData("raw_output", true)]
    [InlineData("", true)]
    [InlineData(null, true)]
    [InlineData("probabilities", false)]
    [InlineData("softmax_out", false)]
    [InlineData("sigmoid_score", false)]
    public void LaneD_High40_ExtractBlockProbability_1ElemAnd2ElemMatrix_AppliesCorrectActivation(
        string? outputName, bool expectLogitActivation)
    {
        var t1 = new DenseTensor<float>(new[] { 0.3f }, new[] { 1 });
        float p1 = aiworker::OnnxTextScorer.ExtractBlockProbability(t1, outputName);
        if (expectLogitActivation)
            Assert.InRange(p1, 0.573f, 0.576f); // sigmoid(0.3) = 0.57444
        else
            Assert.InRange(p1, 0.299f, 0.301f);

        var t2 = new DenseTensor<float>(new[] { 0.2f, 0.8f }, new[] { 1, 2 });
        float p2 = aiworker::OnnxTextScorer.ExtractBlockProbability(t2, outputName);
        if (expectLogitActivation)
            Assert.InRange(p2, 0.644f, 0.647f); // softmax([0.2, 0.8])[1] = 0.64566
        else
            Assert.InRange(p2, 0.799f, 0.801f);
    }

    [Theory]
    [InlineData(-80f, 0f, 1e-6f)]
    [InlineData(80f, 1f, 1e-6f)]
    public void LaneD_High40_ExtractBlockProbability_ExtremeLogits_NumericallyStable(float logit, float expected, float tol)
    {
        var t = new DenseTensor<float>(new[] { logit }, new[] { 1 });
        float p = aiworker::OnnxTextScorer.ExtractBlockProbability(t, "logits");
        Assert.False(float.IsNaN(p));
        Assert.InRange(p, expected - tol, expected + tol);
    }

    [Theory]
    [InlineData(float.NaN)]
    [InlineData(float.PositiveInfinity)]
    [InlineData(float.NegativeInfinity)]
    public void LaneD_High40_ExtractBlockProbability_NonFiniteLogit_ReturnsNaN(float badVal)
    {
        var t = new DenseTensor<float>(new[] { badVal }, new[] { 1 });
        Assert.True(float.IsNaN(aiworker::OnnxTextScorer.ExtractBlockProbability(t, "logits")));
    }

    [Theory]
    [InlineData(0, 16, false)]
    [InlineData(-1, 16, false)]
    [InlineData(16, 16, false)]
    [InlineData(-1, 1, false)]
    [InlineData(1_000_000_000, -1, false)]
    [InlineData(1_000_000_000, 0, false)]
    [InlineData(1_000_000_000, int.MaxValue, false)]
    public void LaneD_High41_HasSufficientRingCapacity_BoundaryRejections(long cap, int slots, bool expected)
    {
        Assert.Equal(expected, WorkerMain.HasSufficientRingCapacity(cap, slots));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(16)]
    [InlineData(64)]
    public void LaneD_High41_HasSufficientRingCapacity_ExactBoundaryMinusOneAndExact(int slots)
    {
        long exact = RingProtocol.TotalBytes(slots);
        Assert.False(WorkerMain.HasSufficientRingCapacity(exact - 1, slots));
        Assert.True(WorkerMain.HasSufficientRingCapacity(exact, slots));
        Assert.True(WorkerMain.HasSufficientRingCapacity(exact + 1, slots));
    }

    [Theory]
    [InlineData("student_4096_v2_int8.onnx", false)]
    [InlineData("STUDENT_4096_V2_INT8.ONNX", false)]
    [InlineData(@"C:\models\nested\student_4096_v2_int8.onnx", false)]
    [InlineData("/opt/models/student_4096_v2_int8.onnx", false)]
    [InlineData("/opt/models/dictabert.onnx", true)]
    [InlineData("dictabert.onnx", true)]
    [InlineData("", false)]
    [InlineData("   ", false)]
    public void LaneD_High39_IsCompatibleOnnxTextScorerCandidate_PathVariantMatrix(string path, bool expected)
    {
        Assert.Equal(expected, WorkerMain.IsCompatibleOnnxTextScorerCandidate(path));
    }
}
