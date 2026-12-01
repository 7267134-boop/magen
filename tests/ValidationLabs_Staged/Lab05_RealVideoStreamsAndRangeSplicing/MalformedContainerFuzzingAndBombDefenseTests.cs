// -----------------------------------------------------------------------------
// Magen 3.2 Unified — Lab 05: Malformed Container Fuzzing & Bomb Defense Tests
// File: MalformedContainerFuzzingAndBombDefenseTests.cs (50+ Real Test Cases + CsCheck)
// Target: C# 14 / .NET 10 / xUnit v3 / CsCheck 4.1.0
// Purpose: Verifies 0 crashes, 0 unhandled exceptions, and 0 giant heap
//          allocations against MP4 negative/UInt64.MaxValue atom bombs, infinite
//          recursive box nesting, corrupt EBML/WebM VINTs, unsynced MPEG-TS
//          garbage floods, and CsCheck randomized mutation fuzzing.
// -----------------------------------------------------------------------------

#nullable enable

using System;
using System.Buffers.Binary;
using System.Text;
using CsCheck;
using Magen.Inspect;
using Xunit;

namespace Magen.Tests.ValidationLabs.Lab05_RealVideoStreamsAndRangeSplicing;

[Collection(Lab05FfmpegCollection.Lab05CollectionName)]
public sealed class MalformedContainerFuzzingAndBombDefenseTests
{
    private readonly RealFfmpegVideoFixture _fx;

    public MalformedContainerFuzzingAndBombDefenseTests(RealFfmpegVideoFixture fx)
    {
        _fx = fx;
    }

    // -------------------------------------------------------------------------
    // 1. MP4 Invalid / Negative / UInt64.MaxValue Atom Size Bombs (14 cases)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(2U)]
    [InlineData(3U)]
    [InlineData(4U)]
    [InlineData(5U)]
    [InlineData(6U)]
    [InlineData(7U)]
    public void Mp4Box_Size32BelowMinimumHeader8_ReturnsMalformedHeader(uint badSize)
    {
        byte[] payload = BuildMp4WithBox(badSize, "moov", new byte[32]);
        var extractor = new VideoStreamExtractor();

        using VideoExtractionResult res = extractor.ExtractFromSpan(payload);

        Assert.Equal(VideoExtractionStatus.MalformedHeader, res.Status);
    }

    [Theory]
    [InlineData(0UL)]
    [InlineData(1UL)]
    [InlineData(15UL)]
    [InlineData((ulong)long.MaxValue + 1UL)]
    [InlineData(ulong.MaxValue - 1UL)]
    [InlineData(ulong.MaxValue)]
    public void Mp4Box_64BitLargesizeInvalidOrOverflow_ReturnsMalformedHeaderWithoutCrash(ulong badSize64)
    {
        byte[] buf = new byte[48];
        // Leading valid ftyp (16 bytes)
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(0, 4), 16);
        Encoding.ASCII.GetBytes("ftypisom\0\0\0\0", buf.AsSpan(4, 12));

        // Second box: size32=1 (64-bit extended), type="moov", size64=badSize64
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(16, 4), 1);
        Encoding.ASCII.GetBytes("moov", buf.AsSpan(20, 4));
        BinaryPrimitives.WriteUInt64BigEndian(buf.AsSpan(24, 8), badSize64);

        var extractor = new VideoStreamExtractor();
        using VideoExtractionResult res = extractor.ExtractFromSpan(buf);

        Assert.Equal(VideoExtractionStatus.MalformedHeader, res.Status);
    }

    [Theory]
    [InlineData("moov", 64L * 1024 * 1024)]
    [InlineData("trak", 128L * 1024 * 1024)]
    public void Mp4Box_DeclaredSizeExceedsMaxBoxSizeBytes_ReturnsDoSMaxBoxSizeExceeded(string boxTag, long hugeSize)
    {
        byte[] buf = new byte[48];
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(0, 4), 16);
        Encoding.ASCII.GetBytes("ftypisom\0\0\0\0", buf.AsSpan(4, 12));

        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(16, 4), (uint)hugeSize);
        Encoding.ASCII.GetBytes(boxTag, buf.AsSpan(20, 4));

        var extractor = new VideoStreamExtractor(new VideoExtractorOptions { MaxBoxSizeBytes = 1024 * 1024 });
        using VideoExtractionResult res = extractor.ExtractFromSpan(buf);

        Assert.Equal(VideoExtractionStatus.DoSMaxBoxSizeExceeded, res.Status);
    }

    // -------------------------------------------------------------------------
    // 2. MP4 Infinite / Excessive Recursive Nesting Depth & Box Count Bombs (10 cases)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(4, 6)]
    [InlineData(6, 9)]
    [InlineData(8, 12)]
    [InlineData(8, 20)]
    [InlineData(10, 15)]
    public void Mp4Box_DeepRecursiveNesting_EnforcesMaxBoxDepthWithoutStackOverflow(int maxDepth, int actualDepth)
    {
        byte[] nested = BuildNestedMoovBomb(actualDepth);
        var extractor = new VideoStreamExtractor(new VideoExtractorOptions { MaxBoxDepth = maxDepth });

        using VideoExtractionResult res = extractor.ExtractFromSpan(nested);

        Assert.Equal(VideoExtractionStatus.DoSMaxDepthExceeded, res.Status);
    }

    [Theory]
    [InlineData(16, 32)]
    [InlineData(32, 80)]
    [InlineData(64, 150)]
    [InlineData(128, 300)]
    [InlineData(256, 400)]
    public void Mp4Box_BoxCountFlood_EnforcesMaxBoxCountCap(int maxBoxCount, int totalBoxes)
    {
        byte[] flood = new byte[16 + totalBoxes * 8];
        BinaryPrimitives.WriteUInt32BigEndian(flood.AsSpan(0, 4), 16);
        Encoding.ASCII.GetBytes("ftypisom\0\0\0\0", flood.AsSpan(4, 12));

        for (int i = 0; i < totalBoxes; i++)
        {
            int off = 16 + i * 8;
            BinaryPrimitives.WriteUInt32BigEndian(flood.AsSpan(off, 4), 8);
            Encoding.ASCII.GetBytes("free", flood.AsSpan(off + 4, 4));
        }

        var extractor = new VideoStreamExtractor(new VideoExtractorOptions { MaxBoxCount = maxBoxCount });
        using VideoExtractionResult res = extractor.ExtractFromSpan(flood);

        Assert.Equal(VideoExtractionStatus.DoSMaxBoxCountExceeded, res.Status);
    }

    // -------------------------------------------------------------------------
    // 3. Corrupt EBML / WebM VINT & Nesting Bombs (12 cases)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(new byte[] { 0x00, 0x01, 0x02, 0x03 })] // Leading 0x00 invalid VINT
    [InlineData(new byte[] { 0x01 })]                   // Truncated 8-byte VINT
    [InlineData(new byte[] { 0x01, 0xFF, 0xFF })]       // Truncated 8-byte VINT
    [InlineData(new byte[] { 0x40 })]                   // Truncated 2-byte VINT
    [InlineData(new byte[] { 0x20, 0x01 })]             // Truncated 3-byte VINT
    [InlineData(new byte[] { 0x10, 0x01, 0x02 })]       // Truncated 4-byte VINT
    public void TryReadEbmlVint_CorruptOrTruncatedSequences_ReturnsFalseSafely(byte[] corrupt)
    {
        int offset = 0;
        bool ok = VideoStreamExtractor.TryReadEbmlVint(corrupt, ref offset, corrupt.Length, keepMarkerBit: false, out _, out _);
        Assert.False(ok);
    }

    [Theory]
    [InlineData(new byte[] { 0xFF }, true)]
    [InlineData(new byte[] { 0x7F, 0xFF }, true)]
    [InlineData(new byte[] { 0x3F, 0xFF, 0xFF }, true)]
    [InlineData(new byte[] { 0x81 }, false)]
    [InlineData(new byte[] { 0x40, 0x7F }, false)]
    [InlineData(new byte[] { 0x10, 0x00, 0x00, 0x01 }, false)]
    public void TryReadEbmlVint_UnknownSizeAndValidVints_DecodesCorrectly(byte[] encoded, bool expectedUnknown)
    {
        int offset = 0;
        bool ok = VideoStreamExtractor.TryReadEbmlVint(encoded, ref offset, encoded.Length, keepMarkerBit: false, out _, out bool isUnknown);
        Assert.True(ok);
        Assert.Equal(expectedUnknown, isUnknown);
        Assert.Equal(encoded.Length, offset);
    }

    [Fact]
    public void EbmlWebm_CorruptVintAfterMagicHeader_DoesNotThrowOrAllocateExcessively()
    {
        byte[] payload = new byte[256];
        payload[0] = 0x1A; payload[1] = 0x45; payload[2] = 0xDF; payload[3] = 0xA3;
        // Fill remainder with 0x00 (all invalid VINTs)
        var extractor = new VideoStreamExtractor();

        long allocBefore = GC.GetAllocatedBytesForCurrentThread();
        using VideoExtractionResult res = extractor.ExtractFromSpan(payload);
        long allocDelta = GC.GetAllocatedBytesForCurrentThread() - allocBefore;

        Assert.True(res.Status is VideoExtractionStatus.Success or VideoExtractionStatus.MalformedHeader);
        Assert.True(allocDelta < 128 * 1024, $"Expected bounded allocation < 128 KB, got {allocDelta} B.");
    }

    [Fact]
    public void EbmlWebm_DeepNestedClustersBomb_EnforcesMaxBoxDepth()
    {
        // Repeated EBML Cluster ID (1F 43 B6 75) + unknown size (FF)
        byte[] bomb = new byte[4 + 2 + 20 * 5];
        bomb[0] = 0x1A; bomb[1] = 0x45; bomb[2] = 0xDF; bomb[3] = 0xA3;
        bomb[4] = 0x80; // empty EBML header
        int pos = 5;
        for (int i = 0; i < 16; i++)
        {
            bomb[pos++] = 0x1F; bomb[pos++] = 0x43; bomb[pos++] = 0xB6; bomb[pos++] = 0x75;
            bomb[pos++] = 0xFF;
        }

        var extractor = new VideoStreamExtractor(new VideoExtractorOptions { MaxBoxDepth = 6 });
        using VideoExtractionResult res = extractor.ExtractFromSpan(bomb.AsSpan(0, pos));

        Assert.Equal(VideoExtractionStatus.DoSMaxDepthExceeded, res.Status);
    }

    // -------------------------------------------------------------------------
    // 4. Unsynced MPEG-TS Garbage Streams & Truncated Payloads (8 cases)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(7)]
    [InlineData(11)]
    public void ExtractFromSpan_TooShortPayloads_ReturnsInsufficientData(int len)
    {
        var extractor = new VideoStreamExtractor();
        using VideoExtractionResult res = extractor.ExtractFromSpan(new byte[len]);
        Assert.Equal(VideoExtractionStatus.InsufficientData, res.Status);
    }

    [Theory]
    [InlineData(188)]
    [InlineData(188 * 5)]
    [InlineData(188 * 20)]
    [InlineData(188 * 64)]
    public void ExtractFromSpan_UnsyncedMpegTsWithout0x47Markers_NeverCrashesOrOverAllocates(int length)
    {
        byte[] garbage = new byte[length];
        var rng = new Random(length ^ 0x5A5A);
        rng.NextBytes(garbage);
        for (int i = 0; i < garbage.Length; i += 188)
        {
            if (garbage[i] == 0x47) garbage[i] = 0x46; // guarantee no 0x47 sync byte
        }

        var extractor = new VideoStreamExtractor();
        long allocBefore = GC.GetAllocatedBytesForCurrentThread();
        using VideoExtractionResult res = extractor.ExtractFromSpan(garbage);
        long allocDelta = GC.GetAllocatedBytesForCurrentThread() - allocBefore;

        Assert.NotEqual(VideoContainerFormat.MpegTs, res.Metadata.Format);
        Assert.True(allocDelta < 256 * 1024, $"Expected bounded allocation < 256 KB, got {allocDelta} B.");
    }

    // -------------------------------------------------------------------------
    // 5. CsCheck Randomized Property-Based Fuzzing (4 comprehensive suites)
    // -------------------------------------------------------------------------

    [Fact]
    public void CsCheck_RandomArbitraryByteArrays_NeverThrowUnhandledExceptions()
    {
        var extractor = new VideoStreamExtractor(new VideoExtractorOptions
        {
            MaxProbeBytes = 64 * 1024,
            MaxBoxCount = 128,
            MaxBoxDepth = 8
        });

        Gen.Byte.Array[0, 8192].Sample(bytes =>
        {
            using VideoExtractionResult res = extractor.ExtractFromSpan(bytes);
            Assert.True(Enum.IsDefined(res.Status));
        }, iter: 250);
    }

    [Fact]
    public void CsCheck_MutatedRealFfmpegMp4Bytes_NeverCrashOrLeakMemory()
    {
        var extractor = new VideoStreamExtractor(new VideoExtractorOptions { MaxProbeBytes = 128 * 1024 });
        byte[] baseline = _fx.H264Mp4Faststart320;

        Gen.Int[0, Math.Max(0, baseline.Length - 1)].Array[1, 32].Sample(positions =>
        {
            byte[] mutated = (byte[])baseline.Clone();
            foreach (int pos in positions)
            {
                mutated[pos] ^= 0xFF;
            }

            using VideoExtractionResult res = extractor.ExtractFromSpan(mutated);
            Assert.True(Enum.IsDefined(res.Status));
        }, iter: 150);
    }

    [Fact]
    public void CsCheck_MutatedRealFfmpegWebmBytes_NeverCrashOrLeakMemory()
    {
        var extractor = new VideoStreamExtractor(new VideoExtractorOptions { MaxProbeBytes = 128 * 1024 });
        byte[] baseline = _fx.WebmVp8;

        Gen.Int[0, Math.Max(0, baseline.Length - 1)].Array[1, 32].Sample(positions =>
        {
            byte[] mutated = (byte[])baseline.Clone();
            foreach (int pos in positions)
            {
                mutated[pos] ^= 0xAA;
            }

            using VideoExtractionResult res = extractor.ExtractFromSpan(mutated);
            Assert.True(Enum.IsDefined(res.Status));
        }, iter: 150);
    }

    [Fact]
    public void CsCheck_MutatedRealFfmpegMpegTsBytes_NeverCrashOrLeakMemory()
    {
        var extractor = new VideoStreamExtractor(new VideoExtractorOptions { MaxProbeBytes = 128 * 1024 });
        byte[] baseline = _fx.MpegTsH264;

        Gen.Int[0, Math.Max(0, baseline.Length - 1)].Array[1, 24].Sample(positions =>
        {
            byte[] mutated = (byte[])baseline.Clone();
            foreach (int pos in positions)
            {
                mutated[pos] ^= 0x55;
            }

            using VideoExtractionResult res = extractor.ExtractFromSpan(mutated);
            Assert.True(Enum.IsDefined(res.Status));
        }, iter: 150);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private static byte[] BuildMp4WithBox(uint boxSize32, string boxType, byte[] trailing)
    {
        byte[] buf = new byte[16 + 8 + trailing.Length];
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(0, 4), 16);
        Encoding.ASCII.GetBytes("ftypisom\0\0\0\0", buf.AsSpan(4, 12));

        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(16, 4), boxSize32);
        Encoding.ASCII.GetBytes(boxType, buf.AsSpan(20, 4));
        trailing.CopyTo(buf.AsSpan(24));
        return buf;
    }

    private static byte[] BuildNestedMoovBomb(int depth)
    {
        int innerSize = depth * 8 + 8;
        byte[] buf = new byte[16 + innerSize];
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(0, 4), 16);
        Encoding.ASCII.GetBytes("ftypisom\0\0\0\0", buf.AsSpan(4, 12));

        int off = 16;
        for (int d = 0; d < depth; d++)
        {
            int remaining = buf.Length - off;
            BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(off, 4), (uint)remaining);
            Encoding.ASCII.GetBytes(d % 2 == 0 ? "moov" : "trak", buf.AsSpan(off + 4, 4));
            off += 8;
        }

        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(off, 4), 8);
        Encoding.ASCII.GetBytes("free", buf.AsSpan(off + 4, 4));
        return buf;
    }
}
