using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave07;

/// <summary>
/// Wave 07 Agent A (SCR-20261222-07): VideoStreamExtractor Fail-Closed (CRIT-16),
/// H.264/HEVC NALU classification &amp; AVCC/HVCC framing (HIGH-70), and
/// VideoResourceSessionCache concurrency &amp; intensity monotonicity (HIGH-71).
/// </summary>
public sealed class Wave07_AgentA_VideoExtractorNaluAndCacheTests
{
    private sealed class CountingScannerSink : IFastVideoFrameScannerSink
    {
        public int Invocations;
        public VideoScanDecision ReturnDecision = VideoScanDecision.Allow;

        public ValueTask<VideoScanDecision> ScanRgb64FrameAsync(
            ReadOnlyMemory<byte> rgb64Frame,
            ReadOnlyMemory<byte> keyframeMetadata,
            VideoFrameDescriptor descriptor,
            VideoStreamMetadata streamMetadata,
            CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref Invocations);
            return ValueTask.FromResult(ReturnDecision);
        }
    }

    private static byte[] BuildMp4Box(string type, ReadOnlySpan<byte> payload)
    {
        byte[] box = new byte[8 + payload.Length];
        BinaryPrimitives.WriteUInt32BigEndian(box.AsSpan(0, 4), (uint)box.Length);
        box[4] = (byte)type[0];
        box[5] = (byte)type[1];
        box[6] = (byte)type[2];
        box[7] = (byte)type[3];
        payload.CopyTo(box.AsSpan(8));
        return box;
    }

    private static byte[] Concat(params byte[][] parts)
    {
        int len = parts.Sum(p => p.Length);
        byte[] dst = new byte[len];
        int off = 0;
        foreach (var p in parts)
        {
            p.CopyTo(dst.AsSpan(off));
            off += p.Length;
        }
        return dst;
    }

    private static byte[] BuildAvccNalu(params byte[] naluBytes)
    {
        byte[] buf = new byte[4 + naluBytes.Length];
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(0, 4), (uint)naluBytes.Length);
        naluBytes.CopyTo(buf.AsSpan(4));
        return buf;
    }

    private static byte[] BuildMinimalMp4WithMdat(byte[] mdatPayload, string? brand = "isom")
    {
        byte[] ftypPayload = new byte[12];
        ftypPayload[0] = (byte)brand![0];
        ftypPayload[1] = (byte)brand[1];
        ftypPayload[2] = (byte)brand[2];
        ftypPayload[3] = (byte)brand[3];
        var ftyp = BuildMp4Box("ftyp", ftypPayload);
        var mdat = BuildMp4Box("mdat", mdatPayload);
        return Concat(ftyp, mdat);
    }

    private static byte[] BuildMinimalAvcCExtradata(byte lengthSizeMinusOne = 3)
    {
        // ISO/IEC 14496-15 AVCDecoderConfigurationRecord
        return new byte[]
        {
            0x01, 0x64, 0x00, 0x1F,
            (byte)(0xFC | (lengthSizeMinusOne & 0x03)),
            0xE1, 0x00, 0x04, 0x67, 0x64, 0x00, 0x1F,
            0x01, 0x00, 0x02, 0x68, 0xEE
        };
    }

    private static byte[] BuildMinimalHvcCExtradata(byte lengthSizeMinusOne = 3)
    {
        // ISO/IEC 14496-15 HEVCDecoderConfigurationRecord (23 bytes min)
        byte[] h = new byte[23];
        h[0] = 0x01;
        h[21] = (byte)(0xFC | (lengthSizeMinusOne & 0x03));
        h[22] = 0x00;
        return h;
    }

    private static byte[] BuildMpegTsWithVideoPes(byte[] esPayload, ushort pid = 0x0100)
    {
        // Two consecutive 188-byte TS packets (376 bytes) with 0x47 sync bytes at 0 and 188
        // so DetectContainerFormat recognizes MPEG-TS: packet 0 carries PUSI=1 + PES + ES, packet 1 is null PID 0x1FFF.
        byte[] pkt = new byte[376];
        Array.Fill(pkt, (byte)0xFF);
        pkt[0] = 0x47; // sync packet 0
        pkt[188] = 0x47; // sync packet 1
        pkt[189] = 0x1F; // null PID 0x1FFF
        pkt[190] = 0xFF;
        pkt[191] = 0x10;
        pkt[1] = (byte)(0x40 | ((pid >> 8) & 0x1F)); // PUSI=1
        pkt[2] = (byte)(pid & 0xFF);
        pkt[3] = 0x10; // payload only, cc=0

        // Minimal PES header (9 bytes)
        int o = 4;
        pkt[o++] = 0x00; pkt[o++] = 0x00; pkt[o++] = 0x01; pkt[o++] = 0xE0;
        pkt[o++] = 0x00; pkt[o++] = 0x00; // unbounded video PES
        pkt[o++] = 0x80; pkt[o++] = 0x00; pkt[o++] = 0x00;
        esPayload.AsSpan(0, Math.Min(esPayload.Length, 188 - o)).CopyTo(pkt.AsSpan(o));
        return pkt;
    }

    // =========================================================================
    // GROUP 1: CRIT-16 — Zero-Fail-Open on ExtractAndScanAsync & ScanStreamAsync
    // =========================================================================

    [Theory]
    [InlineData(false, VideoScanDecision.Skipped)]
    [InlineData(true, VideoScanDecision.Block)]
    public async Task W07A_001_ExtractAndScanAsync_CompressedMp4Idr_NeverReturnsAllowWhenZeroScanned(
        bool failClosed, VideoScanDecision expected)
    {
        byte[] mdat = Concat(
            BuildAvccNalu(0x67, 0x64, 0x00, 0x1F, 0xAC, 0xD9),
            BuildAvccNalu(0x68, 0xEE, 0x3C, 0x80),
            BuildAvccNalu(0x65, 0x88, 0x84, 0x21, 0xA0, 0x01, 0x02, 0x03));
        byte[] mp4 = BuildMinimalMp4WithMdat(mdat);

        var extractor = new VideoStreamExtractor();
        var sink = new CountingScannerSink();
        using var ms = new MemoryStream(mp4);

        var report = await extractor.ExtractAndScanAsync(ms, sink, failClosedWhenUnscanned: failClosed, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(expected, report.Decision);
        Assert.NotEqual(VideoScanDecision.Allow, report.Decision);
        Assert.Equal(0, report.FramesScanned);
        Assert.Equal(0, sink.Invocations);
        Assert.NotNull(report.Reason);
    }

    [Fact]
    public async Task W07A_002_ExtractAndScanAsync_Default3ArgOverload_CompressedMp4_NeverReturnsAllow()
    {
        byte[] mdat = BuildAvccNalu(0x65, 0x88, 0x84, 0x21, 0x11, 0x22, 0x33, 0x44);
        byte[] mp4 = BuildMinimalMp4WithMdat(mdat);

        var extractor = new VideoStreamExtractor();
        var sink = new CountingScannerSink();
        using var ms = new MemoryStream(mp4);

        var report = await extractor.ExtractAndScanAsync(ms, sink, TestContext.Current.CancellationToken);

        Assert.Equal(VideoScanDecision.Skipped, report.Decision);
        Assert.NotEqual(VideoScanDecision.Allow, report.Decision);
        Assert.Equal(0, report.FramesScanned);
    }

    [Theory]
    [InlineData(10.0, VideoScanDecision.Skipped)]
    [InlineData(25.0, VideoScanDecision.Skipped)]
    [InlineData(50.0, VideoScanDecision.Skipped)]
    [InlineData(85.0, VideoScanDecision.Block)]
    [InlineData(95.0, VideoScanDecision.Block)]
    [InlineData(100.0, VideoScanDecision.Block)]
    public async Task W07A_003_BridgeScanStreamAsync_IntensityMatrix_MatchesScanBufferedSpanFailClosed(
        double intensity, VideoScanDecision expected)
    {
        byte[] mdat = Concat(
            BuildAvccNalu(0x67, 0x64, 0x00, 0x1F),
            BuildAvccNalu(0x65, 0x88, 0x84, 0x21, 0xAA, 0xBB, 0xCC, 0xDD));
        byte[] mp4 = BuildMinimalMp4WithMdat(mdat);

        using var bridge = new MagenInspectV3Bridge(new VideoStreamExtractor(), new FastVideoFrameScanner(), HalachicModestyPolicyBinder.Default, initialIntensity: intensity);
        using var ms = new MemoryStream(mp4);

        var streamReport = await bridge.ScanStreamAsync(ms, TestContext.Current.CancellationToken);
        var spanReport = bridge.ScanBufferedSpan(mp4, intensity, TestContext.Current.CancellationToken);

        Assert.Equal(expected, streamReport.Decision);
        Assert.Equal(spanReport.Decision, streamReport.Decision);
        Assert.NotEqual(VideoScanDecision.Allow, streamReport.Decision);
    }

    [Theory]
    [InlineData(10.0, VideoScanDecision.Skipped)]
    [InlineData(50.0, VideoScanDecision.Skipped)]
    [InlineData(85.0, VideoScanDecision.Block)]
    [InlineData(100.0, VideoScanDecision.Block)]
    public async Task W07A_004_BridgeScanStreamAsync_ExplicitIntensityOverload_AppliesFailClosed(
        double intensity, VideoScanDecision expected)
    {
        byte[] mdat = BuildAvccNalu(0x65, 0x88, 0x84, 0x21, 0x01, 0x02, 0x03, 0x04);
        byte[] mp4 = BuildMinimalMp4WithMdat(mdat);

        using var bridge = new MagenInspectV3Bridge(new VideoStreamExtractor(), new FastVideoFrameScanner(), HalachicModestyPolicyBinder.Default, initialIntensity: 10.0);
        using var ms = new MemoryStream(mp4);

        var report = await bridge.ScanStreamAsync(ms, intensity, TestContext.Current.CancellationToken);

        Assert.Equal(expected, report.Decision);
        Assert.NotEqual(VideoScanDecision.Allow, report.Decision);
    }

    [Theory]
    [InlineData(false, VideoScanDecision.Skipped)]
    [InlineData(true, VideoScanDecision.Block)]
    public async Task W07A_005_ExtractAndScanAsync_MpegTsStream_NeverReturnsAllow(
        bool failClosed, VideoScanDecision expected)
    {
        byte[] es = new byte[] { 0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x1F, 0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21 };
        byte[] ts = BuildMpegTsWithVideoPes(es);

        var extractor = new VideoStreamExtractor();
        var sink = new CountingScannerSink();
        using var ms = new MemoryStream(ts);

        var report = await extractor.ExtractAndScanAsync(ms, sink, failClosedWhenUnscanned: failClosed, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(expected, report.Decision);
        Assert.NotEqual(VideoScanDecision.Allow, report.Decision);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(4)]
    [InlineData(11)]
    public async Task W07A_006_ExtractAndScanAsync_EmptyOrTinyStream_ReturnsSkippedNotAllow(int len)
    {
        var extractor = new VideoStreamExtractor();
        var sink = new CountingScannerSink();
        using var ms = new MemoryStream(new byte[len]);

        var report = await extractor.ExtractAndScanAsync(ms, sink, failClosedWhenUnscanned: true, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(VideoScanDecision.Skipped, report.Decision);
        Assert.Equal(0, report.FramesScanned);
    }

    [Fact]
    public async Task W07A_007_ExtractAndScanAsync_HlsPlaylist_NeverReturnsAllow()
    {
        byte[] hls = System.Text.Encoding.UTF8.GetBytes("#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:6\n#EXTINF:6.0,\nseg0.ts\n");
        using var bridge = new MagenInspectV3Bridge(new VideoStreamExtractor(), new FastVideoFrameScanner(), HalachicModestyPolicyBinder.Default, initialIntensity: 90.0);
        using var ms = new MemoryStream(hls);

        var report = await bridge.ScanStreamAsync(ms, TestContext.Current.CancellationToken);

        Assert.NotEqual(VideoScanDecision.Allow, report.Decision);
        Assert.Equal(0, report.FramesScanned);
    }

    // =========================================================================
    // GROUP 2: HIGH-70 — H.264 0x41 vs HEVC VPS/SPS/PPS & AVCC/HVCC Framing
    // =========================================================================

    [Theory]
    [InlineData(0x41, 0x9A, false)] // H.264 P-slice (b0 LSB=1, b1>>3 != 0) -> MUST NOT match HEVC VPS
    [InlineData(0x41, 0x01, false)] // H.264 P-slice with b1=0x01 (b0 LSB=1 -> nuh_layer_id != 0)
    [InlineData(0x40, 0x00, false)] // HEVC VPS with temporal_id_plus1 == 0 (invalid per ISO 23008-2)
    [InlineData(0x40, 0x08, false)] // HEVC VPS with non-zero layer_id high bits
    [InlineData(0x40, 0xFF, false)] // Garbage second byte
    [InlineData(0xC0, 0x01, false)] // forbidden_zero_bit == 1 (invalid)
    [InlineData(0x40, 0x01, true)]  // Genuine HEVC VPS (type 32, layer=0, tid=1)
    [InlineData(0x42, 0x01, true)]  // Genuine HEVC SPS (type 33, layer=0, tid=1)
    [InlineData(0x44, 0x01, true)]  // Genuine HEVC PPS (type 34, layer=0, tid=1)
    [InlineData(0x40, 0x07, true)]  // Genuine HEVC VPS (max valid tid=7)
    [InlineData(0x42, 0x03, true)]  // Genuine HEVC SPS (tid=3)
    [InlineData(0x44, 0x02, true)]  // Genuine HEVC PPS (tid=2)
    [InlineData(0x26, 0x01, false)] // H.264 SEI (type 6, hevcType 19) -> not param set
    [InlineData(0x28, 0x01, false)] // H.264 PPS (type 8, hevcType 20) -> not param set
    [InlineData(0x67, 0x64, false)] // H.264 SPS -> hevcType 51
    [InlineData(0x65, 0x88, false)] // H.264 IDR -> hevcType 50
    public void W07A_008_IsLikelyHevcParamSetHeader_ExactClassificationMatrix(byte b0, byte b1, bool expected)
    {
        ReadOnlySpan<byte> buf = stackalloc byte[] { b0, b1 };
        Assert.Equal(expected, VideoStreamExtractor.IsLikelyHevcParamSetHeader(buf, 0));
    }

    [Fact]
    public void W07A_009_IsLikelyHevcParamSetHeader_TruncatedOneByteBuffer_ReturnsFalse()
    {
        ReadOnlySpan<byte> buf = stackalloc byte[] { 0x40 };
        Assert.False(VideoStreamExtractor.IsLikelyHevcParamSetHeader(buf, 0));
        Assert.False(VideoStreamExtractor.IsLikelyHevcParamSetHeader(buf, 1));
    }

    [Fact]
    public void W07A_010_ExtractMp4Mdat_H264PSlice0x41BeforeIdr_NotMisclassifiedAsHevc()
    {
        byte[] mdat = Concat(
            BuildAvccNalu(0x41, 0x9A, 0x22, 0x33, 0x44, 0x55), // H.264 P-slice
            BuildAvccNalu(0x65, 0x88, 0x84, 0x21, 0xAA, 0xBB)); // H.264 IDR (no inline SPS/PPS)
        byte[] mp4 = BuildMinimalMp4WithMdat(mdat);

        var extractor = new VideoStreamExtractor();
        using var res = extractor.ExtractFromSpan(mp4, TestContext.Current.CancellationToken);

        Assert.Single(res.Frames);
        Assert.StartsWith("mp4:mdat:avc-idr", res.Frames[0].Descriptor.SourceTag);
        // HIGH-70: 4-byte AVCC length prefix MUST be preserved even without inline SPS/PPS!
        var payload = res.Frames[0].KeyframeMetadataMemory.Span;
        Assert.True(payload.Length >= 10);
        uint lenPrefix = BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(0, 4));
        Assert.Equal(6u, lenPrefix);
        Assert.Equal((byte)0x65, payload[4]);
    }

    [Fact]
    public void W07A_011_ExtractMp4Mdat_H264WithInlineSpsPpsAndIdr_PreservesAvcc4BytePrefix()
    {
        byte[] mdat = Concat(
            BuildAvccNalu(0x67, 0x64, 0x00, 0x1F),
            BuildAvccNalu(0x68, 0xEE, 0x3C, 0x80),
            BuildAvccNalu(0x65, 0x88, 0x84, 0x21, 0xDE, 0xAD));
        byte[] mp4 = BuildMinimalMp4WithMdat(mdat);

        var extractor = new VideoStreamExtractor();
        using var res = extractor.ExtractFromSpan(mp4, TestContext.Current.CancellationToken);

        Assert.Single(res.Frames);
        var payload = res.Frames[0].KeyframeMetadataMemory.Span;
        Assert.Equal(4u, BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(0, 4)));
        Assert.Equal((byte)0x67, payload[4]);
    }

    [Fact]
    public void W07A_012_ExtractMp4Mdat_GenuineHevcVpsSpsPpsIdr_ClassifiedAsHevcWithPrefix()
    {
        byte[] mdat = Concat(
            BuildAvccNalu(0x40, 0x01, 0x0C, 0x01, 0xFF), // HEVC VPS
            BuildAvccNalu(0x42, 0x01, 0x01, 0x01, 0x60), // HEVC SPS
            BuildAvccNalu(0x44, 0x01, 0xC1, 0x73, 0xD1), // HEVC PPS
            BuildAvccNalu(0x26, 0x01, 0xAF, 0x11, 0x22)); // HEVC IDR_W_RADL (type 19)
        byte[] mp4 = BuildMinimalMp4WithMdat(mdat);

        var extractor = new VideoStreamExtractor();
        using var res = extractor.ExtractFromSpan(mp4, TestContext.Current.CancellationToken);

        Assert.Single(res.Frames);
        Assert.StartsWith("mp4:mdat:hevc-idr", res.Frames[0].Descriptor.SourceTag);
        var payload = res.Frames[0].KeyframeMetadataMemory.Span;
        Assert.Equal(5u, BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(0, 4)));
        Assert.Equal((byte)0x40, payload[4]);
    }

    [Fact]
    public void W07A_013_MpegTs_H264PSlice0x419ABeforeIdr_NotMisclassifiedAsHevc()
    {
        byte[] es = new byte[]
        {
            0x00, 0x00, 0x00, 0x01, 0x41, 0x9A, 0x11, 0x22, // H.264 P-slice (0x41 0x9A!)
            0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21  // H.264 IDR
        };
        byte[] ts = BuildMpegTsWithVideoPes(es);

        var extractor = new VideoStreamExtractor();
        using var res = extractor.ExtractFromSpan(ts, TestContext.Current.CancellationToken);

        Assert.Equal("avc1", res.Metadata.VideoCodec);
        Assert.Equal(1, res.Metadata.SyncSampleCount);
    }

    [Fact]
    public void W07A_014_MpegTs_GenuineHevcVpsAndIdr_ClassifiedAsHvc1()
    {
        byte[] es = new byte[]
        {
            0x00, 0x00, 0x00, 0x01, 0x40, 0x01, 0x0C, 0x01, // HEVC VPS
            0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0xAF, 0x55  // HEVC IDR_W_RADL
        };
        byte[] ts = BuildMpegTsWithVideoPes(es);

        var extractor = new VideoStreamExtractor();
        using var res = extractor.ExtractFromSpan(ts, TestContext.Current.CancellationToken);

        Assert.Equal("hvc1", res.Metadata.VideoCodec);
        Assert.Equal(1, res.Metadata.SyncSampleCount);
    }

    [Theory]
    [InlineData(256)] // 0x00000100 — contains Annex-B 00 00 01 inside length prefix!
    [InlineData(261)] // 0x00000105 — contains 00 00 01 05 (looks like Annex-B IDR!)
    [InlineData(263)] // 0x00000107 — contains 00 00 01 07 (looks like Annex-B SPS!)
    [InlineData(300)] // 0x0000012C
    [InlineData(511)] // 0x000001FF
    public void W07A_015_TryExtractCompressedKeyframePacket_AvccLength0x000001xx_DoesNotFalseMatchAnnexB(int fillerNaluLen)
    {
        // First NALU is a non-keyframe H.264 P-slice (0x41) whose 4-byte length is 0x000001xx,
        // followed by a real H.264 IDR (0x65).
        byte[] pSliceBody = new byte[fillerNaluLen];
        pSliceBody[0] = 0x41;
        pSliceBody[1] = 0x9A;
        for (int i = 2; i < pSliceBody.Length; i++) pSliceBody[i] = 0x55;

        byte[] idrBody = new byte[] { 0x65, 0x88, 0x84, 0x21, 0x99, 0x88, 0x77, 0x66 };
        byte[] avccStream = Concat(BuildAvccNalu(pSliceBody), BuildAvccNalu(idrBody));
        byte[] avcC = BuildMinimalAvcCExtradata(lengthSizeMinusOne: 3);

        bool ok = VideoStreamExtractor.TryExtractCompressedKeyframePacket(
            avccStream, avcC, codecTag: 1, out byte[]? packet, out ushort extraLen);

        Assert.True(ok);
        Assert.NotNull(packet);
        Assert.Equal(avcC.Length, extraLen);
        // Packet payload MUST start at the IDR's 4-byte length prefix (0x00000008 followed by 0x65),
        // NOT inside the P-slice's 0x000001xx length field!
        ReadOnlySpan<byte> payload = packet.AsSpan(extraLen);
        Assert.Equal(8u, BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(0, 4)));
        Assert.Equal((byte)0x65, payload[4]);
    }

    [Theory]
    [InlineData(1)] // 2-byte AVCC lengths (lengthSizeMinusOne = 1)
    [InlineData(3)] // 4-byte AVCC lengths (lengthSizeMinusOne = 3)
    public void W07A_016_TryExtractCompressedKeyframePacket_RespectsAvcCNaluLengthSize(byte lengthSizeMinusOne)
    {
        int lenSize = lengthSizeMinusOne + 1;
        byte[] seiBody = new byte[] { 0x06, 0x05, 0x01, 0xAA };
        byte[] idrBody = new byte[] { 0x65, 0x88, 0x84, 0x21, 0xBB };
        byte[] stream = new byte[lenSize + seiBody.Length + lenSize + idrBody.Length];
        if (lenSize == 2)
        {
            BinaryPrimitives.WriteUInt16BigEndian(stream.AsSpan(0, 2), (ushort)seiBody.Length);
            seiBody.CopyTo(stream.AsSpan(2));
            BinaryPrimitives.WriteUInt16BigEndian(stream.AsSpan(2 + seiBody.Length, 2), (ushort)idrBody.Length);
            idrBody.CopyTo(stream.AsSpan(4 + seiBody.Length));
        }
        else
        {
            BinaryPrimitives.WriteUInt32BigEndian(stream.AsSpan(0, 4), (uint)seiBody.Length);
            seiBody.CopyTo(stream.AsSpan(4));
            BinaryPrimitives.WriteUInt32BigEndian(stream.AsSpan(4 + seiBody.Length, 4), (uint)idrBody.Length);
            idrBody.CopyTo(stream.AsSpan(8 + seiBody.Length));
        }

        byte[] avcC = BuildMinimalAvcCExtradata(lengthSizeMinusOne);
        bool ok = VideoStreamExtractor.TryExtractCompressedKeyframePacket(stream, avcC, codecTag: 1, out byte[]? packet, out ushort extraLen);

        Assert.True(ok);
        Assert.NotNull(packet);
        Assert.Equal((byte)0x65, packet![extraLen + lenSize]);
    }

    [Fact]
    public void W07A_017_TryExtractCompressedKeyframePacket_AnnexB_H264PSlice0x41BeforeIdr_SkipsToIdr()
    {
        byte[] annexB = new byte[]
        {
            0x00, 0x00, 0x00, 0x01, 0x41, 0x9A, 0x10, 0x20, // H.264 P-slice (0x41!)
            0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21, 0x30  // 3-byte Annex-B H.264 IDR
        };

        bool ok = VideoStreamExtractor.TryExtractCompressedKeyframePacket(annexB, ReadOnlySpan<byte>.Empty, codecTag: 0, out byte[]? packet, out ushort extraLen);

        Assert.True(ok);
        Assert.NotNull(packet);
        Assert.Equal(0, extraLen);
        Assert.Equal(new byte[] { 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21, 0x30 }, packet);
    }

    [Fact]
    public void W07A_018_TryExtractCompressedKeyframePacket_HvccLengthPrefixed_FindsVps()
    {
        byte[] audBody = new byte[] { 0x46, 0x01, 0x50 }; // HEVC AUD (type 35)
        byte[] vpsBody = new byte[] { 0x40, 0x01, 0x0C, 0x01, 0xFF };
        byte[] hvccStream = Concat(BuildAvccNalu(audBody), BuildAvccNalu(vpsBody));
        byte[] hvcC = BuildMinimalHvcCExtradata(lengthSizeMinusOne: 3);

        bool ok = VideoStreamExtractor.TryExtractCompressedKeyframePacket(hvccStream, hvcC, codecTag: 2, out byte[]? packet, out ushort extraLen);

        Assert.True(ok);
        Assert.NotNull(packet);
        Assert.Equal(hvcC.Length, extraLen);
        Assert.Equal((byte)0x40, packet![extraLen + 4]);
    }

    [Theory]
    [InlineData("avc1", 1)]
    [InlineData("avc3", 1)]
    [InlineData("h264", 1)]
    [InlineData("hvc1", 2)]
    [InlineData("hev1", 2)]
    [InlineData("hevc", 2)]
    [InlineData("vp08", 3)]
    [InlineData("vp09", 4)]
    [InlineData("av01", 5)]
    public void W07A_019_ResolveCodecTag_MapsCanonicalIdentifiers(string codec, ushort expectedTag)
    {
        Assert.Equal(expectedTag, VideoStreamExtractor.ResolveCodecTag(codec));
    }

    // =========================================================================
    // GROUP 3: HIGH-71 — VideoResourceSessionCache Race & Intensity Monotonicity
    // =========================================================================

    [Fact]
    public async Task W07A_020_SessionCache_ExpiredGetStateRace_NeverDeletesFreshConcurrentBlock()
    {
        long nowTicks = TimeSpan.FromMinutes(100).Ticks;
        var cache = new VideoResourceSessionCache(maxEntries: 128, ttl: TimeSpan.FromMinutes(10), utcTicksProvider: () => Volatile.Read(ref nowTicks));
        const string url = "https://cdn.example/race-video.mp4";

        // Seed Clean at T=100m
        cache.Record(url, VideoResourceSessionCache.VideoVerdictState.Clean, null, intensity: 50);

        // Advance clock past TTL (T=111m) -> Clean is now expired
        Volatile.Write(ref nowTicks, TimeSpan.FromMinutes(111).Ticks);

        // Concurrently hammer GetState (which sees expired entries) and Record(Blocked) across 32 threads.
        using var startBarrier = new ManualResetEventSlim(false);
        int blockRecorded = 0;
        var tasks = new Task[32];
        for (int t = 0; t < 32; t++)
        {
            int tid = t;
            tasks[t] = Task.Run(() =>
            {
                startBarrier.Wait();
                for (int i = 0; i < 400; i++)
                {
                    if (tid == 0 && i == 50)
                    {
                        cache.Record(url, VideoResourceSessionCache.VideoVerdictState.Blocked, null, intensity: 85);
                        Volatile.Write(ref blockRecorded, 1);
                    }
                    else if (tid % 4 == 0 && Volatile.Read(ref blockRecorded) == 1)
                    {
                        // Concurrent Clean attempts must never downgrade Blocked
                        cache.Record(url, VideoResourceSessionCache.VideoVerdictState.Clean, null, intensity: 100);
                    }
                    else
                    {
                        cache.GetState(url, out _, out _);
                    }
                }
            }, TestContext.Current.CancellationToken);
        }

        startBarrier.Set();
        await Task.WhenAll(tasks);

        // Fresh Blocked entry MUST still be intact!
        var finalState = cache.GetState(url, out _, out _);
        Assert.Equal(VideoResourceSessionCache.VideoVerdictState.Blocked, finalState);
        Assert.True(cache.ShouldFailClosedOrProbeHttp206(url, 0, 10, out bool immBlock));
        Assert.True(immBlock);
    }

    [Theory]
    [InlineData(20, 50, true)]  // Clean @ 20, now active @ 50 -> MUST re-probe
    [InlineData(20, 85, true)]  // Clean @ 20, now active @ 85 -> MUST re-probe
    [InlineData(50, 85, true)]  // Clean @ 50, now active @ 85 -> MUST re-probe
    [InlineData(50, 100, true)] // Clean @ 50, now active @ 100 -> MUST re-probe
    [InlineData(50, 50, false)] // Clean @ 50, active @ 50 -> trusted
    [InlineData(85, 50, false)] // Clean @ 85, active @ 50 -> trusted (stricter Clean covers milder intensity)
    [InlineData(100, 85, false)] // Clean @ 100, active @ 85 -> trusted
    [InlineData(0, 36, true)]   // Legacy untagged Clean (0) @ active 36 -> MUST re-probe
    [InlineData(0, 50, true)]   // Legacy untagged Clean (0) @ active 50 -> MUST re-probe
    [InlineData(0, 20, false)]  // Untagged Clean @ byte 0, permissive intensity 20 -> no probe needed
    public void W07A_021_SessionCache_IntensityEscalation_InvalidatesPermissiveClean(
        int recordedIntensity, int activeIntensity, bool expectedProbe)
    {
        var cache = new VideoResourceSessionCache(maxEntries: 64, ttl: TimeSpan.FromMinutes(10));
        const string url = "https://cdn.example/intensity-test.mp4";
        cache.Record(url, VideoResourceSessionCache.VideoVerdictState.Clean, null, recordedIntensity);

        bool mustProbe = cache.ShouldFailClosedOrProbeHttp206(url, rangeStartByte: 0, activeIntensity, out bool immBlock);

        Assert.False(immBlock);
        Assert.Equal(expectedProbe, mustProbe);
    }

    [Theory]
    [InlineData(20, 50, 65536, true)]  // Mid-stream HTTP 206 seek after intensity raised -> MUST probe
    [InlineData(50, 85, 131072, true)]
    [InlineData(85, 85, 65536, false)] // Verified at 85, active 85 -> allow HTTP 206
    [InlineData(100, 50, 65536, false)]
    public void W07A_022_SessionCache_Http206RangeSeek_RespectsRecordedIntensity(
        int recordedIntensity, int activeIntensity, long rangeStart, bool expectedProbe)
    {
        var cache = new VideoResourceSessionCache(maxEntries: 64, ttl: TimeSpan.FromMinutes(10));
        const string url = "https://cdn.example/range206.mp4";
        cache.Record(url, VideoResourceSessionCache.VideoVerdictState.Clean, null, recordedIntensity);

        bool mustProbe = cache.ShouldFailClosedOrProbeHttp206(url, rangeStart, activeIntensity, out bool immBlock);

        Assert.False(immBlock);
        Assert.Equal(expectedProbe, mustProbe);
    }

    [Fact]
    public void W07A_023_SessionCache_CleanIntensityMonotonicity_NeverDowngradesRecordedIntensity()
    {
        var cache = new VideoResourceSessionCache(maxEntries: 64, ttl: TimeSpan.FromMinutes(10));
        const string url = "https://cdn.example/mono.mp4";

        cache.Record(url, VideoResourceSessionCache.VideoVerdictState.Clean, new byte[] { 1, 2 }, intensity: 85);
        cache.Record(url, VideoResourceSessionCache.VideoVerdictState.Clean, null, intensity: 20);

        var state = cache.GetState(url, out byte[]? extra, out int recordedIntensity);
        Assert.Equal(VideoResourceSessionCache.VideoVerdictState.Clean, state);
        Assert.Equal(85, recordedIntensity);
        Assert.NotNull(extra);
        Assert.Equal(new byte[] { 1, 2 }, extra);
    }

    [Fact]
    public void W07A_024_SessionCache_32ThreadStress_MixedUrlsEvictionAndIntensityEscalation()
    {
        long nowTicks = TimeSpan.FromMinutes(1000).Ticks;
        var cache = new VideoResourceSessionCache(maxEntries: 64, ttl: TimeSpan.FromMinutes(5), utcTicksProvider: () => Interlocked.Increment(ref nowTicks));

        // Pin 8 permanently blocked URLs
        for (int b = 0; b < 8; b++)
            cache.Record($"https://cdn.example/blocked-{b}.mp4", VideoResourceSessionCache.VideoVerdictState.Blocked, null, 85);

        Parallel.For(0, 32, worker =>
        {
            for (int i = 0; i < 200; i++)
            {
                string u = $"https://cdn.example/u-{(worker * 7 + i) % 120}.mp4";
                if (i % 5 == 0)
                    cache.Record(u, VideoResourceSessionCache.VideoVerdictState.Clean, null, intensity: (i % 100));
                else if (i % 11 == 0)
                    cache.Record($"https://cdn.example/b-{(worker + i) % 16}.mp4", VideoResourceSessionCache.VideoVerdictState.Blocked, null, intensity: 85);
                else
                    cache.ShouldFailClosedOrProbeHttp206(u, i * 1024L, 85, out _);

                // Keep blocked URLs touched and verify Clean never downgrades Blocked
                string bUrl = $"https://cdn.example/blocked-{worker % 8}.mp4";
                cache.Record(bUrl, VideoResourceSessionCache.VideoVerdictState.Clean, null, intensity: 100);
                Assert.True(cache.ShouldFailClosedOrProbeHttp206(bUrl, 0, 10, out bool imm));
                Assert.True(imm);
            }
        });

        Assert.True(cache.Count <= 128);
    }

    [Theory]
    [InlineData(-10, 0)]
    [InlineData(0, 0)]
    [InlineData(50, 50)]
    [InlineData(100, 100)]
    [InlineData(250, 100)]
    public void W07A_025_SessionCache_IntensityClampedTo0To100(int rawIntensity, int expectedClamped)
    {
        var cache = new VideoResourceSessionCache(maxEntries: 64, ttl: TimeSpan.FromMinutes(10));
        string url = $"https://cdn.example/clamp-{rawIntensity}.mp4";
        cache.Record(url, VideoResourceSessionCache.VideoVerdictState.Clean, null, rawIntensity);
        var state = cache.GetState(url, out _, out int recorded);
        Assert.Equal(VideoResourceSessionCache.VideoVerdictState.Clean, state);
        Assert.Equal(expectedClamped, recorded);
    }

    [Fact]
    public void W07A_026_SessionCache_TtlExpiryTransitionsToUnknownAndAllowsFreshRecord()
    {
        long nowTicks = TimeSpan.FromMinutes(10).Ticks;
        var cache = new VideoResourceSessionCache(maxEntries: 64, ttl: TimeSpan.FromMinutes(5), utcTicksProvider: () => nowTicks);
        const string url = "https://cdn.example/ttl.mp4";

        cache.Record(url, VideoResourceSessionCache.VideoVerdictState.Blocked, null, 85);
        Assert.Equal(VideoResourceSessionCache.VideoVerdictState.Blocked, cache.GetState(url, out _, out _));

        nowTicks = TimeSpan.FromMinutes(16).Ticks;
        Assert.Equal(VideoResourceSessionCache.VideoVerdictState.Unknown, cache.GetState(url, out _, out _));

        // After TTL expiry, a fresh Clean verdict can be recorded
        cache.Record(url, VideoResourceSessionCache.VideoVerdictState.Clean, null, 85);
        Assert.Equal(VideoResourceSessionCache.VideoVerdictState.Clean, cache.GetState(url, out _, out int rec));
        Assert.Equal(85, rec);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void W07A_027_SessionCache_WhitespaceUrls_SafeNoOp(string? url)
    {
        var cache = new VideoResourceSessionCache();
        cache.Record(url!, VideoResourceSessionCache.VideoVerdictState.Blocked, null, 85);
        Assert.Equal(VideoResourceSessionCache.VideoVerdictState.Unknown, cache.GetState(url!, out var ext, out int rec));
        Assert.Null(ext);
        Assert.Equal(0, rec);
    }

    [Theory]
    [InlineData(0, 10, false)]
    [InlineData(0, 35, false)]
    [InlineData(0, 36, true)]
    [InlineData(0, 85, true)]
    [InlineData(1, 10, true)]
    [InlineData(65536, 10, true)]
    public void W07A_028_SessionCache_UnknownUrl_Http206ProbeMatrix(long rangeStart, int intensity, bool expectedProbe)
    {
        var cache = new VideoResourceSessionCache();
        bool probe = cache.ShouldFailClosedOrProbeHttp206("https://cdn.example/unknown.mp4", rangeStart, intensity, out bool imm);
        Assert.False(imm);
        Assert.Equal(expectedProbe, probe);
    }
}
