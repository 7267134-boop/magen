#nullable enable

using System;
using System.Buffers.Binary;
using System.Linq;
using Magen.Inspect;
using Xunit;
using static Magen.Tests.MegaSuites.Suite_Algo03_VideoStream.VideoBinaryFixtureBuilder;

namespace Magen.Tests.MegaSuites.Suite_Algo03_VideoStream;

/// <summary>
/// L3 Video MegaSuite Part 1 (VID-001 .. VID-020):
/// Codec separation (H.264 vs HEVC), HEVC CRA/BLA + VPS/SPS/PPS preservation,
/// av1C / vpcC / hvcC / avcC extradata &amp; codecTag mapping, and covr stuffing defense.
/// </summary>
public sealed class Vid001_020_CodecAndNaluTests
{
    [Fact]
    public void VID_001_H264_Avc1_ExtractsIdrType5WithExactTag()
    {
        byte[] idr = LengthPrefixedNalu(0x65, 0x88, 24); // H.264 IDR (type 5)
        byte[] mp4 = BuildMp4("avc1", idr);

        var extractor = new VideoStreamExtractor();
        using var res = extractor.ExtractFromSpan(mp4, TestContext.Current.CancellationToken);

        Assert.Equal(VideoExtractionStatus.Success, res.Status);
        Assert.Equal("avc1", res.Metadata.VideoCodec);
        Assert.Single(res.Frames);
        Assert.StartsWith("mp4:mdat:avc-idr", res.Frames[0].Descriptor.SourceTag);
        Assert.True(res.Frames[0].Descriptor.IsSyncKeyframe);
    }

    [Fact]
    public void VID_002_H264_Avc3_ExtractsIdrType5()
    {
        byte[] idr = LengthPrefixedNalu(0x65, 0x88, 24);
        byte[] mp4 = BuildMp4("avc3", idr);

        using var res = new VideoStreamExtractor().ExtractFromSpan(mp4, TestContext.Current.CancellationToken);

        Assert.Equal(VideoExtractionStatus.Success, res.Status);
        Assert.Equal("avc3", res.Metadata.VideoCodec);
        Assert.Single(res.Frames);
        Assert.StartsWith("mp4:mdat:avc-idr", res.Frames[0].Descriptor.SourceTag);
    }

    [Fact]
    public void VID_003_H264_Sei0x26_IsNeverMisidentifiedAsHevcIdr19()
    {
        // 0x26 -> H.264 type = 6 (SEI), HEVC type = (0x26 >> 1) & 0x3F = 19 (IDR_W_RADL)!
        byte[] sei = LengthPrefixedNalu(0x26, 0x01, 20);
        byte[] nonIdr = LengthPrefixedNalu(0x41, 0x9A, 20);
        byte[] mp4 = BuildMp4("avc1", Concat(sei, nonIdr));

        using var res = new VideoStreamExtractor().ExtractFromSpan(mp4, TestContext.Current.CancellationToken);

        Assert.Equal(VideoExtractionStatus.Success, res.Status);
        Assert.DoesNotContain(res.Frames, f => f.Descriptor.SourceTag.Contains("hevc-idr"));
        Assert.Equal(0, res.Metadata.SyncSampleCount);
    }

    [Fact]
    public void VID_004_H264_Pps0x28_IsNeverMisidentifiedAsHevcIdr20()
    {
        // 0x28 -> H.264 type = 8 (PPS), HEVC type = (0x28 >> 1) & 0x3F = 20 (IDR_N_LP)!
        byte[] pps = LengthPrefixedNalu(0x28, 0xEE, 16);
        byte[] slice = LengthPrefixedNalu(0x41, 0x9A, 20);
        byte[] mp4 = BuildMp4("avc1", Concat(pps, slice));

        using var res = new VideoStreamExtractor().ExtractFromSpan(mp4, TestContext.Current.CancellationToken);

        Assert.Equal(VideoExtractionStatus.Success, res.Status);
        Assert.DoesNotContain(res.Frames, f => f.Descriptor.SourceTag.Contains("hevc-idr"));
        Assert.Equal(0, res.Metadata.SyncSampleCount);
    }

    [Fact]
    public void VID_005_UnknownCodec_H264Sei0x26AndPps0x28_NotMisclassifiedAsHevc()
    {
        // No stsd codec declared: SEI 0x26 and PPS 0x28 must still never trigger false HEVC IDR.
        byte[] sei = LengthPrefixedNalu(0x26, 0x01, 16);
        byte[] pps = LengthPrefixedNalu(0x28, 0xEE, 16);
        byte[] mp4 = Concat(Ftyp(), Box("mdat", Concat(sei, pps)));

        using var res = new VideoStreamExtractor().ExtractFromSpan(mp4, TestContext.Current.CancellationToken);

        Assert.Equal(VideoExtractionStatus.Success, res.Status);
        Assert.DoesNotContain(res.Frames, f => f.Descriptor.SourceTag.Contains("hevc-idr"));
    }

    [Fact]
    public void VID_006_Hevc_Hvc1_ExtractsIdrWRadl_Type19()
    {
        // HEVC type 19 -> (19 << 1) = 0x26, byte2 = 0x01
        byte[] idr19 = LengthPrefixedNalu(0x26, 0x01, 24);
        byte[] mp4 = BuildMp4("hvc1", idr19);

        using var res = new VideoStreamExtractor().ExtractFromSpan(mp4, TestContext.Current.CancellationToken);

        Assert.Equal(VideoExtractionStatus.Success, res.Status);
        Assert.Equal("hvc1", res.Metadata.VideoCodec);
        Assert.Single(res.Frames);
        Assert.StartsWith("mp4:mdat:hevc-idr", res.Frames[0].Descriptor.SourceTag);
    }

    [Fact]
    public void VID_007_Hevc_Hev1_ExtractsIdrNLp_Type20()
    {
        // HEVC type 20 -> (20 << 1) = 0x28, byte2 = 0x01
        byte[] idr20 = LengthPrefixedNalu(0x28, 0x01, 24);
        byte[] mp4 = BuildMp4("hev1", idr20);

        using var res = new VideoStreamExtractor().ExtractFromSpan(mp4, TestContext.Current.CancellationToken);

        Assert.Equal(VideoExtractionStatus.Success, res.Status);
        Assert.Single(res.Frames);
        Assert.StartsWith("mp4:mdat:hevc-idr", res.Frames[0].Descriptor.SourceTag);
    }

    [Fact]
    public void VID_008_Hevc_Hvc1_ExtractsCraNut_Type21()
    {
        // HEVC CRA_NUT = 21 -> (21 << 1) = 0x2A, byte2 = 0x01
        byte[] cra21 = LengthPrefixedNalu(0x2A, 0x01, 24);
        byte[] mp4 = BuildMp4("hvc1", cra21);

        using var res = new VideoStreamExtractor().ExtractFromSpan(mp4, TestContext.Current.CancellationToken);

        Assert.Equal(VideoExtractionStatus.Success, res.Status);
        Assert.Single(res.Frames);
        Assert.StartsWith("mp4:mdat:hevc-cra", res.Frames[0].Descriptor.SourceTag);
        Assert.Equal(1, res.Metadata.SyncSampleCount);
    }

    [Fact]
    public void VID_009_Hevc_Hvc1_ExtractsBlaTypes16_17_18()
    {
        byte[] bla16 = LengthPrefixedNalu(16 << 1, 0x01, 16);
        byte[] bla17 = LengthPrefixedNalu(17 << 1, 0x01, 16);
        byte[] bla18 = LengthPrefixedNalu(18 << 1, 0x01, 16);
        byte[] mp4 = BuildMp4("hvc1", Concat(bla16, bla17, bla18));

        using var res = new VideoStreamExtractor().ExtractFromSpan(mp4, TestContext.Current.CancellationToken);

        Assert.Equal(VideoExtractionStatus.Success, res.Status);
        Assert.Equal(3, res.Frames.Count);
        Assert.All(res.Frames, f => Assert.StartsWith("mp4:mdat:hevc-bla", f.Descriptor.SourceTag));
    }

    [Fact]
    public void VID_010_Hevc_PreservesVps32Sps33Pps34BeforeIdr()
    {
        byte[] vps = LengthPrefixedNalu(32 << 1, 0x01, 8, 0x11);
        byte[] sps = LengthPrefixedNalu(33 << 1, 0x01, 8, 0x22);
        byte[] pps = LengthPrefixedNalu(34 << 1, 0x01, 8, 0x33);
        byte[] idr = LengthPrefixedNalu(19 << 1, 0x01, 16, 0x44);
        byte[] mp4 = BuildMp4("hvc1", Concat(vps, sps, pps, idr));

        using var res = new VideoStreamExtractor().ExtractFromSpan(mp4, TestContext.Current.CancellationToken);

        Assert.Equal(VideoExtractionStatus.Success, res.Status);
        Assert.Single(res.Frames);
        byte[] payload = res.Frames[0].KeyframeMetadataMemory.ToArray();
        // Payload must include VPS + SPS + PPS + IDR (total > idr.Length)
        Assert.True(payload.Length >= vps.Length + sps.Length + pps.Length + idr.Length);
        Assert.Equal((byte)(32 << 1), payload[4]); // VPS header preserved at start
    }

    [Fact]
    public void VID_011_H264_PreservesSps7Pps8BeforeIdr()
    {
        byte[] sps = LengthPrefixedNalu(0x67, 0x42, 10, 0x11);
        byte[] pps = LengthPrefixedNalu(0x68, 0xCE, 6, 0x22);
        byte[] idr = LengthPrefixedNalu(0x65, 0x88, 16, 0x33);
        byte[] mp4 = BuildMp4("avc1", Concat(sps, pps, idr));

        using var res = new VideoStreamExtractor().ExtractFromSpan(mp4, TestContext.Current.CancellationToken);

        Assert.Equal(VideoExtractionStatus.Success, res.Status);
        Assert.Single(res.Frames);
        byte[] payload = res.Frames[0].KeyframeMetadataMemory.ToArray();
        Assert.True(payload.Length >= sps.Length + pps.Length + idr.Length);
        Assert.Equal(0x67, payload[4]);
    }

    [Fact]
    public void VID_012_Hevc_RejectsH264Idr0x65WhenCodecIsHevc()
    {
        // 0x65 -> HEVC type = (0x65 >> 1) & 0x3F = 50 (not an IRAP)
        byte[] fakeAvcIdr = LengthPrefixedNalu(0x65, 0x88, 24);
        byte[] mp4 = BuildMp4("hvc1", fakeAvcIdr);

        using var res = new VideoStreamExtractor().ExtractFromSpan(mp4, TestContext.Current.CancellationToken);

        Assert.Equal(VideoExtractionStatus.Success, res.Status);
        Assert.DoesNotContain(res.Frames, f => f.Descriptor.SourceTag.Contains("avc-idr"));
        Assert.Equal(0, res.Metadata.SyncSampleCount);
    }

    [Fact]
    public void VID_013_Extradata_AvcC_ReturnsCodecTag1()
    {
        byte[] avcC = Box("avcC", new byte[] { 0x01, 0x64, 0x00, 0x1F, 0xFF, 0xE1, 0x00, 0x04, 0x67, 0x64, 0x00, 0x1F });
        byte[] mp4 = BuildMp4("avc1", LengthPrefixedNalu(0x65, 0x88, 16), stsdChild: avcC);

        bool found = VideoStreamExtractor.TryExtractMp4CodecExtradata(mp4, out byte[] extra, out ushort codecTag);

        Assert.True(found);
        Assert.Equal((ushort)1, codecTag);
        Assert.Equal(12, extra.Length);
    }

    [Fact]
    public void VID_014_Extradata_HvcC_ReturnsCodecTag2()
    {
        byte[] hvcC = Box("hvcC", new byte[] { 0x01, 0x01, 0x60, 0x00, 0x00, 0x00, 0x90, 0x00, 0x00, 0x00, 0x00, 0x00 });
        byte[] mp4 = BuildMp4("hvc1", LengthPrefixedNalu(0x26, 0x01, 16), stsdChild: hvcC);

        bool found = VideoStreamExtractor.TryExtractMp4CodecExtradata(mp4, out byte[] extra, out ushort codecTag);

        Assert.True(found);
        Assert.Equal((ushort)2, codecTag);
        Assert.Equal(12, extra.Length);
    }

    [Fact]
    public void VID_015_Extradata_VpcC_ReturnsCodecTag4_Vp9()
    {
        byte[] vpcC = Box("vpcC", new byte[] { 0x01, 0x00, 0x00, 0x00, 0x00, 0x0A, 0x82, 0x01, 0x01, 0x01, 0x00, 0x00 });
        byte[] mp4 = BuildMp4("vp09", new byte[48], stsdChild: vpcC);

        bool found = VideoStreamExtractor.TryExtractMp4CodecExtradata(mp4, out byte[] extra, out ushort codecTag);

        Assert.True(found);
        Assert.Equal((ushort)4, codecTag);
        Assert.Equal(12, extra.Length);
    }

    [Fact]
    public void VID_016_Extradata_Av1C_ReturnsCodecTag5_Av1()
    {
        // av1C FourCC = 0x61763143, 4-byte AV1CodecConfigurationRecord
        byte[] av1C = Box("av1C", new byte[] { 0x81, 0x04, 0x0C, 0x00 });
        byte[] mp4 = BuildMp4("av01", new byte[48], stsdChild: av1C);

        bool found = VideoStreamExtractor.TryExtractMp4CodecExtradata(mp4, out byte[] extra, out ushort codecTag);

        Assert.True(found);
        Assert.Equal((ushort)5, codecTag);
        Assert.Equal(4, extra.Length);
        Assert.Equal(0x81, extra[0]);
    }

    [Fact]
    public void VID_017_ResolveCodecTag_MapsAllFiveCodecsAccurately()
    {
        Assert.Equal((ushort)1, VideoStreamExtractor.ResolveCodecTag("avc1"));
        Assert.Equal((ushort)1, VideoStreamExtractor.ResolveCodecTag("V_MPEG4/ISO/AVC"));
        Assert.Equal((ushort)2, VideoStreamExtractor.ResolveCodecTag("hvc1"));
        Assert.Equal((ushort)2, VideoStreamExtractor.ResolveCodecTag("hev1"));
        Assert.Equal((ushort)2, VideoStreamExtractor.ResolveCodecTag("V_MPEGH/ISO/HEVC"));
        Assert.Equal((ushort)3, VideoStreamExtractor.ResolveCodecTag("vp08"));
        Assert.Equal((ushort)3, VideoStreamExtractor.ResolveCodecTag("V_VP8"));
        Assert.Equal((ushort)4, VideoStreamExtractor.ResolveCodecTag("vp09"));
        Assert.Equal((ushort)4, VideoStreamExtractor.ResolveCodecTag("V_VP9"));
        Assert.Equal((ushort)5, VideoStreamExtractor.ResolveCodecTag("av01"));
        Assert.Equal((ushort)5, VideoStreamExtractor.ResolveCodecTag("V_AV1"));
    }

    [Fact]
    public void VID_018_CompressedKeyframePacket_HevcPreservesVpsBeforeCra()
    {
        byte[] bitstream =
        {
            0x00, 0x00, 0x00, 0x01, 0x02, 0x01, 0xAA, 0xBB, // non-IRAP trail slice
            0x00, 0x00, 0x00, 0x01, 0x40, 0x01, 0x11, 0x22, // VPS (type 32)
            0x00, 0x00, 0x00, 0x01, 0x2A, 0x01, 0x33, 0x44  // CRA_NUT (type 21)
        };
        byte[] extra = { 0x01, 0x02, 0x03, 0x04 };

        bool ok = VideoStreamExtractor.TryExtractCompressedKeyframePacket(bitstream, extra, codecTag: 2, out byte[]? packet, out ushort extraLen);

        Assert.True(ok);
        Assert.NotNull(packet);
        Assert.Equal((ushort)4, extraLen);
        // Should start at VPS (offset 8 in bitstream), preserving both VPS and CRA
        Assert.Equal(0x40, packet![4 + 4]);
    }

    [Fact]
    public void VID_019_CompressedKeyframePacket_H264SkipsSei0x26ToFindIdr()
    {
        byte[] bitstream =
        {
            0x00, 0x00, 0x00, 0x01, 0x26, 0x05, 0xAA, 0xBB, // H.264 SEI (0x26)
            0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0xCC, 0xDD  // H.264 IDR (0x65)
        };

        bool ok = VideoStreamExtractor.TryExtractCompressedKeyframePacket(bitstream, ReadOnlySpan<byte>.Empty, codecTag: 1, out byte[]? packet, out ushort extraLen);

        Assert.True(ok);
        Assert.NotNull(packet);
        Assert.Equal((ushort)0, extraLen);
        Assert.Equal(0x65, packet![4]);
    }

    [Fact]
    public void VID_020_CovrStuffing_DoesNotExhaustMaxFramesPerStreamForMdatKeyframes()
    {
        // Stuff 8 covr/data atoms before mdat with MaxFramesPerStream = 2
        byte[][] dataAtoms = Enumerable.Range(0, 8).Select(i => BuildCovrDataAtom(24, (byte)(0x10 + i))).ToArray();
        byte[] covr = Box("covr", dataAtoms);
        byte[] ilst = Box("ilst", covr);
        byte[] meta = FullBox("meta", 0, 0, ilst);
        byte[] udta = Box("udta", meta);

        byte[] idr1 = LengthPrefixedNalu(0x65, 0x88, 20, 0xAA);
        byte[] idr2 = LengthPrefixedNalu(0x65, 0x88, 20, 0xBB);
        byte[] mp4 = BuildMp4("avc1", Concat(idr1, idr2), extraMoovBox: udta);

        var extractor = new VideoStreamExtractor(new VideoExtractorOptions { MaxFramesPerStream = 2 });
        using var res = extractor.ExtractFromSpan(mp4, TestContext.Current.CancellationToken);

        Assert.Equal(VideoExtractionStatus.Success, res.Status);
        int covrCount = res.Frames.Count(f => f.Descriptor.SourceTag.StartsWith("mp4:covr"));
        int mdatCount = res.Frames.Count(f => f.Descriptor.SourceTag.StartsWith("mp4:mdat:avc-idr"));
        Assert.Equal(1, covrCount);
        Assert.Equal(2, mdatCount);
    }
}
