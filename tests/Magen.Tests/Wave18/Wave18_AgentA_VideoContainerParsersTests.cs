using System.Buffers.Binary;
using System.IO;
using System.Text;
using Magen.Inspect;
using Xunit;

namespace Magen.Tests.Wave18;

/// <summary>
/// Wave 18 Agent A (SCR-20261226-18): VideoStreamExtractor MP4, WebM, HLS/DASH &amp; MPEG-TS parser hardening.
/// Covers MED-89..MED-94.
/// </summary>
public sealed class Wave18_AgentA_VideoContainerParsersTests
{
    private static byte[] MakeBox(string type, byte[] payload)
    {
        var box = new byte[8 + payload.Length];
        BinaryPrimitives.WriteUInt32BigEndian(box.AsSpan(0, 4), (uint)box.Length);
        Encoding.ASCII.GetBytes(type, box.AsSpan(4, 4));
        payload.CopyTo(box, 8);
        return box;
    }

    private static byte[] Concat(params byte[][] parts)
    {
        int len = parts.Sum(p => p.Length);
        var buf = new byte[len];
        int off = 0;
        foreach (var p in parts)
        {
            p.CopyTo(buf, off);
            off += p.Length;
        }
        return buf;
    }

    private static byte[] BuildVisualSampleEntry(string codec, ushort w, ushort h, params byte[][] children)
    {
        int childLen = children.Sum(c => c.Length);
        var payload = new byte[78 + childLen]; // 8-byte box header + 78 bytes = 86-byte VisualSampleEntry header
        BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(24, 2), w);
        BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(26, 2), h);
        int off = 78;
        foreach (var c in children)
        {
            c.CopyTo(payload, off);
            off += c.Length;
        }
        return MakeBox(codec, payload);
    }

    [Theory]
    [InlineData("free", 512)]
    [InlineData("skip", 300)]
    [InlineData("wide", 256)]
    public async Task MED89_ExtractFromStreamAsync_LeadingPaddingBoxOver197B_StillSniffsMp4(string padType, int padLen)
    {
        var pad = MakeBox(padType, new byte[padLen]);
        var ftyp = MakeBox("ftyp", Encoding.ASCII.GetBytes("isom\x00\x00\x02\x00isommp41"));
        var avc1 = BuildVisualSampleEntry("avc1", 640, 360);
        var stsdPayload = Concat(new byte[4], new byte[] { 0, 0, 0, 1 }, avc1);
        var moov = MakeBox("moov", MakeBox("trak", MakeBox("mdia", MakeBox("minf", MakeBox("stbl", MakeBox("stsd", stsdPayload))))));
        var mdat = MakeBox("mdat", new byte[128]);
        var mp4 = Concat(pad, ftyp, moov, mdat);

        Assert.Equal(VideoContainerFormat.Mp4, VideoStreamExtractor.SniffFormat(mp4));
        var extractor = new VideoStreamExtractor();
        using var ms = new MemoryStream(mp4);
        using var res = await extractor.ExtractFromStreamAsync(ms, TestContext.Current.CancellationToken);
        Assert.NotEqual(VideoExtractionStatus.UnsupportedFormat, res.Status);
        Assert.Equal(VideoContainerFormat.Mp4, res.Metadata.Format);
    }

    [Fact]
    public async Task MED89_ExtractAndScanAsync_UnsupportedFormat_FailsClosedWhenStrict()
    {
        var junk = new byte[5000];
        Array.Fill(junk, (byte)0xAB);
        var extractor = new VideoStreamExtractor();
        using var ms = new MemoryStream(junk);
        var report = await extractor.ExtractAndScanAsync(ms, new NoOpVideoSink(), failClosedWhenUnscanned: true, TestContext.Current.CancellationToken);
        Assert.Equal(VideoExtractionStatus.UnsupportedFormat, report.ExtractionStatus);
        Assert.Equal(VideoScanDecision.Block, report.Decision);
    }

    [Fact]
    public void MED90_ParseMp4Stsd_SecondaryEncvEntry_FlagsEncrypted()
    {
        var ftyp = MakeBox("ftyp", Encoding.ASCII.GetBytes("isom\x00\x00\x02\x00isom"));
        var clearEntry = BuildVisualSampleEntry("avc1", 1280, 720);
        var encvEntry = BuildVisualSampleEntry("encv", 1280, 720);
        var stsdPayload = Concat(new byte[4], new byte[] { 0, 0, 0, 2 }, clearEntry, encvEntry);
        var moov = MakeBox("moov", MakeBox("trak", MakeBox("mdia", MakeBox("minf", MakeBox("stbl", MakeBox("stsd", stsdPayload))))));
        var mp4 = Concat(ftyp, moov);

        var extractor = new VideoStreamExtractor();
        using var res = extractor.ExtractFromSpan(mp4, TestContext.Current.CancellationToken);
        Assert.True(res.IsEncryptedOrDrmProtected);
        Assert.Equal("mp4:encv", res.DrmScheme);
    }

    [Fact]
    public void MED90_ParseMp4Stsd_SecondaryEntryWithSinf_FlagsEncrypted()
    {
        var ftyp = MakeBox("ftyp", Encoding.ASCII.GetBytes("isom\x00\x00\x02\x00isom"));
        var clearEntry = BuildVisualSampleEntry("avc1", 640, 480);
        var sinf = MakeBox("sinf", new byte[16]);
        var protectedEntry = BuildVisualSampleEntry("hvc1", 640, 480, sinf);
        var stsdPayload = Concat(new byte[4], new byte[] { 0, 0, 0, 2 }, clearEntry, protectedEntry);
        var moov = MakeBox("moov", MakeBox("trak", MakeBox("mdia", MakeBox("minf", MakeBox("stbl", MakeBox("stsd", stsdPayload))))));
        var mp4 = Concat(ftyp, moov);

        var extractor = new VideoStreamExtractor();
        using var res = extractor.ExtractFromSpan(mp4, TestContext.Current.CancellationToken);
        Assert.True(res.IsEncryptedOrDrmProtected);
        Assert.Equal("mp4:sinf", res.DrmScheme);
    }

    private static byte[] MakeEbml(ulong id, byte[] payload)
    {
        byte[] idBytes = id switch
        {
            <= 0xFFUL => [(byte)id],
            <= 0xFFFFUL => [(byte)(id >> 8), (byte)id],
            <= 0xFFFFFFUL => [(byte)(id >> 16), (byte)(id >> 8), (byte)id],
            _ => [(byte)(id >> 24), (byte)(id >> 16), (byte)(id >> 8), (byte)id]
        };
        int len = payload.Length;
        byte[] sizeBytes = len < 127
            ? [(byte)(0x80 | len)]
            : [(byte)(0x40 | (len >> 8)), (byte)(len & 0xFF)];
        return Concat(idBytes, sizeBytes, payload);
    }

    [Theory]
    [InlineData(65)]
    [InlineData(100)]
    [InlineData(1000)]
    public void MED91_EbmlTrackNumberAbove64_IsRetainedAndExtracted(int trackNum)
    {
        byte[] trackNumBytes = trackNum <= 255
            ? [(byte)trackNum]
            : [(byte)(trackNum >> 8), (byte)(trackNum & 0xFF)];
        byte[] vintTrack = trackNum < 127
            ? [(byte)(0x80 | trackNum)]
            : [(byte)(0x40 | (trackNum >> 8)), (byte)(trackNum & 0xFF)];

        var ebmlHeader = MakeEbml(0x1A45DFA3, MakeEbml(0x4282, Encoding.ASCII.GetBytes("webm")));
        var trackEntry = MakeEbml(0xAE, Concat(
            MakeEbml(0xD7, trackNumBytes),
            MakeEbml(0x83, [1]),
            MakeEbml(0x86, Encoding.ASCII.GetBytes("V_VP9"))));
        var tracks = MakeEbml(0x1654AE6B, trackEntry);
        var blockPayload = Concat(vintTrack, [0x00, 0x00, 0x80], new byte[64]);
        var cluster = MakeEbml(0x1F43B675, MakeEbml(0xA3, blockPayload));
        var segment = MakeEbml(0x18538067, Concat(tracks, cluster));
        var webm = Concat(ebmlHeader, segment);

        var extractor = new VideoStreamExtractor();
        using var res = extractor.ExtractFromSpan(webm, TestContext.Current.CancellationToken);
        Assert.Equal(VideoExtractionStatus.Success, res.Status);
        Assert.NotEmpty(res.Frames);
        Assert.Equal(1, res.Metadata.SyncSampleCount);
    }

    [Fact]
    public void MED92_HlsPlaylist_Utf8BomAndLateExtXKeyBeyond32KB_FlagsEncrypted()
    {
        var sb = new StringBuilder();
        sb.AppendLine("#EXTM3U");
        sb.AppendLine("#EXT-X-MAP:URI=\"init.mp4\"");
        sb.AppendLine("#EXTINF:2.0,");
        sb.AppendLine("seg0.m4s");
        while (sb.Length < 40_000)
        {
            sb.AppendLine("#EXTINF:2.0,");
            sb.AppendLine("seg_padding_0123456789abcdef.m4s");
        }
        sb.AppendLine("#EXT-X-KEY:METHOD=AES-128,URI=\"https://cdn.example/key\"");
        sb.AppendLine("#EXTINF:2.0,");
        sb.AppendLine("seg_enc.m4s");

        byte[] utf8Bom = [0xEF, 0xBB, 0xBF];
        byte[] data = Concat(utf8Bom, Encoding.UTF8.GetBytes(sb.ToString()));
        var extractor = new VideoStreamExtractor();
        using var res = extractor.ExtractFromSpan(data, TestContext.Current.CancellationToken);
        Assert.True(res.IsEncryptedOrDrmProtected);
        Assert.Equal("hls:EXT-X-KEY", res.DrmScheme);
    }

    [Fact]
    public void MED92_HlsPlaylist_MethodNone2Spoof_FlagsEncrypted()
    {
        string m3u8 = "#EXTM3U\n#EXT-X-KEY:METHOD=NONE2,URI=\"https://cdn.example/k\"\nseg0.ts\n";
        var extractor = new VideoStreamExtractor();
        using var res = extractor.ExtractFromSpan(Encoding.UTF8.GetBytes(m3u8), TestContext.Current.CancellationToken);
        Assert.True(res.IsEncryptedOrDrmProtected);
    }

    [Fact]
    public void MED92_DashManifest_NamespacedSingleQuoteAndDtdProhibited()
    {
        string mpd = "\uFEFF<mpd:MPD xmlns:mpd='urn:mpeg:dash:schema:mpd:2011'><mpd:Period><mpd:AdaptationSet><mpd:ContentProtection schemeIdUri='urn:uuid:edef8ba9'/><mpd:Representation><mpd:SegmentTemplate initialization='init_$RepresentationID$.mp4'/></mpd:Representation></mpd:AdaptationSet></mpd:Period></mpd:MPD>";
        var extractor = new VideoStreamExtractor();
        using var res = extractor.ExtractFromSpan(Encoding.UTF8.GetBytes(mpd), TestContext.Current.CancellationToken);
        Assert.Equal(VideoExtractionStatus.Success, res.Status);
        Assert.True(res.IsEncryptedOrDrmProtected);
        Assert.Equal("dash:ContentProtection", res.DrmScheme);

        string dtdMpd = "<!DOCTYPE MPD [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><MPD><BaseURL>&xxe;</BaseURL></MPD>";
        using var dtdRes = extractor.ExtractFromSpan(Encoding.UTF8.GetBytes(dtdMpd), TestContext.Current.CancellationToken);
        Assert.Equal(VideoExtractionStatus.MalformedHeader, dtdRes.Status);
    }

    private static byte[] MakeTsPacket(ushort pid, bool pusi, byte[] payload)
    {
        var pkt = new byte[188];
        pkt[0] = 0x47;
        pkt[1] = (byte)((pusi ? 0x40 : 0x00) | ((pid >> 8) & 0x1F));
        pkt[2] = (byte)(pid & 0xFF);
        pkt[3] = 0x10; // payload only
        int copy = Math.Min(payload.Length, 184);
        payload.AsSpan(0, copy).CopyTo(pkt.AsSpan(4, copy));
        if (copy < 184)
            Array.Fill(pkt, (byte)0xFF, 4 + copy, 184 - copy);
        return pkt;
    }

    [Fact]
    public void MED93_MpegTs_ContinuesPastPFrameToRealIdr_AndDoesNotFakeIdrOnSpsOnly()
    {
        // PES #1: H.264 P-slice (type 1)
        byte[] pFramePes = [0x00, 0x00, 0x01, 0xE0, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x41, 0x9A, 0x22];
        // PES #2: H.264 non-IDR SPS only (type 7)
        byte[] spsOnlyPes = [0x00, 0x00, 0x01, 0xE0, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00];
        // PES #3: H.264 IDR (type 5)
        byte[] idrPes = [0x00, 0x00, 0x01, 0xE0, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84];

        var tsWithIdr = Concat(
            MakeTsPacket(0x100, true, pFramePes),
            MakeTsPacket(0x100, true, spsOnlyPes),
            MakeTsPacket(0x100, true, idrPes));
        var extractor = new VideoStreamExtractor();
        using var resIdr = extractor.ExtractFromSpan(tsWithIdr, TestContext.Current.CancellationToken);
        Assert.Equal(VideoExtractionStatus.Success, resIdr.Status);
        Assert.Equal(1, resIdr.Metadata.SyncSampleCount);
        Assert.StartsWith("mpegts-pes-idr", resIdr.Frames[0].Descriptor.SourceTag);
        Assert.True(resIdr.Frames[0].Descriptor.IsSyncKeyframe);

        var tsSpsOnly = Concat(
            MakeTsPacket(0x100, true, pFramePes),
            MakeTsPacket(0x100, true, spsOnlyPes));
        using var resSps = extractor.ExtractFromSpan(tsSpsOnly, TestContext.Current.CancellationToken);
        Assert.Equal(VideoExtractionStatus.Success, resSps.Status);
        Assert.Equal(0, resSps.Metadata.SyncSampleCount);
        Assert.StartsWith("mpegts-pes-es", resSps.Frames[0].Descriptor.SourceTag);
        Assert.False(resSps.Frames[0].Descriptor.IsSyncKeyframe);
    }

    [Fact]
    public void MED94_TryExtractMp4CodecExtradata_IgnoresSpoofedUdtaAndFreeBoxes()
    {
        byte[] fakeAvcc = MakeBox("avcC", [0x01, 0xDE, 0xAD, 0xBE, 0xEF, 0xFF]);
        byte[] realAvcc = MakeBox("avcC", [0x01, 0x64, 0x00, 0x1F, 0xFF, 0xE1]);
        var ftyp = MakeBox("ftyp", Encoding.ASCII.GetBytes("isom\x00\x00\x02\x00isom"));
        var freeBox = MakeBox("free", fakeAvcc);
        var udtaBox = MakeBox("udta", fakeAvcc);
        var avc1 = BuildVisualSampleEntry("avc1", 640, 360, realAvcc);
        var stsdPayload = Concat(new byte[4], new byte[] { 0, 0, 0, 1 }, avc1);
        var moov = MakeBox("moov", Concat(udtaBox, MakeBox("trak", MakeBox("mdia", MakeBox("minf", MakeBox("stbl", MakeBox("stsd", stsdPayload)))))));
        var mp4 = Concat(ftyp, freeBox, moov);

        Assert.True(VideoStreamExtractor.TryExtractMp4CodecExtradata(mp4, out var extradata, out ushort codecTag));
        Assert.Equal((ushort)1, codecTag);
        Assert.Equal((byte)0x64, extradata[1]);

        var spoofOnly = Concat(ftyp, freeBox, MakeBox("moov", udtaBox));
        Assert.False(VideoStreamExtractor.TryExtractMp4CodecExtradata(spoofOnly, out _, out _));
    }

    private sealed class NoOpVideoSink : IFastVideoFrameScannerSink
    {
        public ValueTask<VideoScanDecision> ScanRgb64FrameAsync(
            ReadOnlyMemory<byte> rgb64Frame,
            ReadOnlyMemory<byte> keyframeMetadata,
            VideoFrameDescriptor descriptor,
            VideoStreamMetadata streamMetadata,
            CancellationToken cancellationToken)
            => ValueTask.FromResult(VideoScanDecision.Allow);
    }
}
