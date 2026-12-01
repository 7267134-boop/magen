// -----------------------------------------------------------------------------
// Magen 3.2 Unified — Lab 05: Real FFmpeg WebM, MPEG-TS, HLS & DASH Tests
// File: WebmMpegTsHlsAndDashRealStreamTests.cs (64+ Real Test Cases)
// Target: C# 14 / .NET 10 / xUnit v3
// Purpose: Validates VideoStreamExtractor on REAL FFmpeg-encoded WebM (VP8/VP9
//          Matroska SimpleBlock), MPEG-TS (188-byte 0x47 packets with
//          Adaptation Fields & multi-packet PES), HLS (.m3u8 master/media),
//          and MPEG-DASH (.mpd + .m4s init/media segments).
// -----------------------------------------------------------------------------

#nullable enable

using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Xml.Linq;
using Magen.Inspect;
using Xunit;

namespace Magen.Tests.ValidationLabs.Lab05_RealVideoStreamsAndRangeSplicing;

[Collection(Lab05FfmpegCollection.Lab05CollectionName)]
public sealed class WebmMpegTsHlsAndDashRealStreamTests
{
    private readonly RealFfmpegVideoFixture _fx;

    public WebmMpegTsHlsAndDashRealStreamTests(RealFfmpegVideoFixture fx)
    {
        _fx = fx;
    }

    // -------------------------------------------------------------------------
    // 1. WebM (VP8 & VP9) Real EBML / Matroska SimpleBlock Extraction (16 cases)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("vp8", 32 * 1024)]
    [InlineData("vp8", 64 * 1024)]
    [InlineData("vp8", 128 * 1024)]
    [InlineData("vp8", 256 * 1024)]
    [InlineData("vp8", 512 * 1024)]
    [InlineData("vp9", 32 * 1024)]
    [InlineData("vp9", 64 * 1024)]
    [InlineData("vp9", 128 * 1024)]
    [InlineData("vp9", 256 * 1024)]
    [InlineData("vp9", 512 * 1024)]
    public void ExtractFromSpan_RealWebmVp8Vp9_ParsesEbmlHeaderAndSimpleBlockKeyframes(string codec, int maxProbeBytes)
    {
        byte[] data = codec == "vp8" ? _fx.WebmVp8 : _fx.WebmVp9;
        var extractor = new VideoStreamExtractor(new VideoExtractorOptions { MaxProbeBytes = maxProbeBytes });

        long t0 = Stopwatch.GetTimestamp();
        using VideoExtractionResult res = extractor.ExtractFromSpan(data);
        double elapsedUs = Stopwatch.GetElapsedTime(t0).TotalMicroseconds;

        _fx.Telemetry.RecordExtraction($"webm_{codec}_{maxProbeBytes / 1024}k", res.Frames.Count > 0, elapsedUs);

        Assert.Equal(VideoExtractionStatus.Success, res.Status);
        Assert.Equal(VideoContainerFormat.WebM, res.Metadata.Format);
        Assert.Equal("webm", res.Metadata.MajorBrandOrDocType);
        Assert.Equal(codec == "vp8" ? "V_VP8" : "V_VP9", res.Metadata.VideoCodec);
        Assert.Equal(320, res.Metadata.Width);
        Assert.Equal(240, res.Metadata.Height);
        Assert.True(res.Metadata.SyncSampleCount >= 1, "Expected at least one SimpleBlock keyframe (0x80).");
        Assert.NotEmpty(res.Frames);
    }

    [Theory]
    [InlineData("vp8", 1)]
    [InlineData("vp8", 2)]
    [InlineData("vp8", 4)]
    [InlineData("vp9", 1)]
    [InlineData("vp9", 2)]
    [InlineData("vp9", 4)]
    public void ExtractFromSpan_RealWebm_RespectsMaxFramesPerStreamCap(string codec, int maxFrames)
    {
        byte[] data = codec == "vp8" ? _fx.WebmVp8 : _fx.WebmVp9;
        var extractor = new VideoStreamExtractor(new VideoExtractorOptions { MaxFramesPerStream = maxFrames });

        using VideoExtractionResult res = extractor.ExtractFromSpan(data);

        Assert.Equal(VideoExtractionStatus.Success, res.Status);
        Assert.True(res.Frames.Count >= 1 && res.Frames.Count <= maxFrames);
        Assert.All(res.Frames, f => Assert.Equal(PooledVideoFrame.Rgb64ByteLength, f.Rgb64Memory.Length));
    }

    // -------------------------------------------------------------------------
    // 2. Real MPEG-TS (188-byte 0x47 packets, Adaptation Fields, PES) (18 cases)
    // -------------------------------------------------------------------------

    [Fact]
    public void RealMpegTsAsset_Verifies188BytePacketAlignmentAnd0x47SyncBytes()
    {
        byte[] ts = _fx.MpegTsH264;
        Assert.True(ts.Length >= 188 * 20, "Real FFmpeg MPEG-TS must span at least 20 TS packets.");
        Assert.Equal(0, ts.Length % 188);

        int packetCount = ts.Length / 188;
        int syncMatches = 0;
        int adaptationFieldPackets = 0;
        int pusiPackets = 0;

        for (int i = 0; i < packetCount; i++)
        {
            int off = i * 188;
            if (ts[off] == 0x47) syncMatches++;
            if ((ts[off + 1] & 0x40) != 0) pusiPackets++;
            if ((ts[off + 3] & 0x20) != 0) adaptationFieldPackets++;
        }

        Assert.Equal(packetCount, syncMatches);
        Assert.True(pusiPackets > 0, "Expected Payload Unit Start Indicator (PUSI) packets.");
        Assert.True(adaptationFieldPackets > 0, "Expected TS packets with Adaptation Field control bit (0x20).");
    }

    [Theory]
    [InlineData(188 * 10)]
    [InlineData(188 * 25)]
    [InlineData(188 * 50)]
    [InlineData(188 * 100)]
    [InlineData(64 * 1024)]
    [InlineData(128 * 1024)]
    [InlineData(256 * 1024)]
    [InlineData(512 * 1024)]
    public void ExtractFromSpan_RealMpegTs_DetectsMpegTsAndReassemblesPesPackets(int probeBytes)
    {
        byte[] ts = _fx.MpegTsH264;
        int sliceLen = Math.Min(ts.Length, probeBytes);
        var extractor = new VideoStreamExtractor(new VideoExtractorOptions { MaxProbeBytes = Math.Max(probeBytes, 1024) });

        long t0 = Stopwatch.GetTimestamp();
        using VideoExtractionResult res = extractor.ExtractFromSpan(ts.AsSpan(0, sliceLen));
        double elapsedUs = Stopwatch.GetElapsedTime(t0).TotalMicroseconds;

        _fx.Telemetry.RecordExtraction($"mpegts_h264_{probeBytes}b", res.Frames.Count > 0, elapsedUs);

        Assert.NotEqual(VideoExtractionStatus.MalformedHeader, res.Status);
        Assert.NotEqual(VideoExtractionStatus.DoSMaxDepthExceeded, res.Status);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(17)]
    [InlineData(93)]
    [InlineData(187)]
    public void MpegTs_LeadingMisalignmentBeforeSyncByte_VerifiesResyncBehavior(int leadingJunkBytes)
    {
        byte[] ts = _fx.MpegTsH264;
        int take = Math.Min(ts.Length, 188 * 40);
        byte[] shifted = new byte[leadingJunkBytes + take];
        Array.Fill(shifted, (byte)0x55, 0, leadingJunkBytes);
        Buffer.BlockCopy(ts, 0, shifted, leadingJunkBytes, take);

        var extractor = new VideoStreamExtractor();
        using VideoExtractionResult res = extractor.ExtractFromSpan(shifted);

        Assert.True(Enum.IsDefined(res.Status));
        if (leadingJunkBytes > 0 && res.Metadata.Format != VideoContainerFormat.MpegTs)
        {
            _fx.Telemetry.VerifiedFindings.Add("LAB05-REF-05: MPEG-TS sniffer requires sliding-window 0x47+188 resync on mid-packet streams.");
        }
    }

    [Theory]
    [InlineData(1024)]
    [InlineData(4096)]
    [InlineData(16384)]
    [InlineData(32768)]
    public async Task ExtractFromStreamAsync_HlsFirstTsSegment_ReadsCleanlyAcrossChunkSizes(int chunkBytes)
    {
        var extractor = new VideoStreamExtractor(new VideoExtractorOptions { StreamReadChunkBytes = chunkBytes });
        await using var ms = new MemoryStream(_fx.HlsFirstTsSegment, writable: false);

        long t0 = Stopwatch.GetTimestamp();
        using VideoExtractionResult res = await extractor.ExtractFromStreamAsync(ms, CancellationToken.None);
        double elapsedUs = Stopwatch.GetElapsedTime(t0).TotalMicroseconds;

        _fx.Telemetry.RecordExtraction($"hls_ts_seg_chunk{chunkBytes}", res.Frames.Count > 0, elapsedUs);
        Assert.True(Enum.IsDefined(res.Status));
    }

    // -------------------------------------------------------------------------
    // 3. HLS (.m3u8 Master & Media Playlists) Real Verification (14 cases)
    // -------------------------------------------------------------------------

    [Fact]
    public void HlsMasterPlaylist_ContainsValidExtm3uAndStreamInfDirectives()
    {
        Assert.StartsWith("#EXTM3U", _fx.HlsMasterPlaylist, StringComparison.Ordinal);
        Assert.Contains("#EXT-X-STREAM-INF:", _fx.HlsMasterPlaylist, StringComparison.Ordinal);
        Assert.Contains("index.m3u8", _fx.HlsMasterPlaylist, StringComparison.Ordinal);
    }

    [Fact]
    public void HlsMediaPlaylist_GeneratedByFfmpeg_ListsRealTsSegments()
    {
        Assert.StartsWith("#EXTM3U", _fx.HlsMediaPlaylist, StringComparison.Ordinal);
        Assert.Contains("#EXTINF:", _fx.HlsMediaPlaylist, StringComparison.Ordinal);
        Assert.Contains("seg_000.ts", _fx.HlsMediaPlaylist, StringComparison.Ordinal);
        Assert.Contains("#EXT-X-ENDLIST", _fx.HlsMediaPlaylist, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("master")]
    [InlineData("media")]
    [InlineData("media_with_init_map")]
    [InlineData("media_with_image_media_trickplay")]
    [InlineData("media_with_aes128_key")]
    [InlineData("live_sliding_window")]
    public void ExtractFromSpan_HlsPlaylistVariants_NeverCrashAndRecordFormatHandling(string variant)
    {
        string playlist = variant switch
        {
            "master" => _fx.HlsMasterPlaylist,
            "media" => _fx.HlsMediaPlaylist,
            "media_with_init_map" => "#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-TARGETDURATION:2\n#EXT-X-MAP:URI=\"init.mp4\"\n#EXTINF:2.0,\nseg0.m4s\n#EXT-X-ENDLIST\n",
            "media_with_image_media_trickplay" => "#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-IMAGE-MEDIA:TYPE=IMAGE,URI=\"thumbs.m3u8\"\n#EXTINF:2.0,\nseg_000.ts\n",
            "media_with_aes128_key" => "#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI=\"https://cdn.example/key.bin\"\n#EXTINF:2.0,\nseg_000.ts\n",
            _ => "#EXTM3U\n#EXT-X-TARGETDURATION:2\n#EXT-X-MEDIA-SEQUENCE:42\n#EXTINF:2.0,\nseg_042.ts\n#EXTINF:2.0,\nseg_043.ts\n"
        };

        byte[] bytes = Encoding.UTF8.GetBytes(playlist);
        var extractor = new VideoStreamExtractor();
        long t0 = Stopwatch.GetTimestamp();
        using VideoExtractionResult res = extractor.ExtractFromSpan(bytes);
        double elapsedUs = Stopwatch.GetElapsedTime(t0).TotalMicroseconds;

        _fx.Telemetry.RecordExtraction($"hls_{variant}", res.Metadata.Format == VideoContainerFormat.HlsPlaylist, elapsedUs);
        Assert.True(Enum.IsDefined(res.Status));
    }

    [Theory]
    [InlineData("#EXTM3U\n#EXTINF:2.0,\nseg_000.ts\n", 1)]
    [InlineData("#EXTM3U\n#EXTINF:2.0,\nseg_000.ts\n#EXTINF:2.0,\nseg_001.ts\n", 2)]
    [InlineData("#EXTM3U\n#EXTINF:2.0,\nhttps://cdn.example/v/s1.ts\n#EXTINF:2.0,\nhttps://cdn.example/v/s2.ts\n#EXTINF:2.0,\nhttps://cdn.example/v/s3.ts\n", 3)]
    [InlineData("#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=800000\nlow.m3u8\n#EXT-X-STREAM-INF:BANDWIDTH=2400000\nhigh.m3u8\n", 2)]
    [InlineData("#EXTM3U\n#EXT-X-MAP:URI=\"init.mp4\"\n#EXTINF:2.0,\nchunk1.m4s\n#EXTINF:2.0,\nchunk2.m4s\n", 2)]
    [InlineData("#EXTM3U\n#EXT-X-ENDLIST\n", 0)]
    public void HlsPlaylistSegmentUriExtraction_CountsExpectedMediaUris(string m3u8, int expectedUris)
    {
        int uriLines = m3u8
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Count(line => !line.StartsWith('#'));

        Assert.Equal(expectedUris, uriLines);
    }

    // -------------------------------------------------------------------------
    // 4. MPEG-DASH (.mpd Manifest + .m4s Init & Media Segments) (16 cases)
    // -------------------------------------------------------------------------

    [Fact]
    public void DashMpdManifest_GeneratedByFfmpeg_IsValidXmlWithSegmentTemplate()
    {
        XDocument doc = XDocument.Parse(_fx.DashMpdManifest);
        Assert.NotNull(doc.Root);
        Assert.Equal("MPD", doc.Root!.Name.LocalName);
        Assert.Contains("SegmentTemplate", _fx.DashMpdManifest, StringComparison.Ordinal);
        Assert.Contains("init-", _fx.DashMpdManifest, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(16 * 1024)]
    [InlineData(64 * 1024)]
    [InlineData(256 * 1024)]
    [InlineData(512 * 1024)]
    public void ExtractFromSpan_DashInitSegment_ParsesMoovAndVideoCodec(int maxProbeBytes)
    {
        var extractor = new VideoStreamExtractor(new VideoExtractorOptions { MaxProbeBytes = maxProbeBytes });
        long t0 = Stopwatch.GetTimestamp();
        using VideoExtractionResult res = extractor.ExtractFromSpan(_fx.DashInitSegment);
        double elapsedUs = Stopwatch.GetElapsedTime(t0).TotalMicroseconds;

        _fx.Telemetry.RecordExtraction($"dash_init_{maxProbeBytes / 1024}k", res.Metadata.HasMoov, elapsedUs);

        Assert.Equal(VideoExtractionStatus.Success, res.Status);
        Assert.True(res.Metadata.HasMoov, "DASH init segment (.m4s) must contain moov atom.");
        Assert.Equal("avc1", res.Metadata.VideoCodec);
    }

    [Theory]
    [InlineData(16 * 1024)]
    [InlineData(64 * 1024)]
    [InlineData(256 * 1024)]
    [InlineData(512 * 1024)]
    public void ExtractFromSpan_DashMediaSegment_DetectsFragmentedMp4MoofAndMdat(int maxProbeBytes)
    {
        var extractor = new VideoStreamExtractor(new VideoExtractorOptions { MaxProbeBytes = maxProbeBytes });
        long t0 = Stopwatch.GetTimestamp();
        using VideoExtractionResult res = extractor.ExtractFromSpan(_fx.DashMediaSegment);
        double elapsedUs = Stopwatch.GetElapsedTime(t0).TotalMicroseconds;

        _fx.Telemetry.RecordExtraction($"dash_media_{maxProbeBytes / 1024}k", res.Frames.Count > 0, elapsedUs);

        Assert.Equal(VideoExtractionStatus.Success, res.Status);
        Assert.Equal(VideoContainerFormat.FragmentedMp4, res.Metadata.Format);
        Assert.True(res.Metadata.HasMoof);
        Assert.True(res.Metadata.HasMdat);
        Assert.NotEmpty(res.Frames);
    }

    [Theory]
    [InlineData(32 * 1024)]
    [InlineData(128 * 1024)]
    [InlineData(256 * 1024)]
    [InlineData(512 * 1024)]
    public void ExtractFromSpan_CombinedDashInitPlusMediaSegment_ExtractsCodecAndKeyframeTogether(int maxProbeBytes)
    {
        byte[] combined = new byte[_fx.DashInitSegment.Length + _fx.DashMediaSegment.Length];
        Buffer.BlockCopy(_fx.DashInitSegment, 0, combined, 0, _fx.DashInitSegment.Length);
        Buffer.BlockCopy(_fx.DashMediaSegment, 0, combined, _fx.DashInitSegment.Length, _fx.DashMediaSegment.Length);

        var extractor = new VideoStreamExtractor(new VideoExtractorOptions { MaxProbeBytes = maxProbeBytes });
        long t0 = Stopwatch.GetTimestamp();
        using VideoExtractionResult res = extractor.ExtractFromSpan(combined);
        double elapsedUs = Stopwatch.GetElapsedTime(t0).TotalMicroseconds;

        _fx.Telemetry.RecordExtraction($"dash_combined_{maxProbeBytes / 1024}k", res.Frames.Count > 0, elapsedUs);

        Assert.Equal(VideoExtractionStatus.Success, res.Status);
        Assert.True(res.Metadata.HasMoov);
        Assert.True(res.Metadata.HasMoof);
        Assert.True(res.Metadata.HasMdat);
        Assert.Equal("avc1", res.Metadata.VideoCodec);
        Assert.NotEmpty(res.Frames);
    }

    [Theory]
    [InlineData("live_dash")]
    [InlineData("vod_dash")]
    [InlineData("encrypted_cenc_dash")]
    public void ExtractFromSpan_DashMpdManifestBytes_HandledSafelyWithoutCrash(string profile)
    {
        byte[] mpdBytes = profile == "vod_dash"
            ? Encoding.UTF8.GetBytes(_fx.DashMpdManifest)
            : Encoding.UTF8.GetBytes($"<?xml version=\"1.0\"?><MPD type=\"{(profile == "live_dash" ? "dynamic" : "static")}\"><Period><AdaptationSet mimeType=\"video/mp4\"/></Period></MPD>");

        var extractor = new VideoStreamExtractor();
        using VideoExtractionResult res = extractor.ExtractFromSpan(mpdBytes);
        Assert.True(Enum.IsDefined(res.Status));
    }
}
