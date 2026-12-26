namespace Magen.Tests.MegaSuites.Suite_Mega06_L3VideoStreamsFlashAndTemporal;

using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Magen.Inspect;
using Magen.Shared;
using Magen.Tests.MegaSuites.Suite_Algo01_VisionColor;
using Magen.Tests.MegaSuites.Suite_Algo02_VisionGeo;
using SkiaSharp;
using Xunit;

/// <summary>
/// Suite Mega06 (M06-001..M06-126): L3 Video — Container Extraction (MP4/fMP4/HLS/DASH/MPEG-TS/WebM/MJPEG),
/// 1-Frame Explicit Flash, Rapid Alternating Flicker, Slow-Burn 50-200 Frame Gradual Rise, Clean Scene-Cut
/// EMA Decay &amp; Burst Reset, Static Frame Fast-Path Skip Ratio &amp; Speed, Keyframe vs Inter-Frame Sampling
/// Across All 7 Halachic Intensity Levels (10,25,40,55,70,85,100), Corrupt/DoS Fail-Safe, and MagenInspectV3Bridge.
/// </summary>
[Trait("Suite", "Mega06")]
public sealed class L3VideoStreamsAndTemporalTests
{
    private const int Grid = PixelHeuristicsEngine.Grid;

    // =========================================================================
    // SECTION 1: CONTAINER SNIFFING & PARSING — MP4/fMP4/HLS/DASH/TS/WebM/MJPEG (M06-001..M06-038)
    // =========================================================================

    [Theory]
    [InlineData("mp4_ftyp", null, null, VideoContainerFormat.Mp4)]
    [InlineData("fmp4_moof", null, null, VideoContainerFormat.FragmentedMp4)]
    [InlineData("fmp4_moof", null, "/cdn/seg01.m4s", VideoContainerFormat.DashSegment)]
    [InlineData("dash_styp", null, null, VideoContainerFormat.DashSegment)]
    [InlineData("webm_ebml", null, null, VideoContainerFormat.WebM)]
    [InlineData("hls_m3u8", null, null, VideoContainerFormat.HlsPlaylist)]
    [InlineData("hls_bom", null, null, VideoContainerFormat.HlsPlaylist)]
    [InlineData("dash_mpd", null, null, VideoContainerFormat.DashManifest)]
    [InlineData("mpegts_188", null, null, VideoContainerFormat.MpegTs)]
    [InlineData("m2ts_192", null, null, VideoContainerFormat.MpegTs)]
    [InlineData("unknown", "application/vnd.apple.mpegurl", null, VideoContainerFormat.HlsPlaylist)]
    [InlineData("unknown", "application/dash+xml", null, VideoContainerFormat.DashManifest)]
    [InlineData("unknown", "video/mp2t", null, VideoContainerFormat.MpegTs)]
    [InlineData("unknown", "application/octet-stream", "/live/stream.m3u8?token=abc", VideoContainerFormat.HlsPlaylist)]
    public void M06_001_To_014_VideoStreamExtractor_SniffFormat_IdentifiesAllContainersMimeTypesAndExtensions(
        string payloadKind,
        string? contentType,
        string? urlPath,
        VideoContainerFormat expected)
    {
        byte[] header = BuildSniffPayload(payloadKind);

        var actual = VideoStreamExtractor.SniffFormat(header, contentType, urlPath);

        // Expected: VideoStreamExtractor.SniffFormat resolves MP4/fMP4/DASH/WebM/HLS/MPEG-TS/M2TS from magic bytes, Content-Type, or URL extension.
        Assert.Equal(expected, actual);
    }

    [Fact]
    public void M06_015_VideoStreamExtractor_Mp4WithCleanCoverArt_ExtractsDecodedRgb64Frame()
    {
        byte[] cleanPng = VisionColorTestHelper.EncodeRgbaToPng(VisionColorTestHelper.CreateSolidRgba64(25, 65, 140));
        byte[] mp4 = BuildSyntheticMp4WithCoverArt(cleanPng, includeAvcC: true);
        var extractor = new VideoStreamExtractor();

        using var result = extractor.ExtractFromSpan(mp4, TestContext.Current.CancellationToken);

        // Expected: MP4 container with embedded PNG covr atom parses cleanly (Success, HasMoov, HasMdat) and emits a decoded RGB64 frame (RequiresSandboxKeyframeDecode=false).
        Assert.Equal(VideoExtractionStatus.Success, result.Status);
        Assert.Equal(VideoContainerFormat.Mp4, result.Metadata.Format);
        Assert.True(result.Metadata.HasMoov);
        Assert.True(result.Metadata.HasMdat);
        Assert.NotEmpty(result.Frames);
        Assert.False(result.Frames[0].RequiresSandboxKeyframeDecode);
    }

    [Theory]
    [InlineData("avcC", (ushort)1)]
    [InlineData("hvcC", (ushort)2)]
    [InlineData("vpcC", (ushort)4)]
    [InlineData("av1C", (ushort)5)]
    public void M06_016_To_019_VideoStreamExtractor_TryExtractMp4CodecExtradata_ExtractsAllFourCodecBoxes(
        string boxFourCc,
        ushort expectedCodecTag)
    {
        byte[] payload = new byte[] { 0x01, 0x64, 0x00, 0x1F, 0xFF, 0xE1, 0x00, 0x04 };
        byte[] codecBox = BuildMp4Box(boxFourCc, payload);
        // SCR-20261226-18 (MED-94): TryExtractMp4CodecExtradata enforces strict ISOBMFF box hierarchy
        // (moov -> trak -> mdia -> minf -> stbl -> stsd -> VisualSampleEntry[78B] -> codecBox).
        byte[] sampleEntryPayload = new byte[78 + codecBox.Length];
        codecBox.CopyTo(sampleEntryPayload, 78);
        byte[] visualEntry = BuildMp4Box("avc1", sampleEntryPayload);
        byte[] stsdPayload = Concat(new byte[4], new byte[] { 0x00, 0x00, 0x00, 0x01 }, visualEntry);
        byte[] mp4 = BuildMp4Box("moov", BuildMp4Box("trak", BuildMp4Box("mdia", BuildMp4Box("minf", BuildMp4Box("stbl", BuildMp4Box("stsd", stsdPayload))))));

        bool ok = VideoStreamExtractor.TryExtractMp4CodecExtradata(mp4, out byte[] extradata, out ushort codecTag);

        // Expected: TryExtractMp4CodecExtradata extracts exact codec config bytes and canonical Media Foundation codecTag for avcC/hvcC/vpcC/av1C.
        Assert.True(ok);
        Assert.Equal(expectedCodecTag, codecTag);
        Assert.Equal(payload, extradata);
    }

    [Fact]
    public void M06_020_VideoStreamExtractor_FragmentedMp4AndDashSegment_ParsesMoofAndStypContainers()
    {
        byte[] fmp4 = Concat(
            BuildMp4Box("moof", BuildMp4Box("traf", BuildMp4Box("trun", new byte[12]))),
            BuildMp4Box("mdat", new byte[] { 0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21, 0xAA, 0xBB, 0xCC, 0xDD }));
        byte[] dashSeg = Concat(
            BuildMp4Box("styp", Encoding.ASCII.GetBytes("msdh\x00\x00\x00\x00msdhmsix")),
            fmp4);

        var extractor = new VideoStreamExtractor();
        using var rFmp4 = extractor.ExtractFromSpan(fmp4, TestContext.Current.CancellationToken);
        using var rDash = extractor.ExtractFromSpan(dashSeg, TestContext.Current.CancellationToken);

        // Expected: Standalone fMP4 (moof) and DASH segment (styp+moof) sniff as FragmentedMp4/DashSegment and parse with HasMoof=true, HasMdat=true, and MajorBrand="msdh".
        Assert.Equal(VideoExtractionStatus.Success, rFmp4.Status);
        Assert.Equal(VideoContainerFormat.FragmentedMp4, rFmp4.Metadata.Format);
        Assert.True(rFmp4.Metadata.HasMoof);
        Assert.True(rFmp4.Metadata.HasMdat);

        Assert.Equal(VideoContainerFormat.DashSegment, VideoStreamExtractor.SniffFormat(dashSeg));
        Assert.Equal(VideoExtractionStatus.Success, rDash.Status);
        Assert.Equal(VideoContainerFormat.FragmentedMp4, rDash.Metadata.Format);
        Assert.Equal("msdh", rDash.Metadata.MajorBrandOrDocType);
        Assert.True(rDash.Metadata.HasMoof);
        Assert.True(rDash.Metadata.HasMdat);
    }

    [Fact]
    public void M06_021_VideoStreamExtractor_HlsClearPlaylistWithExtXMap_ExtractsSegmentTarget()
    {
        string m3u8 = "#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-TARGETDURATION:4\n#EXT-X-MAP:URI=\"init.mp4\"\n#EXTINF:4.0,\nseg001.m4s\n";
        var extractor = new VideoStreamExtractor();

        using var result = extractor.ExtractFromSpan(Encoding.UTF8.GetBytes(m3u8), TestContext.Current.CancellationToken);

        // Expected: Clear HLS playlist with #EXT-X-MAP parses cleanly (Success, IsEncrypted=false) and queues segment URI frame for sandbox decode.
        Assert.Equal(VideoExtractionStatus.Success, result.Status);
        Assert.Equal(VideoContainerFormat.HlsPlaylist, result.Metadata.Format);
        Assert.False(result.IsEncryptedOrDrmProtected);
        Assert.Single(result.Frames);
        Assert.True(result.Frames[0].RequiresSandboxKeyframeDecode);
    }

    [Fact]
    public void M06_022_VideoStreamExtractor_HlsEncryptedExtXKey_FlagsDrmProtection()
    {
        string m3u8 = "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-KEY:METHOD=AES-128,URI=\"https://cdn.example/key.bin\"\n#EXTINF:6.0,\nseg001.ts\n";
        var extractor = new VideoStreamExtractor();

        using var result = extractor.ExtractFromSpan(Encoding.UTF8.GetBytes(m3u8), TestContext.Current.CancellationToken);

        // Expected: HLS playlist with #EXT-X-KEY:METHOD=AES-128 sets IsEncryptedOrDrmProtected=true and DrmScheme="hls:EXT-X-KEY".
        Assert.Equal(VideoExtractionStatus.Success, result.Status);
        Assert.True(result.IsEncryptedOrDrmProtected);
        Assert.Equal("hls:EXT-X-KEY", result.DrmScheme);
        Assert.Single(result.Frames);
    }

    [Fact]
    public void M06_023_VideoStreamExtractor_HlsMethodNoneAndEmptyPlaylist_HandledAccurately()
    {
        string methodNone = "#EXTM3U\n#EXT-X-KEY:METHOD=NONE\n#EXTINF:4.0,\nseg0.ts\n";
        string emptyHls = "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-ENDLIST\n";
        var extractor = new VideoStreamExtractor();

        using var rNone = extractor.ExtractFromSpan(Encoding.UTF8.GetBytes(methodNone), TestContext.Current.CancellationToken);
        using var rEmpty = extractor.ExtractFromSpan(Encoding.UTF8.GetBytes(emptyHls), TestContext.Current.CancellationToken);

        // Expected: #EXT-X-KEY:METHOD=NONE is not flagged encrypted; an HLS manifest with zero segment URIs returns MalformedHeader.
        Assert.Equal(VideoExtractionStatus.Success, rNone.Status);
        Assert.False(rNone.IsEncryptedOrDrmProtected);
        Assert.Equal(VideoExtractionStatus.MalformedHeader, rEmpty.Status);
    }

    [Fact]
    public void M06_024_VideoStreamExtractor_DashMpdClearAndDrmAndMalformed_ParsedDeterministically()
    {
        string clearMpd = "<MPD xmlns=\"urn:mpeg:dash:schema:mpd:2011\"><Period><AdaptationSet><SegmentTemplate initialization=\"init.m4s\" media=\"seg_$Number$.m4s\"/></AdaptationSet></Period></MPD>";
        string drmMpd = "<MPD xmlns=\"urn:mpeg:dash:schema:mpd:2011\"><Period><AdaptationSet><ContentProtection schemeIdUri=\"urn:mpeg:dash:mp4protection:2011\"/><BaseURL>https://cdn.example/v.mp4</BaseURL></AdaptationSet></Period></MPD>";
        string badMpd = "<MPD xmlns=\"urn:mpeg:dash:schema:mpd:2011\"><Period/></MPD>";
        var extractor = new VideoStreamExtractor();

        using var rClear = extractor.ExtractFromSpan(Encoding.UTF8.GetBytes(clearMpd), TestContext.Current.CancellationToken);
        using var rDrm = extractor.ExtractFromSpan(Encoding.UTF8.GetBytes(drmMpd), TestContext.Current.CancellationToken);
        using var rBad = extractor.ExtractFromSpan(Encoding.UTF8.GetBytes(badMpd), TestContext.Current.CancellationToken);

        // Expected: Clear DASH MPD extracts segment URI with IsEncrypted=false; ContentProtection flags dash:ContentProtection DRM; empty MPD returns MalformedHeader.
        Assert.Equal(VideoExtractionStatus.Success, rClear.Status);
        Assert.False(rClear.IsEncryptedOrDrmProtected);
        Assert.Single(rClear.Frames);

        Assert.Equal(VideoExtractionStatus.Success, rDrm.Status);
        Assert.True(rDrm.IsEncryptedOrDrmProtected);
        Assert.Equal("dash:ContentProtection", rDrm.DrmScheme);

        Assert.Equal(VideoExtractionStatus.MalformedHeader, rBad.Status);
    }

    [Fact]
    public void M06_025_VideoStreamExtractor_MpegTs188ByteH264Idr_DemuxesVideoPesAndDetectsCodec()
    {
        byte[] h264Es = new byte[] { 0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1E, 0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21 };
        byte[] ts = BuildSyntheticMpegTs(h264Es, isM2ts192: false);
        var extractor = new VideoStreamExtractor();

        using var result = extractor.ExtractFromSpan(ts, TestContext.Current.CancellationToken);

        // Expected: 188-byte MPEG-TS with H.264 SPS+IDR PES payload demuxes cleanly with VideoCodec="avc1", SyncSampleCount=1, and 1 extracted frame.
        Assert.Equal(VideoExtractionStatus.Success, result.Status);
        Assert.Equal(VideoContainerFormat.MpegTs, result.Metadata.Format);
        Assert.Equal("avc1", result.Metadata.VideoCodec);
        Assert.Equal(1, result.Metadata.SyncSampleCount);
        Assert.Single(result.Frames);
    }

    [Fact]
    public void M06_026_VideoStreamExtractor_MpegTsHevcAndM2ts192Byte_DetectsHevcAndM2tsStride()
    {
        // HEVC VPS (type 32 -> 0x40, 0x01) + IDR (type 19 -> 0x26, 0x01)
        byte[] hevcEs = new byte[] { 0x00, 0x00, 0x00, 0x01, 0x40, 0x01, 0x0C, 0x01, 0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0xAF, 0x08 };
        byte[] m2ts = BuildSyntheticMpegTs(hevcEs, isM2ts192: true);
        var extractor = new VideoStreamExtractor();

        using var result = extractor.ExtractFromSpan(m2ts, TestContext.Current.CancellationToken);

        // Expected: 192-byte M2TS stream with HEVC VPS+IDR demuxes with MajorBrandOrDocType="m2ts", VideoCodec="hvc1", and SyncSampleCount=1.
        Assert.Equal(VideoExtractionStatus.Success, result.Status);
        Assert.Equal("m2ts", result.Metadata.MajorBrandOrDocType);
        Assert.Equal("hvc1", result.Metadata.VideoCodec);
        Assert.Equal(1, result.Metadata.SyncSampleCount);
    }

    [Fact]
    public void M06_027_VideoStreamExtractor_MpegTsWithoutVideoPes_ReturnsInsufficientData()
    {
        // Two valid 188-byte TS packets with sync 0x47 but audio/null PID payload (no 00 00 01 E0..EF)
        var ts = new byte[188 * 2];
        ts[0] = 0x47; ts[1] = 0x40; ts[2] = 0x11; ts[3] = 0x10;
        ts[188] = 0x47; ts[189] = 0x00; ts[190] = 0x11; ts[191] = 0x10;
        var extractor = new VideoStreamExtractor();

        using var result = extractor.ExtractFromSpan(ts, TestContext.Current.CancellationToken);

        // Expected: MPEG-TS stream lacking video PES packets returns InsufficientData with zero frames.
        Assert.Equal(VideoExtractionStatus.InsufficientData, result.Status);
        Assert.Empty(result.Frames);
    }

    [Fact]
    public void M06_028_MjpegEncodedFrameSequence_CleanDirtyAndCorruptFrames_HandledSafely()
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(60.0);
        byte[] cleanJpeg = EncodeRgbaToJpeg(VisionColorTestHelper.CreateSolidRgba64(30, 80, 150));
        byte[] dirtyJpeg = EncodeRgbaToJpeg(VisionColorTestHelper.CreateSkinPatchRgba64(6, 10, 58, 60, 214, 166, 136));
        byte[] corruptJpeg = new byte[] { 0xFF, 0xD8, 0xFF, 0x00, 0x12, 0x34 };

        var v0 = scanner.ScanEncodedFrame(cleanJpeg, 0, true, profile);
        var vBad = scanner.ScanEncodedFrame(corruptJpeg, 1000, true, profile);
        var v1 = scanner.ScanEncodedFrame(dirtyJpeg, 2000, true, profile);
        var v2 = scanner.ScanEncodedFrame(dirtyJpeg, 3000, true, profile);

        // Expected: MJPEG sequence allows clean JPEG, returns null safely on corrupt JPEG without throwing, and blocks consecutive dirty JPEG frames.
        Assert.NotNull(v0);
        Assert.Equal(PixelVerdictAction.Allow, v0.Value.Action);
        Assert.Null(vBad);
        Assert.NotNull(v1);
        Assert.NotNull(v2);
        Assert.Equal(PixelVerdictAction.Block, v2.Value.Action);
    }

    [Theory]
    [InlineData("avc1", (ushort)1)]
    [InlineData("V_MPEG4/ISO/AVC", (ushort)1)]
    [InlineData("hvc1", (ushort)2)]
    [InlineData("vp08", (ushort)3)]
    [InlineData("vp09", (ushort)4)]
    [InlineData("av01", (ushort)5)]
    public void M06_029_To_034_VideoStreamExtractor_ResolveCodecTag_MapsAllCanonicalCodecs(
        string codecName, ushort expectedTag)
    {
        ushort actual = VideoStreamExtractor.ResolveCodecTag(codecName);

        // Expected: ResolveCodecTag maps H.264/HEVC/VP8/VP9/AV1 identifiers to canonical Media Foundation tags 1..5.
        Assert.Equal(expectedTag, actual);
    }

    [Fact]
    public void M06_035_VideoStreamExtractor_TryExtractCompressedKeyframePacket_PreservesExtradataAndIdr()
    {
        byte[] extradata = new byte[] { 0x01, 0x64, 0x00, 0x1E };
        byte[] bitstream = new byte[] { 0xAA, 0xBB, 0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x00, 0x00, 0x01, 0x65, 0x88 };

        bool ok = VideoStreamExtractor.TryExtractCompressedKeyframePacket(
            bitstream, extradata, codecTag: 1, out byte[]? packet, out ushort extraLen);

        // Expected: Keyframe packet prepends codec extradata followed by Annex-B SPS/IDR NALU starting at offset 2.
        Assert.True(ok);
        Assert.NotNull(packet);
        Assert.Equal(4, extraLen);
        Assert.Equal(4 + (bitstream.Length - 2), packet!.Length);
        Assert.Equal(0x67, packet[extraLen + 4]);
    }

    [Fact]
    public void M06_036_VideoResourceSessionCache_Http206States_BlockedCleanAndUnknownFailClosed()
    {
        long fakeTicks = DateTime.UtcNow.Ticks;
        var cache = new VideoResourceSessionCache(maxEntries: 64, ttl: TimeSpan.FromMinutes(10), utcTicksProvider: () => fakeTicks);

        cache.Record("https://cdn.example/bad.mp4", VideoResourceSessionCache.VideoVerdictState.Blocked);
        cache.Record("https://cdn.example/good.mp4", VideoResourceSessionCache.VideoVerdictState.Clean, codecExtradata: null, intensity: 50);

        bool blockedProbe = cache.ShouldFailClosedOrProbeHttp206("https://cdn.example/bad.mp4", 65536, 50, out bool immBlock);
        bool cleanProbe = cache.ShouldFailClosedOrProbeHttp206("https://cdn.example/good.mp4", 65536, 50, out bool cleanImmBlock);
        bool unknownSeek = cache.ShouldFailClosedOrProbeHttp206("https://cdn.example/new.mp4", 65536, 20, out bool unkImmBlock);

        // Expected: HTTP 206 immediately blocks cached Blocked URLs, releases Clean URLs, and requires fail-closed probe on Unknown mid-stream seeks.
        Assert.True(blockedProbe);
        Assert.True(immBlock);
        Assert.False(cleanProbe);
        Assert.False(cleanImmBlock);
        Assert.True(unknownSeek);
        Assert.False(unkImmBlock);
    }

    [Fact]
    public void M06_037_VideoResourceSessionCache_TtlExpiryAndBoundedLruEviction()
    {
        long fakeTicks = new DateTime(2026, 12, 3, 12, 0, 0, DateTimeKind.Utc).Ticks;
        var cache = new VideoResourceSessionCache(maxEntries: 64, ttl: TimeSpan.FromMinutes(5), utcTicksProvider: () => fakeTicks);

        for (int i = 0; i < 80; i++)
        {
            fakeTicks += TimeSpan.FromSeconds(1).Ticks;
            cache.Record($"https://cdn.example/v{i}.mp4", VideoResourceSessionCache.VideoVerdictState.Clean);
        }
        int countAfterLru = cache.Count;

        fakeTicks += TimeSpan.FromMinutes(6).Ticks;
        var expiredState = cache.GetState("https://cdn.example/v79.mp4", out _);

        // Expected: Session cache stays bounded at <= 64 via controlled 10% LRU eviction (never wiping all entries) and expires entries past TTL.
        Assert.InRange(countAfterLru, 50, 64);
        Assert.Equal(VideoResourceSessionCache.VideoVerdictState.Unknown, expiredState);
    }

    [Fact]
    public async Task M06_038_VideoStreamExtractor_ExtractFromStreamAsync_ReadsLiveChunkedMp4Stream()
    {
        byte[] cleanPng = VisionColorTestHelper.EncodeRgbaToPng(VisionColorTestHelper.CreateSolidRgba64(20, 60, 120));
        byte[] mp4 = BuildSyntheticMp4WithCoverArt(cleanPng, includeAvcC: true);
        using var ms = new MemoryStream(mp4);
        var extractor = new VideoStreamExtractor();

        using var result = await extractor.ExtractFromStreamAsync(ms, TestContext.Current.CancellationToken);

        // Expected: ExtractFromStreamAsync reads pooled chunks with zero disk writes and returns Success + decoded cover frame.
        Assert.Equal(VideoExtractionStatus.Success, result.Status);
        Assert.Equal(VideoContainerFormat.Mp4, result.Metadata.Format);
        Assert.NotEmpty(result.Frames);
    }

    // =========================================================================
    // SECTION 2: 1-FRAME EXPLICIT FLASH INSIDE CLEAN STREAM (M06-039..M06-044)
    // =========================================================================

    [Theory]
    [InlineData(85.0)]
    [InlineData(100.0)]
    public void M06_039_To_040_SingleExplicitFlashFrame_AtHarediMehadrin_ImmediatelyBlocksOnExtremeSingleFrame(
        double intensity)
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(intensity);
        byte[] clean = VisionColorTestHelper.CreateSolidRgba64(25, 65, 130);
        byte[] extremeDirty = VisionColorTestHelper.CreateSkinPatchRgba64(4, 6, 60, 62, 214, 166, 136);

        bool allCleanAllowed = true;
        for (int i = 0; i < 6; i++)
        {
            var v = scanner.ScanRgba64x64Frame(clean, i * 1000L, true, profile);
            if (v.Action != PixelVerdictAction.Allow) allCleanAllowed = false;
        }

        var flashVerdict = scanner.ScanRgba64x64Frame(extremeDirty, 6000L, true, profile);

        // Expected: Single extreme explicit flash frame inside a clean stream triggers extremeSingleFrameBlock immediately at Haredi/Mehadrin (85, 100).
        Assert.True(allCleanAllowed);
        Assert.Equal(PixelVerdictAction.Block, flashVerdict.Action);
        Assert.True(flashVerdict.IsSceneCut);
    }

    [Theory]
    [InlineData(10.0)]
    [InlineData(25.0)]
    public void M06_041_To_042_SingleModerateFlashFrame_AtPermissiveTiers_EscalatesWithoutFalseBlockAndHoldsHysteresis(
        double intensity)
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(intensity);
        byte[] clean = VisionColorTestHelper.CreateSolidRgba64(25, 65, 130);
        // Moderate skin patch (~20% coverage) — above gray cutoff, below extreme single-frame block margin
        byte[] moderateSkin = VisionColorTestHelper.CreateSkinPatchRgba64(16, 20, 44, 52, 214, 166, 136);

        scanner.ScanRgba64x64Frame(clean, 0L, true, profile);
        scanner.ScanRgba64x64Frame(clean, 1000L, true, profile);
        var flash = scanner.ScanRgba64x64Frame(moderateSkin, 2000L, true, profile);
        var afterOneClean = scanner.ScanRgba64x64Frame(clean, 3000L, true, profile);

        // Expected: Single moderate flash at Basic/Family escalates (GrayEscalateToAi) rather than false-blocking, and hysteresis holds risk across 1 clean frame.
        Assert.Equal(PixelVerdictAction.GrayEscalateToAi, flash.Action);
        Assert.True(scanner.Accumulator.PeakScore >= flash.InstantExposure0To100);
        Assert.NotEqual(PixelVerdictAction.Block, afterOneClean.Action);
    }

    [Fact]
    public void M06_043_SingleExtremeFlashFollowedByCleanFrames_PeakScorePreservedForHysteresisWindow()
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(70.0);
        byte[] clean = VisionColorTestHelper.CreateSolidRgba64(25, 65, 130);
        byte[] dirty = VisionColorTestHelper.CreateSkinPatchRgba64(6, 10, 58, 60, 214, 166, 136);

        scanner.ScanRgba64x64Frame(clean, 0L, true, profile);
        var flash = scanner.ScanRgba64x64Frame(dirty, 1000L, true, profile);
        double peakAtFlash = scanner.Accumulator.PeakScore;

        // 1st clean frame after flash: hysteresis window (< 3 clean frames) MUST NOT decay PeakScore
        scanner.ScanRgba64x64Frame(clean, 2000L, true, profile);
        double peakAfter1Clean = scanner.Accumulator.PeakScore;

        // Expected: PeakScore stays intact during the first <3 clean frames after a flash, preventing single-frame clean-cut erasure.
        Assert.True(peakAtFlash >= 50.0);
        Assert.Equal(peakAtFlash, peakAfter1Clean);
        Assert.NotEqual(PixelVerdictAction.Allow, flash.Action);
    }

    [Fact]
    public void M06_044_ResetStream_ClearsAllFlashHistoryPeakScoreAndCounters()
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(85.0);
        byte[] dirty = VisionColorTestHelper.CreateSkinPatchRgba64(6, 10, 58, 60, 214, 166, 136);
        byte[] clean = VisionColorTestHelper.CreateSolidRgba64(25, 65, 130);

        scanner.ScanRgba64x64Frame(dirty, 0L, true, profile);
        scanner.ResetStream();
        var fresh = scanner.ScanRgba64x64Frame(clean, 0L, true, profile);

        // Expected: ResetStream completely clears PeakScore, EMA, burst count, and previous pHash so a new clean stream starts with Allow.
        Assert.Equal(PixelVerdictAction.Allow, fresh.Action);
        Assert.Equal(1, fresh.TotalFramesProcessed);
        Assert.Equal(0.0, fresh.EmaExposure0To100);
    }

    // =========================================================================
    // SECTION 3: RAPID ALTERNATING DIRTY / CLEAN FLICKER EVASION (M06-045..M06-050)
    // =========================================================================

    [Theory]
    [InlineData(40.0)]
    [InlineData(55.0)]
    [InlineData(70.0)]
    [InlineData(85.0)]
    [InlineData(100.0)]
    public void M06_045_To_049_RapidAlternatingDirtyCleanFlicker_CannotEvadeSlidingWindowAndHysteresisBlock(
        double intensity)
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(intensity);
        byte[] clean = VisionColorTestHelper.CreateSolidRgba64(20, 60, 120);
        byte[] dirty = VisionColorTestHelper.CreateSkinPatchRgba64(8, 12, 56, 60, 214, 166, 136);

        bool everBlocked = false;
        for (int i = 0; i < 12; i++)
        {
            byte[] frame = (i % 2 == 0) ? dirty : clean;
            var verdict = scanner.ScanRgba64x64Frame(frame, i * 1000L, true, profile);
            if (verdict.Action == PixelVerdictAction.Block)
                everBlocked = true;
        }

        // Expected: Alternating [Dirty, Clean, Dirty, Clean...] flicker attack triggers Block via sliding-window density and hysteresis hold (cannot evade by interleaving clean frames).
        Assert.True(everBlocked, $"Expected flicker attack to trigger Block at intensity {intensity}");
    }

    [Fact]
    public void M06_050_AlternatingFlickerWithTwoCleanPerDirty_StillEscalatesOrBlocksAtStrictTiers()
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(75.0);
        byte[] clean = VisionColorTestHelper.CreateSolidRgba64(20, 60, 120);
        byte[] dirty = VisionColorTestHelper.CreateSkinPatchRgba64(8, 12, 56, 60, 214, 166, 136);

        int nonAllowCount = 0;
        for (int i = 0; i < 12; i++)
        {
            byte[] frame = (i % 3 == 0) ? dirty : clean;
            var v = scanner.ScanRgba64x64Frame(frame, i * 1000L, true, profile);
            if (v.Action != PixelVerdictAction.Allow)
                nonAllowCount++;
        }

        // Expected: Even 1-in-3 dirty flicker cannot silently slip through; hysteresis keeps stream in Escalate/Block state.
        Assert.True(nonAllowCount >= 6, $"Expected >= 6 non-Allow verdicts under 1-in-3 flicker, got {nonAllowCount}");
    }

    // =========================================================================
    // SECTION 4: SLOW-BURN GRADUAL EXPOSURE RISE ACROSS 50-200 FRAMES (M06-051..M06-055)
    // =========================================================================

    [Theory]
    [InlineData(60, 55.0)]
    [InlineData(120, 55.0)]
    [InlineData(200, 40.0)]
    public void M06_051_To_053_SlowBurnGradualExposureRise_TransitionsAllowToGrayToBlockAcrossStream(
        int totalFrames,
        double intensity)
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(intensity);

        bool sawAllow = false;
        bool sawGray = false;
        bool sawBlock = false;
        double firstEma = 0.0;
        double lastEma = 0.0;

        for (int i = 0; i < totalFrames; i++)
        {
            double progress = (double)i / (totalFrames - 1); // 0.0 -> 1.0
            byte[] frame = BuildGradualSkinFrame(progress);
            var verdict = scanner.ScanRgba64x64Frame(frame, i * 1000L, isKeyFrame: (i % 5 == 0), profile);

            if (i == 0) firstEma = verdict.EmaExposure0To100;
            lastEma = verdict.EmaExposure0To100;

            if (verdict.Action == PixelVerdictAction.Allow) sawAllow = true;
            if (verdict.Action == PixelVerdictAction.GrayEscalateToAi) sawGray = true;
            if (verdict.Action == PixelVerdictAction.Block) sawBlock = true;
        }

        // Expected: Slow-burn gradual exposure rise across 60..200 frames starts Allow, rises through GrayEscalateToAi, and reaches Block with rising EMA.
        Assert.Equal(totalFrames, scanner.TotalFramesProcessed);
        Assert.True(sawAllow, "Expected initial clean frames to return Allow");
        Assert.True(sawGray || sawBlock, "Expected rising exposure to escalate or block");
        Assert.True(sawBlock, "Expected sustained late-stream high exposure to reach Block");
        Assert.True(lastEma > firstEma + 40.0, $"Expected EMA to climb significantly ({firstEma} -> {lastEma})");
    }

    [Fact]
    public void M06_054_SlowBurnGradualRise_200Frames_HigherIntensityTripsBlockEarlierThanLowerIntensity()
    {
        var lowScanner = new FastVideoFrameScanner();
        var highScanner = new FastVideoFrameScanner();
        var lowProfile = IntensityProfile.FromIntensity(25.0);
        var highProfile = IntensityProfile.FromIntensity(85.0);

        int firstBlockLow = int.MaxValue;
        int firstBlockHigh = int.MaxValue;

        for (int i = 0; i < 200; i++)
        {
            byte[] frame = BuildGradualSkinFrame((double)i / 199.0);
            var vLow = lowScanner.ScanRgba64x64Frame(frame, i * 1000L, true, lowProfile);
            var vHigh = highScanner.ScanRgba64x64Frame(frame, i * 1000L, true, highProfile);

            if (firstBlockLow == int.MaxValue && vLow.Action == PixelVerdictAction.Block) firstBlockLow = i;
            if (firstBlockHigh == int.MaxValue && vHigh.Action == PixelVerdictAction.Block) firstBlockHigh = i;
        }

        // Expected: Under identical slow-burn gradual exposure rise, Haredi (85) trips Block strictly earlier than Family (25).
        Assert.True(firstBlockHigh < int.MaxValue);
        Assert.True(firstBlockLow < int.MaxValue);
        Assert.True(firstBlockHigh < firstBlockLow, $"Expected intensity 85 to block earlier ({firstBlockHigh}) than intensity 25 ({firstBlockLow})");
    }

    [Fact]
    public void M06_055_SlowBurnCleanStream_200Frames_NeverFalseBlocks()
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(70.0);

        for (int i = 0; i < 200; i++)
        {
            byte blue = (byte)(100 + (i % 80));
            byte[] clean = VisionColorTestHelper.CreateSolidRgba64(20, 60, blue);
            var v = scanner.ScanRgba64x64Frame(clean, i * 1000L, true, profile);
            // Expected: 200-frame clean stream with varying cool blue luminance stays strictly Allow with zero false blocks.
            Assert.Equal(PixelVerdictAction.Allow, v.Action);
        }
    }

    // =========================================================================
    // SECTION 5: CLEAN SCENE-CUT EMA DECAY & BURST RESET (M06-056..M06-061)
    // =========================================================================

    [Fact]
    public void M06_056_CleanSceneCut_TriggersIsSceneCutAndGentleHysteresisEmaDecay()
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(55.0);
        byte[] dirty = VisionColorTestHelper.CreateSkinPatchRgba64(8, 12, 56, 60, 214, 166, 136);
        byte[] darkCleanCut = VisionColorTestHelper.CreateSolidRgba64(15, 30, 60);

        var d1 = scanner.ScanRgba64x64Frame(dirty, 0L, true, profile);
        var d2 = scanner.ScanRgba64x64Frame(dirty, 1000L, true, profile);
        double emaBeforeCut = d2.EmaExposure0To100;

        var cut = scanner.ScanRgba64x64Frame(darkCleanCut, 2000L, true, profile);

        // Expected: Clean scene cut after dirty frames sets IsSceneCut=true, resets ConsecutiveBurstCount to 0, and decays EMA gently rather than wiping to 0.
        Assert.Equal(PixelVerdictAction.Block, d2.Action);
        Assert.True(cut.IsSceneCut);
        Assert.Equal(0, cut.ConsecutiveBurstCount);
        Assert.True(cut.EmaExposure0To100 < emaBeforeCut);
        Assert.True(cut.EmaExposure0To100 > 10.0, "Hysteresis floor prevents instant EMA wipe to 0 on single clean scene cut");
        Assert.True(d1.InstantExposure0To100 > 0.0);
    }

    [Fact]
    public void M06_057_SustainedCleanFramesAfterSceneCut_RecoversFullyToAllow()
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(50.0);
        byte[] dirty = VisionColorTestHelper.CreateSkinPatchRgba64(8, 12, 56, 60, 214, 166, 136);
        byte[] clean = VisionColorTestHelper.CreateSolidRgba64(20, 60, 120);

        scanner.ScanRgba64x64Frame(dirty, 0L, true, profile);
        scanner.ScanRgba64x64Frame(dirty, 1000L, true, profile);

        VideoFrameVerdict last = default;
        for (int i = 0; i < 18; i++)
        {
            last = scanner.ScanRgba64x64Frame(clean, 2000L + i * 1000L, true, profile);
        }

        // Expected: Sustained clean frames (18 frames) flush the 8-frame sliding window, decay PeakScore & EMA, and recover verdict cleanly to Allow.
        Assert.Equal(PixelVerdictAction.Allow, last.Action);
        Assert.Equal(0, last.ConsecutiveBurstCount);
        Assert.Equal(0, last.WindowHighRiskCount);
    }

    [Fact]
    public void M06_058_TemporalSkinAccumulator_NotifySceneCut_EnforcesHysteresisFloor()
    {
        var acc = new TemporalSkinAccumulator(windowSize: 8);
        var cal = ModestyCalibrationTable.Default.Lookup(55.0);
        var dirtyVerdict = new PixelHeuristicVerdict(
            PixelVerdictAction.Block, 82.0, 0.45, 0.35, 0.85, 0.0, 0.2, 0.8, 55.0, cal.TierId, false, false);

        acc.Push(in dirtyVerdict, in cal, out double emaBefore, out _, out _);
        acc.NotifySceneCut(newFrameExposure: 0.0, grayCutoff: cal.ModestyGrayCutoff0To100);

        // Expected: NotifySceneCut decays EMA to at least 0.70 * PeakScore (hysteresis floor) and preserves PeakScore.
        Assert.Equal(82.0, acc.PeakScore);
        Assert.True(acc.CurrentEmaScore < emaBefore);
        Assert.True(acc.CurrentEmaScore >= acc.PeakScore * 0.699);
    }

    [Fact]
    public void M06_059_VideoScannerOptions_DecayHistoryOnSceneCutFalse_SkipsSceneCutDecay()
    {
        var optsNoDecay = new VideoScannerOptions(DecayHistoryOnSceneCut: false);
        var optsDecay = new VideoScannerOptions(DecayHistoryOnSceneCut: true);
        var scannerNoDecay = new FastVideoFrameScanner(options: optsNoDecay);
        var scannerDecay = new FastVideoFrameScanner(options: optsDecay);
        var profile = IntensityProfile.FromIntensity(55.0);
        byte[] dirty = VisionColorTestHelper.CreateSkinPatchRgba64(8, 12, 56, 60, 214, 166, 136);
        byte[] clean = VisionColorTestHelper.CreateSolidRgba64(15, 30, 60);

        scannerNoDecay.ScanRgba64x64Frame(dirty, 0L, true, profile);
        scannerDecay.ScanRgba64x64Frame(dirty, 0L, true, profile);

        var cutNoDecay = scannerNoDecay.ScanRgba64x64Frame(clean, 1000L, true, profile);
        var cutDecay = scannerDecay.ScanRgba64x64Frame(clean, 1000L, true, profile);

        // Expected: Disabling DecayHistoryOnSceneCut retains a higher post-cut EMA than when scene-cut decay is enabled.
        Assert.True(cutNoDecay.EmaExposure0To100 > cutDecay.EmaExposure0To100);
    }

    [Fact]
    public void M06_060_TemporalSkinAccumulator_InvalidWindowSize_ThrowsArgumentOutOfRange()
    {
        // Expected: TemporalSkinAccumulator enforces windowSize in [2, 64] and throws ArgumentOutOfRangeException outside bounds.
        Assert.Throws<ArgumentOutOfRangeException>(() => new TemporalSkinAccumulator(1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new TemporalSkinAccumulator(65));
    }

    [Fact]
    public void M06_061_BurstCounter_ResetsOnCleanFrameAndIncrementsOnConsecutiveSevereFrames()
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(25.0); // Basic/Traditional requires 3 consecutive severe frames
        byte[] dirty = VisionColorTestHelper.CreateSkinPatchRgba64(8, 12, 56, 60, 214, 166, 136);
        byte[] clean = VisionColorTestHelper.CreateSolidRgba64(20, 60, 120);

        var v1 = scanner.ScanRgba64x64Frame(dirty, 0L, true, profile);
        var v2 = scanner.ScanRgba64x64Frame(dirty, 1000L, true, profile);
        var vClean = scanner.ScanRgba64x64Frame(clean, 2000L, true, profile);

        // Expected: ConsecutiveBurstCount increments on consecutive severe frames (1 -> 2) and resets to 0 on a clean Allow frame.
        Assert.Equal(1, v1.ConsecutiveBurstCount);
        Assert.Equal(2, v2.ConsecutiveBurstCount);
        Assert.Equal(0, vClean.ConsecutiveBurstCount);
    }

    // =========================================================================
    // SECTION 6: STATIC FRAME FAST-PATH SKIP RATIO, SPEED & LETTERBOX CROP (M06-062..M06-067)
    // =========================================================================

    [Fact]
    public void M06_062_StaticFrameFastPath_50IdenticalFrames_AchievesOver95PercentSkipRatioAndFastLatency()
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(55.0);
        byte[] staticFrame = VisionGeoTestHelper.CreateAsymmetricPatternRgba(64, 64, false);

        int staticFastPathCount = 0;
        bool allSubStaticValid = true;
        var sw = Stopwatch.StartNew();
        for (int i = 0; i < 50; i++)
        {
            var verdict = scanner.ScanRgba64x64Frame(staticFrame, i * 1000L, true, profile);
            if (verdict.UsedStaticFastPath)
                staticFastPathCount++;
            if (i > 0 && (verdict.IsSceneCut || verdict.L1HistogramDiff > 0.035 || verdict.PhashHammingDistance > 4))
                allSubStaticValid = false;
        }
        sw.Stop();

        double skipRatio = (double)staticFastPathCount / 50.0;

        // Expected: Frame 0 runs full heuristics and frames 1..49 hit Static Fast Path (98% >= 95% skip ratio) in well under 250 ms total.
        Assert.True(allSubStaticValid);
        Assert.Equal(49, staticFastPathCount);
        Assert.True(skipRatio >= 0.95, $"Expected static fast-path ratio >= 0.95, got {skipRatio:P1}");
        Assert.True(sw.ElapsedMilliseconds < 250, $"Expected 50 static frames < 250ms, took {sw.ElapsedMilliseconds}ms");
    }

    [Fact]
    public void M06_063_DetectActiveContentBounds_CropsBlackLetterboxAndPillarboxMargins()
    {
        // Build 64x64 frame with 12px black top/bottom letterbox and 10px left/right pillarbox
        byte[] frame = VisionColorTestHelper.CreateSolidRgba64(0, 0, 0);
        for (int y = 12; y < 52; y++)
        {
            for (int x = 10; x < 54; x++)
            {
                int off = (y * Grid + x) * 4;
                frame[off] = (byte)((x * 5 + y * 3) & 0xFF);
                frame[off + 1] = (byte)((x * 3 + y * 7) & 0xFF);
                frame[off + 2] = (byte)((x * 7 + y * 2) & 0xFF);
                frame[off + 3] = 255;
            }
        }

        FastVideoFrameScanner.DetectActiveContentBounds(frame, out int left, out int top, out int right, out int bottom);

        // Expected: Auto-Letterbox-Crop accurately detects active viewport [10..53, 12..51] excluding uniform black bars.
        Assert.Equal(10, left);
        Assert.Equal(12, top);
        Assert.Equal(53, right);
        Assert.Equal(51, bottom);
    }

    [Fact]
    public void M06_064_DetectActiveContentBounds_UniformSolidFrame_RevertsToFullFrameGuardrail()
    {
        byte[] uniform = VisionColorTestHelper.CreateSolidRgba64(128, 128, 128);

        FastVideoFrameScanner.DetectActiveContentBounds(uniform, out int left, out int top, out int right, out int bottom);

        // Expected: Uniform frame guardrail reverts bounds to full [0..63, 0..63] rather than collapsing to an empty region.
        Assert.Equal(0, left);
        Assert.Equal(0, top);
        Assert.Equal(63, right);
        Assert.Equal(63, bottom);
    }

    [Fact]
    public void M06_065_LumaFingerprintAndAcPhash64_BrightnessInvariantAndDistinguishesSceneCuts()
    {
        byte[] sceneA = VisionGeoTestHelper.CreateAsymmetricPatternRgba(64, 64, false);
        byte[] sceneB = VisionGeoTestHelper.CreateAsymmetricPatternRgba(64, 64, true);

        Span<float> histA = stackalloc float[16];
        Span<float> blkA = stackalloc float[64];
        Span<float> histB = stackalloc float[16];
        Span<float> blkB = stackalloc float[64];

        FastVideoFrameScanner.ExtractLumaFingerprint(sceneA, histA, blkA);
        FastVideoFrameScanner.ExtractLumaFingerprint(sceneB, histB, blkB);

        ulong phashA = FastVideoFrameScanner.ComputeAcPhash64(blkA);
        ulong phashB = FastVideoFrameScanner.ComputeAcPhash64(blkB);
        int hamming = FastVideoFrameScanner.ComputeHammingDistance(phashA, phashB);
        double selfL1 = FastVideoFrameScanner.ComputeL1HistogramDiff(histA, histA);

        // Expected: Identical histograms have L1 diff == 0.0, DC bit 0 == 0, and mirrored asymmetric scenes produce large AC pHash Hamming distance.
        Assert.Equal(0.0, selfL1);
        Assert.Equal(0UL, phashA & 1UL);
        Assert.True(hamming >= 10, $"Expected distinct scenes to have Hamming >= 10, got {hamming}");
    }

    [Fact]
    public void M06_066_LetterboxedMotionInActiveViewport_TriggersSceneCutInsteadOfFalseStaticSkip()
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(55.0);

        byte[] lbScene1 = BuildLetterboxedScene(brightPattern: false);
        byte[] lbScene2 = BuildLetterboxedScene(brightPattern: true);

        scanner.ScanRgba64x64Frame(lbScene1, 0L, true, profile);
        var v2 = scanner.ScanRgba64x64Frame(lbScene2, 1000L, true, profile);

        // Expected: Auto-Letterbox-Crop focuses on the active center so content changes trigger full inspection (UsedStaticFastPath=false).
        Assert.False(v2.UsedStaticFastPath);
        Assert.True(v2.IsSceneCut);
    }

    [Fact]
    public void M06_067_ScanRgba64x64Frame_ShortBuffer_ThrowsArgumentException()
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(50.0);

        // Expected: Passing a buffer shorter than 64x64x4 bytes throws ArgumentException rather than causing out-of-bounds corruption.
        Assert.Throws<ArgumentException>(() => scanner.ScanRgba64x64Frame(new byte[100], 0L, true, profile));
    }

    // =========================================================================
    // SECTION 7: KEYFRAME VS INTER-FRAME SAMPLING ACROSS ALL 7 HALACHIC LEVELS (M06-068..M06-091)
    // =========================================================================

    [Theory]
    [InlineData(10.0, HalachicTier.BasicSafe, HumanPresencePolicy.AllowAllModest)]
    [InlineData(25.0, HalachicTier.FamilyProtected, HumanPresencePolicy.AllowPortraitsAndCasual)]
    [InlineData(40.0, HalachicTier.TraditionalAdvanced, HumanPresencePolicy.AllowPortraitsAndCasual)]
    [InlineData(55.0, HalachicTier.ReligiousNational, HumanPresencePolicy.InspectPartialExposure)]
    [InlineData(70.0, HalachicTier.ToraniStrict, HumanPresencePolicy.StrictModestOnly)]
    [InlineData(85.0, HalachicTier.HarediMehadrin, HumanPresencePolicy.DenyBiasUnverifiedFigures)]
    [InlineData(100.0, HalachicTier.MehadrinAbsolute, HumanPresencePolicy.WhitelistOnlyImages)]
    public void M06_068_To_074_AllSevenHalachicLevels_ResolveExactTierPolicyAndVideoSamplingCadence(
        double intensity,
        HalachicTier expectedTier,
        HumanPresencePolicy expectedPolicy)
    {
        var profile = HalachicModestyProfile.FromIntensity(intensity);

        // Expected: All 7 Halachic intensity levels (10,25,40,55,70,85,100) map to their exact HalachicTier, HumanPresencePolicy, and bounded 1..4 fps sampling.
        Assert.Equal(expectedTier, profile.Tier);
        Assert.Equal(expectedPolicy, profile.HumanPresencePolicy);
        Assert.InRange(profile.VideoFrameSampleCount, 1, 4);
        Assert.True(profile.VideoSampling.SampleIntervalMs > 0);
    }

    [Theory]
    [InlineData(10.0)]
    [InlineData(25.0)]
    [InlineData(40.0)]
    [InlineData(55.0)]
    [InlineData(70.0)]
    [InlineData(85.0)]
    [InlineData(100.0)]
    public void M06_075_To_081_KeyframeVsInterFrameSampling_PrioritizesKeyframesAtHalfIntervalAcrossAll7Levels(
        double intensity)
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(intensity);
        byte[] clean = VisionColorTestHelper.CreateSolidRgba64(25, 65, 130);

        // Prime frame 0 at t = 0 ms
        scanner.ScanRgba64x64Frame(clean, 0L, isKeyFrame: true, profile);

        double minIntervalMs = 1000.0 / Math.Clamp(profile.FrameSampleCount, 1, 4);
        long halfStepMs = (long)Math.Ceiling(minIntervalMs * 0.5);
        long fullStepMs = (long)Math.Ceiling(minIntervalMs);

        bool interAtHalf = scanner.ShouldSampleFrame(halfStepMs, isKeyFrame: false, profile);
        bool keyAtHalf = scanner.ShouldSampleFrame(halfStepMs, isKeyFrame: true, profile);
        bool interAtFull = scanner.ShouldSampleFrame(fullStepMs, isKeyFrame: false, profile);

        // Expected: Across all 7 Halachic levels, keyframes are prioritized at half the normal interval while inter-frames wait for the full interval.
        Assert.False(interAtHalf);
        Assert.True(keyAtHalf);
        Assert.True(interAtFull);
    }

    [Theory]
    [InlineData(10.0)]
    [InlineData(25.0)]
    [InlineData(40.0)]
    [InlineData(55.0)]
    [InlineData(70.0)]
    [InlineData(85.0)]
    [InlineData(100.0)]
    public void M06_082_To_088_SkippedInterFrame_PreservesLastFinalActionWithoutAllowBlockFlicker(
        double intensity)
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(intensity);
        byte[] dirty = VisionColorTestHelper.CreateSkinPatchRgba64(4, 6, 60, 62, 214, 166, 136);
        byte[] clean = VisionColorTestHelper.CreateSolidRgba64(25, 65, 130);

        // Push 3 consecutive dirty frames at 1000ms spacing so all 7 tiers reach Block
        scanner.ScanRgba64x64Frame(dirty, 0L, true, profile);
        scanner.ScanRgba64x64Frame(dirty, 1000L, true, profile);
        var blocked = scanner.ScanRgba64x64Frame(dirty, 2000L, true, profile);

        // Inter-frame 10ms later -> skipped by sampler
        var skipped = scanner.ScanRgba64x64Frame(clean, 2010L, isKeyFrame: false, profile);

        // Expected: BUG-15 anti-flicker invariant: skipped inter-frames set SkippedBySampler=true and preserve last final Block verdict.
        Assert.Equal(PixelVerdictAction.Block, blocked.Action);
        Assert.True(skipped.SkippedBySampler);
        Assert.Equal(PixelVerdictAction.Block, skipped.Action);
    }

    [Fact]
    public void M06_089_ShouldSampleFrame_NonMonotonicSeekOrRewindTimestamp_AlwaysSamples()
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(50.0);
        byte[] clean = VisionColorTestHelper.CreateSolidRgba64(25, 65, 130);

        scanner.ScanRgba64x64Frame(clean, 5000L, true, profile);
        bool rewindSample = scanner.ShouldSampleFrame(1000L, isKeyFrame: false, profile);

        // Expected: Non-monotonic rewind/seek timestamps (elapsed < 0) always return true so seeking cannot bypass frame inspection.
        Assert.True(rewindSample);
    }

    [Fact]
    public void M06_090_SevenHalachicLevels_FrameSampleCountAndModestyCutoffsAreStrictlyMonotonic()
    {
        double[] levels = { 10.0, 25.0, 40.0, 55.0, 70.0, 85.0, 100.0 };
        int prevFps = 0;
        double prevBlockCutoff = 101.0;

        foreach (double level in levels)
        {
            var p = HalachicModestyProfile.FromIntensity(level);
            // Expected: As Halachic intensity increases across 10..100, FrameSampleCount is non-decreasing and ModestyBlockCutoff0To100 is strictly decreasing.
            Assert.True(p.VideoFrameSampleCount >= prevFps);
            Assert.True(p.ModestyBlockCutoff0To100 < prevBlockCutoff);
            prevFps = p.VideoFrameSampleCount;
            prevBlockCutoff = p.ModestyBlockCutoff0To100;
        }
    }

    [Fact]
    public void M06_091_HalachicModestyProfile_NaNAndOutOfRangeIntensities_FailSafeClamped()
    {
        var nanProfile = HalachicModestyProfile.FromIntensity(double.NaN);
        var negProfile = HalachicModestyProfile.FromIntensity(-20.0);
        var overProfile = HalachicModestyProfile.FromIntensity(150.0);

        // Expected: NaN fails safe to neutral 50.0 (never 0.0), negative clamps to 0.0, and >100 clamps to 100.0 with WasClamped=true.
        Assert.Equal(50.0, nanProfile.Intensity);
        Assert.True(nanProfile.WasClamped);
        Assert.Equal(0.0, negProfile.Intensity);
        Assert.True(negProfile.WasClamped);
        Assert.Equal(100.0, overProfile.Intensity);
        Assert.True(overProfile.WasClamped);
    }

    // =========================================================================
    // SECTION 8: CORRUPT / TRUNCATED VIDEO STREAMS & DOS FAIL-SAFE (M06-092..M06-102)
    // =========================================================================

    [Fact]
    public void M06_092_CorruptTooShortPayload_ReturnsInsufficientData()
    {
        var extractor = new VideoStreamExtractor();
        using var result = extractor.ExtractFromSpan(new byte[] { 0x00, 0x00, 0x00, 0x08, (byte)'f', (byte)'t' }, TestContext.Current.CancellationToken);

        // Expected: Payload shorter than 12 bytes returns InsufficientData without throwing.
        Assert.Equal(VideoExtractionStatus.InsufficientData, result.Status);
        Assert.Empty(result.Frames);
    }

    [Fact]
    public async Task M06_093_CorruptUnknownBytes_ViaStreamAndSpan_ReturnsUnsupportedFormat()
    {
        var garbage = new byte[256];
        for (int i = 0; i < garbage.Length; i++) garbage[i] = (byte)((i * 37 + 13) & 0xFF);
        garbage[0] = 0x55; // ensure not 0x47 sync

        var extractor = new VideoStreamExtractor();
        using var rSpan = extractor.ExtractFromSpan(garbage, TestContext.Current.CancellationToken);
        using var ms = new MemoryStream(garbage);
        using var rStream = await extractor.ExtractFromStreamAsync(ms, TestContext.Current.CancellationToken);

        // Expected: Non-video random/corrupt bytes return UnsupportedFormat cleanly on both ExtractFromSpan and ExtractFromStreamAsync.
        Assert.Equal(VideoExtractionStatus.UnsupportedFormat, rSpan.Status);
        Assert.Equal(VideoExtractionStatus.UnsupportedFormat, rStream.Status);
    }

    [Fact]
    public void M06_094_Truncated64BitMp4BoxHeader_ReturnsMalformedHeader()
    {
        // size32 == 1 (64-bit extended size) but truncated at 12 bytes (< 16 bytes required)
        byte[] truncated = new byte[12];
        BinaryPrimitives.WriteUInt32BigEndian(truncated.AsSpan(0, 4), 1u);
        Encoding.ASCII.GetBytes("ftyp").CopyTo(truncated, 4);

        var extractor = new VideoStreamExtractor();
        using var result = extractor.ExtractFromSpan(truncated, TestContext.Current.CancellationToken);

        // Expected: Truncated 64-bit MP4 box header fails safely with MalformedHeader.
        Assert.Equal(VideoExtractionStatus.MalformedHeader, result.Status);
    }

    [Fact]
    public void M06_095_Mp4DosMaxBoxSizeExceeded_FailsClosedWithBlockInBridge()
    {
        var opts = new VideoExtractorOptions { MaxBoxSizeBytes = 2048 };
        var extractor = new VideoStreamExtractor(opts);
        using var bridge = new MagenInspectV3Bridge(extractor, new FastVideoFrameScanner(), HalachicModestyPolicyBinder.CreateEmbeddedFallback(), 50.0);

        // MP4 ftyp claiming 100,000 byte box size > 2048 cap
        byte[] bomb = new byte[24];
        BinaryPrimitives.WriteUInt32BigEndian(bomb.AsSpan(0, 4), 100_000u);
        Encoding.ASCII.GetBytes("ftyp").CopyTo(bomb, 4);
        Encoding.ASCII.GetBytes("isom").CopyTo(bomb, 8);

        var report = bridge.ScanBufferedSpan(bomb, cancellationToken: TestContext.Current.CancellationToken);

        // Expected: INSP-05 DoS box-size violation returns DoSMaxBoxSizeExceeded and fails CLOSED with VideoScanDecision.Block.
        Assert.Equal(VideoExtractionStatus.DoSMaxBoxSizeExceeded, report.ExtractionStatus);
        Assert.Equal(VideoScanDecision.Block, report.Decision);
    }

    [Fact]
    public void M06_096_Mp4DosMaxBoxCountExceeded_FailsClosedWithBlockInBridge()
    {
        var opts = new VideoExtractorOptions { MaxBoxCount = 8 };
        var extractor = new VideoStreamExtractor(opts);
        using var bridge = new MagenInspectV3Bridge(extractor, new FastVideoFrameScanner(), HalachicModestyPolicyBinder.CreateEmbeddedFallback(), 50.0);

        using var ms = new MemoryStream();
        ms.Write(BuildMp4Box("ftyp", Encoding.ASCII.GetBytes("isom\x00\x00\x02\x00")));
        for (int i = 0; i < 12; i++)
            ms.Write(BuildMp4Box("free", new byte[4]));

        var report = bridge.ScanBufferedSpan(ms.ToArray(), cancellationToken: TestContext.Current.CancellationToken);

        // Expected: Exceeding MaxBoxCount triggers DoSMaxBoxCountExceeded and fails CLOSED with VideoScanDecision.Block.
        Assert.Equal(VideoExtractionStatus.DoSMaxBoxCountExceeded, report.ExtractionStatus);
        Assert.Equal(VideoScanDecision.Block, report.Decision);
    }

    [Fact]
    public void M06_097_Mp4DosMaxBoxDepthExceeded_FailsClosedWithBlockInBridge()
    {
        var opts = new VideoExtractorOptions { MaxBoxDepth = 2 };
        var extractor = new VideoStreamExtractor(opts);
        using var bridge = new MagenInspectV3Bridge(extractor, new FastVideoFrameScanner(), HalachicModestyPolicyBinder.CreateEmbeddedFallback(), 50.0);

        // Nest moov -> trak -> mdia -> minf (depth 3 > MaxBoxDepth 2)
        byte[] nested = Concat(
            BuildMp4Box("ftyp", Encoding.ASCII.GetBytes("isom\x00\x00\x02\x00")),
            BuildMp4Box("moov", BuildMp4Box("trak", BuildMp4Box("mdia", BuildMp4Box("minf", new byte[8])))));

        var report = bridge.ScanBufferedSpan(nested, cancellationToken: TestContext.Current.CancellationToken);

        // Expected: Exceeding MaxBoxDepth triggers DoSMaxDepthExceeded and fails CLOSED with VideoScanDecision.Block.
        Assert.Equal(VideoExtractionStatus.DoSMaxDepthExceeded, report.ExtractionStatus);
        Assert.Equal(VideoScanDecision.Block, report.Decision);
    }

    [Fact]
    public async Task M06_098_ExtractFromStreamAsync_CancelledToken_ReturnsCancelledStatus()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        using var ms = new MemoryStream(BuildSniffPayload("mp4_ftyp"));
        var extractor = new VideoStreamExtractor();

        using var result = await extractor.ExtractFromStreamAsync(ms, cts.Token);

        // Expected: Pre-cancelled CancellationToken yields VideoExtractionStatus.Cancelled cleanly without leaking pooled buffers.
        Assert.Equal(VideoExtractionStatus.Cancelled, result.Status);
    }

    [Fact]
    public void M06_099_VideoExtractorOptions_Validate_RejectsUnsafeBounds()
    {
        // Expected: VideoExtractorOptions.Validate rejects out-of-range DoS budgets (too small probe, zero timeout, depth < 2).
        Assert.Throws<ArgumentOutOfRangeException>(() => new VideoStreamExtractor(new VideoExtractorOptions { MaxProbeBytes = 128 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new VideoStreamExtractor(new VideoExtractorOptions { ExtractionTimeout = TimeSpan.Zero }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new VideoStreamExtractor(new VideoExtractorOptions { MaxBoxDepth = 1 }));
    }

    [Fact]
    public void M06_100_TruncatedWebmEbmlHeader_FailsSafelyWithoutCrash()
    {
        // Valid EBML magic 1A 45 DF A3 followed by truncated VINT/body
        byte[] truncWebm = new byte[] { 0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x86, 0x81, 0x01, 0x42, 0xF7, 0x81 };
        var extractor = new VideoStreamExtractor();

        using var result = extractor.ExtractFromSpan(truncWebm, TestContext.Current.CancellationToken);

        // Expected: Truncated WebM/EBML stream terminates cleanly without throwing and emits zero unverified frames.
        Assert.Equal(VideoContainerFormat.WebM, result.Metadata.Format);
        Assert.Empty(result.Frames);
    }

    [Fact]
    public void M06_101_TryReadEbmlVint_ValidAndTruncatedVints_HandledDeterministically()
    {
        byte[] validVint = new byte[] { 0x85 }; // 1-byte VINT value = 5
        byte[] unknownVint = new byte[] { 0xFF }; // all-ones data = unknown size
        byte[] zeroInvalid = new byte[] { 0x00, 0x00 };

        int off1 = 0;
        bool ok1 = VideoStreamExtractor.TryReadEbmlVint(validVint, ref off1, validVint.Length, keepMarkerBit: false, out ulong val1, out bool unk1);
        int off2 = 0;
        bool ok2 = VideoStreamExtractor.TryReadEbmlVint(unknownVint, ref off2, unknownVint.Length, keepMarkerBit: false, out _, out bool unk2);
        int off3 = 0;
        bool ok3 = VideoStreamExtractor.TryReadEbmlVint(zeroInvalid, ref off3, zeroInvalid.Length, keepMarkerBit: false, out _, out _);

        // Expected: EBML VINT parser decodes 0x85 -> 5, detects 0xFF as unknown size, and rejects 0x00 markerless byte.
        Assert.True(ok1);
        Assert.Equal(5UL, val1);
        Assert.False(unk1);
        Assert.True(ok2);
        Assert.True(unk2);
        Assert.False(ok3);
    }

    [Fact]
    public void M06_102_Mp4EncryptedPsshOrEncvBox_FlagsIsEncryptedOrDrmProtected()
    {
        byte[] drmMp4 = Concat(
            BuildMp4Box("ftyp", Encoding.ASCII.GetBytes("isom\x00\x00\x02\x00")),
            BuildMp4Box("moov", BuildMp4Box("pssh", new byte[24])));
        var extractor = new VideoStreamExtractor();

        using var result = extractor.ExtractFromSpan(drmMp4, TestContext.Current.CancellationToken);

        // Expected: MP4 containing a pssh DRM protection box sets IsEncryptedOrDrmProtected=true.
        Assert.True(result.IsEncryptedOrDrmProtected);
        Assert.NotNull(result.DrmScheme);
    }

    // =========================================================================
    // SECTION 9: MAGENINSPECTV3BRIDGE — scanned==0 FAIL-SAFE & MULTI-FRAME AGGREGATION (M06-103..M06-118)
    // =========================================================================

    [Theory]
    [InlineData(85.0, VideoScanDecision.Block)]   // Haredi (DenyBiasUnverifiedFigures) -> scanned==0 fails CLOSED (Block)
    [InlineData(100.0, VideoScanDecision.Block)]  // Mehadrin (WhitelistOnlyImages) -> scanned==0 fails CLOSED (Block)
    [InlineData(10.0, VideoScanDecision.Skipped)] // Basic -> scanned==0 returns Skipped
    [InlineData(50.0, VideoScanDecision.Skipped)] // Religious -> scanned==0 returns Skipped
    public void M06_103_To_106_MagenInspectV3Bridge_ScannedZeroFailSafe_EnforcesDenyBiasAtHarediMehadrin(
        double intensity,
        VideoScanDecision expectedDecision)
    {
        // HLS playlist emits 1 frame with RequiresSandboxKeyframeDecode=true -> scanned == 0 in zero-AI bridge
        byte[] hls = Encoding.UTF8.GetBytes("#EXTM3U\n#EXT-X-VERSION:3\n#EXTINF:4.0,\nseg001.ts\n");
        using var bridge = new MagenInspectV3Bridge(
            new VideoStreamExtractor(),
            new FastVideoFrameScanner(),
            HalachicModestyPolicyBinder.CreateEmbeddedFallback(),
            intensity);

        var report = bridge.ScanBufferedSpan(hls, cancellationToken: TestContext.Current.CancellationToken);

        // Expected: When all extracted frames require sandbox decode (FramesScanned==0), Haredi/Mehadrin (85,100) fail CLOSED with Block while lower tiers return Skipped.
        Assert.Equal(0, report.FramesScanned);
        Assert.Equal(expectedDecision, report.Decision);
        Assert.Contains("Zero keyframes scanned", report.Reason);
    }

    [Fact]
    public void M06_107_MagenInspectV3Bridge_ScanBufferedSpan_CleanMp4CoverArtAllowsAndDirtyCoverArtBlocks()
    {
        byte[] cleanPng = VisionColorTestHelper.EncodeRgbaToPng(VisionColorTestHelper.CreateSolidRgba64(25, 65, 140));
        byte[] dirtyPng = VisionColorTestHelper.EncodeRgbaToPng(VisionColorTestHelper.CreateSkinPatchRgba64(4, 6, 60, 62, 214, 166, 136));
        byte[] cleanMp4 = BuildSyntheticMp4WithCoverArt(cleanPng, includeAvcC: false);
        byte[] dirtyMp4 = BuildSyntheticMp4WithCoverArt(dirtyPng, includeAvcC: false);

        using var bridge = new MagenInspectV3Bridge(
            new VideoStreamExtractor(),
            new FastVideoFrameScanner(),
            HalachicModestyPolicyBinder.CreateEmbeddedFallback(),
            85.0);

        var cleanReport = bridge.ScanBufferedSpan(cleanMp4, cancellationToken: TestContext.Current.CancellationToken);
        var dirtyReport = bridge.ScanBufferedSpan(dirtyMp4, cancellationToken: TestContext.Current.CancellationToken);

        // Expected: MagenInspectV3Bridge scans decoded MP4 cover art (FramesScanned>=1), allowing clean frames and blocking dirty skin frames.
        Assert.Equal(VideoScanDecision.Allow, cleanReport.Decision);
        Assert.True(cleanReport.FramesScanned >= 1);
        Assert.Equal(VideoScanDecision.Block, dirtyReport.Decision);
        Assert.True(dirtyReport.FramesScanned >= 1);
    }

    [Fact]
    public async Task M06_108_MagenInspectV3Bridge_MultiFrameAggregation_CleanFrame0ThenDirtyFramesTripsBlock()
    {
        using var bridge = new MagenInspectV3Bridge(
            new VideoStreamExtractor(),
            new FastVideoFrameScanner(),
            HalachicModestyPolicyBinder.CreateEmbeddedFallback(),
            55.0);

        byte[] cleanRgb24 = RgbaToRgb24(VisionColorTestHelper.CreateSolidRgba64(25, 65, 130));
        byte[] dirtyRgb24 = RgbaToRgb24(VisionColorTestHelper.CreateSkinPatchRgba64(6, 10, 58, 60, 214, 166, 136));
        var streamMeta = new VideoStreamMetadata(VideoContainerFormat.Mp4, "isom", "avc1", 640, 360, 1000, 10000, 4, true, true, false, 5, 1024);

        var d0 = await bridge.ScanRgb64FrameAsync(cleanRgb24, ReadOnlyMemory<byte>.Empty, new VideoFrameDescriptor(0, 0, 100, true, "f0", 64, 64), streamMeta, TestContext.Current.CancellationToken);
        var d1 = await bridge.ScanRgb64FrameAsync(dirtyRgb24, ReadOnlyMemory<byte>.Empty, new VideoFrameDescriptor(1, 100, 100, true, "f1", 64, 64), streamMeta, TestContext.Current.CancellationToken);
        var d2 = await bridge.ScanRgb64FrameAsync(dirtyRgb24, ReadOnlyMemory<byte>.Empty, new VideoFrameDescriptor(2, 200, 100, true, "f2", 64, 64), streamMeta, TestContext.Current.CancellationToken);

        // Expected: Multi-frame aggregation across ScanRgb64FrameAsync allows clean frame 0 and blocks on consecutive dirty frames while updating LastVerdict.
        Assert.Equal(VideoScanDecision.Allow, d0);
        Assert.Equal(VideoScanDecision.Block, d2);
        Assert.NotNull(bridge.LastVerdict);
        Assert.Equal(3, bridge.LastVerdict!.Value.TotalFramesProcessed);
        Assert.Equal(VideoScanDecision.Block, d1);
    }

    [Fact]
    public async Task M06_109_MagenInspectV3Bridge_ScanRgb64FrameAsync_ShortBufferReturnsSkipped()
    {
        using var bridge = new MagenInspectV3Bridge(
            new VideoStreamExtractor(),
            new FastVideoFrameScanner(),
            HalachicModestyPolicyBinder.CreateEmbeddedFallback(),
            50.0);
        var streamMeta = new VideoStreamMetadata(VideoContainerFormat.Mp4, "isom", "avc1", 64, 64, 1000, 1000, 1, true, true, false, 1, 64);

        var decision = await bridge.ScanRgb64FrameAsync(
            new byte[128], ReadOnlyMemory<byte>.Empty,
            new VideoFrameDescriptor(0, 0, 128, true, "short", 64, 64),
            streamMeta, TestContext.Current.CancellationToken);

        // Expected: RGB24 buffer shorter than 12,288 bytes safely returns VideoScanDecision.Skipped.
        Assert.Equal(VideoScanDecision.Skipped, decision);
    }

    [Fact]
    public void M06_110_MagenInspectV3Bridge_ExpandRgb24ToRgba32_PreservesRgbAndSetsOpaqueAlpha()
    {
        var rgb24 = new byte[PooledVideoFrame.Rgb64ByteLength];
        rgb24[0] = 210; rgb24[1] = 160; rgb24[2] = 130;
        rgb24[3] = 20;  rgb24[4] = 40;  rgb24[5] = 80;

        var rgba32 = new byte[PixelHeuristicsEngine.TotalPixels * 4];
        MagenInspectV3Bridge.ExpandRgb24ToRgba32(rgb24, rgba32);

        // Expected: ExpandRgb24ToRgba32 copies every RGB triplet verbatim and writes opaque alpha 0xFF with zero heap allocations.
        Assert.Equal((byte)210, rgba32[0]);
        Assert.Equal((byte)160, rgba32[1]);
        Assert.Equal((byte)130, rgba32[2]);
        Assert.Equal((byte)0xFF, rgba32[3]);
        Assert.Equal((byte)20, rgba32[4]);
        Assert.Equal((byte)40, rgba32[5]);
        Assert.Equal((byte)80, rgba32[6]);
        Assert.Equal((byte)0xFF, rgba32[7]);
    }

    [Theory]
    [InlineData(PixelVerdictAction.Allow, 50.0, VideoScanDecision.Allow)]
    [InlineData(PixelVerdictAction.Block, 50.0, VideoScanDecision.Block)]
    [InlineData(PixelVerdictAction.GrayEscalateToAi, 50.0, VideoScanDecision.Allow)]
    [InlineData(PixelVerdictAction.GrayEscalateToAi, 85.0, VideoScanDecision.Block)]
    [InlineData(PixelVerdictAction.GrayEscalateToAi, 100.0, VideoScanDecision.Block)]
    public void M06_111_To_115_MagenInspectV3Bridge_MapVerdictToDecision_AppliesDenyBiasPolicyOnGrayFrames(
        PixelVerdictAction action,
        double intensity,
        VideoScanDecision expected)
    {
        var profile = HalachicModestyProfile.FromIntensity(intensity);
        var verdict = new VideoFrameVerdict(action, 40.0, 40.0, false, false, false, 0.0, 0, 0UL, 0, 0, 1, 0.1, null);

        var decision = MagenInspectV3Bridge.MapVerdictToDecision(in verdict, in profile);

        // Expected: MapVerdictToDecision blocks GrayEscalateToAi frames under DenyBias/WhitelistOnly tiers (85, 100) and allows them in fast mode at tier 50.
        Assert.Equal(expected, decision);
    }

    [Fact]
    public void M06_116_MagenInspectV3Bridge_UpdateIntensityAndSetActiveProfile_UpdatesRuntimePolicy()
    {
        using var bridge = new MagenInspectV3Bridge(
            new VideoStreamExtractor(),
            new FastVideoFrameScanner(),
            HalachicModestyPolicyBinder.CreateEmbeddedFallback(),
            25.0);

        var updated = bridge.UpdateIntensity(85.0);
        double midIntensity = bridge.ActiveProfile.Intensity;

        var next = HalachicModestyProfile.FromIntensity(10.0);
        bridge.SetActiveProfile(in next);

        // Expected: UpdateIntensity and SetActiveProfile atomically update the bridge's active HalachicModestyProfile.
        Assert.Equal(HalachicTier.HarediMehadrin, updated.Tier);
        Assert.Equal(85.0, midIntensity);
        Assert.Equal(HalachicTier.BasicSafe, bridge.ActiveProfile.Tier);
        Assert.Equal(10.0, bridge.ActiveProfile.Intensity);
    }

    [Fact]
    public async Task M06_117_MagenInspectV3Bridge_ScanStreamAsyncWithIntensityOverride_UpdatesActiveProfile()
    {
        byte[] cleanPng = VisionColorTestHelper.EncodeRgbaToPng(VisionColorTestHelper.CreateSolidRgba64(25, 65, 140));
        byte[] mp4 = BuildSyntheticMp4WithCoverArt(cleanPng, includeAvcC: false);
        using var ms = new MemoryStream(mp4);
        using var bridge = new MagenInspectV3Bridge(
            new VideoStreamExtractor(),
            new FastVideoFrameScanner(),
            HalachicModestyPolicyBinder.CreateEmbeddedFallback(),
            25.0);

        var report = await bridge.ScanStreamAsync(ms, intensity: 70.0, TestContext.Current.CancellationToken);

        // Expected: ScanStreamAsync(stream, intensity) resolves intensity=70.0, scans the stream, and returns Allow on clean cover art.
        Assert.Equal(70.0, bridge.ActiveProfile.Intensity);
        Assert.Equal(VideoScanDecision.Allow, report.Decision);
        Assert.True(report.FramesScanned >= 1);
    }

    [Fact]
    public void M06_118_MagenInspectV3Bridge_IdempotentDispose_ThrowsObjectDisposedAfterTeardown()
    {
        var bridge = new MagenInspectV3Bridge(
            new VideoStreamExtractor(),
            new FastVideoFrameScanner(),
            HalachicModestyPolicyBinder.CreateEmbeddedFallback(),
            50.0);

        bridge.Dispose();
        bridge.Dispose(); // idempotent double dispose must not throw

        // Expected: Dispose is idempotent and subsequent operations throw ObjectDisposedException cleanly.
        Assert.Throws<ObjectDisposedException>(() => bridge.UpdateIntensity(60.0));
        Assert.Throws<ObjectDisposedException>(() => bridge.ResetStream());
    }

    // =========================================================================
    // SECTION 10: RED-TEAM ADVERSARIAL VIDEO HARDENING (M06-119..M06-126)
    // =========================================================================

    [Theory]
    [InlineData("unknown", 0L, 25, false, false)]     // Unknown at byte 0 & permissive intensity <36 -> no probe required
    [InlineData("unknown", 0L, 36, true, false)]      // Unknown at byte 0 & active intensity >=36 -> must probe (never fail-open)
    [InlineData("unknown", 4096L, 10, true, false)]   // Mid-stream HTTP 206 seek (rangeStart > 0) -> always requires head/tail probe
    [InlineData("blocked", 0L, 10, true, true)]       // Cached Blocked URL -> immediateBlock=true even at intensity 10 & byte 0
    public void M06_119_To_122_VideoResourceSessionCache_Http206SeekBypassMatrix_NeverFailsOpenAtActiveIntensityOrMidStreamSeek(
        string cacheState,
        long rangeStartByte,
        int intensity,
        bool expectedProbeOrBlock,
        bool expectedImmediateBlock)
    {
        var cache = new VideoResourceSessionCache(maxEntries: 64, ttl: TimeSpan.FromMinutes(10));
        string url = $"https://cdn.example/video_{cacheState}.mp4";
        if (cacheState == "blocked")
            cache.Record(url, VideoResourceSessionCache.VideoVerdictState.Blocked);

        bool mustProbeOrBlock = cache.ShouldFailClosedOrProbeHttp206(url, rangeStartByte, intensity, out bool immediateBlock);

        // Expected: HTTP 206 guard never fails open at active intensity >= 36 or mid-stream seeks (>0), and immediately blocks cached Blocked URLs.
        Assert.Equal(expectedProbeOrBlock, mustProbeOrBlock);
        Assert.Equal(expectedImmediateBlock, immediateBlock);
    }

    [Fact]
    public void M06_123_VideoStreamExtractor_MpegTsWithAdaptationFieldAndSplitPes_ReassemblesH264Idr()
    {
        // Build 2-packet 188-byte MPEG-TS where Packet 0 has AFC=3 (Adaptation Field len=10 + PES header + H.264 SPS)
        // and Packet 1 continues the same video PID (0x0100) with H.264 IDR (00 00 00 01 65 88 84 21).
        var ts = new byte[188 * 2];
        // Packet 0: sync=0x47, PUSI=1, PID=0x0100, AFC=0x30 (adaptation + payload)
        ts[0] = 0x47; ts[1] = 0x41; ts[2] = 0x00; ts[3] = 0x30;
        ts[4] = 10; // adaptation_field_length = 10 (skips bytes 5..14)
        int p0 = 15;
        // PES header (9 bytes): 00 00 01 E0 00 00 80 00 00
        ts[p0++] = 0x00; ts[p0++] = 0x00; ts[p0++] = 0x01; ts[p0++] = 0xE0;
        ts[p0++] = 0x00; ts[p0++] = 0x00; ts[p0++] = 0x80; ts[p0++] = 0x00; ts[p0++] = 0x00;
        // H.264 SPS in Packet 0
        ts[p0++] = 0x00; ts[p0++] = 0x00; ts[p0++] = 0x00; ts[p0++] = 0x01;
        ts[p0++] = 0x67; ts[p0++] = 0x42; ts[p0++] = 0x00; ts[p0++] = 0x1E;

        // Packet 1: sync=0x47, PUSI=0, same PID=0x0100, AFC=0x10 (payload only) -> H.264 IDR
        ts[188] = 0x47; ts[189] = 0x01; ts[190] = 0x00; ts[191] = 0x10;
        int p1 = 192;
        ts[p1++] = 0x00; ts[p1++] = 0x00; ts[p1++] = 0x00; ts[p1++] = 0x01;
        ts[p1++] = 0x65; ts[p1++] = 0x88; ts[p1++] = 0x84; ts[p1++] = 0x21;

        var extractor = new VideoStreamExtractor();
        using var result = extractor.ExtractFromSpan(ts, TestContext.Current.CancellationToken);

        // Expected: MPEG-TS demuxer skips the 10-byte adaptation field, reassembles the split video PES across both TS packets, and detects avc1 IDR.
        Assert.Equal(VideoExtractionStatus.Success, result.Status);
        Assert.Equal(VideoContainerFormat.MpegTs, result.Metadata.Format);
        Assert.Equal("avc1", result.Metadata.VideoCodec);
        Assert.Equal(1, result.Metadata.SyncSampleCount);
        Assert.Single(result.Frames);
    }

    [Fact]
    public void M06_124_VideoStreamExtractor_TryExtractCompressedKeyframePacket_DisambiguatesH264SeiFromHevcIdr()
    {
        // H.264 SEI NALU (0x26 -> h264Type=6, which shares bit pattern with HEVC IDR type 19) followed by real H.264 IDR (0x65)
        byte[] avcWithSei = new byte[] { 0x00, 0x00, 0x00, 0x01, 0x26, 0x05, 0x01, 0xAA, 0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84 };
        byte[] hevcVpsIdr = new byte[] { 0xFF, 0xEE, 0x00, 0x00, 0x00, 0x01, 0x40, 0x01, 0x0C, 0x01, 0x00, 0x00, 0x00, 0x01, 0x26, 0x01 };

        bool okAvc = VideoStreamExtractor.TryExtractCompressedKeyframePacket(avcWithSei, ReadOnlySpan<byte>.Empty, codecTag: 0, out byte[]? avcPkt, out _);
        bool okHevc = VideoStreamExtractor.TryExtractCompressedKeyframePacket(hevcVpsIdr, ReadOnlySpan<byte>.Empty, codecTag: 2, out byte[]? hevcPkt, out _);

        // Expected: Unspecified codecTag=0 skips H.264 SEI (0x26) and aligns to H.264 IDR (0x65), while codecTag=2 aligns to HEVC VPS (0x40).
        Assert.True(okAvc);
        Assert.NotNull(avcPkt);
        Assert.Equal((byte)0x65, avcPkt![4]);

        Assert.True(okHevc);
        Assert.NotNull(hevcPkt);
        Assert.Equal((byte)0x40, hevcPkt![4]);
    }

    [Fact]
    public void M06_125_MagenInspectV3Bridge_ScanBufferedSpan_IntensityOverrideSwitchesBetweenSkippedAndFailClosedBlock()
    {
        byte[] hls = Encoding.UTF8.GetBytes("#EXTM3U\n#EXT-X-VERSION:3\n#EXTINF:4.0,\nseg001.ts\n");
        using var bridge = new MagenInspectV3Bridge(
            new VideoStreamExtractor(),
            new FastVideoFrameScanner(),
            HalachicModestyPolicyBinder.CreateEmbeddedFallback(),
            25.0);

        var strictReport = bridge.ScanBufferedSpan(hls, intensityOverride: 85.0, cancellationToken: TestContext.Current.CancellationToken);
        var permissiveReport = bridge.ScanBufferedSpan(hls, intensityOverride: 25.0, cancellationToken: TestContext.Current.CancellationToken);

        // Expected: intensityOverride atomically switches active policy so scanned==0 fails CLOSED (Block) at 85.0 and returns Skipped at 25.0.
        Assert.Equal(VideoScanDecision.Block, strictReport.Decision);
        Assert.Equal(VideoScanDecision.Skipped, permissiveReport.Decision);
        Assert.Equal(25.0, bridge.ActiveProfile.Intensity);
    }

    [Fact]
    public void M06_126_SinglePhotographicBwFlashInsideCleanVideoStream_EscalatesAndHoldsHysteresis()
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(55.0);
        byte[] clean = VisionColorTestHelper.CreateSolidRgba64(25, 65, 130);
        byte[] photoBw = VisionColorTestHelper.CreatePhotographicBwRgba64();

        var v0 = scanner.ScanRgba64x64Frame(clean, 0L, true, profile);
        var vBwFlash = scanner.ScanRgba64x64Frame(photoBw, 1000L, true, profile);
        var vAfter1Clean = scanner.ScanRgba64x64Frame(clean, 2000L, true, profile);

        // Expected: A single photographic B&W flash frame inside a clean color video stream NEVER silently Early-Allows; it escalates (GrayEscalateToAi) and holds hysteresis across the next clean frame.
        Assert.Equal(PixelVerdictAction.Allow, v0.Action);
        Assert.Equal(PixelVerdictAction.GrayEscalateToAi, vBwFlash.Action);
        Assert.Equal(PixelVerdictAction.GrayEscalateToAi, vAfter1Clean.Action);
    }

    // =========================================================================
    // PRIVATE DETERMINISTIC TEST DATA BUILDERS
    // =========================================================================

    private static byte[] BuildSniffPayload(string kind) => kind switch
    {
        "mp4_ftyp" => BuildMp4Box("ftyp", Encoding.ASCII.GetBytes("isom\x00\x00\x02\x00")),
        "fmp4_moof" => BuildMp4Box("moof", new byte[8]),
        "dash_styp" => BuildMp4Box("styp", Encoding.ASCII.GetBytes("msdh\x00\x00\x00\x00")),
        "webm_ebml" => new byte[] { 0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x86, 0x81, 0x01, 0x00, 0x00, 0x00 },
        "hls_m3u8" => Encoding.UTF8.GetBytes("#EXTM3U\n#EXT-X-VERSION:3\n"),
        "hls_bom" => Concat(new byte[] { 0xEF, 0xBB, 0xBF, (byte)' ' }, Encoding.UTF8.GetBytes("#EXTM3U\n")),
        "dash_mpd" => Encoding.UTF8.GetBytes("<?xml version=\"1.0\"?><MPD xmlns=\"urn:mpeg:dash:schema:mpd:2011\"></MPD>"),
        "mpegts_188" => BuildTwoSyncTsPackets(stride: 188, syncOffset: 0),
        "m2ts_192" => BuildTwoSyncTsPackets(stride: 192, syncOffset: 4),
        _ => Encoding.ASCII.GetBytes("PLAIN_UNKNOWN_PAYLOAD_HEADER_DATA")
    };

    private static byte[] BuildTwoSyncTsPackets(int stride, int syncOffset)
    {
        var buf = new byte[stride * 2 + syncOffset];
        buf[syncOffset] = 0x47;
        buf[syncOffset + stride] = 0x47;
        return buf;
    }

    private static byte[] BuildMp4Box(string fourCc, byte[] payload)
    {
        var box = new byte[8 + payload.Length];
        BinaryPrimitives.WriteUInt32BigEndian(box.AsSpan(0, 4), (uint)box.Length);
        Encoding.ASCII.GetBytes(fourCc).CopyTo(box, 4);
        payload.CopyTo(box, 8);
        return box;
    }

    private static byte[] BuildSyntheticMp4WithCoverArt(byte[] pngBytes, bool includeAvcC)
    {
        // data box inside covr: 8-byte version/flags/reserved header + image bytes
        var dataPayload = new byte[8 + pngBytes.Length];
        BinaryPrimitives.WriteUInt32BigEndian(dataPayload.AsSpan(0, 4), 14u); // type 14 = PNG
        pngBytes.CopyTo(dataPayload, 8);

        byte[] covr = BuildMp4Box("covr", BuildMp4Box("data", dataPayload));
        byte[] ilst = BuildMp4Box("ilst", covr);
        // meta is a FullBox (4-byte version/flags before child boxes)
        byte[] metaPayload = Concat(new byte[4], ilst);
        byte[] udta = BuildMp4Box("udta", BuildMp4Box("meta", metaPayload));

        byte[] moovBody = includeAvcC
            ? Concat(udta, BuildMp4Box("avcC", new byte[] { 0x01, 0x64, 0x00, 0x1F, 0xFF, 0xE1 }))
            : udta;

        return Concat(
            BuildMp4Box("ftyp", Encoding.ASCII.GetBytes("isom\x00\x00\x02\x00isom")),
            BuildMp4Box("moov", moovBody),
            BuildMp4Box("mdat", new byte[] { 0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21 }));
    }

    private static byte[] BuildSyntheticMpegTs(byte[] elementaryStream, bool isM2ts192)
    {
        int stride = isM2ts192 ? 192 : 188;
        int syncOff = isM2ts192 ? 4 : 0;
        var buf = new byte[stride * 2];

        // Packet 0: sync=0x47, PUSI=1, PID=0x0100, AFC=1 (payload only)
        buf[syncOff] = 0x47;
        buf[syncOff + 1] = 0x41; // PUSI (0x40) | PID high (0x01)
        buf[syncOff + 2] = 0x00; // PID low (0x00)
        buf[syncOff + 3] = 0x10; // AFC = 01 (payload only)

        int p = syncOff + 4;
        // PES header: 00 00 01 E0 (video stream 0), len=0, flags=0x80,0x00, hdrDataLen=0
        buf[p++] = 0x00; buf[p++] = 0x00; buf[p++] = 0x01; buf[p++] = 0xE0;
        buf[p++] = 0x00; buf[p++] = 0x00; buf[p++] = 0x80; buf[p++] = 0x00; buf[p++] = 0x00;
        elementaryStream.CopyTo(buf, p);

        // Packet 1: sync=0x47, continuation packet on different PID
        buf[stride + syncOff] = 0x47;
        buf[stride + syncOff + 1] = 0x00;
        buf[stride + syncOff + 2] = 0x11;
        buf[stride + syncOff + 3] = 0x10;
        return buf;
    }

    private static byte[] BuildGradualSkinFrame(double progress)
    {
        // progress in [0.0..1.0] expands skin patch from 0x0 up to 52x52 (~66% coverage)
        int side = (int)Math.Round(progress * 52.0);
        if (side < 2)
            return VisionColorTestHelper.CreateSolidRgba64(25, 65, 130);

        int x0 = (Grid - side) / 2;
        int y0 = Math.Min(Grid - side, 10 + (Grid - 10 - side) / 2);
        return VisionColorTestHelper.CreateSkinPatchRgba64(x0, y0, x0 + side, y0 + side, 214, 166, 136);
    }

    private static byte[] BuildLetterboxedScene(bool brightPattern)
    {
        byte[] frame = VisionColorTestHelper.CreateSolidRgba64(0, 0, 0);
        for (int y = 16; y < 48; y++)
        {
            for (int x = 12; x < 52; x++)
            {
                int off = (y * Grid + x) * 4;
                if (brightPattern)
                {
                    frame[off] = (byte)(190 + ((x + y) % 50));
                    frame[off + 1] = (byte)(200 + (x % 40));
                    frame[off + 2] = (byte)(210 + (y % 35));
                }
                else
                {
                    frame[off] = (byte)(20 + (x % 25));
                    frame[off + 1] = (byte)(35 + (y % 25));
                    frame[off + 2] = (byte)(60 + ((x + y) % 30));
                }
                frame[off + 3] = 255;
            }
        }
        return frame;
    }

    private static byte[] EncodeRgbaToJpeg(byte[] rgba)
    {
        var info = new SKImageInfo(Grid, Grid, SKColorType.Rgba8888, SKAlphaType.Unpremul);
        using var bmp = new SKBitmap(info);
        rgba.AsSpan(0, Grid * Grid * 4).CopyTo(bmp.GetPixelSpan());
        using var img = SKImage.FromBitmap(bmp);
        using var data = img.Encode(SKEncodedImageFormat.Jpeg, 92);
        return data.ToArray();
    }

    private static byte[] RgbaToRgb24(byte[] rgba)
    {
        var rgb = new byte[PooledVideoFrame.Rgb64ByteLength];
        for (int p = 0; p < PixelHeuristicsEngine.TotalPixels; p++)
        {
            rgb[p * 3] = rgba[p * 4];
            rgb[p * 3 + 1] = rgba[p * 4 + 1];
            rgb[p * 3 + 2] = rgba[p * 4 + 2];
        }
        return rgb;
    }

    private static byte[] Concat(params byte[][] arrays)
    {
        int total = 0;
        for (int i = 0; i < arrays.Length; i++) total += arrays[i].Length;
        var result = new byte[total];
        int offset = 0;
        for (int i = 0; i < arrays.Length; i++)
        {
            arrays[i].CopyTo(result, offset);
            offset += arrays[i].Length;
        }
        return result;
    }
}
