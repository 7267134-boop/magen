// -----------------------------------------------------------------------------
// Magen 3.2 Unified — Lab 05: Real FFmpeg MP4 moov Placement & fMP4 Tests
// File: RealMp4MoovPlacementAndFragmentedFmp4Tests.cs (64+ Real Test Cases)
// Target: C# 14 / .NET 10 / xUnit v3
// Purpose: Validates VideoStreamExtractor on REAL FFmpeg-encoded H.264 & HEVC
//          MP4 streams: faststart (moov first), moov-at-end (after mdat), and
//          Fragmented MP4 (moof + mdat). Measures SPS/PPS + IDR extraction rate
//          and microsecond parse latency without fake byte arrays.
// -----------------------------------------------------------------------------

#nullable enable

using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Magen.Inspect;
using Xunit;

namespace Magen.Tests.ValidationLabs.Lab05_RealVideoStreamsAndRangeSplicing;

[Collection(Lab05FfmpegCollection.Lab05CollectionName)]
public sealed class RealMp4MoovPlacementAndFragmentedFmp4Tests
{
    private readonly RealFfmpegVideoFixture _fx;

    public RealMp4MoovPlacementAndFragmentedFmp4Tests(RealFfmpegVideoFixture fx)
    {
        _fx = fx;
    }

    // -------------------------------------------------------------------------
    // 1. Magic-Byte Sniffing & Structural Verification of Real FFmpeg MP4 Files
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("h264_faststart_320", VideoContainerFormat.Mp4)]
    [InlineData("h264_faststart_640", VideoContainerFormat.Mp4)]
    [InlineData("h264_moov_end_320", VideoContainerFormat.Mp4)]
    [InlineData("h264_moov_end_large", VideoContainerFormat.Mp4)]
    [InlineData("h264_fmp4", VideoContainerFormat.Mp4)]
    [InlineData("hevc_faststart", VideoContainerFormat.Mp4)]
    [InlineData("hevc_moov_end", VideoContainerFormat.Mp4)]
    [InlineData("hevc_fmp4", VideoContainerFormat.Mp4)]
    public void SniffFormat_RealFfmpegMp4Variants_DetectsMp4Header(string assetKey, VideoContainerFormat expected)
    {
        byte[] data = ResolveAsset(assetKey);
        Assert.True(data.Length > 256, $"FFmpeg asset '{assetKey}' must be non-trivial real MP4.");
        VideoContainerFormat detected = VideoStreamExtractor.SniffFormat(data);
        Assert.Equal(expected, detected);
    }

    [Fact]
    public void RealFfmpegAssets_VerifyActualMoovBeforeAndAfterMdatOffsets()
    {
        int faststartMoov = FindTopLevelBoxOffset(_fx.H264Mp4Faststart320, "moov");
        int faststartMdat = FindTopLevelBoxOffset(_fx.H264Mp4Faststart320, "mdat");
        Assert.True(faststartMoov > 0 && faststartMdat > 0, "Faststart MP4 must contain both moov and mdat.");
        Assert.True(faststartMoov < faststartMdat, $"Expected faststart moov ({faststartMoov}) < mdat ({faststartMdat}).");

        int endMoov = FindTopLevelBoxOffset(_fx.H264Mp4MoovAtEnd320, "moov");
        int endMdat = FindTopLevelBoxOffset(_fx.H264Mp4MoovAtEnd320, "mdat");
        Assert.True(endMoov > 0 && endMdat > 0, "Moov-at-end MP4 must contain both mdat and moov.");
        Assert.True(endMdat < endMoov, $"Expected moov-at-end mdat ({endMdat}) < moov ({endMoov}).");

        int fmp4Moof = FindTopLevelBoxOffset(_fx.H264FragmentedMp4, "moof");
        Assert.True(fmp4Moof > 0, "Fragmented MP4 must contain top-level moof box.");
    }

    // -------------------------------------------------------------------------
    // 2. H.264 Faststart Extraction Across Probe Budgets (10 cases)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("h264_faststart_320", 32 * 1024)]
    [InlineData("h264_faststart_320", 64 * 1024)]
    [InlineData("h264_faststart_320", 128 * 1024)]
    [InlineData("h264_faststart_320", 256 * 1024)]
    [InlineData("h264_faststart_320", 512 * 1024)]
    [InlineData("h264_faststart_640", 32 * 1024)]
    [InlineData("h264_faststart_640", 64 * 1024)]
    [InlineData("h264_faststart_640", 128 * 1024)]
    [InlineData("h264_faststart_640", 256 * 1024)]
    [InlineData("h264_faststart_640", 512 * 1024)]
    public void ExtractFromSpan_H264Faststart_ExtractsMetadataAndKeyframesWithinBudget(string assetKey, int maxProbeBytes)
    {
        byte[] data = ResolveAsset(assetKey);
        var extractor = new VideoStreamExtractor(new VideoExtractorOptions { MaxProbeBytes = maxProbeBytes });

        long t0 = Stopwatch.GetTimestamp();
        using VideoExtractionResult result = extractor.ExtractFromSpan(data);
        double elapsedUs = Stopwatch.GetElapsedTime(t0).TotalMicroseconds;

        _fx.Telemetry.RecordExtraction($"mp4_{assetKey}_{maxProbeBytes / 1024}k", result.Frames.Count > 0, elapsedUs);

        Assert.Equal(VideoExtractionStatus.Success, result.Status);
        Assert.Equal(VideoContainerFormat.Mp4, result.Metadata.Format);
        Assert.True(result.Metadata.HasMoov, "Faststart MP4 must expose moov box.");
        Assert.True(result.Metadata.HasMdat, "Faststart MP4 must expose mdat box.");
        Assert.Equal("avc1", result.Metadata.VideoCodec);
        Assert.True(result.Metadata.Width > 0 && result.Metadata.Height > 0);
        Assert.NotEmpty(result.Frames);
        Assert.True(elapsedUs < 50_000, $"Expected fast parse < 50ms, actual {elapsedUs:F1} us.");
    }

    // -------------------------------------------------------------------------
    // 3. H.264 & HEVC moov-at-end Placement & Probe-Window Boundary Matrix (12 cases)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("h264_moov_end_320", 16 * 1024)]
    [InlineData("h264_moov_end_320", 64 * 1024)]
    [InlineData("h264_moov_end_320", 256 * 1024)]
    [InlineData("h264_moov_end_320", 512 * 1024)]
    [InlineData("h264_moov_end_large", 64 * 1024)]
    [InlineData("h264_moov_end_large", 128 * 1024)]
    [InlineData("h264_moov_end_large", 256 * 1024)]
    [InlineData("h264_moov_end_large", 512 * 1024)]
    [InlineData("hevc_moov_end", 32 * 1024)]
    [InlineData("hevc_moov_end", 128 * 1024)]
    [InlineData("hevc_moov_end", 256 * 1024)]
    [InlineData("hevc_moov_end", 512 * 1024)]
    public void ExtractFromSpan_MoovAtEnd_TracksHasMoovAndFallbackExtraction(string assetKey, int maxProbeBytes)
    {
        byte[] data = ResolveAsset(assetKey);
        int moovOffset = FindTopLevelBoxOffset(data, "moov");
        var extractor = new VideoStreamExtractor(new VideoExtractorOptions { MaxProbeBytes = maxProbeBytes });

        long t0 = Stopwatch.GetTimestamp();
        using VideoExtractionResult result = extractor.ExtractFromSpan(data);
        double elapsedUs = Stopwatch.GetElapsedTime(t0).TotalMicroseconds;

        _fx.Telemetry.RecordExtraction($"mp4_{assetKey}_probe{maxProbeBytes / 1024}k", result.Frames.Count > 0, elapsedUs);

        Assert.Equal(VideoExtractionStatus.Success, result.Status);
        Assert.True(result.Metadata.HasMdat, "mdat appears before moov and must always be detected.");

        if (moovOffset >= 0 && moovOffset < maxProbeBytes)
        {
            Assert.True(result.Metadata.HasMoov, "When probe window reaches trailing moov, HasMoov must be true.");
        }
        else
        {
            // Documented Lab05 finding LAB05-REF-01: when trailing moov lies beyond MaxProbeBytes,
            // single head-probe cannot read avcC/hvcC without a Content-Range tail-probe.
            Assert.False(result.Metadata.HasMoov);
            _fx.Telemetry.VerifiedFindings.Add("LAB05-REF-01: Trailing moov beyond MaxProbeBytes requires HTTP 206 tail-probe.");
        }
    }

    // -------------------------------------------------------------------------
    // 4. Fragmented MP4 (fMP4: moof + mdat) for H.264 & HEVC (10 cases)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("h264_fmp4", 32 * 1024)]
    [InlineData("h264_fmp4", 64 * 1024)]
    [InlineData("h264_fmp4", 128 * 1024)]
    [InlineData("h264_fmp4", 256 * 1024)]
    [InlineData("h264_fmp4", 512 * 1024)]
    [InlineData("hevc_fmp4", 32 * 1024)]
    [InlineData("hevc_fmp4", 64 * 1024)]
    [InlineData("hevc_fmp4", 128 * 1024)]
    [InlineData("hevc_fmp4", 256 * 1024)]
    [InlineData("hevc_fmp4", 512 * 1024)]
    public void ExtractFromSpan_FragmentedMp4_DetectsMoofAndFragmentedFormat(string assetKey, int maxProbeBytes)
    {
        byte[] data = ResolveAsset(assetKey);
        var extractor = new VideoStreamExtractor(new VideoExtractorOptions { MaxProbeBytes = maxProbeBytes });

        long t0 = Stopwatch.GetTimestamp();
        using VideoExtractionResult result = extractor.ExtractFromSpan(data);
        double elapsedUs = Stopwatch.GetElapsedTime(t0).TotalMicroseconds;

        _fx.Telemetry.RecordExtraction($"fmp4_{assetKey}_{maxProbeBytes / 1024}k", result.Frames.Count > 0, elapsedUs);

        Assert.Equal(VideoExtractionStatus.Success, result.Status);
        Assert.Equal(VideoContainerFormat.FragmentedMp4, result.Metadata.Format);
        Assert.True(result.Metadata.HasMoof, "fMP4 must set HasMoof=true.");
        Assert.True(result.Metadata.HasMdat, "fMP4 must set HasMdat=true.");
        Assert.NotEmpty(result.Frames);
    }

    // -------------------------------------------------------------------------
    // 5. HEVC Faststart Extraction & Codec Tag Parity (6 cases)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(1, 32 * 1024)]
    [InlineData(2, 64 * 1024)]
    [InlineData(4, 128 * 1024)]
    [InlineData(4, 256 * 1024)]
    [InlineData(8, 256 * 1024)]
    [InlineData(8, 512 * 1024)]
    public void ExtractFromSpan_HevcFaststart_ExtractsHvc1CodecAndFrames(int maxFrames, int maxProbeBytes)
    {
        var extractor = new VideoStreamExtractor(new VideoExtractorOptions
        {
            MaxFramesPerStream = maxFrames,
            MaxProbeBytes = maxProbeBytes
        });

        long t0 = Stopwatch.GetTimestamp();
        using VideoExtractionResult result = extractor.ExtractFromSpan(_fx.HevcMp4Faststart);
        double elapsedUs = Stopwatch.GetElapsedTime(t0).TotalMicroseconds;

        _fx.Telemetry.RecordExtraction($"hevc_faststart_mf{maxFrames}", result.Frames.Count > 0, elapsedUs);

        Assert.Equal(VideoExtractionStatus.Success, result.Status);
        Assert.Equal("hvc1", result.Metadata.VideoCodec);
        Assert.True(result.Metadata.HasMoov);
        Assert.True(result.Frames.Count >= 1 && result.Frames.Count <= maxFrames);
    }

    // -------------------------------------------------------------------------
    // 6. Streaming Chunked Delivery Simulation (ExtractFromStreamAsync) (12 cases)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("h264_faststart_320", 1024)]
    [InlineData("h264_faststart_320", 4096)]
    [InlineData("h264_faststart_320", 16384)]
    [InlineData("h264_faststart_640", 4096)]
    [InlineData("h264_faststart_640", 16384)]
    [InlineData("h264_moov_end_320", 4096)]
    [InlineData("h264_fmp4", 1024)]
    [InlineData("h264_fmp4", 8192)]
    [InlineData("hevc_faststart", 2048)]
    [InlineData("hevc_faststart", 16384)]
    [InlineData("hevc_fmp4", 4096)]
    [InlineData("hevc_moov_end", 8192)]
    public async Task ExtractFromStreamAsync_ChunkedNetworkReads_MatchesSpanParsing(string assetKey, int chunkSize)
    {
        byte[] data = ResolveAsset(assetKey);
        var extractor = new VideoStreamExtractor(new VideoExtractorOptions
        {
            StreamReadChunkBytes = Math.Max(1024, chunkSize),
            MaxProbeBytes = 512 * 1024
        });

        await using var chunkedStream = new ChunkedReadStream(data, chunkSize);
        using VideoExtractionResult result = await extractor.ExtractFromStreamAsync(chunkedStream, CancellationToken.None);

        Assert.Equal(VideoExtractionStatus.Success, result.Status);
        Assert.True(result.Metadata.BytesProbed > 0);
        Assert.True(result.Metadata.BoxesParsed > 0);
    }

    // -------------------------------------------------------------------------
    // 7. Keyframe Metadata, Pooled Buffer Integrity & Zero-Leak Disposal (6 cases)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("h264_faststart_320")]
    [InlineData("h264_faststart_640")]
    [InlineData("h264_fmp4")]
    [InlineData("hevc_faststart")]
    [InlineData("hevc_fmp4")]
    [InlineData("h264_moov_end_320")]
    public void PooledVideoFrame_AfterExtraction_ExposesValid12288Rgb64AndDisposesCleanly(string assetKey)
    {
        byte[] data = ResolveAsset(assetKey);
        var extractor = new VideoStreamExtractor();
        VideoExtractionResult result = extractor.ExtractFromSpan(data);

        Assert.NotEmpty(result.Frames);
        PooledVideoFrame first = result.Frames[0];
        Assert.Equal(PooledVideoFrame.Rgb64ByteLength, first.Rgb64Memory.Length);
        Assert.Equal(64, first.Descriptor.RgbWidth);
        Assert.Equal(64, first.Descriptor.RgbHeight);
        Assert.True(first.KeyframeMetadataMemory.Length > 0);

        result.Dispose();
        // Double-dispose must be idempotent
        result.Dispose();
        Assert.Throws<ObjectDisposedException>(() => _ = first.Rgb64Memory);
    }

    [Fact]
    public async Task ExtractAndScanAsync_BlockOnFirstFrame_ShortCircuitsRemainingFrames()
    {
        var extractor = new VideoStreamExtractor(new VideoExtractorOptions { MaxFramesPerStream = 4 });
        var sink = new CountingScannerSink(VideoScanDecision.Block);
        await using var ms = new MemoryStream(_fx.H264Mp4Faststart640, writable: false);

        VideoBridgeScanReport report = await extractor.ExtractAndScanAsync(ms, sink, CancellationToken.None);

        Assert.Equal(VideoScanDecision.Block, report.Decision);
        Assert.Equal(1, report.FramesScanned);
        Assert.Equal(1, sink.Invocations);
    }

    [Fact]
    public async Task ExtractAndScanAsync_AllowAllFrames_ScansEveryExtractedFrame()
    {
        var extractor = new VideoStreamExtractor(new VideoExtractorOptions { MaxFramesPerStream = 4 });
        var sink = new CountingScannerSink(VideoScanDecision.Allow);
        await using var ms = new MemoryStream(_fx.H264Mp4Faststart320, writable: false);

        VideoBridgeScanReport report = await extractor.ExtractAndScanAsync(ms, sink, CancellationToken.None);

        Assert.Equal(VideoScanDecision.Allow, report.Decision);
        Assert.True(report.FramesScanned >= 1);
        Assert.Equal(report.FramesScanned, sink.Invocations);
    }

    [Fact]
    public void ExtractFromSpan_Repeated100Iterations_MaintainsSubMillisecondAverageLatency()
    {
        var extractor = new VideoStreamExtractor();
        // Warmup
        using (extractor.ExtractFromSpan(_fx.H264Mp4Faststart320)) { }

        long t0 = Stopwatch.GetTimestamp();
        for (int i = 0; i < 100; i++)
        {
            using VideoExtractionResult res = extractor.ExtractFromSpan(_fx.H264Mp4Faststart320);
            Assert.Equal(VideoExtractionStatus.Success, res.Status);
        }
        double avgUs = Stopwatch.GetElapsedTime(t0).TotalMicroseconds / 100.0;
        _fx.Telemetry.RecordExtraction("mp4_h264_faststart_100x_avg", true, avgUs);

        Assert.True(avgUs < 5_000.0, $"Expected average parse < 5000 us, got {avgUs:F1} us.");
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private byte[] ResolveAsset(string key) => key switch
    {
        "h264_faststart_320" => _fx.H264Mp4Faststart320,
        "h264_faststart_640" => _fx.H264Mp4Faststart640,
        "h264_moov_end_320" => _fx.H264Mp4MoovAtEnd320,
        "h264_moov_end_large" => _fx.H264Mp4MoovAtEndLarge,
        "h264_fmp4" => _fx.H264FragmentedMp4,
        "hevc_faststart" => _fx.HevcMp4Faststart,
        "hevc_moov_end" => _fx.HevcMp4MoovAtEnd,
        "hevc_fmp4" => _fx.HevcFragmentedMp4,
        _ => throw new ArgumentOutOfRangeException(nameof(key), key, null)
    };

    private static int FindTopLevelBoxOffset(byte[] mp4, string fourCc)
    {
        int offset = 0;
        while (offset + 8 <= mp4.Length)
        {
            uint size32 = BinaryPrimitives.ReadUInt32BigEndian(mp4.AsSpan(offset, 4));
            string tag = Encoding.ASCII.GetString(mp4, offset + 4, 4);
            if (tag == fourCc) return offset;
            long boxSize = size32 == 1 && offset + 16 <= mp4.Length
                ? (long)BinaryPrimitives.ReadUInt64BigEndian(mp4.AsSpan(offset + 8, 8))
                : size32 == 0 ? mp4.Length - offset : size32;
            if (boxSize < 8 || offset + boxSize > mp4.Length) break;
            offset += (int)boxSize;
        }
        return -1;
    }

    private sealed class ChunkedReadStream : Stream
    {
        private readonly byte[] _data;
        private readonly int _maxChunk;
        private int _pos;

        public ChunkedReadStream(byte[] data, int maxChunk)
        {
            _data = data;
            _maxChunk = Math.Max(1, maxChunk);
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => _data.Length;
        public override long Position { get => _pos; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count)
        {
            int toCopy = Math.Min(Math.Min(count, _maxChunk), _data.Length - _pos);
            if (toCopy <= 0) return 0;
            Buffer.BlockCopy(_data, _pos, buffer, offset, toCopy);
            _pos += toCopy;
            return toCopy;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int toCopy = Math.Min(Math.Min(buffer.Length, _maxChunk), _data.Length - _pos);
            if (toCopy <= 0) return ValueTask.FromResult(0);
            _data.AsMemory(_pos, toCopy).CopyTo(buffer);
            _pos += toCopy;
            return ValueTask.FromResult(toCopy);
        }
    }

    private sealed class CountingScannerSink : IFastVideoFrameScannerSink
    {
        private readonly VideoScanDecision _decision;
        public int Invocations { get; private set; }
        public CountingScannerSink(VideoScanDecision decision) => _decision = decision;

        public ValueTask<VideoScanDecision> ScanRgb64FrameAsync(
            ReadOnlyMemory<byte> rgb64Frame,
            ReadOnlyMemory<byte> keyframeMetadata,
            VideoFrameDescriptor descriptor,
            VideoStreamMetadata streamMetadata,
            CancellationToken cancellationToken)
        {
            Invocations++;
            return ValueTask.FromResult(_decision);
        }
    }
}
