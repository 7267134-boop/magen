// -----------------------------------------------------------------------------
// Magen 2.1 - Zero-AI, Zero-Disk-Write Streaming Video & Keyframe Extractor
// Namespace: Magen.Inspect
// Target: C# 14 / .NET 10
// Purpose: Parses live streaming MP4 (ISO/IEC 14496-12 ftyp/moov/moof/mdat) and
//          WebM/Matroska (RFC 8794 EBML) headers from KestrelMitmProxy response
//          streams using ArrayPool<byte>, emitting lightweight 64x64 RGB24
//          (RGB64) thumbnails and I-Frame metadata buffers directly into
//          FastVideoFrameScanner under strict DoS caps.
// -----------------------------------------------------------------------------

#nullable enable

using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.CompilerServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Xml;

namespace Magen.Inspect;

/// <summary>
/// Detected video container format from magic bytes or Content-Type probe.
/// </summary>
public enum VideoContainerFormat : byte
{
    Unknown = 0,
    Mp4 = 1,
    FragmentedMp4 = 2,
    WebM = 3,
    Matroska = 4,
    HlsPlaylist = 5,
    MpegTs = 6,
    DashManifest = 7,
    DashSegment = 8
}

/// <summary>
/// Outcome status of a bounded video stream extraction pass.
/// </summary>
public enum VideoExtractionStatus : byte
{
    Success = 0,
    UnsupportedFormat = 1,
    InsufficientData = 2,
    DoSMaxBoxSizeExceeded = 3,
    DoSMaxBoxCountExceeded = 4,
    DoSMaxDepthExceeded = 5,
    DoSMaxProbeBytesReached = 6,
    MalformedHeader = 7,
    TimedOut = 8,
    Cancelled = 9
}

/// <summary>
/// Strict DoS protection and memory-budget configuration for <see cref="VideoStreamExtractor"/>.
/// </summary>
internal sealed record VideoExtractorOptions
{
    /// <summary>Maximum allowed single MP4 box or EBML element payload size (default: 32 MiB).</summary>
    public long MaxBoxSizeBytes { get; init; } = 32L * 1024 * 1024;

    /// <summary>Hard ceiling on total bytes probed from an HTTP video stream (default: 512 KiB).</summary>
    public int MaxProbeBytes { get; init; } = 512 * 1024;

    /// <summary>Hard wall-clock budget for parsing a single stream probe (default: 150 ms).</summary>
    public TimeSpan ExtractionTimeout { get; init; } = TimeSpan.FromMilliseconds(150);

    /// <summary>Maximum number of MP4 boxes or EBML elements inspected before halting (default: 512).</summary>
    public int MaxBoxCount { get; init; } = 512;

    /// <summary>Maximum container nesting depth to prevent stack/recursion DoS (default: 8).</summary>
    public int MaxBoxDepth { get; init; } = 8;

    /// <summary>Maximum number of RGB64 / I-Frame buffers emitted per stream (default: 4).</summary>
    public int MaxFramesPerStream { get; init; } = 4;

    /// <summary>Maximum raw I-Frame payload bytes retained per keyframe buffer (default: 64 KiB).</summary>
    public int MaxKeyframePayloadBytes { get; init; } = 64 * 1024;

    /// <summary>Chunk size rented from <see cref="ArrayPool{T}"/> when reading streams (default: 16 KiB).</summary>
    public int StreamReadChunkBytes { get; init; } = 16 * 1024;

    /// <summary>Validates that all caps are positive and within safe operational bounds.</summary>
    public void Validate()
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxBoxSizeBytes, 1024L);
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxProbeBytes, 1024);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(MaxProbeBytes, 8 * 1024 * 1024);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(ExtractionTimeout, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxBoxCount, 8);
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxBoxDepth, 2);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(MaxBoxDepth, 32);
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxFramesPerStream, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(MaxFramesPerStream, 32);
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxKeyframePayloadBytes, 256);
        ArgumentOutOfRangeException.ThrowIfLessThan(StreamReadChunkBytes, 1024);
    }
}

/// <summary>
/// Structural metadata extracted from MP4 or WebM headers without writing to disk.
/// </summary>
public readonly record struct VideoStreamMetadata(
    VideoContainerFormat Format,
    string MajorBrandOrDocType,
    string VideoCodec,
    int Width,
    int Height,
    uint Timescale,
    ulong DurationUnits,
    int SyncSampleCount,
    bool HasMoov,
    bool HasMdat,
    bool HasMoof,
    int BoxesParsed,
    int BytesProbed);

/// <summary>
/// Lightweight descriptor for an extracted I-Frame / keyframe and its derived RGB64 thumbnail.
/// </summary>
public readonly record struct VideoFrameDescriptor(
    int FrameIndex,
    long StreamOffset,
    int RawKeyframeLength,
    bool IsSyncKeyframe,
    string SourceTag,
    int RgbWidth,
    int RgbHeight);

/// <summary>
/// Pooled 64x64 RGB24 (12,288 bytes) frame + optional pooled I-Frame metadata slice.
/// Always backed by <see cref="ArrayPool{T}.Shared"/>; must be disposed to prevent leaks.
/// </summary>
internal sealed class PooledVideoFrame : IDisposable
{
    public const int Rgb64Width = 64;
    public const int Rgb64Height = 64;
    public const int Rgb64Channels = 3;
    public const int Rgb64ByteLength = Rgb64Width * Rgb64Height * Rgb64Channels; // 12,288 bytes

    private byte[]? _rgb64Buffer;
    private byte[]? _keyframeMetaBuffer;
    private readonly int _keyframeMetaLength;

    public VideoFrameDescriptor Descriptor { get; }

    /// <summary>
    /// [R2-P0-06] True when the frame payload is a compressed video bitstream (H.264/HEVC/VP9/MPEG-TS/HLS/DASH)
    /// requiring isolated Media Foundation decoding inside Magen.AI.Worker rather than raw RGB64 heuristics.
    /// </summary>
    public bool RequiresSandboxKeyframeDecode { get; }

    internal PooledVideoFrame(
        byte[] rgb64Buffer,
        byte[]? keyframeMetaBuffer,
        int keyframeMetaLength,
        VideoFrameDescriptor descriptor,
        bool requiresSandboxKeyframeDecode = false)
    {
        _rgb64Buffer = rgb64Buffer;
        _keyframeMetaBuffer = keyframeMetaBuffer;
        _keyframeMetaLength = keyframeMetaLength;
        Descriptor = descriptor;
        RequiresSandboxKeyframeDecode = requiresSandboxKeyframeDecode;
    }

    /// <summary>Zero-copy view of the 64x64 RGB24 thumbnail buffer (exactly 12,288 bytes).</summary>
    public ReadOnlyMemory<byte> Rgb64Memory
    {
        get
        {
            byte[]? buf = Volatile.Read(ref _rgb64Buffer);
            ObjectDisposedException.ThrowIf(buf is null, this);
            return buf.AsMemory(0, Rgb64ByteLength);
        }
    }

    /// <summary>Zero-copy span of the 64x64 RGB24 thumbnail buffer.</summary>
    public ReadOnlySpan<byte> Rgb64Span
    {
        get
        {
            byte[]? buf = Volatile.Read(ref _rgb64Buffer);
            ObjectDisposedException.ThrowIf(buf is null, this);
            return buf.AsSpan(0, Rgb64ByteLength);
        }
    }

    /// <summary>Zero-copy view of the capped raw I-Frame header/payload slice.</summary>
    public ReadOnlyMemory<byte> KeyframeMetadataMemory
    {
        get
        {
            byte[]? buf = Volatile.Read(ref _keyframeMetaBuffer);
            if (buf is null || _keyframeMetaLength <= 0)
            {
                return ReadOnlyMemory<byte>.Empty;
            }
            return buf.AsMemory(0, _keyframeMetaLength);
        }
    }

    public void Dispose()
    {
        byte[]? rgb = Interlocked.Exchange(ref _rgb64Buffer, null);
        if (rgb is not null)
        {
            ArrayPool<byte>.Shared.Return(rgb, clearArray: false);
        }

        byte[]? meta = Interlocked.Exchange(ref _keyframeMetaBuffer, null);
        if (meta is not null)
        {
            ArrayPool<byte>.Shared.Return(meta, clearArray: false);
        }
    }
}

/// <summary>
/// Disposable result container holding extracted metadata and pooled RGB64 / I-Frame buffers.
/// </summary>
internal sealed class VideoExtractionResult : IDisposable
{
    private readonly List<PooledVideoFrame> _frames;
    private int _disposed;

    public VideoExtractionStatus Status { get; }
    public VideoStreamMetadata Metadata { get; }
    public string? DiagnosticReason { get; }
    public TimeSpan Elapsed { get; }
    public bool IsEncryptedOrDrmProtected { get; }
    public string? DrmScheme { get; }
    public IReadOnlyList<PooledVideoFrame> Frames => _frames;

    internal VideoExtractionResult(
        VideoExtractionStatus status,
        VideoStreamMetadata metadata,
        List<PooledVideoFrame> frames,
        TimeSpan elapsed,
        string? diagnosticReason = null,
        bool isEncryptedOrDrmProtected = false,
        string? drmScheme = null)
    {
        Status = status;
        Metadata = metadata;
        _frames = frames;
        Elapsed = elapsed;
        DiagnosticReason = diagnosticReason;
        IsEncryptedOrDrmProtected = isEncryptedOrDrmProtected;
        DrmScheme = drmScheme;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        for (int i = 0; i < _frames.Count; i++)
        {
            _frames[i].Dispose();
        }
        _frames.Clear();
    }
}

/// <summary>
/// Scan verdict produced when bridging extracted RGB64 frames into FastVideoFrameScanner.
/// </summary>
public enum VideoScanDecision : byte
{
    Allow = 0,
    Block = 1,
    Skipped = 2
}

/// <summary>
/// Bridge contract implemented by <c>FastVideoFrameScanner</c> (or its thin adapter)
/// so <c>KestrelMitmProxy</c> can feed extracted RGB64 frames with zero disk I/O and zero AI.
/// </summary>
internal interface IFastVideoFrameScannerSink
{
    /// <summary>
    /// Inspects a single 64x64 RGB24 frame and its I-Frame metadata buffer.
    /// Return <see cref="VideoScanDecision.Block"/> to short-circuit stream delivery immediately.
    /// </summary>
    ValueTask<VideoScanDecision> ScanRgb64FrameAsync(
        ReadOnlyMemory<byte> rgb64Frame,
        ReadOnlyMemory<byte> keyframeMetadata,
        VideoFrameDescriptor descriptor,
        VideoStreamMetadata streamMetadata,
        CancellationToken cancellationToken);
}

/// <summary>
/// Aggregate outcome of extracting and scanning a live HTTP video stream in KestrelMitmProxy.
/// </summary>
public readonly record struct VideoBridgeScanReport(
    VideoScanDecision Decision,
    VideoExtractionStatus ExtractionStatus,
    VideoStreamMetadata Metadata,
    int FramesScanned,
    TimeSpan Elapsed,
    string? Reason);

/// <summary>
/// Zero-AI, zero-disk-write streaming MP4 &amp; WebM/EBML parser and RGB64 / I-Frame extractor.
/// Designed for inline invocation from <c>KestrelMitmProxy</c> to feed <c>FastVideoFrameScanner</c>.
/// </summary>
internal sealed class VideoStreamExtractor
{
    // ISO/IEC 14496-12 FourCC constants (big-endian UInt32)
    private const uint BoxFtyp = 0x66747970; // "ftyp"
    private const uint BoxStyp = 0x73747970; // "styp" (DASH .m4s segment type)
    private const uint BoxMoov = 0x6D6F6F76; // "moov"
    private const uint BoxMdat = 0x6D646174; // "mdat"
    private const uint BoxMoof = 0x6D6F6F66; // "moof"
    private const uint BoxMvhd = 0x6D766864; // "mvhd"
    private const uint BoxTrak = 0x7472616B; // "trak"
    private const uint BoxTkhd = 0x746B6864; // "tkhd"
    private const uint BoxMdia = 0x6D646961; // "mdia"
    private const uint BoxMinf = 0x6D696E66; // "minf"
    private const uint BoxStbl = 0x7374626C; // "stbl"
    private const uint BoxStsd = 0x73747364; // "stsd"
    private const uint BoxStss = 0x73747373; // "stss"
    private const uint BoxTraf = 0x74726166; // "traf"
    private const uint BoxTrun = 0x7472756E; // "trun"
    private const uint BoxUdta = 0x75647461; // "udta"
    private const uint BoxMeta = 0x6D657461; // "meta"
    private const uint BoxIlst = 0x696C7374; // "ilst"
    private const uint BoxCovr = 0x636F7672; // "covr"
    private const uint BoxData = 0x64617461; // "data"
    private const uint BoxEncv = 0x656E6376; // "encv" (encrypted video sample entry)
    private const uint BoxSinf = 0x73696E66; // "sinf" (protection scheme info box)
    private const uint BoxPssh = 0x70737368; // "pssh" (protection system specific header)
    private const uint BoxFree = 0x66726565; // "free" (ISOBMFF padding box)
    private const uint BoxSkip = 0x736B6970; // "skip" (ISOBMFF padding box)
    private const uint BoxWide = 0x77696465; // "wide" (ISOBMFF reserved size box)
    private static readonly int SniffMaxProbeBytes = 4096;
    private static readonly int ManifestMaxParseBytes = 512 * 1024;
    private static readonly int MaxMpegTsSyncPackets = 4096;

    // EBML / WebM Element IDs (RFC 8794 / Matroska spec, raw VINT-encoded IDs)
    private const ulong EbmlIdHeader = 0x1A45DFA3;
    private const ulong EbmlIdDocType = 0x4282;
    private const ulong EbmlIdSegment = 0x18538067;
    private const ulong EbmlIdInfo = 0x1549A966;
    private const ulong EbmlIdTimestampScale = 0x2AD7B1;
    private const ulong EbmlIdTracks = 0x1654AE6B;
    private const ulong EbmlIdTrackEntry = 0xAE;
    private const ulong EbmlIdTrackNumber = 0xD7;
    private const ulong EbmlIdTrackType = 0x83;
    private const ulong EbmlIdCodecId = 0x86;
    private const ulong EbmlIdVideo = 0xE0;
    private const ulong EbmlIdPixelWidth = 0xB0;
    private const ulong EbmlIdPixelHeight = 0xBA;
    private const ulong EbmlIdContentEncodings = 0x6D80;
    private const ulong EbmlIdContentEncoding = 0x6240;
    private const ulong EbmlIdContentEncryption = 0x5035;
    private const ulong EbmlIdCluster = 0x1F43B675;
    private const ulong EbmlIdSimpleBlock = 0xA3;
    private const ulong EbmlIdBlockGroup = 0xA0;
    private const ulong EbmlIdBlock = 0xA1;

    private readonly VideoExtractorOptions _options;

    public VideoStreamExtractor(VideoExtractorOptions? options = null)
    {
        _options = options ?? new VideoExtractorOptions();
        _options.Validate();
    }

    /// <summary>
    /// Fast magic-byte sniffer for <c>KestrelMitmProxy</c> before committing to a full probe.
    /// </summary>
    public static VideoContainerFormat SniffFormat(ReadOnlySpan<byte> header)
    {
        if (header.Length >= 4 &&
            header[0] == 0x1A && header[1] == 0x45 && header[2] == 0xDF && header[3] == 0xA3)
        {
            return VideoContainerFormat.WebM;
        }

        // What/How/Why (SCR-20261226-18, MED-89):
        // Walk leading ISOBMFF padding boxes (free/wide/skip) with overflow-safe size math so MP4/DASH
        // streams padded beyond offset 8 are still recognized instead of rejected as UnsupportedFormat.
        if (header.Length >= 8)
        {
            int boxOffset = 0;
            for (int iter = 0; iter < 16 && boxOffset + 8 <= header.Length; iter++)
            {
                uint boxSize32 = BinaryPrimitives.ReadUInt32BigEndian(header.Slice(boxOffset, 4));
                uint fourCc = BinaryPrimitives.ReadUInt32BigEndian(header.Slice(boxOffset + 4, 4));
                if (fourCc == BoxStyp)
                {
                    return VideoContainerFormat.DashSegment;
                }

                if (fourCc is BoxFtyp or BoxMoov or BoxMdat or BoxMoof)
                {
                    return fourCc == BoxMoof ? VideoContainerFormat.FragmentedMp4 : VideoContainerFormat.Mp4;
                }

                if (fourCc is BoxFree or BoxSkip or BoxWide)
                {
                    ulong boxSize = boxSize32;
                    if (boxSize32 == 1)
                    {
                        if (boxOffset + 16 > header.Length)
                        {
                            break;
                        }
                        boxSize = BinaryPrimitives.ReadUInt64BigEndian(header.Slice(boxOffset + 8, 8));
                        if (boxSize < 16UL)
                        {
                            break;
                        }
                    }
                    else if (boxSize32 < 8U)
                    {
                        break;
                    }

                    ulong remaining = (ulong)(header.Length - boxOffset);
                    if (boxSize >= remaining)
                    {
                        break;
                    }
                    boxOffset += (int)boxSize;
                    continue;
                }

                break;
            }
        }

        // MPEG-TS (HLS transport stream) 188-byte packet sync byte 0x47 (or 192-byte M2TS)
        if ((header.Length >= 189 && header[0] == 0x47 && header[188] == 0x47) ||
            (header.Length >= 197 && header[4] == 0x47 && header[196] == 0x47))
        {
            return VideoContainerFormat.MpegTs;
        }

        // Text-based adaptive streaming manifests: HLS (#EXTM3U) & DASH (<MPD ...>)
        ReadOnlySpan<byte> trimmed = TrimLeadingBomAndWhitespace(header);
        if (trimmed.Length >= 7 &&
            trimmed[0] == (byte)'#' &&
            trimmed[1] == (byte)'E' &&
            trimmed[2] == (byte)'X' &&
            trimmed[3] == (byte)'T' &&
            trimmed[4] == (byte)'M' &&
            trimmed[5] == (byte)'3' &&
            trimmed[6] == (byte)'U')
        {
            return VideoContainerFormat.HlsPlaylist;
        }

        if (trimmed.Length >= 4 && trimmed[0] == (byte)'<')
        {
            int inspectLen = Math.Min(trimmed.Length, SniffMaxProbeBytes);
            string headText = Encoding.UTF8.GetString(trimmed.Slice(0, inspectLen));
            if (headText.Contains("<MPD", StringComparison.OrdinalIgnoreCase) ||
                headText.Contains("urn:mpeg:dash:schema:mpd", StringComparison.OrdinalIgnoreCase))
            {
                return VideoContainerFormat.DashManifest;
            }
        }

        return VideoContainerFormat.Unknown;
    }

    /// <summary>
    /// Magic-byte + HTTP Content-Type / URL-extension sniffer supporting MP4, WebM, HLS (.m3u8 / .ts),
    /// and MPEG-DASH (.mpd / .m4s styp/moof).
    /// </summary>
    public static VideoContainerFormat SniffFormat(
        ReadOnlySpan<byte> header,
        string? contentType,
        string? urlPath = null)
    {
        VideoContainerFormat magic = SniffFormat(header);
        if (magic != VideoContainerFormat.Unknown)
        {
            if (magic == VideoContainerFormat.FragmentedMp4 &&
                !string.IsNullOrWhiteSpace(urlPath) &&
                urlPath.Contains(".m4s", StringComparison.OrdinalIgnoreCase))
            {
                return VideoContainerFormat.DashSegment;
            }

            return magic;
        }

        if (!string.IsNullOrWhiteSpace(contentType))
        {
            if (contentType.Contains("mpegurl", StringComparison.OrdinalIgnoreCase))
                return VideoContainerFormat.HlsPlaylist;
            if (contentType.Contains("dash+xml", StringComparison.OrdinalIgnoreCase))
                return VideoContainerFormat.DashManifest;
            if (contentType.Contains("mp2t", StringComparison.OrdinalIgnoreCase))
                return VideoContainerFormat.MpegTs;
        }

        if (!string.IsNullOrWhiteSpace(urlPath))
        {
            int qIdx = urlPath.IndexOf('?');
            ReadOnlySpan<char> cleanPath = qIdx >= 0 ? urlPath.AsSpan(0, qIdx) : urlPath.AsSpan();
            if (cleanPath.EndsWith(".m3u8", StringComparison.OrdinalIgnoreCase))
                return VideoContainerFormat.HlsPlaylist;
            if (cleanPath.EndsWith(".mpd", StringComparison.OrdinalIgnoreCase))
                return VideoContainerFormat.DashManifest;
            if (cleanPath.EndsWith(".m4s", StringComparison.OrdinalIgnoreCase))
                return VideoContainerFormat.DashSegment;
            if (cleanPath.EndsWith(".ts", StringComparison.OrdinalIgnoreCase))
                return VideoContainerFormat.MpegTs;
        }

        return VideoContainerFormat.Unknown;
    }

    private static ReadOnlySpan<byte> TrimLeadingBomAndWhitespace(ReadOnlySpan<byte> span)
    {
        int i = 0;
        if (span.Length >= 3 && span[0] == 0xEF && span[1] == 0xBB && span[2] == 0xBF)
        {
            i = 3;
        }
        while (i < span.Length && (span[i] == 0x20 || span[i] == 0x09 || span[i] == 0x0D || span[i] == 0x0A))
        {
            i++;
        }
        return span.Slice(i);
    }

    /// <summary>
    /// Reads up to <see cref="VideoExtractorOptions.MaxProbeBytes"/> from a live HTTP response stream
    /// into a pooled buffer (zero disk writes) and extracts RGB64 thumbnails and I-Frame metadata.
    /// </summary>
    public async ValueTask<VideoExtractionResult> ExtractFromStreamAsync(
        Stream networkStream,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(networkStream);

        long startTimestamp = Stopwatch.GetTimestamp();
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(_options.ExtractionTimeout);
        CancellationToken ct = timeoutCts.Token;

        byte[] probeBuffer = ArrayPool<byte>.Shared.Rent(_options.MaxProbeBytes);
        int totalRead = 0;

        try
        {
            while (totalRead < _options.MaxProbeBytes)
            {
                ct.ThrowIfCancellationRequested();

                int toRead = Math.Min(_options.StreamReadChunkBytes, _options.MaxProbeBytes - totalRead);
                int bytesRead = await networkStream
                    .ReadAsync(probeBuffer.AsMemory(totalRead, toRead), ct)
                    .ConfigureAwait(false);

                if (bytesRead == 0)
                {
                    break;
                }

                totalRead += bytesRead;

                // Early-out once we have enough bytes to sniff and reject non-video payloads.
                // What/How/Why (SCR-20261226-18, MED-89):
                // Wait for >= 4096 bytes before early-rejecting Unknown so MP4 streams with >197B leading
                // free/wide/skip boxes or MPD/M3U8 manifests with leading XML comments are not skipped.
                if (totalRead >= SniffMaxProbeBytes && SniffFormat(probeBuffer.AsSpan(0, totalRead)) == VideoContainerFormat.Unknown)
                {
                    var emptyMeta = new VideoStreamMetadata(
                        VideoContainerFormat.Unknown, string.Empty, string.Empty,
                        0, 0, 0, 0, 0, false, false, false, 0, totalRead);
                    return new VideoExtractionResult(
                        VideoExtractionStatus.UnsupportedFormat,
                        emptyMeta,
                        new List<PooledVideoFrame>(0),
                        Stopwatch.GetElapsedTime(startTimestamp),
                        "Magic bytes do not match MP4/ISOBMFF or WebM/EBML.");
                }
            }

            return ExtractFromMemory(probeBuffer.AsSpan(0, totalRead), startTimestamp, ct);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            var meta = new VideoStreamMetadata(
                VideoContainerFormat.Unknown, string.Empty, string.Empty,
                0, 0, 0, 0, 0, false, false, false, 0, totalRead);
            return new VideoExtractionResult(
                VideoExtractionStatus.TimedOut,
                meta,
                new List<PooledVideoFrame>(0),
                Stopwatch.GetElapsedTime(startTimestamp),
                $"Stream probe exceeded {_options.ExtractionTimeout.TotalMilliseconds:F0} ms budget.");
        }
        catch (OperationCanceledException)
        {
            var meta = new VideoStreamMetadata(
                VideoContainerFormat.Unknown, string.Empty, string.Empty,
                0, 0, 0, 0, 0, false, false, false, 0, totalRead);
            return new VideoExtractionResult(
                VideoExtractionStatus.Cancelled,
                meta,
                new List<PooledVideoFrame>(0),
                Stopwatch.GetElapsedTime(startTimestamp),
                "Extraction cancelled by caller.");
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(probeBuffer, clearArray: false);
        }
    }

    /// <summary>
    /// Synchronous zero-allocation-overhead entry point for already-buffered response chunks
    /// (e.g., from <c>KestrelMitmProxy</c> response tee buffer).
    /// </summary>
    public VideoExtractionResult ExtractFromSpan(
        ReadOnlySpan<byte> payload,
        CancellationToken cancellationToken = default)
    {
        long startTimestamp = Stopwatch.GetTimestamp();
        int cappedLength = Math.Min(payload.Length, _options.MaxProbeBytes);
        return ExtractFromMemory(payload.Slice(0, cappedLength), startTimestamp, cancellationToken);
    }

    /// <summary>
    /// End-to-end MITM bridge: probes the stream, feeds each extracted RGB64 / I-Frame buffer
    /// directly into <see cref="IFastVideoFrameScannerSink"/> (<c>FastVideoFrameScanner</c>),
    /// short-circuits on the first <see cref="VideoScanDecision.Block"/>, and deterministically
    /// returns all <see cref="ArrayPool{T}"/> buffers.
    /// </summary>
    public ValueTask<VideoBridgeScanReport> ExtractAndScanAsync(
        Stream networkStream,
        IFastVideoFrameScannerSink scannerSink,
        CancellationToken cancellationToken = default)
        => ExtractAndScanAsync(networkStream, scannerSink, failClosedWhenUnscanned: false, cancellationToken);

    public async ValueTask<VideoBridgeScanReport> ExtractAndScanAsync(
        Stream networkStream,
        IFastVideoFrameScannerSink scannerSink,
        bool failClosedWhenUnscanned,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scannerSink);

        using VideoExtractionResult extraction = await ExtractFromStreamAsync(networkStream, cancellationToken)
            .ConfigureAwait(false);

        if (extraction.IsEncryptedOrDrmProtected)
        {
            // DenyBias / Fail-Closed on Encrypted/DRM video streams that cannot be inspected.
            return new VideoBridgeScanReport(
                VideoScanDecision.Block,
                extraction.Status,
                extraction.Metadata,
                0,
                extraction.Elapsed,
                extraction.DiagnosticReason ?? "Encrypted/DRM stream blocked under DenyBias policy.");
        }

        if (extraction.Frames.Count == 0)
        {
            // INSP-05 + SCR-20261222-07 (CRIT-16): Fail-closed on explicit DoS container violations,
            // and on MalformedHeader/TimedOut under strict DenyBias/Whitelist policies (parity with ScanBufferedSpanCore).
            bool isFailClosedViolation = extraction.Status is
                VideoExtractionStatus.DoSMaxBoxSizeExceeded or
                VideoExtractionStatus.DoSMaxBoxCountExceeded or
                VideoExtractionStatus.DoSMaxDepthExceeded ||
                (failClosedWhenUnscanned && extraction.Status is
                    VideoExtractionStatus.MalformedHeader or
                    VideoExtractionStatus.TimedOut or
                    VideoExtractionStatus.UnsupportedFormat);
            return new VideoBridgeScanReport(
                isFailClosedViolation ? VideoScanDecision.Block : VideoScanDecision.Skipped,
                extraction.Status,
                extraction.Metadata,
                0,
                extraction.Elapsed,
                extraction.DiagnosticReason ?? "No keyframes extracted within probe window.");
        }

        int scanned = 0;
        for (int i = 0; i < extraction.Frames.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            PooledVideoFrame frame = extraction.Frames[i];
            if (frame.RequiresSandboxKeyframeDecode)
                continue; // SkipFastRgbScan: compressed bitstream routed to Magen.AI.Worker sandbox
            scanned++;

            VideoScanDecision decision = await scannerSink.ScanRgb64FrameAsync(
                frame.Rgb64Memory,
                frame.KeyframeMetadataMemory,
                frame.Descriptor,
                extraction.Metadata,
                cancellationToken).ConfigureAwait(false);

            if (decision == VideoScanDecision.Block)
            {
                return new VideoBridgeScanReport(
                    VideoScanDecision.Block,
                    extraction.Status,
                    extraction.Metadata,
                    scanned,
                    extraction.Elapsed,
                    $"Blocked on frame #{frame.Descriptor.FrameIndex} ({frame.Descriptor.SourceTag}).");
            }
        }

        // What/How/Why (SCR-20261222-07, CRIT-16):
        // Never fail open to VideoScanDecision.Allow when 0 frames were actually scanned locally
        // (e.g., all extracted frames require compressed bitstream decode in the Magen.AI.Worker sandbox).
        if (scanned == 0)
        {
            return new VideoBridgeScanReport(
                failClosedWhenUnscanned ? VideoScanDecision.Block : VideoScanDecision.Skipped,
                extraction.Status,
                extraction.Metadata,
                0,
                extraction.Elapsed,
                "Zero keyframes scanned (all extracted frames require sandbox keyframe decode).");
        }

        return new VideoBridgeScanReport(
            VideoScanDecision.Allow,
            extraction.Status,
            extraction.Metadata,
            scanned,
            extraction.Elapsed,
            null);
    }

    // -------------------------------------------------------------------------
    // Core Parser Dispatch
    // -------------------------------------------------------------------------

    private VideoExtractionResult ExtractFromMemory(
        ReadOnlySpan<byte> data,
        long startTimestamp,
        CancellationToken ct)
    {
        if (data.Length < 12)
        {
            var meta = new VideoStreamMetadata(
                VideoContainerFormat.Unknown, string.Empty, string.Empty,
                0, 0, 0, 0, 0, false, false, false, 0, data.Length);
            return new VideoExtractionResult(
                VideoExtractionStatus.InsufficientData,
                meta,
                new List<PooledVideoFrame>(0),
                Stopwatch.GetElapsedTime(startTimestamp),
                "Payload shorter than minimum 12-byte container header.");
        }

        VideoContainerFormat format = SniffFormat(data);
        var state = new ParseState(format, data.Length, startTimestamp, _options.ExtractionTimeout);
        var frames = new List<PooledVideoFrame>(_options.MaxFramesPerStream);

        try
        {
            VideoExtractionStatus status = format switch
            {
                VideoContainerFormat.Mp4 or VideoContainerFormat.FragmentedMp4 or VideoContainerFormat.DashSegment =>
                    ParseMp4Container(data, 0, data.Length, depth: 0, ref state, frames, ct),
                VideoContainerFormat.WebM =>
                    ParseEbmlContainer(data, 0, data.Length, depth: 0, ref state, frames, ct),
                VideoContainerFormat.HlsPlaylist =>
                    ParseHlsPlaylistReal(data, ref state, frames),
                VideoContainerFormat.DashManifest =>
                    ParseDashManifestReal(data, ref state, frames),
                VideoContainerFormat.MpegTs =>
                    ParseMpegTsKeyframeReal(data, ref state, frames),
                _ => VideoExtractionStatus.UnsupportedFormat
            };

            var metadata = new VideoStreamMetadata(
                state.Format,
                state.MajorBrandOrDocType,
                state.VideoCodec,
                state.Width,
                state.Height,
                state.Timescale,
                state.DurationUnits,
                state.SyncSampleCount,
                state.HasMoov,
                state.HasMdat,
                state.HasMoof,
                state.BoxesParsed,
                state.BytesProbed);

            if (state.IsEncrypted && string.IsNullOrEmpty(state.DiagnosticReason))
            {
                state.DiagnosticReason = $"Encrypted/DRM-protected stream detected ({state.DrmScheme ?? "unknown"}).";
            }

            return new VideoExtractionResult(
                status,
                metadata,
                frames,
                Stopwatch.GetElapsedTime(startTimestamp),
                state.DiagnosticReason,
                state.IsEncrypted,
                state.DrmScheme);
        }
        catch
        {
            for (int i = 0; i < frames.Count; i++)
            {
                frames[i].Dispose();
            }
            frames.Clear();
            throw;
        }
    }



    // -------------------------------------------------------------------------
    // MP4 / ISOBMFF (ftyp / moov / moof / mdat) Box Parser
    // -------------------------------------------------------------------------

    private VideoExtractionStatus ParseMp4Container(
        ReadOnlySpan<byte> data,
        int offset,
        int end,
        int depth,
        ref ParseState state,
        List<PooledVideoFrame> frames,
        CancellationToken ct)
    {
        if (depth > _options.MaxBoxDepth)
        {
            state.DiagnosticReason = $"MP4 box nesting exceeded MaxBoxDepth ({_options.MaxBoxDepth}).";
            return VideoExtractionStatus.DoSMaxDepthExceeded;
        }

        int cursor = offset;
        while (cursor + 8 <= end)
        {
            if (IsBudgetExpired(ref state, ct, out VideoExtractionStatus budgetStatus))
            {
                return budgetStatus;
            }

            state.BoxesParsed++;
            if (state.BoxesParsed > _options.MaxBoxCount)
            {
                state.DiagnosticReason = $"MP4 box count exceeded MaxBoxCount ({_options.MaxBoxCount}).";
                return VideoExtractionStatus.DoSMaxBoxCountExceeded;
            }

            uint size32 = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(cursor, 4));
            uint boxType = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(cursor + 4, 4));
            int headerSize = 8;
            long boxSize;

            if (size32 == 1)
            {
                // 64-bit extended largesize box
                if (cursor + 16 > end)
                {
                    state.DiagnosticReason = "Truncated 64-bit MP4 box header.";
                    return VideoExtractionStatus.MalformedHeader;
                }

                ulong size64 = BinaryPrimitives.ReadUInt64BigEndian(data.Slice(cursor + 8, 8));
                if (size64 < 16UL || size64 > (ulong)long.MaxValue)
                {
                    state.DiagnosticReason = $"Invalid 64-bit MP4 box size ({size64}).";
                    return VideoExtractionStatus.MalformedHeader;
                }

                boxSize = (long)size64;
                headerSize = 16;
            }
            else if (size32 == 0)
            {
                // Box extends to end of enclosing container/probe
                boxSize = end - cursor;
            }
            else if (size32 < 8)
            {
                state.DiagnosticReason = $"Invalid MP4 box size ({size32} < 8).";
                return VideoExtractionStatus.MalformedHeader;
            }
            else
            {
                boxSize = size32;
            }

            // Strict DoS check: reject declared boxes larger than MaxBoxSizeBytes
            // Exception: top-level mdat in a progressive stream legitimately declares the full video size;
            // we still cap the scanned payload strictly to the available probe slice!
            if (boxType != BoxMdat && boxSize > _options.MaxBoxSizeBytes)
            {
                state.DiagnosticReason = $"MP4 box '{FourCcToString(boxType)}' size {boxSize} exceeds MaxBoxSizeBytes ({_options.MaxBoxSizeBytes}).";
                return VideoExtractionStatus.DoSMaxBoxSizeExceeded;
            }

            // INSP-03: Overflow-safe subtraction prevents signed int64 wrap when boxSize is near long.MaxValue.
            int payloadStart = cursor + headerSize;
            long remaining = end - cursor;
            int availableEnd = boxSize >= remaining ? end : cursor + (int)boxSize;
            int payloadLength = Math.Max(0, availableEnd - payloadStart);
            ReadOnlySpan<byte> payload = data.Slice(payloadStart, payloadLength);

            switch (boxType)
            {
                case BoxFtyp:
                case BoxStyp:
                    ParseMp4Ftyp(payload, ref state);
                    break;

                case BoxMoov:
                    state.HasMoov = true;
                    {
                        var childStatus = ParseMp4Container(data, payloadStart, availableEnd, depth + 1, ref state, frames, ct);
                        if (childStatus != VideoExtractionStatus.Success)
                        {
                            return childStatus;
                        }
                    }
                    break;

                case BoxMoof:
                    state.HasMoof = true;
                    state.Format = VideoContainerFormat.FragmentedMp4;
                    {
                        var childStatus = ParseMp4Container(data, payloadStart, availableEnd, depth + 1, ref state, frames, ct);
                        if (childStatus != VideoExtractionStatus.Success)
                        {
                            return childStatus;
                        }
                    }
                    break;

                case BoxTrak:
                case BoxMdia:
                case BoxMinf:
                case BoxStbl:
                case BoxTraf:
                case BoxUdta:
                case BoxIlst:
                    {
                        var childStatus = ParseMp4Container(data, payloadStart, availableEnd, depth + 1, ref state, frames, ct);
                        if (childStatus != VideoExtractionStatus.Success)
                        {
                            return childStatus;
                        }
                    }
                    break;

                case BoxCovr:
                    {
                        bool prevInCovr = state.InsideCovr;
                        state.InsideCovr = true;
                        var childStatus = ParseMp4Container(data, payloadStart, availableEnd, depth + 1, ref state, frames, ct);
                        state.InsideCovr = prevInCovr;
                        if (childStatus != VideoExtractionStatus.Success)
                        {
                            return childStatus;
                        }
                    }
                    break;

                case BoxPssh:
                    state.IsEncrypted = true;
                    state.DrmScheme ??= "mp4:pssh";
                    break;

                case BoxSinf:
                    state.IsEncrypted = true;
                    state.DrmScheme ??= "mp4:sinf";
                    break;

                case BoxMeta:
                    // FullBox (4 bytes version+flags) before child boxes
                    if (payloadLength > 4)
                    {
                        var childStatus = ParseMp4Container(data, payloadStart + 4, availableEnd, depth + 1, ref state, frames, ct);
                        if (childStatus != VideoExtractionStatus.Success)
                        {
                            return childStatus;
                        }
                    }
                    break;

                case BoxMvhd:
                    ParseMp4Mvhd(payload, ref state);
                    break;

                case BoxTkhd:
                    ParseMp4Tkhd(payload, ref state);
                    break;

                case BoxStsd:
                    ParseMp4Stsd(payload, ref state);
                    break;

                case BoxStss:
                    ParseMp4Stss(payload, ref state);
                    break;

                case BoxTrun:
                    ParseMp4Trun(payload, ref state);
                    break;

                case BoxData:
                    // Embedded cover/thumbnail atom inside covr/data (8 bytes type+locale header).
                    // Cap cover art to at most 1 frame ONLY inside an actual covr box, and never let covr stuffing exhaust MaxFramesPerStream.
                    if (state.InsideCovr && payloadLength > 12 && state.CoverFramesExtracted < 1)
                    {
                        int beforeCount = frames.Count;
                        ExtractRgb64FrameFromPayload(
                            payload.Slice(8),
                            payloadStart + 8,
                            isSyncKeyframe: true,
                            sourceTag: "mp4:covr",
                            frames,
                            isCoverArt: true);
                        if (frames.Count > beforeCount)
                        {
                            state.CoverFramesExtracted++;
                        }
                    }
                    break;

                case BoxMdat:
                    state.HasMdat = true;
                    ExtractMp4MdatKeyframes(payload, payloadStart, ref state, frames, ct);
                    break;
            }

            if (availableEnd <= cursor)
            {
                break;
            }

            // INSP-03: Overflow-safe advance; if declared box meets or exceeds probe buffer, stop cleanly.
            if (boxSize >= end - cursor)
            {
                break;
            }

            cursor += (int)boxSize;
        }

        return VideoExtractionStatus.Success;
    }

    private static void ParseMp4Ftyp(ReadOnlySpan<byte> payload, ref ParseState state)
    {
        if (payload.Length >= 4)
        {
            uint major = BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(0, 4));
            state.MajorBrandOrDocType = FourCcToString(major);
        }
    }

    private static void ParseMp4Mvhd(ReadOnlySpan<byte> payload, ref ParseState state)
    {
        if (payload.Length < 20)
        {
            return;
        }

        byte version = payload[0];
        if (version == 0 && payload.Length >= 20)
        {
            state.Timescale = BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(12, 4));
            state.DurationUnits = BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(16, 4));
        }
        else if (version == 1 && payload.Length >= 32)
        {
            state.Timescale = BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(20, 4));
            state.DurationUnits = BinaryPrimitives.ReadUInt64BigEndian(payload.Slice(24, 8));
        }
    }

    private static void ParseMp4Tkhd(ReadOnlySpan<byte> payload, ref ParseState state)
    {
        if (payload.Length < 84)
        {
            return;
        }

        byte version = payload[0];
        int widthOffset = version == 1 ? 88 : 76;
        if (payload.Length >= widthOffset + 8)
        {
            // 16.16 fixed-point width & height
            int w = (int)(BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(widthOffset, 4)) >> 16);
            int h = (int)(BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(widthOffset + 4, 4)) >> 16);
            if (w > 0 && h > 0)
            {
                state.Width = w;
                state.Height = h;
            }
        }
    }

    private static void ParseMp4Stsd(ReadOnlySpan<byte> payload, ref ParseState state)
    {
        // FullBox (4) + entry_count (4) + first entry [size(4) + format(4)]
        if (payload.Length < 16)
        {
            return;
        }

        uint entryCount = BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(4, 4));
        if (entryCount == 0)
        {
            return;
        }

        // What/How/Why (SCR-20261226-18, MED-90):
        // Iterate EVERY entry in stsd (bounded at 64 entries) using each entry's declared size so secondary
        // encv/sinf entries after an initial clear avc1 entry can never bypass DRM fail-closed detection.
        int entryCursor = 8;
        uint cappedEntries = Math.Min(entryCount, 64u);
        for (uint entryIdx = 0; entryIdx < cappedEntries && entryCursor + 8 <= payload.Length; entryIdx++)
        {
            uint entrySize = BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(entryCursor, 4));
            uint codecFourCc = BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(entryCursor + 4, 4));
            if (entrySize < 8u || entrySize > (uint)(payload.Length - entryCursor))
            {
                break;
            }

            int entryEnd = entryCursor + (int)entrySize;
            string codec = FourCcToString(codecFourCc);
            if (codecFourCc == BoxEncv)
            {
                state.IsEncrypted = true;
                state.DrmScheme ??= "mp4:encv";
                if (string.IsNullOrEmpty(state.VideoCodec))
                {
                    state.VideoCodec = codec;
                }
                if (entryEnd >= entryCursor + 36 && (state.Width == 0 || state.Height == 0))
                {
                    state.Width = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(entryCursor + 32, 2));
                    state.Height = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(entryCursor + 34, 2));
                }
            }
            else if (codec is "avc1" or "avc3" or "hvc1" or "hev1" or "vp08" or "vp09" or "av01" or "mp4v")
            {
                if (string.IsNullOrEmpty(state.VideoCodec))
                {
                    state.VideoCodec = codec;
                }
                // VisualSampleEntry width/height sit at entry offset +32
                if (entryEnd >= entryCursor + 36 && (state.Width == 0 || state.Height == 0))
                {
                    state.Width = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(entryCursor + 32, 2));
                    state.Height = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(entryCursor + 34, 2));
                }
            }

            // Scan child boxes inside THIS VisualSampleEntry (after 86-byte header) for sinf
            if (!state.IsEncrypted && entryEnd >= entryCursor + 94)
            {
                int childCursor = entryCursor + 86;
                while (childCursor + 8 <= entryEnd)
                {
                    uint childSize = BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(childCursor, 4));
                    uint childType = BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(childCursor + 4, 4));
                    if (childType == BoxSinf)
                    {
                        state.IsEncrypted = true;
                        state.DrmScheme ??= "mp4:sinf";
                        break;
                    }
                    if (childSize < 8u || childSize > (uint)(entryEnd - childCursor))
                    {
                        break;
                    }
                    childCursor += (int)childSize;
                }
            }

            entryCursor = entryEnd;
        }
    }

    private static void ParseMp4Stss(ReadOnlySpan<byte> payload, ref ParseState state)
    {
        // Sync Sample Table (I-Frame indices): FullBox (4) + entry_count (4)
        if (payload.Length < 8)
        {
            return;
        }

        uint count = BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(4, 4));
        state.SyncSampleCount = (int)Math.Min(count, 100_000U);
    }

    private static void ParseMp4Trun(ReadOnlySpan<byte> payload, ref ParseState state)
    {
        // Fragmented MP4 Track Run box: FullBox (4) + sample_count (4)
        if (payload.Length < 8)
        {
            return;
        }

        uint flags = ((uint)payload[1] << 16) | ((uint)payload[2] << 8) | payload[3];
        uint sampleCount = BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(4, 4));
        // If first_sample_flags_present (0x000004), check sample_is_non_sync_sample bit (0x00010000)
        if ((flags & 0x000004U) != 0 && sampleCount > 0)
        {
            int offset = 8 + ((flags & 0x000001U) != 0 ? 4 : 0);
            if (payload.Length >= offset + 4)
            {
                uint firstSampleFlags = BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(offset, 4));
                if ((firstSampleFlags & 0x00010000U) == 0)
                {
                    state.SyncSampleCount++;
                }
            }
        }
    }

    private void ExtractMp4MdatKeyframes(
        ReadOnlySpan<byte> mdatPayload,
        long mdatStreamOffset,
        ref ParseState state,
        List<PooledVideoFrame> frames,
        CancellationToken ct)
    {
        if (mdatPayload.Length < 8 || state.MediaFramesExtracted >= _options.MaxFramesPerStream)
        {
            return;
        }

        bool isHevcCodec = state.VideoCodec is "hvc1" or "hev1" or "V_MPEGH/ISO/HEVC";
        bool isAvcCodec = state.VideoCodec is "avc1" or "avc3" or "V_MPEG4/ISO/AVC";
        bool sawHevcParamSet = false;
        bool sawAvcParamSet = false;

        // Preserve leading VPS(32)/SPS(33)/PPS(34) (HEVC) or SPS(7)/PPS(8) (H.264) before an IDR/IRAP.
        int paramSetSpanStart = -1;
        int paramSetSpanEnd = -1;

        // 1) Scan for AVCC/HVCC length-prefixed H.264/HEVC IRAP/IDR NAL units inside mdat
        int pos = 0;
        int nalChecks = 0;
        while (pos + 5 <= mdatPayload.Length && state.MediaFramesExtracted < _options.MaxFramesPerStream && nalChecks < 64)
        {
            if (ct.IsCancellationRequested)
            {
                return;
            }

            nalChecks++;
            uint nalLen = BinaryPrimitives.ReadUInt32BigEndian(mdatPayload.Slice(pos, 4));
            // INSP-03: Compare as long to avoid silent uint truncation of MaxBoxSizeBytes.
            if (nalLen >= 2 && nalLen <= (uint)(mdatPayload.Length - pos - 4) && (long)nalLen <= _options.MaxBoxSizeBytes)
            {
                byte nalHeader = mdatPayload[pos + 4];
                bool forbiddenZeroClear = (nalHeader & 0x80) == 0;
                int h264Type = nalHeader & 0x1F;
                int hevcType = (nalHeader >> 1) & 0x3F;
                bool isHevcIdr = false;
                bool isAvcIdr = false;
                string? sourceTag = null;

                if (forbiddenZeroClear)
                {
                    if (isHevcCodec)
                    {
                        // Strict HEVC NALU classification: VPS(32)/SPS(33)/PPS(34) and IRAP (BLA 16..18, IDR 19..20, CRA 21)
                        if (hevcType is 32 or 33 or 34)
                        {
                            sawHevcParamSet = true;
                            if (paramSetSpanStart < 0) paramSetSpanStart = pos;
                            paramSetSpanEnd = pos + 4 + (int)nalLen;
                        }
                        else if (hevcType is 16 or 17 or 18 or 19 or 20 or 21)
                        {
                            isHevcIdr = true;
                            sourceTag = hevcType == 21
                                ? "mp4:mdat:hevc-cra"
                                : hevcType is 16 or 17 or 18
                                    ? "mp4:mdat:hevc-bla"
                                    : "mp4:mdat:hevc-idr";
                        }
                    }
                    else if (isAvcCodec)
                    {
                        // Strict H.264 NALU classification: never evaluate hevcType so SEI 0x26 (type 6) and PPS 0x28 (type 8)
                        // are never misidentified as HEVC IDR (19/20).
                        if (h264Type is 7 or 8)
                        {
                            sawAvcParamSet = true;
                            if (paramSetSpanStart < 0) paramSetSpanStart = pos;
                            paramSetSpanEnd = pos + 4 + (int)nalLen;
                        }
                        else if (h264Type == 5)
                        {
                            isAvcIdr = true;
                            sourceTag = "mp4:mdat:avc-idr";
                        }
                    }
                    else
                    {
                        // Unknown codec: guard against H.264 SEI (0x26 -> type 6) and PPS (0x28 -> type 8) masquerading as HEVC IDR,
                        // while allowing HEVC IDR_N_LP (0x28 0x01) once a genuine HEVC VPS/SPS/PPS has been observed.
                        if (!sawHevcParamSet && (h264Type is 7 or 8))
                        {
                            sawAvcParamSet = true;
                            if (paramSetSpanStart < 0) paramSetSpanStart = pos;
                            paramSetSpanEnd = pos + 4 + (int)nalLen;
                        }
                        else if (h264Type == 5)
                        {
                            isAvcIdr = true;
                            sourceTag = "mp4:mdat:avc-idr";
                        }
                        // What/How/Why (SCR-20261222-07, HIGH-70):
                        // Require valid base-layer HEVC 2-byte header (nuh_layer_id == 0, temporal_id_plus1 in 1..7)
                        // so H.264 P/B-slice 0x41 (whose shifted bits equal 32) is never misclassified as HEVC VPS.
                        else if (!sawAvcParamSet && h264Type != 6 && IsLikelyHevcParamSetHeader(mdatPayload, pos + 4))
                        {
                            sawHevcParamSet = true;
                            if (paramSetSpanStart < 0) paramSetSpanStart = pos;
                            paramSetSpanEnd = pos + 4 + (int)nalLen;
                        }
                        else if (sawHevcParamSet && IsLikelyHevcIrapHeader(mdatPayload, pos + 4))
                        {
                            isHevcIdr = true;
                            sourceTag = hevcType == 21
                                ? "mp4:mdat:hevc-cra"
                                : hevcType is 16 or 17 or 18
                                    ? "mp4:mdat:hevc-bla"
                                    : "mp4:mdat:hevc-idr";
                        }
                    }
                }

                if (isAvcIdr || isHevcIdr)
                {
                    state.SyncSampleCount++;
                    int naluEnd = pos + 4 + (int)nalLen;
                    bool includeParamSets = paramSetSpanStart >= 0 && paramSetSpanEnd <= pos &&
                                            (naluEnd - paramSetSpanStart) <= _options.MaxKeyframePayloadBytes;
                    // What/How/Why (SCR-20261222-07, HIGH-70):
                    // Preserve the 4-byte AVCC/HVCC length prefix consistently whether or not parameter sets are prepended,
                    // matching MediaFoundationKeyframeDecoder.BuildAnnexBFrameBuffer wire expectations.
                    int sliceStart = includeParamSets ? paramSetSpanStart : pos;
                    int rawAvailable = naluEnd - sliceStart;
                    int sliceLen = Math.Min(rawAvailable, _options.MaxKeyframePayloadBytes);

                    int beforeCount = frames.Count;
                    ExtractRgb64FrameFromPayload(
                        mdatPayload.Slice(sliceStart, sliceLen),
                        mdatStreamOffset + sliceStart,
                        isSyncKeyframe: true,
                        sourceTag: sourceTag ?? "mp4:mdat:idr",
                        frames);
                    if (frames.Count > beforeCount)
                    {
                        state.MediaFramesExtracted++;
                    }
                }

                pos += 4 + (int)nalLen;
                continue;
            }

            break;
        }

        // 2) Fallback: if mdat uses Annex-B start codes (00 00 01) or opaque codec framing,
        // emit one bounded lightweight RGB64 spatial signature buffer from the leading mdat slice
        if (state.MediaFramesExtracted == 0 && mdatPayload.Length >= 32)
        {
            int sliceLen = Math.Min(mdatPayload.Length, _options.MaxKeyframePayloadBytes);
            int beforeCount = frames.Count;
            ExtractRgb64FrameFromPayload(
                mdatPayload.Slice(0, sliceLen),
                mdatStreamOffset,
                isSyncKeyframe: state.SyncSampleCount > 0,
                sourceTag: "mp4:mdat:head",
                frames);
            if (frames.Count > beforeCount)
            {
                state.MediaFramesExtracted++;
            }
        }
    }

    // -------------------------------------------------------------------------
    // WebM / Matroska (EBML RFC 8794) Header & Cluster Keyframe Parser
    // -------------------------------------------------------------------------

    private VideoExtractionStatus ParseEbmlContainer(
        ReadOnlySpan<byte> data,
        int offset,
        int end,
        int depth,
        ref ParseState state,
        List<PooledVideoFrame> frames,
        CancellationToken ct)
    {
        if (depth > _options.MaxBoxDepth)
        {
            state.DiagnosticReason = $"EBML element nesting exceeded MaxBoxDepth ({_options.MaxBoxDepth}).";
            return VideoExtractionStatus.DoSMaxDepthExceeded;
        }

        int cursor = offset;
        while (cursor < end)
        {
            if (IsBudgetExpired(ref state, ct, out VideoExtractionStatus budgetStatus))
            {
                return budgetStatus;
            }

            state.BoxesParsed++;
            if (state.BoxesParsed > _options.MaxBoxCount)
            {
                state.DiagnosticReason = $"EBML element count exceeded MaxBoxCount ({_options.MaxBoxCount}).";
                return VideoExtractionStatus.DoSMaxBoxCountExceeded;
            }

            if (!TryReadEbmlVint(data, ref cursor, end, keepMarkerBit: true, out ulong elementId, out _))
            {
                return depth == 0 && state.BoxesParsed <= 1
                    ? VideoExtractionStatus.MalformedHeader
                    : VideoExtractionStatus.Success;
            }

            if (!TryReadEbmlVint(data, ref cursor, end, keepMarkerBit: false, out ulong elementSize, out bool isUnknownSize))
            {
                return VideoExtractionStatus.Success;
            }

            if (!isUnknownSize && elementSize > (ulong)_options.MaxBoxSizeBytes &&
                elementId is not (EbmlIdSegment or EbmlIdCluster))
            {
                state.DiagnosticReason = $"EBML element 0x{elementId:X} size {elementSize} exceeds MaxBoxSizeBytes ({_options.MaxBoxSizeBytes}).";
                return VideoExtractionStatus.DoSMaxBoxSizeExceeded;
            }

            int payloadStart = cursor;
            // Overflow-safe bounds calculation: never compute (ulong)payloadStart + elementSize directly.
            ulong remaining = (ulong)(end - payloadStart);
            int availableEnd = (isUnknownSize || elementSize >= remaining)
                ? end
                : payloadStart + (int)elementSize;
            int payloadLength = Math.Max(0, availableEnd - payloadStart);
            ReadOnlySpan<byte> payload = data.Slice(payloadStart, payloadLength);

            switch (elementId)
            {
                case EbmlIdHeader:
                case EbmlIdSegment:
                case EbmlIdInfo:
                case EbmlIdTracks:
                case EbmlIdVideo:
                case EbmlIdContentEncodings:
                case EbmlIdContentEncoding:
                case EbmlIdCluster:
                case EbmlIdBlockGroup:
                    {
                        var childStatus = ParseEbmlContainer(data, payloadStart, availableEnd, depth + 1, ref state, frames, ct);
                        if (childStatus != VideoExtractionStatus.Success)
                        {
                            return childStatus;
                        }
                    }
                    break;

                case EbmlIdTrackEntry:
                    {
                        state.CurrentTrackNumber = 0;
                        state.CurrentTrackType = 0;
                        var childStatus = ParseEbmlContainer(data, payloadStart, availableEnd, depth + 1, ref state, frames, ct);
                        if (childStatus != VideoExtractionStatus.Success)
                        {
                            return childStatus;
                        }
                        // What/How/Why (SCR-20261226-18, MED-91):
                        // Support arbitrary EBML TrackNumber values (> 64) via lazy HashSet fallback so high-numbered
                        // Matroska/WebM video tracks are never silently dropped as non-video.
                        if (state.CurrentTrackType == 1 && state.CurrentTrackNumber >= 1UL)
                        {
                            if (state.CurrentTrackNumber <= 64UL)
                            {
                                state.VideoTrackMask |= 1UL << (int)(state.CurrentTrackNumber - 1UL);
                            }
                            else
                            {
                                (state.VideoTrackNumbers ??= new HashSet<ulong>()).Add(state.CurrentTrackNumber);
                            }
                        }
                    }
                    break;

                case EbmlIdTrackNumber:
                    state.CurrentTrackNumber = ReadBigEndianUInt(payload);
                    break;

                case EbmlIdTrackType:
                    state.CurrentTrackType = (byte)Math.Min(ReadBigEndianUInt(payload), 255UL);
                    state.HasSeenTrackTypes = true;
                    break;

                case EbmlIdContentEncryption:
                    state.IsEncrypted = true;
                    state.DrmScheme ??= "webm:ContentEncryption";
                    break;

                case EbmlIdDocType:
                    if (payloadLength > 0 && payloadLength <= 32)
                    {
                        string docType = Encoding.ASCII.GetString(payload).TrimEnd('\0');
                        state.MajorBrandOrDocType = docType;
                        state.Format = docType.Equals("matroska", StringComparison.OrdinalIgnoreCase)
                            ? VideoContainerFormat.Matroska
                            : VideoContainerFormat.WebM;
                    }
                    break;

                case EbmlIdTimestampScale:
                    state.Timescale = (uint)Math.Min(ReadBigEndianUInt(payload), uint.MaxValue);
                    break;

                case EbmlIdCodecId:
                    if (payloadLength > 0 && payloadLength <= 32)
                    {
                        string codecId = Encoding.ASCII.GetString(payload).TrimEnd('\0');
                        if (codecId.StartsWith("V_", StringComparison.Ordinal) &&
                            (state.CurrentTrackType == 0 || state.CurrentTrackType == 1))
                        {
                            state.VideoCodec = codecId;
                        }
                    }
                    break;

                case EbmlIdPixelWidth:
                    if (state.CurrentTrackType == 0 || state.CurrentTrackType == 1)
                    {
                        state.Width = (int)Math.Min(ReadBigEndianUInt(payload), 16384UL);
                    }
                    break;

                case EbmlIdPixelHeight:
                    if (state.CurrentTrackType == 0 || state.CurrentTrackType == 1)
                    {
                        state.Height = (int)Math.Min(ReadBigEndianUInt(payload), 16384UL);
                    }
                    break;

                case EbmlIdSimpleBlock:
                case EbmlIdBlock:
                    state.HasMdat = true;
                    ParseEbmlBlock(payload, payloadStart, isSimpleBlock: elementId == EbmlIdSimpleBlock, ref state, frames);
                    break;
            }

            if (isUnknownSize || elementSize >= remaining)
            {
                break;
            }

            cursor = availableEnd;
        }

        return VideoExtractionStatus.Success;
    }

    private void ParseEbmlBlock(
        ReadOnlySpan<byte> blockPayload,
        long streamOffset,
        bool isSimpleBlock,
        ref ParseState state,
        List<PooledVideoFrame> frames)
    {
        if (blockPayload.Length < 4 || frames.Count >= _options.MaxFramesPerStream)
        {
            return;
        }

        int pos = 0;
        if (!TryReadEbmlVint(blockPayload, ref pos, blockPayload.Length, keepMarkerBit: false, out ulong trackNumber, out _))
        {
            return;
        }

        // Filter out non-video tracks (audio/subtitle/etc.) whenever TrackType entries were declared in Tracks.
        if (state.HasSeenTrackTypes)
        {
            bool isVideoTrack = trackNumber >= 1UL &&
                ((trackNumber <= 64UL && (state.VideoTrackMask & (1UL << (int)(trackNumber - 1UL))) != 0UL) ||
                 (trackNumber > 64UL && state.VideoTrackNumbers is not null && state.VideoTrackNumbers.Contains(trackNumber)));
            if (!isVideoTrack)
            {
                return;
            }
        }

        // 2-byte relative timecode + 1-byte flags
        if (pos + 3 > blockPayload.Length)
        {
            return;
        }

        byte flags = blockPayload[pos + 2];
        bool isKeyframe = isSimpleBlock && (flags & 0x80) != 0;
        if (isKeyframe)
        {
            state.SyncSampleCount++;
        }

        int frameDataOffset = pos + 3;
        int frameDataLen = blockPayload.Length - frameDataOffset;
        if (frameDataLen <= 0)
        {
            return;
        }

        if (isKeyframe || frames.Count == 0)
        {
            int sliceLen = Math.Min(frameDataLen, _options.MaxKeyframePayloadBytes);
            ExtractRgb64FrameFromPayload(
                blockPayload.Slice(frameDataOffset, sliceLen),
                streamOffset + frameDataOffset,
                isSyncKeyframe: isKeyframe,
                sourceTag: isKeyframe ? "webm:simpleblock:keyframe" : "webm:block:head",
                frames);
        }
    }

    /// <summary>
    /// Decodes an RFC 8794 EBML Variable-Length Integer (1..8 bytes) with zero allocations.
    /// </summary>
    internal static bool TryReadEbmlVint(
        ReadOnlySpan<byte> data,
        ref int offset,
        int end,
        bool keepMarkerBit,
        out ulong value,
        out bool isUnknownSize)
    {
        value = 0;
        isUnknownSize = false;

        if (offset >= end)
        {
            return false;
        }

        byte first = data[offset];
        if (first == 0)
        {
            // Invalid EBML VINT (leading byte cannot be 0x00)
            return false;
        }

        int length = 1;
        byte mask = 0x80;
        while ((first & mask) == 0)
        {
            mask >>= 1;
            length++;
            if (length > 8)
            {
                return false;
            }
        }

        if (offset + length > end)
        {
            return false;
        }

        ulong result = keepMarkerBit ? first : (ulong)(first & ~mask);
        ulong allOnesDataMask = (1UL << (7 * length)) - 1UL;

        for (int i = 1; i < length; i++)
        {
            result = (result << 8) | data[offset + i];
        }

        if (!keepMarkerBit && result == allOnesDataMask)
        {
            isUnknownSize = true;
        }

        offset += length;
        value = result;
        return true;
    }

    // -------------------------------------------------------------------------
    // Lightweight RGB64 Thumbnail & I-Frame Metadata Synthesis (ArrayPool<byte>)
    // -------------------------------------------------------------------------

    private void ExtractRgb64FrameFromPayload(
        ReadOnlySpan<byte> rawPayload,
        long streamOffset,
        bool isSyncKeyframe,
        string sourceTag,
        List<PooledVideoFrame> frames,
        bool isCoverArt = false)
    {
        bool hasCoverArt = false;
        for (int f = 0; f < frames.Count; f++)
        {
            if (frames[f].Descriptor.SourceTag.Contains("covr", StringComparison.OrdinalIgnoreCase))
            {
                hasCoverArt = true;
                break;
            }
        }
        int effectiveCap = (isCoverArt != hasCoverArt)
            ? _options.MaxFramesPerStream + 1
            : _options.MaxFramesPerStream;
        if (rawPayload.IsEmpty || frames.Count >= effectiveCap)
        {
            return;
        }

        byte[] rgb64 = ArrayPool<byte>.Shared.Rent(PooledVideoFrame.Rgb64ByteLength);
        int metaLen = Math.Min(rawPayload.Length, _options.MaxKeyframePayloadBytes);
        byte[] metaBuf = ArrayPool<byte>.Shared.Rent(metaLen);

        try
        {
            rawPayload.Slice(0, metaLen).CopyTo(metaBuf);
            bool decodedRealPixels = TryDecodeRgb64FromImagePayload(
                rawPayload, rgb64.AsSpan(0, PooledVideoFrame.Rgb64ByteLength));
            if (!decodedRealPixels)
            {
                // RequiresSandboxKeyframeDecode: clear rented ArrayPool bytes so stale memory never enters scanner.
                Array.Clear(rgb64, 0, PooledVideoFrame.Rgb64ByteLength);
            }

            var descriptor = new VideoFrameDescriptor(
                FrameIndex: frames.Count,
                StreamOffset: streamOffset,
                RawKeyframeLength: rawPayload.Length,
                IsSyncKeyframe: isSyncKeyframe,
                SourceTag: decodedRealPixels ? sourceTag : $"{sourceTag}:sandbox-idr",
                RgbWidth: PooledVideoFrame.Rgb64Width,
                RgbHeight: PooledVideoFrame.Rgb64Height);

            frames.Add(new PooledVideoFrame(
                rgb64, metaBuf, metaLen, descriptor,
                requiresSandboxKeyframeDecode: !decodedRealPixels));
        }
        catch
        {
            ArrayPool<byte>.Shared.Return(rgb64, clearArray: false);
            ArrayPool<byte>.Shared.Return(metaBuf, clearArray: false);
            throw;
        }
    }

    /// <summary>
    /// Populates a deterministic 64x64 RGB24 buffer (12,288 bytes) directly from the keyframe's
    /// raw bitstream energy/byte distribution (zero AI, zero external codec DLLs, zero disk writes).
    /// Downstream <c>FastVideoFrameScanner</c> can run perceptual hashing / skin-tone / histogram
    /// checks directly on this pooled buffer.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static bool TryDecodeRgb64FromImagePayload(ReadOnlySpan<byte> source, Span<byte> rgb64)
    {
        // [R2-P0-06] Zero Silent Stubs: NEVER synthesize gray (128) or fake black (0,0,0) frames
        // that trick downstream heuristics into returning Allow. Only populate rgb64 when SkiaSharp
        // decodes real image pixels (e.g. MP4 covr JPEG/PNG thumbnail); otherwise return false so
        // callers route the compressed [Extradata + IDR NALU] packet to Magen.AI.Worker Media Foundation!
        byte[] rgbaTmp = ArrayPool<byte>.Shared.Rent(PixelHeuristicsEngine.TotalPixels * 4);
        try
        {
            if (PixelHeuristicsEngine.TryDecodeToRgba64x64(
                    source,
                    rgbaTmp.AsSpan(0, PixelHeuristicsEngine.TotalPixels * 4)))
            {
                int pixelCount = PooledVideoFrame.Rgb64Width * PooledVideoFrame.Rgb64Height;
                for (int p = 0; p < pixelCount; p++)
                {
                    int srcOff = p * 4;
                    int dstOff = p * 3;
                    rgb64[dstOff] = rgbaTmp[srcOff];
                    rgb64[dstOff + 1] = rgbaTmp[srcOff + 1];
                    rgb64[dstOff + 2] = rgbaTmp[srcOff + 2];
                }
                return true;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rgbaTmp);
        }

        return false;
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsBudgetExpired(
        ref ParseState state,
        CancellationToken ct,
        out VideoExtractionStatus status)
    {
        if (ct.IsCancellationRequested)
        {
            status = VideoExtractionStatus.Cancelled;
            return true;
        }

        if (Stopwatch.GetElapsedTime(state.StartTimestamp) >= state.TimeoutBudget)
        {
            state.DiagnosticReason = $"Parsing exceeded {state.TimeoutBudget.TotalMilliseconds:F0} ms DoS timeout.";
            status = VideoExtractionStatus.TimedOut;
            return true;
        }

        status = VideoExtractionStatus.Success;
        return false;
    }

    private static ulong ReadBigEndianUInt(ReadOnlySpan<byte> bytes)
    {
        ulong result = 0;
        int len = Math.Min(bytes.Length, 8);
        for (int i = 0; i < len; i++)
        {
            result = (result << 8) | bytes[i];
        }
        return result;
    }

    private static string FourCcToString(uint fourCc)
    {
        Span<char> chars = stackalloc char[4];
        chars[0] = ToPrintableAscii((byte)(fourCc >> 24));
        chars[1] = ToPrintableAscii((byte)(fourCc >> 16));
        chars[2] = ToPrintableAscii((byte)(fourCc >> 8));
        chars[3] = ToPrintableAscii((byte)fourCc);
        return new string(chars);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static char ToPrintableAscii(byte b) =>
        b is >= 0x20 and <= 0x7E ? (char)b : '.';

    private struct ParseState
    {
        public VideoContainerFormat Format;
        public string MajorBrandOrDocType;
        public string VideoCodec;
        public int Width;
        public int Height;
        public uint Timescale;
        public ulong DurationUnits;
        public int SyncSampleCount;
        public bool HasMoov;
        public bool HasMdat;
        public bool HasMoof;
        public int BoxesParsed;
        public readonly int BytesProbed;
        public readonly long StartTimestamp;
        public readonly TimeSpan TimeoutBudget;
        public string? DiagnosticReason;
        public bool IsEncrypted;
        public string? DrmScheme;
        public int CoverFramesExtracted;
        public int MediaFramesExtracted;
        public bool InsideCovr;
        public ulong CurrentTrackNumber;
        public byte CurrentTrackType;
        public ulong VideoTrackMask;
        public HashSet<ulong>? VideoTrackNumbers;
        public bool HasSeenTrackTypes;

        public ParseState(
            VideoContainerFormat format,
            int bytesProbed,
            long startTimestamp,
            TimeSpan timeoutBudget)
        {
            Format = format;
            MajorBrandOrDocType = string.Empty;
            VideoCodec = string.Empty;
            Width = 0;
            Height = 0;
            Timescale = 0;
            DurationUnits = 0;
            SyncSampleCount = 0;
            HasMoov = false;
            HasMdat = false;
            HasMoof = false;
            BoxesParsed = 0;
            BytesProbed = bytesProbed;
            StartTimestamp = startTimestamp;
            TimeoutBudget = timeoutBudget;
            DiagnosticReason = null;
            IsEncrypted = false;
            DrmScheme = null;
            CoverFramesExtracted = 0;
            MediaFramesExtracted = 0;
            InsideCovr = false;
            CurrentTrackNumber = 0;
            CurrentTrackType = 0;
            VideoTrackMask = 0;
            VideoTrackNumbers = null;
            HasSeenTrackTypes = false;
        }
    }

    // =========================================================================
    // MAGEN 3.2 REAL VIDEO KEYFRAME EXTRACTION & HTTP 206 SESSION CACHE
    // (QA Report 16 [R16-P0-01, R16-P0-02] — Zero Silent Stubs, Zero Fail-Open)
    // =========================================================================

    /// <summary>
    /// Extracts compressed H.264/HEVC/VP9/AV1 IDR Keyframe payload ([Extradata][NALU]) for safe decoding
    /// inside the MagenAiSandbox AppContainer via RingJobKind.VideoKeyframeInspect.
    /// Never runs a C/C++ video decoder inside the SYSTEM Magen.Core process.
    /// </summary>
    internal static bool TryExtractCompressedKeyframePacket(
        ReadOnlySpan<byte> bitstream,
        ReadOnlySpan<byte> codecExtradata,
        out byte[]? packet,
        out ushort extradataLength)
        => TryExtractCompressedKeyframePacket(bitstream, codecExtradata, codecTag: 0, out packet, out extradataLength);

    internal static bool TryExtractCompressedKeyframePacket(
        ReadOnlySpan<byte> bitstream,
        ReadOnlySpan<byte> codecExtradata,
        ushort codecTag,
        out byte[]? packet,
        out ushort extradataLength)
    {
        packet = null;
        extradataLength = 0;
        if (bitstream.IsEmpty) return false;

        // What/How/Why (SCR-20261222-07, HIGH-70):
        // Distinguish AVCC/HVCC length-prefixed NALU buffers from Annex-B start-code bitstreams so
        // 4-byte NALU lengths like 0x000001xx are never false-matched as Annex-B 00 00 01 start codes,
        // and tighten HEVC VPS/SPS/PPS checks against H.264 P-slice 0x41.
        int naluStart = 0;
        bool hasLengthPrefixedExtradata = !codecExtradata.IsEmpty && codecTag is 1 or 2;
        bool startsWithAnnexB = !hasLengthPrefixedExtradata && HasAnnexBStartCodePrefix(bitstream);
        if (!startsWithAnnexB && TryFindLengthPrefixedKeyframeOffset(bitstream, codecExtradata, codecTag, out int lpOffset))
        {
            naluStart = lpOffset;
        }
        else
        {
            // Locate Annex-B start code (00 00 01 or 00 00 00 01) for H.264 (SPS 7 / PPS 8 / IDR 5)
            // or HEVC (VPS 32 / SPS 33 / PPS 34 / BLA 16..18 / IDR 19..20 / CRA 21), preserving
            // leading parameter sets before the IRAP/IDR slice.
            bool sawAvcParam = false;
            bool sawHevcParam = false;
            for (int i = 0; i + 3 < bitstream.Length; i++)
            {
                bool is3Byte = bitstream[i] == 0x00 && bitstream[i + 1] == 0x00 && bitstream[i + 2] == 0x01;
                bool is4Byte = !is3Byte && i + 4 < bitstream.Length &&
                               bitstream[i] == 0x00 && bitstream[i + 1] == 0x00 && bitstream[i + 2] == 0x00 && bitstream[i + 3] == 0x01;
                if (is3Byte || is4Byte)
                {
                    int hdrIdx = is3Byte ? i + 3 : i + 4;
                    if (hdrIdx < bitstream.Length && (bitstream[hdrIdx] & 0x80) == 0)
                    {
                        int nalTypeH264 = bitstream[hdrIdx] & 0x1F;
                        int nalTypeHevc = (bitstream[hdrIdx] >> 1) & 0x3F;

                        if (codecTag == 1)
                        {
                            if (nalTypeH264 is 5 or 7 or 8)
                            {
                                naluStart = i;
                                break;
                            }
                        }
                        else if (codecTag == 2)
                        {
                            if (nalTypeHevc is 32 or 33 or 34 or 16 or 17 or 18 or 19 or 20 or 21)
                            {
                                naluStart = i;
                                break;
                            }
                        }
                        else
                        {
                            // Unspecified codec: preserve H.264 SPS/IDR and HEVC VPS/SPS/PPS/IRAP,
                            // while preventing H.264 SEI (0x26 -> type 6), PPS (0x28 -> type 8), and P-slice (0x41 -> hevcType 32)
                            // from misclassifying as HEVC.
                            if (nalTypeH264 is 7 or 8)
                            {
                                sawAvcParam = true;
                                naluStart = i;
                                break;
                            }
                            if (nalTypeH264 == 5)
                            {
                                naluStart = i;
                                break;
                            }
                            if (!sawAvcParam && nalTypeH264 != 6 && IsLikelyHevcParamSetHeader(bitstream, hdrIdx))
                            {
                                sawHevcParam = true;
                                naluStart = i;
                                break;
                            }
                            if (sawHevcParam && IsLikelyHevcIrapHeader(bitstream, hdrIdx))
                            {
                                naluStart = i;
                                break;
                            }
                        }
                    }
                    if (is4Byte) i++; // avoid re-matching inner 00 00 01 of a 4-byte start code
                }
            }
        }

        int maxMediaBytes = 442_368;
        // LOW-44 (SCR-20261226-22): Reject oversized codecExtradata (>4096B) instead of silently truncating SPS/PPS/VPS.
        if (codecExtradata.Length > 4096)
            return false;
        int extraLen = codecExtradata.Length;
        int payloadLen = Math.Min(bitstream.Length - naluStart, maxMediaBytes - extraLen);
        if (payloadLen <= 0) return false;

        packet = new byte[extraLen + payloadLen];
        if (extraLen > 0)
            codecExtradata.Slice(0, extraLen).CopyTo(packet.AsSpan(0, extraLen));
        bitstream.Slice(naluStart, payloadLen).CopyTo(packet.AsSpan(extraLen, payloadLen));
        extradataLength = (ushort)extraLen;
        return true;
    }

    /// <summary>
    /// Maps ISO BMFF / Matroska video codec identifiers to canonical Media Foundation codec tags:
    /// 1 = H.264, 2 = HEVC, 3 = VP8, 4 = VP9, 5 = AV1.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static bool IsLikelyHevcParamSetHeader(ReadOnlySpan<byte> buf, int hdrIdx)
    {
        if ((uint)hdrIdx >= (uint)buf.Length || hdrIdx + 1 >= buf.Length) return false;
        byte b0 = buf[hdrIdx];
        if ((b0 & 0x80) != 0) return false; // forbidden_zero_bit must be 0
        int hevcType = (b0 >> 1) & 0x3F;
        if (hevcType is not (32 or 33 or 34)) return false;
        byte b1 = buf[hdrIdx + 1];
        // Base-layer HEVC VPS/SPS/PPS: nuh_layer_id == 0 ((b0 & 0x01) == 0 && (b1 >> 3) == 0)
        // and nuh_temporal_id_plus1 in 1..7. Rejects H.264 P/B-slice 0x41 0x9A.
        return (b0 & 0x01) == 0 && b1 is >= 0x01 and <= 0x07;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsLikelyHevcIrapHeader(ReadOnlySpan<byte> buf, int hdrIdx)
    {
        if ((uint)hdrIdx >= (uint)buf.Length || hdrIdx + 1 >= buf.Length) return false;
        byte b0 = buf[hdrIdx];
        if ((b0 & 0x80) != 0) return false;
        int hevcType = (b0 >> 1) & 0x3F;
        if (hevcType is not (16 or 17 or 18 or 19 or 20 or 21)) return false;
        byte b1 = buf[hdrIdx + 1];
        return (b0 & 0x01) == 0 && b1 is >= 0x01 and <= 0x07;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool HasAnnexBStartCodePrefix(ReadOnlySpan<byte> buf) =>
        (buf.Length >= 3 && buf[0] == 0x00 && buf[1] == 0x00 && buf[2] == 0x01) ||
        (buf.Length >= 4 && buf[0] == 0x00 && buf[1] == 0x00 && buf[2] == 0x00 && buf[3] == 0x01);

    private static int ResolveLengthPrefixedNaluSize(ReadOnlySpan<byte> codecExtradata, ushort codecTag)
    {
        if (codecTag == 1 && codecExtradata.Length >= 7 && codecExtradata[0] == 1)
            return (codecExtradata[4] & 0x03) + 1;
        if (codecTag == 2 && codecExtradata.Length >= 23 && codecExtradata[0] == 1)
            return (codecExtradata[21] & 0x03) + 1;
        return 0;
    }

    private static bool TryReadBigEndianNaluLength(ReadOnlySpan<byte> buf, int pos, int lenSize, out int nalLen)
    {
        nalLen = 0;
        if (pos < 0 || pos + lenSize > buf.Length) return false;
        uint raw = lenSize switch
        {
            1 => buf[pos],
            2 => BinaryPrimitives.ReadUInt16BigEndian(buf.Slice(pos, 2)),
            3 => ((uint)buf[pos] << 16) | ((uint)buf[pos + 1] << 8) | buf[pos + 2],
            4 => BinaryPrimitives.ReadUInt32BigEndian(buf.Slice(pos, 4)),
            _ => 0u
        };
        if (raw == 0 || raw > (uint)(buf.Length - pos - lenSize)) return false;
        nalLen = (int)raw;
        return true;
    }

    private static bool TryFindLengthPrefixedKeyframeOffset(
        ReadOnlySpan<byte> bitstream,
        ReadOnlySpan<byte> codecExtradata,
        ushort codecTag,
        out int naluStart)
    {
        naluStart = 0;
        int lenSize = ResolveLengthPrefixedNaluSize(codecExtradata, codecTag);
        if (lenSize == 0)
        {
            // Probe whether bitstream is a valid 4-byte length-prefixed AVCC/HVCC sequence starting at offset 0.
            if (!TryReadBigEndianNaluLength(bitstream, 0, 4, out int firstLen))
                return false;
            if ((bitstream[4] & 0x80) != 0)
                return false;
            int nextPos = 4 + firstLen;
            if (nextPos < bitstream.Length && !TryReadBigEndianNaluLength(bitstream, nextPos, 4, out _))
                return false;
            lenSize = 4;
        }

        int pos = 0;
        bool sawAvcParam = false;
        bool sawHevcParam = false;
        bool walkedAny = false;
        while (pos + lenSize < bitstream.Length)
        {
            if (!TryReadBigEndianNaluLength(bitstream, pos, lenSize, out int nalLen))
                break;

            int hdrIdx = pos + lenSize;
            walkedAny = true;
            if ((bitstream[hdrIdx] & 0x80) == 0)
            {
                int nalTypeH264 = bitstream[hdrIdx] & 0x1F;
                int nalTypeHevc = (bitstream[hdrIdx] >> 1) & 0x3F;

                if (codecTag == 1)
                {
                    if (nalTypeH264 is 5 or 7 or 8)
                    {
                        naluStart = pos;
                        return true;
                    }
                }
                else if (codecTag == 2)
                {
                    if (nalTypeHevc is 32 or 33 or 34 or 16 or 17 or 18 or 19 or 20 or 21)
                    {
                        naluStart = pos;
                        return true;
                    }
                }
                else
                {
                    if (nalTypeH264 is 7 or 8)
                    {
                        sawAvcParam = true;
                        naluStart = pos;
                        return true;
                    }
                    if (nalTypeH264 == 5)
                    {
                        naluStart = pos;
                        return true;
                    }
                    if (!sawAvcParam && nalTypeH264 != 6 && IsLikelyHevcParamSetHeader(bitstream, hdrIdx))
                    {
                        sawHevcParam = true;
                        naluStart = pos;
                        return true;
                    }
                    if (sawHevcParam && IsLikelyHevcIrapHeader(bitstream, hdrIdx))
                    {
                        naluStart = pos;
                        return true;
                    }
                }
            }

            pos += lenSize + nalLen;
        }

        // If it was a valid length-prefixed stream with no keyframe found, keep offset 0 (do not fall into Annex-B scan!).
        return walkedAny;
    }

    internal static ushort ResolveCodecTag(string? videoCodec, ushort fallback = 1)
    {
        if (string.IsNullOrWhiteSpace(videoCodec)) return fallback;
        return videoCodec.Trim() switch
        {
            "avc1" or "avc3" or "V_MPEG4/ISO/AVC" or "h264" or "H264" => (ushort)1,
            "hvc1" or "hev1" or "V_MPEGH/ISO/HEVC" or "hevc" or "HEVC" => (ushort)2,
            "vp08" or "V_VP8" or "vp8" or "VP8" => (ushort)3,
            "vp09" or "V_VP9" or "VP9" or "vp9" => (ushort)4,
            "av01" or "V_AV1" or "AV1" or "av1" => (ushort)5,
            _ => fallback
        };
    }

    /// <summary>
    /// [R2-P0-06] Extracts ISO BMFF codec extradata (<c>avcC</c>, <c>hvcC</c>, <c>vpcC</c>, or <c>av1C</c>)
    /// strictly via hierarchical box traversal (<c>moov -&gt; trak -&gt; mdia -&gt; minf -&gt; stbl -&gt; stsd -&gt; sampleEntry</c>)
    /// so spoofed tags placed inside <c>udta</c>/<c>free</c>/<c>skip</c>/<c>mdat</c> are ignored.
    /// </summary>
    internal static bool TryExtractMp4CodecExtradata(
        ReadOnlySpan<byte> data,
        out byte[] extradata,
        out ushort codecTag)
    {
        extradata = Array.Empty<byte>();
        codecTag = 1; // default H.264
        if (data.Length < 16) return false;

        // What/How/Why (SCR-20261226-18, MED-94):
        // Traverse the real ISOBMFF box hierarchy instead of flat byte scanning to prevent extradata spoofing.
        int boxesVisited = 0;
        return TryExtractExtradataInContainer(
            data, 0, data.Length, expectedParent: 0u, depth: 0, ref boxesVisited, out extradata, out codecTag);
    }

    private static bool TryExtractExtradataInContainer(
        ReadOnlySpan<byte> data,
        int offset,
        int end,
        uint expectedParent,
        int depth,
        ref int boxesVisited,
        out byte[] extradata,
        out ushort codecTag)
    {
        extradata = Array.Empty<byte>();
        codecTag = 1;
        if (depth > 12 || boxesVisited >= 512)
            return false;

        int cursor = offset;
        while (cursor + 8 <= end && boxesVisited < 512)
        {
            boxesVisited++;
            uint size32 = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(cursor, 4));
            uint type = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(cursor + 4, 4));
            int headerLen = 8;
            ulong boxSize;
            if (size32 == 1u)
            {
                if (cursor + 16 > end) break;
                boxSize = BinaryPrimitives.ReadUInt64BigEndian(data.Slice(cursor + 8, 8));
                headerLen = 16;
                if (boxSize < 16UL) break;
            }
            else if (size32 == 0u)
            {
                boxSize = (ulong)(end - cursor);
            }
            else
            {
                if (size32 < 8u) break;
                boxSize = size32;
            }

            ulong remaining = (ulong)(end - cursor);
            if (boxSize > remaining) break;

            int payloadStart = cursor + headerLen;
            int boxEnd = cursor + (int)boxSize;

            bool descend = (expectedParent, type) switch
            {
                (0u, BoxMoov) => true,
                (BoxMoov, BoxTrak) => true,
                (BoxTrak, BoxMdia) => true,
                (BoxMdia, BoxMinf) => true,
                (BoxMinf, BoxStbl) => true,
                _ => false
            };

            if (descend)
            {
                if (TryExtractExtradataInContainer(data, payloadStart, boxEnd, type, depth + 1, ref boxesVisited, out extradata, out codecTag))
                    return true;
            }
            else if (expectedParent == BoxStbl && type == BoxStsd && boxEnd - payloadStart >= 16)
            {
                if (TryExtractExtradataFromStsd(data.Slice(payloadStart, boxEnd - payloadStart), ref boxesVisited, out extradata, out codecTag))
                    return true;
            }

            cursor = boxEnd;
        }

        return false;
    }

    private static bool TryExtractExtradataFromStsd(
        ReadOnlySpan<byte> stsdPayload,
        ref int boxesVisited,
        out byte[] extradata,
        out ushort codecTag)
    {
        extradata = Array.Empty<byte>();
        codecTag = 1;
        if (stsdPayload.Length < 16) return false;

        uint entryCount = Math.Min(BinaryPrimitives.ReadUInt32BigEndian(stsdPayload.Slice(4, 4)), 64u);
        int entryCursor = 8;
        for (uint e = 0; e < entryCount && entryCursor + 8 <= stsdPayload.Length && boxesVisited < 512; e++)
        {
            boxesVisited++;
            uint entrySize = BinaryPrimitives.ReadUInt32BigEndian(stsdPayload.Slice(entryCursor, 4));
            if (entrySize < 8u || entrySize > (uint)(stsdPayload.Length - entryCursor))
                break;

            int entryEnd = entryCursor + (int)entrySize;
            int childCursor = entryCursor + 86; // VisualSampleEntry header size
            while (childCursor + 8 <= entryEnd && boxesVisited < 512)
            {
                boxesVisited++;
                uint childSize = BinaryPrimitives.ReadUInt32BigEndian(stsdPayload.Slice(childCursor, 4));
                uint childType = BinaryPrimitives.ReadUInt32BigEndian(stsdPayload.Slice(childCursor + 4, 4));
                if (childSize < 8u || childSize > (uint)(entryEnd - childCursor))
                    break;

                ushort matchedCodec = childType switch
                {
                    0x61766343u => (ushort)1, // "avcC" -> H.264
                    0x68766343u => (ushort)2, // "hvcC" -> HEVC
                    0x76706343u => (ushort)4, // "vpcC" -> VP9
                    0x61763143u => (ushort)5, // "av1C" -> AV1
                    _ => (ushort)0
                };
                if (matchedCodec != 0 && childSize >= 12u && childSize <= 4096u)
                {
                    int payloadLen = (int)childSize - 8;
                    extradata = stsdPayload.Slice(childCursor + 8, payloadLen).ToArray();
                    codecTag = matchedCodec;
                    return true;
                }

                childCursor += (int)childSize;
            }

            entryCursor = entryEnd;
        }

        return false;
    }

    /// <summary>
    /// [R2-P0-06] Parses HLS M3U8 playlists and extracts real initialization segment (<c>#EXT-X-MAP</c>)
    /// and first media segment URIs into <paramref name="frames"/> so downstream sandboxed probing
    /// always receives concrete segment targets (never returns Success with 0 frames).
    /// </summary>
    private VideoExtractionStatus ParseHlsPlaylistReal(
        ReadOnlySpan<byte> data, ref ParseState state, List<PooledVideoFrame> frames)
    {
        state.MajorBrandOrDocType = "hls-m3u8";
        state.VideoCodec = "hls";
        // What/How/Why (SCR-20261226-18, MED-92):
        // Strip leading UTF-8 BOM, parse up to 512 KiB without early break so late #EXT-X-KEY tags are never missed,
        // and require exact METHOD=NONE attribute matching (rejects METHOD=NONE2 or URI substring spoofing).
        ReadOnlySpan<byte> noBom = (data.Length >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF)
            ? data.Slice(3)
            : data;
        var text = Encoding.UTF8.GetString(noBom.Slice(0, Math.Min(noBom.Length, ManifestMaxParseBytes)));
        if (text.StartsWith('\uFEFF'))
        {
            text = text.Substring(1);
        }

        string? initUri = null;
        string? firstMediaUri = null;

        foreach (var rawLine in text.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0) continue;

            if (line.StartsWith("#EXT-X-KEY:", StringComparison.OrdinalIgnoreCase))
            {
                if (!IsHlsKeyMethodNone(line.AsSpan(11)))
                {
                    state.IsEncrypted = true;
                    state.DrmScheme ??= "hls:EXT-X-KEY";
                }
                continue;
            }

            if (line.StartsWith("#EXT-X-MAP:", StringComparison.OrdinalIgnoreCase))
            {
                if (initUri is null)
                {
                    int uriIdx = line.IndexOf("URI=\"", StringComparison.OrdinalIgnoreCase);
                    if (uriIdx >= 0)
                    {
                        int start = uriIdx + 5;
                        int end = line.IndexOf('"', start);
                        if (end > start) initUri = line.Substring(start, end - start);
                    }
                }
                continue;
            }

            if (line.StartsWith('#')) continue;
            firstMediaUri ??= line;
        }

        string? selected = initUri ?? firstMediaUri;
        if (string.IsNullOrWhiteSpace(selected))
        {
            state.DiagnosticReason = "HLS playlist contained no valid initialization or media segment URIs.";
            return VideoExtractionStatus.MalformedHeader;
        }

        state.BoxesParsed = (initUri is not null ? 1 : 0) + (firstMediaUri is not null ? 1 : 0);
        state.SyncSampleCount = 1;
        byte[] descriptorPayload = Encoding.UTF8.GetBytes(
            initUri is not null && firstMediaUri is not null ? $"{initUri}\n{firstMediaUri}" : selected);
        ExtractRgb64FrameFromPayload(descriptorPayload, 0L, isSyncKeyframe: true, "hls-segment-uri", frames);
        state.DiagnosticReason = $"HLS manifest parsed: queued '{selected}' for AppContainer keyframe inspection.";
        return VideoExtractionStatus.Success;
    }

    private static bool IsHlsKeyMethodNone(ReadOnlySpan<char> attrList)
    {
        bool inQuotes = false;
        int segStart = 0;
        for (int i = 0; i <= attrList.Length; i++)
        {
            char c = i < attrList.Length ? attrList[i] : ',';
            if (c == '"')
            {
                inQuotes = !inQuotes;
            }
            else if (c == ',' && !inQuotes)
            {
                ReadOnlySpan<char> part = attrList.Slice(segStart, i - segStart).Trim();
                int eq = part.IndexOf('=');
                if (eq > 0 && part.Slice(0, eq).Trim().Equals("METHOD", StringComparison.OrdinalIgnoreCase))
                {
                    ReadOnlySpan<char> val = part.Slice(eq + 1).Trim();
                    return val.Equals("NONE", StringComparison.OrdinalIgnoreCase);
                }
                segStart = i + 1;
            }
        }
        return false;
    }

    /// <summary>
    /// [R2-P0-06] Parses MPEG-DASH MPD manifests and extracts concrete <c>Initialization</c> /
    /// <c>SegmentURL</c> / <c>BaseURL</c> references into <paramref name="frames"/> (never 0 frames on Success).
    /// </summary>
    private VideoExtractionStatus ParseDashManifestReal(
        ReadOnlySpan<byte> data, ref ParseState state, List<PooledVideoFrame> frames)
    {
        state.MajorBrandOrDocType = "dash-mpd";
        state.VideoCodec = "dash";
        // What/How/Why (SCR-20261226-18, MED-92):
        // Strip UTF-8 BOM, parse up to 512 KiB using DTD-prohibited XmlReader so XML namespaces,
        // single-quoted attributes, and XML comments are parsed accurately without XXE exposure.
        ReadOnlySpan<byte> noBom = (data.Length >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF)
            ? data.Slice(3)
            : data;
        var text = Encoding.UTF8.GetString(noBom.Slice(0, Math.Min(noBom.Length, ManifestMaxParseBytes)));
        if (text.StartsWith('\uFEFF'))
        {
            text = text.Substring(1);
        }

        string? initializationUri = null;
        string? sourceUrlUri = null;
        string? mediaUri = null;
        string? baseUrlUri = null;
        bool xmlError = false;

        try
        {
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                IgnoreComments = true,
                IgnoreProcessingInstructions = true,
                MaxCharactersInDocument = 1_048_576,
                MaxCharactersFromEntities = 1024
            };
            using var sr = new StringReader(text);
            using var reader = XmlReader.Create(sr, settings);
            while (reader.Read())
            {
                if (reader.NodeType != XmlNodeType.Element)
                    continue;

                string localName = reader.LocalName;
                if (localName.Equals("ContentProtection", StringComparison.OrdinalIgnoreCase))
                {
                    state.IsEncrypted = true;
                    state.DrmScheme ??= "dash:ContentProtection";
                }

                if (reader.HasAttributes)
                {
                    while (reader.MoveToNextAttribute())
                    {
                        string attrName = reader.LocalName;
                        string attrVal = reader.Value.Trim();
                        if (attrVal.Length == 0) continue;

                        if (initializationUri is null && attrName.Equals("initialization", StringComparison.OrdinalIgnoreCase))
                            initializationUri = attrVal;
                        else if (sourceUrlUri is null && attrName.Equals("sourceURL", StringComparison.OrdinalIgnoreCase))
                            sourceUrlUri = attrVal;
                        else if (mediaUri is null && attrName.Equals("media", StringComparison.OrdinalIgnoreCase))
                            mediaUri = attrVal;
                    }
                    reader.MoveToElement();
                }

                if (baseUrlUri is null && localName.Equals("BaseURL", StringComparison.OrdinalIgnoreCase) && !reader.IsEmptyElement)
                {
                    string baseText = reader.ReadElementContentAsString().Trim();
                    if (baseText.Length > 0) baseUrlUri = baseText;
                }
            }
        }
        catch (XmlException)
        {
            xmlError = true;
        }

        string? extractedUri = initializationUri ?? sourceUrlUri ?? mediaUri ?? baseUrlUri;
        if (xmlError && string.IsNullOrWhiteSpace(extractedUri))
        {
            state.DiagnosticReason = "DASH MPD manifest XML is malformed or DTD-prohibited.";
            return VideoExtractionStatus.MalformedHeader;
        }

        if (string.IsNullOrWhiteSpace(extractedUri))
        {
            state.DiagnosticReason = "DASH MPD manifest contained no valid Initialization, media, or BaseURL reference.";
            return VideoExtractionStatus.MalformedHeader;
        }

        state.BoxesParsed = 1;
        state.SyncSampleCount = 1;
        byte[] descriptorPayload = Encoding.UTF8.GetBytes(extractedUri);
        ExtractRgb64FrameFromPayload(descriptorPayload, 0L, isSyncKeyframe: true, "dash-segment-uri", frames);
        state.DiagnosticReason = $"DASH MPD parsed: queued '{extractedUri}' for AppContainer keyframe inspection.";
        return VideoExtractionStatus.Success;
    }

    /// <summary>
    /// [R2-P0-06] Real 188-byte MPEG-TS PES demuxer: scans sync=0x47 packets, skips Adaptation Fields,
    /// reassembles contiguous video PES payloads (<c>00 00 01 E0..EF</c>) including PES headers spanning
    /// two TS packets, continues across non-IDR P/B access units until an authentic H.264 IDR or HEVC IRAP
    /// keyframe is found, and appends a real <see cref="PooledVideoFrame"/> to <paramref name="frames"/>.
    /// </summary>
    private VideoExtractionStatus ParseMpegTsKeyframeReal(
        ReadOnlySpan<byte> data, ref ParseState state, List<PooledVideoFrame> frames)
    {
        state.MajorBrandOrDocType = "mpeg-ts";
        int syncPackets = 0;
        int videoPid = -1;
        bool collectingPes = false;
        int maxPesBytes = Math.Min(_options.MaxKeyframePayloadBytes, 262_144);
        byte[] pesBuf = ArrayPool<byte>.Shared.Rent(maxPesBytes);
        byte[] firstEsFallback = ArrayPool<byte>.Shared.Rent(Math.Min(maxPesBytes, 65_536));
        int firstEsFallbackLen = 0;
        byte[] pesHdrBuf = new byte[270];
        int pesHdrLen = 0;
        bool awaitingPesHdr = false;
        int pesLen = 0;
        long firstVideoOffset = 0;
        long currentPesOffset = 0;
        bool foundIdr = false;
        bool sawAvcParam = false;
        bool sawHevcParam = false;
        string codecName = "avc1";

        void InspectCompletedAccessUnit(bool isFirstAu)
        {
            if (pesLen <= 0) return;
            ReadOnlySpan<byte> esSpan = pesBuf.AsSpan(0, pesLen);
            if (isFirstAu && firstEsFallbackLen == 0)
            {
                int copyLen = Math.Min(esSpan.Length, firstEsFallback.Length);
                esSpan.Slice(0, copyLen).CopyTo(firstEsFallback);
                firstEsFallbackLen = copyLen;
            }
            for (int i = 0; i + 3 < esSpan.Length; i++)
            {
                if (esSpan[i] == 0x00 && esSpan[i + 1] == 0x00 &&
                    (esSpan[i + 2] == 0x01 || (esSpan[i + 2] == 0x00 && esSpan[i + 3] == 0x01)))
                {
                    int hdrIdx = esSpan[i + 2] == 0x01 ? i + 3 : i + 4;
                    if (hdrIdx < esSpan.Length && (esSpan[hdrIdx] & 0x80) == 0)
                    {
                        int h264Type = esSpan[hdrIdx] & 0x1F;
                        if (!sawAvcParam && h264Type != 6 && IsLikelyHevcParamSetHeader(esSpan, hdrIdx))
                        {
                            sawHevcParam = true;
                            codecName = "hvc1";
                            continue;
                        }
                        if (sawHevcParam && IsLikelyHevcIrapHeader(esSpan, hdrIdx))
                        {
                            foundIdr = true;
                            codecName = "hvc1";
                            break;
                        }
                        if (!sawHevcParam && h264Type is 7 or 8)
                        {
                            sawAvcParam = true;
                            codecName = "avc1";
                            continue;
                        }
                        if (!sawHevcParam && h264Type == 5)
                        {
                            foundIdr = true;
                            codecName = "avc1";
                            break;
                        }
                    }
                }
            }
        }

        try
        {
            int stride = 188;
            int off = 0;
            // Detect 192-byte M2TS (4-byte TP_extra_header + 188-byte TS packet, sync at offset 4, 196, ...)
            if (data.Length >= 197 && data[4] == 0x47 && data[196] == 0x47 &&
                !(data[0] == 0x47 && data[188] == 0x47))
            {
                stride = 192;
                off = 4;
                state.MajorBrandOrDocType = "m2ts";
            }
            else
            {
                while (off + 188 <= data.Length && data[off] != 0x47)
                    off++;
                if (off + 192 < data.Length && data[off + 192] == 0x47 &&
                    (off + 188 >= data.Length || data[off + 188] != 0x47))
                {
                    stride = 192;
                    state.MajorBrandOrDocType = "m2ts";
                }
            }

            bool completedAnyAu = false;
            for (; off + 188 <= data.Length && syncPackets < MaxMpegTsSyncPackets; off += stride)
            {
                if (data[off] != 0x47) continue;
                syncPackets++;

                bool pusi = (data[off + 1] & 0x40) != 0;
                int pid = ((data[off + 1] & 0x1F) << 8) | data[off + 2];
                int afc = (data[off + 3] >> 4) & 0x03;
                if ((afc & 0x01) == 0) continue;

                int payloadStart = off + 4;
                if ((afc & 0x02) != 0)
                {
                    int afLen = data[payloadStart];
                    payloadStart += 1 + afLen;
                }

                int packetEnd = off + 188;
                if (payloadStart >= packetEnd) continue;

                ReadOnlySpan<byte> payload = data.Slice(payloadStart, packetEnd - payloadStart);

                if (pusi && (videoPid < 0 || pid == videoPid))
                {
                    // What/How/Why (SCR-20261226-18, MED-93):
                    // Evaluate the previous completed PES access unit; only stop when a genuine IDR/IRAP
                    // NALU is found (do not abort after the 2nd PES if the stream starts with P/B frames).
                    if (videoPid >= 0 && pid == videoPid && pesLen > 0)
                    {
                        InspectCompletedAccessUnit(!completedAnyAu);
                        completedAnyAu = true;
                        if (foundIdr)
                            break;
                        pesLen = 0;
                    }

                    pesHdrLen = 0;
                    awaitingPesHdr = true;
                    currentPesOffset = off;
                    collectingPes = false;
                }

                if (awaitingPesHdr && (videoPid < 0 || pid == videoPid))
                {
                    int copyHdr = Math.Min(payload.Length, pesHdrBuf.Length - pesHdrLen);
                    payload.Slice(0, copyHdr).CopyTo(pesHdrBuf.AsSpan(pesHdrLen, copyHdr));
                    pesHdrLen += copyHdr;

                    if (pesHdrLen >= 9)
                    {
                        bool isVideoStartCode =
                            pesHdrBuf[0] == 0x00 && pesHdrBuf[1] == 0x00 && pesHdrBuf[2] == 0x01 &&
                            pesHdrBuf[3] >= 0xE0 && pesHdrBuf[3] <= 0xEF;
                        if (!isVideoStartCode)
                        {
                            awaitingPesHdr = false;
                            pesHdrLen = 0;
                            continue;
                        }

                        int esStart = 9 + pesHdrBuf[8];
                        if (pesHdrLen >= esStart)
                        {
                            if (videoPid < 0)
                            {
                                videoPid = pid;
                                firstVideoOffset = currentPesOffset;
                            }
                            awaitingPesHdr = false;
                            collectingPes = true;
                            int remHdrEs = pesHdrLen - esStart;
                            if (remHdrEs > 0)
                            {
                                int toCopy = Math.Min(remHdrEs, maxPesBytes - pesLen);
                                if (toCopy > 0)
                                {
                                    pesHdrBuf.AsSpan(esStart, toCopy).CopyTo(pesBuf.AsSpan(pesLen, toCopy));
                                    pesLen += toCopy;
                                }
                            }
                            if (payload.Length > copyHdr)
                            {
                                int extra = Math.Min(payload.Length - copyHdr, maxPesBytes - pesLen);
                                if (extra > 0)
                                {
                                    payload.Slice(copyHdr, extra).CopyTo(pesBuf.AsSpan(pesLen, extra));
                                    pesLen += extra;
                                }
                            }
                        }
                    }
                    continue;
                }

                if (collectingPes && pid == videoPid && pesLen < maxPesBytes)
                {
                    int toCopy = Math.Min(payload.Length, maxPesBytes - pesLen);
                    if (toCopy > 0)
                    {
                        payload.Slice(0, toCopy).CopyTo(pesBuf.AsSpan(pesLen, toCopy));
                        pesLen += toCopy;
                    }
                }
            }

            if (!foundIdr && pesLen > 0)
            {
                InspectCompletedAccessUnit(!completedAnyAu);
            }

            state.BoxesParsed = syncPackets;
            if (syncPackets == 0)
            {
                state.DiagnosticReason = "Invalid MPEG-TS stream (missing 0x47 sync bytes) — fail-closed.";
                return VideoExtractionStatus.UnsupportedFormat;
            }

            if (pesLen <= 0 && firstEsFallbackLen <= 0)
            {
                state.DiagnosticReason = $"MPEG-TS scanned {syncPackets} packets but found no video PES payload (00 00 01 E0..EF).";
                return VideoExtractionStatus.InsufficientData;
            }

            // What/How/Why (SCR-20261226-18, MED-93):
            // NEVER promote sawAvcParam/sawHevcParam without a real IDR/IRAP slice to foundIdr=true.
            ReadOnlySpan<byte> finalEs = foundIdr && pesLen > 0
                ? pesBuf.AsSpan(0, pesLen)
                : (firstEsFallbackLen > 0 ? firstEsFallback.AsSpan(0, firstEsFallbackLen) : pesBuf.AsSpan(0, pesLen));

            state.VideoCodec = codecName;
            state.SyncSampleCount = foundIdr ? 1 : 0;
            ExtractRgb64FrameFromPayload(
                finalEs,
                foundIdr ? currentPesOffset : firstVideoOffset,
                isSyncKeyframe: foundIdr,
                foundIdr ? "mpegts-pes-idr" : "mpegts-pes-es",
                frames);

            state.DiagnosticReason = $"MPEG-TS demuxed {syncPackets} packets -> {finalEs.Length} B PES video ES (PID=0x{videoPid:X}, IDR={foundIdr}).";
            return VideoExtractionStatus.Success;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(firstEsFallback, clearArray: false);
            ArrayPool<byte>.Shared.Return(pesBuf, clearArray: false);
        }
    }

    private static string? ExtractXmlAttrValue(string xml, string attrName)
    {
        string needle = attrName + "=\"";
        int idx = xml.IndexOf(needle, StringComparison.OrdinalIgnoreCase);
        if (idx < 0) return null;
        int start = idx + needle.Length;
        int end = xml.IndexOf('"', start);
        return end > start ? xml.Substring(start, end - start).Trim() : null;
    }

    private static string? ExtractXmlTagInnerText(string xml, string tagName)
    {
        string open = "<" + tagName + ">";
        string close = "</" + tagName + ">";
        int idx = xml.IndexOf(open, StringComparison.OrdinalIgnoreCase);
        if (idx < 0) return null;
        int start = idx + open.Length;
        int end = xml.IndexOf(close, start, StringComparison.OrdinalIgnoreCase);
        return end > start ? xml.Substring(start, end - start).Trim() : null;
    }

}


/// <summary>
/// Bounded LRU session cache keyed by Canonical Video URL (ignoring Range headers) to close the
/// HTTP 206 Partial Content &amp; non-FastStart (moov-at-end) bypass (QA Report 16 [R16-P0-02]).
/// </summary>
/// <remarks>
/// What: Tracks per-video verification state (Unknown / Clean / Blocked) and cached codec extradata.
/// How:  Uses a bounded ConcurrentDictionary with deterministic eviction; mid-stream HTTP 206 ranges
///       for Blocked URLs are rejected in 0.01ms, and Unknown URLs require head/tail probe (Fail-Closed).
/// Why:  Prevents video players from bypassing inspection by seeking directly to byte offsets > 0.
/// </remarks>
internal sealed class VideoResourceSessionCache
{
    internal enum VideoVerdictState : byte { Unknown = 0, Clean = 1, Blocked = 2 }

    // What/How/Why (SCR-20261222-07, HIGH-71):
    // Track Intensity on SessionEntry so Clean verdicts verified at a permissive intensity
    // never bypass probing when active filtering intensity is raised.
    internal readonly record struct SessionEntry(
        VideoVerdictState State,
        byte[]? CodecExtradata,
        long UpdatedUtcTicks,
        long LastAccessUtcTicks = 0,
        int Intensity = 0);

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, SessionEntry> _entries =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly int _maxEntries;
    private readonly long _ttlTicks;
    private readonly Func<long> _utcTicksProvider;
    private readonly object _evictLock = new();

    public VideoResourceSessionCache(
        int maxEntries = 2048,
        TimeSpan? ttl = null,
        Func<long>? utcTicksProvider = null)
    {
        _maxEntries = Math.Max(64, maxEntries);
        _ttlTicks = (ttl ?? TimeSpan.FromMinutes(30)).Ticks;
        if (_ttlTicks <= 0) _ttlTicks = TimeSpan.FromMinutes(30).Ticks;
        _utcTicksProvider = utcTicksProvider ?? (() => DateTime.UtcNow.Ticks);
    }

    public int Count => _entries.Count;

    public VideoVerdictState GetState(string canonicalUrl, out byte[]? codecExtradata)
        => GetState(canonicalUrl, out codecExtradata, out _);

    public VideoVerdictState GetState(string canonicalUrl, out byte[]? codecExtradata, out int recordedIntensity)
    {
        codecExtradata = null;
        recordedIntensity = 0;
        if (string.IsNullOrWhiteSpace(canonicalUrl)) return VideoVerdictState.Unknown;
        if (_entries.TryGetValue(canonicalUrl, out var entry))
        {
            long nowTicks = _utcTicksProvider();
            if (nowTicks - entry.UpdatedUtcTicks > _ttlTicks)
            {
                // What/How/Why (SCR-20261222-07, HIGH-71):
                // Value-checked conditional removal prevents a stale TTL expiry check from deleting a
                // fresh concurrent Record(canonicalUrl, Blocked) inserted by another thread.
                _entries.TryRemove(new KeyValuePair<string, SessionEntry>(canonicalUrl, entry));
                return VideoVerdictState.Unknown;
            }

            // Refresh LRU access timestamp atomically via TryUpdate so a concurrent Record(Blocked) is never overwritten.
            _entries.TryUpdate(canonicalUrl, entry with { LastAccessUtcTicks = nowTicks }, entry);
            codecExtradata = entry.CodecExtradata;
            recordedIntensity = entry.Intensity;
            return entry.State;
        }
        return VideoVerdictState.Unknown;
    }

    public void Record(string canonicalUrl, VideoVerdictState state, byte[]? codecExtradata = null)
        => Record(canonicalUrl, state, codecExtradata, intensity: 0);

    public void Record(string canonicalUrl, VideoVerdictState state, byte[]? codecExtradata, int intensity)
    {
        if (string.IsNullOrWhiteSpace(canonicalUrl)) return;
        int clampedIntensity = Math.Clamp(intensity, 0, 100);
        long nowTicks = _utcTicksProvider();
        if (!_entries.ContainsKey(canonicalUrl) && _entries.Count >= _maxEntries)
        {
            EvictExpiredAndLru(nowTicks);
        }
        var incoming = new SessionEntry(state, codecExtradata, nowTicks, nowTicks, clampedIntensity);
        _entries.AddOrUpdate(
            canonicalUrl,
            incoming,
            (_, existing) =>
            {
                bool existingFresh = (nowTicks - existing.UpdatedUtcTicks) <= _ttlTicks;
                if (existingFresh && existing.State == VideoVerdictState.Blocked && state != VideoVerdictState.Blocked)
                {
                    return existing with
                    {
                        LastAccessUtcTicks = nowTicks,
                        CodecExtradata = existing.CodecExtradata ?? codecExtradata
                    };
                }
                if (existingFresh && existing.State == VideoVerdictState.Clean && state == VideoVerdictState.Clean)
                {
                    return incoming with
                    {
                        Intensity = Math.Max(existing.Intensity, clampedIntensity),
                        CodecExtradata = codecExtradata ?? existing.CodecExtradata
                    };
                }
                return incoming;
            });
    }

    private void EvictExpiredAndLru(long nowTicks)
    {
        lock (_evictLock)
        {
            if (_entries.Count < _maxEntries) return;

            // Step 1: Evict all TTL-expired entries first
            foreach (var kvp in _entries)
            {
                if (nowTicks - kvp.Value.UpdatedUtcTicks > _ttlTicks)
                {
                    // Value-checked conditional removal (SCR-20261222-07, HIGH-71)
                    _entries.TryRemove(kvp);
                }
            }

            if (_entries.Count < _maxEntries) return;

            // Step 2: Controlled LRU eviction of the oldest ~10% (at least 1) entries — NEVER wipe entire cache.
            // What/How/Why (SCR-20261222-07, HIGH-71 Round-2):
            // Use value-checked TryRemove(kvp) so a key concurrently upgraded to Blocked is never deleted,
            // and evict non-Blocked entries before Blocked entries to resist cache-flooding bypasses.
            int toEvict = Math.Max(1, _maxEntries / 10);
            var candidates = new List<(KeyValuePair<string, SessionEntry> Kvp, long AccessTicks, bool IsBlocked)>(_entries.Count);
            foreach (var kvp in _entries)
            {
                long accessTicks = kvp.Value.LastAccessUtcTicks > 0
                    ? kvp.Value.LastAccessUtcTicks
                    : kvp.Value.UpdatedUtcTicks;
                bool isBlocked = kvp.Value.State == VideoVerdictState.Blocked;
                candidates.Add((kvp, accessTicks, isBlocked));
            }
            candidates.Sort((a, b) =>
            {
                int blkCmp = a.IsBlocked.CompareTo(b.IsBlocked);
                return blkCmp != 0 ? blkCmp : a.AccessTicks.CompareTo(b.AccessTicks);
            });

            int removed = 0;
            for (int i = 0; i < candidates.Count && removed < toEvict; i++)
            {
                if (_entries.TryRemove(candidates[i].Kvp))
                {
                    removed++;
                }
            }
        }
    }

    /// <summary>
    /// Determines whether an HTTP 206 Range request at <paramref name="rangeStartByte"/> can be released
    /// immediately, must be blocked immediately, or requires a head/tail moov+keyframe probe first.
    /// </summary>
    public bool ShouldFailClosedOrProbeHttp206(string canonicalUrl, long rangeStartByte, int intensity, out bool immediateBlock)
    {
        immediateBlock = false;
        var state = GetState(canonicalUrl, out _, out int recordedIntensity);
        if (state == VideoVerdictState.Blocked)
        {
            immediateBlock = true;
            return true;
        }
        if (state == VideoVerdictState.Clean)
        {
            // What/How/Why (SCR-20261222-07, HIGH-71):
            // Trust a cached Clean verdict only if it was verified at >= the active intensity.
            // Raising filtering intensity invalidates prior permissive Clean entries and forces re-probing.
            if (recordedIntensity >= intensity)
                return false;
        }

        // Unknown video (or Clean video verified at a lower intensity) receiving mid-stream Range (bytes > 0)
        // or non-FastStart stream: NEVER Fail-Open at active filtering intensities (>= 36).
        return rangeStartByte > 0 || intensity >= 36;
    }
}
