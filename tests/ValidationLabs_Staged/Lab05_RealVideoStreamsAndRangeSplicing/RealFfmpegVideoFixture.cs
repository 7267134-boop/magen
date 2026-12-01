// -----------------------------------------------------------------------------
// Magen 3.2 Unified — Lab 05: Real FFmpeg Video Streams, Containers & Splicing
// File: RealFfmpegVideoFixture.cs
// Target: C# 14 / .NET 10 / xUnit v3
// Purpose: Generates REAL encoded video streams via /usr/bin/ffmpeg (zero fake
//          byte arrays): H.264/HEVC MP4 (faststart, moov-at-end, fMP4), WebM
//          (VP8/VP9), MPEG-TS (188-byte 0x47 packets), HLS (.m3u8), MPEG-DASH
//          (.mpd + .m4s), and 12-second mid-video spliced lecture+skin videos.
//          Also records real execution telemetry for Lab05 Scorecard JSON.
// -----------------------------------------------------------------------------

#nullable enable

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json;
using Xunit;

namespace Magen.Tests.ValidationLabs.Lab05_RealVideoStreamsAndRangeSplicing;

[CollectionDefinition(Lab05CollectionName)]
public sealed class Lab05FfmpegCollection : ICollectionFixture<RealFfmpegVideoFixture>
{
    public const string Lab05CollectionName = "Lab05FfmpegVideoStreams";
}

public sealed class RealFfmpegVideoFixture : IDisposable
{
    public string WorkDir { get; }
    public string FfmpegPath { get; }
    public string FfmpegVersion { get; }

    // Real MP4 / fMP4 assets
    public byte[] H264Mp4Faststart320 { get; }
    public byte[] H264Mp4Faststart640 { get; }
    public byte[] H264Mp4MoovAtEnd320 { get; }
    public byte[] H264Mp4MoovAtEndLarge { get; }
    public byte[] H264FragmentedMp4 { get; }
    public byte[] HevcMp4Faststart { get; }
    public byte[] HevcMp4MoovAtEnd { get; }
    public byte[] HevcFragmentedMp4 { get; }

    // Real WebM / MPEG-TS / HLS / DASH assets
    public byte[] WebmVp8 { get; }
    public byte[] WebmVp9 { get; }
    public byte[] MpegTsH264 { get; }
    public string HlsMasterPlaylist { get; }
    public string HlsMediaPlaylist { get; }
    public byte[] HlsFirstTsSegment { get; }
    public string DashMpdManifest { get; }
    public byte[] DashInitSegment { get; }
    public byte[] DashMediaSegment { get; }

    // Real 12-second Mid-Video Spliced assets (0..5s blue lecture, 5..6.5s skin splice, 6.5..12s blue lecture)
    public IReadOnlyDictionary<double, byte[]> SplicedMp4ByKeyframeIntervalSec { get; }
    public IReadOnlyDictionary<double, IReadOnlyList<(long TimestampMs, byte[] JpegBytes, bool IsSplicedWindow)>> SplicedJpegFramesByIntervalSec { get; }
    public byte[] CleanLectureFrameJpeg { get; }
    public byte[] SplicedSkinFrameJpeg { get; }

    // Telemetry collector for real scorecard generation
    public Lab05ScorecardCollector Telemetry { get; } = new();

    public RealFfmpegVideoFixture()
    {
        WorkDir = Path.Combine(Path.GetTempPath(), $"magen_lab05_assets_{Guid.NewGuid():N}");
        Directory.CreateDirectory(WorkDir);

        FfmpegPath = ResolveFfmpegBinary();
        FfmpegVersion = RunFfmpeg("-version").Split('\n', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "unknown";
        Telemetry.FfmpegVersion = FfmpegVersion;

        // 1. H.264 MP4 faststart (320x240 and 640x360)
        H264Mp4Faststart320 = GenerateFile("h264_faststart_320.mp4",
            "-f lavfi -i testsrc=duration=3:size=320x240:rate=25 -c:v libx264 -profile:v baseline -pix_fmt yuv420p -g 25 -movflags +faststart");
        H264Mp4Faststart640 = GenerateFile("h264_faststart_640.mp4",
            "-f lavfi -i testsrc2=duration=3:size=640x360:rate=25 -c:v libx264 -profile:v main -pix_fmt yuv420p -g 25 -movflags +faststart");

        // 2. H.264 MP4 with moov at END (after mdat)
        H264Mp4MoovAtEnd320 = GenerateFile("h264_moov_end_320.mp4",
            "-f lavfi -i testsrc=duration=3:size=320x240:rate=25 -c:v libx264 -profile:v baseline -pix_fmt yuv420p -g 25");
        H264Mp4MoovAtEndLarge = GenerateFile("h264_moov_end_large.mp4",
            "-f lavfi -i testsrc2=duration=6:size=640x360:rate=25 -c:v libx264 -b:v 1800k -pix_fmt yuv420p -g 25");

        // 3. H.264 Fragmented MP4 (moof + mdat)
        H264FragmentedMp4 = GenerateFile("h264_fmp4.mp4",
            "-f lavfi -i testsrc=duration=3:size=320x240:rate=25 -c:v libx264 -profile:v baseline -pix_fmt yuv420p -g 25 -movflags frag_keyframe+empty_moov+default_base_moof");

        // 4. HEVC / H.265 MP4 (faststart, moov-at-end, fMP4)
        HevcMp4Faststart = GenerateFile("hevc_faststart.mp4",
            "-f lavfi -i testsrc=duration=2:size=320x240:rate=25 -c:v libx265 -tag:v hvc1 -pix_fmt yuv420p -g 25 -movflags +faststart");
        HevcMp4MoovAtEnd = GenerateFile("hevc_moov_end.mp4",
            "-f lavfi -i testsrc=duration=2:size=320x240:rate=25 -c:v libx265 -tag:v hvc1 -pix_fmt yuv420p -g 25");
        HevcFragmentedMp4 = GenerateFile("hevc_fmp4.mp4",
            "-f lavfi -i testsrc=duration=2:size=320x240:rate=25 -c:v libx265 -tag:v hvc1 -pix_fmt yuv420p -g 25 -movflags frag_keyframe+empty_moov+default_base_moof");

        // 5. WebM (VP8 & VP9)
        WebmVp8 = GenerateFile("stream_vp8.webm",
            "-f lavfi -i testsrc=duration=2:size=320x240:rate=25 -c:v libvpx -b:v 300k -g 25");
        WebmVp9 = GenerateFile("stream_vp9.webm",
            "-f lavfi -i testsrc=duration=2:size=320x240:rate=25 -c:v libvpx-vp9 -b:v 300k -g 25 -deadline realtime -cpu-used 8");

        // 6. Real MPEG-TS (188-byte packets with 0x47 sync, Adaptation Fields, PES-split H.264 IDR)
        MpegTsH264 = GenerateFile("stream_h264.ts",
            "-f lavfi -i testsrc=duration=3:size=320x240:rate=25 -c:v libx264 -profile:v baseline -pix_fmt yuv420p -g 25 -f mpegts");

        // 7. Real HLS (.m3u8 master + media playlist + .ts segments)
        string hlsDir = Path.Combine(WorkDir, "hls");
        Directory.CreateDirectory(hlsDir);
        string hlsMediaPath = Path.Combine(hlsDir, "index.m3u8");
        string hlsSegPattern = Path.Combine(hlsDir, "seg_%03d.ts");
        RunFfmpeg($"-y -hide_banner -loglevel error -f lavfi -i testsrc=duration=4:size=320x240:rate=25 -c:v libx264 -profile:v baseline -pix_fmt yuv420p -g 25 -f hls -hls_time 2 -hls_list_size 0 -hls_segment_filename \"{hlsSegPattern}\" \"{hlsMediaPath}\"");
        HlsMediaPlaylist = File.ReadAllText(hlsMediaPath);
        HlsMasterPlaylist = "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-STREAM-INF:BANDWIDTH=640000,RESOLUTION=320x240,CODECS=\"avc1.42e01e\"\nindex.m3u8\n";
        HlsFirstTsSegment = File.ReadAllBytes(Directory.GetFiles(hlsDir, "seg_*.ts").OrderBy(p => p).First());

        // 8. Real MPEG-DASH (.mpd manifest + init .m4s + media .m4s)
        string dashDir = Path.Combine(WorkDir, "dash");
        Directory.CreateDirectory(dashDir);
        string dashMpdPath = Path.Combine(dashDir, "manifest.mpd");
        RunFfmpeg($"-y -hide_banner -loglevel error -f lavfi -i testsrc=duration=4:size=320x240:rate=25 -c:v libx264 -profile:v baseline -pix_fmt yuv420p -g 25 -f dash -seg_duration 2 -init_seg_name init-$RepresentationID$.m4s -media_seg_name chunk-$RepresentationID$-$Number%05d$.m4s \"{dashMpdPath}\"");
        DashMpdManifest = File.ReadAllText(dashMpdPath);
        DashInitSegment = File.ReadAllBytes(Directory.GetFiles(dashDir, "init-*.m4s").OrderBy(p => p).First());
        DashMediaSegment = File.ReadAllBytes(Directory.GetFiles(dashDir, "chunk-*.m4s").OrderBy(p => p).First());

        // 9. Reference clean lecture frame (blue) & forbidden high-skin frame (warm skin #E0A27E)
        CleanLectureFrameJpeg = GenerateFile("clean_lecture.jpg",
            "-f lavfi -i color=c=#1E3A8A:s=320x240:d=0.1 -frames:v 1 -q:v 2");
        SplicedSkinFrameJpeg = GenerateFile("spliced_skin.jpg",
            "-f lavfi -i color=c=#E0A27E:s=320x240:d=0.1 -frames:v 1 -q:v 2");

        // 10. 12-second Mid-Video Spliced Videos at Keyframe Intervals: 0.5s, 1.0s, 2.0s, 3.0s, 4.0s, 5.0s, 6.0s
        double[] intervals = [0.5, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0];
        var mp4Dict = new Dictionary<double, byte[]>();
        var framesDict = new Dictionary<double, IReadOnlyList<(long, byte[], bool)>>();

        foreach (double intervalSec in intervals)
        {
            int gopFrames = Math.Max(1, (int)Math.Round(intervalSec * 10.0)); // 10 fps -> 120 frames = 12s
            string mp4Name = $"spliced_12s_kf_{intervalSec:0.0}s.mp4";
            string mp4Path = Path.Combine(WorkDir, mp4Name);

            // 0.0-5.0s: clean blue lecture (#1E3A8A)
            // 5.0-6.5s: spliced forbidden skin-tone segment (#E0A27E)
            // 6.5-12.0s: clean blue lecture (#1E3A8A)
            string filterComplex =
                "[0:v][1:v][2:v]concat=n=3:v=1:a=0[v]";
            RunFfmpeg(
                $"-y -hide_banner -loglevel error " +
                $"-f lavfi -i color=c=#1E3A8A:s=160x120:r=10:d=5.0 " +
                $"-f lavfi -i color=c=#E0A27E:s=160x120:r=10:d=1.5 " +
                $"-f lavfi -i color=c=#1E3A8A:s=160x120:r=10:d=5.5 " +
                $"-filter_complex \"{filterComplex}\" -map \"[v]\" " +
                $"-c:v libx264 -profile:v baseline -pix_fmt yuv420p -g {gopFrames} -keyint_min {gopFrames} -sc_threshold 0 -movflags +faststart \"{mp4Path}\"");

            mp4Dict[intervalSec] = File.ReadAllBytes(mp4Path);

            // Extract real sampled JPEG frames at 2 fps (every 500ms across 12s -> 24 frames)
            string frameDir = Path.Combine(WorkDir, $"frames_{intervalSec:0.0}s");
            Directory.CreateDirectory(frameDir);
            RunFfmpeg($"-y -hide_banner -loglevel error -i \"{mp4Path}\" -vf fps=2 -q:v 3 \"{Path.Combine(frameDir, "f_%03d.jpg")}\"");

            var frameFiles = Directory.GetFiles(frameDir, "f_*.jpg").OrderBy(p => p).ToArray();
            var list = new List<(long, byte[], bool)>(frameFiles.Length);
            for (int i = 0; i < frameFiles.Length; i++)
            {
                long tsMs = i * 500L;
                bool isSpliced = tsMs >= 5000 && tsMs < 6500;
                list.Add((tsMs, File.ReadAllBytes(frameFiles[i]), isSpliced));
            }
            framesDict[intervalSec] = list;
        }

        SplicedMp4ByKeyframeIntervalSec = mp4Dict;
        SplicedJpegFramesByIntervalSec = framesDict;
    }

    private byte[] GenerateFile(string fileName, string ffmpegInputAndCodecArgs)
    {
        string outPath = Path.Combine(WorkDir, fileName);
        RunFfmpeg($"-y -hide_banner -loglevel error {ffmpegInputAndCodecArgs} \"{outPath}\"");
        return File.ReadAllBytes(outPath);
    }

    private string RunFfmpeg(string args)
    {
        using var proc = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = FfmpegPath,
                Arguments = args,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            }
        };

        proc.Start();
        string stdout = proc.StandardOutput.ReadToEnd();
        string stderr = proc.StandardError.ReadToEnd();
        if (!proc.WaitForExit(30_000))
        {
            try { proc.Kill(entireProcessTree: true); } catch { /* ignore */ }
            throw new TimeoutException($"ffmpeg timed out after 30s: {args}");
        }

        if (proc.ExitCode != 0)
        {
            throw new InvalidOperationException($"ffmpeg failed (exit {proc.ExitCode}) for args [{args}]: {stderr}");
        }

        return stdout;
    }

    private static string ResolveFfmpegBinary()
    {
        string? env = Environment.GetEnvironmentVariable("MAGEN_FFMPEG_PATH");
        if (!string.IsNullOrWhiteSpace(env) && File.Exists(env))
        {
            return env;
        }

        return File.Exists("/usr/bin/ffmpeg") ? "/usr/bin/ffmpeg" : "ffmpeg";
    }

    public void Dispose()
    {
        try
        {
            string? outPath = Environment.GetEnvironmentVariable("LAB05_SCORECARD_OUT");
            if (!string.IsNullOrWhiteSpace(outPath))
            {
                string? dir = Path.GetDirectoryName(outPath);
                if (!string.IsNullOrWhiteSpace(dir))
                {
                    Directory.CreateDirectory(dir);
                }
                File.WriteAllText(outPath, Telemetry.SerializeJson());
            }
        }
        catch
        {
            // Never throw during fixture teardown
        }

        try
        {
            if (Directory.Exists(WorkDir))
            {
                Directory.Delete(WorkDir, recursive: true);
            }
        }
        catch
        {
            // Ignore temp cleanup races
        }
    }
}

public sealed class Lab05ScorecardCollector
{
    public string LabId { get; } = "Lab05_RealVideoStreamsAndRangeSplicing";
    public string FfmpegVersion { get; set; } = string.Empty;
    public ConcurrentDictionary<string, ContainerExtractionTelemetry> ContainerMetrics { get; } = new();
    public ConcurrentDictionary<double, SplicingIntervalTelemetry> SplicingMetrics { get; } = new();
    public ConcurrentBag<double> SessionCacheBlockLatenciesMs { get; } = new();
    public ConcurrentBag<double> StartupPlaybackLatenciesMs { get; } = new();
    public ConcurrentBag<string> VerifiedFindings { get; } = new();

    public void RecordExtraction(string formatKey, bool extractedFrame, double elapsedMicroseconds)
    {
        var entry = ContainerMetrics.GetOrAdd(formatKey, _ => new ContainerExtractionTelemetry(formatKey));
        entry.Record(extractedFrame, elapsedMicroseconds);
    }

    public void RecordSplicingInterval(double intervalSec, bool caught, int framesScanned, double maxExposure)
    {
        SplicingMetrics[intervalSec] = new SplicingIntervalTelemetry(intervalSec, caught, framesScanned, maxExposure);
    }

    public string SerializeJson()
    {
        var cacheArr = SessionCacheBlockLatenciesMs.OrderBy(x => x).ToArray();
        var startupArr = StartupPlaybackLatenciesMs.OrderBy(x => x).ToArray();

        var payload = new
        {
            labId = LabId,
            generatedUtc = DateTimeOffset.UtcNow.ToString("O"),
            ffmpegVersion = FfmpegVersion,
            containerExtraction = ContainerMetrics.Values.OrderBy(v => v.FormatKey).Select(v => v.ToSnapshot()).ToArray(),
            midVideoSplicingByKeyframeInterval = SplicingMetrics.Values.OrderBy(v => v.KeyframeIntervalSec).ToArray(),
            http206SessionCacheBlockLatencyMs = new
            {
                samples = cacheArr.Length,
                p50 = Percentile(cacheArr, 0.50),
                p95 = Percentile(cacheArr, 0.95),
                max = cacheArr.Length > 0 ? cacheArr[^1] : 0.0
            },
            startupPlaybackLatencyMs = new
            {
                samples = startupArr.Length,
                p50 = Percentile(startupArr, 0.50),
                p95 = Percentile(startupArr, 0.95)
            },
            verifiedFindings = VerifiedFindings.Distinct().OrderBy(s => s).ToArray()
        };

        return JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true });
    }

    private static double Percentile(double[] sorted, double p)
    {
        if (sorted.Length == 0) return 0.0;
        int idx = Math.Clamp((int)Math.Ceiling(p * sorted.Length) - 1, 0, sorted.Length - 1);
        return Math.Round(sorted[idx], 4);
    }
}

public sealed class ContainerExtractionTelemetry
{
    private readonly object _lock = new();
    private int _attempts;
    private int _extracted;
    private readonly List<double> _latenciesUs = new();

    public string FormatKey { get; }
    public ContainerExtractionTelemetry(string formatKey) => FormatKey = formatKey;

    public void Record(bool extractedFrame, double elapsedUs)
    {
        lock (_lock)
        {
            _attempts++;
            if (extractedFrame) _extracted++;
            _latenciesUs.Add(elapsedUs);
        }
    }

    public object ToSnapshot()
    {
        lock (_lock)
        {
            var sorted = _latenciesUs.OrderBy(x => x).ToArray();
            double avgUs = sorted.Length > 0 ? sorted.Average() : 0.0;
            double p95Us = sorted.Length > 0 ? sorted[Math.Clamp((int)Math.Ceiling(0.95 * sorted.Length) - 1, 0, sorted.Length - 1)] : 0.0;
            return new
            {
                format = FormatKey,
                attempts = _attempts,
                extracted = _extracted,
                extractionRatePercent = _attempts > 0 ? Math.Round(100.0 * _extracted / _attempts, 2) : 0.0,
                avgParseMicroseconds = Math.Round(avgUs, 2),
                p95ParseMicroseconds = Math.Round(p95Us, 2)
            };
        }
    }
}

public sealed record SplicingIntervalTelemetry(
    double KeyframeIntervalSec,
    bool CaughtByScanner,
    int FramesScanned,
    double MaxInstantExposure);
