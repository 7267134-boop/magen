using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SkiaSharp;

namespace Magen.Tests.ValidationLabs.Lab02_SpeedLatencyAndZeroAlloc;

/// <summary>
/// High-resolution nanosecond benchmark &amp; telemetry engine for Magen 3.2 Unified — Lab 02.
/// Captures P50/P90/P95/P99/P99.9 latency (microseconds), Ops/sec, MB/sec,
/// GC.GetAllocatedBytesForCurrentThread() per-op, GC Gen0/1/2 deltas, and RAM footprint,
/// and persists Lab02-Latency-Throughput-Memory-SLA.json at process exit.
/// </summary>
internal static class Lab02TelemetryHarness
{
    private static readonly double TicksToMicros = 1_000_000.0 / Stopwatch.Frequency;
    private static readonly ConcurrentDictionary<string, Lab02BenchmarkRecord> Records = new(StringComparer.Ordinal);
    private static readonly ConcurrentDictionary<string, object> Metadata = new(StringComparer.Ordinal);
    private static int _exitHookRegistered;

    internal sealed record Lab02BenchmarkRecord(
        string Suite,
        string BenchmarkId,
        string Component,
        int Threads,
        int MeasuredOps,
        double MinUs,
        double P50Us,
        double P90Us,
        double P95Us,
        double P99Us,
        double P999Us,
        double MaxUs,
        double MeanUs,
        double OpsPerSec,
        double? ThroughputMBps,
        double BytesAllocatedPerOp,
        int Gen0Delta,
        int Gen1Delta,
        int Gen2Delta,
        double? MemoryFootprintMb,
        string? Notes);

    internal static string OutputJsonPath =>
        Environment.GetEnvironmentVariable("MAGEN_LAB02_SCORECARD_PATH")
        ?? "/var/tmp/magen-lab02/results/Lab02-Latency-Throughput-Memory-SLA.json";

    internal static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "src", "Magen.sln")))
                return dir.FullName;
            dir = dir.Parent;
        }

        const string fallback = "/var/tmp/magen-lab02/Magen-3.2-Unified-Full-Source";
        if (Directory.Exists(fallback))
            return fallback;

        throw new DirectoryNotFoundException("Could not locate Magen 3.2 repository root.");
    }

    internal static string ResolveDnsDatasetPath()
    {
        var root = FindRepoRoot();
        string[] candidates =
        [
            Path.Combine(root, "artifacts", "dns", "magen-dns-v3.2-categorized.tsv.gz"),
            "/var/tmp/magen-lab02/dns/Magen-3.2-Unified-Production-FINAL/artifacts/dns/magen-dns-v3.2-categorized.tsv.gz",
        ];
        foreach (var c in candidates)
        {
            if (File.Exists(c))
                return c;
        }
        throw new FileNotFoundException("magen-dns-v3.2-categorized.tsv.gz not found.");
    }

    internal static string ResolveModelsDir()
    {
        var root = FindRepoRoot();
        string[] candidates =
        [
            Path.Combine(root, "src", "Magen.AI.Worker", "models"),
            "/var/tmp/magen-lab02/models/Magen-3.2-Unified-Production-FINAL/src/Magen.AI.Worker/models",
        ];
        foreach (var c in candidates)
        {
            if (Directory.Exists(c) && File.Exists(Path.Combine(c, "vision_mobilenetv3_v4_1_qa_int8.onnx")))
                return c;
        }
        throw new DirectoryNotFoundException("Production AI models directory not found.");
    }

    private static void EnsureExitHook()
    {
        if (Interlocked.Exchange(ref _exitHookRegistered, 1) == 0)
        {
            AppDomain.CurrentDomain.ProcessExit += (_, _) => FlushScorecardToDisk();
        }
    }

    internal static void RecordMetadata(string key, object value)
    {
        EnsureExitHook();
        Metadata[key] = value;
    }

    internal static void RecordMetric(Lab02BenchmarkRecord record)
    {
        EnsureExitHook();
        Records[record.BenchmarkId] = record;
    }

    internal static Lab02BenchmarkRecord MeasureSingleThread(
        string suite,
        string benchmarkId,
        string component,
        int warmupOps,
        int measuredOps,
        Action<int> op,
        int opsPerSample = 1,
        long bytesPerOp = 0,
        double? memoryFootprintMb = null,
        string? notes = null)
    {
        EnsureExitHook();
        int batch = Math.Max(1, opsPerSample);
        int sampleCount = Math.Max(1, measuredOps / batch);
        int actualOps = sampleCount * batch;

        for (int i = 0; i < warmupOps; i++)
            op(i);

        var samplesUs = new double[sampleCount];

        int g0Before = GC.CollectionCount(0);
        int g1Before = GC.CollectionCount(1);
        int g2Before = GC.CollectionCount(2);
        long allocBefore = GC.GetAllocatedBytesForCurrentThread();
        long totalStart = Stopwatch.GetTimestamp();

        int idx = 0;
        for (int s = 0; s < sampleCount; s++)
        {
            long t0 = Stopwatch.GetTimestamp();
            for (int k = 0; k < batch; k++)
                op(idx++);
            long t1 = Stopwatch.GetTimestamp();
            samplesUs[s] = (t1 - t0) * TicksToMicros / batch;
        }

        long totalEnd = Stopwatch.GetTimestamp();
        long allocAfter = GC.GetAllocatedBytesForCurrentThread();
        int g0After = GC.CollectionCount(0);
        int g1After = GC.CollectionCount(1);
        int g2After = GC.CollectionCount(2);

        double totalSec = Math.Max(1e-9, (totalEnd - totalStart) / (double)Stopwatch.Frequency);
        double opsPerSec = actualOps / totalSec;
        double? mbps = bytesPerOp > 0
            ? (actualOps * (double)bytesPerOp) / (1024.0 * 1024.0) / totalSec
            : null;
        double bytesAllocPerOp = Math.Max(0L, allocAfter - allocBefore) / (double)actualOps;

        var rec = BuildRecord(
            suite, benchmarkId, component, threads: 1, actualOps,
            samplesUs, opsPerSec, mbps, bytesAllocPerOp,
            g0After - g0Before, g1After - g1Before, g2After - g2Before,
            memoryFootprintMb, notes);

        Records[benchmarkId] = rec;
        return rec;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static long MeasureExactAllocatedBytes(int warmupOps, int measuredOps, Action<int> op)
    {
        for (int i = 0; i < warmupOps; i++)
            op(i);

        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < measuredOps; i++)
            op(i);
        long after = GC.GetAllocatedBytesForCurrentThread();
        return Math.Max(0L, after - before);
    }

    internal static Lab02BenchmarkRecord MeasureConcurrent(
        string suite,
        string benchmarkId,
        string component,
        int threads,
        int opsPerThread,
        Action<int, int> op,
        int opsPerSample = 10,
        long bytesPerOp = 0,
        string? notes = null)
    {
        EnsureExitHook();
        int batch = Math.Max(1, opsPerSample);
        int samplesPerThread = Math.Max(1, opsPerThread / batch);
        int actualOpsPerThread = samplesPerThread * batch;
        int totalOps = threads * actualOpsPerThread;

        for (int i = 0; i < Math.Min(500, actualOpsPerThread); i++)
            op(0, i);

        var threadSamples = new double[threads][];
        var threadAllocs = new long[threads];
        for (int t = 0; t < threads; t++)
            threadSamples[t] = new double[samplesPerThread];

        using var ready = new CountdownEvent(threads);
        using var go = new ManualResetEventSlim(false);
        var tasks = new Task[threads];

        int g0Before = GC.CollectionCount(0);
        int g1Before = GC.CollectionCount(1);
        int g2Before = GC.CollectionCount(2);

        for (int t = 0; t < threads; t++)
        {
            int tid = t;
            tasks[t] = Task.Factory.StartNew(() =>
            {
                var localSamples = threadSamples[tid];
                ready.Signal();
                go.Wait();

                long a0 = GC.GetAllocatedBytesForCurrentThread();
                int idx = 0;
                for (int s = 0; s < samplesPerThread; s++)
                {
                    long ts0 = Stopwatch.GetTimestamp();
                    for (int k = 0; k < batch; k++)
                        op(tid, idx++);
                    long ts1 = Stopwatch.GetTimestamp();
                    localSamples[s] = (ts1 - ts0) * TicksToMicros / batch;
                }
                long a1 = GC.GetAllocatedBytesForCurrentThread();
                threadAllocs[tid] = Math.Max(0L, a1 - a0);
            }, TaskCreationOptions.LongRunning);
        }

        ready.Wait();
        long wallStart = Stopwatch.GetTimestamp();
        go.Set();
        Task.WaitAll(tasks);
        long wallEnd = Stopwatch.GetTimestamp();

        int g0After = GC.CollectionCount(0);
        int g1After = GC.CollectionCount(1);
        int g2After = GC.CollectionCount(2);

        var merged = new double[threads * samplesPerThread];
        int offset = 0;
        long totalAlloc = 0;
        for (int t = 0; t < threads; t++)
        {
            Array.Copy(threadSamples[t], 0, merged, offset, samplesPerThread);
            offset += samplesPerThread;
            totalAlloc += threadAllocs[t];
        }

        double wallSec = Math.Max(1e-9, (wallEnd - wallStart) / (double)Stopwatch.Frequency);
        double opsPerSec = totalOps / wallSec;
        double? mbps = bytesPerOp > 0
            ? (totalOps * (double)bytesPerOp) / (1024.0 * 1024.0) / wallSec
            : null;

        var rec = BuildRecord(
            suite, benchmarkId, component, threads, totalOps,
            merged, opsPerSec, mbps, totalAlloc / (double)totalOps,
            g0After - g0Before, g1After - g1Before, g2After - g2Before,
            memoryFootprintMb: null, notes);

        Records[benchmarkId] = rec;
        return rec;
    }

    internal static Lab02BenchmarkRecord BuildRecord(
        string suite,
        string benchmarkId,
        string component,
        int threads,
        int measuredOps,
        double[] samplesUs,
        double opsPerSec,
        double? throughputMBps,
        double bytesAllocatedPerOp,
        int gen0Delta,
        int gen1Delta,
        int gen2Delta,
        double? memoryFootprintMb,
        string? notes)
    {
        Array.Sort(samplesUs);
        double sum = 0;
        for (int i = 0; i < samplesUs.Length; i++)
            sum += samplesUs[i];

        return new Lab02BenchmarkRecord(
            Suite: suite,
            BenchmarkId: benchmarkId,
            Component: component,
            Threads: threads,
            MeasuredOps: measuredOps,
            MinUs: Math.Round(samplesUs[0], 4),
            P50Us: Math.Round(Percentile(samplesUs, 0.50), 4),
            P90Us: Math.Round(Percentile(samplesUs, 0.90), 4),
            P95Us: Math.Round(Percentile(samplesUs, 0.95), 4),
            P99Us: Math.Round(Percentile(samplesUs, 0.99), 4),
            P999Us: Math.Round(Percentile(samplesUs, 0.999), 4),
            MaxUs: Math.Round(samplesUs[^1], 4),
            MeanUs: Math.Round(sum / samplesUs.Length, 4),
            OpsPerSec: Math.Round(opsPerSec, 2),
            ThroughputMBps: throughputMBps.HasValue ? Math.Round(throughputMBps.Value, 3) : null,
            BytesAllocatedPerOp: Math.Round(bytesAllocatedPerOp, 3),
            Gen0Delta: gen0Delta,
            Gen1Delta: gen1Delta,
            Gen2Delta: gen2Delta,
            MemoryFootprintMb: memoryFootprintMb.HasValue ? Math.Round(memoryFootprintMb.Value, 3) : null,
            Notes: notes);
    }

    internal static double Percentile(double[] sorted, double p)
    {
        if (sorted.Length == 0) return 0;
        int idx = (int)Math.Ceiling(p * sorted.Length) - 1;
        idx = Math.Clamp(idx, 0, sorted.Length - 1);
        return sorted[idx];
    }

    internal static void FlushScorecardToDisk()
    {
        try
        {
            if (Records.IsEmpty)
                return;

            var path = OutputJsonPath;
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);

            var payload = new
            {
                schema = "magen-validation-lab-scorecard/2.0",
                labId = "Lab02_SpeedLatencyAndZeroAlloc",
                labName = "Magen 3.2 Unified — Speed, Tail-Latency P99.9, Concurrency Scaling & Zero-Allocation SLA",
                executedAtUtc = DateTimeOffset.UtcNow.ToString("O"),
                environment = new
                {
                    os = Environment.OSVersion.VersionString,
                    architecture = System.Runtime.InteropServices.RuntimeInformation.OSArchitecture.ToString(),
                    dotnetVersion = Environment.Version.ToString(),
                    processorCount = Environment.ProcessorCount,
                    stopwatchFrequencyHz = Stopwatch.Frequency,
                    isHighResolutionStopwatch = Stopwatch.IsHighResolution,
                    vector256HardwareAccelerated = Vector256.IsHardwareAccelerated,
                    avx2Supported = Avx2.IsSupported,
                    fmaSupported = Fma.IsSupported,
                    avx512FSupported = Avx512F.IsSupported,
                    tieredPgoActive = true,
                    buildConfiguration = "Release|x64",
                },
                metadata = Metadata.OrderBy(k => k.Key, StringComparer.Ordinal).ToDictionary(k => k.Key, v => v.Value),
                benchmarkCount = Records.Count,
                benchmarks = Records.Values
                    .OrderBy(r => r.Suite, StringComparer.Ordinal)
                    .ThenBy(r => r.BenchmarkId, StringComparer.Ordinal)
                    .ToArray(),
            };

            var opts = new JsonSerializerOptions
            {
                WriteIndented = true,
                DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
            };

            var tmp = path + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(payload, opts), Encoding.UTF8);
            File.Move(tmp, path, overwrite: true);
        }
        catch
        {
        }
    }

    internal static byte[] CreateSyntheticEncodedImage(int width, int height, SKEncodedImageFormat format, bool skinHeavy = false, int quality = 85)
    {
        using var bmp = new SKBitmap(width, height, SKColorType.Rgba8888, SKAlphaType.Premul);
        var span = bmp.GetPixelSpan();
        int idx = 0;
        for (int y = 0; y < height; y++)
        {
            for (int x = 0; x < width; x++)
            {
                if (skinHeavy && x > width / 4 && x < (3 * width) / 4 && y > height / 4 && y < (3 * height) / 4)
                {
                    span[idx++] = (byte)(210 + ((x + y) & 15));
                    span[idx++] = (byte)(155 + ((x ^ y) & 15));
                    span[idx++] = (byte)(125 + (y & 7));
                    span[idx++] = 255;
                }
                else
                {
                    span[idx++] = (byte)((x * 3 + y) & 255);
                    span[idx++] = (byte)((y * 5 + 40) & 255);
                    span[idx++] = (byte)(((x ^ y) * 7 + 80) & 255);
                    span[idx++] = 255;
                }
            }
        }
        using var img = SKImage.FromBitmap(bmp);
        using var data = img.Encode(format, quality);
        return data.ToArray();
    }

    internal static string BuildSyntheticHtmlPage(int targetBytes, int seed = 1)
    {
        var sb = new StringBuilder(targetBytes + 1024);
        sb.Append("<!DOCTYPE html><html lang=\"he\"><head><meta charset=\"utf-8\">");
        sb.Append("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'; style-src 'self'\">");
        sb.Append("<title>Magen Benchmark Page ").Append(seed).Append("</title>");
        sb.Append("<style>.hero{background-image:url('https://cdn.example.com/bg.jpg');color:#222;}</style>");
        sb.Append("</head><body><main>");

        int block = 0;
        while (sb.Length < targetBytes)
        {
            sb.Append("<article class=\"card\" data-id=\"").Append(block).Append("\">");
            sb.Append("<h2>כתבת מדע וטכנולוגיה מספר ").Append(block).Append(" — Science &amp; Engineering Update</h2>");
            sb.Append("<p>המערכת בודקת דפי אינטרנט במהירות גבוהה ותוך שמירה על אפס הקצאות מיותרות בזיכרון. ");
            sb.Append("Performance telemetry ensures sub-millisecond P99 latency across all filtering layers.</p>");
            if ((block & 3) == 0)
                sb.Append("<img src=\"https://img.example.com/photo-").Append(block).Append(".jpg\" loading=\"lazy\" width=\"640\" height=\"360\" alt=\"chart\">");
            if ((block & 7) == 1)
                sb.Append("<div style=\"background-image: url('https://cdn.example.com/tile-").Append(block).Append(".webp'); padding: 8px;\">Banner</div>");
            if ((block & 15) == 2)
                sb.Append("<iframe src=\"https://www.youtube.com/embed/vid").Append(block).Append("\" width=\"560\" height=\"315\"></iframe>");
            if ((block & 15) == 3)
                sb.Append("<video src=\"https://media.example.com/clip-").Append(block).Append(".mp4\" autoplay muted></video>");
            sb.Append("</article>\n");
            block++;
        }

        sb.Append("</main></body></html>");
        return sb.ToString();
    }
}
