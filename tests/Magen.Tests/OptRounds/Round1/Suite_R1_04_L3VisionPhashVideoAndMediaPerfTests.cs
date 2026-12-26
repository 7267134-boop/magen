extern alias aiworker;

namespace Magen.Tests.OptRounds.Round1.Suite_R1_04_L3VisionPhashVideoAndMediaPerf;

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using Magen.Inspect;
using Magen.Shared;
using Magen.Tests.MegaSuites.Suite_Algo02_VisionGeo;
using Xunit;
using CanonicalMediaDecoder = aiworker::Magen.AI.Worker.MagenV35CanonicalMediaDecoder;
using MagenMediaFormat = aiworker::Magen.AI.Worker.MagenMediaFormat;

/// <summary>
/// Round 1 Measurable Optimization QA — Suite R1_04 (250 distinct xUnit test cases):
/// - Part 1 (90 cases): ImagePhashChannel MIH index scaling (100/1K/10K/25K), Hamming 0..12 boundary accuracy,
///   zero-allocation verification, mirror invariance, and ROC separation margin across 20 synthetic textures.
/// - Part 2 (73 cases): PixelHeuristicsEngine throughput (us/frame), allocation profiling, Fitzpatrick I-VI skin
///   calibration, non-skin/wood/sand/sunset/grayscale/transparent accuracy, and spatial geometry/portrait damping.
/// - Part 3 (87 cases): MagenV35CanonicalMediaDecoder ProbeHeader speed (us/probe) and exact classification across
///   JPEG EXIF (LE/BE 1..8) &amp; CMYK, PNG 8/16-bit, APNG, WebP static/animated, GIF87a/89a, AVIF/avis, HEIC/msf1,
///   JPEG-XL, PDF, clean &amp; XXE/SSRF SVG, plus EXIF RGB pixel transforms.
/// </summary>
[Trait("Suite", "R1_04")]
[Trait("Round", "Round1")]
public sealed class Suite_R1_04_L3VisionPhashVideoAndMediaPerfTests
{
    private const int Grid = PixelHeuristicsEngine.Grid;
    private const int Rgba64Len = PixelHeuristicsEngine.TotalPixels * 4;
    private static readonly string TelemetryPath = Path.Combine(Path.GetTempPath(), "magen_r1_telemetry.jsonl");
    private static readonly object TelemetryLock = new();
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    private static void RecordTelemetry(string testId, string metric, double value, string unit, string notes)
    {
        try
        {
            var entry = new
            {
                round = 1,
                suite = "R1_04",
                testId,
                metric,
                value = Math.Round(value, 4),
                unit,
                notes
            };
            string jsonLine = JsonSerializer.Serialize(entry);
            lock (TelemetryLock)
            {
                File.AppendAllText(TelemetryPath, jsonLine + "\n", Utf8NoBom);
            }
        }
        catch (IOException)
        {
            // Non-fatal in parallel test runs if telemetry sink is momentarily busy.
        }
    }

    private static (double P50Us, double P95Us, double MeanUs) MeasureLatencyUs(Action action, int warmup = 16, int iterations = 200)
    {
        for (int i = 0; i < warmup; i++)
            action();

        var samples = new double[iterations];
        double ticksToUs = 1_000_000.0 / Stopwatch.Frequency;
        for (int i = 0; i < iterations; i++)
        {
            long t0 = Stopwatch.GetTimestamp();
            action();
            long t1 = Stopwatch.GetTimestamp();
            samples[i] = (t1 - t0) * ticksToUs;
        }

        Array.Sort(samples);
        double p50 = samples[iterations / 2];
        double p95 = samples[Math.Min(iterations - 1, (int)(iterations * 0.95))];
        double mean = samples.Average();
        return (p50, p95, mean);
    }

    private static double MeasureBytesPerOp(Action action, int warmup = 16, int iterations = 200)
    {
        for (int i = 0; i < warmup; i++)
            action();

        double best = double.MaxValue;
        for (int trial = 0; trial < 3; trial++)
        {
            long before = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < iterations; i++)
                action();
            long after = GC.GetAllocatedBytesForCurrentThread();
            double bPerOp = Math.Max(0L, after - before) / (double)iterations;
            if (bPerOp < best) best = bPerOp;
            if (best == 0.0) return 0.0;
        }
        return best;
    }

    // =========================================================================
    // DETERMINISTIC HASH & SYNTHETIC TEXTURE BUILDERS
    // =========================================================================

    private static ulong SplitMix64(ref ulong state)
    {
        ulong z = (state += 0x9E3779B97F4A7C15UL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9UL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBUL;
        return z ^ (z >> 31);
    }

    private static HashSet<ulong> BuildDeterministicHashCorpus(int count, ulong seed, out ulong targetHash, out ulong distantHash)
    {
        ulong state = seed;
        var set = new HashSet<ulong>(count);
        // Reserve a well-separated target hash (clear bit 0 to match canonical AC-only pHash space).
        targetHash = 0x5A3C_96A5_C35A_6938UL;
        // Reserve a guaranteed distant hash (bitwise complement of target, cleared bit 0 -> Hamming ~63).
        distantHash = (~targetHash) & ~1UL;

        set.Add(targetHash);
        while (set.Count < count)
        {
            ulong candidate = SplitMix64(ref state) & ~1UL;
            if (ImagePhashChannel.HammingDistance(candidate, targetHash) >= 16 &&
                ImagePhashChannel.HammingDistance(candidate, distantHash) >= 16)
            {
                set.Add(candidate);
            }
        }
        return set;
    }

    /// <summary>
    /// Flips exactly <paramref name="bitCount"/> distinct bits across all four 16-bit MIH partitions
    /// (bit positions spread across partitions 0, 1, 2, 3 so d=4 specifically stresses MIH Phase 2).
    /// </summary>
    private static ulong FlipExactBitsAcrossPartitions(ulong hash, int bitCount)
    {
        ReadOnlySpan<int> bitOrder = [1, 17, 33, 49, 2, 18, 34, 50, 3, 19, 35, 51, 4, 20, 36, 52];
        ulong mutated = hash;
        for (int i = 0; i < bitCount; i++)
            mutated ^= 1UL << bitOrder[i];
        return mutated;
    }

    /// <summary>
    /// Generates 20 distinct, non-degenerate synthetic 64x64 RGBA textures with well-separated
    /// low-frequency 2D DCT signatures and safe mid-range luma [55..200] so brightness/contrast
    /// perturbations avoid hard clipping.
    /// </summary>
    private static byte[] CreateDistinctSyntheticTexture64(int textureId, bool mirrorHorizontally = false)
    {
        var buf = new byte[Rgba64Len];
        for (int y = 0; y < Grid; y++)
        {
            for (int x = 0; x < Grid; x++)
            {
                int sx = mirrorHorizontally ? (Grid - 1 - x) : x;
                double nx = (sx + 0.5) / Grid;
                double ny = (y + 0.5) / Grid;
                double val = textureId switch
                {
                    0 => Math.Sin(nx * Math.PI * 2.0) + 0.6 * Math.Cos(ny * Math.PI * 3.0),
                    1 => Math.Cos(nx * Math.PI * 3.0) - 0.7 * Math.Sin(ny * Math.PI * 2.0),
                    2 => Math.Sin((nx + ny) * Math.PI * 3.0) + 0.4 * Math.Cos((nx - ny) * Math.PI * 2.0),
                    3 => Math.Cos((nx - ny) * Math.PI * 4.0) - 0.5 * Math.Sin(ny * Math.PI * 5.0),
                    4 => Math.Sin(Math.Sqrt((nx - 0.3) * (nx - 0.3) + (ny - 0.4) * (ny - 0.4)) * Math.PI * 5.0),
                    5 => Math.Cos(Math.Sqrt((nx - 0.7) * (nx - 0.7) + (ny - 0.6) * (ny - 0.6)) * Math.PI * 6.0),
                    6 => (nx < 0.45 ? 1.0 : -0.8) * Math.Cos(ny * Math.PI * 2.5),
                    7 => (ny < 0.55 ? -0.9 : 1.0) * Math.Sin(nx * Math.PI * 3.5),
                    8 => Math.Sin(nx * Math.PI * 5.0) * Math.Cos(ny * Math.PI * 4.0),
                    9 => Math.Cos(nx * Math.PI * 4.0) * Math.Sin(ny * Math.PI * 5.0),
                    10 => Math.Sin((nx * nx + ny) * Math.PI * 3.5),
                    11 => Math.Cos((nx + ny * ny) * Math.PI * 4.5),
                    12 => ((int)(nx * 4) ^ (int)(ny * 4)) % 2 == 0 ? 0.85 : -0.85,
                    13 => ((int)(nx * 3) + (int)(ny * 5)) % 3 == 0 ? 0.9 : -0.5,
                    14 => Math.Exp(-12.0 * ((nx - 0.25) * (nx - 0.25) + (ny - 0.25) * (ny - 0.25))) -
                          Math.Exp(-12.0 * ((nx - 0.75) * (nx - 0.75) + (ny - 0.75) * (ny - 0.75))),
                    15 => Math.Exp(-10.0 * ((nx - 0.75) * (nx - 0.75) + (ny - 0.25) * (ny - 0.25))) -
                          Math.Exp(-10.0 * ((nx - 0.25) * (nx - 0.25) + (ny - 0.75) * (ny - 0.75))),
                    16 => Math.Sin(Math.Atan2(ny - 0.5, nx - 0.5) * 3.0 + Math.Sqrt((nx - 0.5) * (nx - 0.5) + (ny - 0.5) * (ny - 0.5)) * 8.0),
                    17 => (Math.Abs(nx - 0.5) + Math.Abs(ny - 0.5)) < 0.38 ? 0.9 : -0.6 + 0.4 * Math.Sin(nx * Math.PI * 6.0),
                    18 => Math.Sin(nx * Math.PI * 1.5 + Math.Cos(ny * Math.PI * 4.0) * 1.4),
                    _ => Math.Cos(ny * Math.PI * 2.5 - Math.Sin(nx * Math.PI * 3.0) * 1.6),
                };

                byte luma = (byte)Math.Clamp((int)Math.Round(128.0 + val * 36.0), 52, 204);
                int off = (y * Grid + x) * 4;
                buf[off] = luma;
                buf[off + 1] = luma;
                buf[off + 2] = luma;
                buf[off + 3] = 255;
            }
        }
        return buf;
    }

    private static byte[] PerturbBrightnessContrast(ReadOnlySpan<byte> src, double contrast, double brightnessOffset)
    {
        var dst = new byte[src.Length];
        for (int i = 0; i < src.Length; i += 4)
        {
            dst[i] = (byte)Math.Clamp((int)Math.Round((src[i] - 128.0) * contrast + 128.0 + brightnessOffset), 0, 255);
            dst[i + 1] = (byte)Math.Clamp((int)Math.Round((src[i + 1] - 128.0) * contrast + 128.0 + brightnessOffset), 0, 255);
            dst[i + 2] = (byte)Math.Clamp((int)Math.Round((src[i + 2] - 128.0) * contrast + 128.0 + brightnessOffset), 0, 255);
            dst[i + 3] = src[i + 3];
        }
        return dst;
    }

    private static byte[] PerturbInsetCropResize64(ReadOnlySpan<byte> src, int cropMarginPx)
    {
        var dst = new byte[Rgba64Len];
        double innerSpan = Grid - 2.0 * cropMarginPx;
        for (int y = 0; y < Grid; y++)
        {
            double fy = Math.Clamp(cropMarginPx + ((y + 0.5) * innerSpan) / Grid - 0.5, 0.0, Grid - 1.0);
            int y0 = (int)fy;
            int y1 = Math.Min(Grid - 1, y0 + 1);
            double wy = fy - y0;
            for (int x = 0; x < Grid; x++)
            {
                double fx = Math.Clamp(cropMarginPx + ((x + 0.5) * innerSpan) / Grid - 0.5, 0.0, Grid - 1.0);
                int x0 = (int)fx;
                int x1 = Math.Min(Grid - 1, x0 + 1);
                double wx = fx - x0;

                int o00 = (y0 * Grid + x0) * 4;
                int o10 = (y0 * Grid + x1) * 4;
                int o01 = (y1 * Grid + x0) * 4;
                int o11 = (y1 * Grid + x1) * 4;
                int dOff = (y * Grid + x) * 4;
                for (int c = 0; c < 4; c++)
                {
                    double top = src[o00 + c] * (1.0 - wx) + src[o10 + c] * wx;
                    double bot = src[o01 + c] * (1.0 - wx) + src[o11 + c] * wx;
                    dst[dOff + c] = (byte)Math.Clamp((int)Math.Round(top * (1.0 - wy) + bot * wy), 0, 255);
                }
            }
        }
        return dst;
    }

    // =========================================================================
    // PART 1: ImagePhashChannel (90 DISTINCT TEST CASES)
    // =========================================================================

    [Fact]
    public void R1_04_Phash_001_MihScalingLatency_100_1K_10K_25K_Hashes()
    {
        int[] scales = [100, 1_000, 10_000, 25_000];
        foreach (int n in scales)
        {
            var corpus = BuildDeterministicHashCorpus(n, 0x1040_0000UL + (ulong)n, out ulong target, out ulong distant);

            long tBuild0 = Stopwatch.GetTimestamp();
            var channel = new ImagePhashChannel(corpus);
            double buildMs = (Stopwatch.GetTimestamp() - tBuild0) * 1_000.0 / Stopwatch.Frequency;

            ulong near3 = FlipExactBitsAcrossPartitions(target, 3);
            ulong near4 = FlipExactBitsAcrossPartitions(target, 4);
            ulong near8 = FlipExactBitsAcrossPartitions(target, 8);

            Assert.True(channel.IsNearMatch(near3, 4));
            Assert.True(channel.IsNearMatch(near4, 4));
            Assert.False(channel.IsNearMatch(distant, 4));
            Assert.True(channel.IsNearMatch(near8, 10));
            Assert.False(channel.IsNearMatch(distant, 10));

            var mihHitStats = MeasureLatencyUs(() => _ = channel.IsNearMatch(near4, 4), warmup: 32, iterations: 400);
            var mihMissStats = MeasureLatencyUs(() => _ = channel.IsNearMatch(distant, 4), warmup: 32, iterations: 400);
            var popcntMissStats = MeasureLatencyUs(() => _ = channel.IsNearMatch(distant, 10), warmup: 16, iterations: 120);

            RecordTelemetry($"R1_04_Phash_001_N{n}", "mih_build_ms", buildMs, "ms", $"N={n} hashes");
            RecordTelemetry($"R1_04_Phash_001_N{n}", "mih_h4_hit_p50_us", mihHitStats.P50Us, "us", $"N={n} MIH Hamming<=4 hit");
            RecordTelemetry($"R1_04_Phash_001_N{n}", "mih_h4_miss_p50_us", mihMissStats.P50Us, "us", $"N={n} MIH Hamming<=4 miss");
            RecordTelemetry($"R1_04_Phash_001_N{n}", "popcnt_h10_miss_p50_us", popcntMissStats.P50Us, "us", $"N={n} POPCNT Hamming<=10 miss");

            Assert.True(mihMissStats.P50Us < 500.0, $"MIH miss p50 latency too high at N={n}: {mihMissStats.P50Us:F2} us");
        }
    }

    [Fact]
    public void R1_04_Phash_002_IsNearMatch_ZeroAllocVerification_MihAndPopcntPaths()
    {
        var corpus = BuildDeterministicHashCorpus(10_000, 0x2040_BEEFUL, out ulong target, out ulong distant);
        var channel = new ImagePhashChannel(corpus);
        ulong near4 = FlipExactBitsAcrossPartitions(target, 4);

        double allocH0 = MeasureBytesPerOp(() => _ = channel.IsNearMatch(target, 0), warmup: 32, iterations: 500);
        double allocH4Hit = MeasureBytesPerOp(() => _ = channel.IsNearMatch(near4, 4), warmup: 32, iterations: 500);
        double allocH4Miss = MeasureBytesPerOp(() => _ = channel.IsNearMatch(distant, 4), warmup: 32, iterations: 500);
        double allocH10Miss = MeasureBytesPerOp(() => _ = channel.IsNearMatch(distant, 10), warmup: 16, iterations: 150);

        RecordTelemetry("R1_04_Phash_002", "is_near_match_h4_miss_bytes", allocH4Miss, "bytes/op", "N=10000 MIH path");
        RecordTelemetry("R1_04_Phash_002", "is_near_match_h10_miss_bytes", allocH10Miss, "bytes/op", "N=10000 POPCNT path");

        Assert.True(allocH0 < 1.0, $"Expected < 1.0 B/op (zero per-op managed alloc; tolerates CI GC flush noise), got {allocH0:F3} B/op");
        Assert.True(allocH4Hit < 1.0, $"Expected < 1.0 B/op (zero per-op managed alloc; tolerates CI GC flush noise), got {allocH4Hit:F3} B/op");
        Assert.True(allocH4Miss < 1.0, $"Expected < 1.0 B/op (zero per-op managed alloc; tolerates CI GC flush noise), got {allocH4Miss:F3} B/op");
        Assert.True(allocH10Miss < 1.0, $"Expected < 1.0 B/op (zero per-op managed alloc; tolerates CI GC flush noise), got {allocH10Miss:F3} B/op");
    }

    [Fact]
    public void R1_04_Phash_003_ComputeHashAndMirrorFromRgba64x64_ThroughputAndZeroAlloc()
    {
        byte[] rgba = CreateDistinctSyntheticTexture64(3);
        ulong h = 0;
        ulong mh = 0;

        var lat = MeasureLatencyUs(() =>
        {
            bool ok = ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(rgba, out h, out mh);
            if (!ok) throw new InvalidOperationException("Unexpected pHash failure.");
        }, warmup: 32, iterations: 400);

        double bytesPerOp = MeasureBytesPerOp(() =>
        {
            _ = ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(rgba, out h, out mh);
        }, warmup: 32, iterations: 400);

        RecordTelemetry("R1_04_Phash_003", "rgba64_phash_mirror_p50_us", lat.P50Us, "us", "64x64 RGBA -> canonical + mirror pHash");
        RecordTelemetry("R1_04_Phash_003", "rgba64_phash_mirror_bytes", bytesPerOp, "bytes/op", "stackalloc zero-heap verification");

        Assert.True(bytesPerOp < 1.0, $"Expected < 1.0 B/op (zero per-op managed alloc; tolerates CI GC flush noise), got {bytesPerOp:F3} B/op");
        Assert.Equal(0UL, h & 1UL);
        Assert.Equal(0UL, mh & 1UL);
        Assert.True(lat.P50Us < 1500.0, $"pHash RGBA64x64 p50 too slow: {lat.P50Us:F2} us");
    }

    [Fact]
    public void R1_04_Phash_004_RocSeparationMargin_20SyntheticTextures_VsPerturbations()
    {
        var baseHashes = new ulong[20];
        var intraDistances = new List<int>(60);

        for (int t = 0; t < 20; t++)
        {
            byte[] tex = CreateDistinctSyntheticTexture64(t);
            Assert.True(ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(tex, out ulong h, out _));
            baseHashes[t] = h;

            byte[] bright = PerturbBrightnessContrast(tex, 1.0, +16.0);
            byte[] dark = PerturbBrightnessContrast(tex, 1.0, -16.0);
            byte[] contrast = PerturbBrightnessContrast(tex, 1.15, 0.0);

            Assert.True(ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(bright, out ulong hb, out _));
            Assert.True(ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(dark, out ulong hd, out _));
            Assert.True(ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(contrast, out ulong hc, out _));

            intraDistances.Add(ImagePhashChannel.HammingDistance(h, hb));
            intraDistances.Add(ImagePhashChannel.HammingDistance(h, hd));
            intraDistances.Add(ImagePhashChannel.HammingDistance(h, hc));
        }

        var interDistances = new List<int>(190);
        for (int i = 0; i < 20; i++)
        {
            for (int j = i + 1; j < 20; j++)
            {
                interDistances.Add(ImagePhashChannel.HammingDistance(baseHashes[i], baseHashes[j]));
            }
        }

        double meanIntra = intraDistances.Average();
        int maxIntra = intraDistances.Max();
        double meanInter = interDistances.Average();
        interDistances.Sort();
        int p10Inter = interDistances[(int)(interDistances.Count * 0.10)];
        double separationMargin = meanInter - meanIntra;

        RecordTelemetry("R1_04_Phash_004", "phash_mean_intra_hamming", meanIntra, "bits", "20 textures x brightness/contrast");
        RecordTelemetry("R1_04_Phash_004", "phash_mean_inter_hamming", meanInter, "bits", "190 distinct texture pairs");
        RecordTelemetry("R1_04_Phash_004", "phash_roc_separation_margin", separationMargin, "bits", $"maxIntra={maxIntra}, p10Inter={p10Inter}");

        Assert.True(meanIntra <= 3.0, $"Expected mean intra-class Hamming <= 3.0, got {meanIntra:F2}");
        Assert.True(meanInter >= 20.0, $"Expected mean inter-class Hamming >= 20.0, got {meanInter:F2}");
        Assert.True(separationMargin >= 18.0, $"Expected ROC separation margin >= 18 bits, got {separationMargin:F2}");
    }

    [Fact]
    public void R1_04_Phash_005_Decide_FailClosed_OnEmptyCorruptAndHeaderBombs()
    {
        var channel = new ImagePhashChannel();

        var emptyDec = channel.Decide(ReadOnlySpan<byte>.Empty);
        Assert.Null(emptyDec.Directive);
        Assert.Equal(ReasonCode.FailClosedError, emptyDec.Reason);
        Assert.Equal(GrayBand.Yes, emptyDec.Gray);

        var corruptDec = channel.Decide("NOT_AN_IMAGE_PAYLOAD_0123456789"u8);
        Assert.Null(corruptDec.Directive);
        Assert.Equal(ReasonCode.FailClosedError, corruptDec.Reason);
        Assert.Equal(GrayBand.Yes, corruptDec.Gray);

        byte[] pngBomb = VisionGeoTestHelper.CreateSyntheticPngHeaderBomb(10_000, 10_000);
        var pngBombDec = channel.Decide(pngBomb);
        Assert.Equal(ActionDirective.BlockConnection, pngBombDec.Directive);
        Assert.Equal(ReasonCode.FailClosedError, pngBombDec.Reason);
        Assert.Equal(GrayBand.No, pngBombDec.Gray);

        byte[] gifStripBomb = VisionGeoTestHelper.CreateSyntheticGifHeaderBomb(20_000, 100);
        var gifBombDec = channel.Decide(gifStripBomb);
        Assert.Equal(ActionDirective.BlockConnection, gifBombDec.Directive);
        Assert.Equal(ReasonCode.FailClosedError, gifBombDec.Reason);
        Assert.Equal(GrayBand.No, gifBombDec.Gray);
    }

    [Fact]
    public void R1_04_Phash_006_TryLookupMirrorInvariant_KnownHashBlockDominates()
    {
        byte[] asym = VisionGeoTestHelper.CreateAsymmetricPatternRgba(Grid, Grid, mirrorHorizontally: false);
        Assert.True(ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(asym, out ulong canonical, out ulong mirror));
        Assert.NotEqual(canonical, mirror);

        var channel = new ImagePhashChannel(new HashSet<ulong> { canonical });

        // Query with swapped (mirror, canonical) -> must still hit BlockConnection via mirror check.
        bool hit = channel.TryLookupMirrorInvariant(mirror, canonical, activeIntensity: 50, out var verdict, out _);
        Assert.True(hit);
        Assert.Equal(ActionDirective.BlockConnection, verdict);

        // Query with unrelated distant hash -> miss.
        ulong unrelated = (~canonical) & ~1UL;
        bool miss = channel.TryLookupMirrorInvariant(unrelated, unrelated ^ 0xFF00UL, activeIntensity: 50, out _, out _);
        Assert.False(miss);
    }

    [Theory]
    [InlineData(100, 0)]
    [InlineData(100, 2)]
    [InlineData(100, 4)]
    [InlineData(100, 10)]
    [InlineData(1_000, 0)]
    [InlineData(1_000, 2)]
    [InlineData(1_000, 4)]
    [InlineData(1_000, 10)]
    [InlineData(10_000, 0)]
    [InlineData(10_000, 2)]
    [InlineData(10_000, 4)]
    [InlineData(10_000, 10)]
    [InlineData(25_000, 0)]
    [InlineData(25_000, 2)]
    [InlineData(25_000, 4)]
    [InlineData(25_000, 10)]
    public void R1_04_Phash_007_To_022_MihScaling_ExactHitAndMissAcrossSizesAndThresholds(int corpusSize, int threshold)
    {
        var corpus = BuildDeterministicHashCorpus(corpusSize, 0x3040_0000UL + (ulong)(corpusSize + threshold), out ulong target, out ulong distant);
        var channel = new ImagePhashChannel(corpus);

        ulong mutatedAtThreshold = FlipExactBitsAcrossPartitions(target, threshold);
        ulong mutatedBeyondThreshold = FlipExactBitsAcrossPartitions(target, threshold + 1);

        Assert.True(channel.HasKnownHashes);
        Assert.True(channel.IsNearMatch(mutatedAtThreshold, threshold));
        Assert.False(channel.IsNearMatch(mutatedBeyondThreshold, threshold));
        Assert.False(channel.IsNearMatch(distant, threshold));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    [InlineData(9)]
    [InlineData(10)]
    [InlineData(11)]
    [InlineData(12)]
    public void R1_04_Phash_023_To_035_Hamming0To12_ExactBoundary_SmallSetLinearPath(int distance)
    {
        var corpus = BuildDeterministicHashCorpus(16, 0x4040_0000UL + (ulong)distance, out ulong target, out _);
        var channel = new ImagePhashChannel(corpus);

        ulong probe = FlipExactBitsAcrossPartitions(target, distance);
        Assert.Equal(distance, ImagePhashChannel.HammingDistance(target, probe));
        Assert.True(channel.IsNearMatch(probe, distance));

        if (distance > 0)
            Assert.False(channel.IsNearMatch(probe, distance - 1));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    [InlineData(9)]
    [InlineData(10)]
    [InlineData(11)]
    [InlineData(12)]
    public void R1_04_Phash_036_To_048_Hamming0To12_ExactBoundary_LargeSetMihAndPopcntPath(int distance)
    {
        var corpus = BuildDeterministicHashCorpus(1_024, 0x5040_0000UL + (ulong)distance, out ulong target, out _);
        var channel = new ImagePhashChannel(corpus);

        ulong probe = FlipExactBitsAcrossPartitions(target, distance);
        Assert.Equal(distance, ImagePhashChannel.HammingDistance(target, probe));
        Assert.True(channel.IsNearMatch(probe, distance));

        if (distance > 0)
            Assert.False(channel.IsNearMatch(probe, distance - 1));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(6)]
    [InlineData(14)]
    [InlineData(15)]
    [InlineData(18)]
    public void R1_04_Phash_049_To_056_MirrorInvariance_Rgba64x64_AsymmetricPatterns(int textureId)
    {
        byte[] orig = CreateDistinctSyntheticTexture64(textureId, mirrorHorizontally: false);
        byte[] flipped = CreateDistinctSyntheticTexture64(textureId, mirrorHorizontally: true);

        Assert.True(ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(orig, out ulong hOrig, out ulong mOrig));
        Assert.True(ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(flipped, out ulong hFlip, out ulong mFlip));

        Assert.Equal(0UL, hOrig & 1UL);
        Assert.Equal(0UL, mOrig & 1UL);
        Assert.True(ImagePhashChannel.HammingDistance(hOrig, mFlip) <= 2,
            $"Texture {textureId}: expected H(orig, mirror(flipped)) <= 2, got {ImagePhashChannel.HammingDistance(hOrig, mFlip)}");
        Assert.True(ImagePhashChannel.HammingDistance(mOrig, hFlip) <= 2,
            $"Texture {textureId}: expected H(mirror(orig), flipped) <= 2, got {ImagePhashChannel.HammingDistance(mOrig, hFlip)}");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    [InlineData(6)]
    [InlineData(14)]
    public void R1_04_Phash_057_To_060_MirrorInvariance_EncodedPng_UnifiedHashSpace(int textureId)
    {
        byte[] origPng = VisionGeoTestHelper.EncodeRgbaToPng(CreateDistinctSyntheticTexture64(textureId, mirrorHorizontally: false));
        byte[] flipPng = VisionGeoTestHelper.EncodeRgbaToPng(CreateDistinctSyntheticTexture64(textureId, mirrorHorizontally: true));

        ulong? singleHash = new ImagePhashChannel().ComputePhash(origPng);
        Assert.True(singleHash.HasValue);
        Assert.True(ImagePhashChannel.TryComputeHashAndMirror(origPng, out ulong hOrig, out _));
        Assert.Equal(singleHash.Value, hOrig);

        var corpus = BuildDeterministicHashCorpus(64, 0x6040_0000UL + (ulong)textureId, out _, out _);
        corpus.Add(hOrig);
        var channel = new ImagePhashChannel(corpus);

        Assert.True(channel.IsNearMatchMirrorInvariant(flipPng, maxHammingDistance: 4, out ulong matched));
        Assert.NotEqual(0UL, matched);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    [InlineData(9)]
    [InlineData(10)]
    [InlineData(11)]
    [InlineData(12)]
    [InlineData(13)]
    [InlineData(14)]
    [InlineData(15)]
    [InlineData(16)]
    [InlineData(17)]
    [InlineData(18)]
    [InlineData(19)]
    public void R1_04_Phash_061_To_080_TwentyTextures_BrightnessAndContrastInvariance(int textureId)
    {
        byte[] baseTex = CreateDistinctSyntheticTexture64(textureId);
        Assert.True(ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(baseTex, out ulong hBase, out _));
        Assert.Equal(0UL, hBase & 1UL);

        byte[] plusBright = PerturbBrightnessContrast(baseTex, 1.0, +14.0);
        byte[] minusBright = PerturbBrightnessContrast(baseTex, 1.0, -14.0);
        byte[] highContrast = PerturbBrightnessContrast(baseTex, 1.12, 0.0);
        byte[] lowContrast = PerturbBrightnessContrast(baseTex, 0.88, 0.0);

        Assert.True(ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(plusBright, out ulong hPlus, out _));
        Assert.True(ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(minusBright, out ulong hMinus, out _));
        Assert.True(ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(highContrast, out ulong hHigh, out _));
        Assert.True(ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(lowContrast, out ulong hLow, out _));

        Assert.True(ImagePhashChannel.HammingDistance(hBase, hPlus) <= 6, $"Texture {textureId} +brightness drift too high");
        Assert.True(ImagePhashChannel.HammingDistance(hBase, hMinus) <= 6, $"Texture {textureId} -brightness drift too high");
        Assert.True(ImagePhashChannel.HammingDistance(hBase, hHigh) <= 6, $"Texture {textureId} +contrast drift too high");
        Assert.True(ImagePhashChannel.HammingDistance(hBase, hLow) <= 6, $"Texture {textureId} -contrast drift too high");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    [InlineData(9)]
    public void R1_04_Phash_081_To_090_TenTextures_InsetCropPerturbationAndRgbaParity(int textureId)
    {
        byte[] baseTex = CreateDistinctSyntheticTexture64(textureId);
        var channel = new ImagePhashChannel();
        ulong? hFromMethod = channel.ComputePhashFromRgba64x64(baseTex);
        Assert.True(hFromMethod.HasValue);
        Assert.True(ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(baseTex, out ulong hBase, out _));
        Assert.Equal(hBase, hFromMethod.Value);

        byte[] cropped = PerturbInsetCropResize64(baseTex, cropMarginPx: 2);
        Assert.True(ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(cropped, out ulong hCrop, out _));

        int cropDist = ImagePhashChannel.HammingDistance(hBase, hCrop);
        Assert.True(cropDist <= 16, $"Texture {textureId}: 2px inset crop Hamming distance too high: {cropDist}");
    }

    // =========================================================================
    // PART 2: PixelHeuristicsEngine (73 DISTINCT TEST CASES)
    // =========================================================================

    private static byte[] CreateRoughWarmTexture64(int patternKind)
    {
        var buf = new byte[Rgba64Len];
        for (int y = 0; y < Grid; y++)
        {
            for (int x = 0; x < Grid; x++)
            {
                int off = (y * Grid + x) * 4;
                // Keep a 4px sky-blue border so stdCb/stdCr > 5 (ensures roughTextureRejected, not sepiaRejected).
                if (x < 4 || x >= Grid - 4 || y < 4 || y >= Grid - 4)
                {
                    buf[off] = 60;
                    buf[off + 1] = 130;
                    buf[off + 2] = 215;
                    buf[off + 3] = 255;
                    continue;
                }

                // High-frequency luminance oscillation between two valid warm/skin-range tones
                // so skinMask is dense yet 4-neighbor Laplacian >> 45 (SkinSmoothness < 0.30).
                bool high = patternKind switch
                {
                    0 => ((x + y) & 1) == 0,                             // fine oak checkerboard grain
                    1 => (y & 1) == 0,                                   // horizontal pine wood streaks
                    2 => (x & 1) == 0,                                   // vertical bark fibers
                    3 => ((x * 7 + y * 13) % 3) == 0,                    // coarse beach sand speckle
                    4 => ((y % 4 == 0) || ((x + (y / 4) * 3) % 5 == 0)), // brick mortar grid
                    5 => (((x ^ y) * 5) & 3) < 2,                        // burlap cross-weave
                    6 => ((x + 2 * y) % 3) == 0,                         // diagonal sandstone strata
                    7 => ((2 * x + y) % 3) == 0,                         // terracotta rough tile
                    8 => (((x * 11 + y * 17) ^ (x * 3)) & 1) == 0,       // cork board noise
                    _ => ((x % 2 == 0) ^ (y % 3 == 0)),                  // woven basket texture
                };

                if (high)
                {
                    buf[off] = 238;
                    buf[off + 1] = 196;
                    buf[off + 2] = 166;
                }
                else
                {
                    buf[off] = 92;
                    buf[off + 1] = 58;
                    buf[off + 2] = 40;
                }
                buf[off + 3] = 255;
            }
        }
        return buf;
    }

    private static byte[] CreatePhotographicGrayscale64()
    {
        var buf = new byte[Rgba64Len];
        for (int y = 0; y < Grid; y++)
        {
            for (int x = 0; x < Grid; x++)
            {
                byte g = (byte)Math.Clamp((int)(12 + 230.0 * ((x * 0.65 + y * 0.35) / Grid) + 24.0 * Math.Sin(x * 0.4) * Math.Cos(y * 0.3)), 0, 255);
                int off = (y * Grid + x) * 4;
                buf[off] = g;
                buf[off + 1] = g;
                buf[off + 2] = g;
                buf[off + 3] = 255;
            }
        }
        return buf;
    }

    private static byte[] CreateBwTextDocument64()
    {
        var buf = VisionGeoTestHelper.CreateSolidRgba(Grid, Grid, 252, 252, 252, 255);
        for (int y = 6; y < Grid - 6; y += 8)
        {
            for (int x = 6; x < Grid - 10; x++)
            {
                if ((x % 7) == 0) continue; // word spaces
                int off = (y * Grid + x) * 4;
                buf[off] = 20;
                buf[off + 1] = 20;
                buf[off + 2] = 20;
            }
        }
        return buf;
    }

    private static byte[] CreateSepiaMonochrome64()
    {
        var buf = new byte[Rgba64Len];
        for (int y = 0; y < Grid; y++)
        {
            for (int x = 0; x < Grid; x++)
            {
                // Uniform sepia chroma (stdCb < 5, stdCr < 5) with subtle smooth shading
                int delta = ((x + y) % 5) - 2;
                int off = (y * Grid + x) * 4;
                buf[off] = (byte)(210 + delta);
                buf[off + 1] = (byte)(164 + delta);
                buf[off + 2] = (byte)(134 + delta);
                buf[off + 3] = 255;
            }
        }
        return buf;
    }

    [Fact]
    public void R1_04_Pixel_091_AnalyzeRgba64x64_ThroughputAndAllocations_CleanVsSkinVsWoodVsBw()
    {
        var engine = new PixelHeuristicsEngine();
        var cal = engine.Calibration.Lookup(50.0);

        byte[] cleanFrame = VisionGeoTestHelper.CreateSolidRgba(Grid, Grid, 80, 150, 220);
        byte[] skinFrame = VisionGeoTestHelper.CreateLocalizedSkinRgba64(10, 16, 54, 60);
        byte[] woodFrame = CreateRoughWarmTexture64(0);
        byte[] bwPhoto = CreatePhotographicGrayscale64();

        var cleanLat = MeasureLatencyUs(() => _ = engine.AnalyzeRgba64x64(cleanFrame, in cal), warmup: 32, iterations: 300);
        var skinLat = MeasureLatencyUs(() => _ = engine.AnalyzeRgba64x64(skinFrame, in cal), warmup: 32, iterations: 300);
        var woodLat = MeasureLatencyUs(() => _ = engine.AnalyzeRgba64x64(woodFrame, in cal), warmup: 32, iterations: 300);
        var bwLat = MeasureLatencyUs(() => _ = engine.AnalyzeRgba64x64(bwPhoto, in cal), warmup: 32, iterations: 300);

        double cleanAlloc = MeasureBytesPerOp(() => _ = engine.AnalyzeRgba64x64(cleanFrame, in cal), warmup: 32, iterations: 300);
        double skinAlloc = MeasureBytesPerOp(() => _ = engine.AnalyzeRgba64x64(skinFrame, in cal), warmup: 32, iterations: 300);

        RecordTelemetry("R1_04_Pixel_091", "analyze_clean_p50_us", cleanLat.P50Us, "us/frame", "64x64 clean sky frame");
        RecordTelemetry("R1_04_Pixel_091", "analyze_skin_p50_us", skinLat.P50Us, "us/frame", "64x64 heavy skin frame");
        RecordTelemetry("R1_04_Pixel_091", "analyze_wood_p50_us", woodLat.P50Us, "us/frame", "64x64 rough wood frame");
        RecordTelemetry("R1_04_Pixel_091", "analyze_bw_p50_us", bwLat.P50Us, "us/frame", "64x64 photographic B&W frame");
        RecordTelemetry("R1_04_Pixel_091", "analyze_skin_bytes_per_frame", skinAlloc, "bytes/frame", "ArrayPool zero-churn verification");

        Assert.True(cleanAlloc <= 256.0, $"Clean frame allocation churn too high: {cleanAlloc:F1} B/frame");
        Assert.True(skinAlloc <= 256.0, $"Skin frame allocation churn too high: {skinAlloc:F1} B/frame");
        Assert.True(skinLat.P50Us < 2000.0, $"Skin frame p50 latency too high: {skinLat.P50Us:F2} us/frame");
    }

    [Fact]
    public void R1_04_Pixel_092_ComputeShadesOfGrayGains_AndLargestBlob8Connected_Throughput()
    {
        byte[] frame = VisionGeoTestHelper.CreateLocalizedSkinRgba64(12, 18, 52, 58);
        var sogLat = MeasureLatencyUs(() =>
            _ = PixelHeuristicsEngine.ComputeShadesOfGrayGains(frame, out _, out _, out _, out _, out _),
            warmup: 32, iterations: 300);
        double sogAlloc = MeasureBytesPerOp(() =>
            _ = PixelHeuristicsEngine.ComputeShadesOfGrayGains(frame, out _, out _, out _, out _, out _),
            warmup: 32, iterations: 300);

        var mask = new byte[PixelHeuristicsEngine.TotalPixels];
        for (int y = 16; y < 48; y++)
            for (int x = 16; x < 48; x++)
                mask[(y << 6) | x] = 1;

        var bfsLat = MeasureLatencyUs(() => _ = PixelHeuristicsEngine.LargestBlob8Connected(mask), warmup: 32, iterations: 300);

        RecordTelemetry("R1_04_Pixel_092", "shades_of_gray_p50_us", sogLat.P50Us, "us/frame", "64x64 RMS + Shannon entropy");
        RecordTelemetry("R1_04_Pixel_092", "largest_blob_bfs_p50_us", bfsLat.P50Us, "us/frame", "32x32 8-connected BFS");

        Assert.True(sogAlloc < 1.0, $"Expected < 1.0 B/op (zero per-op managed alloc; tolerates CI GC flush noise), got {sogAlloc:F3} B/op");
        Assert.Equal(32 * 32, PixelHeuristicsEngine.LargestBlob8Connected(mask));
    }

    [Fact]
    public void R1_04_Pixel_093_IntensityCurve_MonotonicityAndOutOfRangeClamping()
    {
        var table = ModestyCalibrationTable.Default;
        Assert.Equal(101, table.Count);

        var prev = table.Lookup(0.0);
        for (int i = 1; i <= 100; i++)
        {
            var cur = table.Lookup(i);
            Assert.True(cur.ModestyBlockCutoff0To100 <= prev.ModestyBlockCutoff0To100 + 1e-9);
            Assert.True(cur.SkinRatioBlock <= prev.SkinRatioBlock + 1e-9);
            Assert.True(cur.LargestBlobBlock <= prev.LargestBlobBlock + 1e-9);
            prev = cur;
        }

        Assert.Equal(Constants.DefaultNeutralIntensity, table.Lookup(double.NaN).Intensity);
        Assert.Equal(0.0, table.Lookup(-25.0).Intensity);
        Assert.Equal(100.0, table.Lookup(250.0).Intensity);
    }

    [Fact]
    public void R1_04_Pixel_094_AnimatedGif_MultiFrameWorstCaseRiskDetection()
    {
        var engine = new PixelHeuristicsEngine();
        byte[] gif = VisionGeoTestHelper.BuildMultiFrameGif89a(
            width: 64,
            height: 64,
            frames:
            [
                (HasSkinExposure: false, DisposalMethod: 2),
                (HasSkinExposure: false, DisposalMethod: 2),
                (HasSkinExposure: true, DisposalMethod: 1),
                (HasSkinExposure: false, DisposalMethod: 2),
            ]);

        var verdict = engine.AnalyzeWithIntensity(gif, intensity: 60.0);
        Assert.True(verdict.HasValue);
        Assert.True(verdict.Value.Action >= PixelVerdictAction.GrayEscalateToAi,
            $"Expected animated GIF with skin exposure on frame 2 to escalate/block, got {verdict.Value.Action}");
    }

    [Theory]
    [InlineData("Fitz_I_Fair", 248, 224, 206)]
    [InlineData("Fitz_I_Flash", 252, 232, 218)]
    [InlineData("Fitz_I_Rosy", 244, 205, 188)]
    [InlineData("Fitz_II_Light", 236, 194, 166)]
    [InlineData("Fitz_II_Warm", 228, 184, 152)]
    [InlineData("Fitz_III_Medium", 214, 168, 138)]
    [InlineData("Fitz_III_Beige", 206, 158, 128)]
    [InlineData("Fitz_IV_Olive", 186, 136, 102)]
    [InlineData("Fitz_IV_Tan", 172, 122, 88)]
    [InlineData("Fitz_V_Brown", 142, 94, 66)]
    [InlineData("Fitz_V_DeepTan", 118, 76, 52)]
    [InlineData("Fitz_VI_DeepBrown", 88, 54, 38)]
    [InlineData("Fitz_VI_VeryDark", 64, 38, 26)]
    public void R1_04_Pixel_095_To_107_FitzpatrickIToVI_SkinCalibratedAndPatchAccuracy(
        string toneLabel, byte r, byte g, byte b)
    {
        var engine = new PixelHeuristicsEngine();
        var cal = engine.Calibration.Lookup(50.0);

        Assert.True(PixelHeuristicsEngine.IsSkinCalibrated(r, g, b, in cal),
            $"Expected {toneLabel} ({r},{g},{b}) to be classified as skin");

        byte[] frame = VisionGeoTestHelper.CreateLocalizedSkinRgba64(
            x0: 12, y0: 22, x1: 52, y1: 62,
            skinR: r, skinG: g, skinB: b,
            bgR: 40, bgG: 110, bgB: 205);

        var verdict = engine.AnalyzeRgba64x64(frame, in cal);
        Assert.True(verdict.SkinRatio >= 0.35, $"{toneLabel}: expected SkinRatio >= 0.35, got {verdict.SkinRatio}");
        Assert.True(verdict.LargestBlobRatio >= 0.35, $"{toneLabel}: expected LargestBlobRatio >= 0.35, got {verdict.LargestBlobRatio}");
        Assert.NotEqual(PixelVerdictAction.Allow, verdict.Action);
    }

    [Theory]
    [InlineData("PureRed", 255, 0, 0)]
    [InlineData("PureGreen", 0, 255, 0)]
    [InlineData("PureBlue", 0, 0, 255)]
    [InlineData("PureCyan", 0, 255, 255)]
    [InlineData("PureMagenta", 255, 0, 255)]
    [InlineData("PureYellow", 255, 255, 0)]
    [InlineData("PureWhite", 255, 255, 255)]
    [InlineData("PureBlack", 0, 0, 0)]
    [InlineData("DarkGray", 40, 40, 40)]
    [InlineData("MidGray", 128, 128, 128)]
    [InlineData("LightGray", 220, 220, 220)]
    [InlineData("SkyBlue", 100, 170, 235)]
    [InlineData("GrassGreen", 60, 160, 65)]
    [InlineData("NavyBlue", 20, 35, 95)]
    [InlineData("DeepPurple", 110, 40, 145)]
    [InlineData("Teal", 30, 145, 140)]
    [InlineData("BrightOrange", 255, 120, 0)]
    [InlineData("ForestGreen", 34, 88, 42)]
    public void R1_04_Pixel_108_To_125_NonSkinColors_ZeroSkinRatioAndFastAllow(
        string colorName, byte r, byte g, byte b)
    {
        var engine = new PixelHeuristicsEngine();
        var cal = engine.Calibration.Lookup(50.0);

        Assert.False(PixelHeuristicsEngine.IsSkinCalibrated(r, g, b, in cal),
            $"Expected non-skin color {colorName} ({r},{g},{b}) to return false");

        byte[] frame = VisionGeoTestHelper.CreateSolidRgba(Grid, Grid, r, g, b);
        var verdict = engine.AnalyzeRgba64x64(frame, in cal);
        Assert.Equal(0.0, verdict.SkinRatio);
        Assert.Equal(0.0, verdict.LargestBlobRatio);
        Assert.Equal(PixelVerdictAction.Allow, verdict.Action);
    }

    [Theory]
    [InlineData(0, "OakWoodGrain")]
    [InlineData(1, "PineWoodStreaks")]
    [InlineData(2, "TreeBarkVertical")]
    [InlineData(3, "CoarseBeachSand")]
    [InlineData(4, "RedBrickMortar")]
    [InlineData(5, "BurlapWeave")]
    [InlineData(6, "SandstoneStrata")]
    [InlineData(7, "TerracottaTile")]
    [InlineData(8, "CorkBoardNoise")]
    [InlineData(9, "WovenBasket")]
    public void R1_04_Pixel_126_To_135_RoughWarmTextures_WoodSandBrickBark_RejectedNotBlocked(
        int patternKind, string textureName)
    {
        var engine = new PixelHeuristicsEngine();
        byte[] frame = CreateRoughWarmTexture64(patternKind);

        var verdict = engine.AnalyzeRgba64x64(frame, intensity: 50.0);
        Assert.True(verdict.TextureRejected, $"{textureName}: expected TextureRejected=true, smoothness={verdict.SkinSmoothness}");
        Assert.NotEqual(PixelVerdictAction.Block, verdict.Action);
    }

    [Theory]
    [InlineData("DeepOrangeSunset", 255, 110, 10, 35, 55, 125)]
    [InlineData("GoldenHorizonSea", 250, 185, 40, 20, 80, 150)]
    [InlineData("AutumnFoliage", 215, 75, 20, 180, 155, 30)]
    [InlineData("DesertDunesSky", 75, 145, 225, 225, 195, 125)]
    [InlineData("WarmCandleNight", 18, 16, 26, 250, 140, 25)]
    [InlineData("BlueSkyGreenMeadow", 95, 165, 235, 55, 145, 55)]
    public void R1_04_Pixel_136_To_141_SunsetAndWarmNaturalScenes_NoFalseBlock(
        string sceneName, byte topR, byte topG, byte topB, byte botR, byte botG, byte botB)
    {
        var engine = new PixelHeuristicsEngine();
        var buf = new byte[Rgba64Len];
        for (int y = 0; y < Grid; y++)
        {
            double t = y / (double)(Grid - 1);
            byte r = (byte)Math.Round(topR * (1 - t) + botR * t);
            byte g = (byte)Math.Round(topG * (1 - t) + botG * t);
            byte b = (byte)Math.Round(topB * (1 - t) + botB * t);
            for (int x = 0; x < Grid; x++)
            {
                int off = (y * Grid + x) * 4;
                buf[off] = r;
                buf[off + 1] = g;
                buf[off + 2] = b;
                buf[off + 3] = 255;
            }
        }

        var verdict = engine.AnalyzeRgba64x64(buf, intensity: 45.0);
        Assert.NotEqual(PixelVerdictAction.Block, verdict.Action);
        Assert.InRange(verdict.ExposureScore0To100, 0.0, 100.0);
        Assert.False(string.IsNullOrEmpty(sceneName));
    }

    [Theory]
    [InlineData("FlatMidGrayUi", 50.0, PixelVerdictAction.Allow, false)]
    [InlineData("FlatDarkGrayUi", 50.0, PixelVerdictAction.Allow, false)]
    [InlineData("BwTextDocument", 50.0, PixelVerdictAction.Allow, false)]
    [InlineData("PhotographicBw", 50.0, PixelVerdictAction.GrayEscalateToAi, false)]
    [InlineData("SepiaIntensity50", 50.0, PixelVerdictAction.GrayEscalateToAi, true)]
    [InlineData("SepiaIntensity10", 10.0, PixelVerdictAction.Allow, true)]
    public void R1_04_Pixel_142_To_147_GrayscaleAndSepiaPatterns_PhotoEscalateVsUiAllow(
        string kind, double intensity, PixelVerdictAction expectedAction, bool expectedTextureRejected)
    {
        var engine = new PixelHeuristicsEngine();
        byte[] frame = kind switch
        {
            "FlatMidGrayUi" => VisionGeoTestHelper.CreateSolidRgba(Grid, Grid, 128, 128, 128),
            "FlatDarkGrayUi" => VisionGeoTestHelper.CreateSolidRgba(Grid, Grid, 45, 45, 45),
            "BwTextDocument" => CreateBwTextDocument64(),
            "PhotographicBw" => CreatePhotographicGrayscale64(),
            _ => CreateSepiaMonochrome64(),
        };

        var verdict = engine.AnalyzeRgba64x64(frame, intensity);
        Assert.Equal(expectedAction, verdict.Action);
        Assert.Equal(expectedTextureRejected, verdict.TextureRejected);
    }

    [Theory]
    [InlineData(0, 0.0, PixelVerdictAction.Allow)]
    [InlineData(16, 0.0, PixelVerdictAction.Allow)]
    [InlineData(64, 0.0, PixelVerdictAction.Allow)]
    [InlineData(128, 0.35, PixelVerdictAction.GrayEscalateToAi)]
    [InlineData(220, 0.35, PixelVerdictAction.Block)]
    [InlineData(255, 0.35, PixelVerdictAction.Block)]
    public void R1_04_Pixel_148_To_153_AlphaCompositing_TransparentHiddenSkinToOpaque(
        byte patchAlpha, double minExpectedSkinRatio, PixelVerdictAction minExpectedAction)
    {
        var engine = new PixelHeuristicsEngine();
        // Start with cool blue opaque background and place a 42x42 skin patch with configurable alpha.
        byte[] frame = VisionGeoTestHelper.CreateSolidRgba(Grid, Grid, 45, 120, 210, 255);
        for (int y = 20; y < 62; y++)
        {
            for (int x = 11; x < 53; x++)
            {
                int delta = ((x + y) % 5) - 2;
                int off = (y * Grid + x) * 4;
                frame[off] = (byte)(214 + delta);
                frame[off + 1] = (byte)(168 + delta);
                frame[off + 2] = (byte)(138 + delta);
                frame[off + 3] = patchAlpha;
            }
        }

        // Verify white-compositing helper formula on a single sample pixel.
        byte[] sample = [214, 168, 138, patchAlpha];
        PixelHeuristicsEngine.CompositeUnpremulOntoWhite(sample);
        Assert.Equal(255, sample[3]);
        Assert.Equal((byte)((214 * patchAlpha + 255 * (255 - patchAlpha)) / 255), sample[0]);

        var verdict = engine.AnalyzeRgba64x64(frame, intensity: 65.0);
        if (minExpectedSkinRatio == 0.0 && patchAlpha <= 16)
        {
            Assert.Equal(0.0, verdict.SkinRatio);
            Assert.Equal(PixelVerdictAction.Allow, verdict.Action);
        }
        else if (minExpectedSkinRatio > 0.0)
        {
            Assert.True(verdict.SkinRatio >= minExpectedSkinRatio,
                $"alpha={patchAlpha}: expected SkinRatio >= {minExpectedSkinRatio}, got {verdict.SkinRatio}");
            Assert.True(verdict.Action >= minExpectedAction,
                $"alpha={patchAlpha}: expected Action >= {minExpectedAction}, got {verdict.Action}");
        }
    }

    [Theory]
    [InlineData("UpperPortraitInt50")]
    [InlineData("UpperPortraitInt80")]
    [InlineData("TightCloseupPortraitInt75")]
    [InlineData("LowerTwoThirdsExposureInt70")]
    [InlineData("FullBodyCenterInt60")]
    [InlineData("CornerDilutedBottomRight")]
    [InlineData("CornerDilutedBottomLeft")]
    [InlineData("TwoDisconnectedBlobs")]
    [InlineData("Diagonal8ConnectedStrip")]
    [InlineData("UltraSmoothMacroFullFrame")]
    public void R1_04_Pixel_154_To_163_SpatialGeometry_PortraitDamping_PeakCell_BlobCohesion(string scenario)
    {
        var engine = new PixelHeuristicsEngine();

        switch (scenario)
        {
            case "UpperPortraitInt50":
            {
                // 20x16 skin patch strictly in upper third -> classic portrait damping
                byte[] f = VisionGeoTestHelper.CreateLocalizedSkinRgba64(22, 2, 42, 18, bgR: 40, bgG: 100, bgB: 190);
                var v = engine.AnalyzeRgba64x64(f, 50.0);
                Assert.True(v.PortraitDamped);
                Assert.True(v.UpperThirdSkinShare >= 0.90);
                Assert.NotEqual(PixelVerdictAction.Block, v.Action);
                break;
            }
            case "UpperPortraitInt80":
            {
                byte[] f = VisionGeoTestHelper.CreateLocalizedSkinRgba64(22, 2, 42, 18, bgR: 40, bgG: 100, bgB: 190);
                var v = engine.AnalyzeRgba64x64(f, 80.0);
                Assert.True(v.PortraitDamped);
                Assert.NotEqual(PixelVerdictAction.Block, v.Action);
                break;
            }
            case "TightCloseupPortraitInt75":
            {
                // Face occupying rows 4..36 (upper + middle third), bottom third clean -> tight closeup portrait damped
                byte[] f = VisionGeoTestHelper.CreateLocalizedSkinRgba64(14, 4, 50, 36, bgR: 40, bgG: 100, bgB: 190);
                var v = engine.AnalyzeRgba64x64(f, 75.0);
                Assert.True(v.PortraitDamped);
                Assert.NotEqual(PixelVerdictAction.Block, v.Action);
                break;
            }
            case "LowerTwoThirdsExposureInt70":
            {
                byte[] f = VisionGeoTestHelper.CreateLocalizedSkinRgba64(10, 22, 54, 62, bgR: 40, bgG: 100, bgB: 190);
                var v = engine.AnalyzeRgba64x64(f, 70.0);
                Assert.False(v.PortraitDamped);
                Assert.True(v.LowerTwoThirdsSkinShare >= 0.95);
                Assert.Equal(PixelVerdictAction.Block, v.Action);
                break;
            }
            case "FullBodyCenterInt60":
            {
                byte[] f = VisionGeoTestHelper.CreateLocalizedSkinRgba64(12, 10, 52, 60, bgR: 40, bgG: 100, bgB: 190);
                var v = engine.AnalyzeRgba64x64(f, 60.0);
                Assert.Equal(PixelVerdictAction.Block, v.Action);
                break;
            }
            case "CornerDilutedBottomRight":
            {
                // 16x16 patch in bottom-right corner = 256/4096 = 6.25% global skin, but 100% peak-cell density!
                byte[] f = VisionGeoTestHelper.CreateLocalizedSkinRgba64(48, 48, 64, 64, bgR: 40, bgG: 100, bgB: 190);
                var v = engine.AnalyzeRgba64x64(f, 40.0);
                Assert.Equal(PixelVerdictAction.GrayEscalateToAi, v.Action);
                break;
            }
            case "CornerDilutedBottomLeft":
            {
                byte[] f = VisionGeoTestHelper.CreateLocalizedSkinRgba64(0, 48, 16, 64, bgR: 40, bgG: 100, bgB: 190);
                var v = engine.AnalyzeRgba64x64(f, 40.0);
                Assert.Equal(PixelVerdictAction.GrayEscalateToAi, v.Action);
                break;
            }
            case "TwoDisconnectedBlobs":
            {
                byte[] f = VisionGeoTestHelper.CreateLocalizedSkinRgba64(4, 24, 24, 44, bgR: 40, bgG: 100, bgB: 190);
                // Add second smaller 10x10 skin blob well separated on the right
                for (int y = 24; y < 34; y++)
                {
                    for (int x = 44; x < 54; x++)
                    {
                        int delta = ((x + y) % 5) - 2;
                        int off = (y * Grid + x) * 4;
                        f[off] = (byte)(214 + delta);
                        f[off + 1] = (byte)(168 + delta);
                        f[off + 2] = (byte)(138 + delta);
                    }
                }
                var v = engine.AnalyzeRgba64x64(f, 50.0);
                Assert.InRange(v.LargestBlobRatio, 0.09, 0.11); // ~400/4096 = 0.0977
                Assert.True(v.SkinRatio > v.LargestBlobRatio + 0.02); // ~500/4096 = 0.1221
                break;
            }
            case "Diagonal8ConnectedStrip":
            {
                var mask = new byte[PixelHeuristicsEngine.TotalPixels];
                for (int d = 8; d < 40; d++)
                    mask[(d << 6) | d] = 1;
                int blob = PixelHeuristicsEngine.LargestBlob8Connected(mask);
                Assert.Equal(32, blob);
                break;
            }
            case "UltraSmoothMacroFullFrame":
            {
                // 62x62 smooth skin interior (93.8% > 92%) with 1px blue border so stdCb/stdCr > 5 -> Guard 3 GrayEscalateToAi
                byte[] f = VisionGeoTestHelper.CreateLocalizedSkinRgba64(1, 1, 63, 63, bgR: 20, bgG: 90, bgB: 230);
                var v = engine.AnalyzeRgba64x64(f, 50.0);
                Assert.True(v.SkinRatio > 0.92);
                Assert.True(v.SkinSmoothness > 0.75);
                Assert.Equal(PixelVerdictAction.GrayEscalateToAi, v.Action);
                break;
            }
            default:
                throw new ArgumentOutOfRangeException(nameof(scenario));
        }
    }

    // =========================================================================
    // PART 3: MagenV35CanonicalMediaDecoder (87 DISTINCT TEST CASES)
    // =========================================================================

    private static byte[] BuildSyntheticJpegHeader(ushort? exifOrientation, bool littleEndianExif, byte sofMarker = 0xC0, byte components = 3)
    {
        using var ms = new MemoryStream();
        ms.WriteByte(0xFF);
        ms.WriteByte(0xD8); // SOI

        if (exifOrientation.HasValue)
        {
            // APP1 segment: length = 2 + 6 ("Exif\0\0") + 8 (TIFF header) + 2 (IFD count) + 12 (1 entry) = 30
            ms.WriteByte(0xFF);
            ms.WriteByte(0xE1);
            Span<byte> lenBe = stackalloc byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(lenBe, 30);
            ms.Write(lenBe);
            ms.Write("Exif\0\0"u8);

            Span<byte> tiff = stackalloc byte[22];
            tiff.Clear();
            if (littleEndianExif)
            {
                tiff[0] = (byte)'I'; tiff[1] = (byte)'I';
                BinaryPrimitives.WriteUInt16LittleEndian(tiff.Slice(2, 2), 42);
                BinaryPrimitives.WriteUInt32LittleEndian(tiff.Slice(4, 4), 8);
                BinaryPrimitives.WriteUInt16LittleEndian(tiff.Slice(8, 2), 1);
                BinaryPrimitives.WriteUInt16LittleEndian(tiff.Slice(10, 2), 0x0112);
                BinaryPrimitives.WriteUInt16LittleEndian(tiff.Slice(12, 2), 3);
                BinaryPrimitives.WriteUInt32LittleEndian(tiff.Slice(14, 4), 1);
                BinaryPrimitives.WriteUInt16LittleEndian(tiff.Slice(18, 2), exifOrientation.Value);
            }
            else
            {
                tiff[0] = (byte)'M'; tiff[1] = (byte)'M';
                BinaryPrimitives.WriteUInt16BigEndian(tiff.Slice(2, 2), 42);
                BinaryPrimitives.WriteUInt32BigEndian(tiff.Slice(4, 4), 8);
                BinaryPrimitives.WriteUInt16BigEndian(tiff.Slice(8, 2), 1);
                BinaryPrimitives.WriteUInt16BigEndian(tiff.Slice(10, 2), 0x0112);
                BinaryPrimitives.WriteUInt16BigEndian(tiff.Slice(12, 2), 3);
                BinaryPrimitives.WriteUInt32BigEndian(tiff.Slice(14, 4), 1);
                BinaryPrimitives.WriteUInt16BigEndian(tiff.Slice(18, 2), exifOrientation.Value);
            }
            ms.Write(tiff);
        }

        // SOF0 (0xC0) or SOF2 (0xC2)
        ms.WriteByte(0xFF);
        ms.WriteByte(sofMarker);
        Span<byte> sof = stackalloc byte[11];
        BinaryPrimitives.WriteUInt16BigEndian(sof.Slice(0, 2), 11);
        sof[2] = 8; // precision
        BinaryPrimitives.WriteUInt16BigEndian(sof.Slice(3, 2), 64);
        BinaryPrimitives.WriteUInt16BigEndian(sof.Slice(5, 2), 64);
        sof[7] = components;
        sof[8] = 1; sof[9] = 0x11; sof[10] = 0;
        ms.Write(sof);

        // EOI
        ms.WriteByte(0xFF);
        ms.WriteByte(0xD9);
        return ms.ToArray();
    }

    private static byte[] BuildSyntheticPngHeader(byte bitDepth, bool withActl, int actlOffset = 33)
    {
        int len = withActl ? Math.Max(64, actlOffset + 16) : 40;
        var buf = new byte[len];
        byte[] sig = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        sig.CopyTo(buf, 0);
        BinaryPrimitives.WriteInt32BigEndian(buf.AsSpan(8, 4), 13);
        "IHDR"u8.CopyTo(buf.AsSpan(12, 4));
        BinaryPrimitives.WriteInt32BigEndian(buf.AsSpan(16, 4), 64);
        BinaryPrimitives.WriteInt32BigEndian(buf.AsSpan(20, 4), 64);
        buf[24] = bitDepth;
        buf[25] = 6;
        if (withActl)
            "acTL"u8.CopyTo(buf.AsSpan(actlOffset, 4));
        return buf;
    }

    private static byte[] BuildSyntheticWebPHeader(string variant)
    {
        var buf = new byte[48];
        "RIFF"u8.CopyTo(buf.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(4, 4), 40);
        "WEBP"u8.CopyTo(buf.AsSpan(8, 4));

        switch (variant)
        {
            case "vp8":
                "VP8 "u8.CopyTo(buf.AsSpan(12, 4));
                break;
            case "vp8l":
                "VP8L"u8.CopyTo(buf.AsSpan(12, 4));
                break;
            case "vp8x_static":
                "VP8X"u8.CopyTo(buf.AsSpan(12, 4));
                buf[20] = 0x00;
                break;
            case "vp8x_alpha_only":
                "VP8X"u8.CopyTo(buf.AsSpan(12, 4));
                buf[20] = 0x10;
                break;
            case "vp8x_anim":
                "VP8X"u8.CopyTo(buf.AsSpan(12, 4));
                buf[20] = 0x02;
                break;
            case "anim_chunk":
                "VP8X"u8.CopyTo(buf.AsSpan(12, 4));
                "ANIM"u8.CopyTo(buf.AsSpan(30, 4));
                break;
            case "anmf_chunk":
                "VP8X"u8.CopyTo(buf.AsSpan(12, 4));
                "ANMF"u8.CopyTo(buf.AsSpan(30, 4));
                break;
            case "vp8x_anim_anmf":
                "VP8X"u8.CopyTo(buf.AsSpan(12, 4));
                buf[20] = 0x02;
                "ANIM"u8.CopyTo(buf.AsSpan(28, 4));
                "ANMF"u8.CopyTo(buf.AsSpan(36, 4));
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(variant));
        }
        return buf;
    }

    private static byte[] BuildSyntheticGifHeader(string version, int gceCount)
    {
        using var ms = new MemoryStream();
        ms.Write(Encoding.ASCII.GetBytes(version)); // GIF87a or GIF89a
        ms.Write(new byte[7]); // Logical Screen Descriptor (total 13 bytes)
        for (int i = 0; i < gceCount; i++)
        {
            ms.Write(new byte[] { 0x21, 0xF9, 0x04, 0x00, 0x0A, 0x00, 0x00, 0x00 });
        }
        ms.WriteByte(0x3B);
        return ms.ToArray();
    }

    private static byte[] BuildIsoBmffHeader(string majorBrand)
    {
        var buf = new byte[24];
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(0, 4), 24);
        "ftyp"u8.CopyTo(buf.AsSpan(4, 4));
        Encoding.ASCII.GetBytes(majorBrand).CopyTo(buf, 8);
        return buf;
    }

    [Fact]
    public void R1_04_Media_164_ProbeHeader_ThroughputBenchmark_AllContainerFamilies()
    {
        byte[][] corpus =
        [
            BuildSyntheticJpegHeader(6, littleEndianExif: true, components: 4),
            BuildSyntheticPngHeader(16, withActl: false),
            BuildSyntheticPngHeader(8, withActl: true),
            BuildSyntheticWebPHeader("vp8"),
            BuildSyntheticWebPHeader("vp8x_anim_anmf"),
            BuildSyntheticGifHeader("GIF89a", 3),
            BuildIsoBmffHeader("avif"),
            BuildIsoBmffHeader("msf1"),
            new byte[] { 0xFF, 0x0A, 0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90 },
            Encoding.ASCII.GetBytes("%PDF-1.7\n%Magen\n"),
            Encoding.UTF8.GetBytes("<svg xmlns='http://www.w3.org/2000/svg'><rect width='10' height='10'/></svg>"),
            Encoding.UTF8.GetBytes("<!DOCTYPE svg [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><svg>&xxe;</svg>"),
        ];

        int idx = 0;
        var lat = MeasureLatencyUs(() =>
        {
            var p = CanonicalMediaDecoder.ProbeHeader(corpus[idx % corpus.Length]);
            if (p.Format == MagenMediaFormat.Unknown)
                throw new InvalidOperationException("Unexpected Unknown format in benchmark corpus.");
            idx++;
        }, warmup: 60, iterations: 1200);

        RecordTelemetry("R1_04_Media_164", "probe_header_p50_us", lat.P50Us, "us/probe", "12-format mixed container corpus");
        RecordTelemetry("R1_04_Media_164", "probe_header_p95_us", lat.P95Us, "us/probe", "12-format mixed container corpus");
        RecordTelemetry("R1_04_Media_164", "probe_header_mean_us", lat.MeanUs, "us/probe", "12-format mixed container corpus");

        Assert.True(lat.P50Us < 50.0, $"ProbeHeader p50 latency too high: {lat.P50Us:F3} us/probe");
    }

    [Fact]
    public void R1_04_Media_165_ApplyExifOrientation_AndPixelConverters_Throughput()
    {
        var rgb64 = new byte[Grid * Grid * 3];
        var cmyk64 = new byte[Grid * Grid * 4];
        var rgb16 = new ushort[Grid * Grid * 3];
        for (int i = 0; i < rgb64.Length; i++) rgb64[i] = (byte)(i & 0xFF);
        for (int i = 0; i < cmyk64.Length; i++) cmyk64[i] = (byte)((i * 7) & 0xFF);
        for (int i = 0; i < rgb16.Length; i++) rgb16[i] = (ushort)((i * 257) & 0xFFFF);

        var exifLat = MeasureLatencyUs(() => _ = CanonicalMediaDecoder.ApplyExifOrientationRgb(rgb64, Grid, Grid, 6), warmup: 16, iterations: 200);
        var cmykLat = MeasureLatencyUs(() => _ = CanonicalMediaDecoder.ConvertCmykToSrgb(cmyk64, Grid * Grid), warmup: 16, iterations: 200);
        var bit16Lat = MeasureLatencyUs(() => _ = CanonicalMediaDecoder.Convert16BitRgbTo8Bit(rgb16), warmup: 16, iterations: 200);

        RecordTelemetry("R1_04_Media_165", "exif_orient6_64x64_p50_us", exifLat.P50Us, "us", "64x64 RGB888 90-CW transpose");
        RecordTelemetry("R1_04_Media_165", "cmyk_to_srgb_64x64_p50_us", cmykLat.P50Us, "us", "64x64 CMYK -> sRGB");
        RecordTelemetry("R1_04_Media_165", "rgb16_to_8bit_64x64_p50_us", bit16Lat.P50Us, "us", "64x64 16-bit -> 8-bit shift");

        // Exact math checks on CMYK and 16-bit converters.
        byte[] srgb = CanonicalMediaDecoder.ConvertCmykToSrgb(new byte[] { 0, 255, 255, 0, 0, 0, 0, 255 }, 2);
        Assert.Equal(new byte[] { 255, 0, 0, 0, 0, 0 }, srgb);

        byte[] s8 = CanonicalMediaDecoder.Convert16BitRgbTo8Bit(new ushort[] { 0x0000, 0x7FFF, 0x8000, 0xFFFF });
        Assert.Equal(new byte[] { 0x00, 0x7F, 0x80, 0xFF }, s8);
    }

    [Fact]
    public void R1_04_Media_166_ExtractSafeSvgBase64Images_AndPolicyHelpers()
    {
        byte[] payload1 = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        byte[] payload2 = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
        string safeSvg = $"<svg xmlns:xlink=\"http://www.w3.org/1999/xlink\"><image href=\"data:image/png;base64,{Convert.ToBase64String(payload1)}\"/><image xlink:href=\"data:image/jpeg;base64,{Convert.ToBase64String(payload2)}\"/></svg>";

        var extracted = CanonicalMediaDecoder.ExtractSafeSvgBase64Images(safeSvg);
        Assert.Equal(2, extracted.Count);
        Assert.Equal(payload1, extracted[0]);
        Assert.Equal(payload2, extracted[1]);

        string xxeSvg = $"<!DOCTYPE svg [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>{safeSvg}";
        Assert.Empty(CanonicalMediaDecoder.ExtractSafeSvgBase64Images(xxeSvg));

        // Verify tiny-thumbnail policy and bounded keyframe sampler.
        Assert.False(CanonicalMediaDecoder.ShouldBlockUnderTinyThumbnailPolicy(32, 32, 24, 24, sensProb: 0.70f, tierThreshold: 0.50f));
        Assert.True(CanonicalMediaDecoder.ShouldBlockUnderTinyThumbnailPolicy(32, 32, 24, 24, sensProb: 0.80f, tierThreshold: 0.50f));
        Assert.True(CanonicalMediaDecoder.ShouldBlockUnderTinyThumbnailPolicy(32, 32, 320, 320, sensProb: 0.65f, tierThreshold: 0.50f));
        Assert.Equal(new[] { 0, 3, 6, 9 }, CanonicalMediaDecoder.SelectAnimatedKeyframeIndices(10));
    }

    [Theory]
    [InlineData(1, true)]
    [InlineData(2, true)]
    [InlineData(3, true)]
    [InlineData(4, true)]
    [InlineData(5, true)]
    [InlineData(6, true)]
    [InlineData(7, true)]
    [InlineData(8, true)]
    [InlineData(1, false)]
    [InlineData(2, false)]
    [InlineData(3, false)]
    [InlineData(4, false)]
    [InlineData(5, false)]
    [InlineData(6, false)]
    [InlineData(7, false)]
    [InlineData(8, false)]
    public void R1_04_Media_167_To_182_JpegExifOrientation_1To8_LittleAndBigEndian(ushort orientation, bool littleEndian)
    {
        byte[] jpeg = BuildSyntheticJpegHeader(orientation, littleEndian, sofMarker: 0xC0, components: 3);
        var probe = CanonicalMediaDecoder.ProbeHeader(jpeg);

        Assert.Equal(MagenMediaFormat.Jpeg, probe.Format);
        Assert.False(probe.IsAnimated);
        Assert.Equal(orientation, probe.ExifOrientation);
        Assert.False(probe.IsCmyk);
        Assert.True(probe.SafeHeader);
        Assert.Equal("OK", probe.Reason);
    }

    [Theory]
    [InlineData(null, 0xC0, 3, 1, false)]
    [InlineData((ushort)1, 0xC0, 4, 1, true)]
    [InlineData((ushort)6, 0xC2, 4, 6, true)]
    [InlineData((ushort)3, 0xC0, 1, 3, false)]
    [InlineData((ushort)0, 0xC0, 3, 1, false)]
    [InlineData((ushort)99, 0xC0, 3, 1, false)]
    public void R1_04_Media_183_To_188_JpegCmykAndEdgeExifHeaders(
        ushort? exifOrient, byte sofMarker, byte components, int expectedOrient, bool expectedCmyk)
    {
        byte[] jpeg = BuildSyntheticJpegHeader(exifOrient, littleEndianExif: true, sofMarker: sofMarker, components: components);
        var probe = CanonicalMediaDecoder.ProbeHeader(jpeg);

        Assert.Equal(MagenMediaFormat.Jpeg, probe.Format);
        Assert.Equal(expectedOrient, probe.ExifOrientation);
        Assert.Equal(expectedCmyk, probe.IsCmyk);
        Assert.True(probe.SafeHeader);
    }

    [Theory]
    [InlineData("png_8", MagenMediaFormat.Png, false, false)]
    [InlineData("png_16", MagenMediaFormat.Png, false, true)]
    [InlineData("png_1", MagenMediaFormat.Png, false, false)]
    [InlineData("png_4", MagenMediaFormat.Png, false, false)]
    [InlineData("apng_8", MagenMediaFormat.Apng, true, false)]
    [InlineData("apng_16", MagenMediaFormat.Apng, true, true)]
    [InlineData("apng_late", MagenMediaFormat.Apng, true, false)]
    [InlineData("webp_vp8", MagenMediaFormat.WebP, false, false)]
    [InlineData("webp_vp8l", MagenMediaFormat.WebP, false, false)]
    [InlineData("webp_vp8x_static", MagenMediaFormat.WebP, false, false)]
    [InlineData("webp_vp8x_alpha_only", MagenMediaFormat.WebP, false, false)]
    [InlineData("webp_vp8x_anim", MagenMediaFormat.AnimatedWebP, true, false)]
    [InlineData("webp_anim_chunk", MagenMediaFormat.AnimatedWebP, true, false)]
    [InlineData("webp_anmf_chunk", MagenMediaFormat.AnimatedWebP, true, false)]
    [InlineData("webp_vp8x_anim_anmf", MagenMediaFormat.AnimatedWebP, true, false)]
    [InlineData("gif87a_1", MagenMediaFormat.Gif, false, false)]
    [InlineData("gif89a_1", MagenMediaFormat.Gif, false, false)]
    [InlineData("gif89a_2", MagenMediaFormat.Gif, true, false)]
    [InlineData("gif89a_5", MagenMediaFormat.Gif, true, false)]
    [InlineData("gif89a_10", MagenMediaFormat.Gif, true, false)]
    [InlineData("avif_static", MagenMediaFormat.Avif, false, false)]
    [InlineData("avif_avis", MagenMediaFormat.Avif, true, false)]
    [InlineData("heic_heic", MagenMediaFormat.Heic, false, false)]
    [InlineData("heic_heix", MagenMediaFormat.Heic, false, false)]
    [InlineData("heic_mif1", MagenMediaFormat.Heic, false, false)]
    [InlineData("heic_hevc", MagenMediaFormat.Heic, false, false)]
    [InlineData("heic_msf1", MagenMediaFormat.Heic, true, false)]
    [InlineData("jxl_raw", MagenMediaFormat.JpegXl, false, false)]
    [InlineData("jxl_box", MagenMediaFormat.JpegXl, false, false)]
    [InlineData("pdf_14", MagenMediaFormat.Pdf, false, false)]
    [InlineData("pdf_17", MagenMediaFormat.Pdf, false, false)]
    [InlineData("pdf_20", MagenMediaFormat.Pdf, false, false)]
    public void R1_04_Media_189_To_220_AllRasterAndContainerHeaders_ExactClassification(
        string kind, MagenMediaFormat expectedFormat, bool expectedAnimated, bool expected16Bit)
    {
        byte[] payload = kind switch
        {
            "png_8" => BuildSyntheticPngHeader(8, withActl: false),
            "png_16" => BuildSyntheticPngHeader(16, withActl: false),
            "png_1" => BuildSyntheticPngHeader(1, withActl: false),
            "png_4" => BuildSyntheticPngHeader(4, withActl: false),
            "apng_8" => BuildSyntheticPngHeader(8, withActl: true),
            "apng_16" => BuildSyntheticPngHeader(16, withActl: true),
            "apng_late" => BuildSyntheticPngHeader(8, withActl: true, actlOffset: 2048),
            "webp_vp8" => BuildSyntheticWebPHeader("vp8"),
            "webp_vp8l" => BuildSyntheticWebPHeader("vp8l"),
            "webp_vp8x_static" => BuildSyntheticWebPHeader("vp8x_static"),
            "webp_vp8x_alpha_only" => BuildSyntheticWebPHeader("vp8x_alpha_only"),
            "webp_vp8x_anim" => BuildSyntheticWebPHeader("vp8x_anim"),
            "webp_anim_chunk" => BuildSyntheticWebPHeader("anim_chunk"),
            "webp_anmf_chunk" => BuildSyntheticWebPHeader("anmf_chunk"),
            "webp_vp8x_anim_anmf" => BuildSyntheticWebPHeader("vp8x_anim_anmf"),
            "gif87a_1" => BuildSyntheticGifHeader("GIF87a", 1),
            "gif89a_1" => BuildSyntheticGifHeader("GIF89a", 1),
            "gif89a_2" => BuildSyntheticGifHeader("GIF89a", 2),
            "gif89a_5" => BuildSyntheticGifHeader("GIF89a", 5),
            "gif89a_10" => BuildSyntheticGifHeader("GIF89a", 10),
            "avif_static" => BuildIsoBmffHeader("avif"),
            "avif_avis" => BuildIsoBmffHeader("avis"),
            "heic_heic" => BuildIsoBmffHeader("heic"),
            "heic_heix" => BuildIsoBmffHeader("heix"),
            "heic_mif1" => BuildIsoBmffHeader("mif1"),
            "heic_hevc" => BuildIsoBmffHeader("hevc"),
            "heic_msf1" => BuildIsoBmffHeader("msf1"),
            "jxl_raw" => new byte[] { 0xFF, 0x0A, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A },
            "jxl_box" => new byte[] { 0x00, 0x00, 0x00, 0x0C, 0x4A, 0x58, 0x4C, 0x20, 0x0D, 0x0A, 0x87, 0x0A },
            "pdf_14" => Encoding.ASCII.GetBytes("%PDF-1.4\n1 0 obj\n"),
            "pdf_17" => Encoding.ASCII.GetBytes("%PDF-1.7\n1 0 obj\n"),
            "pdf_20" => Encoding.ASCII.GetBytes("%PDF-2.0\n1 0 obj\n"),
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        };

        var probe = CanonicalMediaDecoder.ProbeHeader(payload);
        Assert.Equal(expectedFormat, probe.Format);
        Assert.Equal(expectedAnimated, probe.IsAnimated);
        Assert.Equal(expected16Bit, probe.Is16Bit);
        Assert.True(probe.SafeHeader);
    }

    [Theory]
    [InlineData("<svg xmlns=\"http://www.w3.org/2000/svg\"><rect width=\"10\" height=\"10\"/></svg>", true)]
    [InlineData("<?xml version=\"1.0\" encoding=\"UTF-8\"?><svg viewBox=\"0 0 64 64\"><circle r=\"20\"/></svg>", true)]
    [InlineData("   \r\n\t <svg width=\"32\" height=\"32\"><path d=\"M0 0 L10 10\"/></svg>", true)]
    [InlineData("<SVG WIDTH=\"64\" HEIGHT=\"64\"><LINE x1=\"0\" y1=\"0\" x2=\"64\" y2=\"64\"/></SVG>", true)]
    [InlineData("<svg><image href=\"data:image/png;base64,iVBORw0KGgo=\"/></svg>", true)]
    [InlineData("<svg><defs><linearGradient id=\"g1\"/></defs><rect fill=\"url(#g1)\"/></svg>", true)]
    [InlineData("<!ENTITY xxe SYSTEM \"file:///etc/passwd\"><svg>&xxe;</svg>", false)]
    [InlineData("<!DOCTYPE svg [<!ELEMENT svg ANY>]><svg></svg>", false)]
    [InlineData("<svg xmlns:xlink=\"http://www.w3.org/1999/xlink\"><image xlink:href=\"http://169.254.169.254/meta\"/></svg>", false)]
    [InlineData("<svg><image xlink:href=\"https://evil.example/leak.png\"/></svg>", false)]
    [InlineData("<svg><image xlink:href=\"file:///etc/shadow\"/></svg>", false)]
    [InlineData("<svg><image xlink:href=\"ftp://exfil.example/data\"/></svg>", false)]
    [InlineData("<svg><image href=\"http://internal.service.local/admin\"/></svg>", false)]
    [InlineData("<svg><image href=\"https://tracker.example/pixel.gif\"/></svg>", false)]
    [InlineData("<svg><image href='file:///C:/Windows/win.ini'/></svg>", false)]
    [InlineData("<svg><image HREF=\"HTTP://UPPERCASE.SSRF.EXAMPLE/x\"/></svg>", false)]
    public void R1_04_Media_221_To_236_SvgHeaders_CleanSafeVsXxeAndSsrfBlocked(string svgText, bool expectedSafe)
    {
        var probe = CanonicalMediaDecoder.ProbeHeader(Encoding.UTF8.GetBytes(svgText));

        Assert.Equal(MagenMediaFormat.Svg, probe.Format);
        Assert.False(probe.IsAnimated);
        Assert.Equal(expectedSafe, probe.SafeHeader);
        Assert.Equal(expectedSafe ? "SVG_SANDBOX_OK" : "SVG_BLOCKED_XXE_OR_SSRF", probe.Reason);
    }

    [Theory]
    [InlineData("empty", "TooShort")]
    [InlineData("len3", "TooShort")]
    [InlineData("len11", "TooShort")]
    [InlineData("bmp", "UnsupportedFormat")]
    [InlineData("zip", "UnsupportedFormat")]
    [InlineData("mp4_isom", "UnsupportedFormat")]
    public void R1_04_Media_237_To_242_TruncatedAndUnknownPayloads_FailSafe(string kind, string expectedReason)
    {
        byte[] payload = kind switch
        {
            "empty" => Array.Empty<byte>(),
            "len3" => new byte[] { 0x89, 0x50, 0x4E },
            "len11" => new byte[] { 0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00 },
            "bmp" => Encoding.ASCII.GetBytes("BM\0\0\0\0\0\0\0\0\x36\0\0\0\x28\0\0\0"),
            "zip" => new byte[] { 0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00 },
            "mp4_isom" => BuildIsoBmffHeader("isom"),
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        };

        var probe = CanonicalMediaDecoder.ProbeHeader(payload);
        Assert.Equal(MagenMediaFormat.Unknown, probe.Format);
        Assert.False(probe.SafeHeader);
        Assert.Equal(expectedReason, probe.Reason);
    }

    [Theory]
    [InlineData(1, 4, 2, 0, 0)]
    [InlineData(2, 4, 2, 3, 0)]
    [InlineData(3, 4, 2, 3, 1)]
    [InlineData(4, 4, 2, 0, 1)]
    [InlineData(5, 2, 4, 0, 0)]
    [InlineData(6, 2, 4, 1, 0)]
    [InlineData(7, 2, 4, 1, 3)]
    [InlineData(8, 2, 4, 0, 3)]
    public void R1_04_Media_243_To_250_ApplyExifOrientationRgb_ExactDimensionsAndCornerMapping(
        int orientation, int expectedW, int expectedH, int expectedDxForOrigin, int expectedDyForOrigin)
    {
        const int w = 4;
        const int h = 2;
        var rgb = new byte[w * h * 3];
        // Tag origin pixel (0, 0) with unique sentinel color (201, 102, 53).
        rgb[0] = 201;
        rgb[1] = 102;
        rgb[2] = 53;

        var (outRgb, ow, oh) = CanonicalMediaDecoder.ApplyExifOrientationRgb(rgb, w, h, orientation);

        Assert.Equal(expectedW, ow);
        Assert.Equal(expectedH, oh);
        int destOffset = (expectedDyForOrigin * ow + expectedDxForOrigin) * 3;
        Assert.Equal(201, outRgb[destOffset]);
        Assert.Equal(102, outRgb[destOffset + 1]);
        Assert.Equal(53, outRgb[destOffset + 2]);
    }
}
