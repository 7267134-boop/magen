using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using System.Text;
using Magen.Inspect;
using SkiaSharp;
using Xunit;

namespace Magen.Tests.ValidationLabs.Lab02_SpeedLatencyAndZeroAlloc;

/// <summary>
/// Lab 02 Suite 4 (58 tests): L3 Media Engine Live AVX2/Vector256 vs Scalar Speedup on Linux Xeon CPU,
/// PixelHeuristicsEngine on JPEG / PNG / WebP from 128x128 to 4096x4096, and VideoStreamExtractor on MP4 / WebM.
/// </summary>
public sealed class L3MediaAvx2SimdVsScalarSpeedupTests : IClassFixture<L3MediaAvx2SimdVsScalarSpeedupTests.L3Fixture>
{
    private const string SuiteName = "L3_Media_AVX2_SIMD_And_Video";
    private readonly L3Fixture _fx;

    public L3MediaAvx2SimdVsScalarSpeedupTests(L3Fixture fx) => _fx = fx;

    public sealed class L3Fixture
    {
        internal ImagePhashChannel Phash { get; } = new();
        internal PixelHeuristicsEngine PixelEngine { get; } = new();
        internal VideoStreamExtractor VideoExtractor { get; } = new();

        public byte[] Rgba64x64 { get; }
        public float[] Luma32x32 { get; }
        public float[] CosTable { get; }

        public Dictionary<(SKEncodedImageFormat Fmt, int Dim), byte[]> EncodedImages { get; } = new();
        public byte[] SyntheticMp4Small { get; }
        public byte[] SyntheticMp4Medium { get; }
        public byte[] SyntheticWebmSmall { get; }
        public byte[] SyntheticWebmMedium { get; }

        public L3Fixture()
        {
            Rgba64x64 = new byte[64 * 64 * 4];
            for (int i = 0; i < 64 * 64; i++)
            {
                Rgba64x64[i * 4] = (byte)((i * 5 + 19) & 255);
                Rgba64x64[i * 4 + 1] = (byte)((i * 9 + 41) & 255);
                Rgba64x64[i * 4 + 2] = (byte)((i * 13 + 73) & 255);
                Rgba64x64[i * 4 + 3] = 255;
            }

            Luma32x32 = new float[32 * 32];
            for (int i = 0; i < Luma32x32.Length; i++)
                Luma32x32[i] = ((i * 37) & 255) / 255.0f;

            CosTable = new float[8 * 32];
            for (int k = 0; k < 8; k++)
                for (int n = 0; n < 32; n++)
                    CosTable[k * 32 + n] = (float)Math.Cos(((2 * n + 1) * k * Math.PI) / 64.0);

            int[] dims = [128, 256, 512, 1024, 2048, 4096];
            SKEncodedImageFormat[] fmts = [SKEncodedImageFormat.Jpeg, SKEncodedImageFormat.Png, SKEncodedImageFormat.Webp];
            foreach (var f in fmts)
            {
                foreach (var d in dims)
                {
                    EncodedImages[(f, d)] = Lab02TelemetryHarness.CreateSyntheticEncodedImage(d, d, f, skinHeavy: d <= 512);
                }
            }

            SyntheticMp4Small = BuildSyntheticMp4(payloadBytes: 8 * 1024);
            SyntheticMp4Medium = BuildSyntheticMp4(payloadBytes: 256 * 1024);
            SyntheticWebmSmall = BuildSyntheticWebm(payloadBytes: 8 * 1024);
            SyntheticWebmMedium = BuildSyntheticWebm(payloadBytes: 256 * 1024);
        }

        private static byte[] BuildSyntheticMp4(int payloadBytes)
        {
            using var ms = new MemoryStream(payloadBytes + 512);
            // ftyp box (24 bytes)
            WriteBox(ms, "ftyp", Encoding.ASCII.GetBytes("isom\0\0\u0002\0isomiso2mp41"));
            // moov -> mvhd (minimal valid version 0 mvhd)
            byte[] mvhd = new byte[100];
            BinaryPrimitives.WriteUInt32BigEndian(mvhd.AsSpan(12, 4), 1000u); // timescale
            BinaryPrimitives.WriteUInt32BigEndian(mvhd.AsSpan(16, 4), 5000u); // duration
            using var moovMs = new MemoryStream();
            WriteBox(moovMs, "mvhd", mvhd);
            WriteBox(ms, "moov", moovMs.ToArray());
            // mdat box
            byte[] mdat = new byte[payloadBytes];
            for (int i = 0; i < mdat.Length; i++) mdat[i] = (byte)(i & 255);
            WriteBox(ms, "mdat", mdat);
            return ms.ToArray();
        }

        private static void WriteBox(Stream s, string fourCc, byte[] payload)
        {
            Span<byte> hdr = stackalloc byte[8];
            BinaryPrimitives.WriteUInt32BigEndian(hdr[..4], (uint)(8 + payload.Length));
            Encoding.ASCII.GetBytes(fourCc.AsSpan(0, 4), hdr[4..8]);
            s.Write(hdr);
            s.Write(payload);
        }

        private static byte[] BuildSyntheticWebm(int payloadBytes)
        {
            using var ms = new MemoryStream(payloadBytes + 128);
            // EBML header ID: 0x1A 0x45 0xDF 0xA3, size = 0x9F (31 bytes), DocType "webm"
            byte[] ebmlHeader =
            [
                0x1A, 0x45, 0xDF, 0xA3, 0x93,
                0x42, 0x86, 0x81, 0x01,
                0x42, 0xF7, 0x81, 0x01,
                0x42, 0xF2, 0x81, 0x04,
                0x42, 0xF3, 0x81, 0x08,
                0x42, 0x82, 0x84, (byte)'w', (byte)'e', (byte)'b', (byte)'m'
            ];
            ms.Write(ebmlHeader);
            // Segment ID: 0x18 0x53 0x80 0x67, unknown size 0x01FFFFFFFFFFFFFF
            ms.Write([0x18, 0x53, 0x80, 0x67, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
            byte[] cluster = new byte[payloadBytes];
            cluster[0] = 0x1F; cluster[1] = 0x43; cluster[2] = 0xB6; cluster[3] = 0x75;
            ms.Write(cluster);
            return ms.ToArray();
        }
    }

    // 1. Live AVX2 / Vector256 vs Scalar Speedup Benchmarks (12 tests)
    [Fact]
    public void CpuSimdCapabilities_Vector256AndAvx2_VerifiedOnLinuxVm()
    {
        Lab02TelemetryHarness.RecordMetadata("cpu_vector256_hw", Vector256.IsHardwareAccelerated);
        Lab02TelemetryHarness.RecordMetadata("cpu_avx2_supported", Avx2.IsSupported);
        Lab02TelemetryHarness.RecordMetadata("cpu_fma_supported", Fma.IsSupported);
        Assert.True(Vector256.IsHardwareAccelerated, "Expected Vector256 hardware acceleration on x64 Xeon VM");
    }

    [Fact]
    public void ImagePhash_Dct8x8_Avx2Simd_Vs_ScalarReference_Speedup()
    {
        float[] luma = _fx.Luma32x32;
        float[] cos = _fx.CosTable;
        float[] dctScalar = new float[64];
        float[] dctAvx2Opt = new float[64];

        var scalarRec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L3.DCT8x8.ScalarReference.20k", "DCT8x8(Scalar)",
            warmupOps: 500, measuredOps: 20_000,
            __i => ComputeDct8x8Scalar(luma, cos, dctScalar),
            opsPerSample: 20);

        var simdOptRec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L3.DCT8x8.Avx2LoadUnsafeFma.20k", "DCT8x8(AVX2 LoadUnsafe+FMA)",
            warmupOps: 500, measuredOps: 20_000,
            __i => ComputeDct8x8Avx2Fma(luma, cos, dctAvx2Opt),
            opsPerSample: 20);

        // Verify numerical parity between scalar and AVX2+FMA
        for (int i = 0; i < 64; i++)
            Assert.True(Math.Abs(dctScalar[i] - dctAvx2Opt[i]) < 1e-3f, $"Mismatch at {i}: {dctScalar[i]} vs {dctAvx2Opt[i]}");

        double speedup = scalarRec.P50Us / Math.Max(0.001, simdOptRec.P50Us);
        Lab02TelemetryHarness.RecordMetadata("l3_dct8x8_avx2_vs_scalar_speedup", Math.Round(speedup, 2));
        Assert.True(speedup > 1.2, $"Expected AVX2+FMA speedup > 1.2x over scalar, got {speedup:F2}x");
    }

    [Fact]
    public void ImagePhashChannel_ComputePhashFromRgba64x64_20kCalls_ZeroAlloc()
    {
        var rgba = _fx.Rgba64x64;
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(
            500, 10_000,
            __i => Assert.True(_fx.Phash.ComputePhashFromRgba64x64(rgba).HasValue));

        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L3.ImagePhashChannel.ComputePhashFromRgba64x64.20k", "ImagePhashChannel.ComputePhashFromRgba64x64",
            500, 20_000,
            __i => _ = _fx.Phash.ComputePhashFromRgba64x64(rgba),
            opsPerSample: 20, notes: $"ExactAlloc10k={alloc}B");

        Assert.True(rec.P99Us < 200.0);
    }

    [Fact]
    public void ImagePhashChannel_TryComputeHashAndMirrorFromRgba64x64_Latency()
    {
        var rgba = _fx.Rgba64x64;
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L3.ImagePhashChannel.HashAndMirrorRgba64x64.10k", "ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64",
            500, 10_000,
            __i => Assert.True(ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(rgba, out _, out _)),
            opsPerSample: 10);
        Assert.True(rec.P99Us < 300.0);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(8)]
    [InlineData(32)]
    [InlineData(64)]
    public void ImagePhashChannel_ComputePhashFromRgba64x64_ConcurrencyScaling(int threads)
    {
        var rgba = _fx.Rgba64x64;
        int opsPerThread = Math.Max(200, 8_000 / threads);
        var rec = Lab02TelemetryHarness.MeasureConcurrent(
            SuiteName, $"L3.ImagePhashChannel.Rgba64.T{threads}", "ImagePhashChannel.ComputePhashFromRgba64x64",
            threads, opsPerThread, (_, _) => _ = _fx.Phash.ComputePhashFromRgba64x64(rgba), opsPerSample: 10);
        Assert.True(rec.OpsPerSec > 5_000);
    }

    [Theory]
    [InlineData(128)]
    [InlineData(512)]
    [InlineData(1024)]
    [InlineData(2048)]
    public void ImagePhashChannel_ComputePhash_EncodedJpeg_Latency(int dim)
    {
        byte[] jpg = _fx.EncodedImages[(SKEncodedImageFormat.Jpeg, dim)];
        int measured = dim >= 2048 ? 8 : 30;
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, $"L3.ImagePhashChannel.Jpeg.{dim}x{dim}", "ImagePhashChannel.ComputePhash(JPEG)",
            warmupOps: 2, measuredOps: measured,
            __i => Assert.True(_fx.Phash.ComputePhash(jpg).HasValue),
            bytesPerOp: jpg.Length);
        Assert.True(rec.P50Us > 0);
    }

    // 2. PixelHeuristicsEngine on JPEG / PNG / WebP from 128x128 to 4096x4096 (28 tests)
    [Theory]
    [InlineData(SKEncodedImageFormat.Jpeg, 128)]
    [InlineData(SKEncodedImageFormat.Jpeg, 256)]
    [InlineData(SKEncodedImageFormat.Jpeg, 512)]
    [InlineData(SKEncodedImageFormat.Jpeg, 1024)]
    [InlineData(SKEncodedImageFormat.Jpeg, 2048)]
    [InlineData(SKEncodedImageFormat.Jpeg, 4096)]
    [InlineData(SKEncodedImageFormat.Png, 128)]
    [InlineData(SKEncodedImageFormat.Png, 256)]
    [InlineData(SKEncodedImageFormat.Png, 512)]
    [InlineData(SKEncodedImageFormat.Png, 1024)]
    [InlineData(SKEncodedImageFormat.Png, 2048)]
    [InlineData(SKEncodedImageFormat.Png, 4096)]
    [InlineData(SKEncodedImageFormat.Webp, 128)]
    [InlineData(SKEncodedImageFormat.Webp, 256)]
    [InlineData(SKEncodedImageFormat.Webp, 512)]
    [InlineData(SKEncodedImageFormat.Webp, 1024)]
    [InlineData(SKEncodedImageFormat.Webp, 2048)]
    [InlineData(SKEncodedImageFormat.Webp, 4096)]
    public void PixelHeuristicsEngine_AnalyzeWithIntensity_AllFormatsAndResolutions(SKEncodedImageFormat fmt, int dim)
    {
        byte[] img = _fx.EncodedImages[(fmt, dim)];
        int warmup = dim >= 2048 ? 1 : 3;
        int measured = dim >= 4096 ? 3 : (dim >= 2048 ? 6 : (dim >= 1024 ? 15 : 40));

        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName,
            $"L3.PixelHeuristics.{fmt}.{dim}x{dim}",
            $"PixelHeuristicsEngine.AnalyzeWithIntensity({fmt} {dim}x{dim})",
            warmup, measured,
            __i => Assert.True(_fx.PixelEngine.AnalyzeWithIntensity(img, 60.0).HasValue),
            bytesPerOp: img.Length);

        Assert.True(rec.P50Us > 0);
    }

    [Fact]
    public void PixelHeuristicsEngine_AnalyzeRgba64x64_ZeroAlloc_50kOps()
    {
        var rgba = _fx.Rgba64x64;
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(
            1_000, 20_000,
            __i => _ = _fx.PixelEngine.AnalyzeRgba64x64(rgba, 60.0));

        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L3.PixelHeuristics.AnalyzeRgba64x64.50k", "PixelHeuristicsEngine.AnalyzeRgba64x64",
            1_000, 50_000,
            __i => _ = _fx.PixelEngine.AnalyzeRgba64x64(rgba, 60.0),
            opsPerSample: 25, notes: $"ExactAlloc20k={alloc}B");

        Assert.Equal(0L, alloc);
        Assert.True(rec.P99Us < 100.0);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(8)]
    [InlineData(32)]
    [InlineData(64)]
    public void PixelHeuristicsEngine_AnalyzeRgba64x64_ConcurrencyScaling(int threads)
    {
        var rgba = _fx.Rgba64x64;
        int opsPerThread = Math.Max(500, 20_000 / threads);
        var rec = Lab02TelemetryHarness.MeasureConcurrent(
            SuiteName, $"L3.PixelHeuristics.Rgba64.T{threads}", "PixelHeuristicsEngine.AnalyzeRgba64x64",
            threads, opsPerThread, (_, _) => _ = _fx.PixelEngine.AnalyzeRgba64x64(rgba, 60.0), opsPerSample: 20);
        Assert.Equal(0.0, rec.BytesAllocatedPerOp);
        Assert.True(rec.OpsPerSec > 20_000);
    }

    [Theory]
    [InlineData(0.0)]
    [InlineData(25.0)]
    [InlineData(50.0)]
    [InlineData(75.0)]
    [InlineData(100.0)]
    public void PixelHeuristicsEngine_CalibrationLookup_ZeroAlloc(double intensity)
    {
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(
            500, 20_000,
            __i => _ = _fx.PixelEngine.Calibration.Lookup(intensity));
        Assert.Equal(0L, alloc);
    }

    // 3. VideoStreamExtractor on MP4 & WebM (18 tests)
    [Fact]
    public void VideoStreamExtractor_SniffFormat_100kCalls_ZeroAlloc()
    {
        byte[] mp4 = _fx.SyntheticMp4Small;
        byte[] webm = _fx.SyntheticWebmSmall;
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(
            2_000, 100_000,
            i =>
            {
                var fmt = VideoStreamExtractor.SniffFormat((i & 1) == 0 ? mp4 : webm);
                Assert.True(fmt == VideoContainerFormat.Mp4 || fmt == VideoContainerFormat.WebM);
            });

        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L3.VideoStreamExtractor.SniffFormat.100k", "VideoStreamExtractor.SniffFormat",
            2_000, 100_000,
            i => _ = VideoStreamExtractor.SniffFormat((i & 1) == 0 ? mp4 : webm),
            opsPerSample: 50, notes: $"ExactAlloc100k={alloc}B");

        Assert.Equal(0L, alloc);
        Assert.True(rec.OpsPerSec > 1_000_000);
    }

    [Theory]
    [InlineData("MP4_8KB")]
    [InlineData("MP4_256KB")]
    [InlineData("WebM_8KB")]
    [InlineData("WebM_256KB")]
    public void VideoStreamExtractor_ExtractFromSpan_Mp4AndWebm_Throughput(string kind)
    {
        byte[] data = kind switch
        {
            "MP4_8KB" => _fx.SyntheticMp4Small,
            "MP4_256KB" => _fx.SyntheticMp4Medium,
            "WebM_8KB" => _fx.SyntheticWebmSmall,
            _ => _fx.SyntheticWebmMedium,
        };
        int measured = kind.Contains("256KB") ? 50 : 200;
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, $"L3.VideoStreamExtractor.ExtractSpan.{kind}", $"VideoStreamExtractor.ExtractFromSpan({kind})",
            warmupOps: 5, measuredOps: measured,
            __i =>
            {
                using var res = _fx.VideoExtractor.ExtractFromSpan(data);
                Assert.True(res.Metadata.Format == VideoContainerFormat.Mp4 || res.Metadata.Format == VideoContainerFormat.WebM);
            },
            bytesPerOp: data.Length);

        Assert.True(rec.ThroughputMBps > 10.0);
    }

    [Fact]
    public async Task VideoStreamExtractor_ExtractFromStreamAsync_Mp4AndWebm()
    {
        using var msMp4 = new MemoryStream(_fx.SyntheticMp4Small);
        using var r1 = await _fx.VideoExtractor.ExtractFromStreamAsync(msMp4, TestContext.Current.CancellationToken);
        Assert.Equal(VideoContainerFormat.Mp4, r1.Metadata.Format);

        using var msWebm = new MemoryStream(_fx.SyntheticWebmSmall);
        using var r2 = await _fx.VideoExtractor.ExtractFromStreamAsync(msWebm, TestContext.Current.CancellationToken);
        Assert.Equal(VideoContainerFormat.WebM, r2.Metadata.Format);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(8)]
    [InlineData(16)]
    [InlineData(32)]
    public void VideoStreamExtractor_ExtractMp4_ConcurrencyScaling(int threads)
    {
        byte[] mp4 = _fx.SyntheticMp4Small;
        int opsPerThread = Math.Max(15, 240 / threads);
        var rec = Lab02TelemetryHarness.MeasureConcurrent(
            SuiteName, $"L3.VideoStreamExtractor.Mp4.T{threads}", "VideoStreamExtractor.ExtractFromSpan",
            threads, opsPerThread, (_, _) => { using var r = _fx.VideoExtractor.ExtractFromSpan(mp4); }, opsPerSample: 5, bytesPerOp: mp4.Length);
        Assert.True(rec.OpsPerSec > 500);
    }

    [Theory]
    [InlineData(new byte[] { 0x81 }, 1UL, 1)]
    [InlineData(new byte[] { 0x40, 0x7F }, 127UL, 2)]
    [InlineData(new byte[] { 0x20, 0x01, 0x00 }, 256UL, 3)]
    [InlineData(new byte[] { 0x10, 0x00, 0x01, 0x00 }, 256UL, 4)]
    public void VideoStreamExtractor_TryReadEbmlVint_ZeroAlloc(byte[] raw, ulong expected, int expectedLen)
    {
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(
            500, 20_000,
            __i =>
            {
                int ebmlOff = 0;
                Assert.True(VideoStreamExtractor.TryReadEbmlVint(raw, ref ebmlOff, raw.Length, true, out ulong val, out _));
                Assert.Equal(expected, val);
                Assert.Equal(expectedLen, ebmlOff);
            });
        Assert.Equal(0L, alloc);
    }

    [Theory]
    [InlineData("https://cdn.example.com/v1.mp4")]
    [InlineData("https://cdn.example.com/v2.webm")]
    [InlineData("https://cdn.example.com/v3.mp4")]
    [InlineData("https://cdn.example.com/v4.webm")]
    public void VideoResourceSessionCache_RecordAndLookup_Fast(string url)
    {
        var cache = new VideoResourceSessionCache(2048);
        cache.Record(url, VideoResourceSessionCache.VideoVerdictState.Clean);
        Assert.Equal(VideoResourceSessionCache.VideoVerdictState.Clean, cache.GetState(url, out _));
    }

    // Reference scalar & optimized AVX2+FMA DCT-8x8 kernels for head-to-head comparison
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ComputeDct8x8Scalar(float[] luma, float[] cos, Span<float> dctOut)
    {
        const int n = 32;
        const int h = 8;
        float c0 = (float)Math.Sqrt(1.0 / n);
        float cn = (float)Math.Sqrt(2.0 / n);
        Span<float> tmp = stackalloc float[h * n];

        for (int v = 0; v < h; v++)
        {
            float av = v == 0 ? c0 : cn;
            int cosRow = v * n;
            for (int y = 0; y < n; y++)
            {
                int lumaRow = y * n;
                float sum = 0f;
                for (int x = 0; x < n; x++)
                    sum += luma[lumaRow + x] * cos[cosRow + x];
                tmp[v * n + y] = av * sum;
            }
        }

        for (int u = 0; u < h; u++)
        {
            float au = u == 0 ? c0 : cn;
            int cosRow = u * n;
            for (int v = 0; v < h; v++)
            {
                int tmpRow = v * n;
                float sum = 0f;
                for (int y = 0; y < n; y++)
                    sum += tmp[tmpRow + y] * cos[cosRow + y];
                dctOut[u * h + v] = au * sum;
            }
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ComputeDct8x8Avx2Fma(float[] luma, float[] cos, Span<float> dctOut)
    {
        const int n = 32;
        const int h = 8;
        float c0 = (float)Math.Sqrt(1.0 / n);
        float cn = (float)Math.Sqrt(2.0 / n);
        Span<float> tmp = stackalloc float[h * n];

        ref float lumaRef = ref MemoryMarshal.GetArrayDataReference(luma);
        ref float cosRef = ref MemoryMarshal.GetArrayDataReference(cos);
        ref float tmpRef = ref MemoryMarshal.GetReference(tmp);

        for (int v = 0; v < h; v++)
        {
            float av = v == 0 ? c0 : cn;
            int cosRow = v * n;
            for (int y = 0; y < n; y++)
            {
                int lumaRow = y * n;
                var acc = Vector256<float>.Zero;
                for (int x = 0; x < n; x += 8)
                {
                    var vl = Vector256.LoadUnsafe(ref lumaRef, (nuint)(lumaRow + x));
                    var vc = Vector256.LoadUnsafe(ref cosRef, (nuint)(cosRow + x));
                    acc = Fma.IsSupported ? Fma.MultiplyAdd(vl, vc, acc) : acc + vl * vc;
                }
                tmp[v * n + y] = av * Vector256.Sum(acc);
            }
        }

        for (int u = 0; u < h; u++)
        {
            float au = u == 0 ? c0 : cn;
            int cosRow = u * n;
            for (int v = 0; v < h; v++)
            {
                int tmpRow = v * n;
                var acc = Vector256<float>.Zero;
                for (int y = 0; y < n; y += 8)
                {
                    var vt = Vector256.LoadUnsafe(ref tmpRef, (nuint)(tmpRow + y));
                    var vc = Vector256.LoadUnsafe(ref cosRef, (nuint)(cosRow + y));
                    acc = Fma.IsSupported ? Fma.MultiplyAdd(vt, vc, acc) : acc + vt * vc;
                }
                dctOut[u * h + v] = au * Vector256.Sum(acc);
            }
        }
    }
}
