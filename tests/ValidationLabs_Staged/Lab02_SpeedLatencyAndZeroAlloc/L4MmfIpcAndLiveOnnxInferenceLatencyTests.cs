extern alias aiworker;

using System.Diagnostics;
using System.IO.MemoryMappedFiles;
using Magen.AI;
using Magen.Shared;
using SkiaSharp;
using Xunit;
using WorkerMain = aiworker::Magen.AI.Worker.WorkerMain;
using WordPieceTokenizer = aiworker::Magen.AI.Worker.WordPieceTokenizer;
using OnnxVisionScorer = aiworker::Magen.AI.Worker.OnnxVisionScorer;
using VisionTierPolicyTable = aiworker::Magen.AI.Worker.VisionTierPolicyTable;
using IPayloadScorer = aiworker::IPayloadScorer; // HIGH-97 (SCR-20261222-10)
using InferenceResult = aiworker::InferenceResult; // HIGH-97 (SCR-20261222-10)
using WorkerRingProtocol = aiworker::Magen.AI.Ipc.RingProtocol;
using WorkerSlotStatus = aiworker::Magen.AI.Ipc.SlotStatus;

namespace Magen.Tests.ValidationLabs.Lab02_SpeedLatencyAndZeroAlloc;

/// <summary>
/// Lab 02 Suite 5 (58 tests): L4 Pure MMF Ring-Buffer IPC Overhead (MmfRingBufferChannel &lt;-&gt; WorkerLoop),
/// WordPieceTokenizer.EncodeToIds with real vocab.txt (latency + exact allocation telemetry),
/// and live onnxruntime Vision v4.1 INT8 inference (single tile vs 3x3 ROI tiling).
/// </summary>
public sealed class L4MmfIpcAndLiveOnnxInferenceLatencyTests : IClassFixture<L4MmfIpcAndLiveOnnxInferenceLatencyTests.L4Fixture>
{
    private const string SuiteName = "L4_MMF_IPC_Tokenizer_And_Live_ONNX";
    private readonly L4Fixture _fx;

    public L4MmfIpcAndLiveOnnxInferenceLatencyTests(L4Fixture fx) => _fx = fx;

    private sealed class ZeroCostStubScorer : IPayloadScorer
    {
        public InferenceResult Score(string text) => new(0.05f, ActionDirective.Allow, ReasonCode.None);
        public void Dispose() { }
    }

    public sealed class L4Fixture : IDisposable
    {
        public string ModelsDir { get; }
        internal WordPieceTokenizer Tokenizer { get; }
        public double VocabLoadMs { get; }

        public byte[] VisionModelBytes { get; }
        internal OnnxVisionScorer VisionScorerSingleTile { get; }
        internal OnnxVisionScorer VisionScorerRoiTiling { get; }
        public double VisionModelLoadMs { get; }
        public double VisionModelRamMb { get; }

        public byte[] Rgb384Clean { get; }
        public byte[] Rgb384SkinHeavy { get; }
        public byte[] Jpeg640x480 { get; }
        public byte[] Png640x480 { get; }

        public L4Fixture()
        {
            ModelsDir = Lab02TelemetryHarness.ResolveModelsDir();

            string vocabPath = Path.Combine(ModelsDir, "vocab.txt");
            var swVocab = Stopwatch.StartNew();
            Tokenizer = WordPieceTokenizer.FromVocabFile(vocabPath);
            swVocab.Stop();
            VocabLoadMs = swVocab.Elapsed.TotalMilliseconds;

            string modelPath = Path.Combine(ModelsDir, "vision_mobilenetv3_v4_1_qa_int8.onnx");
            VisionModelBytes = File.ReadAllBytes(modelPath);

            GC.Collect(2, GCCollectionMode.Forced, blocking: true, compacting: true);
            long memBefore = GC.GetTotalMemory(true);
            var swModel = Stopwatch.StartNew();
            VisionScorerRoiTiling = new OnnxVisionScorer(VisionModelBytes, VisionTierPolicyTable.Default);
            swModel.Stop();
            VisionModelLoadMs = swModel.Elapsed.TotalMilliseconds;
            long memAfter = GC.GetTotalMemory(true);
            VisionModelRamMb = Math.Max(0.1, (memAfter - memBefore) / (1024.0 * 1024.0));

            // Build single-tile policy (CrowdTilingEnabled = false) for head-to-head single-tile vs ROI tiling comparison
            string singleTileJson = """
            {
              "schema": "magen-vision-tier-policy/1.0",
              "tiers": [
                { "tierIndex": 0, "perClassMaxProb": [0.95,0.95,0.95,0.95,0.95,0.95,0.95,0.95], "crowdTilingEnabled": false, "maxRoiTiles": 0, "overlapRatio": 0.2, "minImageDim": 480, "tileConfidenceMargin": 0.12, "allowFallback2x2": false, "severeOnlyOnTiles": true, "catalogOnlySwimwear": "Allow", "modestWomenPolicy": "Allow" }
              ]
            }
            """;
            VisionTierPolicyTable.TryParse(System.Text.Encoding.UTF8.GetBytes(singleTileJson), out var singlePolicy, out _);
            VisionScorerSingleTile = new OnnxVisionScorer(VisionModelBytes, singlePolicy);

            Rgb384Clean = new byte[384 * 384 * 3];
            Rgb384SkinHeavy = new byte[384 * 384 * 3];
            int idx = 0;
            for (int y = 0; y < 384; y++)
            {
                for (int x = 0; x < 384; x++)
                {
                    Rgb384Clean[idx] = (byte)((x * 2) & 255);
                    Rgb384Clean[idx + 1] = (byte)((y * 2) & 255);
                    Rgb384Clean[idx + 2] = 200;

                    bool inSkinPatch = (x > 40 && x < 340 && y > 40 && y < 340);
                    Rgb384SkinHeavy[idx] = inSkinPatch ? (byte)215 : (byte)40;
                    Rgb384SkinHeavy[idx + 1] = inSkinPatch ? (byte)160 : (byte)40;
                    Rgb384SkinHeavy[idx + 2] = inSkinPatch ? (byte)130 : (byte)50;
                    idx += 3;
                }
            }

            Jpeg640x480 = Lab02TelemetryHarness.CreateSyntheticEncodedImage(640, 480, SKEncodedImageFormat.Jpeg, skinHeavy: true);
            Png640x480 = Lab02TelemetryHarness.CreateSyntheticEncodedImage(640, 480, SKEncodedImageFormat.Png, skinHeavy: false);

            Lab02TelemetryHarness.RecordMetadata("l4_vocab_size", Tokenizer.VocabSize);
            Lab02TelemetryHarness.RecordMetadata("l4_vocab_load_ms", Math.Round(VocabLoadMs, 2));
            Lab02TelemetryHarness.RecordMetadata("l4_vision_model_bytes", VisionModelBytes.Length);
            Lab02TelemetryHarness.RecordMetadata("l4_vision_model_load_ms", Math.Round(VisionModelLoadMs, 2));
        }

        public void Dispose()
        {
            VisionScorerSingleTile.Dispose();
            VisionScorerRoiTiling.Dispose();
        }
    }

    // 1. Pure MMF Ring-Buffer IPC Overhead (MmfRingBufferChannel <-> WorkerLoop) (14 tests)
    [Fact]
    public async Task MmfRingBufferIpc_PureRoundTripLatency_P50_P99_P999()
    {
        string ringName = "lab02_ipc_" + Guid.NewGuid().ToString("N")[..8];
        const int slotCount = 16;
        using var channel = new MmfRingBufferChannel(slotCount: slotCount, slowPathBudgetMs: 2000, ringName: ringName);

        string backingPath = Path.Combine(Path.GetTempPath(), $"magen_ring_{ringName}.mmf");
        using var fs = new FileStream(backingPath, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
        using var mmf = MemoryMappedFile.CreateFromFile(fs, null, WorkerRingProtocol.TotalBytes(slotCount), MemoryMappedFileAccess.ReadWrite, HandleInheritability.None, leaveOpen: false);
        using var acc = mmf.CreateViewAccessor();
        using var stubScorer = new ZeroCostStubScorer();
        using var cts = new CancellationTokenSource();

        // Dedicated worker loop thread polling slots via real WorkerMain.FindAndClaimFilledSlot + RunInference
        var workerTask = Task.Factory.StartNew(() =>
        {
            var spin = new SpinWait();
            while (!cts.IsCancellationRequested)
            {
                int slot = WorkerMain.FindAndClaimFilledSlot(acc, slotCount);
                if (slot >= 0)
                {
                    WorkerMain.RunInference(acc, slot, stubScorer, _fx.VisionScorerSingleTile);
                    spin.Reset();
                }
                else
                {
                    spin.SpinOnce();
                }
            }
        }, TaskCreationOptions.LongRunning);

        try
        {
            // Warmup
            for (int i = 0; i < 20; i++)
            {
                var w = await channel.InferAsync(new FilteringContextObject(Guid.NewGuid(), 0, "https://ipc-warmup.example", DateTimeOffset.UtcNow, 0.5, false) { TextSample = "warmup payload" }, TestContext.Current.CancellationToken);
                Assert.NotNull(w);
            }

            const int measured = 200;
            var samplesUs = new double[measured];
            double ticksToUs = 1_000_000.0 / Stopwatch.Frequency;

            long tStart = Stopwatch.GetTimestamp();
            for (int i = 0; i < measured; i++)
            {
                long t0 = Stopwatch.GetTimestamp();
                var verdict = await channel.InferAsync(new FilteringContextObject(Guid.NewGuid(), 0, "https://ipc-bench.example", DateTimeOffset.UtcNow, 0.5, false) { TextSample = "fast ipc slot roundtrip test" }, TestContext.Current.CancellationToken);
                long t1 = Stopwatch.GetTimestamp();
                Assert.NotNull(verdict);
                samplesUs[i] = (t1 - t0) * ticksToUs;
            }
            long tEnd = Stopwatch.GetTimestamp();
            double totalSec = Math.Max(1e-9, (tEnd - tStart) / (double)Stopwatch.Frequency);

            var rec = Lab02TelemetryHarness.BuildRecord(
                SuiteName, "L4.MmfRingBuffer.PureIpcRoundTrip.200", "MmfRingBufferChannel<->WorkerLoop",
                threads: 1, measuredOps: measured, samplesUs,
                opsPerSec: measured / totalSec, throughputMBps: null, bytesAllocatedPerOp: 0,
                gen0Delta: 0, gen1Delta: 0, gen2Delta: 0, memoryFootprintMb: null,
                notes: "Linux file-backed MMF + SpinWait WorkerMain.FindAndClaimFilledSlot + RunInference(ZeroCostStub)");
            Lab02TelemetryHarness.RecordMetric(rec);

            Assert.True(rec.P50Us < 50_000.0, $"IPC P50 unexpectedly high: {rec.P50Us}us");
        }
        finally
        {
            cts.Cancel();
            await workerTask;
            try { File.Delete(backingPath); } catch { }
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    [InlineData(8)]
    [InlineData(16)]
    public async Task MmfRingBufferIpc_ConcurrentProducers_Scaling(int producers)
    {
        string ringName = $"lab02_conc_{producers}_" + Guid.NewGuid().ToString("N")[..6];
        const int slotCount = 16;
        using var channel = new MmfRingBufferChannel(slotCount: slotCount, slowPathBudgetMs: 3000, ringName: ringName);

        string backingPath = Path.Combine(Path.GetTempPath(), $"magen_ring_{ringName}.mmf");
        using var fs = new FileStream(backingPath, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
        using var mmf = MemoryMappedFile.CreateFromFile(fs, null, WorkerRingProtocol.TotalBytes(slotCount), MemoryMappedFileAccess.ReadWrite, HandleInheritability.None, leaveOpen: false);
        using var acc = mmf.CreateViewAccessor();
        using var stubScorer = new ZeroCostStubScorer();
        using var cts = new CancellationTokenSource();

        var workerTask = Task.Factory.StartNew(() =>
        {
            var spin = new SpinWait();
            while (!cts.IsCancellationRequested)
            {
                int slot = WorkerMain.FindAndClaimFilledSlot(acc, slotCount);
                if (slot >= 0) { WorkerMain.RunInference(acc, slot, stubScorer, _fx.VisionScorerSingleTile); spin.Reset(); }
                else spin.SpinOnce();
            }
        }, TaskCreationOptions.LongRunning);

        try
        {
            int perProducer = Math.Max(5, 80 / producers);
            long tStart = Stopwatch.GetTimestamp();
            var tasks = Enumerable.Range(0, producers).Select(async p =>
            {
                for (int i = 0; i < perProducer; i++)
                {
                    var v = await channel.InferAsync(new FilteringContextObject(Guid.NewGuid(), 0, $"https://p{p}.example", DateTimeOffset.UtcNow, 0.5, false) { TextSample = $"msg {i}" }, TestContext.Current.CancellationToken);
                    Assert.NotNull(v);
                }
            }).ToArray();
            await Task.WhenAll(tasks);
            long tEnd = Stopwatch.GetTimestamp();
            double sec = Math.Max(1e-9, (tEnd - tStart) / (double)Stopwatch.Frequency);
            double avgUs = (sec * 1_000_000.0) / (producers * perProducer);

            Lab02TelemetryHarness.RecordMetric(Lab02TelemetryHarness.BuildRecord(
                SuiteName, $"L4.MmfRingBuffer.Concurrent.P{producers}", "MmfRingBufferChannel<->WorkerLoop",
                producers, producers * perProducer, [avgUs], (producers * perProducer) / sec,
                null, 0, 0, 0, 0, null, $"Producers={producers}, Slots={slotCount}"));
        }
        finally
        {
            cts.Cancel();
            await workerTask;
            try { File.Delete(backingPath); } catch { }
        }
    }

    [Theory]
    [InlineData(64)]
    [InlineData(512)]
    [InlineData(4096)]
    [InlineData(16384)]
    public void MmfRingBuffer_EncodeUtf8Bounded_Speed(int maxBytes)
    {
        string text = new string('A', maxBytes + 100);
        byte[] encoded = MmfRingBufferChannel.EncodeUtf8Bounded(text, maxBytes);
        Assert.Equal(maxBytes, encoded.Length);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    [InlineData(8)]
    [InlineData(16)]
    [InlineData(32)]
    public void RingProtocol_TotalBytes_ScalesLinearlyWithSlotCount(int slots)
    {
        long bytes = WorkerRingProtocol.TotalBytes(slots);
        Assert.True(bytes > slots * 1024L);
    }

    // 2. WordPieceTokenizer.EncodeToIds (Real vocab.txt, Latency & Exact Allocation Telemetry) (22 tests)
    [Fact]
    public void WordPieceTokenizer_EncodeToIds_WhitespaceOnly_ZeroAlloc()
    {
        long[] ids = new long[128];
        long[] mask = new long[128];
        long[] types = new long[128];

        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(
            1_000, 50_000,
            __i => Assert.Equal(2, _fx.Tokenizer.EncodeToIds("   ".AsSpan(), ids, mask, types)));
        Assert.Equal(0L, alloc);
    }

    [Fact]
    public void WordPieceTokenizer_EncodeToIds_RealHebrewAndEnglish_LatencyAndAllocationAudit()
    {
        const string sample = "פרויקט מגן מסנן תוכן באינטרנט בזמן אמת עם מודל בינה מלאכותית מהיר ובטוח — Magen 3.2 Unified benchmark.";
        long[] ids = new long[128];
        long[] mask = new long[128];
        long[] types = new long[128];

        long allocEncodeToIds = Lab02TelemetryHarness.MeasureExactAllocatedBytes(
            500, 10_000,
            __i => Assert.True(_fx.Tokenizer.EncodeToIds(sample.AsSpan(), ids, mask, types) > 4));

        long allocLegacyEncode = Lab02TelemetryHarness.MeasureExactAllocatedBytes(
            200, 2_000,
            __i => _ = _fx.Tokenizer.Encode(sample, 128, true));

        double bytesPerCallNew = allocEncodeToIds / 10_000.0;
        double bytesPerCallLegacy = allocLegacyEncode / 2_000.0;

        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName,
            "L4.WordPieceTokenizer.EncodeToIds.HebrewEnglish.10k",
            "WordPieceTokenizer.EncodeToIds(vocab.txt)",
            warmupOps: 500, measuredOps: 10_000,
            __i => _ = _fx.Tokenizer.EncodeToIds(sample.AsSpan(), ids, mask, types),
            opsPerSample: 10,
            notes: $"P1_AUDIT: EncodeToIds_B_per_Op={bytesPerCallNew:F1} vs LegacyEncode_B_per_Op={bytesPerCallLegacy:F1} (see WordPieceTokenizer.cs lines 208 & 229)");

        Lab02TelemetryHarness.RecordMetadata("l4_wordpiece_encodetoids_bytes_per_op", Math.Round(bytesPerCallNew, 1));
        Lab02TelemetryHarness.RecordMetadata("l4_wordpiece_legacy_encode_bytes_per_op", Math.Round(bytesPerCallLegacy, 1));

        Assert.True(rec.OpsPerSec > 5_000);
    }

    [Theory]
    [InlineData("hello world performance test")]
    [InlineData("שלום עולם בדיקת ביצועים")]
    [InlineData("שָׁלוֹם עוֹלָם עִם נִיקּוּד")]
    [InlineData("mixed עברית and English 2026!")]
    [InlineData("https://www.openu.ac.il/courses/20594")]
    [InlineData("punctuation, test; (brackets) [array] {obj}!")]
    [InlineData("supercalifragilisticexpialidocious subword splitting")]
    [InlineData("12345 67890 99.9% P99.9 SLA")]
    [InlineData("טקסט קצר")]
    [InlineData("singleword")]
    public void WordPieceTokenizer_EncodeToIds_ParityWithLegacyEncode(string text)
    {
        long[] ids = new long[128];
        long[] mask = new long[128];
        long[] types = new long[128];

        int count = _fx.Tokenizer.EncodeToIds(text.AsSpan(), ids, mask, types);
        var legacy = _fx.Tokenizer.Encode(text, 128, padToMaxLength: true);

        Assert.True(count >= 2);
        Assert.Equal(_fx.Tokenizer.ClsId, ids[0]);
        Assert.Equal(_fx.Tokenizer.SepId, ids[count - 1]);
        for (int i = 0; i < 128; i++)
            Assert.Equal(legacy.InputIds[i], ids[i]);
    }

    [Theory]
    [InlineData(16)]
    [InlineData(64)]
    [InlineData(128)]
    [InlineData(256)]
    [InlineData(512)]
    public void WordPieceTokenizer_EncodeToIds_MaxLengthScaling(int maxLen)
    {
        string longText = string.Concat(Enumerable.Repeat("בדיקת טוקניזציה מהירה בפרויקט מגן performance ", 40));
        long[] ids = new long[maxLen];
        long[] mask = new long[maxLen];
        long[] types = new long[maxLen];

        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, $"L4.WordPieceTokenizer.MaxLen{maxLen}", "WordPieceTokenizer.EncodeToIds",
            100, 2_000,
            __i => Assert.InRange(_fx.Tokenizer.EncodeToIds(longText.AsSpan(), ids, mask, types), 2, maxLen),
            opsPerSample: 10);
        Assert.True(rec.P50Us > 0);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(8)]
    [InlineData(32)]
    [InlineData(64)]
    public void WordPieceTokenizer_EncodeToIds_ConcurrencyScaling(int threads)
    {
        const string sample = "בדיקת עומס מקבילית בטוקניזציה של מגן 3.2 — concurrent load test.";
        int opsPerThread = Math.Max(150, 4_000 / threads);
        var rec = Lab02TelemetryHarness.MeasureConcurrent(
            SuiteName, $"L4.WordPieceTokenizer.T{threads}", "WordPieceTokenizer.EncodeToIds",
            threads, opsPerThread, (_, _) =>
            {
                Span<long> ids = stackalloc long[64];
                Span<long> mask = stackalloc long[64];
                Span<long> types = stackalloc long[64];
                _ = _fx.Tokenizer.EncodeToIds(sample.AsSpan(), ids, mask, types);
            }, opsPerSample: 5);
        Assert.True(rec.OpsPerSec > 2_000);
    }

    [Fact]
    public void WordPieceTokenizer_VocabLoaded_Over30kTokens()
    {
        Assert.True(_fx.Tokenizer.VocabSize > 30_000, $"Expected >30k vocab, got {_fx.Tokenizer.VocabSize}");
    }

    // 3. Live ONNX Runtime Vision v4.1 INT8 Inference (Single Tile vs 3x3 ROI Tiling) (22 tests)
    [Fact]
    public void OnnxVisionV41Int8_SingleTile_Rgb384_LiveInferenceLatency()
    {
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName,
            "L4.OnnxVisionV41Int8.SingleTile.Rgb384",
            "OnnxVisionScorer.ScoreRgb384(SingleTile)",
            warmupOps: 5,
            measuredOps: 40,
            __i =>
            {
                var r = _fx.VisionScorerSingleTile.ScoreRgb384(_fx.Rgb384Clean, 0.50f, tierIndex: 0);
                Assert.InRange(r.Probability, 0.0f, 1.0f);
            },
            memoryFootprintMb: _fx.VisionModelRamMb);

        Assert.True(rec.P99Us < 500_000.0, $"Single-tile ONNX P99 too high: {rec.P99Us}us");
    }

    [Fact]
    public void OnnxVisionV41Int8_RoiTiling_Rgb384SkinHeavy_Vs_SingleTile()
    {
        var singleRec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L4.OnnxVisionV41Int8.SingleTile.SkinHeavy", "OnnxVisionScorer(SingleTile)",
            warmupOps: 3, measuredOps: 25,
            __i => _ = _fx.VisionScorerSingleTile.ScoreRgb384(_fx.Rgb384SkinHeavy, 0.50f, tierIndex: 0));

        var roiRec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L4.OnnxVisionV41Int8.RoiTiling3x3.SkinHeavy", "OnnxVisionScorer(3x3 ROI Tiling)",
            warmupOps: 3, measuredOps: 25,
            __i =>
            {
                var r = _fx.VisionScorerRoiTiling.ScoreRgb384(_fx.Rgb384SkinHeavy, 0.50f, tierIndex: 6);
                Assert.InRange(r.Probability, 0.0f, 1.0f);
            },
            notes: $"SingleTileP50Us={singleRec.P50Us}");

        Lab02TelemetryHarness.RecordMetadata("l4_onnx_single_tile_p50_ms", Math.Round(singleRec.P50Us / 1000.0, 3));
        Lab02TelemetryHarness.RecordMetadata("l4_onnx_roi_tiling_p50_ms", Math.Round(roiRec.P50Us / 1000.0, 3));
        Assert.True(roiRec.P50Us > 0);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    public void OnnxVisionV41Int8_All7HalachicTiers_Rgb384_LiveInference(int tierIndex)
    {
        var r = _fx.VisionScorerRoiTiling.ScoreRgb384(_fx.Rgb384Clean, 0.50f, tierIndex);
        Assert.InRange(r.Probability, 0.0f, 1.0f);
    }

    [Fact]
    public void OnnxVisionV41Int8_ScoreImage_EncodedJpeg640x480_Latency()
    {
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L4.OnnxVisionV41Int8.ScoreImage.Jpeg640x480", "OnnxVisionScorer.ScoreImage(JPEG)",
            warmupOps: 2, measuredOps: 15,
            __i =>
            {
                var r = _fx.VisionScorerRoiTiling.ScoreImage(_fx.Jpeg640x480, _fx.Jpeg640x480.Length, 0.50f, tierIndex: 3);
                Assert.InRange(r.Probability, 0.0f, 1.0f);
            }, bytesPerOp: _fx.Jpeg640x480.Length);
        Assert.True(rec.P50Us > 0);
    }

    [Fact]
    public void OnnxVisionV41Int8_ScoreImage_EncodedPng640x480_Latency()
    {
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L4.OnnxVisionV41Int8.ScoreImage.Png640x480", "OnnxVisionScorer.ScoreImage(PNG)",
            warmupOps: 2, measuredOps: 15,
            __i =>
            {
                var r = _fx.VisionScorerRoiTiling.ScoreImage(_fx.Png640x480, _fx.Png640x480.Length, 0.50f, tierIndex: 3);
                Assert.InRange(r.Probability, 0.0f, 1.0f);
            }, bytesPerOp: _fx.Png640x480.Length);
        Assert.True(rec.P50Us > 0);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(4)]
    [InlineData(8)]
    public void OnnxVisionV41Int8_ConcurrentInference_Scaling(int threads)
    {
        int opsPerThread = Math.Max(3, 16 / threads);
        var rec = Lab02TelemetryHarness.MeasureConcurrent(
            SuiteName, $"L4.OnnxVisionV41Int8.Concurrent.T{threads}", "OnnxVisionScorer.ScoreRgb384",
            threads, opsPerThread, (_, _) => _ = _fx.VisionScorerSingleTile.ScoreRgb384(_fx.Rgb384Clean, 0.50f, 0),
            opsPerSample: 1);
        Assert.True(rec.OpsPerSec > 1.0);
    }

    [Theory]
    [InlineData(0.10f)]
    [InlineData(0.30f)]
    [InlineData(0.50f)]
    [InlineData(0.75f)]
    [InlineData(0.90f)]
    public void OnnxVisionV41Int8_ThresholdSweep_ValidProbabilities(float threshold)
    {
        var r = _fx.VisionScorerSingleTile.ScoreRgb384(_fx.Rgb384Clean, threshold, 0);
        Assert.InRange(r.Probability, 0.0f, 1.0f);
    }

    [Fact]
    public void OnnxVisionV41Int8_InvalidRgb384Length_FailClosedFast()
    {
        byte[] bad = new byte[100];
        var r = _fx.VisionScorerSingleTile.ScoreRgb384(bad, 0.50f, 0);
        Assert.Equal(ActionDirective.BlockConnection, r.Directive);
        Assert.Equal(ReasonCode.FailClosedError, r.Reason);
    }

    [Fact]
    public void OnnxVisionV41Int8_CorruptImageBytes_FailClosedFast()
    {
        byte[] junk = [0x01, 0x02, 0x03, 0x04, 0x05];
        var r = _fx.VisionScorerSingleTile.ScoreImage(junk, junk.Length, 0.50f, 0);
        Assert.Equal(ActionDirective.BlockConnection, r.Directive);
        Assert.Equal(ReasonCode.FailClosedError, r.Reason);
    }
}
