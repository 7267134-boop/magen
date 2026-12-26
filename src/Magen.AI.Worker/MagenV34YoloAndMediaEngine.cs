using System;
using System.Buffers;
using System.Collections.Generic;
using Microsoft.ML.OnnxRuntime;
using Microsoft.ML.OnnxRuntime.Tensors;

namespace Magen.AI.Worker;

/// <summary>
/// Magen 3.4 Production Engine for:
/// 1. 1-Class YOLOv11n (`[1, 5, 2100]`) Person-Only Detector with Lazy On-Demand Loading + Shared OrtEnv.
/// 2. Canonical Media Preprocessor: Anti-Decompression-Bomb gate, Texture-Flatness Gate, Extreme-AR 3-Tile coordinates.
/// 3. Lean Single-Vision Meta-Combiner v3.4 (18 features with explicit Missing Modality flags).
/// </summary>
/// <remarks>
/// SCR-20261226-23 (LOW-66): ACTIVE production YOLO-1C ROI person-gate engine referenced by
/// VisionScorers.cs and WorkerLoop.cs (retained and NOT archival).
/// </remarks>
public sealed class MagenV34YoloAndMediaEngine : IDisposable
{
    public static readonly int MaxSafeImagePixels = 36_000_000; // 36 MP Anti-Decompression-Bomb cap
    public static readonly double MaxSafeCompressionRatio = 100.0;

    private static readonly string[] YoloPrimaryOutputNames = { "output0" };
    private readonly string _yoloModelPath;
    private byte[]? _verifiedModelBytes;
    private readonly object _yoloLock = new();
    private InferenceSession? _lazyYoloSession;
    private string? _cachedInputName;
    private string[]? _cachedOutputNames;
    private bool _disposed;

    public MagenV34YoloAndMediaEngine(string yoloModelPath)
    {
        _yoloModelPath = yoloModelPath;
    }

    /// <summary>
    /// [SCR-20261214-16] TOCTOU-free constructor taking already-verified Ed25519 ONNX bytes directly in memory.
    /// </summary>
    public MagenV34YoloAndMediaEngine(byte[] verifiedModelBytes)
    {
        if (verifiedModelBytes is null || verifiedModelBytes.Length == 0)
            throw new ArgumentException("Verified YOLO ONNX bytes are required.", nameof(verifiedModelBytes));
        _yoloModelPath = string.Empty;
        _verifiedModelBytes = verifiedModelBytes;
    }

    public bool IsYoloLoaded => Volatile.Read(ref _lazyYoloSession) is not null;

    /// <summary>Anti-Decompression-Bomb Header-First Gate (fails fast before bitmap allocation).</summary>
    public static bool ValidateMediaHeader(int width, int height, long compressedBytes)
    {
        if (width <= 0 || height <= 0 || compressedBytes <= 0) return false;
        long pixels = (long)width * height;
        if (pixels > MaxSafeImagePixels) return false;
        double uncompressedRgb = pixels * 3.0;
        if (uncompressedRgb / compressedBytes > MaxSafeCompressionRatio) return false;
        return true;
    }

    /// <summary>Computes overlapping square tile windows for extreme aspect ratios (AR > 2.0 or AR < 0.5).</summary>
    public static List<(int X, int Y, int W, int H)> ComputeCanonicalTiles(int width, int height)
    {
        double ar = width / Math.Max(1.0, (double)height);
        var tiles = new List<(int, int, int, int)>(3);
        if (ar > 2.0)
        {
            int tile = height;
            tiles.Add((0, 0, tile, tile));
            tiles.Add((Math.Max(0, (width - tile) / 2), 0, tile, tile));
            tiles.Add((Math.Max(0, width - tile), 0, tile, tile));
        }
        else if (ar < 0.5)
        {
            int tile = width;
            tiles.Add((0, 0, tile, tile));
            tiles.Add((0, Math.Max(0, (height - tile) / 2), tile, tile));
            tiles.Add((0, Math.Max(0, height - tile), tile, tile));
        }
        else
        {
            tiles.Add((0, 0, width, height));
        }
        return tiles;
    }

    /// <summary>Texture-Entropy Floor Gate: detects solid/flat skin-tone walls/sand/wood without human contours.</summary>
    public static bool IsFlatTextureRgb128(ReadOnlySpan<byte> rgb128)
    {
        if (rgb128.Length < 128 * 128 * 3) return false;
        var gray = ArrayPool<float>.Shared.Rent(128 * 128);
        try
        {
        for (int i = 0; i < 128 * 128; i++)
            gray[i] = 0.299f * rgb128[i * 3] + 0.587f * rgb128[i * 3 + 1] + 0.114f * rgb128[i * 3 + 2];

        double sum = 0, sumSq = 0;
        int n = 0, edgeCount = 0;
        for (int y = 1; y < 127; y++)
        {
            int row = y * 128;
            for (int x = 1; x < 127; x++)
            {
                int idx = row + x;
                float lap = -4f * gray[idx] + gray[idx - 1] + gray[idx + 1] + gray[idx - 128] + gray[idx + 128];
                sum += lap;
                sumSq += (double)lap * lap;
                float gx = (gray[idx + 1] - gray[idx - 1]) * 2f;
                float gy = (gray[idx + 128] - gray[idx - 128]) * 2f;
                if (MathF.Sqrt(gx * gx + gy * gy) > 35.0f) edgeCount++;
                n++;
            }
        }
        double mean = sum / n;
        double lapVar = (sumSq / n) - (mean * mean);
        double edgeDens = (double)edgeCount / n;
        return lapVar < 35.0 && edgeDens < 0.035;
        }
        finally
        {
            ArrayPool<float>.Shared.Return(gray);
        }
    }

    /// <summary>
    /// Extracts max person confidence from YOLO anchor confidences; returns <see cref="float.NaN"/>
    /// fail-closed on any non-finite element (SCR-20261225-15, MED-57).
    /// </summary>
    internal static float ExtractMaxPersonConfidence(ReadOnlySpan<float> confidences, float confThreshold)
    {
        float maxConf = 0f;
        for (int a = 0; a < confidences.Length; a++)
        {
            float c = confidences[a];
            if (!float.IsFinite(c))
                return float.NaN;
            if (c > maxConf) maxConf = c;
        }
        return maxConf >= confThreshold ? maxConf : 0f;
    }

    /// <summary>Lazily loads 1-Class YOLOv11n only on borderline Vision cases (saves 708ms Cold Start + RAM!).</summary>
    public float RunLazyYolo1ClassMaxPersonConf(DenseTensor<float> input320, float confThreshold = 0.25f)
    {
        // SCR-20261225-15 (MED-57): Serialize initialization, inference, and Dispose() under _yoloLock,
        // publish metadata BEFORE Volatile.Write(_lazyYoloSession), enforce ModelIntegrity on path constructor,
        // and fail closed (NaN) on non-finite YOLO outputs instead of returning 0f ("no person").
        lock (_yoloLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            var session = Volatile.Read(ref _lazyYoloSession);
            if (session is null)
            {
                using var opts = new SessionOptions
                {
                    GraphOptimizationLevel = GraphOptimizationLevel.ORT_ENABLE_ALL,
                    ExecutionMode = ExecutionMode.ORT_SEQUENTIAL,
                    IntraOpNumThreads = 1,
                    InterOpNumThreads = 1,
                    EnableCpuMemArena = false, // Prevents arena bloat for infrequent borderline calls
                };
                opts.AddSessionConfigEntry("session.use_env_allocators", "1");
                opts.AddSessionConfigEntry("session.intra_op.allow_spinning", "0");
                if (_verifiedModelBytes is not null)
                {
                    session = new InferenceSession(_verifiedModelBytes, opts);
                    _verifiedModelBytes = null; // Free raw buffer once ORT session owns weights
                }
                else
                {
                    if (!ModelIntegrity.TryLoadVerifiedModel(_yoloModelPath, out var verifiedBytes, out var err, requireSignature: true))
                        throw new InvalidOperationException($"YOLO model integrity verification failed: {err}");
                    session = new InferenceSession(verifiedBytes, opts);
                }

                using var e = session.InputMetadata.Keys.GetEnumerator();
                _cachedInputName = e.MoveNext() ? e.Current : "images";
                _cachedOutputNames = session.OutputMetadata.ContainsKey("output0")
                    ? YoloPrimaryOutputNames
                    : null;
                Volatile.Write(ref _lazyYoloSession, session);
            }

            var inputs = new[] { NamedOnnxValue.CreateFromTensor(_cachedInputName ?? "images", input320) };
            using var results = _cachedOutputNames is not null
                ? session.Run(inputs, _cachedOutputNames)
                : session.Run(inputs);
            var outTensor = results[0].AsTensor<float>();
            var dims = outTensor.Dimensions;
            // 1-Class Pruned YOLOv11n contract: [1, 5, 2100] -> rows 0..3 = cx,cy,w,h, row 4 = person_conf!
            if (dims.Length != 3 || dims[1] != 5)
                throw new InvalidOperationException($"Expected 1-Class YOLOv11n output [1,5,N], got [{string.Join(",", dims.ToArray())}].");

            int anchors = dims[2];
            float maxConf = 0f;
            for (int a = 0; a < anchors; a++)
            {
                float c = outTensor[0, 4, a];
                if (!float.IsFinite(c))
                    return float.NaN;
                if (c > maxConf) maxConf = c;
            }
            return maxConf >= confThreshold ? maxConf : 0f;
        }
    }

    /// <summary>Builds exact 18-feature input vector for Lean Single-Vision Meta-Combiner v3.4.</summary>
    public static float[] BuildMetaCombinerV34Features(
        float[]? visionProbs8, bool isFlatTexture,
        float? textBlockedProb, float? mdicScore, float? yoloPersonConf)
    {
        var f = new float[18];
        if (visionProbs8 != null && visionProbs8.Length == 8)
        {
            Array.Copy(visionProbs8, 0, f, 0, 8);
            float sens = visionProbs8[5] + visionProbs8[6] + visionProbs8[7];
            double ent = 0.0;
            for (int i = 0; i < 8; i++)
            {
                double p = Math.Max(1e-7, visionProbs8[i]);
                ent -= p * Math.Log(p);
            }
            f[8] = sens;
            f[9] = (float)(ent / Math.Log(8.0));
            f[10] = isFlatTexture ? 1.0f : 0.0f;
            f[14] = 1.0f; // has_vision
        }
        if (textBlockedProb.HasValue) { f[11] = textBlockedProb.Value; f[15] = 1.0f; } // has_text
        if (mdicScore.HasValue)       { f[12] = mdicScore.Value;       f[16] = 1.0f; } // has_mdic
        if (yoloPersonConf.HasValue)  { f[13] = yoloPersonConf.Value;  f[17] = 1.0f; } // has_yolo
        return f;
    }

    public void Dispose()
    {
        lock (_yoloLock)
        {
            _disposed = true;
            var session = Volatile.Read(ref _lazyYoloSession);
            Volatile.Write(ref _lazyYoloSession, null);
            _verifiedModelBytes = null;
            session?.Dispose();
        }
    }
}
