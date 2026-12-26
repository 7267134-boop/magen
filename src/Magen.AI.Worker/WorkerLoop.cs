namespace Magen.AI.Worker;

using System.Buffers;
using System.IO.MemoryMappedFiles;
using System.Security.AccessControl;
using System.Text;
using Magen.AI.Ipc;
using Magen.AI.Worker.Native;
using Magen.Shared;
using Microsoft.ML.OnnxRuntime;

/// <summary>
/// ONNX Runtime execution provider ladder: tries DirectML GPU/iGPU/NPU first
/// (with warmup), then automatically falls back to CPU on any adapter/driver/
/// AppContainer failure.
/// </summary>
internal static class OnnxSessionFactory
{
    public static InferenceSession CreateSession(
        byte[] modelBytes,
        Action<InferenceSession>? warmup,
        out string activeProvider)
    {
        // 1. Primary: DirectML (GPU / iGPU / NPU acceleration on Windows)
        try
        {
            using var dmlOptions = new SessionOptions
            {
                GraphOptimizationLevel = GraphOptimizationLevel.ORT_ENABLE_ALL,
                ExecutionMode = ExecutionMode.ORT_SEQUENTIAL,
                EnableMemoryPattern = false, // required by DirectML EP
                IntraOpNumThreads = 1,
                InterOpNumThreads = 1,
            };
            dmlOptions.AppendExecutionProvider_DML(0);

            var dmlSession = new InferenceSession(modelBytes, dmlOptions);
            try
            {
                warmup?.Invoke(dmlSession);
                activeProvider = "DirectML";
                return dmlSession;
            }
            catch
            {
                dmlSession.Dispose();
                throw;
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(
                $"[magen-ai] DirectML provider unavailable ({ex.GetType().Name}: {ex.Message}); falling back to CPU.");
        }

        // 2. Fallback: deterministic microsecond-optimized CPU execution provider.
        using var cpuOptions = new SessionOptions
        {
            GraphOptimizationLevel = GraphOptimizationLevel.ORT_ENABLE_ALL,
            ExecutionMode = ExecutionMode.ORT_SEQUENTIAL,
            IntraOpNumThreads = 1,
            InterOpNumThreads = 1,
        };
        cpuOptions.AddSessionConfigEntry("session.use_env_allocators", "1");
        cpuOptions.AddSessionConfigEntry("session.intra_op.allow_spinning", "0");
        var cpuSession = new InferenceSession(modelBytes, cpuOptions);
        try
        {
            warmup?.Invoke(cpuSession);
            activeProvider = "CPU";
            return cpuSession;
        }
        catch
        {
            cpuSession.Dispose();
            throw;
        }
    }
}

/// <summary>
/// WORKER MAIN LOOP — "DORMANT BUT READY" (Magen 2.3 — 1C-BUG-03, 1C-BUG-06, BUG-13, PERF-03).
/// Startup: awaits MMF header Magic initialization (BUG-13), auto-resolves v2 ONNX models
/// with verified vocab.txt (1C-BUG-03), releases LOH modelBytes immediately after session init (PERF-03),
/// and claims/commits slots via atomic CAS + JobId verification (1C-BUG-06) with zero FlushViewOfFile.
/// </summary>
internal static class WorkerMain
{
    private const int MaxSlotCount = 1024;
    private const int HeaderWaitMaxAttempts = 200; // up to 2s (200 * 10ms)

    internal static readonly string[] DefaultTextModelCandidates =
    {
        "text_dictabert_int8.onnx",
        "text_dictabert_v2_int8.onnx",
        "student_4096_v2_int8.onnx",
        "v3.6-production/student_4096_v2_int8.onnx"
    };

    internal static readonly string[] DefaultVisionModelCandidates =
    {
        "magen-vision-v7.0-ultra-int8-fast.onnx",
        "magen-vision-v7.0-ultra-fp32.onnx",
        "magen-vision-v6.0-ultra-int8-fast.onnx",
        "magen-vision-v6.0-ultra-fp32.onnx",
        "magen-vision-v5.5-ultra-int8-fast.onnx",
        "magen-vision-v5.5-ultra-w8a16.onnx",
        "magen-vision-v4.7-ultra-fp32.onnx",
        "v3.6-production/magen-vision-v4.7-ultra-fp32.onnx",
        "vision_mobilenetv3_v4_2_int8.onnx",
        "vision_mobilenetv3_v4_1_qa_int8.onnx"
    };

    internal static readonly string[] DefaultYoloModelCandidates =
    {
        "yolo11n_person1c_roi_320_int8.onnx",
        "v3.6-production/yolo11n_person1c_roi_320_int8.onnx"
    };

    public static Task<int> RunAsync(string[] args) =>
        Task.Factory.StartNew(() => RunCoreSync(args), CancellationToken.None,
            TaskCreationOptions.LongRunning, TaskScheduler.Default);

    // LOW-22 (SCR-20261226-21): Keep LongRunning worker on its dedicated OS thread instead of hopping onto ThreadPool after Task.Delay.
    private static int RunCoreSync(string[] args)
    {
        var ringName = RingProtocol.RingName;
        for (var i = 0; i < args.Length - 1; i++)
            if (args[i] == "--ring") ringName = args[i + 1];

        MemoryMappedFile? mmf = null;
        for (var attempt = 0; attempt < 50 && mmf is null; attempt++)
        {
            try { mmf = MemoryMappedFile.OpenExisting(ringName, MemoryMappedFileRights.ReadWrite); }
            catch (FileNotFoundException) { Thread.Sleep(200); }
        }
        if (mmf is null) return 2; // no ring => nothing to serve

        using var _ = mmf;
        using var acc = mmf.CreateViewAccessor();

        // HIGH-41: Refuse undersized mappings BEFORE reading header fields (OffMagic / OffSlotCount).
        if (acc.Capacity < RingProtocol.HeaderSize)
            return 3;

        // BUG-13: Wait cleanly for producer EnsureHeader to publish Magic before reading OffSlotCount.
        if (!WaitForHeaderMagic(acc, HeaderWaitMaxAttempts))
            return 3;

        var slotCount = acc.ReadInt32(RingProtocol.OffSlotCount);
        // HIGH-41 / SCR-20261221-02: Verify acc.Capacity >= RingProtocol.TotalBytes(slotCount)
        // BEFORE EnsureHeader or any NativeRingAtomics unmanaged pointer arithmetic.
        if (!HasSufficientRingCapacity(acc.Capacity, slotCount) ||
            !RingProtocol.EnsureHeader(acc, slotCount))
        {
            return 3; // undersized mapping, schema or slot-count mismatch => refuse
        }

        // PRE-LOADING: both models load ONCE at startup and are disposed on exit.
        using var textScorer = CreateTextScorer();
        using var visionScorer = CreateVisionScorer();

        // PERF-03: Reclaim LOH modelBytes buffers immediately after ONNX Runtime copies weights into native arenas.
        GC.Collect(2, GCCollectionMode.Optimized, blocking: false);

        using var jobReady = OpenWorkerEvent(RingProtocol.JobReadyEventName(ringName));
        using var shutdown = OpenWorkerEvent(RingProtocol.ShutdownEventName(ringName));
        using var resultReady = OpenWorkerEvent(RingProtocol.ResultReadyEventName(ringName));

        var slotResultEvents = new EventWaitHandle?[slotCount];
        for (var i = 0; i < slotCount; i++)
        {
            try
            {
                slotResultEvents[i] = OpenWorkerEvent(RingProtocol.SlotResultEventName(ringName, i));
            }
            catch
            {
                slotResultEvents[i] = null; // core side still polls status
            }
        }

        try
        {
            WaitHandle[] handles = { jobReady, shutdown };

            while (true)
            {
                if (acc.ReadInt32(RingProtocol.OffShutdown) != 0) return 0;

                var slot = FindAndClaimFilledSlot(acc, slotCount);
                if (slot < 0)
                {
                    switch (WaitHandle.WaitAny(handles, TimeSpan.FromMilliseconds(50)))
                    {
                        case 1: return 0; // shutdown event
                        case WaitHandle.WaitTimeout: continue; // recheck shutdown flag
                    }
                    continue;
                }

                if (RunInference(acc, slot, textScorer, visionScorer))
                    SignalResultReady(slotResultEvents, resultReady, slot);
            }
        }
        finally
        {
            for (var i = 0; i < slotResultEvents.Length; i++)
            {
                slotResultEvents[i]?.Dispose();
                slotResultEvents[i] = null;
            }
        }
    }

    /// <summary>Validates slotCount bounds and mapped MMF capacity before raw pointer CAS (HIGH-41).</summary>
    internal static bool HasSufficientRingCapacity(long capacity, int slotCount)
    {
        if (slotCount <= 0 || slotCount > MaxSlotCount || capacity <= 0)
            return false;
        return capacity >= RingProtocol.TotalBytes(slotCount);
    }

    /// <summary>Returns false for incompatible 4096-dim student text models passed to OnnxTextScorer (HIGH-39).</summary>
    internal static bool IsCompatibleOnnxTextScorerCandidate(string candidateNameOrPath)
    {
        if (string.IsNullOrWhiteSpace(candidateNameOrPath))
            return false;
        var fileName = Path.GetFileName(candidateNameOrPath);
        return !fileName.Contains("student_4096", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Compares a calibration JSON file against its .sha256 sidecar (CRIT-08).</summary>
    internal static bool ValidateCalibrationDigestParity(
        string jsonPath,
        string sha256Path,
        out string actualSha256,
        out string expectedSha256,
        out string error)
    {
        actualSha256 = string.Empty;
        expectedSha256 = string.Empty;
        error = string.Empty;
        if (!File.Exists(jsonPath))
        {
            error = $"Calibration file not found: {jsonPath}";
            return false;
        }
        if (!File.Exists(sha256Path))
        {
            error = $"Calibration SHA-256 sidecar not found: {sha256Path}";
            return false;
        }
        actualSha256 = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(jsonPath))).ToLowerInvariant();
        var line = File.ReadLines(sha256Path).FirstOrDefault()?.Trim() ?? string.Empty;
        var sp = line.IndexOfAny(new[] { ' ', '\t' });
        expectedSha256 = (sp > 0 ? line[..sp] : line).ToLowerInvariant();
        if (expectedSha256.Length != 64)
        {
            error = "Calibration SHA-256 sidecar malformed.";
            return false;
        }
        if (!string.Equals(actualSha256, expectedSha256, StringComparison.OrdinalIgnoreCase))
        {
            error = $"Calibration SHA-256 mismatch (actual={actualSha256}, expected={expectedSha256}). Offline Ed25519 re-sign required.";
            return false;
        }
        return true;
    }

    internal static bool WaitForHeaderMagic(MemoryMappedViewAccessor acc, int maxAttempts)
    {
        for (var i = 0; i < maxAttempts; i++)
        {
            Thread.MemoryBarrier();
            if (acc.ReadInt32(RingProtocol.OffMagic) == RingProtocol.Magic)
                return true;
            Thread.Sleep(10);
        }
        return false;
    }

    /// <summary>
    /// Validates and resolves a model or companion file path strictly inside
    /// <c>AppContext.BaseDirectory/models</c>. Rejects rooted paths, drive-relative paths,
    /// UNC paths, directory traversal segments (".."), bare directory targets, and symlinks.
    /// </summary>
    internal static bool TryResolveModelPath(
        string? envValue,
        string defaultFileName,
        out string resolvedPath,
        out string error)
    {
        resolvedPath = string.Empty;
        error = string.Empty;

        var modelsRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "models"));
        var modelsRootWithSep = Path.EndsInDirectorySeparator(modelsRoot)
            ? modelsRoot
            : modelsRoot + Path.DirectorySeparatorChar;

        var candidate = string.IsNullOrWhiteSpace(envValue) ? defaultFileName : envValue.Trim();

        if (Path.IsPathRooted(candidate) ||
            candidate.StartsWith("\\\\", StringComparison.Ordinal) ||
            candidate.StartsWith("//", StringComparison.Ordinal) ||
            candidate.IndexOf('\0') >= 0 ||
            candidate.Contains("..", StringComparison.Ordinal) ||
            candidate.IndexOf(':') >= 0)
        {
            error = $"rejected rooted or traversal model path '{candidate}'";
            return false;
        }

        var normalizedCandidate = candidate.Replace('\\', '/');
        var combined = normalizedCandidate.StartsWith("models/", StringComparison.OrdinalIgnoreCase)
            ? Path.Combine(AppContext.BaseDirectory, candidate)
            : Path.Combine(modelsRoot, candidate);

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(combined);
        }
        catch (Exception ex)
        {
            error = $"invalid model path '{candidate}': {ex.Message}";
            return false;
        }

        if (!fullPath.StartsWith(modelsRootWithSep, StringComparison.OrdinalIgnoreCase) ||
            fullPath.Length <= modelsRootWithSep.Length)
        {
            error = $"model path '{candidate}' escapes models directory";
            return false;
        }

        try
        {
            // LOW-22 (SCR-20261226-21): Reject reparse points / symlinks on ANY intermediate directory segment from modelsRoot to target.
            string curCheck = Path.GetDirectoryName(fullPath) ?? modelsRoot;
            while (!string.IsNullOrEmpty(curCheck) &&
                   curCheck.Length >= modelsRoot.Length &&
                   curCheck.StartsWith(modelsRoot, StringComparison.OrdinalIgnoreCase))
            {
                if (Directory.Exists(curCheck) &&
                    (File.GetAttributes(curCheck) & FileAttributes.ReparsePoint) != 0)
                {
                    error = $"model path '{candidate}' traverses a reparse-point directory";
                    return false;
                }
                if (string.Equals(curCheck.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
                                  modelsRoot.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
                                  StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }
                curCheck = Path.GetDirectoryName(curCheck) ?? string.Empty;
            }
            if (File.Exists(fullPath) &&
                (File.GetAttributes(fullPath) & FileAttributes.ReparsePoint) != 0)
            {
                error = $"model path '{candidate}' is a reparse point / symlink";
                return false;
            }
        }
        catch (Exception ex)
        {
            error = $"unable to inspect model path '{candidate}': {ex.Message}";
            return false;
        }

        resolvedPath = fullPath;
        return true;
    }

    /// <summary>
    /// Auto-resolves the best available model from an ordered fallback ladder (1C-BUG-03 / Wave 44):
    /// explicit env var first (strictly validated; if the explicit safe path exists it is used directly,
    /// and if it is absent on disk, falls back to the ordered ladder of installed signed models).
    /// </summary>
    internal static bool TryResolveModelFromLadder(
        string? envValue,
        string[] candidateFileNames,
        out string resolvedPath,
        out string error)
    {
        if (!string.IsNullOrWhiteSpace(envValue))
        {
            if (!TryResolveModelPath(envValue, candidateFileNames[0], out var envResolved, out error))
            {
                resolvedPath = string.Empty;
                return false;
            }
            if (File.Exists(envResolved))
            {
                resolvedPath = envResolved;
                error = string.Empty;
                return true;
            }
            // Explicit safe env path does not exist on this machine -> try fallback ladder before reporting missing.
            foreach (var candidate in candidateFileNames)
            {
                if (TryResolveModelPath(null, candidate, out var path, out _) && File.Exists(path))
                {
                    Console.Error.WriteLine(
                        $"[magen-ai] Configured model '{envValue}' not found; falling back to installed '{candidate}'.");
                    resolvedPath = path;
                    error = string.Empty;
                    return true;
                }
            }
            resolvedPath = envResolved;
            error = string.Empty;
            return true;
        }

        foreach (var candidate in candidateFileNames)
        {
            if (TryResolveModelPath(null, candidate, out var path, out _) && File.Exists(path))
            {
                resolvedPath = path;
                error = string.Empty;
                return true;
            }
        }

        // Fall back to first candidate path for clear diagnostic logging.
        return TryResolveModelPath(null, candidateFileNames[0], out resolvedPath, out error);
    }

    /// <summary>
    /// Enumerates all existing, safe, non-duplicate candidate paths in priority order (env var first,
    /// then fallback ladder) for graceful runtime ONNX fallback if an opset/EP fails on a given VM.
    /// </summary>
    private static List<string> CollectExistingLadderPaths(string primaryPath, string[] candidateFileNames)
    {
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(primaryPath) && File.Exists(primaryPath) && seen.Add(primaryPath))
            result.Add(primaryPath);

        foreach (var candidate in candidateFileNames)
        {
            if (TryResolveModelPath(null, candidate, out var path, out _) &&
                File.Exists(path) &&
                seen.Add(path))
            {
                result.Add(path);
            }
        }
        return result;
    }

    /// <summary>
    /// Resolves and initializes the text payload scorer (1C-BUG-03 / AI-01).
    /// </summary>
    /// <remarks>
    /// What: Returns FailClosedPayloadScorer when an existing on-disk model fails integrity verification.
    /// How: Distinguishes missing model files (baseline fallback) from present-but-tampered files (fail-closed).
    /// Why: Prevents an attacker from forcing a silent downgrade to the 6-word HashBaselineScorer by corrupting a model or signature.
    /// </remarks>
    internal static IPayloadScorer CreateTextScorer()
    {
        if (!TryResolveModelFromLadder(
            Environment.GetEnvironmentVariable("MAGEN_TEXT_MODEL"),
            DefaultTextModelCandidates,
            out var modelPath,
            out var pathError))
        {
            Console.Error.WriteLine($"[magen-ai] TEXT MODEL PATH REJECTED: {pathError}. Using baseline scorer.");
            #if DEBUG
        return new HashBaselineScorer();
#else
        return new FailClosedPayloadScorer();
#endif
        }

        if (!File.Exists(modelPath))
            #if DEBUG
        return new HashBaselineScorer();
#else
        return new FailClosedPayloadScorer();
#endif

        if (!TryLoadVerifiedModel(modelPath, out var primaryModelBytes))
            return new FailClosedPayloadScorer();

        // 1C-BUG-03: Pre-verify companion vocab.txt via ModelIntegrity.VerifyCompanionFile
        // so OnnxTextScorer receives TOCTOU-free verified bytes instead of skipping signature checks.
        byte[]? verifiedVocabBytes = null;
        var vocabEnv = Environment.GetEnvironmentVariable("MAGEN_BERT_VOCAB_PATH");
        if (TryResolveModelPath(vocabEnv, "vocab.txt", out var vocabPath, out var vocabPathErr))
        {
            if (File.Exists(vocabPath))
            {
                if (ModelIntegrity.VerifyCompanionFile(vocabPath, out var verifiedVocab, out var vocabErr))
                {
                    verifiedVocabBytes = verifiedVocab;
                }
                else
                {
                    Console.Error.WriteLine($"[magen-ai] VOCAB REJECTED '{vocabPath}': {vocabErr}.");
                }
            }
        }
        else
        {
            Console.Error.WriteLine($"[magen-ai] VOCAB PATH REJECTED: {vocabPathErr}.");
        }

        // Wave 44: Try primary cryptographically-verified text model first; if ONNX Runtime throws on
        // opset/EP mismatch, gracefully step down to the next cryptographically-verified model in the ladder.
        var orderedPaths = CollectExistingLadderPaths(modelPath, DefaultTextModelCandidates);
        for (int i = 0; i < orderedPaths.Count; i++)
        {
            var candidatePath = orderedPaths[i];
            if (!IsCompatibleOnnxTextScorerCandidate(candidatePath))
            {
                Console.Error.WriteLine(
                    $"[magen-ai] Skipping incompatible 4096-dim text model '{Path.GetFileName(candidatePath)}' in OnnxTextScorer (HIGH-39).");
                continue;
            }
            byte[] modelBytes;
            if (i == 0)
            {
                modelBytes = primaryModelBytes;
            }
            else if (!TryLoadVerifiedModel(candidatePath, out modelBytes))
            {
                continue;
            }

            try
            {
                var scorer = verifiedVocabBytes is not null
                    ? new OnnxTextScorer(modelBytes, verifiedVocabBytes)
                    : new OnnxTextScorer(modelBytes);

                // PERF-03: Release large LOH modelBytes/vocabBytes references immediately after init.
                primaryModelBytes = Array.Empty<byte>();
                modelBytes = Array.Empty<byte>();
                verifiedVocabBytes = null;
                return scorer;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine(
                    $"[magen-ai] TEXT MODEL LOAD FAILED for '{Path.GetFileName(candidatePath)}': {ex.Message}.");
            }
        }
        #if DEBUG
        return new HashBaselineScorer();
#else
        return new FailClosedPayloadScorer();
#endif
    }

    /// <summary>
    /// Vision stage-3 scorer: auto-resolves v2 ONNX session when verified weights exist (1C-BUG-03),
    /// and returns <see cref="FailClosedVisionScorer"/> if an existing model fails integrity verification (AI-01).
    /// </summary>
    internal static IVisionScorer CreateVisionScorer()
    {
        if (!TryResolveModelFromLadder(
            Environment.GetEnvironmentVariable("MAGEN_VISION_MODEL"),
            DefaultVisionModelCandidates,
            out var modelPath,
            out var pathError))
        {
            Console.Error.WriteLine($"[magen-ai] VISION MODEL PATH REJECTED: {pathError}. Using heuristic scorer.");
            #if DEBUG
        return new HeuristicVisionScorer();
#else
        return new FailClosedVisionScorer();
#endif
        }

        if (!File.Exists(modelPath))
            #if DEBUG
        return new HeuristicVisionScorer();
#else
        return new FailClosedVisionScorer();
#endif

        if (!TryLoadVerifiedModel(modelPath, out var primaryModelBytes))
            return new FailClosedVisionScorer();

        // Wave 44: Try primary cryptographically-verified vision model first; if ONNX Runtime fails
        // to initialize (e.g., opset/provider/hardware incompatibility on a VM), gracefully fall back
        // to the next cryptographically-verified non-legacy model on disk.
        var orderedPaths = CollectExistingLadderPaths(modelPath, DefaultVisionModelCandidates);
        for (int i = 0; i < orderedPaths.Count; i++)
        {
            var candidatePath = orderedPaths[i];
            byte[] modelBytes;
            if (i == 0)
            {
                modelBytes = primaryModelBytes;
            }
            else if (!TryLoadVerifiedModel(candidatePath, out modelBytes))
            {
                continue;
            }

            try
            {
                var policyTable = LoadSignedCalibrationTable(candidatePath, out var calibrationTampered);
#if !DEBUG
                // CRIT-08 / SCR-20261221-02: In Release builds, a present-but-invalid calibration table
                // MUST Fail-Closed instead of silently downgrading to VisionTierPolicyTable.Default.
                if (calibrationTampered)
                {
                    Console.Error.WriteLine("[magen-ai] CALIBRATION INTEGRITY FAILURE in Release — returning FailClosedVisionScorer.");
                    return new FailClosedVisionScorer();
                }
#else
                _ = calibrationTampered;
#endif
                var yoloEngine = TryCreateVerifiedYoloEngine(candidatePath);
                var scorer = new OnnxVisionScorer(
                    modelBytes,
                    policyTable,
                    yoloEngine,
                    ownsYoloEngine: yoloEngine is not null);
                primaryModelBytes = Array.Empty<byte>();
                modelBytes = Array.Empty<byte>(); // PERF-03
                return scorer;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine(
                    $"[magen-ai] VISION MODEL LOAD FAILED for '{Path.GetFileName(candidatePath)}': {ex.Message}.");
            }
        }
        #if DEBUG
        return new HeuristicVisionScorer();
#else
        return new FailClosedVisionScorer();
#endif
    }

    /// <summary>
    /// HIGH-92 (SCR-20261222-10): Explicit observability status for the companion YOLO-1C person gate.
    /// </summary>
    internal enum YoloGateStatus
    {
        Uninitialized = 0,
        Active = 1,
        MissingModel = 2,
        PathRejected = 3,
        IntegrityFailure = 4,
        InitFailed = 5
    }

    internal static YoloGateStatus LastYoloGateStatus { get; private set; } = YoloGateStatus.Uninitialized;
    internal static string LastYoloGateDiagnostic { get; private set; } = string.Empty;

    /// <summary>
    /// [SCR-20261214-14] + HIGH-92 (SCR-20261222-10):
    /// What: Resolves and cryptographically verifies the companion YOLO-1C person detector with explicit
    ///       status/diagnostic reporting instead of silent disablement.
    /// How:  Searches MAGEN_YOLO_MODEL or DefaultYoloModelCandidates under the vision model directory,
    ///       enforces requireSignature: true (Ed25519 + SHA-256), and records LastYoloGateStatus + stderr warning
    ///       on any degradation.
    /// Why:  Prevents silent production degradation of the non-human false-positive gate while keeping
    ///       Release Fail-Closed with zero unsigned-model bypasses (Rule10).
    /// </summary>
    internal static MagenV34YoloAndMediaEngine? TryCreateVerifiedYoloEngine(string visionModelPath)
    {
        try
        {
            var envPath = Environment.GetEnvironmentVariable("MAGEN_YOLO_MODEL");
            string? candidatePath = null;
            if (!string.IsNullOrWhiteSpace(envPath))
            {
                if (!TryResolveModelPath(envPath, DefaultYoloModelCandidates[0], out var safeYoloPath, out var pathError))
                {
                    LastYoloGateStatus = YoloGateStatus.PathRejected;
                    LastYoloGateDiagnostic = pathError;
                    Console.Error.WriteLine($"[magen-ai] [CRITICAL-DEGRADATION] YOLO-1C PATH REJECTED (Fail-Closed): {pathError}");
                    return null;
                }
                candidatePath = safeYoloPath;
            }
            else if (!string.IsNullOrWhiteSpace(visionModelPath))
            {
                var dir = Path.GetDirectoryName(visionModelPath);
                if (!string.IsNullOrEmpty(dir))
                {
                    foreach (var name in DefaultYoloModelCandidates)
                    {
                        var p = Path.Combine(dir, name);
                        if (File.Exists(p))
                        {
                            candidatePath = p;
                            break;
                        }
                    }
                }
            }

            if (string.IsNullOrWhiteSpace(candidatePath) || !File.Exists(candidatePath))
            {
                LastYoloGateStatus = YoloGateStatus.MissingModel;
                LastYoloGateDiagnostic = $"Companion YOLO-1C model not found near '{visionModelPath}'.";
                Console.Error.WriteLine($"[magen-ai] [CRITICAL-DEGRADATION] YOLO-1C GATE INACTIVE (Fail-Closed): {LastYoloGateDiagnostic}");
                return null;
            }

            if (!ModelIntegrity.TryLoadVerifiedModel(candidatePath, out var verifiedYoloBytes, out var error, requireSignature: true))
            {
                LastYoloGateStatus = YoloGateStatus.IntegrityFailure;
                LastYoloGateDiagnostic = $"'{candidatePath}' failed integrity check: {error}";
                Console.Error.WriteLine($"[magen-ai] [CRITICAL-DEGRADATION] YOLO-1C GATE DISABLED (Fail-Closed): {LastYoloGateDiagnostic}");
                return null;
            }

            var engine = new MagenV34YoloAndMediaEngine(verifiedYoloBytes);
            LastYoloGateStatus = YoloGateStatus.Active;
            LastYoloGateDiagnostic = $"Verified Ed25519 YOLO-1C active from '{candidatePath}'.";
            return engine;
        }
        catch (Exception ex)
        {
            LastYoloGateStatus = YoloGateStatus.InitFailed;
            LastYoloGateDiagnostic = ex.Message;
            Console.Error.WriteLine($"[magen-ai] [CRITICAL-DEGRADATION] YOLO-1C GATE INIT FAILED (Fail-Closed): {ex.Message}");
            return null;
        }
    }

    private static bool TryLoadVerifiedModel(string modelPath, out byte[] modelBytes)
    {
        if (ModelIntegrity.TryLoadVerifiedModel(modelPath, out modelBytes, out var error, requireSignature: true))
            return true;

        Console.Error.WriteLine(
            $"[magen-ai] MODEL REJECTED '{modelPath}': {error}. " +
            "Falling back to baseline scorer (fail-safe).");
        return false;
    }

    /// <summary>
    /// Atomically claims a Filled slot via Interlocked.CompareExchange (Filled -> Processing)
    /// directly in shared memory (1C-BUG-06).
    /// </summary>
    private static int _nextScanSlot;

    internal static int FindAndClaimFilledSlot(MemoryMappedViewAccessor acc, int slotCount)
    {
        if (slotCount <= 0) return -1;
        // CrossWave IPC-05: Round-robin cursor prevents starvation of high-indexed slots under heavy contention.
        int start = (int)((uint)Interlocked.Increment(ref _nextScanSlot) % (uint)slotCount);
        for (var offset = 0; offset < slotCount; offset++)
        {
            int i = (start + offset) % slotCount;
            if (RingProtocol.ReadStatus(acc, i) != (int)SlotStatus.Filled) continue;
            if (NativeRingAtomics.TryCompareExchangeStatus(
                acc, i, (int)SlotStatus.Filled, (int)SlotStatus.Processing))
            {
                return i;
            }
        }
        return -1;
    }

    private static void SignalResultReady(
        EventWaitHandle?[] slotResultEvents,
        EventWaitHandle resultReady,
        int slot)
    {
        try
        {
            if ((uint)slot < (uint)slotResultEvents.Length)
                slotResultEvents[slot]?.Set();
        }
        catch { /* core side still polls status */ }

        try
        {
            resultReady.Set();
        }
        catch { /* same fallback as above */ }
    }

    /// <summary>
    /// Runs RingProtocol v2 inference on a claimed Processing slot and commits the rich v2 verdict
    /// via <see cref="NativeRingAtomics.TryCommitVerdictV2"/> ONLY if JobId and Processing state are
    /// still intact (Magen 3.2 [R2-P0-01] &amp; [R2-P0-03]).
    /// </summary>
    /// <remarks>
    /// What: Full RingProtocol v2 consumer supporting Text, RawImage, Rgb384, Multimodal, and VideoKeyframeInspect.
    /// How:  Reads OffTextPayloadLength, OffMediaPayloadLength, OffIntensity (mapped to 1..7 Halachic tierIndex),
    ///       OffPriorLogOdds, OffBlockThreshold, OffMediaWidthOrCodec, and OffMediaHeightOrExtra; pools all
    ///       payload reads via ArrayPool; invokes IVisionScorer.ScoreRgb384 / 4-arg ScoreImage; commits via
    ///       NativeRingAtomics.TryCommitVerdictV2 (writing OffResultJobTag at offset 104).
    /// Why:  Eliminates v1/v2 IPC mismatch, CS0101/CS7036/CS0535/CS0103 build breaks, tierIndex=0 bug,
    ///       and 100% false-rejection of ContentTypeRgb384/Multimodal/VideoKeyframe jobs.
    /// </remarks>
    internal static bool RunInference(MemoryMappedViewAccessor acc, int slot,
        IPayloadScorer textScorer, IVisionScorer visionScorer)
    {
        var baseOffset = RingProtocol.StatusBase(slot);
        var claimedJobId = NativeRingAtomics.ReadJobId(acc, slot);
        var contentType = acc.ReadInt32(baseOffset + RingProtocol.OffContentType);
        var totalLength = acc.ReadInt32(baseOffset + RingProtocol.OffPayloadLength);
        var textLength = acc.ReadInt32(baseOffset + RingProtocol.OffTextPayloadLength);
        var mediaLength = acc.ReadInt32(baseOffset + RingProtocol.OffMediaPayloadLength);
        var rawIntensity = acc.ReadInt32(baseOffset + RingProtocol.OffIntensity);
        var priorLogOdds = acc.ReadSingle(baseOffset + RingProtocol.OffPriorLogOdds);
        var blockThreshold = acc.ReadSingle(baseOffset + RingProtocol.OffBlockThreshold);
        var mediaWidthOrCodec = acc.ReadUInt16(baseOffset + RingProtocol.OffMediaWidthOrCodec);
        var mediaHeightOrExtra = acc.ReadUInt16(baseOffset + RingProtocol.OffMediaHeightOrExtra);

        var effectiveThreshold = float.IsFinite(blockThreshold) && blockThreshold >= 0.05f && blockThreshold <= 0.95f
            ? blockThreshold
            : 0.5f;
        var safePriorLogOdds = float.IsFinite(priorLogOdds) ? priorLogOdds : 0f;
        var clampedIntensity = Math.Clamp(rawIntensity, 0, 100);
        // Canonical 1..7 Halachic tier index (BasicSafe=0 -> tier 1 ... MehadrinAbsolute=6 -> tier 7).
        var tierIndex = (int)HalachicModestyProfile.ResolveTier(clampedIntensity) + 1;

        // Backward-compatibility shim if a legacy test populated only OffPayloadLength.
        if (textLength == 0 && mediaLength == 0 && totalLength > 0)
        {
            if (contentType == RingProtocol.ContentTypeText)
                textLength = totalLength;
            else if (contentType == RingProtocol.ContentTypeImage ||
                     contentType == RingProtocol.ContentTypeRgb384 ||
                     contentType == RingProtocol.ContentTypeVideoKeyframe)
                mediaLength = totalLength;
        }

        bool validContentType = contentType == RingProtocol.ContentTypeText
            || contentType == RingProtocol.ContentTypeImage
            || contentType == RingProtocol.ContentTypeRgb384
            || contentType == RingProtocol.ContentTypeMultimodal
            || contentType == RingProtocol.ContentTypeVideoKeyframe;

        long combinedLength = (long)textLength + mediaLength;
        bool validLengths = totalLength >= 0
            && totalLength <= RingProtocol.PayloadCapacity
            && textLength >= 0
            && textLength <= RingProtocol.MaxTextPayloadBytes
            && mediaLength >= 0
            && mediaLength <= RingProtocol.MaxMediaPayloadBytes
            && combinedLength <= RingProtocol.PayloadCapacity
            && combinedLength == totalLength;

        InferenceResult result;
        RingStatusCode statusCode = RingStatusCode.Ok;

        if (!validContentType || !validLengths)
        {
            result = new InferenceResult(1.0f, ActionDirective.BlockConnection, ReasonCode.FailClosedError);
            statusCode = RingStatusCode.InternalError;
        }
        else if (contentType == RingProtocol.ContentTypeText)
        {
            result = ScoreTextRegion(acc, baseOffset + RingProtocol.OffPayload, textLength, textScorer, effectiveThreshold, ref statusCode);
        }
        else if (contentType == RingProtocol.ContentTypeImage)
        {
            result = ScoreRawImageRegion(acc, baseOffset + RingProtocol.OffPayload + textLength, mediaLength,
                visionScorer, effectiveThreshold, tierIndex, ref statusCode);
        }
        else if (contentType == RingProtocol.ContentTypeRgb384)
        {
            result = ScoreRgb384Region(acc, baseOffset + RingProtocol.OffPayload + textLength, mediaLength,
                visionScorer, effectiveThreshold, tierIndex, ref statusCode);
        }
        else if (contentType == RingProtocol.ContentTypeMultimodal)
        {
            result = ScoreMultimodalRegion(acc, baseOffset, textLength, mediaLength,
                textScorer, visionScorer, effectiveThreshold, tierIndex, ref statusCode);
        }
        else // RingProtocol.ContentTypeVideoKeyframe
        {
            result = ScoreVideoKeyframeRegion(acc, baseOffset + RingProtocol.OffPayload + textLength, mediaLength,
                mediaWidthOrCodec, mediaHeightOrExtra, visionScorer, effectiveThreshold, tierIndex, ref statusCode);
        }

        // SCR-20261225-15 (MED-54): Preserve explicit FailClosedError and tier/threshold-aware decisions from
        // VisionScorers AND Multimodal paths (including SevereOnlyOnTiles Allow in Tiers 1-3).
        bool isVisionOrMultimodalPath = contentType == RingProtocol.ContentTypeImage
            || contentType == RingProtocol.ContentTypeRgb384
            || contentType == RingProtocol.ContentTypeVideoKeyframe
            || contentType == RingProtocol.ContentTypeMultimodal;
        if (result.Reason != ReasonCode.FailClosedError && float.IsFinite(result.Probability))
        {
            if (result.Directive == ActionDirective.BlockConnection || (!isVisionOrMultimodalPath && result.Probability >= effectiveThreshold))
            {
                result = new InferenceResult(
                    Math.Clamp(result.Probability, 0.0f, 1.0f),
                    ActionDirective.BlockConnection,
                    result.Reason == ReasonCode.None ? ReasonCode.DecisiveBlock : result.Reason);
            }
            else
            {
                result = new InferenceResult(
                    Math.Clamp(result.Probability, 0.0f, 1.0f),
                    ActionDirective.Allow,
                    ReasonCode.None);
            }
        }
        else if (statusCode == RingStatusCode.Ok)
        {
            statusCode = RingStatusCode.InternalError;
        }

        float clampedProb = float.IsFinite(result.Probability) ? Math.Clamp(result.Probability, 0.0f, 1.0f) : 1.0f;
        float posteriorLogOdds = (float)PipelinePriorFusion.Logit(Math.Clamp(clampedProb, 0.001, 0.999));
        float calibratedDelta = float.IsFinite(posteriorLogOdds - safePriorLogOdds)
            ? Math.Clamp(posteriorLogOdds - safePriorLogOdds, -10.0f, 10.0f)
            : 0f;
        // LOW-22 (SCR-20261226-21): Preserve genuine predicted ClassBitmask when provided by scorer.
        uint classBitmask = result.ClassBitmask != 0u
            ? result.ClassBitmask
            : (result.Directive == ActionDirective.BlockConnection ? (1u << 7) : 0u);
        float maxSeverityScore = clampedProb * 100.0f;

        // RingProtocol v2 atomic commit: verifies JobId twice and writes OffResultJobTag at offset 104.
        return NativeRingAtomics.TryCommitVerdictV2(
            acc,
            slot,
            claimedJobId,
            clampedProb,
            calibratedDelta,
            classBitmask,
            maxSeverityScore,
            (int)result.Directive,
            (int)result.Reason,
            (int)statusCode,
            DateTime.UtcNow.Ticks);
    }

    private static InferenceResult ScoreTextRegion(
        MemoryMappedViewAccessor acc,
        long payloadOffset,
        int textLength,
        IPayloadScorer textScorer,
        float effectiveThreshold,
        ref RingStatusCode statusCode)
    {
        if (textLength == 0)
        {
            try { return textScorer.Score(string.Empty, effectiveThreshold); }
            catch (Exception)
            {
                statusCode = RingStatusCode.InternalError;
                return new InferenceResult(1.0f, ActionDirective.BlockConnection, ReasonCode.FailClosedError);
            }
        }

        var rented = ArrayPool<byte>.Shared.Rent(textLength);
        try
        {
            acc.ReadArray(payloadOffset, rented, 0, textLength);
            var text = Encoding.UTF8.GetString(rented, 0, textLength);
            return textScorer.Score(text, effectiveThreshold);
        }
        catch (Exception)
        {
            statusCode = RingStatusCode.InternalError;
            return new InferenceResult(1.0f, ActionDirective.BlockConnection, ReasonCode.FailClosedError);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private static InferenceResult ScoreRawImageRegion(
        MemoryMappedViewAccessor acc,
        long payloadOffset,
        int mediaLength,
        IVisionScorer visionScorer,
        float effectiveThreshold,
        int tierIndex,
        ref RingStatusCode statusCode)
    {
        if (mediaLength == 0)
        {
            statusCode = RingStatusCode.DecodeFailed;
            return new InferenceResult(1.0f, ActionDirective.BlockConnection, ReasonCode.FailClosedError);
        }

        var rented = ArrayPool<byte>.Shared.Rent(mediaLength);
        try
        {
            acc.ReadArray(payloadOffset, rented, 0, mediaLength);
            var res = visionScorer.ScoreImage(rented, mediaLength, effectiveThreshold, tierIndex);
            if (res.Reason == ReasonCode.FailClosedError)
                statusCode = RingStatusCode.DecodeFailed;
            return res;
        }
        catch (Exception)
        {
            statusCode = RingStatusCode.DecodeFailed;
            return new InferenceResult(1.0f, ActionDirective.BlockConnection, ReasonCode.FailClosedError);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private static InferenceResult ScoreRgb384Region(
        MemoryMappedViewAccessor acc,
        long payloadOffset,
        int mediaLength,
        IVisionScorer visionScorer,
        float effectiveThreshold,
        int tierIndex,
        ref RingStatusCode statusCode)
    {
        if (mediaLength != RingProtocol.Rgb384Bytes)
        {
            statusCode = RingStatusCode.DecodeFailed;
            return new InferenceResult(1.0f, ActionDirective.BlockConnection, ReasonCode.FailClosedError);
        }

        var rented = ArrayPool<byte>.Shared.Rent(RingProtocol.Rgb384Bytes);
        try
        {
            acc.ReadArray(payloadOffset, rented, 0, RingProtocol.Rgb384Bytes);
            var res = visionScorer.ScoreRgb384(rented.AsSpan(0, RingProtocol.Rgb384Bytes), effectiveThreshold, tierIndex);
            if (res.Reason == ReasonCode.FailClosedError)
                statusCode = RingStatusCode.DecodeFailed;
            return res;
        }
        catch (Exception)
        {
            statusCode = RingStatusCode.DecodeFailed;
            return new InferenceResult(1.0f, ActionDirective.BlockConnection, ReasonCode.FailClosedError);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private static InferenceResult ScoreMultimodalRegion(
        MemoryMappedViewAccessor acc,
        long baseOffset,
        int textLength,
        int mediaLength,
        IPayloadScorer textScorer,
        IVisionScorer visionScorer,
        float effectiveThreshold,
        int tierIndex,
        ref RingStatusCode statusCode)
    {
        if (textLength == 0 && mediaLength == 0)
        {
            statusCode = RingStatusCode.InternalError;
            return new InferenceResult(1.0f, ActionDirective.BlockConnection, ReasonCode.FailClosedError);
        }

        var worst = new InferenceResult(0.0f, ActionDirective.Allow, ReasonCode.None);

        if (textLength > 0)
        {
            var textRes = ScoreTextRegion(acc, baseOffset + RingProtocol.OffPayload, textLength, textScorer, effectiveThreshold, ref statusCode);
            if (textRes.Reason == ReasonCode.FailClosedError ||
                textRes.Directive == ActionDirective.BlockConnection ||
                textRes.Probability >= effectiveThreshold)
            {
                return textRes;
            }
            if (textRes.Probability > worst.Probability)
                worst = textRes;
        }

        if (mediaLength > 0)
        {
            var mediaOffset = baseOffset + RingProtocol.OffPayload + textLength;
            var mediaRes = mediaLength == RingProtocol.Rgb384Bytes
                ? ScoreRgb384Region(acc, mediaOffset, mediaLength, visionScorer, effectiveThreshold, tierIndex, ref statusCode)
                : ScoreRawImageRegion(acc, mediaOffset, mediaLength, visionScorer, effectiveThreshold, tierIndex, ref statusCode);

            // SCR-20261225-15 (MED-54): Respect VisionScorers tier decisions (including SevereOnlyOnTiles Allow)
            // instead of overriding with scalar effectiveThreshold in multimodal mode.
            if (mediaRes.Reason == ReasonCode.FailClosedError ||
                mediaRes.Directive == ActionDirective.BlockConnection)
            {
                return mediaRes;
            }
            if (mediaRes.Probability > worst.Probability)
                worst = mediaRes;
        }

        return worst;
    }

    private static InferenceResult ScoreVideoKeyframeRegion(
        MemoryMappedViewAccessor acc,
        long payloadOffset,
        int mediaLength,
        ushort widthOrCodec,
        ushort heightOrExtra,
        IVisionScorer visionScorer,
        float effectiveThreshold,
        int tierIndex,
        ref RingStatusCode statusCode)
    {
        if (mediaLength <= 0)
        {
            statusCode = RingStatusCode.DecodeFailed;
            return new InferenceResult(1.0f, ActionDirective.BlockConnection, ReasonCode.FailClosedError);
        }

        if (mediaLength == RingProtocol.Rgb384Bytes &&
            widthOrCodec == (ushort)RingProtocol.Rgb384Width &&
            heightOrExtra == (ushort)RingProtocol.Rgb384Height)
        {
            return ScoreRgb384Region(acc, payloadOffset, mediaLength, visionScorer, effectiveThreshold, tierIndex, ref statusCode);
        }

        // [R2-P0-06] Media Foundation in-RAM I-Frame decode ([CodecExtradata][IDR NALU] -> RGB24 -> VisionScorers)
        var rentedPacket = ArrayPool<byte>.Shared.Rent(mediaLength);
        byte[]? decodedRgb24 = null;
        try
        {
            acc.ReadArray(payloadOffset, rentedPacket, 0, mediaLength);
            if (MediaFoundationKeyframeDecoder.TryDecodeKeyframePacketToRgb24(
                rentedPacket.AsSpan(0, mediaLength),
                codecTag: widthOrCodec == 0 ? MediaFoundationKeyframeDecoder.CodecTagH264 : widthOrCodec,
                extradataLength: heightOrExtra,
                out decodedRgb24,
                out int decW,
                out int decH,
                out _))
            {
                var rgbRes = visionScorer.ScoreRgb24(decodedRgb24!, decW, decH, effectiveThreshold, tierIndex);
                // LOW-22 (SCR-20261226-21): Propagate DecodeFailed on FailClosedError matching ScoreRgb384Region.
                if (rgbRes.Reason == ReasonCode.FailClosedError)
                    statusCode = RingStatusCode.DecodeFailed;
                return rgbRes;
            }

            // Fallback: still-frame JPEG/PNG/WebP keyframe if not raw H.264/HEVC NALU
            var stillRes = visionScorer.ScoreImage(rentedPacket, mediaLength, effectiveThreshold, tierIndex);
            if (stillRes.Reason != ReasonCode.FailClosedError)
                return stillRes;

            statusCode = RingStatusCode.DecodeFailed;
            return new InferenceResult(1.0f, ActionDirective.BlockConnection, ReasonCode.FailClosedError);
        }
        catch (Exception)
        {
            statusCode = RingStatusCode.DecodeFailed;
            return new InferenceResult(1.0f, ActionDirective.BlockConnection, ReasonCode.FailClosedError);
        }
        finally
        {
            if (decodedRgb24 is not null)
                ArrayPool<byte>.Shared.Return(decodedRgb24, clearArray: false);
            ArrayPool<byte>.Shared.Return(rentedPacket, clearArray: false);
        }
    }

    /// <summary>
    /// Loads and cryptographically verifies <c>modesty-calibration-0-100.json</c> via Ed25519 + SHA-256
    /// (INV-SEC-01). Relocated inside <see cref="WorkerMain"/> (fixes CS0103 from Round 1).
    /// </summary>
    private static VisionTierPolicyTable LoadSignedCalibrationTable(string modelPath, out bool calibrationExistedButInvalid)
    {
        calibrationExistedButInvalid = false;
        try
        {
            var modelDir = Path.GetDirectoryName(modelPath) ?? AppContext.BaseDirectory;
            string[] candidates =
            {
                Path.Combine(modelDir, "modesty-calibration-0-100.json"),
                Path.Combine(AppContext.BaseDirectory, "artifacts", "modesty-calibration-0-100.json"),
                Path.Combine(AppContext.BaseDirectory, "modesty-calibration-0-100.json")
            };
            foreach (var path in candidates)
            {
                if (!File.Exists(path)) continue;
                if (ModelIntegrity.VerifyCalibrationFile(path, out var verifiedBytes, out var err) &&
                    VisionTierPolicyTable.TryParse(verifiedBytes, out var table, out err))
                {
                    calibrationExistedButInvalid = false;
                    return table;
                }
                calibrationExistedButInvalid = true;
                Console.Error.WriteLine($"[magen-ai] CALIBRATION TABLE REJECTED '{path}': {err}.");
            }
        }
        catch (Exception ex)
        {
            calibrationExistedButInvalid = true;
            Console.Error.WriteLine($"[magen-ai] CALIBRATION TABLE LOAD ERROR: {ex.Message}.");
        }
        return VisionTierPolicyTable.Default;
    }

    private static EventWaitHandle OpenWorkerEvent(string name)
    {
        if (OperatingSystem.IsWindows())
        {
            try
            {
                return EventWaitHandleAcl.OpenExisting(
                    name,
                    EventWaitHandleRights.Modify | EventWaitHandleRights.Synchronize);
            }
            catch (WaitHandleCannotBeOpenedException) when (Environment.GetEnvironmentVariable("MAGEN_ALLOW_STANDALONE_EVENTS") == "1")
            {
                // Explicit opt-in standalone/unit-test fallback only; AppContainer must fail closed instead of creating an isolated event (LOW-22).
                return new EventWaitHandle(false, EventResetMode.AutoReset, name);
            }
        }
        return new EventWaitHandle(false, EventResetMode.AutoReset, name);
    }
}

/// <summary>Fail-closed text scorer returned when an on-disk model fails SHA-256/Ed25519 integrity checks (AI-01).</summary>
internal sealed class FailClosedPayloadScorer : IPayloadScorer
{
    public InferenceResult Score(string text)
        => new(1.0f, ActionDirective.BlockConnection, ReasonCode.FailClosedError);

    public void Dispose() { }
}
