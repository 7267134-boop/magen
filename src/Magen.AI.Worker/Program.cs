using System.Buffers;
using System.IO.MemoryMappedFiles;
using System.Text;
using Magen.AI.Ipc;
using Magen.AI.Worker;
using Magen.Shared;
using Microsoft.ML.OnnxRuntime;
using Microsoft.ML.OnnxRuntime.Tensors;

// Entry point (top-level) -- must precede type declarations.
return await Magen.AI.Worker.WorkerMain.RunAsync(args);

/// <summary>One inference result written back into the shared slot.</summary>
internal readonly record struct InferenceResult(
    float Probability, ActionDirective Directive, ReasonCode Reason, uint ClassBitmask = 0u);

/// <summary>
/// Payload scorer seam: real ONNX model when weights are present, deterministic
/// hash-bag fallback otherwise (signed bundles arrive via installer).
/// </summary>
internal interface IPayloadScorer : IDisposable
{
    InferenceResult Score(string text);

    /// <summary>Threshold-aware text scoring overload (SCR-20261225-15, MED-54).</summary>
    InferenceResult Score(string text, float blockThreshold) => Score(text);
}

/// <summary>
/// Deterministic token heuristic -- zero dependencies, stable across runs,
/// used when no signed ONNX bundle is present.
/// </summary>
#if DEBUG
internal sealed class HashBaselineScorer : IPayloadScorer
{
    private static readonly string[] RiskTokens =
        { "casino", "porn", "xxx", "gamble", "escort", "nsfw" };

    public InferenceResult Score(string text)
    {
        var lower = text.ToLowerInvariant();
        foreach (var t in RiskTokens)
            if (lower.Contains(t, StringComparison.Ordinal))
                return new InferenceResult(0.95f,
                    ActionDirective.BlockConnection, ReasonCode.DecisiveBlock);
        return new InferenceResult(0.05f, ActionDirective.Allow, ReasonCode.None);
    }

    public void Dispose() { }
}
#endif

/// <summary>
/// Detected ONNX model input contract.
/// </summary>
internal enum OnnxModelContract
{
    /// <summary>Legacy/offline HashBagNet: 1 float32 input "input" [1, 128].</summary>
    HashBagNet,

    /// <summary>Modern Transformer (dicta-il/dictabert ONNX INT8): int64 "input_ids" + "attention_mask" [1, maxLen].</summary>
    TransformerWordPiece
}

/// <summary>
/// Dual-mode ONNX text classifier (Microsoft.ML.OnnxRuntime) supporting BOTH:
/// 1. Legacy/offline HashBagNet:
///    - input  : "input" float[1, 128] L2-normalized FNV-1a token-hash bag-of-words
/// 2. Modern Transformer (<c>dicta-il/dictabert</c> ONNX INT8):
///    - inputs : "input_ids" int64[1, maxLen], "attention_mask" int64[1, maxLen]
///               (+ optional "token_type_ids" int64[1, maxLen]) via <see cref="WordPieceTokenizer"/>
/// Output contract (both modes):
///    - float[1] / float[1, 1] sigmoid probability (or raw logit) OR float[1, 2] softmax/logits [allow, block].
/// </summary>
internal sealed class OnnxTextScorer : IPayloadScorer, IDisposable
{
    private const int TokenDim = 128;
    public const int DefaultMaxSequenceLength = 256; // CRIT-09: matches training/train_text_classifier.py max_length=256
    private const int MaxSupportedSequenceLength = 512;
    internal static readonly int MaxSlidingWindows = 8;
    private static readonly char[] PunctuationTrimChars = ".,!?;:\"'()[]".ToCharArray();

    private readonly InferenceSession _session;
    private readonly OnnxModelContract _contract;
    private readonly string _inputName;
    private readonly int _maxSequenceLength;
    private readonly bool _hasTokenTypeIds;
    private readonly WordPieceTokenizer? _tokenizer;

    public string ExecutionProvider { get; }
    public OnnxModelContract ModelContract => _contract;
    public int MaxSequenceLength => _maxSequenceLength;

    /// <summary>
    /// Preferred TOCTOU-free constructor: loads directly from verified in-memory bytes
    /// using the DirectML -> CPU execution provider fallback ladder with warmup.
    /// Automatically detects HashBagNet (1 float32 input) vs. DictaBERT Transformer
    /// (int64 input_ids + attention_mask).
    /// </summary>
    public OnnxTextScorer(
        byte[] modelBytes,
        WordPieceTokenizer? tokenizer = null,
        int maxSequenceLength = DefaultMaxSequenceLength)
        : this(modelBytes, tokenizer, vocabBytes: null, modelDirectoryHint: null, maxSequenceLength)
    {
    }

    /// <summary>
    /// TOCTOU-free dual-buffer constructor for signed bundles carrying both ONNX model bytes
    /// and <c>vocab.txt</c> bytes in memory.
    /// </summary>
    public OnnxTextScorer(
        byte[] modelBytes,
        byte[] vocabBytes,
        int maxSequenceLength = DefaultMaxSequenceLength)
        : this(modelBytes, tokenizer: null, vocabBytes: vocabBytes, modelDirectoryHint: null, maxSequenceLength)
    {
    }

    /// <summary>
    /// Compatibility constructor for tests and local files. When loading a Transformer ONNX model
    /// without an explicit <paramref name="vocabPath"/>, auto-discovers a colocated <c>vocab.txt</c>.
    /// </summary>
    public OnnxTextScorer(
        string modelPath,
        string? vocabPath = null,
        int maxSequenceLength = DefaultMaxSequenceLength)
        : this(
            File.ReadAllBytes(modelPath),
            tokenizer: !string.IsNullOrWhiteSpace(vocabPath)
                ? WordPieceTokenizer.FromVocabFile(vocabPath, doLowerCase: true, stripHebrewNiqqud: true)
                : null,
            vocabBytes: null,
            modelDirectoryHint: Path.GetDirectoryName(Path.GetFullPath(modelPath)),
            maxSequenceLength: maxSequenceLength)
    {
    }

    private OnnxTextScorer(
        byte[] modelBytes,
        WordPieceTokenizer? tokenizer,
        byte[]? vocabBytes,
        string? modelDirectoryHint,
        int maxSequenceLength)
    {
        if (maxSequenceLength < 3 || maxSequenceLength > MaxSupportedSequenceLength)
        {
            throw new ArgumentOutOfRangeException(
                nameof(maxSequenceLength),
                $"maxSequenceLength must be between 3 and {MaxSupportedSequenceLength}.");
        }

        OnnxModelContract detectedContract = OnnxModelContract.HashBagNet;
        string detectedInputName = "input";
        int resolvedMaxLen = maxSequenceLength;
        bool detectedHasTokenTypeIds = false;

        _session = Magen.AI.Worker.OnnxSessionFactory.CreateSession(
            modelBytes,
            session =>
            {
                (detectedContract, detectedInputName, resolvedMaxLen, detectedHasTokenTypeIds) =
                    InspectAndWarmupSession(session, maxSequenceLength);
            },
            out var provider);

        ExecutionProvider = provider;
        _contract = detectedContract;
        _inputName = detectedInputName;
        _maxSequenceLength = resolvedMaxLen;
        _hasTokenTypeIds = detectedHasTokenTypeIds;

        if (_contract == OnnxModelContract.TransformerWordPiece)
        {
            try
            {
                _tokenizer = ResolveTokenizer(tokenizer, vocabBytes, modelDirectoryHint);
            }
            catch
            {
                _session.Dispose();
                throw;
            }
        }
    }

    private static (OnnxModelContract Contract, string InputName, int MaxSeqLen, bool HasTokenTypeIds)
        InspectAndWarmupSession(InferenceSession session, int requestedMaxSeqLen)
    {
        var metadata = session.InputMetadata;

        // Mode 1: Legacy/offline HashBagNet (single float32 input [1, TokenDim]).
        if (metadata.Count == 1)
        {
            var kv = metadata.First();
            if (kv.Value.ElementType != typeof(float))
            {
                throw new InvalidOperationException(
                    $"OnnxTextScorer single-input model '{kv.Key}' must be float32 (HashBagNet), " +
                    $"got {kv.Value.ElementType.Name}.");
            }

            if (kv.Value.Dimensions is { Length: >= 2 } singleDims && singleDims[1] > 0 && singleDims[1] != TokenDim)
            {
                throw new InvalidOperationException(
                    $"OnnxTextScorer HashBagNet input '{kv.Key}' requires feature dimension {TokenDim}, " +
                    $"got {singleDims[1]} (HIGH-39).");
            }
            var dummy = new DenseTensor<float>(new[] { 1, TokenDim });
            using var _ = session.Run(new[] { NamedOnnxValue.CreateFromTensor(kv.Key, dummy) });
            return (OnnxModelContract.HashBagNet, kv.Key, TokenDim, false);
        }

        // Mode 2: Modern Transformer (dicta-il/dictabert ONNX INT8: input_ids + attention_mask [+ optional token_type_ids]).
        bool hasInputIds = metadata.TryGetValue("input_ids", out var inputIdsMeta);
        bool hasAttentionMask = metadata.TryGetValue("attention_mask", out var maskMeta);
        bool hasTokenTypeIds = metadata.TryGetValue("token_type_ids", out var typeIdsMeta);
        int expectedCount = hasTokenTypeIds ? 3 : 2;

        if (hasInputIds && hasAttentionMask && metadata.Count == expectedCount)
        {
            if (inputIdsMeta!.ElementType != typeof(long) ||
                maskMeta!.ElementType != typeof(long) ||
                (hasTokenTypeIds && typeIdsMeta!.ElementType != typeof(long)))
            {
                throw new InvalidOperationException(
                    "OnnxTextScorer Transformer contract requires int64 (Int64) tensors for " +
                    $"input_ids/attention_mask, got: {FormatInputMetadata(metadata)}.");
            }

            // Respect static sequence length if exported with fixed dim[1]; otherwise use requestedMaxSeqLen.
            int effectiveSeqLen = requestedMaxSeqLen;
            if (inputIdsMeta.Dimensions is { Length: >= 2 } dims && dims[1] > 0)
            {
                effectiveSeqLen = dims[1];
            }

            var dummyIds = new DenseTensor<long>(new[] { 1, effectiveSeqLen });
            var dummyMask = new DenseTensor<long>(new[] { 1, effectiveSeqLen });
            dummyMask[0, 0] = 1;
            dummyMask[0, 1] = 1;

            var warmupInputs = new List<NamedOnnxValue>(expectedCount)
            {
                NamedOnnxValue.CreateFromTensor("input_ids", dummyIds),
                NamedOnnxValue.CreateFromTensor("attention_mask", dummyMask)
            };

            if (hasTokenTypeIds)
            {
                var dummyTypes = new DenseTensor<long>(new[] { 1, effectiveSeqLen });
                warmupInputs.Add(NamedOnnxValue.CreateFromTensor("token_type_ids", dummyTypes));
            }

            using var _ = session.Run(warmupInputs);
            return (OnnxModelContract.TransformerWordPiece, "input_ids", effectiveSeqLen, hasTokenTypeIds);
        }

        throw new InvalidOperationException(
            "OnnxTextScorer supports either HashBagNet (1 float32 input [1, 128]) or " +
            "DictaBERT Transformer (int64 input_ids + attention_mask [+ optional token_type_ids]), " +
            $"but model declares {metadata.Count} inputs: {FormatInputMetadata(metadata)}.");
    }

    private static WordPieceTokenizer ResolveTokenizer(
        WordPieceTokenizer? explicitTokenizer,
        byte[]? vocabBytes,
        string? modelDirectoryHint)
    {
        if (explicitTokenizer is not null)
            return explicitTokenizer;

        if (vocabBytes is not null && vocabBytes.Length > 0)
            return WordPieceTokenizer.FromVocabBytes(vocabBytes, doLowerCase: true, stripHebrewNiqqud: true);

        var discoveredPath = TryDiscoverVocabPath(modelDirectoryHint);
        if (discoveredPath is not null)
            return WordPieceTokenizer.FromVerifiedVocabFile(discoveredPath, doLowerCase: true, stripHebrewNiqqud: true);

        throw new InvalidOperationException(
            "Transformer ONNX model (input_ids + attention_mask) requires a WordPiece vocab.txt. " +
            "Provide WordPieceTokenizer/vocabBytes to OnnxTextScorer, set MAGEN_BERT_VOCAB_PATH, " +
            "or place vocab.txt alongside the ONNX model.");
    }

    private static string? TryDiscoverVocabPath(string? modelDirectoryHint)
    {
        var envPath = Environment.GetEnvironmentVariable("MAGEN_BERT_VOCAB_PATH");
        if (!string.IsNullOrWhiteSpace(envPath))
        {
            if (Magen.AI.Worker.WorkerMain.TryResolveModelPath(envPath, "vocab.txt", out var safeEnvPath, out var err)
                && File.Exists(safeEnvPath))
            {
                return safeEnvPath;
            }
            Console.Error.WriteLine($"[magen-ai] MAGEN_BERT_VOCAB_PATH REJECTED: {err}");
            return null;
        }

        var candidates = new List<string>(4);
        if (!string.IsNullOrWhiteSpace(modelDirectoryHint))
            candidates.Add(Path.Combine(modelDirectoryHint, "vocab.txt"));

        // AI-03: Restrict vocab.txt discovery strictly to AppContext.BaseDirectory (no external ProgramData path).
        candidates.Add(Path.Combine(AppContext.BaseDirectory, "models", "vocab.txt"));
        candidates.Add(Path.Combine(AppContext.BaseDirectory, "vocab.txt"));

        foreach (var path in candidates)
        {
            if (File.Exists(path))
                return path;
        }

        return null;
    }

    private static string FormatInputMetadata(IReadOnlyDictionary<string, NodeMetadata> metadata)
    {
        return string.Join(", ", metadata.Select(kv => $"{kv.Key}:{kv.Value.ElementType.Name}"));
    }

    /// <summary>
    /// Computes Head+Tail guaranteed overlapping sliding-window ranges so tail-paste content
    /// at 200/400/800/2000+ words can never be silently truncated (CRIT-09 / SCR-20261221-02).
    /// </summary>
    internal static List<(int Start, int Length)> BuildSlidingWindowRanges(
        int totalTokens,
        int maxContentTokens,
        int stride = 0,
        int maxWindows = 8)
    {
        var ranges = new List<(int Start, int Length)>();
        if (totalTokens <= 0 || maxContentTokens <= 0 || maxWindows <= 0)
            return ranges;

        if (totalTokens <= maxContentTokens)
        {
            ranges.Add((0, totalTokens));
            return ranges;
        }

        var effectiveStride = stride > 0 ? stride : Math.Max(1, maxContentTokens - Math.Max(1, maxContentTokens / 4));
        var tailStart = totalTokens - maxContentTokens;
        for (int start = 0; start < tailStart && ranges.Count < maxWindows - 1; start += effectiveStride)
        {
            ranges.Add((start, maxContentTokens));
        }

        // Always anchor the final window at the end of the text so tail-paste never escapes inspection.
        if (ranges.Count == 0 || ranges[^1].Start != tailStart)
            ranges.Add((tailStart, maxContentTokens));

        return ranges;
    }

    /// <summary>Max-pools block probabilities across sliding windows; Fail-Closed on NaN/Infinity (CRIT-09).</summary>
    internal static float ComputeMaxPooledScore(ReadOnlySpan<float> windowProbs)
    {
        if (windowProbs.IsEmpty)
            return float.NaN;

        var maxProb = float.NegativeInfinity;
        foreach (var p in windowProbs)
        {
            if (float.IsNaN(p) || float.IsInfinity(p))
                return float.NaN;
            if (p > maxProb)
                maxProb = p;
        }
        return maxProb;
    }

    public InferenceResult Score(string text) => Score(text, 0.5f);

    /// <summary>
    /// Threshold-aware ONNX text scorer honoring dynamic <paramref name="blockThreshold"/> (including &gt; 0.5)
    /// and failing closed on NaN/Infinity outputs (SCR-20261225-15, MED-54).
    /// </summary>
    public InferenceResult Score(string text, float blockThreshold)
    {
        float effectiveThreshold = float.IsFinite(blockThreshold) && blockThreshold >= 0.05f && blockThreshold <= 0.95f
            ? blockThreshold
            : 0.5f;

        float prob;
        if (_contract == OnnxModelContract.TransformerWordPiece)
        {
            prob = RunTransformerSlidingWindowMaxPool(text);
        }
        else
        {
            using var results = RunHashBagInference(text);
            var outputValue = results.FirstOrDefault(r =>
                r.Name.Equals("logits", StringComparison.OrdinalIgnoreCase) ||
                r.Name.Equals("probabilities", StringComparison.OrdinalIgnoreCase)) ?? results.First();
            prob = ExtractBlockProbability(outputValue.AsTensor<float>(), outputValue.Name);
        }

        if (float.IsNaN(prob) || float.IsInfinity(prob))
        {
            return new InferenceResult(1.0f, ActionDirective.BlockConnection,
                ReasonCode.FailClosedError);
        }

        return prob >= effectiveThreshold
            ? new InferenceResult(prob, ActionDirective.BlockConnection,
                ReasonCode.DecisiveBlock)
            : new InferenceResult(prob, ActionDirective.Allow, ReasonCode.None);
    }

    private float RunTransformerSlidingWindowMaxPool(string text)
    {
        // Fast path for normal-length text (single window).
        // Use a conservative subword-safe budget (maxContent / 2 words, maxContent * 4 chars) so
        // Hebrew/URL/spaceless payloads cannot silently truncate past the 256 WordPiece limit (CRIT-09).
        var maxContent = Math.Max(1, _maxSequenceLength - 2);
        var wordWindowBudget = Math.Max(1, maxContent / 2);
        var charBudget = maxContent * 4;
        var fullTokens = text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (fullTokens.Length <= wordWindowBudget && text.Length <= charBudget)
        {
            using var results = RunTransformerInference(text);
            var outputValue = results.FirstOrDefault(r =>
                r.Name.Equals("logits", StringComparison.OrdinalIgnoreCase) ||
                r.Name.Equals("probabilities", StringComparison.OrdinalIgnoreCase)) ?? results.First();
            return ExtractBlockProbability(outputValue.AsTensor<float>(), outputValue.Name);
        }

        // Handle spaceless / huge-token payloads by splitting by char chunks; otherwise word windows.
        if (fullTokens.Length <= wordWindowBudget && text.Length > charBudget)
        {
            var charRanges = BuildSlidingWindowRanges(text.Length, charBudget, stride: 0, maxWindows: MaxSlidingWindows);
            Span<float> charScores = stackalloc float[charRanges.Count];
            for (int i = 0; i < charRanges.Count; i++)
            {
                var chunk = text.Substring(charRanges[i].Start, charRanges[i].Length);
                using var results = RunTransformerInference(chunk);
                var outputValue = results.FirstOrDefault(r =>
                    r.Name.Equals("logits", StringComparison.OrdinalIgnoreCase) ||
                    r.Name.Equals("probabilities", StringComparison.OrdinalIgnoreCase)) ?? results.First();
                charScores[i] = ExtractBlockProbability(outputValue.AsTensor<float>(), outputValue.Name);
            }
            return ComputeMaxPooledScore(charScores);
        }

        // Long text: Head + Tail + overlapping sliding windows with Max-Pooling (CRIT-09).
        var ranges = BuildSlidingWindowRanges(fullTokens.Length, wordWindowBudget, stride: 0, maxWindows: MaxSlidingWindows);
        Span<float> scores = stackalloc float[ranges.Count];
        for (int i = 0; i < ranges.Count; i++)
        {
            var chunkText = string.Join(' ', fullTokens, ranges[i].Start, ranges[i].Length);
            using var results = RunTransformerInference(chunkText);
            var outputValue = results.FirstOrDefault(r =>
                r.Name.Equals("logits", StringComparison.OrdinalIgnoreCase) ||
                r.Name.Equals("probabilities", StringComparison.OrdinalIgnoreCase)) ?? results.First();
            scores[i] = ExtractBlockProbability(outputValue.AsTensor<float>(), outputValue.Name);
        }
        return ComputeMaxPooledScore(scores);
    }

    private IDisposableReadOnlyCollection<DisposableNamedOnnxValue> RunHashBagInference(string text)
    {
        var vec = BuildFeatureVector(text);
        var input = new DenseTensor<float>(vec.AsMemory(), new[] { 1, TokenDim });
        return _session.Run(new[]
        {
            NamedOnnxValue.CreateFromTensor(_inputName, input)
        });
    }

    private IDisposableReadOnlyCollection<DisposableNamedOnnxValue> RunTransformerInference(string text)
    {
        // SCR-20261225-15 (MED-55): Use zero-allocation EncodeToIds with pooled buffers instead of allocating Encode().
        var inputIds = ArrayPool<long>.Shared.Rent(_maxSequenceLength);
        var attentionMask = ArrayPool<long>.Shared.Rent(_maxSequenceLength);
        var tokenTypeIds = ArrayPool<long>.Shared.Rent(_maxSequenceLength);
        try
        {
            _tokenizer!.EncodeToIds(
                text.AsSpan(),
                inputIds.AsSpan(0, _maxSequenceLength),
                attentionMask.AsSpan(0, _maxSequenceLength),
                tokenTypeIds.AsSpan(0, _maxSequenceLength));

            var dims = new[] { 1, _maxSequenceLength };
            var inputIdsTensor = new DenseTensor<long>(inputIds.AsMemory(0, _maxSequenceLength), dims);
            var attentionMaskTensor = new DenseTensor<long>(attentionMask.AsMemory(0, _maxSequenceLength), dims);

            var inputs = new List<NamedOnnxValue>(_hasTokenTypeIds ? 3 : 2)
            {
                NamedOnnxValue.CreateFromTensor("input_ids", inputIdsTensor),
                NamedOnnxValue.CreateFromTensor("attention_mask", attentionMaskTensor)
            };

            if (_hasTokenTypeIds)
            {
                var tokenTypeIdsTensor = new DenseTensor<long>(tokenTypeIds.AsMemory(0, _maxSequenceLength), dims);
                inputs.Add(NamedOnnxValue.CreateFromTensor("token_type_ids", tokenTypeIdsTensor));
            }

            return _session.Run(inputs);
        }
        finally
        {
            ArrayPool<long>.Shared.Return(inputIds);
            ArrayPool<long>.Shared.Return(attentionMask);
            ArrayPool<long>.Shared.Return(tokenTypeIds);
        }
    }

    /// <summary>
    /// Matches <c>magen_annotator/annotator/ml/text_tokenizer.py</c> (<c>HashTokenizer.bag</c>):
    /// NFC normalize + lowercase + whitespace split + strip <c>.,!?;:"'()[]</c> + FNV-1a + L2 normalize.
    /// </summary>
    internal static float[] BuildFeatureVector(string text)
    {
        var vec = new float[TokenDim];
        if (string.IsNullOrWhiteSpace(text))
            return vec;

        var normalized = SafeNormalizeFormC(text).ToLowerInvariant();
        foreach (var rawToken in normalized.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
        {
            var token = rawToken.Trim(PunctuationTrimChars);
            if (token.Length == 0) continue;

            var h = Fnv1a(token);
            vec[h % TokenDim] += 1f;
        }

        // L2 normalize.
        double norm = 0;
        foreach (var v in vec) norm += v * v;
        norm = Math.Sqrt(norm);
        if (norm > 0)
        {
            for (var i = 0; i < TokenDim; i++)
                vec[i] /= (float)norm;
        }
        return vec;
    }

    /// <summary>
    /// Extracts block probability from either:
    /// - [1] / [1, 1] sigmoid output (or raw logit if outside [0, 1])
    /// - [1, 2] / [2] softmax probabilities or raw logits [allow, block]
    /// </summary>
    /// <summary>Determines whether an ONNX output name explicitly represents raw logits (HIGH-40).</summary>
    internal static bool IsLogitsOutputName(string? outputName)
    {
        if (string.IsNullOrWhiteSpace(outputName))
            return true; // Fail-safe default when metadata is unnamed: treat as raw logits
        if (outputName.Contains("prob", StringComparison.OrdinalIgnoreCase) ||
            outputName.Contains("softmax", StringComparison.OrdinalIgnoreCase) ||
            outputName.Contains("sigmoid", StringComparison.OrdinalIgnoreCase))
            return false;
        return true; // Fail-safe: unknown/ambiguous output names (e.g. 'raw_output', 'output') are treated as logits.
    }

    internal static float ExtractBlockProbability(Tensor<float> output)
        => ExtractBlockProbability(output, outputName: "logits");

    /// <summary>
    /// Extracts block probability using explicit ONNX output tensor semantics (logits vs probabilities)
    /// rather than guessing from value ranges (HIGH-40 / SCR-20261221-02).
    /// Prevents raw logit v=0.3f from being misread as p=0.30 Allow instead of sigmoid(0.3)=0.574 Block.
    /// </summary>
    internal static float ExtractBlockProbability(Tensor<float> output, string? outputName)
    {
        if (output.Length == 0)
            return float.NaN;

        bool treatAsLogits = IsLogitsOutputName(outputName);

        if (output.Length == 1)
        {
            var v = output.GetValue(0);
            if (float.IsNaN(v) || float.IsInfinity(v))
                return float.NaN;
            if (!treatAsLogits && v is >= 0f and <= 1f)
                return v;
            return 1f / (1f + MathF.Exp(-v));
        }

        // [1, 2] or [2]: index 0 = allow, index 1 = block.
        var v0 = output.GetValue(0);
        var v1 = output.GetValue(1);
        if (float.IsNaN(v0) || float.IsNaN(v1) || float.IsInfinity(v0) || float.IsInfinity(v1))
            return float.NaN;

        if (!treatAsLogits && v0 is >= 0f and <= 1f && v1 is >= 0f and <= 1f && MathF.Abs((v0 + v1) - 1.0f) < 1e-3f)
            return v1;

        // Raw logits -> numerically stable 2-class softmax.
        var maxLogit = MathF.Max(v0, v1);
        var e0 = MathF.Exp(v0 - maxLogit);
        var e1 = MathF.Exp(v1 - maxLogit);
        return e1 / (e0 + e1);
    }

    /// <summary>
    /// FNV-1a 32-bit hash over NFC-normalized, lowercased Unicode scalar values
    /// (100% parity with <c>magen_annotator/annotator/ml/text_tokenizer.py:fnv1a</c>).
    /// </summary>
    internal static uint Fnv1a(string s)
    {
        var normalized = SafeNormalizeFormC(s).ToLowerInvariant();
        uint hash = 2166136261u;
        foreach (var rune in normalized.EnumerateRunes())
        {
            hash ^= (uint)rune.Value;
            hash *= 16777619u;
        }
        return hash;
    }

    /// <summary>NFC-normalizes input while tolerating unpaired UTF-16 surrogates without throwing (AI-11).</summary>
    private static string SafeNormalizeFormC(string input)
    {
        try
        {
            return input.Normalize(NormalizationForm.FormC);
        }
        catch (ArgumentException)
        {
            var sb = new StringBuilder(input.Length);
            foreach (var rune in input.EnumerateRunes())
                sb.Append(rune.ToString());
            return sb.ToString().Normalize(NormalizationForm.FormC);
        }
    }

    public void Dispose() => _session.Dispose();
}
