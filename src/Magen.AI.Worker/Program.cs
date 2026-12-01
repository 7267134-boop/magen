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
    float Probability, ActionDirective Directive, ReasonCode Reason);

/// <summary>
/// Payload scorer seam: real ONNX model when weights are present, deterministic
/// hash-bag fallback otherwise (signed bundles arrive via installer).
/// </summary>
internal interface IPayloadScorer : IDisposable
{
    InferenceResult Score(string text);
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
    public const int DefaultMaxSequenceLength = 128;
    private const int MaxSupportedSequenceLength = 512;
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

    public InferenceResult Score(string text)
    {
        using var results = _contract == OnnxModelContract.TransformerWordPiece
            ? RunTransformerInference(text)
            : RunHashBagInference(text);

        var outputValue = results.FirstOrDefault(r =>
            r.Name.Equals("logits", StringComparison.OrdinalIgnoreCase) ||
            r.Name.Equals("probabilities", StringComparison.OrdinalIgnoreCase)) ?? results.First();

        var outputTensor = outputValue.AsTensor<float>();
        var prob = ExtractBlockProbability(outputTensor);
        if (float.IsNaN(prob) || float.IsInfinity(prob))
        {
            return new InferenceResult(1.0f, ActionDirective.BlockConnection,
                ReasonCode.FailClosedError);
        }

        return prob >= 0.5f
            ? new InferenceResult(prob, ActionDirective.BlockConnection,
                ReasonCode.DecisiveBlock)
            : new InferenceResult(prob, ActionDirective.Allow, ReasonCode.None);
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
        var encoded = _tokenizer!.Encode(text, _maxSequenceLength, padToMaxLength: true);
        var dims = new[] { 1, _maxSequenceLength };

        var inputIdsTensor = new DenseTensor<long>(encoded.InputIds.AsMemory(), dims);
        var attentionMaskTensor = new DenseTensor<long>(encoded.AttentionMask.AsMemory(), dims);

        var inputs = new List<NamedOnnxValue>(_hasTokenTypeIds ? 3 : 2)
        {
            NamedOnnxValue.CreateFromTensor("input_ids", inputIdsTensor),
            NamedOnnxValue.CreateFromTensor("attention_mask", attentionMaskTensor)
        };

        if (_hasTokenTypeIds)
        {
            var tokenTypeIdsTensor = new DenseTensor<long>(encoded.TokenTypeIds.AsMemory(), dims);
            inputs.Add(NamedOnnxValue.CreateFromTensor("token_type_ids", tokenTypeIdsTensor));
        }

        return _session.Run(inputs);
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
    internal static float ExtractBlockProbability(Tensor<float> output)
    {
        if (output.Length == 0)
            return float.NaN;

        if (output.Length == 1)
        {
            var v = output.GetValue(0);
            if (float.IsNaN(v) || float.IsInfinity(v))
                return float.NaN;
            return v is >= 0f and <= 1f ? v : 1f / (1f + MathF.Exp(-v));
        }

        // [1, 2] or [2]: index 0 = allow, index 1 = block.
        var v0 = output.GetValue(0);
        var v1 = output.GetValue(1);
        if (float.IsNaN(v0) || float.IsNaN(v1) || float.IsInfinity(v0) || float.IsInfinity(v1))
            return float.NaN;

        // Already softmax probabilities in [0, 1] summing to ~1.
        if (v0 is >= 0f and <= 1f && v1 is >= 0f and <= 1f && MathF.Abs((v0 + v1) - 1.0f) < 1e-3f)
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
