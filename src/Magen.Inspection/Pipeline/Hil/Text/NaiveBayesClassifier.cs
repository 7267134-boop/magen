namespace Magen.Inspection.Pipeline.Hil.Text;

using System;
using Magen.Shared.Inspection;
using Magen.Shared.Inspection.Models;
using System.Collections.Generic;
using System.IO;

/// <summary>
/// Content categories assigned by the classifier.
/// Declared neutral to the specific corpus ג€” actual training data
/// (word-lists and log-probability tables) are loaded externally.
/// </summary>
public enum ContentCategory : byte
{
    Safe = 0,
    Violence = 1,
    Explicit = 2,
    Heresy = 3,
    Gambling = 4,
    Drugs = 5,
    Hate = 6
}

/// <summary>
/// Multinomial Naive Bayes classifier with quantised (integer) log-probabilities.
///
/// <para><b>Mathematical basis</b>:
///   Score(C_k) = log P(C_k) + ־£ log P(w_i | C_k)
/// </para>
///
/// <para><b>Quantisation</b>:
///   All log-probabilities are pre-multiplied by a fixed scale factor
///   (<see cref="HilConfiguration.NbcQuantisationScale"/>) and rounded to
///   <c>int32</c>.  At inference time the classifier performs <b>only integer
///   addition</b>, which is SIMD-friendly and avoids floating-point underflow.
/// </para>
///
/// <para>
///   Feature selection is expected to have been applied offline (ֿ‡ֲ² test)
///   so that only discriminative tokens are present in the model file.
/// </para>
///
/// <para>
///   <b>This class contains no built-in vocabulary.</b>
///   Call <see cref="LoadModel"/> or <see cref="SetModel"/> to supply a
///   pre-trained model before classifying any text.
/// </para>
/// </summary>
internal sealed class NaiveBayesClassifier
{
    // ג”€ג”€ Model data (loaded externally) ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    private int _categoryCount;
    private int[] _logPriors = Array.Empty<int>();                       // log P(C_k) ֳ— scale
    private Dictionary<string, int[]> _logLikelihoods = new();          // token ג†’ per-category log P(w|C)
    private int _quantScale = 1_000;

    // Default tokenisation (whitespace + punctuation split)
    private static readonly char[] DefaultSeparators = { ' ', '\t', '\n', '\r', ',', '.', ';', ':', '!', '?', '"', '\'', '(', ')', '[', ']', '{', '}', '/', '\\', '-', '—', '–', '<', '>', '=', '+', '*', '&', '#', '@' };

    /// <summary>
    /// Pluggable tokeniser function. Receives raw text, returns an array of
    /// lower-cased tokens.  The default splits on whitespace/punctuation.
    /// Replace with a morphology-aware tokeniser for Hebrew, Arabic, etc.
    /// </summary>
    public Func<string, string[]> Tokenizer { get; set; } = DefaultTokenize;

    /// <summary>Whether a model has been loaded and the classifier is ready.</summary>
    public bool IsReady => _categoryCount > 0;

    private static string[] DefaultTokenize(string text)
    {
        var raw = text.Split(DefaultSeparators, StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < raw.Length; i++)
            raw[i] = raw[i].ToLowerInvariant();
        return raw;
    }

    // ג”€ג”€ Model loading ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// Loads a pre-trained model from a binary file.
    ///
    /// <para>File format:
    ///   [int32 categoryCount]
    ///   [int32 quantScale]
    ///   [int32[] logPriors (categoryCount entries)]
    ///   [int32 vocabSize]
    ///   for each token:
    ///     [string token]
    ///     [int32[] logLikelihoods (categoryCount entries)]
    /// </para>
    /// </summary>
    public void LoadModel(string path)
    {
        using var fs = File.OpenRead(path);
        using var br = new BinaryReader(fs);

        _categoryCount = br.ReadInt32();
        _quantScale = br.ReadInt32();
        _logPriors = new int[_categoryCount];
        for (int i = 0; i < _categoryCount; i++)
            _logPriors[i] = br.ReadInt32();

        int vocabSize = br.ReadInt32();
        _logLikelihoods = new Dictionary<string, int[]>(vocabSize, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < vocabSize; i++)
        {
            string token = br.ReadString();
            int[] lls = new int[_categoryCount];
            for (int c = 0; c < _categoryCount; c++)
            {
                int val = br.ReadInt32();
                // Additive Unknown Penalties: Laplace smoothing on zero-incidence values
                // to prevent anomalous spike behavior in small payloads.
                if (val == 0) val = -_quantScale * 2;
                lls[c] = val;
            }
            _logLikelihoods[token] = lls;
        }
    }

    /// <summary>
    /// Programmatic model injection (useful for tests and dynamic updates).
    /// </summary>
    public void SetModel(
        int quantScale,
        int[] logPriors,
        Dictionary<string, int[]> logLikelihoods)
    {
        _quantScale = quantScale;
        _categoryCount = logPriors.Length;
        _logPriors = logPriors;

        // Additive Unknown Penalties: Laplace smoothing on zero-incidence values
        foreach (var lls in logLikelihoods.Values)
        {
            for (int c = 0; c < _categoryCount; c++)
            {
                if (lls[c] == 0) lls[c] = -quantScale * 2;
            }
        }
        _logLikelihoods = logLikelihoods;
    }

    // ג”€ג”€ Classification ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// Classifies <paramref name="text"/> and returns the best category
    /// together with a normalised probability (0.0 ג€“ 1.0).
    /// </summary>
    public (ContentCategory Category, double Probability) Classify(string text)
    {
        if (!IsReady)
            return (ContentCategory.Safe, 0.0);

        // Tokenise using the pluggable tokeniser
        var tokens = Tokenizer(text);

        // Compute quantised log-posterior for each category
        var scores = new long[_categoryCount]; // use long to avoid overflow on many tokens
        for (int c = 0; c < _categoryCount; c++)
            scores[c] = _logPriors[c]; // explicit widening from int to long

        foreach (var token in tokens)
        {
            if (_logLikelihoods.TryGetValue(token, out int[]? lls))
            {
                for (int c = 0; c < _categoryCount; c++)
                    scores[c] += lls[c];
            }
            // Unknown tokens are simply ignored (equivalent to uniform distribution).
        }

        // Find argmax
        int bestIdx = 0;
        long bestScore = scores[0];
        for (int c = 1; c < _categoryCount; c++)
        {
            if (scores[c] > bestScore)
            {
                bestScore = scores[c];
                bestIdx = c;
            }
        }

        // Convert quantised score to normalised probability via softmax
        double probability = QuantisedSoftmax(scores, bestIdx);

        // Map index to enum
        ContentCategory category = bestIdx < Enum.GetValues<ContentCategory>().Length
            ? (ContentCategory)bestIdx
            : ContentCategory.Safe;

        return (category, probability);
    }

    // ג”€ג”€ Math helpers ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// Softmax over quantised scores, returning the probability of the class
    /// at <paramref name="targetIdx"/>.  De-quantises before exponentiation.
    /// </summary>
    private double QuantisedSoftmax(long[] qScores, int targetIdx)
    {
        // De-quantise
        double maxScore = qScores[targetIdx] / (double)_quantScale;

        // For numerical stability, subtract the max before exponentiation
        double sumExp = 0.0;
        for (int c = 0; c < qScores.Length; c++)
        {
            double shifted = (qScores[c] / (double)_quantScale) - maxScore;
            sumExp += Math.Exp(shifted);
        }

        return 1.0 / sumExp; // exp(0) / sumExp since we subtracted max
    }

    /// <summary>
    /// Saves the current model to a binary file.
    /// </summary>
    public void SaveModel(string path)
    {
        using var fs = File.Create(path);
        using var bw = new BinaryWriter(fs);

        bw.Write(_categoryCount);
        bw.Write(_quantScale);
        foreach (int p in _logPriors) bw.Write(p);
        bw.Write(_logLikelihoods.Count);
        foreach (var (token, lls) in _logLikelihoods)
        {
            bw.Write(token);
            foreach (int ll in lls) bw.Write(ll);
        }
    }
}

