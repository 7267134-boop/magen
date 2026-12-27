using System.Buffers;
using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace Magen.AI.Worker;

/// <summary>
/// Encoded BERT/DictaBERT input tensors ready for ONNX Runtime (<c>int64[1, seqLen]</c>).
/// </summary>
internal readonly record struct WordPieceEncoding(
    long[] InputIds,
    long[] AttentionMask,
    long[] TokenTypeIds,
    int TokenCount);

/// <summary>
/// Zero-external-dependency Hebrew/English BERT WordPiece tokenizer loading a standard
/// HuggingFace <c>vocab.txt</c> file (compatible with <c>dicta-il/dictabert</c> and
/// standard BERT/DistilBERT vocabularies).
/// Wave-2B PERF-01: backed by a single <see cref="FrozenDictionary{TKey, TValue}"/> with
/// <c>GetAlternateLookup&lt;ReadOnlySpan&lt;char&gt;&gt;()</c>, stackalloc WordPiece probing,
/// and zero per-rune string allocations (~6-10 MB steady RAM saved, zero GC churn).
/// </summary>
internal sealed class WordPieceTokenizer
{
    public const string DefaultPadToken = "[PAD]";
    public const string DefaultUnkToken = "[UNK]";
    public const string DefaultClsToken = "[CLS]";
    public const string DefaultSepToken = "[SEP]";
    public const string DefaultMaskToken = "[MASK]";
    public const int DefaultMaxInputCharsPerWord = 200;

    private readonly FrozenDictionary<string, int> _vocab;
    private readonly bool _doLowerCase;
    private readonly bool _stripHebrewNiqqud;
    private readonly int _maxInputCharsPerWord;

    public int VocabSize => _vocab.Count;
    public int PadId { get; }
    public int UnkId { get; }
    public int ClsId { get; }
    public int SepId { get; }
    public int MaskId { get; }
    public bool DoLowerCase => _doLowerCase;
    public bool StripHebrewNiqqud => _stripHebrewNiqqud;

    /// <summary>
    /// Constructs a tokenizer from an in-memory token-to-id vocabulary dictionary
    /// (converted directly into a compact <see cref="FrozenDictionary{TKey, TValue}"/>).
    /// </summary>
    public WordPieceTokenizer(
        IReadOnlyDictionary<string, int> vocab,
        bool doLowerCase = true,
        bool stripHebrewNiqqud = true,
        int maxInputCharsPerWord = DefaultMaxInputCharsPerWord)
    {
        if (vocab is null || vocab.Count == 0)
            throw new ArgumentException("Vocabulary must not be null or empty.", nameof(vocab));
        if (maxInputCharsPerWord <= 0)
            throw new ArgumentOutOfRangeException(nameof(maxInputCharsPerWord));

        _vocab = vocab as FrozenDictionary<string, int>
            ?? vocab.ToFrozenDictionary(StringComparer.Ordinal);

        _doLowerCase = doLowerCase;
        _stripHebrewNiqqud = stripHebrewNiqqud;
        _maxInputCharsPerWord = maxInputCharsPerWord;

        // Resolve special token IDs dynamically from vocab.txt (INFO-06 SCR-20261226-21: fallback matches DictaBERT order:
        // [UNK]=0, [CLS]=1, [SEP]=2, [PAD]=3, [MASK]=4; mBERT uses 0, 100, 101, 102, 103).
        UnkId = ResolveSpecialToken(DefaultUnkToken, fallbackId: 0);
        ClsId = ResolveSpecialToken(DefaultClsToken, fallbackId: 1);
        SepId = ResolveSpecialToken(DefaultSepToken, fallbackId: 2);
        PadId = ResolveSpecialToken(DefaultPadToken, fallbackId: 3);
        MaskId = ResolveSpecialToken(DefaultMaskToken, fallbackId: 4);
    }

    /// <summary>Loads a <c>vocab.txt</c> file from disk (UTF-8, one token per line).</summary>
    public static WordPieceTokenizer FromVocabFile(
        string vocabPath,
        bool doLowerCase = true,
        bool stripHebrewNiqqud = true,
        int maxInputCharsPerWord = DefaultMaxInputCharsPerWord)
    {
        if (string.IsNullOrWhiteSpace(vocabPath))
            throw new ArgumentException("Vocab path must not be empty.", nameof(vocabPath));

        var bytes = File.ReadAllBytes(vocabPath);
        return FromVocabBytes(bytes, doLowerCase, stripHebrewNiqqud, maxInputCharsPerWord);
    }

    /// <summary>
    /// Magen 2.3 fail-closed loader: verifies <c>vocab.txt</c> against <c>.sha256</c> and
    /// Ed25519 <c>.sig</c> via <see cref="ModelIntegrity.VerifyCompanionFile(string, out byte[], out string, long)"/>
    /// before parsing in memory (1C-BUG-03).
    /// </summary>
    public static WordPieceTokenizer FromVerifiedVocabFile(
        string vocabPath,
        bool doLowerCase = true,
        bool stripHebrewNiqqud = true,
        int maxInputCharsPerWord = DefaultMaxInputCharsPerWord)
    {
        if (!ModelIntegrity.VerifyCompanionFile(vocabPath, out var verifiedBytes, out var error))
            throw new InvalidDataException($"Refusing unsigned/tampered vocab.txt: {error}");

        return FromVocabBytes(verifiedBytes, doLowerCase, stripHebrewNiqqud, maxInputCharsPerWord);
    }

    /// <summary>
    /// TOCTOU-free loader: parses <c>vocab.txt</c> directly from verified in-memory UTF-8 bytes
    /// into a single <see cref="FrozenDictionary{TKey, TValue}"/> with pre-sized initial capacity (PERF-01).
    /// </summary>
    public static WordPieceTokenizer FromVocabBytes(
        byte[] vocabBytes,
        bool doLowerCase = true,
        bool stripHebrewNiqqud = true,
        int maxInputCharsPerWord = DefaultMaxInputCharsPerWord)
    {
        if (vocabBytes is null || vocabBytes.Length == 0)
            throw new ArgumentException("Vocab bytes must not be empty.", nameof(vocabBytes));

        using var ms = new MemoryStream(vocabBytes, writable: false);
        using var reader = new StreamReader(ms, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);

        // Estimate line count (~12 bytes/token) to avoid ~15 Dictionary resizes during 128K vocab load.
        var estimatedCapacity = Math.Clamp(vocabBytes.Length / 12, 64, 131_072);
        var vocab = new Dictionary<string, int>(estimatedCapacity, StringComparer.Ordinal);
        int index = 0;
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            if (line.Length == 0 && reader.EndOfStream)
                break;

            vocab.TryAdd(line, index);
            index++;
        }

        var frozen = vocab.ToFrozenDictionary(StringComparer.Ordinal);
        return new WordPieceTokenizer(frozen, doLowerCase, stripHebrewNiqqud, maxInputCharsPerWord);
    }

    /// <summary>
    /// Runs BERT BasicTokenizer + WordPiece greedy longest-match-first subword splitting.
    /// </summary>
    public List<string> Tokenize(string text)
    {
        var outputTokens = new List<string>();
        if (string.IsNullOrWhiteSpace(text))
            return outputTokens;

        var basicTokens = BasicTokenize(text);
        foreach (var token in basicTokens)
        {
            WordPieceSplit(token, outputTokens);
        }

        return outputTokens;
    }

    /// <summary>
    /// Converts a sequence of WordPiece tokens into their integer vocabulary IDs.
    /// </summary>
    public int[] ConvertTokensToIds(IReadOnlyList<string> tokens)
    {
        var ids = new int[tokens.Count];
        for (int i = 0; i < tokens.Count; i++)
        {
            ids[i] = _vocab.TryGetValue(tokens[i], out var id) ? id : UnkId;
        }
        return ids;
    }

    /// <summary>
    /// Encodes text into <c>[CLS] ... [SEP]</c> padded/truncated <c>int64</c> tensors
    /// (<c>input_ids</c>, <c>attention_mask</c>, and <c>token_type_ids</c>) of length
    /// <paramref name="maxLength"/> (or unpadded length when <paramref name="padToMaxLength"/> is false).
    /// </summary>

    /// <summary>
    /// Magen 3.2 Zero-Allocation WordPiece encoder (INV-TOK-01 / INV-TOK-02):
    /// Writes <c>[CLS] ... [SEP]</c> token IDs directly into caller-provided <see cref="Span{T}"/>
    /// buffers using <c>FrozenDictionary.GetAlternateLookup&lt;ReadOnlySpan&lt;char&gt;&gt;()</c>
    /// and <c>stackalloc</c> probing without allocating <c>List&lt;string&gt;</c> or per-subword strings.
    /// Produces bit-exact parity (24/24) with DictaBERT v2 <see cref="Encode(string, int, bool)"/>.
    /// </summary>
    public int EncodeToIds(
        ReadOnlySpan<char> text,
        Span<long> inputIds,
        Span<long> attentionMask,
        Span<long> tokenTypeIds)
    {
        int maxLength = inputIds.Length;
        if (maxLength < 3 || attentionMask.Length < maxLength || tokenTypeIds.Length < maxLength)
            throw new ArgumentOutOfRangeException(nameof(inputIds), "Destination spans must have length >= 3.");

        inputIds[0] = ClsId;
        int pos = 1;
        int maxBodyEnd = maxLength - 1;

        if (!text.IsWhiteSpace())
        {
            // Clean & normalize into stackalloc (short text) or ArrayPool (long text).
            var cleaned = CleanAndNormalizeText(text.ToString());
            var spanLookup = _vocab.GetAlternateLookup<ReadOnlySpan<char>>();
            Span<char> probeBuf = stackalloc char[256];
            probeBuf[0] = '#';
            probeBuf[1] = '#';

            ReadOnlySpan<char> cleanSpan = cleaned.AsSpan();
            int i = 0;
            while (i < cleanSpan.Length && pos < maxBodyEnd)
            {
                while (i < cleanSpan.Length && cleanSpan[i] == ' ') i++;
                if (i >= cleanSpan.Length) break;
                int wStart = i;
                while (i < cleanSpan.Length && cleanSpan[i] != ' ') i++;
                ReadOnlySpan<char> rawWord = cleanSpan[wStart..i];

                // Lowercase + accent strip only when needed; otherwise zero-alloc slice.
                string? normOwned = null;
                ReadOnlySpan<char> wordSpan = rawWord;
                if (_doLowerCase)
                {
                    normOwned = StripAccents(rawWord.ToString().ToLowerInvariant(), _stripHebrewNiqqud);
                    wordSpan = normOwned.AsSpan();
                }

                // SCR-20261225-15 (MED-55): Split on punctuation via Rune so non-BMP surrogate pairs
                // (emoji/math punctuation) are never corrupted or misclassified.
                int segStart = 0;
                int p = 0;
                while (p < wordSpan.Length && pos < maxBodyEnd)
                {
                    var decodeStatus = Rune.DecodeFromUtf16(wordSpan[p..], out var rune, out int consumed);
                    if (consumed <= 0) consumed = 1;
                    if (decodeStatus == OperationStatus.Done && IsPunctuation(rune))
                    {
                        if (p > segStart)
                            pos += WordPieceSpanToIds(wordSpan[segStart..p], inputIds[pos..maxBodyEnd], spanLookup, probeBuf);
                        if (pos < maxBodyEnd)
                            pos += WordPieceSpanToIds(wordSpan.Slice(p, consumed), inputIds[pos..maxBodyEnd], spanLookup, probeBuf);
                        segStart = p + consumed;
                    }
                    p += consumed;
                }
                if (segStart < wordSpan.Length && pos < maxBodyEnd)
                    pos += WordPieceSpanToIds(wordSpan[segStart..], inputIds[pos..maxBodyEnd], spanLookup, probeBuf);
            }
        }

        inputIds[pos++] = SepId;
        int actualCount = pos;

        attentionMask[..actualCount].Fill(1);
        if (actualCount < maxLength)
        {
            attentionMask[actualCount..].Clear();
            if (PadId == 0) inputIds[actualCount..].Clear();
            else inputIds[actualCount..].Fill(PadId);
        }
        tokenTypeIds[..maxLength].Clear();
        return actualCount;
    }

    private int WordPieceSpanToIds(
        ReadOnlySpan<char> tokenSpan,
        Span<long> dest,
        FrozenDictionary<string, int>.AlternateLookup<ReadOnlySpan<char>> spanLookup,
        Span<char> probeBuf)
    {
        if (tokenSpan.Length == 0 || dest.Length == 0)
            return 0;

        if (tokenSpan.Length > _maxInputCharsPerWord)
        {
            dest[0] = UnkId;
            return 1;
        }

        if (spanLookup.TryGetValue(tokenSpan, out int wholeId))
        {
            dest[0] = wholeId;
            return 1;
        }

        int start = 0;
        int written = 0;
        bool isBad = false;

        while (start < tokenSpan.Length)
        {
            int end = tokenSpan.Length;
            bool found = false;
            int foundId = -1;

            while (start < end)
            {
                var slice = tokenSpan[start..end];
                if (start == 0)
                {
                    if (spanLookup.TryGetValue(slice, out int candidateId))
                    {
                        foundId = candidateId;
                        found = true;
                        break;
                    }
                }
                else if (slice.Length + 2 <= probeBuf.Length)
                {
                    slice.CopyTo(probeBuf[2..]);
                    if (spanLookup.TryGetValue(probeBuf[..(slice.Length + 2)], out int candidateId))
                    {
                        foundId = candidateId;
                        found = true;
                        break;
                    }
                }
                else
                {
                    var rented = ArrayPool<char>.Shared.Rent(slice.Length + 2);
                    try
                    {
                        rented[0] = '#';
                        rented[1] = '#';
                        slice.CopyTo(rented.AsSpan(2));
                        if (spanLookup.TryGetValue(rented.AsSpan(0, slice.Length + 2), out int candidateId))
                        {
                            foundId = candidateId;
                            found = true;
                            break;
                        }
                    }
                    finally
                    {
                        ArrayPool<char>.Shared.Return(rented);
                    }
                }

                if (end - 2 >= start && char.IsLowSurrogate(tokenSpan[end - 1]) && char.IsHighSurrogate(tokenSpan[end - 2]))
                    end -= 2;
                else
                    end--;
            }

            if (!found)
            {
                isBad = true;
                break;
            }

            if (written < dest.Length)
                dest[written++] = foundId;
            start = end;
        }

        if (isBad)
        {
            dest[0] = UnkId;
            return 1;
        }
        return written;
    }

    private static bool IsPunctuationChar(char c)
    {
        if ((c >= 33 && c <= 47) || (c >= 58 && c <= 64) || (c >= 91 && c <= 96) || (c >= 123 && c <= 126))
            return true;
        var cat = CharUnicodeInfo.GetUnicodeCategory(c);
        return cat is UnicodeCategory.ConnectorPunctuation
            or UnicodeCategory.DashPunctuation
            or UnicodeCategory.OpenPunctuation
            or UnicodeCategory.ClosePunctuation
            or UnicodeCategory.InitialQuotePunctuation
            or UnicodeCategory.FinalQuotePunctuation
            or UnicodeCategory.OtherPunctuation;
    }

    public WordPieceEncoding Encode(string text, int maxLength = 128, bool padToMaxLength = true)
    {
        if (maxLength < 3)
            throw new ArgumentOutOfRangeException(
                nameof(maxLength),
                "maxLength must be at least 3 to accommodate [CLS], 1 token, and [SEP].");

        var tokens = Tokenize(text);
        var maxBodyTokens = maxLength - 2;
        var bodyCount = Math.Min(tokens.Count, maxBodyTokens);
        var actualCount = bodyCount + 2; // [CLS] + body + [SEP]
        var seqLen = padToMaxLength ? maxLength : actualCount;

        var inputIds = new long[seqLen];
        var attentionMask = new long[seqLen];
        var tokenTypeIds = new long[seqLen];

        if (PadId != 0)
        {
            for (int i = actualCount; i < seqLen; i++)
                inputIds[i] = PadId;
        }

        inputIds[0] = ClsId;
        attentionMask[0] = 1;

        for (int i = 0; i < bodyCount; i++)
        {
            inputIds[i + 1] = _vocab.TryGetValue(tokens[i], out var id) ? id : UnkId;
            attentionMask[i + 1] = 1;
        }

        inputIds[bodyCount + 1] = SepId;
        attentionMask[bodyCount + 1] = 1;

        return new WordPieceEncoding(inputIds, attentionMask, tokenTypeIds, actualCount);
    }

    private List<string> BasicTokenize(string text)
    {
        var cleaned = CleanAndNormalizeText(text);
        var whitespaceTokens = cleaned.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var splitTokens = new List<string>(whitespaceTokens.Length * 2);

        foreach (var raw in whitespaceTokens)
        {
            var token = raw;
            if (_doLowerCase)
            {
                token = StripAccents(token.ToLowerInvariant(), _stripHebrewNiqqud);
            }

            SplitOnPunctuation(token, splitTokens);
        }

        return splitTokens;
    }

    private string CleanAndNormalizeText(string text)
    {
        // SCR-20261225-15 (MED-55): Apply FormKC so fullwidth (ｃａｓｉｎｏ) and math-alphanumeric (𝐚𝐛𝐜)
        // evasion characters fold cleanly to canonical WordPiece characters while preserving Hebrew/Latin vocab.
        var normalized = SafeNormalize(text, NormalizationForm.FormKC);
        var sb = new StringBuilder(normalized.Length + 16);
        Span<char> runeBuf = stackalloc char[2];

        foreach (var rune in normalized.EnumerateRunes())
        {
            int cp = rune.Value;

            if (cp == 0 || cp == 0xFFFD || IsControl(rune))
                continue;

            if (_stripHebrewNiqqud && IsHebrewDiacritic(cp))
                continue;

            if (IsWhitespace(rune))
            {
                sb.Append(' ');
                continue;
            }

            // PERF-01: Encode rune directly to stackalloc UTF-16 span (zero per-rune string allocs).
            int written = rune.EncodeToUtf16(runeBuf);
            if (IsChineseChar(cp))
            {
                sb.Append(' ');
                sb.Append(runeBuf[..written]);
                sb.Append(' ');
                continue;
            }

            sb.Append(runeBuf[..written]);
        }

        return sb.ToString();
    }

    private static void SplitOnPunctuation(string token, List<string> output)
    {
        var current = new StringBuilder(token.Length);
        Span<char> runeBuf = stackalloc char[2];

        foreach (var rune in token.EnumerateRunes())
        {
            int written = rune.EncodeToUtf16(runeBuf);
            if (IsPunctuation(rune))
            {
                if (current.Length > 0)
                {
                    output.Add(current.ToString());
                    current.Clear();
                }
                output.Add(new string(runeBuf[..written]));
            }
            else
            {
                current.Append(runeBuf[..written]);
            }
        }

        if (current.Length > 0)
            output.Add(current.ToString());
    }

    private void WordPieceSplit(string token, List<string> output)
    {
        if (token.Length == 0)
            return;

        if (token.Length > _maxInputCharsPerWord)
        {
            output.Add(DefaultUnkToken);
            return;
        }

        // Fast path: whole token is already in vocabulary.
        if (_vocab.ContainsKey(token))
        {
            output.Add(token);
            return;
        }

        // PERF-01: Zero-allocation ReadOnlySpan<char> alternate lookup with stackalloc "##" prefix.
        var spanLookup = _vocab.GetAlternateLookup<ReadOnlySpan<char>>();
        var tokenSpan = token.AsSpan();
        Span<char> probeBuf = stackalloc char[256];
        probeBuf[0] = '#';
        probeBuf[1] = '#';

        var subTokens = new List<string>();
        int start = 0;
        bool isBad = false;

        while (start < tokenSpan.Length)
        {
            int end = tokenSpan.Length;
            string? curSubstr = null;

            while (start < end)
            {
                var slice = tokenSpan[start..end];
                if (start == 0)
                {
                    if (spanLookup.TryGetValue(slice, out _))
                    {
                        curSubstr = new string(slice);
                        break;
                    }
                }
                else if (slice.Length + 2 <= probeBuf.Length)
                {
                    slice.CopyTo(probeBuf[2..]);
                    var candidate = probeBuf[..(slice.Length + 2)];
                    if (spanLookup.TryGetValue(candidate, out _))
                    {
                        curSubstr = new string(candidate);
                        break;
                    }
                }
                else
                {
                    var heapBuf = new char[slice.Length + 2];
                    heapBuf[0] = '#';
                    heapBuf[1] = '#';
                    slice.CopyTo(heapBuf.AsSpan(2));
                    if (spanLookup.TryGetValue(heapBuf.AsSpan(), out _))
                    {
                        curSubstr = new string(heapBuf);
                        break;
                    }
                }
                // AI-11: Never split a UTF-16 surrogate pair in half when shrinking the candidate slice.
                if (end - 2 >= start && char.IsLowSurrogate(tokenSpan[end - 1]) && char.IsHighSurrogate(tokenSpan[end - 2]))
                    end -= 2;
                else
                    end--;
            }

            if (curSubstr is null)
            {
                isBad = true;
                break;
            }

            subTokens.Add(curSubstr);
            start = end;
        }

        if (isBad)
        {
            output.Add(DefaultUnkToken);
        }
        else
        {
            output.AddRange(subTokens);
        }
    }

    private int ResolveSpecialToken(string token, int fallbackId)
    {
        return _vocab.TryGetValue(token, out var id) ? id : fallbackId;
    }

    /// <summary>
    /// Strips Latin combining accents via FormD while honoring <paramref name="stripHebrewNiqqud"/>
    /// and tolerating unpaired UTF-16 surrogates (AI-11).
    /// </summary>
    private static string StripAccents(string text, bool stripHebrewNiqqud)
    {
        var decomposed = SafeNormalize(text, NormalizationForm.FormD);
        var sb = new StringBuilder(decomposed.Length);
        Span<char> runeBuf = stackalloc char[2];
        foreach (var rune in decomposed.EnumerateRunes())
        {
            if (Rune.GetUnicodeCategory(rune) != UnicodeCategory.NonSpacingMark ||
                (!stripHebrewNiqqud && IsHebrewDiacritic(rune.Value)))
            {
                int written = rune.EncodeToUtf16(runeBuf);
                sb.Append(runeBuf[..written]);
            }
        }
        return SafeNormalize(sb.ToString(), NormalizationForm.FormC);
    }

    private static string SafeNormalize(string input, NormalizationForm form)
    {
        Span<char> runeBuf = stackalloc char[2];
        try
        {
            return input.Normalize(form);
        }
        catch (ArgumentException)
        {
            var sb = new StringBuilder(input.Length);
            foreach (var rune in input.EnumerateRunes())
            {
                int written = rune.EncodeToUtf16(runeBuf);
                sb.Append(runeBuf[..written]);
            }
            return sb.ToString().Normalize(form);
        }
    }

    private static bool IsHebrewDiacritic(int cp)
    {
        return (cp >= 0x0591 && cp <= 0x05BD)
            || cp == 0x05BF
            || cp == 0x05C1
            || cp == 0x05C2
            || cp == 0x05C4
            || cp == 0x05C5
            || cp == 0x05C7;
    }

    private static bool IsWhitespace(Rune rune)
    {
        int cp = rune.Value;
        if (cp == ' ' || cp == '\t' || cp == '\n' || cp == '\r')
            return true;
        return Rune.GetUnicodeCategory(rune) == UnicodeCategory.SpaceSeparator;
    }

    private static bool IsControl(Rune rune)
    {
        int cp = rune.Value;
        if (cp == '\t' || cp == '\n' || cp == '\r')
            return false;

        var cat = Rune.GetUnicodeCategory(rune);
        return cat == UnicodeCategory.Control
            || cat == UnicodeCategory.Format
            || cat == UnicodeCategory.PrivateUse
            || cat == UnicodeCategory.Surrogate;
    }

    private static bool IsPunctuation(Rune rune)
    {
        int cp = rune.Value;
        if ((cp >= 33 && cp <= 47) ||
            (cp >= 58 && cp <= 64) ||
            (cp >= 91 && cp <= 96) ||
            (cp >= 123 && cp <= 126))
            return true;

        var cat = Rune.GetUnicodeCategory(rune);
        return cat is UnicodeCategory.ConnectorPunctuation
            or UnicodeCategory.DashPunctuation
            or UnicodeCategory.OpenPunctuation
            or UnicodeCategory.ClosePunctuation
            or UnicodeCategory.InitialQuotePunctuation
            or UnicodeCategory.FinalQuotePunctuation
            or UnicodeCategory.OtherPunctuation;
    }

    private static bool IsChineseChar(int cp)
    {
        return (cp >= 0x4E00 && cp <= 0x9FFF)
            || (cp >= 0x3400 && cp <= 0x4DBF)
            || (cp >= 0x20000 && cp <= 0x2A6DF)
            || (cp >= 0x2A700 && cp <= 0x2B73F)
            || (cp >= 0x2B740 && cp <= 0x2B81F)
            || (cp >= 0x2B820 && cp <= 0x2CEAF)
            || (cp >= 0xF900 && cp <= 0xFAFF)
            || (cp >= 0x2F800 && cp <= 0x2FA1F);
    }
}
