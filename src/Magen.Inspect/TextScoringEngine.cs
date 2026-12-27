namespace Magen.Inspect;

using System.Buffers;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using Magen.Shared;

/// <summary>
/// PHASE 3 ALGORITHMIC TEXT SCORING ENGINE (Magen 3.3 — Universal Multilingual Anti-Evasion &amp; O(1) ASCII Hot Path).
/// Upgrades over Magen 3.2:
/// 1. Canonical Invisible / Format / Filler Table: unified across InvisibleChars, IsInvisibleChar, and IsIgnorableOrDiacritic
///    (includes U+061C ALM, U+2800, U+3164, U+2061..U+2064, U+FE00..U+FE0F — eliminates StripInvisible OOB &amp; ALM bypass).
/// 2. Safe Surrogate Bounds &amp; Expanded Unicode Folding:
///    - Fixes effectiveSrc surrogate bounds check (U+1D400..U+1D7FF Mathematical Alphanumerics).
///    - Hebrew/Arabic Presentation Forms (U+FB1D..FB4F, U+FB50..FDFF, U+FE70..FEFC), Gershayim (״→"), Russian (ё→е),
///      German (ß→ss), Vietnamese (U+1E00..1EFF), Triple Hebrew Proclitics (וכש, ומה, לכש), Aramaic (ד).
///    - Connects IsEndBoundaryValid with 2-letter root protection (שד never matches שדה) and short Scunthorpe
///      hyphen/underscore compound protection (butt-on, anal-ytics).
/// 3. Calibrated ScriptRouting LR→Probability conversion (fixes P0 unit mismatch on clean Russian/Arabic/Greek/CJK text).
/// 4. BiDi RLO (\u202E) visual reversal, pure-Cyrillic &amp; Leet+Cyrillic homoglyphs, double/leading Leet,
///    and multi-pass (up to 3x) HTML entity decoding with leading zeros and non-BMP surrogate output.
/// </summary>
internal sealed partial class TextScoringEngine
{
    private static readonly byte FlagLetter = 1;
    private static readonly byte FlagDigit = 2;
    private static readonly byte FlagLeet = 4;
    private static readonly byte FlagSplitDelim = 8;

    private static readonly char[] AsciiLowerTable = BuildAsciiLowerTable();
    private static readonly byte[] AsciiFlagsTable = BuildAsciiFlagsTable();

    private readonly FilteringThresholds _thresholds;
    private readonly HashSet<string> _flaggedWords;
    private readonly HashSet<string> _allowlist;
    private readonly AhoCorasickMatcher _matcher = new();
    private readonly byte[] _patternScriptMode; // 0=Default, 1=Hebrew, 2=Arabic, 3=Unspaced(CJK/Thai/Lao/Khmer/Myanmar)
    private readonly byte[] _patternSeverity;   // 1=Mild, 2=Gray/Ambiguous, 3=Certain Severe Block

    internal static readonly byte ModeDefault = 0;
    internal static readonly byte ModeHebrew = 1;
    internal static readonly byte ModeArabic = 2;
    internal static readonly byte ModeUnspaced = 3;

    private readonly TextAnalysisRouter? _scriptRouter;
    internal bool DictionaryLoaded { get; }

    public TextScoringEngine(
        IEnumerable<string>? flaggedWords = null,
        FilteringThresholds? thresholds = null,
        IEnumerable<string>? allowlistWords = null,
        IReadOnlyDictionary<string, int>? severityByTerm = null,
        TextAnalysisRouter? scriptRouter = null,
        bool? dictionaryLoadedOverride = null)
    {
        _flaggedWords = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        _allowlist = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (allowlistWords is not null)
        {
            foreach (var w in allowlistWords)
            {
                if (string.IsNullOrWhiteSpace(w)) continue;
                _allowlist.Add(NormalizeTerm(w));
            }
        }

        var modeList = new List<byte>();
        var sevList = new List<byte>();
        if (flaggedWords is not null)
        {
            foreach (var raw in flaggedWords)
            {
                if (string.IsNullOrWhiteSpace(raw)) continue;
                var norm = NormalizeTerm(raw);
                if (norm.Length == 0) continue;
                if (_flaggedWords.Add(norm))
                {
                    _matcher.AddPattern(norm);
                    modeList.Add(ClassifyPatternScriptMode(norm));
                    int sev = 2; // default gray/medium severity
                    if (severityByTerm is not null &&
                        (severityByTerm.TryGetValue(raw.Trim(), out int s1) || severityByTerm.TryGetValue(norm, out s1)))
                    {
                        sev = Math.Clamp(s1, 1, 3);
                    }
                    sevList.Add((byte)sev);
                    if (norm.Length >= 4 && IsHebrewLetter(norm[0]) && norm[^1] == 'ה')
                    {
                        string plural = string.Concat(norm.AsSpan(0, norm.Length - 1), "ות");
                        if (_flaggedWords.Add(plural))
                        {
                            _matcher.AddPattern(plural);
                            modeList.Add(ModeHebrew);
                            sevList.Add((byte)sev);
                        }
                    }
                }
            }
        }

        _matcher.Build();
        _patternScriptMode = modeList.ToArray();
        _patternSeverity = sevList.ToArray();
        _thresholds = thresholds ?? new FilteringThresholds();
        _scriptRouter = scriptRouter;
        DictionaryLoaded = dictionaryLoadedOverride ?? (_flaggedWords.Count > 0);
        MaxPatternLength = _flaggedWords.Count == 0
            ? 0 : _flaggedWords.Max(w => w.Length);
    }

    internal int MaxPatternLength { get; }

    internal static byte ClassifyPatternScriptMode(string norm)
    {
        if (string.IsNullOrEmpty(norm)) return ModeDefault;
        char c0 = norm[0];
        if (IsHebrewLetter(c0)) return ModeHebrew;
        if (IsArabicLetter(c0)) return ModeArabic;
        if (IsUnspacedScriptChar(c0)) return ModeUnspaced;
        return ModeDefault;
    }

    private static char[] BuildAsciiLowerTable()
    {
        var t = new char[128];
        for (int i = 0; i < 128; i++)
            t[i] = (i >= 'A' && i <= 'Z') ? (char)(i | 0x20) : (char)i;
        return t;
    }

    private static byte[] BuildAsciiFlagsTable()
    {
        var t = new byte[128];
        for (int i = 0; i < 128; i++)
        {
            byte f = 0;
            if ((i >= 'a' && i <= 'z') || (i >= 'A' && i <= 'Z')) f |= FlagLetter;
            if (i >= '0' && i <= '9') f |= FlagDigit;
            if (i is '0' or '1' or '3' or '4' or '5' or '7' or '8' or '@' or '$' or '!') f |= FlagLeet;
            if (i is '.' or '-' or '_' or '*' or '/' or ' ' or '|' or '"' or '\'' or ',' or '~') f |= FlagSplitDelim;
            t[i] = f;
        }
        return t;
    }

    public static double DomMultiplier(string? semanticTag) => semanticTag?.ToLowerInvariant() switch
    {
        "nav" or "header" => 1.5,
        "footer" or "aside" => 0.5,
        "caption" => 1.25,
        _ => 1.0
    };

    public static double PointsToProbability(double points) =>
        ScoringContext.Sigmoid((points - 50.0) / 12.0);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int ComputeNormBufferCapacity(int srcLen) => Math.Min(int.MaxValue / 4, srcLen * 4 + 64);

    private static readonly System.Buffers.SearchValues<char> BidiTriggerChars =
        System.Buffers.SearchValues.Create(['\u202E', '\u2067', '\u202B', '\u202D']);

    private static bool ContainsBidiEntityHint(ReadOnlySpan<char> span) =>
        span.IndexOf('&') >= 0 &&
        (span.IndexOf("202e", StringComparison.OrdinalIgnoreCase) >= 0 ||
         span.IndexOf("8238", StringComparison.Ordinal) >= 0 ||
         span.IndexOf("2067", StringComparison.OrdinalIgnoreCase) >= 0 ||
         span.IndexOf("8295", StringComparison.Ordinal) >= 0 ||
         span.IndexOf("202b", StringComparison.OrdinalIgnoreCase) >= 0 ||
         span.IndexOf("8235", StringComparison.Ordinal) >= 0 ||
         span.IndexOf("202d", StringComparison.OrdinalIgnoreCase) >= 0 ||
         span.IndexOf("8237", StringComparison.Ordinal) >= 0);

    public int CountFlaggedWords(string text)
    {
        if (_matcher.PatternCount == 0 || string.IsNullOrWhiteSpace(text)) return 0;

        int patCount = _matcher.PatternCount;
        int wordCount = (patCount + 63) >> 6;
        ulong[]? rentedBits = null;
        Span<ulong> seenBits = wordCount <= 32
            ? stackalloc ulong[wordCount]
            : (rentedBits = ArrayPool<ulong>.Shared.Rent(wordCount)).AsSpan(0, wordCount);
        seenBits.Clear();

        char[]? rentedNorm = null;
        try
        {
            // SCR-20261213-05: L2-cache-friendly overlapping 32KB windowing for large documents (>32KB).
            // Keeps NormalizeForScan + ScanObfuscatedVariants hot inside L2 cache for strict O(N) scaling
            // while preserving 100% cross-boundary term detection via 256-char overlap.
            int l2WindowChars = Constants.TextScanL2WindowChars;
            int overlapChars = Constants.TextScanL2OverlapChars;
            int hits = 0;

            if (text.Length > l2WindowChars)
            {
                int winBufCap = ComputeNormBufferCapacity(l2WindowChars + overlapChars);
                rentedNorm = ArrayPool<char>.Shared.Rent(winBufCap);
                Span<char> normBuf = rentedNorm.AsSpan(0, winBufCap);
                ReadOnlySpan<char> fullSpan = text.AsSpan();
                int pos = 0;
                while (pos < fullSpan.Length)
                {
                    int start = pos == 0 ? 0 : pos - overlapChars;
                    if (start > 0)
                    {
                        int maxStart = Math.Max(start, pos - 64);
                        int candidateStart = start;
                        while (candidateStart < maxStart && !char.IsWhiteSpace(fullSpan[candidateStart - 1]))
                            candidateStart++;
                        if (candidateStart < maxStart)
                            start = candidateStart;
                    }

                    int end = Math.Min(fullSpan.Length, pos + l2WindowChars);
                    if (end < fullSpan.Length)
                    {
                        int minEnd = Math.Max(pos + 64, end - overlapChars);
                        int candidateEnd = end;
                        while (candidateEnd > minEnd && !char.IsWhiteSpace(fullSpan[candidateEnd - 1]))
                            candidateEnd--;
                        if (candidateEnd > minEnd)
                            end = candidateEnd;
                    }

                    ReadOnlySpan<char> slice = fullSpan.Slice(start, end - start);
                    string? decodedWin = null;
                    if (slice.IndexOf('%') >= 0)
                        decodedWin = DecodeUrlPercent(slice.ToString());
                    if ((decodedWin is not null ? decodedWin.AsSpan() : slice).Contains("\\u", StringComparison.Ordinal))
                        decodedWin = DecodeJsonUnicode(decodedWin ?? slice.ToString());
                    ReadOnlySpan<char> effectiveSlice = decodedWin is not null ? decodedWin.AsSpan() : slice;

                    int normLen = NormalizeForScan(
                        effectiveSlice,
                        normBuf,
                        out bool hasLeetCandidate,
                        out bool hasElongation,
                        out bool hasPunctSplit);
                    var normSpan = normBuf.Slice(0, normLen);
                    hits += ScanNormalizedSpan(normSpan, seenBits, carryLen: 0, seenSet: null);
                    if (hasLeetCandidate || hasElongation || hasPunctSplit)
                    {
                        hits += ScanObfuscatedVariants(normSpan, hasLeetCandidate, hasElongation, hasPunctSplit, seenBits, seenSet: null);
                    }
                    hits += ScanBidiSliceIfNeeded(effectiveSlice, seenBits, seenSet: null);
                    pos = end;
                }
            }
            else
            {
                string effectiveText = text;
                if (effectiveText.IndexOf('%') >= 0) effectiveText = DecodeUrlPercent(effectiveText);
                if (effectiveText.Contains("\\u", StringComparison.Ordinal)) effectiveText = DecodeJsonUnicode(effectiveText);
                ReadOnlySpan<char> effectiveSpan = effectiveText.AsSpan();

                int bufCap = ComputeNormBufferCapacity(effectiveSpan.Length);
                Span<char> normBuf = bufCap <= 2048
                    ? stackalloc char[bufCap]
                    : (rentedNorm = ArrayPool<char>.Shared.Rent(bufCap)).AsSpan(0, bufCap);

                int normLen = NormalizeForScan(
                    effectiveSpan,
                    normBuf,
                    out bool hasLeetCandidate,
                    out bool hasElongation,
                    out bool hasPunctSplit);

                var normSpan = normBuf.Slice(0, normLen);
                hits = ScanNormalizedSpan(normSpan, seenBits, carryLen: 0, seenSet: null);

                if (hasLeetCandidate || hasElongation || hasPunctSplit)
                {
                    hits += ScanObfuscatedVariants(normSpan, hasLeetCandidate, hasElongation, hasPunctSplit, seenBits, seenSet: null);
                }
                hits += ScanBidiSliceIfNeeded(effectiveSpan, seenBits, seenSet: null);
            }

            return hits;
        }
        finally
        {
            if (rentedNorm is not null) ArrayPool<char>.Shared.Return(rentedNorm);
            if (rentedBits is not null) ArrayPool<ulong>.Shared.Return(rentedBits);
        }
    }

    /// <summary>
    /// 3-Zone Algorithmic Text Analysis (Magen 3.3 — Black / Gray / White Pipeline Contract):
    /// Separates Certain Severe Blocks (Severity 3) from Ambiguous Gray-Zone Signals (Severity 2)
    /// and Mild Signals (Severity 1), tracking whether intentional obfuscation was detected
    /// and converting ScriptRouting likelihood ratios into calibrated probabilities.
    /// </summary>
    public TextScanAnalysis AnalyzeText(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return TextScanAnalysis.Clean;

        string scriptSample = text.Length > Constants.TextScanL2WindowChars ? text.Substring(0, Constants.TextScanL2WindowChars) : text;
        var detectedScript = ScriptDetector.Detect(scriptSample);
        bool requiresNonDictaBert = !ScriptDetector.IsDictaBertSupported(detectedScript);

        if (_matcher.PatternCount == 0)
        {
            if (!DictionaryLoaded)
                return new TextScanAnalysis(TextVerdictZone.GrayDoubt, 0, 0, 0, 0, false, 0.50, detectedScript, requiresNonDictaBert);

            double routerProb = _scriptRouter is not null
                ? TextAnalysisRouter.LikelihoodRatioToProbability(_scriptRouter.ScoreText(text))
                : 0.0;
            if (routerProb >= 0.50)
                return new TextScanAnalysis(TextVerdictZone.GrayDoubt, 1, 0, 1, 0, false, Math.Clamp(routerProb, 0.45, 0.90), detectedScript, requiresNonDictaBert);

            return new TextScanAnalysis(TextVerdictZone.WhiteClean, 0, 0, 0, 0, false, 0.02, detectedScript, requiresNonDictaBert);
        }

        int patCount = _matcher.PatternCount;
        int wordCount = (patCount + 63) >> 6;
        ulong[]? rentedBits = null;
        Span<ulong> seenBits = wordCount <= 32
            ? stackalloc ulong[wordCount]
            : (rentedBits = ArrayPool<ulong>.Shared.Rent(wordCount)).AsSpan(0, wordCount);
        seenBits.Clear();

        char[]? rentedNorm = null;
        try
        {
            int l2WindowChars = Constants.TextScanL2WindowChars;
            int overlapChars = Constants.TextScanL2OverlapChars;
            int primaryHits = 0;
            int obfHits = 0;

            if (text.Length > l2WindowChars)
            {
                int winBufCap = ComputeNormBufferCapacity(l2WindowChars + overlapChars);
                rentedNorm = ArrayPool<char>.Shared.Rent(winBufCap);
                Span<char> normBuf = rentedNorm.AsSpan(0, winBufCap);
                ReadOnlySpan<char> fullSpan = text.AsSpan();
                int pos = 0;
                while (pos < fullSpan.Length)
                {
                    int start = pos == 0 ? 0 : pos - overlapChars;
                    if (start > 0)
                    {
                        int maxStart = Math.Max(start, pos - 64);
                        int candidateStart = start;
                        while (candidateStart < maxStart && !char.IsWhiteSpace(fullSpan[candidateStart - 1]))
                            candidateStart++;
                        if (candidateStart < maxStart)
                            start = candidateStart;
                    }

                    int end = Math.Min(fullSpan.Length, pos + l2WindowChars);
                    if (end < fullSpan.Length)
                    {
                        int minEnd = Math.Max(pos + 64, end - overlapChars);
                        int candidateEnd = end;
                        while (candidateEnd > minEnd && !char.IsWhiteSpace(fullSpan[candidateEnd - 1]))
                            candidateEnd--;
                        if (candidateEnd > minEnd)
                            end = candidateEnd;
                    }

                    ReadOnlySpan<char> slice = fullSpan.Slice(start, end - start);
                    string? decodedWin = null;
                    bool hadEncodedObf = false;
                    if (slice.IndexOf('%') >= 0)
                    {
                        string rawStr = slice.ToString();
                        string dec = DecodeUrlPercent(rawStr, out bool decodedWordChar);
                        if (!string.Equals(dec, rawStr, StringComparison.Ordinal))
                        {
                            decodedWin = dec;
                            if (decodedWordChar) hadEncodedObf = true;
                        }
                    }
                    if ((decodedWin is not null ? decodedWin.AsSpan() : slice).Contains("\\u", StringComparison.Ordinal))
                    {
                        string baseStr = decodedWin ?? slice.ToString();
                        string dec = DecodeJsonUnicode(baseStr);
                        if (!string.Equals(dec, baseStr, StringComparison.Ordinal))
                        {
                            decodedWin = dec;
                            hadEncodedObf = true;
                        }
                    }
                    ReadOnlySpan<char> effectiveSlice = decodedWin is not null ? decodedWin.AsSpan() : slice;

                    int normLen = NormalizeForScan(
                        effectiveSlice,
                        normBuf,
                        out bool hasLeetCandidate,
                        out bool hasElongation,
                        out bool hasPunctSplit);
                    var normSpan = normBuf.Slice(0, normLen);
                    int winPrimary = ScanNormalizedSpan(normSpan, seenBits, carryLen: 0, seenSet: null);
                    if (hadEncodedObf) obfHits += winPrimary;
                    else primaryHits += winPrimary;

                    if (hasLeetCandidate || hasElongation || hasPunctSplit)
                    {
                        obfHits += ScanObfuscatedVariants(normSpan, hasLeetCandidate, hasElongation, hasPunctSplit, seenBits, seenSet: null);
                    }
                    obfHits += ScanBidiSliceIfNeeded(effectiveSlice, seenBits, seenSet: null);
                    pos = end;
                }
            }
            else
            {
                string effectiveText = text;
                bool hadEncodedObf = false;
                if (effectiveText.IndexOf('%') >= 0)
                {
                    string dec = DecodeUrlPercent(effectiveText, out bool decodedWordChar);
                    if (!string.Equals(dec, effectiveText, StringComparison.Ordinal))
                    {
                        effectiveText = dec;
                        if (decodedWordChar) hadEncodedObf = true;
                    }
                }
                if (effectiveText.Contains("\\u", StringComparison.Ordinal))
                {
                    string dec = DecodeJsonUnicode(effectiveText);
                    if (!string.Equals(dec, effectiveText, StringComparison.Ordinal))
                    {
                        effectiveText = dec;
                        hadEncodedObf = true;
                    }
                }
                ReadOnlySpan<char> effectiveSpan = effectiveText.AsSpan();

                int bufCap = ComputeNormBufferCapacity(effectiveSpan.Length);
                Span<char> normBuf = bufCap <= 2048
                    ? stackalloc char[bufCap]
                    : (rentedNorm = ArrayPool<char>.Shared.Rent(bufCap)).AsSpan(0, bufCap);

                int normLen = NormalizeForScan(
                    effectiveSpan,
                    normBuf,
                    out bool hasLeetCandidate,
                    out bool hasElongation,
                    out bool hasPunctSplit);

                var normSpan = normBuf.Slice(0, normLen);
                int hitCount = ScanNormalizedSpan(normSpan, seenBits, carryLen: 0, seenSet: null);
                if (hadEncodedObf) obfHits += hitCount;
                else primaryHits += hitCount;

                if (hasLeetCandidate || hasElongation || hasPunctSplit)
                {
                    obfHits += ScanObfuscatedVariants(normSpan, hasLeetCandidate, hasElongation, hasPunctSplit, seenBits, seenSet: null);
                }

                obfHits += ScanBidiSliceIfNeeded(effectiveSpan, seenBits, seenSet: null);
            }

            int total = primaryHits + obfHits;
            if (total == 0)
            {
                if (_scriptRouter is not null && requiresNonDictaBert)
                {
                    double routedProb = TextAnalysisRouter.LikelihoodRatioToProbability(_scriptRouter.ScoreText(text));
                    if (routedProb >= 0.40)
                        return new TextScanAnalysis(TextVerdictZone.GrayDoubt, 1, 0, 1, 0, false, Math.Clamp(routedProb, 0.40, 0.90), detectedScript, requiresNonDictaBert);
                }
                return new TextScanAnalysis(TextVerdictZone.WhiteClean, 0, 0, 0, 0, false, 0.02, detectedScript, requiresNonDictaBert);
            }

            int severe = 0, gray = 0, mild = 0;
            for (int p = 0; p < patCount; p++)
            {
                if ((seenBits[p >> 6] & (1UL << (p & 63))) != 0)
                {
                    byte sev = _patternSeverity[p];
                    if (sev >= 3) severe++;
                    else if (sev == 2) gray++;
                    else mild++;
                }
            }

            bool obfDetected = obfHits > 0;
            TextVerdictZone zone;
            double riskScore;

            // Black Zone: Certain bad intent (Severity 3 hit, or obfuscated multiple gray hits, or >= 3 gray hits)
            if (severe >= 1 || (gray >= 2 && obfDetected) || gray >= 3)
            {
                zone = TextVerdictZone.BlackCertain;
                riskScore = Math.Min(0.99, 0.85 + 0.05 * severe + (obfDetected ? 0.08 : 0.0));
            }
            // Gray Zone: Doubt / Ambiguous (1-2 gray hits, or >=2 mild hits, or obfuscated mild hit) -> escalate with warnings!
            else if (gray >= 1 || mild >= 2 || (mild >= 1 && obfDetected))
            {
                zone = TextVerdictZone.GrayDoubt;
                riskScore = Math.Clamp(0.42 + 0.14 * (gray - 1) + 0.08 * mild + (obfDetected ? 0.15 : 0.0), 0.35, 0.72);
            }
            // White Zone: Single casual mild word with no obfuscation (e.g. "damn good recipe") -> Allow (zero over-blocking!)
            else
            {
                zone = TextVerdictZone.WhiteClean;
                riskScore = 0.12;
            }

            if (_scriptRouter is not null && requiresNonDictaBert)
            {
                double routedProb = TextAnalysisRouter.LikelihoodRatioToProbability(_scriptRouter.ScoreText(text));
                if (routedProb > riskScore)
                {
                    riskScore = Math.Clamp(routedProb, 0.02, 0.99);
                    if (zone == TextVerdictZone.WhiteClean && riskScore >= 0.40)
                        zone = TextVerdictZone.GrayDoubt;
                }
            }

            return new TextScanAnalysis(zone, total, severe, gray, mild, obfDetected, riskScore, detectedScript, requiresNonDictaBert);
        }
        finally
        {
            if (rentedNorm is not null) ArrayPool<char>.Shared.Return(rentedNorm);
            if (rentedBits is not null) ArrayPool<ulong>.Shared.Return(rentedBits);
        }
    }

    private int ScanBidiSliceIfNeeded(ReadOnlySpan<char> slice, Span<ulong> seenBits, HashSet<int>? seenSet)
    {
        if (slice.IndexOfAny(BidiTriggerChars) >= 0)
            return ScanBidiRloVariant(slice, seenBits, seenSet);

        if (ContainsBidiEntityHint(slice))
        {
            char[]? rentedDec = null;
            Span<char> decSpan = slice.Length <= 1024
                ? stackalloc char[slice.Length]
                : (rentedDec = ArrayPool<char>.Shared.Rent(slice.Length)).AsSpan(0, slice.Length);
            try
            {
                int decLen = DecodeHtmlEntitiesInPlace(slice, decSpan, preserveBidiControls: true);
                if (decLen > 0 && decSpan.Slice(0, decLen).IndexOfAny(BidiTriggerChars) >= 0)
                    return ScanBidiRloVariant(decSpan.Slice(0, decLen), seenBits, seenSet);
            }
            finally
            {
                if (rentedDec is not null) ArrayPool<char>.Shared.Return(rentedDec);
            }
        }
        return 0;
    }

    public int CountFlaggedWordsStreaming(string chunk, ref string carry, HashSet<int>? seenPatterns)
    {
        string nonNullCarry = carry ?? string.Empty;
        int legacyCarryScanned = nonNullCarry.Length;
        int hits = CountFlaggedWordsStreaming((chunk ?? string.Empty).AsSpan(), ref nonNullCarry, seenPatterns, isFinal: true, ref legacyCarryScanned);
        carry = nonNullCarry;
        return hits;
    }

    public int CountFlaggedWordsStreaming(string chunk, ref string carry)
        => CountFlaggedWordsStreaming(chunk, ref carry, seenPatterns: null);

    public int CountFlaggedWordsStreaming(
        ReadOnlySpan<char> chunk,
        ref string carry,
        HashSet<int>? seenPatterns,
        bool isFinal,
        ref int carryScannedLen)
    {
        if (_matcher.PatternCount == 0) { carry = string.Empty; carryScannedLen = 0; return 0; }

        string rawCarry = carry ?? string.Empty;
        int combinedRawLen = rawCarry.Length + chunk.Length;
        if (combinedRawLen == 0) { carry = string.Empty; carryScannedLen = 0; return 0; }

        char[]? rentedRaw = null;
        char[]? rentedNorm = null;
        ulong[]? rentedBits = null;
        int newHits = 0;

        try
        {
            Span<char> rawBuf = (rawCarry.Length > 0 && combinedRawLen <= 1024)
                ? stackalloc char[combinedRawLen]
                : (rawCarry.Length > 0 ? (rentedRaw = ArrayPool<char>.Shared.Rent(combinedRawLen)).AsSpan(0, combinedRawLen) : default);
            if (rawCarry.Length > 0)
            {
                rawCarry.AsSpan().CopyTo(rawBuf);
                chunk.CopyTo(rawBuf.Slice(rawCarry.Length));
            }
            ReadOnlySpan<char> rawCombined = rawCarry.Length == 0 ? chunk : rawBuf;

            // [SCR-20261222-06 / HIGH-68]
            // What: Add streaming %XX / \uXXXX decoding, preserve unclosed BiDi RLO/RLI/RLE/LRO tails and
            //       incomplete escape sequences across chunk boundaries, and forward carryLen to ScanObfuscatedVariants.
            // How: Detect trailing incomplete %, \u, or & escapes and unclosed BiDi controls before normalization;
            //      decode complete %XX / \uXXXX sequences on the active slice; keep raw tail in carry when incomplete.
            // Why: Previously CountFlaggedWordsStreaming skipped URL/JSON decoding, stripped BiDi controls before
            //      saving carry, and passed carryLen=0 to obfuscated variant scans, enabling chunk-boundary bypasses.
            int incompleteEscapeStart = !isFinal ? FindTrailingIncompleteEscapeStart(rawCombined) : -1;
            ReadOnlySpan<char> rawActive = incompleteEscapeStart >= 0
                ? rawCombined.Slice(0, incompleteEscapeStart)
                : rawCombined;

            bool hasPct = rawActive.IndexOf('%') >= 0;
            bool hasJsonEsc = rawActive.IndexOf("\\u", StringComparison.Ordinal) >= 0;
            string? decodedActiveStr = null;
            if (hasPct || hasJsonEsc)
            {
                decodedActiveStr = new string(rawActive);
                if (hasPct)
                    decodedActiveStr = DecodeUrlPercent(decodedActiveStr);
                if (decodedActiveStr.Contains("\\u", StringComparison.Ordinal))
                    decodedActiveStr = DecodeJsonUnicode(decodedActiveStr);
            }
            ReadOnlySpan<char> effectiveActive = decodedActiveStr is not null ? decodedActiveStr.AsSpan() : rawActive;

            bool chunkHasRlo = effectiveActive.IndexOfAny(BidiTriggerChars) >= 0;
            int lastBidiIdx = rawCombined.LastIndexOfAny(BidiTriggerChars);
            bool hasUnclosedBidi = !isFinal && lastBidiIdx >= 0 && !HasBidiTerminatorAfter(rawCombined, lastBidiIdx);

            int bufCap = ComputeNormBufferCapacity(effectiveActive.Length);
            Span<char> normBuf = bufCap <= 2048
                ? stackalloc char[bufCap]
                : (rentedNorm = ArrayPool<char>.Shared.Rent(bufCap)).AsSpan(0, bufCap);

            int normLen = NormalizeForScan(effectiveActive, normBuf, out bool hasLeet, out bool hasElong, out bool hasPunct);
            ReadOnlySpan<char> normSpan = normBuf.Slice(0, normLen);

            int carryLen = Math.Min(Math.Max(0, carryScannedLen), normLen);
            if (rawCarry.Length > 0 && rawCarry.IndexOf('&') >= 0)
            {
                int carryAmp = rawCarry.LastIndexOf('&');
                bool carryHasIncompleteEntity = carryAmp >= 0 && rawCarry.Length - carryAmp <= 24 && rawCarry.IndexOf(';', carryAmp) < 0;
                if (carryHasIncompleteEntity)
                {
                    string stableCarry = rawCarry[..carryAmp];
                    carryLen = Math.Min(NormalizeTermPreserveBoundaries(stableCarry).Length, normLen);
                }
            }

            // Defer trailing partial word across non-final streaming chunks so 'anal|ytics' never triggers false positives.
            int scanEnd = normLen;
            if (!isFinal && normLen > carryLen && IsWordCharFast(normSpan[normLen - 1]))
            {
                int back = normLen;
                int minStop = Math.Max(carryLen, normLen - (MaxPatternLength + 16));
                while (back > minStop && IsWordCharFast(normSpan[back - 1]))
                    back--;
                if (back > carryLen)
                    scanEnd = back;
            }

            if (scanEnd > 0 || chunkHasRlo)
            {
                int patCount = _matcher.PatternCount;
                int wordCount = (patCount + 63) >> 6;
                Span<ulong> seenBits = seenPatterns is null && wordCount <= 32
                    ? stackalloc ulong[wordCount]
                    : default;
                if (seenPatterns is null && wordCount > 32)
                {
                    rentedBits = ArrayPool<ulong>.Shared.Rent(wordCount);
                    seenBits = rentedBits.AsSpan(0, wordCount);
                }
                if (!seenBits.IsEmpty) seenBits.Clear();

                if (scanEnd > 0)
                {
                    var scanSpan = normSpan.Slice(0, scanEnd);
                    newHits += ScanNormalizedSpan(scanSpan, seenBits, carryLen, seenPatterns);
                    if (hasLeet || hasElong || hasPunct)
                        newHits += ScanObfuscatedVariants(scanSpan, hasLeet, hasElong, hasPunct, seenBits, seenPatterns, carryLen);
                }
                if (chunkHasRlo)
                {
                    newHits += ScanBidiRloVariant(effectiveActive, seenBits, seenPatterns);
                }
            }

            int lastAmp = rawCombined.LastIndexOf('&');
            bool hasTrailingIncompleteEntity = !isFinal && lastAmp >= 0 && rawCombined.Length - lastAmp <= 24 && rawCombined.Slice(lastAmp).IndexOf(';') < 0;
            if (isFinal)
            {
                var keep = Math.Min(Math.Max(0, MaxPatternLength + 2), normLen);
                carry = keep > 0 ? new string(normSpan.Slice(normLen - keep, keep)) : string.Empty;
                carryScannedLen = carry.Length;
            }
            else if (hasUnclosedBidi)
            {
                int maxRawKeep = Math.Max(MaxPatternLength + 64, 128);
                int keepStart = Math.Max(0, Math.Min(lastBidiIdx, rawCombined.Length - Math.Min(rawCombined.Length, MaxPatternLength + 16)));
                if (rawCombined.Length - keepStart > maxRawKeep)
                    keepStart = rawCombined.Length - maxRawKeep;
                if (keepStart > lastBidiIdx)
                    carry = rawCombined[lastBidiIdx] + new string(rawCombined.Slice(keepStart));
                else
                    carry = new string(rawCombined.Slice(keepStart));
                carryScannedLen = 0;
            }
            else if (incompleteEscapeStart >= 0)
            {
                int maxEscKeep = Math.Max(MaxPatternLength + 24, 128);
                int rawKeep = Math.Min(Math.Min(Math.Max(MaxPatternLength + 24, rawCombined.Length - incompleteEscapeStart + 16), maxEscKeep), rawCombined.Length);
                carry = rawKeep > 0 ? new string(rawCombined.Slice(rawCombined.Length - rawKeep, rawKeep)) : string.Empty;
                carryScannedLen = 0;
            }
            else if (hasTrailingIncompleteEntity)
            {
                int rawKeep = Math.Min(Math.Max(MaxPatternLength + 16, rawCombined.Length - lastAmp + 16), rawCombined.Length);
                carry = rawKeep > 0 ? new string(rawCombined.Slice(rawCombined.Length - rawKeep, rawKeep)) : string.Empty;
                carryScannedLen = 0;
            }
            else
            {
                int deferredTail = normLen - scanEnd;
                int scannedKeep = Math.Min(Math.Max(0, MaxPatternLength + 2), scanEnd);
                int totalKeep = scannedKeep + deferredTail;
                carry = totalKeep > 0 ? new string(normSpan.Slice(normLen - totalKeep, totalKeep)) : string.Empty;
                carryScannedLen = scannedKeep;
            }
        }
        finally
        {
            if (rentedRaw is not null) ArrayPool<char>.Shared.Return(rentedRaw);
            if (rentedNorm is not null) ArrayPool<char>.Shared.Return(rentedNorm);
            if (rentedBits is not null) ArrayPool<ulong>.Shared.Return(rentedBits);
        }

        return newHits;
    }

    private static bool HasBidiTerminatorAfter(ReadOnlySpan<char> span, int bidiIdx)
    {
        for (int i = bidiIdx + 1; i < span.Length; i++)
        {
            char c = span[i];
            if (c is '\u202C' or '\u2069' or '\n' or '\r')
                return true;
        }
        return false;
    }

    private static int FindTrailingIncompleteEscapeStart(ReadOnlySpan<char> span)
    {
        int len = span.Length;
        if (len == 0) return -1;

        // 1) Incomplete \uXXXX JSON unicode escape (up to 5 trailing chars: \, \u, \u0, \u00, \u007)
        int backLimit = Math.Max(0, len - 5);
        for (int i = len - 1; i >= backLimit; i--)
        {
            if (span[i] == '\\')
            {
                int rem = len - i;
                if (rem == 1) return i;
                if (span[i + 1] is 'u' or 'U')
                {
                    bool allHex = true;
                    for (int j = i + 2; j < len; j++)
                    {
                        if (!IsAsciiHex(span[j])) { allHex = false; break; }
                    }
                    if (allHex) return i;
                }
                break;
            }
        }

        // 2) Incomplete %XX or multi-byte UTF-8 %XX%YY... percent-encoding at chunk tail (up to 11 chars)
        int pctLimit = Math.Max(0, len - 11);
        int lastPct = span.Slice(pctLimit).LastIndexOf('%');
        if (lastPct >= 0)
        {
            int pctIdx = pctLimit + lastPct;
            int tailLen = len - pctIdx;
            if (tailLen is 1 or 2)
            {
                if (tailLen == 1 || IsAsciiHex(span[pctIdx + 1]))
                    return pctIdx;
            }
            int seqStart = pctIdx;
            int minSeqStart = Math.Max(0, pctIdx - 9); // max 3 preceding %XX triplets for a 4-byte UTF-8 sequence
            while (seqStart >= minSeqStart + 3 && span[seqStart - 3] == '%' &&
                   IsAsciiHex(span[seqStart - 2]) && IsAsciiHex(span[seqStart - 1]))
            {
                seqStart -= 3;
            }
            if (seqStart + 2 < len && span[seqStart] == '%' &&
                TryParseHexByte(span[seqStart + 1], span[seqStart + 2], out byte lead))
            {
                int expectedBytes = lead switch
                {
                    >= 0xC2 and <= 0xDF => 2,
                    >= 0xE0 and <= 0xEF => 3,
                    >= 0xF0 and <= 0xF4 => 4,
                    _ => 1
                };
                if (expectedBytes > 1 && len - seqStart < expectedBytes * 3)
                    return seqStart;
            }
        }

        return -1;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsAsciiHex(char c)
        => (uint)(c - '0') <= 9u || (uint)((c | 0x20) - 'a') <= 5u;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool TryParseHexByte(char hi, char lo, out byte value)
    {
        int h = hi <= '9' ? hi - '0' : ((hi | 0x20) - 'a' + 10);
        int l = lo <= '9' ? lo - '0' : ((lo | 0x20) - 'a' + 10);
        if ((uint)h > 15u || (uint)l > 15u) { value = 0; return false; }
        value = (byte)((h << 4) | l);
        return true;
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private int ScanNormalizedSpan(
        ReadOnlySpan<char> span,
        Span<ulong> seenBits,
        int carryLen,
        HashSet<int>? seenSet)
    {
        int newHits = 0;
        var e = _matcher.Scan(span);
        while (e.MoveNext())
        {
            var m = e.Current;
            if (carryLen > 0 && m.StartIndex + m.Length <= carryLen)
                continue;

            byte mode = _patternScriptMode[m.PatternIndex];
            int afterIdx = m.StartIndex + m.Length;
            int tokenStart = m.StartIndex;

            if (mode != ModeUnspaced)
            {
                if (!IsEndBoundaryValid(span, afterIdx, mode == ModeHebrew, m.Length))
                    continue;

                if (!IsStartBoundaryValid(span, m.StartIndex, m.Length, mode, out tokenStart))
                    continue;

                // Exclude '-' / '_' as word boundaries for short non-severe Latin Scunthorpe terms (butt-on, anal-ytics).
                if (mode == ModeDefault && m.Length <= 4 && _patternSeverity[m.PatternIndex] < 3 &&
                    IsHyphenOrUnderscoreCompound(span, tokenStart, afterIdx))
                    continue;
            }

            if (_allowlist.Count > 0 && IsAllowlistedToken(span, tokenStart, afterIdx))
                continue;

            if (MarkPatternSeen(m.PatternIndex, seenBits, seenSet))
                newHits++;
        }
        return newHits;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsHyphenOrUnderscoreCompound(ReadOnlySpan<char> span, int tokenStart, int afterIdx)
    {
        if (afterIdx + 1 < span.Length && (span[afterIdx] == '-' || span[afterIdx] == '_') &&
            ((span[afterIdx + 1] is >= 'a' and <= 'z') || char.IsDigit(span[afterIdx + 1])))
            return true;
        if (tokenStart >= 2 && (span[tokenStart - 1] == '-' || span[tokenStart - 1] == '_') &&
            (span[tokenStart - 2] is >= 'a' and <= 'z'))
            return true;
        return false;
    }

    private int ScanBidiRloVariant(
        ReadOnlySpan<char> rawSpan,
        Span<ulong> seenBits,
        HashSet<int>? seenSet)
    {
        int len = rawSpan.Length;
        char[]? rentedRev = null;
        char[]? rentedNorm = null;
        try
        {
            Span<char> revBuf = len <= 1024
                ? stackalloc char[len]
                : (rentedRev = ArrayPool<char>.Shared.Rent(len)).AsSpan(0, len);

            int revLen = BuildBidiRloVisualOrder(rawSpan, revBuf);
            if (revLen == 0) return 0;

            int normCap = ComputeNormBufferCapacity(revLen);
            Span<char> normBuf = normCap <= 2048
                ? stackalloc char[normCap]
                : (rentedNorm = ArrayPool<char>.Shared.Rent(normCap)).AsSpan(0, normCap);

            int normLen = NormalizeForScan(
                revBuf.Slice(0, revLen),
                normBuf,
                out bool hasLeet,
                out bool hasElong,
                out bool hasPunct);

            var normSpan = normBuf.Slice(0, normLen);
            int hits = ScanNormalizedSpan(normSpan, seenBits, carryLen: 0, seenSet);
            if (hasLeet || hasElong || hasPunct)
                hits += ScanObfuscatedVariants(normSpan, hasLeet, hasElong, hasPunct, seenBits, seenSet);
            return hits;
        }
        finally
        {
            if (rentedRev is not null) ArrayPool<char>.Shared.Return(rentedRev);
            if (rentedNorm is not null) ArrayPool<char>.Shared.Return(rentedNorm);
        }
    }

    /// <summary>
    /// Reconstructs visual reading order for BiDi Right-To-Left Override (\u202E ... \u202C/newline/EOF)
    /// segments so visually reversed evasion payloads (e.g. "\u202Enrop\u202C" -> "porn") are caught.
    /// </summary>
    internal static int BuildBidiRloVisualOrder(ReadOnlySpan<char> src, Span<char> dst)
    {
        int w = 0;
        int i = 0;
        while (i < src.Length && w < dst.Length)
        {
            // SCR-20261225-15 (MED-86): Handle RTL override/isolate (\u202E RLO, \u2067 RLI, \u202B RLE) by reversing
            // visual order. NEVER reverse \u202D (LRO — Left-to-Right Override) so numbers/dates inside Hebrew
            // pages stay in true LTR order; strip \u202D / matching \u202C control chars instead.
            if (src[i] is '\u202D' or '\u202C' or '\u2069')
            {
                i++;
                continue;
            }
            if (src[i] is '\u202E' or '\u2067' or '\u202B')
            {
                i++; // skip BiDi override/isolate control char
                int segStart = i;
                while (i < src.Length && src[i] != '\u202C' && src[i] != '\u2069' && src[i] != '\n' && src[i] != '\r')
                    i++;
                int segEnd = i;
                for (int k = segEnd - 1; k >= segStart && w < dst.Length; k--)
                {
                    if (k > segStart && char.IsLowSurrogate(src[k]) && char.IsHighSurrogate(src[k - 1]))
                    {
                        if (w + 1 < dst.Length)
                        {
                            dst[w++] = src[k - 1];
                            dst[w++] = src[k];
                        }
                        k--;
                    }
                    else
                    {
                        dst[w++] = src[k];
                    }
                }
                if (i < src.Length && src[i] is '\u202C' or '\u2069')
                    i++; // skip PDF/PDI control char
                continue;
            }
            dst[w++] = src[i++];
        }
        return w;
    }

    private int ScanObfuscatedVariants(
        ReadOnlySpan<char> normSpan,
        bool hasLeet,
        bool hasElong,
        bool hasPunct,
        Span<ulong> seenBits,
        HashSet<int>? seenSet,
        int carryLen = 0)
    {
        int newHits = 0;
        int len = normSpan.Length;
        char[]? rented = null;
        Span<char> buf = len <= 1024
            ? stackalloc char[len]
            : (rented = ArrayPool<char>.Shared.Rent(len)).AsSpan(0, len);

        try
        {
            // Variant 1a: Leetspeak (1->i) + Elongation collapse down to 1 char ("seeeeexy" -> "sexy")
            if (hasLeet || hasElong)
            {
                // [SCR-20261222-06 / HIGH-68] Forward carryLen so obfuscated words already counted
                // in the previous chunk carry are not double-counted across streaming chunks.
                int w = BuildCollapsedLeetSpan(normSpan, buf, mapOneToL: false, maxRepeatKeep: 1, out bool hadDigitOne);
                if (w > 0)
                {
                    int mappedCarry = carryLen > 0 ? Math.Min(carryLen, w) : 0;
                    newHits += ScanNormalizedSpan(buf.Slice(0, w), seenBits, mappedCarry, seenSet);
                }

                // Variant 1b: Elongation collapse down to 2 chars ("booooobs" -> "boobs", "@ss" -> "ass")
                {
                    int w2c = BuildCollapsedLeetSpan(normSpan, buf, mapOneToL: false, maxRepeatKeep: 2, out _);
                    if (w2c > 0)
                    {
                        int mappedCarry = carryLen > 0 ? Math.Min(carryLen, w2c) : 0;
                        newHits += ScanNormalizedSpan(buf.Slice(0, w2c), seenBits, mappedCarry, seenSet);
                    }
                }

                // Variant 1c & 1d: Secondary leetspeak mapping '1' -> 'l' with repeat collapse 1 & 2 (@$$ho1e, bu11shit)
                if (hadDigitOne)
                {
                    int w2 = BuildCollapsedLeetSpan(normSpan, buf, mapOneToL: true, maxRepeatKeep: 1, out _);
                    if (w2 > 0)
                    {
                        int mappedCarry = carryLen > 0 ? Math.Min(carryLen, w2) : 0;
                        newHits += ScanNormalizedSpan(buf.Slice(0, w2), seenBits, mappedCarry, seenSet);
                    }
                    int w2b = BuildCollapsedLeetSpan(normSpan, buf, mapOneToL: true, maxRepeatKeep: 2, out _);
                    if (w2b > 0)
                    {
                        int mappedCarry = carryLen > 0 ? Math.Min(carryLen, w2b) : 0;
                        newHits += ScanNormalizedSpan(buf.Slice(0, w2b), seenBits, mappedCarry, seenSet);
                    }
                }
            }

            // Variant 2: Delimiter- and space-split de-obfuscation ("s.e.x.y", "p o r n", "פ ו ר נ ו", "פ.ו.ר.נ.ו")
            // plus chained Leet+Depunct ("p.0.r.n", "p-0-r-n", "p_0_r_n")
            if (hasPunct)
            {
                int wp = BuildDepunctuatedSpan(normSpan, buf, allowMixedSpaceAndPunct: false);
                if (wp > 0)
                {
                    var depunctSpan = buf.Slice(0, wp);
                    newHits += ScanNormalizedSpan(depunctSpan, seenBits, carryLen: 0, seenSet);
                    DetectObfuscationFlags(depunctSpan, out bool dLeet, out bool dElong, out _);
                    if (hasLeet || hasElong || dLeet || dElong)
                    {
                        newHits += ScanChainedLeetVariant(depunctSpan, wp, seenBits, seenSet);
                    }
                }

                // SCR-20261225-15 (MED-86): Secondary pass allowing mixed space+punctuation runs ("p o.r n" -> "porn")
                // without sacrificing leading space word boundaries ("a d.a.m.n" -> "a damn") in the primary pass.
                int wpMixed = BuildDepunctuatedSpan(normSpan, buf, allowMixedSpaceAndPunct: true);
                if (wpMixed > 0)
                {
                    var mixedSpan = buf.Slice(0, wpMixed);
                    newHits += ScanNormalizedSpan(mixedSpan, seenBits, carryLen: 0, seenSet);
                    DetectObfuscationFlags(mixedSpan, out bool mLeet, out bool mElong, out _);
                    if (hasLeet || hasElong || mLeet || mElong)
                    {
                        newHits += ScanChainedLeetVariant(mixedSpan, wpMixed, seenBits, seenSet);
                    }
                }
            }
        }
        finally
        {
            if (rented is not null) ArrayPool<char>.Shared.Return(rented);
        }

        return newHits;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool MarkPatternSeen(int patternIndex, Span<ulong> seenBits, HashSet<int>? seenSet)
    {
        if (seenSet is not null)
            return seenSet.Add(patternIndex);

        int word = patternIndex >> 6;
        ulong mask = 1UL << (patternIndex & 63);
        if ((seenBits[word] & mask) != 0)
            return false;
        seenBits[word] |= mask;
        return true;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private bool IsAllowlistedToken(ReadOnlySpan<char> span, int tokenStart, int tokenEnd)
    {
        var token = span.Slice(tokenStart, tokenEnd - tokenStart);
        var lookup = _allowlist.GetAlternateLookup<ReadOnlySpan<char>>();
        return lookup.Contains(token);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static bool IsStartBoundaryValid(
        ReadOnlySpan<char> span,
        int startIndex,
        int matchLen,
        bool isHebrewPattern,
        out int tokenStart)
        => IsStartBoundaryValid(span, startIndex, matchLen, isHebrewPattern ? ModeHebrew : ModeDefault, out tokenStart);

    /// <summary>
    /// Validates start word boundary with proclitic prefix support for Hebrew (1-, 2-, and 3-letter prefixes
    /// plus Aramaic ד) and Arabic (ال, و, ب, ل, ك, ف, وال, بال, كال, فال, لل).
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static bool IsStartBoundaryValid(
        ReadOnlySpan<char> span,
        int startIndex,
        int matchLen,
        byte scriptMode,
        out int tokenStart)
    {
        if (startIndex == 0 || !IsWordCharFast(span[startIndex - 1]))
        {
            tokenStart = startIndex;
            return true;
        }

        if (scriptMode == ModeHebrew && matchLen >= 3)
        {
            char p1 = span[startIndex - 1];
            if (IsHebrewProclitic(p1) && (startIndex == 1 || !IsWordCharFast(span[startIndex - 2])))
            {
                tokenStart = startIndex - 1;
                return true;
            }
            if (startIndex >= 2 && (startIndex == 2 || !IsWordCharFast(span[startIndex - 3])))
            {
                if (IsHebrewDoubleProclitic(span[startIndex - 2], p1))
                {
                    tokenStart = startIndex - 2;
                    return true;
                }
            }
            if (startIndex >= 3 && (startIndex == 3 || !IsWordCharFast(span[startIndex - 4])))
            {
                if (IsHebrewTripleProclitic(span[startIndex - 3], span[startIndex - 2], p1))
                {
                    tokenStart = startIndex - 3;
                    return true;
                }
            }
        }
        else if (scriptMode == ModeArabic && matchLen >= 3)
        {
            char p1 = span[startIndex - 1];
            // 1-letter Arabic proclitics: و, ب, ل, ك, ف
            if (p1 is 'و' or 'ب' or 'ل' or 'ك' or 'ف' && (startIndex == 1 || !IsWordCharFast(span[startIndex - 2])))
            {
                tokenStart = startIndex - 1;
                return true;
            }
            // 2-letter Arabic proclitics: ال, لل
            if (startIndex >= 2 && (startIndex == 2 || !IsWordCharFast(span[startIndex - 3])))
            {
                char p2 = span[startIndex - 2];
                if ((p2 == 'ا' && p1 == 'ل') || (p2 == 'ل' && p1 == 'ل'))
                {
                    tokenStart = startIndex - 2;
                    return true;
                }
            }
            // 3-letter Arabic proclitics: وال, بال, كال, فال
            if (startIndex >= 3 && (startIndex == 3 || !IsWordCharFast(span[startIndex - 4])))
            {
                char p3 = span[startIndex - 3];
                char p2 = span[startIndex - 2];
                if (p3 is 'و' or 'ب' or 'ك' or 'ف' && p2 == 'ا' && p1 == 'ل')
                {
                    tokenStart = startIndex - 3;
                    return true;
                }
            }
        }

        tokenStart = startIndex;
        return false;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsLetterFast(char c)
    {
        if (c < 128) return (AsciiFlagsTable[c] & FlagLetter) != 0;
        if (c is >= '\u05D0' and <= '\u05EA') return true; // Hebrew
        if (c is >= '\u0620' and <= '\u064A') return true; // Arabic
        if (c is >= '\u0400' and <= '\u04FF') return true; // Cyrillic
        return char.IsLetter(c);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsWordCharFast(char c)
    {
        if (c < 128) return (AsciiFlagsTable[c] & (FlagLetter | FlagDigit)) != 0;
        if (c is >= '\u05D0' and <= '\u05EA') return true;
        if (c is >= '\u0620' and <= '\u064A') return true;
        if (c is >= '\u0400' and <= '\u04FF') return true;
        return char.IsLetterOrDigit(c);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static bool IsHebrewLetter(char c) => c is >= '\u05D0' and <= '\u05EA';

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static bool IsArabicLetter(char c) => c is >= '\u0620' and <= '\u064A';

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static bool IsUnspacedScriptChar(char c) =>
        (c is >= '\u3400' and <= '\u9FFF') || // CJK Unified Ideographs
        (c is >= '\u3040' and <= '\u30FF') || // Japanese Hiragana & Katakana
        (c is >= '\uAC00' and <= '\uD7AF') || // Korean Hangul Syllables
        (c is >= '\u0E00' and <= '\u0E7F') || // Thai
        (c is >= '\u0E80' and <= '\u0EFF') || // Lao
        (c is >= '\u1780' and <= '\u17FF') || // Khmer
        (c is >= '\u1000' and <= '\u109F');   // Myanmar

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsHebrewProclitic(char c) =>
        c is 'ה' or 'ו' or 'ב' or 'ל' or 'כ' or 'מ' or 'ש' or 'ד';

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsHebrewDoubleProclitic(char first, char second) =>
        (first == 'ו' && second is 'ה' or 'ב' or 'ל' or 'כ' or 'מ' or 'ש' or 'ד') ||
        (first == 'ש' && second is 'ה' or 'ב' or 'ל' or 'כ' or 'מ' or 'ו') ||
        (first == 'מ' && second is 'ה' or 'ש' or 'ד') ||
        (first == 'כ' && second is 'ש' or 'ה') ||
        (first == 'ב' && second == 'ה') ||
        (first == 'ל' && second == 'ה');

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsHebrewTripleProclitic(char first, char second, char third) =>
        (first == 'ו' && second == 'כ' && third == 'ש') ||
        (first == 'ו' && second == 'מ' && third == 'ה') ||
        (first == 'ל' && second == 'כ' && third == 'ש') ||
        (first == 'ו' && second == 'ש' && third == 'ה') ||
        (first == 'ו' && second == 'ב' && third == 'ה') ||
        (first == 'ו' && second == 'ל' && third == 'ה') ||
        (first == 'ו' && second == 'מ' && third == 'ש') ||
        (first == 'ש' && second == 'כ' && third == 'ש');

    /// <summary>
    /// Canonical unified invisible/format/filler character list shared 1-to-1 by
    /// <see cref="StripInvisible"/>, <see cref="IsInvisibleChar"/>, and <see cref="IsIgnorableOrDiacritic"/>.
    /// </summary>
    private static readonly char[] InvisibleChars =
    {
        '\u00AD', '\u034F', '\u061C', '\u180E',
        '\u200B', '\u200C', '\u200D', '\u200E', '\u200F',
        '\u202A', '\u202B', '\u202C', '\u202D', '\u202E',
        '\u2060', '\u2061', '\u2062', '\u2063', '\u2064',
        '\u2066', '\u2067', '\u2068', '\u2069',
        '\u2800', '\u3164', '\uFEFF',
        '\uFE00', '\uFE01', '\uFE02', '\uFE03', '\uFE04', '\uFE05', '\uFE06', '\uFE07',
        '\uFE08', '\uFE09', '\uFE0A', '\uFE0B', '\uFE0C', '\uFE0D', '\uFE0E', '\uFE0F'
    };

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static bool IsInvisibleChar(char c) =>
        c is '\u00AD' or '\u034F' or '\u061C' or '\u180E'
            or '\u2800' or '\u3164' or '\uFEFF'
            or (>= '\u200B' and <= '\u200F')
            or (>= '\u202A' and <= '\u202E')
            or (>= '\u2060' and <= '\u2064')
            or (>= '\u2066' and <= '\u2069')
            or (>= '\uFE00' and <= '\uFE0F')
            || (c >= 128 && CharUnicodeInfo.GetUnicodeCategory(c) is UnicodeCategory.Format or UnicodeCategory.NonSpacingMark);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsIgnorableOrDiacritic(char c)
    {
        if (c < 128) return false;
        if (IsInvisibleChar(c)) return true;
        // Combining Diacritical Marks + Extended / Supplement / Symbols / Half Marks (Zalgo)
        if (c is (>= '\u0300' and <= '\u036F')
              or (>= '\u1AB0' and <= '\u1AFF')
              or (>= '\u1DC0' and <= '\u1DFF')
              or (>= '\u20D0' and <= '\u20FF')
              or (>= '\uFE20' and <= '\uFE2F')) return true;
        // Hebrew Nikud & cantillation + Judeo-Spanish Varika (excluding U+05BE Maqaf word-joining hyphen)
        if (c != '\u05BE' && (c is (>= '\u0591' and <= '\u05C7') or '\uFB1E')) return true;
        // Arabic Tatweel/Kashida (\u0640), Tashkeel/Harakat (\u064B..\u065F, \u0670, \u06D6..\u06ED)
        if (c == '\u0640' || (c is >= '\u064B' and <= '\u065F') || c == '\u0670' || (c is >= '\u06D6' and <= '\u06ED')) return true;
        // Remaining deprecated format controls (\u2065, \u206A..\u206F)
        if (c is '\u2065' or (>= '\u206A' and <= '\u206F')) return true;
        return false;
    }

    /// <summary>
    /// Decodes UTF-16 surrogate pairs in the Mathematical Alphanumeric Symbols block (U+1D400..U+1D7FF:
    /// bold, italic, script, fraktur, double-struck, sans-serif, monospace Latin &amp; digits) in O(1) math!
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool TryFoldMathAlphanumericSurrogate(char high, char low, out char folded)
    {
        folded = '\0';
        if (high != '\uD835' || low < '\uDC00' || low > '\uDFFF')
            return false;

        int cp = 0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00);
        // Latin styles: 13 styles × 52 letters (A-Z, a-z) from U+1D400..U+1D6A3
        if (cp >= 0x1D400 && cp <= 0x1D6A3)
        {
            int offset = (cp - 0x1D400) % 52;
            folded = (char)('a' + (offset >= 26 ? offset - 26 : offset));
            return true;
        }
        // Mathematical digits: 5 styles × 10 digits from U+1D7CE..U+1D7FF
        if (cp >= 0x1D7CE && cp <= 0x1D7FF)
        {
            int d = (cp - 0x1D7CE) % 10;
            folded = (char)('0' + d);
            return true;
        }
        return false;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static char FoldNonAsciiChar(char c)
    {
        // 1. Hebrew Sofit final letters -> standard form & Geresh/Gershayim
        if (c == '\u05BE') return '-'; // Hebrew Maqaf ־ -> - (word separator + punct-split delimiter)

        if (c is >= '\u05D0' and <= '\u05F4')
        {
            return c switch
            {
                'ך' => 'כ',
                'ם' => 'מ',
                'ן' => 'נ',
                'ף' => 'פ',
                'ץ' => 'צ',
                '\u05F4' => '"',  // Hebrew Gershayim ״ -> "
                '\u05F3' => '\'', // Hebrew Geresh ׳ -> '
                _ => c
            };
        }

        // 1b. Hebrew Presentation Forms (U+FB1D..U+FB4F)
        if (c is >= '\uFB1D' and <= '\uFB4F')
        {
            return c switch
            {
                '\uFB1D' => 'י',
                '\uFB1F' => 'י',
                '\uFB20' => 'ע',
                '\uFB21' => 'א',
                '\uFB22' => 'ד',
                '\uFB23' => 'ה',
                '\uFB24' => 'כ',
                '\uFB25' => 'ל',
                '\uFB26' => 'מ',
                '\uFB27' => 'ר',
                '\uFB28' => 'ת',
                '\uFB29' => '+',
                '\uFB2A' or '\uFB2B' or '\uFB2C' or '\uFB2D' or '\uFB49' => 'ש',
                '\uFB2E' or '\uFB2F' or '\uFB30' => 'א',
                '\uFB31' or '\uFB4C' => 'ב',
                '\uFB32' => 'ג',
                '\uFB33' => 'ד',
                '\uFB34' => 'ה',
                '\uFB35' or '\uFB4B' => 'ו',
                '\uFB36' => 'ז',
                '\uFB38' => 'ט',
                '\uFB39' => 'י',
                '\uFB3A' or '\uFB3B' or '\uFB4D' => 'כ',
                '\uFB3C' => 'ל',
                '\uFB3E' => 'מ',
                '\uFB40' => 'נ',
                '\uFB41' => 'ס',
                '\uFB43' or '\uFB44' or '\uFB4E' => 'פ',
                '\uFB46' => 'צ',
                '\uFB47' => 'ק',
                '\uFB48' => 'ר',
                '\uFB4A' => 'ת',
                '\uFB4F' => 'א',
                _ => c
            };
        }

        // 2. Arabic / Persian / Urdu unification
        if (c is >= '\u0620' and <= '\u06FF')
        {
            return c switch
            {
                'أ' or 'إ' or 'آ' or 'ٱ' => 'ا',
                'ة' => 'ه',
                'ى' or 'ی' => 'ي',
                'ک' => 'ك',
                'ؤ' => 'و',
                'ئ' => 'ي',
                _ => c
            };
        }

        // 2b. Single-char Arabic Presentation Forms-A/B fallback (multi-char ligatures handled in NormalizeForScan)
        if ((c is >= '\uFB50' and <= '\uFDFF') || (c is >= '\uFE70' and <= '\uFEFC'))
        {
            string decomposed = c.ToString().Normalize(NormalizationForm.FormKD);
            for (int k = 0; k < decomposed.Length; k++)
            {
                char dc = decomposed[k];
                if (!IsIgnorableOrDiacritic(dc))
                {
                    if (dc == c) return char.ToLowerInvariant(c);
                    return dc < 128 ? AsciiLowerTable[dc] : FoldNonAsciiChar(dc);
                }
            }
            return c;
        }

        // 3. Fullwidth ASCII (U+FF01..U+FF5E -> '!'..'~', lowercased)
        if (c is >= '\uFF01' and <= '\uFF5E')
        {
            char asc = (char)(c - 0xFEE0);
            return AsciiLowerTable[asc];
        }

        // 4. Circled & Parenthesized Enclosed Latin (Ⓐ-Ⓩ, ⓐ-ⓩ, ⒜-⒵)
        if (c is >= '\u24B6' and <= '\u24CF') return (char)('a' + (c - '\u24B6'));
        if (c is >= '\u24D0' and <= '\u24E9') return (char)('a' + (c - '\u24D0'));
        if (c is >= '\u249C' and <= '\u24B5') return (char)('a' + (c - '\u249C'));

        // 5. Latin-1 Supplement & Latin Extended-A/B precomposed diacritics (ES, FR, DE, PT, IT, TR, PL, CZ, RO, etc.)
        if (c is >= '\u00C0' and <= '\u024F')
        {
            return c switch
            {
                'À' or 'Á' or 'Â' or 'Ã' or 'Ä' or 'Å' or 'à' or 'á' or 'â' or 'ã' or 'ä' or 'å' or 'Ā' or 'ā' or 'Ă' or 'ă' or 'Ą' or 'ą' => 'a',
                'Ç' or 'ç' or 'Ć' or 'ć' or 'Ĉ' or 'ĉ' or 'Ċ' or 'ċ' or 'Č' or 'č' => 'c',
                'Ď' or 'ď' or 'Đ' or 'đ' => 'd',
                'È' or 'É' or 'Ê' or 'Ë' or 'è' or 'é' or 'ê' or 'ë' or 'Ē' or 'ē' or 'Ĕ' or 'ĕ' or 'Ė' or 'ė' or 'Ę' or 'ę' or 'Ě' or 'ě' => 'e',
                'Ğ' or 'ğ' or 'Ĝ' or 'ĝ' or 'Ġ' or 'ġ' or 'Ģ' or 'ģ' => 'g',
                'Ì' or 'Í' or 'Î' or 'Ï' or 'ì' or 'í' or 'î' or 'ï' or 'Ĩ' or 'ĩ' or 'Ī' or 'ī' or 'Ĭ' or 'ĭ' or 'Į' or 'į' or 'İ' or 'ı' => 'i',
                'Ł' or 'ł' or 'Ĺ' or 'ĺ' or 'Ļ' or 'ļ' or 'Ľ' or 'ľ' => 'l',
                'Ñ' or 'ñ' or 'Ń' or 'ń' or 'Ņ' or 'ņ' or 'Ň' or 'ň' => 'n',
                'Ò' or 'Ó' or 'Ô' or 'Õ' or 'Ö' or 'Ø' or 'ò' or 'ó' or 'ô' or 'õ' or 'ö' or 'ø' or 'Ō' or 'ō' or 'Ŏ' or 'ŏ' or 'Ő' or 'ő' or 'Ơ' or 'ơ' => 'o',
                'Ŕ' or 'ŕ' or 'Ŗ' or 'ŗ' or 'Ř' or 'ř' => 'r',
                'Ś' or 'ś' or 'Ŝ' or 'ŝ' or 'Ş' or 'ş' or 'Š' or 'š' or 'Ș' or 'ș' or 'ß' => 's',
                'Ţ' or 'ţ' or 'Ť' or 'ť' or 'Ț' or 'ț' => 't',
                'Ù' or 'Ú' or 'Û' or 'Ü' or 'ù' or 'ú' or 'û' or 'ü' or 'Ũ' or 'ũ' or 'Ū' or 'ū' or 'Ŭ' or 'ŭ' or 'Ů' or 'ů' or 'Ű' or 'ű' or 'Ų' or 'ų' or 'Ư' or 'ư' => 'u',
                'Ý' or 'ý' or 'ÿ' or 'Ŷ' or 'ŷ' or 'Ÿ' => 'y',
                'Ź' or 'ź' or 'Ż' or 'ż' or 'Ž' or 'ž' => 'z',
                _ => char.ToLowerInvariant(c)
            };
        }

        // 5b. Vietnamese & Latin Extended Additional (U+1E00..U+1EFF)
        if (c is >= '\u1E00' and <= '\u1EFF')
        {
            if (c == '\u1E9E') return 's'; // Capital sharp S ẞ
            string decomposed = c.ToString().Normalize(NormalizationForm.FormD);
            for (int k = 0; k < decomposed.Length; k++)
            {
                char dc = decomposed[k];
                if (CharUnicodeInfo.GetUnicodeCategory(dc) == UnicodeCategory.NonSpacingMark)
                    continue;
                if (dc < 128) return AsciiLowerTable[dc];
                if (dc == c) return char.ToLowerInvariant(c);
                return FoldNonAsciiChar(dc);
            }
            return char.ToLowerInvariant(c);
        }

        // 6. Russian ё / Ё -> е (keeps pure Cyrillic in native script per [R14-P1-01])
        if (c is '\u0451' or '\u0401')
            return '\u0435';

        // 7. [R14-P1-01] Pure Cyrillic/Greek characters stay in native script so pure Russian words
        // ("рот", "пот", "кот") are NEVER blindly folded into English ASCII. Mixed-script and
        // homoglyph attack tokens are folded in FoldMixedScriptHomoglyphsInPlace.
        return char.ToLowerInvariant(c);
    }

    internal static char TryFoldConfusableToLatin(char c) => c switch
    {
        '\u0430' or '\u0410' or '\u03B1' or '\u0391' => 'a',
        '\u0435' or '\u0415' or '\u03B5' or '\u0395' => 'e',
        '\u043E' or '\u041E' or '\u03BF' or '\u039F' => 'o',
        '\u0440' or '\u0420' or '\u03C1' or '\u03A1' => 'p',
        '\u0441' or '\u0421' => 'c',
        '\u0445' or '\u0425' or '\u03C7' or '\u03A7' => 'x',
        '\u0443' or '\u0423' or '\u03C5' or '\u03A5' => 'y',
        '\u0455' or '\u0405' => 's',
        '\u0456' or '\u0406' or '\u03B9' or '\u0399' => 'i',
        '\u0458' or '\u0408' => 'j',
        '\u04CF' or '\u04C0' => 'l',
        '\u03BD' => 'v',
        '\u043A' or '\u041A' or '\u03BA' or '\u039A' => 'k',
        '\u043C' or '\u041C' or '\u03BC' or '\u039C' => 'm',
        '\u0442' or '\u0422' or '\u03C4' or '\u03A4' => 't',
        _ => '\0'
    };

    /// <summary>
    /// Multi-pass (up to 3 passes) zero/low-allocation HTML entity decoder supporting:
    /// - Nested/double-encoded entities (&amp;amp;#x70;orn -> porn)
    /// - Leading zeros (&amp;#0000112;, &amp;#x00000070;)
    /// - Non-BMP codepoints U+10000..U+10FFFF emitted as UTF-16 surrogate pairs (e.g. &amp;#x1D429;)
    /// - Omission of invisible/format entities (&amp;shy;, &amp;zwj;, &amp;#x061C;, &amp;#x2800;, etc.)
    /// </summary>
    internal static int DecodeHtmlEntitiesInPlace(ReadOnlySpan<char> src, Span<char> dst, bool preserveBidiControls = false)
    {
        if (src.IsEmpty || dst.IsEmpty)
            return 0;

        int currentLen = DecodeHtmlEntitiesSinglePass(src, dst, out bool anyDecoded, preserveBidiControls);
        if (!anyDecoded || currentLen == 0)
            return currentLen;

        // Up to 2 additional passes (3 total) only when '&' remains and previous pass decoded at least one entity.
        char[]? rentedScratch = null;
        Span<char> stackScratch = stackalloc char[1024];
        try
        {
            for (int pass = 1; pass < 3; pass++)
            {
                if (dst.Slice(0, currentLen).IndexOf('&') < 0)
                    break;

                Span<char> scratch = currentLen <= 1024
                    ? stackScratch.Slice(0, currentLen)
                    : (rentedScratch ??= ArrayPool<char>.Shared.Rent(currentLen)).AsSpan(0, currentLen);

                dst.Slice(0, currentLen).CopyTo(scratch);
                currentLen = DecodeHtmlEntitiesSinglePass(scratch, dst, out anyDecoded, preserveBidiControls);
                if (!anyDecoded || currentLen == 0)
                    break;
            }
        }
        finally
        {
            if (rentedScratch is not null) ArrayPool<char>.Shared.Return(rentedScratch);
        }

        return currentLen;
    }

    private static int DecodeHtmlEntitiesSinglePass(ReadOnlySpan<char> src, Span<char> dst, out bool anyDecoded, bool preserveBidiControls = false)
    {
        anyDecoded = false;
        int w = 0;
        int i = 0;
        int n = src.Length;
        while (i < n && w < dst.Length)
        {
            char c = src[i];
            if (c != '&')
            {
                dst[w++] = c;
                i++;
                continue;
            }

            // Wave 43 [A6] + SCR-20261225-15 (MED-86): Support up to 64-char entities AND semicolon-less numeric entities (&#112, &#x70).
            int maxLook = Math.Min(n, i + 64);
            int semi = -1;
            for (int j = i + 2; j < maxLook; j++)
            {
                if (src[j] == ';') { semi = j; break; }
                if (src[j] == '&' || char.IsWhiteSpace(src[j])) break;
            }

            if (semi > i + 1)
            {
                ReadOnlySpan<char> ent = src.Slice(i + 1, semi - i - 1);
                if (TryDecodeEntityCodePoint(ent, out int codePoint, out bool omit))
                {
                    anyDecoded = true;
                    if (!omit || (preserveBidiControls && codePoint is 0x202E or 0x202C or 0x2067 or 0x2069 or 0x202B or 0x202D))
                    {
                        if (codePoint <= 0xFFFF)
                        {
                            if (w < dst.Length) dst[w++] = (char)codePoint;
                        }
                        else if (codePoint <= 0x10FFFF && w + 1 < dst.Length)
                        {
                            int adj = codePoint - 0x10000;
                            dst[w++] = (char)(0xD800 + (adj >> 10));
                            dst[w++] = (char)(0xDC00 + (adj & 0x3FF));
                        }
                    }
                    i = semi + 1;
                    continue;
                }
            }
            else if (i + 2 < n && src[i + 1] == '#')
            {
                bool isHex = (i + 3 < n) && (src[i + 2] == 'x' || src[i + 2] == 'X');
                int numStart = isHex ? i + 3 : i + 2;
                int numEnd = numStart;
                while (numEnd < maxLook)
                {
                    char ch = src[numEnd];
                    bool ok = isHex
                        ? ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F'))
                        : (ch >= '0' && ch <= '9');
                    if (!ok) break;
                    numEnd++;
                }
                if (numEnd > numStart && TryDecodeEntityCodePoint(src.Slice(i + 1, numEnd - (i + 1)), out int codePoint, out bool omit))
                {
                    anyDecoded = true;
                    if (!omit || (preserveBidiControls && codePoint is 0x202E or 0x202C or 0x2067 or 0x2069 or 0x202B or 0x202D))
                    {
                        if (codePoint <= 0xFFFF)
                        {
                            if (w < dst.Length) dst[w++] = (char)codePoint;
                        }
                        else if (codePoint <= 0x10FFFF && w + 1 < dst.Length)
                        {
                            int adj = codePoint - 0x10000;
                            dst[w++] = (char)(0xD800 + (adj >> 10));
                            dst[w++] = (char)(0xDC00 + (adj & 0x3FF));
                        }
                    }
                    i = numEnd;
                    continue;
                }
            }

            dst[w++] = c;
            i++;
        }
        return w;
    }

    private static bool TryDecodeEntityCodePoint(ReadOnlySpan<char> ent, out int codePoint, out bool omit)
    {
        codePoint = 0;
        omit = false;
        if (ent.IsEmpty) return false;

        if (ent[0] == '#')
        {
            if (ent.Length > 2 && (ent[1] == 'x' || ent[1] == 'X'))
            {
                for (int k = 2; k < ent.Length; k++)
                {
                    char h = ent[k];
                    int v = h switch
                    {
                        >= '0' and <= '9' => h - '0',
                        >= 'a' and <= 'f' => h - 'a' + 10,
                        >= 'A' and <= 'F' => h - 'A' + 10,
                        _ => -1
                    };
                    if (v < 0) return false;
                    codePoint = (codePoint << 4) | v;
                    if (codePoint > 0x10FFFF) return false;
                }
            }
            else if (ent.Length > 1)
            {
                for (int k = 1; k < ent.Length; k++)
                {
                    char d = ent[k];
                    if (d < '0' || d > '9') return false;
                    codePoint = codePoint * 10 + (d - '0');
                    if (codePoint > 0x10FFFF) return false;
                }
            }
            else return false;

            if (codePoint <= 0xFFFF && IsInvisibleChar((char)codePoint))
            {
                omit = true;
                return true;
            }
            if ((codePoint >= 0x20 && codePoint <= 0xFFFF && !(codePoint >= 0xD800 && codePoint <= 0xDFFF)) ||
                (codePoint >= 0x10000 && codePoint <= 0x10FFFF))
            {
                return true;
            }
            return false;
        }

        if (ent.Equals("shy", StringComparison.OrdinalIgnoreCase) ||
            ent.Equals("zwj", StringComparison.OrdinalIgnoreCase) ||
            ent.Equals("zwnj", StringComparison.OrdinalIgnoreCase) ||
            ent.Equals("lrm", StringComparison.OrdinalIgnoreCase) ||
            ent.Equals("rlm", StringComparison.OrdinalIgnoreCase))
        {
            omit = true;
            return true;
        }
        if (ent.Equals("nbsp", StringComparison.OrdinalIgnoreCase)) { codePoint = ' '; return true; }
        if (ent.Equals("amp", StringComparison.OrdinalIgnoreCase)) { codePoint = '&'; return true; }
        if (ent.Equals("lt", StringComparison.OrdinalIgnoreCase)) { codePoint = '<'; return true; }
        if (ent.Equals("gt", StringComparison.OrdinalIgnoreCase)) { codePoint = '>'; return true; }
        if (ent.Equals("quot", StringComparison.OrdinalIgnoreCase)) { codePoint = '"'; return true; }
        if (ent.Equals("apos", StringComparison.OrdinalIgnoreCase)) { codePoint = '\''; return true; }
        // SCR-20261225-15 (MED-86): Common Latin accented HTML5 named entities.
        if (ent.Length is >= 4 and <= 7)
        {
            codePoint = ent.ToString().ToLowerInvariant() switch
            {
                "aacute" => '\u00E1',
                "agrave" => '\u00E0',
                "acirc" => '\u00E2',
                "atilde" => '\u00E3',
                "auml" => '\u00E4',
                "aring" => '\u00E5',
                "ccedil" => '\u00E7',
                "eacute" => '\u00E9',
                "egrave" => '\u00E8',
                "ecirc" => '\u00EA',
                "euml" => '\u00EB',
                "iacute" => '\u00ED',
                "igrave" => '\u00EC',
                "icirc" => '\u00EE',
                "iuml" => '\u00EF',
                "ntilde" => '\u00F1',
                "oacute" => '\u00F3',
                "ograve" => '\u00F2',
                "ocirc" => '\u00F4',
                "otilde" => '\u00F5',
                "ouml" => '\u00F6',
                "uacute" => '\u00FA',
                "ugrave" => '\u00F9',
                "ucirc" => '\u00FB',
                "uuml" => '\u00FC',
                "yacute" => '\u00FD',
                "yuml" => '\u00FF',
                _ => 0
            };
            if (codePoint != 0) return true;
        }
        return false;
    }

    /// <summary>
    /// [R14-P1-02] Validates right/end word boundary with Hebrew plural/possessive suffix awareness (ים, ות, ה, י, ו, ת).
    /// </summary>
    internal static bool IsEndBoundaryValid(ReadOnlySpan<char> span, int afterIdx, bool isHebrew)
        => IsEndBoundaryValid(span, afterIdx, isHebrew, matchLen: 3);

    /// <summary>
    /// Validates right/end word boundary with 2-letter Hebrew root protection (e.g. "שד" does NOT match "שדה").
    /// </summary>
    internal static bool IsEndBoundaryValid(ReadOnlySpan<char> span, int afterIdx, bool isHebrew, int matchLen)
    {
        if (afterIdx >= span.Length)
            return true;

        char next = span[afterIdx];
        if (!IsWordCharFast(next))
            return true;

        if (!isHebrew || matchLen < 3)
            return false;

        if (afterIdx + 1 < span.Length)
        {
            char next2 = span[afterIdx + 1];
            bool after2End = (afterIdx + 2 >= span.Length) || !IsWordCharFast(span[afterIdx + 2]);
            if (after2End && ((next == 'י' && (next2 == 'מ' || next2 == 'ם')) || (next == 'ו' && next2 == 'ת')))
                return true;
        }

        bool after1End = (afterIdx + 1 >= span.Length) || !IsWordCharFast(span[afterIdx + 1]);
        if (after1End && next is 'ה' or 'י' or 'ו' or 'ת')
            return true;

        return false;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsNonRussianConfusable(char c) =>
        c is '\u0455' or '\u0405' or '\u0456' or '\u0406' or '\u0458' or '\u0408' or '\u04CF' or '\u04C0';

    private static void FoldMixedScriptHomoglyphsInPlace(Span<char> buf, ref bool hasLeetCandidate)
    {
        // SCR-20261225-15 (MED-85): Eliminate document-wide textHasLatin that blindly folded pure Russian
        // words ("рот", "пот", "кот") on HTML pages containing ASCII tags/URLs. Fold pure Cyrillic/Greek
        // confusables ONLY on intra-token mixing, triple-X confusable, non-Russian confusables, or mixed Cyrillic+Greek.
        int i = 0;
        int n = buf.Length;
        byte[] flagsTable = AsciiFlagsTable;
        while (i < n)
        {
            while (i < n)
            {
                char ch = buf[i];
                if (ch < 128)
                {
                    if ((flagsTable[ch] & (FlagLetter | FlagDigit | FlagLeet)) != 0) break;
                }
                else if ((ch is >= '\u0400' and <= '\u04FF') || (ch is >= '\u0370' and <= '\u03FF') ||
                         (ch is >= '\u05D0' and <= '\u05EA') || char.IsLetterOrDigit(ch))
                {
                    break;
                }
                i++;
            }
            int start = i;
            bool hasLatin = false;
            bool hasLeet = false;
            bool hasCyrillic = false;
            bool hasGreek = false;
            bool hasNonRussianConf = false;
            bool allLettersConfusable = true;

            while (i < n)
            {
                char c = buf[i];
                if (c < 128)
                {
                    byte fl = flagsTable[c];
                    if ((fl & (FlagLetter | FlagDigit | FlagLeet)) == 0) break;
                    if ((fl & FlagLetter) != 0) hasLatin = true;
                    else if ((fl & FlagLeet) != 0) hasLeet = true;
                }
                else if (c is >= '\u0400' and <= '\u04FF')
                {
                    hasCyrillic = true;
                    if (IsNonRussianConfusable(c)) hasNonRussianConf = true;
                    if (TryFoldConfusableToLatin(c) == '\0') allLettersConfusable = false;
                }
                else if (c is >= '\u0370' and <= '\u03FF')
                {
                    hasGreek = true;
                    if (TryFoldConfusableToLatin(c) == '\0') allLettersConfusable = false;
                }
                else if (c is >= '\u05D0' and <= '\u05EA')
                {
                    allLettersConfusable = false;
                }
                else if (char.IsLetterOrDigit(c))
                {
                    if (char.IsLetter(c)) allLettersConfusable = false;
                }
                else
                {
                    break;
                }
                i++;
            }

            bool hasCyrillicOrGreek = hasCyrillic || hasGreek;
            if (!hasCyrillicOrGreek)
                continue;

            int tokLen = i - start;
            bool isTripleConfusableX = tokLen == 3 && buf[start] == buf[start + 1] && buf[start] == buf[start + 2] &&
                (buf[start] is '\u0445' or '\u0425' or '\u03C7' or '\u03A7');
            bool shouldFold =
                hasLatin ||
                hasLeet ||
                isTripleConfusableX ||
                (allLettersConfusable && tokLen >= 3 && (hasNonRussianConf || (hasCyrillic && hasGreek)));

            if (shouldFold)
            {
                for (int k = start; k < i; k++)
                {
                    char folded = TryFoldConfusableToLatin(buf[k]);
                    if (folded != '\0')
                        buf[k] = folded;
                }
                if (hasLeet)
                    hasLeetCandidate = true;
            }
        }
    }

    /// <summary>
    /// Ultra-fast single-pass zero-allocation universal normalizer (O(1) ASCII hot path,
    /// universal Unicode folding for 50-100+ languages, zero ICU calls on ASCII).
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    internal static int NormalizeForScan(
        ReadOnlySpan<char> src,
        Span<char> dst,
        out bool hasLeetCandidate,
        out bool hasElongation,
        out bool hasPunctSplit)
    {
        hasLeetCandidate = false;
        hasElongation = false;
        hasPunctSplit = false;
        bool hasCyrillicOrGreek = false;

        char[]? rentedDecoded = null;
        Span<char> stackDecBuf = stackalloc char[1024];
        scoped Span<char> decBuf = default;
        scoped ReadOnlySpan<char> effectiveSrc = src;
        if (src.IndexOf('&') >= 0)
        {
            decBuf = src.Length <= 1024
                ? stackDecBuf.Slice(0, src.Length)
                : (rentedDecoded = ArrayPool<char>.Shared.Rent(src.Length)).AsSpan(0, src.Length);
            int decLen = DecodeHtmlEntitiesInPlace(src, decBuf);
            effectiveSrc = decBuf.Slice(0, decLen);
        }

        try
        {
            var lowerTable = AsciiLowerTable;
            var flagsTable = AsciiFlagsTable;
            int w = 0;
            char prev = '\0';
            int runLen = 0;
            int cachedDigitRunEnd = -1;
            bool cachedDigitRunIsVersion = false;

            for (int i = 0; i < effectiveSrc.Length && w < dst.Length; i++)
            {
                char raw = effectiveSrc[i];
                char c;

                if (raw is '\u00A0' or (>= '\u2000' and <= '\u200A') or '\u202F' or '\u205F' or '\u3000')
                    raw = ' ';

                if (raw < 128)
                {
                    // Strip NUL and non-whitespace C0/DEL control chars used for filter evasion (e.g. p\0o\0r\0n)
                    if (raw == '\0' || (raw < 0x20 && raw != '\t' && raw != '\n' && raw != '\r') || raw == 0x7F)
                        continue;
                    c = lowerTable[raw];
                    byte f = flagsTable[c];
                    dst[w++] = c;

                    if (c == prev && (f & FlagLetter) != 0)
                    {
                        if (++runLen >= 3) hasElongation = true;
                    }
                    else
                    {
                        prev = c;
                        runLen = 1;
                    }

                    if (!hasLeetCandidate && (f & FlagLeet) != 0)
                    {
                        bool leftL = w >= 2 && IsLetterFast(dst[w - 2]);
                        bool leftLeet = w >= 2 && IsLeetChar(dst[w - 2]);
                        bool leftWord = w >= 2 && IsWordCharFast(dst[w - 2]);
                        bool rightL = i + 1 < effectiveSrc.Length &&
                            (IsLetterFast(effectiveSrc[i + 1]) ||
                             (effectiveSrc[i + 1] == '\uD835' && i + 2 < effectiveSrc.Length && char.IsLowSurrogate(effectiveSrc[i + 2])));
                        bool rightLeet = i + 1 < effectiveSrc.Length && IsLeetChar(effectiveSrc[i + 1]);

                        // 1) Sandwiched leet (p0rn, s3xy)
                        // 2) Double/adjacent leet touching letters (b00bs, 53xy, $3x, p00rn)
                        // 3) Leading leet followed by >=2 letters/leet (5ex, $ex, @ss, 4nal, 1ewd) — skips 3d/4k/1x
                        // 4) Trailing leet after >=3 consecutive letters (nud3, hell0) — skips h1/col-3/mp4/utf8/net10
                        bool isVersionSuffixDigit = false;
                        if (char.IsDigit(c))
                        {
                            if (i <= cachedDigitRunEnd)
                            {
                                isVersionSuffixDigit = cachedDigitRunIsVersion;
                            }
                            else
                            {
                                int rStart = i;
                                while (rStart > 0 && char.IsDigit(effectiveSrc[rStart - 1])) rStart--;
                                int rEnd = i;
                                while (rEnd + 1 < effectiveSrc.Length && char.IsDigit(effectiveSrc[rEnd + 1])) rEnd++;
                                bool letterBefore = rStart > 0 && IsLetterFast(effectiveSrc[rStart - 1]);
                                bool endsAtWordBoundary = rEnd + 1 >= effectiveSrc.Length ||
                                    (!IsWordCharFast(effectiveSrc[rEnd + 1]) &&
                                     !(effectiveSrc[rEnd + 1] == '\uD835' && rEnd + 2 < effectiveSrc.Length && char.IsLowSurrogate(effectiveSrc[rEnd + 2])));
                                int runLenDigits = rEnd - rStart + 1;
                                bool hasEarlierLeetInToken = false;
                                int lookbackFloor = Math.Max(0, rStart - 64);
                                for (int k = rStart - 1; k >= lookbackFloor && IsWordCharFast(effectiveSrc[k]); k--)
                                {
                                    if (IsLeetChar(effectiveSrc[k])) { hasEarlierLeetInToken = true; break; }
                                }
                                bool shortTagPrefix = !(rStart >= 3 && IsLetterFast(effectiveSrc[rStart - 2]) && IsLetterFast(effectiveSrc[rStart - 3]));
                                cachedDigitRunEnd = rEnd;
                                cachedDigitRunIsVersion = !hasEarlierLeetInToken && endsAtWordBoundary && letterBefore &&
                                    (runLenDigits >= 2 || shortTagPrefix || c is '4' or '8' or '0');
                                isVersionSuffixDigit = cachedDigitRunIsVersion;
                            }
                        }

                        if (!isVersionSuffixDigit &&
                            ((leftL && rightL) ||
                            (leftL && rightLeet) ||
                            (leftLeet && rightL) ||
                            (!leftWord && rightL && i + 2 < effectiveSrc.Length && (IsLetterFast(effectiveSrc[i + 2]) || IsLeetChar(effectiveSrc[i + 2]))) ||
                            (!leftWord && c is '@' or '$' or '!' && (rightL || rightLeet)) ||
                            (leftL && c is '3' or '0' or '$' or '@' or '!' or '5' && w >= 4 && IsLetterFast(dst[w - 3]) && IsLetterFast(dst[w - 4]))))
                        {
                            hasLeetCandidate = true;
                        }
                    }

                    if (!hasPunctSplit && (f & FlagSplitDelim) != 0 && w >= 4 &&
                        (IsLetterFast(dst[w - 2]) || IsLeetChar(dst[w - 2])) && IsSplitDelim(dst[w - 3]) && (IsLetterFast(dst[w - 4]) || IsLeetChar(dst[w - 4])))
                    {
                        // For space-splitting, require a 3-letter run "a b c" (preceded by non-letter before dst[w-4])
                        if (c != ' ' || w == 4 || !IsLetterFast(dst[w - 5]))
                            hasPunctSplit = true;
                    }
                    if (!hasPunctSplit && (f & FlagSplitDelim) != 0 && c != ' ')
                    {
                        // Repeated non-space delimiters ("p..o..r..n")
                        if (w >= 5 && (IsLetterFast(dst[w - 2]) || IsLeetChar(dst[w - 2])) && IsSplitDelim(dst[w - 3]) && dst[w - 3] != ' ')
                        {
                            int b = w - 3;
                            while (b > 0 && IsSplitDelim(dst[b]) && dst[b] != ' ')
                                b--;
                            if (b >= 0 && (IsLetterFast(dst[b]) || IsLeetChar(dst[b])))
                                hasPunctSplit = true;
                        }
                        // Two-char non-space split pairs ("po.rn", "se-xy")
                        if (!hasPunctSplit && w >= 3 &&
                            (IsLetterFast(dst[w - 2]) || IsLeetChar(dst[w - 2])) &&
                            (IsLetterFast(dst[w - 3]) || IsLeetChar(dst[w - 3])) &&
                            (w == 3 || !(IsLetterFast(dst[w - 4]) || IsLeetChar(dst[w - 4]))))
                        {
                            int fIdx = i + 1;
                            while (fIdx < effectiveSrc.Length && IsSplitDelim(effectiveSrc[fIdx]) && effectiveSrc[fIdx] != ' ')
                                fIdx++;
                            if (fIdx + 1 < effectiveSrc.Length &&
                                (IsLetterFast(effectiveSrc[fIdx]) || IsLeetChar(effectiveSrc[fIdx])) &&
                                (IsLetterFast(effectiveSrc[fIdx + 1]) || IsLeetChar(effectiveSrc[fIdx + 1])) &&
                                (fIdx + 2 >= effectiveSrc.Length || !(IsLetterFast(effectiveSrc[fIdx + 2]) || IsLeetChar(effectiveSrc[fIdx + 2]))))
                            {
                                hasPunctSplit = true;
                            }
                        }
                    }
                    continue;
                }

                // O(1) Hebrew fast-path (U+05D0..U+05EA): skips surrogate, diacritic, ligature & homoglyph checks
                if (raw is >= '\u05D0' and <= '\u05EA')
                {
                    c = raw switch { 'ך' => 'כ', 'ם' => 'מ', 'ן' => 'נ', 'ף' => 'פ', 'ץ' => 'צ', _ => raw };
                    dst[w++] = c;
                    if (c == prev)
                    {
                        if (++runLen >= 3) hasElongation = true;
                    }
                    else
                    {
                        prev = c;
                        runLen = 1;
                    }
                    continue;
                }

                // Strip invisible non-BMP Tag Characters (U+E0001..U+E007F) & Variation Selectors Supplement (U+E0100..U+E01EF)
                if (raw == '\uDB40' && i + 1 < effectiveSrc.Length &&
                    (effectiveSrc[i + 1] is (>= '\uDC01' and <= '\uDC7F') or (>= '\uDD00' and <= '\uDDEF')))
                {
                    i++;
                    continue;
                }

                // [SCR-20261222-06 / HIGH-68] Surrogate pair Mathematical Alphanumeric Symbols (U+1D400..U+1D7FF):
                // feed mapped char through leet & elongation detection instead of early-resetting runLen=1.
                if (char.IsHighSurrogate(raw) && i + 1 < effectiveSrc.Length &&
                    TryFoldMathAlphanumericSurrogate(raw, effectiveSrc[i + 1], out char mathChar))
                {
                    i++;
                    dst[w++] = mathChar;
                    if (!hasLeetCandidate && IsLeetChar(mathChar))
                        hasLeetCandidate = true;
                    if (mathChar == prev && IsLetterFast(mathChar))
                    {
                        if (++runLen >= 3) hasElongation = true;
                    }
                    else
                    {
                        prev = mathChar;
                        runLen = 1;
                    }
                    continue;
                }

                if (IsIgnorableOrDiacritic(raw))
                    continue;

                // German sharp S (ß / ẞ) -> "ss"
                if (raw is '\u00DF' or '\u1E9E')
                {
                    dst[w++] = 's';
                    if (w < dst.Length) dst[w++] = 's';
                    prev = 's';
                    runLen = 2;
                    continue;
                }

                // Hebrew multi-letter presentation ligatures (ײַ -> יי, ﭏ -> אל)
                if (raw == '\uFB1F')
                {
                    dst[w++] = 'י';
                    if (w < dst.Length) dst[w++] = 'י';
                    prev = 'י';
                    runLen = 2;
                    continue;
                }
                if (raw == '\uFB4F')
                {
                    dst[w++] = 'א';
                    if (w < dst.Length) dst[w++] = 'ל';
                    prev = 'ל';
                    runLen = 1;
                    continue;
                }

                // Arabic Presentation Forms-A/B (U+FB50..FDFF, U+FE70..FEFC) — supports ligatures like ﻻ -> لا
                // Wave 43 [A2]: cap per-char ligature expansion at 4 chars so U+FDFA (18 chars) cannot truncate buffer.
                if ((raw is >= '\uFB50' and <= '\uFDFF') || (raw is >= '\uFE70' and <= '\uFEFC'))
                {
                    string decomposed = raw.ToString().Normalize(NormalizationForm.FormKD);
                    int emitted = 0;
                    for (int k = 0; k < decomposed.Length && emitted < 4 && w < dst.Length; k++)
                    {
                        char dc = decomposed[k];
                        if (IsIgnorableOrDiacritic(dc)) continue;
                        char fc = dc < 128 ? lowerTable[dc] : (dc == raw ? char.ToLowerInvariant(raw) : FoldNonAsciiChar(dc));
                        dst[w++] = fc;
                        prev = fc;
                        runLen = 1;
                        emitted++;
                    }
                    continue;
                }

                c = FoldNonAsciiChar(raw);
                if (c is >= '\u0370' and <= '\u04FF') hasCyrillicOrGreek = true;
                dst[w++] = c;

                if (!hasPunctSplit && IsSplitDelim(c))
                {
                    if ((w >= 4 && (IsLetterFast(dst[w - 2]) || IsLeetChar(dst[w - 2])) && IsSplitDelim(dst[w - 3]) && (IsLetterFast(dst[w - 4]) || IsLeetChar(dst[w - 4]))) ||
                        (c == '"' && w >= 2 && IsHebrewLetter(dst[w - 2]) && i + 1 < effectiveSrc.Length && IsHebrewLetter(effectiveSrc[i + 1])))
                    {
                        hasPunctSplit = true;
                    }
                }

                if (c == prev && IsLetterFast(c))
                {
                    if (++runLen >= 3) hasElongation = true;
                }
                else
                {
                    prev = c;
                    runLen = 1;
                }
            }

            if (hasCyrillicOrGreek)
                FoldMixedScriptHomoglyphsInPlace(dst.Slice(0, w), ref hasLeetCandidate);
            return w;
        }
        finally
        {
            if (rentedDecoded is not null) ArrayPool<char>.Shared.Return(rentedDecoded);
        }
    }

    private static void DetectObfuscationFlags(
        ReadOnlySpan<char> span,
        out bool hasLeet,
        out bool hasElong,
        out bool hasPunct)
    {
        hasLeet = false;
        hasElong = false;
        hasPunct = false;
        char prev = '\0';
        int runLen = 0;

        for (int i = 0; i < span.Length; i++)
        {
            char c = span[i];
            if (c == prev && IsLetterFast(c))
            {
                if (++runLen >= 3) hasElong = true;
            }
            else
            {
                prev = c;
                runLen = 1;
            }

            if (!hasLeet && IsLeetChar(c))
            {
                bool leftL = i > 0 && IsLetterFast(span[i - 1]);
                bool rightL = i + 1 < span.Length && IsLetterFast(span[i + 1]);
                if (leftL || rightL) hasLeet = true;
            }

            if (!hasPunct && IsSplitDelim(c) && i >= 3 && IsLetterFast(span[i - 1]) &&
                IsSplitDelim(span[i - 2]) && IsLetterFast(span[i - 3]))
            {
                if (c != ' ' || i == 3 || !IsLetterFast(span[i - 4]))
                    hasPunct = true;
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsLeetChar(char c) => c < 128 && (AsciiFlagsTable[c] & FlagLeet) != 0;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsSplitDelim(char c) => c < 128 && (AsciiFlagsTable[c] & FlagSplitDelim) != 0;

    private static int BuildCollapsedLeetSpan(
        ReadOnlySpan<char> src,
        Span<char> dst,
        bool mapOneToL,
        int maxRepeatKeep,
        out bool hadDigitOne)
    {
        hadDigitOne = false;
        int w = 0;
        char prev = '\0';
        int runLen = 0;
        int cachedRunEnd = -1;
        bool cachedTrailingVersion = false;

        for (int i = 0; i < src.Length && w < dst.Length; i++)
        {
            char c = src[i];
            if (IsLeetChar(c))
            {
                bool isTrailingVersionDigit = false;
                if (char.IsDigit(c))
                {
                    if (i <= cachedRunEnd)
                    {
                        isTrailingVersionDigit = cachedTrailingVersion;
                    }
                    else
                    {
                        int runStart = i;
                        while (runStart > 0 && char.IsDigit(src[runStart - 1])) runStart--;
                        int runEnd = i;
                        while (runEnd + 1 < src.Length && char.IsDigit(src[runEnd + 1])) runEnd++;
                        bool hasLetterBeforeRun = runStart > 0 && IsLetterFast(src[runStart - 1]);
                        bool runAtTokenEnd = runEnd + 1 >= src.Length || !IsWordCharFast(src[runEnd + 1]);
                        int digitRunLen = runEnd - runStart + 1;
                        bool hasEarlierLeetInToken = false;
                        int lookbackFloor = Math.Max(0, runStart - 64);
                        for (int k = runStart - 1; k >= lookbackFloor && IsWordCharFast(src[k]); k--)
                        {
                            if (IsLeetChar(src[k])) { hasEarlierLeetInToken = true; break; }
                        }
                        int alphaRun = 0;
                        for (int k = runStart - 1; k >= lookbackFloor && IsLetterFast(src[k]); k--) alphaRun++;
                        bool isShortVersionToken = alphaRun <= 2;
                        cachedRunEnd = runEnd;
                        cachedTrailingVersion = !hasEarlierLeetInToken && runAtTokenEnd && hasLetterBeforeRun &&
                            (digitRunLen >= 2 || isShortVersionToken);
                        isTrailingVersionDigit = cachedTrailingVersion;
                    }
                }
                bool adjLetter = !isTrailingVersionDigit &&
                                 ((i > 0 && (IsLetterFast(src[i - 1]) || IsLeetChar(src[i - 1]))) ||
                                  (i + 1 < src.Length && (IsLetterFast(src[i + 1]) || IsLeetChar(src[i + 1]))));
                if (adjLetter)
                {
                    if (c == '1') hadDigitOne = true;
                    c = c switch
                    {
                        '0' => 'o',
                        '1' => mapOneToL ? 'l' : 'i',
                        '3' => 'e',
                        '4' => 'a',
                        '5' => 's',
                        '7' => 't',
                        '8' => 'b',
                        '@' => 'a',
                        '$' => 's',
                        '!' => 'i',
                        _ => c
                    };
                }
            }

            if (c == prev && IsLetterFast(c))
            {
                runLen++;
                if (runLen > maxRepeatKeep)
                {
                    continue;
                }
            }
            else
            {
                prev = c;
                runLen = 1;
            }

            dst[w++] = c;
        }

        return w;
    }

    private int ScanChainedLeetVariant(
        ReadOnlySpan<char> depunctSpan,
        int wp,
        Span<ulong> seenBits,
        HashSet<int>? seenSet)
    {
        int hits = 0;
        char[]? rentedChain = null;
        Span<char> chainBuf = wp <= 1024
            ? stackalloc char[wp]
            : (rentedChain = ArrayPool<char>.Shared.Rent(wp)).AsSpan(0, wp);
        try
        {
            int wc = BuildCollapsedLeetSpan(depunctSpan, chainBuf, mapOneToL: false, maxRepeatKeep: 1, out bool dHadOne);
            if (wc > 0)
                hits += ScanNormalizedSpan(chainBuf.Slice(0, wc), seenBits, carryLen: 0, seenSet);
            // SCR-20261225-15 (MED-86): Complete Depunct+Leet chain with maxRepeatKeep=2 & '1'->'l'.
            int wc2 = BuildCollapsedLeetSpan(depunctSpan, chainBuf, mapOneToL: false, maxRepeatKeep: 2, out _);
            if (wc2 > 0)
                hits += ScanNormalizedSpan(chainBuf.Slice(0, wc2), seenBits, carryLen: 0, seenSet);
            if (dHadOne)
            {
                int wcL1 = BuildCollapsedLeetSpan(depunctSpan, chainBuf, mapOneToL: true, maxRepeatKeep: 1, out _);
                if (wcL1 > 0)
                    hits += ScanNormalizedSpan(chainBuf.Slice(0, wcL1), seenBits, carryLen: 0, seenSet);
                int wcL2 = BuildCollapsedLeetSpan(depunctSpan, chainBuf, mapOneToL: true, maxRepeatKeep: 2, out _);
                if (wcL2 > 0)
                    hits += ScanNormalizedSpan(chainBuf.Slice(0, wcL2), seenBits, carryLen: 0, seenSet);
            }
        }
        finally
        {
            if (rentedChain is not null) ArrayPool<char>.Shared.Return(rentedChain);
        }
        return hits;
    }

    /// <summary>
    /// Collapses delimiter- or space-obfuscated sequences including mixed space+punctuation
    /// ("p o.r n" -> "porn"), repeated delimiters ("p..o..r..n" -> "porn"), and 2-char chunks
    /// ("po.rn" -> "porn") while preserving leading space word boundaries in primary mode
    /// (SCR-20261225-15, MED-86).
    /// </summary>
    private static int BuildDepunctuatedSpan(ReadOnlySpan<char> src, Span<char> dst, bool allowMixedSpaceAndPunct)
    {
        int w = 0;
        int i = 0;
        static bool IsSplitTokenChar(char ch) => IsLetterFast(ch) || IsLeetChar(ch);
        while (i < src.Length && w < dst.Length)
        {
            if (IsSplitTokenChar(src[i]) && (i == 0 || !IsSplitTokenChar(src[i - 1])))
            {
                // Determine delimiter class for primary mode so "a d.a.m.n" keeps the leading space boundary.
                bool firstIsSpace = i + 1 < src.Length && src[i + 1] == ' ';
                int j = i;
                int charCount = 0;
                int scanEnd = i;
                while (scanEnd < src.Length && IsSplitTokenChar(src[scanEnd]))
                {
                    charCount++;
                    int dStart = scanEnd + 1;
                    int dEnd = dStart;
                    while (dEnd < src.Length && IsMixedSplitDelimiter(src[dEnd]) &&
                           (allowMixedSpaceAndPunct || (firstIsSpace ? src[dEnd] == ' ' : src[dEnd] != ' ')))
                    {
                        dEnd++;
                    }
                    if (dEnd > dStart && dEnd < src.Length && IsSplitTokenChar(src[dEnd]) &&
                        (dEnd + 1 >= src.Length || !IsSplitTokenChar(src[dEnd + 1])))
                    {
                        scanEnd = dEnd;
                    }
                    else
                    {
                        break;
                    }
                }
                if (charCount >= 3)
                {
                    while (j <= scanEnd && w < dst.Length)
                    {
                        if (IsSplitTokenChar(src[j]))
                            dst[w++] = src[j];
                        j++;
                    }
                    i = scanEnd + 1;
                    continue;
                }

                // 2. Two-char punctuation-split pairs ("po.rn", "se-xy") with non-space delimiters.
                if (i + 1 < src.Length && IsSplitTokenChar(src[i + 1]))
                {
                    int dStart = i + 2;
                    int dEnd = dStart;
                    bool punctDelim = false;
                    while (dEnd < src.Length && IsMixedSplitDelimiter(src[dEnd]) && src[dEnd] != ' ')
                    {
                        punctDelim = true;
                        dEnd++;
                    }
                    if (punctDelim && dEnd + 1 < src.Length &&
                        IsSplitTokenChar(src[dEnd]) && IsSplitTokenChar(src[dEnd + 1]) &&
                        (dEnd + 2 >= src.Length || !IsSplitTokenChar(src[dEnd + 2])))
                    {
                        if (w + 4 <= dst.Length)
                        {
                            dst[w++] = src[i];
                            dst[w++] = src[i + 1];
                            dst[w++] = src[dEnd];
                            dst[w++] = src[dEnd + 1];
                        }
                        i = dEnd + 2;
                        continue;
                    }
                }
            }

            if (src[i] == '"' && i > 0 && IsHebrewLetter(src[i - 1]) &&
                i + 1 < src.Length && IsHebrewLetter(src[i + 1]))
            {
                i++;
                continue;
            }

            dst[w++] = src[i++];
        }

        bool ignoredLeet = false;
        FoldMixedScriptHomoglyphsInPlace(dst.Slice(0, w), ref ignoredLeet);
        return w;
    }

    internal static string NormalizeTerm(string term)
    {
        if (string.IsNullOrWhiteSpace(term)) return string.Empty;
        var span = term.AsSpan().Trim();
        int cap = span.Length + Math.Max(16, span.Length >> 2);
        char[]? rented = null;
        Span<char> buf = cap <= 256
            ? stackalloc char[cap]
            : (rented = ArrayPool<char>.Shared.Rent(cap)).AsSpan(0, cap);
        try
        {
            int w = NormalizeForScan(span, buf, out _, out _, out _);
            return new string(buf.Slice(0, w));
        }
        finally
        {
            if (rented is not null) ArrayPool<char>.Shared.Return(rented);
        }
    }

    private static string NormalizeTermPreserveBoundaries(string text)
    {
        if (string.IsNullOrEmpty(text)) return string.Empty;
        int cap = text.Length + Math.Max(32, text.Length >> 2);
        char[]? rented = null;
        Span<char> buf = cap <= 1024
            ? stackalloc char[cap]
            : (rented = ArrayPool<char>.Shared.Rent(cap)).AsSpan(0, cap);
        try
        {
            int w = NormalizeForScan(text.AsSpan(), buf, out _, out _, out _);
            return new string(buf.Slice(0, w));
        }
        finally
        {
            if (rented is not null) ArrayPool<char>.Shared.Return(rented);
        }
    }

    internal static string StripInvisible(string text)
    {
        if (string.IsNullOrEmpty(text)) return text;
        int first = text.AsSpan().IndexOfAny(InvisibleChars);
        if (first < 0) return text;

        int keepCount = first;
        var span = text.AsSpan();
        for (int i = first + 1; i < span.Length; i++)
        {
            if (!IsInvisibleChar(span[i]))
                keepCount++;
        }

        if (keepCount == 0) return string.Empty;

        return string.Create(keepCount, text, static (dst, src) =>
        {
            int w = 0;
            for (int i = 0; i < src.Length; i++)
            {
                char c = src[i];
                if (!IsInvisibleChar(c))
                    dst[w++] = c;
            }
        });
    }

    public double ScoreObject(string text, string? semanticTag = null,
        double nbcSentenceProbability = 0.0)
    {
        var hits = CountFlaggedWords(text);
        double pts;

        if (hits <= 0)
            pts = 0;
        else if (hits == 1)
            pts = Constants.PointsSingleWord;
        else
            pts = Math.Min(
                Constants.PointsFlaggedPhrase * Math.Sqrt(hits),
                Constants.PointsFlaggedPhrase * Constants.RepeatMultiplierCap);

        if (nbcSentenceProbability >= 0.90)
            pts += Constants.PointsExplicitSentence;

        return pts * DomMultiplier(semanticTag);
    }

    public double PageDensityPoints(int totalHits, int textLengthBytes)
        => PageDensityPoints(totalHits, textLengthBytes, allowDensityBonus: true);

    public double PageDensityPoints(int totalHits, int textLengthBytes, bool allowDensityBonus)
    {
        if (totalHits <= 0) return 0.0;

        var basePts = totalHits == 1
            ? (double)Constants.PointsSingleWord
            : Math.Min(
                Constants.PointsFlaggedPhrase * Math.Sqrt(totalHits),
                Constants.PointsFlaggedPhrase * Constants.RepeatMultiplierCap);

        var densityBonus = 0.0;
        if (allowDensityBonus)
        {
            var sizeKb = Math.Max(1.0, textLengthBytes / 1024.0);
            var hitsPerKb = totalHits / sizeKb;
            if (hitsPerKb > Constants.PageDensityHitsPerKb)
                densityBonus = Constants.PointsPageDensity;
        }

        return basePts + densityBonus;
    }

    public FunnelDecision Decide(double pagePoints, bool headless)
    {
        // [SCR-20261222-06 / CRIT-15]
        // What: Fail closed whenever the text dictionary failed to load or is empty (!DictionaryLoaded).
        // How: Return BlockConnection with ReasonCode.FailClosedError instead of computing PageDensityPoints(0)=0 -> Allow.
        // Why: Previously a missing/corrupt/unsigned dictionary silently allowed 100% of HTTP text traffic.
        if (!DictionaryLoaded)
        {
            return new FunnelDecision(
                ActionDirective.BlockConnection,
                ReasonCode.FailClosedError,
                Math.Max(0.50, PointsToProbability(pagePoints)),
                GrayBand.No);
        }

        var p = PointsToProbability(pagePoints);
        var (block, allow) = _thresholds.For(headless);

        if (p >= block)
            return new FunnelDecision(ActionDirective.BlockConnection,
                ReasonCode.ThresholdBlock, p, GrayBand.No);

        if (p <= allow)
            return new FunnelDecision(ActionDirective.Allow,
                ReasonCode.ThresholdAllow, p, GrayBand.No);

        return new FunnelDecision(null, ReasonCode.GrayEscalation, p, GrayBand.Yes);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsMixedSplitDelimiter(char c) => IsSplitDelim(c);

    internal static string DecodeUrlPercent(string input)
        => DecodeUrlPercent(input, out _);

    internal static string DecodeUrlPercent(string input, out bool decodedWordChar)
    {
        decodedWordChar = false;
        if (string.IsNullOrEmpty(input) || input.IndexOf('%') < 0)
            return input;

        string current = input;
        Span<byte> utf8Seq = stackalloc byte[4];
        Span<char> utf16Buf = stackalloc char[2];
        for (int pass = 0; pass < 2; pass++)
        {
            if (current.IndexOf('%') < 0)
                break;

            var sb = new System.Text.StringBuilder(current.Length);
            bool changed = false;
            int i = 0;
            while (i < current.Length)
            {
                if (current[i] == '%' && i + 2 < current.Length &&
                    TryHexNibble(current[i + 1], out int hi) && TryHexNibble(current[i + 2], out int lo))
                {
                    int firstByte = (hi << 4) | lo;
                    if (firstByte < 0x80)
                    {
                        if (firstByte >= 0x20 && firstByte <= 0x7E)
                        {
                            char ascii = (char)firstByte;
                            sb.Append(ascii);
                            if (char.IsLetterOrDigit(ascii) || ascii is '@' or '$' or '!' or '.' or '-' or '_' or '*')
                                decodedWordChar = true;
                            i += 3;
                            changed = true;
                            continue;
                        }
                        if (firstByte == 0 || firstByte < 0x20 || firstByte == 0x7F)
                        {
                            i += 3;
                            changed = true;
                            continue;
                        }
                    }
                    else
                    {
                        int seqLen = firstByte switch
                        {
                            >= 0xC2 and <= 0xDF => 2,
                            >= 0xE0 and <= 0xEF => 3,
                            >= 0xF0 and <= 0xF4 => 4,
                            _ => 0
                        };

                        if (seqLen > 0 && i + seqLen * 3 <= current.Length)
                        {
                            utf8Seq[0] = (byte)firstByte;
                            bool validCont = true;
                            for (int k = 1; k < seqLen; k++)
                            {
                                int off = i + k * 3;
                                if (current[off] != '%' ||
                                    !TryHexNibble(current[off + 1], out int chi) ||
                                    !TryHexNibble(current[off + 2], out int clo))
                                {
                                    validCont = false;
                                    break;
                                }
                                byte cb = (byte)((chi << 4) | clo);
                                if ((cb & 0xC0) != 0x80)
                                {
                                    validCont = false;
                                    break;
                                }
                                utf8Seq[k] = cb;
                            }

                            if (validCont &&
                                System.Text.Rune.DecodeFromUtf8(utf8Seq.Slice(0, seqLen), out var rune, out int consumed) == System.Buffers.OperationStatus.Done &&
                                consumed == seqLen)
                            {
                                int written = rune.EncodeToUtf16(utf16Buf);
                                sb.Append(utf16Buf.Slice(0, written));
                                if (System.Text.Rune.IsLetterOrDigit(rune) || rune.Value >= 0x80)
                                    decodedWordChar = true;
                                i += seqLen * 3;
                                changed = true;
                                continue;
                            }
                        }
                    }
                }
                sb.Append(current[i]);
                i++;
            }

            if (!changed)
                break;
            current = sb.ToString();
        }
        return current;
    }

    internal static string DecodeJsonUnicode(string input)
    {
        if (string.IsNullOrEmpty(input) || !input.Contains("\\u", StringComparison.Ordinal))
            return input;
        var sb = new System.Text.StringBuilder(input.Length);
        for (int i = 0; i < input.Length; i++)
        {
            if (input[i] == '\\' && i + 5 < input.Length && input[i + 1] == 'u' &&
                TryHexNibble(input[i + 2], out int h1) && TryHexNibble(input[i + 3], out int h2) &&
                TryHexNibble(input[i + 4], out int h3) && TryHexNibble(input[i + 5], out int h4))
            {
                int cp = (h1 << 12) | (h2 << 8) | (h3 << 4) | h4;
                sb.Append((char)cp);
                i += 5;
                continue;
            }
            sb.Append(input[i]);
        }
        return sb.ToString();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool TryHexNibble(char c, out int val)
    {
        if (c is >= '0' and <= '9') { val = c - '0'; return true; }
        if (c is >= 'a' and <= 'f') { val = c - 'a' + 10; return true; }
        if (c is >= 'A' and <= 'F') { val = c - 'A' + 10; return true; }
        val = 0;
        return false;
    }
}

internal enum GrayBand { No, Yes }

internal readonly record struct FunnelDecision(
    ActionDirective? Directive,
    ReasonCode Reason,
    double Probability,
    GrayBand Gray);

internal enum TextVerdictZone : byte { WhiteClean = 0, GrayDoubt = 1, BlackCertain = 2 }

internal readonly record struct TextScanAnalysis(
    TextVerdictZone Zone,
    int TotalHits,
    int SevereHits,
    int GrayHits,
    int MildHits,
    bool ObfuscationDetected,
    double RiskScore,
    ScriptTag DetectedScript = ScriptTag.Unknown,
    bool RequiresNonDictaBertFallback = false)
{
    public static TextScanAnalysis Clean => new(TextVerdictZone.WhiteClean, 0, 0, 0, 0, false, 0.02, ScriptTag.Unknown, false);
}
