namespace Magen.Inspect;

using System.Globalization;
using System.Text;

/// <summary>
/// LANGUAGE-INDEPENDENT TEXT ANALYSIS ✦ (assessment G3).
///
/// Problem: word-boundary matching (\bterm\b) is meaningless for CJK (no spaces),
/// unreliable across RTL marks and Hebrew niqqud/proclitics, and homoglyph/diacritic
/// attacks cross scripts.
/// Solution: detect dominant Unicode script(s) by sampling, then route to
/// per-script tokenizing analyzers (Latin, Hebrew, CJK); merge their evidence.
///
/// Adding a language = adding an IScriptTextAnalyzer registration — zero changes
/// to the funnel (open-closed ⟲ ChannelAnalysisResult pattern).
/// </summary>
internal enum ScriptTag : byte
{
    Unknown = 0,
    Latin = 1,
    Hebrew = 2,
    Arabic = 3,
    Cyrillic = 4,
    Greek = 5,
    Cjk = 6,
    Mixed = 7
}

internal interface IScriptTextAnalyzer
{
    ScriptTag Script { get; }

    /// <summary>Tokenizes text according to the script's linguistic rules.</summary>
    IReadOnlyList<string> Tokenize(string text);

    /// <summary>Likelihood ratio (>= 1.0). Returns 1.0 (neutral) when no flagged terms match.</summary>
    double ScoreText(string text);
}

internal static class ScriptDetector
{
    /// <summary>
    /// Dominant-script detection over up to 512 sampled chars.
    /// ≥30% secondary script ⇒ Mixed (all registered analyzers run, merged).
    /// Pure function over chars — allocation-free beyond the counter array.
    /// </summary>
    public static ScriptTag Detect(string? text)
    {
        if (string.IsNullOrEmpty(text)) return ScriptTag.Unknown;

        Span<int> counts = stackalloc int[8];
        var sampled = 0;
        var step = Math.Max(1, text.Length / 512);

        bool inHtmlTag = false;
        bool hasMarkup = text.IndexOf('<') >= 0 && text.IndexOf('>') >= 0;
        int scanStep = hasMarkup ? 1 : step;
        int maxScan = hasMarkup ? Math.Min(text.Length, 4096) : text.Length;
        for (var i = 0; i < maxScan; i += scanStep)
        {
            var c = text[i];
            if (hasMarkup)
            {
                if (c == '<') { inHtmlTag = true; continue; }
                if (c == '>') { inHtmlTag = false; continue; }
                if (inHtmlTag) continue;
            }
            sampled++;
            counts[(int)BlockOf(c)]++;
        }
        if (sampled == 0) return ScriptTag.Unknown;

        ScriptTag best = ScriptTag.Unknown;
        var bestCount = 0;
        var second = 0;
        for (var s = 1; s < counts.Length - 1; s++) // skip Unknown(0) and Mixed(7)
        {
            if (counts[s] > bestCount)
            { second = bestCount; bestCount = counts[s]; best = (ScriptTag)s; }
            else if (counts[s] > second) second = counts[s];
        }

        if (bestCount == 0) return ScriptTag.Unknown;
        // Secondary ≥30% of primary ⇒ genuinely mixed page ⟲ multilingual content rule.
        return second * 5 >= bestCount ? ScriptTag.Mixed : best;
    }

    /// <summary>
    /// [R14-P2-01] DictaBERT v2 natively supports Hebrew &amp; Latin tokenization; CJK/Arabic/Cyrillic
    /// scripts require routing through script-specific lexical analyzers &amp; fallback policy.
    /// </summary>
    public static bool IsDictaBertSupported(ScriptTag script) =>
        script is ScriptTag.Hebrew or ScriptTag.Latin or ScriptTag.Mixed or ScriptTag.Unknown;

    public static ScriptTag BlockOf(char c)
    {
        if ((c >= '\u0041' && c <= '\u024F') || (c >= '\u1E00' && c <= '\u1EFF')) return ScriptTag.Latin; // A–Z a–z + extensions + Vietnamese
        if (c >= '\u0590' && c <= '\u05FF') return ScriptTag.Hebrew; // incl. niqqud ⟲
        if (c >= '\u0600' && c <= '\u06FF') return ScriptTag.Arabic;
        if (c >= '\u0370' && c <= '\u03FF') return ScriptTag.Greek;
        if (c >= '\u0400' && c <= '\u04FF') return ScriptTag.Cyrillic;
        if (c >= '\u3400' && c <= '\u9FFF') return ScriptTag.Cjk; // CJK unified ext
        if (c >= '\u3040' && c <= '\u30FF') return ScriptTag.Cjk; // kana
        if (c >= '\uAC00' && c <= '\uD7AF') return ScriptTag.Cjk; // hangul
        return ScriptTag.Unknown;
    }
}

/// <summary>
/// Routes text to the analyzer(s) for the detected script(s) and merges evidence.
/// Missing analyzer ⇒ Neutral (LR=1.0) ⟲ multimodal doctrine — availability never
/// depends on dictionary coverage, and unknown scripts can never be silently trusted
/// (they simply contribute no *heuristic* evidence; policy layer still decides).
/// </summary>
internal sealed class TextAnalysisRouter
{
    private readonly Dictionary<ScriptTag, IScriptTextAnalyzer> _analyzers = new();

    public TextAnalysisRouter() { }

    public TextAnalysisRouter(IEnumerable<IScriptTextAnalyzer> analyzers)
    {
        foreach (var analyzer in analyzers)
            Register(analyzer);
    }

    public TextAnalysisRouter Register(IScriptTextAnalyzer analyzer)
    {
        _analyzers[analyzer.Script] = analyzer;
        return this;
    }

    public int RegisteredCount => _analyzers.Count;

    /// <summary>
    /// Converts a script-router likelihood ratio (LR &gt;= 1.0, where 1.0 is neutral / zero hits)
    /// into a calibrated probability in [0.0, 0.99] so callers comparing against probability
    /// thresholds (e.g., 0.40 / 0.50) never suffer a unit mismatch on clean non-DictaBERT text.
    /// </summary>
    public static double LikelihoodRatioToProbability(double lr)
    {
        if (double.IsNaN(lr) || lr <= 1.0)
            return 0.0;
        if (double.IsPositiveInfinity(lr))
            return 0.99;

        double odds = (lr - 1.0) * 0.70;
        return Math.Clamp(odds / (1.0 + odds), 0.0, 0.99);
    }

    /// <summary>Calibrated page-level risk probability in [0.0, 0.99] derived from <see cref="ScoreText"/>.</summary>
    public double ScoreTextProbability(string text) =>
        LikelihoodRatioToProbability(ScoreText(text));

    /// <summary>Merged page-level likelihood ratio (product, damped upstream).</summary>
    public double RouteAndScore(string text, out ScriptTag detectedScript, out bool requiresNonDictaBertFallback)
    {
        detectedScript = ScriptDetector.Detect(text);
        requiresNonDictaBertFallback = !ScriptDetector.IsDictaBertSupported(detectedScript);
        return ScoreText(text);
    }

    public double ScoreText(string text)
    {
        var tag = ScriptDetector.Detect(text);
        switch (tag)
        {
            case ScriptTag.Unknown:
                return 1.0; // nothing to say ⟲ neutral

            case ScriptTag.Mixed:
                // Run ALL registered analyzers on mixed pages ⟲ union strategy.
                double merged = 1.0;
                var any = false;
                foreach (var a in _analyzers.Values)
                {
                    merged *= a.ScoreText(text);
                    any = true;
                }
                return any ? merged : 1.0;

            default:
                return _analyzers.TryGetValue(tag, out var one) ? one.ScoreText(text) : 1.0;
        }
    }
}

/// <summary>
/// Latin script analyzer: strips invisible characters, folds diacritics (NFKD) and Turkish ı/İ,
/// tokenizes on word boundaries, and scores unique flagged Latin tokens into a
/// calibrated likelihood ratio (LR >= 1.0).
/// </summary>
internal sealed class LatinScriptAnalyzer : IScriptTextAnalyzer
{
    private const double PerHitLrBase = 2.5;
    private const double MaxLr = 100.0;

    private readonly HashSet<string> _terms = new(StringComparer.Ordinal);

    public ScriptTag Script => ScriptTag.Latin;

    public LatinScriptAnalyzer(IEnumerable<string>? flaggedTerms = null)
    {
        if (flaggedTerms is null) return;
        foreach (var raw in flaggedTerms)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var norm = NormalizeLatin(raw);
            if (norm.Length > 0 && ScriptDetector.Detect(norm) is ScriptTag.Latin or ScriptTag.Mixed)
                _terms.Add(norm);
        }
    }

    public IReadOnlyList<string> Tokenize(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return Array.Empty<string>();

        var cleaned = NormalizeLatin(TextScoringEngine.StripInvisible(text));
        var tokens = new List<string>();
        var start = -1;

        for (var i = 0; i < cleaned.Length; i++)
        {
            var isWordChar = char.IsLetterOrDigit(cleaned[i]);
            if (isWordChar)
            {
                if (start < 0) start = i;
            }
            else if (start >= 0)
            {
                tokens.Add(cleaned[start..i]);
                start = -1;
            }
        }
        if (start >= 0) tokens.Add(cleaned[start..]);

        return tokens;
    }

    public double ScoreText(string text)
    {
        if (_terms.Count == 0 || string.IsNullOrWhiteSpace(text)) return 1.0;

        var matched = new HashSet<string>(StringComparer.Ordinal);
        foreach (var token in Tokenize(text))
        {
            if (_terms.Contains(token))
                matched.Add(token);
        }

        return matched.Count == 0
            ? 1.0
            : Math.Min(MaxLr, Math.Pow(PerHitLrBase, matched.Count));
    }

    internal static string NormalizeLatin(string input)
    {
        var decomposed = input.Normalize(NormalizationForm.FormKD);
        var sb = new StringBuilder(decomposed.Length);
        foreach (var c in decomposed)
        {
            if (CharUnicodeInfo.GetUnicodeCategory(c) == UnicodeCategory.NonSpacingMark)
                continue;
            if (c == '\u0131' || c == '\u0130')
            {
                sb.Append('i');
                continue;
            }
            if (c == '\u00DF' || c == '\u1E9E')
            {
                sb.Append("ss");
                continue;
            }
            sb.Append(char.ToLowerInvariant(c));
        }
        return sb.ToString();
    }
}

/// <summary>
/// Hebrew script analyzer: strips invisible characters and niqqud/cantillation marks
/// (\u0591–\u05C7), normalizes final letters (sofit), strips common Hebrew proclitic
/// prefixes (ה, ו, ב, ל, כ, מ, ש, ד) for stem matching, and returns a calibrated LR (>= 1.0).
/// </summary>
internal sealed class HebrewScriptAnalyzer : IScriptTextAnalyzer
{
    private const double PerHitLrBase = 2.5;
    private const double MaxLr = 100.0;

    private static readonly char[] ProcliticPrefixes = { 'ה', 'ו', 'ב', 'ל', 'כ', 'מ', 'ש', 'ד' };

    private readonly HashSet<string> _terms = new(StringComparer.Ordinal);

    public ScriptTag Script => ScriptTag.Hebrew;

    public HebrewScriptAnalyzer(IEnumerable<string>? flaggedTerms = null)
    {
        if (flaggedTerms is null) return;
        foreach (var raw in flaggedTerms)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var norm = NormalizeHebrew(raw);
            if (norm.Length > 0 && ScriptDetector.Detect(norm) is ScriptTag.Hebrew or ScriptTag.Mixed)
                _terms.Add(norm);
        }
    }

    public IReadOnlyList<string> Tokenize(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return Array.Empty<string>();

        var stripped = StripNiqqud(TextScoringEngine.StripInvisible(text));
        var tokens = new List<string>();
        var start = -1;

        for (var i = 0; i < stripped.Length; i++)
        {
            var isHebLetter = stripped[i] is >= '\u05D0' and <= '\u05EA';
            if (isHebLetter)
            {
                if (start < 0) start = i;
            }
            else if (start >= 0)
            {
                AddNormalizedToken(tokens, stripped[start..i]);
                start = -1;
            }
        }
        if (start >= 0) AddNormalizedToken(tokens, stripped[start..]);

        return tokens;
    }

    public double ScoreText(string text)
    {
        if (_terms.Count == 0 || string.IsNullOrWhiteSpace(text)) return 1.0;

        var matched = new HashSet<string>(StringComparer.Ordinal);
        foreach (var token in Tokenize(text))
        {
            if (_terms.Contains(token))
                matched.Add(token);
        }

        return matched.Count == 0
            ? 1.0
            : Math.Min(MaxLr, Math.Pow(PerHitLrBase, matched.Count));
    }

    private static void AddNormalizedToken(List<string> tokens, string rawWord)
    {
        var norm = NormalizeSofit(rawWord);
        tokens.Add(norm);

        // Emit prefix-stripped stem candidate for common single-letter Hebrew/Aramaic proclitics.
        if (norm.Length >= 4 && Array.IndexOf(ProcliticPrefixes, norm[0]) >= 0)
            tokens.Add(norm[1..]);
    }

    internal static string StripNiqqud(string input)
    {
        var sb = new StringBuilder(input.Length);
        foreach (var c in input)
        {
            // Skip Hebrew cantillation marks and vowel points (\u0591–\u05C7).
            if (c is >= '\u0591' and <= '\u05C7') continue;
            sb.Append(c);
        }
        return sb.ToString();
    }

    internal static string NormalizeHebrew(string input) =>
        NormalizeSofit(StripNiqqud(TextScoringEngine.StripInvisible(input)).Trim());

    private static string NormalizeSofit(string word)
    {
        var sb = new StringBuilder(word.Length);
        foreach (var c in word)
        {
            sb.Append(c switch
            {
                'ך' => 'כ',
                'ם' => 'מ',
                'ן' => 'נ',
                'ף' => 'פ',
                'ץ' => 'צ',
                _ => c
            });
        }
        return sb.ToString();
    }
}

/// <summary>
/// CJK script analyzer: handles unspaced Chinese/Japanese/Korean runs using overlapping
/// character n-grams (1–4 chars) and direct Aho-Corasick substring matching without
/// ASCII whitespace word-boundary assumptions.
/// </summary>
internal sealed class CjkScriptAnalyzer : IScriptTextAnalyzer
{
    private const double PerHitLrBase = 2.5;
    private const double MaxLr = 100.0;
    private const int MaxNgramLen = 4;

    private readonly AhoCorasickMatcher _matcher = new();

    public ScriptTag Script => ScriptTag.Cjk;

    public CjkScriptAnalyzer(IEnumerable<string>? flaggedTerms = null)
    {
        if (flaggedTerms is not null)
        {
            foreach (var raw in flaggedTerms)
            {
                if (string.IsNullOrWhiteSpace(raw)) continue;
                var clean = TextScoringEngine.StripInvisible(raw).Trim();
                if (clean.Length > 0 && ScriptDetector.Detect(clean) is ScriptTag.Cjk or ScriptTag.Mixed)
                    _matcher.AddPattern(clean);
            }
        }
        _matcher.Build();
    }

    public IReadOnlyList<string> Tokenize(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return Array.Empty<string>();

        var clean = TextScoringEngine.StripInvisible(text);
        var tokens = new List<string>();
        var runStart = -1;

        for (var i = 0; i <= clean.Length; i++)
        {
            var isCjk = i < clean.Length && ScriptDetector.BlockOf(clean[i]) == ScriptTag.Cjk;
            if (isCjk)
            {
                if (runStart < 0) runStart = i;
            }
            else if (runStart >= 0)
            {
                EmitNgrams(tokens, clean.AsSpan(runStart, i - runStart));
                runStart = -1;
            }
        }

        return tokens;
    }

    public double ScoreText(string text)
    {
        if (_matcher.PatternCount == 0 || string.IsNullOrWhiteSpace(text)) return 1.0;

        var clean = TextScoringEngine.StripInvisible(text);
        var uniquePatterns = new HashSet<int>();
        var e = _matcher.Scan(clean);
        while (e.MoveNext())
            uniquePatterns.Add(e.Current.PatternIndex);

        return uniquePatterns.Count == 0
            ? 1.0
            : Math.Min(MaxLr, Math.Pow(PerHitLrBase, uniquePatterns.Count));
    }

    private static void EmitNgrams(List<string> tokens, ReadOnlySpan<char> run)
    {
        for (var i = 0; i < run.Length; i++)
        {
            var maxLen = Math.Min(MaxNgramLen, run.Length - i);
            for (var len = 1; len <= maxLen; len++)
                tokens.Add(run.Slice(i, len).ToString());
        }
    }
}
