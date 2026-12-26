namespace Magen.Inspect;

using System;
using System.Buffers;
using System.Collections.Generic;

/// <summary>
/// What:
///   Hardened Dual-Scoring Algorithmic Engine (Magen 3.3 — fortified against [R14-P1-03] SEO /
///   Torah-Medical keyword stuffing while supporting verified Multi-Word Context Allowlists for
///   Torah/Gemara/Niddah/Medical/Oncology and respecting ModeArabic/ModeUnspaced scripts).
/// How:
///   - Strips HTML comments (&lt;!-- ... --&gt;) and hidden elements (hidden, aria-hidden="true",
///     display:none, visibility:hidden, opacity:0 / 0.0 / .0, font-size:0, class="sr-only" /
///     "visually-hidden") BEFORE computing PositiveScore and Context Allowlist matches.
///   - Scans NEGATIVE terms across the full input (including HTML comments and hidden elements),
///     respecting ModeHebrew, ModeArabic, and ModeUnspaced (CJK/Thai/etc.) boundaries.
///   - Enforces a Hard Explicit Veto on Severity=3 matches UNLESS verified visible Multi-Word
///     Context Allowlist phrases (Torah/Gemara/Niddah/Medical/Oncology) establish a genuine
///     kosher/clinical context on visible text.
/// </summary>
internal sealed class DualScoringEngine
{
    internal enum Verdict : byte { Allow = 0, Block = 1, Gray = 2 }

    internal readonly record struct DualVerdict(
        Verdict Verdict, int Positive, int Negative, bool EarlyHalt, bool HardExplicitVeto = false)
    {
        public string HandoffContext => HardExplicitVeto
            ? $"P:0 N:{Negative} VETO:SEV3"
            : $"P:{Positive} N:{Negative}";

        /// <summary>Normalized kosher/safe context strength in [0.0, 1.0] for downstream StageSignalContext.</summary>
        public double PositiveContextScore => HardExplicitVeto ? 0.0 : Math.Min(1.0, Positive / 60.0);
    }

    public const int PositiveStep = 10;
    public const int NegativeStep = 15;
    public const int PositiveAllowThreshold = 30;
    public const int NegativeBlockThreshold = 45;

    private static readonly int StackAllocCharLimit = 1024;
    private static readonly byte SeverityExplicitVeto = 3;

    private static readonly string[] PositiveTerms =
    {
        // Torah & Jewish Heritage (EN + HE)
        "torah", "shabbat", "shabbos", "tefilah", "mitzvah", "chumash", "gemara",
        "halacha", "hashem", "parsha", "mishnah", "tanach", "kedusha", "tznius",
        "talmud", "yeshiva", "midrash", "rashi", "rambam", "kiddush", "davening",
        "תורה", "שבת", "תפילה", "מצווה", "גמרא", "הלכה", "אמונה", "חומש",
        "משנה", "תלמוד", "ישיבה", "מדרש", "פרשת", "שיעור", "בית המדרש", "קדושה",
        "נידה", "טהרה", "שולחן ערוך", "רמבם", "פוסקים",
        // Education, Science, Academia & Professional (EN + HE)
        "lesson", "classroom", "schoolwork", "study", "university", "curriculum",
        "textbook", "algorithm", "mathematics", "physics", "chemistry", "biology",
        "homework", "tutorial", "lecture", "research", "engineering", "documentation",
        "אוניברסיטה", "מכללה", "הרצאה", "מחקר", "מדע", "מתמטיקה", "פיזיקה",
        "אלגוריתם", "תכנות", "הנדסה", "חינוך", "לימודים", "בריאות", "רפואה",
        // Financial, Banking & Economics (HE + EN)
        "בנק", "משכנתא", "בורסה", "השקעות", "מדד", "ריבית", "פנסיה", "קופת גמל",
        "ביטוח", "שוק ההון", "דוח כספי", "כלכלה", "מט״ח", "מניות", "אג״ח", "חשבונאות",
        "bank", "banking", "mortgage", "investment", "stock", "earnings", "finance",
        "financial", "portfolio", "dividend", "accounting", "economics", "inflation", "tax",
        // Medical, Health & Clinical (HE + EN)
        "קופת חולים", "בדיקת דם", "מרפאה", "חיסון", "רופא", "בית חולים", "תרופה", "כירורגי",
        // News, Legal & Journalism (HE + EN)
        "משטרת ישראל", "בית המשפט", "כתב אישום", "פרקליטות", "פסק דין", "עיתונות",
        "journalism", "indictment", "court ruling", "supreme court", "prosecution", "verdict",
        "אונקולוגיה", "אונקולוגי", "אונקולוגית", "ממוגרפיה", "גינקולוגיה", "רפואת נשים",
        "clinic", "hospital", "doctor", "medical", "diagnosis", "pharmacy", "vaccine", "health",
        "oncology", "mammogram", "gynecology", "clinical", "chemotherapy", "pediatric",
        // Government, Civic & Legal (HE + EN)
        "ביטוח לאומי", "משרד החינוך", "רשות המסים", "עירייה", "חקיקה", "פסיקה", "רגולציה"
    };

    /// <summary>
    /// Built-in Multi-Word Context Allowlist covering Torah/Gemara/Niddah/Halacha and Medical/Oncology
    /// phrases that legitimately contain sensitive anatomical or halachic terminology.
    /// Scanned strictly on VISIBLE text (after stripping comments and hidden elements).
    /// </summary>
    private static readonly string[] BuiltInContextAllowlistPhrases =
    {
        // Torah / Gemara / Niddah / Halacha (HE + EN)
        "מסכת נידה", "הלכות נידה", "דיני נידה", "הלכות טהרת המשפחה", "טהרת המשפחה",
        "שולחן ערוך", "יורה דעה", "אבן העזר", "תלמוד בבלי", "תלמוד ירושלמי",
        "מסכת יבמות", "מסכת כתובות", "מסכת סוטה", "מסכת קידושין", "משנה תורה",
        "פרשת ויקרא", "פרשת תזריע", "פרשת מצורע", "פרשת אחרי מות", "שיעור גמרא",
        "hilchot niddah", "masechet niddah", "shulchan aruch", "taharat hamishpacha",
        "talmud bavli", "torah commentary", "laws of family purity", "yoreh deah", "even haezer",
        // Medical / Oncology / Clinical (HE + EN)
        "סרטן השד", "בדיקת ממוגרפיה", "מחלקה אונקולוגית", "טיפול אונקולוגי",
        "רפואת נשים", "גינקולוגיה ומיילדות", "בריאות האישה", "אונקולוגיה קלינית",
        "כירורגיית שד", "בדיקת שד", "הנקה לתינוק", "מרפאת שד",
        "breast cancer", "breast oncology", "oncology department", "mammogram screening",
        "breastfeeding guide", "gynecology clinic", "medical oncology", "clinical diagnosis",
        "anatomy textbook", "prostate cancer", "cervical screening", "obstetrics and gynecology"
    };

    private readonly AhoCorasickMatcher _negative;
    private readonly byte[] _negScriptMode;
    private readonly byte[] _negSeverity;
    private readonly AhoCorasickMatcher _positive;
    private readonly byte[] _posScriptMode;
    private readonly AhoCorasickMatcher _allowlist;
    private readonly byte[] _allowScriptMode;

    public DualScoringEngine(
        IEnumerable<string>? negativeTerms = null,
        IReadOnlyDictionary<string, int>? severityByTerm = null,
        IEnumerable<string>? allowlistTerms = null)
    {
        _negative = new AhoCorasickMatcher();
        var negModes = new List<byte>();
        var negSev = new List<byte>();
        if (negativeTerms is not null)
        {
            var deduped = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var raw in negativeTerms)
            {
                if (string.IsNullOrWhiteSpace(raw)) continue;
                var term = TextScoringEngine.NormalizeTerm(raw);
                if (term.Length > 0 && deduped.Add(term))
                {
                    _negative.AddPattern(term);
                    negModes.Add(TextScoringEngine.ClassifyPatternScriptMode(term));
                    int sev = 2;
                    if (severityByTerm is not null &&
                        (severityByTerm.TryGetValue(raw.Trim(), out int s1) ||
                         severityByTerm.TryGetValue(term, out s1)))
                    {
                        sev = Math.Clamp(s1, 1, 3);
                    }
                    negSev.Add((byte)sev);
                }
            }
        }
        _negative.Build();
        _negScriptMode = negModes.ToArray();
        _negSeverity = negSev.ToArray();

        _positive = new AhoCorasickMatcher();
        var posModes = new List<byte>();
        var posDedup = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pt in PositiveTerms)
        {
            var norm = TextScoringEngine.NormalizeTerm(pt);
            if (norm.Length > 0 && posDedup.Add(norm))
            {
                _positive.AddPattern(norm);
                posModes.Add(TextScoringEngine.ClassifyPatternScriptMode(norm));
            }
        }
        _positive.Build();
        _posScriptMode = posModes.ToArray();

        _allowlist = new AhoCorasickMatcher();
        var allowModes = new List<byte>();
        var allowDedup = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var phrase in BuiltInContextAllowlistPhrases)
        {
            var norm = TextScoringEngine.NormalizeTerm(phrase);
            if (norm.Length > 0 && allowDedup.Add(norm))
            {
                _allowlist.AddPattern(norm);
                allowModes.Add(TextScoringEngine.ClassifyPatternScriptMode(norm));
            }
        }
        if (allowlistTerms is not null)
        {
            foreach (var raw in allowlistTerms)
            {
                if (string.IsNullOrWhiteSpace(raw)) continue;
                var norm = TextScoringEngine.NormalizeTerm(raw);
                if (norm.Length > 0 && allowDedup.Add(norm))
                {
                    _allowlist.AddPattern(norm);
                    allowModes.Add(TextScoringEngine.ClassifyPatternScriptMode(norm));
                }
            }
        }
        _allowlist.Build();
        _allowScriptMode = allowModes.ToArray();
    }

    public DualVerdict Scan(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return new DualVerdict(Verdict.Gray, 0, 0, false);

        // [SCR-20261222-06 / HIGH-65]
        // What: Decode %XX / \uXXXX / BiDi RLO for negative scanning, deduplicate negative pattern hits,
        //       and never early-exit to Verdict.Allow before completing the full severity-3 veto scan.
        // How: Prepare decoded negative input (zero extra alloc on clean ASCII), track seen negative pattern
        //      IDs in a bitset across both normal & BiDi-reversed spans, and defer kosher Allow until EOF.
        // Why: Previously 3 severity-2 hits in a kosher context returned Allow early before later severity-3
        //      HardExplicitVeto terms were scanned, and %XX/\uXXXX/BiDi obfuscation evaded DualScoringEngine.
        string negInput = text;
        if (negInput.IndexOf('%') >= 0)
            negInput = TextScoringEngine.DecodeUrlPercent(negInput);
        if (negInput.Contains("\\u", StringComparison.OrdinalIgnoreCase))
            negInput = TextScoringEngine.DecodeJsonUnicode(negInput);

        int len = text.Length;
        int negLenRaw = negInput.Length;
        // LOW-40 (SCR-20261226-22): Reserve 2x+64 expansion budget for ligature / NFKC folding.
        int negCap = checked(negLenRaw * 2 + 64);
        char[]? rentedNeg = null;
        Span<char> normNegBuf = negCap <= StackAllocCharLimit
            ? stackalloc char[negCap]
            : (rentedNeg = ArrayPool<char>.Shared.Rent(negCap)).AsSpan(0, negCap);

        char[]? rentedVisible = null;
        char[]? rentedPos = null;
        char[]? rentedBidiRaw = null;
        char[]? rentedBidiNorm = null;
        ulong[]? rentedNegBits = null;

        try
        {
            // 1) Normalize full (decoded) text for NEGATIVE scan (includes hidden/commented text).
            int normNegLen = TextScoringEngine.NormalizeForScan(negInput.AsSpan(), normNegBuf, out _, out _, out _);
            var negSpan = normNegBuf.Slice(0, normNegLen);

            // 2) Prepare VISIBLE text (strictly stripping comments & hidden elements: [R14-P1-03] + [HIGH-66]).
            ReadOnlySpan<char> rawSpan = text.AsSpan();
            ReadOnlySpan<char> posScanSource = negSpan;
            bool hasVisibleText = true;

            if (rawSpan.IndexOf('<') >= 0)
            {
                Span<char> visBuf = len <= StackAllocCharLimit
                    ? stackalloc char[len]
                    : (rentedVisible = ArrayPool<char>.Shared.Rent(len)).AsSpan(0, len);

                int visLen = StripCommentsAndHiddenElements(rawSpan, visBuf);
                if (visLen == 0)
                {
                    hasVisibleText = false;
                    posScanSource = ReadOnlySpan<char>.Empty;
                }
                else
                {
                    int posCap = visLen + Math.Max(32, visLen >> 2);
                    Span<char> posNormBuf = posCap <= StackAllocCharLimit
                        ? stackalloc char[posCap]
                        : (rentedPos = ArrayPool<char>.Shared.Rent(posCap)).AsSpan(0, posCap);

                    int posNormLen = TextScoringEngine.NormalizeForScan(visBuf.Slice(0, visLen), posNormBuf, out _, out _, out _);
                    posScanSource = posNormBuf.Slice(0, posNormLen);
                }
            }

            // 3) Scan VISIBLE text for Multi-Word Context Allowlist & Positive anchors first
            //    so verified Torah/Gemara/Niddah/Medical/Oncology context can safely inform Veto handling.
            int allowlistHits = 0;
            int positive = 0;

            if (hasVisibleText && !posScanSource.IsEmpty)
            {
                allowlistHits = CountUniqueMatches(posScanSource, _allowlist, _allowScriptMode);
                positive = CountPositiveScore(posScanSource);
            }

            bool verifiedKosherContext = allowlistHits >= 2 || (allowlistHits >= 1 && positive >= PositiveStep);

            // 4) NEGATIVE SCAN across FULL text (including hidden/commented text), deduplicated & BiDi-aware.
            int negative = 0;
            int severeNonSuppressible = 0;
            bool hardExplicitVeto = false;

            if (_negative.PatternCount > 0)
            {
                int wordCount = (_negative.PatternCount + 63) >> 6;
                Span<ulong> seenNeg = wordCount <= 32
                    ? stackalloc ulong[wordCount]
                    : (rentedNegBits = ArrayPool<ulong>.Shared.Rent(wordCount)).AsSpan(0, wordCount);
                seenNeg.Clear();

                if (ScanNegativeSpan(negSpan, seenNeg, verifiedKosherContext, allowlistHits, positive,
                        ref negative, ref severeNonSuppressible, ref hardExplicitVeto, out var blockVerdict))
                {
                    return blockVerdict;
                }

                // CrossWave INSP-05: Decode HTML numeric entities (e.g. &#x202e; / &#8238;) before BiDi RLO/RLI/RLE/LRO scan.
                char[]? rentedEntityDecoded = null;
                ReadOnlySpan<char> negInputSpan = negInput.AsSpan();
                if (negInputSpan.IndexOf('&') >= 0)
                {
                    rentedEntityDecoded = ArrayPool<char>.Shared.Rent(negInputSpan.Length);
                    int entLen = TextScoringEngine.DecodeHtmlEntitiesInPlace(negInputSpan, rentedEntityDecoded.AsSpan(0, negInputSpan.Length));
                    negInputSpan = rentedEntityDecoded.AsSpan(0, entLen);
                }
                try
                {
                if (negInputSpan.IndexOfAny("\u202E\u2067\u202B\u202D".AsSpan()) >= 0)
                {
                    Span<char> bidiRawBuf = negLenRaw <= StackAllocCharLimit
                        ? stackalloc char[negLenRaw]
                        : (rentedBidiRaw = ArrayPool<char>.Shared.Rent(negLenRaw)).AsSpan(0, negLenRaw);
                    int bidiRawLen = TextScoringEngine.BuildBidiRloVisualOrder(negInputSpan, bidiRawBuf);
                    if (bidiRawLen > 0)
                    {
                        int bidiNormCap = bidiRawLen + Math.Max(32, bidiRawLen >> 2);
                        Span<char> bidiNormBuf = bidiNormCap <= StackAllocCharLimit
                            ? stackalloc char[bidiNormCap]
                            : (rentedBidiNorm = ArrayPool<char>.Shared.Rent(bidiNormCap)).AsSpan(0, bidiNormCap);
                        int bidiNormLen = TextScoringEngine.NormalizeForScan(bidiRawBuf.Slice(0, bidiRawLen), bidiNormBuf, out _, out _, out _);
                        if (bidiNormLen > 0 &&
                            ScanNegativeSpan(bidiNormBuf.Slice(0, bidiNormLen), seenNeg, verifiedKosherContext, allowlistHits, positive,
                                ref negative, ref severeNonSuppressible, ref hardExplicitVeto, out var bidiBlockVerdict))
                        {
                            return bidiBlockVerdict;
                        }
                    }
                }
                }
                finally
                {
                    if (rentedEntityDecoded is not null)
                        ArrayPool<char>.Shared.Return(rentedEntityDecoded);
                }
            }

            if (verifiedKosherContext && negative > 0)
                return new DualVerdict(Verdict.Allow, Math.Max(positive, PositiveAllowThreshold), Negative: 0, EarlyHalt: false, HardExplicitVeto: false);

            if (negative == 0 && positive >= PositiveAllowThreshold)
                return new DualVerdict(Verdict.Allow, positive, negative, EarlyHalt: true, HardExplicitVeto: false);

            return new DualVerdict(Verdict.Gray, positive, negative, EarlyHalt: false, HardExplicitVeto: hardExplicitVeto);
        }
        finally
        {
            if (rentedNeg is not null) ArrayPool<char>.Shared.Return(rentedNeg);
            if (rentedVisible is not null) ArrayPool<char>.Shared.Return(rentedVisible);
            if (rentedPos is not null) ArrayPool<char>.Shared.Return(rentedPos);
            if (rentedBidiRaw is not null) ArrayPool<char>.Shared.Return(rentedBidiRaw);
            if (rentedBidiNorm is not null) ArrayPool<char>.Shared.Return(rentedBidiNorm);
            if (rentedNegBits is not null) ArrayPool<ulong>.Shared.Return(rentedNegBits);
        }
    }

    private bool ScanNegativeSpan(
        ReadOnlySpan<char> span,
        Span<ulong> seenNeg,
        bool verifiedKosherContext,
        int allowlistHits,
        int positive,
        ref int negative,
        ref int severeNonSuppressible,
        ref bool hardExplicitVeto,
        out DualVerdict blockVerdict)
    {
        var e = _negative.Scan(span);
        while (e.MoveNext())
        {
            var m = e.Current;
            int patIdx = m.PatternIndex;
            int word = patIdx >> 6;
            ulong bit = 1UL << (patIdx & 63);
            if ((seenNeg[word] & bit) != 0)
                continue;

            byte mode = _negScriptMode[patIdx];
            if (mode != TextScoringEngine.ModeUnspaced)
            {
                if (!TextScoringEngine.IsEndBoundaryValid(span, m.StartIndex + m.Length, mode == TextScoringEngine.ModeHebrew, m.Length))
                    continue;

                if (!TextScoringEngine.IsStartBoundaryValid(span, m.StartIndex, m.Length, mode, out _))
                    continue;
            }

            seenNeg[word] |= bit;

            byte sev = _negSeverity[patIdx];
            if (sev >= SeverityExplicitVeto)
            {
                severeNonSuppressible++;
                // EarlyHaltGuard: Weak decoy or >=3 Sev3 hits cannot be suppressed by Torah/Medical stuffing;
                // genuine multi-anchor kosher/clinical texts (>=3 allowlist + PositiveAllowThreshold) may suppress up to 2 Sev3 hits.
                if (verifiedKosherContext &&
                    negative + NegativeStep < NegativeBlockThreshold &&
                    (severeNonSuppressible == 1 || (allowlistHits >= 3 && positive >= PositiveAllowThreshold)))
                {
                    negative += NegativeStep;
                    continue;
                }

                hardExplicitVeto = true;
                negative = Math.Max(negative + NegativeStep, NegativeBlockThreshold);
                blockVerdict = new DualVerdict(Verdict.Block, Positive: 0, negative, EarlyHalt: true, HardExplicitVeto: true);
                return true;
            }

            negative += NegativeStep;
            // HIGH-65: Never early-exit to Allow inside this loop when verifiedKosherContext is true,
            // because a Severity-3 HardExplicitVeto term may still appear later in the document!
            if (negative >= NegativeBlockThreshold && !verifiedKosherContext)
            {
                blockVerdict = new DualVerdict(Verdict.Block, Positive: 0, negative, EarlyHalt: true, HardExplicitVeto: false);
                return true;
            }
        }

        blockVerdict = default;
        return false;
    }

    private int CountPositiveScore(ReadOnlySpan<char> posScanSource)
    {
        int positive = 0;
        int posWords = (_positive.PatternCount + 63) >> 6;
        Span<ulong> seenPos = stackalloc ulong[Math.Max(1, posWords)];
        seenPos.Clear();

        var pe = _positive.Scan(posScanSource);
        while (pe.MoveNext())
        {
            var m = pe.Current;
            byte mode = _posScriptMode[m.PatternIndex];
            if (mode != TextScoringEngine.ModeUnspaced)
            {
                if (!TextScoringEngine.IsEndBoundaryValid(posScanSource, m.StartIndex + m.Length, mode == TextScoringEngine.ModeHebrew, m.Length))
                    continue;

                if (!TextScoringEngine.IsStartBoundaryValid(posScanSource, m.StartIndex, m.Length, mode, out _))
                    continue;
            }

            // Unique-term bitset guarantees at most 1 hit per distinct positive anchor (no 50x stuffing).
            int w = m.PatternIndex >> 6;
            ulong mask = 1UL << (m.PatternIndex & 63);
            if ((seenPos[w] & mask) == 0)
            {
                seenPos[w] |= mask;
                positive += PositiveStep;
            }
        }

        return positive;
    }

    private static int CountUniqueMatches(ReadOnlySpan<char> source, AhoCorasickMatcher matcher, byte[] modes)
    {
        if (matcher.PatternCount == 0 || source.IsEmpty)
            return 0;

        int words = (matcher.PatternCount + 63) >> 6;
        ulong[]? rented = null;
        Span<ulong> seen = words <= 32
            ? stackalloc ulong[Math.Max(1, words)]
            : (rented = ArrayPool<ulong>.Shared.Rent(words)).AsSpan(0, words);
        seen.Clear();

        try
        {
            int hits = 0;
            var e = matcher.Scan(source);
            while (e.MoveNext())
            {
                var m = e.Current;
                byte mode = modes[m.PatternIndex];
                if (mode != TextScoringEngine.ModeUnspaced)
                {
                    if (!TextScoringEngine.IsEndBoundaryValid(source, m.StartIndex + m.Length, mode == TextScoringEngine.ModeHebrew, m.Length))
                        continue;
                    if (!TextScoringEngine.IsStartBoundaryValid(source, m.StartIndex, m.Length, mode, out _))
                        continue;
                }

                int w = m.PatternIndex >> 6;
                ulong mask = 1UL << (m.PatternIndex & 63);
                if ((seen[w] & mask) == 0)
                {
                    seen[w] |= mask;
                    hits++;
                }
            }
            return hits;
        }
        finally
        {
            if (rented is not null) ArrayPool<ulong>.Shared.Return(rented);
        }
    }

    /// <summary>
    /// Removes HTML comments (&lt;!-- ... --&gt;), &lt;meta&gt;/&lt;script&gt;/&lt;style&gt;/&lt;noscript&gt; blocks,
    /// and elements styled as hidden (hidden, aria-hidden="true", display:none, visibility:hidden,
    /// opacity:0 / 0.0 / .0, font-size:0, class="sr-only" / "visually-hidden")
    /// so hidden Torah/Medical keyword stuffing cannot inflate PositiveScore or Allowlist context.
    /// </summary>
    internal static int StripCommentsAndHiddenElements(ReadOnlySpan<char> src, Span<char> dst)
    {
        int w = 0;
        int i = 0;
        int n = src.Length;

        while (i < n)
        {
            if (src[i] != '<')
            {
                if (w < dst.Length) dst[w++] = src[i];
                i++;
                continue;
            }

            // 1) HTML comment <!-- ... --> or <!-- ... --!> (HTML5 comment-end-bang state)
            if (i + 3 < n && src[i + 1] == '!' && src[i + 2] == '-' && src[i + 3] == '-')
            {
                i = FindHtmlCommentEnd(src, i);
                if (w < dst.Length) dst[w++] = ' ';
                continue;
            }

            int tagEnd = FindTagClose(src, i);
            if (tagEnd < 0)
                break;

            ReadOnlySpan<char> tagInner = src.Slice(i + 1, tagEnd - i - 1);
            if (tagInner.IsEmpty || tagInner[0] == '/' || tagInner[0] == '!' || tagInner[0] == '?')
            {
                if (w < dst.Length) dst[w++] = ' ';
                i = tagEnd + 1;
                continue;
            }

            int nameLen = 0;
            while (nameLen < tagInner.Length && (char.IsAsciiLetterOrDigit(tagInner[nameLen]) || tagInner[nameLen] == '-' || tagInner[nameLen] == ':'))
                nameLen++;
            ReadOnlySpan<char> tagName = tagInner.Slice(0, nameLen);
            ReadOnlySpan<char> attrs = tagInner.Slice(nameLen);

            // 2) Non-visible metadata/script/style blocks
            if (tagName.Equals("meta", StringComparison.OrdinalIgnoreCase) ||
                tagName.Equals("link", StringComparison.OrdinalIgnoreCase))
            {
                i = tagEnd + 1;
                continue;
            }

            if (tagName.Equals("script", StringComparison.OrdinalIgnoreCase) ||
                tagName.Equals("style", StringComparison.OrdinalIgnoreCase) ||
                tagName.Equals("noscript", StringComparison.OrdinalIgnoreCase) ||
                tagName.Equals("template", StringComparison.OrdinalIgnoreCase))
            {
                i = SkipToClosingTag(src, tagEnd + 1, tagName);
                if (w < dst.Length) dst[w++] = ' ';
                continue;
            }

            // 3) Hidden element detection (hidden, aria-hidden="true", display:none, visibility:hidden, opacity:0/0.0, font-size:0, sr-only)
            if (IsHiddenElementTag(attrs))
            {
                bool selfClosing = tagInner[^1] == '/';
                i = selfClosing ? tagEnd + 1 : SkipToClosingTag(src, tagEnd + 1, tagName);
                if (w < dst.Length) dst[w++] = ' ';
                continue;
            }

            if (w < dst.Length) dst[w++] = ' ';
            i = tagEnd + 1;
        }

        return w;
    }

    // [SCR-20261222-06 / HIGH-66]
    // What: Parse HTML tag attributes with proper quote boundaries, decode HTML entities in attribute values,
    //       and scope CSS hiding checks strictly to the decoded `style` attribute value.
    // How: Single-pass TryNextAttribute iterator prevents title="hidden" / title="display:none" false matches;
    //      HTML entities (display&#x3a;none, aria-hidden="&#x74;rue", class="&#x73;r-only") are decoded first.
    // Why: Prevents SEO keyword stuffing via entity-encoded hidden attributes while eliminating visible-text false strips.
    private static bool IsHiddenElementTag(ReadOnlySpan<char> attrs)
    {
        if (attrs.IsEmpty) return false;

        int pos = 0;
        while (TryNextAttribute(attrs, ref pos, out ReadOnlySpan<char> name, out ReadOnlySpan<char> value, out bool hasValue))
        {
            if (name.Equals("hidden", StringComparison.OrdinalIgnoreCase))
                return true;

            if (!hasValue || value.IsEmpty)
                continue;

            if (name.Equals("aria-hidden", StringComparison.OrdinalIgnoreCase))
            {
                if (DecodedEquals(value, "true"))
                    return true;
            }
            else if (name.Equals("class", StringComparison.OrdinalIgnoreCase))
            {
                if (HasHiddenClassInValue(value))
                    return true;
            }
            else if (name.Equals("style", StringComparison.OrdinalIgnoreCase))
            {
                if (HasHiddenCssInStyleValue(value))
                    return true;
            }
        }

        return false;
    }

    private static bool TryNextAttribute(
        ReadOnlySpan<char> attrs,
        ref int pos,
        out ReadOnlySpan<char> name,
        out ReadOnlySpan<char> value,
        out bool hasValue)
    {
        int n = attrs.Length;
        while (pos < n && (char.IsWhiteSpace(attrs[pos]) || attrs[pos] == '/'))
            pos++;

        if (pos >= n)
        {
            name = ReadOnlySpan<char>.Empty;
            value = ReadOnlySpan<char>.Empty;
            hasValue = false;
            return false;
        }

        int nameStart = pos;
        while (pos < n && !char.IsWhiteSpace(attrs[pos]) && attrs[pos] != '=' && attrs[pos] != '/' && attrs[pos] != '>')
            pos++;
        name = attrs.Slice(nameStart, pos - nameStart);

        while (pos < n && char.IsWhiteSpace(attrs[pos]))
            pos++;

        if (pos < n && attrs[pos] == '=')
        {
            pos++;
            while (pos < n && char.IsWhiteSpace(attrs[pos]))
                pos++;
            hasValue = true;
            if (pos < n && attrs[pos] is '"' or '\'')
            {
                char q = attrs[pos++];
                int valStart = pos;
                int rel = attrs.Slice(pos).IndexOf(q);
                if (rel < 0)
                {
                    value = attrs.Slice(valStart);
                    pos = n;
                }
                else
                {
                    value = attrs.Slice(valStart, rel);
                    pos = valStart + rel + 1;
                }
            }
            else
            {
                int valStart = pos;
                while (pos < n && !char.IsWhiteSpace(attrs[pos]) && attrs[pos] != '/' && attrs[pos] != '>')
                    pos++;
                value = attrs.Slice(valStart, pos - valStart);
            }
        }
        else
        {
            value = ReadOnlySpan<char>.Empty;
            hasValue = false;
        }

        return !name.IsEmpty;
    }

    private static bool DecodedEquals(ReadOnlySpan<char> raw, string expected)
    {
        if (raw.IndexOf('&') < 0)
            return raw.Trim().Equals(expected, StringComparison.OrdinalIgnoreCase);

        char[]? rented = null;
        Span<char> buf = raw.Length <= 256
            ? stackalloc char[raw.Length]
            : (rented = ArrayPool<char>.Shared.Rent(raw.Length)).AsSpan(0, raw.Length);
        try
        {
            int decodedLen = TextScoringEngine.DecodeHtmlEntitiesInPlace(raw, buf);
            return buf.Slice(0, decodedLen).Trim().Equals(expected, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (rented is not null) ArrayPool<char>.Shared.Return(rented);
        }
    }

    private static bool HasHiddenClassInValue(ReadOnlySpan<char> raw)
    {
        char[]? rented = null;
        try
        {
            ReadOnlySpan<char> val = raw;
            if (raw.IndexOf('&') >= 0)
            {
                rented = ArrayPool<char>.Shared.Rent(raw.Length);
                int decodedLen = TextScoringEngine.DecodeHtmlEntitiesInPlace(raw, rented.AsSpan(0, raw.Length));
                val = rented.AsSpan(0, decodedLen);
            }

            int k = 0;
            while (k < val.Length)
            {
                while (k < val.Length && char.IsWhiteSpace(val[k])) k++;
                int ts = k;
                while (k < val.Length && !char.IsWhiteSpace(val[k])) k++;
                ReadOnlySpan<char> tok = val.Slice(ts, k - ts);
                if (tok.Equals("sr-only", StringComparison.OrdinalIgnoreCase) ||
                    tok.Equals("visually-hidden", StringComparison.OrdinalIgnoreCase) ||
                    tok.Equals("screen-reader-text", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }
        finally
        {
            if (rented is not null) ArrayPool<char>.Shared.Return(rented);
        }
    }

    private static bool HasHiddenCssInStyleValue(ReadOnlySpan<char> raw)
    {
        char[]? rentedDec = null;
        char[]? rentedClean = null;
        try
        {
            ReadOnlySpan<char> decoded = raw;
            if (raw.IndexOf('&') >= 0)
            {
                rentedDec = ArrayPool<char>.Shared.Rent(raw.Length);
                int decLen = TextScoringEngine.DecodeHtmlEntitiesInPlace(raw, rentedDec.AsSpan(0, raw.Length));
                decoded = rentedDec.AsSpan(0, decLen);
            }

            ReadOnlySpan<char> css = decoded;
            string? normCss = null;
            if (decoded.IndexOf('\\') >= 0)
            {
                normCss = DomTreeSurgicalFilter.NormalizeCssForInspection(decoded, decodeHtmlEntities: false);
                css = normCss.AsSpan();
            }
            else if (decoded.Contains("/*", StringComparison.Ordinal))
            {
                rentedClean = ArrayPool<char>.Shared.Rent(decoded.Length);
                int cleanLen = StripCssComments(decoded, rentedClean.AsSpan(0, decoded.Length));
                css = rentedClean.AsSpan(0, cleanLen);
            }

            int idx = 0;
            while (idx < css.Length)
            {
                int semiRel = css.Slice(idx).IndexOf(';');
                ReadOnlySpan<char> decl = semiRel < 0 ? css.Slice(idx) : css.Slice(idx, semiRel);
                idx = semiRel < 0 ? css.Length : idx + semiRel + 1;

                int colon = decl.IndexOf(':');
                if (colon <= 0) continue;

                ReadOnlySpan<char> prop = decl.Slice(0, colon).Trim();
                ReadOnlySpan<char> val = decl.Slice(colon + 1).Trim();
                if (val.IsEmpty) continue;

                // Strip trailing !important if present
                int bang = val.IndexOf('!');
                if (bang >= 0)
                    val = val.Slice(0, bang).Trim();

                if (prop.Equals("display", StringComparison.OrdinalIgnoreCase))
                {
                    if (val.Equals("none", StringComparison.OrdinalIgnoreCase))
                        return true;
                }
                else if (prop.Equals("visibility", StringComparison.OrdinalIgnoreCase))
                {
                    if (val.Equals("hidden", StringComparison.OrdinalIgnoreCase))
                        return true;
                }
                else if (prop.Equals("opacity", StringComparison.OrdinalIgnoreCase) ||
                         prop.Equals("font-size", StringComparison.OrdinalIgnoreCase))
                {
                    if (IsCssZeroValue(val))
                        return true;
                }
            }

            return false;
        }
        finally
        {
            if (rentedDec is not null) ArrayPool<char>.Shared.Return(rentedDec);
            if (rentedClean is not null) ArrayPool<char>.Shared.Return(rentedClean);
        }
    }

    /// <summary>
    /// Recognizes CSS numeric zero values: 0, 0.0, 0.00, .0, .00, 0px, 0.0px, 0%
    /// while rejecting non-zero values like 0.5, 0.05, 0.9, 10px.
    /// </summary>
    private static bool IsCssZeroValue(ReadOnlySpan<char> s)
    {
        if (s.IsEmpty) return false;
        int i = 0;
        bool sawDigit = false;
        while (i < s.Length && s[i] == '0')
        {
            sawDigit = true;
            i++;
        }
        if (i < s.Length && s[i] == '.')
        {
            i++;
            bool sawFracDigit = false;
            while (i < s.Length && char.IsAsciiDigit(s[i]))
            {
                if (s[i] != '0') return false; // e.g., 0.5 or 0.05 -> non-zero!
                sawFracDigit = true;
                i++;
            }
            if (!sawDigit && !sawFracDigit) return false;
            sawDigit = true;
        }
        if (!sawDigit) return false;
        // Reject if immediately followed by a non-zero digit (e.g. 05)
        if (i < s.Length && char.IsAsciiDigit(s[i])) return false;
        return true;
    }

    private static int FindTagClose(ReadOnlySpan<char> src, int openIdx)
    {
        char quote = '\0';
        for (int i = openIdx + 1; i < src.Length; i++)
        {
            char c = src[i];
            if (quote != '\0')
            {
                if (c == quote) quote = '\0';
            }
            else if (c is '"' or '\'')
            {
                quote = c;
            }
            else if (c == '>')
            {
                return i;
            }
        }
        return -1;
    }

    private static int FindHtmlCommentEnd(ReadOnlySpan<char> src, int commentStart)
    {
        if (commentStart + 4 < src.Length && src[commentStart + 4] == '>')
            return commentStart + 5;
        if (commentStart + 5 < src.Length && src[commentStart + 4] == '-' && src[commentStart + 5] == '>')
            return commentStart + 6;
        int search = commentStart + 4;
        if (search >= src.Length) return src.Length;
        ReadOnlySpan<char> tail = src.Slice(search);
        int relStd = tail.IndexOf("-->", StringComparison.Ordinal);
        int relBang = tail.IndexOf("--!>", StringComparison.Ordinal);
        if (relStd < 0 && relBang < 0) return src.Length;
        if (relStd >= 0 && (relBang < 0 || relStd <= relBang))
            return search + relStd + 3;
        return search + relBang + 4;
    }

    private static int StripCssComments(ReadOnlySpan<char> src, Span<char> dst)
    {
        int w = 0;
        int i = 0;
        while (i < src.Length)
        {
            if (i + 1 < src.Length && src[i] == '/' && src[i + 1] == '*')
            {
                int endRel = src.Slice(i + 2).IndexOf("*/", StringComparison.Ordinal);
                i = endRel < 0 ? src.Length : i + 2 + endRel + 2;
                continue;
            }
            dst[w++] = src[i++];
        }
        return w;
    }

    private static int SkipToClosingTag(ReadOnlySpan<char> src, int startIdx, ReadOnlySpan<char> tagName)
    {
        int depth = 1;
        int i = startIdx;
        int n = src.Length;

        while (i < n)
        {
            int lt = src.Slice(i).IndexOf('<');
            if (lt < 0) return n;
            int pos = i + lt;

            // Skip HTML comments inside hidden blocks so <!-- </div> --> cannot terminate hiding early
            if (pos + 3 < n && src[pos + 1] == '!' && src[pos + 2] == '-' && src[pos + 3] == '-')
            {
                i = FindHtmlCommentEnd(src, pos);
                continue;
            }

            int gt = FindTagClose(src, pos);
            if (gt < 0) return n;

            if (pos + 2 < gt && src[pos + 1] == '/')
            {
                int ns = pos + 2;
                while (ns < gt && char.IsWhiteSpace(src[ns])) ns++;
                int ne = ns;
                while (ne < gt && (char.IsAsciiLetterOrDigit(src[ne]) || src[ne] == '-' || src[ne] == ':')) ne++;
                if (src.Slice(ns, ne - ns).Equals(tagName, StringComparison.OrdinalIgnoreCase))
                {
                    depth--;
                    if (depth <= 0)
                        return gt + 1;
                }
            }
            else if (pos + 1 < gt && src[pos + 1] != '!' && src[pos + 1] != '?' && src[gt - 1] != '/')
            {
                int ns = pos + 1;
                int ne = ns;
                while (ne < gt && (char.IsAsciiLetterOrDigit(src[ne]) || src[ne] == '-' || src[ne] == ':')) ne++;
                ReadOnlySpan<char> openName = src.Slice(ns, ne - ns);

                // [SCR-20261222-06 / HIGH-66] Skip raw-text <script>/<style> inside hidden containers so
                // string literals like <script>var x="</div>";</script> cannot terminate hiding early.
                if (!tagName.Equals("script", StringComparison.OrdinalIgnoreCase) &&
                    !tagName.Equals("style", StringComparison.OrdinalIgnoreCase) &&
                    (openName.Equals("script", StringComparison.OrdinalIgnoreCase) ||
                     openName.Equals("style", StringComparison.OrdinalIgnoreCase)))
                {
                    i = SkipRawTextElement(src, gt + 1, openName);
                    continue;
                }

                if (openName.Equals(tagName, StringComparison.OrdinalIgnoreCase))
                {
                    depth++;
                    if (depth > 64)
                        return n; // Fail-closed on excessive nesting inside hidden block
                }
            }

            i = gt + 1;
        }
        return n;
    }

    private static int SkipRawTextElement(ReadOnlySpan<char> src, int startIdx, ReadOnlySpan<char> rawTag)
    {
        int i = startIdx;
        int n = src.Length;
        while (i < n)
        {
            int rel = src.Slice(i).IndexOf("</", StringComparison.Ordinal);
            if (rel < 0) return n;
            int closePos = i + rel;
            int nameStart = closePos + 2;
            while (nameStart < n && char.IsWhiteSpace(src[nameStart])) nameStart++;
            if (nameStart + rawTag.Length <= n &&
                src.Slice(nameStart, rawTag.Length).Equals(rawTag, StringComparison.OrdinalIgnoreCase))
            {
                int after = nameStart + rawTag.Length;
                if (after >= n || char.IsWhiteSpace(src[after]) || src[after] == '>' || src[after] == '/')
                {
                    int gtRel = src.Slice(after).IndexOf('>');
                    return gtRel < 0 ? n : after + gtRel + 1;
                }
            }
            i = closePos + 2;
        }
        return n;
    }
}

internal static class PayloadDeconstructor
{
    internal enum ElementKind : byte { Unknown = 0, Text = 1, Image = 2, Video = 3 }

    public static ElementKind Classify(string contentType)
    {
        if (string.IsNullOrWhiteSpace(contentType)) return ElementKind.Unknown;
        var span = contentType.AsSpan().Trim();
        if (span.Contains("text/html", StringComparison.OrdinalIgnoreCase) ||
            span.Contains("text/plain", StringComparison.OrdinalIgnoreCase) ||
            span.Contains("application/json", StringComparison.OrdinalIgnoreCase))
            return ElementKind.Text;
        if (span.StartsWith("image/", StringComparison.OrdinalIgnoreCase))
            return ElementKind.Image;
        if (span.StartsWith("video/", StringComparison.OrdinalIgnoreCase))
            return ElementKind.Video;
        return ElementKind.Unknown;
    }
}
