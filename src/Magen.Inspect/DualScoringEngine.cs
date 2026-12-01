namespace Magen.Inspect;

using System;
using System.Buffers;
using System.Collections.Generic;

/// <summary>
/// What:
///   Hardened Dual-Scoring Algorithmic Engine (Magen 3.2 Unified — merged from 2.5.2-Algo
///   and fortified against QA Report 14 [R14-P1-03] SEO / Torah-Medical keyword stuffing).
/// How:
///   - Scans NEGATIVE terms across the full input (including HTML comments and hidden elements
///     so scripts that later reveal hidden adult content cannot evade detection).
///   - Strips HTML comments (&lt;!-- ... --&gt;) and hidden elements (display:none, visibility:hidden,
///     opacity:0, font-size:0, hidden attribute) BEFORE computing PositiveScore.
///   - Deduplicates every positive term via a zero-alloc stackalloc bitset (at most 1 hit per
///     unique positive anchor, preventing 50x repetition of "תורה" from inflating PositiveScore).
///   - Enforces a Hard Explicit Veto: any Severity=3 match immediately zeroes PositiveScore relief
///     and forces Verdict.Block (EarlyHalt: true).
/// Why:
///   Closes [R14-P1-03]: prevents adversarial pages from laundering explicit content by hiding
///   Torah/Medical keywords inside HTML comments or invisible CSS blocks.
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
        "clinic", "hospital", "doctor", "medical", "diagnosis", "pharmacy", "vaccine", "health",
        // Government, Civic & Legal (HE + EN)
        "ביטוח לאומי", "משרד החינוך", "רשות המסים", "עירייה", "חקיקה", "פסיקה", "רגולציה"
    };

    private readonly AhoCorasickMatcher _negative;
    private readonly bool[] _negIsHebrew;
    private readonly byte[] _negSeverity;
    private readonly AhoCorasickMatcher _positive;
    private readonly bool[] _posIsHebrew;

    public DualScoringEngine(
        IEnumerable<string>? negativeTerms = null,
        IReadOnlyDictionary<string, int>? severityByTerm = null)
    {
        _negative = new AhoCorasickMatcher();
        var negHeb = new List<bool>();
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
                    negHeb.Add(TextScoringEngine.IsHebrewLetter(term[0]));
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
        _negIsHebrew = negHeb.ToArray();
        _negSeverity = negSev.ToArray();

        _positive = new AhoCorasickMatcher();
        var posHeb = new List<bool>();
        var posDedup = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pt in PositiveTerms)
        {
            var norm = TextScoringEngine.NormalizeTerm(pt);
            if (norm.Length > 0 && posDedup.Add(norm))
            {
                _positive.AddPattern(norm);
                posHeb.Add(TextScoringEngine.IsHebrewLetter(norm[0]));
            }
        }
        _positive.Build();
        _posIsHebrew = posHeb.ToArray();
    }

    public DualVerdict Scan(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return new DualVerdict(Verdict.Gray, 0, 0, false);

        char[]? rentedNeg = null;
        int len = text.Length;
        Span<char> normNegBuf = len <= StackAllocCharLimit
            ? stackalloc char[len]
            : (rentedNeg = ArrayPool<char>.Shared.Rent(len)).AsSpan(0, len);

        char[]? rentedVisible = null;
        char[]? rentedPos = null;

        try
        {
            // 1) NEGATIVE SCAN FIRST across FULL text (including hidden/commented text).
            int normNegLen = TextScoringEngine.NormalizeForScan(text.AsSpan(), normNegBuf, out _, out _, out _);
            var negSpan = normNegBuf.Slice(0, normNegLen);

            int negative = 0;
            bool hardExplicitVeto = false;

            if (_negative.PatternCount > 0)
            {
                var e = _negative.Scan(negSpan);
                while (e.MoveNext())
                {
                    var m = e.Current;
                    if (!TextScoringEngine.IsEndBoundaryValid(negSpan, m.StartIndex + m.Length, _negIsHebrew[m.PatternIndex]))
                        continue;

                    if (!TextScoringEngine.IsStartBoundaryValid(negSpan, m.StartIndex, m.Length, _negIsHebrew[m.PatternIndex], out _))
                        continue;

                    byte sev = _negSeverity[m.PatternIndex];
                    if (sev >= SeverityExplicitVeto)
                    {
                        hardExplicitVeto = true;
                        negative = Math.Max(negative + NegativeStep, NegativeBlockThreshold);
                        return new DualVerdict(Verdict.Block, Positive: 0, negative, EarlyHalt: true, HardExplicitVeto: true);
                    }

                    negative += NegativeStep;
                    if (negative >= NegativeBlockThreshold)
                        return new DualVerdict(Verdict.Block, Positive: 0, negative, EarlyHalt: true, HardExplicitVeto: false);
                }
            }

            // 2) POSITIVE SCAN SECOND — strictly strip HTML comments & hidden elements first ([R14-P1-03]).
            ReadOnlySpan<char> rawSpan = text.AsSpan();
            ReadOnlySpan<char> posScanSource = negSpan;

            if (rawSpan.IndexOf('<') >= 0)
            {
                Span<char> visBuf = len <= StackAllocCharLimit
                    ? stackalloc char[len]
                    : (rentedVisible = ArrayPool<char>.Shared.Rent(len)).AsSpan(0, len);

                int visLen = StripCommentsAndHiddenElements(rawSpan, visBuf);
                if (visLen == 0)
                    return new DualVerdict(Verdict.Gray, Positive: 0, negative, EarlyHalt: false, HardExplicitVeto: hardExplicitVeto);

                Span<char> posNormBuf = visLen <= StackAllocCharLimit
                    ? stackalloc char[visLen]
                    : (rentedPos = ArrayPool<char>.Shared.Rent(visLen)).AsSpan(0, visLen);

                int posNormLen = TextScoringEngine.NormalizeForScan(visBuf.Slice(0, visLen), posNormBuf, out _, out _, out _);
                posScanSource = posNormBuf.Slice(0, posNormLen);
            }

            int positive = 0;
            int posWords = (_positive.PatternCount + 63) >> 6;
            Span<ulong> seenPos = stackalloc ulong[Math.Max(1, posWords)];
            seenPos.Clear();

            var pe = _positive.Scan(posScanSource);
            while (pe.MoveNext())
            {
                var m = pe.Current;
                if (!TextScoringEngine.IsEndBoundaryValid(posScanSource, m.StartIndex + m.Length, _posIsHebrew[m.PatternIndex]))
                    continue;

                if (!TextScoringEngine.IsStartBoundaryValid(posScanSource, m.StartIndex, m.Length, _posIsHebrew[m.PatternIndex], out _))
                    continue;

                // Unique-term bitset guarantees at most 1 hit per distinct positive anchor (no 50x stuffing).
                int w = m.PatternIndex >> 6;
                ulong mask = 1UL << (m.PatternIndex & 63);
                if ((seenPos[w] & mask) == 0)
                {
                    seenPos[w] |= mask;
                    positive += PositiveStep;
                    if (negative == 0 && positive >= PositiveAllowThreshold)
                        return new DualVerdict(Verdict.Allow, positive, negative, EarlyHalt: true, HardExplicitVeto: false);
                }
            }

            return new DualVerdict(Verdict.Gray, positive, negative, EarlyHalt: false, HardExplicitVeto: hardExplicitVeto);
        }
        finally
        {
            if (rentedNeg is not null) ArrayPool<char>.Shared.Return(rentedNeg);
            if (rentedVisible is not null) ArrayPool<char>.Shared.Return(rentedVisible);
            if (rentedPos is not null) ArrayPool<char>.Shared.Return(rentedPos);
        }
    }

    /// <summary>
    /// Removes HTML comments (&lt;!-- ... --&gt;), &lt;meta&gt;/&lt;script&gt;/&lt;style&gt;/&lt;noscript&gt; blocks,
    /// and elements styled as hidden (hidden attribute, display:none, visibility:hidden, opacity:0, font-size:0)
    /// so hidden Torah/Medical keyword stuffing cannot inflate PositiveScore.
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

            // 1) HTML comment <!-- ... -->
            if (i + 3 < n && src[i + 1] == '!' && src[i + 2] == '-' && src[i + 3] == '-')
            {
                int endRel = src.Slice(i + 4).IndexOf("-->", StringComparison.Ordinal);
                i = endRel < 0 ? n : i + 4 + endRel + 3;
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

            // 3) Hidden element detection (display:none, visibility:hidden, opacity:0, font-size:0, hidden)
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

    private static bool IsHiddenElementTag(ReadOnlySpan<char> attrs)
    {
        if (attrs.IsEmpty) return false;

        // Check standalone 'hidden' or 'aria-hidden="true"'
        if (ContainsStandaloneAttr(attrs, "hidden"))
            return true;

        // Check inline style hiding tricks (case-insensitive, whitespace-tolerant)
        if (ContainsCssDecl(attrs, "display", "none") ||
            ContainsCssDecl(attrs, "visibility", "hidden") ||
            ContainsCssDecl(attrs, "opacity", "0") ||
            ContainsCssDecl(attrs, "font-size", "0"))
        {
            return true;
        }

        return false;
    }

    private static bool ContainsStandaloneAttr(ReadOnlySpan<char> attrs, string attrName)
    {
        int idx = 0;
        while (idx < attrs.Length)
        {
            int rel = attrs.Slice(idx).IndexOf(attrName, StringComparison.OrdinalIgnoreCase);
            if (rel < 0) return false;
            int pos = idx + rel;
            bool leftOk = pos == 0 || char.IsWhiteSpace(attrs[pos - 1]);
            int after = pos + attrName.Length;
            bool rightOk = after >= attrs.Length || char.IsWhiteSpace(attrs[after]) || attrs[after] == '=' || attrs[after] == '/';
            if (leftOk && rightOk)
                return true;
            idx = pos + attrName.Length;
        }
        return false;
    }

    private static bool ContainsCssDecl(ReadOnlySpan<char> attrs, string prop, string val)
    {
        int idx = 0;
        while (idx < attrs.Length)
        {
            int rel = attrs.Slice(idx).IndexOf(prop, StringComparison.OrdinalIgnoreCase);
            if (rel < 0) return false;
            int pos = idx + rel + prop.Length;
            while (pos < attrs.Length && char.IsWhiteSpace(attrs[pos])) pos++;
            if (pos < attrs.Length && attrs[pos] == ':')
            {
                pos++;
                while (pos < attrs.Length && char.IsWhiteSpace(attrs[pos])) pos++;
                if (attrs.Slice(pos).StartsWith(val, StringComparison.OrdinalIgnoreCase))
                {
                    int after = pos + val.Length;
                    // For "0", ensure it is not "0.5" or "0.9"
                    if (val == "0" && after < attrs.Length && attrs[after] == '.')
                    {
                        idx = pos;
                        continue;
                    }
                    return true;
                }
            }
            idx = pos;
        }
        return false;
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

    private static int SkipToClosingTag(ReadOnlySpan<char> src, int startIdx, ReadOnlySpan<char> tagName)
    {
        int depth = 1;
        int i = startIdx;
        int limit = Math.Min(src.Length, startIdx + 65_536);

        while (i < limit)
        {
            int lt = src.Slice(i, limit - i).IndexOf('<');
            if (lt < 0) return limit;
            int pos = i + lt;
            int gt = FindTagClose(src, pos);
            if (gt < 0) return limit;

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
                if (src.Slice(ns, ne - ns).Equals(tagName, StringComparison.OrdinalIgnoreCase))
                {
                    depth++;
                    if (depth > 64)
                        return gt + 1;
                }
            }

            i = gt + 1;
        }
        return limit;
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
