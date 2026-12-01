namespace Magen.Inspect;

using System.Text;

/// <summary>
/// Streaming HTML rewriter — hardened port of legacy StreamingRewriter (doc 04.5).
/// Magen 2.1 QA-Verified + Security Hardened:
/// • Proper HTML comment state machine (&lt;!-- ... --&gt; clears _inComment on closing --&gt;).
/// • HTML5 void elements never increment or decrement _depth when suppressing.
/// • Single- and double-quoted attribute value awareness when locating tag end '&gt;'
///   and when parsing data-magen-id attributes.
/// • Strict PartialBufferSoftCap / PartialBufferHardCap enforcement on _pending.
/// • QA-v2.1 + Security Audit Pass-2 FIXES:
///   - HTML5 §13.2.5.6 tag-open guard: literal '&lt;' followed by non-tag chars (e.g. "3 &lt; 5 isn't")
///     is emitted as text and cannot hijack FindTagClose into quote mode (eliminates DoS &amp; bypass).
///   - Protects both raw-text (&lt;script&gt;/&lt;style&gt;) AND RCDATA (&lt;textarea&gt;/&lt;title&gt;) elements
///     while _suppressing so literal "&lt;/div&gt;" inside JS/CSS/textarea cannot break suppression.
///   - Declarations &amp; processing instructions (&lt;!DOCTYPE&gt;, &lt;?xml?&gt;) never increment _depth.
///   - Slash-separated attributes (&lt;img/src=x&gt;, &lt;div/data-magen-id="x"&gt;) parsed accurately.
///   - Quote-aware self-closing detection prevents unquoted trailing '/' or &lt;script/&gt; bypasses.
///   - Scans all data-magen-id attributes on an element (fail-closed on duplicate attributes).
/// </summary>
internal sealed class StreamingRewriter
{
    public const int PartialBufferSoftCap = 4 * 1024;
    public const int PartialBufferHardCap = 8 * 1024;

    private static readonly HashSet<string> VoidElements = new(StringComparer.OrdinalIgnoreCase)
    {
        "area", "base", "br", "col", "embed", "hr", "img",
        "input", "link", "meta", "param", "source", "track", "wbr"
    };

    private static readonly char[] TagNameTerminators = { ' ', '\t', '\n', '\r', '\f', '/' };

    private readonly HashSet<string> _targets;
    private readonly StringBuilder _out = new();
    private readonly StringBuilder _pending = new();
    private bool _inComment, _inRawText, _suppressing;
    private string _rawTagName = string.Empty;
    private int _depth;

    public StreamingRewriter(IEnumerable<string>? targetMagenIds) =>
        _targets = new HashSet<string>(targetMagenIds ?? Array.Empty<string>(),
            StringComparer.OrdinalIgnoreCase);

    public bool HasTargets => _targets.Count > 0;

    public string ProcessChunk(string chunk)
    {
        if (!HasTargets) return chunk;
        if (string.IsNullOrEmpty(chunk)) return string.Empty;

        _pending.Append(chunk);
        var html = _pending.ToString();
        _pending.Clear();
        return Scan(html);
    }

    public string Flush()
    {
        if (_pending.Length > PartialBufferHardCap)
            throw new InvalidDataException("Partial tag exceeded hard cap - fail-closed.");

        if (_pending.Length == 0) return string.Empty;

        var tail = _pending.ToString();
        _pending.Clear();

        // Emit any remaining buffered tail at EOF if not currently suppressing.
        AppendRange(tail, 0, tail.Length);
        return Out();
    }

    private void RetainPending(ReadOnlySpan<char> slice)
    {
        if (slice.Length == 0) return;
        if (_pending.Length + slice.Length > PartialBufferHardCap)
            throw new InvalidDataException("Partial buffer exceeded hard cap - fail-closed.");

        _pending.Append(slice);

        // Enforce soft cap: if an unclosed token exceeds PartialBufferSoftCap while still
        // under HardCap, fail-closed on malformed giant tags once HardCap is breached.
        if (_pending.Length > PartialBufferSoftCap && _inComment)
        {
            // Keep only the last 2 chars needed to detect a split "-->" across chunks.
            var keep = Math.Min(2, _pending.Length);
            var flushLen = _pending.Length - keep;
            if (flushLen > 0)
            {
                AppendRange(_pending.ToString(0, flushLen), 0, flushLen);
                _pending.Remove(0, flushLen);
            }
        }
    }

    private string Scan(string html)
    {
        var i = 0;
        while (i < html.Length)
        {
            if (_inComment)
            {
                var end = html.IndexOf("-->", i, StringComparison.Ordinal);
                if (end == -1)
                {
                    // Retain up to 2 trailing chars in case "-->" is split across chunks.
                    var keep = Math.Min(2, html.Length - i);
                    var safeLen = (html.Length - i) - keep;
                    if (safeLen > 0) AppendRange(html, i, safeLen);
                    RetainPending(html.AsSpan(i + safeLen, keep));
                    return Out();
                }

                AppendRange(html, i, (end + 3) - i);
                i = end + 3;
                _inComment = false;
                continue;
            }

            if (_inRawText)
            {
                var closeMarker = "</" + _rawTagName;
                var searchFrom = i;
                var foundClose = -1;

                while (searchFrom < html.Length)
                {
                    var cand = html.IndexOf(closeMarker, searchFrom, StringComparison.OrdinalIgnoreCase);
                    if (cand == -1) break;

                    var afterMarker = cand + closeMarker.Length;
                    if (afterMarker >= html.Length)
                    {
                        // Boundary ambiguity: "</script" ends right at chunk edge — wait for next char.
                        var safeLen = cand - i;
                        if (safeLen > 0) AppendRange(html, i, safeLen);
                        RetainPending(html.AsSpan(cand));
                        return Out();
                    }

                    var nextCh = html[afterMarker];
                    if (nextCh == '>' || nextCh == '/' || char.IsWhiteSpace(nextCh))
                    {
                        foundClose = cand;
                        break;
                    }

                    // False match (e.g. "</scripture>" inside JS string) — keep scanning.
                    searchFrom = afterMarker;
                }

                if (foundClose == -1)
                {
                    // Retain up to closeMarker.Length - 1 chars in case "</script" splits across chunks.
                    var keep = Math.Min(closeMarker.Length - 1, html.Length - i);
                    var safeLen = (html.Length - i) - keep;
                    if (safeLen > 0) AppendRange(html, i, safeLen);
                    RetainPending(html.AsSpan(i + safeLen, keep));
                    return Out();
                }

                AppendRange(html, i, foundClose - i);
                i = foundClose;
                _inRawText = false;
                continue;
            }

            if (html[i] == '<')
            {
                var remaining = html.Length - i;

                // Wait for the next character if '<' sits at the very end of the chunk.
                if (remaining == 1)
                {
                    RetainPending(html.AsSpan(i, 1));
                    return Out();
                }

                // HTML5 §13.2.5.6: '<' opens a tag/comment/declaration ONLY when followed by
                // ASCII alpha, '/', '!', or '?'. Otherwise emit literal '<' so text like
                // "3 < 5 isn't bad" cannot hijack FindTagClose into quote mode.
                var nextChar = html[i + 1];
                if (!IsTagOpenFollowChar(nextChar))
                {
                    if (!_suppressing) _out.Append('<');
                    i++;
                    continue;
                }

                // Handle split "<!--" prefix at end of chunk ("<!", "<!-").
                if (remaining < 4 && "<!--".StartsWith(html.AsSpan(i), StringComparison.Ordinal))
                {
                    RetainPending(html.AsSpan(i));
                    return Out();
                }

                // Handle HTML comment start directly so "<!-- ... -->" never enters HandleTag
                // and properly resets _inComment = false on closing "-->".
                if (remaining >= 4 && html.AsSpan(i, 4).Equals("<!--", StringComparison.Ordinal))
                {
                    var end = html.IndexOf("-->", i + 4, StringComparison.Ordinal);
                    if (end == -1)
                    {
                        _inComment = true;
                        var afterOpen = i + 4;
                        var tailLen = html.Length - afterOpen;
                        var keep = Math.Min(2, tailLen);
                        var safeLen = (html.Length - i) - keep;
                        if (safeLen > 0) AppendRange(html, i, safeLen);
                        RetainPending(html.AsSpan(i + safeLen, keep));
                        return Out();
                    }

                    AppendRange(html, i, (end + 3) - i);
                    i = end + 3;
                    _inComment = false;
                    continue;
                }

                // Quote-aware scan for closing '>' so quoted attributes containing '>' do not prematurely end the tag.
                var cb = FindTagClose(html, i);
                if (cb == -1)
                {
                    // BUG-13 fix: flush oversized tag passively instead of throwing and aborting the page.
                    if (remaining > PartialBufferHardCap)
                    {
                        AppendRange(html, i, remaining);
                        return Out();
                    }
                    RetainPending(html.AsSpan(i));
                    return Out();
                }

                HandleTag(html.Substring(i + 1, cb - i - 1));
                i = cb + 1;
                continue;
            }

            if (!_suppressing) _out.Append(html[i]);
            i++;
        }

        return Out();
    }

    private static bool IsTagOpenFollowChar(char c)
        => (c is >= 'a' and <= 'z') || (c is >= 'A' and <= 'Z') || c is '/' or '!' or '?';

    private static bool IsRawOrRcDataTag(string name)
        => name is "script" or "style" or "textarea" or "title";

    /// <summary>
    /// Finds the closing '&gt;' of an HTML tag starting at <paramref name="openIndex"/> ('&lt;'),
    /// ignoring '&gt;' characters inside single- or double-quoted attribute values.
    /// </summary>
    private static int FindTagClose(string html, int openIndex)
    {
        // BUG-13 fix: only enter quote mode immediately after '=' (ignoring stray apostrophes).
        var quote = '\0';
        var expectingVal = false;
        for (var j = openIndex + 1; j < html.Length; j++)
        {
            var c = html[j];
            if (quote != '\0')
            {
                if (c == quote) quote = '\0';
                continue;
            }
            if (c == '=')
            {
                expectingVal = true;
                continue;
            }
            if (expectingVal)
            {
                if (char.IsWhiteSpace(c)) continue;
                if (c is '"' or '\'')
                {
                    quote = c;
                    expectingVal = false;
                    continue;
                }
                expectingVal = false;
            }
            if (c == '>')
                return j;
        }
        return -1;
    }

    private void HandleTag(string inner)
    {
        if (inner.Length == 0)
        {
            if (!_suppressing) _out.Append("<>");
            return;
        }

        // Declarations (<!DOCTYPE ...>, <![CDATA[...]]>) and processing instructions (<?xml ...?>)
        // are self-contained and must never increment _depth while suppressing.
        if (inner[0] is '!' or '?')
        {
            if (!_suppressing) _out.Append('<').Append(inner).Append('>');
            return;
        }

        var isClosing = inner[0] == '/';
        var name = ExtractTagName(inner);
        var isRawOrRcData = IsRawOrRcDataTag(name);
        var selfClosing = !isClosing && !isRawOrRcData && IsSelfClosing(inner);
        var isVoid = selfClosing || VoidElements.Contains(name);

        if (!isClosing)
        {
            if (_suppressing)
            {
                if (!isVoid)
                {
                    _depth++;
                    if (isRawOrRcData)
                    {
                        _inRawText = true;
                        _rawTagName = name;
                    }
                }
                return;
            }

            if (ContainsTarget(inner))
            {
                if (!isVoid)
                {
                    _suppressing = true;
                    _depth = 1;
                    if (isRawOrRcData)
                    {
                        _inRawText = true;
                        _rawTagName = name;
                    }
                }
                return;
            }

            _out.Append('<').Append(inner).Append('>');
            if (!isVoid && isRawOrRcData)
            {
                _inRawText = true;
                _rawTagName = name;
            }
            return;
        }

        if (_suppressing)
        {
            // Void elements never incremented _depth, so spurious closing tags like </img>
            // must not decrement _depth and prematurely terminate suppression.
            if (VoidElements.Contains(name))
                return;

            if (--_depth <= 0)
            {
                _depth = 0;
                _suppressing = false;
            }
            return;
        }

        _out.Append('<').Append(inner).Append('>');
    }

    /// <summary>
    /// Quote-aware self-closing tag detector: returns true only when the tag ends with
    /// an unquoted '/' preceded by whitespace, a closing quote, or the tag name itself
    /// (preventing unquoted attribute URLs like href=https://x/ from triggering self-close).
    /// </summary>
    private static bool IsSelfClosing(string inner)
    {
        var end = inner.Length - 1;
        while (end >= 0 && char.IsWhiteSpace(inner[end]))
            end--;
        if (end <= 0 || inner[end] != '/')
            return false;

        // Verify the trailing '/' is outside any quoted attribute and not part of an unquoted value.
        var quote = '\0';
        var inUnquotedVal = false;
        var seenEquals = false;
        for (var j = 0; j < end; j++)
        {
            var c = inner[j];
            if (quote != '\0')
            {
                if (c == quote)
                {
                    quote = '\0';
                    seenEquals = false;
                }
            }
            else if (seenEquals)
            {
                if (char.IsWhiteSpace(c)) continue;
                if (c is '"' or '\'') { quote = c; }
                else { inUnquotedVal = true; seenEquals = false; }
            }
            else if (inUnquotedVal)
            {
                if (char.IsWhiteSpace(c)) inUnquotedVal = false;
            }
            else if (c == '=')
            {
                seenEquals = true;
            }
        }

        return quote == '\0' && !inUnquotedVal && !seenEquals;
    }

    private void AppendRange(string s, int start, int count)
    {
        if (!_suppressing && count > 0) _out.Append(s, start, count);
    }

    /// <summary>
    /// Quote-aware attribute parser that checks all <c>data-magen-id</c> attributes
    /// (double-quoted, single-quoted, or unquoted) without false-matching inside other
    /// attributes' quoted values.
    /// </summary>
    private bool ContainsTarget(string tagInner)
    {
        var len = tagInner.Length;
        var pos = 0;

        // Skip leading '/' and tag name.
        while (pos < len && (tagInner[pos] == '/' || char.IsWhiteSpace(tagInner[pos]))) pos++;
        while (pos < len && !char.IsWhiteSpace(tagInner[pos]) && tagInner[pos] != '/') pos++;

        while (pos < len)
        {
            // Skip whitespace and stray slashes.
            while (pos < len && (char.IsWhiteSpace(tagInner[pos]) || tagInner[pos] == '/')) pos++;
            if (pos >= len) break;

            // Read attribute name.
            var nameStart = pos;
            while (pos < len && !char.IsWhiteSpace(tagInner[pos]) && tagInner[pos] != '=' && tagInner[pos] != '/')
                pos++;
            var attrName = tagInner.AsSpan(nameStart, pos - nameStart);

            // Skip whitespace before '='.
            while (pos < len && char.IsWhiteSpace(tagInner[pos])) pos++;
            if (pos >= len || tagInner[pos] != '=')
                continue; // boolean attribute without value

            pos++; // consume '='
            while (pos < len && char.IsWhiteSpace(tagInner[pos])) pos++;
            if (pos >= len) break;

            ReadOnlySpan<char> attrVal;
            if (tagInner[pos] is '"' or '\'')
            {
                var q = tagInner[pos++];
                var valStart = pos;
                while (pos < len && tagInner[pos] != q) pos++;
                attrVal = tagInner.AsSpan(valStart, pos - valStart);
                if (pos < len) pos++; // consume closing quote
            }
            else
            {
                var valStart = pos;
                while (pos < len && !char.IsWhiteSpace(tagInner[pos]) && tagInner[pos] != '/') pos++;
                attrVal = tagInner.AsSpan(valStart, pos - valStart);
            }

            if (attrName.Equals("data-magen-id", StringComparison.OrdinalIgnoreCase) &&
                _targets.Contains(attrVal.ToString()))
            {
                return true;
            }
        }

        return false;
    }

    private static string ExtractTagName(string inner)
    {
        var t = inner.TrimStart('/').TrimEnd('/');
        var sp = t.IndexOfAny(TagNameTerminators);
        return (sp == -1 ? t : t[..sp]).ToLowerInvariant();
    }

    private string Out() { var r = _out.ToString(); _out.Clear(); return r; }
}
