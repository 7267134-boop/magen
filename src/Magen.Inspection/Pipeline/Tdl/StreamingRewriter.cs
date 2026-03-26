namespace Magen.Inspection.Pipeline.Tdl;

using System;
using Magen.Shared.Inspection;
using Magen.Shared.Inspection.Models;
using System.Collections.Generic;
using System.Text;
using Microsoft.Extensions.Logging;

/// <summary>
/// A streaming lexical HTML rewriter that surgically removes targeted DOM elements
/// based on data-magen-id attributes.
///
/// Key invariants:
///   - Self-closing tags (<img ... />) are handled correctly (no depth tracking)
///   - HTML comments (<!-- -->) are skipped to prevent false depth counting
///   - Script/style block contents are passed through without tag-scanning
///   - Only elements with an exact data-magen-id match are suppressed
/// 
/// Purpose: Facilitates the "Surgical Modification" capability by deleting malicious
/// DOM elements (like phishing forms or tracking pixels) directly from the HTTP 
/// response stream before it reaches the browser, without breaking the page layout.
/// 
/// Dependencies:
///   - None (Zero-dependency custom lexical scanner).
/// 
/// Side Effects:
///   - Buffers partial tags up to 4KB in memory across chunk boundaries.
/// </summary>
public sealed class StreamingRewriter
{
    private readonly ILogger<StreamingRewriter> _logger;
    private readonly HashSet<string> _targetIds;
    
    // State machine
    private bool _inTargetElement;
    private int _targetElementDepth;
    private bool _inComment;
    private bool _inRawTextElement; // <script> or <style> block
    private string _rawTextElementName = string.Empty;
    private string _partialTagBuffer = string.Empty;

    public StreamingRewriter(ILogger<StreamingRewriter> logger, IEnumerable<string> targetMagenIds)
    {
        _logger = logger;
        _targetIds = new HashSet<string>(targetMagenIds, StringComparer.OrdinalIgnoreCase);
        _inTargetElement = false;
        _targetElementDepth = 0;
        _inComment = false;
        _inRawTextElement = false;
    }

    /// <summary>
    /// Processes a chunk of HTML, removing targeted elements.
    /// Designed to work with chunked/streaming responses.
    /// 
    /// Inputs:
    ///   - htmlSegment: A partial or complete HTML string chunk.
    /// Returns: The rewritten HTML chunk with targeted elements omitted.
    /// Errors/Exceptions: Returns the original chunk if no targets exist, failing open safely.
    /// </summary>
    public string ProcessChunk(string htmlSegment)
    {
        if (_targetIds.Count == 0 || (string.IsNullOrEmpty(htmlSegment) && string.IsNullOrEmpty(_partialTagBuffer)))
            return htmlSegment;

        if (!string.IsNullOrEmpty(_partialTagBuffer))
        {
            htmlSegment = _partialTagBuffer + htmlSegment;
            _partialTagBuffer = string.Empty;
        }

        var output = new StringBuilder(htmlSegment.Length);
        int i = 0;

        while (i < htmlSegment.Length)
        {
            // ג”€ג”€ Handle HTML comment state ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
            if (_inComment)
            {
                int commentEnd = htmlSegment.IndexOf("-->", i, StringComparison.Ordinal);
                if (commentEnd == -1)
                {
                    // Comment continues into next chunk, but "-->" might be split. Buffer last 2 chars.
                    int safeLen = Math.Max(0, htmlSegment.Length - i - 2);
                    if (!_inTargetElement && safeLen > 0)
                        output.Append(htmlSegment, i, safeLen);
                    
                    if (htmlSegment.Length - i > safeLen)
                    {
                        _partialTagBuffer = htmlSegment.Substring(i + safeLen);
                        if (_partialTagBuffer.Length > 4096)
                        {
                            if (!_inTargetElement) output.Append(_partialTagBuffer);
                            _partialTagBuffer = string.Empty;
                        }
                    }
                    break;
                }
                if (!_inTargetElement)
                    output.Append(htmlSegment, i, commentEnd + 3 - i);
                i = commentEnd + 3;
                _inComment = false;
                continue;
            }

            // ג”€ג”€ Handle raw text element state (script/style) ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
            if (_inRawTextElement)
            {
                string closeTag = "</" + _rawTextElementName;
                int rawEnd = htmlSegment.IndexOf(closeTag, i, StringComparison.OrdinalIgnoreCase);
                if (rawEnd == -1)
                {
                    // Raw block continues, but the closing tag might be split across chunks.
                    int safeLen = Math.Max(0, htmlSegment.Length - i - (closeTag.Length - 1));
                    if (!_inTargetElement && safeLen > 0)
                        output.Append(htmlSegment, i, safeLen);
                    
                    if (htmlSegment.Length - i > safeLen)
                    {
                        _partialTagBuffer = htmlSegment.Substring(i + safeLen);
                        if (_partialTagBuffer.Length > 4096)
                        {
                            if (!_inTargetElement) output.Append(_partialTagBuffer);
                            _partialTagBuffer = string.Empty;
                        }
                    }
                    break;
                }
                int closeBracket = htmlSegment.IndexOf('>', rawEnd);
                if (closeBracket == -1)
                {
                    if (!_inTargetElement && rawEnd > i)
                        output.Append(htmlSegment, i, rawEnd - i);
                    _partialTagBuffer = htmlSegment.Substring(rawEnd);
                    if (_partialTagBuffer.Length > 4096)
                    {
                        if (!_inTargetElement) output.Append(_partialTagBuffer);
                        _partialTagBuffer = string.Empty;
                    }
                    break;
                }
                if (!_inTargetElement)
                    output.Append(htmlSegment, i, closeBracket + 1 - i);
                i = closeBracket + 1;
                _inRawTextElement = false;
                _rawTextElementName = string.Empty;

                // If we're consuming a target element, this closing raw tag reduces depth
                if (_inTargetElement)
                {
                    _targetElementDepth--;
                    if (_targetElementDepth <= 0)
                    {
                        _inTargetElement = false;
                        _targetElementDepth = 0;
                    }
                }
                continue;
            }

            // ג”€ג”€ Normal state: look for tags ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
            if (htmlSegment[i] == '<')
            {
                // Check for HTML comment start
                if (MatchesAtOffset(htmlSegment, i, "<!--"))
                {
                    int commentEnd = htmlSegment.IndexOf("-->", i + 4, StringComparison.Ordinal);
                    if (commentEnd == -1)
                    {
                        _inComment = true;
                        if (!_inTargetElement)
                            output.Append(htmlSegment, i, htmlSegment.Length - i);
                        break;
                    }
                    if (!_inTargetElement)
                        output.Append(htmlSegment, i, commentEnd + 3 - i);
                    i = commentEnd + 3;
                    continue;
                }

                // Find the closing '>'
                int closeBracket = htmlSegment.IndexOf('>', i + 1);
                if (closeBracket == -1)
                {
                    // Incomplete tag at end of chunk ג€” buffer the tag snippet for the next chunk
                    _partialTagBuffer = htmlSegment.Substring(i);
                    if (_partialTagBuffer.Length > 4096)
                    {
                        if (!_inTargetElement) output.Append(_partialTagBuffer);
                        _partialTagBuffer = string.Empty;
                    }
                    break;
                }

                string tagContents = htmlSegment.Substring(i + 1, closeBracket - i - 1);
                bool isSelfClosing = tagContents.TrimEnd().EndsWith("/");
                bool isClosingTag = tagContents.StartsWith("/");

                if (isClosingTag)
                {
                    // Closing tag ג€” decrement depth if in target element
                    if (_inTargetElement)
                    {
                        _targetElementDepth--;
                        if (_targetElementDepth <= 0)
                        {
                            _inTargetElement = false;
                            _targetElementDepth = 0;
                            // Skip the closing tag itself (part of the removed element)
                            i = closeBracket + 1;
                            continue;
                        }
                    }
                    else
                    {
                        output.Append(htmlSegment, i, closeBracket + 1 - i);
                    }
                }
                else
                {
                    // Opening tag (or self-closing)
                    bool isTarget = ContainsMagenTargetId(tagContents);

                    if (isTarget)
                    {
                        _logger.LogTrace("[Rewriter] Found target element, suppressing: <{Tag}>", 
                            tagContents.Length > 40 ? tagContents[..40] + "..." : tagContents);

                        if (isSelfClosing)
                        {
                            // Self-closing tag: just skip it entirely, no depth tracking needed
                            i = closeBracket + 1;
                            continue;
                        }

                        _inTargetElement = true;
                        _targetElementDepth = 1;
                        i = closeBracket + 1;
                        continue;
                    }

                    if (_inTargetElement)
                    {
                        // Nested open tag inside a target element ג€” increment depth
                        if (!isSelfClosing)
                        {
                            _targetElementDepth++;
                        }
                        // Skip this tag (it's inside the target element being removed)
                    }
                    else
                    {
                        output.Append(htmlSegment, i, closeBracket + 1 - i);

                        // Check if we're entering a raw text element (script/style)
                        string tagName = ExtractTagName(tagContents);
                        if (!isSelfClosing && (tagName.Equals("script", StringComparison.OrdinalIgnoreCase) ||
                                                tagName.Equals("style", StringComparison.OrdinalIgnoreCase)))
                        {
                            _inRawTextElement = true;
                            _rawTextElementName = tagName;
                        }
                    }
                }

                i = closeBracket + 1;
                continue;
            }

            // ג”€ג”€ Non-tag character ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
            if (!_inTargetElement)
            {
                output.Append(htmlSegment[i]);
            }
            i++;
        }

        return output.ToString();
    }

    /// <summary>
    /// Checks if the tag attributes contain a data-magen-id matching one of our targets.
    /// </summary>
    private bool ContainsMagenTargetId(string tagContents)
    {
        const string marker = "data-magen-id=\"";
        int idx = tagContents.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        if (idx == -1) return false;

        int valueStart = idx + marker.Length;
        int valueEnd = tagContents.IndexOf('"', valueStart);
        if (valueEnd == -1) return false;

        string idValue = tagContents.Substring(valueStart, valueEnd - valueStart);
        return _targetIds.Contains(idValue);
    }

    /// <summary>
    /// Extracts the tag name from tag contents (e.g., "div class='x'" ג†’ "div").
    /// </summary>
    private static string ExtractTagName(string tagContents)
    {
        int spaceIdx = tagContents.IndexOfAny(new[] { ' ', '\t', '\n', '\r' });
        if (spaceIdx == -1) return tagContents.TrimEnd('/');
        return tagContents[..spaceIdx].TrimEnd('/');
    }

    private static bool MatchesAtOffset(string text, int offset, string pattern)
    {
        if (offset + pattern.Length > text.Length) return false;
        return text.AsSpan(offset, pattern.Length).SequenceEqual(pattern.AsSpan());
    }
}

