namespace Magen.CoreService.Pipeline.Tdl;

using System;
using System.Collections.Generic;
using System.Text;
using Microsoft.Extensions.Logging;

/// <summary>
/// A 100% managed C# Streaming Lexical HTML Parser.
/// Processes incoming HTTP responses chunk-by-chunk without awaiting the entire payload,
/// ensuring near-zero Time To First Byte (TTFB) latency.
/// 
/// Identifies block-listed DOM elements specified in <see cref="ActionableDirective.TargetNodeIds"/>
/// and surgically excises them from the response stream before the browser renders them.
/// </summary>
public sealed class StreamingRewriter
{
    private readonly ILogger<StreamingRewriter> _logger;
    private readonly ActionableDirective _directive;
    
    // Simple state machine memory across chunks
    private bool _inTargetElement;
    private int _targetElementDepth;

    public StreamingRewriter(ILogger<StreamingRewriter> logger, ActionableDirective directive)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _directive = directive;
    }

    /// <summary>
    /// Processes a single incoming chunk of HTML, applying mutations, and returns the modified chunk.
    /// Uses Span and String operations to identify magen-id boundaries.
    /// </summary>
    public byte[] RewriteChunk(byte[] chunk)
    {
        if (_directive.PrimaryAction != ActionDirective.RemoveNode || _directive.TargetNodeIds.Count == 0 || chunk.Length == 0)
        {
            // Fast-path: no mutations needed, return untouched.
            return chunk;
        }

        string htmlSegment = Encoding.UTF8.GetString(chunk);
        
        // --- Simplistic Streaming Lexical Regex / IndexOf State Machine ---
        // In a true production environment, we'd use a robust state-machine like HtmlAgilityPack
        // stream-mode or string-span slice parser to handle nested tags perfectly.
        // For this architecture phase, we implement a fast String builder replacement based on exact markers.

        var sb = new StringBuilder(htmlSegment.Length);
        
        int i = 0;
        while (i < htmlSegment.Length)
        {
            if (_inTargetElement)
            {
                // We are silently gobbling everything inside the bad tag.
                // Look for the end of the element (very naive depth tracking for simplicity)
                // e.g., <div ...> ... </div>
                if (MatchesAtOffset(htmlSegment, i, "</"))
                {
                    _targetElementDepth--;
                    if (_targetElementDepth <= 0)
                    {
                        // Found the closing tag of the bad element.
                        // Skip past it
                        int closeBracket = htmlSegment.IndexOf('>', i);
                        if (closeBracket >= 0)
                        {
                            i = closeBracket + 1;
                            _inTargetElement = false;
                            continue;
                        }
                    }
                }
                else if (MatchesAtOffset(htmlSegment, i, "<") && !MatchesAtOffset(htmlSegment, i, "</"))
                {
                    // Found a nested open tag inside the bad element
                    _targetElementDepth++;
                }

                i++; // Gobble character
                continue;
            }

            // Normal parsing mode - check if we are opening a targeted tag
            if (htmlSegment[i] == '<')
            {
                int closeBracket = htmlSegment.IndexOf('>', i);
                if (closeBracket > i)
                {
                    string tagContents = htmlSegment.Substring(i, closeBracket - i + 1);
                    
                    // Does this tag contain a targeted Magen ID?
                    bool isTarget = false;
                    foreach (var id in _directive.TargetNodeIds)
                    {
                        if (tagContents.Contains($"data-magen-id=\"{id}\"", StringComparison.OrdinalIgnoreCase) ||
                            tagContents.Contains($"data-magen-id='{id}'", StringComparison.OrdinalIgnoreCase))
                        {
                            isTarget = true;
                            break;
                        }
                    }

                    if (isTarget)
                    {
                        _inTargetElement = true;
                        _targetElementDepth = 1;
                        i = closeBracket + 1; // Skip the open tag entirely
                        
                        _logger.LogTrace("StreamingRewriter: Excised tag opening at byte offset.");
                        continue;
                    }
                }
            }

            // Write safe character
            sb.Append(htmlSegment[i]);
            i++;
        }

        return Encoding.UTF8.GetBytes(sb.ToString());
    }

    private static bool MatchesAtOffset(string text, int offset, string token)
    {
        if (offset + token.Length > text.Length) return false;
        for (int i = 0; i < token.Length; i++)
        {
            if (text[offset + i] != token[i]) return false;
        }
        return true;
    }
}
