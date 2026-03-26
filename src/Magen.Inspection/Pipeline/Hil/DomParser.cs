namespace Magen.Inspection.Pipeline.Hil;

using System;
using Magen.Shared.Inspection;
using Magen.Shared.Inspection.Models;
using System.Collections.Generic;
using AngleSharp.Html.Parser;
using AngleSharp.Dom;

/// <summary>
/// Parses raw HTML into a lightweight <see cref="DomNode"/> tree that is
/// consumed by every HIL sub-analyser.
///
/// Uses AngleSharp as the lexical parser ג€” it is GC-friendly, allocation-lean,
/// and produces a spec-compliant DOM without needing a full browser engine.
///
/// The parser assigns a stable <c>data-magen-id</c> to every node that does
/// not already carry one, ensuring that UVDM verdicts can reference DOM
/// elements unambiguously even across repeated analyses.
/// 
/// Purpose: Structures flat HTML into a hierarchical model suitable for heuristic
/// analysis (e.g., text extraction, geometry calculation, link inspection).
/// 
/// Dependencies:
///   - AngleSharp
/// 
/// Exceptions:
///   - Hardcoded recursion depth limit (256) prevents StackOverflow.
/// </summary>
internal sealed class DomParser
{
    // Tags whose text/media content is relevant for HIL analysis.
    private static readonly HashSet<string> TextTags = new(StringComparer.OrdinalIgnoreCase)
    {
        "p", "span", "div", "h1", "h2", "h3", "h4", "h5", "h6",
        "li", "td", "th", "blockquote", "pre", "code", "label",
        "figcaption", "summary", "details", "em", "strong", "b", "i"
    };

    private static readonly HashSet<string> MediaTags = new(StringComparer.OrdinalIgnoreCase)
    {
        "img", "picture", "video", "source", "canvas", "svg"
    };

    private static readonly HashSet<string> LinkTags = new(StringComparer.OrdinalIgnoreCase)
    {
        "a"
    };

    private static readonly HashSet<string> EmbedTags = new(StringComparer.OrdinalIgnoreCase)
    {
        "iframe", "embed", "object"
    };

    // Semantic ancestors used for DOM-weight calculation.
    private static readonly HashSet<string> SemanticTags = new(StringComparer.OrdinalIgnoreCase)
    {
        "nav", "main", "footer", "aside", "header", "article", "section"
    };

    private readonly HtmlParser _parser = new();

    /// <summary>
    /// Parses <paramref name="rawHtml"/> and returns the root <see cref="DomNode"/>.
    /// The returned tree contains only nodes that carry filtering-relevant
    /// information (text, media, links).  Structural-only wrappers with no
    /// relevant payload are flattened.
    /// </summary>
    public DomNode Parse(string rawHtml)
    {
        var (root, _) = ParseAndAnnotate(rawHtml);
        return root;
    }

    /// <summary>
    /// Parses HTML and returns both the DomNode tree AND the annotated HTML
    /// with data-magen-id attributes injected into elements.
    /// The annotated HTML should be passed to StreamingRewriter so it can
    /// locate synthesized IDs in the raw byte stream.
    /// </summary>
    public (DomNode Root, string AnnotatedHtml) ParseAndAnnotate(string rawHtml)
    {
        var doc = _parser.ParseDocument(rawHtml);

        int idCounter = 0;
        var root = new DomNode { Id = "root", Tag = "body" };

        if (doc.Body != null)
        {
            BuildTree(doc.Body, root, ref idCounter, parentSemantic: null, 0);
        }

        // Serialize the annotated DOM back to HTML. The BuildTree method
        // injects data-magen-id attributes into AngleSharp elements during
        // traversal, so the serialized output includes them.
        string annotatedHtml = doc.DocumentElement?.OuterHtml ?? rawHtml;

        return (root, annotatedHtml);
    }

    // ג”€ג”€ Recursive tree builder ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// Recursively walks the AngleSharp DOM to extract relevant nodes (Text, Media, Links),
    /// generates deterministic Magen IDs, and flattens irrelevant semantic wrappers.
    /// 
    /// Inputs:
    ///   - element: The AngleSharp source node.
    ///   - parent: The mapped Magen DomNode parent to append to.
    ///   - idCounter: Shared counter for synthesizing structural IDs.
    ///   - parentSemantic: The closest enclosing semantic context (nav, footer, etc).
    ///   - depth: Current recursion depth wrapper to prevent stack overflows.
    /// Side Effects: Instantiates Magen DomNodes and appends them to the tree.
    /// </summary>
    private static void BuildTree(IElement element, DomNode parent, ref int idCounter, string? parentSemantic, int depth)
    {
        if (depth > 256) return; // Prevent StackOverflow from deeply nested malicious HTML

        string tag = element.LocalName; // already lower-case in AngleSharp

        // Track the nearest semantic ancestor.
        string? semantic = SemanticTags.Contains(tag) ? tag : parentSemantic;

        // Determine whether this element carries relevant content.
        bool isText = TextTags.Contains(tag);
        bool isMedia = MediaTags.Contains(tag);
        bool isLink = LinkTags.Contains(tag);
        bool isEmbed = EmbedTags.Contains(tag);

        string? directText = ExtractDirectText(element);
        if (!isText && !string.IsNullOrWhiteSpace(directText))
        {
            isText = true; // Promote to text node to capture bare text
        }

        if (isText || isMedia || isLink || isEmbed)
        {
            string id = element.GetAttribute("data-magen-id")
                        ?? $"{tag}_{idCounter++}";

            // Inject the synthesized ID back into the AngleSharp element
            // so it appears in the serialized HTML for StreamingRewriter to find.
            if (element.GetAttribute("data-magen-id") == null)
                element.SetAttribute("data-magen-id", id);

            var node = new DomNode
            {
                Id = id,
                Tag = tag,
                ParentSemanticTag = semantic
            };

            // Text content ג€” direct text only (not from child elements).
            if (isText)
            {
                node.TextContent = directText;
            }

            // Media source.
            if (isMedia)
            {
                node.Src = element.GetAttribute("src")
                           ?? element.GetAttribute("data-src")
                           ?? element.GetAttribute("poster");
            }

            // Link target.
            if (isLink)
            {
                node.Href = element.GetAttribute("href");
                // Links can also contain text.
                node.TextContent = ExtractDirectText(element);
            }

            // Attempt to extract inline bounding box from style/width/height.
            ParseGeometry(element, node);

            // Extract background-image from inline style.
            ExtractBackgroundImage(element, node);

            // Flag embed elements.
            if (isEmbed)
            {
                node.IsEmbed = true;
                node.Src = element.GetAttribute("src")
                           ?? element.GetAttribute("data")
                           ?? element.GetAttribute("data-src");
            }

            parent.Children.Add(node);

            // Recurse into children under this new node.
            foreach (var child in element.Children)
            {
                BuildTree(child, node, ref idCounter, semantic, depth + 1);
            }
        }
        else
        {
            // Non-relevant wrapper ג€” recurse but attach children to the parent directly.
            foreach (var child in element.Children)
            {
                BuildTree(child, parent, ref idCounter, semantic, depth + 1);
            }
        }
    }

    // ג”€ג”€ Helpers ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// Extracts only the direct text of an element, excluding text from
    /// child elements.  This prevents duplicate text in nested structures.
    /// </summary>
    private static string? ExtractDirectText(IElement element)
    {
        var sb = new System.Text.StringBuilder();
        foreach (var child in element.ChildNodes)
        {
            if (child.NodeType == NodeType.Text)
            {
                var text = child.TextContent?.Trim();
                if (!string.IsNullOrEmpty(text))
                {
                    if (sb.Length > 0) sb.Append(' ');
                    sb.Append(text);
                }
            }
        }
        return sb.Length > 0 ? sb.ToString() : null;
    }

    /// <summary>
    /// Best-effort extraction of bounding-box geometry from inline styles
    /// or width/height attributes.  Values are stored raw (pixels) and
    /// normalised later by the aggregator if viewport dimensions are known.
    /// </summary>
    private static void ParseGeometry(IElement element, DomNode node)
    {
        // Try explicit width/height attributes (common on img/video).
        if (float.TryParse(element.GetAttribute("width"), out float w))
            node.W = w;
        if (float.TryParse(element.GetAttribute("height"), out float h))
            node.H = h;

        // Inline style positions are rarely present in server HTML,
        // but we capture them when available for richer analysis.
        var style = element.GetAttribute("style");
        if (style != null)
        {
            node.X = ExtractStylePx(style, "left");
            node.Y = ExtractStylePx(style, "top");
            if (node.W == 0) node.W = ExtractStylePx(style, "width");
            if (node.H == 0) node.H = ExtractStylePx(style, "height");
        }
    }

    /// <summary>
    /// Extracts a pixel value from a CSS inline style string.
    /// Handles patterns like "left: 120px" or "width:50px".
    /// Returns 0 if not found or not parseable.
    /// </summary>
    private static float ExtractStylePx(string style, string property)
    {
        int idx = style.IndexOf(property, StringComparison.OrdinalIgnoreCase);
        if (idx < 0) return 0f;

        idx = style.IndexOf(':', idx);
        if (idx < 0) return 0f;

        int start = idx + 1;
        while (start < style.Length && style[start] == ' ') start++;

        int end = start;
        while (end < style.Length && (char.IsDigit(style[end]) || style[end] == '.')) end++;

        if (end > start && float.TryParse(style.AsSpan(start, end - start),
                System.Globalization.NumberStyles.Float,
                System.Globalization.CultureInfo.InvariantCulture, out float val))
        {
            return val;
        }

        return 0f;
    }

    /// <summary>
    /// Extracts a <c>background-image: url(...)</c> value from inline style.
    /// Sets <see cref="DomNode.BackgroundImageUrl"/> if found.
    /// </summary>
    private static void ExtractBackgroundImage(AngleSharp.Dom.IElement element, DomNode node)
    {
        var style = element.GetAttribute("style");
        if (string.IsNullOrEmpty(style))
            return;

        int idx = style.IndexOf("background-image", StringComparison.OrdinalIgnoreCase);
        if (idx < 0) return;

        int urlStart = style.IndexOf("url(", idx, StringComparison.OrdinalIgnoreCase);
        if (urlStart < 0) return;
        urlStart += 4; // skip "url("

        // Strip optional quotes
        if (urlStart < style.Length && (style[urlStart] == '\'' || style[urlStart] == '"'))
            urlStart++;

        int urlEnd = style.IndexOf(')', urlStart);
        if (urlEnd <= urlStart) return;

        // Strip trailing quote
        int actualEnd = urlEnd;
        if (actualEnd > urlStart && (style[actualEnd - 1] == '\'' || style[actualEnd - 1] == '"'))
            actualEnd--;

        if (actualEnd > urlStart)
            node.BackgroundImageUrl = style[urlStart..actualEnd].Trim();
    }
}

