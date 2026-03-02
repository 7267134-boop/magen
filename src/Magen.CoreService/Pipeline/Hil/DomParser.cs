namespace Magen.CoreService.Pipeline.Hil;

using System;
using System.Collections.Generic;
using AngleSharp.Html.Parser;
using AngleSharp.Dom;

/// <summary>
/// Parses raw HTML into a lightweight <see cref="DomNode"/> tree that is
/// consumed by every HIL sub-analyser.
///
/// Uses AngleSharp as the lexical parser — it is GC-friendly, allocation-lean,
/// and produces a spec-compliant DOM without needing a full browser engine.
///
/// The parser assigns a stable <c>data-magen-id</c> to every node that does
/// not already carry one, ensuring that UVDM verdicts can reference DOM
/// elements unambiguously even across repeated analyses.
/// </summary>
public sealed class DomParser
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
        var doc = _parser.ParseDocument(rawHtml);

        int idCounter = 0;
        var root = new DomNode { Id = "root", Tag = "body" };

        if (doc.Body != null)
        {
            BuildTree(doc.Body, root, ref idCounter, parentSemantic: null);
        }

        return root;
    }

    // ── Recursive tree builder ────────────────────────────────────────────

    private static void BuildTree(IElement element, DomNode parent, ref int idCounter, string? parentSemantic)
    {
        string tag = element.LocalName; // already lower-case in AngleSharp

        // Track the nearest semantic ancestor.
        string? semantic = SemanticTags.Contains(tag) ? tag : parentSemantic;

        // Determine whether this element carries relevant content.
        bool isText = TextTags.Contains(tag);
        bool isMedia = MediaTags.Contains(tag);
        bool isLink = LinkTags.Contains(tag);

        if (isText || isMedia || isLink)
        {
            string id = element.GetAttribute("data-magen-id")
                        ?? $"{tag}_{idCounter++}";

            var node = new DomNode
            {
                Id = id,
                Tag = tag,
                ParentSemanticTag = semantic
            };

            // Text content — direct text only (not from child elements).
            if (isText)
            {
                node.TextContent = ExtractDirectText(element);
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

            parent.Children.Add(node);

            // Recurse into children under this new node.
            foreach (var child in element.Children)
            {
                BuildTree(child, node, ref idCounter, semantic);
            }
        }
        else
        {
            // Non-relevant wrapper — recurse but attach children to the parent directly.
            foreach (var child in element.Children)
            {
                BuildTree(child, parent, ref idCounter, semantic);
            }
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────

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
}
