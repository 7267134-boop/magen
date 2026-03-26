namespace Magen.Inspection.Pipeline.Hil;

using System;
using Magen.Shared.Inspection;
using Magen.Shared.Inspection.Models;
using System.Collections.Generic;
using System.Text.RegularExpressions;

/// <summary>
/// Centralised DOM-tree walking utilities for collecting nodes by category.
///
/// Replaces the scattered <c>Collect*</c> methods that were previously
/// duplicated inside <c>TextAnalyzer</c>, <c>LinkAnalyzer</c>, and
/// <c>ImageAnalyzer</c>.
///
/// Each method performs a single depth-first walk and returns only the
/// nodes relevant to the target channel.
///
/// Extension point: to support new element types, add a new <c>Collect*</c>
/// method here rather than inside individual analysers.
/// </summary>
internal static class DomCollector
{
    // ג”€ג”€ Naked URL extraction (shared between Link and Text channels) ג”€ג”€ג”€ג”€ג”€
    private static readonly Regex NakedUrlRegex = new(
        @"https?://[a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,}(/\S*)?",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    // ג”€ג”€ Tag sets ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
    private static readonly HashSet<string> TextTags = new(StringComparer.OrdinalIgnoreCase)
    {
        "p", "span", "div", "h1", "h2", "h3", "h4", "h5", "h6",
        "li", "td", "th", "blockquote", "pre", "code", "label",
        "figcaption", "summary", "details", "em", "strong", "b", "i"
    };

    private static readonly HashSet<string> ImageTags = new(StringComparer.OrdinalIgnoreCase)
    {
        "img", "picture", "canvas", "svg"
    };

    private static readonly HashSet<string> VideoTags = new(StringComparer.OrdinalIgnoreCase)
    {
        "video", "source"
    };

    private static readonly HashSet<string> EmbedTags = new(StringComparer.OrdinalIgnoreCase)
    {
        "iframe", "embed", "object"
    };

    // ג”€ג”€ Collectors ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// Collects all nodes that carry visible text content (paragraphs,
    /// headings, list items, labels, inline formatting, link text).
    /// </summary>
    public static List<DomNode> CollectTextNodes(DomNode root)
    {
        var results = new List<DomNode>();
        WalkForText(root, results);
        return results;
    }

    /// <summary>
    /// Collects all &lt;a&gt; elements with non-empty <c>href</c> attributes.
    /// Also extracts "naked" URLs embedded in plain text and returns them
    /// as synthetic <see cref="DomNode"/> entries with <c>Tag = "text-link"</c>.
    /// </summary>
    public static List<DomNode> CollectLinkNodes(DomNode root)
    {
        var results = new List<DomNode>();
        WalkForLinks(root, results);
        return results;
    }

    /// <summary>
    /// Collects all media elements: &lt;img&gt;, &lt;picture&gt;, &lt;canvas&gt;, &lt;svg&gt;.
    /// Also collects nodes with a <see cref="DomNode.BackgroundImageUrl"/>.
    /// </summary>
    public static List<DomNode> CollectImageNodes(DomNode root)
    {
        var results = new List<DomNode>();
        WalkForImages(root, results);
        return results;
    }

    /// <summary>
    /// Collects all &lt;video&gt; and &lt;source&gt; elements.
    /// </summary>
    public static List<DomNode> CollectVideoNodes(DomNode root)
    {
        var results = new List<DomNode>();
        WalkForVideos(root, results);
        return results;
    }

    /// <summary>
    /// Collects all embed-type elements: &lt;iframe&gt;, &lt;embed&gt;, &lt;object&gt;.
    /// These carry external content URLs that should be checked against
    /// the link database and Bloom filter.
    /// </summary>
    public static List<DomNode> CollectEmbedNodes(DomNode root)
    {
        var results = new List<DomNode>();
        WalkForEmbeds(root, results);
        return results;
    }

    /// <summary>
    /// Extracts naked (unlinked) URLs from a plain text string.
    /// Returns synthetic <see cref="DomNode"/> entries for each found URL.
    /// </summary>
    public static List<DomNode> ExtractNakedUrls(DomNode sourceNode)
    {
        var results = new List<DomNode>();
        if (string.IsNullOrWhiteSpace(sourceNode.TextContent))
            return results;

        var matches = NakedUrlRegex.Matches(sourceNode.TextContent);
        foreach (Match match in matches)
        {
            results.Add(new DomNode
            {
                Id = sourceNode.Id + "_naked_" + match.Index,
                Tag = "text-link",
                Href = match.Value,
                ParentSemanticTag = sourceNode.ParentSemanticTag
            });
        }

        return results;
    }

    // ג”€ג”€ Walk helpers ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    private static void WalkForText(DomNode node, List<DomNode> results)
    {
        if (!string.IsNullOrWhiteSpace(node.TextContent) &&
            (TextTags.Contains(node.Tag) || node.Tag == "a"))
        {
            results.Add(node);
        }

        foreach (var child in node.Children)
            WalkForText(child, results);
    }

    private static void WalkForLinks(DomNode node, List<DomNode> results)
    {
        if (node.Tag == "a" && !string.IsNullOrWhiteSpace(node.Href))
        {
            results.Add(node);
        }
        else if (!string.IsNullOrWhiteSpace(node.TextContent))
        {
            // Extract naked URLs from text nodes
            results.AddRange(ExtractNakedUrls(node));
        }

        foreach (var child in node.Children)
            WalkForLinks(child, results);
    }

    private static void WalkForImages(DomNode node, List<DomNode> results)
    {
        if (ImageTags.Contains(node.Tag))
            results.Add(node);
        else if (!string.IsNullOrEmpty(node.BackgroundImageUrl))
            results.Add(node);

        foreach (var child in node.Children)
            WalkForImages(child, results);
    }

    private static void WalkForVideos(DomNode node, List<DomNode> results)
    {
        if (VideoTags.Contains(node.Tag))
            results.Add(node);

        foreach (var child in node.Children)
            WalkForVideos(child, results);
    }

    private static void WalkForEmbeds(DomNode node, List<DomNode> results)
    {
        if (EmbedTags.Contains(node.Tag))
            results.Add(node);

        foreach (var child in node.Children)
            WalkForEmbeds(child, results);
    }
}


