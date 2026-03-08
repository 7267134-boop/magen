namespace Magen.CoreService.Pipeline.Hil;

using System.Collections.Generic;

/// <summary>
/// Lightweight, DOM-isomorphic representation of a single HTML element.
///
/// Each node carries its visible text (if any), media source references,
/// link targets, normalised bounding-box geometry, and a stable identifier
/// that travels through the entire filtering pipeline into the UVDM.
///
/// The node tree is built by <see cref="DomParser"/> and consumed by every
/// HIL sub-analyser (text, image, link, video) without any additional
/// serialisation or copying.
/// </summary>
public sealed class DomNode
{
    /// <summary>
    /// Stable identifier for this element.
    /// Uses the existing <c>data-magen-id</c> attribute when present;
    /// otherwise auto-generated as <c>{Tag}_{sequential}</c>.
    /// Maps directly to <c>DOM_Anchor_ID</c> in the UVDM output.
    /// </summary>
    public string Id { get; init; } = string.Empty;

    /// <summary>
    /// Lower-case HTML tag name: "p", "img", "video", "a", "div", "span", etc.
    /// </summary>
    public string Tag { get; init; } = string.Empty;

    /// <summary>
    /// Concatenated visible text content of this node (excluding child nodes).
    /// Null for non-text elements (images, videos).
    /// </summary>
    public string? TextContent { get; set; }

    /// <summary>
    /// The <c>src</c> attribute for media elements (&lt;img&gt;, &lt;video&gt;, &lt;source&gt;).
    /// </summary>
    public string? Src { get; set; }

    /// <summary>
    /// The <c>href</c> attribute for links (&lt;a&gt;).
    /// </summary>
    public string? Href { get; set; }

    /// <summary>
    /// CSS <c>background-image: url(...)</c> extracted from inline styles.
    /// Null when no background image is present.
    /// Allows the Image channel to analyse images not delivered via &lt;img&gt; tags.
    /// </summary>
    public string? BackgroundImageUrl { get; set; }

    /// <summary>
    /// True if this node is an embed-type element (&lt;iframe&gt;, &lt;embed&gt;, &lt;object&gt;)
    /// whose <see cref="Src"/> points to external content requiring URL-level checks.
    /// </summary>
    public bool IsEmbed { get; set; }

    // ── Normalised bounding-box (0.0 – 1.0) ─────────────────────────────
    // Coordinates are normalised against the viewport so that enforcement
    // logic is resolution-independent.  When CSS geometry is unavailable
    // the parser leaves them at 0.

    /// <summary>Normalised X coordinate of the bounding-box origin.</summary>
    public float X { get; set; }
    /// <summary>Normalised Y coordinate of the bounding-box origin.</summary>
    public float Y { get; set; }
    /// <summary>Normalised width of the bounding-box.</summary>
    public float W { get; set; }
    /// <summary>Normalised height of the bounding-box.</summary>
    public float H { get; set; }

    /// <summary>
    /// Tag name of the nearest semantically meaningful ancestor
    /// ("nav", "main", "footer", "aside", "header", "article").
    /// Used by the link analyser for DOM-weight multipliers.
    /// </summary>
    public string? ParentSemanticTag { get; set; }

    /// <summary>
    /// Ordered child nodes preserving document order.
    /// </summary>
    public List<DomNode> Children { get; } = new();

    /// <summary>
    /// Computed area of the bounding-box (W × H) in normalised units.
    /// Returns 0 when geometry is unknown.
    /// </summary>
    public float Area => W * H;
}
