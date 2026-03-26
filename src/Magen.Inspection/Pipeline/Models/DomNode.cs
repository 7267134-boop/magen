namespace Magen.Inspection.Pipeline.Models;

using System.Collections.Generic;

/// <summary>
/// Lightweight, DOM-isomorphic representation of a single HTML element.
/// Built by the DomParser and consumed by every HIL sub-analyser.
/// </summary>
internal sealed class DomNode
{
    public string Id { get; init; } = string.Empty;
    public string Tag { get; init; } = string.Empty;
    public string? TextContent { get; set; }
    public string? Src { get; set; }
    public string? Href { get; set; }
    public string? BackgroundImageUrl { get; set; }
    public bool IsEmbed { get; set; }
    public float X { get; set; }
    public float Y { get; set; }
    public float W { get; set; }
    public float H { get; set; }
    public string? ParentSemanticTag { get; set; }
    public List<DomNode> Children { get; } = new();
    public float Area => W * H;
}

