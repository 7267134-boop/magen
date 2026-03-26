namespace Magen.Shared.Inspection.Models;

using System.Collections.Generic;

/// <summary>
/// Actionable directive produced by the TDL — bridges the statistical verdict
/// to the concrete DOM-modification instructions the proxy enforces.
/// </summary>
public class ActionableDirective
{
    /// <summary>
    /// The primary action from the UVDM (Allow, Block, Remove, Blur).
    /// </summary>
    public ActionDirective PrimaryAction { get; set; }

    /// <summary>
    /// The DOM element identifiers (data-magen-id) targeted for surgical enforcement.
    /// </summary>
    public List<string> TargetNodeIds { get; set; } = new();

    /// <summary>
    /// Human-readable reason when the primary action is BlockConnection.
    /// </summary>
    public string? BlockReason { get; set; }
}
