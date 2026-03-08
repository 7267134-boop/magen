namespace Magen.CoreService.Pipeline.Tdl;

using System;
using System.Collections.Generic;
using Microsoft.Extensions.Logging;
using Magen.CoreService.Ipc;
using Magen.CoreService.Pipeline.Models;

/// <summary>
/// Defines how a mutated/blocked request should be handled by the Streaming Rewriter or Proxy layer.
/// This is the end result of "collapsing the wave function" from probabilities to actions.
/// </summary>
public sealed class ActionableDirective
{
    /// <summary>The final aggregated safety decision for this session.</summary>
    public ActionDirective PrimaryAction { get; init; } = ActionDirective.Allow;

    /// <summary>
    /// If Action is RemoveNode or BlurNode, this contains a list of specific
    /// DOM identifiers (e.g., "data-magen-id" hashes) that the Rewriter must locate
    /// and surgically remove/obfuscate in the stream.
    /// </summary>
    public HashSet<string> TargetNodeIds { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// If Action is BlockConnection, this provides the HTTP 403 reason or local block-page path.
    /// </summary>
    public string? BlockReason { get; init; }
    
    /// <summary>
    /// Tracks if we only need to strip out images due to severe visual violations.
    /// </summary>
    public bool RequiresImageReplacement { get; set; }
}
