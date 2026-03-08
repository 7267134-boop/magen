namespace Magen.CoreService.Pipeline.Models;

using System;
using System.Collections.Generic;
using System.Linq;

/// <summary>
/// Defines the logical source that produced the verdict.
/// Used for resolving conflicts (e.g., AI overrides HIL).
/// </summary>
public enum SourceLayer : byte
{
    None = 0,
    DnsReputation = 1,
    StaticRules = 2,
    HeuristicHIL = 3,
    AiModel = 4,
    CacheHit = 5 // Indicates verdict was retrieved from BloomFilter/TTL without deep processing
}

/// <summary>
/// Defines the specific surgical action the Proxy must take upon receiving the UVDM.
/// </summary>
public enum ActionDirective : byte
{
    /// <summary>
    /// Content is clean, allow it through natively.
    /// </summary>
    Allow = 0,

    /// <summary>
    /// Severe violation: Terminate the TCP connection completely (Zero Trust).
    /// </summary>
    BlockConnection = 1,

    /// <summary>
    /// Surgical: Remove specific DOM nodes entirely from the HTML payload.
    /// </summary>
    RemoveNode = 2,

    /// <summary>
    /// Surgical: Apply CSS filtering (e.g., blur) to specific nodes to mask visual content.
    /// </summary>
    BlurNode = 3
}

/// <summary>
/// Unified Verdict Data Model (UVDM)
/// The standard egress protocol that translates vague probabilistic pipeline results
/// into concrete actionable directives for the Local Proxy.
/// Designed to be lightweight and fast for inter-module communication.
/// </summary>
public class UnifiedVerdictDataModel
{
    /// <summary>
    /// Correlates directly to the FCO's RequestId to prevent race conditions.
    /// </summary>
    public Guid RequestId { get; init; }

    /// <summary>
    /// The pipeline stage that issued the final verdict.
    /// </summary>
    public SourceLayer Source { get; init; }

    /// <summary>
    /// The final computed posterior probability of threat (0.0 to 1.0).
    /// </summary>
    public double ProbabilityScore { get; init; }

    /// <summary>
    /// The severity level mapped from the Probability Score (1 = Lowest, 10 = Critical).
    /// </summary>
    public byte SeverityLevel { get; init; }

    /// <summary>
    /// The actionable directive instructing the Proxy on how to enforce the verdict.
    /// </summary>
    public ActionDirective Directive { get; init; }

    /// <summary>
    /// DOM Node Identifiers (e.g., data-magen-id) or XPath selectors targeting specific 
    /// HTML elements for surgical enforcement (Blur/Remove). 
    /// Empty if the directive applies to the entire connection (Allow/BlockConnection).
    /// </summary>
    public IReadOnlyList<string> TargetDomNodeIds { get; init; } = Array.Empty<string>();

    /// <summary>
    /// Per-object verdicts for surgical enforcement.
    /// Key = element identifier (img src hash, XPath, data-magen-id).
    /// Value = the action to apply to that specific element.
    /// Empty for whole-page Allow/Block decisions.
    /// </summary>
    public IReadOnlyDictionary<string, ActionDirective> ObjectVerdicts { get; init; } 
        = new Dictionary<string, ActionDirective>();

    /// <summary>
    /// Indicates this verdict came from a borderline case where the user's
    /// BorderlinePolicy was AllowWithFlag. Enables downstream logging/review.
    /// </summary>
    public bool IsFlagged { get; init; }

    /// <summary>
    /// Creates a UVDM representing a clean pass (Allow).
    /// Preserves the actual final probability so the cache and logs reflect the true risk level.
    /// </summary>
    public static UnifiedVerdictDataModel CreateAllow(Guid requestId, SourceLayer source, double finalProbability = 0.0)
    {
        return new UnifiedVerdictDataModel
        {
            RequestId = requestId,
            Source = source,
            ProbabilityScore = finalProbability,
            SeverityLevel = 1,
            Directive = ActionDirective.Allow
        };
    }

    /// <summary>
    /// Creates a UVDM representing a complete connection block.
    /// </summary>
    public static UnifiedVerdictDataModel CreateBlock(Guid requestId, SourceLayer source, double probability, byte severity)
    {
        return new UnifiedVerdictDataModel
        {
            RequestId = requestId,
            Source = source,
            ProbabilityScore = probability,
            SeverityLevel = Math.Max((byte)1, Math.Min((byte)10, severity)), // Clamp 1-10
            Directive = ActionDirective.BlockConnection
        };
    }

    /// <summary>
    /// Creates a UVDM representing a mixed/surgical verdict:
    /// the page itself is allowed, but specific objects are blocked (RemoveNode/BlurNode).
    /// Used when overall page probability is safe but individual elements are flagged.
    /// </summary>
    public static UnifiedVerdictDataModel CreateSurgical(
        Guid requestId, 
        SourceLayer source, 
        double pageProbability,
        IReadOnlyDictionary<string, ActionDirective> objectVerdicts)
    {
        // Determine page-level Directive from the object verdicts:
        // If any object requires Blur, use BlurNode as the primary action;
        // if all are RemoveNode, use RemoveNode. This preserves blur intent
        // end-to-end so the UI can enforce hiding vs redacting accurately.
        ActionDirective primaryAction = ActionDirective.RemoveNode;
        foreach (var action in objectVerdicts.Values)
        {
            if (action == ActionDirective.BlurNode)
            {
                primaryAction = ActionDirective.BlurNode;
                break;
            }
        }

        return new UnifiedVerdictDataModel
        {
            RequestId = requestId,
            Source = source,
            ProbabilityScore = pageProbability,
            SeverityLevel = 5, // Mid severity — page OK but objects need action
            Directive = primaryAction,
            TargetDomNodeIds = objectVerdicts.Keys.ToArray(),
            ObjectVerdicts = objectVerdicts
        };
    }
}

