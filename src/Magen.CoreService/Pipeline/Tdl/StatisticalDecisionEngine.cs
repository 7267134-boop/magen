namespace Magen.CoreService.Pipeline.Tdl;

using System;
using System.Linq;
using Microsoft.Extensions.Logging;
using Magen.CoreService.Ipc;
using Magen.CoreService.Pipeline.Models;

/// <summary>
/// "The Prefrontal Cortex": Evaluates probabilities and heuristics emitted by DNS, HIL, and AI.
/// 
/// Resolves probabilistic tension (e.g., 60% bad text vs. 90% safe images) by collapsing the 
/// wave function into a single, highly-deterministic <see cref="ActionableDirective"/> that the 
/// physical interception layer (Proxy/Streaming Rewriter) can execute immediately.
/// </summary>
public sealed class StatisticalDecisionEngine
{
    private readonly ILogger<StatisticalDecisionEngine> _logger;

    // Hard thresholds (will be moved to configuration later)
    private const float HardBlockThreshold = 0.85f;
    private const float SurgicalRemoveThreshold = 0.50f;

    public StatisticalDecisionEngine(ILogger<StatisticalDecisionEngine> logger)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <summary>
    /// Collapses the UVDM verdicts read from the IPC ring buffer into an ActionableDirective.
    /// </summary>
    /// <param name="globalSafetyScore">The top-level page score (0.0 to 1.0, 1.0 is safe).</param>
    /// <param name="verdicts">Collection of specific element decisions.</param>
    public ActionableDirective Decide(float globalSafetyScore, ReadOnlySpan<UvdmVerdict> verdicts)
    {
        var directive = new ActionableDirective();

        // 1. Page-Level Severe Danger (Global Wave Collapse)
        // If the entire page is vastly unsafe (e.g., DNS matched blacklist or global score is too low)
        // Note: GlobalSafetyScore is inverted from Danger Score. 1.0 is perfectly safe, 0.0 is pure evil.
        if (globalSafetyScore < (1.0f - HardBlockThreshold))
        {
            _logger.LogWarning("TDL Decision: Hard Block. Global Safety Score {Score:F2} fell below threshold.", globalSafetyScore);
            return new ActionableDirective
            {
                PrimaryAction = ActionDirective.BlockConnection,
                BlockReason = "PAGE_GLOBALLY_UNSAFE"
            };
        }

        // 2. Object-Level Surgical Decisions
        bool hasSurgicalMutations = false;
        bool hasImageViolations = false;

        foreach (var verdict in verdicts)
        {
            // If any single decisive engine (like pHash) screams DANGER, elevate to Hard Block.
            if (verdict.DecisiveAction == ActionDirective.BlockConnection)
            {
                _logger.LogWarning("TDL Decision: Hard Block initiated by isolated decisive component {Source}.", verdict.Source);
                return new ActionableDirective
                {
                    PrimaryAction = ActionDirective.BlockConnection,
                    BlockReason = $"DECISIVE_KILL_SIGNAL_FROM_{verdict.Source}"
                };
            }

            // Otherwise, evaluate probability for surgical removal
            if (verdict.ProbabilityScore >= SurgicalRemoveThreshold)
            {
                hasSurgicalMutations = true;
                
                // Extract string safely from fixed char buffer
                string anchorId = GetStringSafe(verdict.DomAnchorId, 16);
                
                if (!string.IsNullOrEmpty(anchorId))
                {
                    directive.TargetNodeIds.Add(anchorId);
                }

                // Flag if this violation originated from a visual layer 
                // (prompts the Image Replacer rather than just HTML text removal)
                if (verdict.Source == SourceLayer.HilImageSkin || verdict.Source == SourceLayer.HilImagePHash)
                {
                    hasImageViolations = true;
                }
            }
        }

        if (hasSurgicalMutations)
        {
            _logger.LogInformation("TDL Decision: Surgical Modification. Removing {Count} elements.", directive.TargetNodeIds.Count);
            
            return new ActionableDirective
            {
                PrimaryAction = ActionDirective.RemoveNode,
                RequiresImageReplacement = hasImageViolations
            };
        }

        // 3. All clear
        return new ActionableDirective
        {
            PrimaryAction = ActionDirective.Allow
        };
    }

    /// <summary>
    /// Helper to convert unsafe fixed char arrays into managed strings securely.
    /// </summary>
    private static unsafe string GetStringSafe(char* buffer, int maxLength)
    {
        int length = 0;
        while (length < maxLength && buffer[length] != '\0')
        {
            length++;
        }
        return new string(buffer, 0, length);
    }
}
