namespace Magen.Inspection.Pipeline;

using System;
using Magen.Shared.Inspection;
using Magen.Shared.Inspection.Models;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Magen.Shared.Inspection.Models;

/// <summary>
/// The central orchestrator of the Magen Filtering Pipeline.
///
/// Executes filtering stages (DNS ג†’ HIL ג†’ AI) in priority order,
/// calling the Statistical Decision Engine after each stage to check
/// if sufficient certainty exists for an early exit.
///
/// Three exit paths (all symmetric ג€” can ALLOW or BLOCK):
///   1. Decisive Factor from a stage ג†’ immediate exit
///   2. Certainty Threshold crossed ג†’ early exit (saves CPU by skipping heavy stages)
///   3. End-of-Funnel ג†’ all stages ran, forced final verdict (including surgical)
/// 
/// Purpose: Drives the flow of a single HTTP payload through multiple decoupled 
/// security analysis layers (DNS, Structural, AI) until a terminal verdict is reached.
/// 
/// Dependencies:
///   - IStatisticalDecisionEngine
///   - ITtlCacheManager
///   - IFilteringStage (collection injected via DI)
/// 
/// Side Effects:
///   - Caches verdicts persistently via IMemoryCache.
/// </summary>
internal sealed class PipelineManager : IPipelineOrchestrator
{
    private readonly ILogger<PipelineManager> _logger;
    private readonly IStatisticalDecisionEngine _decisionEngine;
    private readonly ITtlCacheManager _cacheManager;
    private readonly IFilteringStage[] _stages; // Ordered by Priority (ascending)

    public PipelineManager(
        ILogger<PipelineManager> logger,
        IStatisticalDecisionEngine decisionEngine,
        ITtlCacheManager cacheManager,
        IEnumerable<IFilteringStage> stages)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _decisionEngine = decisionEngine ?? throw new ArgumentNullException(nameof(decisionEngine));
        _cacheManager = cacheManager ?? throw new ArgumentNullException(nameof(cacheManager));

        // Sort stages by Priority (lower = runs first: DNS=10, HIL=20, AI=30)
        _stages = stages?.OrderBy(s => s.Priority).ToArray() 
            ?? throw new ArgumentNullException(nameof(stages));

        _logger.LogInformation("[Pipeline] Initialized with {Count} stages: {Names}",
            _stages.Length, string.Join(" ג†’ ", _stages.Select(s => s.StageName)));
    }

    /// <summary>
    /// Executes the pipeline for a single HTML payload.
    /// 
    /// Inputs:
    ///   - context: The telemetry Context object containing URL, PID, RequestID.
    ///   - rawHtml: The plaintext HTML source.
    ///   - cancellationToken: For async teardown.
    /// Returns: A UnifiedVerdictDataModel representing the final Enforce behavior.
    /// Side Effects: Updates the internal ScoringContext at each stage.
    /// </summary>
    public async Task<UnifiedVerdictDataModel> ProcessHtmlPayloadAsync(
        FilteringContextObject context,
        string rawHtml,
        CancellationToken cancellationToken = default)
    {
        _logger.LogTrace("[Pipeline] START ג€” PID: {Pid}, URL: {Url}", context.ProcessId, context.Url);

        // ג”€ג”€ Step 1: Content hash for TTL cache lookup ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        string contentHash = ComputeContentHash(rawHtml);

        var cachedDecision = _cacheManager.TryGetCachedVerdict(context, contentHash);
        if (cachedDecision != null)
        {
            _logger.LogTrace("[Pipeline] Cache HIT ג€” skipping full analysis.");
            return cachedDecision;
        }

        // ג”€ג”€ Step 2: Initialize dual-track ScoringContext ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        var scoring = ScoringContext.Create(context.PriorProbability);

        // ג”€ג”€ Step 3: Execute filtering stages in priority order ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        foreach (var stage in _stages)
        {
            cancellationToken.ThrowIfCancellationRequested();

            _logger.LogTrace("[Pipeline] Entering stage: {Stage} (Priority {Pri})",
                stage.StageName, stage.Priority);

            // Execute the stage's analysis
            StageResult result = await stage.AnalyzeAsync(
                context, scoring, rawHtml, cancellationToken).ConfigureAwait(false);

            // Apply evidence to the ScoringContext (Bayesian log-odds update)
            _decisionEngine.ApplyStageResult(scoring, result);

            // Mark stage as completed
            scoring.CompletedStages |= MapSourceToFlag(result.Source);

            _logger.LogTrace(
                "[Pipeline] Post-{Stage}: PageProb={Prob:P2}, Objects={ObjCount}",
                stage.StageName, scoring.PageProbability, scoring.ObjectScores.Count);

            // Check if we can make a decision now (decisive factor or threshold)
            var earlyVerdict = _decisionEngine.EvaluateDecision(scoring, context);
            if (earlyVerdict != null)
            {
                _logger.LogInformation(
                    "[Pipeline] EARLY EXIT at {Stage}: {Directive}",
                    stage.StageName, earlyVerdict.Directive);
                return Finalize(context, contentHash, earlyVerdict);
            }
        }

        // ג”€ג”€ Step 4: End-of-funnel ג€” all stages ran, force final verdict ג”€ג”€
        var finalVerdict = _decisionEngine.FinalizeVerdict(scoring, context);
        return Finalize(context, contentHash, finalVerdict);
    }

    // ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•
    //  PRIVATE UTILITIES
    // ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•ג•

    /// <summary>
    /// Caches the verdict and logs the pipeline completion.
    /// Single exit point for clean resource tracking.
    /// </summary>
    private UnifiedVerdictDataModel Finalize(
        FilteringContextObject context, string contentHash, UnifiedVerdictDataModel verdict)
    {
        _cacheManager.CacheVerdict(context, contentHash, verdict);

        _logger.LogInformation(
            "[Pipeline] DONE ג€” ReqId: {ReqId}, PID: {Pid}, Prob: {Prob:P2}, Verdict: {Verdict} (Sev {Severity}), Objects: {ObjCount}",
            context.RequestId, context.ProcessId, verdict.ProbabilityScore,
            verdict.Directive, verdict.SeverityLevel, verdict.ObjectVerdicts.Count);

        return verdict;
    }

    /// <summary>
    /// Computes a SHA256 hash of the content for cache key generation.
    /// Uses stackalloc for small pages (ג‰₪4KB) to avoid heap allocation entirely,
    /// and ArrayPool for larger pages to prevent LOH pressure.
    /// </summary>
    private static string ComputeContentHash(string rawContent)
    {
        int byteCount = Encoding.UTF8.GetByteCount(rawContent);
        byte[]? rented = null;

        Span<byte> buffer = byteCount <= 4096
            ? stackalloc byte[byteCount]
            : (rented = System.Buffers.ArrayPool<byte>.Shared.Rent(byteCount)).AsSpan(0, byteCount);

        try
        {
            Encoding.UTF8.GetBytes(rawContent, buffer);
            Span<byte> hash = stackalloc byte[32];
            SHA256.HashData(buffer, hash);
            return Convert.ToHexString(hash);
        }
        finally
        {
            if (rented != null)
                System.Buffers.ArrayPool<byte>.Shared.Return(rented);
        }
    }

    /// <summary>
    /// Applies surgical DOM modifications using both:
    ///   1. StreamingRewriter ג€” strips targeted elements from the HTML body
    ///   2. CssInjector ג€” injects CSS/JS to hide elements and monitor SPA re-renders
    /// </summary>
    public string ApplySurgicalModification(string htmlBody, UnifiedVerdictDataModel verdict)
    {
        if (verdict == null || verdict.TargetDomNodeIds == null || verdict.TargetDomNodeIds.Count == 0)
            return htmlBody;

        // Build an ActionableDirective for CssInjector
        var directive = new ActionableDirective
        {
            PrimaryAction = verdict.Directive,
            TargetNodeIds = new List<string>(verdict.TargetDomNodeIds)
        };

        // Phase 1: Strip targeted elements from the raw HTML
        var rewriterLogger = Microsoft.Extensions.Logging.Abstractions.NullLogger<Tdl.StreamingRewriter>.Instance;
        var rewriter = new Tdl.StreamingRewriter(rewriterLogger, verdict.TargetDomNodeIds);
        string stripped = rewriter.ProcessChunk(htmlBody);

        // Phase 2: Inject CSS/JS for SPA resilience (handles dynamic re-renders)
        string cssOverride = Tdl.CssInjector.GenerateSurgicalCssOverride(directive);
        if (!string.IsNullOrEmpty(cssOverride))
        {
            // Inject before </head> if present, otherwise before </body>
            int headClose = stripped.IndexOf("</head>", StringComparison.OrdinalIgnoreCase);
            if (headClose != -1)
            {
                stripped = stripped.Insert(headClose, cssOverride);
            }
            else
            {
                int bodyClose = stripped.IndexOf("</body>", StringComparison.OrdinalIgnoreCase);
                if (bodyClose != -1)
                    stripped = stripped.Insert(bodyClose, cssOverride);
                else
                    stripped += cssOverride; // Fallback: append at end
            }
        }

        return stripped;
    }

    /// <summary>
    /// Maps a SourceLayer to the corresponding StageCompletionFlag.
    /// </summary>
    private static StageCompletionFlags MapSourceToFlag(SourceLayer source) => source switch
    {
        SourceLayer.DnsReputation => StageCompletionFlags.Dns,
        SourceLayer.HeuristicHIL or SourceLayer.StaticRules => StageCompletionFlags.Hil,
        SourceLayer.AiModel => StageCompletionFlags.Ai,
        _ => StageCompletionFlags.None
    };
}


