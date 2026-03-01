namespace Magen.CoreService.Pipeline;

using System;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Magen.CoreService.Pipeline.Models;

/// <summary>
/// The central orchestrator of the Magen Filtering Pipeline.
/// Manages the sequential flow of HTML payloads through cache, HIL sensors, and the Decision Engine.
/// Each stage can trigger an Early Exit to avoid wasting resources on already-classified content.
/// </summary>
public sealed class PipelineManager : IPipelineOrchestrator
{
    private readonly ILogger<PipelineManager> _logger;
    private readonly IDecisionEngine _decisionEngine;
    private readonly ITtlCacheManager _cacheManager;

    public PipelineManager(
        ILogger<PipelineManager> logger,
        IDecisionEngine decisionEngine,
        ITtlCacheManager cacheManager)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _decisionEngine = decisionEngine ?? throw new ArgumentNullException(nameof(decisionEngine));
        _cacheManager = cacheManager ?? throw new ArgumentNullException(nameof(cacheManager));
    }

    /// <inheritdoc />
    public async Task<UnifiedVerdictDataModel> ProcessHtmlPayloadAsync(
        FilteringContextObject context, 
        string rawHtml,
        CancellationToken cancellationToken = default)
    {
        _logger.LogTrace("[Pipeline] START — PID: {Pid}, URL: {Url}", context.ProcessId, context.Url);

        // ── Step 1: Content hash for Bloom/TTL cache lookup ──────────────────
        string contentHash = ComputeContentHash(rawHtml);

        var cachedDecision = _cacheManager.TryGetCachedVerdict(context, contentHash);
        if (cachedDecision != null)
        {
            _logger.LogTrace("[Pipeline] Cache HIT — skipping full analysis.");
            return cachedDecision;
        }

        // ── Step 2: Bayesian probability chain ───────────────────────────────
        double probability = context.PriorProbability;

        // ── Stage 1: HIL (Heuristic Inline Layer) ────────────────────────────
        double hilScore = SimulateHilAnalysis(rawHtml);
        probability = _decisionEngine.UpdateProbability(probability, hilScore);

        var earlyVerdict = _decisionEngine.EvaluateEarlyExit(context, probability, SourceLayer.HeuristicHIL);
        if (earlyVerdict != null)
        {
            return Finalize(context, contentHash, earlyVerdict);
        }

        cancellationToken.ThrowIfCancellationRequested();

        // ── Stage 2: DOM Pruning & AI Preparation ────────────────────────────
        // In production this would send tensor slices to GPU VRAM via DirectML.
        await Task.Delay(5, cancellationToken).ConfigureAwait(false);

        // ── Stage 3: AI Model Inference (YOLO NMS-Free) ─────────────────────
        double aiScore = SimulateYoloAnalysis(rawHtml);
        probability = _decisionEngine.UpdateProbability(probability, aiScore);

        earlyVerdict = _decisionEngine.EvaluateEarlyExit(context, probability, SourceLayer.AiModel);
        if (earlyVerdict != null)
        {
            return Finalize(context, contentHash, earlyVerdict);
        }

        // ── Step 3: Final verdict ────────────────────────────────────────────
        var finalVerdict = _decisionEngine.FinalizeVerdict(context, probability, SourceLayer.AiModel);
        return Finalize(context, contentHash, finalVerdict);
    }

    /// <summary>
    /// Caches the verdict and logs the pipeline completion. Single exit point for clean resource tracking.
    /// </summary>
    private UnifiedVerdictDataModel Finalize(FilteringContextObject context, string contentHash, UnifiedVerdictDataModel verdict)
    {
        _cacheManager.CacheVerdict(context, contentHash, verdict);

        _logger.LogInformation(
            "[Pipeline] DONE — ReqId: {ReqId}, PID: {Pid}, Prob: {Prob:P2}, Verdict: {Verdict} (Sev {Severity})", 
            context.RequestId, context.ProcessId, verdict.ProbabilityScore, 
            verdict.Directive, verdict.SeverityLevel);

        return verdict;
    }

    /// <summary>
    /// Computes a SHA256 hash of the content for cache key generation.
    /// Uses stackalloc for small pages (≤4KB) to avoid heap allocation entirely,
    /// and ArrayPool for larger pages to prevent LOH (Large Object Heap) pressure.
    /// This is critical: a 2MB HTML page would otherwise allocate 2MB on the LOH,
    /// causing expensive Gen2 GC collections on every request.
    /// </summary>
    private static string ComputeContentHash(string rawContent)
    {
        int byteCount = Encoding.UTF8.GetByteCount(rawContent);
        byte[]? rented = null;

        // stackalloc for small payloads (zero GC pressure),
        // ArrayPool.Rent for large payloads (pooled, no LOH allocation).
        Span<byte> buffer = byteCount <= 4096
            ? stackalloc byte[byteCount]
            : (rented = System.Buffers.ArrayPool<byte>.Shared.Rent(byteCount)).AsSpan(0, byteCount);

        try
        {
            Encoding.UTF8.GetBytes(rawContent, buffer);
            Span<byte> hash = stackalloc byte[32]; // SHA256 = 32 bytes
            SHA256.HashData(buffer, hash);
            return Convert.ToHexString(hash);
        }
        finally
        {
            if (rented != null)
                System.Buffers.ArrayPool<byte>.Shared.Return(rented);
        }
    }

    // =====================================================================
    // PLACEHOLDER SENSORS — to be replaced by real HIL / AI engine modules
    // =====================================================================
    
    private static double SimulateHilAnalysis(string html)
    {
        if (html.Contains("malware", StringComparison.OrdinalIgnoreCase) || 
            html.Contains("virus", StringComparison.OrdinalIgnoreCase))
        {
            return 0.8;
        }
        
        if (html.Contains("gambling", StringComparison.OrdinalIgnoreCase))
        {
            return 0.6;
        }

        return 0.05;
    }

    private static double SimulateYoloAnalysis(string html)
    {
        if (html.Contains("violent_image.jpg", StringComparison.OrdinalIgnoreCase))
        {
            return 0.95;
        }
        
        return 0.02;
    }
}
