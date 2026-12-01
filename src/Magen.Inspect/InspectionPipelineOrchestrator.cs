namespace Magen.Inspect;

using System.Collections.Concurrent;
using System.Text;
using Magen.Shared;

/// <summary>
/// Streaming implementation of IPipelineOrchestrator (Magen 2.3 — BUG-07 fix).
/// Reads decrypted body chunk-by-chunk with stateful pattern deduplication (BUG-10),
/// propagates StageSignalContext via PipelinePriorFusion, and routes genuine Gray Band
/// items to L4 AI (IAiInferenceChannel) or DualScoringEngine instead of blindly turning
/// 2 flagged words into an immediate 403 BlockConnection!
/// </summary>
internal sealed class InspectionPipelineOrchestrator : IPipelineOrchestrator
{
    private const int DomainBlockSubpageThreshold = 3;
    private const int MaxTrackedHosts = 4096;
    private const double DomainRootBlockMinProb = 0.95;

    private static readonly HashSet<string> MultiTenantSuffixes = new(StringComparer.OrdinalIgnoreCase)
    {
        "google.com", "youtube.com", "youtu.be", "github.com", "github.io",
        "gitlab.com", "reddit.com", "wikipedia.org", "wikimedia.org",
        "medium.com", "blogspot.com", "wordpress.com", "substack.com",
        "tumblr.com", "wixsite.com", "x.com", "twitter.com", "facebook.com",
        "instagram.com", "tiktok.com", "linkedin.com", "pinterest.com",
        "discord.com", "telegram.org", "t.me", "amazonaws.com", "cloudfront.net",
        "azurewebsites.net", "pages.dev", "netlify.app", "vercel.app",
        "herokuapp.com", "firebaseapp.com", "web.app", "archive.org"
    };

    private readonly TextScoringEngine _scoring;
    private readonly FilteringThresholds _thresholds;
    private readonly IDnsFeedbackReporter? _feedback;
    private readonly DualScoringEngine? _dualScoring;
    private readonly IAiInferenceChannel? _aiChannel;
    private readonly Func<UnifiedPolicySnapshot>? _policyProvider;
    private readonly IUnifiedFastAccessGate? _fastAccessGate;

    private readonly ConcurrentDictionary<string, HashSet<string>> _blockedPathsByHost =
        new(StringComparer.OrdinalIgnoreCase);

    public InspectionPipelineOrchestrator(
        TextScoringEngine scoring,
        FilteringThresholds? thresholds = null,
        IDnsFeedbackReporter? feedback = null,
        DualScoringEngine? dualScoring = null,
        IAiInferenceChannel? aiChannel = null,
        Func<UnifiedPolicySnapshot>? policyProvider = null,
        IUnifiedFastAccessGate? fastAccessGate = null)
    {
        _scoring = scoring;
        _thresholds = thresholds ?? new FilteringThresholds();
        _feedback = feedback;
        _dualScoring = dualScoring;
        _aiChannel = aiChannel;
        _policyProvider = policyProvider;
        _fastAccessGate = fastAccessGate;
    }

    public async Task<UnifiedVerdict> ProcessAsync(FilteringContextObject ctx,
        Stream body, CancellationToken ct)
    {
        try
        {
            // Magen 2.5 Phase 1 Unified Fast-Access Gate check (L1 DNS + Site Reputation + L0.5 Encrypted Cache)
            // BEFORE allocating streaming buffers or running L2/L3/L4 AI!
            double? grayPriorFromGate = null;
            if (_fastAccessGate is not null && !string.IsNullOrWhiteSpace(ctx.Url) &&
                Uri.TryCreate(ctx.Url, UriKind.Absolute, out var fastUri))
            {
                byte activeIntensity = _policyProvider is not null
                    ? (byte)Math.Clamp((int)Math.Round(_policyProvider().Intensity), 0, 100)
                    : (byte)50;
                var fastDecision = _fastAccessGate.EvaluateUrlFast(fastUri.Host, fastUri.PathAndQuery, activeIntensity);
                if (fastDecision.IsResolved)
                {
                    return fastDecision.Directive == ActionDirective.Allow
                        ? UnifiedVerdict.CreateAllow(ctx.RequestId, SourceLayer.StaticRules, fastDecision.ContinuousRiskPrior)
                        : UnifiedVerdict.CreateBlock(ctx.RequestId, SourceLayer.DnsReputation, fastDecision.ContinuousRiskPrior,
                            Constants.VerdictSeverityThresholdBlock, ReasonCode.DomainBlocked);
                }
                // Preserve continuous gray-scale score from User Store + Site Reputation for downstream Bayesian fusion!
                grayPriorFromGate = fastDecision.ContinuousRiskPrior;
            }

            var byteBuf = System.Buffers.ArrayPool<byte>.Shared.Rent(8192);
            var charBuf = System.Buffers.ArrayPool<char>.Shared.Rent(
                Encoding.UTF8.GetMaxCharCount(8192));
            try
            {
                var decoder = Encoding.UTF8.GetDecoder();
                var carry = string.Empty;
                var seenPatterns = new HashSet<int>();
                var totalHits = 0;
                long totalBytes = 0;
                var sampleBuilder = new StringBuilder(4096);

                int read;
                while ((read = await body.ReadAsync(byteBuf, ct)) > 0)
                {
                    totalBytes += read;
                    var chars = decoder.GetChars(byteBuf, 0, read, charBuf, 0, flush: false);
                    if (chars <= 0) continue;
                    var chunkText = new string(charBuf, 0, chars);
                    totalHits += _scoring.CountFlaggedWordsStreaming(chunkText, ref carry, seenPatterns);
                    if (sampleBuilder.Length < 4096)
                    {
                        int take = Math.Min(chunkText.Length, 4096 - sampleBuilder.Length);
                        sampleBuilder.Append(chunkText, 0, take);
                    }
                }

                var tail = decoder.GetChars(byteBuf, 0, 0, charBuf, 0, flush: true);
                if (tail > 0)
                {
                    var tailText = new string(charBuf, 0, tail);
                    totalHits += _scoring.CountFlaggedWordsStreaming(tailText, ref carry, seenPatterns);
                    if (sampleBuilder.Length < 4096)
                    {
                        int take = Math.Min(tailText.Length, 4096 - sampleBuilder.Length);
                        sampleBuilder.Append(tailText, 0, take);
                    }
                }

                var clampedBytes = (int)Math.Clamp(totalBytes, 1L, int.MaxValue);
                var pts = _scoring.PageDensityPoints(totalHits, clampedBytes);
                var decision = _scoring.Decide(pts, ctx.IsHeadless);

                UnifiedVerdict verdict;
                if (decision.Directive == ActionDirective.BlockConnection)
                {
                    verdict = UnifiedVerdict.CreateBlock(
                        ctx.RequestId, SourceLayer.HeuristicHIL, decision.Probability,
                        Constants.VerdictSeverityThresholdBlock, ReasonCode.ThresholdBlock);
                }
                else if (decision.Directive == ActionDirective.Allow &&
                         !(grayPriorFromGate.HasValue && double.IsFinite(grayPriorFromGate.Value) && grayPriorFromGate.Value >= 0.75))
                {
                    verdict = UnifiedVerdict.CreateAllow(
                        ctx.RequestId, SourceLayer.HeuristicHIL, decision.Probability);
                }
                else
                {
                    // BUG-07 + INSP-04 fix: Gray Band (and elevated Phase 1 gate priors >= 0.75) fuse
                    // via PipelineEvidenceEnvelope + PipelinePriorFusion + DualScoringEngine / L4 AI.
                    verdict = await ResolveGrayBandAsync(ctx, decision.Probability, sampleBuilder.ToString(), totalHits, ct, grayPriorFromGate);
                }

                // INSP-11: Pass final verdict.Reason & verdict.ProbabilityScore so L4 AI blocks feed back to DNS.
                ReportFeedback(ctx.Url, verdict, verdict.Reason, verdict.ProbabilityScore);
                if (_fastAccessGate is not null && !string.IsNullOrWhiteSpace(ctx.Url) &&
                    Uri.TryCreate(ctx.Url, UriKind.Absolute, out var fbUri))
                {
                    byte activeIntensity = _policyProvider is not null
                        ? (byte)Math.Clamp((int)Math.Round(_policyProvider().Intensity), 0, 100)
                        : (byte)50;
                    ComputeCostTier costTier = verdict.Source == SourceLayer.AiModel
                        ? ComputeCostTier.L4OnnxText
                        : ComputeCostTier.L2DomText;
                    _fastAccessGate.RecordVerdictFeedback(
                        fbUri.Host,
                        fbUri.PathAndQuery,
                        verdict.Directive,
                        activeIntensity,
                        costTier,
                        ContentVolatility.SemiStatic,
                        verdict.ProbabilityScore,
                        isGraylist: verdict.Reason == ReasonCode.None && verdict.ProbabilityScore is > 0.25 and < 0.75);
                }
                return verdict;
            }
            finally
            {
                System.Buffers.ArrayPool<byte>.Shared.Return(byteBuf);
                System.Buffers.ArrayPool<char>.Shared.Return(charBuf);
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception)
        {
            // INSP-05: Clamp fail-closed probability into [0.5, 1.0] so non-finite or 0.0 priors never emit 0.0 on a block.
            double safeProb = double.IsFinite(ctx.PriorProbability)
                ? Math.Clamp(ctx.PriorProbability, 0.5, 1.0)
                : 1.0;
            return UnifiedVerdict.CreateBlock(ctx.RequestId, SourceLayer.StaticRules,
                prob: safeProb, Constants.VerdictSeverityFailClosed,
                ReasonCode.FailClosedError);
        }
    }

    private async Task<UnifiedVerdict> ResolveGrayBandAsync(
        FilteringContextObject ctx,
        double l2Probability,
        string textSample,
        int totalHits,
        CancellationToken ct,
        double? continuousGatePrior = null)
    {
        var snapshot = _policyProvider?.Invoke();
        // Magen 2.5.1 Continuous Gray-Scale Prior Fusion:
        // Preserves exact shades of gray (0.05..0.95) from the Unified Fast-Access Gate + Site Reputation
        // instead of collapsing everything between 0.15 and 0.85 into a flat 0.50!
        // Magen 2.6 Multi-Spectrum Envelope: convert [0..1] probability cleanly to signed [-1..+1] prior
        // (0.50 neutral probability -> 0.00 signed prior; 0.72 warm gray -> +0.44; 0.15 clean -> -0.70).
        double rawProb = continuousGatePrior.HasValue && double.IsFinite(continuousGatePrior.Value)
            ? continuousGatePrior.Value
            : ctx.PriorProbability;
        var envelope = new PipelineEvidenceEnvelope(rawProb, snapshot, "Phase1_Gate");
        envelope.ApplyStageEvidence(SourceLayer.HeuristicHIL, l2Probability, 0.72, ComputeCostTier.L2DomText, "L2_TextScoring");
        double domainPrior = envelope.SignedDomainPrior;

        var signalCtx = StageSignalContext.FromSnapshot(
            snapshot,
            domainReputationPrior: domainPrior,
            l2TextRiskScore: l2Probability);

        var fusion = PipelinePriorFusion.FuseLogOdds(in signalCtx, snapshot);

        if (fusion.Decision == PriorFusionDecision.FastExitAllow)
        {
            return UnifiedVerdict.CreateAllow(
                ctx.RequestId, SourceLayer.HeuristicHIL, fusion.FusedProbability);
        }

        if (fusion.Decision == PriorFusionDecision.FastExitBlock)
        {
            return UnifiedVerdict.CreateBlock(
                ctx.RequestId, SourceLayer.HeuristicHIL, fusion.FusedProbability,
                Constants.VerdictSeverityThresholdBlock, ReasonCode.ThresholdBlock);
        }

        // Consult DualScoringEngine when available to short-circuit clear positive/negative context.
        if (_dualScoring is not null && !string.IsNullOrWhiteSpace(textSample))
        {
            var dual = _dualScoring.Scan(textSample);
            if (dual.Verdict == DualScoringEngine.Verdict.Block)
            {
                return UnifiedVerdict.CreateBlock(
                    ctx.RequestId, SourceLayer.HeuristicHIL, Math.Max(l2Probability, fusion.EffectiveThreshold),
                    Constants.VerdictSeverityThresholdBlock, ReasonCode.ThresholdBlock);
            }
            // INSP-04: Do not let a 4 KB prefix DualScoring Allow override full-body hits or elevated priors (>= 0.70).
            if (dual.Verdict == DualScoringEngine.Verdict.Allow && totalHits == 0 && rawProb < 0.70)
            {
                return UnifiedVerdict.CreateAllow(
                    ctx.RequestId, SourceLayer.HeuristicHIL, Math.Min(l2Probability, 0.15));
            }
        }

        bool aiErrored = false;
        // INSP-04: Honor Multi-Spectrum envelope budget (TealLowRisk skips L4 Text AI).
        if (!envelope.CurrentBudget.SkipL4TextAi && _aiChannel is not null && !string.IsNullOrWhiteSpace(textSample))
        {
            try
            {
                // Magen 3.2 [R2-P0-03] & [R17-P0-02]: Preserve ctx.Url untouched and pass real extracted
                // UTF-8 page body TextSample, calibrated EffectiveBlockThreshold, and Halachic Intensity
                // via IAiInferenceChannel.InferJobAsync (never overwrite Url or hardcode intensity=50!).
                var sanitizedTextSample = textSample.Length > 8192 ? textSample.Substring(0, 8192) : textSample;
                byte activeIntensity = snapshot is not null
                    ? (byte)Math.Clamp((int)Math.Round(snapshot.Intensity), 0, 100)
                    : (ctx.Intensity ?? (byte)50);
                float priorLogOdds = (float)PipelinePriorFusion.Logit(Math.Clamp(fusion.FusedProbability, 0.01, 0.99));
                float effectiveThreshold = (float)Math.Clamp(fusion.EffectiveThreshold, 0.05, 0.95);
                var aiJob = new AiInspectionJob(
                    RequestId: ctx.RequestId,
                    Url: ctx.Url,
                    Utf8TextSample: Encoding.UTF8.GetBytes(sanitizedTextSample),
                    PriorLogOdds: priorLogOdds,
                    EffectiveBlockThreshold: effectiveThreshold,
                    Intensity: activeIntensity);
                var aiVerdict = await _aiChannel.InferJobAsync(aiJob, ct);
                if (aiVerdict is { } v)
                {
                    if (v.Directive == ActionDirective.BlockConnection || v.ProbabilityScore >= fusion.EffectiveThreshold)
                    {
                        return UnifiedVerdict.CreateBlock(
                            ctx.RequestId, SourceLayer.AiModel, v.ProbabilityScore,
                            Constants.VerdictSeverityThresholdBlock, ReasonCode.ThresholdBlock);
                    }
                    return UnifiedVerdict.CreateAllow(
                        ctx.RequestId, SourceLayer.AiModel, v.ProbabilityScore);
                }
            }
            catch (OperationCanceledException) { throw; }
            catch
            {
                aiErrored = true;
            }
        }

        // No AI channel available, AI skipped by TealLowRisk, or AI errored: respect DenyBiasOnGrayZone / threshold.
        bool denyOnGray = snapshot?.Ai.DenyBiasOnGrayZone ?? false;
        if (denyOnGray || fusion.FusedProbability >= fusion.EffectiveThreshold)
        {
            // INSP-05: Surface FailClosedError when L4 AI threw an exception under deny-bias or threshold breach.
            return UnifiedVerdict.CreateBlock(
                ctx.RequestId,
                SourceLayer.HeuristicHIL,
                fusion.FusedProbability,
                aiErrored ? Constants.VerdictSeverityFailClosed : Constants.VerdictSeverityGraySafeDefault,
                aiErrored ? ReasonCode.FailClosedError : ReasonCode.SafeDefaultOverload);
        }

        return UnifiedVerdict.CreateAllow(
            ctx.RequestId, SourceLayer.HeuristicHIL, fusion.FusedProbability);
    }

    internal void ReportFeedback(string url, UnifiedVerdict verdict,
        ReasonCode decisionReason, double probability)
    {
        if (_feedback is null || string.IsNullOrEmpty(url)) return;

        if (decisionReason is ReasonCode.GrayEscalation or ReasonCode.SafeDefaultOverload or ReasonCode.FailClosedError)
            return;

        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || string.IsNullOrEmpty(uri.Host))
            return;

        var host = uri.Host.TrimEnd('.');
        var isRoot = (string.IsNullOrEmpty(uri.AbsolutePath) || uri.AbsolutePath == "/")
            && string.IsNullOrEmpty(uri.Query);

        if (verdict.Directive == ActionDirective.BlockConnection)
        {
            if (IsMultiTenantHost(host)) return;

            if (isRoot && probability >= DomainRootBlockMinProb)
            {
                _feedback.Report(host, ActionDirective.BlockConnection);
                return;
            }

            if (_blockedPathsByHost.Count >= MaxTrackedHosts && !_blockedPathsByHost.ContainsKey(host))
                _blockedPathsByHost.Clear();

            var paths = _blockedPathsByHost.GetOrAdd(host, _ => new HashSet<string>(StringComparer.OrdinalIgnoreCase));
            bool shouldReportDomainBlock;
            lock (paths)
            {
                if (paths.Count < DomainBlockSubpageThreshold)
                    paths.Add(uri.AbsolutePath);
                shouldReportDomainBlock = paths.Count >= DomainBlockSubpageThreshold;
            }

            if (shouldReportDomainBlock)
                _feedback.Report(host, ActionDirective.BlockConnection);

            return;
        }

        if (verdict.Directive == ActionDirective.Allow && isRoot && !_blockedPathsByHost.ContainsKey(host))
        {
            _feedback.Report(host, ActionDirective.Allow);
        }
    }

    internal static bool IsMultiTenantHost(string host)
    {
        if (MultiTenantSuffixes.Contains(host)) return true;

        var dot = host.IndexOf('.');
        while (dot > 0 && dot < host.Length - 1)
        {
            var suffix = host[(dot + 1)..];
            if (MultiTenantSuffixes.Contains(suffix)) return true;
            dot = host.IndexOf('.', dot + 1);
        }

        return false;
    }
}
