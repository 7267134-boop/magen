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
    internal const int MaxTextSampleHeadChars = 8191;
    internal const int MaxTextSampleTailChars = 8192;
    internal const int MaxTextSampleTotalChars = MaxTextSampleHeadChars + 1 + MaxTextSampleTailChars; // 16 KB for NeoDictaBERT 4096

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

    // [SCR-20261222-06 / HIGH-67] Ensure legacy code pages (windows-1255, iso-8859-8) resolve in .NET 10.
    static InspectionPipelineOrchestrator()
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
    }

    public async Task<UnifiedVerdict> ProcessAsync(FilteringContextObject ctx,
        Stream body, CancellationToken ct)
    {
        try
        {
            // [SCR-20261222-06 / CRIT-15]
            // What: Fail closed immediately when the text dictionary failed to load (!DictionaryLoaded).
            // How: Return UnifiedVerdict.CreateBlock with ReasonCode.FailClosedError before any fast-gate/L2 Allow.
            // Why: Prevents missing/corrupt/unsigned dictionaries from silently passing all HTTP text as Allow.
            if (!_scoring.DictionaryLoaded)
            {
                double safeProb = double.IsFinite(ctx.PriorProbability)
                    ? Math.Clamp(ctx.PriorProbability, 0.5, 1.0)
                    : 1.0;
                return UnifiedVerdict.CreateBlock(
                    ctx.RequestId, SourceLayer.StaticRules,
                    prob: safeProb, Constants.VerdictSeverityFailClosed,
                    ReasonCode.FailClosedError);
            }

            // Magen 2.5 Phase 1 Unified Fast-Access Gate check (L1 DNS + Site Reputation + L0.5 Encrypted Cache)
            // BEFORE allocating streaming buffers or running L2/L3/L4 AI!
            double? grayPriorFromGate = null;
            if (_fastAccessGate is not null && !string.IsNullOrWhiteSpace(ctx.Url) &&
                Uri.TryCreate(ctx.Url, UriKind.Absolute, out var fastUri))
            {
                byte activeIntensity = _policyProvider is not null
                    ? (byte)Math.Clamp((int)Math.Round(_policyProvider().Intensity), 0, 100)
                    : (byte)50;
                // [SCR-20261222-06 / HIGH-67] Normalize trailing FQDN dot (example.com. -> example.com).
                var fastDecision = _fastAccessGate.EvaluateUrlFast(fastUri.Host.TrimEnd('.'), fastUri.PathAndQuery, activeIntensity);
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

            // [SCR-20261222-06 / HIGH-67]
            // What: Sniff BOM / <meta charset=...> (windows-1255, iso-8859-8, utf-16, utf-8), stream via the
            //       5-parameter CountFlaggedWordsStreaming overload (isFinal: false in loop, isFinal: true at EOF),
            //       normalize trailing dot on host, and never record transient error verdicts to _fastAccessGate.
            // How: Read initial chunk before creating Decoder, detect charset, rent appropriately sized charBuf,
            //      pass carryScannedLen across chunks, and guard RecordVerdictFeedback against FailClosedError/SafeDefaultOverload.
            // Why: Fixes Hebrew legacy-charset corruption, chunk-boundary HTML entity splitting, trailing-dot fast-path
            //      bypass, and reputation poisoning of clean sites on transient AI timeouts.
            var byteBuf = System.Buffers.ArrayPool<byte>.Shared.Rent(8192);
            char[]? charBuf = null;
            try
            {
                var carry = string.Empty;
                int carryScannedLen = 0;
                var seenPatterns = new HashSet<int>();
                var totalHits = 0;
                long totalBytes = 0;
                // Magen 3.3 P0: 16 KB Head+Tail sampling (8 KB Head + 8 KB rolling Tail) for NeoDictaBERT 4096.
                var headBuilder = new StringBuilder(MaxTextSampleHeadChars);
                var tailBuilder = new StringBuilder(MaxTextSampleTailChars);

                static void AppendHeadTail(StringBuilder head, StringBuilder tailBuf, ReadOnlySpan<char> chunk)
                {
                    if (chunk.IsEmpty) return;
                    int offset = 0;
                    if (head.Length < MaxTextSampleHeadChars)
                    {
                        int take = Math.Min(chunk.Length, MaxTextSampleHeadChars - head.Length);
                        head.Append(chunk.Slice(0, take));
                        offset = take;
                    }
                    if (offset < chunk.Length)
                    {
                        int remLen = chunk.Length - offset;
                        if (remLen >= MaxTextSampleTailChars)
                        {
                            tailBuf.Clear();
                            tailBuf.Append(chunk.Slice(chunk.Length - MaxTextSampleTailChars, MaxTextSampleTailChars));
                        }
                        else
                        {
                            int overflow = (tailBuf.Length + remLen) - MaxTextSampleTailChars;
                            if (overflow > 0)
                                tailBuf.Remove(0, overflow);
                            tailBuf.Append(chunk.Slice(offset, remLen));
                        }
                    }
                }

                int firstRead = await body.ReadAsync(byteBuf.AsMemory(0, 8192), ct);
                int bomLen = 0;
                Encoding encoding = firstRead > 0
                    ? SniffEncoding(byteBuf.AsSpan(0, firstRead), out bomLen)
                    : Encoding.UTF8;

                charBuf = System.Buffers.ArrayPool<char>.Shared.Rent(
                    Math.Max(encoding.GetMaxCharCount(8192), 8192));
                var decoder = encoding.GetDecoder();

                int read = firstRead;
                int startOffset = bomLen;
                while (read > 0)
                {
                    totalBytes += read;
                    int byteCount = read - startOffset;
                    if (byteCount > 0)
                    {
                        var chars = decoder.GetChars(byteBuf, startOffset, byteCount, charBuf, 0, flush: false);
                        if (chars > 0)
                        {
                            var chunkSpan = charBuf.AsSpan(0, chars);
                            totalHits += _scoring.CountFlaggedWordsStreaming(
                                chunkSpan, ref carry, seenPatterns, isFinal: false, ref carryScannedLen);
                            AppendHeadTail(headBuilder, tailBuilder, chunkSpan);
                        }
                    }
                    startOffset = 0;
                    read = await body.ReadAsync(byteBuf.AsMemory(0, 8192), ct);
                }

                var tail = decoder.GetChars(byteBuf, 0, 0, charBuf, 0, flush: true);
                var finalSpan = tail > 0 ? charBuf.AsSpan(0, tail) : ReadOnlySpan<char>.Empty;
                totalHits += _scoring.CountFlaggedWordsStreaming(
                    finalSpan, ref carry, seenPatterns, isFinal: true, ref carryScannedLen);
                if (tail > 0)
                    AppendHeadTail(headBuilder, tailBuilder, finalSpan);

                string combinedSample = tailBuilder.Length == 0
                    ? headBuilder.ToString()
                    : string.Concat(headBuilder.ToString(), "\n", tailBuilder.ToString());

                var clampedBytes = (int)Math.Clamp(totalBytes, 1L, int.MaxValue);
                var pts = _scoring.PageDensityPoints(totalHits, clampedBytes);
                var decision = _scoring.Decide(pts, ctx.IsHeadless);

                UnifiedVerdict verdict;
                if (decision.Directive == ActionDirective.BlockConnection)
                {
                    verdict = UnifiedVerdict.CreateBlock(
                        ctx.RequestId, SourceLayer.HeuristicHIL, decision.Probability,
                        decision.Reason == ReasonCode.FailClosedError
                            ? Constants.VerdictSeverityFailClosed
                            : Constants.VerdictSeverityThresholdBlock,
                        decision.Reason == ReasonCode.FailClosedError
                            ? ReasonCode.FailClosedError
                            : ReasonCode.ThresholdBlock);
                }
                else if (decision.Directive == ActionDirective.Allow &&
                         !(double.IsFinite(grayPriorFromGate ?? ctx.PriorProbability) && (grayPriorFromGate ?? ctx.PriorProbability) >= 0.75))
                {
                    verdict = UnifiedVerdict.CreateAllow(
                        ctx.RequestId, SourceLayer.HeuristicHIL, decision.Probability);
                }
                else
                {
                    // BUG-07 + INSP-04 fix: Gray Band (and elevated Phase 1 gate priors >= 0.75) fuse
                    // via PipelineEvidenceEnvelope + PipelinePriorFusion + DualScoringEngine / L4 AI.
                    verdict = await ResolveGrayBandAsync(ctx, decision.Probability, combinedSample, totalHits, ct, grayPriorFromGate);
                }

                // INSP-11: Pass final verdict.Reason & verdict.ProbabilityScore so L4 AI blocks feed back to DNS.
                ReportFeedback(ctx.Url, verdict, verdict.Reason, verdict.ProbabilityScore);
                if (_fastAccessGate is not null &&
                    verdict.Reason is not (ReasonCode.GrayEscalation or ReasonCode.SafeDefaultOverload or ReasonCode.FailClosedError) &&
                    !string.IsNullOrWhiteSpace(ctx.Url) &&
                    Uri.TryCreate(ctx.Url, UriKind.Absolute, out var fbUri))
                {
                    byte activeIntensity = _policyProvider is not null
                        ? (byte)Math.Clamp((int)Math.Round(_policyProvider().Intensity), 0, 100)
                        : (byte)50;
                    ComputeCostTier costTier = verdict.Source == SourceLayer.AiModel
                        ? ComputeCostTier.L4OnnxText
                        : ComputeCostTier.L2DomText;
                    _fastAccessGate.RecordVerdictFeedback(
                        fbUri.Host.TrimEnd('.'),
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
                if (charBuf is not null)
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

        double l2RiskForFusion = totalHits > 0
            ? Math.Max(l2Probability, 0.50)
            : l2Probability;
        var signalCtx = StageSignalContext.FromSnapshot(
            snapshot,
            domainReputationPrior: domainPrior,
            l2TextRiskScore: l2RiskForFusion);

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
            // [SCR-20261222-06 / HIGH-65] Do not let DualScoring Allow override ANY L2 TextScoringEngine hit
            // (including 1-2 obfuscated hits that DualScoring missed) or elevated priors (>= 0.70).
            if (dual.Verdict == DualScoringEngine.Verdict.Allow && totalHits == 0 && rawProb < 0.70)
            {
                return UnifiedVerdict.CreateAllow(
                    ctx.RequestId, SourceLayer.HeuristicHIL, Math.Min(l2Probability, 0.15));
            }
        }

        // Magen 3.3 P0 fix: Decouple L4 Text block threshold from Vision's 0.105 Mehadrin cutoff!
        byte activeIntensity = snapshot is not null
            ? (byte)Math.Clamp((int)Math.Round(snapshot.Intensity), 0, 100)
            : (ctx.Intensity ?? (byte)50);
        double textBlockThreshold = snapshot is not null
            ? snapshot.Halachic.TextBlockThreshold0To1
            : HalachicModestyProfile.ComputeCanonicalTextThreshold0To1(activeIntensity);
        textBlockThreshold = Math.Clamp(textBlockThreshold, 0.35, 0.95);

        bool aiErrored = false;
        // INSP-04 / SCR-20261214-17: Honor Multi-Spectrum envelope budget while ensuring EscalateGrayBand runs L4 Text AI.
        bool shouldRunL4TextAi = fusion.Decision == PriorFusionDecision.EscalateGrayBand ||
            (!envelope.CurrentBudget.SkipL4TextAi && envelope.CurrentBand != RiskSpectrumBand.TealLowRisk);
        if (shouldRunL4TextAi && _aiChannel is not null && !string.IsNullOrWhiteSpace(textSample))
        {
            try
            {
                // SCR-20261214-17: Pack Head+Tail UTF-8 within MaxTextSampleTotalChars
                // so Hebrew 2-byte UTF-8 pages preserve BOTH header and footer instead of losing the tail!
                byte[] utf8Payload = PackHeadTailUtf8(textSample, MaxTextSampleTotalChars);
                float priorLogOdds = (float)PipelinePriorFusion.Logit(Math.Clamp(fusion.FusedProbability, 0.01, 0.99));
                float effectiveTextThreshold = (float)textBlockThreshold;
                var aiJob = new AiInspectionJob(
                    RequestId: ctx.RequestId,
                    Url: ctx.Url,
                    Utf8TextSample: utf8Payload,
                    PriorLogOdds: priorLogOdds,
                    EffectiveBlockThreshold: effectiveTextThreshold,
                    Intensity: activeIntensity);
                var aiVerdict = await _aiChannel.InferJobAsync(aiJob, ct);
                if (aiVerdict is { } v)
                {
                    if (v.Directive == ActionDirective.BlockConnection || v.ProbabilityScore >= textBlockThreshold)
                    {
                        return UnifiedVerdict.CreateBlock(
                            ctx.RequestId, SourceLayer.AiModel, v.ProbabilityScore,
                            Constants.VerdictSeverityThresholdBlock, ReasonCode.ThresholdBlock);
                    }
                    return UnifiedVerdict.CreateAllow(
                        ctx.RequestId, SourceLayer.AiModel, v.ProbabilityScore);
                }

                // Null verdict from L4 AI indicates worker timeout/failure -> Fail-Closed!
                aiErrored = true;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                // TimeoutException, internal cancellation, or worker crash -> strict Fail-Closed!
                aiErrored = true;
            }
        }

        // Magen 3.3 P0 Fail-Closed: ANY L4 AI crash, timeout, or null response MUST fail closed (Block),
        // never silently falling through to Allow!
        if (aiErrored)
        {
            return UnifiedVerdict.CreateBlock(
                ctx.RequestId,
                SourceLayer.AiModel,
                Math.Max(0.5, fusion.FusedProbability),
                Constants.VerdictSeverityFailClosed,
                ReasonCode.FailClosedError);
        }

        // No AI channel available or AI skipped by TealLowRisk: respect DenyBiasOnGrayZone / textBlockThreshold.
        bool denyOnGray = snapshot?.Ai.DenyBiasOnGrayZone ?? false;
        if (denyOnGray || fusion.FusedProbability >= textBlockThreshold)
        {
            return UnifiedVerdict.CreateBlock(
                ctx.RequestId,
                SourceLayer.HeuristicHIL,
                fusion.FusedProbability,
                Constants.VerdictSeverityGraySafeDefault,
                ReasonCode.SafeDefaultOverload);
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
                // SCR-20261222-08 / HIGH-54 Round-2 (C1): Forward observedPath to IDnsFeedbackReporter.
                _feedback.Report(host, ActionDirective.BlockConnection, uri.AbsolutePath);
                return;
            }

            // CrossWave INSP-06: Partial eviction (trim 25% lowest-count entries) instead of global Clear()
            // so a throwaway-host flood cannot wipe escalation state for active multi-hit hosts.
            if (_blockedPathsByHost.Count >= MaxTrackedHosts && !_blockedPathsByHost.ContainsKey(host))
            {
                int toEvict = Math.Max(1, MaxTrackedHosts / 4);
                int evicted = 0;
                foreach (var kv in _blockedPathsByHost)
                {
                    if (evicted >= toEvict) break;
                    int cnt;
                    lock (kv.Value) { cnt = kv.Value.Count; }
                    if (cnt <= 1 && _blockedPathsByHost.TryRemove(kv.Key, out _))
                        evicted++;
                }
                if (evicted == 0)
                {
                    foreach (var kv in _blockedPathsByHost)
                    {
                        if (evicted >= toEvict) break;
                        if (_blockedPathsByHost.TryRemove(kv.Key, out _))
                            evicted++;
                    }
                }
            }

            var paths = _blockedPathsByHost.GetOrAdd(host, _ => new HashSet<string>(StringComparer.OrdinalIgnoreCase));
            bool shouldReportDomainBlock;
            lock (paths)
            {
                if (paths.Count < DomainBlockSubpageThreshold)
                    paths.Add(uri.AbsolutePath);
                shouldReportDomainBlock = paths.Count >= DomainBlockSubpageThreshold;
            }

            if (shouldReportDomainBlock)
                _feedback.Report(host, ActionDirective.BlockConnection, uri.AbsolutePath);

            return;
        }

        if (verdict.Directive == ActionDirective.Allow && isRoot && !_blockedPathsByHost.ContainsKey(host))
        {
            _feedback.Report(host, ActionDirective.Allow, uri.AbsolutePath);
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

    private static byte[] PackHeadTailUtf8(string text, int maxBytes)
    {
        byte[] raw = Encoding.UTF8.GetBytes(text);
        if (raw.Length <= maxBytes)
            return raw;

        int headBudget = maxBytes / 2;
        int tailBudget = maxBytes - headBudget;
        while (headBudget > 0 && (raw[headBudget] & 0xC0) == 0x80) headBudget--;
        int tailStart = raw.Length - tailBudget;
        while (tailStart < raw.Length && (raw[tailStart] & 0xC0) == 0x80) tailStart++;
        int tailLen = raw.Length - tailStart;

        byte[] packed = new byte[headBudget + tailLen];
        Buffer.BlockCopy(raw, 0, packed, 0, headBudget);
        Buffer.BlockCopy(raw, tailStart, packed, headBudget, tailLen);
        return packed;
    }

    internal static Encoding SniffEncoding(ReadOnlySpan<byte> firstChunk, out int bomLength)
    {
        bomLength = 0;
        if (firstChunk.Length >= 3 && firstChunk[0] == 0xEF && firstChunk[1] == 0xBB && firstChunk[2] == 0xBF)
        {
            bomLength = 3;
            return Encoding.UTF8;
        }
        if (firstChunk.Length >= 4 && firstChunk[0] == 0xFF && firstChunk[1] == 0xFE && firstChunk[2] == 0x00 && firstChunk[3] == 0x00)
        {
            bomLength = 4;
            return Encoding.UTF32;
        }
        if (firstChunk.Length >= 2 && firstChunk[0] == 0xFF && firstChunk[1] == 0xFE)
        {
            bomLength = 2;
            return Encoding.Unicode;
        }
        if (firstChunk.Length >= 2 && firstChunk[0] == 0xFE && firstChunk[1] == 0xFF)
        {
            bomLength = 2;
            return Encoding.BigEndianUnicode;
        }

        // ASCII-scan first <= 2048 bytes strictly inside <meta ...> tags (skipping HTML comments).
        int scanLen = Math.Min(firstChunk.Length, 2048);
        Span<char> ascii = scanLen <= 512 ? stackalloc char[scanLen] : new char[scanLen];
        for (int i = 0; i < scanLen; i++)
            ascii[i] = firstChunk[i] < 0x80 ? (char)firstChunk[i] : ' ';

        ReadOnlySpan<char> head = ascii;
        int pos = 0;
        while (pos < head.Length)
        {
            int ltRel = head.Slice(pos).IndexOf('<');
            if (ltRel < 0) break;
            int lt = pos + ltRel;

            // Skip HTML comments <!-- ... -->
            if (lt + 3 < head.Length && head[lt + 1] == '!' && head[lt + 2] == '-' && head[lt + 3] == '-')
            {
                int endRel = head.Slice(lt + 4).IndexOf("-->".AsSpan(), StringComparison.Ordinal);
                if (endRel < 0) break;
                pos = lt + 4 + endRel + 3;
                continue;
            }

            if (lt + 5 < head.Length &&
                head.Slice(lt + 1, 4).Equals("meta", StringComparison.OrdinalIgnoreCase) &&
                (char.IsWhiteSpace(head[lt + 5]) || head[lt + 5] == '/'))
            {
                int gtRel = head.Slice(lt + 5).IndexOf('>');
                int tagEnd = gtRel < 0 ? head.Length : lt + 5 + gtRel;
                ReadOnlySpan<char> metaAttrs = head.Slice(lt + 5, tagEnd - (lt + 5));
                int mPos = 0;
                while (mPos < metaAttrs.Length)
                {
                    int rel = metaAttrs.Slice(mPos).IndexOf("charset", StringComparison.OrdinalIgnoreCase);
                    if (rel < 0) break;
                    int p = mPos + rel + 7;
                    while (p < metaAttrs.Length && char.IsWhiteSpace(metaAttrs[p])) p++;
                    if (p < metaAttrs.Length && metaAttrs[p] == '=')
                    {
                        p++;
                        while (p < metaAttrs.Length && char.IsWhiteSpace(metaAttrs[p])) p++;
                        if (p < metaAttrs.Length && metaAttrs[p] is '"' or '\'')
                            p++;
                        int csStart = p;
                        while (p < metaAttrs.Length && (char.IsAsciiLetterOrDigit(metaAttrs[p]) || metaAttrs[p] is '-' or '_'))
                            p++;
                        if (p > csStart)
                        {
                            string csName = new string(metaAttrs.Slice(csStart, p - csStart));
                            if (TryResolveEncoding(csName, out var resolved))
                                return resolved;
                        }
                    }
                    mPos = p;
                }
                pos = gtRel < 0 ? head.Length : tagEnd + 1;
                continue;
            }

            pos = lt + 1;
        }

        return Encoding.UTF8;
    }

    private static bool TryResolveEncoding(string name, out Encoding encoding)
    {
        if (name.Equals("utf-8", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("utf8", StringComparison.OrdinalIgnoreCase))
        {
            encoding = Encoding.UTF8;
            return true;
        }
        if (name.Equals("windows-1255", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("cp1255", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("x-cp1255", StringComparison.OrdinalIgnoreCase))
        {
            encoding = Encoding.GetEncoding(1255);
            return true;
        }
        if (name.Equals("iso-8859-8", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("iso-8859-8-i", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("hebrew", StringComparison.OrdinalIgnoreCase))
        {
            encoding = Encoding.GetEncoding(28598);
            return true;
        }
        if (name.Equals("iso-8859-1", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("latin1", StringComparison.OrdinalIgnoreCase))
        {
            encoding = Encoding.Latin1;
            return true;
        }
        try
        {
            encoding = Encoding.GetEncoding(name);
            return true;
        }
        catch (ArgumentException)
        {
            encoding = Encoding.UTF8;
            return false;
        }
    }
}
