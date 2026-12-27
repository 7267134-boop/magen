namespace Magen.AI;

using System.Collections.Concurrent;
using System.Text;
using Magen.Shared;

/// <summary>
/// MULTIMODAL ANALYZER REGISTRY (Magen 2.3 — 1C-BUG-02 Cross-Stage Prior Propagation).
/// Single dispatch point for Text / Image / Video evidence so the policy layer
/// can route multimodal payloads to IAiInferenceChannel with clamped log-odds
/// Bayesian prior fusion and neutral fallback.
/// </summary>
internal enum Modality : byte { Text = 0, Image = 1, Video = 2 }

internal sealed record MultimodalEvidence(
    Modality Modality,
    double LikelihoodRatio, // 1.0 = neutral
    bool IsDecisive,
    ActionDirective? DecisiveAction,
    string AnalyzerId);

internal interface IMultimodalAnalyzer
{
    Modality Modality { get; }
    string AnalyzerId { get; }
    bool IsReady { get; }

    /// <summary>Analyze raw bytes for the modality. Must not throw on malformed input.</summary>
    MultimodalEvidence Analyze(ReadOnlySpan<byte> payload);
}

internal interface IAsyncMultimodalAnalyzer : IMultimodalAnalyzer
{
    /// <summary>Asynchronously analyze raw bytes for the modality via IPC.</summary>
    Task<MultimodalEvidence> AnalyzeAsync(ReadOnlyMemory<byte> payload, CancellationToken ct);

    /// <summary>
    /// Asynchronously analyze raw bytes with cross-stage <see cref="StageSignalContext"/>
    /// prior propagation and clamped log-odds threshold shifting (1C-BUG-02).
    /// </summary>
    Task<MultimodalEvidence> AnalyzeAsync(
        ReadOnlyMemory<byte> payload,
        StageSignalContext signalContext,
        CancellationToken ct) => AnalyzeAsync(payload, ct);
}

/// <summary>
/// Neutral analyzer returned by the registry when nothing is registered/ready.
/// </summary>
internal sealed class NeutralMultimodalAnalyzer : IMultimodalAnalyzer
{
    public static readonly NeutralMultimodalAnalyzer Instance = new(Modality.Text);
    public static NeutralMultimodalAnalyzer For(Modality m) => new(m);

    private NeutralMultimodalAnalyzer(Modality m) => Modality = m;
    public Modality Modality { get; }
    public string AnalyzerId => "neutral";
    public bool IsReady => false;

    public MultimodalEvidence Analyze(ReadOnlySpan<byte> payload) =>
        new(Modality, LikelihoodRatio: 1.0, IsDecisive: false,
            DecisiveAction: null, AnalyzerId);
}

/// <summary>
/// Production multimodal analyzer that routes Text, Image, and Video frame requests
/// to IAiInferenceChannel with cross-stage prior propagation via <see cref="PipelinePriorFusion"/>
/// (1C-BUG-02: no sync-over-async deadlock, no raw video UTF-8 decoding, clamped log-odds LR).
/// </summary>
internal sealed class IpcMultimodalAnalyzer : IAsyncMultimodalAnalyzer
{
    private readonly IAiInferenceChannel _channel;
    private readonly Func<bool> _isReady;
    private readonly IUnifiedPolicyProvider? _policyProvider;
    private readonly bool _failClosedOnTimeout;

    public IpcMultimodalAnalyzer(
        Modality modality,
        IAiInferenceChannel channel,
        string analyzerId,
        Func<bool>? isReady = null,
        IUnifiedPolicyProvider? policyProvider = null,
        bool failClosedOnTimeout = false)
    {
        Modality = modality;
        _channel = channel ?? throw new ArgumentNullException(nameof(channel));
        AnalyzerId = analyzerId;
        _isReady = isReady ?? (() => true);
        _policyProvider = policyProvider;
        _failClosedOnTimeout = failClosedOnTimeout;
    }

    public Modality Modality { get; }
    public string AnalyzerId { get; }
    public bool IsReady => _isReady();

    /// <summary>
    /// Synchronous fallback never performs sync-over-async (.GetAwaiter().GetResult())
    /// to eliminate ThreadPool starvation and deadlocks (1C-BUG-02). Callers requiring
    /// IPC inference must invoke <see cref="AnalyzeAsync(ReadOnlyMemory{byte}, StageSignalContext, CancellationToken)"/>.
    /// </summary>
    public MultimodalEvidence Analyze(ReadOnlySpan<byte> payload)
    {
        if (payload.IsEmpty)
            return new MultimodalEvidence(Modality, 1.0, false, null, AnalyzerId);

        return new MultimodalEvidence(
            Modality,
            LikelihoodRatio: 1.0,
            IsDecisive: false,
            DecisiveAction: null,
            AnalyzerId: AnalyzerId + ":async-required");
    }

    public Task<MultimodalEvidence> AnalyzeAsync(
        ReadOnlyMemory<byte> payload,
        CancellationToken ct) =>
        AnalyzeAsync(payload, StageSignalContext.FromSnapshot(_policyProvider?.Current), ct);

    public async Task<MultimodalEvidence> AnalyzeAsync(
        ReadOnlyMemory<byte> payload,
        StageSignalContext signalContext,
        CancellationToken ct)
    {
        if (payload.IsEmpty)
            return new MultimodalEvidence(Modality, 1.0, false, null, AnalyzerId);

        var snapshot = _policyProvider?.Current;
        var isVisualModality = Modality is Modality.Image or Modality.Video;

        // What/How/Why (SCR-20261222-05, HIGH-35):
        // - What: Strictly separates Text vs. Vision thresholds and eliminates double-counting of StageSignalContext
        //   and bypass of the Mehadrin 0.12 Vision ceiling.
        // - How: Compute FuseLogOdds ONCE. For Vision (Image/Video), use fusion.EffectiveThreshold directly
        //   (which enforces ComputeVisionBlockThreshold + Mehadrin <= 0.12 hard ceiling). For Text, use
        //   Halachic.TextBlockThreshold0To1 (0.45..0.85) without re-invoking ComputeEffectiveThreshold(signalContext).
        // - Why: Prevents massive false-blocking of clean Hebrew text at Mehadrin (where Vision threshold is 0.105)
        //   and preserves exact single-counted Bayesian prior propagation.
        var fusion = PipelinePriorFusion.FuseLogOdds(in signalContext, snapshot);
        var effectiveThreshold = isVisualModality
            ? fusion.EffectiveThreshold
            : (snapshot is not null
                ? Math.Clamp(snapshot.Halachic.TextBlockThreshold0To1, 0.45, 0.85)
                : Math.Clamp(
                    HalachicModestyProfile.ComputeCanonicalTextThreshold0To1(
                        (double.IsFinite(signalContext.PolicySensitivity) ? Math.Clamp(signalContext.PolicySensitivity, 0.0, 1.0) : 0.50) * 100.0),
                    0.45, 0.85));
        var priorLogOdds = (float)fusion.FusedLogOdds;
        var thresholdFloat = (float)effectiveThreshold;

        var requestId = Guid.NewGuid();
        UnifiedVerdict? verdict;

        // What/How/Why (SCR-20261222-05, HIGH-35 / Shabbat Council Hardening):
        // Derive activeIntensity from signalContext.PolicySensitivity when snapshot is null so
        // thresholdFloat and activeIntensity sent over RingProtocol v2 stay coherent.
        var activeIntensity = snapshot is not null
            ? (int)Math.Clamp(Math.Round(snapshot.Intensity), 0, 100)
            : (int)Math.Clamp(
                Math.Round((double.IsFinite(signalContext.PolicySensitivity)
                    ? Math.Clamp(signalContext.PolicySensitivity, 0.0, 1.0)
                    : 0.50) * 100.0),
                0, 100);

        if (_channel is MmfRingBufferChannel mmf)
        {
            // 1C-BUG-02 + Magen 3.2 [R2-P0-03]: Propagate active Halachic intensity (0..100)
            // for both visual (7-tier Vision) and text (DictaBERT v2) RingProtocol v2 jobs.
            verdict = isVisualModality
                ? await mmf.InferImageAsync(requestId, payload, ct, priorLogOdds, thresholdFloat, activeIntensity)
                    .ConfigureAwait(false)
                : await mmf.InferTextAsync(requestId, Encoding.UTF8.GetString(payload.Span), ct, priorLogOdds, thresholdFloat, activeIntensity)
                    .ConfigureAwait(false);
        }
        else if (_channel is RingBufferChannel ring)
        {
            if (isVisualModality)
            {
                verdict = await ring.InferImageAsync(requestId, payload, ct).ConfigureAwait(false);
            }
            else
            {
                var textJob = FilteringContextObject.Create(
                    pid: 0,
                    url: Encoding.UTF8.GetString(payload.Span),
                    isHeadless: false) with
                {
                    PriorProbability = fusion.FusedProbability,
                    EffectiveBlockThreshold = effectiveThreshold,
                    Intensity = (byte)Math.Clamp(activeIntensity, 0, 100)
                };
                verdict = await ring.InferAsync(textJob, ct).ConfigureAwait(false);
            }
        }
        else if (isVisualModality)
        {
            // SCR-20261225-14 (MED-50): Route visual modalities (Image/Video) to InferImageAsync on any
            // custom IAiInferenceChannel wrapper instead of passing a dummy "image://payload/..." text job to InferAsync.
            verdict = await _channel.InferImageAsync(
                requestId, payload, ct, priorLogOdds, thresholdFloat, activeIntensity)
                .ConfigureAwait(false);
        }
        else
        {
            var job = FilteringContextObject.Create(
                pid: 0,
                url: Encoding.UTF8.GetString(payload.Span),
                isHeadless: false) with
            {
                RequestId = requestId,
                PriorProbability = fusion.FusedProbability,
                EffectiveBlockThreshold = effectiveThreshold,
                Intensity = (byte)Math.Clamp(activeIntensity, 0, 100)
            };
            verdict = await _channel.InferAsync(job, ct).ConfigureAwait(false);
        }

        if (verdict is null)
        {
            if (_failClosedOnTimeout)
            {
                return new MultimodalEvidence(
                    Modality,
                    LikelihoodRatio: 100.0,
                    IsDecisive: true,
                    DecisiveAction: ActionDirective.BlockConnection,
                    AnalyzerId: AnalyzerId + ":timeout-failclosed");
            }
            return new MultimodalEvidence(
                Modality,
                LikelihoodRatio: 1.0,
                IsDecisive: false,
                DecisiveAction: null,
                AnalyzerId: AnalyzerId + ":timeout");
        }

        var rawProb = double.IsFinite(verdict.ProbabilityScore)
            ? verdict.ProbabilityScore
            : (verdict.Directive == ActionDirective.BlockConnection ? 0.999 : 0.5);
        var prob = Math.Clamp(rawProb, 1e-4, 1.0 - 1e-4);

        // 1C-BUG-02: Mathematically valid clamped log-odds likelihood ratio
        // (replaces unbounded posterior-odds prob/(1-prob) and fuses with upstream prior).
        var modelLlr = Math.Clamp(PipelinePriorFusion.Logit(prob), -4.5, 4.5);
        var clampedLr = Math.Exp(modelLlr);

        var combinedLogOdds = Math.Clamp(fusion.FusedLogOdds + modelLlr, -8.0, 8.0);
        var combinedProb = PipelinePriorFusion.Sigmoid(combinedLogOdds);
        // What/How/Why (SCR-20261222-05, HIGH-34):
        // - What: Honors explicit ActionDirective.BlockConnection from VisionScorer/TextScorer in isDecisiveBlock.
        // - How: Short-circuits isDecisiveBlock = true when verdict.Directive == ActionDirective.BlockConnection.
        // - Why: Eliminates Fail-Open downgrading when VisionScorer blocks by perClassMaxProb or modestWomenPolicy
        //   with a weighted probability score below effectiveThreshold.
        var isDecisiveBlock = verdict.Directive == ActionDirective.BlockConnection
            || verdict.Reason == ReasonCode.FailClosedError
            || prob >= effectiveThreshold
            || combinedProb >= effectiveThreshold;

        return new MultimodalEvidence(
            Modality,
            LikelihoodRatio: clampedLr,
            IsDecisive: isDecisiveBlock,
            DecisiveAction: isDecisiveBlock ? ActionDirective.BlockConnection : null,
            AnalyzerId: AnalyzerId);
    }
}

internal sealed class MultimodalRouter
{
    private readonly ConcurrentDictionary<Modality, IMultimodalAnalyzer> _analyzers = new();
    private readonly bool _failClosedOnUnavailable;

    public MultimodalRouter(bool failClosedOnUnavailable = false)
    {
        _failClosedOnUnavailable = failClosedOnUnavailable;
    }

    private MultimodalEvidence BuildUnavailableEvidence(Modality modality, ReadOnlySpan<byte> payload, string suffix)
    {
        if (_failClosedOnUnavailable)
        {
            return new MultimodalEvidence(
                modality,
                LikelihoodRatio: 100.0,
                IsDecisive: true,
                DecisiveAction: ActionDirective.BlockConnection,
                AnalyzerId: suffix);
        }
        return NeutralMultimodalAnalyzer.For(modality).Analyze(payload);
    }

    /// <summary>Registers/replaces the analyzer for a modality (DI composition time).</summary>
    public MultimodalRouter Register(IMultimodalAnalyzer analyzer)
    {
        ArgumentNullException.ThrowIfNull(analyzer);
        _analyzers[analyzer.Modality] = analyzer;
        return this;
    }

    public bool HasServing(Modality modality) =>
        _analyzers.TryGetValue(modality, out var a) && a.IsReady;

    /// <summary>
    /// Dispatch with neutral fallback. Never throws: engine exceptions are
    /// contained here and surface as neutral evidence + degraded flag in the ID.
    /// </summary>
    public MultimodalEvidence Analyze(Modality modality, ReadOnlySpan<byte> payload)
    {
        if (!_analyzers.TryGetValue(modality, out var analyzer) || !analyzer.IsReady)
            return BuildUnavailableEvidence(modality, payload, "unavailable:failclosed");

        try
        {
            return analyzer.Analyze(payload);
        }
        catch (Exception)
        {
            return _failClosedOnUnavailable
                ? new MultimodalEvidence(modality, 100.0, true, ActionDirective.BlockConnection, analyzer.AnalyzerId + ":error-failclosed")
                : new MultimodalEvidence(modality, 1.0, false, null, analyzer.AnalyzerId + ":error");
        }
    }

    /// <summary>
    /// Async dispatch with neutral or fail-closed fallback for non-blocking IPC routing, preserving the
    /// analyzer's default <see cref="StageSignalContext"/> snapshot (AI-14 / Wave43 G6).
    /// </summary>
    public async Task<MultimodalEvidence> AnalyzeAsync(
        Modality modality,
        ReadOnlyMemory<byte> payload,
        CancellationToken ct)
    {
        if (!_analyzers.TryGetValue(modality, out var analyzer) || !analyzer.IsReady)
            return BuildUnavailableEvidence(modality, payload.Span, "unavailable:failclosed");

        try
        {
            if (analyzer is IAsyncMultimodalAnalyzer asyncAnalyzer)
                return await asyncAnalyzer.AnalyzeAsync(payload, ct).ConfigureAwait(false);

            return analyzer.Analyze(payload.Span);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception)
        {
            return _failClosedOnUnavailable
                ? new MultimodalEvidence(modality, 100.0, true, ActionDirective.BlockConnection, analyzer.AnalyzerId + ":error-failclosed")
                : new MultimodalEvidence(modality, 1.0, false, null, analyzer.AnalyzerId + ":error");
        }
    }

    /// <summary>
    /// Async dispatch carrying upstream <see cref="StageSignalContext"/> into L4 AI
    /// for cross-stage prior propagation (1C-BUG-02 / Wave43 G6).
    /// </summary>
    public async Task<MultimodalEvidence> AnalyzeAsync(
        Modality modality,
        ReadOnlyMemory<byte> payload,
        StageSignalContext signalContext,
        CancellationToken ct)
    {
        if (!_analyzers.TryGetValue(modality, out var analyzer) || !analyzer.IsReady)
            return BuildUnavailableEvidence(modality, payload.Span, "unavailable:failclosed");

        try
        {
            if (analyzer is IAsyncMultimodalAnalyzer asyncAnalyzer)
                return await asyncAnalyzer.AnalyzeAsync(payload, signalContext, ct).ConfigureAwait(false);

            return analyzer.Analyze(payload.Span);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception)
        {
            return _failClosedOnUnavailable
                ? new MultimodalEvidence(modality, 100.0, true, ActionDirective.BlockConnection, analyzer.AnalyzerId + ":error-failclosed")
                : new MultimodalEvidence(modality, 1.0, false, null, analyzer.AnalyzerId + ":error");
        }
    }
}

internal delegate MultimodalEvidence PayloadHandler(ReadOnlySpan<byte> payload);

internal sealed class DelegateMultimodalAnalyzer : IMultimodalAnalyzer
{
    private readonly PayloadHandler? _impl;

    public DelegateMultimodalAnalyzer(Modality modality, string id, bool isReady,
        PayloadHandler? impl = null)
    {
        Modality = modality;
        AnalyzerId = id;
        IsReady = isReady;
        _impl = impl;
    }

    public Modality Modality { get; }
    public string AnalyzerId { get; }
    public bool IsReady { get; }

    public MultimodalEvidence Analyze(ReadOnlySpan<byte> payload)
        => _impl is null ? new MultimodalEvidence(Modality, 1.0, false, null, AnalyzerId) : _impl(payload);
}
