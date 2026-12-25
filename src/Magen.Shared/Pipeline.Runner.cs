namespace Magen.Shared;

/// <summary>
/// Shared mutable context flowing through all stages ✦.
/// Carries FCO identity, accumulated Bayesian evidence, trust decision,
/// and the terminal verdict slot. Not thread-safe BY DESIGN (single funnel thread).
/// </summary>
public sealed class PipelineContext
{
    public FilteringContextObject Fco { get; }
    public ScoringContext Risk { get; }

    /// <summary>L2 domain verdict when known before content inspection.</summary>
    public VerdictKind DomainVerdict { get; set; } = VerdictKind.Unclear;

    /// <summary>Trust decision from Stage 1 ⟲ G1. Defaults to inspect-everything ✦ G2.</summary>
    public TrustDecision Trust { get; set; } =
        new(TrafficTrust.Unknown, TrustAction.InspectFull, "unset");

    /// <summary>Active thresholds used for end-of-funnel classification.</summary>
    public FilteringThresholds Thresholds { get; set; } = new();

    /// <summary>Active borderline policy enforced when the pipeline ends in uncertainty or unresolved AI escalation.</summary>
    public BorderlinePolicy BorderlinePolicy { get; set; } = BorderlinePolicy.AllowWithFlag;

    /// <summary>True when a stage requested L4 AI escalation during pipeline execution.</summary>
    public bool EscalatedToAi { get; internal set; }

    /// <summary>Name of the stage that requested AI escalation, if any.</summary>
    public string? EscalationStageName { get; internal set; }

    /// <summary>Evidence trail for audit/HITL (06.4).</summary>
    public List<(SourceLayer Source, ObjectEvidence Evidence)> Evidence { get; } = new();

    public UnifiedVerdict? FinalVerdict { get; internal set; }

    /// <summary>True when a prior stage decided this request skips deep payload work.</summary>
    public bool BypassDeepInspection =>
        Trust.Action == TrustAction.BypassDeepInspection ||
        DomainVerdict == VerdictKind.Allow;

    public PipelineContext(FilteringContextObject fco)
    {
        Fco = fco;
        Risk = ScoringContext.Create(fco.PriorProbability);
        PageLogOddsInternal = Risk.PageLogOdds;
    }

    public void AddEvidence(SourceLayer source, in ObjectEvidence e) => Evidence.Add((source, e));

    /// <summary>
    /// ⟲ Bayesian log-odds update with proper damping:
    /// ΔlogOdds = DampingFactor * ln(clamp(LR, 1e-6, 1e6)).
    /// Guarantees neutral LR = 1.0 yields ΔlogOdds = 0.0 (no allow bias).
    /// </summary>
    public void ApplyLikelihood(SourceLayer source, double pageLikelihoodRatio,
                                IReadOnlyList<ObjectEvidence> objectEvidences)
    {
        var safePageLr = double.IsNaN(pageLikelihoodRatio) ? 1.0 : pageLikelihoodRatio;
        PageLogOddsInternal += Constants.DampingFactor * Math.Log(Math.Clamp(safePageLr, 1e-6, 1e6));

        foreach (var ev in objectEvidences)
        {
            AddEvidence(source, ev);
            if (!Risk.ObjectScores.TryGetValue(ev.ElementId, out var score))
            {
                score = new ObjectScore
                {
                    ElementId = ev.ElementId,
                    ElementType = ev.ElementType,
                    SourceUrl = ev.SourceUrl
                };
                Risk.ObjectScores[ev.ElementId] = score;
            }
            var safeObjLr = double.IsNaN(ev.LikelihoodRatio) ? 1.0 : ev.LikelihoodRatio;
            score.LogOdds += Constants.DampingFactor * Math.Log(Math.Clamp(safeObjLr, 1e-6, 1e6));
            score.LastUpdatedBy = source;
        }

        Risk.PageLogOdds = PageLogOddsInternal;
        Risk.CompletedStages |= source switch
        {
            SourceLayer.DnsReputation => ScoringContext.StageCompletion.Dns,
            SourceLayer.HeuristicHIL or SourceLayer.StaticRules => ScoringContext.StageCompletion.Hil,
            SourceLayer.AiModel => ScoringContext.StageCompletion.Ai,
            _ => ScoringContext.StageCompletion.None
        };
    }

    private double PageLogOddsInternal;
    public double PageLogOdds => PageLogOddsInternal;
}

/// <summary>Deterministic runner with fail-closed semantics and BorderlinePolicy enforcement ✦.</summary>
public sealed class PipelineRunner
{
    private readonly IPipelineStage[] _stages;
    private readonly BorderlinePolicy? _overrideBorderlinePolicy;

    public PipelineRunner(IEnumerable<IPipelineStage> stages, BorderlinePolicy? borderlinePolicy = null)
    {
        _stages = (stages ?? Array.Empty<IPipelineStage>())
                  .Where(s => s is not null)
                  .OrderBy(s => s.Order).ToArray();
        _overrideBorderlinePolicy = borderlinePolicy;
    }

    public IReadOnlyList<IPipelineStage> Stages => _stages;

    /// <summary>
    /// Executes the chain. NEVER throws — any stage exception becomes a terminal
    /// fail-closed block attached to the context (⟲ CreateFailClosed doctrine).
    /// Cancellation propagates: host shutdown must not be converted to a bypass.
    /// </summary>
    public StageOutcome Run(PipelineContext ctx, CancellationToken ct = default)
    {
        foreach (var stage in _stages)
        {
            ct.ThrowIfCancellationRequested();

            StageOutcome outcome;
            try
            {
                // SHRD-04: Guard null StageOutcome inside try/catch so it fails closed rather than throwing NRE.
                outcome = stage.Process(ctx, ct) ?? StageOutcome.FailClosed(stage.Name);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;                          // caller/host shutdown ≠ filter bypass ✦
            }
            catch (Exception)
            {
                outcome = StageOutcome.FailClosed(stage.Name);   // ⟲ invariant #5 (includes internal stage timeouts)
            }

            switch (outcome.Kind)
            {
                case StageOutcomeKind.TerminalAllow:
                    ctx.FinalVerdict = UnifiedVerdict.CreateAllow(
                        ctx.Fco.RequestId, SourceLayer.HeuristicHIL,
                        ctx.Risk.PageProbability);
                    return outcome;

                case StageOutcomeKind.TerminalBlock:
                    ctx.FinalVerdict = UnifiedVerdict.CreateBlock(
                        ctx.Fco.RequestId, SourceLayer.HeuristicHIL,
                        ctx.Risk.PageProbability,
                        Constants.VerdictSeverityThresholdBlock,
                        outcome.Reason == ReasonCode.None ? ReasonCode.ThresholdBlock : outcome.Reason);
                    return outcome;

                case StageOutcomeKind.FailClosed:
                    ctx.FinalVerdict = UnifiedVerdict.CreateBlock(
                        ctx.Fco.RequestId, SourceLayer.StaticRules,
                        ctx.Risk.PageProbability,
                        Constants.VerdictSeverityFailClosed, ReasonCode.FailClosedError);
                    return outcome;

                case StageOutcomeKind.EscalateAi:
                    // Record escalation and allow downstream AI stages in the chain to resolve it.
                    // If no downstream stage produces a terminal outcome, BorderlinePolicy is enforced below.
                    ctx.EscalatedToAi = true;
                    ctx.EscalationStageName = stage.Name;
                    continue;

                case StageOutcomeKind.Continue:
                default:
                    continue;
            }
        }

        // End-of-funnel resolution ⟲:
        // 1. If probability crosses decisive block/allow thresholds (and wasn't left in unresolved AI escalation),
        //    emit the corresponding terminal verdict.
        // 2. Otherwise (gray/borderline zone or unresolved EscalateAi), enforce BorderlinePolicy strictly.
        // RUNNER CONTRACT: every completed Run() leaves a non-null terminal FinalVerdict on ctx.
        var prob = ctx.Risk.PageProbability;
        var (blockThreshold, allowThreshold) = ctx.Thresholds.For(ctx.Fco.IsHeadless);

        if (prob >= blockThreshold)
        {
            ctx.FinalVerdict = UnifiedVerdict.CreateBlock(
                ctx.Fco.RequestId, SourceLayer.HeuristicHIL, prob,
                Constants.VerdictSeverityThresholdBlock, ReasonCode.ThresholdBlock);
            return new StageOutcome(StageOutcomeKind.TerminalBlock, "end-of-funnel", ReasonCode.ThresholdBlock);
        }

        var policy = _overrideBorderlinePolicy ?? ctx.BorderlinePolicy;

        // SCR-20261225-14 (MED-49): Enforce per-object Risk.ObjectScores >= ObjectBlock before TerminalAllow
        // (unless unresolved AI escalation under BorderlinePolicy.Block already mandates full-connection block).
        if (!(ctx.EscalatedToAi && policy == BorderlinePolicy.Block) && ctx.Risk.ObjectScores.Count > 0)
        {
            Dictionary<string, ActionDirective>? objectVerdicts = null;
            foreach (var kv in ctx.Risk.ObjectScores)
            {
                var score = kv.Value;
                var objProb = score.Probability;
                if (!double.IsFinite(score.LogOdds) || !double.IsFinite(objProb) || objProb >= ctx.Thresholds.ObjectBlock)
                {
                    objectVerdicts ??= new Dictionary<string, ActionDirective>(StringComparer.OrdinalIgnoreCase);
                    objectVerdicts[kv.Key] = score.IntendedAction is ActionDirective.BlurNode or ActionDirective.RemoveNode
                        ? score.IntendedAction.Value
                        : ActionDirective.RemoveNode;
                }
            }

            if (objectVerdicts is not null && objectVerdicts.Count > 0)
            {
                ctx.FinalVerdict = UnifiedVerdict.CreateSurgical(
                    ctx.Fco.RequestId,
                    SourceLayer.HeuristicHIL,
                    prob,
                    objectVerdicts,
                    flagged: ctx.EscalatedToAi || prob > allowThreshold);
                return new StageOutcome(StageOutcomeKind.TerminalAllow, "end-of-funnel-surgical", ReasonCode.GrayEscalation);
            }
        }

        if (!ctx.EscalatedToAi && prob <= allowThreshold)
        {
            ctx.FinalVerdict = UnifiedVerdict.CreateAllow(
                ctx.Fco.RequestId, SourceLayer.HeuristicHIL, prob);
            return new StageOutcome(StageOutcomeKind.TerminalAllow, "end-of-funnel", ReasonCode.ThresholdAllow);
        }

        var stageLabel = ctx.EscalatedToAi
            ? (string.IsNullOrEmpty(ctx.EscalationStageName) ? "ai-escalation-unresolved" : ctx.EscalationStageName)
            : "end-of-funnel";

        switch (policy)
        {
            case BorderlinePolicy.Block:
                ctx.FinalVerdict = UnifiedVerdict.CreateBlock(
                    ctx.Fco.RequestId, SourceLayer.HeuristicHIL, prob,
                    Constants.VerdictSeverityGraySafeDefault, ReasonCode.GrayEscalation);
                return new StageOutcome(StageOutcomeKind.TerminalBlock, stageLabel, ReasonCode.GrayEscalation);

            case BorderlinePolicy.Allow:
                ctx.FinalVerdict = UnifiedVerdict.CreateAllow(
                    ctx.Fco.RequestId, SourceLayer.HeuristicHIL, prob);
                return new StageOutcome(StageOutcomeKind.TerminalAllow, stageLabel, ReasonCode.ThresholdAllow);

            case BorderlinePolicy.AllowWithFlag:
            default:
                ctx.FinalVerdict = new UnifiedVerdict(
                    ctx.Fco.RequestId,
                    UnifiedVerdict.CurrentSchemaVersion,
                    ActionDirective.Allow,
                    SourceLayer.HeuristicHIL,
                    prob,
                    1,
                    Array.Empty<string>(),
                    IsFlagged: true,
                    ReasonCode.GrayEscalation);
                return new StageOutcome(StageOutcomeKind.TerminalAllow, stageLabel, ReasonCode.GrayEscalation);
        }
    }
}
