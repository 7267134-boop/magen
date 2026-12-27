namespace Magen.AI;

using System.Threading;
using Magen.Shared;

/// <summary>
/// L4 ADMISSION CONTROL (Magen 2.3 — 1C-BUG-01 &amp; BUG-04).
/// Truth-table implementation of the escalation predicate:
/// escalate iff object is in the gray band AND class eligible AND queue has capacity.
/// Reads live thresholds and MaxInFlight from <see cref="IUnifiedPolicyProvider"/> when wired,
/// uses lock-free Interlocked/CAS on _inFlight, and propagates requestId into SafeDefault.
/// </summary>
internal sealed class AdmissionControl
{
    private readonly FilteringThresholds _thresholds;
    private readonly int _maxInFlight;
    private readonly IUnifiedPolicyProvider? _policyProvider;
    private int _inFlight;

    public int InFlight => Volatile.Read(ref _inFlight);

    public AdmissionControl(
        FilteringThresholds? thresholds = null,
        int maxInFlight = 8,
        IUnifiedPolicyProvider? policyProvider = null)
    {
        if (maxInFlight < 0)
            throw new ArgumentOutOfRangeException(nameof(maxInFlight), "Max in-flight capacity cannot be negative.");

        _thresholds = thresholds ?? new FilteringThresholds();
        _maxInFlight = maxInFlight;
        _policyProvider = policyProvider;
    }

    /// <summary>Gray-eligible element classes (case-insensitive for HTML DOM tagName compatibility, AI-14).</summary>
    public static bool IsClassEligible(string? elementType) =>
        !string.IsNullOrEmpty(elementType) &&
        (elementType.Equals("img", StringComparison.OrdinalIgnoreCase)
         || elementType.Equals("video", StringComparison.OrdinalIgnoreCase)
         || elementType.Equals("iframe", StringComparison.OrdinalIgnoreCase)
         || elementType.Equals("object", StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Escalation decision for one gray-candidate object.
    /// Pass requestId to preserve correlation on SafeDefault verdicts.
    /// </summary>
    public AdmissionDecision Decide(
        double pageProbability,
        string elementType,
        bool headless,
        Guid? requestId = null)
    {
        double blockT;
        double allowT;
        int effectiveMaxInFlight;

        if (_policyProvider is not null)
        {
            var ai = _policyProvider.Current.Ai;
            // SCR-20261225-14 (MED-45): Honor PageBlockThresholdHeadless under IUnifiedPolicyProvider.
            blockT = headless ? ai.PageBlockThresholdHeadless : ai.PageBlockThreshold;
            allowT = headless ? ai.PageAllowThresholdHeadless : ai.PageAllowThresholdGui;
            effectiveMaxInFlight = Math.Max(0, ai.MaxInFlight);
        }
        else
        {
            (blockT, allowT) = _thresholds.For(headless);
            effectiveMaxInFlight = _maxInFlight;
        }

        // AI-14 / SCR-20261225-14 (MED-45): Non-finite probability or thresholds fail closed with severity 8 & prob 1.0.
        if (!double.IsFinite(pageProbability) || !double.IsFinite(blockT) || !double.IsFinite(allowT))
            return AdmissionDecision.FailClosed(ReasonCode.FailClosedError, requestId);

        // Not gray => terminal path handled upstream; admission says "no job".
        if (pageProbability > allowT && pageProbability < blockT
            && IsClassEligible(elementType))
        {
            // Wave43 F7: Lock-free CAS loop so _inFlight NEVER transiently exceeds effectiveMaxInFlight.
            while (true)
            {
                int current = Volatile.Read(ref _inFlight);
                if (current >= effectiveMaxInFlight)
                    return AdmissionDecision.SafeDefault(ReasonCode.SafeDefaultOverload, requestId);

                if (Interlocked.CompareExchange(ref _inFlight, current + 1, current) == current)
                    return AdmissionDecision.Escalate();
            }
        }

        return AdmissionDecision.Terminal(); // deterministic evidence already decisive
    }

    /// <summary>Called when the AI worker returns a verdict (or slot deadline fires).</summary>
    public void Release()
    {
        // Lock-free CAS loop prevents transient negative _inFlight underflow on double-Release.
        while (true)
        {
            var current = Volatile.Read(ref _inFlight);
            if (current <= 0)
                return;

            if (Interlocked.CompareExchange(ref _inFlight, current - 1, current) == current)
                return;
        }
    }
}

internal enum AdmissionKind { Terminal = 0, Escalate = 1, SafeDefaultBlock = 2 }

internal readonly record struct AdmissionDecision(
    AdmissionKind Kind,
    ReasonCode Reason,
    UnifiedVerdict? SafeDefaultVerdict)
{
    public static AdmissionDecision Terminal()
        => new(AdmissionKind.Terminal, ReasonCode.None, null);

    public static AdmissionDecision Escalate()
        => new(AdmissionKind.Escalate, ReasonCode.GrayEscalation, null);

    /// <summary>Fail-closed outcome: severity 8 and probability 1.0 (SCR-20261225-14, MED-45).</summary>
    public static AdmissionDecision FailClosed(ReasonCode reason = ReasonCode.FailClosedError, Guid? requestId = null)
        => new(AdmissionKind.SafeDefaultBlock, reason,
            UnifiedVerdict.CreateBlock(requestId ?? Guid.NewGuid(),
                SourceLayer.None, prob: 1.0,
                severity: Constants.VerdictSeverityFailClosed, reason: reason));

    /// <summary>Saturation outcome: block at reduced severity, flagged for HITL (delegates FailClosedError to severity 8).</summary>
    public static AdmissionDecision SafeDefault(ReasonCode reason, Guid? requestId = null)
        => reason == ReasonCode.FailClosedError
            ? FailClosed(reason, requestId)
            : new(AdmissionKind.SafeDefaultBlock, reason,
                UnifiedVerdict.CreateBlock(requestId ?? Guid.NewGuid(),
                    SourceLayer.None, prob: 0.5,
                    severity: Constants.VerdictSeverityGraySafeDefault, reason: reason));
}
