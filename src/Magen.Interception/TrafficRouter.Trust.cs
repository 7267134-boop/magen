namespace Magen.Interception;

using Magen.Shared;

internal static partial class TrafficRouter
{
    /// <summary>
    /// TRUST-AWARE ROUTING (Magen 2.3).
    /// BUG-01 fix: Magen's own PID ALWAYS passes through BEFORE DNS sinkhole or MITM redirect.
    /// TrustedSystem flows bypass deep inspection, PolicyBlocked is dropped.
    /// </summary>
    public static (RouteAction Action, TrafficTrust Trust) RouteWithTrust(
        in FlowInfo flow, in TrustDecision trust)
    {
        // BUG-01 fix: Magen's own outbound traffic (DNS upstream, MITM upstream) MUST NEVER self-intercept.
        if (flow.ProcessId != 0 && flow.ProcessId == SelfPid)
            return (RouteAction.PassThrough, TrafficTrust.TrustedSystem);

        // Policy denial outranks everything (dedicated action — never abuses DropQuic).
        if (trust.Trust == TrafficTrust.PolicyBlocked)
            return (RouteAction.PolicyDrop, TrafficTrust.PolicyBlocked);

        var action = Route(flow);

        bool isTrustedBypass = trust.Trust == TrafficTrust.TrustedSystem
            && trust.Action == TrustAction.BypassDeepInspection;

        // Trusted-system web traffic skips the MITM redirect entirely:
        // "updates and trusted activity should bypass deep inspection".
        // KnownApplication MUST NOT bypass MITM redirect here.
        if (isTrustedBypass && action == RouteAction.RedirectToMitm)
            return (RouteAction.PassThrough, TrafficTrust.TrustedSystem);

        // INT-11: Untrusted/Unknown/KnownApplication headless processes on HTTP/HTTPS MUST NOT bypass MITM.
        if (flow.IsTcp &&
            flow.DestPort is HttpPort or HttpsPort &&
            action == RouteAction.PassThrough &&
            !isTrustedBypass)
        {
            action = RouteAction.RedirectToMitm;
        }

        return (action, MapFlowTrust(flow, trust));
    }

    private static TrafficTrust MapFlowTrust(in FlowInfo flow, in TrustDecision decision)
        => decision.Trust switch
        {
            TrafficTrust.TrustedSystem => TrafficTrust.TrustedSystem, // INT-19: preserve TrustedSystem on non-MITM routes
            TrafficTrust.KnownApplication => TrafficTrust.KnownApplication,
            _ => flow.IsHeadless ? TrafficTrust.Unknown : TrafficTrust.UntrustedWeb
        };
}
