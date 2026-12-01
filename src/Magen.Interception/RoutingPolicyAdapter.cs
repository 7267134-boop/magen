namespace Magen.Interception;

using Magen.Shared;

/// <summary>
/// Adapter binding TrafficRouter (including trust-aware RouteWithTrust) to the frozen IRoutingPolicy (§3).
/// Thread-safe and lock-free on the hot path.
/// </summary>
internal sealed class RoutingPolicyAdapter : IRoutingPolicy
{
    public static readonly RoutingPolicyAdapter Instance = new(trustClassifier: null);

    private readonly TrustClassifier? _trustClassifier;

    public RoutingPolicyAdapter(TrustClassifier? trustClassifier = null)
    {
        _trustClassifier = trustClassifier;
    }

    public RouteAction Decide(in FlowInfo flow)
    {
        if (_trustClassifier is null)
            return TrafficRouter.Route(in flow);

        var decision = _trustClassifier.Classify(flow.ProcessId, DateTimeOffset.UtcNow.UtcTicks);
        var (action, _) = TrafficRouter.RouteWithTrust(in flow, in decision);
        return action;
    }
}
