namespace Magen.Shared;

/// <summary>
/// TRAFFIC TRUST MODEL ✦ (docs/ARCHITECTURE_ASSESSMENT.md G1/G2/G7).
///
/// CORE SAFETY RULE: trust requires POSITIVE EVIDENCE. Absence of evidence,
/// classification failure, or unknown process ⇒ Unknown ⇒ FULL INSPECTION.
/// Nothing in this model can silently widen bypass surface.
/// </summary>
public enum TrafficTrust : byte
{
    /// <summary>Default for everything unproven — must be routed to inspection.</summary>
    Unknown = 0,

    /// <summary>
    /// OS components / updates / signed enterprise agents. Bypasses DEEP content
    /// inspection but is still audit-recorded and policy-capped (e.g., no browsing).
    /// Requires: path rule match AND signature verification success.
    /// </summary>
    TrustedSystem = 1,

    /// <summary>Recognized legitimate application — metadata-light inspection path.</summary>
    KnownApplication = 2,

    /// <summary>Browsers and unidentified software — full content inspection.</summary>
    UntrustedWeb = 3,

    /// <summary>Explicitly denied by policy regardless of trust evidence.</summary>
    PolicyBlocked = 4
}

/// <summary>The action the router takes given a trust verdict.</summary>
public enum TrustAction : byte
{
    InspectFull = 0,        // MITM + multimodal pipeline (default)
    InspectMetadata = 1,    // L2 domain fast-path only, skip payload heuristics
    BypassDeepInspection = 2,
    Block = 3
}

/// <summary>Immutable trust decision ⟲ invariant #1 (verdicts/decisions immutable).</summary>
public sealed record TrustDecision(
    TrafficTrust Trust,
    TrustAction Action,
    string RuleId,              // provenance for audit; "failsafe" when defaulted
    string Detail = "")
{
    public static TrustDecision FailSafeInspect(string detail = "") =>
        new(TrafficTrust.Unknown, TrustAction.InspectFull, "failsafe", detail);

    public static TrustDecision TrustedSystem(string ruleId, string detail = "") =>
        new(TrafficTrust.TrustedSystem, TrustAction.BypassDeepInspection, ruleId, detail);
}

/// <summary>
/// Abstraction over OS process reputation lookup.
/// Production implementation (P1) wraps WinVerifyTrust + image-path queries;
/// tests supply fakes. The classifier NEVER trusts without this provider
/// confirming a signature ⟲ G7.
/// </summary>
public interface IProcessReputationProvider
{
    /// <summary>Full image path of the process, or null if it exited / access denied.</summary>
    string? GetImagePath(uint pid);

    /// <summary>
    /// Authenticode verification result for an on-disk binary.
    /// null = verification unavailable (counts as NOT verified — fail-safe).
    /// </summary>
    bool? IsSignatureValid(string imagePath);

    /// <summary>Signing publisher subject name, or null.</summary>
    string? GetSignerPublisher(string imagePath);
}

/// <summary>One trust-policy rule from artifacts/config/trust-policy.json ✦.</summary>
public sealed record TrustRule(
    string Id,
    TrustRuleMatchType MatchType,
    string Pattern,             // lowercase path prefix | file name | publisher subject
    TrafficTrust GrantedTrust,  // TrustedSystem, KnownApplication, PolicyBlocked, or UntrustedWeb
    bool RequireSignature = true);

public enum TrustRuleMatchType : byte { PathPrefix = 0, FileNameExact = 1, PublisherExact = 2 }

/// <summary>
/// Trust policy document ⟲ config schema (01.5 layering applies).
/// </summary>
/// <param name="Rules">Ordered list of trust-classification rules.</param>
/// <param name="TrustEnabled">Safety master-switch: when false, ALL rules are ignored ⇒ everything inspects.</param>
public sealed record TrustPolicyDocument(
    List<TrustRule> Rules,
    bool TrustEnabled = true)
{
    public static readonly TrustPolicyDocument AllInspect = new(new List<TrustRule>(), false);
}
