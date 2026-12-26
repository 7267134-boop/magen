namespace Magen.Shared;

using System.Text.Json;

/// <summary>
/// STAGED PIPELINE ABSTRACTION ✦ (docs/ARCHITECTURE_ASSESSMENT.md §2, G4).
/// Formalizes the mandated stages: identification → trust → metadata/content
/// inspection → multimodal → policy → audit.
///
/// CONTRACTS:
///   • Stages run in ascending Order.
///   • Terminal* outcomes short-circuit the chain (early exit ⟲).
///   • ANY exception inside a stage ⇒ terminal FAIL-CLOSED block
///     (CreateFailClosed doctrine ⟲, 00.1 invariant #5) — never pass-through.
///   • One PipelineContext per request; single-threaded funnel by design.
/// </summary>
public interface IPipelineStage
{
    string Name { get; }
    int Order { get; }

    /// <summary>Process one request context. Exceptions are converted to fail-closed by the runner.</summary>
    StageOutcome Process(PipelineContext ctx, CancellationToken ct);
}

public enum StageOutcomeKind : byte
{
    Continue = 0,
    TerminalAllow = 1,
    TerminalBlock = 2,
    EscalateAi = 3,
    FailClosed = 4
}

public sealed record StageOutcome(StageOutcomeKind Kind, string StageName, ReasonCode Reason)
{
    public static StageOutcome Allow(string stage) =>
        new(StageOutcomeKind.TerminalAllow, stage, ReasonCode.ThresholdAllow);

    public static StageOutcome Block(string stage, ReasonCode reason) =>
        new(StageOutcomeKind.TerminalBlock, stage, reason);

    public static readonly StageOutcome ContinueInstance =
        new(StageOutcomeKind.Continue, string.Empty, ReasonCode.None);

    public static StageOutcome Escalate(string stage) =>
        new(StageOutcomeKind.EscalateAi, stage, ReasonCode.GrayEscalation);

    public static StageOutcome FailClosed(string stage) =>
        new(StageOutcomeKind.FailClosed, stage, ReasonCode.FailClosedError);
}

/// <summary>Trust policy document loader ⟲ config schema (01.5 layering applies).</summary>
public static class TrustPolicyLoader
{
    private static readonly JsonDocumentOptions DocOpts = new()
    {
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true
    };

    /// <summary>
    /// Loads trust rules from JSON:
    /// { "trustEnabled": true, "rules": [ {"id","matchType":"pathPrefix|fileNameExact|publisherExact",
    ///   "pattern":"c:\windows\", "grantedTrust":"TrustedSystem", "requireSignature":true} ] }
    /// Any parse failure ⇒ AllInspect (fail-safe: everything inspects) ⟲ G2.
    /// Unknown or malformed grantedTrust values ALWAYS default to UntrustedWeb (never TrustedSystem).
    /// </summary>
    public static TrustPolicyDocument Load(string path)
    {
        try
        {
            var json = File.ReadAllText(path);
            using var doc = JsonDocument.Parse(json, DocOpts);
            var root = doc.RootElement;

            var enabled = root.TryGetProperty("trustEnabled", out var te) && te.GetBoolean();
            var rules = new List<TrustRule>();
            if (root.TryGetProperty("rules", out var arr) && arr.ValueKind == JsonValueKind.Array)
            {
                foreach (var r in arr.EnumerateArray())
                {
                    // SHRD-12: Reject unknown matchType or empty/whitespace pattern to prevent accidental allow-all bypass.
                    var matchTypeStr = r.GetProperty("matchType").GetString()?.ToLowerInvariant();
                    TrustRuleMatchType matchType;
                    switch (matchTypeStr)
                    {
                        case "pathprefix":
                            matchType = TrustRuleMatchType.PathPrefix;
                            break;
                        case "filenameexact":
                            matchType = TrustRuleMatchType.FileNameExact;
                            break;
                        case "publisherexact":
                            matchType = TrustRuleMatchType.PublisherExact;
                            break;
                        default:
                            continue;
                    }

                    var grantedRaw = r.TryGetProperty("grantedTrust", out var gtProp)
                        ? gtProp.GetString()
                        : null;

                    var granted = grantedRaw switch
                    {
                        "TrustedSystem" => TrafficTrust.TrustedSystem,
                        "KnownApplication" => TrafficTrust.KnownApplication,
                        "PolicyBlocked" => TrafficTrust.PolicyBlocked,
                        _ => TrafficTrust.UntrustedWeb
                    };

                    var rawPattern = r.GetProperty("pattern").GetString();
                    if (string.IsNullOrWhiteSpace(rawPattern))
                        continue;
                    var pattern = rawPattern.Trim().ToLowerInvariant();
                    var id = r.TryGetProperty("id", out var idProp)
                        ? idProp.GetString() ?? Guid.NewGuid().ToString()
                        : Guid.NewGuid().ToString();

                    // INFO-05 (SCR-20261226-21): TrustedSystem bypass rules MUST ALWAYS require Authenticode signature verification.
                    bool requireSig = granted == TrafficTrust.TrustedSystem
                        || !r.TryGetProperty("requireSignature", out var rs)
                        || rs.GetBoolean();
                    rules.Add(new TrustRule(
                        Id: id,
                        MatchType: matchType,
                        Pattern: pattern,
                        GrantedTrust: granted,
                        RequireSignature: requireSig));
                }
            }
            return new TrustPolicyDocument(rules, enabled);
        }
        catch (Exception)
        {
            return TrustPolicyDocument.AllInspect;   // G2 fail-safe ⟲
        }
    }
}
