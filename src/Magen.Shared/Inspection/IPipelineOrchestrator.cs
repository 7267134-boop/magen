namespace Magen.Shared.Inspection;

using System.Threading;
using System.Threading.Tasks;
using Magen.Shared.Inspection.Models;

/// <summary>
/// The central coordinator for the Magen Filtering Pipeline.
/// Responsible for moving data safely from the Proxy Ingress,
/// through the HIL sensors, evaluating decisions via the DecisionEngine,
/// and returning an actionable UVDM to the Egress Proxy.
/// </summary>
public interface IPipelineOrchestrator
{
    /// <summary>
    /// Processes a raw HTML payload from the proxy and returns a surgical verdict for enforcement.
    /// </summary>
    Task<UnifiedVerdictDataModel> ProcessHtmlPayloadAsync(
        FilteringContextObject context, 
        string rawHtml,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Applies surgical DOM modifications to the raw HTML based on the provided verdict.
    /// This abstracts the actual rewriting engine (e.g. StreamingRewriter/CssInjector)
    /// away from the Traffic layer, enforcing strict modular boundaries.
    /// </summary>
    string ApplySurgicalModification(string htmlBody, UnifiedVerdictDataModel verdict);
}
