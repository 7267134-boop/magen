namespace Magen.CoreService.Pipeline;

using System.Threading;
using System.Threading.Tasks;
using Magen.CoreService.Pipeline.Models;

/// <summary>
/// The central coordinator for the Magen Filtering Pipeline.
/// Responsible for moving data safely from the Proxy Ingress,
/// through the HIL sensors, evaluating decisions via the DecisionEngine,
/// and returning an actionable UVDM to the Egress Proxy.
/// </summary>
public interface IPipelineOrchestrator
{
    /// <summary>
    /// Processes a raw HTML payload from the proxy, applying zero-copy/DOM manipulation principles
    /// where possible, and returns a surgical verdict for enforcement.
    /// </summary>
    /// <param name="context">The session identity and baseline state (FCO).</param>
    /// <param name="rawHtml">The decrypted HTML payload intercepted from the network.</param>
    /// <param name="cancellationToken">Cancellation token for aborting processing if the connection drops.</param>
    /// <returns>A Unified Verdict Data Model (UVDM) containing the final decision and location data.</returns>
    Task<UnifiedVerdictDataModel> ProcessHtmlPayloadAsync(
        FilteringContextObject context, 
        string rawHtml,
        CancellationToken cancellationToken = default);
}
