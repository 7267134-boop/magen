namespace Magen.Shared.Inspection;

using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Provides access to a link reputation database.
/// Returns a Likelihood Ratio for a given domain, or null if unknown.
/// </summary>
public interface ILinkDatabase
{
    Task<double?> GetLinkRatingAsync(string domain, CancellationToken ct = default);
}
