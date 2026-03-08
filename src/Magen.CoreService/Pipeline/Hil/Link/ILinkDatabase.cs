namespace Magen.CoreService.Pipeline.Hil.Link;

using System.Threading;
using System.Threading.Tasks;

public interface ILinkDatabase
{
    /// <summary>
    /// Checks the database for a given domain or URL and returns its risk rating (Likelihood Ratio).
    /// Returns null if the domain is not in the database.
    /// </summary>
    Task<double?> GetLinkRatingAsync(string domain, CancellationToken ct = default);
}

public class DummyLinkDatabase : ILinkDatabase
{
    public Task<double?> GetLinkRatingAsync(string domain, CancellationToken ct = default)
    {
        // Dummy implementation. In production, this would query a real local SQLite or IPC database.
        return Task.FromResult<double?>(null);
    }
}
