namespace Magen.Inspection.Pipeline.Hil.Link;

using System.Threading;
using System.Threading.Tasks;
using Magen.Shared.Inspection;

/// <summary>
/// Stub implementation of ILinkDatabase.
/// In production, this would query a real local SQLite or IPC database.
/// </summary>
internal sealed class DummyLinkDatabase : ILinkDatabase
{
    public Task<double?> GetLinkRatingAsync(string domain, CancellationToken ct = default)
    {
        return Task.FromResult<double?>(null);
    }
}
