namespace Magen.Interception;

using Magen.Shared;

/// <summary>
/// NULL reputation provider (G7 fail-safe): reports NO evidence for every process,
/// so the TrustClassifier defaults everything to Unknown => full inspection.
/// Production binds AuthenticodeProcessReputationProvider in DependencyInjection;
/// this null provider remains available for unit tests and fail-safe baselines.
/// </summary>
internal sealed class NullProcessReputationProvider : IProcessReputationProvider
{
    public static readonly NullProcessReputationProvider Instance = new();

    public string? GetImagePath(uint pid) => null;
    public bool? IsSignatureValid(string imagePath) => null;
    public string? GetSignerPublisher(string imagePath) => null;
}
