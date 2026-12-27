using Magen.Shared;

namespace Magen.Tests.ValidationLabs.Lab08_Dns793kQualityAndEncryptedCache;

/// <summary>
/// HIGH-97 (SCR-20261222-10): Shared in-memory IUnifiedPolicyProvider for Lab 08 test suites.
/// </summary>
internal sealed class InMemoryUnifiedPolicyProvider : IUnifiedPolicyProvider
{
    private UnifiedPolicySnapshot _current;
    private long _version = 1;

    public InMemoryUnifiedPolicyProvider(double intensity) =>
        _current = UnifiedPolicySnapshot.Create(intensity, version: _version);

    public UnifiedPolicySnapshot Current => _current;
    public long Version => _version;
    public event Action<UnifiedPolicySnapshot>? PolicyChanged;

    public UnifiedPolicySnapshot UpdateIntensity(double intensity)
    {
        _version++;
        _current = UnifiedPolicySnapshot.Create(intensity, version: _version);
        PolicyChanged?.Invoke(_current);
        return _current;
    }

    public void SetIntensity(double intensity) => _ = UpdateIntensity(intensity);
}
