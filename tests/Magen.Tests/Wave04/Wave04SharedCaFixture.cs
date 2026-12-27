using Magen.Inspect.MitmProxy;

namespace Magen.Tests.Wave04;

public sealed class Wave04SharedCaFixture : IDisposable
{
    internal CertificateAuthority Ca { get; } = new();
    public void Dispose() => Ca.Dispose();
}
