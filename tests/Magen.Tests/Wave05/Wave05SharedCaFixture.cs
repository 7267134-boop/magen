using Magen.Inspect.MitmProxy;

namespace Magen.Tests.Wave05;

public sealed class Wave05SharedCaFixture : IDisposable
{
    internal CertificateAuthority Ca { get; } = new CertificateAuthority(autoInstallRootCaAtRuntime: false);
    public void Dispose() => Ca.Dispose();
}
