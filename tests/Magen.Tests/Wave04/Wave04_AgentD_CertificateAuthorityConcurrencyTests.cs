using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Magen.Inspect.MitmProxy;
using Xunit;

namespace Magen.Tests.Wave04;

/// <summary>
/// Wave 04 (SCR-20261221-04) — Agent D verification suite:
/// HIGH-08 (Root CA private key ACL locking, TOCTOU elimination, error propagation on --install-ca,
///          public-only export to Root store, AV-safe DefaultAutoInstallRootCaAtRuntime == false),
/// HIGH-09 (64-thread parallel leaf cert forging without CNG/OpenSSL handle races,
///          concurrent ForgeServerCertificate vs Dispose() race safety, idempotent Dispose,
///          IPv4/IPv6 SANs, and X.500 DN injection defense).
/// </summary>
public sealed class Wave04_AgentD_CertificateAuthorityConcurrencyTests : IClassFixture<Wave04SharedCaFixture>
{
    private readonly CertificateAuthority _sharedCa;
    public Wave04_AgentD_CertificateAuthorityConcurrencyTests(Wave04SharedCaFixture fixture) => _sharedCa = fixture.Ca;

    // =========================================================================
    // HIGH-08: Root CA provisioning, public-only export, & store failure propagation
    // =========================================================================

    [Fact]
    public void High08_DefaultAutoInstallRootCaAtRuntime_RemainsFalseForAvCompliance()
    {
        Assert.False(CertificateAuthority.DefaultAutoInstallRootCaAtRuntime);
        var ca = _sharedCa;
        Assert.False(ca.AutoInstallRootCaAtRuntime);
    }

    [Fact]
    public void High08_EnsureRootCa_ReadOnlyDefault_ReturnsValidRsa4096CaAndDoesNotInvokeInstaller()
    {
        bool installerInvoked = false;
        using var root = CertificateAuthority.EnsureRootCa(
            autoInstallRootCaAtRuntime: false,
            rootStoreInstaller: _ => installerInvoked = true);

        Assert.False(installerInvoked);
        Assert.True(root.HasPrivateKey);
        Assert.Equal(CertificateAuthority.CaCommonName, root.GetNameInfo(X509NameType.SimpleName, forIssuer: false));
        var bc = root.Extensions.OfType<X509BasicConstraintsExtension>().Single();
        Assert.True(bc.CertificateAuthority);
        Assert.True(root.NotBefore.ToUniversalTime() <= DateTime.UtcNow.AddMinutes(1));
        Assert.True(root.NotAfter.ToUniversalTime() > DateTime.UtcNow.AddYears(9));

        using var rsa = root.GetRSAPrivateKey();
        Assert.NotNull(rsa);
        Assert.Equal(4096, rsa!.KeySize);
    }

    [Fact]
    public void High08_PublicExportOfRootCa_NeverContainsPrivateKey()
    {
        var ca = _sharedCa;
        var publicDer = ca.RootCa.Export(X509ContentType.Cert);
        using var publicOnly = X509CertificateLoader.LoadCertificate(publicDer);

        Assert.False(publicOnly.HasPrivateKey);
        Assert.Equal(ca.RootCa.Thumbprint, publicOnly.Thumbprint);
    }

    [Fact]
    public void High08_EnsureRootCa_ThrowOnStoreFailure_PropagatesInstallerException()
    {
        // When throwOnStoreFailure == true, any store or ACL failure MUST propagate instead of returning ephemeral
        Assert.ThrowsAny<Exception>(() =>
            CertificateAuthority.EnsureRootCa(
                autoInstallRootCaAtRuntime: true,
                rootStoreInstaller: _ => throw new UnauthorizedAccessException("Simulated store/ACL lock failure"),
                throwOnStoreFailure: true));
    }

    // =========================================================================
    // HIGH-09: 64-Thread Parallel Leaf Forging & Dispose() Race Safety
    // =========================================================================

    [Fact]
    public async Task High09_64Threads_ParallelForgeAcross256UniqueHosts_ZeroErrorsAndValidChain()
    {
        using var ca = new CertificateAuthority();
        var errors = new ConcurrentBag<Exception>();
        var forged = new ConcurrentDictionary<string, X509Certificate2>(StringComparer.OrdinalIgnoreCase);

        var tasks = Enumerable.Range(0, 64).Select(worker => Task.Run(() =>
        {
            for (int i = 0; i < 4; i++)
            {
                var host = $"w{worker}-h{i}.stress.example.org";
                try
                {
                    var cert = ca.ForgeServerCertificate(host);
                    Assert.True(cert.HasPrivateKey);
                    Assert.Equal(ca.RootCa.SubjectName.Name, cert.IssuerName.Name);
                    Assert.Contains(host, cert.Subject, StringComparison.OrdinalIgnoreCase);
                    var bc = cert.Extensions.OfType<X509BasicConstraintsExtension>().Single();
                    Assert.False(bc.CertificateAuthority);
                    forged[host] = cert;
                }
                catch (Exception ex)
                {
                    errors.Add(ex);
                }
            }
        })).ToArray();

        await Task.WhenAll(tasks);

        Assert.Empty(errors);
        Assert.Equal(256, forged.Count);

        // Verify cryptographic chain signature against Root CA for a sample of forged certs
        foreach (var cert in forged.Values.Take(16))
        {
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(ca.RootCa);
            Assert.True(chain.Build(cert), $"Chain validation failed for {cert.Subject}");
        }
    }

    [Fact]
    public async Task High09_64Threads_HotKeyContentionOnSame5Domains_ReturnsSingleCachedInstancePerDomain()
    {
        using var ca = new CertificateAuthority();
        var domains = new[] { "hot1.example.com", "hot2.example.com", "hot3.example.com", "hot4.example.com", "hot5.example.com" };
        var thumbprints = domains.ToDictionary(d => d, _ => new ConcurrentBag<string>());
        var errors = new ConcurrentBag<Exception>();

        var tasks = Enumerable.Range(0, 64).Select(worker => Task.Run(() =>
        {
            for (int round = 0; round < 20; round++)
            {
                var d = domains[(worker + round) % domains.Length];
                try
                {
                    var cert = ca.ForgeServerCertificate(d);
                    thumbprints[d].Add(cert.Thumbprint);
                }
                catch (Exception ex)
                {
                    errors.Add(ex);
                }
            }
        })).ToArray();

        await Task.WhenAll(tasks);

        Assert.Empty(errors);
        foreach (var d in domains)
        {
            var distinct = thumbprints[d].Distinct(StringComparer.Ordinal).ToArray();
            Assert.Single(distinct); // Exact single forged cert reused across all 64 threads
        }
    }

    [Fact]
    public async Task High09_ConcurrentForgeAndDispose_NeverThrowsUnexpectedExceptions()
    {
        var unexpectedErrors = new ConcurrentBag<Exception>();

        for (int round = 0; round < 2; round++)
        {
            var ca = new CertificateAuthority();
            using var startGate = new ManualResetEventSlim(false);

            var forgers = Enumerable.Range(0, 24).Select(i => Task.Run(() =>
            {
                startGate.Wait(TestContext.Current.CancellationToken);
                for (int j = 0; j < 8; j++)
                {
                    try
                    {
                        var cert = ca.ForgeServerCertificate($"race-{round}-{i}-{j}.example.net");
                        Assert.NotNull(cert);
                    }
                    catch (ObjectDisposedException)
                    {
                        // Expected once Dispose() wins the lifecycle write lock
                        break;
                    }
                    catch (Exception ex)
                    {
                        unexpectedErrors.Add(ex);
                        break;
                    }
                }
            })).ToArray();

            var disposer = Task.Run(() =>
            {
                startGate.Wait(TestContext.Current.CancellationToken);
                Thread.SpinWait(500);
                ca.Dispose();
                ca.Dispose(); // idempotent double-dispose under concurrency
            }, TestContext.Current.CancellationToken);

            startGate.Set();
            await Task.WhenAll(forgers.Append(disposer));
        }

        Assert.Empty(unexpectedErrors);
    }

    [Fact]
    public void High09_PostDisposeAccess_ThrowsObjectDisposedExceptionAndDisposeIsIdempotent()
    {
        var ca = new CertificateAuthority();
        ca.Dispose();
        ca.Dispose();
        ca.Dispose();

        Assert.Throws<ObjectDisposedException>(() => ca.ForgeServerCertificate("after-dispose.example.com"));
        Assert.Throws<ObjectDisposedException>(() => _ = ca.RootCa);
        Assert.Throws<ObjectDisposedException>(() => ca.IsRootCaTrustedInMachineStore());
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("93.184.216.34")]
    [InlineData("10.0.0.1")]
    [InlineData("::1")]
    [InlineData("[::1]")]
    [InlineData("[2001:db8::42]")]
    [InlineData("2001:db8::99")]
    public void High09_ForgeServerCertificate_SupportsIpv4AndIpv6LiteralSans(string rawIp)
    {
        var ca = _sharedCa;
        var cert = ca.ForgeServerCertificate(rawIp);

        Assert.True(cert.HasPrivateKey);
        var san = cert.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single();
        var expectedIp = IPAddress.Parse(rawIp.Trim('[', ']'));
        Assert.Contains(expectedIp, san.EnumerateIPAddresses());
    }

    [Theory]
    // SCR-20261222-11 (MED-10): Strict RFC 1035/1123 validation rejects malformed hosts to "unknown.localhost"
    // rather than stripping invalid characters and merging them into unrelated domains.
    [InlineData("evil.com, CN=google.com", "unknown.localhost")]
    [InlineData("a\r\nb.example.com", "unknown.localhost")]
    [InlineData("   ", "unknown.localhost")]
    [InlineData("", "unknown.localhost")]
    [InlineData("!!!###$$$", "unknown.localhost")]
    [InlineData("UPPER.Case.Example.ORG", "upper.case.example.org")]
    public void High09_ForgeServerCertificate_DefendsAgainstX500DnInjectionAndMalformedHosts(
        string maliciousHost, string expectedSanSubstring)
    {
        var ca = _sharedCa;
        var cert = ca.ForgeServerCertificate(maliciousHost);

        Assert.True(cert.HasPrivateKey);
        var san = cert.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single();
        var dnsNames = san.EnumerateDnsNames().ToArray();
        Assert.Single(dnsNames);
        Assert.Contains(expectedSanSubstring, dnsNames[0], StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(",", cert.GetNameInfo(X509NameType.SimpleName, forIssuer: false));
    }

    [Fact]
    public void High09_ForgeServerCertificate_TruncatesCnOver64CharsWhilePreservingFullDnsSan()
    {
        var ca = _sharedCa;
        var longHost = new string('a', 40) + "." + new string('b', 40) + ".example.com";
        var cert = ca.ForgeServerCertificate(longHost);

        var cn = cert.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
        Assert.True(cn.Length <= 64);

        var san = cert.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single();
        Assert.Contains(longHost, san.EnumerateDnsNames(), StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void High09_LeafSerialNumbers_ArePositiveAsn1AndUnique()
    {
        var ca = _sharedCa;
        var serials = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < 40; i++)
        {
            var cert = ca.ForgeServerCertificate($"serial-{i}.example.org");
            var serialBytes = cert.GetSerialNumber();
            // Big-endian MSB is last byte in GetSerialNumber() (little-endian in .NET)
            Assert.True((serialBytes[^1] & 0x80) == 0, "Serial number must be positive ASN.1 integer");
            Assert.True(serials.Add(cert.SerialNumber), "Duplicate serial number generated");
        }
    }
}
