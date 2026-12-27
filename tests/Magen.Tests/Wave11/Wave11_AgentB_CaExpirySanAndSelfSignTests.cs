namespace Magen.Tests.Wave11;

using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using CsCheck;
using Magen.Inspect.MitmProxy;
using Xunit;

/// <summary>
/// Wave 11 — Agent B (SCR-20261222-11):
/// Deep behavioral, cryptographic X.509, lifecycle, and property-based verification for:
/// MED-08 (SweepRetiredCerts emergency grace window &gt; HandshakeTimeout),
/// MED-09 (Accept trusted Root CA until NotAfter &gt; UtcNow with 30-day renewal warning instead of ephemeral fallback),
/// MED-10 (Strict RFC 1035 NormalizeAndSanitizeHost — zero char-stripping merges, zero AddDnsName ArgumentException),
/// MED-11 (Exact Subject CN RDN + Self-Signed Subject==Issuer + BasicConstraints CA + KeyCertSign verification).
/// </summary>
public sealed class Wave11_AgentB_CaExpirySanAndSelfSignTests
{
    private static X509Certificate2 CreateTestCert(
        string? subjectCn,
        bool isCa,
        bool includeKeyCertSign,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter,
        X509Certificate2? issuerCa = null,
        string? sanDnsName = null,
        bool duplicateCn = false)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var dnBuilder = new X500DistinguishedNameBuilder();
        if (subjectCn is not null)
            dnBuilder.AddCommonName(subjectCn);
        if (duplicateCn && subjectCn is not null)
            dnBuilder.AddCommonName(subjectCn);
        if (subjectCn is null)
            dnBuilder.AddOrganizationName("NoCnOrg");

        var req = new CertificateRequest(dnBuilder.Build(), ecdsa, HashAlgorithmName.SHA256);
        if (isCa)
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        else
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));

        if (includeKeyCertSign)
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        else
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));

        if (!string.IsNullOrEmpty(sanDnsName))
        {
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName(sanDnsName);
            req.CertificateExtensions.Add(san.Build());
        }

        if (issuerCa is null)
            return req.CreateSelfSigned(notBefore, notAfter);

        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using var pub = req.Create(issuerCa, notBefore, notAfter, serial);
        return pub.CopyWithPrivateKey(ecdsa);
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-08: SweepRetiredCerts Emergency Grace Window > HandshakeTimeout
    // ════════════════════════════════════════════════════════════════════════

    [Fact]
    public void Med08_EmergencyRetiredDisposeGrace_StrictlyExceedsMitmHandshakeTimeout()
    {
        Assert.True(
            CertificateAuthority.EmergencyRetiredDisposeGrace >= MitmProxyCore.HandshakeTimeout + TimeSpan.FromSeconds(5),
            $"EmergencyRetiredDisposeGrace ({CertificateAuthority.EmergencyRetiredDisposeGrace}) must exceed HandshakeTimeout ({MitmProxyCore.HandshakeTimeout}) + 5s.");
    }

    [Theory]
    [InlineData(5, false)]   // Old buggy 5s window -> MUST NOT dispose!
    [InlineData(10, false)]  // Still inside 15s HandshakeTimeout -> MUST NOT dispose!
    [InlineData(15, false)]  // Exactly at HandshakeTimeout -> MUST NOT dispose!
    [InlineData(20, false)]  // Inside 25s margin -> MUST NOT dispose!
    [InlineData(24, false)]  // 1s before emergency cutoff -> MUST NOT dispose!
    [InlineData(26, true)]   // Past 25s emergency cutoff under >1024 load -> emergency trims!
    [InlineData(61, true)]   // Past 60s normal grace window -> trims!
    public void Med08_SweepRetiredCerts_RespectsEmergencyGraceWindowUnderHeavyChurn(int ageSeconds, bool shouldTrim)
    {
        using var ca = new CertificateAuthority(autoInstallRootCaAtRuntime: false);
        var now = DateTimeOffset.UtcNow;
        var retiredAt = now.AddSeconds(-ageSeconds);

        // Enqueue 1,030 retired certs (> 4 * MaxRetiredCerts = 1024)
        var dummy = CreateTestCert("dummy.test", isCa: false, includeKeyCertSign: false, now.AddDays(-1), now.AddDays(30));
        try
        {
            for (int i = 0; i < CertificateAuthority.MaxRetiredCerts * 4 + 6; i++)
            {
                // Clone lightweight public cert so each Dispose() is independent
                var clone = X509CertificateLoader.LoadCertificate(dummy.RawData);
                ca.RetireCertForTesting(clone, retiredAt);
            }

            int before = ca.RetiredCount;
            ca.SweepRetiredCerts(now);
            int after = ca.RetiredCount;

            if (shouldTrim)
                Assert.True(after < before, $"Expected certs aged {ageSeconds}s to be trimmed (before={before}, after={after}).");
            else
                Assert.Equal(before, after);
        }
        finally
        {
            dummy.Dispose();
        }
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-09: Trusted Root CA Near Expiry (< 30 Days) Still Accepted With Warning
    // ════════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData(1, true, true)]        // 1 second left -> still valid, renewal warning ON!
    [InlineData(3600, true, true)]     // 1 hour left -> valid, renewal warning ON!
    [InlineData(86400, true, true)]    // 1 day left -> valid, renewal warning ON!
    [InlineData(86400 * 7, true, true)]
    [InlineData(86400 * 15, true, true)]
    [InlineData(86400 * 29, true, true)]
    [InlineData(86400 * 30, true, true)]
    [InlineData(86400 * 31, true, false)]  // > 30 days left -> valid, renewal warning OFF
    [InlineData(86400 * 365, true, false)]
    [InlineData(-1, false, false)]         // Expired 1s ago -> rejected
    [InlineData(-86400, false, false)]     // Expired 1d ago -> rejected
    public void Med09_IsValidRootCaCandidate_AcceptsUntilExpiryAndSignalsRenewalWarning(
        int remainingSeconds, bool expectedValid, bool expectedWarning)
    {
        var utcNow = DateTime.UtcNow;
        var notBefore = new DateTimeOffset(utcNow.AddDays(-10), TimeSpan.Zero);
        var notAfter = new DateTimeOffset(utcNow.AddSeconds(remainingSeconds), TimeSpan.Zero);
        using var cert = CreateTestCert(CertificateAuthority.CaCommonName, isCa: true, includeKeyCertSign: true, notBefore, notAfter);

        var ok = CertificateAuthority.IsValidRootCaCandidate(cert, utcNow, out bool renewalWarning, requirePrivateKey: true);
        Assert.Equal(expectedValid, ok);
        Assert.Equal(expectedWarning, renewalWarning);
    }

    [Fact]
    public void Med09_IsValidRootCaCandidate_RejectsFutureNotBefore()
    {
        var utcNow = DateTime.UtcNow;
        using var futureCert = CreateTestCert(
            CertificateAuthority.CaCommonName, isCa: true, includeKeyCertSign: true,
            new DateTimeOffset(utcNow.AddHours(2), TimeSpan.Zero),
            new DateTimeOffset(utcNow.AddYears(1), TimeSpan.Zero));

        Assert.False(CertificateAuthority.IsValidRootCaCandidate(futureCert, utcNow, out _, requirePrivateKey: true));
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-10: Strict RFC 1035 NormalizeAndSanitizeHost (45+ Malicious & Edge Cases)
    // ════════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData("example.com", "example.com", false)]
    [InlineData("EXAMPLE.COM", "example.com", false)]
    [InlineData("example.com.", "example.com", false)]
    [InlineData("  sub-1.example.co.il  ", "sub-1.example.co.il", false)]
    [InlineData("xn--bcher-kva.example", "xn--bcher-kva.example", false)]
    [InlineData("a.b.c.d.e.f", "a.b.c.d.e.f", false)]
    [InlineData("127.0.0.1", "127.0.0.1", true)]
    [InlineData("[::1]", "::1", true)]
    [InlineData("2001:db8::1", "2001:db8::1", true)]
    // Adversarial / invalid inputs MUST fallback to "unknown.localhost" (NEVER merge or throw!)
    [InlineData(null, "unknown.localhost", false)]
    [InlineData("", "unknown.localhost", false)]
    [InlineData("   ", "unknown.localhost", false)]
    [InlineData("foo!bar.com", "unknown.localhost", false)]       // MUST NOT merge with foobar.com!
    [InlineData("foo@bar.com", "unknown.localhost", false)]
    [InlineData("foo#bar.com", "unknown.localhost", false)]
    [InlineData("foo$bar.com", "unknown.localhost", false)]
    [InlineData("foo%bar.com", "unknown.localhost", false)]
    [InlineData("foo/bar.com", "unknown.localhost", false)]
    [InlineData("foo\\bar.com", "unknown.localhost", false)]
    [InlineData("foo:443.com", "unknown.localhost", false)]
    [InlineData("foo bar.com", "unknown.localhost", false)]
    [InlineData("foo\tbar.com", "unknown.localhost", false)]
    [InlineData("foo\r\nbar.com", "unknown.localhost", false)]
    [InlineData("foo\0bar.com", "unknown.localhost", false)]
    [InlineData("a..b.com", "unknown.localhost", false)]          // Empty label '..'
    [InlineData("example.com..", "unknown.localhost", false)]     // Double trailing dot
    [InlineData(".example.com", "unknown.localhost", false)]      // Leading dot
    [InlineData("-leading.example.com", "unknown.localhost", false)]
    [InlineData("trailing-.example.com", "unknown.localhost", false)]
    [InlineData("a.-b.com", "unknown.localhost", false)]
    [InlineData("a.b-.com", "unknown.localhost", false)]
    [InlineData("under_score.example.com", "unknown.localhost", false)]
    [InlineData("*.example.com", "unknown.localhost", false)]
    [InlineData("CN=evil.com,O=Attacker", "unknown.localhost", false)]
    [InlineData("שלום.co.il", "unknown.localhost", false)]
    [InlineData("example.com?q=1", "unknown.localhost", false)]
    [InlineData("http://example.com", "unknown.localhost", false)]
    [InlineData(".", "unknown.localhost", false)]
    [InlineData("..", "unknown.localhost", false)]
    [InlineData("-", "unknown.localhost", false)]
    public void Med10_NormalizeAndSanitizeHost_StrictlyValidatesRfc1035AndNeverMergesInvalidChars(
        string? rawHost, string expectedHost, bool expectedIsIp)
    {
        var (host, isIp, ip) = CertificateAuthority.NormalizeAndSanitizeHost(rawHost);
        Assert.Equal(expectedHost, host);
        Assert.Equal(expectedIsIp, isIp);
        if (expectedIsIp) Assert.NotNull(ip);
        else Assert.Null(ip);
    }

    [Fact]
    public void Med10_NormalizeAndSanitizeHost_RejectsLabelOver63AndTotalOver253_AndForgeNeverThrows()
    {
        var label63 = new string('a', 63) + ".com";
        var label64 = new string('a', 64) + ".com";
        var host253 = string.Join('.', Enumerable.Repeat(new string('b', 62), 4)) + ".xy"; // 62*4 + 3 + 3 = 254 -> invalid
        var hostValid250 = string.Join('.', Enumerable.Repeat(new string('c', 60), 4)) + ".com"; // 60*4 + 3 + 4 = 247 -> valid

        Assert.Equal(label63, CertificateAuthority.NormalizeAndSanitizeHost(label63).Host);
        Assert.Equal("unknown.localhost", CertificateAuthority.NormalizeAndSanitizeHost(label64).Host);
        Assert.Equal("unknown.localhost", CertificateAuthority.NormalizeAndSanitizeHost(host253).Host);
        Assert.Equal(hostValid250, CertificateAuthority.NormalizeAndSanitizeHost(hostValid250).Host);

        // Live ForgeServerCertificate MUST NEVER throw ArgumentException from AddDnsName on any adversarial input!
        using var ca = new CertificateAuthority(autoInstallRootCaAtRuntime: false);
        string[] hostile =
        {
            "foo!bar.com", "a..b.com", "-bad.com", "bad-.com", label64, host253,
            "CN=evil,O=bad", "a\r\nb.com", "under_score.test", "שלום.ישראל"
        };
        foreach (var h in hostile)
        {
            var cert = ca.ForgeServerCertificate(h);
            Assert.NotNull(cert);
            Assert.True(cert.HasPrivateKey);
        }
    }

    [Fact]
    public void Med10_CsCheck_ArbitraryStringsNeverThrowInNormalizeOrSanBuilder()
    {
        Gen.String[Gen.Char[' ', '~'], 0, 300]
            .Sample(raw =>
            {
                var (host, isIp, ip) = CertificateAuthority.NormalizeAndSanitizeHost(raw);
                var san = new SubjectAlternativeNameBuilder();
                if (isIp && ip is not null)
                    san.AddIpAddress(ip);
                else
                    san.AddDnsName(host); // Must NEVER throw ArgumentException!
                var ext = san.Build();
                Assert.NotNull(ext);
            }, iter: 120, seed: "Wave11-Med10-SanFuzz", threads: 1);
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-11: Exact Subject CN + Self-Signed + BasicConstraints + KeyCertSign
    // ════════════════════════════════════════════════════════════════════════

    [Fact]
    public void Med11_IsExactMagenRootCaCertificate_AcceptsOnlyGenuineSelfSignedMagenRootCa()
    {
        var now = DateTimeOffset.UtcNow;

        // 1) Genuine self-signed Magen Root CA -> ACCEPT
        using var validCa = CreateTestCert(
            CertificateAuthority.CaCommonName, isCa: true, includeKeyCertSign: true, now.AddDays(-1), now.AddYears(1));
        Assert.True(CertificateAuthority.IsExactMagenRootCaCertificate(validCa));
        Assert.Equal(CertificateAuthority.CaCommonName, CertificateAuthority.TryExtractExactSubjectCommonName(validCa));

        // 2) SAN-only spoof (no Subject CN, puts CaCommonName in SAN DNS) -> REJECT!
        //    (Previously GetNameInfo(SimpleName) fell back to SAN and accepted this!)
        using var sanSpoof = CreateTestCert(
            subjectCn: null, isCa: true, includeKeyCertSign: true, now.AddDays(-1), now.AddYears(1),
            sanDnsName: "magen.local.test");
        Assert.False(CertificateAuthority.IsExactMagenRootCaCertificate(sanSpoof));
        Assert.Null(CertificateAuthority.TryExtractExactSubjectCommonName(sanSpoof));

        // 3) Non-self-signed cert (issued by another CA) with exact CN=Magen Local Filtering CA -> REJECT!
        using var rogueIssuer = CreateTestCert(
            "Rogue External CA", isCa: true, includeKeyCertSign: true, now.AddDays(-1), now.AddYears(1));
        using var nonSelfSigned = CreateTestCert(
            CertificateAuthority.CaCommonName, isCa: true, includeKeyCertSign: true, now.AddDays(-1), now.AddYears(1),
            issuerCa: rogueIssuer);
        Assert.False(CertificateAuthority.IsExactMagenRootCaCertificate(nonSelfSigned));

        // 4) Self-signed with exact CN + CA=true, but MISSING KeyCertSign -> REJECT!
        using var missingKeyCertSign = CreateTestCert(
            CertificateAuthority.CaCommonName, isCa: true, includeKeyCertSign: false, now.AddDays(-1), now.AddYears(1));
        Assert.False(CertificateAuthority.IsExactMagenRootCaCertificate(missingKeyCertSign));

        // 5) Self-signed with exact CN + KeyCertSign, but BasicConstraints CA=false -> REJECT!
        using var notCa = CreateTestCert(
            CertificateAuthority.CaCommonName, isCa: false, includeKeyCertSign: true, now.AddDays(-1), now.AddYears(1));
        Assert.False(CertificateAuthority.IsExactMagenRootCaCertificate(notCa));

        // 6) Duplicate CN RDNs -> REJECT!
        using var dupCn = CreateTestCert(
            CertificateAuthority.CaCommonName, isCa: true, includeKeyCertSign: true, now.AddDays(-1), now.AddYears(1),
            duplicateCn: true);
        Assert.False(CertificateAuthority.IsExactMagenRootCaCertificate(dupCn));

        // 7) Substring CN spoof -> REJECT!
        using var subCn = CreateTestCert(
            CertificateAuthority.CaCommonName + " Evil", isCa: true, includeKeyCertSign: true, now.AddDays(-1), now.AddYears(1));
        Assert.False(CertificateAuthority.IsExactMagenRootCaCertificate(subCn));
    }
}
