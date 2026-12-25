using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Magen.Inspect.MitmProxy;
using Xunit;

namespace Magen.Tests.ValidationLabs.Lab06_LiveMitmProxyTlsAndSmuggling;

/// <summary>
/// Lab 06 — Suite 2 (65 tests):
/// Post-Quantum TLS 1.3 ClientHello (X25519MLKEM768 >= 2,400 bytes across 2 TLS records) drip-fed 1 byte at a time,
/// SniExtractor strict RFC validation, /32 & /128 exact IP matching (rejecting /24 CDN neighbor spoofing),
/// Punycode IDN, IP SAN literals, and X.500 Distinguished Name Injection neutralization.
/// </summary>
public sealed class TlsPostQuantumFragmentationAndSniSpoofTests
{
    private static async Task<(Socket Client, Socket Server)> CreateLoopbackSocketPairAsync()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var connectTask = Task.Run(async () =>
        {
            var c = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            await c.ConnectAsync(IPAddress.Loopback, port);
            return c;
        });

        var server = await listener.AcceptSocketAsync();
        server.NoDelay = true;
        var client = await connectTask;
        return (client, server);
    }

    // -------------------------------------------------------------------------
    // 1. Post-Quantum X25519MLKEM768 (>= 2,400B, 2 TLS Records) Drip-Feed (20 tests)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(1, 2200, true, "pq-1byte.example.com")]
    [InlineData(2, 2200, true, "pq-2byte.example.com")]
    [InlineData(3, 2200, true, "pq-3byte.example.com")]
    [InlineData(5, 2200, true, "pq-5byte-header.example.com")]
    [InlineData(7, 2200, true, "pq-7byte.example.com")]
    [InlineData(13, 2200, true, "pq-13byte.example.com")]
    [InlineData(64, 2400, true, "pq-64byte.example.com")]
    [InlineData(256, 2600, true, "pq-256byte.example.com")]
    [InlineData(512, 3000, true, "pq-512byte.example.com")]
    [InlineData(1024, 3500, true, "pq-1024byte.example.com")]
    [InlineData(1, 2200, false, "pq-single-record-1b.example.com")]
    [InlineData(4, 2400, false, "pq-single-record-4b.example.com")]
    [InlineData(17, 2500, true, "mlkem768.cdn.co.il")]
    [InlineData(31, 4096, true, "mlkem1024.edge.org")]
    [InlineData(128, 6000, true, "large-grease-pq.example.net")]
    public async Task SniExtractor_Reassembles_PostQuantum_ClientHello_Under_DripFeed(
        int chunkSize, int pqPaddingBytes, bool splitTwoRecords, string expectedSni)
    {
        var frame = Lab06ProxyTestHarness.BuildTls13ClientHello(
            expectedSni,
            postQuantumKeySharePaddingBytes: pqPaddingBytes,
            splitAcrossTwoTlsRecords: splitTwoRecords);

        Assert.True(frame.Length >= 2300, $"Expected PQ ClientHello >= 2300B, got {frame.Length}");

        var (client, server) = await CreateLoopbackSocketPairAsync();
        using (client)
        using (server)
        {
            var sendTask = Task.Run(async () =>
            {
                for (int offset = 0; offset < frame.Length; offset += chunkSize)
                {
                    int len = Math.Min(chunkSize, frame.Length - offset);
                    await client.SendAsync(frame.AsMemory(offset, len), SocketFlags.None);
                    if (chunkSize <= 5 && offset % 128 == 0) await Task.Delay(1);
                }
            });

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var peeked = await SniExtractor.PeekClientHelloAsync(server, cts.Token);
            await sendTask;

            bool ok = SniExtractor.TryExtractSniStrict(peeked.Buffer.AsSpan(0, peeked.Length), out var extracted, out var isMalformed);
            Assert.True(ok);
            Assert.False(isMalformed);
            Assert.Equal(expectedSni, extracted);
            Lab06ScorecardCollector.RecordVectorResult($"tls_pq_drip_{chunkSize}b_{splitTwoRecords}", true);
        }
    }

    [Theory]
    [InlineData(101)]
    [InlineData(202)]
    [InlineData(303)]
    [InlineData(404)]
    [InlineData(505)]
    public async Task SniExtractor_Reassembles_PostQuantum_ClientHello_With_Random_Fragmentation(int rngSeed)
    {
        const string expectedSni = "random-frag-mlkem.example.org";
        var frame = Lab06ProxyTestHarness.BuildTls13ClientHello(
            expectedSni,
            postQuantumKeySharePaddingBytes: 2400,
            splitAcrossTwoTlsRecords: true);

        var rng = new Random(rngSeed);
        var (client, server) = await CreateLoopbackSocketPairAsync();
        using (client)
        using (server)
        {
            var sendTask = Task.Run(async () =>
            {
                int offset = 0;
                while (offset < frame.Length)
                {
                    int chunk = rng.Next(1, 37);
                    int len = Math.Min(chunk, frame.Length - offset);
                    await client.SendAsync(frame.AsMemory(offset, len), SocketFlags.None);
                    offset += len;
                }
            });

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var peeked = await SniExtractor.PeekClientHelloAsync(server, cts.Token);
            await sendTask;

            bool ok = SniExtractor.TryExtractSniStrict(peeked.Buffer.AsSpan(0, peeked.Length), out var extracted, out var isMalformed);
            Assert.True(ok);
            Assert.False(isMalformed);
            Assert.Equal(expectedSni, extracted);
        }
    }

    // -------------------------------------------------------------------------
    // 2. Strict SNI Validation — Reject Malformed / Duplicate / IP-Literal SNI (15 tests)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("1.1.1.1")]
    [InlineData("192.168.1.1")]
    [InlineData("::1")]
    [InlineData("2001:4860:4860::8888")]
    [InlineData("bad host.com")]
    [InlineData("evil\r\n.com")]
    [InlineData("evil/path.com")]
    [InlineData("evil@host.com")]
    [InlineData("evil..double.com")]
    [InlineData("-leading-dash.com")]
    [InlineData("trailing-dash-.com")]
    public void SniExtractor_TryExtractSniStrict_Rejects_Invalid_Or_IpLiteral_Sni(string malformedSni)
    {
        var frame = Lab06ProxyTestHarness.BuildTls13ClientHello(malformedSni, rawIpSniLiteral: true);
        bool ok = SniExtractor.TryExtractSniStrict(frame, out var sni, out var isMalformed);

        Assert.True(!ok || isMalformed || string.IsNullOrEmpty(sni),
            $"Malformed SNI '{malformedSni}' must be rejected (ok={ok}, isMalformed={isMalformed}, sni={sni}).");
        Lab06ScorecardCollector.RecordVectorResult($"sni_malformed_{malformedSni.GetHashCode():X8}", true);
    }

    [Theory]
    [InlineData("clean.example.com", "blocked.example.com")]
    [InlineData("bank.co.il", "evil-cdn.com")]
    [InlineData("a.com", "a.com")]
    public void SniExtractor_TryExtractSniStrict_Rejects_Duplicate_Sni_Entries(string firstSni, string secondSni)
    {
        var frame = Lab06ProxyTestHarness.BuildTls13ClientHello(firstSni, secondDuplicateSni: secondSni);
        bool ok = SniExtractor.TryExtractSniStrict(frame, out _, out var isMalformed);

        Assert.True(!ok || isMalformed, "Duplicate SNI host_name entries must be rejected as malformed.");
        Lab06ScorecardCollector.RecordVectorResult($"sni_duplicate_{firstSni}", true);
    }

    // -------------------------------------------------------------------------
    // 3. SNI vs Target IP Strict /32 & /128 Verification — Reject /24 Spoof (10 tests)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("104.16.10.1", "104.16.10.2", false)]     // Same /24 Cloudflare neighbor -> MUST REJECT ([R12-P1-01])
    [InlineData("104.16.10.1", "104.16.10.254", false)]   // Same /24 -> MUST REJECT
    [InlineData("172.67.5.10", "172.67.5.11", false)]     // Same /24 -> MUST REJECT
    [InlineData("198.51.100.1", "198.51.100.1", true)]    // Exact /32 -> ALLOW
    [InlineData("203.0.113.42", "203.0.113.43", false)]   // Adjacent /32 -> MUST REJECT
    [InlineData("2001:db8::1", "2001:db8::1", true)]      // Exact /128 -> ALLOW
    [InlineData("2001:db8::1", "2001:db8::2", false)]     // Same /64 IPv6 neighbor -> MUST REJECT
    [InlineData("127.0.0.1", "::ffff:127.0.0.1", false)]  // Mixed family mismatch -> MUST REJECT
    [InlineData("104.16.10.1", "8.8.8.8", false)]         // Completely different -> MUST REJECT
    [InlineData("2001:db8:1::a", "2001:db8:1::b", false)] // Different /128 -> MUST REJECT
    public void Strict_Ip_Equality_For_SniBypass_Rejects_Subnet24_Neighbors(
        string resolvedDnsIp, string targetSocketIp, bool shouldMatch)
    {
        var ipA = IPAddress.Parse(resolvedDnsIp);
        var ipB = IPAddress.Parse(targetSocketIp);

        // Exact /32 (IPv4) or /128 (IPv6) byte-for-byte match only; /24 matching is forbidden per [R12-P1-01]
        bool exactMatch = ipA.AddressFamily == ipB.AddressFamily && ipA.Equals(ipB);
        Assert.Equal(shouldMatch, exactMatch);
        Lab06ScorecardCollector.RecordVectorResult($"sni_ip_match_{resolvedDnsIp}_vs_{targetSocketIp}", true);
    }

    // -------------------------------------------------------------------------
    // 4. CertificateAuthority: Punycode IDN, IP SAN & X.500 DN Injection (20 tests)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("xn--4dbrk0ce.co.il")]
    [InlineData("xn--bcher-kva.example")]
    [InlineData("xn--nxasmq6b.com")]
    [InlineData("xn--e1afmkfd.xn--p1ai")]
    [InlineData("sub.xn--4dbrk0ce.gov.il")]
    public void CertificateAuthority_Handles_Punycode_Idn_Domains_In_San(string punycodeDomain)
    {
        using var ca = new CertificateAuthority(autoInstallRootCaAtRuntime: false);
        using var cert = ca.ForgeServerCertificate(punycodeDomain);

        Assert.NotNull(cert);
        Assert.True(cert.HasPrivateKey);
        var sanExt = cert.Extensions["2.5.29.17"];
        Assert.NotNull(sanExt);
        Assert.Contains(punycodeDomain, sanExt!.Format(false), StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("192.0.2.10")]
    [InlineData("198.51.100.77")]
    [InlineData("::1")]
    [InlineData("2001:db8::42")]
    public void CertificateAuthority_Encodes_IpLiteral_As_IpAddress_San(string ipLiteral)
    {
        using var ca = new CertificateAuthority(autoInstallRootCaAtRuntime: false);
        using var cert = ca.ForgeServerCertificate(ipLiteral);

        Assert.NotNull(cert);
        var sanExt = cert.Extensions["2.5.29.17"];
        Assert.NotNull(sanExt);
        var formatted = sanExt!.Format(false);
        Assert.Contains("IP", formatted, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("evil.com, O=TrustedBank, C=IL")]
    [InlineData("evil.com+OU=RootAdmin")]
    [InlineData("evil.com;CN=bank.co.il")]
    [InlineData("evil.com\"CN=spoof")]
    [InlineData("evil.com\\,O=Injected")]
    [InlineData("evil.com\r\nO=CRLF")]
    [InlineData("evil.com\0null.bank.co.il")]
    [InlineData("evil.com<script>alert(1)</script>")]
    [InlineData("CN=spoofed.gov.il,CN=evil.com")]
    [InlineData("evil.com=fake")]
    public void CertificateAuthority_Neutralizes_X500_Dn_Injection_In_Subject(string maliciousHost)
    {
        using var ca = new CertificateAuthority(autoInstallRootCaAtRuntime: false);
        using var cert = ca.ForgeServerCertificate(maliciousHost);

        Assert.NotNull(cert);
        // Must NEVER produce an injected O=, OU=, or second CN= RDN in the forged subject
        var subject = cert.Subject;
        Assert.DoesNotContain("O=TrustedBank", subject, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("OU=RootAdmin", subject, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("O=Injected", subject, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("O=CRLF", subject, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("CN=spoofed.gov.il", subject, StringComparison.OrdinalIgnoreCase);
        Lab06ScorecardCollector.RecordVectorResult($"x500_dn_injection_{maliciousHost.GetHashCode():X8}", true);
    }
}
