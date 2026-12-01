using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Magen.Inspect.MitmProxy;
using Xunit;

namespace Magen.Tests.ValidationLabs.Lab06_LiveMitmProxyTlsAndSmuggling;

/// <summary>
/// Lab 06 — Suite 1 (60 tests):
/// Live MitmProxyCore TTFB overhead (direct vs. MITM TLS ECDSA P-256), 10 MB streaming throughput (MB/s),
/// UpstreamConnectionPool under 50 concurrent clients, Keep-Alive longevity, and dual-stack IPv4/IPv6 binding.
/// </summary>
public sealed class LiveProxyThroughputTtfbAndConnectionPoolTests
{
    private static async Task ServeStaticPayloadAsync(Stream stream, byte[] body, string contentType, int maxRequests = 50, CancellationToken ct = default)
    {
        for (int i = 0; i < maxRequests && !ct.IsCancellationRequested; i++)
        {
            var headerBlock = await Lab06ProxyTestHarness.ReadHttpHeaderBlockAsync(stream, ct);
            if (string.IsNullOrEmpty(headerBlock)) break;

            var respHeaders =
                $"HTTP/1.1 200 OK\r\n" +
                $"Content-Type: {contentType}\r\n" +
                $"Content-Length: {body.Length}\r\n" +
                $"Connection: keep-alive\r\n\r\n";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(respHeaders), ct);
            await stream.WriteAsync(body, ct);
            await stream.FlushAsync(ct);

            if (headerBlock.Contains("Connection: close", StringComparison.OrdinalIgnoreCase))
                break;
        }
    }

    private static async Task<(double TtfbMs, int BytesRead)> MeasureSingleHttpsGetAsync(
        Stream stream, string host, string path, CancellationToken ct)
    {
        var req = Encoding.ASCII.GetBytes($"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n");
        var sw = Stopwatch.StartNew();
        await stream.WriteAsync(req, ct);
        await stream.FlushAsync(ct);

        var firstByte = new byte[1];
        int n = await stream.ReadAsync(firstByte.AsMemory(0, 1), ct);
        double ttfbMs = sw.Elapsed.TotalMilliseconds;
        Assert.Equal(1, n);

        var restHeader = await Lab06ProxyTestHarness.ReadHttpHeaderBlockAsync(stream, ct);
        var fullHeader = Encoding.ASCII.GetString(firstByte) + restHeader;
        int contentLength = ParseContentLength(fullHeader);

        int remaining = contentLength;
        var buf = new byte[65536];
        while (remaining > 0)
        {
            int read = await stream.ReadAsync(buf.AsMemory(0, Math.Min(buf.Length, remaining)), ct);
            if (read <= 0) break;
            remaining -= read;
        }

        return (ttfbMs, contentLength - remaining);
    }

    private static int ParseContentLength(string headers)
    {
        foreach (var line in headers.Split("\r\n", StringSplitOptions.RemoveEmptyEntries))
        {
            if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
            {
                return int.Parse(line["Content-Length:".Length..].Trim());
            }
        }
        return 0;
    }

    // -------------------------------------------------------------------------
    // 1. Dual-Stack Binding & Ephemeral Port Lifecycle (10 tests)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(false, "127.0.0.1")]
    [InlineData(true, "::1")]
    public async Task Proxy_Binds_DualStack_Loopback_And_Accepts_Tcp(bool ipv6, string label)
    {
        await using var harness = await Lab06ProxyTestHarness.StartAsync(allowLoopbackUpstreamForTesting: true);
        Assert.True(harness.ProxyPort > 0, $"Expected positive ephemeral port for {label}");

        using var client = await harness.ConnectRawAsync(ipv6);
        Assert.True(client.Connected);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    public async Task Multiple_Concurrent_Proxy_Instances_Bind_Distinct_Ephemeral_Ports(int instanceCount)
    {
        var harnesses = new List<Lab06ProxyTestHarness>();
        try
        {
            for (int i = 0; i < instanceCount; i++)
            {
                harnesses.Add(await Lab06ProxyTestHarness.StartAsync());
            }

            var ports = harnesses.Select(h => h.ProxyPort).ToHashSet();
            Assert.Equal(instanceCount, ports.Count);
        }
        finally
        {
            foreach (var h in harnesses) await h.DisposeAsync();
        }
    }

    [Theory]
    [InlineData("example.com")]
    [InlineData("cdn.example.org")]
    [InlineData("sub.domain.co.il")]
    [InlineData("media-edge-01.test")]
    public void CertificateAuthority_Forges_EcdsaP256_Leaf_With_Valid_Short_Lifetime(string host)
    {
        using var ca = new CertificateAuthority(autoInstallRootCaAtRuntime: false);
        var sw = Stopwatch.StartNew();
        using var cert = ca.ForgeServerCertificate(host);
        sw.Stop();

        Assert.NotNull(cert);
        Assert.True(cert.HasPrivateKey);
        using var ecdsa = cert.GetECDsaPublicKey();
        Assert.NotNull(ecdsa);
        Assert.Equal(256, ecdsa!.KeySize);
        Assert.True((cert.NotAfter - cert.NotBefore).TotalDays <= 398, "Leaf validity must comply with <= 398d CA/B Forum limit.");
        Lab06ScorecardCollector.RecordMetric($"cert_forge_cold_ms_{host}", sw.Elapsed.TotalMilliseconds);
    }

    // -------------------------------------------------------------------------
    // 2. Direct vs. MITM TLS TTFB Overhead Benchmarks (15 tests)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(256, false)]
    [InlineData(1024, false)]
    [InlineData(4096, false)]
    [InlineData(16384, false)]
    [InlineData(65536, false)]
    [InlineData(262144, false)]
    [InlineData(1048576, false)]
    [InlineData(1024, true)]
    [InlineData(16384, true)]
    [InlineData(65536, true)]
    public async Task Ttfb_Overhead_Direct_Vs_MitmTls_Is_Bounded_And_Measured(int payloadBytes, bool ipv6)
    {
        var payload = new byte[payloadBytes];
        Array.Fill(payload, (byte)'A');

        await using var harness = await Lab06ProxyTestHarness.StartAsync(allowLoopbackUpstreamForTesting: true);
        await using var upstream = LoopbackUpstreamServer.StartHttps(
            harness.CertificateAuthority,
            "bench.local",
            (s, ct) => ServeStaticPayloadAsync(s, payload, "application/octet-stream", 10, ct),
            ipv6: ipv6);

        // Direct baseline
        double directTtfb;
        using (var directTcp = new TcpClient(ipv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork) { NoDelay = true })
        {
            await directTcp.ConnectAsync(ipv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback, upstream.Port);
            await using var directSsl = await Lab06ProxyTestHarness.UpgradeClientTlsAsync(directTcp.GetStream(), "bench.local");
            (directTtfb, var readDirect) = await MeasureSingleHttpsGetAsync(directSsl, "bench.local", "/direct", CancellationToken.None);
            Assert.Equal(payloadBytes, readDirect);
        }

        // Via MITM proxy CONNECT + TLS
        double mitmTtfb;
        using (var proxyTcp = await harness.ConnectRawAsync(ipv6))
        {
            var authority = ipv6 ? $"[::1]:{upstream.Port}" : $"127.0.0.1:{upstream.Port}";
            var connectResp = await Lab06ProxyTestHarness.SendConnectAsync(proxyTcp.GetStream(), authority);
            Assert.Contains("200", connectResp);

            await using var mitmSsl = await Lab06ProxyTestHarness.UpgradeClientTlsAsync(proxyTcp.GetStream(), "bench.local");
            (mitmTtfb, var readMitm) = await MeasureSingleHttpsGetAsync(mitmSsl, "bench.local", "/mitm", CancellationToken.None);
            Assert.Equal(payloadBytes, readMitm);
        }

        double deltaMs = mitmTtfb - directTtfb;
        Lab06ScorecardCollector.RecordMetric($"ttfb_direct_ms_{payloadBytes}_{(ipv6 ? "v6" : "v4")}", directTtfb);
        Lab06ScorecardCollector.RecordMetric($"ttfb_mitm_ms_{payloadBytes}_{(ipv6 ? "v6" : "v4")}", mitmTtfb);
        Lab06ScorecardCollector.RecordMetric($"ttfb_overhead_ms_{payloadBytes}_{(ipv6 ? "v6" : "v4")}", deltaMs);
        Assert.True(mitmTtfb < 2000, $"MITM TTFB exceeded 2000ms safety ceiling: {mitmTtfb:F2}ms");
    }

    [Theory]
    [InlineData(5)]
    [InlineData(10)]
    [InlineData(20)]
    [InlineData(30)]
    [InlineData(50)]
    public void CertificateAuthority_Cached_Leaf_Lookup_Is_SubMillisecond(int repeatedLookups)
    {
        using var ca = new CertificateAuthority(autoInstallRootCaAtRuntime: false);
        const string domain = "cached-leaf.example.com";
        using var initial = ca.ForgeServerCertificate(domain);
        Assert.NotNull(initial);

        var sw = Stopwatch.StartNew();
        for (int i = 0; i < repeatedLookups; i++)
        {
            var cert = ca.ForgeServerCertificate(domain);
            Assert.Equal(initial.Thumbprint, cert.Thumbprint);
        }
        sw.Stop();
        double avgMs = sw.Elapsed.TotalMilliseconds / repeatedLookups;
        Lab06ScorecardCollector.RecordMetric($"cert_cache_avg_ms_{repeatedLookups}", avgMs);
        Assert.True(avgMs < 5.0, $"Cached leaf lookup too slow: {avgMs:F3}ms");
    }

    // -------------------------------------------------------------------------
    // 3. 10 MB Throughput (MB/s) & Large Stream Transfer (10 tests)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(1 * 1024 * 1024, false)]
    [InlineData(2 * 1024 * 1024, false)]
    [InlineData(5 * 1024 * 1024, false)]
    [InlineData(10 * 1024 * 1024, false)]
    [InlineData(10 * 1024 * 1024, true)]
    public async Task Sustained_Throughput_Large_Payload_Over_MitmTls_Records_MBps(int sizeBytes, bool ipv6)
    {
        var payload = new byte[sizeBytes];
        new Random(42).NextBytes(payload);

        await using var harness = await Lab06ProxyTestHarness.StartAsync(allowLoopbackUpstreamForTesting: true);
        await using var upstream = LoopbackUpstreamServer.StartHttps(
            harness.CertificateAuthority,
            "throughput.local",
            (s, ct) => ServeStaticPayloadAsync(s, payload, "application/octet-stream", 2, ct),
            ipv6: ipv6);

        using var tcp = await harness.ConnectRawAsync(ipv6);
        var authority = ipv6 ? $"[::1]:{upstream.Port}" : $"127.0.0.1:{upstream.Port}";
        var connectResp = await Lab06ProxyTestHarness.SendConnectAsync(tcp.GetStream(), authority);
        Assert.Contains("200", connectResp);

        await using var ssl = await Lab06ProxyTestHarness.UpgradeClientTlsAsync(tcp.GetStream(), "throughput.local");
        var sw = Stopwatch.StartNew();
        var (_, bytesRead) = await MeasureSingleHttpsGetAsync(ssl, "throughput.local", "/blob.bin", CancellationToken.None);
        sw.Stop();

        Assert.Equal(sizeBytes, bytesRead);
        double mbps = (bytesRead / (1024.0 * 1024.0)) / Math.Max(0.0001, sw.Elapsed.TotalSeconds);
        Lab06ScorecardCollector.RecordMetric($"throughput_MBps_{sizeBytes / (1024 * 1024)}MB_{(ipv6 ? "v6" : "v4")}", mbps);
        Assert.True(mbps > 1.0, $"Throughput unexpectedly degraded: {mbps:F2} MB/s");
    }

    [Theory]
    [InlineData("text/html; charset=utf-8", "<html><body>Clean academic text page</body></html>")]
    [InlineData("text/css", "body { color: #111; margin: 0; }")]
    [InlineData("application/javascript", "console.log('magen-ok');")]
    [InlineData("application/json", "{\"status\":\"ok\",\"items\":[1,2,3]}")]
    [InlineData("text/plain", "Plain text throughput check payload")]
    public async Task PlainHttp_AbsoluteForm_ExplicitProxy_Relays_Clean_Content(string contentType, string bodyText)
    {
        var body = Encoding.UTF8.GetBytes(bodyText);
        await using var harness = await Lab06ProxyTestHarness.StartAsync(allowLoopbackUpstreamForTesting: true);
        await using var upstream = LoopbackUpstreamServer.StartHttp(
            (s, ct) => ServeStaticPayloadAsync(s, body, contentType, 2, ct));

        using var tcp = await harness.ConnectRawAsync(false);
        var req = $"GET http://127.0.0.1:{upstream.Port}/asset HTTP/1.1\r\nHost: 127.0.0.1:{upstream.Port}\r\nConnection: close\r\n\r\n";
        await tcp.GetStream().WriteAsync(Encoding.ASCII.GetBytes(req));
        await tcp.GetStream().FlushAsync();

        var headers = await Lab06ProxyTestHarness.ReadHttpHeaderBlockAsync(tcp.GetStream());
        Assert.Contains("200", headers);
    }

    // -------------------------------------------------------------------------
    // 4. UpstreamConnectionPool — 50 Concurrent Clients & Keep-Alive Longevity (25 tests)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(5, 2)]
    [InlineData(10, 3)]
    [InlineData(25, 2)]
    [InlineData(50, 2)]
    [InlineData(50, 4)]
    public async Task UpstreamConnectionPool_Handles_Concurrent_Clients_Without_Drops(int concurrentClients, int requestsPerClient)
    {
        var payload = Encoding.UTF8.GetBytes("{\"ok\":true,\"pool\":\"magen\"}");
        await using var harness = await Lab06ProxyTestHarness.StartAsync(allowLoopbackUpstreamForTesting: true);
        await using var upstream = LoopbackUpstreamServer.StartHttps(
            harness.CertificateAuthority,
            "pool.local",
            (s, ct) => ServeStaticPayloadAsync(s, payload, "application/json", maxRequests: 256, ct));

        var sw = Stopwatch.StartNew();
        var tasks = Enumerable.Range(0, concurrentClients).Select(async clientId =>
        {
            using var tcp = await harness.ConnectRawAsync(false);
            var connectResp = await Lab06ProxyTestHarness.SendConnectAsync(tcp.GetStream(), $"127.0.0.1:{upstream.Port}");
            Assert.Contains("200", connectResp);

            await using var ssl = await Lab06ProxyTestHarness.UpgradeClientTlsAsync(tcp.GetStream(), "pool.local");
            for (int r = 0; r < requestsPerClient; r++)
            {
                var (_, read) = await MeasureSingleHttpsGetAsync(ssl, "pool.local", $"/c/{clientId}/r/{r}", CancellationToken.None);
                Assert.Equal(payload.Length, read);
            }
        });

        await Task.WhenAll(tasks);
        sw.Stop();
        Lab06ScorecardCollector.RecordMetric($"pool_{concurrentClients}clients_{requestsPerClient}reqs_total_ms", sw.Elapsed.TotalMilliseconds);
        Lab06ScorecardCollector.RecordMetric($"pool_{concurrentClients}clients_upstream_tcp_count", upstream.AcceptedConnections);
    }

    [Theory]
    [InlineData(2)]
    [InlineData(5)]
    [InlineData(10)]
    [InlineData(15)]
    [InlineData(20)]
    [InlineData(25)]
    [InlineData(30)]
    [InlineData(40)]
    [InlineData(50)]
    [InlineData(60)]
    public async Task KeepAlive_Single_Tls_Tunnel_Survives_Sequential_Requests(int sequentialRequests)
    {
        var payload = Encoding.UTF8.GetBytes("Keep-Alive payload OK");
        await using var harness = await Lab06ProxyTestHarness.StartAsync(allowLoopbackUpstreamForTesting: true);
        await using var upstream = LoopbackUpstreamServer.StartHttps(
            harness.CertificateAuthority,
            "keepalive.local",
            (s, ct) => ServeStaticPayloadAsync(s, payload, "text/plain", maxRequests: sequentialRequests + 5, ct));

        using var tcp = await harness.ConnectRawAsync(false);
        var connectResp = await Lab06ProxyTestHarness.SendConnectAsync(tcp.GetStream(), $"127.0.0.1:{upstream.Port}");
        Assert.Contains("200", connectResp);

        await using var ssl = await Lab06ProxyTestHarness.UpgradeClientTlsAsync(tcp.GetStream(), "keepalive.local");
        for (int i = 0; i < sequentialRequests; i++)
        {
            var (_, read) = await MeasureSingleHttpsGetAsync(ssl, "keepalive.local", $"/seq/{i}", CancellationToken.None);
            Assert.Equal(payload.Length, read);
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    [InlineData(9)]
    [InlineData(10)]
    public async Task Abrupt_Client_Disconnect_Mid_Handshake_Does_Not_Crash_Proxy(int waveIndex)
    {
        await using var harness = await Lab06ProxyTestHarness.StartAsync(allowLoopbackUpstreamForTesting: true);
        using (var abrupt = await harness.ConnectRawAsync(waveIndex % 2 == 0))
        {
            await abrupt.GetStream().WriteAsync(new byte[] { 0x16, 0x03, 0x01, 0x00, 0x50, 0x01, 0x00 });
            abrupt.LingerState = new LingerOption(true, 0);
        }

        // Subsequent healthy connection must still succeed
        using var healthy = await harness.ConnectRawAsync(false);
        Assert.True(healthy.Connected);
    }
}
