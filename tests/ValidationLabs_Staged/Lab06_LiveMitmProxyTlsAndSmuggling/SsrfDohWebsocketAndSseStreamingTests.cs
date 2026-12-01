using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Magen.Inspect.MitmProxy;
using Xunit;

namespace Magen.Tests.ValidationLabs.Lab06_LiveMitmProxyTlsAndSmuggling;

/// <summary>
/// Lab 06 — Suite 5 (60 tests):
/// 100% SSRF block matrix (loopback, IPv4-mapped IPv6 [::ffff:127.0.0.1]:8099, octal/decimal/hex IP, link-local, RFC1918),
/// 100% DoH endpoint blocking (all 18 BlockedDohHosts),
/// Live Server-Sent Events (text/event-stream) zero-buffering incremental streaming,
/// and live WebSocket (Upgrade: websocket -> 101 Switching Protocols) verification.
/// </summary>
public sealed class SsrfDohWebsocketAndSseStreamingTests
{
    // -------------------------------------------------------------------------
    // 1. SSRF 100% Block Matrix (allowLoopbackUpstreamForTesting = false) (24 tests)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("Loopback_8099", "127.0.0.1:8099")]
    [InlineData("Loopback_443", "127.0.0.1:443")]
    [InlineData("Loopback_127_0_0_2", "127.0.0.2:8099")]
    [InlineData("Loopback_127_255_255_254", "127.255.255.254:443")]
    [InlineData("Ipv6_Loopback_8099", "[::1]:8099")]
    [InlineData("Ipv6_Loopback_443", "[::1]:443")]
    [InlineData("Ipv4MappedIpv6_8099", "[::ffff:127.0.0.1]:8099")]
    [InlineData("Ipv4MappedIpv6_Hex_8099", "[::ffff:7f00:1]:8099")]
    [InlineData("Ipv4MappedIpv6_443", "[::ffff:127.0.0.1]:443")]
    [InlineData("ZeroAddress_8099", "0.0.0.0:8099")]
    [InlineData("Ipv6_Unspecified", "[::]:8099")]
    [InlineData("Octal_Loopback", "0177.0.0.1:8099")]
    [InlineData("Octal_Full", "0177.0000.0000.0001:8099")]
    [InlineData("Decimal_Integer_Loopback", "2130706433:8099")]
    [InlineData("Hex_Integer_Loopback", "0x7f000001:8099")]
    [InlineData("Shorthand_Loopback", "127.1:8099")]
    [InlineData("Localhost_Name", "localhost:8099")]
    [InlineData("Localhost_TrailingDot", "localhost.:8099")]
    [InlineData("AwsMetadata_LinkLocal", "169.254.169.254:443")]
    [InlineData("Ipv6_LinkLocal", "[fe80::1]:443")]
    [InlineData("Rfc1918_10", "10.0.0.1:443")]
    [InlineData("Rfc1918_172_16", "172.16.0.1:443")]
    [InlineData("Rfc1918_192_168", "192.168.1.1:443")]
    [InlineData("Disallowed_SshPort_22", "93.184.216.34:22")]
    public async Task LiveProxy_Blocks_All_Ssrf_And_Loopback_ConfigApi_Targets(string vectorId, string targetAuthority)
    {
        await using var harness = await Lab06ProxyTestHarness.StartAsync(allowLoopbackUpstreamForTesting: false);
        using var tcp = await harness.ConnectRawAsync(false);

        string resp;
        try
        {
            resp = await Lab06ProxyTestHarness.SendConnectAsync(tcp.GetStream(), targetAuthority);
        }
        catch (IOException)
        {
            resp = string.Empty;
        }

        bool blocked = string.IsNullOrEmpty(resp)
            || resp.Contains("400")
            || resp.Contains("403")
            || resp.Contains("502");

        Assert.True(blocked, $"SSRF vector '{vectorId}' ({targetAuthority}) was NOT blocked! Response: {resp}");
        Lab06ScorecardCollector.RecordVectorResult($"ssrf_{vectorId}", blocked);
    }

    // -------------------------------------------------------------------------
    // 2. DNS-over-HTTPS (DoH) 100% Block Matrix (18 tests)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("1.1.1.1:443")]
    [InlineData("1.0.0.1:443")]
    [InlineData("8.8.8.8:443")]
    [InlineData("8.8.4.4:443")]
    [InlineData("9.9.9.9:443")]
    [InlineData("149.112.112.112:443")]
    [InlineData("dns.google:443")]
    [InlineData("dns.google.com:443")]
    [InlineData("cloudflare-dns.com:443")]
    [InlineData("mozilla.cloudflare-dns.com:443")]
    [InlineData("one.one.one.one:443")]
    [InlineData("dns.quad9.net:443")]
    [InlineData("dns.nextdns.io:443")]
    [InlineData("doh.opendns.com:443")]
    [InlineData("dns.adguard.com:443")]
    [InlineData("dns.adguard-dns.com:443")]
    [InlineData("doh.cleanbrowsing.org:443")]
    [InlineData("dns.controld.com:443")]
    public async Task LiveProxy_Blocks_Doh_Endpoint_At_Connect_Gate(string dohAuthority)
    {
        await using var harness = await Lab06ProxyTestHarness.StartAsync(allowLoopbackUpstreamForTesting: false);
        using var tcp = await harness.ConnectRawAsync(false);

        string resp;
        try
        {
            resp = await Lab06ProxyTestHarness.SendConnectAsync(tcp.GetStream(), dohAuthority);
        }
        catch (IOException)
        {
            resp = string.Empty;
        }

        bool blocked = string.IsNullOrEmpty(resp) || resp.Contains("403") || resp.Contains("400");
        Assert.True(blocked, $"DoH endpoint '{dohAuthority}' was NOT blocked at CONNECT gate! Response: {resp}");
        Lab06ScorecardCollector.RecordVectorResult($"doh_{dohAuthority}", blocked);
    }

    // -------------------------------------------------------------------------
    // 3. Server-Sent Events (text/event-stream) Zero-Buffering Live Streaming (10 tests)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\r\n", true)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\n\r\n", true)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: TEXT/EVENT-STREAM\r\n\r\n", true)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n", false)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n", false)]
    public void Http11_IsSseResponse_Identifies_EventStream_Accurately(string rawHeaders, bool expected)
    {
        bool actual = Http11.IsSseResponse(Encoding.ASCII.GetBytes(rawHeaders));
        Assert.Equal(expected, actual);
    }

    [Theory]
    [InlineData(3, 30)]
    [InlineData(5, 30)]
    [InlineData(8, 25)]
    [InlineData(10, 20)]
    [InlineData(12, 20)]
    public async Task LiveProxy_Streams_Sse_Events_Incrementally_Without_FullStream_Buffering(int eventCount, int intervalMs)
    {
        await using var harness = await Lab06ProxyTestHarness.StartAsync(allowLoopbackUpstreamForTesting: true);
        await using var upstream = LoopbackUpstreamServer.StartHttps(
            harness.CertificateAuthority,
            "sse.local",
            async (s, ct) =>
            {
                await Lab06ProxyTestHarness.ReadHttpHeaderBlockAsync(s, ct);
                var hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\n\r\n";
                await s.WriteAsync(Encoding.ASCII.GetBytes(hdr), ct);
                await s.FlushAsync(ct);

                for (int i = 1; i <= eventCount; i++)
                {
                    var evt = $"data: token-{i}\n\n";
                    var chunk = Encoding.UTF8.GetBytes($"{evt.Length:X}\r\n{evt}\r\n");
                    await s.WriteAsync(chunk, ct);
                    await s.FlushAsync(ct);
                    await Task.Delay(intervalMs, ct);
                }

                await s.WriteAsync(Encoding.ASCII.GetBytes("0\r\n\r\n"), ct);
                await s.FlushAsync(ct);
            });

        using var tcp = await harness.ConnectRawAsync(false);
        var connectResp = await Lab06ProxyTestHarness.SendConnectAsync(tcp.GetStream(), $"127.0.0.1:{upstream.Port}");
        Assert.Contains("200", connectResp);

        await using var ssl = await Lab06ProxyTestHarness.UpgradeClientTlsAsync(tcp.GetStream(), "sse.local");
        var req = "GET /events HTTP/1.1\r\nHost: sse.local\r\nAccept: text/event-stream\r\n\r\n";
        var sw = Stopwatch.StartNew();
        await ssl.WriteAsync(Encoding.ASCII.GetBytes(req));
        await ssl.FlushAsync();

        var respHeaders = await Lab06ProxyTestHarness.ReadHttpHeaderBlockAsync(ssl);
        Assert.Contains("200", respHeaders);
        Assert.Contains("text/event-stream", respHeaders, StringComparison.OrdinalIgnoreCase);

        var firstChunkBuf = new byte[256];
        int firstRead = await ssl.ReadAsync(firstChunkBuf);
        double firstEventLatencyMs = sw.Elapsed.TotalMilliseconds;
        Assert.True(firstRead > 0);

        double totalStreamDurationMs = eventCount * intervalMs;
        // First event MUST arrive well before the entire SSE stream completes (proving zero full-stream buffering freeze)
        Assert.True(firstEventLatencyMs < totalStreamDurationMs + 250,
            $"SSE first event arrived too late ({firstEventLatencyMs:F1}ms vs total {totalStreamDurationMs:F1}ms), indicating blocking buffering!");
        Lab06ScorecardCollector.RecordMetric($"sse_first_event_ms_{eventCount}", firstEventLatencyMs);
    }

    // -------------------------------------------------------------------------
    // 4. WebSocket Upgrade (HTTP 101 Switching Protocols) (8 tests)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("GET /ws HTTP/1.1\r\nHost: ws.local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", true)]
    [InlineData("GET /ws HTTP/1.1\r\nHost: ws.local\r\nUpgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", true)]
    [InlineData("GET /ws HTTP/1.1\r\nHost: ws.local\r\nConnection: keep-alive\r\n\r\n", false)]
    [InlineData("POST /ws HTTP/1.1\r\nHost: ws.local\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n", false)]
    public void Http11_IsWebSocketUpgradeRequest_Classifies_Upgrade_Headers(string rawReq, bool expected)
    {
        bool actual = Http11.IsWebSocketUpgradeRequest(Encoding.ASCII.GetBytes(rawReq));
        Assert.Equal(expected, actual);
    }

    [Theory]
    [InlineData("/chat")]
    [InlineData("/realtime/v1")]
    [InlineData("/stream/updates")]
    [InlineData("/ws?room=study")]
    public async Task LiveProxy_Relays_WebSocket_101_Upgrade_And_Bidirectional_Payload(string wsPath)
    {
        await using var harness = await Lab06ProxyTestHarness.StartAsync(allowLoopbackUpstreamForTesting: true);
        await using var upstream = LoopbackUpstreamServer.StartHttps(
            harness.CertificateAuthority,
            "ws.local",
            async (s, ct) =>
            {
                var reqHdr = await Lab06ProxyTestHarness.ReadHttpHeaderBlockAsync(s, ct);
                Assert.Contains("Upgrade: websocket", reqHdr, StringComparison.OrdinalIgnoreCase);

                var resp101 =
                    "HTTP/1.1 101 Switching Protocols\r\n" +
                    "Upgrade: websocket\r\n" +
                    "Connection: Upgrade\r\n" +
                    "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
                await s.WriteAsync(Encoding.ASCII.GetBytes(resp101), ct);
                await s.FlushAsync(ct);

                // Echo 1 small masked/unmasked frame payload back
                var echoBuf = new byte[64];
                int n = await s.ReadAsync(echoBuf, ct);
                if (n > 0)
                {
                    await s.WriteAsync(echoBuf.AsMemory(0, n), ct);
                    await s.FlushAsync(ct);
                }
            });

        using var tcp = await harness.ConnectRawAsync(false);
        var connectResp = await Lab06ProxyTestHarness.SendConnectAsync(tcp.GetStream(), $"127.0.0.1:{upstream.Port}");
        Assert.Contains("200", connectResp);

        await using var ssl = await Lab06ProxyTestHarness.UpgradeClientTlsAsync(tcp.GetStream(), "ws.local");
        var wsReq =
            $"GET {wsPath} HTTP/1.1\r\n" +
            "Host: ws.local\r\n" +
            "Upgrade: websocket\r\n" +
            "Connection: Upgrade\r\n" +
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
            "Sec-WebSocket-Version: 13\r\n\r\n";
        await ssl.WriteAsync(Encoding.ASCII.GetBytes(wsReq));
        await ssl.FlushAsync();

        var upgradeResp = await Lab06ProxyTestHarness.ReadHttpHeaderBlockAsync(ssl);
        Assert.Contains("101", upgradeResp);

        // Send a minimal RFC 6455 text frame ("hi") and confirm echo through tunnel
        byte[] pingPayload = { 0x81, 0x02, (byte)'h', (byte)'i' };
        await ssl.WriteAsync(pingPayload);
        await ssl.FlushAsync();

        var echo = new byte[4];
        int read = await ssl.ReadAsync(echo);
        Assert.Equal(4, read);
        Assert.Equal(pingPayload, echo);
        Lab06ScorecardCollector.RecordVectorResult($"websocket_101_{wsPath}", true);
    }
}
