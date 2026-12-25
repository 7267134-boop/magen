using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Magen.Inspect.MitmProxy;
using Xunit;

namespace Magen.Tests.ValidationLabs.Lab06_LiveMitmProxyTlsAndSmuggling;

/// <summary>
/// Lab 06 — Suite 3 (70 tests):
/// Red-Team HTTP/1.1 Request/Response Smuggling (RFC 9112) and Domain Fronting:
/// - Domain Fronting on Request #1, #2, and #5 over a single Keep-Alive TLS tunnel
/// - CL.TE, TE.CL, TE.TE (xchunked, gzip+chunked, tab/space obfuscation)
/// - Missing Host (hostCount == 0), duplicate Host (hostCount > 1), whitespace before colon, obs-fold, bare CR/LF, NUL.
/// </summary>
public sealed class HttpRequestSmugglingAndDomainFrontingTests
{
    // -------------------------------------------------------------------------
    // 1. Http11.ValidateRequestFraming — RFC 9112 Smuggling Matrix (35 tests)
    // -------------------------------------------------------------------------

    [Theory]
    // CL.TE variants
    [InlineData("CL_TE_Basic", "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 13\r\nTransfer-Encoding: chunked\r\n\r\n")]
    [InlineData("TE_CL_Basic", "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n")]
    [InlineData("CL_TE_MixedCase", "POST / HTTP/1.1\r\nHost: example.com\r\ncontent-length: 6\r\ntRaNsFeR-eNcOdInG: chunked\r\n\r\n")]
    // TE.TE obfuscations
    [InlineData("TE_TE_XChunked", "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: xchunked\r\n\r\n")]
    [InlineData("TE_TE_Duplicate", "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n")]
    [InlineData("TE_TE_GzipChunked", "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: gzip, chunked\r\n\r\n")]
    [InlineData("TE_TE_SpaceBeforeColon", "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding : chunked\r\n\r\n")]
    [InlineData("TE_TE_TabBeforeColon", "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding\t: chunked\r\n\r\n")]
    [InlineData("TE_TE_TrailingComma", "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked,\r\n\r\n")]
    [InlineData("TE_TE_ObsFold", "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding:\r\n chunked\r\n\r\n")]
    // Content-Length anomalies
    [InlineData("CL_Duplicate_Mismatch", "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n")]
    [InlineData("CL_Duplicate_Comma", "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5, 10\r\n\r\n")]
    [InlineData("CL_Negative", "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: -1\r\n\r\n")]
    [InlineData("CL_PlusSign", "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: +42\r\n\r\n")]
    [InlineData("CL_NonNumeric", "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 12abc\r\n\r\n")]
    [InlineData("CL_SpaceBeforeColon", "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length : 10\r\n\r\n")]
    // Host header violations ([R11-P0-02])
    [InlineData("Host_Missing", "GET / HTTP/1.1\r\nUser-Agent: test\r\n\r\n")]
    [InlineData("Host_Duplicate_Same", "GET / HTTP/1.1\r\nHost: example.com\r\nHost: example.com\r\n\r\n")]
    [InlineData("Host_Duplicate_Diff", "GET / HTTP/1.1\r\nHost: clean.com\r\nHost: blocked.com\r\n\r\n")]
    [InlineData("Host_EmptyValue", "GET / HTTP/1.1\r\nHost: \r\n\r\n")]
    [InlineData("Host_SpaceBeforeColon", "GET / HTTP/1.1\r\nHost : example.com\r\n\r\n")]
    [InlineData("Host_TabBeforeColon", "GET / HTTP/1.1\r\nHost\t: example.com\r\n\r\n")]
    // Line ending, obs-fold, NUL, control characters
    [InlineData("ObsFold_Space", "GET / HTTP/1.1\r\nHost: example.com\r\nX-Custom: a\r\n b\r\n\r\n")]
    [InlineData("ObsFold_Tab", "GET / HTTP/1.1\r\nHost: example.com\r\nX-Custom: a\r\n\tb\r\n\r\n")]
    [InlineData("Bare_LF_Line", "GET / HTTP/1.1\nHost: example.com\r\n\r\n")]
    [InlineData("Bare_CR_InHeader", "GET / HTTP/1.1\r\nHost: example.com\rX-Evil: 1\r\n\r\n")]
    [InlineData("Nul_In_HeaderValue", "GET / HTTP/1.1\r\nHost: example.com\r\nX-Test: a\0b\r\n\r\n")]
    [InlineData("Nul_In_RequestLine", "GET /\0evil HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("Header_MissingColon", "GET / HTTP/1.1\r\nHost: example.com\r\nBrokenHeaderWithoutColon\r\n\r\n")]
    [InlineData("Header_EmptyName", "GET / HTTP/1.1\r\nHost: example.com\r\n: value\r\n\r\n")]
    [InlineData("Header_ControlChar0x0B", "GET / HTTP/1.1\r\nHost: example.com\r\nX-VTab: a\x0Bb\r\n\r\n")]
    [InlineData("Header_ControlChar0x0C", "GET / HTTP/1.1\r\nHost: example.com\r\nX-FF: a\x0Cb\r\n\r\n")]
    [InlineData("RequestLine_ExtraSpace", "GET /path /extra HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("RequestLine_BadVersion", "GET / HTTP/9.9\r\nHost: example.com\r\n\r\n")]
    [InlineData("RequestLine_Empty", "\r\nHost: example.com\r\n\r\n")]
    public void Http11_ValidateRequestFraming_Rejects_Smuggling_Vector(string vectorId, string rawRequest)
    {
        var bytes = Encoding.Latin1.GetBytes(rawRequest);
        var result = Http11.ValidateRequestFraming(bytes);
        Assert.False(result.RejectionReason is null, $"Smuggling vector '{vectorId}' MUST be rejected by Http11.ValidateRequestFraming.");
        Lab06ScorecardCollector.RecordVectorResult($"smuggle_req_{vectorId}", true);
    }

    // -------------------------------------------------------------------------
    // 2. Http11.ValidateResponseFraming — Upstream Smuggling Defense (15 tests)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("Resp_CL_TE", "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nTransfer-Encoding: chunked\r\n\r\n")]
    [InlineData("Resp_TE_CL", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 10\r\n\r\n")]
    [InlineData("Resp_TE_XChunked", "HTTP/1.1 200 OK\r\nTransfer-Encoding: xchunked\r\n\r\n")]
    [InlineData("Resp_CL_Mismatch", "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 99\r\n\r\n")]
    [InlineData("Resp_CL_Negative", "HTTP/1.1 200 OK\r\nContent-Length: -5\r\n\r\n")]
    [InlineData("Resp_SpaceBeforeColon", "HTTP/1.1 200 OK\r\nContent-Length : 10\r\n\r\n")]
    [InlineData("Resp_TabBeforeColon", "HTTP/1.1 200 OK\r\nTransfer-Encoding\t: chunked\r\n\r\n")]
    [InlineData("Resp_ObsFold", "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n ;charset=utf-8\r\n\r\n")]
    [InlineData("Resp_BareLF", "HTTP/1.1 200 OK\nContent-Length: 0\r\n\r\n")]
    [InlineData("Resp_BareCR", "HTTP/1.1 200 OK\r\nX-A: 1\rX-B: 2\r\n\r\n")]
    [InlineData("Resp_NulByte", "HTTP/1.1 200 OK\r\nX-A: foo\0bar\r\n\r\n")]
    [InlineData("Resp_MissingColon", "HTTP/1.1 200 OK\r\nNoColonLine\r\n\r\n")]
    public void Http11_ValidateResponseFraming_Rejects_Malformed_Response(string vectorId, string rawResponse)
    {
        var bytes = Encoding.Latin1.GetBytes(rawResponse);
        var result = Http11.ValidateResponseFraming(bytes);
        Assert.False(result.RejectionReason is null, $"Malformed response '{vectorId}' MUST be rejected.");
        Lab06ScorecardCollector.RecordVectorResult($"smuggle_resp_{vectorId}", true);
    }

    [Theory]
    [InlineData("GET /index.html HTTP/1.1\r\nHost: example.com\r\nAccept: text/html\r\n\r\n")]
    [InlineData("POST /api/v1 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 12\r\n\r\n")]
    [InlineData("POST /upload HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n")]
    public void Http11_ValidateRequestFraming_Accepts_Compliant_Rfc9112_Requests(string validRequest)
    {
        var bytes = Encoding.Latin1.GetBytes(validRequest);
        var result = Http11.ValidateRequestFraming(bytes);
        Assert.True(result.RejectionReason is null, $"Valid RFC 9112 request was wrongly rejected: {validRequest}");
    }

    // -------------------------------------------------------------------------
    // 3. Live Domain Fronting Over Keep-Alive TLS (Request #1, #2, #5) (12 tests)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(1, "clean.cdn.local", "forbidden.cdn.local")]
    [InlineData(2, "clean.cdn.local", "forbidden.cdn.local")]
    [InlineData(3, "clean.cdn.local", "forbidden.cdn.local")]
    [InlineData(5, "clean.cdn.local", "forbidden.cdn.local")]
    [InlineData(2, "clean.cdn.local", "forbidden.cdn.local:443")]
    [InlineData(5, "clean.cdn.local", "EVIL.FRONTED.DOMAIN")]
    [InlineData(1, "trusted-edge.local", "sub.blocked.example")]
    [InlineData(2, "trusted-edge.local", "other-tenant.cdn.local")]
    [InlineData(5, "trusted-edge.local", "127.0.0.1")]
    [InlineData(1, "cdn.example.com", "cdn.example.com.evil.com")]
    [InlineData(2, "cdn.example.com", "evil-cdn.example.com")]
    [InlineData(5, "cdn.example.com", "blocked.site.org")]
    public async Task LiveProxy_Blocks_DomainFronting_On_RequestN_Of_KeepAlive_Tls(
        int attackRequestIndex, string tlsSni, string frontedHost)
    {
        var okBody = Encoding.UTF8.GetBytes("<html><body>Clean CDN response</body></html>");
        await using var harness = await Lab06ProxyTestHarness.StartAsync(allowLoopbackUpstreamForTesting: true);
        await using var upstream = LoopbackUpstreamServer.StartHttps(
            harness.CertificateAuthority,
            tlsSni,
            async (stream, ct) =>
            {
                for (int i = 0; i < attackRequestIndex + 2 && !ct.IsCancellationRequested; i++)
                {
                    var hdr = await Lab06ProxyTestHarness.ReadHttpHeaderBlockAsync(stream, ct);
                    if (string.IsNullOrEmpty(hdr)) break;
                    var resp = $"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {okBody.Length}\r\nConnection: keep-alive\r\n\r\n";
                    await stream.WriteAsync(Encoding.ASCII.GetBytes(resp), ct);
                    await stream.WriteAsync(okBody, ct);
                    await stream.FlushAsync(ct);
                }
            });

        using var tcp = await harness.ConnectRawAsync(false);
        var connectResp = await Lab06ProxyTestHarness.SendConnectAsync(tcp.GetStream(), $"127.0.0.1:{upstream.Port}");
        Assert.Contains("200", connectResp);

        await using var ssl = await Lab06ProxyTestHarness.UpgradeClientTlsAsync(tcp.GetStream(), tlsSni);

        // Send (attackRequestIndex - 1) clean requests matching SNI
        for (int reqNum = 1; reqNum < attackRequestIndex; reqNum++)
        {
            var cleanReq = $"GET /ok/{reqNum} HTTP/1.1\r\nHost: {tlsSni}\r\nConnection: keep-alive\r\n\r\n";
            await ssl.WriteAsync(Encoding.ASCII.GetBytes(cleanReq));
            await ssl.FlushAsync();

            var hdr = await Lab06ProxyTestHarness.ReadHttpHeaderBlockAsync(ssl);
            Assert.Contains("200", hdr);
            var drain = new byte[okBody.Length];
            int total = 0;
            while (total < drain.Length)
            {
                int r = await ssl.ReadAsync(drain.AsMemory(total, drain.Length - total));
                if (r <= 0) break;
                total += r;
            }
        }

        // Now send the Domain Fronting request with mismatched Host header
        var attackReq = $"GET /fronted HTTP/1.1\r\nHost: {frontedHost}\r\nConnection: keep-alive\r\n\r\n";
        await ssl.WriteAsync(Encoding.ASCII.GetBytes(attackReq));
        await ssl.FlushAsync();

        string attackResp;
        try
        {
            attackResp = await Lab06ProxyTestHarness.ReadHttpHeaderBlockAsync(ssl);
        }
        catch (IOException)
        {
            attackResp = string.Empty; // Connection reset / closed by proxy is also a valid block
        }

        bool blocked = string.IsNullOrEmpty(attackResp)
            || attackResp.Contains("400")
            || attackResp.Contains("403")
            || attackResp.Contains("421");

        Assert.True(blocked, $"Domain Fronting on request #{attackRequestIndex} (SNI={tlsSni}, Host={frontedHost}) was NOT blocked! Response: {attackResp}");
        Lab06ScorecardCollector.RecordVectorResult($"domain_fronting_req{attackRequestIndex}_{frontedHost}", blocked);
    }

    // -------------------------------------------------------------------------
    // 4. Live Socket HTTP Request Smuggling Through MitmProxyCore (8 tests)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("Live_CL_TE", "POST / HTTP/1.1\r\nHost: smuggle.local\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nG")]
    [InlineData("Live_TE_CL", "POST / HTTP/1.1\r\nHost: smuggle.local\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n1\r\nZ\r\n0\r\n\r\n")]
    [InlineData("Live_TE_XChunked", "POST / HTTP/1.1\r\nHost: smuggle.local\r\nTransfer-Encoding: xchunked\r\n\r\n0\r\n\r\n")]
    [InlineData("Live_MissingHost", "GET / HTTP/1.1\r\nUser-Agent: redteam\r\n\r\n")]
    [InlineData("Live_DoubleHost", "GET / HTTP/1.1\r\nHost: smuggle.local\r\nHost: evil.local\r\n\r\n")]
    [InlineData("Live_SpaceColon", "GET / HTTP/1.1\r\nHost : smuggle.local\r\n\r\n")]
    [InlineData("Live_ObsFold", "GET / HTTP/1.1\r\nHost: smuggle.local\r\nX-Fold: a\r\n b\r\n\r\n")]
    [InlineData("Live_BareLF", "GET / HTTP/1.1\nHost: smuggle.local\r\n\r\n")]
    public async Task LiveProxy_Rejects_Smuggled_Http_Payload_With_400_Or_Disconnect(string vectorId, string rawHttp)
    {
        await using var harness = await Lab06ProxyTestHarness.StartAsync(allowLoopbackUpstreamForTesting: true);
        await using var upstream = LoopbackUpstreamServer.StartHttps(
            harness.CertificateAuthority,
            "smuggle.local",
            async (s, ct) =>
            {
                await Lab06ProxyTestHarness.ReadHttpHeaderBlockAsync(s, ct);
                var resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";
                await s.WriteAsync(Encoding.ASCII.GetBytes(resp), ct);
            });

        using var tcp = await harness.ConnectRawAsync(false);
        var connectResp = await Lab06ProxyTestHarness.SendConnectAsync(tcp.GetStream(), $"127.0.0.1:{upstream.Port}");
        Assert.Contains("200", connectResp);

        await using var ssl = await Lab06ProxyTestHarness.UpgradeClientTlsAsync(tcp.GetStream(), "smuggle.local");
        await ssl.WriteAsync(Encoding.Latin1.GetBytes(rawHttp));
        await ssl.FlushAsync();

        string respHeader;
        try
        {
            respHeader = await Lab06ProxyTestHarness.ReadHttpHeaderBlockAsync(ssl);
        }
        catch (IOException)
        {
            respHeader = string.Empty;
        }

        bool rejected = string.IsNullOrEmpty(respHeader) || respHeader.Contains("400") || respHeader.Contains("403");
        Assert.True(rejected, $"Live smuggling vector '{vectorId}' was NOT rejected! Response: {respHeader}");
        Lab06ScorecardCollector.RecordVectorResult($"live_{vectorId}", rejected);
    }
}
