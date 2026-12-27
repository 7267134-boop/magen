using System.Text;
using Magen.Inspect.MitmProxy;
using Xunit;

namespace Magen.Tests.Wave04;

/// <summary>
/// Wave 04 (SCR-20261221-04) — Agent B verification suite:
/// HIGH-13 (Strict RFC 9112 §3.1.1 request-line validation in ValidateRequestFraming &amp; TryGetRequestTarget),
/// CRIT-13 (Complete CRLFCRLF requirement, strict request-line, IPv6 bracket preservation,
///          and canonical Host: normalization in TryRewriteAbsoluteFormRequest).
/// </summary>
public sealed class Wave04_AgentB_Http11FilterSmugglingTests
{
    private static byte[] Ascii(string s) => Encoding.ASCII.GetBytes(s);

    // =========================================================================
    // HIGH-13: Strict RFC 9112 §3.1.1 Request-Line Validation
    // =========================================================================

    [Theory]
    [InlineData("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET /index.html?a=1&b=2 HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("POST /api/v1/submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\n")]
    [InlineData("PUT /items/42 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n")]
    [InlineData("DELETE /items/42 HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("HEAD /status HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("PATCH /profile HTTP/1.1\r\nHost: example.com\r\nContent-Length: 2\r\n\r\n")]
    [InlineData("PROPFIND /dav/ HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("MKCOL /dav/new HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("REPORT /cal/ HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET /legacy HTTP/1.0\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET /path-with_chars.~!$&'()*+,;=:@%20 HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    public void High13_ValidRequestLines_PassValidateRequestFraming(string rawRequest)
    {
        var result = Http11.ValidateRequestFraming(Ascii(rawRequest));
        Assert.NotEqual(HttpFramingKind.Invalid, result.Kind);
    }

    [Theory]
    // Leading / trailing whitespace on request-line
    [InlineData(" GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("\tGET / HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET / HTTP/1.1 \r\nHost: example.com\r\n\r\n")]
    [InlineData("GET / HTTP/1.1\t\r\nHost: example.com\r\n\r\n")]
    // Double-space smuggling (e.g. "GET  /dns-query HTTP/1.1")
    [InlineData("GET  / HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET  /dns-query HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET /  HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET /a /b HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET / HTTP/1.1 extra\r\nHost: example.com\r\n\r\n")]
    // Invalid method tokens (non-tchar)
    [InlineData("G/ET / HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("G(E)T / HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("G:ET / HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("G\tET / HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET\" / HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET@ / HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    // Control chars / HTAB / DEL in request-target
    [InlineData("GET /\tfoo HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET /\x00foo HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET /\u000bfoo HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET /\u001ffoo HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET /\u007ffoo HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    // Missing delimiters or version
    [InlineData("GET\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET /\r\nHost: example.com\r\n\r\n")]
    [InlineData(" / HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    // Malformed / unsupported HTTP versions
    [InlineData("GET / HTTP/0.9\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET / HTTP/1.2\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET / HTTP/2.0\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET / HTTP/3.0\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET / http/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET / HTTP/1.10\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET / NOTHTTP\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET / HTTP/1\r\nHost: example.com\r\n\r\n")]
    public void High13_MalformedOrSmuggledRequestLines_RejectedAsInvalid(string rawRequest)
    {
        var result = Http11.ValidateRequestFraming(Ascii(rawRequest));
        Assert.Equal(HttpFramingKind.Invalid, result.Kind);
        Assert.False(string.IsNullOrWhiteSpace(result.RejectionReason));
    }

    [Theory]
    [InlineData("GET /ok HTTP/1.1\r\nHost: a\r\n\r\n", true, "GET", "/ok")]
    [InlineData("POST /api/x?y=1 HTTP/1.0\r\nHost: a\r\n\r\n", true, "POST", "/api/x?y=1")]
    [InlineData("OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n", true, "OPTIONS", "*")]
    [InlineData("GET  /dns-query HTTP/1.1\r\nHost: a\r\n\r\n", false, "", "")]
    [InlineData("GET /dns-query  HTTP/1.1\r\nHost: a\r\n\r\n", false, "", "")]
    [InlineData(" GET /ok HTTP/1.1\r\nHost: a\r\n\r\n", false, "", "")]
    [InlineData("GET /ok HTTP/1.1 \r\nHost: a\r\n\r\n", false, "", "")]
    [InlineData("GET /ok HTTP/2.0\r\nHost: a\r\n\r\n", false, "", "")]
    [InlineData("GET /\tbad HTTP/1.1\r\nHost: a\r\n\r\n", false, "", "")]
    [InlineData("G:ET /ok HTTP/1.1\r\nHost: a\r\n\r\n", false, "", "")]
    public void High13_TryGetRequestTarget_EnforcesStrictRequestLine(
        string rawRequest, bool expectedOk, string expectedMethod, string expectedTarget)
    {
        var ok = Http11.TryGetRequestTarget(Ascii(rawRequest), out var method, out var target);
        Assert.Equal(expectedOk, ok);
        if (expectedOk)
        {
            Assert.Equal(expectedMethod, method);
            Assert.Equal(expectedTarget, target);
        }
    }

    // =========================================================================
    // CRIT-13: TryRewriteAbsoluteFormRequest — complete headers, Host rewrite, IPv6
    // =========================================================================

    [Theory]
    [InlineData("GET http://example.com/path HTTP/1.1\r\nHost: example.com\r\n")]
    [InlineData("GET http://example.com/path HTTP/1.1\r\n")]
    [InlineData("GET http://example.com/path HTTP/1.1")]
    [InlineData("GET http://example.com/path HTTP/1.1\r\nHost: evil.com")]
    public void Crit13_TryRewriteAbsoluteFormRequest_RejectsIncompleteHeadersWithoutCrlfCrlf(string partialRequest)
    {
        var ok = Http11.TryRewriteAbsoluteFormRequest(Ascii(partialRequest), out _, out _, out _);
        Assert.False(ok);
    }

    [Theory]
    [InlineData("GET http://example.com/path HTTP/1.1\r\nHost: spoofed.com\r\n\r\n", "example.com", 80, "GET /path HTTP/1.1\r\nHost: example.com\r\n")]
    [InlineData("GET http://example.com:8080/a?b=1 HTTP/1.1\r\nHost: spoofed.com\r\n\r\n", "example.com", 8080, "GET /a?b=1 HTTP/1.1\r\nHost: example.com:8080\r\n")]
    [InlineData("GET http://example.com:80/ HTTP/1.1\r\nHost: spoofed.com\r\n\r\n", "example.com", 80, "GET / HTTP/1.1\r\nHost: example.com\r\n")]
    [InlineData("GET http://nohost.example/test HTTP/1.1\r\nUser-Agent: Test\r\n\r\n", "nohost.example", 80, "GET /test HTTP/1.1\r\n")]
    [InlineData("GET http://[2001:db8::1]/v6 HTTP/1.1\r\nHost: spoofed\r\n\r\n", "2001:db8::1", 80, "GET /v6 HTTP/1.1\r\nHost: [2001:db8::1]\r\n")]
    [InlineData("GET http://[2001:db8::1]:8080/v6 HTTP/1.1\r\nHost: spoofed\r\n\r\n", "2001:db8::1", 8080, "GET /v6 HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n")]
    [InlineData("GET http://[::1]:8080/loop HTTP/1.1\r\nHost: other\r\n\r\n", "::1", 8080, "GET /loop HTTP/1.1\r\nHost: [::1]:8080\r\n")]
    public void Crit13_TryRewriteAbsoluteFormRequest_NormalizesHostAndPreservesIpv6Brackets(
        string rawRequest, string expectedHost, int expectedPort, string expectedPrefix)
    {
        var ok = Http11.TryRewriteAbsoluteFormRequest(Ascii(rawRequest), out var rewritten, out var host, out var port);
        Assert.True(ok);
        Assert.Equal(expectedHost, host);
        Assert.Equal(expectedPort, port);

        var text = Encoding.ASCII.GetString(rewritten);
        Assert.StartsWith(expectedPrefix, text, StringComparison.Ordinal);

        // Must contain EXACTLY ONE Host: header and ZERO spoofed hosts
        int hostCount = text.Split("\r\n").Count(l => l.StartsWith("Host:", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(1, hostCount);
        Assert.Contains($"Host: {(expectedHost.Contains(':') ? $"[{expectedHost}]" : expectedHost)}", text, StringComparison.Ordinal);
        Assert.DoesNotContain("spoofed", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("fake1.org", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("fake2.org", text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Crit13_TryRewriteAbsoluteFormRequest_PreservesBodyBytesAfterCrlfCrlf()
    {
        var raw = "POST http://example.com/submit HTTP/1.1\r\nHost: spoofed.example\r\nContent-Length: 11\r\n\r\nHELLO-WORLD";
        Assert.True(Http11.TryRewriteAbsoluteFormRequest(Ascii(raw), out var rewritten, out var host, out var port));
        Assert.Equal("example.com", host);
        Assert.Equal(80, port);

        var text = Encoding.ASCII.GetString(rewritten);
        Assert.EndsWith("\r\n\r\nHELLO-WORLD", text, StringComparison.Ordinal);
        Assert.Contains("Host: example.com\r\n", text, StringComparison.Ordinal);
    }

    [Theory]
    // Malformed request-lines / schemes / authorities
    [InlineData("GET  http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET http://example.com/  HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET http://example.com/ HTTP/2.0\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET http://example.com/ HTTP/1.1 extra\r\nHost: example.com\r\n\r\n")]
    [InlineData(" GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET https://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET ftp://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET http://user:pass@example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET http://example.com:0/ HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET http://example.com:65536/ HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET http://example.com:abc/ HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET http:///missing-host HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("GET /origin-form HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("G:ET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")]
    [InlineData("POST http://api.example.org/v2 HTTP/1.1\r\nHost: fake1.org\r\nHost: fake2.org\r\nContent-Length: 3\r\n\r\nabc")]
    public void Crit13_TryRewriteAbsoluteFormRequest_RejectsMalformedAbsoluteFormRequests(string rawRequest)
    {
        var ok = Http11.TryRewriteAbsoluteFormRequest(Ascii(rawRequest), out _, out _, out _);
        Assert.False(ok);
    }
}
