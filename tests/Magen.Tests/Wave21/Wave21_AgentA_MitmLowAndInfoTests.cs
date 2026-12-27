namespace Magen.Tests.Wave21;

using System.Buffers.Binary;
using System.Net;
using System.Text;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

/// <summary>
/// Wave 21 Agent A regression suite (SCR-20261226-21): LOW-01..04 &amp; INFO-01 (MITM Proxy).
/// </summary>
public sealed class Wave21_AgentA_MitmLowAndInfoTests
{
    [Theory]
    [InlineData("GET / HTTP/1.0\r\nHost: example.com\r\n\r\n", true)]
    [InlineData("GET / HTTP/1.0\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n", false)]
    [InlineData("GET / HTTP/1.0\r\nHost: example.com\r\nConnection: close\r\n\r\n", true)]
    [InlineData("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", false)]
    [InlineData("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n", true)]
    public void Low02_ShouldCloseForClientRequest_HonorsHttp10DefaultClose(string rawReq, bool expectedClose)
    {
        var bytes = Encoding.ASCII.GetBytes(rawReq);
        Assert.Equal(expectedClose, Http11.ShouldCloseForClientRequest(bytes));
    }

    [Fact]
    public void Low02_RewriteRequestHeaders_NeverEmitsKeepAliveForBareHttp10()
    {
        var req = "GET /index.html HTTP/1.0\r\nHost: example.com\r\n\r\n"u8;
        var rewritten = Encoding.ASCII.GetString(Http11.RewriteRequestHeaders(req, preserveKeepAlive: true));
        Assert.Contains("Connection: close\r\n", rewritten, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Connection: keep-alive", rewritten, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Low02_RewriteResponseHeadersForInspection_RespectsPreserveKeepAliveFalse()
    {
        var resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"u8;
        var rewritten = Encoding.ASCII.GetString(
            Http11.RewriteResponseHeadersForInspection(resp, exactContentLength: 12, preserveKeepAlive: false));
        Assert.Contains("Connection: close\r\n", rewritten, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Content-Length: 12\r\n", rewritten, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Low03_MitmProxyCore_StartAfterDispose_ThrowsObjectDisposedException()
    {
        using var ca = new CertificateAuthority();
        var scoring = new TextScoringEngine(Array.Empty<string>());
        var proxy = new MitmProxyCore(ca, scoring, NullLogger<MitmProxyCore>.Instance, listenPort: 0);
        proxy.Dispose();
        Assert.Throws<ObjectDisposedException>(() => proxy.Start());
    }

    [Theory]
    [InlineData("::1.2.3.4", true)]            // IPv4-compatible ::/96
    [InlineData("2002:0102:0304::1", true)]    // 6to4 2002::/16
    [InlineData("64:ff9b::1.2.3.4", true)]     // NAT64 64:ff9b::/96
    [InlineData("64:ff9b::7f00:1", true)]      // NAT64 loopback
    [InlineData("2606:4700:4700::1111", false)] // Public IPv6 remains allowed
    public void Low04_IsDisallowedUpstreamAddress_BlocksIpv6TransitionRanges(string ipText, bool expectedBlocked)
    {
        var ip = IPAddress.Parse(ipText);
        Assert.Equal(expectedBlocked, MitmProxyCore.IsDisallowedUpstreamAddress(ip));
    }

    [Fact]
    public void Low04_TryGetContentEncoding_IgnoresStartLine()
    {
        var req = "GET /api?x=Content-Encoding:gzip HTTP/1.1\r\nHost: example.com\r\n\r\n"u8;
        Assert.False(Http11.TryGetContentEncoding(req, out var enc));
        Assert.Equal(string.Empty, enc);

        var resp = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n"u8;
        Assert.True(Http11.TryGetContentEncoding(resp, out var respEnc));
        Assert.Equal("gzip", respEnc);
    }

    [Fact]
    public void Info01_HasEchExtension_RejectsTruncatedAndOversizedRecordLengths()
    {
        var malformed = new byte[64];
        malformed[0] = 0x16; // Handshake
        malformed[1] = 0x03;
        malformed[2] = 0x01;
        BinaryPrimitives.WriteUInt16BigEndian(malformed.AsSpan(3, 2), 20000); // > 16384 max TLS record payload
        Assert.False(SniExtractor.HasEchExtension(malformed));

        var truncatedExt = new byte[64];
        truncatedExt[0] = 0x16;
        truncatedExt[1] = 0x03;
        truncatedExt[2] = 0x03;
        BinaryPrimitives.WriteUInt16BigEndian(truncatedExt.AsSpan(3, 2), 59);
        truncatedExt[5] = 0x01; // ClientHello
        truncatedExt[8] = 55;
        truncatedExt[43] = 0; // session id len
        BinaryPrimitives.WriteUInt16BigEndian(truncatedExt.AsSpan(44, 2), 0); // cipher suites len
        truncatedExt[46] = 0; // comp len
        BinaryPrimitives.WriteUInt16BigEndian(truncatedExt.AsSpan(47, 2), 10); // ext len
        BinaryPrimitives.WriteUInt16BigEndian(truncatedExt.AsSpan(49, 2), SniExtractor.TlsExtensionEch);
        BinaryPrimitives.WriteUInt16BigEndian(truncatedExt.AsSpan(51, 2), 200); // overflows extEnd
        Assert.False(SniExtractor.HasEchExtension(truncatedExt));
    }

    [Fact]
    public void Low01_Low03_MitmProxyCore_SourceContract_RemovesDeadFieldsAndPassesExtractorOptions()
    {
        var src = File.ReadAllText(Path.Combine(FindRepoRoot(), "src", "Magen.Inspect", "MitmProxy", "KestrelMitmProxy.cs"));
        Assert.DoesNotContain("private readonly CssInjector? _cssInjector;", src, StringComparison.Ordinal);
        Assert.DoesNotContain("private readonly DualScoringEngine? _dualScoring;", src, StringComparison.Ordinal);
        Assert.DoesNotContain("private readonly TextAnalysisRouter? _textRouter;", src, StringComparison.Ordinal);
        Assert.Contains("new VideoStreamExtractor(_videoExtractorOptions)", src, StringComparison.Ordinal);
        Assert.Contains("ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);", src, StringComparison.Ordinal);
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !Directory.Exists(Path.Combine(dir.FullName, "src")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }
}
