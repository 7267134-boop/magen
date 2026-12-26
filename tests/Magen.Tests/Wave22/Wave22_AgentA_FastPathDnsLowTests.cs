namespace Magen.Tests.Wave22;

using System.Buffers.Binary;
using System.Net;
using Magen.FastPath;
using Magen.Shared;
using Xunit;

/// <summary>
/// Wave 22 Agent A regression suite (SCR-20261226-22): LOW-23..31 &amp; INFO-07..08 (Magen.FastPath DNS).
/// </summary>
public sealed class Wave22_AgentA_FastPathDnsLowTests
{
    [Theory]
    [InlineData("::1.2.3.4", true)]            // ::/96 IPv4-compatible
    [InlineData("2002:0102:0304::1", true)]    // 6to4
    [InlineData("64:ff9b::1.2.3.4", true)]     // NAT64
    [InlineData("192.0.2.1", true)]            // RFC 5737 TEST-NET-1
    [InlineData("198.51.100.1", true)]         // RFC 5737 TEST-NET-2
    [InlineData("203.0.113.1", true)]          // RFC 5737 TEST-NET-3
    [InlineData("198.18.0.1", true)]           // RFC 2544
    [InlineData("1.1.1.1", false)]             // Public IPv4 allowed
    public void Low23_DnsSourceFetcher_BlocksTransitionAndTestNetIps(string ipText, bool expectedBlocked)
    {
        Assert.Equal(expectedBlocked, DnsSourceFetcher.IsBlockedIpAddress(IPAddress.Parse(ipText)));
    }

    [Fact]
    public void Low24_CreateSinkholeResponse_ShortPacketReturnsFormErrWithQr1()
    {
        var shortReq = new byte[] { 0x12, 0x34, 0x01, 0x00 };
        var resp = DnsSinkholeResponder.CreateSinkholeResponse(shortReq, 60);
        Assert.Equal(12, resp.Length);
        Assert.Equal(0x12, resp[0]);
        Assert.Equal(0x34, resp[1]);
        Assert.True((resp[2] & 0x80) != 0); // QR=1
        Assert.Equal(1, resp[3] & 0x0F);    // RCODE=1 (FORMERR)
    }

    [Fact]
    public void Low24_CreateSinkholeResponse_EchoesRdAndAppendsEdns0Opt()
    {
        // Minimal A query for "a.com" with RD=0 and ARCOUNT=1 (EDNS0)
        var q = new byte[]
        {
            0xAB, 0xCD, 0x00, 0x00, // RD=0
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // ARCOUNT=1
            1, (byte)'a', 3, (byte)'c', (byte)'o', (byte)'m', 0,
            0x00, 0x01, 0x00, 0x01 // QTYPE=A, QCLASS=IN
        };
        var resp = DnsSinkholeResponder.CreateSinkholeResponse(q, 120);
        Assert.Equal(0, resp[2] & 0x01); // RD preserved as 0
        Assert.Equal(1, resp[11]);       // ARCOUNT=1 (EDNS0 OPT appended)
        Assert.Equal(41, resp[^9]);      // OPT type 41
    }

    [Fact]
    public void Low26_ReadCompressedWireName_AcceptsRootTarget()
    {
        var pkt = new byte[16];
        pkt[12] = 0x00; // Root label '.'
        Assert.Equal(".", DnsSinkholeResponder.ReadCompressedWireName(pkt, 12));
    }

    [Fact]
    public void Info08_SharedDomainLists_UnifiesTwoLabelPublicSuffixesIncludingEduIl()
    {
        Assert.True(SharedDomainLists.IsTwoLabelPublicSuffix("edu.il"));
        Assert.True(SharedDomainLists.IsTwoLabelPublicSuffix("co.il"));
        Assert.True(SharedDomainLists.IsTwoLabelPublicSuffix("co.uk"));
        Assert.False(SharedDomainLists.IsTwoLabelPublicSuffix("example.com"));
    }

    [Fact]
    public void Low25_Low27_Low28_Low29_Low30_Low31_Info07_SourceContracts()
    {
        var root = FindRepoRoot();
        var fetcher = File.ReadAllText(Path.Combine(root, "src", "Magen.FastPath", "DnsSourceFetcher.cs"));
        Assert.Contains("if (!span.IsEmpty && (span[0] & 0x80) != 0)", fetcher, StringComparison.Ordinal);
        Assert.Contains("var oldBuf = rented;\r\n                                rented = null;", fetcher.Replace("\r\n", "\n").Replace("\n", "\r\n"), StringComparison.Ordinal);
        Assert.Contains("if (!wasAllowed && nowAllowed)", fetcher, StringComparison.Ordinal);

        var responder = File.ReadAllText(Path.Combine(root, "src", "Magen.FastPath", "DnsSinkholeResponder.cs"));
        Assert.Contains("if (anCount > 256)", responder, StringComparison.Ordinal);
        Assert.Contains("ExtractMinAnswerTtlSeconds", responder, StringComparison.Ordinal);

        var heur = File.ReadAllText(Path.Combine(root, "src", "Magen.FastPath", "DnsHeuristicAnalyzer.cs"));
        Assert.Contains("SharedDomainLists.IsTwoLabelPublicSuffix", heur, StringComparison.Ordinal);

        var ed = File.ReadAllText(Path.Combine(root, "src", "Magen.FastPath", "DnsEd25519Verifier.cs"));
        Assert.DoesNotContain("[8][S]B", ed, StringComparison.Ordinal);
        Assert.Contains("[S]B == R + [h]A", ed, StringComparison.Ordinal);

        var fb = File.ReadAllText(Path.Combine(root, "src", "Magen.FastPath", "DnsFeedbackCache.cs"));
        Assert.Contains("_map.TryRemove(kv)", fb, StringComparison.Ordinal);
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
