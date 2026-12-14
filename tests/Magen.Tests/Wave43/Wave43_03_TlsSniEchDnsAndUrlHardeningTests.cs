using System.Buffers.Binary;
using System.Text;
using Magen.FastPath;
using Magen.Inspect.MitmProxy;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave43;

/// <summary>
/// Wave 43 — Suite 03: Fragmented TLS SNI/ECH, UTS-46 Domain Dots, URL Trie Caps, DNS Heuristics &amp; CNAME/DNAME.
/// </summary>
public sealed class Wave43_03_TlsSniEchDnsAndUrlHardeningTests
{
    [Fact]
    public void Wave43_03_01_SniExtractor_FragmentedSmallFirstRecord_ExtractsSniAndDetectsEch()
    {
        byte[] clientHello = BuildClientHelloWithSniAndOptionalEch("blocked.example.com", includeEch: true);

        // Split into 12-byte TLS record fragments (first record < 43 bytes!)
        using var ms = new MemoryStream();
        int offset = 0;
        while (offset < clientHello.Length)
        {
            int chunk = Math.Min(12, clientHello.Length - offset);
            ms.WriteByte(0x16); // Handshake
            ms.WriteByte(0x03);
            ms.WriteByte(0x01);
            ms.WriteByte((byte)(chunk >> 8));
            ms.WriteByte((byte)(chunk & 0xFF));
            ms.Write(clientHello, offset, chunk);
            offset += chunk;
        }

        byte[] fragmented = ms.ToArray();
        bool ok = SniExtractor.TryExtractSniStrict(fragmented, out string? host, out _, out bool hasEch);

        Assert.True(ok, "Fragmented ClientHello with 12-byte first record must reassemble and extract SNI.");
        Assert.Equal("blocked.example.com", host);
        Assert.True(hasEch, "ECH extension (0xFE0D) split across TLS record fragments must be detected.");
    }

    [Fact]
    public void Wave43_03_02_DomainVerdictEngine_Uts46IdeographicDots_NormalizedAndEnforced()
    {
        string normalized = DomainVerdictEngine.Normalize("bad\u3002example\uFF0Ecom\uFF61");
        Assert.Equal("bad.example.com", normalized);

        // RFC 1035 > 253 chars rejected/truncated safely without throwing
        string overlong = new string('a', 300) + ".com";
        string normOverlong = DomainVerdictEngine.Normalize(overlong);
        Assert.True(normOverlong.Length <= 253);
    }

    [Fact]
    public void Wave43_03_03_UrlPrefixRuleStore_PreservesLiteralPercent3F_AndCapsTrieNodes()
    {
        using var store = new UrlPrefixRuleStore();
        store.AddRule("example.com/path/test", ActionDirective.BlockConnection, intensityBucket: 50, persistToStore: false);

        Assert.True(store.TryEvaluateUrl("https://example.com/path/test?x=1", activeIntensity: 50, out var directive));
        Assert.Equal(ActionDirective.BlockConnection, directive);

        // Flood unique deep paths — must stay bounded under MaxTrieNodes (65,536) without OOM
        for (int i = 0; i < 2_000; i++)
            store.AddRule($"host{i}.example.net/a/b/c/d/e/f/g/h/{i}", ActionDirective.BlockConnection, intensityBucket: 50, persistToStore: false);
        Assert.True(store.NodeCount > 0 && store.NodeCount <= 65_536,
            $"UrlPrefixRuleStore.NodeCount ({store.NodeCount}) must remain within MaxTrieNodes.");
    }

    [Fact]
    public void Wave43_03_04_DnsHeuristicAnalyzer_DetectsDohSubdomain_AndIpv4MappedIpv6Loopback()
    {
        // Subdomain of known DoH provider
        var dohResult = DnsHeuristicAnalyzer.Analyze("edge.dns.google", intensity: 80.0);
        Assert.True(dohResult.Verdict == VerdictKind.Block || dohResult.RiskScore > 0.0 || (dohResult.Categories & DnsCategory.DohVpnBypass) != 0,
            "Subdomain of known DoH provider must be flagged.");

        // IPv4-mapped IPv6 loopback must not crash and must produce finite risk score
        var mapped = DnsHeuristicAnalyzer.Analyze("::ffff:127.0.0.1", intensity: 80.0);
        Assert.True(double.IsFinite(mapped.RiskScore));
    }

    [Fact]
    public void Wave43_03_05_DnsSinkholeResponder_TryExtractAnswerCnames_FailsClosedOnTruncatedPacket()
    {
        // DNS response claiming 2 answer RRs but truncated after header
        byte[] truncated = new byte[12];
        truncated[2] = 0x81; // QR=1
        truncated[7] = 0x02; // ANCOUNT=2

        bool ok = DnsSinkholeResponder.TryExtractAnswerCnames(truncated, out _);
        Assert.False(ok, "Truncated DNS answer packet must fail closed (return false).");
    }

    [Fact]
    public void Wave43_03_06_SniExtractor_TruncatedClientHelloAfterCompression_SetsIsMalformedTrue()
    {
        // Single TLS Handshake record where ClientHello length header claims 100 bytes
        // while the record ends right after compression_methods (no extensions bytes present).
        using var body = new MemoryStream();
        body.WriteByte(0x03); body.WriteByte(0x03); // legacy version
        body.Write(new byte[32]);                   // random
        body.WriteByte(0x00);                       // session_id len
        WriteU16(body, 2); WriteU16(body, 0x1301);  // cipher_suites
        body.WriteByte(1); body.WriteByte(0);       // compression_methods (ends here)
        byte[] truncatedBody = body.ToArray();

        using var rec = new MemoryStream();
        int handshakePayloadLen = truncatedBody.Length;
        int recordPayloadLen = 4 + handshakePayloadLen;
        rec.WriteByte(0x16); rec.WriteByte(0x03); rec.WriteByte(0x01);
        WriteU16(rec, (ushort)recordPayloadLen);
        rec.WriteByte(0x01); // ClientHello
        int declaredHandshakeLen = 100; // exceeds truncatedBody.Length!
        rec.WriteByte(0x00);
        rec.WriteByte((byte)(declaredHandshakeLen >> 8));
        rec.WriteByte((byte)(declaredHandshakeLen & 0xFF));
        rec.Write(truncatedBody);

        bool ok = SniExtractor.TryExtractSniStrict(rec.ToArray(), out string? host, out bool isMalformed, out _);
        Assert.False(ok);
        Assert.True(isMalformed, "Truncated ClientHello with 9 + handshakeLen > recordEnd must report isMalformed=true.");
        Assert.Null(host);
    }

    [Fact]
    public void Wave43_03_07_DnsHeuristicAnalyzer_Ipv6DohAndMappedIpv4Doh_BlockedEvenAtLowIntensity()
    {
        foreach (string endpoint in new[] { "2606:4700:4700::1111", "[2001:4860:4860::8888]", "::ffff:1.1.1.1" })
        {
            var res = DnsHeuristicAnalyzer.Analyze(endpoint, intensity: 30.0);
            Assert.Equal(VerdictKind.Block, res.Verdict);
            Assert.True((res.Categories & DnsCategory.DohVpnBypass) != 0,
                $"Expected {endpoint} to be flagged as DohVpnBypass even at intensity 30.");
        }
    }

    [Fact]
    public void Wave43_03_08_UrlPrefixRuleStore_Percent3fDotDotTraversal_AndTrailingInvalidPercentUtf8()
    {
        using var store = new UrlPrefixRuleStore();
        store.AddRule("example.com/explicit", ActionDirective.BlockConnection, intensityBucket: 50, persistToStore: false);
        store.AddRule("example.com/פורנו", ActionDirective.BlockConnection, intensityBucket: 50, persistToStore: false);

        Assert.True(store.TryEvaluateUrl("https://example.com/%3f/../explicit/page", 50, out var dirUrl));
        Assert.Equal(ActionDirective.BlockConnection, dirUrl);

        Assert.True(store.TryEvaluate("example.com", "/%3f/../explicit/page", 50, out var dirPath));
        Assert.Equal(ActionDirective.BlockConnection, dirPath);

        Assert.Equal("/פורנו%ff/x", UrlPrefixRuleStore.NormalizePath("/%D7%A4%D7%95%D7%A8%D7%A0%D7%95%FF/x"));
        Assert.True(store.TryEvaluateUrl("https://example.com/%D7%A4%D7%95%D7%A8%D7%A0%D7%95/%FF/x", 50, out var dirHeb));
        Assert.Equal(ActionDirective.BlockConnection, dirHeb);
    }

    private static byte[] BuildClientHelloWithSniAndOptionalEch(string host, bool includeEch)
    {
        byte[] hostBytes = Encoding.ASCII.GetBytes(host);
        using var extMs = new MemoryStream();

        // SNI extension (0x0000)
        int sniListLen = 1 + 2 + hostBytes.Length;
        int sniExtLen = 2 + sniListLen;
        WriteU16(extMs, 0x0000);
        WriteU16(extMs, (ushort)sniExtLen);
        WriteU16(extMs, (ushort)sniListLen);
        extMs.WriteByte(0x00); // host_name
        WriteU16(extMs, (ushort)hostBytes.Length);
        extMs.Write(hostBytes);

        if (includeEch)
        {
            // ECH extension (0xFE0D) with 8-byte dummy payload
            WriteU16(extMs, 0xFE0D);
            WriteU16(extMs, 8);
            extMs.Write(new byte[8]);
        }

        byte[] extensions = extMs.ToArray();

        using var body = new MemoryStream();
        body.WriteByte(0x03); body.WriteByte(0x03); // TLS 1.2 legacy version
        body.Write(new byte[32]); // random
        body.WriteByte(0x00); // session_id len
        WriteU16(body, 2); WriteU16(body, 0x1301); // 1 cipher suite
        body.WriteByte(1); body.WriteByte(0); // compression
        WriteU16(body, (ushort)extensions.Length);
        body.Write(extensions);

        byte[] helloBody = body.ToArray();
        byte[] handshake = new byte[4 + helloBody.Length];
        handshake[0] = 0x01; // ClientHello
        handshake[1] = (byte)((helloBody.Length >> 16) & 0xFF);
        handshake[2] = (byte)((helloBody.Length >> 8) & 0xFF);
        handshake[3] = (byte)(helloBody.Length & 0xFF);
        Buffer.BlockCopy(helloBody, 0, handshake, 4, helloBody.Length);
        return handshake;
    }

    private static void WriteU16(Stream s, ushort val)
    {
        Span<byte> b = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(b, val);
        s.Write(b);
    }
}
