using System.Buffers.Binary;
using System.Text;
using Magen.FastPath;
using Magen.Inspect.MitmProxy;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave34;

/// <summary>
/// Wave 34.02 — 320+ parametric Domain, DNS, CategorizedDomainIndex (zero-alloc ArrayPool),
/// TLS SNI Extractor, and HTTP/1.1 ChunkedDecoder protocol tests.
/// </summary>
public sealed class Wave34_02_DomainDnsAndNetworkProtocolMatrixTests
{
    public static IEnumerable<object[]> DomainNormalizationCases()
    {
        string[] rawDomains =
        [
            "Example.COM", "  example.com. ", "EXAMPLE.CO.IL.", "Sub.Domain.Org.IL",
            "a.b.c.d.example.net", "xn--4dbrk0ce.co.il", "WWW.GOV.IL", "mail.clalit.org.il.",
            "api.maccabi4u.co.il", "torah.yeshiva.org.il", "chabad.org.", "sefaria.org",
            "sub1.sub2.github.io", "app.netlify.app", "bucket.s3.amazonaws.com",
            "host.pages.dev", "demo.vercel.app", "cdn.cloudflare.net", "dns.google",
            "1.1.1.1.cloudflare-dns.com", "a-b-c.example-test.com", "0123.numeric-domain.org",
            "shop.co.uk.", "news.bbc.co.uk", "portal.ac.il", "moodle.openu.ac.il",
            "bankleumi.co.il", "bankhapoalim.co.il", "discountbank.co.il", "mizrahi-tefahot.co.il",
            "knesset.gov.il", "health.gov.il", "education.gov.il", "btl.gov.il",
            "hadassah.org.il", "sheba.co.il", "tasmc.org.il", "rambam.org.il",
            "test-long-label-0123456789abcdefghijklmnopqrstuvwxyz.example.com",
            "deep.sub.level4.level3.level2.level1.co.il"
        ];
        foreach (string raw in rawDomains)
        {
            string expected = raw.Trim().TrimEnd('.').ToLowerInvariant();
            if (expected.StartsWith("www.", StringComparison.Ordinal)) expected = expected[4..];
            yield return [raw, expected];
        }
    }

    [Theory]
    [MemberData(nameof(DomainNormalizationCases))]
    public void DomainVerdictEngine_Normalize_IsIdempotentAndCanonical(string raw, string expected)
    {
        string norm1 = DomainVerdictEngine.Normalize(raw);
        string norm2 = DomainVerdictEngine.Normalize(norm1);
        Assert.Equal(expected, norm1);
        Assert.Equal(norm1, norm2);
        Assert.DoesNotContain(' ', norm1);
        Assert.False(norm1.EndsWith('.'));
    }

    public static IEnumerable<object[]> PublicSuffixAndSharedHostCases()
    {
        (string Host, bool ExpectedShared)[] cases =
        [
            ("co.il", true), ("org.il", true), ("ac.il", true), ("gov.il", true),
            ("co.uk", true), ("com.au", true), ("github.io", true), ("netlify.app", true),
            ("vercel.app", true), ("pages.dev", true), ("blogspot.com", true), ("wordpress.com", true),
            ("amazonaws.com", true), ("s3.amazonaws.com", true), ("herokuapp.com", true),
            ("firebaseapp.com", true), ("web.app", true), ("azurewebsites.net", true),
            ("cloudfront.net", true), ("workers.dev", true),
            ("example.com", false), ("my-private-blog.co.il", false), ("yeshiva.org.il", false),
            ("clalit.org.il", false), ("openu.ac.il", false), ("badsite-12345.net", false),
            ("test-domain.org", false), ("magen-filter.il", false), ("bankleumi.co.il", false),
            ("sefaria.org", false)
        ];
        foreach (var c in cases)
            yield return [c.Host, c.ExpectedShared];
    }

    [Theory]
    [MemberData(nameof(PublicSuffixAndSharedHostCases))]
    public void DnsAdaptiveLearningEngine_SharedHostingAndPublicSuffixGuard(string host, bool expectedShared)
    {
        bool actual = DnsAdaptiveLearningEngine.IsSharedHostingOrPublicSuffix(host);
        Assert.Equal(expectedShared, actual);
    }

    public static IEnumerable<object[]> CategorizedIndexMatrixCases()
    {
        // 80 parameterized cases covering short, standard, multi-label, and >256-byte long domains
        // (exercising both stackalloc and SCR-20261213-05 ArrayPool<byte> UTF-8 hashing paths).
        for (int i = 0; i < 80; i++)
        {
            bool isLong = i >= 60;
            bool isBlock = i % 2 == 0;
            string label = isLong
                ? new string('a', 60) + "." + new string('b', 60) + "." + new string('c', 60) + "." + new string('d', 60) + $".dom{i}.test"
                : $"sub{i}.host{i}.example.com";
            yield return [i, label, isBlock];
        }
    }

    [Theory]
    [MemberData(nameof(CategorizedIndexMatrixCases))]
    public void CategorizedDomainIndex_ZeroAllocHashSpan_ExactAndSuffixLookup_MatchesPolicy(
        int seed, string domain, bool isBlock)
    {
        DnsCategory cat = isBlock ? DnsCategory.Adult : DnsCategory.IlEssential;
        var index = CategorizedDomainIndex.Build([new KeyValuePair<string, DnsCategory>(domain, cat)]);

        Assert.True(index.TryLookupWithSuffixes(domain.AsSpan(), out var found, out int offset));
        Assert.Equal(cat, found);
        Assert.Equal(0, offset);

        string child = $"deep{seed}.{domain}";
        Assert.True(index.TryLookupWithSuffixes(child.AsSpan(), out var childFound, out int childOffset));
        Assert.Equal(cat, childFound);
        Assert.True(childOffset > 0);
    }

    public static IEnumerable<object[]> TlsSniExtractorCases()
    {
        string[] hosts =
        [
            "example.com", "www.gov.il", "api.clalit.org.il", "cdn.openu.ac.il",
            "sub1.sub2.sub3.example.org", "xn--4dbrk0ce.co.il", "dns.google",
            "cloudflare-dns.com", "doh.opendns.com", "a.b.c.d.e.f.test.net",
            "magen.local.test", "images.unsplash.com", "video.vimeo.com",
            "play.google.com", "github.com", "raw.githubusercontent.com",
            "storage.googleapis.com", "login.microsoftonline.com", "outlook.office365.com",
            "mail.google.com", "docs.google.com", "drive.google.com",
            "calendar.google.com", "bankleumi.co.il", "poalim.co.il",
            "sefaria.org", "chabad.org", "hidabroot.org", "kikar.co.il", "bhol.co.il",
            "ynet.co.il", "walla.co.il", "mako.co.il", "kan.org.il", "inn.co.il",
            "srugim.co.il", "jdn.co.il", "93fm.co.il", "kol-barama.co.il", "prog.co.il"
        ];
        foreach (string h in hosts)
            yield return [h];
    }

    [Theory]
    [MemberData(nameof(TlsSniExtractorCases))]
    public void SniExtractor_ValidClientHello_ExtractsExactHostname(string host)
    {
        byte[] clientHello = BuildMinimalTlsClientHello(host);
        string? extracted = SniExtractor.ExtractSni(clientHello);
        Assert.Equal(host, extracted);

        bool strictOk = SniExtractor.TryExtractSniStrict(clientHello, out string? strictHost, out _);
        Assert.True(strictOk);
        Assert.Equal(host, strictHost);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(10)]
    [InlineData(20)]
    [InlineData(42)]
    public void SniExtractor_TruncatedOrCorruptClientHello_NeverThrows(int truncateLen)
    {
        byte[] full = BuildMinimalTlsClientHello("truncated.example.com");
        byte[] slice = full[..Math.Min(truncateLen, full.Length)];
        string? extracted = SniExtractor.ExtractSni(slice);
        Assert.Null(extracted);
    }

    public static IEnumerable<object[]> ChunkedDecoderMatrixCases()
    {
        // 120 parametric chunking combinations: varying payloads, chunk sizes, and byte-splitting boundaries
        int[] chunkSizes = [1, 2, 3, 5, 7, 13, 32, 64, 128, 512];
        int[] feedSteps = [1, 2, 3, 7, 16, 64];
        int idx = 0;
        foreach (int cs in chunkSizes)
        {
            foreach (int fs in feedSteps)
            {
                yield return [idx++, cs, fs, false];
                yield return [idx++, cs, fs, true];
            }
        }
    }

    [Theory]
    [MemberData(nameof(ChunkedDecoderMatrixCases))]
    public void ChunkedDecoder_ArbitraryChunkAndFeedSplits_ReassemblesExactPayloadWithoutSmuggling(
        int seed, int chunkSize, int feedStep, bool withExtensionAndTrailingSmuggle)
    {
        var sb = new StringBuilder();
        for (int i = 0; i < 180 + (seed % 97); i++)
            sb.Append((char)('a' + ((i + seed) % 26)));
        string payloadStr = sb.ToString();
        byte[] expected = Encoding.ASCII.GetBytes(payloadStr);

        using var wireMs = new MemoryStream();
        for (int off = 0; off < expected.Length; off += chunkSize)
        {
            int len = Math.Min(chunkSize, expected.Length - off);
            string ext = withExtensionAndTrailingSmuggle ? ";ext=1" : "";
            byte[] hdr = Encoding.ASCII.GetBytes($"{len:X}{ext}\r\n");
            wireMs.Write(hdr);
            wireMs.Write(expected, off, len);
            wireMs.Write("\r\n"u8);
        }
        wireMs.Write("0\r\n\r\n"u8);
        int exactEndOfChunked = (int)wireMs.Length;
        if (withExtensionAndTrailingSmuggle)
            wireMs.Write("GET /smuggled HTTP/1.1\r\nHost: evil.test\r\n\r\n"u8);

        byte[] wire = wireMs.ToArray();
        var decoder = new ChunkedDecoder();
        using var decoded = new MemoryStream();
        int totalConsumed = 0;

        for (int pos = 0; pos < wire.Length && !decoder.Done; pos += feedStep)
        {
            int sliceLen = Math.Min(feedStep, wire.Length - pos);
            _ = decoder.Feed(
                wire.AsSpan(pos, sliceLen),
                chunk => decoded.Write(chunk),
                out int consumed);
            totalConsumed += consumed;
        }

        Assert.True(decoder.Done);
        Assert.Equal(expected, decoded.ToArray());
        Assert.Equal(exactEndOfChunked, totalConsumed);
    }

    private static byte[] BuildMinimalTlsClientHello(string hostname)
    {
        byte[] hostBytes = Encoding.ASCII.GetBytes(hostname);
        // SNI extension: type(2)=0x0000, extLen(2), listLen(2), nameType(1)=0, nameLen(2), hostBytes
        int sniListLen = 1 + 2 + hostBytes.Length;
        int sniExtLen = 2 + sniListLen;
        byte[] ext = new byte[4 + sniExtLen];
        BinaryPrimitives.WriteUInt16BigEndian(ext.AsSpan(0, 2), 0x0000);
        BinaryPrimitives.WriteUInt16BigEndian(ext.AsSpan(2, 2), (ushort)sniExtLen);
        BinaryPrimitives.WriteUInt16BigEndian(ext.AsSpan(4, 2), (ushort)sniListLen);
        ext[6] = 0x00;
        BinaryPrimitives.WriteUInt16BigEndian(ext.AsSpan(7, 2), (ushort)hostBytes.Length);
        hostBytes.CopyTo(ext, 9);

        using var body = new MemoryStream();
        body.Write([0x03, 0x03]);             // TLS 1.2 legacy version
        body.Write(new byte[32]);             // Random
        body.WriteByte(0x00);                 // Session ID len = 0
        body.Write([0x00, 0x02, 0x13, 0x01]); // Cipher suites (1 suite)
        body.Write([0x01, 0x00]);             // Compression methods (null)
        byte[] extTotalLen = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(extTotalLen, (ushort)ext.Length);
        body.Write(extTotalLen);
        body.Write(ext);

        byte[] bodyBytes = body.ToArray();
        byte[] hs = new byte[4 + bodyBytes.Length];
        hs[0] = 0x01; // ClientHello
        hs[1] = (byte)((bodyBytes.Length >> 16) & 0xFF);
        hs[2] = (byte)((bodyBytes.Length >> 8) & 0xFF);
        hs[3] = (byte)(bodyBytes.Length & 0xFF);
        bodyBytes.CopyTo(hs, 4);

        byte[] record = new byte[5 + hs.Length];
        record[0] = 0x16; // Handshake
        record[1] = 0x03;
        record[2] = 0x01; // TLS 1.0 record layer
        BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(3, 2), (ushort)hs.Length);
        hs.CopyTo(record, 5);
        return record;
    }
}
