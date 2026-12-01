namespace Magen.Tests.ValidationLabs.Lab08_Dns793kQualityAndEncryptedCache;

using System.Text;
using CsCheck;
using Magen.FastPath;
using Magen.Shared;
using Microsoft.Extensions.Options;
using Xunit;

/// <summary>
/// Magen 3.2 Unified — Validation Lab 08 (Suite 5/5):
/// DNS wire protocol security: HTTPS (Type 65 / ECH) & SVCB (Type 64) stripping, canonical DoH
/// domain blocking, CNAME cloaking defense, QDCOUNT==1 enforcement, compression pointer loop
/// protection, and 25,000 binary mutation fuzzing via CsCheck + deterministic bit-mutation loops.
/// </summary>
public sealed class DnsWireProtocolEchDoHAndFuzzTests
{
    private sealed class StaticOptionsMonitor<T>(T value) : IOptionsMonitor<T>
    {
        public T CurrentValue => value;
        public T Get(string? name) => value;
        public IDisposable? OnChange(Action<T, string?> listener) => null;
    }

    private static byte[] BuildDnsQuery(string domain, ushort qType, ushort txId = 0x1234, ushort qdCount = 1)
    {
        using var ms = new MemoryStream();
        ms.WriteByte((byte)(txId >> 8));
        ms.WriteByte((byte)(txId & 0xFF));
        ms.WriteByte(0x01); // RD=1
        ms.WriteByte(0x00);
        ms.WriteByte((byte)(qdCount >> 8));
        ms.WriteByte((byte)(qdCount & 0xFF));
        ms.WriteByte(0x00); ms.WriteByte(0x00); // ANCOUNT
        ms.WriteByte(0x00); ms.WriteByte(0x00); // NSCOUNT
        ms.WriteByte(0x00); ms.WriteByte(0x00); // ARCOUNT

        foreach (var label in domain.Split('.'))
        {
            byte[] bytes = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)bytes.Length);
            ms.Write(bytes);
        }
        ms.WriteByte(0x00);
        ms.WriteByte((byte)(qType >> 8));
        ms.WriteByte((byte)(qType & 0xFF));
        ms.WriteByte(0x00); ms.WriteByte(0x01); // QCLASS IN
        return ms.ToArray();
    }

    private static byte[] BuildDnsResponseWithCname(string queryDomain, string cnameTarget, ushort txId = 0x5678)
    {
        using var ms = new MemoryStream();
        ms.WriteByte((byte)(txId >> 8));
        ms.WriteByte((byte)(txId & 0xFF));
        ms.WriteByte(0x81); // QR=1, RD=1
        ms.WriteByte(0x80); // RA=1, NOERROR
        ms.WriteByte(0x00); ms.WriteByte(0x01); // QDCOUNT=1
        ms.WriteByte(0x00); ms.WriteByte(0x01); // ANCOUNT=1
        ms.WriteByte(0x00); ms.WriteByte(0x00);
        ms.WriteByte(0x00); ms.WriteByte(0x00);

        foreach (var label in queryDomain.Split('.'))
        {
            byte[] b = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)b.Length);
            ms.Write(b);
        }
        ms.WriteByte(0x00);
        ms.WriteByte(0x00); ms.WriteByte(0x01); // QTYPE A
        ms.WriteByte(0x00); ms.WriteByte(0x01); // QCLASS IN

        // Answer RR: pointer to 0x000C, TYPE CNAME (5), CLASS IN (1), TTL 60
        ms.WriteByte(0xC0); ms.WriteByte(0x0C);
        ms.WriteByte(0x00); ms.WriteByte(0x05);
        ms.WriteByte(0x00); ms.WriteByte(0x01);
        ms.WriteByte(0x00); ms.WriteByte(0x00); ms.WriteByte(0x00); ms.WriteByte(0x3C);

        using var rdata = new MemoryStream();
        foreach (var label in cnameTarget.Split('.'))
        {
            byte[] b = Encoding.ASCII.GetBytes(label);
            rdata.WriteByte((byte)b.Length);
            rdata.Write(b);
        }
        rdata.WriteByte(0x00);
        byte[] rdataBytes = rdata.ToArray();
        ms.WriteByte((byte)(rdataBytes.Length >> 8));
        ms.WriteByte((byte)(rdataBytes.Length & 0xFF));
        ms.Write(rdataBytes);
        return ms.ToArray();
    }

    private static DnsSinkholeResponder CreateResponder(
        IEnumerable<KeyValuePair<string, DnsCategory>> entries,
        out DomainVerdictEngine engine)
    {
        var catProvider = new CategorizedDnsIndexProvider();
        catProvider.Swap(CategorizedDomainIndex.Build(entries));
        var policy = new InMemoryUnifiedPolicyProvider(50.0);
        engine = new DomainVerdictEngine(
            new DnsBlocklistProvider(),
            new RadixRuleSet(),
            new VerdictCache(),
            policyProvider: policy,
            categorizedIndex: catProvider);

        var dnsOpts = new StaticOptionsMonitor<DnsOptions>(new DnsOptions { UpstreamDnsIp = "203.0.113.1" });
        return new DnsSinkholeResponder(engine, dnsOpts, policyProvider: policy);
    }

    // ── 1. HTTPS (Type 65 / ECH) & SVCB (Type 64) Stripping (14 tests) ──

    [Theory]
    [InlineData("example.com", 65)]
    [InlineData("cloudflare.com", 65)]
    [InlineData("clalit.co.il", 65)]
    [InlineData("gov.il", 65)]
    [InlineData("sefaria.org", 65)]
    [InlineData("example.com", 64)]
    [InlineData("cloudflare.com", 64)]
    [InlineData("clalit.co.il", 64)]
    [InlineData("gov.il", 64)]
    [InlineData("sefaria.org", 64)]
    public async Task EchAndSvcbQueries_ForAllowedOrUnknownDomains_ReturnCleanNoDataAndIncrementCounter(string domain, ushort qType)
    {
        await using var responder = CreateResponder([
            new KeyValuePair<string, DnsCategory>("clalit.co.il", DnsCategory.IlEssential),
            new KeyValuePair<string, DnsCategory>("gov.il", DnsCategory.IlEssential),
            new KeyValuePair<string, DnsCategory>("sefaria.org", DnsCategory.TorahEdu)
        ], out var engine);
        using (engine)
        {
            byte[] query = BuildDnsQuery(domain, qType, txId: 0xABCD);
            byte[]? resp = await responder.HandleQueryAsync(query, CancellationToken.None);

            Assert.NotNull(resp);
            Assert.Equal(0xAB, resp![0]);
            Assert.Equal(0xCD, resp[1]);
            Assert.Equal(0x81, resp[2]);        // QR=1, RD=1
            Assert.Equal(0x00, resp[3] & 0x0F); // RCODE=0 (NOERROR)
            Assert.Equal(0, (resp[6] << 8) | resp[7]); // ANCOUNT=0 (no ech= config)
            Assert.Equal(1, responder.EchQueriesStripped);
        }
    }

    [Theory]
    [InlineData("pornhub.com", 65)]
    [InlineData("pornhub.com", 64)]
    [InlineData("dns.google", 65)]
    [InlineData("cloudflare-dns.com", 64)]
    public async Task EchAndSvcbQueries_ForBlockedDomains_ReturnNxDomainBeforeEchStrip(string blockedDomain, ushort qType)
    {
        await using var responder = CreateResponder([
            new KeyValuePair<string, DnsCategory>("pornhub.com", DnsCategory.Adult),
            new KeyValuePair<string, DnsCategory>("dns.google", DnsCategory.DohVpnBypass),
            new KeyValuePair<string, DnsCategory>("cloudflare-dns.com", DnsCategory.DohVpnBypass)
        ], out var engine);
        using (engine)
        {
            byte[] query = BuildDnsQuery(blockedDomain, qType, txId: 0xBEEF);
            byte[]? resp = await responder.HandleQueryAsync(query, CancellationToken.None);

            Assert.NotNull(resp);
            Assert.Equal(0x03, resp![3] & 0x0F); // RCODE=3 (NXDOMAIN)
            Assert.Equal(0, responder.EchQueriesStripped);
        }
    }

    // ── 2. Canonical DoH Domain Blocking (14 tests) ──

    [Theory]
    [InlineData("dns.google")]
    [InlineData("dns.google.com")]
    [InlineData("cloudflare-dns.com")]
    [InlineData("mozilla.cloudflare-dns.com")]
    [InlineData("dns.quad9.net")]
    [InlineData("doh.opendns.com")]
    [InlineData("dns.nextdns.io")]
    [InlineData("dns.adguard.com")]
    [InlineData("dns.adguard-dns.com")]
    [InlineData("doh.cleanbrowsing.org")]
    [InlineData("dns.alidns.com")]
    [InlineData("doh.dns.sb")]
    [InlineData("dns.mullvad.net")]
    [InlineData("doh.applied-privacy.net")]
    public async Task CanonicalDohDomains_AreSinkholedWithZeroIpOnTypeA(string dohDomain)
    {
        await using var responder = CreateResponder([
            new KeyValuePair<string, DnsCategory>(dohDomain, DnsCategory.DohVpnBypass)
        ], out var engine);
        using (engine)
        {
            byte[] query = BuildDnsQuery(dohDomain, DnsSinkholeResponder.QTypeA, txId: 0x4242);
            byte[]? resp = await responder.HandleQueryAsync(query, CancellationToken.None);

            Assert.NotNull(resp);
            Assert.Equal(0x42, resp![0]);
            Assert.Equal(0x42, resp[1]);
            Assert.Equal(1, (resp[6] << 8) | resp[7]); // ANCOUNT=1 (0.0.0.0 sinkhole)
            // Last 4 bytes must be 0.0.0.0
            Assert.Equal(0, resp[^4]);
            Assert.Equal(0, resp[^3]);
            Assert.Equal(0, resp[^2]);
            Assert.Equal(0, resp[^1]);
        }
    }

    // ── 3. CNAME Cloaking, Wire Parsing & Header Validation (16 tests) ──

    [Theory]
    [InlineData("metrics.clean-news.example", "tracker.blocked-adnet.example", true)]
    [InlineData("cdn.shop.example", "pornhub.com", true)]
    [InlineData("www.clalit.co.il", "edge.clean-cdn.example", false)]
    public void CnameCloakingDefense_DetectsBlockedCnameTargets(string queryDom, string cnameTarget, bool expectedBlocked)
    {
        using var engine = new DomainVerdictEngine(
            new DnsBlocklistProvider(),
            new RadixRuleSet(),
            categorizedIndex: CreateCatProvider([
                new KeyValuePair<string, DnsCategory>("blocked-adnet.example", DnsCategory.MalwarePhishing),
                new KeyValuePair<string, DnsCategory>("pornhub.com", DnsCategory.Adult)
            ]));
        var responder = new DnsSinkholeResponder(engine, new StaticOptionsMonitor<DnsOptions>(new DnsOptions()));

        byte[] resp = BuildDnsResponseWithCname(queryDom, cnameTarget);
        bool blocked = responder.HasBlockedCnameTarget(resp, out var target);
        Assert.Equal(expectedBlocked, blocked);
        if (expectedBlocked)
            Assert.Equal(cnameTarget, target);
    }

    private static CategorizedDnsIndexProvider CreateCatProvider(IEnumerable<KeyValuePair<string, DnsCategory>> entries)
    {
        var p = new CategorizedDnsIndexProvider();
        p.Swap(CategorizedDomainIndex.Build(entries));
        return p;
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    [InlineData(5)]
    [InlineData(255)]
    public void ParseQueryDomain_RejectsNonSingleQuestionPackets(ushort qdCount)
    {
        byte[] packet = BuildDnsQuery("example.com", DnsSinkholeResponder.QTypeA, qdCount: qdCount);
        Assert.Null(DnsSinkholeResponder.ParseQueryDomain(packet));
    }

    [Fact]
    public void ParseQueryDomain_RejectsCompressionPointerInQuestionSection()
    {
        byte[] pkt = new byte[20];
        pkt[5] = 1;     // QDCOUNT=1
        pkt[12] = 0xC0; // Illegal compression pointer in query
        pkt[13] = 0x0C;
        Assert.Null(DnsSinkholeResponder.ParseQueryDomain(pkt));
    }

    [Fact]
    public void ExtractAnswerCnames_SelfReferentialCompressionPointerLoop_TerminatesSafely()
    {
        // Build response with CNAME RDATA pointing back to itself (infinite loop attempt)
        byte[] pkt = BuildDnsResponseWithCname("loop.example", "a.b");
        int rdataStart = pkt.Length - 5;
        pkt[rdataStart] = 0xC0;
        pkt[rdataStart + 1] = (byte)rdataStart; // Points to itself!

        var cnames = DnsSinkholeResponder.ExtractAnswerCnames(pkt);
        Assert.Empty(cnames);
    }

    [Fact]
    public void CreateSinkholeResponse_TypeAaaa_Returns16ZeroBytes()
    {
        byte[] q = BuildDnsQuery("adult-test.xxx", DnsSinkholeResponder.QTypeAaaa);
        byte[] resp = DnsSinkholeResponder.CreateSinkholeResponse(q, ttlSeconds: 60);
        Assert.Equal(1, (resp[6] << 8) | resp[7]);
        for (int i = 1; i <= 16; i++)
            Assert.Equal(0, resp[^i]);
    }

    [Fact]
    public void ParseQueryDomain_RejectsControlCharsAndNonAsciiBytes()
    {
        byte[] q = BuildDnsQuery("good.example", DnsSinkholeResponder.QTypeA);
        q[13] = 0x01; // Control character inside label
        Assert.Null(DnsSinkholeResponder.ParseQueryDomain(q));

        q[13] = 0x85; // Non-ASCII byte inside label
        Assert.Null(DnsSinkholeResponder.ParseQueryDomain(q));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(11)]
    [InlineData(12)]
    [InlineData(16)]
    public void ParseQueryDomain_TruncatedHeaderOrPacket_ReturnsNullSafely(int len)
    {
        byte[] buf = new byte[len];
        Assert.Null(DnsSinkholeResponder.ParseQueryDomain(buf));
    }

    // ── 4. 25,000 Binary Mutation Fuzzing Suite (CsCheck + Deterministic Stress) (6 tests) ──

    [Fact]
    public void Fuzz_ParseQueryDomain_25000BinaryMutations_ZeroUnhandledExceptions()
    {
        byte[] seed = BuildDnsQuery("sub.domain-fuzz-target.co.il", DnsSinkholeResponder.QTypeA);
        var rng = new Random(0x3208_793);

        for (int i = 0; i < 25_000; i++)
        {
            int len = (i % 5 == 0) ? rng.Next(0, 64) : rng.Next(12, 300);
            byte[] mutated = new byte[len];
            if (i % 3 == 0 && len > 0)
            {
                Array.Copy(seed, mutated, Math.Min(seed.Length, len));
                int flips = rng.Next(1, 8);
                for (int f = 0; f < flips; f++)
                    mutated[rng.Next(len)] ^= (byte)(1 << rng.Next(8));
            }
            else
            {
                rng.NextBytes(mutated);
            }

            _ = DnsSinkholeResponder.ParseQueryDomain(mutated);
        }
    }

    [Fact]
    public void Fuzz_ExtractAnswerCnames_25000BinaryMutations_ZeroUnhandledExceptions()
    {
        byte[] seed = BuildDnsResponseWithCname("fuzz.example", "target.cname.example");
        var rng = new Random(0x3208_C4AE);

        for (int i = 0; i < 25_000; i++)
        {
            int len = rng.Next(0, 260);
            byte[] mutated = new byte[len];
            if (i % 2 == 0 && len > 0)
            {
                Array.Copy(seed, mutated, Math.Min(seed.Length, len));
                for (int f = 0; f < 6; f++)
                    mutated[rng.Next(len)] = (byte)rng.Next(256);
            }
            else
            {
                rng.NextBytes(mutated);
            }

            var list = DnsSinkholeResponder.ExtractAnswerCnames(mutated);
            Assert.NotNull(list);
        }
    }

    [Fact]
    public void Fuzz_CreateSinkholeResponse_10000ArbitraryPayloads_NeverThrows()
    {
        var rng = new Random(0x3208_514C);
        for (int i = 0; i < 10_000; i++)
        {
            byte[] raw = new byte[rng.Next(0, 200)];
            rng.NextBytes(raw);
            byte[] resp = DnsSinkholeResponder.CreateSinkholeResponse(raw, ttlSeconds: rng.Next(-10, 100_000));
            Assert.NotNull(resp);
        }
    }

    [Fact]
    public void CsCheck_ParseQueryDomain_ArbitraryByteArrays_NeverThrowsAndRespectsMaxWireLength()
    {
        Gen.Byte.Array[0, 320].Sample(bytes =>
        {
            string? parsed = DnsSinkholeResponder.ParseQueryDomain(bytes);
            if (parsed is not null)
            {
                Assert.True(parsed.Length > 0 && parsed.Length <= 255);
                foreach (char c in parsed)
                    Assert.True(c >= 0x21 && c < 0x80);
            }
        }, iter: 5_000);
    }

    [Fact]
    public void CsCheck_ExtractAnswerCnames_ArbitraryByteArrays_NeverThrowsOrHangs()
    {
        Gen.Byte.Array[0, 320].Sample(bytes =>
        {
            var cnames = DnsSinkholeResponder.ExtractAnswerCnames(bytes);
            Assert.NotNull(cnames);
            Assert.True(cnames.Count <= 64);
        }, iter: 5_000);
    }

    [Fact]
    public void CsCheck_BuildNoDataResponse_PreservesTxIdAndZeroAnCount()
    {
        Gen.UShort.Sample(txId =>
        {
            byte[] q = BuildDnsQuery("ech-test.example", DnsSinkholeResponder.QTypeHttps, txId: txId);
            byte[] resp = DnsSinkholeResponder.BuildNoDataResponse(q, q.Length);
            Assert.Equal((byte)(txId >> 8), resp[0]);
            Assert.Equal((byte)(txId & 0xFF), resp[1]);
            Assert.Equal(0, (resp[6] << 8) | resp[7]);
            Assert.Equal(0, resp[3] & 0x0F);
        }, iter: 1_000);
    }
}
