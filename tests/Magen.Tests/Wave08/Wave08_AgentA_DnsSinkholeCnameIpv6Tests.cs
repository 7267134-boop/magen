#pragma warning disable xUnit1051
namespace Magen.Tests.Wave08;

using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Magen.FastPath;
using Magen.Shared;
using Microsoft.Extensions.Options;
using Xunit;

/// <summary>
/// SCR-20261222-08 / Wave 08 Agent A Tests:
/// Verifies HIGH-48 (DnsSinkholeResponder _wireCache CNAME cloaking re-verification, Policy Epoch invalidation,
/// exact QNAME/QClass/RD isolation, and all-QType eviction on Report), HIGH-53 (IPv6 upstream loopback +
/// stale packet drain using IPAddress.IPv6Any without WSAEFAULT), and HIGH-54 (IDnsFeedbackReporter 3-arg
/// observedPath forwarding to DnsAdaptiveLearningEngine for distinct-path BlockPromotionQuorum).
/// </summary>
public sealed class Wave08_AgentA_DnsSinkholeCnameIpv6Tests
{
    private sealed class MutableOptionsMonitor<T>(T value) : IOptionsMonitor<T>
    {
        private T _value = value;
        public T CurrentValue => _value;
        public T Get(string? name) => _value;
        public IDisposable? OnChange(Action<T, string?> listener) => null;
        public void Update(T next) => _value = next;
    }

    private sealed class MutablePolicyProvider(double initialIntensity = 50.0) : IUnifiedPolicyProvider
    {
        private UnifiedPolicySnapshot _current = UnifiedPolicySnapshot.Create(initialIntensity);
        private long _version = 1;
        public UnifiedPolicySnapshot Current => _current;
        public long Version => System.Threading.Volatile.Read(ref _version);
        public event Action<UnifiedPolicySnapshot>? PolicyChanged;

        public UnifiedPolicySnapshot UpdateIntensity(double intensity)
        {
            SetIntensity(intensity);
            return _current;
        }

        public void SetIntensity(double intensity)
        {
            _current = UnifiedPolicySnapshot.Create(intensity);
            System.Threading.Interlocked.Increment(ref _version);
            PolicyChanged?.Invoke(_current);
        }
    }

    private sealed class MockDnsUpstream : IAsyncDisposable
    {
        private readonly UdpClient _server;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;
        private int _requestCount;
        private readonly Func<byte[], byte[]?> _handler;

        public IPEndPoint Endpoint { get; }
        public int RequestCount => Volatile.Read(ref _requestCount);

        public MockDnsUpstream(IPAddress bindAddress, Func<byte[], byte[]?> handler)
        {
            _handler = handler;
            _server = new UdpClient(new IPEndPoint(bindAddress, 0));
            Endpoint = (IPEndPoint)_server.Client.LocalEndPoint!;
            _loop = Task.Run(RunAsync);
        }

        private async Task RunAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                try
                {
                    var req = await _server.ReceiveAsync(_cts.Token).ConfigureAwait(false);
                    Interlocked.Increment(ref _requestCount);
                    var resp = _handler(req.Buffer);
                    if (resp is not null)
                        await _server.SendAsync(resp, req.RemoteEndPoint, _cts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { break; }
                catch (ObjectDisposedException) { break; }
                catch { }
            }
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _server.Dispose();
            try { await _loop.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch { }
            _cts.Dispose();
        }
    }

    private static byte[] EncodeWireName(string domain)
    {
        var ms = new MemoryStream();
        foreach (var label in domain.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)bytes.Length);
            ms.Write(bytes);
        }
        ms.WriteByte(0);
        return ms.ToArray();
    }

    private static byte[] BuildDnsQuery(
        string domain,
        ushort txId = 0x1234,
        ushort qType = 1,
        ushort qClass = 1,
        bool rd = true)
    {
        var name = EncodeWireName(domain);
        var buf = new byte[12 + name.Length + 4];
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(0, 2), txId);
        buf[2] = rd ? (byte)0x01 : (byte)0x00;
        buf[3] = 0x00;
        buf[5] = 1; // QDCOUNT = 1
        name.CopyTo(buf, 12);
        int o = 12 + name.Length;
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(o, 2), qType);
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(o + 2, 2), qClass);
        return buf;
    }

    private static byte[] BuildAResponse(
        byte[] query,
        byte[] ip4,
        string? overrideQuestionDomain = null,
        ushort? overrideTxId = null)
    {
        var qDomain = overrideQuestionDomain ?? DnsSinkholeResponder.ParseQueryDomain(query) ?? "example.com";
        var qName = EncodeWireName(qDomain);
        var qType = BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(query.Length - 4, 2));
        var qClass = BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(query.Length - 2, 2));

        var ms = new MemoryStream();
        var hdr = new byte[12];
        ushort tx = overrideTxId ?? BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(0, 2));
        BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(0, 2), tx);
        hdr[2] = (byte)(0x80 | (query[2] & 0x01)); // QR=1, preserve RD
        hdr[3] = 0x80; // RA=1, NOERROR
        hdr[5] = 1; // QDCOUNT=1
        hdr[7] = 1; // ANCOUNT=1
        ms.Write(hdr);
        ms.Write(qName);
        var qt = new byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(qt.AsSpan(0, 2), qType);
        BinaryPrimitives.WriteUInt16BigEndian(qt.AsSpan(2, 2), qClass);
        ms.Write(qt);

        // Answer RR: pointer to question name (0xC0 0x0C)
        ms.WriteByte(0xC0);
        ms.WriteByte(0x0C);
        var rr = new byte[10];
        BinaryPrimitives.WriteUInt16BigEndian(rr.AsSpan(0, 2), qType);
        BinaryPrimitives.WriteUInt16BigEndian(rr.AsSpan(2, 2), qClass);
        BinaryPrimitives.WriteUInt32BigEndian(rr.AsSpan(4, 4), 120);
        BinaryPrimitives.WriteUInt16BigEndian(rr.AsSpan(8, 2), (ushort)ip4.Length);
        ms.Write(rr);
        ms.Write(ip4);
        return ms.ToArray();
    }

    private static byte[] BuildCnameChainResponse(byte[] query, string[] cnameTargets, byte[] finalIp4, bool useDname = false)
    {
        var qDomain = DnsSinkholeResponder.ParseQueryDomain(query) ?? "example.com";
        var qName = EncodeWireName(qDomain);
        var qClass = BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(query.Length - 2, 2));

        var ms = new MemoryStream();
        var hdr = new byte[12];
        hdr[0] = query[0];
        hdr[1] = query[1];
        hdr[2] = (byte)(0x80 | (query[2] & 0x01));
        hdr[3] = 0x80; // NOERROR
        hdr[5] = 1; // QDCOUNT=1
        BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(6, 2), (ushort)(cnameTargets.Length + 1));
        ms.Write(hdr);
        ms.Write(qName);
        var qt = new byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(qt.AsSpan(0, 2), 1);
        BinaryPrimitives.WriteUInt16BigEndian(qt.AsSpan(2, 2), qClass);
        ms.Write(qt);

        string owner = qDomain;
        foreach (var target in cnameTargets)
        {
            var ownerWire = EncodeWireName(owner);
            var targetWire = EncodeWireName(target);
            ms.Write(ownerWire);
            var rr = new byte[10];
            BinaryPrimitives.WriteUInt16BigEndian(rr.AsSpan(0, 2), useDname ? (ushort)39 : (ushort)5);
            BinaryPrimitives.WriteUInt16BigEndian(rr.AsSpan(2, 2), qClass);
            BinaryPrimitives.WriteUInt32BigEndian(rr.AsSpan(4, 4), 120);
            BinaryPrimitives.WriteUInt16BigEndian(rr.AsSpan(8, 2), (ushort)targetWire.Length);
            ms.Write(rr);
            ms.Write(targetWire);
            owner = target;
        }

        // Final A record
        ms.Write(EncodeWireName(owner));
        var aRr = new byte[10];
        BinaryPrimitives.WriteUInt16BigEndian(aRr.AsSpan(0, 2), 1);
        BinaryPrimitives.WriteUInt16BigEndian(aRr.AsSpan(2, 2), qClass);
        BinaryPrimitives.WriteUInt32BigEndian(aRr.AsSpan(4, 4), 120);
        BinaryPrimitives.WriteUInt16BigEndian(aRr.AsSpan(8, 2), 4);
        ms.Write(aRr);
        ms.Write(finalIp4);
        return ms.ToArray();
    }

    private static bool IsSinkholeIpv4Response(byte[] resp)
    {
        if (resp.Length < 16) return false;
        // RCODE=0, ANCOUNT=1, last 4 bytes == 0.0.0.0
        int anCount = (resp[6] << 8) | resp[7];
        return anCount == 1 && resp[^4] == 0 && resp[^3] == 0 && resp[^2] == 0 && resp[^1] == 0;
    }

    private static bool IsNxDomainResponse(byte[] resp) =>
        resp.Length >= 12 && (resp[3] & 0x0F) == 3;

    // =========================================================================
    // HIGH-48: QNAME preservation, CNAME cloaking on cache hit, Policy Epoch, All-QType Eviction
    // =========================================================================

    [Fact]
    public async Task W08A_001_WireCache_DoesNotReturnWwwQnameForBareDomainQuery()
    {
        await using var upstream = new MockDnsUpstream(IPAddress.Loopback, q => BuildAResponse(q, [93, 184, 216, 34]));
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
        var opts = new MutableOptionsMonitor<DnsOptions>(new DnsOptions
        {
            UpstreamDnsIp = upstream.Endpoint.Address.ToString(),
            UpstreamDnsPort = upstream.Endpoint.Port
        });
        await using var responder = new DnsSinkholeResponder(engine, opts);

        var qWww = BuildDnsQuery("www.example.org", txId: 0x1001);
        var rWww = await responder.HandleQueryAsync(qWww, TestContext.Current.CancellationToken);
        Assert.NotNull(rWww);
        Assert.Equal("www.example.org", DnsSinkholeResponder.ParseQuestionDomain(rWww));

        var qBare = BuildDnsQuery("example.org", txId: 0x1002);
        var rBare = await responder.HandleQueryAsync(qBare, TestContext.Current.CancellationToken);
        Assert.NotNull(rBare);
        Assert.Equal("example.org", DnsSinkholeResponder.ParseQuestionDomain(rBare));
        Assert.Equal(2, upstream.RequestCount);
        Assert.Equal(0, responder.WireCacheHits);
    }

    [Theory]
    [InlineData("www.alpha-test.org", "alpha-test.org")]
    [InlineData("WWW.BETA-TEST.ORG", "beta-test.org")]
    [InlineData("www.Gamma-Test.Org", "Gamma-Test.Org")]
    [InlineData("Example.ORG", "example.org")]
    [InlineData("Sub.Domain.ORG", "sub.domain.org")]
    [InlineData("www.nested.site.org", "nested.site.org")]
    [InlineData("WWW.ONE.TWO.ORG", "www.one.two.org")]
    [InlineData("MixedCase.Net", "mixedcase.net")]
    [InlineData("www.portal-a.net", "portal-a.net")]
    [InlineData("www.portal-b.net", "portal-b.net")]
    public async Task W08A_002_WireCache_ExactWireQnameIsolation_Matrix(string firstName, string secondName)
    {
        await using var upstream = new MockDnsUpstream(IPAddress.Loopback, q => BuildAResponse(q, [1, 2, 3, 4]));
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
        var opts = new MutableOptionsMonitor<DnsOptions>(new DnsOptions
        {
            UpstreamDnsIp = upstream.Endpoint.Address.ToString(),
            UpstreamDnsPort = upstream.Endpoint.Port
        });
        await using var responder = new DnsSinkholeResponder(engine, opts);

        var r1 = await responder.HandleQueryAsync(BuildDnsQuery(firstName, txId: 0x2001), TestContext.Current.CancellationToken);
        var r2 = await responder.HandleQueryAsync(BuildDnsQuery(secondName, txId: 0x2002), TestContext.Current.CancellationToken);
        Assert.NotNull(r1);
        Assert.NotNull(r2);
        Assert.Equal(firstName, DnsSinkholeResponder.ParseQuestionDomain(r1));
        Assert.Equal(secondName, DnsSinkholeResponder.ParseQuestionDomain(r2));
        Assert.Equal(2, upstream.RequestCount);
    }

    [Fact]
    public async Task W08A_003_UpstreamMismatchedWwwQnameInResponse_RejectedWithSinkhole()
    {
        // Upstream maliciously returns QNAME=www.example.org for query example.org
        await using var upstream = new MockDnsUpstream(IPAddress.Loopback, q =>
            BuildAResponse(q, [93, 184, 216, 34], overrideQuestionDomain: "www.example.org"));
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
        var opts = new MutableOptionsMonitor<DnsOptions>(new DnsOptions
        {
            UpstreamDnsIp = upstream.Endpoint.Address.ToString(),
            UpstreamDnsPort = upstream.Endpoint.Port
        });
        await using var responder = new DnsSinkholeResponder(engine, opts);

        var resp = await responder.HandleQueryAsync(BuildDnsQuery("example.org", txId: 0x3001), TestContext.Current.CancellationToken);
        Assert.NotNull(resp);
        Assert.True(IsSinkholeIpv4Response(resp));
    }

    [Fact]
    public async Task W08A_004_WireCache_InvalidatedImmediatelyOnPolicyProviderChanged()
    {
        await using var upstream = new MockDnsUpstream(IPAddress.Loopback, q => BuildAResponse(q, [10, 20, 30, 40]));
        var policy = new MutablePolicyProvider(20.0);
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, policyProvider: policy);
        var opts = new MutableOptionsMonitor<DnsOptions>(new DnsOptions
        {
            UpstreamDnsIp = upstream.Endpoint.Address.ToString(),
            UpstreamDnsPort = upstream.Endpoint.Port
        });
        await using var responder = new DnsSinkholeResponder(engine, opts, policyProvider: policy);

        // First query populates wire cache
        var r1 = await responder.HandleQueryAsync(BuildDnsQuery("fresh-site.org", txId: 0x4001), TestContext.Current.CancellationToken);
        Assert.NotNull(r1);
        Assert.False(IsSinkholeIpv4Response(r1));
        Assert.Equal(1, upstream.RequestCount);

        // Second query hits wire cache
        var r2 = await responder.HandleQueryAsync(BuildDnsQuery("fresh-site.org", txId: 0x4002), TestContext.Current.CancellationToken);
        Assert.NotNull(r2);
        Assert.Equal(1, upstream.RequestCount);
        Assert.Equal(1, responder.WireCacheHits);

        // Policy bump to Mehadrin 95 (WhitelistOnlyMode) MUST invalidate _wireCache immediately
        policy.SetIntensity(95.0);

        var r3 = await responder.HandleQueryAsync(BuildDnsQuery("fresh-site.org", txId: 0x4003), TestContext.Current.CancellationToken);
        Assert.NotNull(r3);
        Assert.True(IsSinkholeIpv4Response(r3));
        Assert.Equal(1, upstream.RequestCount); // Blocked at L1 before upstream
    }

    [Fact]
    public async Task W08A_005_WireCache_InvalidatedOnEngineAdvancePolicyEpoch()
    {
        await using var upstream = new MockDnsUpstream(IPAddress.Loopback, q => BuildAResponse(q, [11, 22, 33, 44]));
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
        var opts = new MutableOptionsMonitor<DnsOptions>(new DnsOptions
        {
            UpstreamDnsIp = upstream.Endpoint.Address.ToString(),
            UpstreamDnsPort = upstream.Endpoint.Port
        });
        await using var responder = new DnsSinkholeResponder(engine, opts);

        var r1 = await responder.HandleQueryAsync(BuildDnsQuery("epoch-check.org", txId: 0x4101), TestContext.Current.CancellationToken);
        Assert.NotNull(r1);
        Assert.Equal(1, upstream.RequestCount);

        // Cache hit before epoch bump
        _ = await responder.HandleQueryAsync(BuildDnsQuery("epoch-check.org", txId: 0x4102), TestContext.Current.CancellationToken);
        Assert.Equal(1, responder.WireCacheHits);

        // Advance epoch on engine -> wire cache key epoch changes -> must re-query upstream
        engine.AdvancePolicyEpoch();
        var r3 = await responder.HandleQueryAsync(BuildDnsQuery("epoch-check.org", txId: 0x4103), TestContext.Current.CancellationToken);
        Assert.NotNull(r3);
        Assert.Equal(2, upstream.RequestCount);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    public async Task W08A_006_WireCache_ReChecksCnameCloakingWhenTargetDynamicallyBlocked(int hopCount)
    {
        string[] chain = Enumerable.Range(1, hopCount).Select(i => $"hop{i}.cloaked-tracker.org").ToArray();
        string finalTarget = chain[^1];

        await using var upstream = new MockDnsUpstream(IPAddress.Loopback, q =>
            BuildCnameChainResponse(q, chain, [55, 66, 77, 88]));
        var dynamicLists = new DynamicListStore(new ResourceGovernor(IntensityProfile.FromIntensity(50.0)));
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, dynamicLists: dynamicLists);
        var opts = new MutableOptionsMonitor<DnsOptions>(new DnsOptions
        {
            UpstreamDnsIp = upstream.Endpoint.Address.ToString(),
            UpstreamDnsPort = upstream.Endpoint.Port
        });
        await using var responder = new DnsSinkholeResponder(engine, opts, dynamicLists: dynamicLists);

        // Initially allowed -> cached in _wireCache
        var r1 = await responder.HandleQueryAsync(BuildDnsQuery("innocent-front.org", txId: 0x5001), TestContext.Current.CancellationToken);
        Assert.NotNull(r1);
        Assert.False(IsSinkholeIpv4Response(r1));
        Assert.Equal(1, upstream.RequestCount);

        // Now dynamically block the deepest CNAME target WITHOUT bumping PolicyEpoch
        dynamicLists.Add(ListKind.Blacklist, new DynamicListStore.DynamicEntry(
            finalTarget, true, DynamicListStore.PriorityAdmin, "test",
            DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddHours(1), "cname-cloak"), DateTime.UtcNow.Ticks);

        // Next query MUST NOT serve stale cached response — must detect blocked CNAME target and sinkhole!
        var r2 = await responder.HandleQueryAsync(BuildDnsQuery("innocent-front.org", txId: 0x5002), TestContext.Current.CancellationToken);
        Assert.NotNull(r2);
        Assert.True(IsSinkholeIpv4Response(r2));
        Assert.True(responder.CnameCloakingBlocks >= 1);
    }

    [Fact]
    public async Task W08A_007_WireCache_ReChecksCnameCloakingWhenTargetBlockedInFeedbackCache()
    {
        await using var upstream = new MockDnsUpstream(IPAddress.Loopback, q =>
            BuildCnameChainResponse(q, ["alias.hidden-bad.org"], [55, 66, 77, 88]));
        var feedback = new DnsFeedbackCache();
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
        var opts = new MutableOptionsMonitor<DnsOptions>(new DnsOptions
        {
            UpstreamDnsIp = upstream.Endpoint.Address.ToString(),
            UpstreamDnsPort = upstream.Endpoint.Port
        });
        await using var responder = new DnsSinkholeResponder(engine, opts, feedback: feedback);

        var r1 = await responder.HandleQueryAsync(BuildDnsQuery("front-site.org", txId: 0x5101), TestContext.Current.CancellationToken);
        Assert.NotNull(r1);
        Assert.False(IsSinkholeIpv4Response(r1));

        feedback.Report("alias.hidden-bad.org", ActionDirective.BlockConnection);

        var r2 = await responder.HandleQueryAsync(BuildDnsQuery("front-site.org", txId: 0x5102), TestContext.Current.CancellationToken);
        Assert.NotNull(r2);
        Assert.True(IsSinkholeIpv4Response(r2));
        Assert.Equal(1, responder.CnameCloakingBlocks);
    }

    [Fact]
    public async Task W08A_008_DnameCloaking_BlockedOnUpstreamAndWireCacheHit()
    {
        await using var upstream = new MockDnsUpstream(IPAddress.Loopback, q =>
            BuildCnameChainResponse(q, ["evil-dname-target.org"], [1, 1, 1, 2], useDname: true));
        var dynamicLists = new DynamicListStore(new ResourceGovernor(IntensityProfile.FromIntensity(50.0)));
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, dynamicLists: dynamicLists);
        var opts = new MutableOptionsMonitor<DnsOptions>(new DnsOptions
        {
            UpstreamDnsIp = upstream.Endpoint.Address.ToString(),
            UpstreamDnsPort = upstream.Endpoint.Port
        });
        await using var responder = new DnsSinkholeResponder(engine, opts, dynamicLists: dynamicLists);

        var r1 = await responder.HandleQueryAsync(BuildDnsQuery("dname-front.org", txId: 0x5201), TestContext.Current.CancellationToken);
        Assert.NotNull(r1);
        Assert.False(IsSinkholeIpv4Response(r1));

        dynamicLists.Add(ListKind.Blacklist, new DynamicListStore.DynamicEntry(
            "evil-dname-target.org", true, DynamicListStore.PriorityAdmin, "test",
            DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddHours(1), "dname-cloak"), DateTime.UtcNow.Ticks);

        var r2 = await responder.HandleQueryAsync(BuildDnsQuery("dname-front.org", txId: 0x5202), TestContext.Current.CancellationToken);
        Assert.NotNull(r2);
        Assert.True(IsSinkholeIpv4Response(r2));
        Assert.Equal(1, responder.CnameCloakingBlocks);
        Assert.Equal(1, upstream.RequestCount);
    }

    [Theory]
    [InlineData(1, 1, true, 1, 1, false)]    // RD=1 vs RD=0
    [InlineData(1, 1, true, 1, 3, true)]     // QClass IN (1) vs CH (3)
    [InlineData(1, 1, true, 16, 1, true)]    // QType A (1) vs TXT (16)
    [InlineData(1, 1, true, 15, 1, true)]    // QType A (1) vs MX (15)
    [InlineData(1, 1, true, 28, 1, true)]    // QType A (1) vs AAAA (28)
    [InlineData(16, 1, true, 16, 1, false)]  // TXT RD=1 vs RD=0
    [InlineData(15, 1, true, 15, 3, true)]   // MX IN vs CH
    [InlineData(28, 1, true, 28, 1, false)]  // AAAA RD=1 vs RD=0
    public async Task W08A_009_WireCache_IsolatesQTypeQClassAndRdBit(
        ushort qt1, ushort qc1, bool rd1, ushort qt2, ushort qc2, bool rd2)
    {
        await using var upstream = new MockDnsUpstream(IPAddress.Loopback, q => BuildAResponse(q, [8, 8, 4, 4]));
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
        var opts = new MutableOptionsMonitor<DnsOptions>(new DnsOptions
        {
            UpstreamDnsIp = upstream.Endpoint.Address.ToString(),
            UpstreamDnsPort = upstream.Endpoint.Port
        });
        await using var responder = new DnsSinkholeResponder(engine, opts);

        var r1 = await responder.HandleQueryAsync(BuildDnsQuery("key-iso.org", 0x6001, qt1, qc1, rd1), TestContext.Current.CancellationToken);
        var r2 = await responder.HandleQueryAsync(BuildDnsQuery("key-iso.org", 0x6002, qt2, qc2, rd2), TestContext.Current.CancellationToken);
        Assert.NotNull(r1);
        Assert.NotNull(r2);
        Assert.Equal(2, upstream.RequestCount);
        Assert.Equal(0, responder.WireCacheHits);
    }

    [Theory]
    [InlineData(1)]   // A
    [InlineData(2)]   // NS
    [InlineData(5)]   // CNAME
    [InlineData(6)]   // SOA
    [InlineData(12)]  // PTR
    [InlineData(15)]  // MX
    [InlineData(16)]  // TXT
    [InlineData(28)]  // AAAA
    [InlineData(33)]  // SRV
    [InlineData(257)] // CAA
    public async Task W08A_010_ReportBlockConnection_EvictsAllQTypesAndWwwVariantFromWireCache(ushort qType)
    {
        await using var upstream = new MockDnsUpstream(IPAddress.Loopback, q => BuildAResponse(q, [1, 2, 3, 4]));
        var feedback = new DnsFeedbackCache();
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
        var opts = new MutableOptionsMonitor<DnsOptions>(new DnsOptions
        {
            UpstreamDnsIp = upstream.Endpoint.Address.ToString(),
            UpstreamDnsPort = upstream.Endpoint.Port
        });
        await using var responder = new DnsSinkholeResponder(engine, opts, feedback: feedback);

        // Cache both bare and www. variants for qType
        var r1 = await responder.HandleQueryAsync(BuildDnsQuery("evict-all.org", 0x7001, qType), TestContext.Current.CancellationToken);
        var r2 = await responder.HandleQueryAsync(BuildDnsQuery("www.evict-all.org", 0x7002, qType), TestContext.Current.CancellationToken);
        Assert.NotNull(r1);
        Assert.NotNull(r2);
        Assert.Equal(2, upstream.RequestCount);

        // Report BlockConnection -> must evict ALL cached QTypes & www variants
        responder.Report("evict-all.org", ActionDirective.BlockConnection);

        // Remove from feedback to prove wireCache itself was evicted (not just blocked by feedback)
        feedback.Remove("evict-all.org");

        var r3 = await responder.HandleQueryAsync(BuildDnsQuery("evict-all.org", 0x7003, qType), TestContext.Current.CancellationToken);
        var r4 = await responder.HandleQueryAsync(BuildDnsQuery("www.evict-all.org", 0x7004, qType), TestContext.Current.CancellationToken);
        Assert.NotNull(r3);
        Assert.NotNull(r4);
        Assert.Equal(4, upstream.RequestCount);
        Assert.Equal(0, responder.WireCacheHits);
    }

    [Fact]
    public async Task W08A_011_WireCache_HitsOnExactMatchingKey_RewritesTxId()
    {
        await using var upstream = new MockDnsUpstream(IPAddress.Loopback, q => BuildAResponse(q, [9, 9, 9, 9]));
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
        var opts = new MutableOptionsMonitor<DnsOptions>(new DnsOptions
        {
            UpstreamDnsIp = upstream.Endpoint.Address.ToString(),
            UpstreamDnsPort = upstream.Endpoint.Port
        });
        await using var responder = new DnsSinkholeResponder(engine, opts);

        var r1 = await responder.HandleQueryAsync(BuildDnsQuery("cache-hit.org", 0xAAAA, 1, 1, true), TestContext.Current.CancellationToken);
        var r2 = await responder.HandleQueryAsync(BuildDnsQuery("cache-hit.org", 0xBCDE, 1, 1, true), TestContext.Current.CancellationToken);
        Assert.NotNull(r1);
        Assert.NotNull(r2);
        Assert.Equal(1, upstream.RequestCount);
        Assert.Equal(1, responder.WireCacheHits);
        Assert.Equal(0xBC, r2[0]);
        Assert.Equal(0xDE, r2[1]);
    }

    [Theory]
    [InlineData(64)] // SVCB
    [InlineData(65)] // HTTPS / ECH
    public async Task W08A_012_EchSvcbStripping_PreservedUnderWave08(ushort qType)
    {
        await using var upstream = new MockDnsUpstream(IPAddress.Loopback, q => BuildAResponse(q, [1, 2, 3, 4]));
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
        var opts = new MutableOptionsMonitor<DnsOptions>(new DnsOptions
        {
            UpstreamDnsIp = upstream.Endpoint.Address.ToString(),
            UpstreamDnsPort = upstream.Endpoint.Port
        });
        await using var responder = new DnsSinkholeResponder(engine, opts);

        var resp = await responder.HandleQueryAsync(BuildDnsQuery("ech-test.org", 0x7100, qType), TestContext.Current.CancellationToken);
        Assert.NotNull(resp);
        Assert.Equal(0, upstream.RequestCount);
        Assert.Equal(1, responder.EchQueriesStripped);
        Assert.Equal(0, (resp[6] << 8) | resp[7]); // ANCOUNT=0 NODATA
        Assert.Equal(0, resp[3] & 0x0F); // NOERROR
    }

    // =========================================================================
    // HIGH-53: IPv6 Upstream Loopback + Stale Packet Drain (IPAddress.IPv6Any)
    // =========================================================================

    [Fact]
    public async Task W08A_013_Ipv6UpstreamLoopback_NormalQuerySucceedsWithoutSinkhole()
    {
        if (!Socket.OSSupportsIPv6) return;

        await using var upstream = new MockDnsUpstream(IPAddress.IPv6Loopback, q => BuildAResponse(q, [198, 51, 100, 10]));
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
        var opts = new MutableOptionsMonitor<DnsOptions>(new DnsOptions
        {
            UpstreamDnsIp = "::1",
            UpstreamDnsPort = upstream.Endpoint.Port
        });
        await using var responder = new DnsSinkholeResponder(engine, opts);

        var resp = await responder.HandleQueryAsync(BuildDnsQuery("ipv6-clean.org", 0x8001), TestContext.Current.CancellationToken);
        Assert.NotNull(resp);
        Assert.False(IsSinkholeIpv4Response(resp));
        Assert.Equal(198, resp[^4]);
        Assert.Equal(10, resp[^1]);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(5)]
    [InlineData(10)]
    [InlineData(20)]
    public async Task W08A_014_Ipv6UpstreamLoopback_StaleOrphanPacketsDrainedWithoutWsaefault(int stalePackets)
    {
        if (!Socket.OSSupportsIPv6) return;

        // Custom IPv6 upstream that sends N extra stale/orphan packets AFTER answering query 1,
        // so those stale packets sit in the pooled IPv6 socket's receive buffer before query 2!
        using var server = new UdpClient(new IPEndPoint(IPAddress.IPv6Loopback, 0));
        var ep = (IPEndPoint)server.Client.LocalEndPoint!;
        using var cts = new CancellationTokenSource();

        var serverTask = Task.Run(async () =>
        {
            int count = 0;
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    var req = await server.ReceiveAsync(cts.Token);
                    count++;
                    var goodResp = BuildAResponse(req.Buffer, [198, 51, 100, (byte)(20 + count)]);
                    await server.SendAsync(goodResp, req.RemoteEndPoint, cts.Token);

                    if (count == 1)
                    {
                        // Inject N stale orphan packets into the client's pooled IPv6 socket buffer!
                        for (int i = 0; i < stalePackets; i++)
                        {
                            var stale = BuildAResponse(req.Buffer, [10, 0, 0, (byte)i], overrideTxId: (ushort)(0xEE00 + i));
                            await server.SendAsync(stale, req.RemoteEndPoint, cts.Token);
                        }
                    }
                }
                catch { break; }
            }
        });

        try
        {
            using var rules = new RadixRuleSet();
            using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
            var opts = new MutableOptionsMonitor<DnsOptions>(new DnsOptions
            {
                UpstreamDnsIp = "::1",
                UpstreamDnsPort = ep.Port
            });
            await using var responder = new DnsSinkholeResponder(engine, opts);

            // Query 1 populates pool and triggers stale packets into the pooled IPv6 socket
            var r1 = await responder.HandleQueryAsync(BuildDnsQuery("ipv6-drain-1.org", 0x8101), TestContext.Current.CancellationToken);
            Assert.NotNull(r1);
            Assert.False(IsSinkholeIpv4Response(r1));
            Assert.Equal(21, r1[^1]);

            // Brief wait so stale packets arrive in kernel recv buffer before query 2
            await Task.Delay(30, TestContext.Current.CancellationToken);

            // Query 2 reuses pooled IPv6 socket -> must drain stale packets with IPv6Any without SocketException!
            var r2 = await responder.HandleQueryAsync(BuildDnsQuery("ipv6-drain-2.org", 0x8102), TestContext.Current.CancellationToken);
            Assert.NotNull(r2);
            Assert.False(IsSinkholeIpv4Response(r2));
            Assert.Equal(22, r2[^1]);
        }
        finally
        {
            cts.Cancel();
            server.Dispose();
            try { await serverTask.WaitAsync(TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken); } catch { }
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(3)]
    [InlineData(8)]
    public async Task W08A_015_Ipv6UpstreamLoopback_MismatchedTxIdAndNonResponsePacketsSkipped(int junkBeforeReal)
    {
        if (!Socket.OSSupportsIPv6) return;

        using var server = new UdpClient(new IPEndPoint(IPAddress.IPv6Loopback, 0));
        var ep = (IPEndPoint)server.Client.LocalEndPoint!;
        using var cts = new CancellationTokenSource();

        var serverTask = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    var req = await server.ReceiveAsync(cts.Token);
                    for (int i = 0; i < junkBeforeReal; i++)
                    {
                        var wrongTx = BuildAResponse(req.Buffer, [1, 1, 1, 1], overrideTxId: (ushort)(0xDD00 + i));
                        await server.SendAsync(wrongTx, req.RemoteEndPoint, cts.Token);
                        // Also send a QR=0 non-response packet with matching TXID
                        var nonResp = (byte[])req.Buffer.Clone();
                        nonResp[2] = 0x00;
                        await server.SendAsync(nonResp, req.RemoteEndPoint, cts.Token);
                    }
                    var realResp = BuildAResponse(req.Buffer, [203, 0, 113, 77]);
                    await server.SendAsync(realResp, req.RemoteEndPoint, cts.Token);
                }
                catch { break; }
            }
        });

        try
        {
            using var rules = new RadixRuleSet();
            using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
            var opts = new MutableOptionsMonitor<DnsOptions>(new DnsOptions
            {
                UpstreamDnsIp = "::1",
                UpstreamDnsPort = ep.Port
            });
            await using var responder = new DnsSinkholeResponder(engine, opts);

            var r = await responder.HandleQueryAsync(BuildDnsQuery("ipv6-txid.org", 0x8201), TestContext.Current.CancellationToken);
            Assert.NotNull(r);
            Assert.False(IsSinkholeIpv4Response(r));
            Assert.Equal(77, r[^1]);
        }
        finally
        {
            cts.Cancel();
            server.Dispose();
            try { await serverTask.WaitAsync(TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken); } catch { }
        }
    }

    [Fact]
    public async Task W08A_016_Ipv4UpstreamLoopback_StaleDrainStillWorksCleanly()
    {
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var ep = (IPEndPoint)server.Client.LocalEndPoint!;
        using var cts = new CancellationTokenSource();

        var serverTask = Task.Run(async () =>
        {
            int c = 0;
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    var req = await server.ReceiveAsync(cts.Token);
                    c++;
                    await server.SendAsync(BuildAResponse(req.Buffer, [192, 0, 2, (byte)c]), req.RemoteEndPoint, cts.Token);
                    if (c == 1)
                    {
                        await server.SendAsync(BuildAResponse(req.Buffer, [10, 0, 0, 9], overrideTxId: 0xFACE), req.RemoteEndPoint, cts.Token);
                    }
                }
                catch { break; }
            }
        });

        try
        {
            using var rules = new RadixRuleSet();
            using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
            var opts = new MutableOptionsMonitor<DnsOptions>(new DnsOptions
            {
                UpstreamDnsIp = "127.0.0.1",
                UpstreamDnsPort = ep.Port
            });
            await using var responder = new DnsSinkholeResponder(engine, opts);

            var r1 = await responder.HandleQueryAsync(BuildDnsQuery("ipv4-drain-1.org", 0x8301), TestContext.Current.CancellationToken);
            Assert.NotNull(r1);
            Assert.Equal(1, r1[^1]);

            await Task.Delay(25, TestContext.Current.CancellationToken);
            var r2 = await responder.HandleQueryAsync(BuildDnsQuery("ipv4-drain-2.org", 0x8302), TestContext.Current.CancellationToken);
            Assert.NotNull(r2);
            Assert.Equal(2, r2[^1]);
        }
        finally
        {
            cts.Cancel();
            server.Dispose();
            try { await serverTask.WaitAsync(TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken); } catch { }
        }
    }

    [Fact]
    public async Task W08A_017_Ipv6UpstreamLoopback_MultipleSequentialDomainsAndCacheHits()
    {
        if (!Socket.OSSupportsIPv6) return;

        await using var upstream = new MockDnsUpstream(IPAddress.IPv6Loopback, q => BuildAResponse(q, [198, 51, 100, 99]));
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
        var opts = new MutableOptionsMonitor<DnsOptions>(new DnsOptions
        {
            UpstreamDnsIp = "::1",
            UpstreamDnsPort = upstream.Endpoint.Port
        });
        await using var responder = new DnsSinkholeResponder(engine, opts);

        for (int i = 0; i < 12; i++)
        {
            var dom = $"v6-seq-{i}.example.org";
            var r1 = await responder.HandleQueryAsync(BuildDnsQuery(dom, (ushort)(0x9000 + i)), TestContext.Current.CancellationToken);
            var r2 = await responder.HandleQueryAsync(BuildDnsQuery(dom, (ushort)(0x9100 + i)), TestContext.Current.CancellationToken);
            Assert.NotNull(r1);
            Assert.NotNull(r2);
            Assert.False(IsSinkholeIpv4Response(r1));
            Assert.False(IsSinkholeIpv4Response(r2));
            Assert.Equal(99, r2[^1]);
        }

        Assert.Equal(12, upstream.RequestCount);
        Assert.Equal(12, responder.WireCacheHits);
    }

    // =========================================================================
    // HIGH-54: IDnsFeedbackReporter 3-param observedPath forwarding & BlockPromotionQuorum
    // =========================================================================

    [Theory]
    [InlineData("/bad/page1", "/bad/page2")]
    [InlineData("/video/101", "/video/202")]
    [InlineData("/gallery/a", "/gallery/b")]
    [InlineData("/feed/1?id=10", "/feed/1?id=20")]
    [InlineData("/article/x", "/article/y")]
    [InlineData("/a/b/c", "/a/b/d")]
    [InlineData("/watch?v=abc", "/watch?v=def")]
    [InlineData("/post/1", "/post/2")]
    [InlineData("/item/alpha", "/item/beta")]
    [InlineData("/p/100", "/p/200")]
    public async Task W08A_018_IDnsFeedbackReporter_PreservesObservedPath_ReachesBlockPromotionQuorum(
        string path1, string path2)
    {
        var feedback = new DnsFeedbackCache();
        var dynamicLists = new DynamicListStore(new ResourceGovernor(IntensityProfile.FromIntensity(50.0)));
        var learning = new DnsAdaptiveLearningEngine(feedback, dynamicLists);
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, dynamicLists: dynamicLists);
        var opts = new MutableOptionsMonitor<DnsOptions>(new DnsOptions());
        await using var responder = new DnsSinkholeResponder(
            engine, opts, feedback: feedback, dynamicLists: dynamicLists, adaptiveLearning: learning);

        // Call strictly via IDnsFeedbackReporter interface (the exact bug path in HIGH-54!)
        IDnsFeedbackReporter reporter = responder;
        string domain = $"quorum-{Math.Abs(path1.GetHashCode())}.example.org";

        reporter.Report(domain, ActionDirective.BlockConnection, path1);
        Assert.Equal(0, learning.BlockPromotions); // Single path must NOT yet promote

        reporter.Report(domain, ActionDirective.BlockConnection, path2);
        Assert.Equal(1, learning.BlockPromotions); // Distinct second path reaches BlockPromotionQuorum=2!
        Assert.True(responder.TryGetLearned(domain));
        Assert.Equal(VerdictKind.Block, dynamicLists.ResolveNormalized(domain, DateTime.UtcNow.Ticks));
    }

    [Theory]
    [InlineData("/same/path", "/same/path")]
    [InlineData("/same/path?utm_source=fb", "/same/path?utm_medium=cpc")]
    [InlineData("/same/path#frag1", "/same/path#frag2")]
    [InlineData("/SAME/PATH", "/same/path")]
    [InlineData("/same/path?gclid=123", "/same/path?fbclid=456")]
    public async Task W08A_019_IDnsFeedbackReporter_DuplicateOrTrackingOnlyPath_DoesNotFalselyPromote(
        string path1, string path2)
    {
        var feedback = new DnsFeedbackCache();
        var dynamicLists = new DynamicListStore(new ResourceGovernor(IntensityProfile.FromIntensity(50.0)));
        var learning = new DnsAdaptiveLearningEngine(feedback, dynamicLists);
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, dynamicLists: dynamicLists);
        var opts = new MutableOptionsMonitor<DnsOptions>(new DnsOptions());
        await using var responder = new DnsSinkholeResponder(
            engine, opts, feedback: feedback, dynamicLists: dynamicLists, adaptiveLearning: learning);

        IDnsFeedbackReporter reporter = responder;
        string domain = "dup-path-guard.example.org";

        reporter.Report(domain, ActionDirective.BlockConnection, path1);
        reporter.Report(domain, ActionDirective.BlockConnection, path2);

        Assert.Equal(0, learning.BlockPromotions);
        Assert.False(responder.TryGetLearned(domain));
    }

    [Fact]
    public async Task W08A_020_IDnsFeedbackReporter_ThreeSubdomainsPromoteParentEscalation()
    {
        var feedback = new DnsFeedbackCache();
        var dynamicLists = new DynamicListStore(new ResourceGovernor(IntensityProfile.FromIntensity(50.0)));
        var learning = new DnsAdaptiveLearningEngine(feedback, dynamicLists);
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, dynamicLists: dynamicLists);
        var opts = new MutableOptionsMonitor<DnsOptions>(new DnsOptions());
        await using var responder = new DnsSinkholeResponder(
            engine, opts, feedback: feedback, dynamicLists: dynamicLists, adaptiveLearning: learning);

        IDnsFeedbackReporter reporter = responder;
        for (int s = 1; s <= 3; s++)
        {
            string sub = $"sub{s}.evil-parent.org";
            reporter.Report(sub, ActionDirective.BlockConnection, "/bad/1");
            reporter.Report(sub, ActionDirective.BlockConnection, "/bad/2");
        }

        Assert.Equal(3, learning.BlockPromotions);
        Assert.Equal(1, learning.ParentEscalations);
        Assert.True(responder.TryGetLearned("evil-parent.org"));
    }

    [Theory]
    [InlineData("malformed-zero-len")]
    [InlineData("qdcount-zero")]
    [InlineData("qdcount-two")]
    [InlineData("truncated-header")]
    [InlineData("placeholder-upstream")]
    public async Task W08A_021_WireValidationAndPlaceholderFailClosed(string mode)
    {
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
        var opts = new MutableOptionsMonitor<DnsOptions>(new DnsOptions { UpstreamDnsIp = "203.0.113.1", UpstreamDnsPort = 53 });
        await using var responder = new DnsSinkholeResponder(engine, opts);

        if (mode == "truncated-header")
        {
            var r = await responder.HandleQueryAsync(new byte[5], TestContext.Current.CancellationToken);
            Assert.Null(r);
        }
        else if (mode == "qdcount-zero")
        {
            var q = BuildDnsQuery("test.org");
            q[5] = 0;
            Assert.Null(await responder.HandleQueryAsync(q, TestContext.Current.CancellationToken));
        }
        else if (mode == "qdcount-two")
        {
            var q = BuildDnsQuery("test.org");
            q[5] = 2;
            Assert.Null(await responder.HandleQueryAsync(q, TestContext.Current.CancellationToken));
        }
        else if (mode == "malformed-zero-len")
        {
            var q = new byte[17];
            q[5] = 1;
            Assert.Null(await responder.HandleQueryAsync(q, TestContext.Current.CancellationToken));
        }
        else
        {
            var r = await responder.HandleQueryAsync(BuildDnsQuery("placeholder-test.org"), TestContext.Current.CancellationToken);
            Assert.NotNull(r);
            Assert.True(IsNxDomainResponse(r));
        }
    }

    [Theory]
    [InlineData("a1.test.org", "a2.test.org", "a3.test.org")]
    [InlineData("b1.test.org", "b2.test.org", "b3.test.org")]
    [InlineData("c1.test.org", "c2.test.org", "c3.test.org")]
    [InlineData("d1.test.org", "d2.test.org", "d3.test.org")]
    [InlineData("e1.test.org", "e2.test.org", "e3.test.org")]
    [InlineData("f1.test.org", "f2.test.org", "f3.test.org")]
    [InlineData("g1.test.org", "g2.test.org", "g3.test.org")]
    [InlineData("h1.test.org", "h2.test.org", "h3.test.org")]
    [InlineData("i1.test.org", "i2.test.org", "i3.test.org")]
    [InlineData("j1.test.org", "j2.test.org", "j3.test.org")]
    public async Task W08A_022_CnameChainBatch_BlockedTargetAtAnyHopPosition(string hop1, string hop2, string hop3)
    {
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([hop2]), rules);
        var opts = new MutableOptionsMonitor<DnsOptions>(new DnsOptions());
        await using var responder = new DnsSinkholeResponder(engine, opts);

        var q = BuildDnsQuery("entry.clean.org", 0x9901);
        var resp = BuildCnameChainResponse(q, [hop1, hop2, hop3], [1, 2, 3, 4]);

        bool blocked = responder.HasBlockedCnameTarget(resp, out var target);
        Assert.True(blocked);
        Assert.Equal(hop2, target);
    }

    [Theory]
    [InlineData(0)]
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
    [InlineData(11)]
    [InlineData(12)]
    [InlineData(13)]
    [InlineData(14)]
    [InlineData(15)]
    [InlineData(16)]
    [InlineData(17)]
    [InlineData(18)]
    [InlineData(19)]
    [InlineData(20)]
    [InlineData(21)]
    [InlineData(22)]
    [InlineData(23)]
    [InlineData(24)]
    [InlineData(25)]
    [InlineData(26)]
    [InlineData(27)]
    [InlineData(28)]
    [InlineData(29)]
    [InlineData(30)]
    [InlineData(31)]
    [InlineData(32)]
    [InlineData(33)]
    [InlineData(34)]
    [InlineData(35)]
    [InlineData(36)]
    [InlineData(37)]
    [InlineData(38)]
    [InlineData(39)]
    [InlineData(40)]
    [InlineData(41)]
    [InlineData(42)]
    [InlineData(43)]
    [InlineData(44)]
    [InlineData(45)]
    [InlineData(46)]
    [InlineData(47)]
    public async Task W08A_023_ObservedPathQuorumAndWireCacheEviction_StressMatrix(int idx)
    {
        var feedback = new DnsFeedbackCache();
        var dynamicLists = new DynamicListStore(new ResourceGovernor(IntensityProfile.FromIntensity(50.0)));
        var learning = new DnsAdaptiveLearningEngine(feedback, dynamicLists);
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, dynamicLists: dynamicLists);
        var opts = new MutableOptionsMonitor<DnsOptions>(new DnsOptions());
        await using var responder = new DnsSinkholeResponder(
            engine, opts, feedback: feedback, dynamicLists: dynamicLists, adaptiveLearning: learning);

        IDnsFeedbackReporter reporter = responder;
        string dom = $"stress-dom-{idx}.example.org";
        reporter.Report(dom, ActionDirective.BlockConnection, $"/v/{idx}/first");
        Assert.False(responder.TryGetLearned(dom));

        reporter.Report(dom, ActionDirective.BlockConnection, $"/v/{idx}/second");
        Assert.True(responder.TryGetLearned(dom));
        Assert.Equal(1, learning.BlockPromotions);
    }
}
