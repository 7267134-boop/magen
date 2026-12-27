namespace Magen.Tests.Wave16;

using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Magen.FastPath;
using Magen.Shared;
using Microsoft.Extensions.Options;
using Xunit;

/// <summary>
/// SCR-20261226-16 Wave 16 Agent A:
/// - MED-61: ReadCompressedWireName RDATA bound enforcement &amp; rejection of header/forward/cyclic pointers.
/// - MED-63: IPv6 [::1] UDP &amp; IPv4/IPv6 TCP listeners + upstream TCP fallback on TC=1.
/// - MED-70: Inbound QR!=0/Opcode!=0 rejection and upstream QDCOUNT==1/QTYPE/QCLASS validation.
/// </summary>
public sealed class Wave16_AgentA_DnsWireAndTcpFallbackTests
{
    private sealed class TestOptionsMonitor<T>(T value) : IOptionsMonitor<T>
    {
        public T CurrentValue { get; } = value;
        public T Get(string? name) => CurrentValue;
        public IDisposable? OnChange(Action<T, string?> listener) => null;
    }

    private static byte[] BuildQuery(
        string domain,
        ushort txId = 0x1234,
        ushort qType = DnsSinkholeResponder.QTypeA,
        ushort qClass = 1,
        byte flags2 = 0x01,
        ushort qdCount = 1)
    {
        using var ms = new MemoryStream();
        ms.Write(new byte[12]);
        if (qdCount >= 1)
        {
            foreach (var label in domain.Split('.'))
            {
                var bytes = Encoding.ASCII.GetBytes(label);
                ms.WriteByte((byte)bytes.Length);
                ms.Write(bytes);
            }
            ms.WriteByte(0);
            var tail = new byte[4];
            BinaryPrimitives.WriteUInt16BigEndian(tail.AsSpan(0, 2), qType);
            BinaryPrimitives.WriteUInt16BigEndian(tail.AsSpan(2, 2), qClass);
            ms.Write(tail);
        }
        var pkt = ms.ToArray();
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(0, 2), txId);
        pkt[2] = flags2;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(4, 2), qdCount);
        return pkt;
    }

    private static byte[] BuildResponse(
        byte[] query,
        bool tc = false,
        ushort qdCount = 1,
        ushort anCount = 0,
        byte[]? extraAnswer = null,
        ushort overrideQType = 0,
        ushort overrideQClass = 0,
        byte flags2 = 0x81)
    {
        using var ms = new MemoryStream();
        ms.Write(query);
        if (extraAnswer is not null)
            ms.Write(extraAnswer);
        var resp = ms.ToArray();
        resp[2] = (byte)(flags2 | (tc ? 0x02 : 0x00));
        resp[3] = 0x80; // RA=1, NOERROR
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(4, 2), qdCount);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(6, 2), anCount);

        if (overrideQType != 0 || overrideQClass != 0)
        {
            int pos = 12;
            while (pos < resp.Length && resp[pos] != 0) pos += 1 + resp[pos];
            pos++;
            if (pos + 4 <= resp.Length)
            {
                if (overrideQType != 0)
                    BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(pos, 2), overrideQType);
                if (overrideQClass != 0)
                    BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(pos + 2, 2), overrideQClass);
            }
        }
        return resp;
    }

    private static byte[] BuildCnameAnswer(byte[] targetRdata)
    {
        using var ms = new MemoryStream();
        ms.Write([0xC0, 0x0C]); // NAME -> Question
        ms.Write([0x00, 0x05]); // TYPE = CNAME
        ms.Write([0x00, 0x01]); // CLASS = IN
        ms.Write([0x00, 0x00, 0x00, 0x3C]); // TTL = 60
        byte[] rdLen = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(rdLen, (ushort)targetRdata.Length);
        ms.Write(rdLen);
        ms.Write(targetRdata);
        return ms.ToArray();
    }

    private static byte[] EncodeWireName(string name)
    {
        using var ms = new MemoryStream();
        foreach (var part in name.Split('.'))
        {
            var b = Encoding.ASCII.GetBytes(part);
            ms.WriteByte((byte)b.Length);
            ms.Write(b);
        }
        ms.WriteByte(0);
        return ms.ToArray();
    }

    // ── MED-61: ReadCompressedWireName RDATA bound & header pointer checks ──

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
    public void Med61_PointerIntoDnsHeader_IsRejected(int headerOffset)
    {
        var q = BuildQuery("safe.example.com");
        var rdata = new byte[] { 0xC0, (byte)headerOffset };
        var resp = BuildResponse(q, anCount: 1, extraAnswer: BuildCnameAnswer(rdata));
        Assert.False(DnsSinkholeResponder.TryExtractAnswerCnames(resp, out _));
    }

    [Fact]
    public void Med61_CnameWithoutNullInsideRdLen_IsRejectedBeforeOverflowingIntoNextRecord()
    {
        var q = BuildQuery("safe.example.com");
        // Label claims 4 bytes ("abcd") with NO terminating 0x00 inside rdLen=5.
        var badRdata = new byte[] { 4, (byte)'a', (byte)'b', (byte)'c', (byte)'d' };
        var trailingCleanByte = new byte[] { 0x00 }; // Immediately outside RDATA!
        var ans = BuildCnameAnswer(badRdata);
        var resp = BuildResponse(q, anCount: 1, extraAnswer: ans.Concat(trailingCleanByte).ToArray());

        Assert.False(DnsSinkholeResponder.TryExtractAnswerCnames(resp, out _));
    }

    [Fact]
    public void Med61_ForwardAndSelfReferencingCompressionPointers_AreRejected()
    {
        var q = BuildQuery("safe.example.com");
        int cnameRdataStart = q.Length + 12;
        var selfPtr = new byte[] { 0xC0, (byte)cnameRdataStart };
        var fwdPtr = new byte[] { 0xC0, (byte)(cnameRdataStart + 4) };
        var respSelf = BuildResponse(q, anCount: 1, extraAnswer: BuildCnameAnswer(selfPtr));
        var respFwd = BuildResponse(q, anCount: 1, extraAnswer: BuildCnameAnswer(fwdPtr).Concat(new byte[] { 0x00 }).ToArray());

        Assert.False(DnsSinkholeResponder.TryExtractAnswerCnames(respSelf, out _));
        Assert.False(DnsSinkholeResponder.TryExtractAnswerCnames(respFwd, out _));
    }

    [Fact]
    public void Med61_DeterministicFuzz_ReadCompressedWireName_NeverReadsHeaderOrLoops()
    {
        var rng = new Random(20261216);
        for (int i = 0; i < 64; i++)
        {
            int len = rng.Next(12, 96);
            var pkt = new byte[len];
            rng.NextBytes(pkt);
            int start = rng.Next(12, Math.Max(13, len - 1));
            int rdataEnd = rng.Next(start + 1, len + 1);
            // Must terminate quickly and never throw.
            var name = DnsSinkholeResponder.ReadCompressedWireName(pkt, start, rdataEnd);
            if (name is not null)
                Assert.True(name.Length <= 255);
        }
    }

    [Fact]
    public void Med61_ValidBackwardCompressionPointerInCname_Succeeds()
    {
        var q = BuildQuery("alias.example.com");
        // Pointer 0x0C points directly to "alias.example.com" right after 12B header.
        var rdata = new byte[] { 3, (byte)'c', (byte)'d', (byte)'n', 0xC0, 0x0C };
        var resp = BuildResponse(q, anCount: 1, extraAnswer: BuildCnameAnswer(rdata));

        Assert.True(DnsSinkholeResponder.TryExtractAnswerCnames(resp, out var cnames));
        Assert.Single(cnames);
        Assert.Equal("cdn.alias.example.com", cnames[0]);
    }

    // ── MED-70: Inbound QR/Opcode & Upstream QDCOUNT/QTYPE/QCLASS Validation ──

    [Theory]
    [InlineData(0x80)] // QR=1 (response)
    [InlineData(0x81)] // QR=1, RD=1
    [InlineData(0x08)] // Opcode=1 (IQUERY)
    [InlineData(0x10)] // Opcode=2 (STATUS)
    [InlineData(0x20)] // Opcode=4 (NOTIFY)
    [InlineData(0x28)] // Opcode=5 (UPDATE)
    public async Task Med70_InboundNonQueryOrNonStandardOpcode_IsRejected(byte flags2)
    {
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
        await using var responder = new DnsSinkholeResponder(engine, new TestOptionsMonitor<DnsOptions>(new DnsOptions()));

        var badQuery = BuildQuery("example.com", flags2: flags2);
        Assert.Null(DnsSinkholeResponder.ParseQueryDomain(badQuery));
        Assert.Null(await responder.HandleQueryAsync(badQuery, TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData(0, 1, 1, 0x81, false)] // QDCOUNT=0 (even when ANCOUNT=0!)
    [InlineData(2, 1, 1, 0x81, false)] // QDCOUNT=2
    [InlineData(1, 28, 1, 0x81, false)] // QTYPE mismatch (AAAA vs A)
    [InlineData(1, 1, 3, 0x81, false)] // QCLASS mismatch (CH vs IN)
    [InlineData(1, 1, 1, 0x01, false)] // QR=0 (not a response)
    [InlineData(1, 1, 1, 0x89, false)] // Opcode=1
    [InlineData(1, 1, 1, 0x81, true)]  // Valid match
    public void Med70_IsValidUpstreamResponse_StrictlyEnforcesHeaderAndQuestion(
        ushort respQdCount, ushort respQType, ushort respQClass, byte flags2, bool expected)
    {
        var query = BuildQuery("valid.example.com", txId: 0x4242, qType: 1, qClass: 1);
        var resp = BuildResponse(
            query,
            qdCount: respQdCount,
            anCount: 0,
            overrideQType: respQType,
            overrideQClass: respQClass,
            flags2: flags2);

        bool actual = DnsSinkholeResponder.IsValidUpstreamResponse(query, "valid.example.com", 1, 1, resp);
        Assert.Equal(expected, actual);
    }

    [Fact]
    public async Task Med70_HandleQueryAsync_DropsZeroQdCountPoisonAndAcceptsValidResponse()
    {
        using var upstream = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var ep = (IPEndPoint)upstream.Client.LocalEndPoint!;
        using var cts = new CancellationTokenSource();
        var serverTask = Task.Run(async () =>
        {
            var req = await upstream.ReceiveAsync(cts.Token);
            // Send poisoned QDCOUNT=0 response first, then valid NOERROR response.
            var poisoned = BuildResponse(req.Buffer, qdCount: 0, anCount: 0);
            await upstream.SendAsync(poisoned, req.RemoteEndPoint, cts.Token);
            var validAns = new byte[] { 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34 };
            var valid = BuildResponse(req.Buffer, qdCount: 1, anCount: 1, extraAnswer: validAns);
            await upstream.SendAsync(valid, req.RemoteEndPoint, cts.Token);
        }, TestContext.Current.CancellationToken);

        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
        var opts = new TestOptionsMonitor<DnsOptions>(new DnsOptions { UpstreamDnsIp = "127.0.0.1", UpstreamDnsPort = ep.Port });
        await using var responder = new DnsSinkholeResponder(engine, opts);

        var r = await responder.HandleQueryAsync(BuildQuery("qd-check.example.com", txId: 0x5151), TestContext.Current.CancellationToken);
        await serverTask.WaitAsync(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken);
        Assert.NotNull(r);
        Assert.Equal(1, (r[4] << 8) | r[5]);
        Assert.Equal(34, r[^1]);
    }

    // ── MED-63: IPv6 [::1] UDP, TCP Listeners & Upstream TC=1 TCP Fallback ──

    [Fact]
    public async Task Med63_StartAsync_BindsUdpAndTcpLoopbackListeners_AndHandlesTcpBlockedQuery()
    {
        using var rules = new RadixRuleSet();
        rules.Block("tcp-blocked.example.com");
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
        await using var responder = new DnsSinkholeResponder(
            engine,
            new TestOptionsMonitor<DnsOptions>(new DnsOptions()),
            listenPort: 0);

        await responder.StartAsync(TestContext.Current.CancellationToken);
        Assert.True(responder.BoundUdpPortV4 > 0);
        Assert.True(responder.BoundTcpPortV4 > 0);

        if (Socket.OSSupportsIPv6)
        {
            Assert.True(responder.BoundUdpPortV6 > 0);
            Assert.True(responder.BoundTcpPortV6 > 0);
        }

        // Send TCP RFC 1035 query to IPv4 TCP listener.
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, responder.BoundTcpPortV4, TestContext.Current.CancellationToken);
        var stream = tcp.GetStream();
        var q = BuildQuery("tcp-blocked.example.com", txId: 0x7777);
        var lenBuf = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(lenBuf, (ushort)q.Length);
        await stream.WriteAsync(lenBuf, TestContext.Current.CancellationToken);
        await stream.WriteAsync(q, TestContext.Current.CancellationToken);

        int r = await stream.ReadAsync(lenBuf.AsMemory(0, 2), TestContext.Current.CancellationToken);
        Assert.Equal(2, r);
        int respLen = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
        var respBuf = new byte[respLen];
        int total = 0;
        while (total < respLen)
            total += await stream.ReadAsync(respBuf.AsMemory(total), TestContext.Current.CancellationToken);

        Assert.Equal(0x77, respBuf[0]);
        Assert.Equal(0x77, respBuf[1]);
        // Sinkhole returns 0.0.0.0 A record.
        Assert.Equal(0, respBuf[^1]);
        Assert.Equal(1, (respBuf[6] << 8) | respBuf[7]);
    }

    [Fact]
    public async Task Med63_TruncatedUdpResponse_RetriesUpstreamOverTcp_AndEnforcesCnameCloaking()
    {
        using var tcpServer = new TcpListener(IPAddress.Loopback, 0);
        tcpServer.Start();
        int port = ((IPEndPoint)tcpServer.LocalEndpoint).Port;
        using var udpServer = new UdpClient(new IPEndPoint(IPAddress.Loopback, port));
        using var cts = new CancellationTokenSource();

        var udpTask = Task.Run(async () =>
        {
            var req = await udpServer.ReceiveAsync(cts.Token);
            var truncated = BuildResponse(req.Buffer, tc: true, qdCount: 1, anCount: 0);
            await udpServer.SendAsync(truncated, req.RemoteEndPoint, cts.Token);
        }, TestContext.Current.CancellationToken);

        var tcpTask = Task.Run(async () =>
        {
            using var client = await tcpServer.AcceptTcpClientAsync(cts.Token);
            var stream = client.GetStream();
            var lenBuf = new byte[2];
            await stream.ReadExactlyAsync(lenBuf, cts.Token);
            int qLen = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
            var qBuf = new byte[qLen];
            await stream.ReadExactlyAsync(qBuf, cts.Token);

            // Hidden blocked CNAME revealed only over TCP!
            var cnameAns = BuildCnameAnswer(EncodeWireName("evil-hidden.example.com"));
            var fullResp = BuildResponse(qBuf, tc: false, qdCount: 1, anCount: 1, extraAnswer: cnameAns);
            BinaryPrimitives.WriteUInt16BigEndian(lenBuf, (ushort)fullResp.Length);
            await stream.WriteAsync(lenBuf, cts.Token);
            await stream.WriteAsync(fullResp, cts.Token);
        }, TestContext.Current.CancellationToken);

        try
        {
            using var rules = new RadixRuleSet();
            rules.Block("evil-hidden.example.com");
            using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
            var opts = new TestOptionsMonitor<DnsOptions>(new DnsOptions { UpstreamDnsIp = "127.0.0.1", UpstreamDnsPort = port });
            await using var responder = new DnsSinkholeResponder(engine, opts);

            var resp = await responder.HandleQueryAsync(BuildQuery("cloaked-tc.example.com", txId: 0x8888), TestContext.Current.CancellationToken);
            await Task.WhenAll(udpTask, tcpTask).WaitAsync(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken);

            Assert.NotNull(resp);
            Assert.Equal(1, responder.TcpFallbackQueries);
            Assert.Equal(1, responder.CnameCloakingBlocks);
            // Sinkhole A answer = 0.0.0.0
            Assert.Equal(0, resp[^1]);
            Assert.Equal(0, resp[^2]);
            Assert.Equal(0, resp[^3]);
            Assert.Equal(0, resp[^4]);
        }
        finally
        {
            cts.Cancel();
            tcpServer.Stop();
        }
    }

    [Fact]
    public async Task Med63_TruncatedUdpWithFailedTcpFallback_FailsClosedWithSinkhole()
    {
        using var udpServer = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int port = ((IPEndPoint)udpServer.Client.LocalEndPoint!).Port;
        using var cts = new CancellationTokenSource();

        var udpTask = Task.Run(async () =>
        {
            var req = await udpServer.ReceiveAsync(cts.Token);
            var truncated = BuildResponse(req.Buffer, tc: true, qdCount: 1, anCount: 0);
            await udpServer.SendAsync(truncated, req.RemoteEndPoint, cts.Token);
        }, TestContext.Current.CancellationToken);

        try
        {
            using var rules = new RadixRuleSet();
            using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
            var opts = new TestOptionsMonitor<DnsOptions>(new DnsOptions { UpstreamDnsIp = "127.0.0.1", UpstreamDnsPort = port });
            await using var responder = new DnsSinkholeResponder(engine, opts);

            var resp = await responder.HandleQueryAsync(BuildQuery("tc-fail.example.com", txId: 0x9999), TestContext.Current.CancellationToken);
            await udpTask.WaitAsync(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken);

            Assert.NotNull(resp);
            Assert.Equal(0, resp[^1]);
            Assert.Equal(0, resp[^4]);
        }
        finally
        {
            cts.Cancel();
        }
    }
}
