namespace Magen.Tests.Wave03;

using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Magen.Interception;
using Magen.Interception.Native;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

/// <summary>
/// Wave 03 — Agent C (SCR-20261221-03):
/// Comprehensive tests for WinDivertBoundary, SocketContextCapture, and ProcessCorrelationTable covering:
/// - CRIT-19: Synchronous self-outbound socket registration (IPv4 + IPv6 + wildcard fallback + 64-thread race stress)
/// - HIGH-26: WinDivertBoundary.NetworkFilter includes TCP 8080 &amp; 8443 without breaking W3-CRIT-01 loopback clause
/// - HIGH-28: Real VerifySelfLoopbackProbeAsync (live TCP + UDP loopback listeners + fail-closed when either is down)
/// - HIGH-29: Exponential transient-error backoff (5..250ms) &amp; circuit-breaker at 64 consecutive errors (1000-error stress)
/// - HIGH-30: Full IPv6 SocketContextCapture CONNECT/BIND/CLOSE + Zero-Alloc WinDivertBoundary IPv6 packet classification
/// </summary>
public sealed class Wave03_AgentC_WinDivertIpv6AndLoopbackTests
{
    private const uint ClientIpv4 = 0xC0A80132u; // 192.168.1.50
    private static readonly IPAddress ClientIpv6 = IPAddress.Parse("2001:db8::10");
    private static readonly IPAddress RemoteIpv6 = IPAddress.Parse("2606:2800:220:1:248:1893:25c8:1946");

    // ── HIGH-26: NetworkFilter Includes TCP 8080 & 8443 ──

    [Theory]
    [InlineData("tcp.DstPort == 80")]
    [InlineData("tcp.DstPort == 443")]
    [InlineData("tcp.DstPort == 8080")]
    [InlineData("tcp.DstPort == 8443")]
    [InlineData("tcp.DstPort == 853")]
    [InlineData("tcp.DstPort == 53")]
    [InlineData("udp.DstPort == 53")]
    [InlineData("udp.DstPort == 853")]
    [InlineData("outbound and loopback")]
    public void High26_NetworkFilter_CapturesAllRequiredWebAltAndDnsPorts(string expectedClause)
    {
        Assert.Contains(expectedClause, WinDivertBoundary.NetworkFilter, StringComparison.Ordinal);
        Assert.DoesNotContain("inbound and loopback", WinDivertBoundary.NetworkFilter, StringComparison.OrdinalIgnoreCase);
    }

    // ── CRIT-19: Synchronous Self-Outbound Socket Bypass (IPv4 + IPv6 + 64-Thread Stress) ──

    [Theory]
    [InlineData(ClientIpv4, (ushort)50001, FlowInfo.ProtoTcp)]
    [InlineData(ClientIpv4, (ushort)50002, FlowInfo.ProtoUdp)]
    [InlineData(0u, (ushort)50003, FlowInfo.ProtoTcp)]
    [InlineData(0u, (ushort)50004, FlowInfo.ProtoUdp)]
    public void Crit19_SelfOutboundSocketV4_BypassesEvenWhenSocketContextCaptureHasNotFired(
        uint regIp, ushort port, byte proto)
    {
        using var corr = new ProcessCorrelationTable(sweepInterval: Timeout.InfiniteTimeSpan);
        var trust = new TrustClassifier(new NullProcessReputationProvider());
        using var rnat = new ReverseNatTable(sweepInterval: Timeout.InfiniteTimeSpan);
        using var boundary = new WinDivertBoundary(corr, trust, rnat, NullLogger<WinDivertBoundary>.Instance);

        // Before registration: unknown PID -> must NOT bypass
        Assert.False(boundary.ShouldBypassSelfOutbound(ClientIpv4, port, proto, known: false, pid: 0));

        // Synchronous pre-Connect registration -> MUST bypass immediately even with known=false, pid=0!
        corr.RegisterSelfOutboundSocket(regIp, port, proto);
        Assert.True(boundary.ShouldBypassSelfOutbound(ClientIpv4, port, proto, known: false, pid: 0));

        // Unregister -> must no longer bypass
        Assert.True(corr.UnregisterSelfOutboundSocket(regIp, port, proto));
        Assert.False(boundary.ShouldBypassSelfOutbound(ClientIpv4, port, proto, known: false, pid: 0));
    }

    [Fact]
    public async Task Crit19_SelfOutboundSocket_64ThreadsConcurrentRegisterCheckUnregister_ZeroRaces()
    {
        var ct = TestContext.Current.CancellationToken;
        using var corr = new ProcessCorrelationTable(sweepInterval: Timeout.InfiniteTimeSpan);
        var trust = new TrustClassifier(new NullProcessReputationProvider());
        using var rnat = new ReverseNatTable(sweepInterval: Timeout.InfiniteTimeSpan);
        using var boundary = new WinDivertBoundary(corr, trust, rnat, NullLogger<WinDivertBoundary>.Instance);

        var tasks = Enumerable.Range(0, 64).Select(threadIdx => Task.Run(() =>
        {
            ushort basePort = (ushort)(20000 + threadIdx * 20);
            for (int iter = 0; iter < 20; iter++)
            {
                ushort p = (ushort)(basePort + iter);
                corr.RegisterSelfOutboundSocket(ClientIpv4, p, FlowInfo.ProtoTcp);
                Assert.True(boundary.ShouldBypassSelfOutbound(ClientIpv4, p, FlowInfo.ProtoTcp, known: false, pid: 0));
                Assert.True(corr.UnregisterSelfOutboundSocket(ClientIpv4, p, FlowInfo.ProtoTcp));
                Assert.False(boundary.ShouldBypassSelfOutbound(ClientIpv4, p, FlowInfo.ProtoTcp, known: false, pid: 0));
            }
        }, ct)).ToArray();

        await Task.WhenAll(tasks);
        Assert.Equal(0, corr.SelfOutboundCount);
    }

    [Fact]
    public void Crit19_SelfOutboundSocketV6_IPAddressOverloadAndWildcardFallback()
    {
        using var corr = new ProcessCorrelationTable(sweepInterval: Timeout.InfiniteTimeSpan);
        var v6 = ProcessCorrelationTable.ToCanonicalAddress128(ClientIpv6);

        corr.RegisterSelfOutboundSocket(ClientIpv6, 51234, FlowInfo.ProtoTcp);
        Assert.True(corr.IsSelfOutboundSocketV6(v6, 51234, FlowInfo.ProtoTcp));
        Assert.True(corr.UnregisterSelfOutboundSocket(ClientIpv6, 51234, FlowInfo.ProtoTcp));
        Assert.False(corr.IsSelfOutboundSocketV6(v6, 51234, FlowInfo.ProtoTcp));

        // Wildcard :: fallback
        corr.RegisterSelfOutboundSocketV6(UInt128.Zero, 51235, FlowInfo.ProtoUdp);
        Assert.True(corr.IsSelfOutboundSocketV6(v6, 51235, FlowInfo.ProtoUdp));
        Assert.True(corr.UnregisterSelfOutboundSocketV6(UInt128.Zero, 51235, FlowInfo.ProtoUdp));
        Assert.False(corr.IsSelfOutboundSocketV6(v6, 51235, FlowInfo.ProtoUdp));
    }

    // ── HIGH-28: Real VerifySelfLoopbackProbeAsync (TCP + UDP Loopback Readiness) ──

    [Fact]
    public async Task High28_VerifySelfLoopbackProbeAsync_ReturnsFalseWhenNotStarted()
    {
        var ct = TestContext.Current.CancellationToken;
        using var corr = new ProcessCorrelationTable(sweepInterval: Timeout.InfiniteTimeSpan);
        var trust = new TrustClassifier(new NullProcessReputationProvider());
        using var rnat = new ReverseNatTable(sweepInterval: Timeout.InfiniteTimeSpan);
        using var boundary = new WinDivertBoundary(
            corr, trust, rnat,
            new SocketContextCapture(corr, trust, NullLogger<SocketContextCapture>.Instance),
            NullLogger<WinDivertBoundary>.Instance,
            tcpProbeOverride: (_, _) => Task.FromResult(true),
            udpProbeOverride: (_, _) => Task.FromResult(true));

        Assert.False(await boundary.VerifySelfLoopbackProbeAsync(ct));
    }

    [Theory]
    [InlineData(true, true, true)]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    [InlineData(false, false, false)]
    public async Task High28_VerifySelfLoopbackProbeAsync_RequiresBothTcpAndUdpProbes(
        bool tcpOk, bool udpOk, bool expected)
    {
        var ct = TestContext.Current.CancellationToken;
        using var corr = new ProcessCorrelationTable(sweepInterval: Timeout.InfiniteTimeSpan);
        var trust = new TrustClassifier(new NullProcessReputationProvider());
        using var rnat = new ReverseNatTable(sweepInterval: Timeout.InfiniteTimeSpan);
        using var proxyCfg = new SystemProxyConfigurer(applyOverride: () => true, restoreOverride: () => { });
        using var boundary = new WinDivertBoundary(
            corr, trust, rnat,
            new SocketContextCapture(corr, trust, NullLogger<SocketContextCapture>.Instance),
            NullLogger<WinDivertBoundary>.Instance,
            new InterceptionOptions { Mode = InterceptionMode.WfpAndSystemProxy },
            systemProxyConfigurer: proxyCfg,
            tcpProbeOverride: (_, _) => Task.FromResult(tcpOk),
            udpProbeOverride: (_, _) => Task.FromResult(udpOk));

        await boundary.StartAsync(ct);
        Assert.Equal(expected, await boundary.VerifySelfLoopbackProbeAsync(ct));
    }

    [Fact]
    public async Task High28_VerifySelfLoopbackProbeAsync_RealLiveTcpAndUdpLoopbackListeners_Succeeds()
    {
        var ct = TestContext.Current.CancellationToken;
        using var tcpListener = new TcpListener(IPAddress.Loopback, 0);
        tcpListener.Start();
        int tcpPort = ((IPEndPoint)tcpListener.LocalEndpoint).Port;

        using var udpServer = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int udpPort = ((IPEndPoint)udpServer.Client.LocalEndPoint!).Port;

        var tcpAcceptTask = Task.Run(async () =>
        {
            using var accepted = await tcpListener.AcceptTcpClientAsync(ct);
        }, ct);

        var udpEchoTask = Task.Run(async () =>
        {
            var req = await udpServer.ReceiveAsync(ct);
            // Echo valid 12-byte DNS response header back
            await udpServer.SendAsync(req.Buffer, req.RemoteEndPoint, ct);
        }, ct);

        using var corr = new ProcessCorrelationTable(sweepInterval: Timeout.InfiniteTimeSpan);
        var trust = new TrustClassifier(new NullProcessReputationProvider());
        using var rnat = new ReverseNatTable(sweepInterval: Timeout.InfiniteTimeSpan);
        using var proxyCfg = new SystemProxyConfigurer(applyOverride: () => true, restoreOverride: () => { });
        using var boundary = new WinDivertBoundary(
            corr, trust, rnat,
            new SocketContextCapture(corr, trust, NullLogger<SocketContextCapture>.Instance),
            NullLogger<WinDivertBoundary>.Instance,
            new InterceptionOptions { Mode = InterceptionMode.WfpAndSystemProxy },
            systemProxyConfigurer: proxyCfg,
            mitmProxyPort: tcpPort,
            dnsSinkholePort: udpPort);

        await boundary.StartAsync(ct);
        bool ok = await boundary.VerifySelfLoopbackProbeAsync(ct);
        Assert.True(ok);
        await Task.WhenAll(tcpAcceptTask, udpEchoTask);
    }

    [Fact]
    public async Task High28_VerifySelfLoopbackProbeAsync_ClosedTcpPort_FailsClosed()
    {
        var ct = TestContext.Current.CancellationToken;
        // Reserve an ephemeral port and immediately close it so TCP connect fails deterministically.
        int closedPort;
        using (var tmp = new TcpListener(IPAddress.Loopback, 0))
        {
            tmp.Start();
            closedPort = ((IPEndPoint)tmp.LocalEndpoint).Port;
        }

        using var corr = new ProcessCorrelationTable(sweepInterval: Timeout.InfiniteTimeSpan);
        var trust = new TrustClassifier(new NullProcessReputationProvider());
        using var rnat = new ReverseNatTable(sweepInterval: Timeout.InfiniteTimeSpan);
        using var proxyCfg = new SystemProxyConfigurer(applyOverride: () => true, restoreOverride: () => { });
        using var boundary = new WinDivertBoundary(
            corr, trust, rnat,
            new SocketContextCapture(corr, trust, NullLogger<SocketContextCapture>.Instance),
            NullLogger<WinDivertBoundary>.Instance,
            new InterceptionOptions { Mode = InterceptionMode.WfpAndSystemProxy },
            systemProxyConfigurer: proxyCfg,
            mitmProxyPort: closedPort,
            udpProbeOverride: (_, _) => Task.FromResult(true));

        await boundary.StartAsync(ct);
        Assert.False(await boundary.VerifySelfLoopbackProbeAsync(ct));
    }

    // ── HIGH-29: Exponential Backoff & Circuit-Breaker on 1,000 Consecutive Errors ──

    [Theory]
    [InlineData(0, 0, false)]
    [InlineData(1, 5, false)]
    [InlineData(2, 10, false)]
    [InlineData(3, 20, false)]
    [InlineData(4, 40, false)]
    [InlineData(5, 80, false)]
    [InlineData(6, 160, false)]
    [InlineData(7, 250, false)]
    [InlineData(10, 250, false)]
    [InlineData(63, 250, false)]
    [InlineData(64, 250, true)]
    [InlineData(100, 250, true)]
    [InlineData(1000, 250, true)]
    public void High29_BackoffAndCircuitBreaker_BoundedExponentialAndTripsAt64(
        int consecutiveErrors, int expectedBackoffMs, bool expectedTrip)
    {
        Assert.Equal(expectedBackoffMs, WinDivertBoundary.ComputeTransientErrorBackoffMs(consecutiveErrors));
        Assert.Equal(expectedTrip, WinDivertBoundary.ShouldTripCircuitBreaker(consecutiveErrors));
        Assert.Equal(expectedBackoffMs, SocketContextCapture.ComputeTransientErrorBackoffMs(consecutiveErrors));
        Assert.Equal(expectedTrip, SocketContextCapture.ShouldTripCircuitBreaker(consecutiveErrors));
    }

    [Fact]
    public void High29_1000ConsecutiveErrors_NeverOverflowsAndTripsDeterministically()
    {
        int trippedAt = -1;
        for (int i = 1; i <= 1000; i++)
        {
            int delay = WinDivertBoundary.ComputeTransientErrorBackoffMs(i);
            Assert.InRange(delay, 5, 250);
            if (trippedAt < 0 && WinDivertBoundary.ShouldTripCircuitBreaker(i))
                trippedAt = i;
        }
        Assert.Equal(WinDivertBoundary.MaxConsecutiveTransientErrors, trippedAt);
    }

    // ── HIGH-30: Zero-Alloc IPv6 Packet Classification & SocketContextCapture IPv6 Support ──

    private static byte[] BuildIpv6Packet(IPAddress src, IPAddress dst, byte nextHeader, ushort srcPort, ushort dstPort)
    {
        byte[] pkt = new byte[40 + 20];
        pkt[0] = 0x60; // Version = 6
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(4, 2), 20); // Payload length
        pkt[6] = nextHeader;
        pkt[7] = 64; // Hop limit
        Assert.True(src.TryWriteBytes(pkt.AsSpan(8, 16), out _));
        Assert.True(dst.TryWriteBytes(pkt.AsSpan(24, 16), out _));
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(40, 2), srcPort);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(42, 2), dstPort);
        return pkt;
    }

    [Theory]
    [InlineData(FlowInfo.ProtoTcp, (ushort)80, (byte)WinDivertBoundary.Ipv6PacketDisposition.RouteToMitm)]
    [InlineData(FlowInfo.ProtoTcp, (ushort)443, (byte)WinDivertBoundary.Ipv6PacketDisposition.RouteToMitm)]
    [InlineData(FlowInfo.ProtoTcp, (ushort)8080, (byte)WinDivertBoundary.Ipv6PacketDisposition.RouteToMitm)]
    [InlineData(FlowInfo.ProtoTcp, (ushort)8443, (byte)WinDivertBoundary.Ipv6PacketDisposition.RouteToMitm)]
    [InlineData(FlowInfo.ProtoUdp, (ushort)53, (byte)WinDivertBoundary.Ipv6PacketDisposition.RouteToDnsSinkhole)]
    [InlineData(FlowInfo.ProtoUdp, (ushort)443, (byte)WinDivertBoundary.Ipv6PacketDisposition.DropEncryptedDnsOrQuic)]
    [InlineData(FlowInfo.ProtoTcp, (ushort)853, (byte)WinDivertBoundary.Ipv6PacketDisposition.DropEncryptedDnsOrQuic)]
    [InlineData(FlowInfo.ProtoUdp, (ushort)853, (byte)WinDivertBoundary.Ipv6PacketDisposition.DropEncryptedDnsOrQuic)]
    [InlineData(FlowInfo.ProtoTcp, (ushort)22, (byte)WinDivertBoundary.Ipv6PacketDisposition.DropFailClosed)]
    [InlineData(FlowInfo.ProtoTcp, (ushort)1080, (byte)WinDivertBoundary.Ipv6PacketDisposition.DropFailClosed)]
    [InlineData(FlowInfo.ProtoTcp, (ushort)3128, (byte)WinDivertBoundary.Ipv6PacketDisposition.DropFailClosed)]
    [InlineData(FlowInfo.ProtoTcp, (ushort)9050, (byte)WinDivertBoundary.Ipv6PacketDisposition.DropFailClosed)]
    [InlineData(FlowInfo.ProtoUdp, (ushort)51820, (byte)WinDivertBoundary.Ipv6PacketDisposition.DropFailClosed)]
    [InlineData((byte)58, (ushort)0, (byte)WinDivertBoundary.Ipv6PacketDisposition.DropFailClosed)] // ICMPv6
    public void High30_ClassifyIpv6PacketZeroAlloc_RoutesWebDnsAndDropsQuicDot(
        byte proto, ushort dstPort, byte expectedDisp)
    {
        using var corr = new ProcessCorrelationTable(sweepInterval: Timeout.InfiniteTimeSpan);
        var trust = new TrustClassifier(new NullProcessReputationProvider());
        using var rnat = new ReverseNatTable(sweepInterval: Timeout.InfiniteTimeSpan);
        using var boundary = new WinDivertBoundary(corr, trust, rnat, NullLogger<WinDivertBoundary>.Instance);

        var pkt = BuildIpv6Packet(ClientIpv6, RemoteIpv6, proto, 54321, dstPort);
        var addr = default(WindivertAddress);
        var disp = boundary.ClassifyIpv6PacketZeroAlloc(pkt, ref addr, DateTimeOffset.UtcNow.UtcTicks);
        Assert.Equal((WinDivertBoundary.Ipv6PacketDisposition)expectedDisp, disp);
    }

    [Theory]
    [InlineData(InterceptionMode.WfpAndSystemProxy, false, InterceptionMode.WfpAndSystemProxy)]
    [InlineData(InterceptionMode.WfpAndSystemProxy, true, InterceptionMode.WfpAndSystemProxy)]
    [InlineData(InterceptionMode.Auto, false, InterceptionMode.WfpAndSystemProxy)]
    [InlineData(InterceptionMode.Auto, true, InterceptionMode.WinDivert)]
    [InlineData(InterceptionMode.WinDivert, false, InterceptionMode.WinDivert)]
    [InlineData(InterceptionMode.WinDivert, true, InterceptionMode.WinDivert)]
    public void ResolveEffectiveMode_MatrixMatchesExpectedMode(
        InterceptionMode requested, bool driverPresent, InterceptionMode expected)
    {
        Assert.Equal(expected, WinDivertBoundary.ResolveEffectiveMode(requested, _ => driverPresent));
    }

    [Theory]
    [InlineData(TrafficTrust.TrustedSystem, TrustAction.BypassDeepInspection, true)]
    [InlineData(TrafficTrust.UntrustedWeb, TrustAction.InspectFull, false)]
    [InlineData(TrafficTrust.Unknown, TrustAction.InspectFull, false)]
    [InlineData(TrafficTrust.PolicyBlocked, TrustAction.Block, false)]
    public void High30_Ipv6DecisionCaching_TrustedSystemBypassesAndBlockedDrops(
        TrafficTrust trustLevel, TrustAction action, bool expectBypass)
    {
        using var corr = new ProcessCorrelationTable(sweepInterval: Timeout.InfiniteTimeSpan);
        var trust = new TrustClassifier(new NullProcessReputationProvider());
        using var rnat = new ReverseNatTable(sweepInterval: Timeout.InfiniteTimeSpan);
        using var boundary = new WinDivertBoundary(corr, trust, rnat, NullLogger<WinDivertBoundary>.Instance);

        long now = DateTimeOffset.UtcNow.UtcTicks;
        var v6 = ProcessCorrelationTable.ToCanonicalAddress128(ClientIpv6);
        corr.RegisterFullV6(777, v6, 56000, FlowInfo.ProtoTcp, isHeadless: false, isTrustedSystem: false, now);
        var dec = new TrustDecision(trustLevel, action, "test-rule", "test.exe");
        corr.UpdateDecisionV6(v6, 56000, FlowInfo.ProtoTcp, 777, in dec);

        var pkt = BuildIpv6Packet(ClientIpv6, RemoteIpv6, FlowInfo.ProtoTcp, 56000, 443);
        var addr = default(WindivertAddress);
        var disp = boundary.ClassifyIpv6PacketZeroAlloc(pkt, ref addr, now);

        if (expectBypass)
            Assert.Equal(WinDivertBoundary.Ipv6PacketDisposition.PassThroughTrustedSystem, disp);
        else if (trustLevel == TrafficTrust.PolicyBlocked)
            Assert.Equal(WinDivertBoundary.Ipv6PacketDisposition.DropFailClosed, disp);
        else
            Assert.Equal(WinDivertBoundary.Ipv6PacketDisposition.RouteToMitm, disp);
    }

    [Fact]
    public void High30_Ipv6UdpWildcardFallbackAndTtlExpiry_WorkCorrectly()
    {
        using var corr = new ProcessCorrelationTable(ttl: TimeSpan.FromSeconds(10), sweepInterval: Timeout.InfiniteTimeSpan);
        long t0 = DateTimeOffset.UtcNow.UtcTicks;

        // Register wildcard :: UDP socket
        corr.RegisterFullV6(888, UInt128.Zero, 53000, FlowInfo.ProtoUdp, isHeadless: false, isTrustedSystem: false, t0);
        var clientV6 = ProcessCorrelationTable.ToCanonicalAddress128(ClientIpv6);

        // Lookup with concrete NIC IPv6 must fall back to :: wildcard for UDP
        Assert.True(corr.TryGetV6WithDecision(clientV6, 53000, FlowInfo.ProtoUdp, t0 + TimeSpan.FromSeconds(5).Ticks,
            out uint pid, out _, out _, out _));
        Assert.Equal(888u, pid);

        // After TTL expiry, lookup must miss and evict
        Assert.False(corr.TryGetV6WithDecision(clientV6, 53000, FlowInfo.ProtoUdp, t0 + TimeSpan.FromSeconds(20).Ticks,
            out _, out _, out _, out _));
    }

    [Fact]
    public void High30_ClassifyIpv6PacketZeroAlloc_LoopbackAndSelfOutboundPassThrough()
    {
        using var corr = new ProcessCorrelationTable(sweepInterval: Timeout.InfiniteTimeSpan);
        var trust = new TrustClassifier(new NullProcessReputationProvider());
        using var rnat = new ReverseNatTable(sweepInterval: Timeout.InfiniteTimeSpan);
        using var boundary = new WinDivertBoundary(corr, trust, rnat, NullLogger<WinDivertBoundary>.Instance);

        var addr = default(WindivertAddress);
        long now = DateTimeOffset.UtcNow.UtcTicks;

        // Loopback ::1 -> PassThroughLoopback
        var loopbackPkt = BuildIpv6Packet(IPAddress.IPv6Loopback, RemoteIpv6, FlowInfo.ProtoTcp, 54000, 443);
        Assert.Equal(WinDivertBoundary.Ipv6PacketDisposition.PassThroughLoopback,
            boundary.ClassifyIpv6PacketZeroAlloc(loopbackPkt, ref addr, now));

        // Self-outbound registered IPv6 socket -> PassThroughSelfOutbound even on TCP/853!
        corr.RegisterSelfOutboundSocket(ClientIpv6, 54001, FlowInfo.ProtoTcp);
        var selfPkt = BuildIpv6Packet(ClientIpv6, RemoteIpv6, FlowInfo.ProtoTcp, 54001, 853);
        Assert.Equal(WinDivertBoundary.Ipv6PacketDisposition.PassThroughSelfOutbound,
            boundary.ClassifyIpv6PacketZeroAlloc(selfPkt, ref addr, now));

        // Truncated/malformed IPv6 packet -> DropMalformed
        Assert.Equal(WinDivertBoundary.Ipv6PacketDisposition.DropMalformed,
            boundary.ClassifyIpv6PacketZeroAlloc(new byte[20], ref addr, now));
    }

    [Fact]
    public void High30_SocketContextCapture_HandlesIpv6ConnectBindAndCloseEvents()
    {
        using var corr = new ProcessCorrelationTable(sweepInterval: Timeout.InfiniteTimeSpan);
        var trust = new TrustClassifier(new NullProcessReputationProvider());
        using var capture = new SocketContextCapture(corr, trust, NullLogger<SocketContextCapture>.Instance);

        Span<byte> v6Bytes = stackalloc byte[16];
        Assert.True(ClientIpv6.TryWriteBytes(v6Bytes, out _));
        // WinDivert 2.2 WINDIVERT_DATA_SOCKET stores IPv6 in LSW-first host-order UINT32[4]: w0=bytes[12..15] .. w3=bytes[0..3]
        uint w0 = BinaryPrimitives.ReadUInt32BigEndian(v6Bytes.Slice(12, 4));
        uint w1 = BinaryPrimitives.ReadUInt32BigEndian(v6Bytes.Slice(8, 4));
        uint w2 = BinaryPrimitives.ReadUInt32BigEndian(v6Bytes.Slice(4, 4));
        uint w3 = BinaryPrimitives.ReadUInt32BigEndian(v6Bytes.Slice(0, 4));

        var connectAddr = new WindivertAddress
        {
            FlagsBitfield = WinDivertNative.LayerSocket | ((uint)WinDivertNative.EventSocketConnect << 8) | (1u << 20), // IPv6 bit
            ProcessId = 4321,
            LocalAddr0 = w0,
            LocalAddr1 = w1,
            LocalAddr2 = w2,
            LocalAddr3 = w3,
            LocalPort = 55111,
            Protocol = FlowInfo.ProtoTcp,
        };

        capture.HandleEvent(ref connectAddr);

        var now = DateTimeOffset.UtcNow.UtcTicks;
        Assert.True(corr.TryGetV6(ClientIpv6, 55111, FlowInfo.ProtoTcp, now, out uint pid, out _));
        Assert.Equal(4321u, pid);

        // Wildcard :: TCP BIND must be skipped (anti-pollution)
        var wildcardBind = new WindivertAddress
        {
            FlagsBitfield = WinDivertNative.LayerSocket | ((uint)WinDivertNative.EventSocketBind << 8) | (1u << 20),
            ProcessId = 9999,
            LocalPort = 55222,
            Protocol = FlowInfo.ProtoTcp,
        };
        capture.HandleEvent(ref wildcardBind);
        Assert.False(corr.TryGetV6(IPAddress.IPv6Any, 55222, FlowInfo.ProtoTcp, now, out _, out _));

        // CLOSE event must remove the IPv6 correlation entry
        var closeAddr = connectAddr;
        closeAddr.FlagsBitfield = WinDivertNative.LayerSocket | ((uint)WinDivertNative.EventSocketClose << 8) | (1u << 20);
        capture.HandleEvent(ref closeAddr);
        Assert.False(corr.TryGetV6(ClientIpv6, 55111, FlowInfo.ProtoTcp, now, out _, out _));
    }

    [Theory]
    [InlineData(FlowInfo.ProtoTcp, (ushort)80, "RouteToMitm")]
    [InlineData(FlowInfo.ProtoTcp, (ushort)443, "RouteToMitm")]
    [InlineData(FlowInfo.ProtoTcp, (ushort)8080, "RouteToMitm")]
    [InlineData(FlowInfo.ProtoTcp, (ushort)8443, "RouteToMitm")]
    [InlineData(FlowInfo.ProtoTcp, (ushort)853, "DropEncryptedDnsOrQuic")]
    [InlineData(FlowInfo.ProtoUdp, (ushort)443, "DropEncryptedDnsOrQuic")]
    [InlineData(FlowInfo.ProtoUdp, (ushort)853, "DropEncryptedDnsOrQuic")]
    [InlineData(FlowInfo.ProtoUdp, (ushort)53, "RouteToDnsSinkhole")]
    [InlineData(FlowInfo.ProtoTcp, (ushort)53, "DropFailClosed")]
    [InlineData((byte)58, (ushort)0, "DropFailClosed")]
    public void High30_ClassifyIpv6PacketZeroAlloc_FullPortAndProtocolMatrix(byte nextHeader, ushort dstPort, string expectedName)
    {
        var expected = Enum.Parse<WinDivertBoundary.Ipv6PacketDisposition>(expectedName);
        var corr = new ProcessCorrelationTable();
        var trust = new TrustClassifier(new NullProcessReputationProvider());
        var rnat = new ReverseNatTable();
        using var boundary = new WinDivertBoundary(corr, trust, rnat, NullLogger<WinDivertBoundary>.Instance);

        byte[] pkt = new byte[60];
        pkt[0] = 0x60; // IPv6 version 6
        pkt[6] = nextHeader;
        // Src IPv6: 2001:db8::1, Dst IPv6: 2001:db8::2
        pkt[8] = 0x20; pkt[9] = 0x01; pkt[10] = 0x0d; pkt[11] = 0xb8; pkt[23] = 0x01;
        pkt[24] = 0x20; pkt[25] = 0x01; pkt[26] = 0x0d; pkt[27] = 0xb8; pkt[39] = 0x02;
        // Src port 54321, Dst port = dstPort
        pkt[40] = 0xd4; pkt[41] = 0x31;
        pkt[42] = (byte)(dstPort >> 8);
        pkt[43] = (byte)(dstPort & 0xFF);

        var addr = new WindivertAddress { FlagsBitfield = 1u << 20 }; // IPv6 flag
        var disp = boundary.ClassifyIpv6PacketZeroAlloc(pkt, ref addr, DateTimeOffset.UtcNow.UtcTicks);
        Assert.Equal(expected, disp);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(10)]
    [InlineData(39)]
    [InlineData(43)]
    public void High30_ClassifyIpv6PacketZeroAlloc_TruncatedPacket_DropsMalformedFailClosed(int len)
    {
        var corr = new ProcessCorrelationTable();
        var trust = new TrustClassifier(new NullProcessReputationProvider());
        var rnat = new ReverseNatTable();
        using var boundary = new WinDivertBoundary(corr, trust, rnat, NullLogger<WinDivertBoundary>.Instance);

        byte[] pkt = new byte[len];
        if (len > 0) pkt[0] = 0x60;
        var addr = new WindivertAddress { FlagsBitfield = 1u << 20 };
        var disp = boundary.ClassifyIpv6PacketZeroAlloc(pkt, ref addr, DateTimeOffset.UtcNow.UtcTicks);
        Assert.Equal(WinDivertBoundary.Ipv6PacketDisposition.DropMalformed, disp);
    }

    [Theory]
    [InlineData(1, 5)]
    [InlineData(2, 10)]
    [InlineData(3, 20)]
    [InlineData(4, 40)]
    [InlineData(5, 80)]
    [InlineData(6, 160)]
    [InlineData(7, 250)]
    [InlineData(20, 250)]
    [InlineData(64, 250)]
    public void High29_ComputeCaptureBackoffMs_ExponentialBoundedSchedule(int consecutiveErrors, int expectedMs)
    {
        Assert.Equal(expectedMs, WinDivertBoundary.ComputeTransientErrorBackoffMs(consecutiveErrors));
    }

    [Fact]
    public async Task High28_LoopbackDnsProbePacket_AnsweredLocallyByRealDnsSinkholeResponderWithoutUpstream()
    {
        var ct = TestContext.Current.CancellationToken;
        var engine = new Magen.FastPath.DomainVerdictEngine(
            new Magen.FastPath.BloomFilter(1024),
            new Magen.FastPath.RadixRuleSet(),
            new Magen.FastPath.VerdictCache(64));
        var feedback = new Magen.FastPath.DnsFeedbackCache(64);
        var dnsOpts = new StaticOptionsMonitor<DnsOptions>(new DnsOptions { UpstreamDnsIp = "203.0.113.1" });
        await using var sinkhole = new Magen.FastPath.DnsSinkholeResponder(engine, dnsOpts, feedback);

        byte[] probe = WinDivertBoundary.BuildLoopbackDnsProbePacket();
        byte[]? reply = await sinkhole.HandleQueryAsync(probe, ct);
        Assert.NotNull(reply);
        Assert.True(reply!.Length >= 12);
        Assert.Equal(0x4D, reply[0]);
        Assert.Equal(0x47, reply[1]);
        Assert.True((reply[2] & 0x80) != 0, "Expected DNS response QR=1 bit.");
    }

    private sealed class StaticOptionsMonitor<T>(T value) : Microsoft.Extensions.Options.IOptionsMonitor<T>
    {
        public T CurrentValue => value;
        public T Get(string? name) => value;
        public IDisposable? OnChange(Action<T, string?> listener) => null;
    }
}
