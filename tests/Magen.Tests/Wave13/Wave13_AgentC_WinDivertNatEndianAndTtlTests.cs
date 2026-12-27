using System.Buffers.Binary;
using System.Net;
using Magen.Interception;
using Magen.Interception.Native;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Magen.Tests.Wave13;

/// <summary>
/// Wave 13 — Agent C (SCR-20261225-13):
/// MED-33: WinDivertBoundary.StartAsync sets _started=false when SystemProxyConfigurer.Enable() fails so retry works.
/// MED-34: FlowInfo converts IPv4 host-order uint32 in network byte order (no octet reversal on x64 little-endian).
/// MED-35: ReverseNat recorded ONLY after ApplyOutboundNat succeeds; non-loopback IPv4 fragments dropped fail-closed.
/// MED-36: ReverseNatTable socket-open pinning + sliding TTL survives long-lived idle connections (&gt;10m).
/// </summary>
public sealed class Wave13_AgentC_WinDivertNatEndianAndTtlTests
{
    private static byte[] BuildIpv4Packet(
        uint srcIpHostOrder,
        uint dstIpHostOrder,
        byte proto,
        ushort srcPort,
        ushort dstPort,
        ushort flagsAndFragOffset = 0,
        int payloadLen = 8)
    {
        int l4Len = proto == FlowInfo.ProtoTcp ? 20 : 8;
        int totalLen = 20 + l4Len + payloadLen;
        var pkt = new byte[totalLen];
        pkt[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(2, 2), (ushort)totalLen);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(6, 2), flagsAndFragOffset);
        pkt[8] = 64;
        pkt[9] = proto;
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(12, 4), srcIpHostOrder);
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(16, 4), dstIpHostOrder);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(20, 2), srcPort);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(22, 2), dstPort);
        if (proto == FlowInfo.ProtoUdp)
            BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(24, 2), (ushort)(l4Len + payloadLen));
        else
            pkt[32] = 0x50; // data offset = 5 (20 bytes)
        return pkt;
    }

    // ── MED-33: _started remains false on SystemProxy.Enable() failure, allowing clean retry ──

    [Theory]
    [InlineData(InterceptionMode.WfpAndSystemProxy)]
    [InlineData(InterceptionMode.Auto)]
    public async Task Med33_StartAsync_ProxyEnableFailsThenSucceeds_AllowsRetry(InterceptionMode mode)
    {
        int attempts = 0;
        using var proxy = new SystemProxyConfigurer(
            NullLogger<SystemProxyConfigurer>.Instance,
            8080,
            applyOverride: () => ++attempts >= 3);
        using var corr = new ProcessCorrelationTable(sweepInterval: Timeout.InfiniteTimeSpan);
        using var rnat = new ReverseNatTable(sweepInterval: Timeout.InfiniteTimeSpan);
        var trust = new TrustClassifier(AuthenticodeProcessReputationProvider.Instance);
        var opts = new InterceptionOptions { Mode = mode };

        using var boundary = new WinDivertBoundary(
            corr, trust, rnat, new SocketContextCapture(corr, trust, NullLogger<SocketContextCapture>.Instance, reverseNat: rnat),
            NullLogger<WinDivertBoundary>.Instance, opts, nativeLibraryProbe: _ => false, systemProxyConfigurer: proxy);

        // Attempt 1 & 2 fail -> MUST NOT lock _started=true!
        var ct = TestContext.Current.CancellationToken;
        await boundary.StartAsync(ct);
        Assert.False(boundary.IsActivelyRoutingTraffic);
        Assert.False(await boundary.VerifySelfLoopbackProbeAsync(ct));

        await boundary.StartAsync(ct);
        Assert.False(boundary.IsActivelyRoutingTraffic);

        // Attempt 3 succeeds!
        await boundary.StartAsync(ct);
        Assert.True(boundary.IsActivelyRoutingTraffic);
        Assert.Equal(3, attempts);
    }

    // ── MED-34: Exact IPv4 host-order <-> IPAddress big-endian conversion ──

    [Theory]
    [InlineData(0x7F000001u, "127.0.0.1")]
    [InlineData(0x01020304u, "1.2.3.4")]
    [InlineData(0x08080808u, "8.8.8.8")]
    [InlineData(0x01010101u, "1.1.1.1")]
    [InlineData(0xC0A8010Au, "192.168.1.10")]
    [InlineData(0x0A000001u, "10.0.0.1")]
    [InlineData(0xAC100005u, "172.16.0.5")]
    [InlineData(0xFFFFFFFFu, "255.255.255.255")]
    [InlineData(0x00000000u, "0.0.0.0")]
    [InlineData(0x0D25324Du, "13.37.50.77")]
    [InlineData(0xD83AD3CEu, "216.58.211.206")]
    [InlineData(0x00000001u, "0.0.0.1")]
    public void Med34_FlowInfo_Ipv4HostOrder_MatchesNetworkOrderExactly(uint hostOrder, string expectedIp)
    {
        var flow = new FlowInfo(hostOrder, 50000, 0x08080404u, 443, FlowInfo.ProtoTcp, true, false, 1234, false);
        Assert.Equal(expectedIp, flow.SrcIp.ToString());
        Assert.Equal("8.8.4.4", flow.DstIp.ToString());
        Assert.Equal(hostOrder, flow.SourceIp);
        Assert.Equal(0x08080404u, flow.DestIp);

        var parsed = new FlowInfo(IPAddress.Parse(expectedIp), 50000, IPAddress.Parse("8.8.4.4"), 443);
        Assert.Equal(hostOrder, parsed.SourceIp);
        Assert.Equal(0x08080404u, parsed.DestIp);
    }

    // ── MED-35: Record NAT strictly after ApplyOutboundNat succeeds + fragment fail-closed ──

    [Theory]
    [InlineData(FlowInfo.ProtoTcp, (ushort)443, (ushort)8080)]
    [InlineData(FlowInfo.ProtoTcp, (ushort)80, (ushort)8080)]
    [InlineData(FlowInfo.ProtoUdp, (ushort)53, (ushort)53353)]
    public void Med35_TryApplyOutboundNatAndRecord_ValidPacket_MutatesAndRecordsNat(
        byte proto, ushort dstPort, ushort proxyPort)
    {
        using var corr = new ProcessCorrelationTable(sweepInterval: Timeout.InfiniteTimeSpan);
        using var rnat = new ReverseNatTable(sweepInterval: Timeout.InfiniteTimeSpan);
        var trust = new TrustClassifier(AuthenticodeProcessReputationProvider.Instance);
        using var boundary = new WinDivertBoundary(corr, trust, rnat, NullLogger<WinDivertBoundary>.Instance);

        var pkt = BuildIpv4Packet(0xC0A8010Au, 0x08080808u, proto, 52000, dstPort);
        var addr = new WindivertAddress { IfIdx = 7, SubIfIdx = 2 };

        bool ok = boundary.TryApplyOutboundNatAndRecord(pkt, proxyPort, 1000L, ref addr);
        Assert.True(ok);
        Assert.Equal(1, rnat.Count);
        Assert.True(rnat.TryResolve(0xC0A8010Au, 52000, proto, 1000L, out uint origIp, out ushort origPort, out uint ifIdx, out uint subIfIdx));
        Assert.Equal(0x08080808u, origIp);
        Assert.Equal(dstPort, origPort);
        Assert.Equal(7u, ifIdx);
        Assert.Equal(2u, subIfIdx);
        Assert.True(addr.Outbound);
        Assert.True(addr.Loopback);
    }

    [Theory]
    [InlineData(FlowInfo.ProtoTcp, (ushort)0x2000)] // MF=1 first fragment
    [InlineData(FlowInfo.ProtoUdp, (ushort)0x2000)] // MF=1 first fragment
    [InlineData(FlowInfo.ProtoTcp, (ushort)0x0008)] // FragOffset > 0
    [InlineData(FlowInfo.ProtoUdp, (ushort)0x2010)] // MF=1 + FragOffset > 0
    public void Med35_TryApplyOutboundNatAndRecord_FragmentedPacket_ReturnsFalseAndRecordsZeroNat(
        byte proto, ushort fragFlags)
    {
        using var corr = new ProcessCorrelationTable(sweepInterval: Timeout.InfiniteTimeSpan);
        using var rnat = new ReverseNatTable(sweepInterval: Timeout.InfiniteTimeSpan);
        var trust = new TrustClassifier(AuthenticodeProcessReputationProvider.Instance);
        using var boundary = new WinDivertBoundary(corr, trust, rnat, NullLogger<WinDivertBoundary>.Instance);

        var pkt = BuildIpv4Packet(0xC0A8010Au, 0x08080808u, proto, 53000, 443, fragFlags);
        var addr = new WindivertAddress { IfIdx = 5 };

        bool ok = boundary.TryApplyOutboundNatAndRecord(pkt, 8080, 1000L, ref addr);
        Assert.False(ok);
        Assert.Equal(0, rnat.Count);
    }

    [Theory]
    [InlineData(0xC0A8010Au, 0x08080808u, (ushort)0x0000, (byte)WinDivertBoundary.Ipv4FragmentDisposition.NotFragmented)]
    [InlineData(0xC0A8010Au, 0x08080808u, (ushort)0x4000, (byte)WinDivertBoundary.Ipv4FragmentDisposition.NotFragmented)] // DF=1 only
    [InlineData(0xC0A8010Au, 0x08080808u, (ushort)0x2000, (byte)WinDivertBoundary.Ipv4FragmentDisposition.DropFragmentFailClosed)] // MF=1
    [InlineData(0xC0A8010Au, 0x08080808u, (ushort)0x0001, (byte)WinDivertBoundary.Ipv4FragmentDisposition.DropFragmentFailClosed)] // offset=1
    [InlineData(0xC0A8010Au, 0x08080808u, (ushort)0x200A, (byte)WinDivertBoundary.Ipv4FragmentDisposition.DropFragmentFailClosed)] // MF=1 + offset=10
    [InlineData(0x7F000001u, 0x7F000001u, (ushort)0x2000, (byte)WinDivertBoundary.Ipv4FragmentDisposition.PassThroughLoopbackFragment)]
    [InlineData(0x7F000001u, 0x7F000001u, (ushort)0x0020, (byte)WinDivertBoundary.Ipv4FragmentDisposition.PassThroughLoopbackFragment)]
    public void Med35_ClassifyIpv4Fragment_DropsNonLoopbackFragmentsFailClosed(
        uint src, uint dst, ushort flags, byte expectedRaw)
    {
        var expected = (WinDivertBoundary.Ipv4FragmentDisposition)expectedRaw;
        var pkt = BuildIpv4Packet(src, dst, FlowInfo.ProtoTcp, 50000, 443, flags);
        Assert.Equal(PacketOps.IsIpv4Fragmented(pkt), expected != WinDivertBoundary.Ipv4FragmentDisposition.NotFragmented);
        Assert.Equal(expected, WinDivertBoundary.ClassifyIpv4Fragment(pkt));
    }

    [Fact]
    public void Med35_TryApplyOutboundNatAndRecord_TruncatedBuffer_ReturnsFalseAndRecordsNothing()
    {
        using var corr = new ProcessCorrelationTable(sweepInterval: Timeout.InfiniteTimeSpan);
        using var rnat = new ReverseNatTable(sweepInterval: Timeout.InfiniteTimeSpan);
        var trust = new TrustClassifier(AuthenticodeProcessReputationProvider.Instance);
        using var boundary = new WinDivertBoundary(corr, trust, rnat, NullLogger<WinDivertBoundary>.Instance);

        byte[] shortBuf = [0x45, 0x00, 0x00, 0x14];
        var addr = default(WindivertAddress);
        Assert.False(boundary.TryApplyOutboundNatAndRecord(shortBuf, 8080, 1000L, ref addr));
        Assert.Equal(0, rnat.Count);
    }

    // ── MED-36: ReverseNatTable socket-open pinning & sliding TTL ──

    [Theory]
    [InlineData(6)]
    [InlineData(10)]
    [InlineData(30)]
    [InlineData(120)]
    [InlineData(720)] // 12 hours idle while socket still open!
    public void Med36_ReverseNatTable_PinnedOpenSocket_SurvivesPastBaseTtl(int idleMinutes)
    {
        using var rnat = new ReverseNatTable(ttl: TimeSpan.FromMinutes(5), sweepInterval: Timeout.InfiniteTimeSpan);
        long t0 = DateTimeOffset.UtcNow.UtcTicks;

        rnat.MarkSocketOpen(0xC0A8010Au, 54000, FlowInfo.ProtoTcp, t0);
        rnat.Record(0xC0A8010Au, 54000, FlowInfo.ProtoTcp, 0x01010101u, 443, t0, 3, 0);
        Assert.True(rnat.IsSocketPinned(0xC0A8010Au, 54000, FlowInfo.ProtoTcp));

        long tLater = t0 + TimeSpan.FromMinutes(idleMinutes).Ticks;
        Assert.Equal(0, rnat.EvictExpired(tLater));
        Assert.True(rnat.TryResolve(0xC0A8010Au, 54000, FlowInfo.ProtoTcp, tLater, out uint ip, out ushort port));
        Assert.Equal(0x01010101u, ip);
        Assert.Equal((ushort)443, port);
    }

    [Fact]
    public void Med36_ReverseNatTable_UnpinnedEntryStillExpiresAtBaseTtl_AndPinnedEvictsAfterClose()
    {
        using var rnat = new ReverseNatTable(ttl: TimeSpan.FromMinutes(5), sweepInterval: Timeout.InfiniteTimeSpan);
        long t0 = DateTimeOffset.UtcNow.UtcTicks;

        rnat.Record(0xC0A8010Au, 54001, FlowInfo.ProtoTcp, 0x08080808u, 443, t0);
        rnat.MarkSocketOpen(0xC0A8010Au, 54002, FlowInfo.ProtoTcp, t0);
        rnat.Record(0xC0A8010Au, 54002, FlowInfo.ProtoTcp, 0x01010101u, 443, t0);

        long t6m = t0 + TimeSpan.FromMinutes(6).Ticks;
        Assert.Equal(1, rnat.EvictExpired(t6m));
        Assert.False(rnat.TryResolve(0xC0A8010Au, 54001, FlowInfo.ProtoTcp, t6m, out _, out _));
        Assert.True(rnat.TryResolve(0xC0A8010Au, 54002, FlowInfo.ProtoTcp, t6m, out _, out _));

        // Socket close removes both map and pin
        Assert.True(rnat.Remove(0xC0A8010Au, 54002, FlowInfo.ProtoTcp));
        Assert.False(rnat.IsSocketPinned(0xC0A8010Au, 54002, FlowInfo.ProtoTcp));
        Assert.Equal(0, rnat.Count);
    }

    [Fact]
    public void Med36_ReverseNatTable_CapacityEvictionPrefersUnpinnedOverPinned()
    {
        using var rnat = new ReverseNatTable(ttl: TimeSpan.FromMinutes(5), capacity: 3, sweepInterval: Timeout.InfiniteTimeSpan);
        long t0 = DateTimeOffset.UtcNow.UtcTicks;

        // Slot 1 is oldest BUT pinned (long-lived WebSocket)
        rnat.MarkSocketOpen(0xC0A8010Au, 50001, FlowInfo.ProtoTcp, t0);
        rnat.Record(0xC0A8010Au, 50001, FlowInfo.ProtoTcp, 0x01010101u, 443, t0);
        // Slots 2 & 3 are newer but unpinned
        rnat.Record(0xC0A8010Au, 50002, FlowInfo.ProtoTcp, 0x02020202u, 443, t0 + 1);
        rnat.Record(0xC0A8010Au, 50003, FlowInfo.ProtoTcp, 0x03030303u, 443, t0 + 2);
        // Slot 4 triggers eviction -> MUST evict unpinned 50002, NOT pinned 50001!
        rnat.Record(0xC0A8010Au, 50004, FlowInfo.ProtoTcp, 0x04040404u, 443, t0 + 3);

        Assert.True(rnat.TryResolve(0xC0A8010Au, 50001, FlowInfo.ProtoTcp, t0 + 4, out _, out _));
        Assert.False(rnat.TryResolve(0xC0A8010Au, 50002, FlowInfo.ProtoTcp, t0 + 4, out _, out _));
        Assert.True(rnat.TryResolve(0xC0A8010Au, 50003, FlowInfo.ProtoTcp, t0 + 4, out _, out _));
        Assert.True(rnat.TryResolve(0xC0A8010Au, 50004, FlowInfo.ProtoTcp, t0 + 4, out _, out _));
    }

    [Fact]
    public void Med36_ReverseNatTable_TouchRefreshesSlidingTtlOnOutboundActivity()
    {
        using var rnat = new ReverseNatTable(ttl: TimeSpan.FromMinutes(5), sweepInterval: Timeout.InfiniteTimeSpan);
        long t0 = DateTimeOffset.UtcNow.UtcTicks;

        rnat.Record(0xC0A8010Au, 54010, FlowInfo.ProtoTcp, 0x09090909u, 443, t0);
        for (int m = 4; m <= 20; m += 4)
        {
            Assert.True(rnat.Touch(0xC0A8010Au, 54010, FlowInfo.ProtoTcp, t0 + TimeSpan.FromMinutes(m).Ticks));
            Assert.Equal(0, rnat.EvictExpired(t0 + TimeSpan.FromMinutes(m).Ticks));
        }
        Assert.True(rnat.TryResolve(0xC0A8010Au, 54010, FlowInfo.ProtoTcp, t0 + TimeSpan.FromMinutes(24).Ticks, out _, out _));
        Assert.Equal(1, rnat.EvictExpired(t0 + TimeSpan.FromMinutes(30).Ticks));
    }

    [Fact]
    public void Med36_SocketContextCapture_ConnectPinsAndCloseUnpinsReverseNat()
    {
        using var corr = new ProcessCorrelationTable(sweepInterval: Timeout.InfiniteTimeSpan);
        using var rnat = new ReverseNatTable(ttl: TimeSpan.FromMinutes(5), sweepInterval: Timeout.InfiniteTimeSpan);
        var trust = new TrustClassifier(AuthenticodeProcessReputationProvider.Instance);
        var capture = new SocketContextCapture(corr, trust, NullLogger<SocketContextCapture>.Instance, reverseNat: rnat);

        var connectAddr = new WindivertAddress
        {
            FlagsBitfield = WinDivertNative.LayerSocket | ((uint)WinDivertNative.EventSocketConnect << 8),
            Protocol = FlowInfo.ProtoTcp,
            ProcessId = 4242,
            LocalAddr0 = 0xC0A8010Au,
            LocalPort = 56789,
        };
        capture.HandleEvent(ref connectAddr);
        Assert.True(rnat.IsSocketPinned(0xC0A8010Au, 56789, FlowInfo.ProtoTcp));

        var closeAddr = connectAddr;
        closeAddr.FlagsBitfield = WinDivertNative.LayerSocket | ((uint)WinDivertNative.EventSocketClose << 8);
        capture.HandleEvent(ref closeAddr);
        Assert.False(rnat.IsSocketPinned(0xC0A8010Au, 56789, FlowInfo.ProtoTcp));
    }
}
