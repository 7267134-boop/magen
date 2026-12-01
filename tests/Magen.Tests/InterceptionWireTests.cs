namespace Magen.Tests;

using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using Magen.Interception;
using Magen.Interception.Native;
using Magen.Shared;
using Xunit;

// ============================================================================
// INTERCEPTION WIRE-PROTOCOL & ABI REGRESSION SUITE (Magen 2.1 QA-Verified)
// Verifies:
// 1. PacketOps.ApplyOutboundNat writes 127.0.0.1 as [7F 00 00 01] (big-endian)
// 2. Exact RFC-1071 IPv4 + TCP/UDP checksums (without erroneously adding hdrSum)
// 3. Marshal.SizeOf<WindivertAddress>() == 80 (WinDivert 2.x ABI contract)
// 4. TrafficRouter routes TCP/53, TCP/853, and dual-stack IPv6 flows properly
// ============================================================================
public class InterceptionWireTests
{
    // ── 1. Outbound NAT writes 127.0.0.1 (7F 00 00 01) ─────────────────────

    [Fact]
    public void PacketOps_ApplyOutboundNat_Writes_Loopback_7F_00_00_01_And_ProxyPort()
    {
        var packet = BuildIpv4TcpPacket(
            srcIp: 0xC0A8010A, // 192.168.1.10
            dstIp: 0x5DB8D822, // 93.184.216.34
            srcPort: 54321,
            dstPort: 443,
            payload: Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\n\r\n"));

        Assert.True(PacketOps.ApplyOutboundNat(packet, proxyPort: 8080));

        // Destination IP bytes [16..20] MUST be 127.0.0.1 (7F 00 00 01), NOT 01 00 00 7F.
        Assert.Equal(0x7F, packet[16]);
        Assert.Equal(0x00, packet[17]);
        Assert.Equal(0x00, packet[18]);
        Assert.Equal(0x01, packet[19]);

        // Destination port bytes [22..24] MUST be 8080 (0x1F90 big-endian).
        Assert.Equal((ushort)8080, BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(22, 2)));
    }

    // ── 2. Exact RFC-1071 IPv4 + TCP/UDP Checksums (without hdrSum) ────────

    [Fact]
    public void PacketOps_RecalculateChecksums_Matches_Rfc1071_For_Tcp_OddPayload()
    {
        // Odd-length payload exercises RFC-1071 trailing-byte zero padding.
        var packet = BuildIpv4TcpPacket(
            srcIp: 0x0A000002, // 10.0.0.2
            dstIp: 0x7F000001, // 127.0.0.1
            srcPort: 51234,
            dstPort: 8080,
            payload: Encoding.ASCII.GetBytes("HELLO"));

        PacketOps.RecalculateChecksums(packet, ihl: 20);

        var expectedIpCks = ComputeRfcIpv4HeaderChecksum(packet.AsSpan(0, 20));
        var actualIpCks = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(10, 2));
        Assert.Equal(expectedIpCks, actualIpCks);

        var expectedTcpCks = ComputeRfcTransportChecksum(packet, ihl: 20, proto: 6);
        var actualTcpCks = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(20 + 16, 2));
        Assert.Equal(expectedTcpCks, actualTcpCks);

        Assert.True(PacketOps.IsTransportChecksumValid(packet));

        // Flipping a single payload bit must invalidate the transport checksum.
        packet[^1] ^= 0x01;
        Assert.False(PacketOps.IsTransportChecksumValid(packet));
    }

    [Fact]
    public void PacketOps_RecalculateChecksums_Matches_Rfc1071_For_Udp()
    {
        var packet = BuildIpv4UdpPacket(
            srcIp: 0xC0A80105, // 192.168.1.5
            dstIp: 0x01010101, // 1.1.1.1
            srcPort: 53000,
            dstPort: 53,
            payload: new byte[] { 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00 });

        PacketOps.RecalculateChecksums(packet, ihl: 20);

        var expectedIpCks = ComputeRfcIpv4HeaderChecksum(packet.AsSpan(0, 20));
        var actualIpCks = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(10, 2));
        Assert.Equal(expectedIpCks, actualIpCks);

        var expectedUdpCks = ComputeRfcTransportChecksum(packet, ihl: 20, proto: 17);
        if (expectedUdpCks == 0) expectedUdpCks = 0xFFFF;
        var actualUdpCks = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(20 + 6, 2));
        Assert.Equal(expectedUdpCks, actualUdpCks);

        Assert.True(PacketOps.IsTransportChecksumValid(packet));
    }

    // ── 3. WinDivert 2.x WINDIVERT_ADDRESS ABI size == 80 bytes ────────────

    [Fact]
    public void WindivertAddress_StructSize_Is_Exact_80_Bytes()
    {
        Assert.Equal(80, Marshal.SizeOf<WindivertAddress>());
    }

    // ── 4. TrafficRouter: TCP/53, TCP/853, and dual-stack IPv6 routing ─────

    [Theory]
    [InlineData(FlowInfo.ProtoTcp, true, false, 53, RouteAction.RedirectToDnsSinkhole)]
    [InlineData(FlowInfo.ProtoTcp, true, false, 853, RouteAction.RedirectToDnsSinkhole)]
    [InlineData(FlowInfo.ProtoUdp, false, true, 53, RouteAction.RedirectToDnsSinkhole)]
    [InlineData(FlowInfo.ProtoUdp, false, true, 853, RouteAction.RedirectToDnsSinkhole)]
    [InlineData(FlowInfo.ProtoUdp, false, true, 443, RouteAction.DropQuic)]
    public void TrafficRouter_Routes_DnsTcp53_DotTcp853_And_Quic(
        byte proto, bool isTcp, bool isUdp, ushort dstPort, RouteAction expected)
    {
        var flow = new FlowInfo(
            SourceIp: 0xC0A8010A,
            SourcePort: 50000,
            DestIp: 0x01010101,
            DestPort: dstPort,
            Protocol: proto,
            IsTcp: isTcp,
            IsUdp: isUdp,
            ProcessId: 4242,
            IsHeadless: false);

        Assert.Equal(expected, TrafficRouter.Route(in flow));
    }

    [Theory]
    [InlineData(FlowInfo.ProtoTcp, true, false, 443, false, RouteAction.RedirectToMitm)]
    [InlineData(FlowInfo.ProtoTcp, true, false, 80, false, RouteAction.RedirectToMitm)]
    [InlineData(FlowInfo.ProtoTcp, true, false, 443, true, RouteAction.PassThrough)]
    [InlineData(FlowInfo.ProtoUdp, false, true, 443, false, RouteAction.DropQuic)]
    [InlineData(FlowInfo.ProtoTcp, true, false, 53, false, RouteAction.RedirectToDnsSinkhole)]
    [InlineData(FlowInfo.ProtoTcp, true, false, 853, false, RouteAction.RedirectToDnsSinkhole)]
    public void TrafficRouter_Routes_Ipv6Style_Flows_Consistently(
        byte proto, bool isTcp, bool isUdp, ushort dstPort, bool isHeadless, RouteAction expected)
    {
        // Dual-stack IPv6 flow using real IPv6 addresses (SourceIp/DestIp return 0 for IPv6);
        // routing must still enforce DNS/DoT forcing, QUIC drop, and MITM redirection.
        var ipv6Flow = new FlowInfo(
            SrcIp: IPAddress.Parse("2001:db8::1"),
            SourcePort: 55000,
            DstIp: IPAddress.Parse("2606:4700:4700::1111"),
            DestPort: dstPort,
            Protocol: proto,
            IsTcp: isTcp,
            IsUdp: isUdp,
            ProcessId: 9001,
            IsHeadless: isHeadless);

        Assert.True(ipv6Flow.IsIPv6);
        Assert.Equal(0u, ipv6Flow.SourceIp);
        Assert.Equal(0u, ipv6Flow.DestIp);
        Assert.Equal(expected, TrafficRouter.Route(in ipv6Flow));
    }

    // ── Independent textbook RFC-1071 reference helpers ────────────────────

    private static byte[] BuildIpv4TcpPacket(uint srcIp, uint dstIp, ushort srcPort, ushort dstPort, byte[] payload)
    {
        var totalLen = 20 + 20 + payload.Length;
        var pkt = new byte[totalLen];
        pkt[0] = 0x45; // IPv4, IHL=5 (20 bytes)
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(2, 2), (ushort)totalLen);
        pkt[8] = 64; // TTL
        pkt[9] = 6;  // TCP
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(12, 4), srcIp);
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(16, 4), dstIp);

        // TCP header (20 bytes)
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(20, 2), srcPort);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(22, 2), dstPort);
        pkt[20 + 12] = 0x50; // Data offset = 5 (20 bytes)
        pkt[20 + 13] = 0x18; // PSH | ACK
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(20 + 14, 2), 65535);
        payload.CopyTo(pkt, 40);
        return pkt;
    }

    private static byte[] BuildIpv4UdpPacket(uint srcIp, uint dstIp, ushort srcPort, ushort dstPort, byte[] payload)
    {
        var udpLen = 8 + payload.Length;
        var totalLen = 20 + udpLen;
        var pkt = new byte[totalLen];
        pkt[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(2, 2), (ushort)totalLen);
        pkt[8] = 64;
        pkt[9] = 17; // UDP
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(12, 4), srcIp);
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(16, 4), dstIp);

        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(20, 2), srcPort);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(22, 2), dstPort);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(24, 2), (ushort)udpLen);
        payload.CopyTo(pkt, 28);
        return pkt;
    }

    private static ushort ComputeRfcIpv4HeaderChecksum(ReadOnlySpan<byte> header)
    {
        ulong sum = 0;
        for (var i = 0; i < header.Length; i += 2)
        {
            if (i == 10) continue; // zero checksum field
            sum += BinaryPrimitives.ReadUInt16BigEndian(header.Slice(i, 2));
        }
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }

    private static ushort ComputeRfcTransportChecksum(ReadOnlySpan<byte> pkt, int ihl, byte proto)
    {
        var totalLen = BinaryPrimitives.ReadUInt16BigEndian(pkt.Slice(2, 2));
        var segLen = totalLen - ihl;
        var cksOffset = proto == 6 ? 16 : 6;

        // Strict RFC pseudo-header ONLY: SrcIP + DstIP + 0x00 + Proto + SegLen (NO IPv4 hdrSum!).
        ulong sum = 0;
        sum += BinaryPrimitives.ReadUInt16BigEndian(pkt.Slice(12, 2));
        sum += BinaryPrimitives.ReadUInt16BigEndian(pkt.Slice(14, 2));
        sum += BinaryPrimitives.ReadUInt16BigEndian(pkt.Slice(16, 2));
        sum += BinaryPrimitives.ReadUInt16BigEndian(pkt.Slice(18, 2));
        sum += proto;
        sum += (ushort)segLen;

        var seg = pkt.Slice(ihl, segLen);
        var i = 0;
        for (; i + 1 < seg.Length; i += 2)
        {
            if (i == cksOffset) continue; // zero checksum field
            sum += BinaryPrimitives.ReadUInt16BigEndian(seg.Slice(i, 2));
        }
        if (i < seg.Length)
            sum += (uint)(seg[i] << 8);

        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }
}
