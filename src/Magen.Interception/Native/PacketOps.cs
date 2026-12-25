namespace Magen.Interception.Native;

using System.Buffers.Binary;
using System.Runtime.InteropServices;

/// <summary>
/// MANAGED PACKET MUTATION + CHECKSUM ENGINE (Magen 2.3).
/// Fully managed replacement for the native checksum helper on NAT operations
/// so the entire redirect/revert data path is unit-testable without a driver.
///
/// Implements true RFC 791 IPv4 header checksum and RFC 793/768 TCP/UDP
/// pseudo-header + transport segment checksums with strict packet bounds checks
/// and IPv4 fragmentation safety (BUG-08 fix).
/// </summary>
internal static class PacketOps
{
    private const int OffIhl = 0;
    private const int OffTotalLength = 2;
    private const int OffFlagsFragment = 6;
    private const int OffProtocol = 9;
    private const int OffHeaderChecksum = 10;
    private const int OffSrcAddr = 12;
    private const int OffDstAddr = 16;

    private const int Ipv4MinHeaderLength = 20;
    private const int Ipv6HeaderLength = 40;
    private const int TcpMinHeaderLength = 20;
    private const int UdpHeaderLength = 8;

    private const ushort Ipv4MoreFragmentsMask = 0x2000;
    private const ushort Ipv4FragOffsetMask = 0x1FFF;
    private const uint LoopbackInterfaceIndex = 1u;

    /// <summary>
    /// 127.0.0.1 in big-endian integer representation (0x7F000001).
    /// Writing via BinaryPrimitives.WriteUInt32BigEndian emits bytes [127, 0, 0, 1].
    /// </summary>
    public const uint LoopbackIpBigEndian = 0x7F000001u;

    /// <summary>
    /// OUTBOUND NAT: rewrites IPv4 destination to 127.0.0.1 and transport
    /// destination port to <paramref name="proxyPort"/>, then recomputes checksums.
    /// Returns false when the buffer fails strict IPv4+TCP/UDP bounds or fragmentation checks.
    /// </summary>
    public static bool ApplyOutboundNat(Span<byte> packet, ushort proxyPort)
    {
        // INT-10: Reject MF=1 first fragments from L4 NAT rewrite so fragmented streams are never half-routed or checksum-corrupted.
        if (!TryValidateIpv4Transport(packet, out var ihl, out _, out _, out var moreFragments) || moreFragments)
            return false;

        BinaryPrimitives.WriteUInt32BigEndian(packet.Slice(OffDstAddr, 4), LoopbackIpBigEndian);
        BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(ihl + 2, 2), proxyPort);

        RecalculateChecksums(packet, ihl);
        return true;
    }

    /// <summary>
    /// W3-CRIT-01 fix: Windows Network-layer outbound NAT to loopback (127.0.0.1).
    /// Per WinDivert 2.2 docs, loopback packets are ALWAYS outbound (Outbound=1, Loopback=1, IfIdx=1).
    /// </summary>
    public static bool ApplyOutboundNat(Span<byte> packet, ushort proxyPort, ref WindivertAddress addr)
    {
        if (!ApplyOutboundNat(packet, proxyPort))
            return false;

        addr.SetOutbound(true);
        addr.SetLoopback(true);
        addr.IfIdx = LoopbackInterfaceIndex;
        addr.SubIfIdx = 0;
        return true;
    }

    /// <summary>
    /// INBOUND REVERSE-NAT: rewrites IPv4 SOURCE address and transport SOURCE port
    /// to restore the original remote server identity on replies arriving from the
    /// local MITM proxy or DNS sinkhole listener.
    /// </summary>
    public static bool ApplyInboundReverseNat(Span<byte> packet, uint originalDstIpHostOrder, ushort originalDstPort)
    {
        // INT-10: Reject MF=1 first fragments from reverse-NAT rewrite.
        if (!TryValidateIpv4Transport(packet, out var ihl, out _, out _, out var moreFragments) || moreFragments)
            return false;

        BinaryPrimitives.WriteUInt32BigEndian(packet.Slice(OffSrcAddr, 4), originalDstIpHostOrder);
        BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(ihl, 2), originalDstPort);

        RecalculateChecksums(packet, ihl);
        return true;
    }

    /// <summary>
    /// Reverse-NAT overload preserving existing callers (no explicit IfIdx override).
    /// </summary>
    public static bool ApplyInboundReverseNat(
        Span<byte> packet,
        uint originalDstIpHostOrder,
        ushort originalDstPort,
        ref WindivertAddress addr)
        => ApplyInboundReverseNat(packet, originalDstIpHostOrder, originalDstPort, 0u, 0u, ref addr);

    /// <summary>
    /// W3-CRIT-01 fix: Reverse-NAT for replies from loopback proxy/sinkhole back to the client socket.
    /// Restores original SrcIP/SrcPort and original IfIdx/SubIfIdx with Outbound=0, Loopback=0.
    /// </summary>
    public static bool ApplyInboundReverseNat(
        Span<byte> packet,
        uint originalDstIpHostOrder,
        ushort originalDstPort,
        uint originalIfIdx,
        uint originalSubIfIdx,
        ref WindivertAddress addr)
    {
        if (!ApplyInboundReverseNat(packet, originalDstIpHostOrder, originalDstPort))
            return false;

        addr.SetOutbound(false);
        addr.SetLoopback(false);
        if (originalIfIdx != 0)
        {
            addr.IfIdx = originalIfIdx;
            addr.SubIfIdx = originalSubIfIdx;
        }
        return true;
    }

    /// <summary>
    /// True when the frame is a structurally valid, non-subsequent-fragment IPv4 packet
    /// carrying TCP (6) or UDP (17).
    /// </summary>
    public static bool IsIpv4WithTransport(ReadOnlySpan<byte> p)
        => TryValidateIpv4Transport(p, out _, out _, out _, out _);

    /// <summary>
    /// True when the IPv4 packet is a non-first fragment (FragmentOffset > 0), meaning
    /// it carries payload bytes rather than an L4 TCP/UDP header (BUG-08).
    /// </summary>
    public static bool IsIpv4NonFirstFragment(ReadOnlySpan<byte> p)
    {
        if (p.Length < Ipv4MinHeaderLength || (p[OffIhl] >> 4) != 4)
            return false;
        ushort fragField = BinaryPrimitives.ReadUInt16BigEndian(p.Slice(OffFlagsFragment, 2));
        return (fragField & Ipv4FragOffsetMask) != 0;
    }

    /// <summary>
    /// What/How/Why (SCR-20261225-13, MED-35):
    /// True when the IPv4 packet is ANY fragment (either MF=1 first fragment or FragmentOffset > 0 subsequent fragment).
    /// </summary>
    public static bool IsIpv4Fragmented(ReadOnlySpan<byte> p)
    {
        if (p.Length < Ipv4MinHeaderLength || (p[OffIhl] >> 4) != 4)
            return false;
        ushort fragField = BinaryPrimitives.ReadUInt16BigEndian(p.Slice(OffFlagsFragment, 2));
        return (fragField & (Ipv4MoreFragmentsMask | Ipv4FragOffsetMask)) != 0;
    }

    /// <summary>
    /// True when the frame is a structurally valid IPv6 packet carrying TCP (6) or UDP (17),
    /// walking standard IPv6 extension headers with strict bounds so IPv6 flows can be
    /// inspected or blocked fail-closed rather than bypassed.
    /// </summary>
    public static bool IsIpv6WithTransport(ReadOnlySpan<byte> p)
        => TryGetIpv6Transport(p, out _, out _);

    /// <summary>
    /// Parses an IPv6 header (and any standard extension headers) with strict bounds,
    /// returning the upper-layer protocol (6=TCP, 17=UDP) and byte offset of the transport header.
    /// </summary>
    public static bool TryGetIpv6Transport(ReadOnlySpan<byte> p, out byte protocol, out int transportOffset)
    {
        protocol = 0;
        transportOffset = 0;

        if (p.Length < Ipv6HeaderLength || (p[0] >> 4) != 6)
            return false;

        var payloadLen = BinaryPrimitives.ReadUInt16BigEndian(p.Slice(4, 2));
        var totalLen = Ipv6HeaderLength + payloadLen;
        if (totalLen > p.Length)
            return false;

        byte nextHeader = p[6];
        int offset = Ipv6HeaderLength;
        int extCount = 0;

        while (offset < totalLen)
        {
            if (nextHeader is 6 or 17)
            {
                var minTransport = nextHeader == 6 ? TcpMinHeaderLength : UdpHeaderLength;
                if (totalLen - offset < minTransport)
                    return false;

                protocol = nextHeader;
                transportOffset = offset;
                return true;
            }

            // INT-09: Bound extension-header traversal to prevent malformed chained-header DoS.
            if (++extCount > 16)
                return false;

            switch (nextHeader)
            {
                case 0:  // Hop-by-Hop Options
                case 43: // Routing
                case 60: // Destination Options
                    if (offset + 2 > totalLen) return false;
                    nextHeader = p[offset];
                    offset += (p[offset + 1] + 1) * 8;
                    break;

                case 44: // Fragment (fixed 8 bytes)
                    if (offset + 8 > totalLen) return false;
                    // INT-09: Reject non-first IPv6 fragments (13-bit Fragment Offset in bytes +2..+3 masked by 0xFFF8).
                    if ((BinaryPrimitives.ReadUInt16BigEndian(p.Slice(offset + 2, 2)) & 0xFFF8) != 0)
                        return false;
                    nextHeader = p[offset];
                    offset += 8;
                    break;

                case 51: // Authentication Header (length in 32-bit words minus 2)
                    if (offset + 2 > totalLen) return false;
                    nextHeader = p[offset];
                    offset += (p[offset + 1] + 2) * 4;
                    break;

                default:
                    return false;
            }
        }

        return false;
    }

    private static bool TryValidateIpv4Transport(
        ReadOnlySpan<byte> p,
        out int ihl,
        out int totalLen,
        out byte proto,
        out bool moreFragments)
    {
        ihl = 0;
        totalLen = 0;
        proto = 0;
        moreFragments = false;

        if (p.Length < Ipv4MinHeaderLength || (p[OffIhl] >> 4) != 4)
            return false;

        ihl = (p[OffIhl] & 0x0F) * 4;
        if (ihl < Ipv4MinHeaderLength || ihl > p.Length)
            return false;

        totalLen = BinaryPrimitives.ReadUInt16BigEndian(p.Slice(OffTotalLength, 2));
        if (totalLen < ihl || totalLen > p.Length)
            return false;

        // BUG-08 fix: inspect IPv4 Flags & Fragment Offset (bytes 6..7).
        // Non-first fragments (FragmentOffset > 0) do NOT contain L4 headers; reject them
        // from L4 NAT/checksum mutation so payload bytes are never corrupted.
        ushort fragField = BinaryPrimitives.ReadUInt16BigEndian(p.Slice(OffFlagsFragment, 2));
        moreFragments = (fragField & Ipv4MoreFragmentsMask) != 0;
        int fragOffset = (fragField & Ipv4FragOffsetMask) * 8;
        if (fragOffset > 0)
            return false;

        proto = p[OffProtocol];
        if (proto is not (6 or 17))
            return false;

        var segLen = totalLen - ihl;
        if (proto == 6)
        {
            if (segLen < TcpMinHeaderLength)
                return false;
            // INT-17: Validate TCP DataOffset (header length in 32-bit words).
            int tcpHeaderLen = (p[ihl + 12] >> 4) * 4;
            return tcpHeaderLen >= TcpMinHeaderLength && tcpHeaderLen <= segLen;
        }

        if (segLen < UdpHeaderLength)
            return false;

        // INT-17: Validate UDP Length field (>= 8 and <= IPv4 transport segment length).
        int udpLen = BinaryPrimitives.ReadUInt16BigEndian(p.Slice(ihl + 4, 2));
        return udpLen >= UdpHeaderLength && udpLen <= segLen;
    }

    // ── RFC 791 / 793 / 768 / 1071 checksums ────────────────────────────────

    /// <summary>
    /// Recomputes the true RFC 791 IPv4 header checksum and the true RFC 793/768
    /// TCP/UDP checksum (skipping full L4 checksum recomputation on first fragments with MF=1
    /// so partial payloads never produce bogus transport checksums).
    /// </summary>
    public static void RecalculateChecksums(Span<byte> packet, int ihl)
    {
        if (ihl < Ipv4MinHeaderLength || ihl > packet.Length)
            return;

        var totalLen = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(OffTotalLength, 2));
        if (totalLen < ihl || totalLen > packet.Length)
            return;

        // 1. RFC 791 IPv4 header checksum (IPv4 header bytes only, checksum field zeroed first).
        packet.Slice(OffHeaderChecksum, 2).Clear();
        var hdrSum = Fold(SumOnesComplement(packet.Slice(0, ihl)));
        BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(OffHeaderChecksum, 2), (ushort)~hdrSum);

        // BUG-08 fix: do not overwrite L4 checksum over partial payload on fragmented packets.
        ushort fragField = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(OffFlagsFragment, 2));
        if ((fragField & (Ipv4MoreFragmentsMask | Ipv4FragOffsetMask)) != 0)
            return;

        // 2. RFC 793/768 Transport checksum (pseudo-header + transport segment; NEVER includes hdrSum).
        var segLen = totalLen - ihl;
        if (segLen <= 0)
            return;

        var proto = packet[OffProtocol];
        if (proto is not (6 or 17))
            return;

        var cksPos = proto == 6 ? 16 : 6; // TCP @ +16, UDP @ +6
        if (cksPos + 2 > segLen)
            return;

        // INT-17: For UDP, RFC 768 checksum covers udpLen (not trailing IP padding).
        int l4Len = segLen;
        if (proto == 17 && segLen >= UdpHeaderLength)
        {
            int udpLen = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(ihl + 4, 2));
            if (udpLen >= UdpHeaderLength && udpLen <= segLen)
                l4Len = udpLen;
        }

        var seg = packet.Slice(ihl, l4Len);
        seg.Slice(cksPos, 2).Clear();

        ulong sum = SumOnesComplement(packet.Slice(OffSrcAddr, 4))
                  + SumOnesComplement(packet.Slice(OffDstAddr, 4))
                  + (ulong)proto
                  + (ulong)l4Len;

        sum = AddSegmentWords(sum, seg);
        sum = Fold(sum);

        var final = (ushort)~sum;
        if (proto == 17 && final == 0)
            final = 0xFFFF; // RFC 768: 0x0000 means "checksum not computed"
        BinaryPrimitives.WriteUInt16BigEndian(seg.Slice(cksPos, 2), final);
    }

    /// <summary>Independent RFC 791 + RFC 793/768 verifier used by tests and defensive callers.</summary>
    public static bool IsTransportChecksumValid(ReadOnlySpan<byte> packet)
    {
        if (!TryValidateIpv4Transport(packet, out var ihl, out var totalLen, out var proto, out var moreFragments))
            return false;

        // Verify IPv4 header checksum first (RFC 791).
        if (Fold(SumOnesComplement(packet.Slice(0, ihl))) != 0xFFFF)
            return false;

        // First fragment cannot have its full L4 checksum validated without subsequent fragments.
        if (moreFragments)
            return true;

        var segLen = totalLen - ihl;
        var cksPos = proto == 6 ? 16 : 6;
        if (cksPos + 2 > segLen)
            return false;

        // RFC 768: UDP checksum 0 means "not computed" and is valid over IPv4.
        if (proto == 17 && BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(ihl + 6, 2)) == 0)
            return true;

        // INT-17: Honor UDP Length field in pseudo-header & segment sum (ignores trailing IP padding).
        int l4Len = segLen;
        if (proto == 17 && segLen >= UdpHeaderLength)
        {
            int udpLen = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(ihl + 4, 2));
            if (udpLen >= UdpHeaderLength && udpLen <= segLen)
                l4Len = udpLen;
        }

        ulong sum = SumOnesComplement(packet.Slice(OffSrcAddr, 4))
                  + SumOnesComplement(packet.Slice(OffDstAddr, 4))
                  + (ulong)proto
                  + (ulong)l4Len;

        sum = AddSegmentWords(sum, packet.Slice(ihl, l4Len));
        return (ushort)~Fold(sum) == 0;
    }

    internal static uint SumOnesComplement(ReadOnlySpan<byte> data)
    {
        uint sum = 0;
        var i = 0;
        for (; i + 1 < data.Length; i += 2)
            sum += BinaryPrimitives.ReadUInt16BigEndian(data.Slice(i, 2));
        if (i < data.Length)
            sum += (uint)(data[i] << 8);
        return sum;
    }

    private static ulong AddSegmentWords(ulong sum, ReadOnlySpan<byte> seg)
    {
        int len = seg.Length;
        int i = 0;

        // RFC 1071 §2(B): 16-byte unrolled 32-bit accumulation in host endianness with a single
        // end-around fold + endianness swap at the end. Zero unsafe, zero allocations, bit-exact.
        if (len >= 4)
        {
            ReadOnlySpan<uint> words = MemoryMarshal.Cast<byte, uint>(seg);
            ulong acc = 0;
            int w = 0;
            int wLen = words.Length;
            for (; w + 3 < wLen; w += 4)
            {
                acc += words[w];
                acc += words[w + 1];
                acc += words[w + 2];
                acc += words[w + 3];
            }
            for (; w < wLen; w++)
                acc += words[w];

            acc = (acc & 0xFFFFFFFFUL) + (acc >> 32);
            acc = (acc & 0xFFFFUL) + (acc >> 16);
            acc = (acc & 0xFFFFUL) + (acc >> 16);
            ushort folded = (ushort)acc;
            if (BitConverter.IsLittleEndian)
                folded = BinaryPrimitives.ReverseEndianness(folded);
            sum += folded;
            i = wLen * 4;
        }

        for (; i + 1 < len; i += 2)
            sum += BinaryPrimitives.ReadUInt16BigEndian(seg.Slice(i, 2));
        if (i < len)
            sum += (uint)(seg[i] << 8);
        return sum;
    }

    private static ulong Fold(ulong sum)
    {
        while ((sum >> 16) != 0)
            sum = (sum & 0xFFFF) + (sum >> 16);
        return sum;
    }
}
