namespace Magen.Traffic;

using System;
using System.Buffers.Binary;
using WinDivertSharp;

/// <summary>
/// Static engine for Header Field Mutation (NAT).
/// Redirects outbound packets to the local proxy and rewrites inbound proxy responses
/// to appear as if they came from the original external server.
///
/// All port byte-swapping uses BinaryPrimitives.ReverseEndianness for clarity and performance
/// (compiles to a single BSWAP instruction on x64).
/// 
/// Purpose: Provides high-performance, allocation-free methods to overwrite IP addresses
/// and ports within raw WinDivert packet buffers.
/// 
/// Dependencies:
///   - WinDivertSharp
///   - System.Buffers.Binary
/// 
/// Side Effects:
///   - Modifies byte sequences directly in-memory via raw pointers.
///   - Automatically recalculates IPv4, TCP, and UDP hardware checksums.
/// </summary>
internal static class ProxyRouter
{
    private const uint LocalhostIp = 0x0100007F; // 127.0.0.1 in network byte order

    /// <summary>
    /// Rewrites outbound packet: DstAddr → 127.0.0.1, DstPort → proxyPort.
    /// 
    /// Inputs:
    ///   - buffer: The packet buffer to mutate.
    ///   - readLen: Total packet length.
    ///   - proxyPort: The destination port in host byte order.
    /// Side Effects: Modifies the IPv4/TCP headers in place and updates checksums.
    /// </summary>
    public static unsafe void MutateToProxy(WinDivertBuffer buffer, uint readLen, ref WinDivertAddress addr, ushort proxyPort)
    {
        WinDivertParseResult parseResult = WinDivert.WinDivertHelperParsePacket(buffer, readLen);

        if (parseResult.IPv4Header != null && parseResult.TcpHeader != null)
        {
            parseResult.IPv4Header->DstAddr = new System.Net.IPAddress(LocalhostIp);
            parseResult.TcpHeader->DstPort = BinaryPrimitives.ReverseEndianness(proxyPort);
            WinDivert.WinDivertHelperCalcChecksums(buffer, readLen, ref addr, 0);
        }
    }

    public static unsafe void MutateToClient(
        WinDivertBuffer buffer, 
        uint readLen, 
        ref WinDivertAddress addr,
        uint originalServerIp, 
        ushort originalServerPort)
    {
        WinDivertParseResult parseResult = WinDivert.WinDivertHelperParsePacket(buffer, readLen);

        if (parseResult.IPv4Header != null && parseResult.TcpHeader != null)
        {
            parseResult.IPv4Header->SrcAddr = new System.Net.IPAddress(originalServerIp);
            parseResult.TcpHeader->SrcPort = originalServerPort;
            WinDivert.WinDivertHelperCalcChecksums(buffer, readLen, ref addr, 0);
        }
    }

    public static unsafe void MutateUdpToProxy(WinDivertBuffer buffer, uint readLen, ref WinDivertAddress addr, ushort proxyPort)
    {
        WinDivertParseResult parseResult = WinDivert.WinDivertHelperParsePacket(buffer, readLen);

        if (parseResult.IPv4Header != null && parseResult.UdpHeader != null)
        {
            parseResult.IPv4Header->DstAddr = new System.Net.IPAddress(LocalhostIp);
            parseResult.UdpHeader->DstPort = BinaryPrimitives.ReverseEndianness(proxyPort);
            WinDivert.WinDivertHelperCalcChecksums(buffer, readLen, ref addr, 0);
        }
    }
}
