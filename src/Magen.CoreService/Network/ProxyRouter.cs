namespace Magen.CoreService.Network;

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
public static class ProxyRouter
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
    public static unsafe void MutateToProxy(WinDivertBuffer buffer, uint readLen, ushort proxyPort)
    {
        WinDivertParseResult parseResult = WinDivert.WinDivertHelperParsePacket(buffer, readLen);

        if (parseResult.IPv4Header != null && parseResult.TcpHeader != null)
        {
            parseResult.IPv4Header->DstAddr = LocalhostIp;
            parseResult.TcpHeader->DstPort = BinaryPrimitives.ReverseEndianness(proxyPort);
            WinDivert.WinDivertHelperCalcChecksums(buffer, readLen, ref parseResult, 0);
        }
    }

    /// <summary>
    /// Rewrites inbound proxy response: SrcAddr → originalServerIp, SrcPort → originalServerPort.
    /// Makes the browser believe the packet came from the real external server.
    /// 
    /// Inputs:
    ///   - buffer: The packet buffer to mutate.
    ///   - readLen: Total packet length.
    ///   - originalServerIp: The original IP in network byte order.
    ///   - originalServerPort: The original port in network byte order.
    /// Side Effects: Modifies the IPv4/TCP headers in place and updates checksums.
    /// </summary>
    public static unsafe void MutateToClient(
        WinDivertBuffer buffer, 
        uint readLen, 
        uint originalServerIp, 
        ushort originalServerPort)
    {
        WinDivertParseResult parseResult = WinDivert.WinDivertHelperParsePacket(buffer, readLen);

        if (parseResult.IPv4Header != null && parseResult.TcpHeader != null)
        {
            // originalServerIp/Port are already in network byte order (captured from the original packet header)
            // so no ReverseEndianness is needed here, unlike MutateToProxy which converts host-order ports.
            parseResult.IPv4Header->SrcAddr = originalServerIp;
            parseResult.TcpHeader->SrcPort = originalServerPort;
            WinDivert.WinDivertHelperCalcChecksums(buffer, readLen, ref parseResult, 0);
        }
    }

    /// <summary>
    /// Rewrites outbound UDP packet: DstAddr → 127.0.0.1, DstPort → proxyPort.
    /// Used for DNS redirection (port 53/853 → local DNS sinkhole).
    /// 
    /// Inputs:
    ///   - buffer: The UDP packet buffer to mutate.
    ///   - readLen: Total packet length.
    ///   - proxyPort: The destination port in host byte order.
    /// Side Effects: Modifies the IPv4/UDP headers in place and updates checksums.
    /// </summary>
    public static unsafe void MutateUdpToProxy(WinDivertBuffer buffer, uint readLen, ushort proxyPort)
    {
        WinDivertParseResult parseResult = WinDivert.WinDivertHelperParsePacket(buffer, readLen);

        if (parseResult.IPv4Header != null && parseResult.UdpHeader != null)
        {
            parseResult.IPv4Header->DstAddr = LocalhostIp;
            parseResult.UdpHeader->DstPort = BinaryPrimitives.ReverseEndianness(proxyPort);
            WinDivert.WinDivertHelperCalcChecksums(buffer, readLen, ref parseResult, 0);
        }
    }
}
