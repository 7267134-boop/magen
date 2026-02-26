namespace Magen.CoreService.Network;

using System;
using WinDivertSharp;
using WinDivertSharp.WinAPI;

/// <summary>
/// Helper for Header Mutation (NAT).
/// Redirects designated outbound packets to the local proxy and returning packets back to the original client.
/// </summary>
public static class ProxyRouter
{
    private const uint LocalhostIp = 0x0100007F; // 127.0.0.1 in network byte order

    // Mappings between real server endpoints and the local port the proxy uses for that connection.
    // In a full implementation, Titanium Web Proxy handles returning traffic differently depending on NAT,
    // but WinDivert requires us to "reverse" the NAT when traffic comes from the Proxy back to the User.
    // Memory Cache / ConcurrentDictionary normally needed here. 
    
    public static unsafe void MutateToProxy(WinDivertBuffer buffer, uint readLen, ushort proxyPort)
    {
        WinDivertParseResult parseResult = WinDivert.WinDivertHelperParsePacket(buffer, readLen);

        if (parseResult.IPv4Header != null && parseResult.TcpHeader != null)
        {
            // 1. Change Destination IP to 127.0.0.1
            parseResult.IPv4Header->DstAddr = LocalhostIp;
            
            // 2. Change Destination Port to Proxy Port
            uint originalPort = parseResult.TcpHeader->DstPort;
            // Endianness flip for port
            ushort newPortBytes = (ushort)(((proxyPort & 0xFF) << 8) | ((proxyPort & 0xFF00) >> 8));
            parseResult.TcpHeader->DstPort = newPortBytes;

            // 3. Recalculate Checksums (Crucial to avoid packet drop)
            WinDivert.WinDivertHelperCalcChecksums(buffer, readLen, ref parseResult, 0);
        }
    }

    public static unsafe void MutateToClient(
        WinDivertBuffer buffer, 
        uint readLen, 
        uint originalServerIp, 
        ushort originalServerPort)
    {
        WinDivertParseResult parseResult = WinDivert.WinDivertHelperParsePacket(buffer, readLen);

        // When the proxy responds to the requesting browser, it looks like it's coming from 127.0.0.1.
        // We must fool the browser into thinking it's coming from the actual external server.
        
        if (parseResult.IPv4Header != null && parseResult.TcpHeader != null)
        {
            // 1. Change Source IP back to Original Server IP
            parseResult.IPv4Header->SrcAddr = originalServerIp;
            
            // 2. Change Source Port back to Original Server Port
            parseResult.TcpHeader->SrcPort = originalServerPort;

            // 3. Recalculate Checksums
            WinDivert.WinDivertHelperCalcChecksums(buffer, readLen, ref parseResult, 0);
        }
    }

    public static unsafe void MutateUdpToProxy(WinDivertBuffer buffer, uint readLen, ushort proxyPort)
    {
        WinDivertParseResult parseResult = WinDivert.WinDivertHelperParsePacket(buffer, readLen);

        if (parseResult.IPv4Header != null && parseResult.UdpHeader != null)
        {
            // 1. Change Destination IP to 127.0.0.1
            parseResult.IPv4Header->DstAddr = LocalhostIp;
            
            // 2. Change Destination Port to our local DNS Proxy Port
            uint originalPort = parseResult.UdpHeader->DstPort;
            // Endianness flip for port
            ushort newPortBytes = (ushort)(((proxyPort & 0xFF) << 8) | ((proxyPort & 0xFF00) >> 8));
            parseResult.UdpHeader->DstPort = newPortBytes;

            // 3. Recalculate Checksums
            WinDivert.WinDivertHelperCalcChecksums(buffer, readLen, ref parseResult, 0);
        }
    }
}
