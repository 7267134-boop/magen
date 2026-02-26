namespace Magen.CoreService.Network;

using System;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using WinDivertSharp;
using Magen.CoreService.Proxy;

/// <summary>
/// Intercepts traffic at WINDIVERT_LAYER_NETWORK.
/// Purpose: To capture actual network packets, correlate their 5-tuple against the ProcessCorrelationTable,
/// log the PID mapping (Phase 2), and optionally re-inject them.
/// </summary>
public class NetworkInterceptor
{
    private readonly ILogger<NetworkInterceptor> _logger;
    private readonly ProcessCorrelationTable _correlationTable;
    private IntPtr _divertHandle = IntPtr.Zero;

    public NetworkInterceptor(ILogger<NetworkInterceptor> logger, ProcessCorrelationTable correlationTable)
    {
        _logger = logger;
        _correlationTable = correlationTable;
    }

    public void Start(CancellationToken cancellationToken)
    {
        // Intercept outbound TCP and UDP traffic (we will proxy HTTPS/DNS later)
        // outbound meaning we catch it before it leaves the machine.
        string filter = "outbound and (tcp or udp)";
        
        // WINDIVERT_LAYER_NETWORK = 0
        // We do not use SNIFF here because in Phase 3 we will be modifying these packets 
        // to route them to the local proxy. WinDivert blocks them until we re-inject.
        _divertHandle = WinDivert.WinDivertOpen(filter, WinDivertLayer.Network, 0, 0);

        if (_divertHandle == IntPtr.Zero || _divertHandle == new IntPtr(-1))
        {
            _logger.LogError("Failed to open WinDivert handle for Network Layer.");
            return;
        }

        _logger.LogInformation("Network Interceptor (Network Layer) started successfully.");

        // We launch a dedicated task to handle these packets. Because we are blocking traffic
        // until we process it, this needs to be incredibly fast.
        Task.Run(() => CaptureLoop(cancellationToken), cancellationToken);
    }

    private unsafe void CaptureLoop(CancellationToken token)
    {
        // Maximum IP packet size is 65535 bytes
        using var packetBuffer = new WinDivertBuffer();

        while (!token.IsCancellationRequested)
        {
            try
            {
                if (WinDivert.WinDivertRecv(_divertHandle, packetBuffer, out WinDivertAddress addr, out uint readLen))
                {
                    HandleNetworkPacket(packetBuffer, readLen, ref addr);
                }
            }
            catch (Exception ex)
            {
                if (!token.IsCancellationRequested)
                {
                    _logger.LogError(ex, "Error receiving packet in Network Layer.");
                }
            }
        }

        WinDivert.WinDivertClose(_divertHandle);
        _logger.LogInformation("Network Interceptor stopped.");
    }

    private unsafe void HandleNetworkPacket(WinDivertBuffer buffer, uint readLen, ref WinDivertAddress addr)
    {
        try
        {
            // Parse the raw packet to extract IP and TCP/UDP headers
            WinDivertParseResult parseResult = WinDivert.WinDivertHelperParsePacket(buffer, readLen);

            if (parseResult.IPv4Header != null)
            {
                byte protocol = parseResult.IPv4Header->Protocol;
                uint srcAddress = parseResult.IPv4Header->SrcAddr;
                uint dstAddress = parseResult.IPv4Header->DstAddr;
                
                ushort srcPort = 0;
                ushort dstPort = 0;

                if (parseResult.TcpHeader != null)
                {
                    srcPort = parseResult.TcpHeader->SrcPort;
                    dstPort = parseResult.TcpHeader->DstPort;
                }
                else if (parseResult.UdpHeader != null)
                {
                    srcPort = parseResult.UdpHeader->SrcPort;
                    dstPort = parseResult.UdpHeader->DstPort;
                }

                // Exclude loopback/localhost traffic to avoid recursive proxy loops
                if (srcAddress == 0x7F000001 || dstAddress == 0x7F000001)
                {
                    ReinjectPacket(buffer, readLen, ref addr);
                    return;
                }

                NetworkTuple tuple = new NetworkTuple(srcAddress, dstAddress, srcPort, dstPort, protocol);

                // Phase 3 & 4: Process Correlation & Fast-Path
                if (_correlationTable.TryGetProcessInfo(tuple, out uint pid, out bool isHeadless))
                {
                    if (isHeadless)
                    {
                        // Phase 4: Headless processes bypass HTTP Proxy
                        _logger.LogTrace($"[NetworkInterceptor] Fast-Pathing OUTBOUND packet for HEADLESS PID: {pid}. Tuple: {tuple}");

                        // Phase 6 & 7 applied to headless too (System DNS & QUIC limits)
                        if (dstPort == 443 || srcPort == 443)
                        {
                            _logger.LogTrace($"[NetworkInterceptor] Dropped QUIC (UDP 443) packet to force TCP fallback.");
                            return; // DROP
                        }

                        if (dstPort == 53) // Outbound DNS Query
                        {
                            _logger.LogTrace($"[NetworkInterceptor] Intercepted DNS Query (UDP 53). Routing to internal DNS Sinkhole.");
                            ProxyRouter.MutateUdpToProxy(buffer, readLen, DnsProxyManager.DnsProxyPort);
                            
                            WinDivert.WinDivertHelperCalcChecksums(buffer, readLen, ref parseResult, 0);
                            ReinjectPacket(buffer, readLen, ref addr);
                            return;
                        }
                    }
                    else
                    {
                        // UI-Visible process -> Route HTTP to Proxy
                        _logger.LogTrace($"[NetworkInterceptor] Routing outbound packet for UI-Visible PID: {pid}. Tuple: {tuple} to Proxy.");
                        
                        // Let's filter TCP 443/80
                        if (parseResult.TcpHeader != null && (dstPort == 443 || dstPort == 80))
                        {
                            ProxyRouter.MutateToProxy(buffer, readLen, ProxyManager.ProxyPort);
                        }
                    }
                }
                else
                {
                    // Unmapped traffic flows normally
                    _logger.LogTrace($"Packet with NO PID mapping. Tuple: {tuple}");
                }
            }

            // Must re-inject the packet to resume network flow (potentially modified)
            ReinjectPacket(buffer, readLen, ref addr);
        }
        catch (Exception ex)
        {
            // Phase 6: Application Error State (Fail-Closed)
            // If anything goes wrong in calculation, we swallow the packet. It's better to break
            // a single page load than allow an uninspected packet to reach the destination via crash-open.
            _logger.LogError(ex, "[NetworkInterceptor] CRITICAL ERROR during packet logic. Packet DROPPED (Fail-Closed).");
        }
    }
    
    private void ReinjectPacket(WinDivertBuffer buffer, uint readLen, ref WinDivertAddress addr)
    {
        WinDivert.WinDivertSend(_divertHandle, buffer, readLen, ref addr, out uint writeLen);
    }
}
