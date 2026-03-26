namespace Magen.Traffic;

using System;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using WinDivertSharp;
using Magen.Traffic.Proxy;

/// <summary>
/// Intercepts traffic at WINDIVERT_LAYER_NETWORK.
/// Captures outbound packets for proxy routing and QUIC/DNS enforcement,
/// and inbound packets from the local proxy for Reverse NAT restoration.
///
/// Purpose: Performs low-level packet mutations and policy enforcement (like blocking QUIC)
/// before packets leave or enter the network adapter.
/// 
/// Dependencies:
///   - WinDivertSharp
///   - ProcessCorrelationTable
///   - ProxyRouter
/// 
/// Side Effects:
///   - Drops packets permanently to enforce FAIL-CLOSED and QUIC drops.
///   - Modifies packet headers and recalculates checksums in-memory.
/// </summary>
internal class NetworkInterceptor : IDisposable
{
    private readonly ILogger<NetworkInterceptor> _logger;
    private readonly ProcessCorrelationTable _correlationTable;
    private IntPtr _divertHandle = IntPtr.Zero;
    private volatile bool _stopped;

    /// <summary>
    /// Reverse NAT table. Maps the browser's local socket identity to the original server endpoint.
    /// Key = (SrcAddr, SrcPort, Protocol) — uniquely identifies the browser connection.
    /// Value = (OriginalDstIp, OriginalDstPort) — the real server that was replaced by 127.0.0.1:8080.
    ///
    /// BYTE ORDER CONVENTION: All IP addresses and ports in this table are stored in
    /// NETWORK byte order (big-endian), as read directly from WinDivert packet headers.
    /// No host-order conversion is performed. ProxyRouter methods handle endianness
    /// internally when writing host-order constants (e.g., ProxyPort → ReverseEndianness).
    ///
    /// Using a full tuple key prevents collisions when ephemeral ports are reused
    /// by different processes or across TIME_WAIT recycling.
    /// </summary>
    private readonly ConcurrentDictionary<NatKey, NatEntry> _reverseNatTable = new();

    private const uint LocalhostIpNetworkOrder = 0x0100007F; // 127.0.0.1 in network byte order

    /// <summary>
    /// Identifies a browser socket for Reverse NAT lookup.
    /// </summary>
    private readonly record struct NatKey(uint SrcAddr, ushort SrcPort, byte Protocol);

    /// <summary>
    /// The original server endpoint that was replaced during outbound mutation.
    /// </summary>
    private readonly record struct NatEntry(uint OriginalDstIp, ushort OriginalDstPort, DateTime EstablishedAt);

    private readonly Timer _reverseNatEvictionTimer;
    private readonly TimeSpan _reverseNatTtl = TimeSpan.FromMinutes(5);

    public NetworkInterceptor(ILogger<NetworkInterceptor> logger, ProcessCorrelationTable correlationTable)
    {
        _logger = logger;
        _correlationTable = correlationTable;
        
        // Start periodic eviction timer for the Reverse NAT table
        _reverseNatEvictionTimer = new Timer(EvictStaleReverseNat, null, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(1));
    }

    /// <summary>
    /// Opens the WinDivert handle and starts the capture loop.
    /// Returns the background capture Task so the caller can observe completion/faults.
    /// 
    /// Inputs:
    ///   - cancellationToken: Controls the lifetime of the capture loop.
    /// Returns: A background Task representing the capture loop.
    /// Errors/Exceptions:
    ///   - InvalidOperationException: Thrown if WinDivert driver fails to open or filter is invalid.
    /// </summary>
    /// <exception cref="InvalidOperationException">Thrown if WinDivert fails to open.</exception>
    public Task Start(CancellationToken cancellationToken)
    {
        // Intercept:
        //   1. ALL outbound TCP and UDP traffic (for proxy routing, QUIC drop, DNS redirect)
        //   2. Inbound TCP from local proxy port (for Reverse NAT — restore original server IP)
        string filter = $"(outbound and (tcp or udp)) or (inbound and tcp.SrcPort == {ProxyManager.ProxyPort})";

        _divertHandle = WinDivert.WinDivertOpen(filter, WinDivertLayer.Network, 0, 0);

        if (_divertHandle == IntPtr.Zero || _divertHandle == new IntPtr(-1))
        {
            int error = Marshal.GetLastWin32Error();
            throw new InvalidOperationException(
                $"Failed to open WinDivert handle for Network Layer. Win32 Error: {error} (0x{error:X8})");
        }

        _logger.LogInformation("Network Interceptor (Network Layer) started successfully.");
        return Task.Run(() => CaptureLoop(cancellationToken), cancellationToken);
    }

    private unsafe void CaptureLoop(CancellationToken token)
    {
        using var packetBuffer = new WinDivertBuffer();

        while (!token.IsCancellationRequested && !_stopped)
        {
            try
            {
                WinDivertAddress addr = new WinDivertAddress();
                uint readLen = 0;
                if (WinDivert.WinDivertRecv(_divertHandle, packetBuffer, ref addr, ref readLen))
                {
                    HandleNetworkPacket(packetBuffer, readLen, ref addr);
                }
            }
            catch (Exception ex)
            {
                // Suppress expected errors during shutdown — closing the handle
                // from Stop() causes WinDivertRecv to throw intentionally.
                if (!token.IsCancellationRequested && !_stopped)
                    _logger.LogError(ex, "Error receiving packet in Network Layer.");
            }
        }

        _logger.LogInformation("Network Interceptor stopped.");
    }

    /// <summary>
    /// Evaluates an intercepted packet, performs PID correlation, mutates headers for proxy routing,
    /// or restores headers via Reverse NAT.
    /// 
    /// Inputs:
    ///   - buffer: Raw packet buffer.
    ///   - readLen: Length of intercepted packet.
    ///   - addr: WinDivert metadata address.
    /// Side Effects: Mutates the TCP/UDP/IPv4 headers. Re-injects the packet to the OS network stack.
    /// Errors/Exceptions: Swallows all exceptions to drop the packet, enforcing Fail-Closed.
    /// </summary>
    private unsafe void HandleNetworkPacket(WinDivertBuffer buffer, uint readLen, ref WinDivertAddress addr)
    {
        try
        {
            WinDivertParseResult parseResult = WinDivert.WinDivertHelperParsePacket(buffer, readLen);

            if (parseResult.IPv4Header == null)
            {
                ReinjectPacket(buffer, readLen, ref addr);
                return;
            }

            byte protocol = parseResult.IPv4Header->Protocol;
#pragma warning disable CS0618
            uint srcAddress = (uint)parseResult.IPv4Header->SrcAddr.Address;
            uint dstAddress = (uint)parseResult.IPv4Header->DstAddr.Address;
#pragma warning restore CS0618

            ushort srcPort = 0;
            ushort dstPort = 0;

            if (parseResult.TcpHeader != null)
            {
                srcPort = BinaryPrimitives.ReverseEndianness(parseResult.TcpHeader->SrcPort);
                dstPort = BinaryPrimitives.ReverseEndianness(parseResult.TcpHeader->DstPort);
            }
            else if (parseResult.UdpHeader != null)
            {
                srcPort = BinaryPrimitives.ReverseEndianness(parseResult.UdpHeader->SrcPort);
                dstPort = BinaryPrimitives.ReverseEndianness(parseResult.UdpHeader->DstPort);
            }

            // ─── INBOUND PATH: Reverse NAT for proxy responses ───
            if (srcAddress == LocalhostIpNetworkOrder && parseResult.TcpHeader != null)
            {
                var natKey = new NatKey(dstAddress, dstPort, protocol);
                if (_reverseNatTable.TryGetValue(natKey, out var original))
                {
                    ProxyRouter.MutateToClient(buffer, readLen, ref addr, original.OriginalDstIp, original.OriginalDstPort);
                    _logger.LogTrace("Reverse NAT: rewrote inbound proxy response for port {Port}.", dstPort);
                }
                ReinjectPacket(buffer, readLen, ref addr);
                return;
            }

            // ─── OUTBOUND PATH ───
            // Skip loopback traffic to avoid recursive proxy loops
            if (srcAddress == LocalhostIpNetworkOrder || dstAddress == LocalhostIpNetworkOrder)
            {
                ReinjectPacket(buffer, readLen, ref addr);
                return;
            }

            var tuple = new NetworkTuple(srcAddress, dstAddress, srcPort, dstPort, protocol);

            // Phase 6: QUIC Kill — universally drop UDP port 443
            if ((dstPort == 443 || srcPort == 443) && parseResult.UdpHeader != null)
            {
                _logger.LogTrace("Dropped QUIC (UDP {Port}) packet to force TCP fallback.", dstPort);
                return; // DROP — do not reinject
            }

            // Phase 7: DNS Redirect — universally redirect port 53/853 to local DNS proxy
            if (parseResult.UdpHeader != null && (dstPort == 53 || dstPort == 853))
            {
                _logger.LogTrace("Intercepted DNS query (UDP {Port}). Routing to internal DNS Sinkhole.", dstPort);
                ProxyRouter.MutateUdpToProxy(buffer, readLen, ref addr, DnsProxyManager.DnsProxyPort);
                // Checksum is already recalculated inside MutateUdpToProxy — no need to recalculate here
                ReinjectPacket(buffer, readLen, ref addr);
                return;
            }

            // Phase 3 & 4: Process Correlation & Fast-Path
            if (_correlationTable.TryGetProcessInfo(tuple, out uint pid, out bool isHeadless))
            {
                if (isHeadless)
                {
                    _logger.LogTrace("Fast-pathing OUTBOUND for HEADLESS PID: {Pid}.", pid);
                }
                else
                {
                    // UI-visible process → route HTTP/HTTPS to transparent proxy
                    if (parseResult.TcpHeader != null && (dstPort == 443 || dstPort == 80))
                    {
                        _logger.LogTrace("Routing outbound for UI PID: {Pid} to Proxy.", pid);

                        // Store original destination in Reverse NAT table before mutation
                        var natKey = new NatKey(srcAddress, srcPort, protocol);
                        _reverseNatTable[natKey] = new NatEntry(dstAddress, dstPort, DateTime.UtcNow);

                        ProxyRouter.MutateToProxy(buffer, readLen, ref addr, ProxyManager.ProxyPort);
                    }
                }
            }
            else
            {
                _logger.LogTrace("Packet with NO PID mapping. Tuple: {Tuple}", tuple);
            }

            ReinjectPacket(buffer, readLen, ref addr);
        }
        catch (Exception ex)
        {
            // Phase 6: Fail-Closed — swallow the packet on any error
            _logger.LogError(ex, "CRITICAL ERROR during packet logic. Packet DROPPED (Fail-Closed).");
        }
    }

    private void ReinjectPacket(WinDivertBuffer buffer, uint readLen, ref WinDivertAddress addr)
    {
        uint writeLen = 0;
        WinDivert.WinDivertSend(_divertHandle, buffer, readLen, ref addr, ref writeLen);
    }

    private void EvictStaleReverseNat(object? state)
    {
        int evicted = 0;
        DateTime cutoff = DateTime.UtcNow - _reverseNatTtl;
        foreach (var kvp in _reverseNatTable)
        {
            if (kvp.Value.EstablishedAt < cutoff)
            {
                if (_reverseNatTable.TryRemove(kvp.Key, out _))
                    evicted++;
            }
        }
        if (evicted > 0)
        {
            _logger.LogDebug("Evicted {Count} stale entries from Reverse NAT table.", evicted);
        }
    }

    /// <summary>
    /// Stops the capture loop by closing the WinDivert handle.
    /// WinDivertRecv is a blocking call — closing the handle from an external thread
    /// is the canonical way to unblock it, causing WinDivertRecv to fail immediately.
    /// </summary>
    public void Stop()
    {
        _stopped = true;
        if (_divertHandle != IntPtr.Zero && _divertHandle != new IntPtr(-1))
        {
            WinDivert.WinDivertClose(_divertHandle);
            _divertHandle = IntPtr.Zero;
        }
    }

    public void Dispose()
    {
        _reverseNatEvictionTimer.Dispose();
        Stop();
    }
}
