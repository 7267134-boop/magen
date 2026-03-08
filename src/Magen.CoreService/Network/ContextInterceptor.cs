namespace Magen.CoreService.Network;

using System;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using WinDivertSharp;
using WinDivertSharp.WinAPI;
using Magen.CoreService.SystemLayer;

/// <summary>
/// Intercepts traffic at WINDIVERT_LAYER_SOCKET.
/// Purpose: To associate a NetworkTuple (5-tuple) with the originating Process ID (PID).
/// This runs highly efficiently without modifying traffic.
/// 
/// Dependencies:
///   - WinDivertSharp
///   - ProcessCorrelationTable
///   - ProcessAnalyzer
/// 
/// Side Effects:
///   - Opens a kernel-level socket sniffing handle.
///   - Populates the shared correlation table with process data.
/// </summary>
public class ContextInterceptor : IDisposable
{
    private readonly ILogger<ContextInterceptor> _logger;
    private readonly ProcessCorrelationTable _correlationTable;
    private readonly ProcessAnalyzer _processAnalyzer;
    private IntPtr _divertHandle = IntPtr.Zero;
    private volatile bool _stopped;

    public ContextInterceptor(ILogger<ContextInterceptor> logger, ProcessCorrelationTable correlationTable, ProcessAnalyzer processAnalyzer)
    {
        _logger = logger;
        _correlationTable = correlationTable;
        _processAnalyzer = processAnalyzer;
    }

    /// <summary>
    /// Opens the WinDivert handle and starts the capture loop.
    /// Returns the background capture Task so the caller can observe completion/faults.
    /// 
    /// Inputs:
    ///   - cancellationToken: Token to gracefully terminate the sniff loop.
    /// Returns: A background Task executing the capture loop.
    /// Errors/Exceptions:
    ///   - InvalidOperationException: Thrown if WinDivert fails to open.
    /// </summary>
    /// <exception cref="InvalidOperationException">Thrown if WinDivert fails to open.</exception>
    public Task Start(CancellationToken cancellationToken)
    {
        // Intercept all socket connect/bind events
        string filter = "true"; // Match everything at the socket layer
        
        // WINDIVERT_LAYER_SOCKET = 2
        // WINDIVERT_FLAG_RECV_ONLY = 1 (we only need to read the events, no need to modify or block)
        // WINDIVERT_FLAG_SNIFF = 2 (observe only, do not block the packet from continuing)
        _divertHandle = WinDivert.WinDivertOpen(filter, WinDivertLayer.Socket, 0, WinDivertOpenFlags.Sniff | WinDivertOpenFlags.RecvOnly);

        if (_divertHandle == IntPtr.Zero || _divertHandle == new IntPtr(-1))
        {
            int error = Marshal.GetLastWin32Error();
            throw new InvalidOperationException(
                $"Failed to open WinDivert handle for Socket Layer. Win32 Error: {error} (0x{error:X8})");
        }

        _logger.LogInformation("Context Interceptor (Socket Layer) started successfully.");

        return Task.Run(() => CaptureLoop(cancellationToken), cancellationToken);
    }

    private unsafe void CaptureLoop(CancellationToken token)
    {
        // Buffer for reading socket events. Socket events aren't actual payloads,
        // they are relatively small structures.
        using var packetBuffer = new WinDivertBuffer();

        while (!token.IsCancellationRequested && !_stopped)
        {
            try
            {
                if (WinDivert.WinDivertRecv(_divertHandle, packetBuffer, out WinDivertAddress addr, out uint readLen))
                {
                    HandleSocketEvent(ref addr);
                }
            }
            catch (Exception ex)
            {
                // Suppress expected errors during shutdown — closing the handle causes
                // WinDivertRecv to throw, which is our intentional unblock mechanism.
                if (!token.IsCancellationRequested && !_stopped)
                {
                    _logger.LogError(ex, "Error receiving packet in Socket Layer.");
                }
            }
        }

        _logger.LogInformation("Context Interceptor stopped.");
    }

    /// <summary>
    /// Processes a single socket event from WinDivert.
    /// 
    /// Inputs:
    ///   - addr: The WinDivert address struct containing socket metadata.
    /// Side Effects: Calls the ProcessAnalyzer and inserts data into the CorrelationTable.
    /// </summary>
    private void HandleSocketEvent(ref WinDivertAddress addr)
    {
        // We only care about IPv4 for Phase 2
        
        // The WinAPI struct varies slightly depending on the exact version,
        // but WinDivertAddress contains the ProcessId, Protocol, and IP info for socket events.
        
        // Extract 5 tuple. Because it's an event, we read the Socket struct from the address.
        var socketAddr = addr.Socket;
        
        // Exclude loopback/localhost traffic to avoid recursive proxy loops
        // WinDivert socket layer uses network byte order: 127.0.0.1 = 0x0100007F
        if (socketAddr.LocalAddr[0] == 0x0100007F || socketAddr.RemoteAddr[0] == 0x0100007F)
            return;

        NetworkTuple tuple = new NetworkTuple(
            srcAddr: socketAddr.LocalAddr[0],
            dstAddr: socketAddr.RemoteAddr[0],
            srcPort: socketAddr.LocalPort,
            dstPort: socketAddr.RemotePort,
            protocol: socketAddr.Protocol
        );

        // Record the process ID
        uint pid = socketAddr.ProcessId;
        
        if (pid > 0 && pid != 4) // Ignore System Process
        {
            // Phase 4: UI Visibility Check
            bool isHeadless = !_processAnalyzer.HasVisibleWindow(pid);
            
            _correlationTable.RegisterProcess(tuple, pid, isHeadless);
        }
    }

    /// <summary>
    /// Closes the WinDivert handle to unblock the capture loop.
    /// WinDivertRecv is a blocking call — the only way to wake it up
    /// is to close the handle from an external thread, which causes
    /// WinDivertRecv to return with an error immediately.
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
        Stop();
    }
}
