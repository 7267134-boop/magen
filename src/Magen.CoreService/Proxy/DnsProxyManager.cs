namespace Magen.CoreService.Proxy;

using System;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

/// <summary>
/// A high-performance Local DNS Proxy implemented over Raw UDP.
/// 
/// Purpose: Intercepts DNS queries forcibly mutated to localhost by the NetworkInterceptor.
/// Acts as a Sinkhole for domains flagged by localized blacklists or external intelligence,
/// while forwarding safe queries uninhibITED to upstream resolvers (e.g., Cloudflare).
/// 
/// Dependencies:
///   - System.Net.Sockets.UdpClient
/// 
/// Side Effects:
///   - Creates spoofed DNS responses claiming restricted domains reside at 0.0.0.0 or ::
///   - Binds to UDP port 53353 on the loopback adapter.
/// </summary>
public class DnsProxyManager : IDisposable
{
    private readonly ILogger<DnsProxyManager> _logger;
    private UdpClient? _udpListener;
    private CancellationTokenSource? _cts;
    private Task? _listenerTask;

    public const int DnsProxyPort = 53353; // Local listening port (avoiding standard 53 conflicts with Windows ICS)
    private readonly IPEndPoint _upstreamDns = new IPEndPoint(IPAddress.Parse("1.1.1.1"), 53); // Cloudflare

    public DnsProxyManager(ILogger<DnsProxyManager> logger)
    {
        _logger = logger;
    }

    /// <summary>
    /// Starts the background UDP listener thread.
    /// 
    /// Side Effects: Opens a UDP socket on Loopback:53353 and spawns a long-running Task.
    /// </summary>
    public void Start()
    {
        _cts = new CancellationTokenSource();
        _udpListener = new UdpClient(new IPEndPoint(IPAddress.Loopback, DnsProxyPort));
        
        _listenerTask = Task.Run(() => ListenAsync(_cts.Token), _cts.Token);
        
        _logger.LogInformation("DNS Sinkhole Proxy started on 127.0.0.1:{Port}", DnsProxyPort);
    }

    private async Task ListenAsync(CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            try
            {
                UdpReceiveResult result = await _udpListener!.ReceiveAsync(token);
                _ = Task.Run(() => HandleQueryAsync(result.Buffer, result.RemoteEndPoint, token), token);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                if (!token.IsCancellationRequested)
                {
                    _logger.LogError(ex, "Error receiving DNS query.");
                }
            }
        }
    }

    /// <summary>
    /// Parses an incoming DNS query buffer, determines sinkhole necessity, and responds.
    /// 
    /// Inputs:
    ///   - queryBuffer: The raw UDP byte array containing the DNS question.
    ///   - clientEndPoint: The local endpoint of the querying process (translated by WinDivert).
    ///   - token: Cancellation token.
    /// </summary>
    private async Task HandleQueryAsync(byte[] queryBuffer, IPEndPoint clientEndPoint, CancellationToken token)
    {
        try
        {
            string domain = ParseDnsDomain(queryBuffer);
            _logger.LogTrace("[DNS Request] Intercepted query for: {Domain}", domain);

            // PLACEHOLDER: Hardcoded fallback blacklist for early development.
            // This will be replaced by the DNS Reputation filtering stage (IFilteringStage)
            // which loads a comprehensive, configurable domain blacklist.
            if (domain.Contains("pornhub.com") || domain.Contains("xhamster.com") || domain.Contains("adult"))
            {
                _logger.LogWarning("[DNS Sinkhole] BLOCKED query for: {Domain}. Returning 0.0.0.0", domain);
                byte[] nxDomainResponse = CreateSinkholeResponse(queryBuffer);
                await _udpListener!.SendAsync(nxDomainResponse, nxDomainResponse.Length, clientEndPoint);
                return;
            }

            // Forward to upstream DNS using a per-query socket.
            // Each query gets its own UdpClient to prevent response cross-contamination
            // when multiple concurrent DNS queries are in flight (UDP is connectionless,
            // so a shared socket's ReceiveAsync could pick up another query's response).
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeoutCts.CancelAfter(3000);

            using var upstreamSocket = new UdpClient();
            upstreamSocket.Connect(_upstreamDns);
            await upstreamSocket.SendAsync(queryBuffer, queryBuffer.Length);
            UdpReceiveResult upstreamResult = await upstreamSocket.ReceiveAsync(timeoutCts.Token);

            // Relay upstream response back to the original client
            await _udpListener!.SendAsync(upstreamResult.Buffer, upstreamResult.Buffer.Length, clientEndPoint);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Failed to resolve DNS query. Returning SERVFAIL.");
            try
            {
                byte[] servfail = CreateServFailResponse(queryBuffer);
                await _udpListener!.SendAsync(servfail, servfail.Length, clientEndPoint);
            }
            catch (Exception sendEx)
            {
                _logger.LogDebug(sendEx, "Failed to send SERVFAIL response.");
            }
        }
    }

    /// <summary>
    /// Parses the requested domain name from a raw DNS UDP payload.
    /// 
    /// Inputs:
    ///   - buffer: The raw DNS query packet.
    /// Returns: The extracted domain string in lower-case invariant format.
    /// Errors/Exceptions: Contains safety bounds to prevent malformed packet out-of-range exceptions.
    /// </summary>
    private string ParseDnsDomain(byte[] buffer)
    {
        if (buffer.Length < 13) return string.Empty;

        int position = 12; // Skip 12-byte DNS Header
        StringBuilder domain = new StringBuilder();

        while (position < buffer.Length)
        {
            int length = buffer[position];
            if (length == 0) break;

            // DNS compression pointer (RFC 1035 §4.1.4): top 2 bits set → pointer, not label
            if ((length & 0xC0) == 0xC0) break;

            // RFC 1035 §2.3.4: labels are limited to 63 octets
            if (length > 63) break;

            position++; // Advance past the length byte

            // Guard against malformed packets with label length exceeding buffer
            if (position + length > buffer.Length) break;

            if (domain.Length > 0) domain.Append('.');
            
            domain.Append(Encoding.UTF8.GetString(buffer, position, length));
            position += length;
        }

        return domain.ToString().ToLowerInvariant();
    }

    /// <summary>
    /// Constructs a SERVFAIL DNS response (RCODE=2) to return on internal errors.
    /// Prevents the client from hanging until timeout.
    /// </summary>
    private byte[] CreateServFailResponse(byte[] request)
    {
        if (request.Length < 12) return request;
        byte[] response = new byte[request.Length];
        Buffer.BlockCopy(request, 0, response, 0, request.Length);
        response[2] = 0x81; // Standard query response
        response[3] = 0x82; // RCODE = 2 (SERVFAIL)
        response[6] = 0x00; response[7] = 0x00; // No Answers
        return response;
    }

    /// <summary>
    /// Constructs a spoofed DNS response pointing to 0.0.0.0 for A, :: for AAAA, or NXDOMAIN for others.
    /// 
    /// Inputs:
    ///   - request: The original DNS query packet.
    /// Returns: A newly allocated byte array representing a DNS answer packet.
    /// </summary>
    private byte[] CreateSinkholeResponse(byte[] request)
    {
        // Malformed packet guard — DNS header is 12 bytes minimum
        if (request.Length < 12) return request;

        // Find QTYPE to determine response type
        int position = 12;
        while (position < request.Length)
        {
            int len = request[position];
            if (len == 0)
            {
                position++;
                break;
            }
            if ((len & 0xC0) == 0xC0)
            {
                position += 2;
                break;
            }
            position += len + 1;
        }

        if (position + 2 > request.Length) return request;
        
        int qType = (request[position] << 8) | request[position + 1];

        if (qType == 1) // A
        {
            byte[] response = new byte[request.Length + 16];
            Buffer.BlockCopy(request, 0, response, 0, request.Length);

            response[2] = 0x81; // Standard query response, No error
            response[3] = 0x80;
            response[6] = 0x00; response[7] = 0x01; // Answer Count = 1

            int offset = request.Length;
            response[offset++] = 0xC0; response[offset++] = 0x0C; // Pointer to question name
            response[offset++] = 0x00; response[offset++] = 0x01; // Type A
            response[offset++] = 0x00; response[offset++] = 0x01; // Class IN
            response[offset++] = 0x00; response[offset++] = 0x00;
            response[offset++] = 0x00; response[offset++] = 0x3C; // TTL 60
            response[offset++] = 0x00; response[offset++] = 0x04; // Data Length 4
            response[offset++] = 0x00; response[offset++] = 0x00;
            response[offset++] = 0x00; response[offset++] = 0x00; // IP 0.0.0.0
            return response;
        }
        else if (qType == 28) // AAAA
        {
            byte[] response = new byte[request.Length + 28];
            Buffer.BlockCopy(request, 0, response, 0, request.Length);

            response[2] = 0x81; response[3] = 0x80;
            response[6] = 0x00; response[7] = 0x01;

            int offset = request.Length;
            response[offset++] = 0xC0; response[offset++] = 0x0C;
            response[offset++] = 0x00; response[offset++] = 0x1C; // Type AAAA
            response[offset++] = 0x00; response[offset++] = 0x01;
            response[offset++] = 0x00; response[offset++] = 0x00;
            response[offset++] = 0x00; response[offset++] = 0x3C;
            response[offset++] = 0x00; response[offset++] = 0x10; // Data Length 16
            for (int i = 0; i < 16; i++) response[offset++] = 0x00; // IP ::
            return response;
        }
        else // Others -> NXDOMAIN
        {
            byte[] response = new byte[request.Length];
            Buffer.BlockCopy(request, 0, response, 0, request.Length);
            response[2] = 0x81; response[3] = 0x83; // Standard query response, NXDOMAIN
            response[6] = 0x00; response[7] = 0x00; // No Answers
            return response;
        }
    }

    public void Stop()
    {
        if (_cts != null && !_cts.IsCancellationRequested)
        {
            _cts.Cancel();
            _udpListener?.Close();
            _listenerTask?.Wait(2000);
            _cts.Dispose();
            _logger.LogInformation("DNS Sinkhole Proxy stopped.");
        }
    }

    public void Dispose()
    {
        Stop();
        _udpListener?.Dispose();
    }
}
