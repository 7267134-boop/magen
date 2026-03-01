namespace Magen.CoreService.Proxy;

using System;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

/// <summary>
/// A high-performance Local DNS Proxy. 
/// Intercepts DNS Queries mutated to localhost by WinDivert.
/// Acts as a Sinkhole for blacklisted adult domains, or forwards safe queries to 1.1.1.1.
/// (Implemented using Raw UDP for zero-dependency high-throughput, as an alternative/complement to DNS NuGet).
/// </summary>
public class DnsProxyManager : IDisposable
{
    private readonly ILogger<DnsProxyManager> _logger;
    private UdpClient? _udpListener;
    private UdpClient? _upstreamSocket; // Persistent upstream socket — avoids per-query allocation
    private CancellationTokenSource? _cts;
    private Task? _listenerTask;

    public const int DnsProxyPort = 53353; // Local listening port (avoiding standard 53 conflicts with Windows ICS)
    private readonly IPEndPoint _upstreamDns = new IPEndPoint(IPAddress.Parse("1.1.1.1"), 53); // Cloudflare

    public DnsProxyManager(ILogger<DnsProxyManager> logger)
    {
        _logger = logger;
    }

    public void Start()
    {
        _cts = new CancellationTokenSource();
        _udpListener = new UdpClient(new IPEndPoint(IPAddress.Loopback, DnsProxyPort));
        
        // Create a single persistent socket for upstream DNS queries.
        // Reusing one socket across all queries eliminates the overhead of
        // creating/binding/destroying a UdpClient on every DNS request.
        _upstreamSocket = new UdpClient();
        _upstreamSocket.Connect(_upstreamDns);
        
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

    private async Task HandleQueryAsync(byte[] queryBuffer, IPEndPoint clientEndPoint, CancellationToken token)
    {
        try
        {
            string domain = ParseDnsDomain(queryBuffer);
            _logger.LogTrace("[DNS Request] Intercepted query for: {Domain}", domain);

            // Hardcoded Fallback Blacklist Check (Sinkhole)
            if (domain.Contains("pornhub.com") || domain.Contains("xamster.com") || domain.Contains("adult"))
            {
                _logger.LogWarning("[DNS Sinkhole] BLOCKED query for: {Domain}. Returning 0.0.0.0", domain);
                byte[] nxDomainResponse = CreateSinkholeResponse(queryBuffer);
                await _udpListener!.SendAsync(nxDomainResponse, nxDomainResponse.Length, clientEndPoint);
                return;
            }

            // Forward to upstream DNS using the persistent socket.
            // Timeout via linked CancellationToken (3 seconds max).
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeoutCts.CancelAfter(3000);

            await _upstreamSocket!.SendAsync(queryBuffer, queryBuffer.Length);
            UdpReceiveResult upstreamResult = await _upstreamSocket.ReceiveAsync(timeoutCts.Token);

            // Relay upstream response back to the original client
            await _udpListener!.SendAsync(upstreamResult.Buffer, upstreamResult.Buffer.Length, clientEndPoint);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Failed to resolve DNS query.");
        }
    }

    /// <summary>
    /// Parses the requested domain name from a raw DNS UDP payload.
    /// </summary>
    private string ParseDnsDomain(byte[] buffer)
    {
        if (buffer.Length < 13) return string.Empty;

        int position = 12; // Skip 12-byte DNS Header
        StringBuilder domain = new StringBuilder();

        while (position < buffer.Length)
        {
            int length = buffer[position++];
            if (length == 0) break;

            // Guard against malformed packets with label length exceeding buffer
            if (position + length > buffer.Length) break;

            if (domain.Length > 0) domain.Append('.');
            
            domain.Append(Encoding.UTF8.GetString(buffer, position, length));
            position += length;
        }

        return domain.ToString().ToLowerInvariant();
    }

    /// <summary>
    /// Constructs a spoofed DNS response pointing to 0.0.0.0.
    /// </summary>
    private byte[] CreateSinkholeResponse(byte[] request)
    {
        // Copy original request to formulate response
        byte[] response = new byte[request.Length + 16];
        Buffer.BlockCopy(request, 0, response, 0, request.Length);

        // Modify Header for Response
        response[2] = 0x81; // Standard query response, No error
        response[3] = 0x80;
        
        // Answer Count = 1
        response[6] = 0x00;
        response[7] = 0x01;

        // Append Answer Record (Pointer to question name, Type A, Class IN, TTL, Length 4, IP 0.0.0.0)
        int offset = request.Length;
        response[offset++] = 0xC0; // Pointer
        response[offset++] = 0x0C; // To offset 12 (Question)
        
        response[offset++] = 0x00; // Type A
        response[offset++] = 0x01;
        
        response[offset++] = 0x00; // Class IN
        response[offset++] = 0x01;
        
        response[offset++] = 0x00; // TTL (60 seconds)
        response[offset++] = 0x00;
        response[offset++] = 0x00;
        response[offset++] = 0x3C;
        
        response[offset++] = 0x00; // Data Length (4 bytes for IPv4)
        response[offset++] = 0x04;
        
        // IP Address (0.0.0.0)
        response[offset++] = 0x00;
        response[offset++] = 0x00;
        response[offset++] = 0x00;
        response[offset++] = 0x00;

        return response;
    }

    public void Stop()
    {
        if (_cts != null && !_cts.IsCancellationRequested)
        {
            _cts.Cancel();
            _udpListener?.Close();
            _upstreamSocket?.Close();
            _listenerTask?.Wait(2000);
            _cts.Dispose();
            _logger.LogInformation("DNS Sinkhole Proxy stopped.");
        }
    }

    public void Dispose()
    {
        Stop();
        _udpListener?.Dispose();
        _upstreamSocket?.Dispose();
    }
}
