namespace Magen.CoreService.Proxy;

using System;
using System.Net;
using System.Threading.Tasks;
using Magen.CoreService.Network;
using Magen.CoreService.Pipeline;
using Magen.CoreService.Pipeline.Models;
using Microsoft.Extensions.Logging;
using Titanium.Web.Proxy;
using Titanium.Web.Proxy.EventArguments;
using Titanium.Web.Proxy.Models;

/// <summary>
/// Hosts the Titanium Web Proxy to handle SSL MITM and payload extraction.
/// </summary>
public class ProxyManager : IDisposable
{
    private readonly ILogger<ProxyManager> _logger;
    private readonly IPipelineOrchestrator _pipelineOrchestrator;
    private readonly ProcessCorrelationTable _correlationTable;
    private ProxyServer? _proxyServer;
    private TransparentProxyEndPoint? _explicitEndPoint;

    public const int ProxyPort = 8080;

    public ProxyManager(
        ILogger<ProxyManager> logger,
        IPipelineOrchestrator pipelineOrchestrator,
        ProcessCorrelationTable correlationTable)
    {
        _logger = logger;
        _pipelineOrchestrator = pipelineOrchestrator;
        _correlationTable = correlationTable;
    }

    public void Start()
    {
        _logger.LogInformation("Starting MITM Transparent Proxy on port {Port}...", ProxyPort);

        _proxyServer = new ProxyServer(userTrustRootCertificate: true);
        
        // Generate and trust root certificate on first run
        _proxyServer.CertificateManager.CreateRootCertificate();
        _proxyServer.CertificateManager.TrustRootCertificate(true);

        _proxyServer.BeforeRequest += OnRequest;
        _proxyServer.BeforeResponse += OnResponse;

        _explicitEndPoint = new TransparentProxyEndPoint(IPAddress.Loopback, ProxyPort, true)
        {
            // Use SNI to detect the target host
            GenericCertificateName = "localhost" 
        };

        _proxyServer.AddEndPoint(_explicitEndPoint);
        _proxyServer.Start();
        
        _logger.LogInformation("Proxy started successfully.");
    }

    private async Task OnRequest(object sender, SessionEventArgs e)
    {
        // Phase 4: Handle Background Processes / Exemptions here
        
        // Phase 6: Evasion Handling - WebSockets
        if (e.HttpClient.Request.UpgradeToWebSocket)
        {
            _logger.LogWarning("[Proxy] WebSocket connection initiated for {Url}. Currently ALLOWING without deep packet inspection.", e.HttpClient.Request.Url);
            // To block WebSockets entirely in the future:
            // e.Ok("<html><body>WebSocket Blocked</body></html>");
            // return;
        }

        // Let the request continue to the actual server
        await Task.CompletedTask;
    }

    private async Task OnResponse(object sender, SessionEventArgs e)
    {
        // Phase 4: Handle Load Management (Large files / Binary)
        var response = e.HttpClient.Response;
        
        bool isLargeFile = response.ContentLength > 15 * 1024 * 1024; // > 15 MB
        bool isBinaryType = false;
        
        if (response.ContentType != null)
        {
            string ct = response.ContentType.ToLowerInvariant();
            if (ct.Contains("application/octet-stream") || 
                ct.Contains("application/zip") ||
                ct.Contains("application/x-msdownload") ||
                ct.Contains("video/") ||
                ct.Contains("audio/"))
            {
                isBinaryType = true;
            }
        }

        if (isLargeFile || isBinaryType)
        {
            _logger.LogWarning("[Proxy] Stream Passthrough Mode activated for {Url}. Reason: (Large: {IsLarge}, Binary: {IsBinary})", e.HttpClient.Request.Url, isLargeFile, isBinaryType);
            // By NOT calling GetResponseBodyAsString, Titanium streams the bytes natively directly to the browser.
            return;
        }

        // Phase 3: Extract the Payload for text/html
        if (response.ContentType != null && 
            response.ContentType.Contains("text/html", StringComparison.OrdinalIgnoreCase))
        {
            string body = await e.GetResponseBodyAsString();
            
            _logger.LogTrace("[Proxy] Intercepted HTML payload from {Url}. Length: {Length}", e.HttpClient.Request.Url, body.Length);

            try
            {
                // Guard: Titanium Proxy endpoints can be null on failed TLS handshakes
                // or aborted connections. Explicit check avoids expensive NullReferenceException
                // stacktrace generation (~100x faster than try/catch on the hot path).
                if (e.ClientLocalEndPoint is not IPEndPoint clientEp || 
                    e.ClientRemoteEndPoint is not IPEndPoint serverEp)
                {
                    _logger.LogTrace("[Proxy] Incomplete session for {Url} — skipping Pipeline.", e.HttpClient.Request.Url);
                    return;
                }

                byte protocolTcp = 6; // TCP
            
                // GetAddressBytes() instead of deprecated IPAddress.Address (long),
                // which throws for IPv6. BitConverter.ToUInt32 reads first 4 bytes (IPv4).
                uint clientAddr = BitConverter.ToUInt32(clientEp.Address.GetAddressBytes(), 0);
                uint serverAddr = BitConverter.ToUInt32(serverEp.Address.GetAddressBytes(), 0);
                
                var tuple = new NetworkTuple(
                    clientAddr, 
                    serverAddr, 
                    (ushort)clientEp.Port, 
                    (ushort)serverEp.Port, 
                    protocolTcp);
                
                _correlationTable.TryGetProcessInfo(tuple, out uint pid, out bool isHeadless);

                // Create the FCO (Filtering Context Object) for the Pipeline
                var context = FilteringContextObject.Create(pid, e.HttpClient.Request.Url, isHeadless);

                // Execute the Data Pipeline
                var verdict = await _pipelineOrchestrator.ProcessHtmlPayloadAsync(context, body);

                // Enforce UVDM Directive
                EnforceVerdict(e, verdict);
            }
            catch (Exception ex)
            {
                // FAIL-OPEN: If the pipeline crashes, let the original content pass through
                // rather than hanging the user's browser. This prevents a bug in analysis
                // from becoming a full denial-of-service on the user's machine.
                _logger.LogError(ex, "[Proxy] Pipeline failed for {Url}. FAIL-OPEN: allowing original content.", e.HttpClient.Request.Url);
            }
        }
    }

    private void EnforceVerdict(SessionEventArgs e, UnifiedVerdictDataModel verdict)
    {
        switch (verdict.Directive)
        {
            case ActionDirective.Allow:
                _logger.LogTrace("[Proxy/Egress] Directive: ALLOW for {Url}", e.HttpClient.Request.Url);
                // Do nothing, the original bytes pass through
                break;
                
            case ActionDirective.BlockConnection:
                _logger.LogWarning("[Proxy/Egress] Directive: BLOCK for {Url}. Terminating connection.", e.HttpClient.Request.Url);
                // Hard block via Proxy
                e.Ok("<html><head><title>Magen Filter</title></head><body><h1>Connection Blocked by Magen</h1><p>This content was proactively blocked by the local security pipeline due to severe policy violation.</p></body></html>");
                break;
                
            case ActionDirective.RemoveNode:
            case ActionDirective.BlurNode:
                _logger.LogWarning("[Proxy/Egress] Directive: {Action} for {Url}. (Not implemented - requires Titanium DOM replacement engine). Allowing natively.", verdict.Directive, e.HttpClient.Request.Url);
                // FUTURE TODO: Implement body replacing using Titanium e.SetResponseBodyString()
                // string modifiedBody = DOM_Engine.ApplySurgicalChanges(body, verdict);
                // e.SetResponseBodyString(modifiedBody);
                break;
        }
    }

    public void Stop()
    {
        if (_proxyServer != null)
        {
             _logger.LogInformation("Stopping MITM Transparent Proxy...");
            _proxyServer.BeforeRequest -= OnRequest;
            _proxyServer.BeforeResponse -= OnResponse;
            _proxyServer.Stop();
            _proxyServer.Dispose();
            _proxyServer = null;
        }
    }

    public void Dispose()
    {
        Stop();
    }
}
