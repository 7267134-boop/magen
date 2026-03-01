namespace Magen.CoreService.Proxy;

using System;
using System.Net;
using System.Threading.Tasks;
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
    private ProxyServer? _proxyServer;
    private TransparentProxyEndPoint? _explicitEndPoint;

    public const int ProxyPort = 8080;

    public ProxyManager(ILogger<ProxyManager> logger)
    {
        _logger = logger;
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
            
            // This is where we will pass the DOM/HTML to the external AI module
            _logger.LogTrace("[Proxy] Intercepted HTML payload from {Url}. Length: {Length}", e.HttpClient.Request.Url, body.Length);
            
            // e.SetResponseBodyString(modifiedBody) could be used here to rewrite elements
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
