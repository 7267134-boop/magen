namespace Magen.CoreService.Proxy;

using System;
using System.Net;
using System.Threading.Tasks;
using Magen.CoreService.Network;
using Magen.CoreService.Pipeline;
using Magen.CoreService.Pipeline.Models;
using Magen.CoreService.Pipeline.Tdl;
using Microsoft.Extensions.Logging;
using Titanium.Web.Proxy;
using Titanium.Web.Proxy.EventArguments;
using Titanium.Web.Proxy.Models;

/// <summary>
/// Hosts the Titanium Web Proxy to handle SSL MITM communication and payload extraction.
/// 
/// Purpose: Serves as the transparent gateway that unwraps encrypted HTTPS traffic,
/// extracting plaintext HTML payloads for the analytical pipeline, and enforcing
/// the pipeline's verdicts.
/// 
/// Dependencies:
/// - Titanium.Web.Proxy
/// - IPipelineOrchestrator
/// - ProcessCorrelationTable
/// 
/// Side Effects:
/// - Generates and trusts a local root certificate on the host machine.
/// - Mutates returning network streams based on unified pipeline verdicts.
/// - Terminates connections actively in a fail-closed sequence on critical errors.
/// </summary>
public sealed class ProxyManager : IDisposable
{
    private readonly ILogger<ProxyManager> _logger;
    private readonly IPipelineOrchestrator _pipelineOrchestrator;
    private readonly ProcessCorrelationTable _correlationTable;
    private ProxyServer? _proxyServer;
    private TransparentProxyEndPoint? _transparentEndPoint;

    public const int ProxyPort = 8080;

    // Root CA thumbprint pinning. If set, the service refuses to start if the cert is missing/mismatched.
    // Leave empty for development mode (auto-generates and trusts a root cert).
    private const string PinnedRootCaThumbprint = ""; // TODO: Set via installer/config in production

    public ProxyManager(
        ILogger<ProxyManager> logger,
        IPipelineOrchestrator pipelineOrchestrator,
        ProcessCorrelationTable correlationTable)
    {
        _logger = logger;
        _pipelineOrchestrator = pipelineOrchestrator;
        _correlationTable = correlationTable;
    }

    /// <summary>
    /// Initializes and starts the transparent MITM proxy server.
    /// 
    /// Purpose: Generates trust certificates and binds the proxy endpoints.
    /// Side Effects: Modifies OS certificate store (trusts root cert), opens TCP listening port 8080.
    /// </summary>
    public void Start()
    {
        _logger.LogInformation("Starting MITM Transparent Proxy on port {Port}...", ProxyPort);

        _proxyServer = new ProxyServer(userTrustRootCertificate: true);
        
        if (!string.IsNullOrEmpty(PinnedRootCaThumbprint))
        {
            // Production mode: load pinned cert from machine store, refuse to start if missing
            var store = new System.Security.Cryptography.X509Certificates.X509Store(
                System.Security.Cryptography.X509Certificates.StoreName.Root,
                System.Security.Cryptography.X509Certificates.StoreLocation.LocalMachine);
            store.Open(System.Security.Cryptography.X509Certificates.OpenFlags.ReadOnly);
            var certs = store.Certificates.Find(
                System.Security.Cryptography.X509Certificates.X509FindType.FindByThumbprint,
                PinnedRootCaThumbprint, validOnly: false);
            store.Close();

            if (certs.Count == 0)
                throw new InvalidOperationException(
                    $"Pinned root CA certificate (thumbprint: {PinnedRootCaThumbprint}) not found in LocalMachine\\Root store. " +
                    "Provision it via the installer before starting the service.");

            _proxyServer.CertificateManager.RootCertificate = certs[0];
            _logger.LogInformation("Loaded pinned root CA certificate: {Thumbprint}", PinnedRootCaThumbprint);
        }
        else
        {
            // Development mode: auto-generate and trust (existing behavior, with warning)
            _logger.LogWarning("[Proxy] No pinned root CA thumbprint configured. Auto-generating root cert (DEV MODE ONLY).");
            _proxyServer.CertificateManager.CreateRootCertificate();
            _proxyServer.CertificateManager.TrustRootCertificate(true);
        }

        _proxyServer.BeforeRequest += OnRequest;
        _proxyServer.BeforeResponse += OnResponse;

        _transparentEndPoint = new TransparentProxyEndPoint(IPAddress.Loopback, ProxyPort, true)
        {
            // Use SNI to detect the target host
            GenericCertificateName = "localhost" 
        };

        _proxyServer.AddEndPoint(_transparentEndPoint);
        _proxyServer.Start();
        
        _logger.LogInformation("Proxy started successfully.");
    }

    /// <summary>
    /// Event handler intercepting outgoing HTTP/HTTPS requests before they hit the upstream server.
    /// 
    /// Purpose: Blocks unauthorized protocols (like WebSockets) or performs early evasive actions.
    /// Inputs:
    ///   - sender: The ProxyServer instance.
    ///   - e: The session event arguments containing the request.
    /// </summary>
    private async Task OnRequest(object sender, SessionEventArgs e)
    {
        // Phase 4: Handle Background Processes / Exemptions here
        
        // Phase 6: Evasion Handling - WebSockets
        if (e.HttpClient.Request.UpgradeToWebSocket)
        {
            _logger.LogWarning("[Proxy] WebSocket connection initiated for {Url}. BLOCKING as deep packet inspection is not supported for WS yet.", e.HttpClient.Request.Url);
            e.Ok("<html><head><title>Magen Filter</title></head><body><h1>WebSocket Blocked</h1><p>WebSocket connections are proactively blocked by Magen security policy.</p></body></html>");
            return;
        }

        // Let the request continue to the actual server
        await Task.CompletedTask;
    }

    /// <summary>
    /// Event handler intercepting incoming HTTP/HTTPS responses from the upstream server.
    /// 
    /// Purpose: Implements load management (skipping large/binary files) and extracts
    /// text/html payloads for deep packet inspection via the Pipeline Orchestrator.
    /// 
    /// Errors/Exceptions: Catches all exceptions to enforce a Fail-Closed network block.
    /// </summary>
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
            // Size-capped inspection to prevent OOM from maliciously large payloads
            const int MaxInspectionBytes = 2 * 1024 * 1024; // 2 MB cap
            byte[] bodyBytes = await e.GetResponseBody();
            if (bodyBytes.Length > MaxInspectionBytes)
            {
                _logger.LogWarning("[Proxy] HTML payload exceeds inspection cap ({Len} bytes). Truncating to {Max} bytes.", bodyBytes.Length, MaxInspectionBytes);
                bodyBytes = bodyBytes[..MaxInspectionBytes];
            }
            string body = System.Text.Encoding.UTF8.GetString(bodyBytes);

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
                
                _correlationTable.TryGetProcessInfoBySource(clientAddr, (ushort)clientEp.Port, protocolTcp, out uint pid, out bool isHeadless);

                // Create the FCO (Filtering Context Object) for the Pipeline
                var context = FilteringContextObject.Create(pid, e.HttpClient.Request.Url, isHeadless);

                // Execute the Data Pipeline
                var verdict = await _pipelineOrchestrator.ProcessHtmlPayloadAsync(context, body);

                // Enforce UVDM Directive
                EnforceVerdict(e, body, verdict);
            }
            catch (Exception ex)
            {
                // ╔══════════════════════════════════════════════════════════════════╗
                // ║ DESIGN DECISION: FAIL-CLOSED at the proxy layer.                  ║
                // ║                                                                    ║
                // ║ This aligns with the rigid security mandate. An unhandled          ║
                // ║ exception in the inspection pipeline could allow an attacker       ║
                // ║ to bypass the filter entirely with a specially crafted payload.    ║
                // ║ Any error must drop the traffic rather than pass it uninspected.   ║
                // ╚══════════════════════════════════════════════════════════════════╝
                _logger.LogError(ex, "[Proxy] Pipeline failed for {Url}. FAIL-CLOSED: blocking content due to critical error.", e.HttpClient.Request.Url);
                e.Ok("<html><head><title>Magen Filter</title></head><body><h1>Connection Blocked by Magen</h1><p>This content was proactively blocked because the local security pipeline encountered a critical error during inspection. This Fail-Closed mechanism protects against targeted evasion attacks.</p></body></html>");
            }
        }
    }

    /// <summary>
    /// Enforces the analytical verdict returned by the pipeline by mutating the proxy response.
    /// 
    /// Inputs:
    ///   - e: The proxy session.
    ///   - body: The original HTML payload.
    ///   - verdict: The UVDM directive indicating the required action (Allow/Block/Remove).
    /// Side Effects: May prematurely close the socket (Block) or overwrite the response body (Remove).
    /// </summary>
    private void EnforceVerdict(SessionEventArgs e, string body, UnifiedVerdictDataModel verdict)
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
                _logger.LogWarning("[Proxy/Egress] Directive: {Action} for {Url}. Applying surgical DOM modification. Targets: {Count}", 
                    verdict.Directive, e.HttpClient.Request.Url, verdict.TargetDomNodeIds.Count);
                
                string modifiedBody = ApplySurgicalModification(body, verdict);
                e.SetResponseBodyString(modifiedBody);
                break;
        }
    }

    /// <summary>
    /// Applies surgical DOM modifications using both:
    ///   1. StreamingRewriter — strips targeted elements from the HTML body
    ///   2. CssInjector — injects CSS/JS to hide elements and monitor SPA re-renders
    /// 
    /// Inputs:
    ///   - body: The raw HTML payload.
    ///   - verdict: The directive containing targeted data-magen-id strings.
    /// Returns: The mutated HTML string.
    /// </summary>
    private string ApplySurgicalModification(string body, UnifiedVerdictDataModel verdict)
    {
        // Build an ActionableDirective for CssInjector
        var directive = new ActionableDirective
        {
            PrimaryAction = verdict.Directive,
            TargetNodeIds = new System.Collections.Generic.List<string>(verdict.TargetDomNodeIds)
        };

        // Phase 1: Strip targeted elements from the raw HTML
        var rewriter = new StreamingRewriter(_logger, verdict.TargetDomNodeIds);
        string stripped = rewriter.ProcessChunk(body);

        // Phase 2: Inject CSS/JS for SPA resilience (handles dynamic re-renders)
        string cssOverride = CssInjector.GenerateSurgicalCssOverride(directive);
        if (!string.IsNullOrEmpty(cssOverride))
        {
            // Inject before </head> if present, otherwise before </body>
            int headClose = stripped.IndexOf("</head>", StringComparison.OrdinalIgnoreCase);
            if (headClose != -1)
            {
                stripped = stripped.Insert(headClose, cssOverride);
            }
            else
            {
                int bodyClose = stripped.IndexOf("</body>", StringComparison.OrdinalIgnoreCase);
                if (bodyClose != -1)
                    stripped = stripped.Insert(bodyClose, cssOverride);
                else
                    stripped += cssOverride; // Fallback: append at end
            }
        }

        return stripped;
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
