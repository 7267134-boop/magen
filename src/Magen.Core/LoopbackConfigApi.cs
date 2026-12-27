namespace Magen.Core;

using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Shared;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// LOOPBACK CONFIG &amp; AUDIT API (v2.6.2 Hardened Release).
/// Minimal HTTP server bound to 127.0.0.1 ONLY:
///   OPTIONS /api/config | /api/audit/recent | /api/auth/* -> strict loopback CORS preflight (204)
///   GET  /api/config       -> current dynamic-filtering.json (defaults when absent)
///   PUT  /api/config       -> validate + clamp + ATOMIC MGC2 AES-256-GCM rewrite + runtime sync
///   GET  /api/audit/recent -> recent blocked domains from VisitHistoryCache (?n=1..500)
///   GET/POST /api/auth/*   -> authenticated password setup, change, and RSA-2048/offline-key recovery
/// </summary>
internal sealed class LoopbackConfigApi : BackgroundService
{
    private const int MaxHeaderBytes = 16 * 1024;
    private const int MaxDomainListItems = 250;
    private const int MaxDomainLength = 253;
    private static readonly byte[] HeaderTerminator = "\r\n\r\n"u8.ToArray();

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        ReadCommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false,
        WriteIndented = true,
    };

    private readonly ILogger<LoopbackConfigApi> _logger;
    private readonly ConfigApiOptions _opts;
    private const int MaxConcurrentConnections = 16;
    private readonly VisitHistoryCache? _history;
    private readonly IUnifiedPolicyProvider? _policyProvider;
    private readonly DynamicListStore? _dynamicLists;
    private readonly ResourceGovernor? _governor;
    private readonly IShardedVerdictStore? _verdictStore;
    private readonly DpapiMachineSecretStore? _secretStore;
    private readonly RsaRecoveryChallengeVerifier? _rsaRecovery;
    private readonly RuntimeUpdatePolicyGate? _updateGate;
    private readonly byte[]? _configEncryptionKey32;
    private static readonly byte[] ConfigMagicHeader = "MGC2"u8.ToArray();
    private static readonly byte[] ConfigAad = "magen:v2.6.2:config:v2"u8.ToArray();
    private readonly SemaphoreSlim _connGate = new(MaxConcurrentConnections, MaxConcurrentConnections);
    private readonly string _tokenFilePath;
    private readonly byte[] _sessionTokenUtf8;
    private readonly object _writeLock = new();
    private readonly object _listenerGate = new();
    private readonly TamperEvidentAuditChain _auditChain;
    // LOW-07 (SCR-20261226-21): Store SHA-256 token hashes and verify via CryptographicOperations.FixedTimeEquals.
    private readonly ConcurrentDictionary<string, (byte[] Hash, DateTimeOffset ExpiresUtc)> _unlockSessions = new(StringComparer.Ordinal);
    private static readonly TimeSpan UnlockSessionTtl = TimeSpan.FromMinutes(5);
    private static readonly int MaxUnlockSessions = 64;
    private readonly ConcurrentDictionary<int, Task> _activeHandlers = new();
    private int _nextHandlerId;
    private int _disposed;
    private readonly string? _uiDirectoryOverride;
    private readonly string? _calibrationFileOverride;
    private readonly IInterceptionEngine? _interceptionEngine;
    private readonly TextScoringEngine? _textScoringEngine;
    private readonly Func<byte[], byte[], bool>? _calibrationSigVerifier;
    private readonly bool _requireConfigEncryption;
    private readonly int _bindMaxAttempts;
    private readonly int _bindBaseDelayMs;
    private volatile bool _isListening;
    private volatile string? _lastBindError;
    private TcpListener? _listener;
    private CancellationTokenSource? _shutdownCts;

    internal string SessionToken { get; }
    internal TamperEvidentAuditChain AuditChain => _auditChain;
    internal bool IsListening => _isListening;
    internal string? LastBindError => _lastBindError;

    [ActivatorUtilitiesConstructor]
    public LoopbackConfigApi(
        IOptions<ConfigApiOptions> opts,
        ILogger<LoopbackConfigApi> logger,
        VisitHistoryCache? history = null,
        IUnifiedPolicyProvider? policyProvider = null,
        DynamicListStore? dynamicLists = null,
        ResourceGovernor? governor = null,
        IShardedVerdictStore? verdictStore = null,
        DpapiMachineSecretStore? secretStore = null,
        RsaRecoveryChallengeVerifier? rsaRecovery = null,
        RuntimeUpdatePolicyGate? updateGate = null,
        TamperEvidentAuditChain? auditChain = null,
        IInterceptionEngine? interceptionEngine = null,
        TextScoringEngine? textScoringEngine = null)
        : this(
            opts,
            logger,
            tokenFilePath: null,
            history: history,
            policyProvider: policyProvider,
            dynamicLists: dynamicLists,
            governor: governor,
            verdictStore: verdictStore,
            secretStore: secretStore,
            rsaRecovery: rsaRecovery,
            updateGate: updateGate,
            configEncryptionKey32: secretStore?.TryGetOrCreateConfigEncryptionKey32(),
            auditChain: auditChain,
            interceptionEngine: interceptionEngine,
            textScoringEngine: textScoringEngine,
            requireConfigEncryption: true)
    {
    }

    internal LoopbackConfigApi(
        IOptions<ConfigApiOptions> opts,
        ILogger<LoopbackConfigApi> logger,
        string? tokenFilePath,
        VisitHistoryCache? history = null,
        IUnifiedPolicyProvider? policyProvider = null,
        DynamicListStore? dynamicLists = null,
        ResourceGovernor? governor = null,
        IShardedVerdictStore? verdictStore = null,
        DpapiMachineSecretStore? secretStore = null,
        RsaRecoveryChallengeVerifier? rsaRecovery = null,
        RuntimeUpdatePolicyGate? updateGate = null,
        byte[]? configEncryptionKey32 = null,
        TamperEvidentAuditChain? auditChain = null,
        string? uiDirectoryOverride = null,
        string? calibrationFileOverride = null,
        IInterceptionEngine? interceptionEngine = null,
        TextScoringEngine? textScoringEngine = null,
        Func<byte[], byte[], bool>? calibrationSigVerifier = null,
        bool requireConfigEncryption = false,
        int bindMaxAttempts = 5,
        int bindBaseDelayMs = 200)
    {
        _opts = opts.Value;
        _auditChain = auditChain ?? new TamperEvidentAuditChain(secretStore?.TryGetOrCreateAuditHmacKey32());
        _uiDirectoryOverride = uiDirectoryOverride;
        _calibrationFileOverride = calibrationFileOverride;
        _interceptionEngine = interceptionEngine;
        _textScoringEngine = textScoringEngine;
        _calibrationSigVerifier = calibrationSigVerifier;
        _requireConfigEncryption = requireConfigEncryption;
        _bindMaxAttempts = Math.Clamp(bindMaxAttempts, 1, 10);
        _bindBaseDelayMs = Math.Clamp(bindBaseDelayMs, 1, 5000);
        _logger = logger;
        _history = history;
        _policyProvider = policyProvider;
        _dynamicLists = dynamicLists;
        _governor = governor;
        _verdictStore = verdictStore;
        _secretStore = secretStore;
        _rsaRecovery = rsaRecovery;
        _updateGate = updateGate;
        _configEncryptionKey32 = configEncryptionKey32 is { Length: 32 } ? (byte[])configEncryptionKey32.Clone() : null;
        _tokenFilePath = tokenFilePath ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Magen", "state", "ui-session.token");

        SessionToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        _sessionTokenUtf8 = Encoding.UTF8.GetBytes(SessionToken);
    }

    /// <summary>Dashboard payload schema (ui/index.html snapshot shape).</summary>
    internal sealed record UpdatePreferences(
        bool StrictZeroOutboundMode = false,
        bool AutoCheckVersionUpdates = false,
        bool AutoUpdateDnsDatabases = true,
        int DnsRefreshIntervalHours = 24,
        bool AutoUpdateDictionariesAndModels = false,
        string? RecoveryPortalUrl = null);

    internal sealed record DashboardConfig(
        int Intensity,
        ResourceLimits Resources,
        string Failsafe,
        string[]? Whitelist = null,
        string[]? Blacklist = null,
        UpdatePreferences? Updates = null);

    internal sealed record ResourceLimits(
        int HistoryMb, int ScoreCacheMb, int WhitelistKb, int BlacklistKb, int DiskCacheMb = 1024);

    /// <summary>
    /// Hydrates persisted dynamic-filtering.json (plaintext or MGC2 encrypted) into live runtime stores on startup.
    /// </summary>
    /// <remarks>
    /// What/How/Why (CORE-06): Ensures user-saved Intensity, StrictZeroOutboundMode, DiskCacheMb,
    /// ResourceGovernor budgets, and personal Whitelist/Blacklist survive service restarts without rewriting disk.
    /// </remarks>
    internal void HydratePersistedConfig()
    {
        try
        {
            var path = ResolveConfigPath();
            if (!File.Exists(path))
                return;

            var json = LoadConfigJson();
            var cfg = JsonSerializer.Deserialize<DashboardConfig>(json, JsonOpts);
            if (cfg is null || cfg.Resources is null)
                return;

            var clampedIntensity = Math.Clamp(cfg.Intensity, 0, 100);
            // LOW-09 (SCR-20261226-21): Preserve valid persisted domains when a single entry is corrupt or list exceeds cap.
            var wlNorm = SanitizePersistedDomainListLenient(cfg.Whitelist, "whitelist");
            var blNorm = SanitizePersistedDomainListLenient(cfg.Blacklist, "blacklist");
            var normalized = cfg with
            {
                Intensity = clampedIntensity,
                Failsafe = "closed",
                Resources = cfg.Resources with
                {
                    HistoryMb = Math.Clamp(cfg.Resources.HistoryMb, 1, 65536),
                    ScoreCacheMb = Math.Clamp(cfg.Resources.ScoreCacheMb, 1, 65536),
                    WhitelistKb = Math.Clamp(cfg.Resources.WhitelistKb, 1, 65536),
                    BlacklistKb = Math.Clamp(cfg.Resources.BlacklistKb, 1, 65536),
                    DiskCacheMb = Math.Clamp(cfg.Resources.DiskCacheMb, 0, 4096)
                },
                Whitelist = wlNorm,
                Blacklist = blNorm
            };

            SyncRuntimeStores(normalized);
            _logger.LogInformation(
                "Hydrated persisted config on startup (intensity={Intensity}, diskCacheMb={DiskMb}, wl={Wl}, bl={Bl}).",
                normalized.Intensity, normalized.Resources.DiskCacheMb, normalized.Whitelist!.Length, normalized.Blacklist!.Length);
        }
        catch (Exception ex) when (ex is IOException or JsonException or CryptographicException or UnauthorizedAccessException)
        {
            _logger.LogWarning(ex, "Startup config hydration skipped; using compiled defaults.");
        }
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        HydratePersistedConfig();

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        _shutdownCts = linkedCts;
        var loopCt = linkedCts.Token;

        // What/How/Why (SCR-20261223-12, MED-21):
        // - What: Hardens loopback API socket binding against port-squatting and transient port contention.
        // - How: Sets ExclusiveAddressUse = true (blocking SO_REUSEADDR hijacks on Windows) and wraps
        //   _listener.Start() in a bounded exponential-backoff retry loop catching SocketException.
        //   If all attempts fail, records tamper/audit telemetry and returns cleanly instead of crashing Host.
        // - Why: Unhandled SocketException in BackgroundService.ExecuteAsync previously terminated the
        //   entire MagenCore service when port 8099 was temporarily occupied or squatted.
        bool bound = false;
        Exception? lastBindEx = null;
        for (int attempt = 1; attempt <= _bindMaxAttempts && !loopCt.IsCancellationRequested; attempt++)
        {
            var candidate = new TcpListener(IPAddress.Loopback, _opts.Port);
            try
            {
                try { candidate.Server.ExclusiveAddressUse = true; }
                catch (SocketException) { /* best-effort on platforms where option is unsupported */ }

                candidate.Start();
                bool cancelledDuringBind;
                lock (_listenerGate)
                {
                    cancelledDuringBind = Volatile.Read(ref _disposed) != 0 || loopCt.IsCancellationRequested;
                    if (!cancelledDuringBind)
                    {
                        _listener = candidate;
                        _isListening = true;
                        _lastBindError = null;
                    }
                }
                if (cancelledDuringBind)
                {
                    try { candidate.Stop(); } catch { /* ignore */ }
                    return;
                }
                try
                {
                    PersistSessionToken();
                }
                catch
                {
                    TryDeleteSessionToken();
                    lock (_listenerGate)
                    {
                        _isListening = false;
                        try { _listener?.Stop(); } catch (ObjectDisposedException) { }
                        _listener = null;
                    }
                    throw;
                }
                if (Volatile.Read(ref _disposed) != 0 || loopCt.IsCancellationRequested)
                {
                    TryDeleteSessionToken();
                    lock (_listenerGate)
                    {
                        _isListening = false;
                        try { _listener?.Stop(); } catch (ObjectDisposedException) { }
                        _listener = null;
                    }
                    return;
                }
                bound = true;
                break;
            }
            catch (SocketException ex)
            {
                lastBindEx = ex;
                _lastBindError = ex.Message;
                try { candidate.Stop(); } catch { /* ignore */ }
                _logger.LogWarning(
                    ex,
                    "Loopback API bind attempt {Attempt}/{Max} on 127.0.0.1:{Port} failed (SocketError={Error}).",
                    attempt, _bindMaxAttempts, _opts.Port, ex.SocketErrorCode);

                if (attempt < _bindMaxAttempts)
                {
                    int delayMs = Math.Min(5000, _bindBaseDelayMs * (1 << (attempt - 1)));
                    try { await Task.Delay(delayMs, loopCt).ConfigureAwait(false); }
                    catch (OperationCanceledException) { return; }
                }
            }
        }

        if (!bound)
        {
            _isListening = false;
            _lastBindError = lastBindEx?.Message ?? "Failed to bind loopback API listener";
            MagenTelemetry.Tamper("loopback-api-port-bind-failed");
            _auditChain.Append("SYSTEM", "loopback-bind-failed", $"Port {_opts.Port} unavailable after {_bindMaxAttempts} attempts: {_lastBindError}");
            _logger.LogError(
                lastBindEx,
                "Loopback API could not bind 127.0.0.1:{Port} after {Max} attempts; continuing MagenCore without loopback UI listener.",
                _opts.Port, _bindMaxAttempts);
            return;
        }

        _logger.LogInformation(
            "Authenticated Loopback API listening on http://127.0.0.1:{Port}/api/config, /api/audit/recent, and /api/auth/*",
            _opts.Port);

        try
        {
            while (!loopCt.IsCancellationRequested)
            {
                TcpListener? activeListener;
                lock (_listenerGate) { activeListener = _listener; }
                if (activeListener is null) break;

                TcpClient client;
                try { client = await activeListener.AcceptTcpClientAsync(loopCt).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
                catch (ObjectDisposedException) { break; }
                catch (SocketException ex)
                {
                    // CORE-18: Transient accept socket faults must not permanently kill the loopback API.
                    _logger.LogWarning(ex, "Loopback API accept fault; retrying.");
                    try { await Task.Delay(50, loopCt).ConfigureAwait(false); }
                    catch (OperationCanceledException) { break; }
                    continue;
                }

                // BUG-19: Bound concurrent connections via SemaphoreSlim(16) to prevent ThreadPool exhaustion.
                bool gateAcquired = false;
                try
                {
                    gateAcquired = Volatile.Read(ref _disposed) == 0 && _connGate.Wait(0);
                }
                catch (ObjectDisposedException)
                {
                    client.Dispose();
                    break;
                }
                if (!gateAcquired)
                {
                    client.Dispose();
                    continue;
                }
                int handlerId = Interlocked.Increment(ref _nextHandlerId);
                var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                _activeHandlers[handlerId] = tcs.Task;
                _ = Task.Run(async () =>
                {
                    try { await HandleAsync(client, loopCt).ConfigureAwait(false); }
                    finally
                    {
                        _activeHandlers.TryRemove(handlerId, out _);
                        tcs.TrySetResult();
                        try { _connGate.Release(); }
                        catch (ObjectDisposedException) { }
                    }
                }, CancellationToken.None);
            }
        }
        finally
        {
            lock (_listenerGate)
            {
                _isListening = false;
                try { _listener?.Stop(); } catch (ObjectDisposedException) { }
                _listener = null;
            }
            TryDeleteSessionToken();
        }
    }

    public override async Task StopAsync(CancellationToken ct)
    {
        try { _shutdownCts?.Cancel(); } catch (ObjectDisposedException) { }
        lock (_listenerGate) { _isListening = false; try { _listener?.Stop(); } catch (ObjectDisposedException) { } _listener = null; }
        TryDeleteSessionToken();
        await base.StopAsync(ct).ConfigureAwait(false);
        var pending = _activeHandlers.Values.ToArray();
        if (pending.Length > 0)
        {
            try
            {
                await Task.WhenAny(Task.WhenAll(pending), Task.Delay(TimeSpan.FromSeconds(2), ct))
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) { }
        }
    }

    public override void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        try { _shutdownCts?.Cancel(); } catch (ObjectDisposedException) { }
        lock (_listenerGate) { _isListening = false; try { _listener?.Stop(); } catch (ObjectDisposedException) { } _listener = null; }
        _connGate.Dispose();
        base.Dispose();
    }

    // -- Per-boot session token persistence (SYSTEM + Admins ACL) --

    internal void PersistSessionToken()
    {
        try
        {
            var dir = Path.GetDirectoryName(_tokenFilePath)!;
            // BUG-15: Create/lock directory with SYSTEM+Administrators ACL BEFORE writing temp token file (zero TOCTOU).
            EnsureLockedDirectory(dir);

            var tmp = $"{_tokenFilePath}.{Guid.NewGuid():N}.tmp";
            try
            {
                File.WriteAllText(tmp, SessionToken, new UTF8Encoding(false));
                if (File.Exists(_tokenFilePath))
                    File.Replace(tmp, _tokenFilePath, destinationBackupFileName: null);
                else
                    File.Move(tmp, _tokenFilePath);
            }
            catch
            {
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { /* best-effort */ }
                throw;
            }

            ApplyTokenFileAcl(_tokenFilePath);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to persist UI session token at {Path}.", _tokenFilePath);
        }
    }

    private static void EnsureLockedDirectory(string dir)
        => SecureDirectoryAcl.EnsureSystemOnlyDirectory(dir);

    private static void ApplyTokenFileAcl(string filePath)
        => SecureDirectoryAcl.EnsureSystemOnlyFile(filePath);

    private void TryDeleteSessionToken()
    {
        try
        {
            if (File.Exists(_tokenFilePath))
                File.Delete(_tokenFilePath);
        }
        catch (IOException) { /* best-effort cleanup on shutdown */ }
        catch (UnauthorizedAccessException) { /* best-effort */ }
    }

    internal bool IsValidToken(string? candidate)
    {
        if (string.IsNullOrWhiteSpace(candidate))
            return false;

        var candidateBytes = Encoding.UTF8.GetBytes(candidate.Trim());
        if (candidateBytes.Length != _sessionTokenUtf8.Length)
            return false;

        return CryptographicOperations.FixedTimeEquals(candidateBytes, _sessionTokenUtf8);
    }

    // -- Per-connection handling --

    /// <summary>
    /// Handles one keep-alive-free request/response cycle.
    /// </summary>
    /// <remarks>
    /// What/How/Why (CORE-01): Dispatches /api/auth/* strictly in Step 6 (post-authentication)
    /// and never inside the unauthenticated OPTIONS preflight handler.
    /// </remarks>
    internal async Task HandleAsync(TcpClient client, CancellationToken ct)
    {
        using var _ = client;
        try
        {
            client.ReceiveTimeout = 5000;
            client.SendTimeout = 5000;
            await using var stream = client.GetStream();
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(5));

            var parsedReq = await TryReadRequestAsync(stream, cts.Token).ConfigureAwait(false);
            if (parsedReq is not { } req)
            {
                await WriteResponseAsync(stream, 400, """{"error":"bad request"}""",
                    corsOrigin: null, isPreflight: false, cts.Token).ConfigureAwait(false);
                return;
            }

            // 1) Host header must name OUR exact loopback endpoint.
            var expectedHost = $"127.0.0.1:{_opts.Port}";
            if (!string.Equals(req.Host, expectedHost, StringComparison.OrdinalIgnoreCase))
            {
                await WriteResponseAsync(stream, 403, """{"error":"forbidden host"}""",
                    corsOrigin: null, isPreflight: false, cts.Token).ConfigureAwait(false);
                return;
            }

            // 2) Validate Origin allowlist (only absent, "null" for file:// UI, or exact loopback).
            var expectedOrigin = $"http://{expectedHost}";
            var isNullOrigin = string.Equals(req.Origin, "null", StringComparison.OrdinalIgnoreCase);
            var isLoopbackOrigin = string.Equals(req.Origin, expectedOrigin, StringComparison.OrdinalIgnoreCase);

            if (!string.IsNullOrEmpty(req.Origin) && !isNullOrigin && !isLoopbackOrigin)
            {
                await WriteResponseAsync(stream, 403, """{"error":"forbidden origin"}""",
                    corsOrigin: null, isPreflight: false, cts.Token).ConfigureAwait(false);
                return;
            }

            // Wave43 F2: Reject cross-site browser requests pre-auth via Sec-Fetch-Site.
            if (string.Equals(req.SecFetchSite, "cross-site", StringComparison.OrdinalIgnoreCase))
            {
                await WriteResponseAsync(stream, 403, """{"error":"forbidden cross-site request"}""",
                    corsOrigin: null, isPreflight: false, cts.Token).ConfigureAwait(false);
                return;
            }

            var allowedCorsOrigin = isNullOrigin ? "null" : (isLoopbackOrigin ? expectedOrigin : null);

            // 2b) Static UI assets served directly from http://127.0.0.1:{port}/ with strict CSP and zero token injection (CRIT-01).
            if (req.Method == "GET" && TryResolveStaticUiAsset(req.Path, out var assetBytes, out var assetContentType))
            {
                await WriteStaticAssetResponseAsync(stream, assetBytes, assetContentType, cts.Token).ConfigureAwait(false);
                return;
            }

            // 3) CORS preflight OPTIONS for browser-hosted UI (carries no auth headers per Fetch spec).
            if (req.Method == "OPTIONS")
            {
                if (!IsKnownRoute(req.Path))
                {
                    await WriteResponseAsync(stream, 404, """{"error":"not found"}""",
                        allowedCorsOrigin, isPreflight: false, cts.Token).ConfigureAwait(false);
                    return;
                }

                await WriteResponseAsync(stream, 204, string.Empty,
                    allowedCorsOrigin, isPreflight: true, cts.Token).ConfigureAwait(false);
                return;
            }

            // 3b) CRIT-01 (SCR-20261221-01): Authenticated session-token bootstrap via password
            // (replaces unauthenticated CSRF token scraping from GET /). Issues HttpOnly SameSite=Strict cookie + JSON token.
            if (req.Path == "/api/auth/session-token")
            {
                if (req.Method != "POST")
                {
                    await WriteResponseAsync(stream, 405, """{"error":"method not allowed"}""",
                        allowedCorsOrigin, isPreflight: false, cts.Token).ConfigureAwait(false);
                    return;
                }
                if (isNullOrigin)
                {
                    await WriteResponseAsync(stream, 403, """{"error":"forbidden origin"}""",
                        corsOrigin: null, isPreflight: false, cts.Token).ConfigureAwait(false);
                    return;
                }

                var (stCode, stJson, issueCookie) = HandleSessionTokenBootstrap(req.Body);
                var extraCookie = issueCookie
                    ? $"Set-Cookie: magen_session={SessionToken}; HttpOnly; SameSite=Strict; Path=/"
                    : null;
                await WriteResponseAsync(stream, stCode, stJson,
                    allowedCorsOrigin, isPreflight: false, cts.Token, extraHeader: extraCookie).ConfigureAwait(false);
                return;
            }

            // 4) Origin: null on data/mutation requests MUST carry a valid X-Magen-Token header.
            var hasValidXMagenToken = IsValidToken(req.XMagenToken);
            if (isNullOrigin && !hasValidXMagenToken)
            {
                await WriteResponseAsync(stream, 403, """{"error":"forbidden origin"}""",
                    corsOrigin: null, isPreflight: false, cts.Token).ConfigureAwait(false);
                return;
            }

            // 5) Per-boot 256-bit Bearer token, X-Magen-Token, or HttpOnly magen_session Cookie required on EVERY API request.
            var bearerValid = TryExtractBearerToken(req.Authorization, out var bearer) && IsValidToken(bearer);
            var cookieValid = !isNullOrigin && IsValidToken(req.SessionCookie);
            if (!bearerValid && !hasValidXMagenToken && !cookieValid)
            {
                await WriteResponseAsync(stream, 401, """{"error":"unauthorized"}""",
                    allowedCorsOrigin, isPreflight: false, cts.Token).ConfigureAwait(false);
                return;
            }
            // Anti-CSRF defense-in-depth: SameSite=Strict cookies are shared across ports on 127.0.0.1 (same-site).
            // For cookie-only mutations (PUT/POST without Bearer or X-Magen-Token), reject non-same-origin Sec-Fetch-Site.
            if (!bearerValid && !hasValidXMagenToken && cookieValid &&
                !string.Equals(req.Method, "GET", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(req.Method, "HEAD", StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrEmpty(req.SecFetchSite) &&
                !string.Equals(req.SecFetchSite, "same-origin", StringComparison.OrdinalIgnoreCase))
            {
                await WriteResponseAsync(stream, 403, """{"error":"forbidden cross-port cookie mutation"}""",
                    corsOrigin: null, isPreflight: false, cts.Token).ConfigureAwait(false);
                return;
            }

            // 6) Authenticated route dispatch: /api/config, /api/audit/recent, and /api/auth/*.
            if (req.Path == "/api/config")
            {
                switch (req.Method)
                {
                    case "GET":
                        await WriteResponseAsync(stream, 200, LoadConfigJson(),
                            allowedCorsOrigin, isPreflight: false, cts.Token).ConfigureAwait(false);
                        break;

                    case "PUT":
                    {
                        bool unlockDenied = false;
                        (bool ok, string? error) applyResult = (false, null);
                        // Wave43 F2: Serialize RequiresPasswordUnlock + ApplyConfig under _writeLock to prevent TOCTOU.
                        lock (_writeLock)
                        {
                            if (_secretStore is not null && _secretStore.HasPassword() &&
                                RequiresPasswordUnlock(req.Body ?? string.Empty) &&
                                !IsValidUnlockToken(req.XMagenUnlock))
                            {
                                unlockDenied = true;
                            }
                            else
                            {
                                applyResult = ApplyConfig(req.Body!);
                            }
                        }

                        if (unlockDenied)
                        {
                            _auditChain.Append("AUTH", "config-relax-denied", "PUT /api/config policy relaxation rejected without valid password unlock session");
                            await WriteResponseAsync(stream, 403,
                                """{"error":"password unlock required for policy relaxation","requiresUnlock":true}""",
                                allowedCorsOrigin, isPreflight: false, cts.Token).ConfigureAwait(false);
                            break;
                        }

                        var (ok, error) = applyResult;
                        _logger.LogInformation("Config PUT applied={Ok} ({Error}).", ok, error ?? "-");
                        if (ok) _auditChain.Append("CONFIG", "config-updated", "dynamic-filtering.json updated via authenticated PUT /api/config");
                        await WriteResponseAsync(stream, ok ? 200 : 400,
                            ok ? """{"ok":true}"""
                               : JsonSerializer.Serialize(new { error }),
                            allowedCorsOrigin, isPreflight: false, cts.Token).ConfigureAwait(false);
                        break;
                    }

                    default:
                        await WriteResponseAsync(stream, 405, """{"error":"method not allowed"}""",
                            allowedCorsOrigin, isPreflight: false, cts.Token).ConfigureAwait(false);
                        break;
                }
                return;
            }

            if (req.Path == "/api/status")
            {
                if (req.Method != "GET")
                {
                    await WriteResponseAsync(stream, 405, """{"error":"method not allowed"}""",
                        allowedCorsOrigin, isPreflight: false, cts.Token).ConfigureAwait(false);
                    return;
                }
                var statusPayload = BuildStatusPayloadJson();
                await WriteResponseAsync(stream, 200, statusPayload,
                    allowedCorsOrigin, isPreflight: false, cts.Token).ConfigureAwait(false);
                return;
            }

            if (req.Path == "/api/calibration-profile")
            {
                if (req.Method != "GET")
                {
                    await WriteResponseAsync(stream, 405, """{"error":"method not allowed"}""",
                        allowedCorsOrigin, isPreflight: false, cts.Token).ConfigureAwait(false);
                    return;
                }
                await WriteResponseAsync(stream, 200, LoadCalibrationProfileJson(),
                    allowedCorsOrigin, isPreflight: false, cts.Token).ConfigureAwait(false);
                return;
            }

            if (req.Path == "/api/audit/chain")
            {
                if (req.Method != "GET")
                {
                    await WriteResponseAsync(stream, 405, """{"error":"method not allowed"}""",
                        allowedCorsOrigin, isPreflight: false, cts.Token).ConfigureAwait(false);
                    return;
                }
                var limit = ParseAuditLimit(req.Query);
                var (valid, count, err) = _auditChain.VerifyChain();
                var chainPayload = JsonSerializer.Serialize(new
                {
                    valid,
                    totalCount = count,
                    error = err,
                    entries = _auditChain.GetRecent(limit)
                }, JsonOpts);
                await WriteResponseAsync(stream, 200, chainPayload,
                    allowedCorsOrigin, isPreflight: false, cts.Token).ConfigureAwait(false);
                return;
            }

            if (req.Path == "/api/diagnostics/dry-run")
            {
                if (req.Method != "POST")
                {
                    await WriteResponseAsync(stream, 405, """{"error":"method not allowed"}""",
                        allowedCorsOrigin, isPreflight: false, cts.Token).ConfigureAwait(false);
                    return;
                }
                var dryPayload = EvaluateReadOnlyDryRun(req.Body ?? "{}");
                await WriteResponseAsync(stream, 200, dryPayload,
                    allowedCorsOrigin, isPreflight: false, cts.Token).ConfigureAwait(false);
                return;
            }

            if (req.Path == "/api/audit/recent")
            {
                if (req.Method != "GET")
                {
                    await WriteResponseAsync(stream, 405, """{"error":"method not allowed"}""",
                        allowedCorsOrigin, isPreflight: false, cts.Token).ConfigureAwait(false);
                    return;
                }

                var limit = ParseAuditLimit(req.Query);
                var payload = LoadAuditRecentJson(limit);
                await WriteResponseAsync(stream, 200, payload,
                    allowedCorsOrigin, isPreflight: false, cts.Token).ConfigureAwait(false);
                return;
            }

            if (req.Path.StartsWith("/api/auth/", StringComparison.Ordinal))
            {
                var (statusCode, responseJson) = HandleAuthRoute(req.Method, req.Path, req.Body);
                await WriteResponseAsync(stream, statusCode, responseJson,
                    allowedCorsOrigin, isPreflight: false, cts.Token).ConfigureAwait(false);
                return;
            }

            await WriteResponseAsync(stream, 404, """{"error":"not found"}""",
                allowedCorsOrigin, isPreflight: false, cts.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException)
        {
            _logger.LogDebug(ex, "config api connection dropped.");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "config api handler fault.");
        }
    }

    private static bool TryExtractBearerToken(string? authHeader, out string token)
    {
        token = string.Empty;
        if (string.IsNullOrWhiteSpace(authHeader))
            return false;

        const string prefix = "Bearer ";
        if (!authHeader.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            return false;

        token = authHeader[prefix.Length..].Trim();
        return token.Length > 0;
    }

    internal static int ParseAuditLimit(string? query)
    {
        var n = 50;
        if (string.IsNullOrWhiteSpace(query))
            return n;

        foreach (var part in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            if (part.StartsWith("n=", StringComparison.OrdinalIgnoreCase) &&
                int.TryParse(part[2..], out var parsed) &&
                parsed is > 0 and <= 500)
            {
                n = parsed;
            }
        }
        return n;
    }

    internal string LoadAuditRecentJson(int limit)
    {
        if (_history is null)
            return "[]";

        var rows = _history.RecentBlocked(limit, DateTime.UtcNow.Ticks);
        var items = rows.Select(r => new
        {
            host = r.Host,
            directive = r.Directive,
            action = r.Directive,
            reason = r.Reason,
            timestamp = r.TimestampUtc.UtcDateTime.ToString("O"),
            timestampUtc = r.TimestampUtc.UtcDateTime.ToString("O"),
        });
        return JsonSerializer.Serialize(items, JsonOpts);
    }

    private readonly record struct ParsedRequest(
        string Method,
        string Path,
        string? Query,
        string Host,
        string? Origin,
        string? SecFetchSite,
        string? Authorization,
        string? XMagenToken,
        string? XMagenUnlock,
        string? SessionCookie,
        string? Body);

    /// <summary>
    /// Reads [request line][headers][raw UTF-8 body] directly from bytes without
    /// ASCII-mangling body content. Enforces head &lt;= 16KB and body &lt;= MaxBodyBytes.
    /// Rejects malformed Content-Length headers with 400 (CORE-13).
    /// </summary>
    private async Task<ParsedRequest?> TryReadRequestAsync(
        NetworkStream stream,
        CancellationToken ct)
    {

        using var rawHead = new MemoryStream();
        var buf = new byte[4096];
        var headerEnd = -1;

        while (rawHead.Length < MaxHeaderBytes)
        {
            // LOW-06 (SCR-20261226-21): Cap socket read strictly to remaining MaxHeaderBytes budget so headers cannot overshoot to ~20 KB.
            int remaining = MaxHeaderBytes - (int)rawHead.Length;
            int toRead = Math.Min(buf.Length, remaining);
            var n = await stream.ReadAsync(buf.AsMemory(0, toRead), ct).ConfigureAwait(false);
            if (n <= 0) break;
            rawHead.Write(buf, 0, n);

            var span = rawHead.GetBuffer().AsSpan(0, (int)rawHead.Length);
            headerEnd = span.IndexOf(HeaderTerminator);
            if (headerEnd >= 0) break;
        }

        if (headerEnd < 0) return null; // truncated / oversized head

        var allBytes = rawHead.GetBuffer();
        var totalRead = (int)rawHead.Length;
        var headerText = Encoding.ASCII.GetString(allBytes, 0, headerEnd);
        var lines = headerText.Split("\r\n");
        var parts = lines[0].Split(' ');
        if (parts.Length < 3) return null;

        var method = parts[0].ToUpperInvariant();
        var rawTarget = parts[1];
        var qIdx = rawTarget.IndexOf('?');
        var path = qIdx >= 0 ? rawTarget[..qIdx] : rawTarget;
        var query = qIdx >= 0 ? rawTarget[(qIdx + 1)..] : null;

        var host = string.Empty;
        bool seenHost = false, seenOrigin = false, seenSecFetchSite = false, seenAuth = false;
        bool seenMagenToken = false, seenMagenUnlock = false, seenContentLength = false, seenContentType = false, seenCookie = false;
        string? origin = null;
        string? secFetchSite = null;
        string? authorization = null;
        string? xMagenToken = null;
        string? xMagenUnlock = null;
        string? sessionCookie = null;
        var contentLength = 0;
        var contentType = string.Empty;

        foreach (var line in lines.Skip(1))
        {
            var idx = line.IndexOf(':');
            if (idx <= 0) continue;
            var name = line[..idx].Trim();
            var value = line[(idx + 1)..].Trim();

            // Wave43 F2: Reject Transfer-Encoding (unsupported smuggling vector) and duplicate security/framing headers.
            if (name.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase))
                return null;
            if (name.Equals("Host", StringComparison.OrdinalIgnoreCase))
            {
                if (seenHost) return null;
                seenHost = true;
                host = value;
            }
            else if (name.Equals("Origin", StringComparison.OrdinalIgnoreCase))
            {
                if (seenOrigin) return null;
                seenOrigin = true;
                origin = value;
            }
            else if (name.Equals("Sec-Fetch-Site", StringComparison.OrdinalIgnoreCase))
            {
                if (seenSecFetchSite) return null;
                seenSecFetchSite = true;
                secFetchSite = value;
            }
            else if (name.Equals("Authorization", StringComparison.OrdinalIgnoreCase))
            {
                if (seenAuth) return null;
                seenAuth = true;
                authorization = value;
            }
            else if (name.Equals("X-Magen-Token", StringComparison.OrdinalIgnoreCase))
            {
                if (seenMagenToken) return null;
                seenMagenToken = true;
                xMagenToken = value;
            }
            else if (name.Equals("X-Magen-Unlock", StringComparison.OrdinalIgnoreCase))
            {
                if (seenMagenUnlock) return null;
                seenMagenUnlock = true;
                xMagenUnlock = value;
            }
            else if (name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
            {
                // CORE-13 + Wave43 F2 + LOW-06 (SCR-20261226-21): Strict NumberStyles.None + InvariantCulture (rejects '+10', spaces, signs).
                if (seenContentLength || !int.TryParse(value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out contentLength))
                    return null;
                seenContentLength = true;
            }
            else if (name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase))
            {
                if (seenContentType) return null;
                seenContentType = true;
                contentType = value;
            }
            else if (name.Equals("Cookie", StringComparison.OrdinalIgnoreCase))
            {
                if (seenCookie) return null;
                seenCookie = true;
                sessionCookie = ExtractCookieValue(value, "magen_session");
            }
        }

        if (contentLength < 0 || contentLength > _opts.MaxBodyBytes) return null;

        string? body = null;
        if (method is "PUT" or "POST")
        {
            // LOW-06 (SCR-20261226-21): Require explicit Content-Length header on PUT/POST requests.
            if (!seenContentLength)
                return null;
            if (!contentType.StartsWith("application/json", StringComparison.OrdinalIgnoreCase))
                return null;

            var bodyStart = headerEnd + HeaderTerminator.Length;
            var alreadyBuffered = Math.Max(0, totalRead - bodyStart);
            var fromHead = Math.Min(alreadyBuffered, contentLength);

            var bodyBuf = new byte[contentLength];
            if (fromHead > 0)
                Buffer.BlockCopy(allBytes, bodyStart, bodyBuf, 0, fromHead);

            var offset = fromHead;
            while (offset < contentLength)
            {
                var n = await stream.ReadAsync(
                    bodyBuf.AsMemory(offset, contentLength - offset), ct).ConfigureAwait(false);
                if (n <= 0) return null; // EOF mid-body -> fail-safe
                offset += n;
            }

            // Strictly UTF-8 decode from raw bytes (never ASCII).
            body = Encoding.UTF8.GetString(bodyBuf);
        }

        return new ParsedRequest(method, path, query, host, origin, secFetchSite, authorization, xMagenToken, xMagenUnlock, sessionCookie, body);
    }

    // -- Config store (atomic swap with unique temp filename) --

    internal string ResolveConfigPath() =>
        string.IsNullOrWhiteSpace(_opts.ConfigFilePath)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Magen", "config", "dynamic-filtering.json")
            : _opts.ConfigFilePath;

    internal static DashboardConfig Defaults { get; } =
        new(Intensity: 50,
            new ResourceLimits(32, 64, 256, 1024),
            Failsafe: "closed",
            Whitelist: Array.Empty<string>(),
            Blacklist: Array.Empty<string>());

    internal static DashboardConfig TamperFallback { get; } =
        new(Intensity: 100,
            new ResourceLimits(32, 64, 256, 1024),
            Failsafe: "closed",
            Whitelist: Array.Empty<string>(),
            Blacklist: Array.Empty<string>());

    internal string LoadConfigJson()
    {
        lock (_writeLock)
        try
        {
            var path = ResolveConfigPath();
            if (File.Exists(path))
            {
                var raw = File.ReadAllBytes(path);
                var hasMagic = raw.Length >= 32 &&
                    raw[0] == ConfigMagicHeader[0] &&
                    raw[1] == ConfigMagicHeader[1] &&
                    raw[2] == ConfigMagicHeader[2] &&
                    raw[3] == ConfigMagicHeader[3];

                if (hasMagic)
                {
                    if (_configEncryptionKey32 is null)
                    {
                        MagenTelemetry.Tamper("config-key-missing-for-mgc2");
                        _auditChain.Append("TAMPER", "config-key-missing", "MGC2 config present without decryption key; enforcing Intensity=100");
                        return JsonSerializer.Serialize(TamperFallback, JsonOpts);
                    }
                    var nonce = raw.AsSpan(4, 12);
                    var tag = raw.AsSpan(16, 16);
                    var ct = raw.AsSpan(32);
                    var pt = new byte[ct.Length];
                    using var aes = new AesGcm(_configEncryptionKey32, 16);
                    aes.Decrypt(nonce, ct, tag, pt, ConfigAad);
                    return Encoding.UTF8.GetString(pt);
                }

                // HIGH-21a (SCR-20261221-01): Reject plaintext downgrade whenever encryption key exists OR
                // machine is already initialized (_secretStore.HasPassword()), even if DPAPI failed to unwrap config.key.bin.
                var encryptionRequired = _configEncryptionKey32 is not null || (_secretStore is not null && _secretStore.HasPassword());
                if (encryptionRequired)
                {
                    MagenTelemetry.Tamper("config-plaintext-downgrade-rejected");
                    _auditChain.Append("TAMPER", "plaintext-downgrade", "Rejected unencrypted dynamic-filtering.json; enforcing Intensity=100");
                    return JsonSerializer.Serialize(TamperFallback, JsonOpts);
                }

                return Encoding.UTF8.GetString(raw);
            }

            if (_secretStore?.HasPassword() == true)
            {
                MagenTelemetry.Tamper("config-deleted-post-init");
                _auditChain.Append("TAMPER", "config-deleted", "dynamic-filtering.json deleted after initialization; enforcing Intensity=100");
                return JsonSerializer.Serialize(TamperFallback, JsonOpts);
            }
        }
        catch (Exception ex) when (ex is IOException or CryptographicException or UnauthorizedAccessException)
        {
            if (ex is CryptographicException)
            {
                MagenTelemetry.Tamper("config-decrypt-failed");
                _auditChain.Append("TAMPER", "gcm-auth-failed", "MGC2 AES-256-GCM authentication failed; enforcing Intensity=100");
                return JsonSerializer.Serialize(TamperFallback, JsonOpts);
            }

            // Fail-closed when existing or post-init config cannot be read due to lock/ACL/I/O error.
            if (_secretStore?.HasPassword() == true || File.Exists(ResolveConfigPath()))
            {
                MagenTelemetry.Tamper("config-read-io-fail-closed");
                _auditChain.Append("TAMPER", "config-read-failed", "Failed reading persisted config; enforcing Intensity=100");
                return JsonSerializer.Serialize(TamperFallback, JsonOpts);
            }
        }
        return JsonSerializer.Serialize(Defaults, JsonOpts);
    }

    private static (bool Ok, string[] Normalized, string? Error) SanitizeDomainList(
        string[]? items, string listName)
    {
        if (items is null || items.Length == 0)
            return (true, Array.Empty<string>(), null);

        if (items.Length > MaxDomainListItems)
            return (false, Array.Empty<string>(), $"{listName} exceeds {MaxDomainListItems} entries");

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var clean = new List<string>(items.Length);
        foreach (var raw in items)
        {
            if (string.IsNullOrWhiteSpace(raw))
                continue;

            var domain = raw.Trim().ToLowerInvariant();
            if (domain.Length > MaxDomainLength || domain.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
                return (false, Array.Empty<string>(), $"invalid domain entry in {listName}");

            if (seen.Add(domain))
                clean.Add(domain);
        }

        return (true, clean.ToArray(), null);
    }

    private string[] SanitizePersistedDomainListLenient(string[]? items, string listName)
    {
        if (items is null || items.Length == 0)
            return Array.Empty<string>();

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var clean = new List<string>(Math.Min(items.Length, MaxDomainListItems));
        int dropped = 0;
        foreach (var raw in items)
        {
            if (string.IsNullOrWhiteSpace(raw))
                continue;

            var domain = raw.Trim().ToLowerInvariant();
            if (domain.Length > MaxDomainLength || domain.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
            {
                dropped++;
                continue;
            }
            if (clean.Count >= MaxDomainListItems)
            {
                dropped++;
                continue;
            }
            if (seen.Add(domain))
                clean.Add(domain);
        }

        if (dropped > 0)
            _logger.LogWarning("HydratePersistedConfig dropped {Count} invalid/overflow entries from persisted {List}.", dropped, listName);
        return clean.ToArray();
    }

    private void SyncRuntimeStores(DashboardConfig normalized)
    {
        // Magen 2.6.2: Live online disk-cache quota resize (0 GB disabled .. 4 GB scientific saturation cap, CORE-13).
        _verdictStore?.ResizeQuotaBytes(normalized.Resources.DiskCacheMb * 1024L * 1024L);

        _policyProvider?.UpdateIntensity(normalized.Intensity);
        if (normalized.Updates is { } u)
        {
            _updateGate?.Apply(
                u.StrictZeroOutboundMode,
                u.AutoCheckVersionUpdates,
                u.AutoUpdateDnsDatabases,
                u.DnsRefreshIntervalHours,
                u.AutoUpdateDictionariesAndModels,
                u.RecoveryPortalUrl);
        }

        // BUG-04 + HIGH-14 (SCR-20261221-01): Sync live ResourceGovernor budgets while enforcing a dynamic
        // minimum byte floor covering active PriorityAdmin entries so budget shrinking cannot silently evict admin lists.
        long requestedWlBytes = (long)normalized.Resources.WhitelistKb * 1024L;
        long requestedBlBytes = (long)normalized.Resources.BlacklistKb * 1024L;
        long adminWlFloor = EstimateAdminListBytes(normalized.Whitelist, _dynamicLists, ListKind.Whitelist);
        long adminBlFloor = EstimateAdminListBytes(normalized.Blacklist, _dynamicLists, ListKind.Blacklist);
        _governor?.UpdateBudgets(
            historyBytes: (long)normalized.Resources.HistoryMb * 1024L * 1024L,
            scoreCacheBytes: (long)normalized.Resources.ScoreCacheMb * 1024L * 1024L,
            whitelistBytes: Math.Max(requestedWlBytes, adminWlFloor),
            blacklistBytes: Math.Max(requestedBlBytes, adminBlFloor));

        if (_dynamicLists is not null)
        {
            var now = DateTimeOffset.UtcNow;
            var nowTicks = now.UtcTicks;
            var expires = now.AddDays(365);

            // CORE-06: Add new entries BEFORE removing stale ui-config entries so blocked domains
            // never experience a transient fail-open window during Update/ApplyConfig.
            var newWl = new HashSet<string>(normalized.Whitelist ?? Array.Empty<string>(), StringComparer.OrdinalIgnoreCase);
            var newBl = new HashSet<string>(normalized.Blacklist ?? Array.Empty<string>(), StringComparer.OrdinalIgnoreCase);

            foreach (var d in newWl)
                _dynamicLists.Add(ListKind.Whitelist, new DynamicListStore.DynamicEntry(d, false, DynamicListStore.PriorityAdmin, "ui-config", now, expires, "dashboard"), nowTicks);
            foreach (var d in newBl)
                _dynamicLists.Add(ListKind.Blacklist, new DynamicListStore.DynamicEntry(d, true, DynamicListStore.PriorityAdmin, "ui-config", now, expires, "dashboard"), nowTicks);

            foreach (var existing in _dynamicLists.Export(ListKind.Whitelist, nowTicks))
            {
                if (string.Equals(existing.Source, "ui-config", StringComparison.OrdinalIgnoreCase) && !newWl.Contains(existing.Domain))
                    _dynamicLists.Remove(ListKind.Whitelist, existing.Domain);
            }
            foreach (var existing in _dynamicLists.Export(ListKind.Blacklist, nowTicks))
            {
                if (string.Equals(existing.Source, "ui-config", StringComparison.OrdinalIgnoreCase) && !newBl.Contains(existing.Domain))
                    _dynamicLists.Remove(ListKind.Blacklist, existing.Domain);
            }
        }
    }

    /// <summary>
    /// Validates and ATOMICALLY persists the dashboard config using a unique temp
    /// filename ({path}.{guid}.tmp) + File.Replace. Fail-closed is ALWAYS enforced.
    /// </summary>
    internal (bool Ok, string? Error) ApplyConfig(string json)
    {
        DashboardConfig cfg;
        try { cfg = JsonSerializer.Deserialize<DashboardConfig>(json, JsonOpts)!; }
        catch (JsonException ex) { return (false, $"invalid JSON: {ex.Message}"); }

        if (cfg is null) return (false, "empty payload");
        if (cfg.Resources is null) return (false, "resources section required");

        if (cfg.Intensity is < 0 or > 100)
            return (false, "intensity must be 0..100");

        // Fail-closed invariant: "open" is ALWAYS rejected.
        if (!string.Equals(cfg.Failsafe, "closed", StringComparison.OrdinalIgnoreCase))
            return (false, "failsafe must be 'closed' (fail-closed is always enforced)");

        foreach (var r in new[]
        {
            cfg.Resources.HistoryMb,
            cfg.Resources.ScoreCacheMb,
            cfg.Resources.WhitelistKb,
            cfg.Resources.BlacklistKb
        })
        {
            if (r is < 1 or > 65536)
                return (false, "resource limits must be within 1..65536");
        }
        if (cfg.Resources.DiskCacheMb is < 0 or > 4096)
            return (false, "diskCacheMb must be within 0..4096 (0 MB disabled up to 4 GB scientific saturation cap)");

        if (cfg.Updates is not null && cfg.Updates.DnsRefreshIntervalHours is < 1 or > 8760)
            return (false, "dnsRefreshIntervalHours must be within 1..8760");

        // CORE-13: Require valid https:// scheme when a custom recovery portal URL is specified.
        if (!string.IsNullOrWhiteSpace(cfg.Updates?.RecoveryPortalUrl))
        {
            var trimmedUrl = cfg.Updates.RecoveryPortalUrl.Trim();
            if (!Uri.TryCreate(trimmedUrl, UriKind.Absolute, out var parsedUri) ||
                !string.Equals(parsedUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                return (false, "recoveryPortalUrl must be a valid https:// URL");
            }
        }

        var (wlOk, wlNorm, wlErr) = SanitizeDomainList(cfg.Whitelist, "whitelist");
        if (!wlOk) return (false, wlErr);

        var (blOk, blNorm, blErr) = SanitizeDomainList(cfg.Blacklist, "blacklist");
        if (!blOk) return (false, blErr);

        var normalized = cfg with
        {
            Failsafe = "closed",
            Whitelist = wlNorm,
            Blacklist = blNorm,
        };
        var serialized = JsonSerializer.Serialize(normalized, JsonOpts);

        lock (_writeLock)
        {
            var path = ResolveConfigPath();
            var tmp = $"{path}.{Guid.NewGuid():N}.tmp";
            try
            {
                SecureDirectoryAcl.EnsureSystemOnlyDirectory(Path.GetDirectoryName(path)!);
                if (_configEncryptionKey32 is not null)
                {
                    var pt = Encoding.UTF8.GetBytes(serialized);
                    var nonce = new byte[12]; RandomNumberGenerator.Fill(nonce);
                    var tag = new byte[16]; var ct = new byte[pt.Length];
                    using var aes = new AesGcm(_configEncryptionKey32, 16);
                    aes.Encrypt(nonce, pt, ct, tag, ConfigAad);
                    var env = new byte[32 + ct.Length];
                    Buffer.BlockCopy(ConfigMagicHeader, 0, env, 0, 4);
                    Buffer.BlockCopy(nonce, 0, env, 4, 12);
                    Buffer.BlockCopy(tag, 0, env, 16, 16);
                    Buffer.BlockCopy(ct, 0, env, 32, ct.Length);
                    File.WriteAllBytes(tmp, env);
                }
                else
                {
                    // What/How/Why (SCR-20261223-12, MED-25):
                    // - What: Refuses silent plaintext dynamic-filtering.json writes whenever config
                    //   encryption is required (always in production DI, when a password is configured,
                    //   or when an existing MGC2-encrypted config file is already on disk).
                    // - How: Checks _requireConfigEncryption, _secretStore?.HasPassword(), and existing
                    //   MGC2 file magic before allowing fallback; emits tamper telemetry + audit chain entry.
                    // - Why: Eliminates silent plaintext downgrade if DPAPI/key provisioning fails at boot.
                    bool existingIsMgc2 = false;
                    if (File.Exists(path))
                    {
                        try
                        {
                            using var fs = File.OpenRead(path);
                            Span<byte> hdr = stackalloc byte[4];
                            existingIsMgc2 = fs.Read(hdr) == 4 && hdr.SequenceEqual(ConfigMagicHeader);
                        }
                        catch (IOException) { existingIsMgc2 = true; }
                        catch (UnauthorizedAccessException) { existingIsMgc2 = true; }
                    }

                    if (_requireConfigEncryption || _secretStore?.HasPassword() == true || existingIsMgc2)
                    {
                        MagenTelemetry.Tamper("config-plaintext-write-blocked");
                        _auditChain.Append("TAMPER", "plaintext-write-blocked", "Refused plaintext dynamic-filtering.json write while config encryption key is unavailable");
                        return (false, "config encryption key unavailable; refusing plaintext write");
                    }
                    File.WriteAllText(tmp, serialized, new UTF8Encoding(false));
                }
                if (File.Exists(path))
                    File.Replace(tmp, path, destinationBackupFileName: null);
                else
                    File.Move(tmp, path);
                // What/How/Why (SCR-20261223-12, MED-21 / MED-16):
                // Explicitly tighten DACL on the replaced config file itself to SYSTEM-only.
                SecureDirectoryAcl.EnsureSystemOnlyFile(path);

                SyncRuntimeStores(normalized);

                _logger.LogInformation(
                    "dynamic-filtering.json updated atomically (intensity={Intensity}, failsafe={Failsafe}, wl={Wl}, bl={Bl}).",
                    normalized.Intensity, normalized.Failsafe, wlNorm.Length, blNorm.Length);
                return (true, null);
            }
            catch (Exception ex)
            {
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { /* best-effort */ }
                return (false, $"persist failed: {ex.Message}");
            }
        }
    }

    private static async Task WriteResponseAsync(
        NetworkStream stream,
        int status,
        string jsonBody,
        string? corsOrigin,
        bool isPreflight,
        CancellationToken ct,
        string? extraHeader = null)
    {
        var reason = status switch
        {
            200 => "OK",
            204 => "No Content",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            409 => "Conflict",
            429 => "Too Many Requests",
            503 => "Service Unavailable",
            _ => "Error"
        };

        var sb = new StringBuilder();
        sb.Append($"HTTP/1.1 {status} {reason}\r\n");
        sb.Append("Cache-Control: no-store\r\n");
        if (!string.IsNullOrEmpty(corsOrigin))
        {
            sb.Append($"Access-Control-Allow-Origin: {corsOrigin}\r\n");
            sb.Append("Vary: Origin\r\n");
        }

        if (isPreflight)
        {
            sb.Append("Access-Control-Allow-Methods: GET, PUT, OPTIONS, POST\r\n");
            sb.Append("Access-Control-Allow-Headers: Authorization, X-Magen-Token, Content-Type, Accept, X-Magen-Unlock\r\n");
            sb.Append("Access-Control-Max-Age: 600\r\n");
            sb.Append("Content-Length: 0\r\n");
            sb.Append("Connection: close\r\n\r\n");

            var preflightHead = Encoding.ASCII.GetBytes(sb.ToString());
            await stream.WriteAsync(preflightHead, ct).ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);
            return;
        }

        var payload = Encoding.UTF8.GetBytes(jsonBody);
        if (!string.IsNullOrWhiteSpace(extraHeader))
            sb.Append($"{extraHeader}\r\n");
        sb.Append("Content-Type: application/json; charset=utf-8\r\n");
        sb.Append($"Content-Length: {payload.Length}\r\n");
        sb.Append("Connection: close\r\n\r\n");

        var head = Encoding.ASCII.GetBytes(sb.ToString());
        await stream.WriteAsync(head, ct).ConfigureAwait(false);
        if (payload.Length > 0)
            await stream.WriteAsync(payload, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    private static bool IsKnownRoute(string path) => path is
        "/" or "/index.html" or "/app.js" or "/styles.css" or "/magen-shield.svg" or
        "/api/status" or "/api/calibration-profile" or "/api/config" or
        "/api/audit/recent" or "/api/audit/chain" or "/api/diagnostics/dry-run" or
        "/api/auth/status" or "/api/auth/session-token" or "/api/auth/unlock" or "/api/auth/setup" or "/api/auth/change-password" or
        "/api/auth/recovery/challenge" or "/api/auth/recovery/verify" or "/api/auth/recovery/offline-key";

    internal sealed record UnlockRequest(string Password);
    internal sealed record SetupPasswordRequest(string Password, string RecoveryEmail);
    internal sealed record ChangePasswordRequest(string CurrentPassword, string NewPassword, string? RecoveryEmail = null);
    internal sealed record VerifyRecoveryRequest(string ChallengeCode, string ResetToken, string NewPassword);
    internal sealed record OfflineKeyResetRequest(string OfflineRecoveryKey, string NewPassword);

    /// <summary>
    /// Handles authenticated /api/auth/* routes for password setup, change, and RSA-2048/offline-key recovery.
    /// </summary>
    internal (int StatusCode, string Json) HandleAuthRoute(string method, string path, string? body)
    {
        if (_secretStore is null)
            return (503, JsonSerializer.Serialize(new { error = "secret store unavailable" }, JsonOpts));

        if (path == "/api/auth/status")
        {
            if (method != "GET") return (405, """{"error":"method not allowed"}""");
            try
            {
                var locked = _secretStore.IsLockedOut(out var rem);
                return (200, JsonSerializer.Serialize(new
                {
                    hasPassword = _secretStore.HasPassword(),
                    maskedRecoveryEmail = _secretStore.GetMaskedRecoveryEmail(),
                    isLockedOut = locked,
                    lockoutRemainingSeconds = (int)Math.Ceiling(rem.TotalSeconds),
                    recoveryConfigured = _rsaRecovery?.IsConfigured ?? false,
                    configEncrypted = _configEncryptionKey32 is not null
                }, JsonOpts));
            }
            catch (TimeoutException)
            {
                return (503, """{"error":"lock contention timeout; retry"}""");
            }
        }

        if (method != "POST") return (405, """{"error":"method not allowed"}""");

        // What/How/Why (SCR-20261223-12, MED-23 + MED-25):
        // - What: Serializes all /api/auth/* mutations under _writeLock (shared with PUT /api/config),
        //   audits every auth/recovery outcome in _auditChain, and converts crypto/arg/timeout faults cleanly.
        // - How: Wraps the mutation switch in lock (_writeLock), logs AUTH/RECOVERY audit records for
        //   setup, change-password, recovery/verify, and recovery/offline-key, converts crypto/arg errors
        //   into HTTP 400 JSON, and converts cross-process lock TimeoutException into HTTP 503 JSON.
        // - Why: Eliminates /api/auth/* vs PUT /api/config TOCTOU races, closes forensic audit blind spots,
        //   and prevents malformed recovery payloads or lock contention from dropping TCP connections.
        try
        {
            lock (_writeLock)
            {
                switch (path)
                {
                    case "/api/auth/unlock":
                    {
                        if (!_secretStore.HasPassword())
                            return (400, JsonSerializer.Serialize(new { error = "password not configured yet" }, JsonOpts));
                        if (_secretStore.IsLockedOut(out var lockRem))
                        {
                            _auditChain.Append("AUTH", "unlock-locked-out", $"Unlock blocked by lockout ({(int)Math.Ceiling(lockRem.TotalSeconds)}s remaining)");
                            return (429, JsonSerializer.Serialize(new { error = $"too many failed attempts; retry in {(int)Math.Ceiling(lockRem.TotalSeconds)}s" }, JsonOpts));
                        }
                        var req = JsonSerializer.Deserialize<UnlockRequest>(body ?? "{}", JsonOpts);
                        if (req is null || string.IsNullOrEmpty(req.Password))
                            return (400, """{"error":"password required"}""");
                        if (!_secretStore.VerifyPassword(req.Password))
                        {
                            _auditChain.Append("AUTH", "unlock-failed", "Invalid Magen password supplied to POST /api/auth/unlock");
                            return (403, """{"error":"invalid password"}""");
                        }
                        var unlockTok = IssueUnlockToken();
                        _auditChain.Append("AUTH", "unlock-succeeded", "In-memory 5-minute admin unlock session issued");
                        return (200, JsonSerializer.Serialize(new
                        {
                            ok = true,
                            unlockToken = unlockTok,
                            expiresInSeconds = (int)UnlockSessionTtl.TotalSeconds
                        }, JsonOpts));
                    }

                    case "/api/auth/setup":
                    {
                        if (_secretStore.HasPassword())
                        {
                            _auditChain.Append("AUTH", "setup-conflict", "POST /api/auth/setup rejected: password already configured");
                            return (409, JsonSerializer.Serialize(new { error = "password already configured; use change-password" }, JsonOpts));
                        }
                        var req = JsonSerializer.Deserialize<SetupPasswordRequest>(body ?? "{}", JsonOpts);
                        if (req is null) return (400, """{"error":"invalid payload"}""");
                        var (ok, err, offlineKey) = _secretStore.SetupPassword(req.Password, req.RecoveryEmail);
                        if (ok)
                        {
                            _auditChain.Append("AUTH", "setup-succeeded", "Initial admin password and recovery email configured");
                            return (200, JsonSerializer.Serialize(new { ok = true, maskedRecoveryEmail = _secretStore.GetMaskedRecoveryEmail(), offlineRecoveryKey = offlineKey }, JsonOpts));
                        }
                        _auditChain.Append("AUTH", "setup-failed", $"POST /api/auth/setup failed: {err}");
                        return (400, JsonSerializer.Serialize(new { error = err }, JsonOpts));
                    }

                    case "/api/auth/change-password":
                    {
                        var req = JsonSerializer.Deserialize<ChangePasswordRequest>(body ?? "{}", JsonOpts);
                        if (req is null) return (400, """{"error":"invalid payload"}""");
                        var (ok, err) = _secretStore.ChangePassword(req.CurrentPassword, req.NewPassword, req.RecoveryEmail);
                        if (ok)
                        {
                            _unlockSessions.Clear();
                            _auditChain.Append("AUTH", "change-password-succeeded", "Admin password updated via POST /api/auth/change-password");
                            return (200, JsonSerializer.Serialize(new { ok = true, maskedRecoveryEmail = _secretStore.GetMaskedRecoveryEmail() }, JsonOpts));
                        }
                        _auditChain.Append("AUTH", "change-password-failed", $"POST /api/auth/change-password failed: {err}");
                        return (403, JsonSerializer.Serialize(new { error = err }, JsonOpts));
                    }

                    case "/api/auth/recovery/challenge":
                    {
                        if (_rsaRecovery is null || !_rsaRecovery.IsConfigured)
                            return (503, JsonSerializer.Serialize(new { error = "recovery public key not configured" }, JsonOpts));
                        var emailHash = _secretStore.GetRecoveryEmailHashHex();
                        if (string.IsNullOrEmpty(emailHash))
                            return (400, JsonSerializer.Serialize(new { error = "no recovery email registered" }, JsonOpts));
                        var trusteeEmail = _secretStore.GetRecoveryEmailPlaintext();
                        var challenge = !string.IsNullOrWhiteSpace(trusteeEmail)
                            ? _rsaRecovery.IssueChallengeV2(trusteeEmail, Environment.MachineName)
                            : _rsaRecovery.IssueChallenge(emailHash);
                        _auditChain.Append("RECOVERY", "challenge-issued", challenge.StartsWith("MAGEN-R2.", StringComparison.Ordinal) ? "MAGEN-R2 RSA-OAEP challenge issued" : "MAGEN-R1 challenge issued");
                        return (200, JsonSerializer.Serialize(new
                        {
                            ok = true,
                            challengeCode = challenge,
                            maskedRecoveryEmail = _secretStore.GetMaskedRecoveryEmail(),
                            expiresInSeconds = (int)RsaRecoveryChallengeVerifier.DefaultChallengeTtl.TotalSeconds
                        }, JsonOpts));
                    }

                    case "/api/auth/recovery/verify":
                    {
                        if (_rsaRecovery is null || !_rsaRecovery.IsConfigured)
                            return (503, JsonSerializer.Serialize(new { error = "recovery public key not configured" }, JsonOpts));
                        // CORE-07: Enforce lockout cooldown on recovery token verification.
                        if (_secretStore.IsLockedOut(out var lockoutRem))
                        {
                            _auditChain.Append("RECOVERY", "verify-locked-out", $"Recovery verify blocked by lockout ({(int)Math.Ceiling(lockoutRem.TotalSeconds)}s remaining)");
                            return (429, JsonSerializer.Serialize(new { error = $"too many failed attempts; retry in {(int)Math.Ceiling(lockoutRem.TotalSeconds)}s" }, JsonOpts));
                        }
                        var req = JsonSerializer.Deserialize<VerifyRecoveryRequest>(body ?? "{}", JsonOpts);
                        if (req is null || string.IsNullOrWhiteSpace(req.NewPassword) || req.NewPassword.Length < DpapiMachineSecretStore.MinPasswordLength)
                            return (400, JsonSerializer.Serialize(new { error = $"new password must be at least {DpapiMachineSecretStore.MinPasswordLength} characters" }, JsonOpts));
                        // CORE-08 + SCR-20261213-01 (F-087): Verify embedded challenge emailHash16 and record failed attempts into lockout state.
                        if (!_rsaRecovery.VerifySignedResetToken(req.ChallengeCode, req.ResetToken, _secretStore.GetRecoveryEmailHashHex()))
                        {
                            _secretStore.RecordFailedAttempt();
                            _auditChain.Append("RECOVERY", "verify-failed", "Invalid or expired recovery reset token supplied");
                            return (403, JsonSerializer.Serialize(new { error = "invalid or expired reset token" }, JsonOpts));
                        }
                        _secretStore.SavePassword(req.NewPassword);
                        _unlockSessions.Clear();
                        _auditChain.Append("RECOVERY", "verify-succeeded", "Admin password reset via signed RSA recovery token");
                        return (200, """{"ok":true}""");
                    }

                    case "/api/auth/recovery/offline-key":
                    {
                        var req = JsonSerializer.Deserialize<OfflineKeyResetRequest>(body ?? "{}", JsonOpts);
                        if (req is null) return (400, """{"error":"invalid payload"}""");
                        var (ok, err) = _secretStore.VerifyOfflineRecoveryKeyAndResetPassword(req.OfflineRecoveryKey, req.NewPassword);
                        if (ok)
                        {
                            _unlockSessions.Clear();
                            _auditChain.Append("RECOVERY", "offline-key-succeeded", "Admin password reset via single-use offline recovery key");
                            return (200, """{"ok":true}""");
                        }
                        _auditChain.Append("RECOVERY", "offline-key-failed", $"Offline recovery key reset failed: {err}");
                        return (403, JsonSerializer.Serialize(new { error = err }, JsonOpts));
                    }

                    default:
                        return (404, """{"error":"not found"}""");
                }
            }
        }
        catch (JsonException ex)
        {
            return (400, JsonSerializer.Serialize(new { error = $"invalid JSON: {ex.Message}" }, JsonOpts));
        }
        catch (TimeoutException)
        {
            return (503, """{"error":"lock contention timeout; retry"}""");
        }
        catch (Exception ex) when (ex is ArgumentException or CryptographicException)
        {
            _auditChain.Append("AUTH", "auth-request-rejected", $"Rejected malformed/crypto-invalid auth payload on {path}: {ex.Message}");
            return (400, JsonSerializer.Serialize(new { error = ex.Message }, JsonOpts));
        }
    }

    // -- Magen 3.2 In-Memory Unlock Sessions, Policy Relaxation Detection, Static UI & Calibration --

    internal string IssueUnlockToken()
    {
        PruneExpiredUnlockTokens();
        while (_unlockSessions.Count >= MaxUnlockSessions)
        {
            string? oldestKey = null;
            DateTimeOffset oldestExp = DateTimeOffset.MaxValue;
            foreach (var kv in _unlockSessions)
            {
                if (kv.Value.ExpiresUtc < oldestExp)
                {
                    oldestExp = kv.Value.ExpiresUtc;
                    oldestKey = kv.Key;
                }
            }
            if (oldestKey is null) break;
            _unlockSessions.TryRemove(oldestKey, out _);
        }
        var tok = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(tok));
        var hashKey = Convert.ToHexString(hash);
        _unlockSessions[hashKey] = (hash, DateTimeOffset.UtcNow.Add(UnlockSessionTtl));
        return tok;
    }

    internal bool IsValidUnlockToken(string? candidate)
    {
        if (string.IsNullOrWhiteSpace(candidate))
            return false;
        PruneExpiredUnlockTokens();
        var candidateHash = SHA256.HashData(Encoding.UTF8.GetBytes(candidate.Trim()));
        var hashKey = Convert.ToHexString(candidateHash);
        if (!_unlockSessions.TryGetValue(hashKey, out var entry))
            return false;
        return CryptographicOperations.FixedTimeEquals(entry.Hash, candidateHash) && DateTimeOffset.UtcNow <= entry.ExpiresUtc;
    }

    private void PruneExpiredUnlockTokens()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var kv in _unlockSessions)
        {
            if (now > kv.Value.ExpiresUtc)
                _unlockSessions.TryRemove(kv.Key, out _);
        }
    }

    internal bool RequiresPasswordUnlock(string incomingJson)
    {
        try
        {
            var incoming = JsonSerializer.Deserialize<DashboardConfig>(incomingJson, JsonOpts);
            var current = JsonSerializer.Deserialize<DashboardConfig>(LoadConfigJson(), JsonOpts);
            if (incoming is null || current is null) return true;

            if (incoming.Intensity < current.Intensity) return true;

            var curWl = new HashSet<string>(current.Whitelist ?? Array.Empty<string>(), StringComparer.OrdinalIgnoreCase);
            foreach (var d in incoming.Whitelist ?? Array.Empty<string>())
            {
                if (!string.IsNullOrWhiteSpace(d) && !curWl.Contains(d.Trim()))
                    return true;
            }

            var incBl = new HashSet<string>(incoming.Blacklist ?? Array.Empty<string>(), StringComparer.OrdinalIgnoreCase);
            foreach (var d in current.Blacklist ?? Array.Empty<string>())
            {
                if (!string.IsNullOrWhiteSpace(d) && !incBl.Contains(d.Trim()))
                    return true;
            }

            // HIGH-14 (SCR-20261221-01): Any shrink of ResourceLimits (or null Resources) requires password unlock
            // to prevent silent eviction of PriorityAdmin blacklist/whitelist entries or cache starvation.
            if (incoming.Resources is null)
                return true;
            var curRes = current.Resources ?? Defaults.Resources;
            if (incoming.Resources.HistoryMb < curRes.HistoryMb ||
                incoming.Resources.ScoreCacheMb < curRes.ScoreCacheMb ||
                incoming.Resources.WhitelistKb < curRes.WhitelistKb ||
                incoming.Resources.BlacklistKb < curRes.BlacklistKb ||
                incoming.Resources.DiskCacheMb < curRes.DiskCacheMb)
            {
                return true;
            }

            // HIGH-15 (SCR-20261221-01): Any mutation of Updates policy (including toggling StrictZeroOutboundMode
            // in EITHER direction, changing DnsRefreshIntervalHours, or dropping non-default Updates to null) requires unlock.
            var defaultUpdates = new UpdatePreferences();
            var curUpdates = current.Updates ?? defaultUpdates;
            if (incoming.Updates is null)
            {
                if (curUpdates != defaultUpdates)
                    return true;
            }
            else
            {
                if (curUpdates.StrictZeroOutboundMode != incoming.Updates.StrictZeroOutboundMode)
                    return true;
                if (curUpdates.DnsRefreshIntervalHours != incoming.Updates.DnsRefreshIntervalHours)
                    return true;
                if (curUpdates.AutoCheckVersionUpdates != incoming.Updates.AutoCheckVersionUpdates)
                    return true;
                if (curUpdates.AutoUpdateDictionariesAndModels != incoming.Updates.AutoUpdateDictionariesAndModels)
                    return true;
                if (curUpdates.AutoUpdateDnsDatabases != incoming.Updates.AutoUpdateDnsDatabases)
                    return true;
                if (!string.Equals(curUpdates.RecoveryPortalUrl ?? "", incoming.Updates.RecoveryPortalUrl ?? "", StringComparison.OrdinalIgnoreCase))
                    return true;
            }

            return false;
        }
        catch (JsonException)
        {
            return true;
        }
    }

    private string? ResolveUiDirectory()
    {
        if (!string.IsNullOrWhiteSpace(_uiDirectoryOverride) && Directory.Exists(_uiDirectoryOverride))
            return _uiDirectoryOverride;

        var candidates = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "ui"),
            Path.Combine(Directory.GetCurrentDirectory(), "ui"),
        };
        foreach (var c in candidates)
            if (Directory.Exists(c)) return c;

        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var probe = Path.Combine(dir.FullName, "ui");
            if (Directory.Exists(probe) && File.Exists(Path.Combine(probe, "index.html")))
                return probe;
            dir = dir.Parent;
        }
        return null;
    }

    internal (int StatusCode, string Json, bool IssueCookie) HandleSessionTokenBootstrap(string? body)
    {
        if (_secretStore is null)
            return (503, JsonSerializer.Serialize(new { error = "secret store unavailable" }, JsonOpts), false);
        try
        {
            if (!_secretStore.HasPassword())
                return (400, JsonSerializer.Serialize(new { error = "password not configured yet" }, JsonOpts), false);
            if (_secretStore.IsLockedOut(out var lockRem))
            {
                _auditChain.Append("AUTH", "session-token-locked-out", $"Session token bootstrap blocked by lockout ({(int)Math.Ceiling(lockRem.TotalSeconds)}s remaining)");
                return (429, JsonSerializer.Serialize(new { error = $"too many failed attempts; retry in {(int)Math.Ceiling(lockRem.TotalSeconds)}s" }, JsonOpts), false);
            }

            UnlockRequest? req;
            try { req = JsonSerializer.Deserialize<UnlockRequest>(body ?? "{}", JsonOpts); }
            catch (JsonException ex)
            {
                return (400, JsonSerializer.Serialize(new { error = $"invalid JSON: {ex.Message}" }, JsonOpts), false);
            }

            if (req is null || string.IsNullOrEmpty(req.Password))
                return (400, """{"error":"password required"}""", false);

            if (!_secretStore.VerifyPassword(req.Password))
            {
                _auditChain.Append("AUTH", "session-token-failed", "Invalid Magen password supplied to POST /api/auth/session-token");
                return (403, """{"error":"invalid password"}""", false);
            }

            _auditChain.Append("AUTH", "session-token-issued", "Authenticated UI session token issued via POST /api/auth/session-token");
            return (200, JsonSerializer.Serialize(new { ok = true, token = SessionToken }, JsonOpts), true);
        }
        catch (TimeoutException)
        {
            return (503, """{"error":"lock contention timeout; retry"}""", false);
        }
    }

    internal static string? ExtractCookieValue(string? cookieHeader, string cookieName)
    {
        if (string.IsNullOrWhiteSpace(cookieHeader) || string.IsNullOrWhiteSpace(cookieName))
            return null;
        foreach (var part in cookieHeader.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = part.IndexOf('=');
            if (eq <= 0) continue;
            var name = part[..eq].Trim();
            if (string.Equals(name, cookieName, StringComparison.Ordinal))
                return part[(eq + 1)..].Trim();
        }
        return null;
    }

    internal static long EstimateAdminListBytes(string[]? configuredDomains, DynamicListStore? store, ListKind kind)
    {
        const long PerEntryOverheadBytes = 320L;
        long total = 0;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (configuredDomains is not null)
        {
            foreach (var d in configuredDomains)
            {
                if (!string.IsNullOrWhiteSpace(d) && seen.Add(d.Trim()))
                    total += (long)d.Trim().Length * 2 + PerEntryOverheadBytes;
            }
        }

        if (store is not null)
        {
            var nowTicks = DateTimeOffset.UtcNow.UtcTicks;
            foreach (var e in store.Export(kind, nowTicks))
            {
                if (e.Priority >= DynamicListStore.PriorityAdmin && seen.Add(e.Domain))
                    total += (long)e.Domain.Length * 2 + PerEntryOverheadBytes;
            }
        }

        return total;
    }

    internal bool TryResolveStaticUiAsset(string path, out byte[] content, out string contentType)
    {
        content = Array.Empty<byte>();
        contentType = "application/octet-stream";

        var (fileName, mime) = path switch
        {
            "/" or "/index.html" => ("index.html", "text/html; charset=utf-8"),
            "/app.js" => ("app.js", "application/javascript; charset=utf-8"),
            "/styles.css" => ("styles.css", "text/css; charset=utf-8"),
            "/magen-shield.svg" => ("magen-shield.svg", "image/svg+xml"),
            _ => (null, null)
        };
        if (fileName is null || mime is null) return false;

        var uiDir = ResolveUiDirectory();
        if (uiDir is null) return false;

        var fullPath = Path.Combine(uiDir, fileName);
        if (!File.Exists(fullPath)) return false;

        // CRIT-01 (SCR-20261221-01): Never embed SessionToken into unauthenticated static HTML.
        // Clients obtain the session token via MagenCommandPipe (GET_UI_SESSION_TOKEN) or POST /api/auth/session-token.
        content = File.ReadAllBytes(fullPath);

        contentType = mime;
        return true;
    }

    private static async Task WriteStaticAssetResponseAsync(
        NetworkStream stream, byte[] payload, string contentType, CancellationToken ct)
    {
        var sb = new StringBuilder();
        sb.Append("HTTP/1.1 200 OK\r\n");
        sb.Append($"Content-Type: {contentType}\r\n");
        sb.Append("Cache-Control: no-store\r\n");
        sb.Append("X-Frame-Options: DENY\r\n");
        sb.Append("X-Content-Type-Options: nosniff\r\n");
        sb.Append("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'\r\n");
        sb.Append($"Content-Length: {payload.Length}\r\n");
        sb.Append("Connection: close\r\n\r\n");

        var head = Encoding.ASCII.GetBytes(sb.ToString());
        await stream.WriteAsync(head, ct).ConfigureAwait(false);
        if (payload.Length > 0)
            await stream.WriteAsync(payload, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    // What/How/Why (SCR-20261223-12, MED-24):
    // Computes real service health & interception status instead of hardcoded "Healthy"/"WfpAndSystemProxy".
    internal string BuildStatusPayloadJson()
    {
        var (chainValid, chainCount, chainErr) = _auditChain.VerifyChain();
        var degradedReasons = new List<string>(4);
        if (!chainValid)
            degradedReasons.Add($"audit-chain-invalid:{chainErr ?? "unknown"}");
        var bindErr = _lastBindError;
        if (bindErr is not null)
            degradedReasons.Add($"loopback-bind-failed:{bindErr}");

        bool hasPassword = _secretStore?.HasPassword() ?? false;
        if (hasPassword && _configEncryptionKey32 is null)
            degradedReasons.Add("config-encryption-key-unavailable");

        bool? activelyRouting = null;
        string interceptionMode;
        if (_interceptionEngine is not null)
        {
            activelyRouting = _interceptionEngine.IsActivelyRoutingTraffic;
            interceptionMode = activelyRouting.Value ? "WfpAndSystemProxy" : "Inactive";
            if (!activelyRouting.Value)
                degradedReasons.Add("interception-not-routing");
        }
        else
        {
            interceptionMode = "Unwired";
        }

        string status = degradedReasons.Count == 0 ? "Healthy" : "Degraded";
        return JsonSerializer.Serialize(new
        {
            status,
            version = "3.7.3",
            interceptionMode,
            activelyRouting,
            degradedReasons,
            configEncrypted = _configEncryptionKey32 is not null,
            hasPassword,
            recoveryProtocol = "MAGEN-R2",
            auditChainValid = chainValid,
            auditChainCount = chainCount,
            auditChainError = chainErr
        }, JsonOpts);
    }

    // What/How/Why (SCR-20261223-12, MED-24):
    // - What: Verifies the Ed25519 signature (.sig) of any on-disk modesty-calibration-0-100.json
    //   against the pinned release keyring (or injected verifier) before trusting it.
    // - How: Reads file bytes + .sig atomically into memory (TOCTOU-free) and verifies via
    //   Ed25519SignatureVerifier.VerifyAgainstPinnedReleaseKeys; on missing/invalid signature,
    //   audits TAMPER and falls back safely to the compiled-in embedded calibration table.
    // - Why: Prevents tampered on-disk calibration JSON from spoofing dashboard tier definitions.
    internal string LoadCalibrationProfileJson()
    {
        try
        {
            var candidates = new List<string>();
            if (!string.IsNullOrWhiteSpace(_calibrationFileOverride))
            {
                candidates.Add(_calibrationFileOverride);
            }
            else
            {
                candidates.Add(Path.Combine(AppContext.BaseDirectory, "artifacts", "modesty-calibration-0-100.json"));
                candidates.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Magen", "config", "modesty-calibration-0-100.json"));

                var dir = new DirectoryInfo(AppContext.BaseDirectory);
                while (dir is not null)
                {
                    var probe = Path.Combine(dir.FullName, "artifacts", "modesty-calibration-0-100.json");
                    if (File.Exists(probe)) { candidates.Add(probe); break; }
                    dir = dir.Parent;
                }
            }

            var verifier = _calibrationSigVerifier ?? Ed25519SignatureVerifier.VerifyAgainstPinnedReleaseKeys;
            const long MaxCalibrationJsonBytes = 1024 * 1024;
            foreach (var c in candidates)
            {
                try
                {
                    if (!File.Exists(c)) continue;
                    var sigPath = c + ".sig";
                    if (!File.Exists(sigPath))
                    {
                        MagenTelemetry.Tamper("calibration-signature-missing");
                        _auditChain.Append("TAMPER", "calibration-signature-missing", $"Missing Ed25519 .sig for calibration profile '{Path.GetFileName(c)}'; using embedded fallback");
                        continue;
                    }

                    var jsonAttrs = File.GetAttributes(c);
                    var sigAttrs = File.GetAttributes(sigPath);
                    if ((jsonAttrs & FileAttributes.ReparsePoint) != 0 || (sigAttrs & FileAttributes.ReparsePoint) != 0)
                    {
                        MagenTelemetry.Tamper("calibration-signature-invalid");
                        _auditChain.Append("TAMPER", "calibration-signature-invalid", $"Rejected reparse point/symlink for calibration profile '{Path.GetFileName(c)}'; using embedded fallback");
                        continue;
                    }

                    byte[] rawBytes;
                    byte[] sigBytes;
                    using (var jsonFs = File.Open(c, FileMode.Open, FileAccess.Read, FileShare.Read))
                    using (var sigFs = File.Open(sigPath, FileMode.Open, FileAccess.Read, FileShare.Read))
                    {
                        if (sigFs.Length != 64 || jsonFs.Length <= 0 || jsonFs.Length > MaxCalibrationJsonBytes)
                        {
                            MagenTelemetry.Tamper("calibration-signature-invalid");
                            _auditChain.Append("TAMPER", "calibration-signature-invalid", $"Invalid size for calibration profile '{Path.GetFileName(c)}' (json={jsonFs.Length}B, sig={sigFs.Length}B); using embedded fallback");
                            continue;
                        }
                        rawBytes = new byte[(int)jsonFs.Length];
                        jsonFs.ReadExactly(rawBytes);
                        sigBytes = new byte[64];
                        sigFs.ReadExactly(sigBytes);
                    }
                    if (sigBytes.Length != 64 || !verifier(sigBytes, rawBytes))
                    {
                        MagenTelemetry.Tamper("calibration-signature-invalid");
                        _auditChain.Append("TAMPER", "calibration-signature-invalid", $"Invalid Ed25519 signature for calibration profile '{Path.GetFileName(c)}'; using embedded fallback");
                        continue;
                    }

                    return Encoding.UTF8.GetString(rawBytes);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    _logger.LogWarning(ex, "Calibration profile candidate '{Path}' read failed; trying next candidate.", c);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.LogWarning(ex, "Calibration profile read failed; using compiled-in fallback.");
        }

        return JsonSerializer.Serialize(new
        {
            qaVersion = "3.7.3-unified",
            tiers = new object[]
            {
                new { tierIndex = 1, id = "basic_clean", range = new[] { 0, 14 }, hebrewName = "בסיסי / נקי (מקביל לרימון בסיסי)" },
                new { tierIndex = 2, id = "family_protected", range = new[] { 15, 29 }, hebrewName = "מוגן משפחתי (מקביל לרימון בינוני / נטספארק בסיסי)" },
                new { tierIndex = 3, id = "traditional_advanced", range = new[] { 30, 44 }, hebrewName = "מתקדם מסורתי (מקביל לרימון גבוה / נטספארק משפחתי)" },
                new { tierIndex = 4, id = "religious_national", range = new[] { 45, 59 }, hebrewName = "דתי-לאומי מאוזן (מקביל לרימון מוגן+ / נטספארק דתי)" },
                new { tierIndex = 5, id = "torani_hermetic", range = new[] { 60, 74 }, hebrewName = "תורני מוקפד (מקביל לרימון הרמטי)" },
                new { tierIndex = 6, id = "haredi_etrog", range = new[] { 75, 89 }, hebrewName = "חרדי (מקביל לאתרוג — בד\"צ בני ברק)" },
                new { tierIndex = 7, id = "mehadrin_netfree", range = new[] { 90, 100 }, hebrewName = "מהדרין מוחלט (מקביל לנטפרי / הרמטי-מוחלט)" }
            }
        }, JsonOpts);
    }

    internal static bool IsDomainOrSubdomain(string host, string ruleDomain)
    {
        if (string.IsNullOrWhiteSpace(host) || string.IsNullOrWhiteSpace(ruleDomain))
            return false;
        var h = host.Trim().TrimEnd('.');
        var d = ruleDomain.Trim().TrimStart('.').TrimEnd('.');
        if (h.Length == 0 || d.Length == 0)
            return false;
        return h.Equals(d, StringComparison.OrdinalIgnoreCase)
            || (h.Length > d.Length + 1
                && h[h.Length - d.Length - 1] == '.'
                && h.EndsWith(d, StringComparison.OrdinalIgnoreCase));
    }

    // What/How/Why (SCR-20261223-12, MED-24):
    // - What: Upgrades EvaluateReadOnlyDryRun to use exact dot-boundary domain matching (preventing
    //   "evilbank.com" from matching "bank.com") and real TextScoringEngine evaluation on `sample`.
    // - How: Evaluates whitelist/blacklist via IsDomainOrSubdomain, then scores `sample` via
    //   TextScoringEngine (using current intensity thresholds) and reflects real hits/points/directive.
    // - Why: Eliminates false suffix-substring whitelist bypasses and makes dry-run diagnostics truthful.
    internal string EvaluateReadOnlyDryRun(string requestBody)
    {
        string url = string.Empty;
        string sample = string.Empty;
        try
        {
            using var doc = JsonDocument.Parse(requestBody);
            if (doc.RootElement.TryGetProperty("url", out var u)) url = u.GetString() ?? string.Empty;
            if (doc.RootElement.TryGetProperty("sample", out var s)) sample = s.GetString() ?? string.Empty;
        }
        catch (JsonException) { }

        var current = JsonSerializer.Deserialize<DashboardConfig>(LoadConfigJson(), JsonOpts) ?? Defaults;
        var trimmedUrl = url.Trim();
        string host;
        if (trimmedUrl.Contains("://", StringComparison.Ordinal) && Uri.TryCreate(trimmedUrl, UriKind.Absolute, out var parsed))
            host = parsed.Host;
        else if (!trimmedUrl.Contains("://", StringComparison.Ordinal) && Uri.TryCreate("https://" + trimmedUrl, UriKind.Absolute, out var parsedSchemeless))
            host = parsedSchemeless.Host;
        else
            host = trimmedUrl;
        var inWl = (current.Whitelist ?? Array.Empty<string>()).Any(d => IsDomainOrSubdomain(host, d));
        var inBl = (current.Blacklist ?? Array.Empty<string>()).Any(d => IsDomainOrSubdomain(host, d));

        int hits = 0;
        double points = 0.0;
        double probability = 0.0;
        string l2Directive = "ALLOW";
        string verdict;

        if (inBl)
        {
            verdict = "Block (Personal Blacklist)";
        }
        else if (inWl)
        {
            verdict = "Allow (Personal Whitelist)";
        }
        else
        {
            if (!string.IsNullOrEmpty(sample))
            {
                if (_textScoringEngine is null)
                {
                    l2Directive = "UNWIRED";
                    verdict = $"Inspect (Intensity={current.Intensity})";
                }
                else
                {
                    var scorer = _textScoringEngine;
                    string carry = string.Empty;
                    int carryScanned = 0;
                    var seen = new HashSet<int>();
                    hits = scorer.CountFlaggedWordsStreaming(sample.AsSpan(), ref carry, seen, isFinal: true, ref carryScanned);
                    int byteLen = Math.Max(1, Encoding.UTF8.GetByteCount(sample));
                    points = scorer.PageDensityPoints(hits, byteLen, allowDensityBonus: true);
                    var decision = scorer.Decide(points, headless: false);
                    probability = decision.Probability;
                    if (decision.Directive == ActionDirective.BlockConnection)
                    {
                        l2Directive = "BLOCK";
                        verdict = "Block (L2 Text Scoring)";
                    }
                    else if (decision.Gray == GrayBand.Yes || decision.Directive is null)
                    {
                        l2Directive = "GRAY_ESCALATE";
                        verdict = "Escalate (L2 Gray Band)";
                    }
                    else
                    {
                        l2Directive = "ALLOW";
                        verdict = $"Inspect (Intensity={current.Intensity})";
                    }
                }
            }
            else
            {
                verdict = $"Inspect (Intensity={current.Intensity})";
            }
        }

        string l0Status = _interceptionEngine is null
            ? "Unwired"
            : (_interceptionEngine.IsActivelyRoutingTraffic ? "WfpAndSystemProxy (Active)" : "Inactive");

        return JsonSerializer.Serialize(new
        {
            readOnly = true,
            url,
            host,
            intensity = current.Intensity,
            sampleLength = sample.Length,
            verdict,
            textScore = new
            {
                hits,
                points,
                probability,
                directive = l2Directive
            },
            layers = new
            {
                l0 = l0Status,
                l05 = "ShardedDiskVerdictStore (AES-256-GCM)",
                l1 = inBl ? "BLOCK" : (inWl ? "ALLOW" : "PASS_TO_L2"),
                l2 = $"TextScoringEngine ({l2Directive}, hits={hits}, pts={points})",
                l3 = "PixelHeuristics + AVX2 pHash + I-Frame",
                l4 = "AppContainer ONNX (Vision v4.2 + DictaBERT v2)"
            }
        }, JsonOpts);
    }
}
