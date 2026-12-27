namespace Magen.Shared;

using System.Net;

/// <summary>
/// DEPLOYMENT CONFIGURATION CONTRACTS ⟲ (configuration-injection prompt).
/// Strongly-typed Options-pattern bindings for every parameter that may vary
/// by environment. Bound from appsettings.json ("Dns"/"Ingestion"/"AiWorker"/
/// "ConfigApi"/"Interception"/"SecurityHardening" sections) via the Microsoft
/// Options pattern; defaults fall back to Constants so a missing file reproduces
/// compiled-in behavior exactly.
/// </summary>
public sealed class DnsOptions
{
    /// <summary>
    /// Upstream resolver for non-blocked queries ⟲ defaults to TEST-NET placeholder
    /// until configured (e.g., <see cref="Constants.DefaultUpstreamDnsIp"/>).
    /// </summary>
    public string UpstreamDnsIp { get; set; } = Constants.UpstreamDnsIpPlaceholder;
    public int UpstreamDnsPort { get; set; } = 53;
    public string CategorizedDatasetPath { get; set; } = "artifacts/dns/magen-dns-v3.2-categorized.tsv.gz";

    /// <summary>
    /// True while the upstream is still the shipped TEST-NET documentation IP.
    /// The sinkhole FAILS CLOSED per query (NXDOMAIN) instead of forwarding into
    /// the void until a real resolver is configured — see TUNING.md §1.
    /// </summary>
    public bool IsPlaceholderUpstream =>
        string.Equals(UpstreamDnsIp?.Trim(), Constants.UpstreamDnsIpPlaceholder,
                      StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Validates port range (1..65535) and parses the upstream IP before building
    /// an <see cref="IPEndPoint"/>; returns null when port or IP is invalid.
    /// </summary>
    public IPEndPoint? TryBuildUpstreamEndpoint()
    {
        if (UpstreamDnsPort is < 1 or > 65535)
            return null;

        return IPAddress.TryParse(UpstreamDnsIp?.Trim(), out var ip)
            ? new IPEndPoint(ip, UpstreamDnsPort)
            : null;
    }

    /// <summary>Validation predicate for OptionsBuilder.ValidateOnStart.</summary>
    public bool IsValid() =>
        UpstreamDnsPort is >= 1 and <= 65535 &&
        TryBuildUpstreamEndpoint() != null;
}

/// <summary>
/// Blocklist / dictionary sourcing ⟲ blueprint §5 placeholders promoted to config:
/// BLOCKLIST_URLS becomes a real (empty-by-default) list; dictionary path is
/// deploy-relative rather than baked in.
/// </summary>
public sealed class IngestionOptions
{
    // LOW-16 (SCR-20261226-21): Align default DictionaryPath with canonical signed models/dictionary_v2.mdic.
    public string DictionaryPath { get; set; } =
        "models/dictionary_v2.mdic";
    public string CalibrationProfilePath { get; set; } = "artifacts/modesty-calibration-0-100.json";
    public string SniBypassPath { get; set; } = "artifacts/sni-bypass-il.json";
    public string TrustPolicyPath { get; set; } = "artifacts/trust-policy.json";

    public List<string> BlocklistUrls { get; set; } = new();

    /// <summary>
    /// Fail-closed disk cache for fetched DNS blocklists ⟲ (03.3).
    /// Empty ⇒ %ProgramData%\Magen\blocklists.
    /// </summary>
    public string CacheDirectory { get; set; } = string.Empty;

    /// <summary>Signed-bundle directory override (empty ⇒ installer default).</summary>
    public string BundleDirectory { get; set; } = "artifacts/bundles";
    public string BundledDnsSeedPath { get; set; } = "artifacts/dns/magen-dns-v3.2-categorized.tsv.gz";
}

/// <summary>
/// Sandboxed AI worker topology ⟲ SandboxLauncher/RingProtocol contract:
/// ring identity, slot depth, and inference deadline now flow from config,
/// and the ONNX model path is deploy-relative.
/// </summary>
public sealed class AiWorkerOptions
{
    /// <summary>Must match RingProtocol.RingName (wire contract; single definition lives there).</summary>
    public string RingName { get; set; } = "MagenAiRingBuffer";
    public int SlotCount { get; set; } = 16;
    public int SlowPathBudgetMs { get; set; } = 200;
    public string VisionModelRelativePath { get; set; } = "models/vision_mobilenetv3_v4_1_qa_int8.onnx";
    public string ModelRelativePath { get; set; } = "models/text_dictabert_int8.onnx";
    public string TokenizerVocabRelativePath { get; set; } = "models/vocab.txt";

    /// <summary>
    /// Deploy-relative path of the sandboxed worker executable ⟲ FIX (audit F-2):
    /// the launcher is now actually wired into startup via
    /// SandboxLauncherHostedService; without it the AI slow-path stayed inert
    /// (every escalation timed out to safe-default block).
    /// </summary>
    public string WorkerExeRelativePath { get; set; } = "Magen.AI.Worker.exe";

    /// <summary>
    /// Master switch for automatic sandbox launch. Tests / CI set false;
    /// production keeps true so L4 escalation has a live consumer.
    /// </summary>
    public bool AutoLaunchWorker { get; set; } = true;
}

/// <summary>
/// LOOPBACK CONFIG API ⟲ docs/UI-INTEGRATION.md contract — FIX (audit F-1):
/// Bound to 127.0.0.1 ONLY; PUT atomically rewrites dynamic-filtering.json.
/// </summary>
public sealed class ConfigApiOptions
{
    /// <summary>Fixed by the UI contract (ui/app.js). Loopback only.</summary>
    public int Port { get; set; } = 8099;

    /// <summary>
    /// Absolute path of dynamic-filtering.json. Empty ⇒ %ProgramData%\Magen\config\dynamic-filtering.json.
    /// Tests inject a tmp path.
    /// </summary>
    public string ConfigFilePath { get; set; } = string.Empty;

    /// <summary>Maximum accepted PUT body — the dashboard payload is ~200 bytes.</summary>
    public int MaxBodyBytes { get; set; } = 8 * 1024;
}

/// <summary>
/// Interception transport &amp; WFP session configuration (Magen 2.4 AV-safe hardening).
/// Defaults to driverless WfpAndSystemProxy mode and dynamic WFP sessions so consumer
/// installations never require unsigned/third-party kernel drivers or persistent boot-time blocks.
/// </summary>
public sealed class InterceptionOptions
{
    /// <summary>
    /// Active interception transport mode. Defaults to <see cref="InterceptionMode.WfpAndSystemProxy"/>.
    /// Setting <see cref="InterceptionMode.Auto"/> probes WinDivert availability and gracefully
    /// falls back to <see cref="InterceptionMode.WfpAndSystemProxy"/> if absent.
    /// </summary>
    public InterceptionMode Mode { get; set; } = InterceptionMode.WfpAndSystemProxy;

    /// <summary>
    /// Uses a dynamic WFP session in standard consumer mode so filters auto-release cleanly on exit.
    /// Set to false only for opt-in enterprise persistent lockdown deployments.
    /// </summary>
    public bool UseDynamicWfpSession { get; set; } = true;
}

/// <summary>
/// Runtime security hardening toggles (Magen 2.4 AV-safe hardening).
/// Both runtime service DACL lockdown and silent runtime Root CA injection default to false
/// for standard consumer installations to eliminate security-tool behavioral heuristics.
/// </summary>
public sealed class SecurityHardeningOptions
{
    /// <summary>
    /// Opt-in enterprise flag for runtime SCM service DACL lockdown via SetServiceObjectSecurity.
    /// Defaults to false so consumer installations rely on standard Windows SCM Failure Recovery
    /// and authenticated --verify-uninstall.
    /// </summary>
    public bool EnableRuntimeServiceDaclLockdown { get; set; } = false;

    /// <summary>
    /// Opt-in flag controlling whether background service startup may write to LocalMachine\Root.
    /// Defaults to false; use explicit interactive CLI verbs (--install-ca / --uninstall-ca) instead.
    /// </summary>
    public bool AutoInstallRootCaAtRuntime { get; set; } = false;
}

/// <summary>
/// Magen 2.5 Dynamic Encrypted Client Cache configuration (0 GB Disabled up to 4 GB Max).
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why):
/// - What: Exposes user-selectable disk allocation from 0 bytes (RAM-only fast-path, zero disk files)
///   up to 4 GB (64 x 64 MB virtual shards), plus AES-256-GCM encryption and HMAC-SHA256-128 blind indexing.
/// - Why: Default 1 GB allocation with a 4 GB hard cap keeps the front-filter memory footprint bounded
///   inside the &lt;64 MB RAM budget while delivering high cache hit rates.
/// </remarks>
public sealed class DiskCacheOptions
{
    /// <summary>
    /// User-allocated disk cache size in bytes. 0 = disabled (RAM-only); valid range 0 .. 4 GB.
    /// Defaults to 1 GB (<see cref="Constants.VerdictStoreDefaultMaxDiskBytes"/>).
    /// </summary>
    public long MaxDiskCacheBytes { get; set; } = Constants.VerdictStoreDefaultMaxDiskBytes;

    /// <summary>Enables AES-256-GCM authenticated encryption + 24-byte AAD on every 4 KB SSD page.</summary>
    public bool EnableEncryptionAtRest { get; set; } = true;

    /// <summary>Enables HMAC-SHA256-128 keyed blind indexing to prevent offline browsing-history dictionary attacks.</summary>
    public bool EnableBlindIndexing { get; set; } = true;

    /// <summary>Enables idle-time background pre-warming for aging Graylist and high-frequency domains.</summary>
    public bool EnableIdlePreWarming { get; set; } = true;

    /// <summary>Custom cache directory override (empty =&gt; %ProgramData%\Magen\verdict-store).</summary>
    public string CacheDirectory { get; set; } = string.Empty;

    /// <summary>Hot RAM LRU capacity across shards.</summary>
    public int HotRamLruCapacity { get; set; } = Constants.VerdictStoreDefaultHotLruCapacity;

    /// <summary>Clamps requested quota to the valid 0 .. 4 GB range.</summary>
    public long GetClampedQuotaBytes() =>
        MaxDiskCacheBytes <= 0
            ? Constants.VerdictStoreDisabledDiskBytes
            : Math.Clamp(MaxDiskCacheBytes, Constants.VerdictStoreMinDiskBytes, Constants.VerdictStoreMaxDiskBytesCap);
}

/// <summary>
/// Magen 2.6.2 User-Controlled Update &amp; Zero-Outbound Privacy Gate.
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why):
/// - What: Thread-safe live toggle controlling whether Magen may perform ANY outbound network fetch
///   (DNS blocklists, version checks, dictionary/model updates) plus validated HTTPS recovery portal URL.
/// - How (SHRD-03): Stores all policy flags in an immutable <see cref="GateState"/> snapshot swapped
///   atomically via <see cref="Volatile.Write{T}"/> / <see cref="Volatile.Read{T}"/>, preventing torn
///   reads across fields during concurrent <see cref="Apply"/> calls.
/// - Why: Guarantees zero unexpected outbound traffic and lets users toggle Strict Zero-Outbound Mode
///   or pause DNS/version updates without restarting the Windows service.
/// </remarks>
public sealed class RuntimeUpdatePolicyGate
{
    private sealed record GateState(
        bool StrictZeroOutboundMode,
        bool AutoCheckVersionUpdates,
        bool AutoUpdateDnsDatabases,
        bool AutoUpdateDictionariesAndModels,
        int DnsRefreshIntervalHours,
        string? RecoveryPortalUrl);

    private GateState _state = new(
        StrictZeroOutboundMode: false,
        AutoCheckVersionUpdates: false,
        AutoUpdateDnsDatabases: true,
        AutoUpdateDictionariesAndModels: false,
        DnsRefreshIntervalHours: 24,
        RecoveryPortalUrl: null);

    public bool StrictZeroOutboundMode => Volatile.Read(ref _state).StrictZeroOutboundMode;
    public bool AutoCheckVersionUpdates
    {
        get
        {
            var s = Volatile.Read(ref _state);
            return !s.StrictZeroOutboundMode && s.AutoCheckVersionUpdates;
        }
    }
    public bool IsDnsAutoUpdateAllowed
    {
        get
        {
            var s = Volatile.Read(ref _state);
            return !s.StrictZeroOutboundMode && s.AutoUpdateDnsDatabases;
        }
    }
    public bool AutoUpdateDictionariesAndModels
    {
        get
        {
            var s = Volatile.Read(ref _state);
            return !s.StrictZeroOutboundMode && s.AutoUpdateDictionariesAndModels;
        }
    }
    public int DnsRefreshIntervalHours => Volatile.Read(ref _state).DnsRefreshIntervalHours;
    public string? RecoveryPortalUrl => Volatile.Read(ref _state).RecoveryPortalUrl;

    /// <summary>
    /// Atomically applies a new update/zero-outbound policy snapshot and validates <paramref name="recoveryPortalUrl"/>
    /// as an absolute HTTPS URI (rejecting non-HTTPS or malformed URLs to null).
    /// </summary>
    public void Apply(
        bool strictZeroOutboundMode,
        bool autoCheckVersionUpdates,
        bool autoUpdateDnsDatabases,
        int dnsRefreshIntervalHours,
        bool autoUpdateDictionariesAndModels,
        string? recoveryPortalUrl = null)
    {
        string? validatedPortalUrl = null;
        if (!string.IsNullOrWhiteSpace(recoveryPortalUrl))
        {
            var trimmed = recoveryPortalUrl.Trim();
            if (Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) &&
                string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                validatedPortalUrl = trimmed;
            }
        }

        var next = new GateState(
            StrictZeroOutboundMode: strictZeroOutboundMode,
            AutoCheckVersionUpdates: autoCheckVersionUpdates,
            AutoUpdateDnsDatabases: autoUpdateDnsDatabases,
            AutoUpdateDictionariesAndModels: autoUpdateDictionariesAndModels,
            DnsRefreshIntervalHours: Math.Clamp(dnsRefreshIntervalHours, 6, 168),
            RecoveryPortalUrl: validatedPortalUrl);

        Volatile.Write(ref _state, next);
    }
}
