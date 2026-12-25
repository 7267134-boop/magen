namespace Magen.Core;

using Magen.FastPath;
using Magen.Inspect.MitmProxy;
using Magen.Interception;
using Magen.Interception.Native;
using Magen.Shared;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

/// <summary>
/// Runtime metrics sink implemented by Worker and exposed via DI so interception,
/// proxy, and AI components can report processed flows and completed AI jobs.
/// </summary>
public interface ICoreMetricsSink
{
    void ReportFlow();
    void ReportAiJob();
}

/// <summary>
/// PHASED SERVICE LIFECYCLE (Magen 3.2 Unified — [R06-P0-01] Hardened).
/// STARTUP  : WFP deny-all -> conditional DACL hardening (only if uninstall credential seeded) ->
///            IPC -> DNS &amp; MITM listeners -> Interception + LIVE routing verification ->
///            WFP permits / SystemProxy enforcement ONLY after active routing is verified!
/// SHUTDOWN : exact reverse (remove WFP permits FIRST -> instant re-lockdown).
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why — [R06-P0-01]):
/// - What: Eliminates the P0 bug at legacy Worker.cs:124 where <c>_wfp.OpenDynamicPermits()</c> was
///   called unconditionally even when <c>WfpAndSystemProxy</c> mode was a no-op (<c>IsActivelyRoutingTraffic == false</c>).
/// - How: Checks <c>_interceptor.IsActivelyRoutingTraffic</c> and <c>VerifySelfLoopbackProbeAsync</c>.
///   If active kernel interception is verified (WinDivert), opens dynamic permits; otherwise in
///   <c>WfpAndSystemProxy</c> mode, invokes <see cref="ISystemProxyEnforcement"/> (per-app WFP rule
///   for MagenCore PID only + blocking direct 80/443/53/853 bypass). If neither is verified, stays
///   Fail-Closed in WFP deny-all and logs a critical fault.
/// - Why: Guarantees 0% unfiltered traffic leak in default consumer deployments.
/// </remarks>
internal sealed class Worker : BackgroundService, ICoreMetricsSink
{
    private readonly IInterceptionEngine _interceptor;
    private readonly IDnsSinkhole _sinkhole;
    private readonly MitmProxyCore _mitmProxy;
    private readonly WfpFailClosedManager _wfp;
    private readonly IpcCommandListener _ipc;
    private readonly IHostApplicationLifetime _lifetime;
    private readonly ILogger<Worker> _logger;
    private readonly DnsSourceFetcher? _dnsFetcher;
    private readonly SecurityHardeningOptions _securityOptions;
    private readonly ISystemProxyEnforcement? _systemProxyEnforcement;
    private readonly DpapiMachineSecretStore? _secretStore;
    private readonly DateTimeOffset _startedUtc = DateTimeOffset.UtcNow;

    private readonly object _permitGate = new();
    private bool _stopped;
    private long _flowsProcessed;
    private long _aiJobs;
    private int _hardenedSuccessfully;
    private int _authorizedUninstallRequested;

    public Worker(
        IInterceptionEngine interceptor,
        IDnsSinkhole sinkhole,
        MitmProxyCore mitmProxy,
        WfpFailClosedManager wfp,
        IpcCommandListener ipc,
        IHostApplicationLifetime lifetime,
        ILogger<Worker> logger,
        DnsSourceFetcher? dnsFetcher = null,
        SecurityHardeningOptions? securityOptions = null,
        ISystemProxyEnforcement? systemProxyEnforcement = null,
        DpapiMachineSecretStore? secretStore = null)
    {
        _interceptor = interceptor;
        _sinkhole = sinkhole;
        _mitmProxy = mitmProxy;
        _wfp = wfp;
        _ipc = ipc;
        _lifetime = lifetime;
        _logger = logger;
        _dnsFetcher = dnsFetcher;
        _securityOptions = securityOptions ?? new SecurityHardeningOptions();
        _systemProxyEnforcement = systemProxyEnforcement;
        _secretStore = secretStore;
    }

    internal void MarkAuthorizedUninstall() => Interlocked.Exchange(ref _authorizedUninstallRequested, 1);

    /// <summary>
    /// What/How/Why (SCR-20261222-11, MED-16):
    /// Locks %ProgramData%\Magen\secrets, %ProgramData%\Magen\config, and dynamic-filtering.json
    /// strictly to NT AUTHORITY\SYSTEM when running as a Windows service (!isUserInteractive).
    /// Returns the list of locked targets for deterministic cross-platform verification.
    /// </summary>
    internal static IReadOnlyList<string> LockdownServiceDirectoriesOnStartup(
        string? programDataRoot,
        bool isUserInteractive,
        Action<string>? lockSecretsDir = null,
        Action<string>? lockConfigDir = null,
        Action<string>? lockConfigFile = null)
    {
        var locked = new List<string>(3);
        if (isUserInteractive || string.IsNullOrWhiteSpace(programDataRoot))
            return locked;

        bool hasInjectedDelegates = lockSecretsDir is not null || lockConfigDir is not null || lockConfigFile is not null;
        if (!hasInjectedDelegates && !OperatingSystem.IsWindows())
            return locked;

        var secretsDir = Path.Combine(programDataRoot, "Magen", "secrets");
        if (Directory.Exists(secretsDir))
        {
            if (lockSecretsDir is not null)
                lockSecretsDir(secretsDir);
            else if (OperatingSystem.IsWindows())
                DpapiMachineSecretStore.LockDownDirectory(secretsDir);
            locked.Add(secretsDir);
        }

        var configDir = Path.Combine(programDataRoot, "Magen", "config");
        if (Directory.Exists(configDir))
        {
            if (lockConfigDir is not null)
                lockConfigDir(configDir);
            else if (OperatingSystem.IsWindows())
                SecureDirectoryAcl.EnsureSystemOnlyDirectory(configDir, allowAdminDuringInstaller: false);
            locked.Add(configDir);

            var configFile = Path.Combine(configDir, "dynamic-filtering.json");
            if (File.Exists(configFile))
            {
                if (lockConfigFile is not null)
                    lockConfigFile(configFile);
                else if (OperatingSystem.IsWindows())
                    SecureDirectoryAcl.EnsureSystemOnlyFile(configFile);
                locked.Add(configFile);
            }
        }

        return locked;
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        try
        {
            // Phase 1: WFP base deny-all + conditional DACL lockdown (only if uninstall credential is seeded!)
            _wfp.InstallPersistentDenyAll();
            // What/How/Why (SCR-20261222-11, MED-16):
            // Lock BOTH %ProgramData%\Magen\secrets AND %ProgramData%\Magen\config (plus dynamic-filtering.json)
            // strictly to NT AUTHORITY\SYSTEM on service startup, removing installer BuiltinAdministrators ACE.
            LockdownServiceDirectoriesOnStartup(
                programDataRoot: Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                isUserInteractive: Environment.UserInteractive);

            bool hasSeededCredential = ServiceSecurity.IsUninstallCredentialSeeded();
            if (!Environment.UserInteractive &&
                ServiceSecurity.TryHardenIfSeededAndEnabled(
                    "MagenCore",
                    _securityOptions.EnableRuntimeServiceDaclLockdown,
                    hasSeededCredential))
            {
                Interlocked.Exchange(ref _hardenedSuccessfully, 1);
                _logger.LogInformation("[PHASE1] Service DACL hardened (uninstall credential verified).");
            }
            else
            {
                _logger.LogInformation(
                    "[PHASE1] Runtime service DACL lockdown deferred (enabled={Enabled}, seeded={Seeded}).",
                    _securityOptions.EnableRuntimeServiceDaclLockdown,
                    hasSeededCredential);
            }

            // Phase 2: IPC command listener
            await _ipc.StartAsync(ct).ConfigureAwait(false);
            _logger.LogInformation("[PHASE2] IPC command listener up ({Command}).", Constants.CommandPipeName);

            // Phase 3: Ensure cached DNS blocklist is loaded BEFORE opening listeners
            if (_dnsFetcher is not null)
            {
                await _dnsFetcher.EnsureInitialCacheLoadedAsync(ct).ConfigureAwait(false);
            }

            await _sinkhole.StartAsync(ct).ConfigureAwait(false);
            _logger.LogInformation("[PHASE3a] DNS sinkhole listening :{Port}.", Constants.DnsSinkholePort);

            _mitmProxy.Start();
            _logger.LogInformation("[PHASE3b] MITM proxy listening :{Port}.", Constants.MitmProxyPort);

            // Phase 4: Interception — verify LIVE traffic routing before touching WFP!
            await _interceptor.StartAsync(ct).ConfigureAwait(false);
            var activeMode = _interceptor is WinDivertBoundary boundary
                ? boundary.ActiveMode
                : InterceptionMode.WfpAndSystemProxy;

            bool routingActive = _interceptor.IsActivelyRoutingTraffic &&
                                 await _interceptor.VerifySelfLoopbackProbeAsync(ct).ConfigureAwait(false);

            _logger.LogInformation(
                "[PHASE4] Interception started (mode={Mode}, activelyRouting={Active}).",
                activeMode, routingActive);

            // Phase 5 ([R06-P0-01], SCR-20261213-01 F-023, Wave43 G1): NEVER call OpenDynamicPermits()
            // unconditionally or after StopAsync has begun.
            lock (_permitGate)
            {
                if (_stopped || ct.IsCancellationRequested)
                    return;

                if (routingActive)
                {
                    _wfp.OpenDynamicPermits(activeMode);
                    _logger.LogInformation("[PHASE5] Verified kernel interception active (mode={Mode}) — dynamic WFP permits open.", activeMode);
                }
                else if (_systemProxyEnforcement is not null &&
                         _systemProxyEnforcement.TryApplySystemProxyEnforcementRules(
                             Environment.ProcessId,
                             Constants.MitmProxyPort,
                             Constants.DnsSinkholePort))
                {
                    _logger.LogInformation(
                        "[PHASE5] SystemProxy per-app WFP enforcement active (PID={Pid}, proxy=:{Proxy}, dns=:{Dns}).",
                        Environment.ProcessId, Constants.MitmProxyPort, Constants.DnsSinkholePort);
                }
                else
                {
                    // Fail-Closed: do NOT open universal WFP permits while traffic is unrouted!
                    MagenTelemetry.Tamper("worker-interception-unverified-staying-fail-closed");
                    _logger.LogCritical(
                        "[PHASE5] BLOCKED OpenDynamicPermits(): mode={Mode} reported IsActivelyRoutingTraffic=false " +
                        "and no SystemProxy enforcement succeeded. Remaining in WFP Fail-Closed lockdown.",
                        activeMode);
                }
            }

            await Task.Delay(Timeout.InfiniteTimeSpan, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Normal graceful shutdown
        }
        catch (Exception ex)
        {
            _logger.LogCritical(ex, "Startup phase failed — REMAINING IN LOCKDOWN.");
            _lifetime.StopApplication();
        }
    }

    public override async Task StopAsync(CancellationToken ct)
    {
        _logger.LogInformation("[TEARDOWN] Reverse-order shutdown initiated.");

        lock (_permitGate)
        {
            _stopped = true;
            try { _wfp.RemovePermits(); _logger.LogInformation("[T1] WFP permits removed."); }
            catch (Exception ex) { _logger.LogError(ex, "[T1] permit removal fault (deny-all still holds)."); }
        }

        try { await _interceptor.StopAsync().ConfigureAwait(false); _logger.LogInformation("[T2] Interception stopped."); }
        catch (Exception ex) { _logger.LogError(ex, "[T2] interception stop fault."); }

        try { _mitmProxy.Stop(); _logger.LogInformation("[T3a] MITM proxy stopped."); }
        catch (Exception ex) { _logger.LogError(ex, "[T3a] MITM proxy stop fault."); }

        try { await _sinkhole.DisposeAsync().ConfigureAwait(false); _logger.LogInformation("[T3b] DNS sinkhole disposed."); }
        catch (Exception ex) { _logger.LogError(ex, "[T3b] DNS sinkhole dispose fault."); }

        try { await _ipc.StopAsync(ct).ConfigureAwait(false); _logger.LogInformation("[T4] IPC stopped."); }
        catch (Exception ex) { _logger.LogError(ex, "[T4] IPC stop fault."); }

        if (!Environment.UserInteractive &&
            Volatile.Read(ref _hardenedSuccessfully) != 0 &&
            Volatile.Read(ref _authorizedUninstallRequested) != 0)
        {
            try { ServiceSecurity.Restore("MagenCore"); _logger.LogInformation("[T5] SDDL restored."); }
            catch (Exception ex) { _logger.LogError(ex, "[T5] SDDL restore fault."); }
        }

        await base.StopAsync(ct).ConfigureAwait(false);
    }

    internal long FlowsProcessed => Interlocked.Read(ref _flowsProcessed);
    internal long AiJobsCompleted => Interlocked.Read(ref _aiJobs);
    internal TimeSpan Uptime => DateTimeOffset.UtcNow - _startedUtc;
    internal int ModulesRunning => 5;

    public void ReportFlow() => Interlocked.Increment(ref _flowsProcessed);
    public void ReportAiJob() => Interlocked.Increment(ref _aiJobs);
}
