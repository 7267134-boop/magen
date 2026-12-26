namespace Magen.Core;

using Microsoft.Extensions.DependencyInjection;
using Magen.Shared;
using Microsoft.Extensions.DependencyInjection.Extensions;

/// <summary>DI surface for Module 5 (Magen.Core). Only this class is public (ArchitectureTests Rule 2).</summary>
public static class DependencyInjection
{
    public static IServiceCollection AddMagenCore(this IServiceCollection services)
    {
        services.TryAddSingleton(sp => sp.GetService<Microsoft.Extensions.Options.IOptions<ConfigApiOptions>>()?.Value ?? new ConfigApiOptions());
        // Magen 3.2 unified 7-tier 0..100 policy coordinator shared across DNS, DOM, Non-AI, AI, and Config API.
        services.TryAddSingleton<IUnifiedPolicyProvider>(sp =>
        {
            var initialIntensity = sp.GetService<IntensityProfile>()?.Intensity ?? Constants.DefaultNeutralIntensity;
            return new UnifiedPolicyCoordinator(initialIntensity, sp.GetService<HalachicModestyPolicyBinder>());
        });
        services.TryAddSingleton<Func<UnifiedPolicySnapshot>>(sp =>
            () => sp.GetRequiredService<IUnifiedPolicyProvider>().Current);

        // Live battery/CPU/GC/MMF resource governor ([R06-P3-01]).
        services.TryAddSingleton<IResourceBudgetProvider, SystemResourceGovernor>();

        // Survivability, credential storage, and offline challenge-response seam.
        services.TryAddSingleton<WatchdogArbiter>();
        services.TryAddSingleton<DpapiMachineSecretStore>();
        // What/How/Why (HIGH-16 / SCR-20261221-01): Register a single disk-persisted TamperEvidentAuditChain
        // shared by LoopbackConfigApi and AdminAuditApi so tamper/auth/config audit logs survive restarts.
        services.TryAddSingleton<TamperEvidentAuditChain>(sp =>
        {
            var secrets = sp.GetRequiredService<DpapiMachineSecretStore>();
            var auditPath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Magen", "state", "audit-chain.jsonl");
            return new TamperEvidentAuditChain(secrets.TryGetOrCreateAuditHmacKey32(), auditPath);
        });
        // LOW-11 (SCR-20261226-21): Removed dead unkeyed OfflineChallengeResponseVerifier DI registration (constructed directly with trusted key where used).
        services.TryAddSingleton<RsaRecoveryChallengeVerifier>();
        services.TryAddSingleton<RuntimeUpdatePolicyGate>();

        // IPC command listener (lifecycle coordinated by Worker).
        services.TryAddSingleton<IpcCommandListener>();

        // Phased lifecycle owner + runtime metrics sink.
        services.TryAddSingleton<Worker>();
        services.TryAddSingleton<ICoreMetricsSink>(sp => sp.GetRequiredService<Worker>());
        services.AddHostedService(sp => sp.GetRequiredService<Worker>());

        // Envelope background services (MagenWatchdogService runs ONLY in Magen.Watchdog.exe).
        services.AddHostedService<HeartbeatEmitterService>();
        services.AddHostedService<AdminAuditApi>();

        return services;
    }
}
