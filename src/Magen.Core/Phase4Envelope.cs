namespace Magen.Core;

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

/// <summary>
/// PHASE 4 product-envelope DI: wires Magen.Core hardening, telemetry, and
/// supervision components. MagenWatchdogService is intentionally excluded —
/// it runs exclusively in the separate Magen.Watchdog.exe process.
/// </summary>
internal static class Phase4Envelope
{
    public static IServiceCollection AddMagenEnvelope(this IServiceCollection services)
    {
        services.TryAddSingleton<WatchdogArbiter>();
        services.TryAddSingleton<DpapiMachineSecretStore>();
        services.TryAddSingleton<OfflineChallengeResponseVerifier>();
        services.AddHostedService<HeartbeatEmitterService>();
        services.AddHostedService<AdminAuditApi>();
        return services;
    }
}
