using System.ComponentModel;
using Magen.Core;
using Magen.Shared;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

// ============================================================================
// MAGENWATCHDOG.EXE - dedicated guardian service host (Magen 2.4 AV-Safe Hardened).
// Runs in its own SYSTEM service process so MagenCore and MagenWatchdog
// mutually supervise each other.
// Runtime SCM DACL lockdown is strictly opt-in (default: false) via
// SecurityHardening:EnableRuntimeServiceDaclLockdown in appsettings.json.
// ============================================================================
var builder = Host.CreateDefaultBuilder(args)
    .UseContentRoot(AppContext.BaseDirectory)
    .UseWindowsService(options =>
    {
        options.ServiceName = MagenWatchdogService.WatchdogServiceName;
    })
    .ConfigureServices((ctx, services) =>
    {
        var securityOptions = new SecurityHardeningOptions();
        ctx.Configuration.GetSection("SecurityHardening").Bind(securityOptions);
        services.AddSingleton(securityOptions);

        if (!Environment.UserInteractive && securityOptions.EnableRuntimeServiceDaclLockdown)
        {
            try
            {
                // SCR-20261213-01 (F-064): Match MagenCore safety invariant — never harden Watchdog SCM DACL
                // unless an uninstall credential has already been seeded on this machine.
                var hasSeededCred = new DpapiMachineSecretStore().HasPassword();
                ServiceSecurity.TryHardenIfSeededAndEnabled(
                    MagenWatchdogService.WatchdogServiceName,
                    securityOptions.EnableRuntimeServiceDaclLockdown,
                    hasSeededCred);
            }
            catch (Win32Exception ex)
            {
                MagenTelemetry.Tamper($"watchdog-sddl-harden-failed:{ex.NativeErrorCode}");
            }
        }

        // What/How/Why (CRIT-04 / SCR-20261221-01): Share machine secret store in Watchdog host
        // so MagenWatchdogService can verify HMAC-signed upgrade-window leases from Magen.Core.
        services.AddSingleton<DpapiMachineSecretStore>();
        services.AddSingleton<WatchdogArbiter>();
        services.AddHostedService<MagenWatchdogService>();
    });

await builder.Build().RunAsync().ConfigureAwait(false);
