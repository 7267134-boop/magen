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
                ServiceSecurity.TryHardenIfEnabled(
                    MagenWatchdogService.WatchdogServiceName,
                    securityOptions.EnableRuntimeServiceDaclLockdown);
            }
            catch (Win32Exception ex)
            {
                MagenTelemetry.Tamper($"watchdog-sddl-harden-failed:{ex.NativeErrorCode}");
            }
        }

        services.AddSingleton<WatchdogArbiter>();
        services.AddHostedService<MagenWatchdogService>();
    });

await builder.Build().RunAsync().ConfigureAwait(false);
