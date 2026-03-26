namespace Magen.Traffic;

using Microsoft.Extensions.DependencyInjection;
using Magen.Traffic.Proxy;
using Magen.Traffic.Wfp;

/// <summary>
/// Registers all Traffic module services into the DI container.
/// This is the ONLY public entry point for this module.
/// </summary>
public static class DependencyInjection
{
    public static IServiceCollection AddTrafficModule(this IServiceCollection services)
    {
        // WFP Firewall
        services.AddSingleton<WfpManager>();

        // WinDivert packet interception
        services.AddSingleton<WinDivertManager>();
        services.AddSingleton<NetworkInterceptor>();

        // Process correlation
        services.AddSingleton<ProcessCorrelationTable>();
        services.AddSingleton<IProcessCorrelation>(sp => sp.GetRequiredService<ProcessCorrelationTable>());

        // HTTP Proxy
        services.AddSingleton<ProxyManager>();

        // DNS Sinkhole
        services.AddSingleton<DnsProxyManager>();

        // Public Manager
        services.AddSingleton<Magen.Shared.Traffic.ITrafficManager, TrafficManager>();

        return services;
    }
}
