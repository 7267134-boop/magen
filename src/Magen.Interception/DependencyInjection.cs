namespace Magen.Interception;

using Magen.Interception.Native;
using Magen.Shared;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

/// <summary>
/// DI composition surface for Module 1 (legacy DependencyInjection.cs pattern).
/// This class is the ONLY public surface of Magen.Interception; every
/// implementation is internal and bound through Magen.Shared interfaces.
/// </summary>
public static class DependencyInjection
{
    public static IServiceCollection AddMagenInterception(this IServiceCollection services)
    {
        // Trust policy document: first existing path wins (ProgramData deploy override -> repo seed);
        // a missing or corrupt document degrades to AllInspect (fail-safe, G2).
        services.AddSingleton(sp =>
        {
            var logger = sp.GetService<ILoggerFactory>()?.CreateLogger("TrustPolicy");
            foreach (var path in Constants.TrustPolicySearchPaths)
            {
                if (!File.Exists(path)) continue;
                try
                {
                    logger?.LogInformation("Loading trust policy from {Path}", path);
                    return TrustPolicyLoader.Load(path);
                }
                catch (Exception ex)
                {
                    logger?.LogError(ex,
                        "Failed to load trust policy from {Path} - degrading to AllInspect (fail-safe).", path);
                    return TrustPolicyDocument.AllInspect;
                }
            }
            logger?.LogWarning(
                "No trust-policy.json found - defaulting to AllInspect (everything inspects).");
            return TrustPolicyDocument.AllInspect;
        });

        // Layer L0 Persistent Signed-Process Trust Ledger (Magen 2.4).
        services.AddSingleton<IPersistentProcessTrustLedger>(_ => new PersistentSignedProcessTrustLedger());

        // Flow-to-PID correlation + real Authenticode reputation + trust classification (docs 02.3, G1).
        services.AddSingleton<ProcessCorrelationTable>();
        services.AddSingleton<IProcessReputationProvider, AuthenticodeProcessReputationProvider>();
        services.AddSingleton<TrustClassifier>(sp => new TrustClassifier(
            sp.GetRequiredService<IProcessReputationProvider>(),
            sp.GetService<TrustPolicyDocument>(),
            processLedger: sp.GetService<IPersistentProcessTrustLedger>()));

        // Trust-aware routing policy wired to TrafficRouter.RouteWithTrust via TrustClassifier.
        services.AddSingleton<IRoutingPolicy>(sp =>
            new RoutingPolicyAdapter(sp.GetRequiredService<TrustClassifier>()));

        // Reverse-NAT state for the transparent-proxy loop.
        services.AddSingleton<ReverseNatTable>();
        services.AddSingleton<IReverseNatTable>(sp => sp.GetRequiredService<ReverseNatTable>());

        services.AddSingleton<SystemProxyConfigurer>(sp =>
            new SystemProxyConfigurer(sp.GetService<ILogger<SystemProxyConfigurer>>()));

        services.AddSingleton<WfpFailClosedManager>(sp =>
            new WfpFailClosedManager(sp.GetService<InterceptionOptions>()));

        // Single authoritative WINDIVERT_LAYER_SOCKET listener feeding ProcessCorrelationTable.
        // Shared with WinDivertBoundary so only one SOCKET kernel handle is ever opened.
        // LOW-15 (SCR-20261226-21): Wire explicit headless classifier (fail-closed false when path unavailable).
        services.AddSingleton<SocketContextCapture>(sp => new SocketContextCapture(
            sp.GetRequiredService<ProcessCorrelationTable>(),
            sp.GetRequiredService<TrustClassifier>(),
            sp.GetRequiredService<ILogger<SocketContextCapture>>(),
            classifyHeadless: pid =>
            {
                try
                {
                    var path = ProcessAuthenticator.GetImagePath(pid);
                    if (string.IsNullOrWhiteSpace(path)) return false;
                    var name = Path.GetFileName(path);
                    return name.Equals("svchost.exe", StringComparison.OrdinalIgnoreCase)
                        || name.Equals("MsMpEng.exe", StringComparison.OrdinalIgnoreCase)
                        || name.Equals("TiWorker.exe", StringComparison.OrdinalIgnoreCase)
                        || name.Equals("TrustedInstaller.exe", StringComparison.OrdinalIgnoreCase);
                }
                catch
                {
                    return false;
                }
            },
            reverseNat: sp.GetService<ReverseNatTable>()));

        // Single WinDivertBoundary singleton instance shared across both frozen contracts
        // (supports AV-safe driverless WfpAndSystemProxy default with SystemProxyConfigurer and Auto fallback).
        services.AddSingleton<WinDivertBoundary>(sp => new WinDivertBoundary(
            sp.GetRequiredService<ProcessCorrelationTable>(),
            sp.GetRequiredService<TrustClassifier>(),
            sp.GetRequiredService<ReverseNatTable>(),
            sp.GetRequiredService<SocketContextCapture>(),
            sp.GetRequiredService<ILogger<WinDivertBoundary>>(),
            sp.GetService<InterceptionOptions>(),
            nativeLibraryProbe: null,
            systemProxyConfigurer: sp.GetService<SystemProxyConfigurer>()));
        services.AddSingleton<IInterceptionEngine>(sp => sp.GetRequiredService<WinDivertBoundary>());
        services.AddSingleton<ITrafficSteeringEngine>(sp => sp.GetRequiredService<WinDivertBoundary>());

        return services;
    }
}
