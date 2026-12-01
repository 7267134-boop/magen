namespace Magen.Tests;

using Magen.AI;
using Magen.Core;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Interception;
using Magen.Shared;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Xunit;

// ============================================================================
// COMPOSITION ROOT DI VALIDATION SUITE (Magen 2.1 QA-Verified)
// Builds real HostApplicationBuilder containers for both Magen.Core and
// Magen.Watchdog with ValidateOnBuild = true and ValidateScopes = true so
// missing registrations or broken lifetime scopes fail CI immediately.
// ============================================================================
public class CompositionRootDiTests
{
    [Fact]
    public void MagenCore_CompositionRoot_ValidatesOnBuild_And_ResolvesAllContracts()
    {
        var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
        {
            DisableDefaults = true,
        });

        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Dns:UpstreamDnsIp"] = "1.1.1.1",
            ["Dns:UpstreamDnsPort"] = "53",
            ["AiWorker:AutoLaunchWorker"] = "false",
            ["ConfigApi:Port"] = "0",
        });

        builder.ConfigureContainer(new DefaultServiceProviderFactory(new ServiceProviderOptions
        {
            ValidateOnBuild = true,
            ValidateScopes = true,
        }));

        builder.Services.AddLogging();

        // Mirror Magen.Core/Program.cs module registrations verbatim.
        // Note: AddMagenCore() already registers Worker as both singleton and IHostedService.
        builder.Services.AddMagenInterception();
        builder.Services.AddMagenFastPath();
        builder.Services.AddMagenInspection();
        builder.Services.AddMagenAI();
        builder.Services.AddMagenCore();

        builder.Services.AddOptions<DnsOptions>()
            .BindConfiguration("Dns")
            .Validate(o => o.IsValid(), "Dns:UpstreamDnsIp must be a valid IP address.")
            .ValidateOnStart();
        builder.Services.AddOptions<IngestionOptions>().BindConfiguration("Ingestion");
        builder.Services.AddOptions<AiWorkerOptions>().BindConfiguration("AiWorker");
        builder.Services.AddOptions<ConfigApiOptions>().BindConfiguration("ConfigApi");

        builder.Services.AddHostedService<LoopbackConfigApi>();

        using var host = builder.Build();

        // Verify all frozen module boundaries resolve cleanly without missing dependencies.
        Assert.NotNull(host.Services.GetRequiredService<IInterceptionEngine>());
        Assert.NotNull(host.Services.GetRequiredService<ITrafficSteeringEngine>());
        Assert.NotNull(host.Services.GetRequiredService<IRoutingPolicy>());
        Assert.NotNull(host.Services.GetRequiredService<IMembershipFilter>());
        Assert.NotNull(host.Services.GetRequiredService<IFastPathEngine>());
        Assert.NotNull(host.Services.GetRequiredService<IDnsSinkhole>());
        Assert.NotNull(host.Services.GetRequiredService<IDnsFeedbackReporter>());
        Assert.NotNull(host.Services.GetRequiredService<IPipelineOrchestrator>());
        Assert.NotNull(host.Services.GetRequiredService<IAiInferenceChannel>());
        Assert.NotNull(host.Services.GetRequiredService<ICoreMetricsSink>());
        Assert.NotNull(host.Services.GetRequiredService<IpcCommandListener>());
        Assert.NotNull(host.Services.GetRequiredService<WatchdogArbiter>());
        Assert.NotNull(host.Services.GetRequiredService<DpapiMachineSecretStore>());

        var hostedServices = host.Services.GetServices<IHostedService>().ToList();
        Assert.Equal(1, hostedServices.Count(s => s is Worker));
        Assert.Contains(hostedServices, s => s is LoopbackConfigApi);
        Assert.Contains(hostedServices, s => s is HeartbeatEmitterService);
        Assert.Contains(hostedServices, s => s is AdminAuditApi);
    }

    [Fact]
    public void MagenWatchdog_CompositionRoot_ValidatesOnBuild_And_RegistersWatchdogService()
    {
        var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
        {
            DisableDefaults = true,
        });

        builder.ConfigureContainer(new DefaultServiceProviderFactory(new ServiceProviderOptions
        {
            ValidateOnBuild = true,
            ValidateScopes = true,
        }));

        builder.Services.AddLogging();

        // Mirror Magen.Watchdog/Program.cs registrations verbatim.
        builder.Services.AddSingleton<WatchdogArbiter>();
        builder.Services.AddHostedService<MagenWatchdogService>();

        using var host = builder.Build();

        Assert.NotNull(host.Services.GetRequiredService<WatchdogArbiter>());
        var hostedServices = host.Services.GetServices<IHostedService>().ToList();
        Assert.Contains(hostedServices, s => s is MagenWatchdogService);
    }

    [Theory]
    [InlineData("1.1.1.1", 53, true)]
    [InlineData("9.9.9.9", 53, true)]
    [InlineData("not-an-ip", 53, false)]
    [InlineData("", 53, false)]
    [InlineData("1.1.1.1", 0, false)]
    public void DnsOptions_Validation_Enforces_ValidUpstreamEndpoint(string ip, int port, bool expectedValid)
    {
        var opts = new DnsOptions { UpstreamDnsIp = ip, UpstreamDnsPort = port };
        Assert.Equal(expectedValid, opts.IsValid());
    }
}
