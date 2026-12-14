namespace Magen.AI;

using Magen.Shared;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

/// <summary>DI surface for Module 4. Only this class is public.</summary>
public static class DependencyInjection
{
    public static IServiceCollection AddMagenAI(this IServiceCollection services)
    {
        // Admission control (gray-band predicate + live IUnifiedPolicyProvider + saturation safe-defaults).
        services.AddSingleton<AdmissionControl>(sp =>
            new AdmissionControl(
                thresholds: null,
                maxInFlight: 4,
                policyProvider: sp.GetService<IUnifiedPolicyProvider>()));

        // Engine shells — Empty state until signed weights arrive.
        services.AddSingleton<TextEngine>();
        services.AddSingleton<ImageEngine>();
        services.AddSingleton<VideoEngine>();

        // Ring-buffer channel to the sandboxed AI process:
        // MmfRingBufferChannel publishes jobs into ACL-hardened shared memory for
        // Magen.AI.Worker.exe (AppContainer). RingBufferChannel remains registered
        // as a concrete fallback/test seam.
        services.AddOptions<AiWorkerOptions>()
            .BindConfiguration("AiWorker");
        services.AddSingleton<RingBufferChannel>();
        services.AddSingleton<IAiInferenceChannel>(sp =>
        {
            var opts = sp.GetRequiredService<IOptionsMonitor<AiWorkerOptions>>().CurrentValue;
            var rgbDecoder = sp.GetService<IRgb384ImageDecoder>();
            return new MmfRingBufferChannel(opts.SlotCount, opts.SlowPathBudgetMs, opts.RingName, rgbDecoder);
        });

        // AppContainer sandbox launcher + supervised restart hosted service.
        // Registered as concrete singleton first so MultimodalRouter observes real IsWorkerHealthy (BUG-23).
        services.AddSingleton<SandboxLauncher>();
        services.AddSingleton<SandboxLauncherHostedService>();
        services.AddHostedService(sp => sp.GetRequiredService<SandboxLauncherHostedService>());

        // Production multimodal dispatch: routes Text, Image, and Video frame requests actively to IAiInferenceChannel.
        services.AddSingleton<MultimodalRouter>(sp =>
        {
            var channel = sp.GetRequiredService<IAiInferenceChannel>();
            var supervisor = sp.GetRequiredService<SandboxLauncherHostedService>();
            var policyProvider = sp.GetService<IUnifiedPolicyProvider>();
            Func<bool> isReady = () => supervisor.IsWorkerHealthy;

            var router = new MultimodalRouter(failClosedOnUnavailable: true);
            router.Register(new IpcMultimodalAnalyzer(Modality.Text, channel, "ipc-text-analyzer", isReady, policyProvider, failClosedOnTimeout: true));
            router.Register(new IpcMultimodalAnalyzer(Modality.Image, channel, "ipc-image-analyzer", isReady, policyProvider, failClosedOnTimeout: true));
            router.Register(new IpcMultimodalAnalyzer(Modality.Video, channel, "ipc-video-analyzer", isReady, policyProvider, failClosedOnTimeout: true));
            return router;
        });

        return services;
    }
}
