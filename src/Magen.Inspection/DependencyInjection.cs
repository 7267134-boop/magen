namespace Magen.Inspection;

using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Magen.Shared.Inspection;
using Magen.Shared.Inspection.Models;
using Magen.Inspection.Pipeline;
using Magen.Inspection.Pipeline.Hil;
using Magen.Inspection.Pipeline.Hil.Link;
using Magen.Inspection.Pipeline.Hil.Text;
using Magen.Inspection.Pipeline.Hil.Vision;
using Magen.Inspection.Pipeline.Hil.Video;

/// <summary>
/// Registers all Inspection module services into the DI container.
/// This is the ONLY public entry point for this module.
/// </summary>
public static class DependencyInjection
{
    public static IServiceCollection AddInspectionModule(this IServiceCollection services)
    {
        // Pipeline orchestration
        services.AddSingleton<IPipelineOrchestrator, PipelineManager>();
        services.AddSingleton<IStatisticalDecisionEngine, StatisticalDecisionEngine>();
        services.AddSingleton<ITtlCacheManager, PipelineCache>();
        services.AddSingleton<FilteringThresholds>();

        // Link Database (stub - swap for real DB in production)
        services.AddSingleton<ILinkDatabase, DummyLinkDatabase>();

        // HIL Stage
        services.AddSingleton<IFilteringStage, HilStage>();
        services.AddSingleton<DomParser>();
        services.AddSingleton<HilAggregator>();
        services.AddSingleton<HilConfiguration>();

        // HIL Channels
        services.AddSingleton<IHilChannel, TextAnalyzer>();
        services.AddSingleton<IHilChannel, LinkAnalyzer>();
        services.AddSingleton<IHilChannel, ImageAnalyzer>();
        services.AddSingleton<IHilChannel, VideoAnalyzer>();

        // HIL Tools
        services.AddSingleton<AhoCorasickMatcher>();
        services.AddSingleton<NaiveBayesClassifier>();
        services.AddSingleton<BloomFilter>();
        services.AddSingleton<SkinDetector>();
        services.AddSingleton<PerceptualHasher>();
        services.AddSingleton<FrameDifferencer>();

        // Memory cache for pipeline verdict caching
        services.AddMemoryCache();

        return services;
    }
}
