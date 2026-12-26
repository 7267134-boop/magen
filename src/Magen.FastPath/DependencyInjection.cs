namespace Magen.FastPath;

using Magen.Shared;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

/// <summary>
/// DI surface for Module 2 (Magen 3.2 Unified FastPath &amp; DNS Ultra-Gate). Only this class is public (Rule 2).
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why):
/// - What: Registers all 2.6.2-Hardened L0.5 encrypted cache services alongside all 2.5-DNS Ultra-Gate
///   services (CategorizedDnsIndexProvider, DnsAdaptiveLearningEngine) in one unified composition root.
/// - How: Wires CategorizedDnsIndexProvider into DomainVerdictEngine and DnsSourceFetcher, and wires
///   DnsAdaptiveLearningEngine (backed by SiteReputationStore + ShardedDiskVerdictStore) into DnsSinkholeResponder.
/// - Why: Closes [R01-P0-01] DI gap where 2.5-DNS components were absent from 2.6.2 FastPath registration.
/// </remarks>
public static class DependencyInjection
{
    public static IServiceCollection AddMagenFastPath(this IServiceCollection services)
    {
        services.AddOptions<DnsOptions>()
            .BindConfiguration("Dns")
            .Validate(o => o.IsValid(), "Dns:UpstreamDnsIp must be a valid IP address.");
        services.AddOptions<IngestionOptions>()
            .BindConfiguration("Ingestion");
        services.AddOptions<DiskCacheOptions>()
            .BindConfiguration("DiskCache");

        services.AddSingleton<IntensityProfile>(sp =>
            DynamicProfileLoader.Load(
                sp.GetService<Microsoft.Extensions.Logging.ILoggerFactory>()?
                    .CreateLogger("Magen.FastPath.DynamicProfileLoader")));
        services.AddSingleton<ResourceGovernor>();
        services.AddSingleton<VisitHistoryCache>();
        services.AddSingleton<DynamicListStore>();
        // DNS-01: Guarantee RuntimeUpdatePolicyGate is always registered (fail-closed Zero-Outbound gate).
        services.TryAddSingleton<RuntimeUpdatePolicyGate>();
        // STOR-11: Explicitly enable DPAPI machine-sealed AES-256-GCM encryption for dynamic lists.
        services.AddSingleton<DynamicStatePersistence>(sp =>
        {
            var dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Magen", "state");
            return new DynamicStatePersistence(
                Path.Combine(dir, "dynamic-lists.json"),
                useMachineSealedKey: true);
        });
        services.AddHostedService<DynamicStateHost>();

        // ── Magen 3.2 Layer L0.5 Encrypted Sharded Disk Store & Intensity-Aware Site Reputation ──
        services.AddSingleton<IShardedVerdictStore>(sp =>
        {
            var opts = sp.GetService<IOptions<DiskCacheOptions>>()?.Value ?? new DiskCacheOptions();
            long quotaBytes = opts.GetClampedQuotaBytes();
            var preferred = !string.IsNullOrWhiteSpace(opts.CacheDirectory)
                ? opts.CacheDirectory
                : Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                    "Magen", "verdict-store");
            try
            {
                return new ShardedDiskVerdictStore(
                    preferred,
                    maxDiskBytes: quotaBytes,
                    hotLruCapacity: opts.HotRamLruCapacity,
                    enableEncryption: opts.EnableEncryptionAtRest);
            }
            catch (Exception)
            {
                var fallback = Path.Combine(Path.GetTempPath(), "Magen", "verdict-store");
                return new ShardedDiskVerdictStore(
                    fallback,
                    maxDiskBytes: quotaBytes,
                    hotLruCapacity: opts.HotRamLruCapacity,
                    enableEncryption: opts.EnableEncryptionAtRest);
            }
        });
        services.AddSingleton<ISiteReputationStore>(_ => new SiteReputationStore());
        services.AddSingleton<IUrlPrefixRuleStore>(sp =>
            new UrlPrefixRuleStore(sp.GetService<IShardedVerdictStore>()));
        services.AddSingleton<IPerceptualHashIndex>(sp =>
            new PerceptualHashIndex(sp.GetService<IShardedVerdictStore>()));
        services.AddSingleton<IDomBlockFingerprintCache>(sp =>
            new DomBlockFingerprintCache(sp.GetService<IShardedVerdictStore>()));

        // ── Magen 3.2 Layer L1 Categorized DNS Ultra-Gate + Legacy Membership Filter ──
        services.AddSingleton<CategorizedDnsIndexProvider>();
        services.AddSingleton<DnsBlocklistProvider>();
        services.AddSingleton<IMembershipFilter>(sp =>
            sp.GetRequiredService<DnsBlocklistProvider>());
        services.AddSingleton<DnsSourceFetcher>();
        services.AddHostedService(sp => sp.GetRequiredService<DnsSourceFetcher>());

        services.AddSingleton<RadixRuleSet>();
        services.AddSingleton<VerdictCache>();

        services.AddSingleton<DomainVerdictEngine>(sp => new DomainVerdictEngine(
            sp.GetRequiredService<IMembershipFilter>(),
            sp.GetRequiredService<RadixRuleSet>(),
            sp.GetRequiredService<VerdictCache>(),
            sp.GetService<DynamicListStore>(),
            nowTicks: null,
            policyProvider: sp.GetService<IUnifiedPolicyProvider>(),
            allowedFilter: null,
            diskVerdictStore: sp.GetService<IShardedVerdictStore>(),
            categorizedIndex: sp.GetService<CategorizedDnsIndexProvider>(),
            enableHeuristics: true));
        services.AddSingleton<IFastPathEngine>(sp =>
            sp.GetRequiredService<DomainVerdictEngine>());
        services.AddSingleton<IUnifiedFastAccessGate>(sp => new UnifiedFastAccessGate(
            sp.GetRequiredService<IFastPathEngine>(),
            sp.GetRequiredService<IShardedVerdictStore>(),
            sp.GetRequiredService<ISiteReputationStore>(),
            sp.GetService<IUrlPrefixRuleStore>()));

        // DNS feedback + hardened Adaptive Learning Engine + ECH-stripping Sinkhole Listener.
        services.AddSingleton<DnsFeedbackCache>(sp =>
            new DnsFeedbackCache(policyProvider: sp.GetService<IUnifiedPolicyProvider>()));
        services.AddSingleton<DnsAdaptiveLearningEngine>(sp => new DnsAdaptiveLearningEngine(
            sp.GetRequiredService<DnsFeedbackCache>(),
            sp.GetService<DynamicListStore>(),
            sp.GetService<IShardedVerdictStore>(),
            sp.GetService<IUnifiedPolicyProvider>(),
            sp.GetService<ISiteReputationStore>()));
        services.AddSingleton<DnsSinkholeResponder>();
        services.AddSingleton<IDnsSinkhole>(sp => sp.GetRequiredService<DnsSinkholeResponder>());
        services.AddSingleton<IDnsFeedbackReporter>(sp => sp.GetRequiredService<DnsSinkholeResponder>());

        return services;
    }
}
