namespace Magen.Tests.Wave16;

using Magen.FastPath;
using Magen.Shared;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

/// <summary>
/// SCR-20261226-16 Wave 16 Agent D:
/// - MED-64: Unified MultiTenantCloudSuffixes parity &amp; hierarchical suffix matching across
///           SharedDomainLists, CategorizedDomainIndex, DnsAdaptiveLearningEngine, and SiteReputationStore.
/// - MED-66: DnsFeedbackCache prevents single Allow from overwriting live Block and wires PolicyChanged.
/// - Hidden production bug fix verification: yolo11n_person1c_roi_320_int8.onnx.sig passes Ed25519 verification.
/// </summary>
public sealed class Wave16_AgentD_CloudSuffixesAndFeedbackCacheTests
{
    [Theory]
    [InlineData("amazonaws.com", true)]
    [InlineData("s3.eu-central-1.amazonaws.com", true)]
    [InlineData("bucket.s3.eu-central-1.amazonaws.com", true)]
    [InlineData("jsdelivr.net", true)]
    [InlineData("cdn.jsdelivr.net", true)]
    [InlineData("dropbox.com", true)]
    [InlineData("dl.dropboxusercontent.com", true)]
    [InlineData("r2.dev", true)]
    [InlineData("pub-abc.r2.dev", true)]
    [InlineData("sites.google.com", true)]
    [InlineData("discord.com", true)]
    [InlineData("cdn.discordapp.com", true)]
    [InlineData("huggingface.co", true)]
    [InlineData("hf.space", true)]
    [InlineData("dedicated-corp.example.org", false)]
    [InlineData("yeshiva.org.il", false)]
    public void Med64_UnifiedMultiTenantSuffixes_HaveExactParityAcrossAllModules(string host, bool expected)
    {
        Assert.Equal(expected, SharedDomainLists.IsMultiTenantCloudSuffix(host.AsSpan()));
        Assert.Equal(expected, SiteReputationStore.IsMultiTenantSharedHost(host));
        Assert.Equal(expected, DnsAdaptiveLearningEngine.IsSharedHostingOrPublicSuffix(host));
    }

    [Fact]
    public void Med64_CategorizedDomainIndex_RegionalS3IsolatesBlocksButPropagatesDualUse()
    {
        var idx = CategorizedDomainIndex.Build([
            new KeyValuePair<string, DnsCategory>("amazonaws.com", DnsCategory.DualUseRequireDeepInspect),
            new KeyValuePair<string, DnsCategory>("s3.eu-central-1.amazonaws.com", DnsCategory.Adult),
            new KeyValuePair<string, DnsCategory>("clean-tenant.s3.eu-central-1.amazonaws.com", DnsCategory.GlobalClean),
        ]);

        Assert.True(idx.TryLookupWithSuffixes("clean-tenant.s3.eu-central-1.amazonaws.com".AsSpan(), out var cats, out _));
        Assert.Equal(DnsCategory.None, cats & DnsCategory.Adult);
        Assert.Equal(DnsCategory.DualUseRequireDeepInspect, cats & DnsCategory.DualUseRequireDeepInspect);
    }

    [Fact]
    public void Med66_SingleAllow_NeverOverwritesLiveBlock_ButExpiredBlockCanBeReplaced()
    {
        using var cache = new DnsFeedbackCache();
        long t0 = new DateTime(2026, 12, 26, 12, 0, 0, DateTimeKind.Utc).Ticks;

        cache.Report("guarded.example.com", VerdictKind.Block, t0);
        Assert.True(cache.TryGet("guarded.example.com", t0, out var before));
        Assert.Equal(VerdictKind.Block, before);

        // Single Allow 1 minute later must NOT overwrite live 24h Block.
        long t1 = t0 + TimeSpan.FromMinutes(1).Ticks;
        cache.Report("guarded.example.com", VerdictKind.Allow, t1);
        Assert.True(cache.TryGet("guarded.example.com", t1, out var afterAllow));
        Assert.Equal(VerdictKind.Block, afterAllow);

        // After 24h Block expires, Allow can be recorded.
        long tExpired = t0 + Constants.CacheTtlBlock.Ticks + TimeSpan.FromSeconds(1).Ticks;
        cache.Report("guarded.example.com", VerdictKind.Allow, tExpired);
        Assert.True(cache.TryGet("guarded.example.com", tExpired, out var afterExpiry));
        Assert.Equal(VerdictKind.Allow, afterExpiry);
    }

    [Fact]
    public void Med66_PolicyChanged_AutomaticallyAdvancesEpochAndClearsFeedbackCache()
    {
        var policy = new UnifiedPolicyCoordinator(50.0);
        using var cache = new DnsFeedbackCache(policyProvider: policy);
        long now = DateTime.UtcNow.Ticks;

        cache.Report("pre-policy.example.com", VerdictKind.Allow, now);
        Assert.Equal(1, cache.Count);
        uint initialEpoch = cache.PolicyEpoch;

        policy.UpdateIntensity(85.0);

        Assert.True(cache.PolicyEpoch > initialEpoch);
        Assert.Equal(0, cache.Count);
        Assert.False(cache.TryGet("pre-policy.example.com", now, out _));
    }

    [Fact]
    public void Med66_DependencyInjection_WiresPolicyProviderIntoDnsFeedbackCache()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IUnifiedPolicyProvider>(_ => new UnifiedPolicyCoordinator(50.0));
        services.AddMagenFastPath();

        using var sp = services.BuildServiceProvider();
        var cache = sp.GetRequiredService<DnsFeedbackCache>();
        var policy = sp.GetRequiredService<IUnifiedPolicyProvider>();

        Assert.True(cache.IsBoundToPolicyProvider);
        long now = DateTime.UtcNow.Ticks;
        cache.Report("di-bound.example.com", VerdictKind.Allow, now);
        Assert.Equal(1, cache.Count);

        policy.UpdateIntensity(90.0);
        Assert.Equal(0, cache.Count);
    }

    [Fact]
    public void Yolo11nProductionModel_Ed25519SidecarSignature_IsValidAndFailClosed()
    {
        string? repoRoot = FindRepoRoot();
        Assert.NotNull(repoRoot);

        string modelPath = Path.Combine(repoRoot, "models", "v3.6-production", "yolo11n_person1c_roi_320_int8.onnx");
        string sigPath = modelPath + ".sig";
        Assert.True(File.Exists(modelPath), $"Missing YOLO model: {modelPath}");
        Assert.True(File.Exists(sigPath), $"Missing YOLO Ed25519 signature: {sigPath}");

        byte[] modelBytes = File.ReadAllBytes(modelPath);
        byte[] sigBytes = File.ReadAllBytes(sigPath);
        Assert.Equal(64, sigBytes.Length);
        Assert.True(Ed25519SignatureVerifier.VerifyAgainstPinnedReleaseKeys(sigBytes, modelBytes));

        // Negative tamper check: 1-bit flip must fail closed.
        byte[] tampered = (byte[])modelBytes.Clone();
        tampered[0] ^= 0x01;
        Assert.False(Ed25519SignatureVerifier.VerifyAgainstPinnedReleaseKeys(sigBytes, tampered));
    }

    private static string? FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "src", "Magen.sln")))
                return dir.FullName;
            dir = dir.Parent;
        }
        return null;
    }
}
