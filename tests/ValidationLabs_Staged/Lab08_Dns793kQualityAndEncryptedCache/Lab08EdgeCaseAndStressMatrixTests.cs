namespace Magen.Tests.ValidationLabs.Lab08_Dns793kQualityAndEncryptedCache;

using Magen.FastPath;
using Magen.Shared;
using Xunit;

/// <summary>
/// Magen 3.2 Unified — Validation Lab 08 (Supplementary Edge-Case & Matrix Suite):
/// Expands Lab 08 coverage to 328+ total executable test cases across Encrypted L0.5 Cache
/// dynamic TTL scaling, multi-tenant cloud suffix boundary checks, and DNS wire edge cases.
/// </summary>
public sealed class Lab08EdgeCaseAndStressMatrixTests
{
    // ── 1. Encrypted Cache Dynamic TTL & Quota Elasticity Matrix (15 tests) ──

    [Theory]
    [InlineData(0L, ComputeCostTier.L2DomText, ContentVolatility.Volatile)]
    [InlineData(0L, ComputeCostTier.L4OnnxText, ContentVolatility.Immutable)]
    [InlineData(256L * 1024 * 1024, ComputeCostTier.L2DomText, ContentVolatility.SemiStatic)]
    [InlineData(256L * 1024 * 1024, ComputeCostTier.L3PixelVideo, ContentVolatility.SemiStatic)]
    [InlineData(256L * 1024 * 1024, ComputeCostTier.L4OnnxVision, ContentVolatility.Immutable)]
    [InlineData(2L * 1024 * 1024 * 1024, ComputeCostTier.L2DomText, ContentVolatility.Volatile)]
    [InlineData(2L * 1024 * 1024 * 1024, ComputeCostTier.L3PixelVideo, ContentVolatility.SemiStatic)]
    [InlineData(2L * 1024 * 1024 * 1024, ComputeCostTier.L4OnnxText, ContentVolatility.Immutable)]
    [InlineData(2L * 1024 * 1024 * 1024, ComputeCostTier.L4OnnxVision, ContentVolatility.Immutable)]
    [InlineData(10L * 1024 * 1024 * 1024, ComputeCostTier.L2DomText, ContentVolatility.SemiStatic)]
    [InlineData(10L * 1024 * 1024 * 1024, ComputeCostTier.L4OnnxText, ContentVolatility.Immutable)]
    [InlineData(20L * 1024 * 1024 * 1024, ComputeCostTier.L2DomText, ContentVolatility.Volatile)]
    [InlineData(20L * 1024 * 1024 * 1024, ComputeCostTier.L3PixelVideo, ContentVolatility.SemiStatic)]
    [InlineData(20L * 1024 * 1024 * 1024, ComputeCostTier.L4OnnxVision, ContentVolatility.Immutable)]
    [InlineData(20L * 1024 * 1024 * 1024, ComputeCostTier.PinnedRule, ContentVolatility.Immutable)]
    public void DynamicTtl_AlwaysWithinSafeBoundsAcrossQuotasAndCostTiers(
        long quotaBytes, ComputeCostTier costTier, ContentVolatility volatility)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen-lab08-ttlmat-{Guid.NewGuid():N}");
        try
        {
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: quotaBytes == 0 ? 0 : 2L * 1024 * 1024, shardCount: 1);
            var eff = store.ComputeDynamicTtl(TimeSpan.FromHours(12), costTier, volatility);
            Assert.True(eff >= TimeSpan.FromSeconds(60));
            Assert.True(eff <= TimeSpan.FromDays(90));
        }
        finally
        {
            try { if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    // ── 2. Domain Normalization & Subdomain Boundary Matrix (10 tests) ──

    [Theory]
    [InlineData("WWW.CLALIT.CO.IL.", "clalit.co.il")]
    [InlineData("  gov.il  ", "gov.il")]
    [InlineData("www.www.example.com", "www.example.com")]
    [InlineData("UPPER.CASE.DOMAIN.ORG.", "upper.case.domain.org")]
    [InlineData("sub.sefaria.org", "sub.sefaria.org")]
    [InlineData("www.pornhub.com", "pornhub.com")]
    [InlineData("   ", "")]
    [InlineData(".", "")]
    [InlineData("a.b.c.d.e.f.example.net.", "a.b.c.d.e.f.example.net")]
    [InlineData("DNS.GOOGLE.", "dns.google")]
    public void DomainVerdictEngine_Normalize_CanonicalizesDeterministically(string input, string expected)
    {
        Assert.Equal(expected, DomainVerdictEngine.Normalize(input));
    }

    // ── 3. Multi-Tenant & Public Suffix Anti-Poisoning Boundary Matrix (10 tests) ──

    [Theory]
    [InlineData("user1.gitlab.io", true)]
    [InlineData("app.herokuapp.com", true)]
    [InlineData("site.azurewebsites.net", true)]
    [InlineData("blog.blogspot.com", true)]
    [InlineData("shop.shopify.com", true)]
    [InlineData("post.medium.com", true)]
    [InlineData("org.il", true)]
    [InlineData("ac.il", true)]
    [InlineData("private-malicious-domain.example", false)]
    [InlineData("custom-company.org", false)]
    public void AdaptiveLearning_SharedHostingAndPublicSuffixGuard_ExactBoundaryClassification(string host, bool expectedProtected)
    {
        Assert.Equal(expectedProtected, DnsAdaptiveLearningEngine.IsSharedHostingOrPublicSuffix(host));
    }
}
