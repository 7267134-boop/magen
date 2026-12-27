namespace Magen.Tests.Wave17;

using Magen.FastPath;
using Magen.Shared;
using Xunit;

/// <summary>
/// SCR-20261226-17 Wave 17 Agent B:
/// - MED-72: PerceptualHashIndex syncs _lastEpoch &amp; resets ring on TryFindNearMatch and SaveEncryptedSnapshot.
/// - MED-76: UnifiedFastAccessGate canonicalizes //, /./, /../, %73earch, %2fsearch, %2573earch, and ;matrix params.
/// </summary>
public sealed class Wave17_AgentB_PhashEpochAndUrlCanonTests
{
    [Fact]
    public void Med72_AfterAdvancePolicyEpoch_TryFindNearMatchReadsCurrentEpochDiskEntryImmediately()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen_w17b_ep_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            uint now = 1_750_000_000u;
            using var store = new ShardedDiskVerdictStore(
                dir, maxDiskBytes: 8L * 1024 * 1024, shardCount: 2, nowUnixSeconds: () => now, enableEncryption: true);
            using var phash = new PerceptualHashIndex(store, nowUnixSeconds: () => now);

            ulong hash = 0xDEADBEEFCAFEBABEUL;
            phash.Index(hash, ActionDirective.BlockConnection, 50, TimeSpan.FromDays(7));
            store.AdvancePolicyEpoch();

            // Write a NEW current-epoch entry directly to disk store (bypassing phash.Index).
            store.Put(VerdictNamespace.PerceptualDHash, hash, ActionDirective.BlockConnection, 50, TimeSpan.FromDays(7));

            // TryFindNearMatch must NOT exit early on stale _lastEpoch — it must reset ring and serve disk hit!
            Assert.True(phash.TryFindNearMatch(hash, activeIntensity: 50, maxHammingDistance: 4, out var verdict, out int dist));
            Assert.Equal(ActionDirective.BlockConnection, verdict);
            Assert.Equal(0, dist);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public void Med72_SaveEncryptedSnapshot_AfterEpochAdvance_WritesCurrentEpochSoReloadSucceeds()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen_w17b_snap_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            string snapPath = Path.Combine(dir, "mih_ring.mgdb");
            byte[] key = new byte[Constants.CacheCryptoKeyBytes];
            Random.Shared.NextBytes(key);
            uint now = 1_750_000_000u;

            using var store = new ShardedDiskVerdictStore(
                dir, maxDiskBytes: 8L * 1024 * 1024, shardCount: 2, nowUnixSeconds: () => now, enableEncryption: true);
            using var phash = new PerceptualHashIndex(store, nowUnixSeconds: () => now);

            // Index stale-epoch entry, then advance epoch and immediately save snapshot.
            phash.Index(0x0123456789ABCDEFUL, ActionDirective.Allow, 50, TimeSpan.FromHours(1));
            store.AdvancePolicyEpoch();

            int savedCount = phash.SaveEncryptedSnapshot(snapPath, key);
            Assert.Equal(0, savedCount); // Stale-epoch entries must be purged before saving!

            // Add a current-epoch entry, save, and reload into a fresh index.
            ulong liveHash = 0xFEDCBA9876543210UL;
            phash.Index(liveHash, ActionDirective.BlockConnection, 50, TimeSpan.FromDays(7));
            Assert.Equal(1, phash.SaveEncryptedSnapshot(snapPath, key));

            using var phash2 = new PerceptualHashIndex(store, nowUnixSeconds: () => now);
            Assert.Equal(1, phash2.LoadEncryptedSnapshot(snapPath, key));
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Theory]
    [InlineData("/search?q=cats", true)]
    [InlineData("//search?q=cats", true)]
    [InlineData("/./search?q=cats", true)]
    [InlineData("/foo/../search?q=cats", true)]
    [InlineData("/%73earch?q=cats", true)]
    [InlineData("/%2fsearch?q=cats", true)]
    [InlineData("/%2Fsearch?q=cats", true)]
    [InlineData("/%2573earch?q=cats", true)]
    [InlineData("/a/%2e%2e/search?q=cats", true)]
    [InlineData("/search;jsessionid=xyz?q=cats", true)]
    [InlineData("/results;v=1?q=cats", true)]
    [InlineData("/%252fsearch?q=cats", true)]
    [InlineData("/static/logo.png", false)]
    [InlineData("/settings/profile", false)]
    [InlineData("/articles/2026/news", false)]
    public void Med76_NormalizeUrlCacheKey_CanonicalizesBypassesAndDetectsDynamicSearch(
        string pathAndQuery, bool expectedDynamic)
    {
        string key = UnifiedFastAccessGate.NormalizeUrlCacheKey("example.com", pathAndQuery, out bool isDynamic);
        Assert.Equal(expectedDynamic, isDynamic);
        if (expectedDynamic)
            Assert.Contains("?q=cats", key);
    }

    [Theory]
    [InlineData("//")]
    [InlineData("/./")]
    [InlineData("/a/..")]
    [InlineData("/a/../")]
    [InlineData("/%2e/")]
    public void Med76_EquivalentRootPaths_NormalizeIdenticallyToSlash(string rawRoot)
    {
        string key = UnifiedFastAccessGate.NormalizeUrlCacheKey("example.com", rawRoot, out bool isDynamic);
        Assert.False(isDynamic);
        Assert.Equal("example.com/", key);
    }
}
