namespace Magen.Tests.Wave17;

using Magen.FastPath;
using Magen.Shared;
using Xunit;

/// <summary>
/// SCR-20261226-17 Wave 17 Agent A:
/// - MED-74: Cuckoo filter rebuild parity across expired current-epoch slots (zero false negatives).
/// - MED-75: CacheKeyHierarchy retries transient IOException/locks and never overwrites existing master key.
/// - MED-78: ShardedDiskVerdictStore persists (ShardCount, PagesPerShard) and migrates on quota/shard change.
/// </summary>
public sealed class Wave17_AgentA_ShardedStoreAndKeyHierarchyTests
{
    private static string CreateTempDir(string tag)
    {
        var dir = Path.Combine(Path.GetTempPath(), $"magen_w17a_{tag}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    // ── MED-74: Cuckoo Rebuild Parity ──

    [Fact]
    public void Med74_ExpiredSlotReloadedOnRestart_OverwrittenWithoutDeletingLiveBlock()
    {
        string dir = CreateTempDir("cuckoo");
        try
        {
            uint now = 1_750_000_000u;
            using (var store = new ShardedDiskVerdictStore(
                dir, maxDiskBytes: 8L * 1024 * 1024, shardCount: 1, nowUnixSeconds: () => now, enableEncryption: true))
            {
                // Insert short-lived Allow entries + long-lived Block entries.
                for (ulong i = 1; i <= 40; i++)
                {
                    var (lo, hi) = store.ComputeBlindKey(VerdictNamespace.Domain, $"exp-{i}.example.com");
                    store.Put(VerdictNamespace.Domain, lo, ActionDirective.Allow, 50, TimeSpan.FromSeconds(10), secondaryHash64: hi);
                }
                for (ulong i = 1; i <= 40; i++)
                {
                    var (lo, hi) = store.ComputeBlindKey(VerdictNamespace.Domain, $"blk-{i}.example.com");
                    store.Put(VerdictNamespace.Domain, lo, ActionDirective.BlockConnection, 50, TimeSpan.FromDays(30), secondaryHash64: hi);
                }
            }

            // Advance clock past expired entries and reopen store (triggers RebuildCuckooFiltersFromExistingShardsLocked).
            now += 600u;
            using (var reopened = new ShardedDiskVerdictStore(
                dir, maxDiskBytes: 8L * 1024 * 1024, shardCount: 1, nowUnixSeconds: () => now, enableEncryption: true))
            {
                // Write fresh entries that reclaim expired slots on disk.
                for (ulong i = 1; i <= 60; i++)
                {
                    var (lo, hi) = reopened.ComputeBlindKey(VerdictNamespace.Domain, $"fresh-{i}.example.com");
                    reopened.Put(VerdictNamespace.Domain, lo, ActionDirective.Allow, 50, TimeSpan.FromHours(1), secondaryHash64: hi);
                }

                // Every live Block must still be found (zero Cuckoo false negatives).
                for (ulong i = 1; i <= 40; i++)
                {
                    var (lo, hi) = reopened.ComputeBlindKey(VerdictNamespace.Domain, $"blk-{i}.example.com");
                    Assert.True(reopened.TryGet(VerdictNamespace.Domain, lo, 50, out var entry, secondaryHash64: hi));
                    Assert.Equal(ActionDirective.BlockConnection, entry.Directive);
                }
            }
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    // ── MED-75: CacheKeyHierarchy Lock Safety ──

    [Fact]
    public void Med75_LockedKeyFile_DoesNotOverwriteOrDestroyExistingMasterKey()
    {
        string dir = CreateTempDir("keylock");
        try
        {
            string keyPath = Path.Combine(dir, "cache_master.key.sealed");
            byte[] entropy = [1, 2, 3, 4, 5, 6, 7, 8];
            byte[] origKey = new byte[Constants.CacheCryptoKeyBytes];

            CacheKeyHierarchy.LoadOrCreateSealedBlob(keyPath, entropy, origKey);
            byte[] origFileBytes = File.ReadAllBytes(keyPath);

            // Hold exclusive lock (simulating AV scan / transient sharing violation).
            using (var lockStream = new FileStream(keyPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                byte[] attempt = new byte[Constants.CacheCryptoKeyBytes];
                Assert.ThrowsAny<IOException>(() =>
                    CacheKeyHierarchy.LoadOrCreateSealedBlob(keyPath, entropy, attempt));
            }

            // Original sealed blob must remain byte-for-byte intact and recoverable.
            byte[] afterFileBytes = File.ReadAllBytes(keyPath);
            Assert.Equal(origFileBytes, afterFileBytes);

            byte[] reloaded = new byte[Constants.CacheCryptoKeyBytes];
            CacheKeyHierarchy.LoadOrCreateSealedBlob(keyPath, entropy, reloaded);
            Assert.Equal(origKey, reloaded);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public void Med75_CorruptKeyFile_RegeneratesCleanly()
    {
        string dir = CreateTempDir("keycorrupt");
        try
        {
            string keyPath = Path.Combine(dir, "cache_master.key.sealed");
            byte[] entropy = [9, 8, 7, 6];
            File.WriteAllBytes(keyPath, [0xDE, 0xAD]); // Too short / invalid magic.

            byte[] recovered = new byte[Constants.CacheCryptoKeyBytes];
            CacheKeyHierarchy.LoadOrCreateSealedBlob(keyPath, entropy, recovered);
            Assert.True(File.ReadAllBytes(keyPath).Length >= Constants.CacheCryptoKeyBytes);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    // ── MED-78: Topology Change & Migration ──

    [Fact]
    public void Med78_QuotaAndShardCountChangeBetweenRestarts_MigratesLiveBlocksCleanly()
    {
        string dir = CreateTempDir("topo");
        try
        {
            uint now = 1_750_000_000u;
            var saved = new List<(ulong Lo, ulong Hi)>();

            // Boot 1: 4 shards, 16 MB quota.
            using (var store1 = new ShardedDiskVerdictStore(
                dir, maxDiskBytes: 16L * 1024 * 1024, shardCount: 4, nowUnixSeconds: () => now, enableEncryption: true))
            {
                Assert.Equal(4, store1.ShardCount);
                for (int i = 0; i < 20; i++)
                {
                    var (lo, hi) = store1.ComputeBlindKey(VerdictNamespace.Domain, $"mig-{i}.example.com");
                    store1.Put(VerdictNamespace.Domain, lo, ActionDirective.BlockConnection, 50, TimeSpan.FromDays(30), secondaryHash64: hi);
                    saved.Add((lo, hi));
                }
            }

            // Boot 2: 2 shards, 8 MB quota -> must detect topology change, migrate, and remove stale shard 02/03.
            using (var store2 = new ShardedDiskVerdictStore(
                dir, maxDiskBytes: 8L * 1024 * 1024, shardCount: 2, nowUnixSeconds: () => now, enableEncryption: true))
            {
                Assert.Equal(2, store2.ShardCount);
                Assert.False(File.Exists(Path.Combine(dir, "verdict_shard_02.mgdb")));
                Assert.False(File.Exists(Path.Combine(dir, "verdict_shard_03.mgdb")));

                foreach (var (lo, hi) in saved)
                {
                    Assert.True(store2.TryGet(VerdictNamespace.Domain, lo, 50, out var entry, secondaryHash64: hi));
                    Assert.Equal(ActionDirective.BlockConnection, entry.Directive);
                }
            }
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public void Med78_LiveResizeQuotaBytes_PersistsNewTopologyAcrossRestart()
    {
        string dir = CreateTempDir("resize");
        try
        {
            uint now = 1_750_000_000u;
            ulong lo, hi;
            using (var store = new ShardedDiskVerdictStore(
                dir, maxDiskBytes: 16L * 1024 * 1024, shardCount: 4, nowUnixSeconds: () => now, enableEncryption: true))
            {
                (lo, hi) = store.ComputeBlindKey(VerdictNamespace.Domain, "resize-keep.example.com");
                store.Put(VerdictNamespace.Domain, lo, ActionDirective.BlockConnection, 50, TimeSpan.FromDays(30), secondaryHash64: hi);
                store.ResizeQuotaBytes(8L * 1024 * 1024);
                Assert.Equal(8L * 1024 * 1024, store.ActiveQuotaBytes);
            }

            using (var reopened = new ShardedDiskVerdictStore(
                dir, maxDiskBytes: 8L * 1024 * 1024, shardCount: 4, nowUnixSeconds: () => now, enableEncryption: true))
            {
                Assert.True(reopened.TryGet(VerdictNamespace.Domain, lo, 50, out var entry, secondaryHash64: hi));
                Assert.Equal(ActionDirective.BlockConnection, entry.Directive);
            }
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }
}
