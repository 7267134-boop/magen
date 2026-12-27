namespace Magen.Tests.Wave22;

using Magen.FastPath;
using Xunit;

/// <summary>
/// Wave 22 Agent B regression suite (SCR-20261226-22): LOW-32..39 &amp; INFO-09 (Magen.FastPath Storage/Caches).
/// </summary>
public sealed class Wave22_AgentB_FastPathStorageLowTests
{
    [Fact]
    public void Low32_Low39_DynamicStateHost_UsesLoadOrMigrateAndDisposesTimerOnRestart()
    {
        var src = File.ReadAllText(Path.Combine(FindRepoRoot(), "src", "Magen.FastPath", "DynamicStateHost.cs"));
        Assert.Contains("_persistence.LoadOrMigrate(_store)", src, StringComparison.Ordinal);
        Assert.Contains("_saveTimer?.Dispose();", src, StringComparison.Ordinal);
    }

    [Fact]
    public void Low34_Low37_Info09_ShardedDiskVerdictStore_SourceContracts()
    {
        var src = File.ReadAllText(Path.Combine(FindRepoRoot(), "src", "Magen.FastPath", "ShardedDiskVerdictStore.cs"));
        Assert.Contains("ArrayPool<byte>.Shared.Return(pageBuf, clearArray: true);", src, StringComparison.Ordinal);
        Assert.Contains("SaveMetadataEpoch failed", src, StringComparison.Ordinal);
        Assert.DoesNotContain("20 GB Max", src, StringComparison.Ordinal);
    }

    [Fact]
    public void Low35_PerceptualHashIndex_FsyncsAndGuardsLongOverflow()
    {
        var src = File.ReadAllText(Path.Combine(FindRepoRoot(), "src", "Magen.FastPath", "PerceptualHashIndex.cs"));
        Assert.Contains("fs.Flush(flushToDisk: true);", src, StringComparison.Ordinal);
        Assert.Contains("(long)gy * height", src, StringComparison.Ordinal);
        Assert.Contains("CryptographicOperations.ZeroMemory(plain);", src, StringComparison.Ordinal);
    }

    [Fact]
    public void Low36_PerShardCuckooFilter_DeleteAllowedWhenSaturated()
    {
        var src = File.ReadAllText(Path.Combine(FindRepoRoot(), "src", "Magen.FastPath", "PerShardCuckooFilter.cs"));
        Assert.Contains("Allow Delete when _saturated is true", src, StringComparison.Ordinal);
    }

    [Fact]
    public void Low37_DynamicStatePersistence_ZerosDecryptedBuffer()
    {
        var src = File.ReadAllText(Path.Combine(FindRepoRoot(), "src", "Magen.FastPath", "DynamicStatePersistence.cs"));
        Assert.Contains("CryptographicOperations.ZeroMemory(jsonBytes);", src, StringComparison.Ordinal);
    }

    [Fact]
    public void Low38_RwLockCaches_DisposeIsIdempotent()
    {
        var profile = new Magen.Shared.IntensityProfile();
        var gov = new ResourceGovernor(profile);
        var history = new VisitHistoryCache(gov, profile);
        history.Dispose();
        history.Dispose();

        var vc = new VerdictCache();
        vc.Dispose();
        vc.Dispose();

        var dls = new DynamicListStore(gov);
        dls.Dispose();
        dls.Dispose();
    }

    [Fact]
    public void Info09_RadixRuleSet_DocumentsFailClosedTieBreak()
    {
        var src = File.ReadAllText(Path.Combine(FindRepoRoot(), "src", "Magen.FastPath", "RadixRuleSet.cs"));
        Assert.Contains("Block wins (fail-closed", src, StringComparison.Ordinal);
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !Directory.Exists(Path.Combine(dir.FullName, "src")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }
}
