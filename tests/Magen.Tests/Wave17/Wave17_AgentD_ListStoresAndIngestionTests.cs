namespace Magen.Tests.Wave17;

using Magen.FastPath;
using Magen.Shared;
using Xunit;

/// <summary>
/// SCR-20261226-17 Wave 17 Agent D:
/// - MED-80: DynamicListStore blocks PriorityAdmin overwrite, rejects public suffixes, &amp; avoids eviction on failed insert.
/// - MED-81: DictionaryIngestion handles case-insensitive DefaultAction, rejects unknown actions, &amp; blocks non-domain Allow rules.
/// - MED-82: StaticListLoader parses multi-domain plain lines, unwraps Adblock/dnsmasq/wildcards, filters IPs/localhost/public suffixes, and skips locked files.
/// </summary>
public sealed class Wave17_AgentD_ListStoresAndIngestionTests
{
    private static DynamicListStore.DynamicEntry MakeEntry(string domain, int priority, bool isBlock, long nowTicks, string reason = "r") =>
        new(
            domain,
            isBlock,
            priority,
            priority == DynamicListStore.PriorityAdmin ? "admin" : "user",
            new DateTimeOffset(nowTicks, TimeSpan.Zero),
            new DateTimeOffset(nowTicks, TimeSpan.Zero).AddHours(1),
            reason);

    [Fact]
    public void Med80_DynamicListStore_ProtectsAdminPriorityAndRejectsPublicSuffixes()
    {
        var gov = new ResourceGovernor(IntensityProfile.FromIntensity(50.0));
        using var store = new DynamicListStore(gov);
        long now = DateTime.UtcNow.Ticks;

        Assert.False(store.Add(ListKind.Whitelist, MakeEntry("co.il", DynamicListStore.PriorityAdmin, false, now), now));
        Assert.False(store.Add(ListKind.Blacklist, MakeEntry("com", DynamicListStore.PriorityAdmin, true, now), now));

        Assert.True(store.Add(ListKind.Blacklist, MakeEntry("locked.example.com", DynamicListStore.PriorityAdmin, true, now), now));
        Assert.False(store.Add(ListKind.Blacklist, MakeEntry("locked.example.com", DynamicListStore.PriorityUser, true, now), now));
        Assert.Equal(VerdictKind.Block, store.Resolve("locked.example.com", now));
    }

    [Fact]
    public void Med80_DynamicListStore_FailedInsertByPriority_DoesNotEvictExistingAdminEntries()
    {
        var gov = new ResourceGovernor(IntensityProfile.FromIntensity(50.0));
        gov.UpdateBudgets(historyBytes: 1024, scoreCacheBytes: 1024, whitelistBytes: 1024, blacklistBytes: 1024);
        using var store = new DynamicListStore(gov);
        long now = DateTime.UtcNow.Ticks;

        // Fill > half the 1024B budget with one Admin entry.
        Assert.True(store.Add(ListKind.Blacklist, MakeEntry("admin.example.com", DynamicListStore.PriorityAdmin, true, now, new string('a', 260)), now));
        int countBefore = store.LiveCount(now);

        // User entry too big to fit without evicting Admin -> must return false with zero evictions.
        Assert.False(store.Add(ListKind.Blacklist, MakeEntry("user-big.example.com", DynamicListStore.PriorityUser, true, now, new string('x', 260)), now));
        Assert.Equal(countBefore, store.LiveCount(now));
        Assert.Equal(VerdictKind.Block, store.Resolve("admin.example.com", now));
    }

    [Fact]
    public void Med81_DictionaryIngestion_CaseInsensitiveAction_RejectsUnknownAndNonDomains()
    {
        var doc = new DictionaryDocument("1.0",
        [
            new DictionaryCategoryDto("cat-block", 3, "BLOCK", new() { ["en"] = ["evilword"] }),
            new DictionaryCategoryDto("cat-allow", 0, "Allow", new() { ["en"] = ["mr.", "co.il", "1.2.3.4", "safe.example.com"] }),
        ]);

        var result = DictionaryIngestion.Ingest(doc);
        Assert.True(result.BlockFilter.MayContain("evilword"));
        Assert.Equal(VerdictKind.Allow, result.Rules.Evaluate("safe.example.com"));
        Assert.Equal(VerdictKind.Unclear, result.Rules.Evaluate("co.il"));
        Assert.Equal(VerdictKind.Unclear, result.Rules.Evaluate("mr."));
        Assert.Equal(VerdictKind.Unclear, result.Rules.Evaluate("1.2.3.4"));

        var badDoc = new DictionaryDocument("1.0",
        [
            new DictionaryCategoryDto("cat-bad", 1, "mystery_action", new() { ["en"] = ["x"] }),
        ]);
        Assert.Throws<InvalidDataException>(() => DictionaryIngestion.Ingest(badDoc));
    }

    [Fact]
    public void Med82_StaticListLoader_HandlesMultiDomainAdblockDnsmasqWildcardsAndFiltersJunk()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen_w17d_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            string blPath = Path.Combine(dir, "blacklist.txt");
            File.WriteAllLines(blPath,
            [
                "a.example.com b.example.com",
                "||adtrack.example.net^$third-party",
                "address=/dnsmasq.example.org/0.0.0.0",
                "*.wild.example.com",
                "@@exception.example.com",
                "0.0.0.0 0.0.0.0",
                "127.0.0.1 localhost.localdomain",
                "co.il",
                "192.168.1.1"
            ]);

            string lockedPath = Path.Combine(dir, "locked-blacklist.txt");
            File.WriteAllLines(lockedPath, ["never.example.com"]);

            StaticListLoader.LoadResult res;
            using (var lockStream = new FileStream(lockedPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                res = StaticListLoader.Load([blPath, lockedPath]);
            }

            Assert.Contains("a.example.com", res.BlockedDomains);
            Assert.Contains("b.example.com", res.BlockedDomains);
            Assert.Contains("adtrack.example.net", res.BlockedDomains);
            Assert.Contains("dnsmasq.example.org", res.BlockedDomains);
            Assert.Contains("wild.example.com", res.BlockedDomains);
            Assert.DoesNotContain("exception.example.com", res.BlockedDomains);
            Assert.DoesNotContain("0.0.0.0", res.BlockedDomains);
            Assert.DoesNotContain("localhost.localdomain", res.BlockedDomains);
            Assert.DoesNotContain("co.il", res.BlockedDomains);
            Assert.DoesNotContain("192.168.1.1", res.BlockedDomains);
            Assert.True(res.SkippedLines >= 5);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }
}
