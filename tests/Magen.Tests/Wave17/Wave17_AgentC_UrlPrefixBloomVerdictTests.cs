namespace Magen.Tests.Wave17;

using Magen.FastPath;
using Magen.Shared;
using Xunit;

/// <summary>
/// SCR-20261226-17 Wave 17 Agent C:
/// - MED-73: UrlPrefixRuleStore supports full persisted rule depth (&gt;4) &amp; separates block/allow keys.
/// - MED-77: TryParseHostAndPath handles user:pass@, ?query, #fragment, and host:port on scheme-less inputs.
/// - MED-79: BloomFilter &amp; VerdictCache align normalization with DomainVerdictEngine.Normalize (www., IDN, UTS-46).
/// </summary>
public sealed class Wave17_AgentC_UrlPrefixBloomVerdictTests
{
    [Fact]
    public void Med73_PersistedRulesBeyondDepth4_SurviveRestartAndBlockBeatsAllow()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen_w17c_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            using var disk = new ShardedDiskVerdictStore(dir, maxDiskBytes: 8L * 1024 * 1024, enableEncryption: true);
            using (var writer = new UrlPrefixRuleStore(disk))
            {
                // Depth 7 persisted rule (> previous hardcoded limit 4).
                writer.AddRule("deep.example.com/a/b/c/d/e/f/g/", ActionDirective.BlockConnection, 50, persistToStore: true);
                // Add an Allow on the EXACT same prefix — Block key must remain isolated and win!
                writer.AddRule("deep.example.com/a/b/c/d/e/f/g/", ActionDirective.Allow, 50, persistToStore: true);
            }

            using var reader = new UrlPrefixRuleStore(disk);
            Assert.True(reader.TryEvaluate("deep.example.com", "/a/b/c/d/e/f/g/item.html", 50, out var directive));
            Assert.Equal(ActionDirective.BlockConnection, directive);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Theory]
    [InlineData("example.com?q=1", "/")]
    [InlineData("example.com#section", "/")]
    [InlineData("user:pass@example.com/path/a", "/path/a/page")]
    [InlineData("user:pass@example.com:8443/secure/x", "/secure/x/1")]
    [InlineData("http://user:pass@example.com:8080/api/v1?x=2", "/api/v1/test")]
    [InlineData("WWW.Example.Com:443/sub/dir", "/sub/dir/ok")]
    public void Med77_AddRuleAndEvaluate_ParsesUserinfoQueryFragmentAndPort(string ruleInput, string queryPath)
    {
        using var store = new UrlPrefixRuleStore();
        store.AddRule(ruleInput, ActionDirective.BlockConnection, 50);

        Assert.True(store.TryEvaluate("example.com", queryPath, 50, out var directive));
        Assert.Equal(ActionDirective.BlockConnection, directive);
    }

    [Fact]
    public void Med79_BloomFilter_MatchesWwwIdnAndUts46Dots_WhilePreservingTextPhrases()
    {
        var filter = new BloomFilter(expectedItems: 100, falsePositiveRate: 0.001);
        filter.Add("WWW.Evil.Example.COM.");
        filter.Add("München.de");
        filter.Add("bad_phrase with space");

        Assert.True(filter.MayContain("evil.example.com"));
        Assert.True(filter.MayContain("evil\u3002example\uFF0Ecom\uFF61"));
        Assert.True(filter.MayContain("xn--mnchen-3ya.de"));
        Assert.True(filter.MayContain("BAD_PHRASE WITH SPACE"));
        Assert.False(filter.MayContain("completely-clean-unrelated.org"));
    }

    [Fact]
    public void Med79_VerdictCache_MatchesAcrossWwwIdnAndUts46Dots()
    {
        using var cache = new VerdictCache();
        var block = UnifiedVerdict.CreateBlock(Guid.Empty, SourceLayer.DnsReputation, 1.0, Constants.VerdictSeverityThresholdBlock, ReasonCode.DomainBlocked);

        cache.Store(false, "WWW.Blocked.Example.COM.", "k", epoch: 1, block);
        Assert.True(cache.TryGetDirective(false, "blocked.example.com", "k", epoch: 1, out var d1));
        Assert.Equal(ActionDirective.BlockConnection, d1);

        Assert.True(cache.TryGetDirective(false, "blocked\u3002example\uFF0Ecom\uFF61", "k", epoch: 1, out var d2));
        Assert.Equal(ActionDirective.BlockConnection, d2);

        cache.Store(false, "München.de", "k", epoch: 1, block);
        Assert.True(cache.TryGetDirective(false, "xn--mnchen-3ya.de", "k", epoch: 1, out var d3));
        Assert.Equal(ActionDirective.BlockConnection, d3);
    }
}
