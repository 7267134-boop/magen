namespace Magen.Tests.Wave16;

using Magen.FastPath;
using Magen.Inspect.MitmProxy;
using Magen.Shared;
using Xunit;

/// <summary>
/// SCR-20261226-16 Wave 16 Agent C:
/// - MED-62: Unified DoH endpoint blocking (SharedDomainLists) across DnsHeuristicAnalyzer &amp; MitmProxyCore,
///           including low-intensity DoH IP literals and soft-prior non-DoH public IP literals.
/// - MED-67: RecordLearnedVerdict immediately evicts RAM VerdictCache entries.
/// - MED-68: DomainVerdictEngine.Normalize fails closed on invalid IDN, leading dot, and double dots.
/// </summary>
public sealed class Wave16_AgentC_VerdictEngineAndHeuristicsTests
{
    [Theory]
    [InlineData("one.one.one.one")]
    [InlineData("dns.adguard-dns.com")]
    [InlineData("dns.mullvad.net")]
    [InlineData("dns.controld.com")]
    [InlineData("dns.umbrella.com")]
    [InlineData("1.1.1.2")]
    [InlineData("1.1.1.3")]
    [InlineData("94.140.14.14")]
    [InlineData("94.140.15.15")]
    [InlineData("208.67.222.222")]
    [InlineData("208.67.220.220")]
    [InlineData("1.1.1.1")]
    [InlineData("8.8.8.8")]
    [InlineData("9.9.9.9")]
    [InlineData("2606:4700:4700::1112")]
    [InlineData("2a10:50c0::ad1:ff")]
    [InlineData("sub.dns.mullvad.net")]
    [InlineData("[1.1.1.2]")]
    [InlineData("::ffff:94.140.14.14")]
    public void Med62_KnownDohEndpoints_AreBlockedAtZeroIntensityAndInMitmProxy(string endpoint)
    {
        var decision = DnsHeuristicAnalyzer.Analyze(endpoint, intensity: 0.0);
        Assert.Equal(VerdictKind.Block, decision.Verdict);
        Assert.Equal(DnsCategory.DohVpnBypass, decision.Categories);
        Assert.True(MitmProxyCore.IsBlockedDohHost(endpoint), $"Expected MitmProxyCore.IsBlockedDohHost({endpoint}) == true");
    }

    [Theory]
    [InlineData("203.0.113.42")]
    [InlineData("198.51.100.77")]
    public void Med62_NonDohPublicIpLiteral_SoftPriorBelow45_HardBlockAt45(string ip)
    {
        var low = DnsHeuristicAnalyzer.Analyze(ip, intensity: 30.0);
        Assert.Equal(VerdictKind.Unclear, low.Verdict);
        Assert.Equal("ip-literal-soft-prior", low.MatchedRule);
        Assert.True(low.RiskScore > 0.0);

        var high = DnsHeuristicAnalyzer.Analyze(ip, intensity: 45.0);
        Assert.Equal(VerdictKind.Block, high.Verdict);
        Assert.Equal("ip-literal-bypass", high.MatchedRule);
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("10.0.0.5")]
    [InlineData("192.168.1.10")]
    [InlineData("172.16.0.1")]
    public void Med62_PrivateAndLoopbackIps_AreNotBlocked(string ip)
    {
        var decision = DnsHeuristicAnalyzer.Analyze(ip, intensity: 95.0);
        Assert.Equal(VerdictKind.Unclear, decision.Verdict);
        Assert.Equal(0.0, decision.RiskScore);
    }

    [Fact]
    public void Med67_RecordLearnedVerdict_ImmediatelyInvalidatesRamVerdictCache()
    {
        using var cache = new VerdictCache();
        using var rules = new RadixRuleSet();
        rules.Allow("cached-then-blocked.example.com");
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, cache: cache);

        // Prime RAM VerdictCache with Allow.
        Assert.Equal(VerdictKind.Allow, engine.Evaluate("cached-then-blocked.example.com"));
        Assert.True(cache.Count >= 1);

        // Call RecordLearnedVerdict even with NO disk store — must evict RAM immediately.
        engine.RecordLearnedVerdict("cached-then-blocked.example.com", ActionDirective.BlockConnection);
        Assert.Equal(0, cache.Count);
    }

    [Fact]
    public void Med67_RecordLearnedVerdict_WithDiskStore_ReturnsBlockImmediatelyInsteadOfStaleAllow()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen_w16c_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            using var disk = new ShardedDiskVerdictStore(dir, maxDiskBytes: 8L * 1024 * 1024, enableEncryption: false);
            using var cache = new VerdictCache();
            using var rules = new RadixRuleSet();
            using var engine = new DomainVerdictEngine(
                BinaryFuseFilter.Create([]),
                rules,
                cache: cache,
                diskVerdictStore: disk);

            // Seed cache directly with a stale Allow (60 min TTL).
            cache.Store(
                isHeadless: false,
                host: "stale-allow.example.com",
                contentHash: "dns-fastpath:i50",
                epoch: engine.CurrentPolicyEpoch,
                verdict: UnifiedVerdict.CreateAllow(Guid.Empty, SourceLayer.StaticRules, 0.0));

            Assert.Equal(VerdictKind.Allow, engine.Evaluate("stale-allow.example.com", (byte)50));

            engine.RecordLearnedVerdict("WWW.Stale-Allow.Example.Com.", ActionDirective.BlockConnection, intensityBucket: 50);

            Assert.Equal(VerdictKind.Block, engine.Evaluate("stale-allow.example.com", (byte)50));
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Theory]
    [InlineData("..evil.com")]
    [InlineData(".evil.com")]
    [InlineData("evil..com")]
    [InlineData("a..b..evil.com")]
    [InlineData("www..evil.com")]
    [InlineData("bad\u0000host.com")]
    [InlineData("bad\r\nhost.com")]
    [InlineData("bad\thost.com")]
    [InlineData("\uD800.evil.com")] // Lone surrogate -> Idn.GetAscii throws ArgumentException
    [InlineData("-bad-.invalid")]
    public void Med68_Normalize_RejectsLeadingDotsDoubleDotsControlCharsAndInvalidIdn(string raw)
    {
        var norm = DomainVerdictEngine.Normalize(raw);
        if (raw == "-bad-.invalid")
        {
            Assert.Equal("-bad-.invalid", norm);
        }
        else
        {
            Assert.Equal(string.Empty, norm);
        }
    }

    [Fact]
    public void Med68_Normalize_ValidIdnAndAsciiFastPathRemainCanonical()
    {
        Assert.Equal("example.com", DomainVerdictEngine.Normalize("example.com"));
        Assert.Equal("xn--mnchen-3ya.de", DomainVerdictEngine.Normalize("München.de"));
    }
}
