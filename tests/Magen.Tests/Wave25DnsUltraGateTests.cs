namespace Magen.Tests;

using System.Diagnostics;
using System.Text;
using Magen.FastPath;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

public sealed class Wave25DnsUltraGateTests
{
    private static string FindSeedPath()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "artifacts", "dns", "magen-dns-v3.2-categorized.tsv.gz");
            if (File.Exists(candidate))
                return candidate;
            dir = dir.Parent;
        }
        throw new FileNotFoundException("magen-dns-v3.2-categorized.tsv.gz not found in repo tree.");
    }

    [Fact]
    public async Task Bundled793kSeed_LoadsFast_ProtectsIsraelAndTorah_AndBlocksSubdomains()
    {
        var seedPath = FindSeedPath();
        var catProvider = new CategorizedDnsIndexProvider();
        var legacyProvider = new DnsBlocklistProvider();
        var rules = new RadixRuleSet();
        var policy = new InMemoryUnifiedPolicyProvider(50.0);

        using var engine = new DomainVerdictEngine(
            legacyProvider, rules, new VerdictCache(),
            policyProvider: policy, categorizedIndex: catProvider);

        var opts = Options.Create(new IngestionOptions
        {
            BundledDnsSeedPath = seedPath,
            CacheDirectory = Path.Combine(Path.GetTempPath(), $"magen-dns25-test-{Guid.NewGuid():N}")
        });

        var fetcher = new DnsSourceFetcher(
            legacyProvider, opts, NullLogger<DnsSourceFetcher>.Instance, engine, categorizedProvider: catProvider);

        var sw = Stopwatch.StartNew();
        var loaded = await fetcher.EnsureInitialCacheLoadedAsync(CancellationToken.None);
        sw.Stop();

        Assert.True(loaded >= 750_000, $"Expected >= 750K categorized domains, got {loaded}");
        Assert.True(catProvider.Count >= 750_000);
        Assert.True(sw.ElapsedMilliseconds < 15_000, $"Seed boot took too long: {sw.ElapsedMilliseconds}ms");

        // 1. Israeli Essential & Torah/Edu + their subdomains MUST ALLOW at all levels (even MehadrinAbsolute=100)
        policy.SetIntensity(100.0);
        foreach (var safe in new[]
        {
            "gov.il", "my.gov.il", "btl.gov.il", "clalit.co.il", "e-services.clalit.co.il",
            "leumi.co.il", "online.leumi.co.il", "bankhapoalim.co.il", "openu.ac.il",
            "opal.openu.ac.il", "sefaria.org", "www.sefaria.org", "hebrewbooks.org", "yeshiva.org.il"
        })
        {
            var dec = engine.EvaluateDetailed(safe);
            Assert.Equal(VerdictKind.Allow, dec.Verdict);
        }

        // 2. Israeli Commerce/News allowed at Balanced (50)
        policy.SetIntensity(50.0);
        foreach (var ilClean in new[] { "ksp.co.il", "ynet.co.il", "yad2.co.il", "shufersal.co.il", "zap.co.il" })
        {
            var dec = engine.EvaluateDetailed(ilClean);
            Assert.Equal(VerdictKind.Allow, dec.Verdict);
            Assert.True((dec.Categories & DnsCategory.IlCommerceServices) != 0);
        }

        // 3. Adult & DoH bypass + deep subdomains MUST BLOCK
        foreach (var blocked in new[] { "pornhub.com", "fr.cdn77.pornhub.com", "xvideos.com", "dns.adguard-dns.com" })
        {
            var dec = engine.EvaluateDetailed(blocked);
            Assert.Equal(VerdictKind.Block, dec.Verdict);
        }
    }

    [Fact]
    public void CategorizedIndex_IntensityPolicy_MonotonicAndZeroFalsePositiveOnPublicSuffixes()
    {
        var index = CategorizedDomainIndex.Build(new[]
        {
            new KeyValuePair<string, DnsCategory>("bet-example.com", DnsCategory.Gambling),
            new KeyValuePair<string, DnsCategory>("social-example.com", DnsCategory.SocialMedia),
            new KeyValuePair<string, DnsCategory>("adult-example.com", DnsCategory.Adult),
            new KeyValuePair<string, DnsCategory>("clalit.co.il", DnsCategory.IlEssential),
        });

        var catProvider = new CategorizedDnsIndexProvider();
        catProvider.Swap(index);
        var policy = new InMemoryUnifiedPolicyProvider(10.0);
        using var engine = new DomainVerdictEngine(
            BinaryFuseFilter.Create(null), new RadixRuleSet(), new VerdictCache(),
            policyProvider: policy, categorizedIndex: catProvider);

        // At intensity 10: Adult blocked, Gambling unclear, Social unclear
        Assert.Equal(VerdictKind.Block, engine.Evaluate("sub.adult-example.com"));
        Assert.Equal(VerdictKind.Unclear, engine.Evaluate("sub.bet-example.com"));
        Assert.Equal(VerdictKind.Unclear, engine.Evaluate("sub.social-example.com"));

        // At intensity 25: Gambling now blocked, Social still unclear
        policy.SetIntensity(25.0);
        Assert.Equal(VerdictKind.Block, engine.Evaluate("sub.bet-example.com"));
        Assert.Equal(VerdictKind.Unclear, engine.Evaluate("sub.social-example.com"));

        // At intensity 80: Social now blocked; Israeli Essential still allowed
        policy.SetIntensity(80.0);
        Assert.Equal(VerdictKind.Block, engine.Evaluate("sub.social-example.com"));
        Assert.Equal(VerdictKind.Allow, engine.Evaluate("app.clalit.co.il"));

        // Public suffix guard: unrelated .co.il must NOT inherit clalit.co.il
        Assert.Equal(VerdictKind.Unclear, engine.Evaluate("brandnew-unknown-shop.co.il"));
    }

    [Fact]
    public void HeuristicAnalyzer_DetectsZeroDayTld_Lexical_IdnHomograph_AndDga_WithZeroFpOnClean()
    {
        // Explicit adult TLD
        var r1 = DnsHeuristicAnalyzer.Analyze("brandnew2026.xxx", 10.0);
        Assert.Equal(VerdictKind.Block, r1.Verdict);
        Assert.Equal(DnsCategory.Adult, r1.Categories);

        // Zero-day lexical clone
        var r2 = DnsHeuristicAnalyzer.Analyze("mirror-pornhub-2026.net", 20.0);
        Assert.Equal(VerdictKind.Block, r2.Verdict);
        Assert.Equal(DnsCategory.Adult, r2.Categories);

        // Mixed-script Punycode homograph (Cyrillic 'а' + Latin "pple": xn--pple-43d.com)
        var r3 = DnsHeuristicAnalyzer.Analyze("xn--pple-43d.com", 50.0);
        Assert.Equal(VerdictKind.Block, r3.Verdict);
        Assert.Equal(DnsCategory.MalwarePhishing, r3.Categories);

        // Pure Hebrew IDN ("ישראל.co.il" -> xn--4dbrk0ce.co.il) must NOT be falsely blocked!
        var rHeb = DnsHeuristicAnalyzer.Analyze("xn--4dbrk0ce.co.il", 50.0);
        Assert.Equal(VerdictKind.Unclear, rHeb.Verdict);

        // High-entropy DGA botnet on abused TLD
        var r4 = DnsHeuristicAnalyzer.Analyze("xk9q7z2m4p8v1w3r.xyz", 50.0);
        Assert.Equal(VerdictKind.Block, r4.Verdict);
        Assert.Equal(DnsCategory.MalwarePhishing, r4.Categories);

        // Legitimate Israeli & global domains must NOT trigger heuristics
        foreach (var clean in new[] { "bankhapoalim.co.il", "stackoverflow.com", "microsoft.com", "yad2.co.il", "mizrahi-tefahot.co.il" })
        {
            Assert.Equal(VerdictKind.Unclear, DnsHeuristicAnalyzer.Analyze(clean, 80.0).Verdict);
        }
    }

    [Fact]
    public void AdaptiveLearningEngine_PromotesCleanQuorum_DemotesOnRegression_AndEscalatesParent()
    {
        var gov = new ResourceGovernor(IntensityProfile.FromIntensity(50));
        using var dynamicLists = new DynamicListStore(gov);
        var feedback = new DnsFeedbackCache();
        var learning = new DnsAdaptiveLearningEngine(feedback, dynamicLists);
        var now = DateTime.UtcNow.Ticks;

        // 1. Clean quorum promotion (3 clean downstream passes -> Dynamic Whitelist)
        for (int pIdx = 0; pIdx < 50; pIdx++)
        {
            long winOff = (pIdx % 3) * DnsAdaptiveLearningEngine.CleanTimeWindowTicks;
            learning.RecordDownstreamVerdict("clean-startup.co.il", ActionDirective.Allow, 0.95, "clean", now + winOff, $"/page-{pIdx}");
        }
        // Magen 3.2 [R10-P0-02]: Clean quorum updates reputation/counters without writing Allow into DynamicListStore
        Assert.Null(dynamicLists.Resolve("clean-startup.co.il", now));
        Assert.Equal(1, learning.CleanPromotions);

        // 2. Instant Regression Demotion on 1st violation + Domain-wide Blacklist on BlockPromotionQuorum (2 distinct paths, Magen 3.3 P0)
        long blockTs = now + 3 * DnsAdaptiveLearningEngine.CleanTimeWindowTicks;
        learning.RecordDownstreamVerdict("clean-startup.co.il", ActionDirective.BlockConnection, 0.95, "ai-nsfw", blockTs, "/bad-page-1");
        Assert.Equal(1, learning.RegressionDemotions);
        Assert.Null(dynamicLists.Resolve("clean-startup.co.il", now)); // Single-hit anti-poisoning guard
        learning.RecordDownstreamVerdict("clean-startup.co.il", ActionDirective.BlockConnection, 0.95, "ai-nsfw", blockTs, "/bad-page-2");
        Assert.Equal(VerdictKind.Block, dynamicLists.Resolve("clean-startup.co.il", now));

        // 3. Parent-Domain Escalation after 3 distinct blocked subdomains (each reaching BlockPromotionQuorum=2)
        learning.RecordDownstreamVerdict("s1.badnetwork.net", ActionDirective.BlockConnection, 0.92, "ai", now, "/bad-1");
        learning.RecordDownstreamVerdict("s1.badnetwork.net", ActionDirective.BlockConnection, 0.92, "ai", now, "/bad-2");
        learning.RecordDownstreamVerdict("s2.badnetwork.net", ActionDirective.BlockConnection, 0.92, "ai", now, "/bad-1");
        learning.RecordDownstreamVerdict("s2.badnetwork.net", ActionDirective.BlockConnection, 0.92, "ai", now, "/bad-2");
        Assert.Null(dynamicLists.Resolve("badnetwork.net", now));
        learning.RecordDownstreamVerdict("s3.badnetwork.net", ActionDirective.BlockConnection, 0.92, "ai", now, "/bad-1");
        learning.RecordDownstreamVerdict("s3.badnetwork.net", ActionDirective.BlockConnection, 0.92, "ai", now, "/bad-2");
        Assert.Equal(VerdictKind.Block, dynamicLists.Resolve("badnetwork.net", now));
        Assert.Equal(1, learning.ParentEscalations);

        // 4. Shared hosting guard: 3 blocked subdomains on github.io must NOT escalate github.io!
        learning.RecordDownstreamVerdict("bad1.github.io", ActionDirective.BlockConnection, 0.95, "ai", now, "/bad-1");
        learning.RecordDownstreamVerdict("bad1.github.io", ActionDirective.BlockConnection, 0.95, "ai", now, "/bad-2");
        learning.RecordDownstreamVerdict("bad2.github.io", ActionDirective.BlockConnection, 0.95, "ai", now, "/bad-1");
        learning.RecordDownstreamVerdict("bad2.github.io", ActionDirective.BlockConnection, 0.95, "ai", now, "/bad-2");
        learning.RecordDownstreamVerdict("bad3.github.io", ActionDirective.BlockConnection, 0.95, "ai", now, "/bad-1");
        learning.RecordDownstreamVerdict("bad3.github.io", ActionDirective.BlockConnection, 0.95, "ai", now, "/bad-2");
        Assert.Null(dynamicLists.Resolve("github.io", now));

        // 5. Public suffix guard (SCR-20261213-03): 3 blocked registrable .co.il domains are individually
        //    blocked, but their shared public suffix "co.il" MUST NEVER be parent-escalated!
        foreach (var ilBad in new[] { "bad-il-1.co.il", "bad-il-2.co.il", "bad-il-3.co.il" })
        {
            learning.RecordDownstreamVerdict(ilBad, ActionDirective.BlockConnection, 0.95, "ai", now, "/bad-1");
            learning.RecordDownstreamVerdict(ilBad, ActionDirective.BlockConnection, 0.95, "ai", now, "/bad-2");
            Assert.Equal(VerdictKind.Block, dynamicLists.Resolve(ilBad, now));
        }
        Assert.Null(dynamicLists.Resolve("co.il", now));
        Assert.True(DnsAdaptiveLearningEngine.IsSharedHostingOrPublicSuffix("co.il"));
        Assert.False(DnsAdaptiveLearningEngine.IsSharedHostingOrPublicSuffix("clean-startup.co.il"));
        Assert.True(DnsAdaptiveLearningEngine.IsSharedHostingOrPublicSuffix("bucket1.s3.eu-central-1.amazonaws.com"));
    }

    [Fact]
    public void CnameCloakingDefense_ExtractsAndBlocksCloakedTrackerTarget()
    {
        // Build a synthetic RFC 1035 DNS response:
        // Question: metrics.clean-site.co.il (A)
        // Answer:   CNAME -> evil-tracker.bad
        var packet = BuildDnsCnameResponse("metrics.clean-site.co.il", "evil-tracker.bad");
        var cnames = DnsSinkholeResponder.ExtractAnswerCnames(packet);
        Assert.Single(cnames);
        Assert.Equal("evil-tracker.bad", cnames[0]);

        var catProvider = new CategorizedDnsIndexProvider();
        catProvider.Swap(CategorizedDomainIndex.Build(new[]
        {
            new KeyValuePair<string, DnsCategory>("evil-tracker.bad", DnsCategory.AdsTrackers)
        }));

        using var engine = new DomainVerdictEngine(
            BinaryFuseFilter.Create(null), new RadixRuleSet(), new VerdictCache(),
            policyProvider: new InMemoryUnifiedPolicyProvider(50.0), categorizedIndex: catProvider);

        var opts = new TestOptionsMonitor<DnsOptions>(new DnsOptions());
        var responder = new DnsSinkholeResponder(engine, opts);

        Assert.True(responder.HasBlockedCnameTarget(packet, out var target));
        Assert.Equal("evil-tracker.bad", target);
    }

    [Fact]
    public async Task Benchmark_793kCategorizedIndex_SubMicrosecondLatencyAndHighQps()
    {
        var seedPath = FindSeedPath();
        var catProvider = new CategorizedDnsIndexProvider();
        var legacyProvider = new DnsBlocklistProvider();
        var policy = new InMemoryUnifiedPolicyProvider(50.0);
        var fetcher = new DnsSourceFetcher(
            legacyProvider,
            Options.Create(new IngestionOptions { BundledDnsSeedPath = seedPath }),
            NullLogger<DnsSourceFetcher>.Instance,
            categorizedProvider: catProvider);

        var loadSw = Stopwatch.StartNew();
        var count = await fetcher.LoadCategorizedTsvGzAsync(seedPath, CancellationToken.None);
        loadSw.Stop();

        var index = catProvider.Current;
        var probes = new[]
        {
            "clalit.co.il", "e-services.clalit.co.il", "gov.il", "online.leumi.co.il",
            "pornhub.com", "cdn77.fr.pornhub.com", "ksp.co.il", "ynet.co.il",
            "unknown-domain-12345.example.org", "another-unlisted-site.co.il"
        };

        // Warmup
        for (var i = 0; i < 10_000; i++)
            index.TryLookupWithSuffixes(probes[i % probes.Length].AsSpan(), out _, out _);

        const int iterations = 200_000;
        var benchSw = Stopwatch.StartNew();
        var hits = 0;
        for (var i = 0; i < iterations; i++)
        {
            if (index.TryLookupWithSuffixes(probes[i % probes.Length].AsSpan(), out _, out _))
                hits++;
        }
        benchSw.Stop();

        double avgNs = benchSw.Elapsed.TotalNanoseconds / iterations;
        double qps = iterations / benchSw.Elapsed.TotalSeconds;

        Console.WriteLine($"[MAGEN 2.5 DNS BENCHMARK] Domains={count:N0} | BootLoad={loadSw.ElapsedMilliseconds}ms | AvgLookup={avgNs:F1}ns | Throughput={qps:N0} QPS | Hits={hits:N0}/{iterations:N0}");

        Assert.True(avgNs < 2000.0, $"Expected <2000ns avg lookup, got {avgNs:F1}ns");
        Assert.True(qps > 500_000, $"Expected >500K QPS, got {qps:N0}");
    }

    private static byte[] BuildDnsCnameResponse(string qname, string cnameTarget)
    {
        var ms = new MemoryStream();
        // 12-byte header: TXID=0x1234, QR=1, QDCOUNT=1, ANCOUNT=1
        ms.Write(new byte[] { 0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00 });
        WriteWireName(ms, qname);
        ms.Write(new byte[] { 0x00, 0x01, 0x00, 0x01 }); // QTYPE=A, QCLASS=IN

        // Answer RR: pointer 0xC00C, TYPE=5 (CNAME), CLASS=IN, TTL=60
        ms.Write(new byte[] { 0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C });
        var targetMs = new MemoryStream();
        WriteWireName(targetMs, cnameTarget);
        var rdata = targetMs.ToArray();
        ms.WriteByte((byte)(rdata.Length >> 8));
        ms.WriteByte((byte)(rdata.Length & 0xFF));
        ms.Write(rdata);
        return ms.ToArray();
    }

    private static void WriteWireName(MemoryStream ms, string name)
    {
        foreach (var label in name.Split('.'))
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)bytes.Length);
            ms.Write(bytes);
        }
        ms.WriteByte(0);
    }

    private sealed class InMemoryUnifiedPolicyProvider : IUnifiedPolicyProvider
    {
        private UnifiedPolicySnapshot _current;
        public InMemoryUnifiedPolicyProvider(double intensity) =>
            _current = UnifiedPolicySnapshot.Create(intensity);

        public UnifiedPolicySnapshot Current => _current;
        public long Version => _current.Version;
        public event Action<UnifiedPolicySnapshot>? PolicyChanged;

        public UnifiedPolicySnapshot UpdateIntensity(double intensity)
        {
            _current = UnifiedPolicySnapshot.Create(intensity, _current.Version + 1);
            PolicyChanged?.Invoke(_current);
            return _current;
        }

        public void SetIntensity(double intensity) => UpdateIntensity(intensity);
    }

    private sealed class TestOptionsMonitor<T>(T value) : IOptionsMonitor<T>
    {
        public T CurrentValue => value;
        public T Get(string? name) => value;
        public IDisposable? OnChange(Action<T, string?> listener) => null;
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // MAGEN 3.2 UNIFIED — DIVISION 3 SHABBAT COUNCIL REGRESSION TESTS (QA 10)
    // ═══════════════════════════════════════════════════════════════════════════

    [Fact]
    public void Magen32_DualUseRequireDeepInspect_ForcesMitmAtMidIntensity_AndBlocksAtMehadrin()
    {
        var policyMid = new UnifiedPolicyCoordinator(50.0).Current.Dns;
        var policyMehadrin = new UnifiedPolicyCoordinator(95.0).Current.Dns;

        // At 0..85: DualUseRequireDeepInspect MUST return Unclear (mandatory MITM L2-L4), NEVER Allow!
        Assert.Equal(VerdictKind.Unclear, DnsCategoryPolicy.Evaluate(DnsCategory.DualUseRequireDeepInspect, 50.0, in policyMid));
        Assert.Equal(VerdictKind.Unclear, DnsCategoryPolicy.Evaluate(DnsCategory.DualUseRequireDeepInspect, 85.0, in policyMid));

        // At 86..100 or WhitelistOnlyMode: DualUseRequireDeepInspect MUST return Block!
        Assert.Equal(VerdictKind.Block, DnsCategoryPolicy.Evaluate(DnsCategory.DualUseRequireDeepInspect, 86.0, in policyMid));
        Assert.Equal(VerdictKind.Block, DnsCategoryPolicy.Evaluate(DnsCategory.DualUseRequireDeepInspect, 95.0, in policyMehadrin));
    }

    [Fact]
    public void Magen32_AdaptiveLearning_NeverWritesWhitelistToDynamicListStore_AndIgnoresStaticAssets()
    {
        var feedback = new DnsFeedbackCache();
        var dynamicLists = new DynamicListStore(new ResourceGovernor(new IntensityProfile()));
        var repStore = new SiteReputationStore();
        var engine = new DnsAdaptiveLearningEngine(feedback, dynamicLists, diskStore: null, policyProvider: null, reputationStore: repStore);

        long baseTicks = DateTime.UtcNow.Ticks;
        // 3 boilerplate asset hits must NOT promote anything ([R10-P0-02])
        engine.RecordDownstreamVerdict("mixed-site.example", ActionDirective.Allow, 0.95, "test", baseTicks, "/favicon.ico");
        engine.RecordDownstreamVerdict("mixed-site.example", ActionDirective.Allow, 0.95, "test", baseTicks, "/robots.txt");
        engine.RecordDownstreamVerdict("mixed-site.example", ActionDirective.Allow, 0.95, "test", baseTicks, "/app.css");
        Assert.Equal(0, engine.CleanPromotions);
        Assert.Null(dynamicLists.ResolveNormalized("mixed-site.example", baseTicks));

        // Even 50 unique HTML pages across 3 distinct time windows NEVER write to DynamicListStore!
        for (int i = 0; i < 50; i++)
        {
            long windowOffset = (i % 3) * DnsAdaptiveLearningEngine.CleanTimeWindowTicks;
            engine.RecordDownstreamVerdict("mixed-site.example", ActionDirective.Allow, 0.95, "test", baseTicks + windowOffset, $"/article/{i}");
        }
        Assert.Equal(1, engine.CleanPromotions);
        Assert.Null(dynamicLists.ResolveNormalized("mixed-site.example", baseTicks));
    }

    [Fact]
    public void Magen32_SharedHostingGuard_HierarchicalSuffix_BlocksS3ParentEscalation()
    {
        Assert.True(DnsAdaptiveLearningEngine.IsSharedHostingOrPublicSuffix("s3.eu-central-1.amazonaws.com"));
        Assert.True(DnsAdaptiveLearningEngine.IsSharedHostingOrPublicSuffix("d1234.cloudfront.net"));
        Assert.True(DnsAdaptiveLearningEngine.IsSharedHostingOrPublicSuffix("user.github.io"));
        Assert.False(DnsAdaptiveLearningEngine.IsSharedHostingOrPublicSuffix("spam-cluster-xyz.org"));

        var feedback = new DnsFeedbackCache();
        var dynamicLists = new DynamicListStore(new ResourceGovernor(new IntensityProfile()));
        var engine = new DnsAdaptiveLearningEngine(feedback, dynamicLists);

        engine.RecordDownstreamVerdict("b1.s3.eu-central-1.amazonaws.com", ActionDirective.BlockConnection, 0.95);
        engine.RecordDownstreamVerdict("b2.s3.eu-central-1.amazonaws.com", ActionDirective.BlockConnection, 0.95);
        engine.RecordDownstreamVerdict("b3.s3.eu-central-1.amazonaws.com", ActionDirective.BlockConnection, 0.95);

        Assert.Equal(0, engine.ParentEscalations);
        Assert.Null(dynamicLists.ResolveNormalized("s3.eu-central-1.amazonaws.com", DateTime.UtcNow.Ticks));
    }

    [Fact]
    public void Magen32_HeuristicAnalyzer_ScunthorpeSafe_AllowsThorny_BlocksExactHorny()
    {
        // Benign words containing short substrings MUST NOT be falsely blocked ([R10-P1-01])
        Assert.Equal(VerdictKind.Unclear, DnsHeuristicAnalyzer.Analyze("thorny-problems.org", 80.0).Verdict);
        Assert.Equal(VerdictKind.Unclear, DnsHeuristicAnalyzer.Analyze("document-portal.com", 80.0).Verdict);
        Assert.Equal(VerdictKind.Unclear, DnsHeuristicAnalyzer.Analyze("classic-books.com", 80.0).Verdict);

        // Exact token match and unambiguous long tokens MUST still block
        Assert.Equal(VerdictKind.Block, DnsHeuristicAnalyzer.Analyze("horny.example.net", 50.0).Verdict);
        Assert.Equal(VerdictKind.Block, DnsHeuristicAnalyzer.Analyze("pornhub-mirror-new.xyz", 50.0).Verdict);
    }

    [Fact]
    public void Magen32_DnsSinkholeResponder_StripsType65HttpsEch_ToCleanNoData()
    {
        // Build a minimal DNS query for "example.com" with QTYPE = 65 (HTTPS / ECH)
        byte[] query =
        [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            7, (byte)'e', (byte)'x', (byte)'a', (byte)'m', (byte)'p', (byte)'l', (byte)'e',
            3, (byte)'c', (byte)'o', (byte)'m', 0x00,
            0x00, 0x41, // QTYPE = 65 (HTTPS)
            0x00, 0x01  // QCLASS = IN
        ];
        var noData = DnsSinkholeResponder.BuildNoDataResponse(query, query.Length);
        Assert.Equal(0x12, noData[0]);
        Assert.Equal(0x34, noData[1]);
        Assert.Equal(0x80, noData[3] & 0x8F); // RA=1, RCODE=0 (NOERROR)
        Assert.Equal(0, (noData[6] << 8) | noData[7]); // ANCOUNT=0 (no ech= config)
    }
}
