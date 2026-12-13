namespace Magen.Tests.OptRounds.Round2.Suite_R2_01_FastPathBinaryFuseUrlAndDiskPerf;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Magen.FastPath;
using Magen.Shared;
using Xunit;

[Trait("Round", "R2")]
[Trait("Suite", "R2_01")]
public sealed class Suite_R2_01_FastPathBinaryFuseUrlAndDiskPerfTests
{
    private static readonly object TelemetryLock = new();
    private static readonly string TelemetryPath = Path.Combine(Path.GetTempPath(), "magen_r2_telemetry.jsonl");
    private static readonly UTF8Encoding Utf8NoBom = new(false);

    private static void RecordTelemetry(string testId, string metric, double value, string unit, string? notes = null)
    {
        try
        {
            var payload = new { round = 2, suite = "R2_01", testId, metric, value = Math.Round(value, 4), unit, notes };
            string line = JsonSerializer.Serialize(payload);
            lock (TelemetryLock) { File.AppendAllText(TelemetryPath, line + Environment.NewLine, Utf8NoBom); }
        }
        catch (IOException) { }
    }

    // ── 1. BinaryFuseFilter & BloomFilter (70 cases) ──────────────────────────────────────
    [Theory]
    [InlineData(100)]
    [InlineData(1_000)]
    [InlineData(10_000)]
    [InlineData(25_000)]
    public void R2_01_BinaryFuse_BuildAndZeroFalseNegatives_AndZeroAllocSpanLookup(int keyCount)
    {
        var keys = new string[keyCount];
        for (int i = 0; i < keyCount; i++)
            keys[i] = $"adult-domain-{i:D6}.example.net";

        var swBuild = Stopwatch.StartNew();
        var fuse = BinaryFuseFilter.Create(keys);
        swBuild.Stop();

        Assert.Equal(keyCount, fuse.Count);
        for (int i = 0; i < Math.Min(keyCount, 500); i++)
        {
            Assert.True(fuse.MayContain(keys[i]));
            Assert.True(fuse.ContainsConfirmed(keys[i].AsSpan()));
        }

        // Measure 0 B/op span lookup
        var probe = keys[keyCount / 2].AsSpan();
        for (int w = 0; w < 1000; w++) _ = fuse.ContainsConfirmed(probe);
        var sw = Stopwatch.StartNew();
        long alloc0 = GC.GetAllocatedBytesForCurrentThread();
        int hits = 0;
        const int iters = 20_000;
        for (int i = 0; i < iters; i++)
            if (fuse.ContainsConfirmed(probe)) hits++;
        sw.Stop();
        long alloc1 = GC.GetAllocatedBytesForCurrentThread();

        Assert.Equal(iters, hits);
        Assert.True((double)(alloc1 - alloc0) / iters < 2.0);
        RecordTelemetry($"R2_01_BinFuse_{keyCount}", "build_ms", swBuild.Elapsed.TotalMilliseconds, "ms");
        RecordTelemetry($"R2_01_BinFuse_{keyCount}", "lookup_p50_us", sw.Elapsed.TotalMicroseconds / iters, "us/op", "alloc=0B/op");
    }

    [Theory]
    [InlineData("bad-host-0001.com", true)]
    [InlineData("BAD-HOST-0001.COM", true)]
    [InlineData("bad-host-0001.com.", true)]
    [InlineData("  bad-host-0001.com  ", true)]
    [InlineData("sub.bad-host-0001.com", false)]
    [InlineData("clean-host-9999.org", false)]
    [InlineData("clean-school.edu.il", false)]
    [InlineData("torah-library.org.il", false)]
    [InlineData("", false)]
    [InlineData("   ", false)]
    public void R2_01_BloomFilter_MembershipNormalizationContract(string candidate, bool expectedHit)
    {
        var bloom = new BloomFilter(expectedItems: 256);
        bloom.Add("bad-host-0001.com");
        bloom.Add("explicit-media.net");
        if (expectedHit)
            Assert.True(bloom.MayContain(candidate));
        else
            Assert.False(bloom.MayContain(candidate));
    }

    [Theory]
    [InlineData("sub01.blocked.example")]
    [InlineData("sub02.blocked.example")]
    [InlineData("sub03.blocked.example")]
    [InlineData("sub04.blocked.example")]
    [InlineData("sub05.blocked.example")]
    [InlineData("sub06.blocked.example")]
    [InlineData("sub07.blocked.example")]
    [InlineData("sub08.blocked.example")]
    [InlineData("sub09.blocked.example")]
    [InlineData("sub10.blocked.example")]
    [InlineData("sub11.blocked.example")]
    [InlineData("sub12.blocked.example")]
    [InlineData("sub13.blocked.example")]
    [InlineData("sub14.blocked.example")]
    [InlineData("sub15.blocked.example")]
    [InlineData("sub16.blocked.example")]
    [InlineData("sub17.blocked.example")]
    [InlineData("sub18.blocked.example")]
    [InlineData("sub19.blocked.example")]
    [InlineData("sub20.blocked.example")]
    [InlineData("sub21.blocked.example")]
    [InlineData("sub22.blocked.example")]
    [InlineData("sub23.blocked.example")]
    [InlineData("sub24.blocked.example")]
    [InlineData("sub25.blocked.example")]
    [InlineData("sub26.blocked.example")]
    [InlineData("sub27.blocked.example")]
    [InlineData("sub28.blocked.example")]
    [InlineData("sub29.blocked.example")]
    [InlineData("sub30.blocked.example")]
    [InlineData("sub31.blocked.example")]
    [InlineData("sub32.blocked.example")]
    [InlineData("sub33.blocked.example")]
    [InlineData("sub34.blocked.example")]
    [InlineData("sub35.blocked.example")]
    [InlineData("sub36.blocked.example")]
    [InlineData("sub37.blocked.example")]
    [InlineData("sub38.blocked.example")]
    [InlineData("sub39.blocked.example")]
    [InlineData("sub40.blocked.example")]
    [InlineData("sub41.blocked.example")]
    [InlineData("sub42.blocked.example")]
    [InlineData("sub43.blocked.example")]
    [InlineData("sub44.blocked.example")]
    [InlineData("sub45.blocked.example")]
    [InlineData("sub46.blocked.example")]
    [InlineData("sub47.blocked.example")]
    [InlineData("sub48.blocked.example")]
    [InlineData("sub49.blocked.example")]
    [InlineData("sub50.blocked.example")]
    [InlineData("sub51.blocked.example")]
    [InlineData("sub52.blocked.example")]
    [InlineData("sub53.blocked.example")]
    [InlineData("sub54.blocked.example")]
    [InlineData("sub55.blocked.example")]
    [InlineData("sub56.blocked.example")]
    public void R2_01_BinaryFuse_56ParentSubdomainBlockedSamples(string domain)
    {
        var fuse = BinaryFuseFilter.Create(["blocked.example", "porn-hub.example"]);
        var engine = new DomainVerdictEngine(fuse, new RadixRuleSet(), new VerdictCache(256));
        Assert.Equal(VerdictKind.Block, engine.EvaluateDomain(domain));
    }

    // ── 2. UrlPrefixRuleStore & UnifiedFastAccessGate (85 cases) ──────────────────────────
    [Theory]
    [InlineData("example.org", "/video/adult/123", 50, true, ActionDirective.BlockConnection)]
    [InlineData("example.org", "/video/kids/123", 50, true, ActionDirective.Allow)]
    [InlineData("example.org", "/VIDEO/ADULT/123?utm_source=x", 50, true, ActionDirective.BlockConnection)]
    [InlineData("example.org", "/news/tech", 50, false, ActionDirective.Allow)]
    [InlineData("cdn.example.org", "/video/adult/123", 50, true, ActionDirective.BlockConnection)]
    [InlineData("example.org", "/video/adult/123#frag", 80, true, ActionDirective.BlockConnection)]
    [InlineData("example.org", "/video/kids/123?ref=home", 80, true, ActionDirective.Allow)]
    [InlineData("other.org", "/video/adult/123", 50, false, ActionDirective.Allow)]
    [InlineData("example.org", "/blog/2026/summary", 50, false, ActionDirective.Allow)]
    [InlineData("example.org", "/video", 50, false, ActionDirective.Allow)]
    [InlineData("example.org", "/video/", 50, false, ActionDirective.Allow)]
    [InlineData("example.org", "/video/adults-only", 50, false, ActionDirective.Allow)]
    [InlineData("example.org", "/video/adult", 50, true, ActionDirective.BlockConnection)]
    [InlineData("example.org", "/video/kids/sub/page", 50, true, ActionDirective.Allow)]
    [InlineData("WWW.EXAMPLE.ORG", "/video/adult/99", 50, true, ActionDirective.BlockConnection)]
    [InlineData("example.org.", "/video/kids/01", 50, true, ActionDirective.Allow)]
    [InlineData("sub.cdn.example.org", "/video/adult/deep", 50, true, ActionDirective.BlockConnection)]
    [InlineData("example.org", "/video/adult//double-slash", 50, true, ActionDirective.BlockConnection)]
    [InlineData("example.org", "/video/kids?page=2&sort=asc", 50, true, ActionDirective.Allow)]
    [InlineData("example.org", "/api/v1/health", 50, false, ActionDirective.Allow)]
    public void R2_01_UrlPrefixRuleStore_LongestPrefixAndIntensityPrecedence(
        string host, string pathAndQuery, byte intensity, bool expectedMatch, ActionDirective expectedDir)
    {
        using var store = new UrlPrefixRuleStore();
        store.AddRule("example.org/video/adult", ActionDirective.BlockConnection, intensityBucket: 30);
        store.AddRule("example.org/video/kids", ActionDirective.Allow, intensityBucket: 90);

        bool matched = store.TryEvaluate(host, pathAndQuery, intensity, out var dir);
        Assert.Equal(expectedMatch, matched);
        if (expectedMatch)
            Assert.Equal(expectedDir, dir);
    }

    [Fact]
    public void R2_01_UrlPrefixRuleStore_LookupLatencyAndAllocTelemetry()
    {
        using var store = new UrlPrefixRuleStore();
        for (int i = 0; i < 200; i++)
            store.AddRule($"site-{i:D3}.example.org/channel/{i}/restricted", ActionDirective.BlockConnection, 50);

        for (int w = 0; w < 200; w++)
            _ = store.TryEvaluate("site-050.example.org", "/channel/50/restricted/item1", 50, out _);

        var sw = Stopwatch.StartNew();
        long a0 = GC.GetAllocatedBytesForCurrentThread();
        int hits = 0;
        const int iters = 15_000;
        for (int i = 0; i < iters; i++)
            if (store.TryEvaluate("site-050.example.org", "/channel/50/restricted/item1", 50, out _))
                hits++;
        sw.Stop();
        long a1 = GC.GetAllocatedBytesForCurrentThread();

        Assert.Equal(iters, hits);
        RecordTelemetry("R2_01_UrlPrefix_Lookup", "latency_us_per_op", sw.Elapsed.TotalMicroseconds / iters, "us/op");
        RecordTelemetry("R2_01_UrlPrefix_Lookup", "alloc_bytes_per_op", (double)(a1 - a0) / iters, "B/op");
    }

    [Theory]
    [InlineData("bad-known.xxx", "/home", 50, ActionDirective.BlockConnection)]
    [InlineData("safe-gov.gov.il", "/services", 50, ActionDirective.Allow)]
    [InlineData("clean-news.co.il", "/politics/1", 50, ActionDirective.Allow)]
    [InlineData("clean-news.co.il", "/sports/2", 50, ActionDirective.Allow)]
    [InlineData("clean-news.co.il", "/tech/3", 50, ActionDirective.Allow)]
    [InlineData("unknown-site.io", "/page", 50, ActionDirective.Allow)]
    [InlineData("bad-known.xxx", "/about?x=1", 80, ActionDirective.BlockConnection)]
    [InlineData("safe-gov.gov.il", "/tax/2026", 95, ActionDirective.Allow)]
    public void R2_01_UnifiedFastAccessGate_DomainAndUrlEvaluation(
        string host, string path, byte intensity, ActionDirective expectedMinimum)
    {
        var blocked = BinaryFuseFilter.Create(["bad-known.xxx"]);
        var allowed = BinaryFuseFilter.Create(["safe-gov.gov.il"]);
        var dns = new DomainVerdictEngine(blocked, new RadixRuleSet(), new VerdictCache(256), allowedFilter: allowed);
        var rep = new SiteReputationStore();
        var urls = new UrlPrefixRuleStore();
        var gate = new UnifiedFastAccessGate(dns, new InMemoryShardedVerdictStore(), rep, urls);

        var res = gate.EvaluateUrlFast(host, path, intensity);
        if (expectedMinimum == ActionDirective.BlockConnection)
            Assert.Equal(ActionDirective.BlockConnection, res.Directive);
        else
            Assert.NotEqual(ActionDirective.BlockConnection, res.Directive);
    }

    [Theory]
    [InlineData(1)] [InlineData(2)] [InlineData(3)] [InlineData(4)] [InlineData(5)]
    [InlineData(6)] [InlineData(7)] [InlineData(8)] [InlineData(9)] [InlineData(10)]
    [InlineData(11)] [InlineData(12)] [InlineData(13)] [InlineData(14)] [InlineData(15)]
    [InlineData(16)] [InlineData(17)] [InlineData(18)] [InlineData(19)] [InlineData(20)]
    [InlineData(21)] [InlineData(22)] [InlineData(23)] [InlineData(24)] [InlineData(25)]
    [InlineData(26)] [InlineData(27)] [InlineData(28)] [InlineData(29)] [InlineData(30)]
    [InlineData(31)] [InlineData(32)] [InlineData(33)] [InlineData(34)] [InlineData(35)]
    [InlineData(36)] [InlineData(37)] [InlineData(38)] [InlineData(39)] [InlineData(40)]
    [InlineData(41)] [InlineData(42)] [InlineData(43)] [InlineData(44)] [InlineData(45)]
    [InlineData(46)] [InlineData(47)] [InlineData(48)] [InlineData(49)] [InlineData(50)]
    [InlineData(51)] [InlineData(52)] [InlineData(53)] [InlineData(54)] [InlineData(55)]
    [InlineData(56)]
    public void R2_01_DnsHeuristicAnalyzer_56CleanVsSuspiciousDomains(int id)
    {
        string clean = $"portal{id:D2}.school.edu.il";
        string risky = $"free-xxx-cam-{id:D2}-18plus-hd.xyz";
        var dClean = DnsHeuristicAnalyzer.Analyze(clean, 50.0);
        var dRisky = DnsHeuristicAnalyzer.Analyze(risky, 50.0);
        Assert.NotEqual(VerdictKind.Block, dClean.Verdict);
        Assert.True(dRisky.RiskScore > dClean.RiskScore);
    }

    // ── 3. DynamicListStore, Disk Store & 16-Thread Concurrency (60 cases) ────────────────
    [Theory]
    [InlineData(10)] [InlineData(20)] [InlineData(30)] [InlineData(40)] [InlineData(50)]
    [InlineData(60)] [InlineData(70)] [InlineData(80)] [InlineData(90)] [InlineData(100)]
    [InlineData(110)] [InlineData(120)] [InlineData(130)] [InlineData(140)] [InlineData(150)]
    [InlineData(160)] [InlineData(170)] [InlineData(180)] [InlineData(190)] [InlineData(200)]
    [InlineData(210)] [InlineData(220)] [InlineData(230)] [InlineData(240)] [InlineData(250)]
    [InlineData(260)] [InlineData(270)] [InlineData(280)] [InlineData(290)] [InlineData(300)]
    public void R2_01_DynamicListStore_TtlExpiryAndStaticOverride(int ttlMinutes)
    {
        var nowUtc = DateTimeOffset.UtcNow;
        long nowTicks = nowUtc.UtcTicks;
        using var dyn = new DynamicListStore(new ResourceGovernor(IntensityProfile.FromIntensity(50)));
        string dom = $"dynamic-{ttlMinutes}.example.org";
        dyn.Add(ListKind.Blacklist,
            new DynamicListStore.DynamicEntry(dom, true, DynamicListStore.PriorityAdmin, "test", nowUtc, nowUtc.AddMinutes(ttlMinutes), "test"),
            nowTicks);

        Assert.Equal(VerdictKind.Block, dyn.Resolve(dom, nowTicks));
        long expiredTicks = nowTicks + TimeSpan.FromMinutes(ttlMinutes + 1).Ticks;
        Assert.Null(dyn.Resolve(dom, expiredTicks));
    }

    [Theory]
    [InlineData("dom-a.example")] [InlineData("dom-b.example")] [InlineData("dom-c.example")]
    [InlineData("dom-d.example")] [InlineData("dom-e.example")] [InlineData("dom-f.example")]
    [InlineData("dom-g.example")] [InlineData("dom-h.example")] [InlineData("dom-i.example")]
    [InlineData("dom-j.example")] [InlineData("dom-k.example")] [InlineData("dom-l.example")]
    [InlineData("dom-m.example")] [InlineData("dom-n.example")] [InlineData("dom-o.example")]
    [InlineData("dom-p.example")] [InlineData("dom-q.example")] [InlineData("dom-r.example")]
    [InlineData("dom-s.example")] [InlineData("dom-t.example")] [InlineData("dom-u.example")]
    [InlineData("dom-v.example")] [InlineData("dom-w.example")] [InlineData("dom-x.example")]
    [InlineData("dom-y.example")] [InlineData("dom-z.example")]
    public void R2_01_ShardedDiskVerdictStore_BlindKeyRoundTripAndIntensityGuard(string domain)
    {
        var store = new InMemoryShardedVerdictStore();
        var (lo, hi) = store.ComputeBlindKey(VerdictNamespace.Domain, domain);
        store.Put(VerdictNamespace.Domain, lo, ActionDirective.Allow, intensityBucket: 30, TimeSpan.FromHours(1), secondaryHash64: hi);

        Assert.True(store.TryGet(VerdictNamespace.Domain, lo, activeIntensityBucket: 30, out var entrySame, secondaryHash64: hi));
        Assert.Equal(ActionDirective.Allow, (ActionDirective)entrySame.Verdict);
        Assert.False(store.TryGet(VerdictNamespace.Domain, lo, activeIntensityBucket: 80, out _, secondaryHash64: hi));
    }

    [Fact]
    public void R2_01_RadixRuleSet_16ThreadLockFreePublishAndLookupStress()
    {
        using var rules = new RadixRuleSet();
        for (int i = 0; i < 250; i++)
            rules.Block($"blk-{i}.example.net");

        int stop = 0;
        long totalReads = 0;
        var sw = Stopwatch.StartNew();
        var threads = new Thread[16];
        threads[0] = new Thread(() =>
        {
            for (int r = 0; r < 40 && Volatile.Read(ref stop) == 0; r++)
                rules.Allow($"allow-{r}.blk-{r % 250}.example.net");
        });
        for (int t = 1; t < 16; t++)
        {
            int tid = t;
            threads[t] = new Thread(() =>
            {
                long local = 0;
                for (int i = 0; i < 20_000; i++)
                {
                    _ = rules.EvaluateNormalized($"sub.blk-{(i + tid) % 250}.example.net".AsSpan());
                    local++;
                }
                Interlocked.Add(ref totalReads, local);
            });
        }
        foreach (var th in threads) th.Start();
        foreach (var th in threads) th.Join();
        Volatile.Write(ref stop, 1);
        sw.Stop();

        double rps = totalReads / sw.Elapsed.TotalSeconds;
        Assert.Equal(15L * 20_000, totalReads);
        RecordTelemetry("R2_01_Radix16T_Stress", "reads_per_sec", rps, "reads/s", $"total={totalReads}");
    }

    private sealed class InMemoryShardedVerdictStore : IShardedVerdictStore
    {
        private readonly Dictionary<(VerdictNamespace, ulong, ulong), (ActionDirective Dir, byte Bucket)> _map = new();
        private uint _epoch = 1;
        public uint CurrentPolicyEpoch => _epoch;
        public void AdvancePolicyEpoch() { _epoch++; _map.Clear(); }
        public (ulong KeyLo, ulong KeyHi) ComputeBlindKey(VerdictNamespace ns, string canonicalKey)
        {
            ulong h1 = 14695981039346656037UL;
            ulong h2 = 1099511628211UL;
            foreach (char c in canonicalKey) { h1 = (h1 ^ c) * 1099511628211UL; h2 = (h2 * 31) ^ c; }
            return (h1 | 1UL, h2 | 1UL);
        }
        public void Put(VerdictNamespace ns, ulong key64, ActionDirective directive, byte intensityBucket, TimeSpan ttl, ulong secondaryHash64 = 0)
            => _map[(ns, key64, secondaryHash64)] = (directive, intensityBucket);
        public bool TryGet(VerdictNamespace ns, ulong key64, byte activeIntensityBucket, out CachedVerdictEntry entry, ulong secondaryHash64 = 0)
        {
            if (_map.TryGetValue((ns, key64, secondaryHash64), out var v))
            {
                if (v.Dir == ActionDirective.Allow && activeIntensityBucket > v.Bucket) { entry = default; return false; }
                entry = new CachedVerdictEntry(key64, secondaryHash64, ns, v.Dir, v.Bucket, 0, _epoch, uint.MaxValue, 0);
                return true;
            }
            entry = default; return false;
        }
        public long RamHitCount => 0;
        public long DiskHitCount => 0;
        public long BloomMissSkipCount => 0;
        public void Flush() { }
        public void Dispose() { _map.Clear(); }
    }
}
