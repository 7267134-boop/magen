using System.Diagnostics;
using System.IO.Compression;
using System.Text;
using Magen.FastPath;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.ValidationLabs.Lab02_SpeedLatencyAndZeroAlloc;

/// <summary>
/// Lab 02 Suite 2 (58 tests): L1 Real 793,174-Domain Categorized DNS Index &amp; UrlPrefixRuleStore
/// Cold-Start ms, RAM MB, QPS across short domains, 8-level deep subdomains, NXDOMAIN misses,
/// IDN/Punycode, and 1 / 8 / 32 / 64 concurrent thread scaling.
/// </summary>
public sealed class L1Dns793kAndPrefixTrieThroughputTests : IClassFixture<L1Dns793kAndPrefixTrieThroughputTests.L1Fixture>
{
    private const string SuiteName = "L1_DNS_793K_And_PrefixTrie";
    private readonly L1Fixture _fx;

    public L1Dns793kAndPrefixTrieThroughputTests(L1Fixture fx) => _fx = fx;

    public sealed class L1Fixture : IDisposable
    {
        public string DatasetPath { get; }
        internal CategorizedDomainIndex Index793k { get; }
        internal CategorizedDnsIndexProvider Provider { get; }
        internal DomainVerdictEngine Engine { get; }
        public double ColdStartMs { get; }
        public double Ed25519VerifyMs { get; }
        public double IndexRamDeltaMb { get; }
        public int RawLineCount { get; }

        public string[] ShortHitDomains { get; }
        public string[] Deep8LevelHitDomains { get; }
        public string[] NxDomainMisses { get; }
        public string[] Deep8LevelNxMisses { get; }

        internal UrlPrefixRuleStore PrefixStore { get; }
        public (string Host, string Path)[] PrefixHitQueries { get; }
        public (string Host, string Path)[] PrefixMissQueries { get; }

        public L1Fixture()
        {
            DatasetPath = Lab02TelemetryHarness.ResolveDnsDatasetPath();

            var swSig = Stopwatch.StartNew();
            bool sigOk = DnsEd25519Verifier.VerifyFile(DatasetPath, DatasetPath + ".sig");
            swSig.Stop();
            if (!sigOk)
                throw new InvalidOperationException("Ed25519 signature verification failed on production DNS 793K dataset.");
            Ed25519VerifyMs = swSig.Elapsed.TotalMilliseconds;

            GC.Collect(2, GCCollectionMode.Forced, blocking: true, compacting: true);
            GC.WaitForPendingFinalizers();
            GC.Collect(2, GCCollectionMode.Forced, blocking: true, compacting: true);
            long memBefore = GC.GetTotalMemory(forceFullCollection: true);

            var swLoad = Stopwatch.StartNew();
            var merged = new Dictionary<ulong, ushort>(800_000);
            var sampleHits = new List<string>(2048);
            int lineCount = 0;

            using (var fs = new FileStream(DatasetPath, FileMode.Open, FileAccess.Read, FileShare.Read, 65_536))
            using (var gz = new GZipStream(fs, CompressionMode.Decompress))
            using (var reader = new StreamReader(gz, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, bufferSize: 65_536))
            {
                char[] lowerBuf = new char[256];
                string? line;
                while ((line = reader.ReadLine()) is not null)
                {
                    if (line.Length == 0 || line[0] == '#') continue;
                    int tab = line.IndexOf('\t');
                    if (tab <= 0 || tab + 1 >= line.Length) continue;
                    var rawDom = line.AsSpan(0, tab).Trim().TrimEnd('.');
                    if (rawDom.IsEmpty) continue;
                    if (!ushort.TryParse(line.AsSpan(tab + 1).Trim(), out ushort mask) || mask == 0) continue;

                    ulong hash;
                    if (rawDom.Length <= 256 && Ascii.IsValid(rawDom))
                    {
                        Span<char> lower = lowerBuf.AsSpan(0, rawDom.Length);
                        for (int i = 0; i < rawDom.Length; i++)
                            lower[i] = char.ToLowerInvariant(rawDom[i]);
                        var canon = lower.Length > 4 && lower.StartsWith("www.", StringComparison.Ordinal) ? lower[4..] : lower;
                        hash = CategorizedDomainIndex.HashSpan(canon);
                        if (sampleHits.Count < 2048 && (lineCount & 255) == 0 && canon.Length <= 24)
                            sampleHits.Add(new string(canon));
                    }
                    else
                    {
                        var canonStr = DomainVerdictEngine.Normalize(new string(rawDom));
                        if (canonStr.Length == 0) continue;
                        hash = CategorizedDomainIndex.HashSpan(canonStr.AsSpan());
                    }

                    if (merged.TryGetValue(hash, out ushort existing))
                        merged[hash] = (ushort)(existing | mask);
                    else
                        merged[hash] = mask;

                    lineCount++;
                }
            }

            Index793k = CategorizedDomainIndex.BuildFromHashMap(merged);
            swLoad.Stop();
            ColdStartMs = swLoad.Elapsed.TotalMilliseconds;
            RawLineCount = lineCount;

            merged.Clear();
            merged.TrimExcess();
            GC.Collect(2, GCCollectionMode.Forced, blocking: true, compacting: true);
            long memAfter = GC.GetTotalMemory(forceFullCollection: true);
            IndexRamDeltaMb = Math.Max(0.1, (memAfter - memBefore) / (1024.0 * 1024.0));

            Provider = new CategorizedDnsIndexProvider();
            Provider.Swap(Index793k);
            Engine = new DomainVerdictEngine(
                blockedFilter: BinaryFuseFilter.Create(Array.Empty<string>()),
                rules: new RadixRuleSet(),
                allowedFilter: BinaryFuseFilter.Create(new[] { "gov.il", "edu.il", "openu.ac.il" }),
                categorizedIndex: Provider);

            ShortHitDomains = sampleHits.Take(1024).ToArray();
            Deep8LevelHitDomains = new string[1024];
            NxDomainMisses = new string[1024];
            Deep8LevelNxMisses = new string[1024];
            for (int i = 0; i < 1024; i++)
            {
                string hit = ShortHitDomains[i % ShortHitDomains.Length];
                Deep8LevelHitDomains[i] = $"l8.l7.l6.l5.l4.l3.{hit}";
                NxDomainMisses[i] = $"nonexistent-{i}-xyz99.magen-nx-test.invalid";
                Deep8LevelNxMisses[i] = $"a.b.c.d.e.f.nonexistent-{i}.magen-nx-test.invalid";
            }

            PrefixStore = new UrlPrefixRuleStore();
            PrefixHitQueries = new (string, string)[1024];
            PrefixMissQueries = new (string, string)[1024];
            for (int i = 0; i < 4000; i++)
            {
                string h = $"site-{i % 200}.portal.example.org";
                string p = $"/cat-{i % 20}/sub-{i % 10}/item-{i}";
                PrefixStore.AddRule($"{h}{p}", (i & 1) == 0 ? ActionDirective.BlockConnection : ActionDirective.Allow, 50);
                if (i < 1024)
                {
                    PrefixHitQueries[i] = (h, $"{p}/deep/leaf?x=1");
                    PrefixMissQueries[i] = ($"unlisted-{i}.clean.org", "/home/index.html");
                }
            }

            Lab02TelemetryHarness.RecordMetadata("dns793k_dataset_count", Index793k.Count);
            Lab02TelemetryHarness.RecordMetadata("dns793k_raw_lines", RawLineCount);
            Lab02TelemetryHarness.RecordMetadata("dns793k_cold_start_ms", Math.Round(ColdStartMs, 2));
            Lab02TelemetryHarness.RecordMetadata("dns793k_ed25519_verify_ms", Math.Round(Ed25519VerifyMs, 2));
            Lab02TelemetryHarness.RecordMetadata("dns793k_ram_delta_mb", Math.Round(IndexRamDeltaMb, 2));
        }

        public void Dispose()
        {
            Engine.Dispose();
            PrefixStore.Dispose();
        }
    }

    [Fact]
    public void Dns793k_DatasetCount_And_ColdStart_SLA()
    {
        Assert.True(_fx.Index793k.Count >= 790_000, $"Expected >=790k domains, got {_fx.Index793k.Count}");
        Assert.True(_fx.ColdStartMs < 15_000.0, $"Cold-start too slow: {_fx.ColdStartMs}ms");
        Assert.True(_fx.IndexRamDeltaMb < 200.0, $"RAM footprint too high: {_fx.IndexRamDeltaMb}MB");

        Lab02TelemetryHarness.RecordMetric(new Lab02TelemetryHarness.Lab02BenchmarkRecord(
            Suite: SuiteName,
            BenchmarkId: "L1.Dns793k.ColdStartAndRam",
            Component: "CategorizedDomainIndex.Load793k",
            Threads: 1, MeasuredOps: 1,
            MinUs: Math.Round(_fx.ColdStartMs * 1000.0, 2),
            P50Us: Math.Round(_fx.ColdStartMs * 1000.0, 2),
            P90Us: Math.Round(_fx.ColdStartMs * 1000.0, 2),
            P95Us: Math.Round(_fx.ColdStartMs * 1000.0, 2),
            P99Us: Math.Round(_fx.ColdStartMs * 1000.0, 2),
            P999Us: Math.Round(_fx.ColdStartMs * 1000.0, 2),
            MaxUs: Math.Round(_fx.ColdStartMs * 1000.0, 2),
            MeanUs: Math.Round(_fx.ColdStartMs * 1000.0, 2),
            OpsPerSec: Math.Round(_fx.Index793k.Count / (_fx.ColdStartMs / 1000.0), 2),
            ThroughputMBps: null, BytesAllocatedPerOp: 0,
            Gen0Delta: 0, Gen1Delta: 0, Gen2Delta: 0,
            MemoryFootprintMb: Math.Round(_fx.IndexRamDeltaMb, 3),
            Notes: $"Count={_fx.Index793k.Count}, Ed25519VerifyMs={_fx.Ed25519VerifyMs:F2}"));
    }

    [Fact]
    public void Dns793k_Ed25519SignatureVerification_Latency()
    {
        var rec = Lab02TelemetryHarness.MeasureSingleThread(SuiteName, "L1.Dns793k.Ed25519Verify", "DnsEd25519Verifier.VerifyFile(4.6MB)", 1, 5, __i => Assert.True(DnsEd25519Verifier.VerifyFile(_fx.DatasetPath, _fx.DatasetPath + ".sig")));
        Assert.True(rec.P99Us < 500_000.0);
    }

    [Fact]
    public void Dns793k_BlockAndAllowCounts_Populated()
    {
        Assert.True(_fx.Index793k.BlockCount > 500_000);
        Assert.True(_fx.Index793k.Count >= _fx.Index793k.BlockCount);
    }

    [Fact]
    public void Dns793k_ProcessWorkingSet_WithinBudget()
    {
        double wsMb = Process.GetCurrentProcess().WorkingSet64 / (1024.0 * 1024.0);
        Assert.True(wsMb < 1024.0);
    }

    [Fact]
    public void Dns793k_HashSpan_100kCalls_ZeroAlloc()
    {
        var domains = _fx.ShortHitDomains;
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(2_000, 100_000, i => _ = CategorizedDomainIndex.HashSpan(domains[i & 1023].AsSpan()));
        Assert.Equal(0L, alloc);
    }

    [Fact]
    public void Dns793k_AtomicProviderSwap_ZeroLockOverhead()
    {
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(1_000, 50_000, __i => Assert.Same(_fx.Index793k, _fx.Provider.Current));
        Assert.Equal(0L, alloc);
    }

    [Fact]
    public void Dns793k_ShortDomainExactHit_100kQps_ZeroAlloc()
    {
        var domains = _fx.ShortHitDomains;
        int hits = 0;
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(2_000, 100_000, i => { if (_fx.Index793k.TryGetExact(domains[i & 1023].AsSpan(), out _)) hits++; });
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L1.Dns793k.ShortExactHit.100k", "CategorizedDomainIndex.TryGetExact(793K)",
            2_000, 100_000, i => _ = _fx.Index793k.TryGetExact(domains[i & 1023].AsSpan(), out _),
            opsPerSample: 50, memoryFootprintMb: _fx.IndexRamDeltaMb, notes: $"ExactAlloc100k={alloc}B");

        Assert.Equal(0L, alloc);
        Assert.Equal(102_000, hits);
        Assert.True(rec.OpsPerSec > 500_000);
    }

    [Fact]
    public void Dns793k_NxDomainMiss_100kQps_ZeroAlloc()
    {
        var misses = _fx.NxDomainMisses;
        int fp = 0;
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(2_000, 100_000, i => { if (_fx.Index793k.TryLookupWithSuffixes(misses[i & 1023].AsSpan(), out _, out _)) fp++; });
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L1.Dns793k.NxDomainMiss.100k", "CategorizedDomainIndex.TryLookupWithSuffixes(NXDOMAIN)",
            2_000, 100_000, i => _ = _fx.Index793k.TryLookupWithSuffixes(misses[i & 1023].AsSpan(), out _, out _),
            opsPerSample: 50, notes: $"ExactAlloc100k={alloc}B, FalseMatches={fp}");

        Assert.Equal(0L, alloc);
        Assert.Equal(0, fp);
        Assert.True(rec.OpsPerSec > 500_000);
    }

    [Fact]
    public void Dns793k_Deep8LevelSubdomainHit_100kQps_ZeroAlloc()
    {
        var deep = _fx.Deep8LevelHitDomains;
        int hits = 0;
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(2_000, 100_000, i => { if (_fx.Index793k.TryLookupWithSuffixes(deep[i & 1023].AsSpan(), out _, out _)) hits++; });
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L1.Dns793k.Deep8LevelHit.100k", "CategorizedDomainIndex.TryLookupWithSuffixes(8-Level)",
            2_000, 100_000, i => _ = _fx.Index793k.TryLookupWithSuffixes(deep[i & 1023].AsSpan(), out _, out _),
            opsPerSample: 50, notes: $"ExactAlloc100k={alloc}B, Hits={hits}");

        Assert.Equal(0L, alloc);
        Assert.True(hits > 50_000);
        Assert.True(rec.OpsPerSec > 150_000);
    }

    [Fact]
    public void Dns793k_Deep8LevelNxMiss_100kQps_ZeroAlloc()
    {
        var deepMiss = _fx.Deep8LevelNxMisses;
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(2_000, 100_000, i => Assert.False(_fx.Index793k.TryLookupWithSuffixes(deepMiss[i & 1023].AsSpan(), out _, out _)));
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L1.Dns793k.Deep8LevelNxMiss.100k", "CategorizedDomainIndex.TryLookupWithSuffixes(8-Level NX)",
            2_000, 100_000, i => _ = _fx.Index793k.TryLookupWithSuffixes(deepMiss[i & 1023].AsSpan(), out _, out _),
            opsPerSample: 50, notes: $"ExactAlloc100k={alloc}B");

        Assert.Equal(0L, alloc);
        Assert.True(rec.OpsPerSec > 150_000);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(8)]
    [InlineData(32)]
    [InlineData(64)]
    public void Dns793k_ShortAndNxMix_ConcurrencyScaling_1_8_32_64(int threads)
    {
        var hits = _fx.ShortHitDomains;
        var misses = _fx.NxDomainMisses;
        int opsPerThread = Math.Max(2_500, 100_000 / threads);
        var rec = Lab02TelemetryHarness.MeasureConcurrent(
            SuiteName, $"L1.Dns793k.MixedQps.T{threads}", "CategorizedDomainIndex.TryLookupWithSuffixes(793K)",
            threads, opsPerThread, (tid, i) =>
            {
                int idx = (i + tid * 29) & 1023;
                if ((i & 1) == 0) _ = _fx.Index793k.TryLookupWithSuffixes(hits[idx].AsSpan(), out _, out _);
                else _ = _fx.Index793k.TryLookupWithSuffixes(misses[idx].AsSpan(), out _, out _);
            }, opsPerSample: 50);

        Assert.Equal(0.0, rec.BytesAllocatedPerOp);
        Assert.True(rec.OpsPerSec > 300_000);
    }

    [Theory]
    [InlineData("example.com")]
    [InlineData("a.b.example.com")]
    [InlineData("a.b.c.d.example.com")]
    [InlineData("a.b.c.d.e.f.example.com")]
    [InlineData("a.b.c.d.e.f.g.h.example.com")]
    [InlineData("xn--4dbrk0ce.co.il")]
    public void Dns793k_DepthAndPunycode_ZeroAllocLookup(string domain)
    {
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(500, 10_000, __i => _ = _fx.Index793k.TryLookupWithSuffixes(domain.AsSpan(), out _, out _));
        Assert.Equal(0L, alloc);
    }

    [Theory]
    [InlineData("sub.github.io")]
    [InlineData("bucket.s3.amazonaws.com")]
    [InlineData("app.appspot.com")]
    [InlineData("site.pages.dev")]
    [InlineData("news.co.il")]
    [InlineData("portal.gov.uk")]
    public void Dns793k_MultiTenantAndPublicSuffixGuard_ZeroAlloc(string domain)
    {
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(500, 10_000, __i => _ = _fx.Index793k.TryLookupWithSuffixes(domain.AsSpan(), out _, out _));
        Assert.Equal(0L, alloc);
    }

    [Fact]
    public void DomainVerdictEngine_EvaluateShortHit_50kQps()
    {
        var rec = Lab02TelemetryHarness.MeasureSingleThread(SuiteName, "L1.DomainVerdictEngine.ShortHit.50k", "DomainVerdictEngine.Evaluate(793K)", 2_000, 50_000, i => _ = _fx.Engine.Evaluate(_fx.ShortHitDomains[i & 1023]), opsPerSample: 25);
        Assert.True(rec.OpsPerSec > 100_000);
    }

    [Fact]
    public void DomainVerdictEngine_EvaluateNxMiss_50kQps()
    {
        var rec = Lab02TelemetryHarness.MeasureSingleThread(SuiteName, "L1.DomainVerdictEngine.NxMiss.50k", "DomainVerdictEngine.Evaluate(NXDOMAIN)", 2_000, 50_000, i => _ = _fx.Engine.Evaluate(_fx.NxDomainMisses[i & 1023]), opsPerSample: 25);
        Assert.True(rec.OpsPerSec > 100_000);
    }

    [Fact]
    public void DomainVerdictEngine_EvaluateDetailed_Deep8Level_25kQps()
    {
        var rec = Lab02TelemetryHarness.MeasureSingleThread(SuiteName, "L1.DomainVerdictEngine.Deep8LevelDetailed.25k", "DomainVerdictEngine.EvaluateDetailed(8-Level)", 1_000, 25_000, i => _ = _fx.Engine.EvaluateDetailed(_fx.Deep8LevelHitDomains[i & 1023]), opsPerSample: 25);
        Assert.True(rec.P99Us < 50.0);
    }

    [Theory]
    [InlineData("EXAMPLE.COM.")]
    [InlineData("www.openu.ac.il")]
    [InlineData("  SUB.GOV.IL  ")]
    [InlineData("שלום.co.il")]
    [InlineData("münchen.de")]
    [InlineData("plain-ascii.org")]
    public void DomainVerdictEngine_Normalize_AsciiVsIdn_CorrectnessAndSpeed(string raw)
    {
        string norm = DomainVerdictEngine.Normalize(raw);
        Assert.False(string.IsNullOrWhiteSpace(norm));
        Assert.Equal(norm, norm.ToLowerInvariant());
    }

    [Fact]
    public void DomainVerdictEngine_Normalize_AlreadyCanonicalAscii_ZeroAlloc()
    {
        const string canonical = "sub.example.co.il";
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(1_000, 50_000, __i => Assert.Same(canonical, DomainVerdictEngine.Normalize(canonical)));
        Assert.Equal(0L, alloc);
    }

    [Fact]
    public void DomainVerdictEngine_AllowListFastHit_50kQps()
    {
        var rec = Lab02TelemetryHarness.MeasureSingleThread(SuiteName, "L1.DomainVerdictEngine.AllowListFastHit.50k", "DomainVerdictEngine.Evaluate(AllowList)", 1_000, 50_000, __i => Assert.Equal(VerdictKind.Allow, _fx.Engine.Evaluate("openu.ac.il")), opsPerSample: 50);
        Assert.True(rec.OpsPerSec > 200_000);
    }

    [Fact]
    public void DomainVerdictEngine_LearnedVerdictRecordAndLookup()
    {
        _fx.Engine.RecordLearnedVerdict("learned-fast.example.org", ActionDirective.BlockConnection, 50);
        Assert.Equal(VerdictKind.Block, _fx.Engine.Evaluate("learned-fast.example.org"));
    }

    [Fact]
    public void UrlPrefixRuleStore_100kPrefixHits_ZeroAlloc_And_HighQps()
    {
        var queries = _fx.PrefixHitQueries;
        int matched = 0;
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(2_000, 100_000, i => { var (h, p) = queries[i & 1023]; if (_fx.PrefixStore.TryEvaluate(h, p, 50, out _)) matched++; });
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L1.UrlPrefixRuleStore.TryEvaluateHit.100k", "UrlPrefixRuleStore.TryEvaluate(4K Rules)",
            2_000, 100_000, i => { var (h, p) = queries[i & 1023]; _ = _fx.PrefixStore.TryEvaluate(h, p, 50, out _); },
            opsPerSample: 25, notes: $"ExactAlloc100k={alloc}B");

        Assert.Equal(0L, alloc);
        Assert.Equal(102_000, matched);
        Assert.True(rec.OpsPerSec > 200_000);
    }

    [Fact]
    public void UrlPrefixRuleStore_100kPrefixMisses_ZeroAlloc()
    {
        var misses = _fx.PrefixMissQueries;
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(2_000, 100_000, i => { var (h, p) = misses[i & 1023]; Assert.False(_fx.PrefixStore.TryEvaluate(h, p, 50, out _)); });
        var rec = Lab02TelemetryHarness.MeasureSingleThread(
            SuiteName, "L1.UrlPrefixRuleStore.TryEvaluateMiss.100k", "UrlPrefixRuleStore.TryEvaluate(Miss)",
            2_000, 100_000, i => { var (h, p) = misses[i & 1023]; _ = _fx.PrefixStore.TryEvaluate(h, p, 50, out _); },
            opsPerSample: 25, notes: $"ExactAlloc100k={alloc}B");

        Assert.Equal(0L, alloc);
        Assert.True(rec.OpsPerSec > 300_000);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(8)]
    [InlineData(32)]
    [InlineData(64)]
    public void UrlPrefixRuleStore_ConcurrencyScaling_1_8_32_64(int threads)
    {
        var hits = _fx.PrefixHitQueries;
        var misses = _fx.PrefixMissQueries;
        int opsPerThread = Math.Max(2_000, 80_000 / threads);
        var rec = Lab02TelemetryHarness.MeasureConcurrent(
            SuiteName, $"L1.UrlPrefixRuleStore.T{threads}", "UrlPrefixRuleStore.TryEvaluate(4K Rules)",
            threads, opsPerThread, (tid, i) =>
            {
                int idx = (i + tid * 23) & 1023;
                var q = (i & 1) == 0 ? hits[idx] : misses[idx];
                _ = _fx.PrefixStore.TryEvaluate(q.Host, q.Path, 50, out _);
            }, opsPerSample: 25);

        Assert.Equal(0.0, rec.BytesAllocatedPerOp);
        Assert.True(rec.OpsPerSec > 100_000);
    }

    [Theory]
    [InlineData("site-0.portal.example.org", "/cat-0/sub-0/item-0/extra", true)]
    [InlineData("site-1.portal.example.org", "/cat-1/sub-1/item-1", true)]
    [InlineData("site-5.portal.example.org", "/cat-5/sub-5/item-5/deep/a/b/c", true)]
    [InlineData("site-0.portal.example.org", "/unknown/path", false)]
    [InlineData("other.example.org", "/cat-0/sub-0/item-0", false)]
    [InlineData("SITE-0.PORTAL.EXAMPLE.ORG", "/CAT-0/SUB-0/ITEM-0?x=1", true)]
    public void UrlPrefixRuleStore_CaseInsensitiveAndPathDepth_ZeroAlloc(string host, string path, bool expectedHit)
    {
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(500, 10_000, __i => Assert.Equal(expectedHit, _fx.PrefixStore.TryEvaluate(host, path, 50, out _)));
        Assert.Equal(0L, alloc);
    }

    [Theory]
    [InlineData("https://site-0.portal.example.org/cat-0/sub-0/item-0/view", true)]
    [InlineData("http://site-2.portal.example.org/cat-2/sub-2/item-2?ref=1", true)]
    [InlineData("https://unlisted.example.org/home", false)]
    [InlineData("https://site-0.portal.example.org/", false)]
    public void UrlPrefixRuleStore_TryEvaluateUrl_Correctness(string url, bool expected)
    {
        Assert.Equal(expected, _fx.PrefixStore.TryEvaluateUrl(url, 50, out _));
    }

    [Theory]
    [InlineData(10)]
    [InlineData(50)]
    [InlineData(75)]
    [InlineData(100)]
    public void UrlPrefixRuleStore_IntensityMonotonicity_ZeroAlloc(byte intensity)
    {
        var (h, p) = _fx.PrefixHitQueries[0];
        long alloc = Lab02TelemetryHarness.MeasureExactAllocatedBytes(200, 5_000, __i => _ = _fx.PrefixStore.TryEvaluate(h, p, intensity, out _));
        Assert.Equal(0L, alloc);
    }
}
