namespace Magen.Tests.OptRounds.Round1.Suite_R1_01_L0L05AllocLatencyAndConcurrency;

using System.Diagnostics;
using System.Globalization;
using System.Text;
using Magen.FastPath;
using Magen.Shared;
using Xunit;

/// <summary>
/// Round 1 Measurable Optimization QA — Suite R1_01 (Maker 1 of 5).
/// Covers L0/L0.5/L1 fast-path allocation, latency, accuracy, hysteresis, and concurrency across:
///   1. DomainVerdictEngine (Normalize &amp; EvaluateDomain / EvaluateDetailed)
///   2. VerdictCache (hit/miss/eviction/TTL/epoch-invalidation &amp; concurrency)
///   3. SiteReputationStore (multi-path, 0..100 tiers, multi-tenant CDN guards, decay, promotion, 8-thread stress)
///   4. RadixRuleSet (wildcard/exact/subdomain precedence, zero-alloc lookup, atomic Publish, 8-thread stress)
/// </summary>
public sealed class Suite_R1_01_L0L05AllocLatencyAndConcurrencyTests
{
    private static readonly string TelemetryPath = Path.Combine(Path.GetTempPath(), "magen_r1_telemetry.jsonl");
    private static readonly object TelemetryLock = new();
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    private static void RecordTelemetry(string testId, string metric, double value, string unit, string notes)
    {
        string safeNotes = notes.Replace("\\", "\\\\").Replace("\"", "\\\"");
        string safeId = testId.Replace("\\", "\\\\").Replace("\"", "\\\"");
        string safeMetric = metric.Replace("\\", "\\\\").Replace("\"", "\\\"");
        string safeUnit = unit.Replace("\\", "\\\\").Replace("\"", "\\\"");
        double cleanVal = double.IsFinite(value) ? value : 0.0;
        string json = string.Create(
            CultureInfo.InvariantCulture,
            $"{{\"round\":1,\"suite\":\"R1_01\",\"testId\":\"{safeId}\",\"metric\":\"{safeMetric}\",\"value\":{cleanVal:F4},\"unit\":\"{safeUnit}\",\"notes\":\"{safeNotes}\"}}\n");

        try
        {
            lock (TelemetryLock)
            {
                File.AppendAllText(TelemetryPath, json, Utf8NoBom);
            }
        }
        catch (IOException)
        {
            // Non-fatal parallel telemetry contention across test collections.
        }
    }

    private static DomainVerdictEngine CreateBaselineEngine(
        out RadixRuleSet rules,
        out VerdictCache cache,
        out BloomFilter blocked,
        out BloomFilter allowed)
    {
        blocked = new BloomFilter(expectedItems: 512, falsePositiveRate: 0.001);
        blocked.Add("blocked-bloom.example");
        blocked.Add("parent-evil.example");
        blocked.Add("collision.example");
        blocked.Add("xn--bcher-kva.example");

        allowed = new BloomFilter(expectedItems: 512, falsePositiveRate: 0.001);
        allowed.Add("allowed-bloom.example");
        allowed.Add("collision.example");

        rules = new RadixRuleSet();
        rules.Allow("radix-allow.example");
        rules.Block("bad.radix-allow.example");
        rules.Block("radix-block.example");
        rules.Allow("safe.radix-block.example");

        cache = new VerdictCache(capacity: 4096);
        return new DomainVerdictEngine(
            blockedFilter: blocked,
            rules: rules,
            cache: cache,
            allowedFilter: allowed,
            enableHeuristics: false);
    }

    // =========================================================================
    // SECTION 1: DomainVerdictEngine.Normalize & EvaluateDomain (71 test cases)
    // =========================================================================

    [Theory]
    // 10 lowercase ASCII fast-path domains (expectSameReference = true)
    [InlineData("example.com", "example.com", true)]
    [InlineData("news.ycombinator.com", "news.ycombinator.com", true)]
    [InlineData("a.b.c.d.e.example.org", "a.b.c.d.e.example.org", true)]
    [InlineData("sub-1.sub-2.domain99.net", "sub-1.sub-2.domain99.net", true)]
    [InlineData("localhost", "localhost", true)]
    [InlineData("xn--bcher-kva.example", "xn--bcher-kva.example", true)]
    [InlineData("www2.example.com", "www2.example.com", true)]
    [InlineData("mywww.example.com", "mywww.example.com", true)]
    [InlineData("123.456.example.io", "123.456.example.io", true)]
    [InlineData("w.w.w.example.co.il", "w.w.w.example.co.il", true)]
    // 8 uppercase & mixed-case domains
    [InlineData("EXAMPLE.COM", "example.com", false)]
    [InlineData("Example.Com", "example.com", false)]
    [InlineData("Sub.Domain.ORG", "sub.domain.org", false)]
    [InlineData("A.B.C.D.Example.NET", "a.b.c.d.example.net", false)]
    [InlineData("API-V2.Service.IO", "api-v2.service.io", false)]
    [InlineData("Docs.Microsoft.COM", "docs.microsoft.com", false)]
    [InlineData("XN--BCHER-KVA.EXAMPLE", "xn--bcher-kva.example", false)]
    [InlineData("Mixed-Case-99.Co.UK", "mixed-case-99.co.uk", false)]
    // 6 trailing dots & whitespace variations
    [InlineData("example.com.", "example.com", false)]
    [InlineData("example.com...", "example.com", false)]
    [InlineData("  example.com  ", "example.com", false)]
    [InlineData("\texample.com.\r\n", "example.com", false)]
    [InlineData("   SUB.EXAMPLE.ORG..   ", "sub.example.org", false)]
    [InlineData("deep.a.b.c.example.net.", "deep.a.b.c.example.net", false)]
    // 6 www. prefix variations
    [InlineData("www.example.com", "example.com", false)]
    [InlineData("WWW.EXAMPLE.COM", "example.com", false)]
    [InlineData("  www.Example.COM.  ", "example.com", false)]
    [InlineData("www.sub.domain.org", "sub.domain.org", false)]
    [InlineData("www.www.example.com", "www.example.com", false)]
    [InlineData("www.", "www", false)]
    // 6 IDN/punycode & invalid/empty variations
    [InlineData("bücher.example", "xn--bcher-kva.example", false)]
    [InlineData("WWW.BÜCHER.EXAMPLE.", "xn--bcher-kva.example", false)]
    [InlineData("café.example.fr", "xn--caf-dma.example.fr", false)]
    [InlineData("", "", false)]
    [InlineData("     ", "", false)]
    [InlineData("...", "", false)]
    public void Normalize_DomainVariations_ProducesCanonicalAndFastPathSemantics(
        string input,
        string expected,
        bool expectSameReference)
    {
        string actual = DomainVerdictEngine.Normalize(input);
        Assert.Equal(expected, actual);

        if (expectSameReference)
        {
            Assert.True(ReferenceEquals(input, actual), $"Expected zero-alloc fast-path reference reuse for '{input}'.");
            // Verify zero heap allocation on repeated call after JIT warmup (best-of-3 guards one-time Tier-1 JIT/TLAB burst).
            _ = DomainVerdictEngine.Normalize(input);
            long bestAlloc = long.MaxValue;
            string second = string.Empty;
            for (int trial = 0; trial < 3; trial++)
            {
                long before = GC.GetAllocatedBytesForCurrentThread();
                second = DomainVerdictEngine.Normalize(input);
                long d = Math.Max(0L, GC.GetAllocatedBytesForCurrentThread() - before);
                if (d < bestAlloc) bestAlloc = d;
                if (bestAlloc == 0L) break;
            }
            Assert.Equal(expected, second);
            Assert.Equal(0L, bestAlloc);
        }
    }

    [Theory]
    // Radix allow / block & subdomain overrides
    [InlineData("radix-allow.example", 50, VerdictKind.Allow)]
    [InlineData("RADIX-ALLOW.EXAMPLE.", 50, VerdictKind.Allow)]
    [InlineData("www.radix-allow.example", 50, VerdictKind.Allow)]
    [InlineData("sub.radix-allow.example", 50, VerdictKind.Allow)]
    [InlineData("a.b.c.radix-allow.example", 50, VerdictKind.Allow)]
    [InlineData("bad.radix-allow.example", 50, VerdictKind.Block)]
    [InlineData("deep.bad.radix-allow.example", 50, VerdictKind.Block)]
    [InlineData("  WWW.BAD.RADIX-ALLOW.EXAMPLE. ", 50, VerdictKind.Block)]
    [InlineData("radix-block.example", 50, VerdictKind.Block)]
    [InlineData("sub.radix-block.example", 50, VerdictKind.Block)]
    [InlineData("safe.radix-block.example", 50, VerdictKind.Allow)]
    [InlineData("deep.safe.radix-block.example", 50, VerdictKind.Allow)]
    // Legacy bloom blacklist & DNS-04 parent suffix walk
    [InlineData("blocked-bloom.example", 50, VerdictKind.Block)]
    [InlineData("WWW.BLOCKED-BLOOM.EXAMPLE.", 50, VerdictKind.Block)]
    [InlineData("parent-evil.example", 50, VerdictKind.Block)]
    [InlineData("sub.parent-evil.example", 50, VerdictKind.Block)]
    [InlineData("l1.l2.l3.parent-evil.example", 50, VerdictKind.Block)]
    // Collision: blacklist MUST beat whitelist
    [InlineData("collision.example", 50, VerdictKind.Block)]
    [InlineData("sub.collision.example", 50, VerdictKind.Block)]
    // Whitelist bloom
    [InlineData("allowed-bloom.example", 50, VerdictKind.Allow)]
    [InlineData("  allowed-bloom.example. ", 50, VerdictKind.Allow)]
    // IDN / punycode match against blocked bloom
    [InlineData("bücher.example", 50, VerdictKind.Block)]
    [InlineData("sub.bücher.example", 50, VerdictKind.Block)]
    [InlineData("xn--bcher-kva.example", 50, VerdictKind.Block)]
    // Unknown / intensity / invalid inputs
    [InlineData("unknown-clean-site.example.org", 0, VerdictKind.Unclear)]
    [InlineData("unknown-clean-site.example.org", 50, VerdictKind.Unclear)]
    [InlineData("unknown-clean-site.example.org", 100, VerdictKind.Block)] // Wave 08 HIGH-49: intensity 100 enforces WhitelistOnlyMode
    [InlineData("", 50, VerdictKind.Unclear)]
    [InlineData("   ...   ", 50, VerdictKind.Unclear)]
    public void EvaluateDomain_VariationsAndIntensity_ReturnsExpectedVerdict(
        string domain,
        byte intensity,
        VerdictKind expected)
    {
        using var engine = CreateBaselineEngine(out var rules, out var cache, out _, out _);
        using (rules)
        using (cache)
        {
            VerdictKind actual = engine.EvaluateDomain(domain, intensity);
            Assert.Equal(expected, actual);

            // Second evaluation should be idempotent (served from VerdictCache for resolved verdicts).
            VerdictKind second = engine.EvaluateDomain(domain, intensity);
            Assert.Equal(expected, second);
        }
    }

    [Fact]
    public void EvaluateDomain_BlacklistAlwaysOverridesWhitelist_OnCollision()
    {
        using var engine = CreateBaselineEngine(out var rules, out var cache, out _, out _);
        using (rules)
        using (cache)
        {
            DnsDecision decision = engine.EvaluateDetailed("collision.example");
            Assert.Equal(VerdictKind.Block, decision.Verdict);
            Assert.Equal(DnsDecisionSource.LegacyBlacklist, decision.Source);
        }
    }

    [Fact]
    public void EvaluateDomain_ParentSuffixBlocklist_BlocksDeepSubdomains()
    {
        using var engine = CreateBaselineEngine(out var rules, out var cache, out _, out _);
        using (rules)
        using (cache)
        {
            VerdictKind v = engine.EvaluateDomain("a.b.c.d.e.parent-evil.example");
            Assert.Equal(VerdictKind.Block, v);
        }
    }

    [Fact]
    public void EvaluateDomain_AdvancePolicyEpoch_InvalidatesCachedVerdicts()
    {
        using var rules = new RadixRuleSet();
        using var cache = new VerdictCache(1024);
        var blocked = new BloomFilter(64);
        using var engine = new DomainVerdictEngine(blocked, rules, cache, enableHeuristics: false);

        rules.Allow("flip.example.org");
        Assert.Equal(VerdictKind.Allow, engine.EvaluateDomain("flip.example.org"));
        Assert.Equal(DnsDecisionSource.VerdictCache, engine.EvaluateDetailed("flip.example.org").Source);

        // Replace rule set with Block via atomic Publish and advance policy epoch.
        using var nextRules = new RadixRuleSet();
        nextRules.Block("flip.example.org");
        rules.Publish(nextRules);
        engine.AdvancePolicyEpoch();

        DnsDecision afterEpoch = engine.EvaluateDetailed("flip.example.org");
        Assert.Equal(VerdictKind.Block, afterEpoch.Verdict);
        Assert.Equal(DnsDecisionSource.RadixRule, afterEpoch.Source);
    }

    [Fact]
    public void EvaluateDetailed_ReturnsExpectedSourceLayers_AcrossPipeline()
    {
        using var engine = CreateBaselineEngine(out var rules, out var cache, out _, out _);
        using (rules)
        using (cache)
        {
            DnsDecision dRadix = engine.EvaluateDetailed("radix-allow.example");
            Assert.Equal(DnsDecisionSource.RadixRule, dRadix.Source);

            DnsDecision dCache = engine.EvaluateDetailed("radix-allow.example");
            Assert.Equal(DnsDecisionSource.VerdictCache, dCache.Source);

            DnsDecision dBlack = engine.EvaluateDetailed("blocked-bloom.example");
            Assert.Equal(DnsDecisionSource.LegacyBlacklist, dBlack.Source);

            DnsDecision dWhite = engine.EvaluateDetailed("allowed-bloom.example");
            Assert.Equal(DnsDecisionSource.LegacyWhitelist, dWhite.Source);

            DnsDecision dUnclear = engine.EvaluateDetailed("never-seen-domain.example.net");
            Assert.Equal(VerdictKind.Unclear, dUnclear.Verdict);
            Assert.Equal(DnsDecisionSource.None, dUnclear.Source);
        }
    }

    [Fact]
    public void Benchmark_DomainVerdictEngine_Normalize_ZeroAllocFastPath_Telemetry()
    {
        string[] fastDomains =
        [
            "example.com",
            "news.ycombinator.com",
            "docs.microsoft.com",
            "a.b.c.d.service-01.example.org",
            "xn--bcher-kva.example"
        ];

        for (int w = 0; w < 500; w++)
            _ = DomainVerdictEngine.Normalize(fastDomains[w % fastDomains.Length]);

        const int iters = 50_000;
        var sw = Stopwatch.StartNew();
        long allocBefore = GC.GetAllocatedBytesForCurrentThread();
        int lenSum = 0;
        for (int i = 0; i < iters; i++)
            lenSum += DomainVerdictEngine.Normalize(fastDomains[i % fastDomains.Length]).Length;
        sw.Stop();
        long allocAfter = GC.GetAllocatedBytesForCurrentThread();

        double usPerOp = sw.Elapsed.TotalMicroseconds / iters;
        double bytesPerOp = (double)(allocAfter - allocBefore) / iters;
        Assert.True(lenSum > 0);
        Assert.True(bytesPerOp < 1.0, $"Expected < 1.0 B/op (zero per-op managed alloc; tolerates CI GC flush noise), got {bytesPerOp:F3} B/op");

        RecordTelemetry("R1_01_Normalize_FastPath_Latency", "latency_us_per_op", usPerOp, "us/op", $"iters={iters}");
        RecordTelemetry("R1_01_Normalize_FastPath_Alloc", "alloc_bytes_per_op", bytesPerOp, "B/op", $"iters={iters}");
    }

    [Fact]
    public void Benchmark_DomainVerdictEngine_Normalize_SlowPathTransforms_Telemetry()
    {
        string[] slowDomains =
        [
            "WWW.EXAMPLE.COM.",
            "  Sub.Domain.Example.ORG..  ",
            "bücher.example",
            "\tWWW.Mixed-Case.Service.NET.\r\n",
            "café.example.fr."
        ];

        for (int w = 0; w < 200; w++)
            _ = DomainVerdictEngine.Normalize(slowDomains[w % slowDomains.Length]);

        const int iters = 10_000;
        var sw = Stopwatch.StartNew();
        long allocBefore = GC.GetAllocatedBytesForCurrentThread();
        int lenSum = 0;
        for (int i = 0; i < iters; i++)
            lenSum += DomainVerdictEngine.Normalize(slowDomains[i % slowDomains.Length]).Length;
        sw.Stop();
        long allocAfter = GC.GetAllocatedBytesForCurrentThread();

        double usPerOp = sw.Elapsed.TotalMicroseconds / iters;
        double bytesPerOp = (double)(allocAfter - allocBefore) / iters;
        Assert.True(lenSum > 0);
        Assert.True(usPerOp >= 0.0);

        RecordTelemetry("R1_01_Normalize_SlowPath_Latency", "latency_us_per_op", usPerOp, "us/op", $"iters={iters}");
        RecordTelemetry("R1_01_Normalize_SlowPath_Alloc", "alloc_bytes_per_op", bytesPerOp, "B/op", $"iters={iters}");
    }

    [Fact]
    public void Benchmark_DomainVerdictEngine_EvaluateDomain_CacheHitVsMiss_Telemetry()
    {
        using var engine = CreateBaselineEngine(out var rules, out var cache, out _, out _);
        using (rules)
        using (cache)
        {
            // Prime warm cache hit
            Assert.Equal(VerdictKind.Allow, engine.EvaluateDomain("radix-allow.example", 50));

            for (int w = 0; w < 500; w++)
                _ = engine.EvaluateDomain("radix-allow.example", 50);

            const int hitIters = 20_000;
            long hitAllocBefore = GC.GetAllocatedBytesForCurrentThread();
            var swHit = Stopwatch.StartNew();
            int allowCount = 0;
            for (int i = 0; i < hitIters; i++)
            {
                if (engine.EvaluateDomain("radix-allow.example", 50) == VerdictKind.Allow)
                    allowCount++;
            }
            swHit.Stop();
            long hitAllocAfter = GC.GetAllocatedBytesForCurrentThread();

            double hitUs = swHit.Elapsed.TotalMicroseconds / hitIters;
            double hitBytes = (double)(hitAllocAfter - hitAllocBefore) / hitIters;
            Assert.Equal(hitIters, allowCount);

            // Cold miss path (unknown domains not cached)
            string[] misses = new string[64];
            for (int i = 0; i < misses.Length; i++)
                misses[i] = $"cold-miss-{i:D3}.unknown-domain.example.net";

            const int missIters = 5_000;
            long missAllocBefore = GC.GetAllocatedBytesForCurrentThread();
            var swMiss = Stopwatch.StartNew();
            int unclearCount = 0;
            for (int i = 0; i < missIters; i++)
            {
                if (engine.EvaluateDomain(misses[i & 63], 50) == VerdictKind.Unclear)
                    unclearCount++;
            }
            swMiss.Stop();
            long missAllocAfter = GC.GetAllocatedBytesForCurrentThread();

            double missUs = swMiss.Elapsed.TotalMicroseconds / missIters;
            double missBytes = (double)(missAllocAfter - missAllocBefore) / missIters;
            Assert.Equal(missIters, unclearCount);

            RecordTelemetry("R1_01_EvalDomain_CacheHit_Latency", "latency_us_per_op", hitUs, "us/op", $"iters={hitIters}");
            RecordTelemetry("R1_01_EvalDomain_CacheHit_Alloc", "alloc_bytes_per_op", hitBytes, "B/op", $"iters={hitIters}");
            RecordTelemetry("R1_01_EvalDomain_ColdMiss_Latency", "latency_us_per_op", missUs, "us/op", $"iters={missIters}");
            RecordTelemetry("R1_01_EvalDomain_ColdMiss_Alloc", "alloc_bytes_per_op", missBytes, "B/op", $"iters={missIters}");
        }
    }

    // =========================================================================
    // SECTION 2: VerdictCache Hit/Miss/Eviction/Epoch-Invalidation (46 test cases)
    // =========================================================================

    [Theory]
    [InlineData(false, "example.com", "h1", 1u, false, "example.com", "h1", 1u, true, true)]
    [InlineData(false, "example.com", "h1", 1u, false, "EXAMPLE.COM.", "h1", 1u, true, true)]
    [InlineData(false, "  Example.Com. ", "h1", 1u, false, "example.com", "h1", 1u, true, true)]
    [InlineData(true, "headless.example.org", "h2", 2u, true, "headless.example.org", "h2", 2u, true, true)]
    [InlineData(false, "example.com", "h1", 1u, true, "example.com", "h1", 1u, true, false)]
    [InlineData(true, "example.com", "h1", 1u, false, "example.com", "h1", 1u, true, false)]
    [InlineData(false, "example.com", "h1", 1u, false, "example.com", "h2", 1u, true, false)]
    [InlineData(false, "example.com", "h1", 1u, false, "example.com", "h1", 2u, true, false)]
    [InlineData(false, "example.com", "h1", 1u, false, "other.com", "h1", 1u, true, false)]
    [InlineData(false, "block.example.com", "b1", 3u, false, "block.example.com", "b1", 3u, false, true)]
    [InlineData(false, "block.example.com", "b1", 3u, false, "BLOCK.EXAMPLE.COM.", "b1", 3u, false, true)]
    [InlineData(true, "block.example.com", "b1", 3u, true, "block.example.com", "b1", 3u, false, true)]
    [InlineData(false, "block.example.com", "b1", 3u, false, "block.example.com", "b1", 4u, false, false)]
    [InlineData(false, "block.example.com", "b1", 3u, false, "block.example.com", "b2", 3u, false, false)]
    [InlineData(false, "sub.domain.net", "", 0u, false, "sub.domain.net", "", 0u, true, true)]
    [InlineData(false, "sub.domain.net", "dns:i50", 10u, false, "sub.domain.net", "dns:i50", 10u, true, true)]
    [InlineData(false, "sub.domain.net", "dns:i50", 10u, false, "sub.domain.net", "dns:i75", 10u, true, false)]
    [InlineData(false, "a.b.c.example.io", "sha256:abc", 99u, false, "A.B.C.EXAMPLE.IO...", "sha256:abc", 99u, false, true)]
    [InlineData(true, "api.service.dev", "v1", 7u, true, "api.service.dev.", "v1", 7u, false, true)]
    [InlineData(true, "api.service.dev", "v1", 7u, true, "api.service.dev", "v1", 8u, false, false)]
    [InlineData(false, "empty-host", "k", 1u, false, "", "k", 1u, true, false)]
    [InlineData(false, "", "k", 1u, false, "   ", "k", 1u, true, true)]
    [InlineData(false, "case.hash.org", "HashA", 5u, false, "case.hash.org", "hasha", 5u, true, false)]
    [InlineData(false, "max-epoch.org", "m", uint.MaxValue, false, "max-epoch.org", "m", uint.MaxValue, false, true)]
    public void VerdictCache_StoreAndTryGet_MatrixScenarios(
        bool storeHeadless,
        string storeHost,
        string storeHash,
        uint storeEpoch,
        bool queryHeadless,
        string queryHost,
        string queryHash,
        uint queryEpoch,
        bool isAllow,
        bool expectHit)
    {
        var now = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);
        using var cache = new VerdictCache(capacity: 256, utcNow: () => now);

        Guid originalId = Guid.NewGuid();
        Guid queryId = Guid.NewGuid();
        UnifiedVerdict stored = isAllow
            ? UnifiedVerdict.CreateAllow(originalId, SourceLayer.StaticRules, 0.02)
            : UnifiedVerdict.CreateBlock(originalId, SourceLayer.DnsReputation, 0.99, 8, ReasonCode.DomainBlocked);

        cache.Store(storeHeadless, storeHost, storeHash, storeEpoch, stored);

        UnifiedVerdict? result = cache.TryGet(queryHeadless, queryHost, queryHash, queryEpoch, queryId);
        if (expectHit)
        {
            Assert.NotNull(result);
            Assert.Equal(queryId, result.RequestId);
            Assert.Equal(SourceLayer.CacheHit, result.Source);
            Assert.Equal(stored.Directive, result.Directive);
        }
        else
        {
            Assert.Null(result);
        }
    }

    [Theory]
    // Allow TTL = 60 minutes
    [InlineData(true, 0, true)]
    [InlineData(true, 1800, true)]
    [InlineData(true, 3599, true)]
    [InlineData(true, 3600, false)]
    [InlineData(true, 3601, false)]
    [InlineData(true, 7200, false)]
    // Block TTL = 24 hours (86400 seconds)
    [InlineData(false, 0, true)]
    [InlineData(false, 3600, true)]
    [InlineData(false, 43200, true)]
    [InlineData(false, 86399, true)]
    [InlineData(false, 86400, false)]
    [InlineData(false, 86401, false)]
    public void VerdictCache_AsymmetricTtlExpiry_RespectsAllow60mAndBlock24h(
        bool isAllow,
        int advanceSeconds,
        bool expectHit)
    {
        var clock = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);
        using var cache = new VerdictCache(capacity: 64, utcNow: () => clock);

        UnifiedVerdict v = isAllow
            ? UnifiedVerdict.CreateAllow(Guid.NewGuid(), SourceLayer.StaticRules, 0.01)
            : UnifiedVerdict.CreateBlock(Guid.NewGuid(), SourceLayer.DnsReputation, 0.99, 7, ReasonCode.DomainBlocked);

        cache.Store(false, "ttl-test.example.org", "hash", 1u, v);
        clock = clock.AddSeconds(advanceSeconds);

        UnifiedVerdict? hit = cache.TryGet(false, "ttl-test.example.org", "hash", 1u, Guid.NewGuid());
        if (expectHit)
            Assert.NotNull(hit);
        else
            Assert.Null(hit);
    }

    [Fact]
    public void VerdictCache_CapacityEviction_EvictsOldestExpiryFirst()
    {
        var clock = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);
        using var cache = new VerdictCache(capacity: 3, utcNow: () => clock);

        var allow = UnifiedVerdict.CreateAllow(Guid.NewGuid(), SourceLayer.StaticRules, 0.0);
        var block = UnifiedVerdict.CreateBlock(Guid.NewGuid(), SourceLayer.DnsReputation, 1.0, 8, ReasonCode.DomainBlocked);

        // Insert block (24h TTL), allow1 (60m TTL), allow2 (60m + 10s TTL)
        cache.Store(false, "block-long.example", "h", 1u, block);
        cache.Store(false, "allow-oldest.example", "h", 1u, allow);
        clock = clock.AddSeconds(10);
        cache.Store(false, "allow-newer.example", "h", 1u, allow);

        Assert.Equal(3, cache.Count);

        // 4th insert must evict allow-oldest.example (earliest expiry)
        clock = clock.AddSeconds(10);
        cache.Store(false, "fourth.example", "h", 1u, allow);

        Assert.Equal(3, cache.Count);
        Assert.Null(cache.TryGet(false, "allow-oldest.example", "h", 1u, Guid.NewGuid()));
        Assert.NotNull(cache.TryGet(false, "block-long.example", "h", 1u, Guid.NewGuid()));
        Assert.NotNull(cache.TryGet(false, "allow-newer.example", "h", 1u, Guid.NewGuid()));
        Assert.NotNull(cache.TryGet(false, "fourth.example", "h", 1u, Guid.NewGuid()));
    }

    [Fact]
    public void VerdictCache_EvictExpired_RemovesOnlyExpiredEntries()
    {
        var clock = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);
        using var cache = new VerdictCache(capacity: 100, utcNow: () => clock);

        var allow = UnifiedVerdict.CreateAllow(Guid.NewGuid(), SourceLayer.StaticRules, 0.0);
        var block = UnifiedVerdict.CreateBlock(Guid.NewGuid(), SourceLayer.DnsReputation, 1.0, 8, ReasonCode.DomainBlocked);

        for (int i = 0; i < 10; i++)
            cache.Store(false, $"allow-{i}.example", "h", 1u, allow);
        for (int i = 0; i < 5; i++)
            cache.Store(false, $"block-{i}.example", "h", 1u, block);

        // Advance 61 minutes: all 10 allows expire, all 5 blocks survive.
        clock = clock.AddMinutes(61);
        int evicted = cache.EvictExpired();
        Assert.Equal(10, evicted);
        Assert.Equal(5, cache.Count);
    }

    [Fact]
    public void VerdictCache_InvalidateHost_RemovesAllEpochsHashesAndHeadlessVariants()
    {
        using var cache = new VerdictCache(capacity: 128);
        var allow = UnifiedVerdict.CreateAllow(Guid.NewGuid(), SourceLayer.StaticRules, 0.0);

        cache.Store(false, "target.example.org", "h1", 1u, allow);
        cache.Store(true, "TARGET.EXAMPLE.ORG.", "h2", 2u, allow);
        cache.Store(false, "target.example.org", "h3", 3u, allow);
        cache.Store(false, "survivor.example.org", "h1", 1u, allow);

        int removed = cache.InvalidateHost("  Target.Example.Org. ");
        Assert.Equal(3, removed);
        Assert.Equal(1, cache.Count);
        Assert.NotNull(cache.TryGet(false, "survivor.example.org", "h1", 1u, Guid.NewGuid()));
    }

    [Fact]
    public void VerdictCache_Clear_DropsAllEntriesAndResetsCount()
    {
        using var cache = new VerdictCache(capacity: 64);
        var allow = UnifiedVerdict.CreateAllow(Guid.NewGuid(), SourceLayer.StaticRules, 0.0);
        for (int i = 0; i < 20; i++)
            cache.Store(false, $"h{i}.example.org", "c", 1u, allow);

        Assert.Equal(20, cache.Count);
        cache.Clear();
        Assert.Equal(0, cache.Count);
        Assert.Null(cache.TryGet(false, "h0.example.org", "c", 1u, Guid.NewGuid()));
    }

    [Fact]
    public void VerdictCache_OverwriteExistingKey_UpdatesVerdictAndExtendsTtl()
    {
        var clock = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);
        using var cache = new VerdictCache(capacity: 16, utcNow: () => clock);

        var allow = UnifiedVerdict.CreateAllow(Guid.NewGuid(), SourceLayer.StaticRules, 0.0);
        var block = UnifiedVerdict.CreateBlock(Guid.NewGuid(), SourceLayer.DnsReputation, 1.0, 9, ReasonCode.DomainBlocked);

        cache.Store(false, "update.example.org", "k", 1u, allow);
        clock = clock.AddMinutes(50);
        cache.Store(false, "update.example.org", "k", 1u, block);

        // Advance 20 more minutes (70 min total — past original Allow TTL, well within Block TTL).
        clock = clock.AddMinutes(20);
        UnifiedVerdict? hit = cache.TryGet(false, "update.example.org", "k", 1u, Guid.NewGuid());
        Assert.NotNull(hit);
        Assert.Equal(ActionDirective.BlockConnection, hit.Directive);
        Assert.Equal(1, cache.Count);
    }

    [Fact]
    public void VerdictCache_BuildKey_ProducesDeterministicNormalizedKey()
    {
        // SCR-20261226-17 (MED-79): Canonical DomainVerdictEngine.Normalize strips leading 'www.'
        // so 'www.example.com' and 'example.com' share a single cache entry (no bypass/fragmentation).
        string k1 = VerdictCache.BuildKey(false, "WWW.Example.COM.", "abc", 42u);
        string k2 = VerdictCache.BuildKey(false, "  www.example.com  ", "abc", 42u);
        Assert.Equal("42|False|example.com|abc", k1);
        Assert.Equal(k1, k2);
    }

    [Fact]
    public void VerdictCache_EpochInvalidation_IsolatesStaleEntriesUnderChurn()
    {
        using var cache = new VerdictCache(capacity: 200);
        var allow = UnifiedVerdict.CreateAllow(Guid.NewGuid(), SourceLayer.StaticRules, 0.0);
        var block = UnifiedVerdict.CreateBlock(Guid.NewGuid(), SourceLayer.DnsReputation, 1.0, 8, ReasonCode.DomainBlocked);

        for (int i = 0; i < 50; i++)
            cache.Store(false, $"site{i}.example.org", "dns:i50", epoch: 1u, allow);

        for (int i = 0; i < 50; i++)
        {
            Assert.Null(cache.TryGet(false, $"site{i}.example.org", "dns:i50", epoch: 2u, Guid.NewGuid()));
            cache.Store(false, $"site{i}.example.org", "dns:i50", epoch: 2u, block);
        }

        for (int i = 0; i < 50; i++)
        {
            UnifiedVerdict? v2 = cache.TryGet(false, $"site{i}.example.org", "dns:i50", epoch: 2u, Guid.NewGuid());
            Assert.NotNull(v2);
            Assert.Equal(ActionDirective.BlockConnection, v2.Directive);
        }
    }

    [Fact]
    public void VerdictCache_Concurrent8ThreadReadWriteAndInvalidate_ThreadSafe()
    {
        using var cache = new VerdictCache(capacity: 512);
        var allow = UnifiedVerdict.CreateAllow(Guid.NewGuid(), SourceLayer.StaticRules, 0.0);
        var block = UnifiedVerdict.CreateBlock(Guid.NewGuid(), SourceLayer.DnsReputation, 1.0, 8, ReasonCode.DomainBlocked);

        using var startGate = new ManualResetEventSlim(false);
        var exceptions = new List<Exception>();
        object exLock = new();
        var threads = new Thread[8];

        for (int t = 0; t < threads.Length; t++)
        {
            int tid = t;
            threads[t] = new Thread(() =>
            {
                try
                {
                    startGate.Wait();
                    for (int i = 0; i < 1500; i++)
                    {
                        string host = $"t{(i + tid) % 64}.concurrent.example.org";
                        uint epoch = (uint)(i % 3);
                        if (tid % 2 == 0)
                        {
                            cache.Store(false, host, "h", epoch, (i & 1) == 0 ? allow : block);
                            if (i % 100 == 0)
                                _ = cache.InvalidateHost(host);
                        }
                        else
                        {
                            _ = cache.TryGet(false, host, "h", epoch, Guid.Empty);
                            if (i % 250 == 0)
                                _ = cache.EvictExpired();
                        }
                    }
                }
                catch (Exception ex)
                {
                    lock (exLock) exceptions.Add(ex);
                }
            });
            threads[t].Start();
        }

        startGate.Set();
        foreach (var thread in threads) thread.Join();

        Assert.Empty(exceptions);
        Assert.True(cache.Count <= 512);
    }

    [Fact]
    public void Benchmark_VerdictCache_HitLatencyAndAlloc_Telemetry()
    {
        using var cache = new VerdictCache(capacity: 4096);
        var allow = UnifiedVerdict.CreateAllow(Guid.NewGuid(), SourceLayer.StaticRules, 0.0);
        string[] hosts = new string[64];
        for (int i = 0; i < hosts.Length; i++)
        {
            hosts[i] = $"cached-{i:D2}.example.org";
            cache.Store(false, hosts[i], "dns:i50", 1u, allow);
        }

        Guid reqId = Guid.NewGuid();
        for (int w = 0; w < 500; w++)
            _ = cache.TryGet(false, hosts[w & 63], "dns:i50", 1u, reqId);

        const int iters = 30_000;
        var sw = Stopwatch.StartNew();
        long allocBefore = GC.GetAllocatedBytesForCurrentThread();
        int hits = 0;
        for (int i = 0; i < iters; i++)
        {
            if (cache.TryGet(false, hosts[i & 63], "dns:i50", 1u, reqId) is not null)
                hits++;
        }
        sw.Stop();
        long allocAfter = GC.GetAllocatedBytesForCurrentThread();

        double usPerOp = sw.Elapsed.TotalMicroseconds / iters;
        double bytesPerOp = (double)(allocAfter - allocBefore) / iters;
        Assert.Equal(iters, hits);

        RecordTelemetry("R1_01_VerdictCache_Hit_Latency", "latency_us_per_op", usPerOp, "us/op", $"iters={iters}");
        RecordTelemetry("R1_01_VerdictCache_Hit_Alloc", "alloc_bytes_per_op", bytesPerOp, "B/op", $"iters={iters}");
    }

    [Fact]
    public void Benchmark_VerdictCache_MissAndStoreEvictionChurn_Telemetry()
    {
        using var cache = new VerdictCache(capacity: 256);
        var allow = UnifiedVerdict.CreateAllow(Guid.NewGuid(), SourceLayer.StaticRules, 0.0);
        string[] churnHosts = new string[1024];
        for (int i = 0; i < churnHosts.Length; i++)
            churnHosts[i] = $"churn-{i:D4}.example.org";

        const int iters = 4_000;
        var sw = Stopwatch.StartNew();
        long allocBefore = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < iters; i++)
        {
            string h = churnHosts[i & 1023];
            if (cache.TryGet(false, h, "h", 1u, Guid.Empty) is null)
                cache.Store(false, h, "h", 1u, allow);
        }
        sw.Stop();
        long allocAfter = GC.GetAllocatedBytesForCurrentThread();

        double usPerOp = sw.Elapsed.TotalMicroseconds / iters;
        double bytesPerOp = (double)(allocAfter - allocBefore) / iters;
        Assert.True(cache.Count <= 256);

        RecordTelemetry("R1_01_VerdictCache_EvictionChurn_Latency", "latency_us_per_op", usPerOp, "us/op", $"cap=256 iters={iters}");
        RecordTelemetry("R1_01_VerdictCache_EvictionChurn_Alloc", "alloc_bytes_per_op", bytesPerOp, "B/op", $"cap=256 iters={iters}");
    }

    // =========================================================================
    // SECTION 3: SiteReputationStore Multi-Path, Multi-Tier, CDN, Decay, Stress (68 test cases)
    // =========================================================================

    [Theory]
    [InlineData(0, 0)]
    [InlineData(1, 0)]
    [InlineData(14, 0)]
    [InlineData(15, 1)]
    [InlineData(29, 1)]
    [InlineData(30, 2)]
    [InlineData(44, 2)]
    [InlineData(45, 3)]
    [InlineData(50, 3)]
    [InlineData(59, 3)]
    [InlineData(60, 4)]
    [InlineData(74, 4)]
    [InlineData(75, 5)]
    [InlineData(80, 5)]
    [InlineData(85, 5)]
    [InlineData(89, 5)]
    [InlineData(90, 6)]
    [InlineData(95, 6)]
    [InlineData(98, 6)]
    [InlineData(99, 6)]
    [InlineData(100, 6)]
    public void SiteReputationStore_MapIntensityToTier_CoversFull0To100Range(byte intensity, byte expectedTier)
    {
        Assert.Equal(expectedTier, SiteReputationStore.MapIntensityToTier(intensity));
    }

    [Theory]
    // 16 multi-tenant CDN / shared hosts -> NEVER FastAllow
    [InlineData("d123abc.cloudfront.net", true)]
    [InlineData("mybucket.s3.amazonaws.com", true)]
    [InlineData("storage.googleapis.com", true)]
    [InlineData("cdn.jsdelivr.net", true)]
    [InlineData("raw.githubusercontent.com", true)]
    [InlineData("user.github.io", true)]
    [InlineData("my-site.pages.dev", true)]
    [InlineData("preview-app.vercel.app", true)]
    [InlineData("demo-site.netlify.app", true)]
    [InlineData("journal.wordpress.com", true)]
    [InlineData("store.shopify.com", true)]
    [InlineData("docs.google.com", true)]
    [InlineData("cdn.discordapp.com", true)]
    [InlineData("service.fly.dev", true)]
    [InlineData("pastebin.com", true)]
    [InlineData("assets.b-cdn.net", true)]
    // 4 dedicated single-tenant private domains -> eligible for FastAllow
    [InlineData("private-news.example.org", false)]
    [InlineData("academy.example.edu", false)]
    [InlineData("clean-bank.co.il", false)]
    [InlineData("shop.localbrand.net", false)]
    public void SiteReputationStore_MultiTenantCdnGuard_EnforcesFastAllowEligibility(
        string host,
        bool expectMultiTenant)
    {
        Assert.Equal(expectMultiTenant, SiteReputationStore.IsMultiTenantSharedHost(host));

        uint clock = 1_700_000_000U;
        var store = new SiteReputationStore(() => clock);

        // Feed 18 distinct-path L4 safe observations to satisfy nEff, L95, EwmaRisk, and spread.
        for (int i = 0; i < 18; i++)
        {
            store.RecordObservationForIntensity(
                host,
                pathPrefix: $"/section/page-{i}",
                isSafe: true,
                costTier: ComputeCostTier.L4OnnxText,
                riskScore: 0.0,
                intensityBucket: 50);
        }

        SiteReputationSnapshot snap = store.GetReputationForIntensity(host, "/section/page-0", activeIntensity: 50);
        if (expectMultiTenant)
            Assert.Equal(SiteReputationState.Graylist, snap.State);
        else
            Assert.Equal(SiteReputationState.FastAllow, snap.State);
    }

    [Theory]
    [InlineData("news.example.org", "/", "news.example.org/")]
    [InlineData("news.example.org", "", "news.example.org/")]
    [InlineData("news.example.org", "   ", "news.example.org/")]
    [InlineData("NEWS.EXAMPLE.ORG.", "/tech/article-1", "news.example.org/tech/")]
    [InlineData("www.news.example.org", "/Tech/Article-2?ref=home#top", "news.example.org/tech/")]
    [InlineData("news.example.org", "sports/match-99", "news.example.org/sports/")]
    [InlineData("news.example.org", "/finance/q4?id=5", "news.example.org/finance/")]
    [InlineData("news.example.org", "/?q=search", "news.example.org/")]
    [InlineData("news.example.org", "/#anchor", "news.example.org/")]
    [InlineData("sub.domain.co.il", "/Hebrew/Section/Deep", "sub.domain.co.il/hebrew/")]
    [InlineData("clean.example.net", "/docs/v2/api", "clean.example.net/docs/")]
    [InlineData("   ", "/any", "")]
    public void SiteReputationStore_MultiPathIsolation_NormalizesSiteKeys(
        string host,
        string pathPrefix,
        string expectedKey)
    {
        var store = new SiteReputationStore(() => 1_700_000_000U);
        SiteReputationSnapshot snap = store.RecordObservationForIntensity(
            host, pathPrefix, isSafe: true, ComputeCostTier.L2DomText, riskScore: 0.05, intensityBucket: 50);
        Assert.Equal(expectedKey, snap.CanonicalSiteKey);
    }

    [Theory]
    [InlineData(10, 50, true)]
    [InlineData(10, 95, true)]
    [InlineData(25, 60, true)]
    [InlineData(40, 75, true)]
    [InlineData(50, 90, true)]
    [InlineData(50, 50, false)]
    [InlineData(75, 50, false)]
    [InlineData(95, 95, false)]
    public void SiteReputationStore_TierEscalation_DemotesFastAllowWhenIntensityRises(
        byte trainedIntensity,
        byte queryIntensity,
        bool expectDemoted)
    {
        uint clock = 1_700_000_000U;
        var store = new SiteReputationStore(() => clock);
        const string host = "tier-test.example.org";

        for (int i = 0; i < 18; i++)
        {
            store.RecordObservationForIntensity(
                host,
                pathPrefix: $"/articles/item-{i}",
                isSafe: true,
                costTier: ComputeCostTier.L4OnnxText,
                riskScore: 0.0,
                intensityBucket: trainedIntensity);
        }

        SiteReputationSnapshot atTrained = store.GetReputationForIntensity(host, "/articles/item-0", trainedIntensity);
        Assert.Equal(SiteReputationState.FastAllow, atTrained.State);

        SiteReputationSnapshot atQuery = store.GetReputationForIntensity(host, "/articles/item-0", queryIntensity);
        if (expectDemoted)
            Assert.Equal(SiteReputationState.Graylist, atQuery.State);
        else
            Assert.Equal(SiteReputationState.FastAllow, atQuery.State);
    }

    [Fact]
    public void SiteReputationStore_FastAllowPromotionSpeed_RequiresSpreadAndMeetsThreshold()
    {
        uint clock = 1_700_000_000U;
        var store = new SiteReputationStore(() => clock);
        const string host = "promote-allow.example.org";

        int stepsToFastAllow = -1;
        var sw = Stopwatch.StartNew();
        for (int i = 1; i <= 30; i++)
        {
            var snap = store.RecordObservationForIntensity(
                host,
                pathPrefix: $"/clean/p{i}",
                isSafe: true,
                costTier: ComputeCostTier.L4OnnxText,
                riskScore: 0.0,
                intensityBucket: 50);
            if (snap.State == SiteReputationState.FastAllow)
            {
                stepsToFastAllow = i;
                break;
            }
        }
        sw.Stop();

        Assert.True(stepsToFastAllow is >= 2 and <= 20, $"Unexpected FastAllow promotion steps: {stepsToFastAllow}");
        RecordTelemetry("R1_01_SiteRep_FastAllowPromotionSteps", "observations_to_promote", stepsToFastAllow, "obs", $"elapsed_us={sw.Elapsed.TotalMicroseconds:F2}");
    }

    [Fact]
    public void SiteReputationStore_FastBlockPromotionSpeed_RequiresMultiHitQuorum()
    {
        uint clock = 1_700_000_000U;
        var store = new SiteReputationStore(() => clock);
        const string host = "promote-block.example.org";

        // Single isolated hit MUST NOT immediately FastBlock (Magen 3.3 P0 anti-single-hit rule).
        var first = store.RecordObservationForIntensity(
            host, "/bad/page1", isSafe: false, ComputeCostTier.L4OnnxText, riskScore: 0.98, intensityBucket: 50);
        Assert.Equal(SiteReputationState.Graylist, first.State);

        int stepsToFastBlock = -1;
        for (int i = 2; i <= 10; i++)
        {
            var snap = store.RecordObservationForIntensity(
                host,
                pathPrefix: $"/bad/page{i}",
                isSafe: false,
                costTier: ComputeCostTier.L4OnnxText,
                riskScore: 0.98,
                intensityBucket: 50);
            if (snap.State == SiteReputationState.FastBlock)
            {
                stepsToFastBlock = i;
                break;
            }
        }

        Assert.True(stepsToFastBlock is >= 2 and <= 5, $"Unexpected FastBlock promotion steps: {stepsToFastBlock}");
        RecordTelemetry("R1_01_SiteRep_FastBlockPromotionSteps", "observations_to_promote", stepsToFastBlock, "obs", "multi_hit_quorum_enforced");
    }

    [Fact]
    public void SiteReputationStore_AntiPoisoning_RapidSamePathSameWindowDoesNotPromote()
    {
        uint clock = 1_700_000_000U;
        var store = new SiteReputationStore(() => clock);
        const string host = "poison-attempt.example.org";

        // 50 rapid hits on the exact same path within the same 5-minute window must be deduplicated.
        SiteReputationSnapshot last = default;
        for (int i = 0; i < 50; i++)
        {
            last = store.RecordObservationForIntensity(
                host, "/same/url", isSafe: true, ComputeCostTier.L4OnnxText, riskScore: 0.0, intensityBucket: 50);
        }

        Assert.Equal(SiteReputationState.Graylist, last.State);
        Assert.Equal(50u, last.TotalVisits);
    }

    [Fact]
    public void SiteReputationStore_TimeDecay_DemotesFastAllowAndFastBlockToGraylist()
    {
        uint clock = 1_700_000_000U;
        var store = new SiteReputationStore(() => clock);

        for (int i = 0; i < 16; i++)
            store.RecordObservationForIntensity("decay-allow.example.org", $"/a/p{i}", true, ComputeCostTier.L4OnnxText, 0.0, 50);
        Assert.Equal(SiteReputationState.FastAllow, store.GetReputationForIntensity("decay-allow.example.org", "/a/p0", 50).State);

        for (int i = 0; i < 4; i++)
            store.RecordObservationForIntensity("decay-block.example.org", $"/b/p{i}", false, ComputeCostTier.L4OnnxText, 0.98, 50);
        Assert.Equal(SiteReputationState.FastBlock, store.GetReputationForIntensity("decay-block.example.org", "/b/p0", 50).State);

        // Advance 120 days -> decay = 0.96^120 ~= 0.0075 -> both demote to Graylist.
        clock += 120U * 86_400U;
        Assert.Equal(SiteReputationState.Graylist, store.GetReputationForIntensity("decay-allow.example.org", "/a/p0", 50).State);
        Assert.Equal(SiteReputationState.Graylist, store.GetReputationForIntensity("decay-block.example.org", "/b/p0", 50).State);
    }

    [Fact]
    public void SiteReputationStore_GetIdleRevalidationCandidates_PrioritizesGraylistAndAging()
    {
        uint clock = 1_700_000_000U;
        var store = new SiteReputationStore(() => clock);

        for (int i = 0; i < 12; i++)
            store.RecordObservationForIntensity("busy-gray.example.org", "/news/a", true, ComputeCostTier.L2DomText, 0.35, 50);

        store.RecordObservationForIntensity("quiet-gray.example.org", "/news/a", true, ComputeCostTier.L2DomText, 0.35, 50);

        clock += 12U * 3600U; // 12 hours aging
        IReadOnlyList<SiteReputationSnapshot> candidates = store.GetIdleRevalidationCandidates(maxCount: 8);

        Assert.Equal(2, candidates.Count);
        Assert.Equal("busy-gray.example.org/news/", candidates[0].CanonicalSiteKey);
    }

    [Fact]
    public void SiteReputationStore_Concurrent8ThreadReadWriteStress_Telemetry()
    {
        uint baseClock = 1_700_000_000U;
        int tickOffset = 0;
        var store = new SiteReputationStore(() => baseClock + (uint)Volatile.Read(ref tickOffset));

        using var startGate = new ManualResetEventSlim(false);
        var exceptions = new List<Exception>();
        object exLock = new();
        var threads = new Thread[8];
        const int opsPerThread = 2_000;

        var sw = Stopwatch.StartNew();
        for (int t = 0; t < threads.Length; t++)
        {
            int tid = t;
            threads[t] = new Thread(() =>
            {
                try
                {
                    startGate.Wait();
                    for (int i = 0; i < opsPerThread; i++)
                    {
                        string host = $"stress-{(i + tid) % 32}.example.org";
                        string path = $"/sec{(i + tid) % 4}/item{i % 24}";
                        byte intensity = (byte)(((tid * 13 + i) % 7) * 15);
                        if (tid % 2 == 0)
                        {
                            store.RecordObservationForIntensity(
                                host, path, isSafe: (i % 5) != 0, ComputeCostTier.L3PixelVideo, (i % 5) == 0 ? 0.90 : 0.05, intensity);
                            if (i % 200 == 0)
                                Interlocked.Add(ref tickOffset, 300);
                        }
                        else
                        {
                            var snap = store.GetReputationForIntensity(host, path, intensity);
                            if (double.IsNaN(snap.ExpectedSafety) || snap.ExpectedSafety < 0.0 || snap.ExpectedSafety > 1.0)
                                throw new InvalidOperationException($"Corrupted ExpectedSafety: {snap.ExpectedSafety}");
                        }
                    }
                }
                catch (Exception ex)
                {
                    lock (exLock) exceptions.Add(ex);
                }
            });
            threads[t].Start();
        }

        startGate.Set();
        foreach (var thread in threads) thread.Join();
        sw.Stop();

        Assert.Empty(exceptions);
        Assert.True(store.TrackedSiteCount > 0);

        int totalOps = threads.Length * opsPerThread;
        double opsPerSec = totalOps / Math.Max(sw.Elapsed.TotalSeconds, 1e-6);
        RecordTelemetry("R1_01_SiteRep_8ThreadStress_Throughput", "ops_per_sec", opsPerSec, "ops/s", $"threads=8 totalOps={totalOps}");
    }

    [Fact]
    public void Benchmark_SiteReputationStore_GetAndRecordLatencyAndAlloc_Telemetry()
    {
        uint clock = 1_700_000_000U;
        var store = new SiteReputationStore(() => clock);
        for (int i = 0; i < 18; i++)
            store.RecordObservationForIntensity("bench-site.example.org", $"/p/item{i}", true, ComputeCostTier.L4OnnxText, 0.0, 50);

        for (int w = 0; w < 500; w++)
            _ = store.GetReputationForIntensity("bench-site.example.org", "/p/item0", 50);

        const int iters = 20_000;
        var sw = Stopwatch.StartNew();
        long allocBefore = GC.GetAllocatedBytesForCurrentThread();
        int fastAllowHits = 0;
        for (int i = 0; i < iters; i++)
        {
            if (store.GetReputationForIntensity("bench-site.example.org", "/p/item0", 50).State == SiteReputationState.FastAllow)
                fastAllowHits++;
        }
        sw.Stop();
        long allocAfter = GC.GetAllocatedBytesForCurrentThread();

        double usPerOp = sw.Elapsed.TotalMicroseconds / iters;
        double bytesPerOp = (double)(allocAfter - allocBefore) / iters;
        Assert.Equal(iters, fastAllowHits);

        RecordTelemetry("R1_01_SiteRep_GetReputation_Latency", "latency_us_per_op", usPerOp, "us/op", $"iters={iters}");
        RecordTelemetry("R1_01_SiteRep_GetReputation_Alloc", "alloc_bytes_per_op", bytesPerOp, "B/op", $"iters={iters}");
    }

    // =========================================================================
    // SECTION 4: RadixRuleSet Wildcard/Exact/Subdomain Lookup & Concurrency (62 test cases)
    // =========================================================================

    [Theory]
    // Exact & subdomain allow/block inheritance
    [InlineData("allow.example.com", VerdictKind.Allow)]
    [InlineData("sub.allow.example.com", VerdictKind.Allow)]
    [InlineData("a.b.c.d.allow.example.com", VerdictKind.Allow)]
    [InlineData("ALLOW.EXAMPLE.COM.", VerdictKind.Allow)]
    [InlineData("www.allow.example.com", VerdictKind.Allow)]
    [InlineData("  WWW.Sub.Allow.Example.Com.  ", VerdictKind.Allow)]
    [InlineData("block.example.com", VerdictKind.Block)]
    [InlineData("sub.block.example.com", VerdictKind.Block)]
    [InlineData("x.y.z.block.example.com", VerdictKind.Block)]
    [InlineData("BLOCK.EXAMPLE.COM.", VerdictKind.Block)]
    [InlineData("www.block.example.com", VerdictKind.Block)]
    // Longest-match precedence: deeper overrides shallower
    [InlineData("ads.allow.example.com", VerdictKind.Block)]
    [InlineData("tracker.ads.allow.example.com", VerdictKind.Block)]
    [InlineData("safe.ads.allow.example.com", VerdictKind.Allow)]
    [InlineData("deep.safe.ads.allow.example.com", VerdictKind.Allow)]
    [InlineData("evil.safe.ads.allow.example.com", VerdictKind.Block)]
    [InlineData("ok.block.example.com", VerdictKind.Allow)]
    [InlineData("sub.ok.block.example.com", VerdictKind.Allow)]
    [InlineData("bad.ok.block.example.com", VerdictKind.Block)]
    [InlineData("leaf.bad.ok.block.example.com", VerdictKind.Block)]
    // Same-node tie: Deny-Bias (Block wins over Allow regardless of insertion order; aligned with Wave41/M02_031)
    [InlineData("tie-ab.example.com", VerdictKind.Block)]
    [InlineData("sub.tie-ab.example.com", VerdictKind.Block)]
    [InlineData("tie-ba.example.com", VerdictKind.Block)]
    [InlineData("sub.tie-ba.example.com", VerdictKind.Block)]
    // Partial label & sibling non-matches MUST return Unclear
    [InlineData("notallow.example.com", VerdictKind.Unclear)]
    [InlineData("myblock.example.com", VerdictKind.Unclear)]
    [InlineData("example.com", VerdictKind.Unclear)]
    [InlineData("com", VerdictKind.Unclear)]
    [InlineData("allow.example.com.evil.org", VerdictKind.Unclear)]
    [InlineData("block.example.net", VerdictKind.Unclear)]
    // IDN / punycode rules
    [InlineData("bücher.example", VerdictKind.Block)]
    [InlineData("sub.bücher.example", VerdictKind.Block)]
    [InlineData("xn--bcher-kva.example", VerdictKind.Block)]
    // Empty / whitespace / dots-only
    [InlineData("", VerdictKind.Unclear)]
    [InlineData("   ", VerdictKind.Unclear)]
    [InlineData("...", VerdictKind.Unclear)]
    public void RadixRuleSet_WildcardExactAndSubdomainPrecedence_ReturnsExpectedVerdict(
        string queryDomain,
        VerdictKind expected)
    {
        using var set = new RadixRuleSet();
        set.Allow("allow.example.com");
        set.Block("ads.allow.example.com");
        set.Allow("safe.ads.allow.example.com");
        set.Block("evil.safe.ads.allow.example.com");

        set.Block("block.example.com");
        set.Allow("ok.block.example.com");
        set.Block("bad.ok.block.example.com");

        set.Allow("tie-ab.example.com");
        set.Block("tie-ab.example.com");

        set.Block("tie-ba.example.com");
        set.Allow("tie-ba.example.com");

        set.Block("bücher.example");

        Assert.Equal(expected, set.Evaluate(queryDomain));
    }

    [Theory]
    [InlineData("corp.example", VerdictKind.Allow)]
    [InlineData("e.corp.example", VerdictKind.Block)]
    [InlineData("d.e.corp.example", VerdictKind.Allow)]
    [InlineData("c.d.e.corp.example", VerdictKind.Block)]
    [InlineData("b.c.d.e.corp.example", VerdictKind.Allow)]
    [InlineData("a.b.c.d.e.corp.example", VerdictKind.Block)]
    [InlineData("leaf.a.b.c.d.e.corp.example", VerdictKind.Block)]
    [InlineData("other.b.c.d.e.corp.example", VerdictKind.Allow)]
    [InlineData("other.c.d.e.corp.example", VerdictKind.Block)]
    [InlineData("other.d.e.corp.example", VerdictKind.Allow)]
    [InlineData("other.e.corp.example", VerdictKind.Block)]
    [InlineData("other.corp.example", VerdictKind.Allow)]
    [InlineData("xcorp.example", VerdictKind.Unclear)]
    [InlineData("xe.corp.example", VerdictKind.Allow)]
    [InlineData("xd.e.corp.example", VerdictKind.Block)]
    [InlineData("xc.d.e.corp.example", VerdictKind.Allow)]
    [InlineData("xb.c.d.e.corp.example", VerdictKind.Block)]
    [InlineData("xa.b.c.d.e.corp.example", VerdictKind.Allow)]
    [InlineData("corp.example.org", VerdictKind.Unclear)]
    [InlineData("a.b.c.d.e.corp.example.evil.net", VerdictKind.Unclear)]
    public void RadixRuleSet_Deep6LevelAlternatingHierarchy_AccurateAtEveryBoundary(
        string domain,
        VerdictKind expected)
    {
        using var set = new RadixRuleSet();
        set.Allow("corp.example");
        set.Block("e.corp.example");
        set.Allow("d.e.corp.example");
        set.Block("c.d.e.corp.example");
        set.Allow("b.c.d.e.corp.example");
        set.Block("a.b.c.d.e.corp.example");

        Assert.Equal(expected, set.Evaluate(domain));
    }

    [Fact]
    public void RadixRuleSet_AtomicPublish_ReplacesGenerationCleanly()
    {
        using var live = new RadixRuleSet();
        live.Allow("legacy.example.org");
        Assert.Equal(VerdictKind.Allow, live.Evaluate("legacy.example.org"));

        using var next = new RadixRuleSet();
        next.Block("fresh.example.org");
        live.Publish(next);

        Assert.Equal(VerdictKind.Unclear, live.Evaluate("legacy.example.org"));
        Assert.Equal(VerdictKind.Block, live.Evaluate("sub.fresh.example.org"));
        Assert.Equal(1, live.BlockRules);
        Assert.Equal(0, live.AllowRules);
    }

    [Fact]
    public void RadixRuleSet_PublishSelf_IsNoOp()
    {
        using var live = new RadixRuleSet();
        live.Block("self.example.org");
        live.Publish(live);
        Assert.Equal(VerdictKind.Block, live.Evaluate("self.example.org"));
        Assert.Equal(1, live.BlockRules);
    }

    [Fact]
    public void RadixRuleSet_RuleCounters_TrackUniqueBlockAndAllowRules()
    {
        using var set = new RadixRuleSet();
        set.Block("dup.example.org");
        set.Block("DUP.EXAMPLE.ORG.");
        set.Allow("dup.example.org");
        set.Allow("  www.dup.example.org  ");

        Assert.Equal(1, set.BlockRules);
        Assert.Equal(1, set.AllowRules);
    }

    [Fact]
    public void Benchmark_RadixRuleSet_ZeroAllocLookupLatency_1000Rules_Telemetry()
    {
        using var set = new RadixRuleSet();
        for (int i = 0; i < 500; i++)
        {
            set.Block($"blk-{i:D4}.example.net");
            set.Allow($"alw-{i:D4}.example.org");
        }

        string[] probes =
        [
            "sub.blk-0250.example.net",
            "deep.sub.alw-0499.example.org",
            "blk-0001.example.net",
            "alw-0123.example.org",
            "miss.unknown-host.example.io"
        ];

        for (int w = 0; w < 500; w++)
            _ = set.Evaluate(probes[w % probes.Length]);

        const int iters = 40_000;
        var sw = Stopwatch.StartNew();
        long allocBefore = GC.GetAllocatedBytesForCurrentThread();
        int resolved = 0;
        for (int i = 0; i < iters; i++)
        {
            if (set.Evaluate(probes[i % probes.Length]) != VerdictKind.Unclear)
                resolved++;
        }
        sw.Stop();
        long allocAfter = GC.GetAllocatedBytesForCurrentThread();

        double usPerOp = sw.Elapsed.TotalMicroseconds / iters;
        double bytesPerOp = (double)(allocAfter - allocBefore) / iters;
        Assert.Equal((iters / 5) * 4, resolved);
        Assert.True(bytesPerOp < 1.0, $"Expected < 1.0 B/op (zero per-op managed alloc; tolerates CI GC flush noise), got {bytesPerOp:F3} B/op");

        RecordTelemetry("R1_01_RadixRuleSet_1000Rules_Latency", "latency_us_per_op", usPerOp, "us/op", $"rules=1000 iters={iters}");
        RecordTelemetry("R1_01_RadixRuleSet_1000Rules_Alloc", "alloc_bytes_per_op", bytesPerOp, "B/op", $"rules=1000 iters={iters}");
    }

    [Fact]
    public void Benchmark_RadixRuleSet_PublishAndConcurrent8ThreadLookup_Telemetry()
    {
        using var live = new RadixRuleSet();
        for (int i = 0; i < 200; i++)
            live.Allow($"host-{i:D3}.example.org");

        using var startGate = new ManualResetEventSlim(false);
        var exceptions = new List<Exception>();
        object exLock = new();
        var threads = new Thread[8];
        const int readsPerThread = 5_000;

        var sw = Stopwatch.StartNew();
        for (int t = 0; t < threads.Length; t++)
        {
            int tid = t;
            threads[t] = new Thread(() =>
            {
                try
                {
                    startGate.Wait();
                    if (tid == 0)
                    {
                        for (int gen = 0; gen < 20; gen++)
                        {
                            using var next = new RadixRuleSet();
                            for (int i = 0; i < 200; i++)
                            {
                                if ((gen & 1) == 0)
                                    next.Allow($"host-{i:D3}.example.org");
                                else
                                    next.Block($"host-{i:D3}.example.org");
                            }
                            live.Publish(next);
                        }
                    }
                    else
                    {
                        for (int i = 0; i < readsPerThread; i++)
                        {
                            VerdictKind v = live.Evaluate($"sub.host-{(i + tid) % 200:D3}.example.org");
                            if (v == VerdictKind.Unclear)
                                throw new InvalidOperationException("Expected Allow or Block across atomic Publish generations.");
                        }
                    }
                }
                catch (Exception ex)
                {
                    lock (exLock) exceptions.Add(ex);
                }
            });
            threads[t].Start();
        }

        startGate.Set();
        foreach (var thread in threads) thread.Join();
        sw.Stop();

        Assert.Empty(exceptions);
        double readsPerSec = (7 * readsPerThread) / Math.Max(sw.Elapsed.TotalSeconds, 1e-6);
        RecordTelemetry("R1_01_RadixRuleSet_8ThreadPublishRead_Throughput", "reads_per_sec", readsPerSec, "reads/s", "readers=7 publisher=1");
    }

    [Fact]
    public void UnifiedFastAccessGate_TryNormalizeUrlCacheKey_ZeroAllocAndQueryPreservation_Telemetry()
    {
        Span<char> dest = stackalloc char[256];
        ReadOnlySpan<char> host = "youtube.com".AsSpan();
        ReadOnlySpan<char> pathAndQuery = "/Watch?v=dQw4w9WgXcQ&utm_source=share&fbclid=xyz#t=12".AsSpan();

        bool ok = UnifiedFastAccessGate.TryNormalizeUrlCacheKey(host, pathAndQuery, dest, out int written, out bool isDynamic);
        Assert.True(ok);
        Assert.True(isDynamic);
        Assert.Equal("youtube.com/watch?v=dQw4w9WgXcQ", new string(dest[..written]));

        // Zero-allocation verification over 20,000 iterations
        const int iters = 20_000;
        var sw = Stopwatch.StartNew();
        long allocBefore = GC.GetAllocatedBytesForCurrentThread();
        int totalWritten = 0;
        for (int i = 0; i < iters; i++)
        {
            if (UnifiedFastAccessGate.TryNormalizeUrlCacheKey(host, pathAndQuery, dest, out int w, out _))
                totalWritten += w;
        }
        sw.Stop();
        long allocAfter = GC.GetAllocatedBytesForCurrentThread();

        double usPerOp = sw.Elapsed.TotalMicroseconds / iters;
        double bytesPerOp = (double)(allocAfter - allocBefore) / iters;
        Assert.True(totalWritten > 0);
        Assert.True(bytesPerOp < 1.0, $"Expected < 1.0 B/op (zero per-op managed alloc; tolerates CI GC flush noise), got {bytesPerOp:F3} B/op");

        RecordTelemetry("R1_01_FastGate_UrlNormalize_Latency", "latency_us_per_op", usPerOp, "us/op", $"iters={iters}");
        RecordTelemetry("R1_01_FastGate_UrlNormalize_Alloc", "alloc_bytes_per_op", bytesPerOp, "B/op", $"iters={iters}");
    }
}
