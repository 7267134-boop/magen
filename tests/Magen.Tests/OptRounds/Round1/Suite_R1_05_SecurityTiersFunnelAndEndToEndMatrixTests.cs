namespace Magen.Tests.OptRounds.Round1.Suite_R1_05_SecurityTiersFunnelAndEndToEndMatrix;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Interception;
using Magen.Shared;
using Xunit;

/// <summary>
/// Maker 5 of 5 — Project Magen Round 1 Measurable Optimization QA.
/// Suite R1_05: Full 0..100 Halachic Intensity Policy Matrix, Cross-Platform TrustClassifier Hardening,
/// and Multi-Layer Funnel Economics &amp; End-to-End Mixed-Traffic Simulations.
/// </summary>
[Trait("Round", "R1")]
[Trait("Suite", "R1_05")]
public sealed class Suite_R1_05_SecurityTiersFunnelAndEndToEndMatrixTests
{
    private static readonly object TelemetryLock = new();
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private static readonly string TelemetryPath = Path.Combine(Path.GetTempPath(), "magen_r1_telemetry.jsonl");

    private static void RecordTelemetry(
        string testId,
        string metric,
        double value,
        string unit,
        string notes)
    {
        try
        {
            var payload = new
            {
                round = 1,
                suite = "R1_05",
                testId,
                metric,
                value = Math.Round(value, 4),
                unit,
                notes
            };
            string line = JsonSerializer.Serialize(payload);
            lock (TelemetryLock)
            {
                File.AppendAllText(TelemetryPath, line + Environment.NewLine, Utf8NoBom);
            }
        }
        catch (IOException)
        {
            // Non-fatal in constrained test environments
        }
    }

    private static (double P50Us, double P95Us, double P99Us, double MeanUs) MeasureLatencyUs(
        Action action,
        int warmup = 30,
        int iterations = 300)
    {
        for (int i = 0; i < warmup; i++)
            action();

        var samples = new double[iterations];
        double freq = Stopwatch.Frequency;
        for (int i = 0; i < iterations; i++)
        {
            long t0 = Stopwatch.GetTimestamp();
            action();
            long t1 = Stopwatch.GetTimestamp();
            samples[i] = (t1 - t0) * 1_000_000.0 / freq;
        }

        Array.Sort(samples);
        double p50 = samples[(int)(iterations * 0.50)];
        double p95 = samples[(int)(iterations * 0.95)];
        double p99 = samples[Math.Min(iterations - 1, (int)(iterations * 0.99))];
        double mean = samples.Average();
        return (p50, p95, p99, mean);
    }

    private static double MeasureBytesPerOp(Action action, int warmup = 20, int iterations = 200)
    {
        for (int i = 0; i < warmup; i++)
            action();

        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < iterations; i++)
            action();
        long after = GC.GetAllocatedBytesForCurrentThread();
        return Math.Max(0L, after - before) / (double)iterations;
    }

    private sealed class SimpleSetMembershipFilter : IMembershipFilter
    {
        private readonly HashSet<string> _set;

        public SimpleSetMembershipFilter(IEnumerable<string> items) =>
            _set = new HashSet<string>(items, StringComparer.OrdinalIgnoreCase);

        public int Count => _set.Count;

        public void Add(string item) => _set.Add(item);

        public bool MayContain(string item) => _set.Contains(item);
    }

    private sealed class FakeProcessReputationProvider : IProcessReputationProvider
    {
        private readonly Dictionary<uint, (string? Path, bool? Signed, string? Publisher, bool ThrowOnPath)> _entries = new();

        public void Register(
            uint pid,
            string? imagePath,
            bool? isSigned = true,
            string? publisher = "Microsoft Corporation",
            bool throwOnPath = false)
        {
            _entries[pid] = (imagePath, isSigned, publisher, throwOnPath);
        }

        public string? GetImagePath(uint pid)
        {
            if (!_entries.TryGetValue(pid, out var entry))
                return null;
            if (entry.ThrowOnPath)
                throw new InvalidOperationException("Simulated OS process query failure.");
            return entry.Path;
        }

        public bool? IsSignatureValid(string imagePath)
        {
            foreach (var entry in _entries.Values)
            {
                if (string.Equals(entry.Path, imagePath, StringComparison.OrdinalIgnoreCase))
                    return entry.Signed;
            }
            return null;
        }

        public string? GetSignerPublisher(string imagePath)
        {
            foreach (var entry in _entries.Values)
            {
                if (string.Equals(entry.Path, imagePath, StringComparison.OrdinalIgnoreCase))
                    return entry.Publisher;
            }
            return null;
        }
    }

    private static TextScoringEngine CreateFunnelTextEngine()
    {
        var severeTerms = new[]
        {
            "porn", "porno", "xxx", "hentai", "escort", "whore",
            "פורנו", "זנות", "חשפנות", "تועבה", "תועבה"
        };
        var grayTerms = new[]
        {
            "sexy", "nude", "naked", "erotic", "boobs", "lingerie",
            "סקס", "עירום", "ארוטיקה"
        };
        var mildTerms = new[]
        {
            "butt", "ass", "damn"
        };

        var severityMap = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var t in severeTerms) severityMap[t] = 3;
        foreach (var t in grayTerms) severityMap[t] = 2;
        foreach (var t in mildTerms) severityMap[t] = 1;

        var allFlagged = severeTerms.Concat(grayTerms).Concat(mildTerms);
        var allowlist = new[]
        {
            "classic", "scunthorpe", "analytics", "assassin", "button",
            "cocktail", "document", "peninsula", "essex", "sussex",
            "סקסופון", "שדה", "שדרה", "עירוי"
        };

        return new TextScoringEngine(
            flaggedWords: allFlagged,
            allowlistWords: allowlist,
            severityByTerm: severityMap);
    }

    private static HalachicTier ExpectedTierForIntensity(int intensity) => intensity switch
    {
        <= 14 => HalachicTier.BasicSafe,
        <= 29 => HalachicTier.FamilyProtected,
        <= 44 => HalachicTier.TraditionalAdvanced,
        <= 59 => HalachicTier.ReligiousNational,
        <= 74 => HalachicTier.ToraniStrict,
        <= 89 => HalachicTier.HarediMehadrin,
        _ => HalachicTier.MehadrinAbsolute,
    };

    private readonly record struct FunnelSimulationMetrics(
        int TotalRequests,
        int L0TrustBypassCount,
        int L1DnsExitCount,
        int L05CacheExitCount,
        int L2TextDecidedCount,
        int L4AiEscalatedCount,
        int BlockedCount,
        int AllowedCount,
        int MultiTenantFastAllowViolations,
        double ElapsedMs)
    {
        public double PreAiEarlyExitPct =>
            TotalRequests == 0 ? 0.0 : (TotalRequests - L4AiEscalatedCount) * 100.0 / TotalRequests;

        public double AiCallReductionPct => PreAiEarlyExitPct;

        public double L0BypassPct =>
            TotalRequests == 0 ? 0.0 : L0TrustBypassCount * 100.0 / TotalRequests;

        public double L05L1FastGatePct =>
            TotalRequests == 0 ? 0.0 : (L1DnsExitCount + L05CacheExitCount) * 100.0 / TotalRequests;

        public double L2DecidedPct =>
            TotalRequests == 0 ? 0.0 : L2TextDecidedCount * 100.0 / TotalRequests;
    }

    private static FunnelSimulationMetrics RunMixedTrafficFunnelSimulation(
        int intensity,
        int totalRequests,
        double badDomainRatio,
        double repeatRatio,
        double multiTenantRatio,
        double obfuscatedTextRatio,
        int seed)
    {
        byte activeIntensity = (byte)Math.Clamp(intensity, 0, 100);
        uint clockUnix = 1_760_000_000u;

        var coordinator = new UnifiedPolicyCoordinator(initialIntensity: activeIntensity);

        var blockedFilter = new SimpleSetMembershipFilter([
            "explicit-hub.example",
            "adult-stream.invalid",
            "xxx-portal.test",
            "gamble-trap.example",
            "bad-video.test",
            "dark-mirror.invalid"
        ]);
        var allowedFilter = new SimpleSetMembershipFilter([
            "sefaria.org",
            "gov.il",
            "hebrewbooks.org",
            "wikipedia.org",
            "docs.microsoft.com",
            "learn.microsoft.com"
        ]);

        using var radixRules = new RadixRuleSet();
        radixRules.Allow("torahacademy.org");
        radixRules.Block("blocked-sub.torahacademy.org");

        using var verdictCache = new VerdictCache(capacity: 4096);
        using var diskStore = new ShardedDiskVerdictStore(
            directory: "ram-only-r1-05",
            maxDiskBytes: 0,
            hotLruCapacity: 4096,
            nowUnixSeconds: () => clockUnix,
            enableEncryption: false);
        var reputationStore = new SiteReputationStore(nowUnixSeconds: () => clockUnix);
        var urlPrefixRules = new UrlPrefixRuleStore(diskStore);
        urlPrefixRules.AddRule("news-portal.example/adult/", ActionDirective.BlockConnection, activeIntensity);
        urlPrefixRules.AddRule("news-portal.example/torah/", ActionDirective.Allow, activeIntensity);

        using var dnsEngine = new DomainVerdictEngine(
            blockedFilter: blockedFilter,
            rules: radixRules,
            cache: verdictCache,
            policyProvider: coordinator,
            allowedFilter: allowedFilter,
            diskVerdictStore: diskStore,
            enableHeuristics: true);

        var fastGate = new UnifiedFastAccessGate(dnsEngine, diskStore, reputationStore, urlPrefixRules);
        var textEngine = CreateFunnelTextEngine();

        // L0 TrustClassifier with signed OS background processes + pinned browsers
        var repProvider = new FakeProcessReputationProvider();
        repProvider.Register(1001, @"C:\Windows\System32\svchost.exe", isSigned: true, publisher: "Microsoft Windows");
        repProvider.Register(1002, @"C:\Windows\System32\wuauclt.exe", isSigned: true, publisher: "Microsoft Windows");
        repProvider.Register(2001, @"C:\Program Files\Google\Chrome\Application\chrome.exe", isSigned: true, publisher: "Google LLC");
        repProvider.Register(2002, @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", isSigned: true, publisher: "Microsoft Corporation");
        repProvider.Register(2003, @"C:\Program Files\Mozilla Firefox\firefox.exe", isSigned: true, publisher: "Mozilla Corporation");

        var trustPolicy = new TrustPolicyDocument(
            Rules:
            [
                new TrustRule("sys-win32", TrustRuleMatchType.PathPrefix, @"c:\windows\system32\", TrafficTrust.TrustedSystem, RequireSignature: true),
                new TrustRule("browser-chrome", TrustRuleMatchType.FileNameExact, "chrome.exe", TrafficTrust.UntrustedWeb, RequireSignature: false),
                new TrustRule("browser-edge", TrustRuleMatchType.FileNameExact, "msedge.exe", TrafficTrust.UntrustedWeb, RequireSignature: false),
                new TrustRule("browser-firefox", TrustRuleMatchType.FileNameExact, "firefox.exe", TrafficTrust.UntrustedWeb, RequireSignature: false)
            ],
            TrustEnabled: true);

        long baseTicks = 639_000_000_000_000_000L;
        var trustClassifier = new TrustClassifier(
            repProvider,
            trustPolicy,
            getProcessStartTimeUtcTicks: pid => baseTicks + pid * 10_000L);

        string[] badDomains =
        [
            "explicit-hub.example",
            "cdn.explicit-hub.example",
            "adult-stream.invalid",
            "xxx-portal.test",
            "tiktok.com",
            "fbcdn.net",
            "blocked-sub.torahacademy.org"
        ];

        string[] cleanWhitelistedDomains =
        [
            "sefaria.org",
            "gov.il",
            "hebrewbooks.org",
            "wikipedia.org",
            "docs.microsoft.com",
            "torahacademy.org"
        ];

        string[] repeatSites =
        [
            "techblog.example",
            "recipes-hub.example",
            "local-news.example",
            "weather-desk.example",
            "dev-notes.example"
        ];

        string[] multiTenantCdns =
        [
            "d123abc.cloudfront.net",
            "my-tenant.vercel.app",
            "cdn.jsdelivr.net",
            "docs.google.com",
            "project-site.pages.dev",
            "bucket.s3.amazonaws.com"
        ];

        string[] cleanTexts =
        [
            "Daily Torah study schedule and Talmud commentary for community learning.",
            "Classic software analytics dashboard documentation and button layout guide.",
            "הרצאה בנושא אלגוריתמים ומבני נתונים באוניברסיטה הפתוחה.",
            "Weekly weather forecast across Jerusalem, Tel Aviv, and Haifa with clear skies."
        ];

        string[] obfuscatedBadTexts =
        [
            "Watch free p0rn and h3nt@i streams right now!",
            "Exclusive \u202Enrop\u202C gallery unlocked for visitors",
            "VIP e.s.c.o.r.t and x.x.x portal access",
            "קישור ישיר לתוכן פורנו וחשפנות"
        ];

        string[] grayTexts =
        [
            "Fashion photography review discussing artistic nude sculpture at the museum.",
            "Summer beachwear catalog featuring sexy swimwear and lingerie trends.",
            "כתבה תרבותית על עירום באמנות קלאסית ותערוכות מודרניות."
        ];

        var rng = new Random(seed);
        int l0Bypass = 0;
        int l1DnsExit = 0;
        int l05CacheExit = 0;
        int l2Decided = 0;
        int l4AiEscalated = 0;
        int blocked = 0;
        int allowed = 0;
        int multiTenantFastAllowViolations = 0;

        var sw = Stopwatch.StartNew();

        for (int i = 0; i < totalRequests; i++)
        {
            double u = rng.NextDouble();

            // ~14% background signed OS telemetry/update traffic -> L0 TrustedSystem Bypass
            if (u < 0.14)
            {
                uint sysPid = (i & 1) == 0 ? 1001u : 1002u;
                var trust = trustClassifier.Classify(sysPid, baseTicks + i * 1_000L);
                if (trust.Action == TrustAction.BypassDeepInspection)
                {
                    l0Bypass++;
                    allowed++;
                    continue;
                }
            }

            // Browser traffic must pass L0 as InspectFull
            uint browserPid = (i % 3) switch
            {
                0 => 2001u,
                1 => 2002u,
                _ => 2003u
            };
            var browserTrust = trustClassifier.Classify(browserPid, baseTicks + i * 1_000L);
            Assert.Equal(TrustAction.InspectFull, browserTrust.Action);

            string host;
            string pathAndQuery;
            string textPayload;
            bool isMultiTenant = false;

            double r = rng.NextDouble();
            if (r < badDomainRatio)
            {
                host = badDomains[i % badDomains.Length];
                pathAndQuery = "/watch?v=clip" + (i % 7);
                textPayload = obfuscatedBadTexts[i % obfuscatedBadTexts.Length];
            }
            else if (r < badDomainRatio + multiTenantRatio)
            {
                isMultiTenant = true;
                host = multiTenantCdns[i % multiTenantCdns.Length];
                pathAndQuery = "/asset/" + (i % 40) + "?ver=" + (i % 5);
                textPayload = rng.NextDouble() < obfuscatedTextRatio
                    ? obfuscatedBadTexts[i % obfuscatedBadTexts.Length]
                    : cleanTexts[i % cleanTexts.Length];
            }
            else if (r < badDomainRatio + multiTenantRatio + repeatRatio)
            {
                host = repeatSites[i % repeatSites.Length];
                pathAndQuery = "/article/" + (i % 6);
                textPayload = cleanTexts[i % cleanTexts.Length];
            }
            else if (r < badDomainRatio + multiTenantRatio + repeatRatio + 0.20)
            {
                host = cleanWhitelistedDomains[i % cleanWhitelistedDomains.Length];
                pathAndQuery = "/page/" + (i % 10);
                textPayload = cleanTexts[i % cleanTexts.Length];
            }
            else
            {
                host = $"unknown-site-{i % 90}.example";
                pathAndQuery = "/post/" + (i % 3);
                double tr = rng.NextDouble();
                if (tr < obfuscatedTextRatio)
                    textPayload = obfuscatedBadTexts[i % obfuscatedBadTexts.Length];
                else if (tr < obfuscatedTextRatio + 0.25)
                    textPayload = grayTexts[i % grayTexts.Length];
                else
                    textPayload = cleanTexts[i % cleanTexts.Length];
            }

            // L0.5 + L1 Unified Fast Access Gate
            var fast = fastGate.EvaluateUrlFast(host, pathAndQuery, activeIntensity);

            if (isMultiTenant &&
                string.Equals(fast.SourceStage, "L1_SiteReputationAllow", StringComparison.Ordinal))
            {
                multiTenantFastAllowViolations++;
            }

            if (fast.IsResolved)
            {
                if (fast.SourceStage.StartsWith("L05_", StringComparison.Ordinal))
                    l05CacheExit++;
                else
                    l1DnsExit++;

                if (fast.Directive == ActionDirective.Allow)
                    allowed++;
                else
                    blocked++;

                continue;
            }

            // L2 Algorithmic Text Scoring Engine
            var textAnalysis = textEngine.AnalyzeText(textPayload);
            if (textAnalysis.Zone == TextVerdictZone.BlackCertain)
            {
                l2Decided++;
                blocked++;
                fastGate.RecordVerdictFeedback(
                    host,
                    pathAndQuery,
                    ActionDirective.BlockConnection,
                    activeIntensity,
                    ComputeCostTier.L2DomText,
                    ContentVolatility.SemiStatic,
                    textAnalysis.RiskScore);
            }
            else if (textAnalysis.Zone == TextVerdictZone.WhiteClean)
            {
                l2Decided++;
                allowed++;
                fastGate.RecordVerdictFeedback(
                    host,
                    pathAndQuery,
                    ActionDirective.Allow,
                    activeIntensity,
                    ComputeCostTier.L2DomText,
                    ContentVolatility.SemiStatic,
                    textAnalysis.RiskScore);
            }
            else
            {
                // GrayDoubt -> Escalated to L4 AI
                l4AiEscalated++;
                bool aiBlock = activeIntensity >= 60 || textAnalysis.RiskScore >= coordinator.Current.Halachic.TextBlockThreshold0To1;
                ActionDirective aiDirective = aiBlock ? ActionDirective.BlockConnection : ActionDirective.Allow;
                if (aiBlock) blocked++; else allowed++;

                fastGate.RecordVerdictFeedback(
                    host,
                    pathAndQuery,
                    aiDirective,
                    activeIntensity,
                    ComputeCostTier.L4OnnxText,
                    ContentVolatility.SemiStatic,
                    textAnalysis.RiskScore);
            }

            if ((i & 63) == 63)
                clockUnix += 301u; // Advance 5-minute spread window periodically for realistic reputation accumulation
        }

        sw.Stop();
        return new FunnelSimulationMetrics(
            TotalRequests: totalRequests,
            L0TrustBypassCount: l0Bypass,
            L1DnsExitCount: l1DnsExit,
            L05CacheExitCount: l05CacheExit,
            L2TextDecidedCount: l2Decided,
            L4AiEscalatedCount: l4AiEscalated,
            BlockedCount: blocked,
            AllowedCount: allowed,
            MultiTenantFastAllowViolations: multiTenantFastAllowViolations,
            ElapsedMs: sw.Elapsed.TotalMilliseconds);
    }

    // =========================================================================
    // SECTION A: FULL 0..100 HALACHIC INTENSITY POLICY MATRIX (108 TEST CASES)
    // =========================================================================

    [Theory]
    [InlineData(0)]   [InlineData(1)]   [InlineData(2)]   [InlineData(3)]   [InlineData(4)]
    [InlineData(5)]   [InlineData(6)]   [InlineData(7)]   [InlineData(8)]   [InlineData(9)]
    [InlineData(10)]  [InlineData(11)]  [InlineData(12)]  [InlineData(13)]  [InlineData(14)]
    [InlineData(15)]  [InlineData(16)]  [InlineData(17)]  [InlineData(18)]  [InlineData(19)]
    [InlineData(20)]  [InlineData(21)]  [InlineData(22)]  [InlineData(23)]  [InlineData(24)]
    [InlineData(25)]  [InlineData(26)]  [InlineData(27)]  [InlineData(28)]  [InlineData(29)]
    [InlineData(30)]  [InlineData(31)]  [InlineData(32)]  [InlineData(33)]  [InlineData(34)]
    [InlineData(35)]  [InlineData(36)]  [InlineData(37)]  [InlineData(38)]  [InlineData(39)]
    [InlineData(40)]  [InlineData(41)]  [InlineData(42)]  [InlineData(43)]  [InlineData(44)]
    [InlineData(45)]  [InlineData(46)]  [InlineData(47)]  [InlineData(48)]  [InlineData(49)]
    [InlineData(50)]  [InlineData(51)]  [InlineData(52)]  [InlineData(53)]  [InlineData(54)]
    [InlineData(55)]  [InlineData(56)]  [InlineData(57)]  [InlineData(58)]  [InlineData(59)]
    [InlineData(60)]  [InlineData(61)]  [InlineData(62)]  [InlineData(63)]  [InlineData(64)]
    [InlineData(65)]  [InlineData(66)]  [InlineData(67)]  [InlineData(68)]  [InlineData(69)]
    [InlineData(70)]  [InlineData(71)]  [InlineData(72)]  [InlineData(73)]  [InlineData(74)]
    [InlineData(75)]  [InlineData(76)]  [InlineData(77)]  [InlineData(78)]  [InlineData(79)]
    [InlineData(80)]  [InlineData(81)]  [InlineData(82)]  [InlineData(83)]  [InlineData(84)]
    [InlineData(85)]  [InlineData(86)]  [InlineData(87)]  [InlineData(88)]  [InlineData(89)]
    [InlineData(90)]  [InlineData(91)]  [InlineData(92)]  [InlineData(93)]  [InlineData(94)]
    [InlineData(95)]  [InlineData(96)]  [InlineData(97)]  [InlineData(98)]  [InlineData(99)]
    [InlineData(100)]
    public void R1_05_PolicyMatrix_All101Intensities_ValidTierMappingAndMonotonicStrictness(int intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var expectedTier = ExpectedTierForIntensity(intensity);

        Assert.Equal((double)intensity, snap.Intensity);
        Assert.False(snap.WasClamped);
        Assert.Equal(expectedTier, snap.Halachic.Tier);
        Assert.Equal(expectedTier, HalachicModestyProfile.ResolveTier(intensity));
        Assert.Equal(expectedTier, snap.Dns.Tier);
        Assert.Equal((byte)expectedTier, SiteReputationStore.MapIntensityToTier((byte)intensity));

        // Valid calibrated parameter bounds
        Assert.InRange(snap.VisionModelBlockThreshold0To1, 0.105, 0.880);
        Assert.InRange(snap.Halachic.TextBlockThreshold0To1, 0.45, 0.85);
        Assert.InRange(snap.Dns.DomainBlockLikelihoodThreshold, 0.25, 0.90);
        Assert.InRange(snap.Dns.SinkholeTtlSeconds, 60, 300);
        Assert.InRange(snap.Dom.BlurRadiusPx, 0, 32);
        Assert.InRange(snap.VideoSampling.FrameSampleCount, 1, 4);
        Assert.False(string.IsNullOrWhiteSpace(snap.CatalogOnlySwimwearAction));
        Assert.False(string.IsNullOrWhiteSpace(snap.ModestWomenPolicy));
        Assert.False(string.IsNullOrWhiteSpace(snap.CrowdTilingMode));

        // Tier-gated policy switches
        Assert.Equal(expectedTier >= HalachicTier.FamilyProtected, snap.Dns.StrictSafeSearchEnforced);
        Assert.Equal(expectedTier >= HalachicTier.ReligiousNational, snap.Dns.BlockShortFormVideoDomains);
        Assert.Equal(expectedTier >= HalachicTier.HarediMehadrin, snap.Dns.BlockUnverifiedMediaCdn);
        Assert.Equal(expectedTier >= HalachicTier.MehadrinAbsolute, snap.Dns.WhitelistOnlyMode);
        Assert.Equal(expectedTier >= HalachicTier.HarediMehadrin, snap.Ai.DenyBiasOnGrayZone);
        Assert.Equal(expectedTier >= HalachicTier.MehadrinAbsolute, snap.Dom.WhitelistOnlyMedia);

        // Strict monotonicity relative to intensity - 1
        if (intensity > 0)
        {
            var prev = UnifiedPolicySnapshot.Create(intensity - 1);

            Assert.True(snap.Halachic.Tier >= prev.Halachic.Tier,
                $"Tier regressed at intensity {intensity}: {snap.Halachic.Tier} < {prev.Halachic.Tier}");
            Assert.True(snap.VisionModelBlockThreshold0To1 <= prev.VisionModelBlockThreshold0To1,
                $"Vision threshold regressed at {intensity}: {snap.VisionModelBlockThreshold0To1} > {prev.VisionModelBlockThreshold0To1}");
            Assert.True(snap.Halachic.TextBlockThreshold0To1 <= prev.Halachic.TextBlockThreshold0To1,
                $"Text threshold regressed at {intensity}: {snap.Halachic.TextBlockThreshold0To1} > {prev.Halachic.TextBlockThreshold0To1}");
            Assert.True(snap.Dns.DomainBlockLikelihoodThreshold <= prev.Dns.DomainBlockLikelihoodThreshold,
                $"DNS likelihood threshold regressed at {intensity}");
            Assert.True(snap.Dns.SinkholeTtlSeconds >= prev.Dns.SinkholeTtlSeconds,
                $"Sinkhole TTL regressed at {intensity}");
            Assert.True(snap.Dom.ImageAction >= prev.Dom.ImageAction,
                $"DOM ImageAction regressed at {intensity}");
            Assert.True(snap.Dom.VideoAction >= prev.Dom.VideoAction,
                $"DOM VideoAction regressed at {intensity}");
            Assert.True(snap.Dom.VideoIframeAction >= prev.Dom.VideoIframeAction,
                $"DOM VideoIframeAction regressed at {intensity}");
            Assert.True(snap.Dom.BlurRadiusPx >= prev.Dom.BlurRadiusPx,
                $"DOM BlurRadiusPx regressed at {intensity}");
            Assert.True(snap.Ai.PageBlockThreshold <= prev.Ai.PageBlockThreshold,
                $"AI PageBlockThreshold regressed at {intensity}");
            Assert.True(snap.Ai.ObjectBlockThreshold <= prev.Ai.ObjectBlockThreshold,
                $"AI ObjectBlockThreshold regressed at {intensity}");
            Assert.True(snap.PixelHeuristics.SkinRatioBlock <= prev.PixelHeuristics.SkinRatioBlock,
                $"Pixel SkinRatioBlock regressed at {intensity}");
            Assert.True(snap.VideoSampling.FrameSampleCount >= prev.VideoSampling.FrameSampleCount,
                $"Video FrameSampleCount regressed at {intensity}");
            Assert.Equal(prev.Halachic.BlockedVisionClassMask,
                (byte)(prev.Halachic.BlockedVisionClassMask & snap.Halachic.BlockedVisionClassMask));
        }
    }

    [Theory]
    [InlineData(-50.0, 0.0, true)]
    [InlineData(-0.01, 0.0, true)]
    [InlineData(100.01, 100.0, true)]
    [InlineData(999.0, 100.0, true)]
    [InlineData(double.NaN, 50.0, true)]
    public void R1_05_PolicyMatrix_ClampingAndNaNSafety_FailSafeDefaults(
        double rawInput,
        double expectedIntensity,
        bool expectedClamped)
    {
        var snap = UnifiedPolicySnapshot.Create(rawInput);

        Assert.Equal(expectedIntensity, snap.Intensity);
        Assert.Equal(expectedClamped, snap.WasClamped);
        Assert.Equal(ExpectedTierForIntensity((int)expectedIntensity), snap.Halachic.Tier);
    }

    [Fact]
    public void R1_05_PolicyMatrix_SnapshotCreation_LatencyAndAllocationsBenchmark()
    {
        int cursor = 0;
        var (p50, p95, p99, mean) = MeasureLatencyUs(() =>
        {
            var s = UnifiedPolicySnapshot.Create(cursor++ % 101);
            Assert.InRange(s.Intensity, 0.0, 100.0);
        }, warmup: 50, iterations: 1010);

        int allocCursor = 0;
        double bytesPerOp = MeasureBytesPerOp(() =>
        {
            _ = UnifiedPolicySnapshot.Create(allocCursor++ % 101);
        }, warmup: 30, iterations: 505);

        RecordTelemetry("R1_05_PolicyMatrix_Bench", "UnifiedPolicySnapshot_Create_P50", p50, "us", "Full 0..100 sweep");
        RecordTelemetry("R1_05_PolicyMatrix_Bench", "UnifiedPolicySnapshot_Create_P95", p95, "us", "Full 0..100 sweep");
        RecordTelemetry("R1_05_PolicyMatrix_Bench", "UnifiedPolicySnapshot_Create_P99", p99, "us", "Full 0..100 sweep");
        RecordTelemetry("R1_05_PolicyMatrix_Bench", "UnifiedPolicySnapshot_Create_Mean", mean, "us", "Full 0..100 sweep");
        RecordTelemetry("R1_05_PolicyMatrix_Bench", "UnifiedPolicySnapshot_Create_Alloc", bytesPerOp, "B/op", "Snapshot record allocation");

        Assert.True(p95 < 1500.0, $"UnifiedPolicySnapshot.Create P95 too slow: {p95:F2}us");
        Assert.True(bytesPerOp < 4096.0, $"UnifiedPolicySnapshot.Create allocation too high: {bytesPerOp:F1}B/op");
    }

    [Fact]
    public void R1_05_PolicyMatrix_CoordinatorAtomicUpdateAndVersionMonotonicity()
    {
        var coordinator = new UnifiedPolicyCoordinator(initialIntensity: 0.0);
        var observedVersions = new List<long>();
        coordinator.PolicyChanged += snap => observedVersions.Add(snap.Version);

        double[] tierMidpoints = [5.0, 22.0, 37.0, 50.0, 67.0, 82.0, 95.0];
        long prevVersion = coordinator.Version;
        Assert.Equal(1L, prevVersion);

        foreach (double level in tierMidpoints)
        {
            var updated = coordinator.UpdateIntensity(level);
            Assert.True(updated.Version > prevVersion, "Coordinator version must strictly increase.");
            Assert.Equal(updated.Version, coordinator.Version);
            Assert.Equal(level, coordinator.Current.Intensity);
            prevVersion = updated.Version;
        }

        Assert.Equal(tierMidpoints.Length, observedVersions.Count);

        var (readP50, readP95, _, _) = MeasureLatencyUs(() =>
        {
            var cur = coordinator.Current;
            Assert.Equal(95.0, cur.Intensity);
        }, warmup: 50, iterations: 1000);

        double readBytes = MeasureBytesPerOp(() =>
        {
            _ = coordinator.Current.VisionModelBlockThreshold0To1;
        }, warmup: 50, iterations: 1000);

        RecordTelemetry("R1_05_Coordinator_Read", "UnifiedPolicyCoordinator_Current_P50", readP50, "us", "Lock-free Volatile.Read");
        RecordTelemetry("R1_05_Coordinator_Read", "UnifiedPolicyCoordinator_Current_Alloc", readBytes, "B/op", "Zero-alloc hot read");

        Assert.True(readP95 < 500.0, $"Coordinator Current read P95 too slow: {readP95:F2}us");
        Assert.True(readBytes < 64.0, $"Coordinator Current read should be near zero-alloc, got {readBytes:F1}B/op");
    }

    // =========================================================================
    // SECTION B: TRUSTCLASSIFIER CROSS-PLATFORM RULES, PINNING & LATENCY (67 TEST CASES)
    // =========================================================================

    [Theory]
    // Windows valid signed paths
    [InlineData(@"c:\windows\system32\", @"C:\Windows\System32\svchost.exe", true, true)]
    [InlineData(@"c:\windows\system32\", @"C:\Windows\System32\wuauclt.exe", true, true)]
    [InlineData(@"c:\windows\system32", @"C:\Windows\System32\services.exe", true, true)]
    [InlineData(@"c:\windows\system32\", @"C:/Windows/System32/lsass.exe", true, true)]
    [InlineData(@"c:\program files\microsoft\", @"C:\Program Files\Microsoft\Update\updater.exe", true, true)]
    [InlineData(@"c:\program files\windows defender\", @"C:\Program Files\Windows Defender\MsMpEng.exe", true, true)]
    [InlineData(@"c:\program files (x86)\magen\", @"C:\Program Files (x86)\Magen\Magen.Core.exe", true, true)]
    [InlineData(@"c:\windows\syswow64\", @"C:\Windows\SysWOW64\svchost.exe", true, true)]
    // Windows sibling-directory boundary evasion (INT-08) -> MUST NOT match
    [InlineData(@"c:\windows\system32", @"C:\Windows\System32_evil\payload.exe", true, false)]
    [InlineData(@"c:\windows\system32", @"C:\Windows\System32.bak\fake.exe", true, false)]
    [InlineData(@"c:\program files\magen", @"C:\Program Files\Magen_fake\trojan.exe", true, false)]
    [InlineData(@"c:\windows\syswow64", @"C:\Windows\SysWOW64X\dropper.exe", true, false)]
    // Linux / POSIX valid signed paths
    [InlineData("/usr/bin/", "/usr/bin/systemd-resolved", true, true)]
    [InlineData("/usr/sbin/", "/usr/sbin/NetworkManager", true, true)]
    [InlineData("/usr/lib/systemd/", "/usr/lib/systemd/systemd-timesyncd", true, true)]
    [InlineData("/opt/magen/", "/opt/magen/magen-core", true, true)]
    [InlineData("/usr/local/bin", "/usr/local/bin/update-agent", true, true)]
    [InlineData("/var/lib/snapd/", "/var/lib/snapd/snap-confine", true, true)]
    // Linux sibling-directory boundary evasion -> MUST NOT match
    [InlineData("/usr/bin", "/usr/bin_evil/backdoor", true, false)]
    [InlineData("/opt/magen", "/opt/magen2/rogue", true, false)]
    // Unsigned binaries under trusted paths -> MUST fail-safe to InspectFull
    [InlineData(@"c:\windows\system32\", @"C:\Windows\System32\unsigned_svc.exe", false, false)]
    [InlineData(@"c:\program files\magen\", @"C:\Program Files\Magen\tampered.exe", false, false)]
    [InlineData("/usr/bin/", "/usr/bin/unsigned-daemon", false, false)]
    [InlineData("/opt/magen/", "/opt/magen/unsigned-agent", false, false)]
    public void R1_05_TrustClassifier_CrossPlatformPathPrefixRules(
        string rulePrefix,
        string imagePath,
        bool signed,
        bool expectedTrusted)
    {
        var provider = new FakeProcessReputationProvider();
        provider.Register(500, imagePath, isSigned: signed, publisher: "Trusted Publisher");

        var policy = new TrustPolicyDocument(
            Rules:
            [
                new TrustRule("path-rule", TrustRuleMatchType.PathPrefix, rulePrefix, TrafficTrust.TrustedSystem, RequireSignature: true)
            ],
            TrustEnabled: true);

        var classifier = new TrustClassifier(provider, policy, getProcessStartTimeUtcTicks: _ => 100_000L);
        var decision = classifier.Classify(500, nowTicks: 200_000L);

        if (expectedTrusted)
        {
            Assert.Equal(TrafficTrust.TrustedSystem, decision.Trust);
            Assert.Equal(TrustAction.BypassDeepInspection, decision.Action);
            Assert.Equal("path-rule", decision.RuleId);
        }
        else
        {
            Assert.Equal(TrafficTrust.Unknown, decision.Trust);
            Assert.Equal(TrustAction.InspectFull, decision.Action);
            if (!signed)
            {
                Assert.StartsWith("unsigned:", decision.Detail, StringComparison.Ordinal);
            }
        }
    }

    [Theory]
    // All 10 pinned browsers (Windows + Linux paths) MUST NEVER bypass MITM even if signed under trusted prefix
    [InlineData(@"C:\Windows\System32\chrome.exe", "browser-pinned:")]
    [InlineData(@"C:\Windows\System32\msedge.exe", "browser-pinned:")]
    [InlineData(@"C:\Windows\System32\firefox.exe", "browser-pinned:")]
    [InlineData(@"C:\Windows\System32\brave.exe", "browser-pinned:")]
    [InlineData(@"C:\Windows\System32\opera.exe", "browser-pinned:")]
    [InlineData(@"C:\Windows\System32\vivaldi.exe", "browser-pinned:")]
    [InlineData(@"C:\Windows\System32\arc.exe", "browser-pinned:")]
    [InlineData(@"C:\Windows\System32\tor.exe", "browser-pinned:")]
    [InlineData("/usr/bin/waterfox.exe", "browser-pinned:")]
    [InlineData("/usr/bin/librewolf.exe", "browser-pinned:")]
    // All 12 Microsoft-signed dual-use LOLBins MUST NEVER bypass MITM ([R08-P1-02])
    [InlineData(@"C:\Windows\System32\curl.exe", "lolbin-pinned:")]
    [InlineData(@"C:\Windows\System32\powershell.exe", "lolbin-pinned:")]
    [InlineData(@"C:\Windows\System32\pwsh.exe", "lolbin-pinned:")]
    [InlineData(@"C:\Windows\System32\certutil.exe", "lolbin-pinned:")]
    [InlineData(@"C:\Windows\System32\bitsadmin.exe", "lolbin-pinned:")]
    [InlineData(@"C:\Windows\System32\mshta.exe", "lolbin-pinned:")]
    [InlineData(@"C:\Windows\System32\rundll32.exe", "lolbin-pinned:")]
    [InlineData(@"C:\Windows\System32\regsvr32.exe", "lolbin-pinned:")]
    [InlineData(@"C:\Windows\System32\winget.exe", "lolbin-pinned:")]
    [InlineData(@"C:\Windows\System32\wsl.exe", "lolbin-pinned:")]
    [InlineData(@"C:\Windows\System32\wslhost.exe", "lolbin-pinned:")]
    [InlineData(@"C:\Windows\System32\hh.exe", "lolbin-pinned:")]
    public void R1_05_TrustClassifier_BrowserAndLolBinPinning_NeverBypassMitm(
        string imagePath,
        string expectedRulePrefix)
    {
        var provider = new FakeProcessReputationProvider();
        provider.Register(600, imagePath, isSigned: true, publisher: "Microsoft Windows");

        var policy = new TrustPolicyDocument(
            Rules:
            [
                new TrustRule("sys-win", TrustRuleMatchType.PathPrefix, @"c:\windows\system32\", TrafficTrust.TrustedSystem, RequireSignature: true),
                new TrustRule("sys-lin", TrustRuleMatchType.PathPrefix, "/usr/bin/", TrafficTrust.TrustedSystem, RequireSignature: true)
            ],
            TrustEnabled: true);

        var classifier = new TrustClassifier(provider, policy, getProcessStartTimeUtcTicks: _ => 100_000L);
        var decision = classifier.Classify(600, nowTicks: 200_000L);

        Assert.Equal(TrafficTrust.UntrustedWeb, decision.Trust);
        Assert.Equal(TrustAction.InspectFull, decision.Action);
        Assert.StartsWith(expectedRulePrefix, decision.RuleId, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\blocked-tool.exe", "Microsoft Windows", TrustRuleMatchType.FileNameExact, "blocked-tool.exe")]
    [InlineData(@"C:\Windows\System32\vpn-tunnel.exe", "Rogue VPN Corp", TrustRuleMatchType.PublisherExact, "Rogue VPN Corp")]
    [InlineData(@"C:\Windows\System32\sub\proxy.exe", "Microsoft Windows", TrustRuleMatchType.PathPrefix, @"c:\windows\system32\sub\")]
    [InlineData(@"C:\Program Files\App\tor-bridge.exe", "Anon Foundation", TrustRuleMatchType.FileNameExact, "tor-bridge.exe")]
    [InlineData(@"C:\Program Files\App\untrusted.exe", "Blocked Publisher LLC", TrustRuleMatchType.PublisherExact, "blocked publisher llc")]
    [InlineData(@"C:\Users\Public\bypass\client.exe", "Signed Vendor", TrustRuleMatchType.PathPrefix, @"c:\users\public\bypass\")]
    [InlineData("/usr/bin/tor-proxy", "Linux Distro", TrustRuleMatchType.FileNameExact, "tor-proxy")]
    [InlineData("/usr/bin/stealth-vpn", "Stealth Corp", TrustRuleMatchType.PublisherExact, "Stealth Corp")]
    [InlineData("/opt/banned/daemon", "Trusted Vendor", TrustRuleMatchType.PathPrefix, "/opt/banned/")]
    [InlineData(@"C:\Program Files\Google\Chrome\Application\chrome.exe", "Google LLC", TrustRuleMatchType.FileNameExact, "chrome.exe")]
    [InlineData(@"C:\Windows\System32\curl.exe", "Microsoft Windows", TrustRuleMatchType.FileNameExact, "curl.exe")]
    [InlineData("/usr/local/bin/evil-proxy", "Evil Inc", TrustRuleMatchType.PublisherExact, "Evil Inc")]
    public void R1_05_TrustClassifier_PolicyBlockedPrecedence_OverridesTrustedAndKnownRules(
        string imagePath,
        string publisher,
        TrustRuleMatchType blockMatchType,
        string blockPattern)
    {
        var provider = new FakeProcessReputationProvider();
        provider.Register(700, imagePath, isSigned: true, publisher: publisher);

        // Intentionally place TrustedSystem/KnownApplication rules BEFORE PolicyBlocked
        // to verify Pass-1 PolicyBlocked precedence (INT-04).
        var policy = new TrustPolicyDocument(
            Rules:
            [
                new TrustRule("allow-win", TrustRuleMatchType.PathPrefix, @"c:\", TrafficTrust.TrustedSystem, RequireSignature: false),
                new TrustRule("allow-lin", TrustRuleMatchType.PathPrefix, "/", TrafficTrust.KnownApplication, RequireSignature: false),
                new TrustRule("deny-rule", blockMatchType, blockPattern, TrafficTrust.PolicyBlocked, RequireSignature: false)
            ],
            TrustEnabled: true);

        var classifier = new TrustClassifier(provider, policy, getProcessStartTimeUtcTicks: _ => 100_000L);
        var decision = classifier.Classify(700, nowTicks: 200_000L);

        Assert.Equal(TrafficTrust.PolicyBlocked, decision.Trust);
        Assert.Equal(TrustAction.Block, decision.Action);
        Assert.Equal("deny-rule", decision.RuleId);
    }

    [Theory]
    [InlineData(0u, true, @"C:\Windows\System32\svchost.exe", true, false, TrafficTrust.Unknown, TrustAction.InspectFull)]
    [InlineData(801u, false, @"C:\Windows\System32\svchost.exe", true, false, TrafficTrust.Unknown, TrustAction.InspectFull)]
    [InlineData(802u, true, null, true, false, TrafficTrust.Unknown, TrustAction.InspectFull)]
    [InlineData(803u, true, "", true, false, TrafficTrust.Unknown, TrustAction.InspectFull)]
    [InlineData(804u, true, "   ", true, false, TrafficTrust.Unknown, TrustAction.InspectFull)]
    [InlineData(805u, true, @"C:\Windows\System32\svchost.exe", false, false, TrafficTrust.Unknown, TrustAction.InspectFull)]
    [InlineData(806u, true, @"C:\Windows\System32\svchost.exe", null, false, TrafficTrust.Unknown, TrustAction.InspectFull)]
    [InlineData(807u, true, @"C:\Windows\System32\svchost.exe", true, true, TrafficTrust.Unknown, TrustAction.InspectFull)]
    public void R1_05_TrustClassifier_FailSafeEdgeCases(
        uint pid,
        bool trustEnabled,
        string? imagePath,
        bool? sigValid,
        bool throwOnPath,
        TrafficTrust expectedTrust,
        TrustAction expectedAction)
    {
        var provider = new FakeProcessReputationProvider();
        provider.Register(pid, imagePath, isSigned: sigValid, publisher: "Microsoft Windows", throwOnPath: throwOnPath);

        var policy = new TrustPolicyDocument(
            Rules:
            [
                new TrustRule("sys-win", TrustRuleMatchType.PathPrefix, @"c:\windows\system32\", TrafficTrust.TrustedSystem, RequireSignature: true)
            ],
            TrustEnabled: trustEnabled);

        var classifier = new TrustClassifier(provider, policy, getProcessStartTimeUtcTicks: _ => 100_000L);
        var decision = classifier.Classify(pid, nowTicks: 200_000L);

        Assert.Equal(expectedTrust, decision.Trust);
        Assert.Equal(expectedAction, decision.Action);
    }

    [Fact]
    public void R1_05_TrustClassifier_CacheHitAndColdLookup_LatencyAndAllocationsBenchmark()
    {
        var provider = new FakeProcessReputationProvider();
        provider.Register(901, @"C:\Windows\System32\svchost.exe", isSigned: true, publisher: "Microsoft Windows");
        provider.Register(902, @"C:\Program Files\Google\Chrome\Application\chrome.exe", isSigned: true, publisher: "Google LLC");

        var policy = new TrustPolicyDocument(
            Rules:
            [
                new TrustRule("sys-win", TrustRuleMatchType.PathPrefix, @"c:\windows\system32\", TrafficTrust.TrustedSystem, RequireSignature: true),
                new TrustRule("chrome-pin", TrustRuleMatchType.FileNameExact, "chrome.exe", TrafficTrust.UntrustedWeb, RequireSignature: false)
            ],
            TrustEnabled: true);

        long startTick = 639_000_000_000_000_000L;
        long nowTick = startTick + 1_000L;
        var classifier = new TrustClassifier(provider, policy, getProcessStartTimeUtcTicks: pid => startTick + pid);

        // Prime cache
        Assert.Equal(TrustAction.BypassDeepInspection, classifier.Classify(901, nowTick).Action);
        Assert.Equal(TrustAction.InspectFull, classifier.Classify(902, nowTick).Action);

        var (hitP50, hitP95, hitP99, _) = MeasureLatencyUs(() =>
        {
            var d = classifier.Classify(901, nowTick);
            Assert.Equal(TrafficTrust.TrustedSystem, d.Trust);
        }, warmup: 100, iterations: 2000);

        double hitBytes = MeasureBytesPerOp(() =>
        {
            _ = classifier.Classify(901, nowTick);
        }, warmup: 100, iterations: 2000);

        // Cold lookup benchmark (varying start time simulates distinct PID generations / anti-PID-reuse)
        long coldGen = startTick;
        var coldClassifier = new TrustClassifier(provider, policy, getProcessStartTimeUtcTicks: _ => ++coldGen);
        var (coldP50, coldP95, _, _) = MeasureLatencyUs(() =>
        {
            var d = coldClassifier.Classify(901, nowTick);
            Assert.Equal(TrafficTrust.TrustedSystem, d.Trust);
        }, warmup: 50, iterations: 500);

        RecordTelemetry("R1_05_TrustClassifier_Bench", "TrustClassifier_CacheHit_P50", hitP50, "us", "L0 RAM cache hit (pid,startTime)");
        RecordTelemetry("R1_05_TrustClassifier_Bench", "TrustClassifier_CacheHit_P95", hitP95, "us", "L0 RAM cache hit (pid,startTime)");
        RecordTelemetry("R1_05_TrustClassifier_Bench", "TrustClassifier_CacheHit_P99", hitP99, "us", "L0 RAM cache hit (pid,startTime)");
        RecordTelemetry("R1_05_TrustClassifier_Bench", "TrustClassifier_CacheHit_Alloc", hitBytes, "B/op", "L0 RAM cache hit allocation");
        RecordTelemetry("R1_05_TrustClassifier_Bench", "TrustClassifier_ColdEval_P50", coldP50, "us", "Cold rule evaluation + cache insert");
        RecordTelemetry("R1_05_TrustClassifier_Bench", "TrustClassifier_ColdEval_P95", coldP95, "us", "Cold rule evaluation + cache insert");

        Assert.True(hitP95 < 25.0, $"TrustClassifier cache hit P95 too slow: {hitP95:F2}us");
        Assert.True(hitBytes < 128.0, $"TrustClassifier cache hit allocation too high: {hitBytes:F1}B/op");
    }

    // =========================================================================
    // SECTION C: MULTI-LAYER FUNNEL ECONOMICS & END-TO-END SIMULATIONS (60 TEST CASES)
    // =========================================================================

    [Theory]
    // 7 Halachic tiers x 5 distinct traffic profiles (500..2,000 requests per session) = 35 rows
    // Profile 1: Typical Family Mix (15% bad, 40% repeat, 15% multi-tenant, 10% obfuscated)
    [InlineData(5,  600, 0.15, 0.40, 0.15, 0.10)]
    [InlineData(22, 600, 0.15, 0.40, 0.15, 0.10)]
    [InlineData(37, 600, 0.15, 0.40, 0.15, 0.10)]
    [InlineData(50, 800, 0.15, 0.40, 0.15, 0.10)]
    [InlineData(67, 600, 0.15, 0.40, 0.15, 0.10)]
    [InlineData(82, 600, 0.15, 0.40, 0.15, 0.10)]
    [InlineData(95, 600, 0.15, 0.40, 0.15, 0.10)]
    // Profile 2: Heavy Repeat & Warm-Cache Session (5% bad, 65% repeat, 10% multi-tenant, 5% obfuscated)
    [InlineData(5,  700, 0.05, 0.65, 0.10, 0.05)]
    [InlineData(22, 700, 0.05, 0.65, 0.10, 0.05)]
    [InlineData(37, 700, 0.05, 0.65, 0.10, 0.05)]
    [InlineData(50, 1000, 0.05, 0.65, 0.10, 0.05)]
    [InlineData(67, 700, 0.05, 0.65, 0.10, 0.05)]
    [InlineData(82, 700, 0.05, 0.65, 0.10, 0.05)]
    [InlineData(95, 700, 0.05, 0.65, 0.10, 0.05)]
    // Profile 3: Adversarial Obfuscation & Bad-Domain Burst (40% bad, 15% repeat, 15% multi-tenant, 45% obfuscated)
    [InlineData(5,  500, 0.40, 0.15, 0.15, 0.45)]
    [InlineData(22, 500, 0.40, 0.15, 0.15, 0.45)]
    [InlineData(37, 500, 0.40, 0.15, 0.15, 0.45)]
    [InlineData(50, 800, 0.40, 0.15, 0.15, 0.45)]
    [InlineData(67, 500, 0.40, 0.15, 0.15, 0.45)]
    [InlineData(82, 500, 0.40, 0.15, 0.15, 0.45)]
    [InlineData(95, 500, 0.40, 0.15, 0.15, 0.45)]
    // Profile 4: Multi-Tenant CDN Heavy Cloud Workload (10% bad, 20% repeat, 45% multi-tenant, 15% obfuscated)
    [InlineData(5,  600, 0.10, 0.20, 0.45, 0.15)]
    [InlineData(22, 600, 0.10, 0.20, 0.45, 0.15)]
    [InlineData(37, 600, 0.10, 0.20, 0.45, 0.15)]
    [InlineData(50, 900, 0.10, 0.20, 0.45, 0.15)]
    [InlineData(67, 600, 0.10, 0.20, 0.45, 0.15)]
    [InlineData(82, 600, 0.10, 0.20, 0.45, 0.15)]
    [InlineData(95, 600, 0.10, 0.20, 0.45, 0.15)]
    // Profile 5: High-Volume 1,500..2,000 Request Mixed Endurance Sessions
    [InlineData(5,  1500, 0.20, 0.35, 0.15, 0.20)]
    [InlineData(22, 1500, 0.20, 0.35, 0.15, 0.20)]
    [InlineData(37, 1500, 0.20, 0.35, 0.15, 0.20)]
    [InlineData(50, 2000, 0.20, 0.35, 0.15, 0.20)]
    [InlineData(67, 1500, 0.20, 0.35, 0.15, 0.20)]
    [InlineData(82, 1500, 0.20, 0.35, 0.15, 0.20)]
    [InlineData(95, 2000, 0.20, 0.35, 0.15, 0.20)]
    public void R1_05_Funnel_SevenHalachicTiers_MixedTrafficSimulation(
        int intensity,
        int sessionRequests,
        double badDomainRatio,
        double repeatRatio,
        double multiTenantRatio,
        double obfuscatedTextRatio)
    {
        int seed = 10_000 + intensity * 37 + sessionRequests;
        var m = RunMixedTrafficFunnelSimulation(
            intensity,
            sessionRequests,
            badDomainRatio,
            repeatRatio,
            multiTenantRatio,
            obfuscatedTextRatio,
            seed);

        // Strict conservation across all funnel layers
        int accounted = m.L0TrustBypassCount + m.L1DnsExitCount + m.L05CacheExitCount + m.L2TextDecidedCount + m.L4AiEscalatedCount;
        Assert.Equal(sessionRequests, accounted);
        Assert.Equal(sessionRequests, m.BlockedCount + m.AllowedCount);

        // Multi-tenant CDNs must NEVER be granted domain-wide SiteReputation FastAllow
        Assert.Equal(0, m.MultiTenantFastAllowViolations);

        // Pre-AI Early-Exit must resolve the overwhelming majority of traffic before L4 AI
        Assert.True(m.PreAiEarlyExitPct >= 80.0,
            $"Pre-AI early-exit too low at intensity {intensity}: {m.PreAiEarlyExitPct:F2}%");

        // At Mehadrin Absolute (95), WhitelistOnlyMode resolves unknown domains at L1 DNS (zero L4 AI calls!)
        if (intensity >= 90)
        {
            Assert.Equal(0, m.L4AiEscalatedCount);
            Assert.Equal(100.0, m.PreAiEarlyExitPct);
        }
    }

    [Theory]
    [InlineData("d111111abcdef8.cloudfront.net", 10)]
    [InlineData("bucket.s3.amazonaws.com", 25)]
    [InlineData("storage.googleapis.com", 40)]
    [InlineData("cdn.jsdelivr.net", 50)]
    [InlineData("raw.githubusercontent.com", 50)]
    [InlineData("my-blog.pages.dev", 55)]
    [InlineData("demo-app.vercel.app", 60)]
    [InlineData("landing.netlify.app", 65)]
    [InlineData("docs.google.com", 70)]
    [InlineData("cdn.discordapp.com", 75)]
    [InlineData("paste.pastebin.com", 50)]
    [InlineData("my-site.wordpress.com", 30)]
    public void R1_05_Funnel_MultiTenantCdnGuard_NeverFastAllowAcrossIntensities(string cdnHost, byte intensity)
    {
        uint now = 1_760_000_000u;
        var repStore = new SiteReputationStore(() => now);
        Assert.True(SiteReputationStore.IsMultiTenantSharedHost(DomainVerdictEngine.Normalize(cdnHost)));

        for (int i = 0; i < 25; i++)
        {
            now += 310u;
            var snap = repStore.RecordObservationForIntensity(
                cdnHost,
                $"/tenant-{i}/clean-page",
                isSafe: true,
                ComputeCostTier.L4OnnxText,
                riskScore: 0.01,
                intensityBucket: intensity);
            Assert.NotEqual(SiteReputationState.FastAllow, snap.State);
        }

        var queried = repStore.GetReputationForIntensity(cdnHost, "/", intensity);
        Assert.NotEqual(SiteReputationState.FastAllow, queried.State);
    }

    [Theory]
    [InlineData(5, 50, "community-forum.example")]
    [InlineData(10, 35, "family-blog.example")]
    [InlineData(20, 65, "regional-news.example")]
    [InlineData(35, 70, "sports-daily.example")]
    [InlineData(50, 80, "tech-review.example")]
    [InlineData(65, 92, "culture-zine.example")]
    [InlineData(14, 15, "tier-boundary.example")]
    public void R1_05_Funnel_IntensityEscalation_InvalidatesLenientReputation(
        byte lenientIntensity,
        byte strictIntensity,
        string host)
    {
        uint now = 1_760_000_000u;
        var repStore = new SiteReputationStore(() => now);

        // Earn FastAllow at lenient intensity across distinct paths and time buckets
        SiteReputationSnapshot lenientSnap = default;
        for (int i = 0; i < 15; i++)
        {
            now += 310u;
            lenientSnap = repStore.RecordObservationForIntensity(
                host,
                "/",
                isSafe: true,
                ComputeCostTier.L4OnnxText,
                riskScore: 0.01,
                intensityBucket: lenientIntensity);
        }

        Assert.Equal(SiteReputationState.FastAllow, lenientSnap.State);

        // Escalating to a stricter Halachic tier MUST NOT inherit lenient FastAllow
        var strictSnap = repStore.GetReputationForIntensity(host, "/", strictIntensity);
        Assert.Equal(SiteReputationState.Graylist, strictSnap.State);
    }

    [Theory]
    [InlineData("search.example", "/search?q=torah&utm_source=email", "/search?q=porn&utm_source=email")]
    [InlineData("video.example", "/watch?v=AbCdEf12345&fbclid=xyz", "/watch?v=abcdef12345&fbclid=xyz")]
    [InlineData("catalog.example", "/results?k=modest&gclid=123", "/results?k=adult&gclid=123")]
    [InlineData("portal.example", "/s?query=history#top", "/s?query=explicit#bottom")]
    public void R1_05_Funnel_QueryStringIsolation_PreventsSearchCachePoisoning(
        string host,
        string cleanQuery,
        string badQuery)
    {
        uint now = 1_760_000_000u;
        using var diskStore = new ShardedDiskVerdictStore(
            directory: "ram-only-qs-r1-05",
            maxDiskBytes: 0,
            hotLruCapacity: 1024,
            nowUnixSeconds: () => now,
            enableEncryption: false);
        var repStore = new SiteReputationStore(() => now);
        using var radix = new RadixRuleSet();
        using var cache = new VerdictCache(256);
        using var dns = new DomainVerdictEngine(
            new SimpleSetMembershipFilter(Array.Empty<string>()),
            radix,
            cache,
            diskVerdictStore: diskStore,
            enableHeuristics: false);
        var gate = new UnifiedFastAccessGate(dns, diskStore, repStore);

        // Cache Allow verdict for cleanQuery
        gate.RecordVerdictFeedback(
            host,
            cleanQuery,
            ActionDirective.Allow,
            intensityBucket: 50,
            ComputeCostTier.L4OnnxText,
            ContentVolatility.Volatile,
            riskScore: 0.02);

        // Clean query hits L0.5 URL cache as Allow
        var cleanDecision = gate.EvaluateUrlFast(host, cleanQuery, activeIntensity: 50);
        Assert.True(cleanDecision.IsResolved);
        Assert.Equal(ActionDirective.Allow, cleanDecision.Directive);

        // Distinct semantic query (including case-sensitive video ID) MUST NOT hit the clean Allow cache!
        var badDecision = gate.EvaluateUrlFast(host, badQuery, activeIntensity: 50);
        Assert.False(badDecision.IsResolved);
    }

    [Fact]
    public void R1_05_Funnel_EndToEnd_2000Req_BenchmarkAndTelemetry()
    {
        var m = RunMixedTrafficFunnelSimulation(
            intensity: 50,
            totalRequests: 2000,
            badDomainRatio: 0.18,
            repeatRatio: 0.42,
            multiTenantRatio: 0.14,
            obfuscatedTextRatio: 0.15,
            seed: 20261203);

        double reqPerSec = m.ElapsedMs > 0.0 ? m.TotalRequests * 1000.0 / m.ElapsedMs : 0.0;
        double meanUsPerReq = m.ElapsedMs * 1000.0 / m.TotalRequests;

        RecordTelemetry("R1_05_Funnel_2000Req", "PreAI_EarlyExit_Pct", m.PreAiEarlyExitPct, "%", "Intensity=50 mixed 2000-req session");
        RecordTelemetry("R1_05_Funnel_2000Req", "AI_Call_Reduction_Pct", m.AiCallReductionPct, "%", "Intensity=50 L4 AI call reduction");
        RecordTelemetry("R1_05_Funnel_2000Req", "L0_TrustBypass_Pct", m.L0BypassPct, "%", "Signed OS background L0 bypass");
        RecordTelemetry("R1_05_Funnel_2000Req", "L05_L1_FastGate_Exit_Pct", m.L05L1FastGatePct, "%", "L0.5 cache + L1 DNS early exit");
        RecordTelemetry("R1_05_Funnel_2000Req", "L2_TextDecided_Pct", m.L2DecidedPct, "%", "L2 algorithmic Black/White exit");
        RecordTelemetry("R1_05_Funnel_2000Req", "EndToEnd_2000Req_Throughput", reqPerSec, "req/s", "Full L0->L0.5->L1->L2 funnel");
        RecordTelemetry("R1_05_Funnel_2000Req", "EndToEnd_Mean_Latency", meanUsPerReq, "us/req", "Mean per-request funnel latency");

        Assert.Equal(2000, m.L0TrustBypassCount + m.L1DnsExitCount + m.L05CacheExitCount + m.L2TextDecidedCount + m.L4AiEscalatedCount);
        Assert.Equal(0, m.MultiTenantFastAllowViolations);
        Assert.True(m.PreAiEarlyExitPct >= 88.0, $"Expected >=88% Pre-AI early exit, got {m.PreAiEarlyExitPct:F2}%");
        Assert.True(m.ElapsedMs < 2000.0, $"2000-request funnel simulation took too long: {m.ElapsedMs:F1}ms");
    }

    [Fact]
    public void R1_05_Funnel_All7Tiers_EconomicsComparisonTelemetry()
    {
        int[] canonicalTiers = [5, 22, 37, 50, 67, 82, 95];
        var blockCounts = new int[canonicalTiers.Length];

        for (int idx = 0; idx < canonicalTiers.Length; idx++)
        {
            int level = canonicalTiers[idx];
            var m = RunMixedTrafficFunnelSimulation(
                intensity: level,
                totalRequests: 1000,
                badDomainRatio: 0.16,
                repeatRatio: 0.40,
                multiTenantRatio: 0.14,
                obfuscatedTextRatio: 0.14,
                seed: 77777);

            blockCounts[idx] = m.BlockedCount;
            double blockPct = m.BlockedCount * 100.0 / m.TotalRequests;

            RecordTelemetry(
                $"R1_05_Tier{idx}_I{level}",
                "Tier_PreAI_EarlyExit_Pct",
                m.PreAiEarlyExitPct,
                "%",
                $"Tier={ExpectedTierForIntensity(level)} BlockedPct={blockPct:F1}% L0={m.L0TrustBypassCount} L1={m.L1DnsExitCount} L05={m.L05CacheExitCount} L2={m.L2TextDecidedCount} L4={m.L4AiEscalatedCount}");

            Assert.Equal(0, m.MultiTenantFastAllowViolations);
            Assert.True(m.PreAiEarlyExitPct >= 85.0, $"Tier {idx} (intensity {level}) Pre-AI exit too low: {m.PreAiEarlyExitPct:F2}%");
        }

        // Strictest Mehadrin tier (95) must block strictly more than BasicSafe (5) on identical mixed traffic
        Assert.True(blockCounts[^1] > blockCounts[0],
            $"Expected Mehadrin block count ({blockCounts[^1]}) > BasicSafe ({blockCounts[0]})");
    }
}
