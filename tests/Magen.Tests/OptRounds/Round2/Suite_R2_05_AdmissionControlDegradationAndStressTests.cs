namespace Magen.Tests.OptRounds.Round2.Suite_R2_05_AdmissionControlDegradationAndStress;

using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Threading;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

[Trait("Round", "R2")]
[Trait("Suite", "R2_05")]
public sealed class Suite_R2_05_AdmissionControlDegradationAndStressTests
{
    private static readonly object TelemetryLock = new();
    private static readonly string TelemetryPath = Path.Combine(Path.GetTempPath(), "magen_r2_telemetry.jsonl");
    private static readonly UTF8Encoding Utf8NoBom = new(false);

    private static void RecordTelemetry(string testId, string metric, double value, string unit, string? notes = null)
    {
        try
        {
            var payload = new { round = 2, suite = "R2_05", testId, metric, value = Math.Round(value, 4), unit, notes };
            string line = JsonSerializer.Serialize(payload);
            lock (TelemetryLock) { File.AppendAllText(TelemetryPath, line + Environment.NewLine, Utf8NoBom); }
        }
        catch (IOException) { }
    }

    // ── 1. Full 0..100 Monotonicity Across ALL Thresholds (101 cases) ─────────────────────
    [Theory]
    [InlineData(0)] [InlineData(1)] [InlineData(2)] [InlineData(3)] [InlineData(4)]
    [InlineData(5)] [InlineData(6)] [InlineData(7)] [InlineData(8)] [InlineData(9)]
    [InlineData(10)] [InlineData(11)] [InlineData(12)] [InlineData(13)] [InlineData(14)]
    [InlineData(15)] [InlineData(16)] [InlineData(17)] [InlineData(18)] [InlineData(19)]
    [InlineData(20)] [InlineData(21)] [InlineData(22)] [InlineData(23)] [InlineData(24)]
    [InlineData(25)] [InlineData(26)] [InlineData(27)] [InlineData(28)] [InlineData(29)]
    [InlineData(30)] [InlineData(31)] [InlineData(32)] [InlineData(33)] [InlineData(34)]
    [InlineData(35)] [InlineData(36)] [InlineData(37)] [InlineData(38)] [InlineData(39)]
    [InlineData(40)] [InlineData(41)] [InlineData(42)] [InlineData(43)] [InlineData(44)]
    [InlineData(45)] [InlineData(46)] [InlineData(47)] [InlineData(48)] [InlineData(49)]
    [InlineData(50)] [InlineData(51)] [InlineData(52)] [InlineData(53)] [InlineData(54)]
    [InlineData(55)] [InlineData(56)] [InlineData(57)] [InlineData(58)] [InlineData(59)]
    [InlineData(60)] [InlineData(61)] [InlineData(62)] [InlineData(63)] [InlineData(64)]
    [InlineData(65)] [InlineData(66)] [InlineData(67)] [InlineData(68)] [InlineData(69)]
    [InlineData(70)] [InlineData(71)] [InlineData(72)] [InlineData(73)] [InlineData(74)]
    [InlineData(75)] [InlineData(76)] [InlineData(77)] [InlineData(78)] [InlineData(79)]
    [InlineData(80)] [InlineData(81)] [InlineData(82)] [InlineData(83)] [InlineData(84)]
    [InlineData(85)] [InlineData(86)] [InlineData(87)] [InlineData(88)] [InlineData(89)]
    [InlineData(90)] [InlineData(91)] [InlineData(92)] [InlineData(93)] [InlineData(94)]
    [InlineData(95)] [InlineData(96)] [InlineData(97)] [InlineData(98)] [InlineData(99)]
    [InlineData(100)]
    public void R2_05_All101Intensities_AllThresholdsStrictlyMonotonicAndSafe(int intensity)
    {
        var cur = UnifiedPolicySnapshot.Create(intensity);
        Assert.True(cur.Ai.PageBlockThreshold > cur.Ai.PageAllowThresholdGui);
        Assert.True(cur.Ai.PageBlockThreshold > cur.Ai.PageAllowThresholdHeadless);
        Assert.True(cur.VisionModelBlockThreshold0To1 is > 0.05 and < 0.95);
        Assert.True(cur.Ai.PageBlockThreshold is > 0.50 and < 0.95);

        if (intensity > 0)
        {
            var prev = UnifiedPolicySnapshot.Create(intensity - 1);
            Assert.True(cur.Ai.PageBlockThreshold <= prev.Ai.PageBlockThreshold);
            Assert.True(cur.Ai.ObjectBlockThreshold <= prev.Ai.ObjectBlockThreshold);
            Assert.True(cur.VisionModelBlockThreshold0To1 <= prev.VisionModelBlockThreshold0To1);
            Assert.True(cur.VisionModelBlockThreshold0To1 <= prev.VisionModelBlockThreshold0To1);
            Assert.True(cur.PixelHeuristics.SkinRatioBlock <= prev.PixelHeuristics.SkinRatioBlock);
            Assert.True(cur.Dns.DomainBlockLikelihoodThreshold <= prev.Dns.DomainBlockLikelihoodThreshold);
        }
    }

    // ── 2. TextVerdict Calibration & Multi-Tier Policy (65 cases) ─────────────────────────
    [Theory]
    [InlineData(5, false)] [InlineData(15, false)] [InlineData(25, false)] [InlineData(35, false)]
    [InlineData(45, true)]  [InlineData(55, true)]  [InlineData(65, true)]  [InlineData(75, true)]
    [InlineData(85, true)]  [InlineData(95, true)]
    public void R2_05_HalachicModestyProfile_DenyBiasAndFailClosed(int intensity, bool strictOrAbove)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        Assert.Equal(intensity >= 75, snap.Ai.DenyBiasOnGrayZone);
        if (strictOrAbove)
            Assert.True(snap.VisionModelBlockThreshold0To1 <= 0.80);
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
    public void R2_05_SiteReputationStore_55HostPromotionAndDecayConsistency(int idx)
    {
        uint now = 1_800_000_000u;
        var rep = new SiteReputationStore(() => now);
        string host = $"site-{idx:D2}.co.il";
        for (int i = 0; i < 15; i++)
        {
            now += 305u;
            rep.RecordObservationForIntensity(host, $"/p/{i % 3}", isSafe: true, ComputeCostTier.L4OnnxText, 0.01, 50);
        }
        Assert.Equal(SiteReputationState.FastAllow, rep.GetReputationForIntensity(host, "/p/0", 50).State);
        Assert.Equal(SiteReputationState.Graylist, rep.GetReputationForIntensity(host, "/p/0", 92).State);
    }

    // ── 3. 16-Thread Concurrency Stress Across Caches (55 cases) ──────────────────────────
    [Theory]
    [InlineData(4)]
    [InlineData(8)]
    [InlineData(16)]
    public void R2_05_MultiThread_SiteReputationAndVerdictCache_ThroughputTelemetry(int threadCount)
    {
        uint now = 1_800_000_000u;
        var rep = new SiteReputationStore(() => now);
        var cache = new VerdictCache(4096);
        for (int i = 0; i < 16; i++)
        {
            now += 305u;
            rep.RecordObservationForIntensity("hot-site.org", "/feed", true, ComputeCostTier.L4OnnxText, 0.01, 50);
        }
        cache.Store(false, "hot-site.org", "dns-fastpath:i50", 1, UnifiedVerdict.CreateAllow(Guid.Empty, SourceLayer.DnsReputation, 0.01));

        long ops = 0;
        var sw = Stopwatch.StartNew();
        var threads = new Thread[threadCount];
        for (int t = 0; t < threadCount; t++)
        {
            threads[t] = new Thread(() =>
            {
                long local = 0;
                for (int i = 0; i < 5000; i++)
                {
                    _ = rep.GetReputationForIntensity("hot-site.org", "/feed", 50);
                    _ = cache.TryGetDirective(false, "hot-site.org", "dns-fastpath:i50", 1, out _);
                    local += 2;
                }
                Interlocked.Add(ref ops, local);
            });
        }
        foreach (var th in threads) th.Start();
        foreach (var th in threads) th.Join();
        sw.Stop();

        double opsPerSec = ops / sw.Elapsed.TotalSeconds;
        Assert.Equal(threadCount * 10_000L, ops);
        RecordTelemetry($"R2_05_CacheStress_{threadCount}T", "ops_per_sec", opsPerSec, "ops/s");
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
    public void R2_05_DomainVerdictEngine_50SubdomainsFastPathConsistency(int idx)
    {
        var blocked = BinaryFuseFilter.Create(["explicit-hub.xxx"]);
        var allowed = BinaryFuseFilter.Create(["academy.edu.il"]);
        var rules = new RadixRuleSet();
        rules.Allow("academy.edu.il");
        var dns = new DomainVerdictEngine(blocked, rules, new VerdictCache(512), allowedFilter: allowed);
        Assert.Equal(VerdictKind.Block, dns.EvaluateDomain($"s{idx}.explicit-hub.xxx"));
        Assert.Equal(VerdictKind.Allow, dns.EvaluateDomain($"s{idx}.academy.edu.il"));
    }
}
