extern alias aiworker;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Magen.Core;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;
using WorkerModelIntegrity = aiworker::Magen.AI.Worker.ModelIntegrity;
using WorkerVisionScorer = aiworker::Magen.AI.Worker.OnnxVisionScorer;

namespace Magen.Tests.Wave41_AlgoOptimization;

/// <summary>
/// Wave 42 — Deep edge-case, concurrency stress, live crypto/installer-ACL/tamper,
/// and signed Vision v7.0 chaos tests covering every critical path in Magen v3.7.3.
/// </summary>
public sealed class Wave42_DeepEdgeCasesAndChaosTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), $"magen_w42_chaos_{Guid.NewGuid():N}");

    public Wave42_DeepEdgeCasesAndChaosTests() => Directory.CreateDirectory(_tempRoot);

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); }
        catch { /* best-effort */ }
    }

    private string SubDir(string name)
    {
        var d = Path.Combine(_tempRoot, name);
        Directory.CreateDirectory(d);
        return d;
    }

    [Fact]
    public void PrepareUninstall_ValidOfflineRecoveryKey_SucceedsAfterTwoFailedAttempts_NoDoubleStrike()
    {
        var dir = SubDir("uninst_recovery_ok");
        var store = new DpapiMachineSecretStore(dir, (d, _) => (byte[])d.Clone(), (d, _) => (byte[])d.Clone(), applyAcl: false);
        var (ok, err, offlineKey) = store.SetupPassword("MagenSecret!2026", "trustee@example.org");
        Assert.True(ok, err);
        Assert.False(string.IsNullOrWhiteSpace(offlineKey));

        // 2 wrong credentials MUST NOT double-strike into lockout before the 3rd attempt
        Assert.False(store.TryAuthorizeUninstallCredential("WrongAttempt1!", out _));
        Assert.False(store.IsLockedOut(out _));
        Assert.False(store.TryAuthorizeUninstallCredential("WrongAttempt2!", out _));
        Assert.False(store.IsLockedOut(out _));

        // Valid offline recovery key succeeds on the 3rd call and invalidates itself (CORE-11)
        Assert.True(store.TryAuthorizeUninstallCredential(offlineKey!, out string via));
        Assert.Equal("offline recovery key", via);
        Assert.False(store.TryAuthorizeUninstallCredential(offlineKey!, out _));
    }

    [Fact]
    public void PrepareUninstall_ThreeInvalidCredentials_TriggersLockoutOnThirdAttemptOnly()
    {
        var dir = SubDir("uninst_lockout_3");
        var store = new DpapiMachineSecretStore(dir, (d, _) => (byte[])d.Clone(), (d, _) => (byte[])d.Clone(), applyAcl: false);
        var (ok, err, _) = store.SetupPassword("MagenSecret!2026", "trustee@example.org");
        Assert.True(ok, err);

        Assert.False(store.TryAuthorizeUninstallCredential("Bad1!", out _));
        Assert.False(store.IsLockedOut(out _));
        Assert.False(store.TryAuthorizeUninstallCredential("Bad2!", out _));
        Assert.False(store.IsLockedOut(out _));
        Assert.False(store.TryAuthorizeUninstallCredential("Bad3!", out _));
        Assert.True(store.IsLockedOut(out TimeSpan rem));
        Assert.True(rem > TimeSpan.Zero);
    }

    [Fact]
    public void SiteReputationStore_MultiTenantContainerSegments_ParallelStress_ZeroCrossTenantBleed()
    {
        var store = new SiteReputationStore(() => 1_765_000_000U);

        Parallel.For(0, 8, worker =>
        {
            for (int i = 0; i < 64; i++)
            {
                int tenant = (worker * 2) + (i % 2);
                bool safe = tenant % 2 == 0;
                var s1 = store.RecordObservation("sites.google.com", $"/view/tenant{tenant}/page{i}", safe, ComputeCostTier.L2DomText, safe ? 0.05 : 0.92);
                Assert.Equal($"sites.google.com/view/tenant{tenant}/", s1.CanonicalSiteKey);

                var s2 = store.RecordObservation("docs.google.com", $"/document/doc{tenant}/edit", isSafe: true, ComputeCostTier.PinnedRule, 0.02);
                Assert.Equal($"docs.google.com/document/doc{tenant}/", s2.CanonicalSiteKey);

                var single = store.RecordObservation("news.example.com", $"/view/article-{i}", isSafe: true, ComputeCostTier.L2DomText, 0.05);
                Assert.Equal("news.example.com/view/", single.CanonicalSiteKey);
            }
        });

        var cleanTenant = store.GetReputation("sites.google.com", "/view/tenant0/home");
        Assert.NotEqual(SiteReputationState.FastAllow, cleanTenant.State);
        Assert.NotEqual(SiteReputationState.FastBlock, cleanTenant.State);
        var unseenTenant = store.GetReputation("sites.google.com", "/view/unseenTenant/home");
        Assert.Equal(0U, unseenTenant.TotalVisits);
    }

    [Fact]
    public void DomTreeSurgicalFilter_AdversarialPayloads_BoundedLatencyAndZeroBypass()
    {
        var filter = new DomTreeSurgicalFilter();
        var snap = UnifiedPolicySnapshot.Create(75.0);

        string nestedSvg = string.Concat(System.Linq.Enumerable.Repeat("<svg>", 2000)) + "<img src=\"x.jpg\"/>";
        string[] payloads =
        [
            nestedSvg,
            "<style>body{b:;base64;base64;base64;background:url(https://cdn.example/ok.css)}</style>",
            "<meta http-equiv=\"refresh\" content=\"0;url=https://evil.test\"><p>hi</p>",
            "<svg><title></svg></title><img src=\"evil.jpg\">",
            "<style>@ImPoRt url('http://x.css'); a{background:ImAgE-SeT(url(a.png) 1x);}</style>",
            "<div style=background:url(data:image/svg+xml;base64,PHN2Zz4=)>ok</div>",
            "<script\0>alert(1)</script><p>safe\0text</p>",
            "<style>div{background:url(data:image/png;base64,AAA",
        ];

        foreach (var html in payloads)
        {
            var sw = Stopwatch.StartNew();
            var res = filter.FilterHtml(html, snap);
            sw.Stop();
            Assert.NotNull(res.Html);
            Assert.True(sw.ElapsedMilliseconds < 1500, $"Adversarial HTML exceeded latency budget: {sw.ElapsedMilliseconds}ms");
        }

        var refreshRes = filter.FilterHtml(payloads[2], snap);
        Assert.DoesNotContain("https://evil.test", refreshRes.Html, StringComparison.OrdinalIgnoreCase);

        var styleRes = filter.FilterHtml(payloads[4], snap);
        Assert.DoesNotContain("@ImPoRt", styleRes.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("ImAgE-SeT(", styleRes.Html, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TextScoringEngine_AdversarialBidiSurrogatesPercentJsonAnd128KbWindow_FullRecall()
    {
        var sev = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase) { ["porn"] = 3 };
        var engine = new TextScoringEngine(flaggedWords: ["porn"], severityByTerm: sev);

        // 1. BiDi RLO + UTF-16 surrogate emoji pair must not reverse half a surrogate or crash
        Assert.True(engine.CountFlaggedWords("\u202Enrop \uD83D\uDE00\u202C") >= 1);

        // 2. URL percent & JSON unicode escape decoding
        Assert.True(engine.CountFlaggedWords("https://x.test/?q=%70%6f%72%6e") >= 1);
        Assert.True(engine.CountFlaggedWords("{\"q\":\"\\u0070\\u006f\\u0072\\u006e\"}") >= 1);

        // 3. Mixed delimiter obfuscation keeping leading space word boundary intact
        var mixed = engine.AnalyzeText("That is a p.o-r_n site");
        Assert.Equal(TextVerdictZone.BlackCertain, mixed.Zone);
        Assert.True(mixed.ObfuscationDetected);

        // 4. 128 KB buffer with severe term straddling 32 KB window boundary
        string big = new string(' ', 32_766) + "porn" + new string(' ', 98_000);
        Assert.True(engine.CountFlaggedWords(big) >= 1);
    }

    [Fact]
    public void ShardedDiskVerdictStore_ConcurrentReadWriteFlushAndColdReopen_ZeroCorruption()
    {
        string dbDir = SubDir("disk_chaos");
        using (var store = new ShardedDiskVerdictStore(dbDir, maxDiskBytes: 512 * 1024, shardCount: 4, bloomBytes: 8 * 1024))
        {
            var rules = new UrlPrefixRuleStore(store);
            rules.AddRule("alpha.example/", ActionDirective.Allow, 90, persistToStore: true);
            rules.AddRule("alpha.example/bad/", ActionDirective.BlockConnection, 30, persistToStore: true);

            Parallel.For(0, 4, t =>
            {
                for (int i = 0; i < 40; i++)
                {
                    rules.AddRule($"t{t}.example/p{i}/", ActionDirective.BlockConnection, 45, persistToStore: true);
                    _ = rules.TryEvaluate($"t{t}.example", $"/p{i}/x", 70, out _);
                }
            });
        }

        using var reopened = new ShardedDiskVerdictStore(dbDir, maxDiskBytes: 512 * 1024, shardCount: 4, bloomBytes: 8 * 1024);
        var cold = new UrlPrefixRuleStore(reopened);
        Assert.True(cold.TryEvaluateUrl("https://alpha.example/bad/item?a=1", 60, out var dir));
        Assert.Equal(ActionDirective.BlockConnection, dir);
    }

    [Fact]
    public void PerceptualHashIndex_HammingBoundaryAndMirrorDominance_ConcurrentStress()
    {
        var index = new PerceptualHashIndex();
        var channel = new ImagePhashChannel(perceptualHashIndex: index);
        const ulong BaseHash = 0x0F0F_F0F0_1234_5678UL;
        const ulong MirrorHash = 0xF0F0_0F0F_8765_4321UL;

        index.IndexPHash(BaseHash, ActionDirective.Allow, intensityBucket: 50, ttl: TimeSpan.FromMinutes(10));
        channel.IndexMirrorInvariant(BaseHash ^ 0x1UL, MirrorHash, ActionDirective.BlockConnection, 50, TimeSpan.FromMinutes(10));

        Parallel.For(0, 4, worker =>
        {
            for (int i = 0; i < 100; i++)
            {
                bool hit = channel.TryLookupMirrorInvariant(BaseHash ^ 0x2UL, MirrorHash, 50, out var d, out _);
                Assert.True(hit);
                Assert.Equal(ActionDirective.BlockConnection, d);
                index.Index(BaseHash ^ ((ulong)(worker + 1) << 20) ^ (ulong)i, ActionDirective.BlockConnection, 50, TimeSpan.FromMinutes(5));
            }
        });
    }

    [Fact]
    public void VisionV70_CorruptPayloadsFailClosed_And20RandomizedFramesAcrossAll7TiersFinite()
    {
        string repoRoot = LocateRepoRoot();
        string modelPath = Path.Combine(repoRoot, "src", "Magen.AI.Worker", "models", "magen-vision-v7.0-ultra-int8-fast.onnx");
        Assert.True(WorkerModelIntegrity.TryLoadVerifiedModel(modelPath, out byte[] verifiedBytes, out string err, requireSignature: true), err);

        using var scorer = new WorkerVisionScorer(verifiedBytes);

        // Corrupt/truncated encoded payloads + wrong-length RGB buffers MUST fail-closed cleanly
        var emptyRes = scorer.ScoreImage(Array.Empty<byte>(), 0, 0.44f, tierIndex: 3);
        Assert.Equal(ActionDirective.BlockConnection, emptyRes.Directive);
        Assert.Equal(ReasonCode.FailClosedError, emptyRes.Reason);

        byte[] truncatedJpg = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
        var badJpgRes = scorer.ScoreImage(truncatedJpg, truncatedJpg.Length, 0.44f, tierIndex: 3);
        Assert.Equal(ActionDirective.BlockConnection, badJpgRes.Directive);
        Assert.Equal(ReasonCode.FailClosedError, badJpgRes.Reason);

        var shortRgbRes = scorer.ScoreRgb384(new byte[128], blockThreshold: 0.44f, tierIndex: 3);
        Assert.Equal(ActionDirective.BlockConnection, shortRgbRes.Directive);
        Assert.Equal(ReasonCode.FailClosedError, shortRgbRes.Reason);

        // 20 deterministic randomized 384x384x3 frames across all 7 Halachic tiers (0..6)
        var rng = new Random(20261214);
        byte[] rgb = new byte[384 * 384 * 3];
        for (int i = 0; i < 20; i++)
        {
            rng.NextBytes(rgb);
            int tier = i % 7;
            var res = scorer.ScoreRgb384(rgb, blockThreshold: 0.44f, tierIndex: tier);
            Assert.True(float.IsFinite(res.Probability) && res.Probability >= 0.0f && res.Probability <= 1.0f);
        }
    }

    [Fact]
    public void RadixRuleSet_And_VerdictCache_ZipfFloodAndConcurrentPublish_ZeroExceptions()
    {
        var radix = new RadixRuleSet();
        radix.Allow("tie.example.com");
        radix.Block("tie.example.com");
        Assert.Equal(VerdictKind.Block, radix.Evaluate("tie.example.com"));

        Parallel.For(0, 4, worker =>
        {
            for (int g = 0; g < 20; g++)
            {
                var next = new RadixRuleSet();
                next.Allow($"allow-{g}.example.org");
                next.Block($"allow-{g}.example.org");
                next.Block($"blocked-{g}.example.org");
                radix.Publish(next);
                var v = radix.Evaluate($"sub.allow-{g}.example.org");
                Assert.True(v is VerdictKind.Block or VerdictKind.Unclear);
            }
        });

        using var cache = new VerdictCache(capacity: 64);
        for (int hot = 0; hot < 8; hot++)
        {
            for (int rep = 0; rep < 6; rep++)
                cache.Store(false, $"hot{hot}.site.org", "h", 1u, UnifiedVerdict.CreateAllow(Guid.NewGuid(), SourceLayer.DnsReputation, 0.02));
        }
        for (int s = 0; s < 4000; s++)
            cache.Store(false, $"scan{s}.noise.org", "h", 1u, UnifiedVerdict.CreateBlock(Guid.NewGuid(), SourceLayer.DnsReputation, 0.99, Constants.VerdictSeverityThresholdBlock, ReasonCode.DomainBlocked));
    }

    [Fact]
    public void LoopbackConfigApi_Mgc2BitFlipAndPlaintextDowngrade_EnforcesIntensity100()
    {
        var dir = SubDir("mgc2_tamper");
        var cfgPath = Path.Combine(dir, "dynamic-filtering.json");
        var store = new DpapiMachineSecretStore(dir, (d, _) => (byte[])d.Clone(), (d, _) => (byte[])d.Clone(), applyAcl: false);
        store.SetupPassword("MagenSecret!2026", "trustee@example.org");
        var key = store.TryGetOrCreateConfigEncryptionKey32()!;

        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = cfgPath }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"),
            secretStore: store,
            configEncryptionKey32: key);

        var (applied, err) = api.ApplyConfig("""{"intensity":40,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024,"diskCacheMb":1024},"whitelist":[],"blacklist":[]}""");
        Assert.True(applied, err);

        // 1. Flip a byte inside the MGC2 ciphertext -> GCM auth MUST fail closed to Intensity=100
        byte[] encrypted = File.ReadAllBytes(cfgPath);
        Assert.Equal((byte)'M', encrypted[0]);
        encrypted[^5] ^= 0x5A;
        File.WriteAllBytes(cfgPath, encrypted);
        using (var doc = JsonDocument.Parse(api.LoadConfigJson()))
            Assert.Equal(100, doc.RootElement.GetProperty("intensity").GetInt32());

        // 2. Plaintext downgrade attack -> rejected with Intensity=100
        File.WriteAllText(cfgPath, """{"intensity":0,"failsafe":"open","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024,"diskCacheMb":1024}}""");
        using (var doc = JsonDocument.Parse(api.LoadConfigJson()))
            Assert.Equal(100, doc.RootElement.GetProperty("intensity").GetInt32());
    }

    [Fact]
    public async Task Wave42_11_RsaRecoveryChallengeVerifier_32Threads20RoundsConcurrentReplay_AlwaysExactlyOneWinnerAndAttemptCapEnforced()
    {
        using var rsa = RSA.Create(2048);
        var verifier = new RsaRecoveryChallengeVerifier(rsa.ExportSubjectPublicKeyInfoPem());
        var emailHash = DpapiMachineSecretStore.HashEmailHex("chaos-race@magen.org");

        // 1. 20 rounds x 32 concurrent threads hitting the exact same valid signed challenge:
        //    must NEVER suffer premature MaxAttemptsPerChallenge eviction while RSA.VerifyData is in flight.
        for (int round = 0; round < 20; round++)
        {
            var challenge = verifier.IssueChallenge(emailHash, TimeSpan.FromMinutes(15));
            var sig = Convert.ToBase64String(rsa.SignData(Encoding.UTF8.GetBytes(challenge), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

            using var gate = new ManualResetEventSlim(false);
            var tasks = Enumerable.Range(0, 32).Select(_ => Task.Run(() =>
            {
                gate.Wait();
                return verifier.VerifySignedResetToken(challenge, sig, emailHash);
            })).ToArray();

            gate.Set();
            var results = await Task.WhenAll(tasks);
            Assert.Equal(1, results.Count(static r => r));
            Assert.False(verifier.VerifySignedResetToken(challenge, sig, emailHash));
        }

        // 2. 4 bad attempts survive and succeed on 5th valid attempt, then replay fails
        var chSurvive = verifier.IssueChallenge(emailHash, TimeSpan.FromMinutes(15));
        var sigSurvive = Convert.ToBase64String(rsa.SignData(Encoding.UTF8.GetBytes(chSurvive), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        for (int i = 0; i < 4; i++)
            Assert.False(verifier.VerifySignedResetToken(chSurvive, $"bad-sig-{i}", emailHash));
        Assert.True(verifier.VerifySignedResetToken(chSurvive, sigSurvive, emailHash));
        Assert.False(verifier.VerifySignedResetToken(chSurvive, sigSurvive, emailHash));

        // 3. 5 bad attempts destroy the challenge so a 6th valid attempt fails
        var chBurned = verifier.IssueChallenge(emailHash, TimeSpan.FromMinutes(15));
        var sigBurned = Convert.ToBase64String(rsa.SignData(Encoding.UTF8.GetBytes(chBurned), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        for (int i = 0; i < 5; i++)
            Assert.False(verifier.VerifySignedResetToken(chBurned, $"wrong-{i}", emailHash));
        Assert.False(verifier.VerifySignedResetToken(chBurned, sigBurned, emailHash));
    }

    private static string LocateRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (Directory.Exists(Path.Combine(dir.FullName, "src", "Magen.AI.Worker", "models")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate Magen repository root.");
    }
}
