extern alias aiworker;

using System;
using System.Collections.Generic;
using System.IO;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Shared;
using Xunit;
using WorkerModelIntegrity = aiworker::Magen.AI.Worker.ModelIntegrity;
using WorkerVisionScorer = aiworker::Magen.AI.Worker.OnnxVisionScorer;

namespace Magen.Tests.Wave41_AlgoOptimization;

/// <summary>
/// Targeted regression &amp; edge-case hardening tests covering all v3.7.3 post-merge fixes
/// (style ;base64/url termination, mixed punct-split word boundary, Halacha multi-anchor allowlist,
/// cold UrlPrefixRuleStore disk read, multi-tenant + idle revalidation exclusions, and signed Vision v7.0 inference).
/// </summary>
public sealed class Wave41_EdgeCaseHardeningTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), $"magen_w41_edge_{Guid.NewGuid():N}");

    public Wave41_EdgeCaseHardeningTests() => Directory.CreateDirectory(_tempRoot);

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); }
        catch { /* best-effort */ }
    }

    [Fact]
    public void DomTreeSurgicalFilter_StyleBase64AndAtImport_TerminatesAndPreservesBenignUrl()
    {
        var filter = new DomTreeSurgicalFilter();
        var snap = UnifiedPolicySnapshot.Create(65.0);
        string html =
            "<html><head><style>" +
            "body{background:url(https://cdn.example/bg.png);x:url(data:image/png;base64,AAAA);y:url(;base64,BBBB)}" +
            "@import url(\"https://evil.example/a.css\");" +
            "div{background:image-set(url(a.jpg) 1x);}" +
            "</style></head><body><p>Shalom</p></body></html>";

        var res = filter.FilterHtml(html, snap);
        Assert.NotNull(res.Html);
        Assert.Contains("https://cdn.example/bg.png", res.Html, StringComparison.Ordinal);
        Assert.DoesNotContain("data:image/png", res.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(";base64", res.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("@import", res.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("image-set(", res.Html, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TextScoringEngine_MixedPunctSplit_PreservesSpaceWordBoundary()
    {
        var severities = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase) { ["damn"] = 1 };
        var engine = new TextScoringEngine(flaggedWords: ["damn"], severityByTerm: severities);

        var casual = engine.AnalyzeText("That is a damn good recipe");
        var dotSplit = engine.AnalyzeText("That is a d.a.m.n hidden word");
        var mixedPunctSplit = engine.AnalyzeText("That is a d.a-m_n hidden word");

        Assert.Equal(TextVerdictZone.WhiteClean, casual.Zone);
        Assert.False(casual.ObfuscationDetected);

        Assert.Equal(TextVerdictZone.GrayDoubt, dotSplit.Zone);
        Assert.True(dotSplit.ObfuscationDetected);

        Assert.Equal(TextVerdictZone.GrayDoubt, mixedPunctSplit.Zone);
        Assert.True(mixedPunctSplit.ObfuscationDetected);
    }

    [Fact]
    public void DualScoringEngine_MultiAnchorHalachaAllow_Vs_StuffingAndThreeSev3Block()
    {
        var sev = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
        {
            ["נידה"] = 3,
            ["זנות"] = 3,
            ["porn"] = 3,
        };
        var dual = new DualScoringEngine(new[] { "נידה", "זנות", "porn" }, sev);

        var kosher = dual.Scan("שיעור גמרא במסכת נידה על פי שולחן ערוך יורה דעה והלכות טהרת המשפחה בדיני זנות וטהרה");
        Assert.Equal(DualScoringEngine.Verdict.Allow, kosher.Verdict);
        Assert.False(kosher.HardExplicitVeto);

        var hiddenStuffing = dual.Scan("<!-- שולחן ערוך גמרא מסכת נידה יורה דעה טהרת המשפחה --> נידה זנות");
        Assert.Equal(DualScoringEngine.Verdict.Block, hiddenStuffing.Verdict);
        Assert.True(hiddenStuffing.HardExplicitVeto);

        var weakDecoy = dual.Scan("שולחן ערוך גמרא נידה זנות");
        Assert.Equal(DualScoringEngine.Verdict.Block, weakDecoy.Verdict);

        var threeSev3 = dual.Scan("שיעור גמרא במסכת נידה על פי שולחן ערוך יורה דעה והלכות טהרת המשפחה בדיני זנות porn");
        Assert.Equal(DualScoringEngine.Verdict.Block, threeSev3.Verdict);
    }

    [Fact]
    public void UrlPrefixRuleStore_ColdInstance_ReadsPersistedDiskSubPathBlock()
    {
        string dbDir = Path.Combine(_tempRoot, "urldb");
        Directory.CreateDirectory(dbDir);

        using var diskStore = new ShardedDiskVerdictStore(dbDir, maxDiskBytes: 256 * 1024, shardCount: 4, bloomBytes: 8 * 1024);
        var writer = new UrlPrefixRuleStore(diskStore);
        writer.AddRule("portal.example.org/", ActionDirective.Allow, intensityBucket: 90, persistToStore: true);
        writer.AddRule("portal.example.org/restricted/", ActionDirective.BlockConnection, intensityBucket: 40, persistToStore: true);

        var coldReader = new UrlPrefixRuleStore(diskStore);
        Assert.True(coldReader.TryEvaluateUrl("https://portal.example.org/restricted/page?a=1", activeIntensity: 60, out var directive));
        Assert.Equal(ActionDirective.BlockConnection, directive);
    }

    [Fact]
    public void SiteReputationStore_SitesGoogleMultiTenant_AndExcludesSyntheticRootFromIdleCandidates()
    {
        Assert.True(SiteReputationStore.IsMultiTenantSharedHost("sites.google.com"));

        var store = new SiteReputationStore(() => 1_765_000_000U);
        store.RecordObservation("news.example.com", "/article/1", isSafe: true, ComputeCostTier.L2DomText, 0.08);
        var repA = store.RecordObservation("sites.google.com", "/view/siteA/home", isSafe: true, ComputeCostTier.PinnedRule, 0.02);
        Assert.Equal("sites.google.com/view/sitea/", repA.CanonicalSiteKey);

        var repB = store.GetReputation("sites.google.com", "/view/siteB/home");
        Assert.Equal(SiteReputationState.Graylist, repB.State);
        Assert.Equal(0U, repB.TotalVisits);

        var candidates = store.GetIdleRevalidationCandidates(32);
        Assert.DoesNotContain(candidates, c => string.Equals(c.CanonicalSiteKey, "news.example.com/", StringComparison.Ordinal));
        Assert.Contains(candidates, c => c.CanonicalSiteKey.StartsWith("news.example.com/article", StringComparison.Ordinal));
    }

    [Fact]
    public void VisionV70_LiveSignedOnnxInference_EdgeFramesFinite_AndTamperFailClosed()
    {
        string repoRoot = LocateRepoRoot();
        string modelPath = Path.Combine(repoRoot, "src", "Magen.AI.Worker", "models", "magen-vision-v7.0-ultra-int8-fast.onnx");
        Assert.True(File.Exists(modelPath), $"Missing Vision v7.0 model: {modelPath}");

        Assert.True(WorkerModelIntegrity.TryLoadVerifiedModel(modelPath, out byte[] verifiedBytes, out string err, requireSignature: true), err);
        Assert.True(verifiedBytes.Length > 100_000);

        // Tamper 1 byte -> Fail-Closed rejection
        string tamperDir = Path.Combine(_tempRoot, "tamper");
        Directory.CreateDirectory(tamperDir);
        string tamperOnnx = Path.Combine(tamperDir, "magen-vision-v7.0-ultra-int8-fast.onnx");
        byte[] corrupted = (byte[])verifiedBytes.Clone();
        corrupted[corrupted.Length / 2] ^= 0xFF;
        File.WriteAllBytes(tamperOnnx, corrupted);
        File.Copy(modelPath + ".sha256", tamperOnnx + ".sha256", overwrite: true);
        File.Copy(modelPath + ".sig", tamperOnnx + ".sig", overwrite: true);
        Assert.False(WorkerModelIntegrity.TryLoadVerifiedModel(tamperOnnx, out _, out _, requireSignature: true));

        // Live inference on 5 synthetic 384x384x3 edge frames (black, white, sand, gray, 2x2 collage)
        using var scorer = new WorkerVisionScorer(verifiedBytes);
        byte[] rgb = new byte[384 * 384 * 3];

        void CheckFrame(Action<byte[]> fill)
        {
            fill(rgb);
            var res = scorer.ScoreRgb384(rgb, blockThreshold: 0.44f, tierIndex: 3);
            Assert.True(float.IsFinite(res.Probability) && res.Probability >= 0.0f && res.Probability <= 1.0f);
        }

        CheckFrame(static buf => Array.Clear(buf));
        CheckFrame(static buf => Array.Fill(buf, (byte)255));
        CheckFrame(static buf =>
        {
            for (int i = 0; i < buf.Length; i += 3) { buf[i] = 214; buf[i + 1] = 178; buf[i + 2] = 132; }
        });
        CheckFrame(static buf => Array.Fill(buf, (byte)140));
        CheckFrame(static buf =>
        {
            for (int y = 0; y < 384; y++)
            {
                for (int x = 0; x < 384; x++)
                {
                    int o = (y * 384 + x) * 3;
                    if (y is >= 188 and < 196 || x is >= 188 and < 196) { buf[o] = 255; buf[o + 1] = 255; buf[o + 2] = 255; }
                    else if (y < 192 && x < 192) { buf[o] = 45; buf[o + 1] = 95; buf[o + 2] = 165; }
                    else { buf[o] = 195; buf[o + 1] = 150; buf[o + 2] = 115; }
                }
            }
        });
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
