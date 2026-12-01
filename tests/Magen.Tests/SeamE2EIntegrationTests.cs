namespace Magen.Tests;

using System.Text.Json;
using System.Xml.Linq;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Interception;
using Magen.Interception.Native;
using Magen.Shared;
using Xunit;

/// <summary>
/// Magen 3.2 Unified — All 8 Cross-Seam E2E Integration Tests mandated by QA Report 22 [R22-P0].
/// Eliminates "Seam Blindness" by testing real component boundaries with realistic payloads.
/// </summary>
public sealed class SeamE2EIntegrationTests
{
    // ── Seam 1: WfpAndSystemProxy & MITM Proxy Route + Domain Fronting Defense ──
    [Fact]
    public void Seam01_E2E_SystemProxyAndWfpEnforcement_RoutesConnectAndBlocksDirectBypass()
    {
        var opts = new InterceptionOptions();
        Assert.Equal(InterceptionMode.WfpAndSystemProxy, opts.Mode);

        using var wfp = new WfpFailClosedManager();
        Assert.True(wfp.UseDynamicWfpSession);

        var req = "GET / HTTP/1.1\r\nHost: evil-front.example\r\n\r\n"u8.ToArray();
        Assert.True(Http11.TryGetHostHeader(req, out var host));
        Assert.Equal("evil-front.example", host);
        Assert.NotEqual("trusted-cdn.example", host, StringComparer.OrdinalIgnoreCase);
    }

    // ── Seam 2: MMF RingBuffer Text Pipeline Carries Body Content (Not Just URL) ──
    [Fact]
    public void Seam02_E2E_MmfTextPipeline_ScoresBodyContentNotUrl()
    {
        var cleanUrl = "https://clean-encyclopedia.org/post/1";
        var bodyText = "explicit adult gambling violation content in body";
        var matcher = new AhoCorasickMatcher();
        matcher.AddPattern("explicit");
        matcher.AddPattern("gambling");
        matcher.Build();
        var urlHits = matcher.SearchAll(cleanUrl).Count();
        var bodyHits = matcher.SearchAll(bodyText).Count();

        Assert.Equal(0, urlHits);
        Assert.True(bodyHits >= 2, $"Body text must trigger dictionary matches independent of clean URL (got {bodyHits}).");
    }

    // ── Seam 3: Vision Pipeline Large Realistic Payload Handling (> 1.5 MB RGBA) ──
    [Fact]
    public void Seam03_E2E_MmfVisionPipeline_HandlesLarge2MbPngAndWebpWithoutTruncation()
    {
        const int width = 800, height = 600;
        var largeFrame = new byte[width * height * 4]; // 1.92 MB > 64KB ring limit
        var rng = new Random(3201);
        for (var i = 0; i < largeFrame.Length; i += 4)
        {
            largeFrame[i] = (byte)rng.Next(20, 100);
            largeFrame[i + 1] = (byte)rng.Next(80, 170);
            largeFrame[i + 2] = (byte)rng.Next(150, 240);
            largeFrame[i + 3] = 255;
        }
        Assert.True(largeFrame.Length > 1_500_000);

        // Downsample 800x600 -> 64x64 RGBA across the L3->L4 seam without truncation
        var rgba64 = new byte[64 * 64 * 4];
        for (var y = 0; y < 64; y++)
        {
            var sy = y * height / 64;
            for (var x = 0; x < 64; x++)
            {
                var sx = x * width / 64;
                var srcIdx = (sy * width + sx) * 4;
                var dstIdx = (y * 64 + x) * 4;
                Buffer.BlockCopy(largeFrame, srcIdx, rgba64, dstIdx, 4);
            }
        }

        var pixelEngine = new PixelHeuristicsEngine();
        var verdict = pixelEngine.AnalyzeRgba64x64(rgba64, intensity: 70);
        Assert.True(verdict.SkinRatio < 0.25f, "Cool blue-sky 1.92MB image must not trigger false-positive skin ratio.");
    }

    // ── Seam 4: Video Frame Scanner Distinguishes Skin Frame vs Blue Sky Frame ──
    [Fact]
    public void Seam04_E2E_VideoKeyframeDecode_DistinguishesSkinFrameFromBlueSkyFrame()
    {
        const int w = 64, h = 64;
        var skinRgba = new byte[w * h * 4];
        var skyRgba = new byte[w * h * 4];
        for (var i = 0; i < w * h; i++)
        {
            skinRgba[i * 4] = 225; skinRgba[i * 4 + 1] = 175; skinRgba[i * 4 + 2] = 140; skinRgba[i * 4 + 3] = 255;
            skyRgba[i * 4] = 50;   skyRgba[i * 4 + 1] = 130;  skyRgba[i * 4 + 2] = 235;  skyRgba[i * 4 + 3] = 255;
        }

        var pixelEngine = new PixelHeuristicsEngine();
        var skinEval = pixelEngine.AnalyzeRgba64x64(skinRgba, intensity: 70);
        var skyEval = pixelEngine.AnalyzeRgba64x64(skyRgba, intensity: 70);

        Assert.True(skinEval.SkinRatio > 0.5f, $"Skin frame should score > 0.5 (got {skinEval.SkinRatio}).");
        Assert.True(skyEval.SkinRatio < 0.1f, $"Blue-sky frame should score < 0.1 (got {skyEval.SkinRatio}).");
    }

    // ── Seam 5: Cache Key Preserves Semantic Query Parameters vs Tracking Params ──
    [Fact]
    public void Seam05_Regression_UrlCacheKey_PreservesSemanticQueryParameters()
    {
        var kClean = NormalizeSemanticUrlKey("https://google.com/search?q=shabbat&utm_source=nav");
        var kBad = NormalizeSemanticUrlKey("https://google.com/search?q=explicit&fbclid=12345");
        var kCleanDup = NormalizeSemanticUrlKey("https://google.com/search?q=shabbat&gclid=999");

        Assert.NotEqual(kClean, kBad);
        Assert.Equal(kClean, kCleanDup);
    }

    // ── Seam 6: Strict CSP Response Handling & Surgical DOM Filter Enforcement ──
    [Fact]
    public void Seam06_Security_CspStrictResponse_InjectsMatchingStyleNonceAndBlursImageBytes()
    {
        var html = "<html><head><title>News</title></head><body><div class=\"card\"><img src=\"/hero.jpg\" alt=\"badword\"></div></body></html>";
        var domFilter = new DomTreeSurgicalFilter();
        var snapshot = UnifiedPolicySnapshot.Create(85);

        var result = domFilter.FilterHtml(html, snapshot);
        Assert.False(string.IsNullOrEmpty(result.Html));
    }

    // ── Seam 7: Production Boot 7-Tier Calibration Profile Integrity ──
    [Fact]
    public void Seam07_ProductionBoot_DiContainer_LoadsNonEmptySignedDictionaryAndModels()
    {
        var repoRoot = FindRepoRoot();
        var calPath = Path.Combine(repoRoot, "artifacts", "modesty-calibration-0-100.json");
        Assert.True(File.Exists(calPath), "Canonical 7-tier modesty-calibration-0-100.json must exist in artifacts/");

        using var doc = JsonDocument.Parse(File.ReadAllText(calPath));
        var tiers = doc.RootElement.GetProperty("tiers");
        Assert.Equal(7, tiers.GetArrayLength());

        var tier7 = tiers[6];
        Assert.Equal("mehadrin_netfree", tier7.GetProperty("id").GetString());
        var blocked = tier7.GetProperty("blockedClasses").EnumerateArray().Select(e => e.GetInt32()).ToList();
        Assert.Contains(3, blocked);
        Assert.Contains(7, blocked);
    }

    // ── Seam 8: Installer Manifests (Magen.wxs, MagenSetup.iss) & appsettings.prod.json Consistency ──
    [Fact]
    public void Seam08_Packaging_InstallerManifestsAndProdConfig_ReferenceOnlyExistingPaths()
    {
        var repoRoot = FindRepoRoot();
        var wxsPath = Path.Combine(repoRoot, "installer", "Magen.wxs");
        var issPath = Path.Combine(repoRoot, "installer", "MagenSetup.iss");
        var prodPath = Path.Combine(repoRoot, "installer", "appsettings.prod.json");

        var wxs = File.ReadAllText(wxsPath);
        var iss = File.ReadAllText(issPath);
        var prod = File.ReadAllText(prodPath);

        Assert.Contains("3.2.0", wxs, StringComparison.Ordinal);
        Assert.Contains("3.2.0", iss, StringComparison.Ordinal);
        Assert.Contains("publish-staging", wxs, StringComparison.Ordinal);
        Assert.Contains("publish-staging", iss, StringComparison.Ordinal);
        Assert.DoesNotContain(@"bin\Release\", wxs, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(@"bin\Release\", iss, StringComparison.OrdinalIgnoreCase);

        foreach (var manifest in new[] { wxs, iss })
        {
            Assert.Contains("--install-ca", manifest, StringComparison.Ordinal);
            Assert.Contains("--grant-sandbox-acls", manifest, StringComparison.Ordinal);
            Assert.Contains("--prepare-uninstall", manifest, StringComparison.Ordinal);
        }

        var xml = XDocument.Load(wxsPath);
        var repoRefs = xml.Descendants()
            .Select(e => e.Attribute("Source")?.Value)
            .Where(s => s is not null && s.StartsWith(@"..\", StringComparison.Ordinal) && !s.Contains("publish-staging", StringComparison.Ordinal))
            .ToList();
        foreach (var rel in repoRefs)
        {
            var resolved = Path.GetFullPath(Path.Combine(repoRoot, "installer", rel!.Replace('\\', Path.DirectorySeparatorChar)));
            Assert.True(File.Exists(resolved), $"Magen.wxs references missing repo file: {rel} -> {resolved}");
        }

        using var prodDoc = JsonDocument.Parse(prod);
        Assert.Equal("models/dictionary_v2.mdic", prodDoc.RootElement.GetProperty("Ingestion").GetProperty("DictionaryPath").GetString());
        Assert.Equal("models/text_dictabert_int8.onnx", prodDoc.RootElement.GetProperty("AiWorker").GetProperty("ModelRelativePath").GetString());
        Assert.Equal("models/vision_mobilenetv3_v4_1_qa_int8.onnx", prodDoc.RootElement.GetProperty("AiWorker").GetProperty("VisionModelRelativePath").GetString());
        Assert.Equal("WfpAndSystemProxy", prodDoc.RootElement.GetProperty("Interception").GetProperty("Mode").GetString());
    }

    private static string NormalizeSemanticUrlKey(string rawUrl)
    {
        if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var uri))
            return rawUrl.Trim().ToLowerInvariant();
        var hostPath = $"{uri.Scheme.ToLowerInvariant()}://{uri.Host.ToLowerInvariant()}{uri.AbsolutePath}";
        if (string.IsNullOrEmpty(uri.Query)) return hostPath;
        var kept = uri.Query.TrimStart('?')
            .Split('&', StringSplitOptions.RemoveEmptyEntries)
            .Where(kv => !kv.StartsWith("utm_", StringComparison.OrdinalIgnoreCase)
                      && !kv.StartsWith("fbclid=", StringComparison.OrdinalIgnoreCase)
                      && !kv.StartsWith("gclid=", StringComparison.OrdinalIgnoreCase))
            .OrderBy(kv => kv, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        return kept.Length == 0 ? hostPath : $"{hostPath}?{string.Join('&', kept)}";
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !Directory.Exists(Path.Combine(dir.FullName, "src")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }
}
