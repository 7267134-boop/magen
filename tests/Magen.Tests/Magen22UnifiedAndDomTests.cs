extern alias aiworker;

namespace Magen.Tests;

using System.Buffers.Binary;
using System.Text;
using Magen.Core;
using Magen.Inspect;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;
using ModelIntegrityGate = aiworker::Magen.AI.Worker.ModelIntegrity;
using WordPieceGate = aiworker::Magen.AI.Worker.WordPieceTokenizer;

/// <summary>
/// MAGEN 2.2 UNIFIED POLICY PROPAGATION + DOM SURGICAL FILTER + NON-AI GUARDS + VOCAB ED25519 SUITE.
/// </summary>
public sealed class Magen22UnifiedAndDomTests
{
    // =========================================================================
    // 1. Atomic 0..100 Unified Policy Propagation (DNS, DOM, Pixel, Video, AI, LoopbackConfigApi)
    // =========================================================================

    [Fact]
    public void UnifiedPolicyCoordinator_Propagates_Monotonic_Policy_Across_All_Subsystems()
    {
        var coordinator = new UnifiedPolicyCoordinator(initialIntensity: 10.0);
        Assert.Equal(1L, coordinator.Version);
        Assert.Equal(10.0, coordinator.Current.Intensity);
        Assert.Equal(HalachicTier.BasicSafe, coordinator.Current.Halachic.Tier);

        var observedVersions = new List<long>();
        coordinator.PolicyChanged += snap => observedVersions.Add(snap.Version);

        UnifiedPolicySnapshot prev = coordinator.Current;
        int[] checkpoints = [0, 20, 45, 65, 85, 100];
        foreach (int level in checkpoints)
        {
            UnifiedPolicySnapshot next = coordinator.UpdateIntensity(level);
            Assert.True(next.Version > prev.Version, $"Version must strictly increase at intensity {level}.");
            Assert.Equal(level, next.Intensity);
            Assert.Same(next, coordinator.Current);

            if (level > 0)
            {
                // DNS strictness is monotonic
                Assert.True(next.Dns.DomainBlockLikelihoodThreshold <= prev.Dns.DomainBlockLikelihoodThreshold);
                // DOM actions are monotonically non-decreasing
                Assert.True((int)next.Dom.ImageAction >= (int)prev.Dom.ImageAction);
                Assert.True((int)next.Dom.VideoAction >= (int)prev.Dom.VideoAction);
                Assert.True((int)next.Dom.VideoIframeAction >= (int)prev.Dom.VideoIframeAction);
                Assert.True((int)next.Dom.SvgAction >= (int)prev.Dom.SvgAction);
                Assert.True((int)next.Dom.CanvasAction >= (int)prev.Dom.CanvasAction);
                Assert.True((int)next.Dom.CssBackgroundImageAction >= (int)prev.Dom.CssBackgroundImageAction);
                // PixelHeuristics cutoffs are monotonically stricter (lower ratios)
                Assert.True(next.PixelHeuristics.SkinRatioBlock <= prev.PixelHeuristics.SkinRatioBlock);
                Assert.True(next.PixelHeuristics.LargestBlobBlock <= prev.PixelHeuristics.LargestBlobBlock);
                // Video sampling rate is monotonically higher
                Assert.True(next.VideoSampling.SampleRateFps >= prev.VideoSampling.SampleRateFps);
                // AI thresholds are monotonically stricter
                Assert.True(next.Ai.CalibratedModelThreshold0To100 <= prev.Ai.CalibratedModelThreshold0To100);
            }

            prev = next;
        }

        Assert.Equal(checkpoints.Length, observedVersions.Count);
        Assert.True(prev.Dns.WhitelistOnlyMode);
        Assert.True(prev.Dom.WhitelistOnlyMedia);
        Assert.True(prev.Ai.DenyBiasOnGrayZone);
    }

    [Fact]
    public void LoopbackConfigApi_ApplyConfig_Updates_UnifiedPolicyProvider_Atomically()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"magen22-cfg-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var cfgPath = Path.Combine(tempDir, "dynamic-filtering.json");
            var tokPath = Path.Combine(tempDir, "ui-session.token");
            var coordinator = new UnifiedPolicyCoordinator(initialIntensity: 25.0);
            var opts = Options.Create(new ConfigApiOptions { ConfigFilePath = cfgPath, Port = 0 });
            var api = new LoopbackConfigApi(
                opts,
                NullLogger<LoopbackConfigApi>.Instance,
                tokPath,
                history: null,
                policyProvider: coordinator);

            const string payload = """
                {
                  "intensity": 82,
                  "failsafe": "closed",
                  "resources": { "historyMb": 32, "scoreCacheMb": 64, "whitelistKb": 256, "blacklistKb": 1024 }
                }
                """;

            var (ok, err) = api.ApplyConfig(payload);
            Assert.True(ok, err);
            Assert.Equal(2L, coordinator.Version);
            Assert.Equal(82.0, coordinator.Current.Intensity);
            Assert.Equal(HalachicTier.HarediMehadrin, coordinator.Current.Halachic.Tier);
            Assert.Equal(DomElementAction.PlaceholderReplace, coordinator.Current.Dom.ImageAction);
            Assert.Equal(DomElementAction.RemoveElement, coordinator.Current.Dom.VideoAction);
            Assert.True(coordinator.Current.Dns.BlockUnverifiedMediaCdn);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { /* best-effort */ }
        }
    }

    // =========================================================================
    // 2. DOM / Display-Tree Surgical Filter across all 7 media surfaces & tiers
    // =========================================================================

    [Fact]
    public void DomTreeSurgicalFilter_Handles_All_7_Media_Surfaces_Across_Tiers()
    {
        const string sampleHtml = """
            <div class="hero" style="color:#111; background-image: url('https://cdn.example/banner.jpg')">
              <img src="https://cdn.example/a.jpg" data-src="https://cdn.example/lazy.jpg" data-lazy-src="https://cdn.example/lazy2.jpg" srcset="a.jpg 1x, b.jpg 2x" />
              <picture><source srcset="pic.webp" type="image/webp" /><img src="pic.jpg" /></picture>
              <video poster="thumb.jpg" autoplay><source src="clip.mp4" type="video/mp4" /></video>
              <iframe src="https://www.youtube.com/embed/dQw4w9WgXcQ"></iframe>
              <iframe src="https://docs.example.org/safe-embed"></iframe>
              <svg width="24" height="24"><circle cx="12" cy="12" r="10" /></svg>
              <canvas id="c1" width="100" height="100"></canvas>
            </div>
            """;

        var filter = new DomTreeSurgicalFilter();

        // BasicSafe (intensity 10): Allow everything untouched
        var basicSnap = UnifiedPolicySnapshot.Create(10);
        var basicRes = filter.FilterHtml(sampleHtml, basicSnap);
        Assert.Equal(sampleHtml, basicRes.Html);
        Assert.Equal(0, basicRes.ElementsBlurred);
        Assert.Equal(0, basicRes.ElementsReplaced);
        Assert.Equal(0, basicRes.ElementsRemoved);

        // ReligiousNational (intensity 45): Blur img/video/canvas/css-bg, PlaceholderReplace YouTube iframe, Allow svg & non-video iframe
        var rnSnap = UnifiedPolicySnapshot.Create(45);
        var rnRes = filter.FilterHtml(sampleHtml, rnSnap);
        Assert.Contains("filter:blur(", rnRes.Html, StringComparison.Ordinal);
        Assert.Contains("data-magen-element=\"iframe\" data-magen-action=\"placeholder\"", rnRes.Html, StringComparison.Ordinal);
        Assert.Contains("https://docs.example.org/safe-embed", rnRes.Html, StringComparison.Ordinal);
        Assert.DoesNotContain("autoplay", rnRes.Html, StringComparison.OrdinalIgnoreCase);
        Assert.True(rnRes.ElementsBlurred >= 4);
        Assert.True(rnRes.ElementsReplaced >= 1);
        Assert.Equal(1, rnRes.CssBackgroundsFiltered);

        // HarediMehadrin (intensity 82): PlaceholderReplace img/svg/css-bg, RemoveElement video/YouTube iframe/canvas
        var hmSnap = UnifiedPolicySnapshot.Create(82);
        var hmRes = filter.FilterHtml(sampleHtml, hmSnap);
        Assert.DoesNotContain("<video", hmRes.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("youtube.com", hmRes.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<canvas", hmRes.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("cdn.example/banner.jpg", hmRes.Html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("background-image: none", hmRes.Html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("data-magen-element=\"svg\" data-magen-action=\"placeholder\"", hmRes.Html, StringComparison.Ordinal);
        // Magen 3.2: at intensity >= 75 (Mehadrin), unverified third-party iframes are also restricted.

        // MehadrinAbsolute (intensity 98): RemoveElement on all 7 media surfaces
        var absSnap = UnifiedPolicySnapshot.Create(98);
        var absRes = filter.FilterHtml(sampleHtml, absSnap);
        Assert.DoesNotContain("<img", absRes.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<picture", absRes.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<video", absRes.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("youtube.com", absRes.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<svg", absRes.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<canvas", absRes.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("cdn.example/banner.jpg", absRes.Html, StringComparison.OrdinalIgnoreCase);
        Assert.True(absRes.ElementsRemoved >= 7);
    }

    // =========================================================================
    // 3. All 4 Magen 2.2 Non-AI Hard-Negative Guards + k^0.90 Alignment + HLS/DASH Sniffing
    // =========================================================================

    [Fact]
    public void PixelHeuristics_Guard1_FlatShaded_WarmCartoon_ZeroLaplacian_Is_Suppressed()
    {
        var engine = new PixelHeuristicsEngine();
        // Flat cel-shaded warm peach rectangle (exact constant RGB inside -> zero interior Laplacian)
        // on a vivid blue cartoon sky background.
        var cartoon = BuildFlatRectRgba64x64(
            bgR: 25, bgG: 85, bgB: 210,
            fgR: 214, fgG: 168, fgB: 140,
            x0: 10, y0: 10, width: 44, height: 44);

        var verdict = engine.AnalyzeRgba64x64(cartoon, intensity: 50.0);
        Assert.True(verdict.TextureRejected);
        Assert.Equal(PixelVerdictAction.Allow, verdict.Action);
    }

    [Fact]
    public void PixelHeuristics_Guard2_GlobalChromaVariance_Sepia_Is_Suppressed()
    {
        var engine = new PixelHeuristicsEngine();
        // Classic sepia photograph: wide luminance variation (Y varies smoothly across the image)
        // while Cb and Cr stay nearly constant (std(Cb) < 5.0 && std(Cr) < 5.0).
        var sepia = new byte[PixelHeuristicsEngine.TotalPixels * 4];
        for (int y = 0; y < PixelHeuristicsEngine.Grid; y++)
        {
            for (int x = 0; x < PixelHeuristicsEngine.Grid; x++)
            {
                int off = ((y << 6) | x) * 4;
                double lum = 80.0 + 120.0 * (x / 63.0);
                // Fixed sepia chroma: Cb = 108, Cr = 146 -> convert YCbCr to RGB
                int r = (int)Math.Clamp(Math.Round(lum + 1.402 * (146.0 - 128.0)), 0, 255);
                int g = (int)Math.Clamp(Math.Round(lum - 0.344136 * (108.0 - 128.0) - 0.714136 * (146.0 - 128.0)), 0, 255);
                int b = (int)Math.Clamp(Math.Round(lum + 1.772 * (108.0 - 128.0)), 0, 255);
                sepia[off] = (byte)r;
                sepia[off + 1] = (byte)g;
                sepia[off + 2] = (byte)b;
                sepia[off + 3] = 255;
            }
        }

        var verdict = engine.AnalyzeRgba64x64(sepia, intensity: 55.0);
        Assert.True(verdict.TextureRejected);
        // SCR-20261213-01 (T-002): v3.3+ P0 security fix eliminated sepia Early-Allow bypasses at intensity >= 30;
        // sepia images escalate safely to GrayEscalateToAi instead of blindly Allow or blind Block.
        Assert.Equal(PixelVerdictAction.GrayEscalateToAi, verdict.Action);
    }

    [Fact]
    public void PixelHeuristics_Guard3_UltraSmooth_FullFrame_Routes_To_GrayEscalateToAi()
    {
        var engine = new PixelHeuristicsEngine();
        // >95% smooth skin-range pixels with gentle chroma drift (std(Cb) >= 5.0) so it is NOT monochrome sepia,
        // testing Guard 3 (skin > 0.92 && smooth > 0.75 -> GrayEscalateToAi instead of blind Block).
        var fullFrame = new byte[PixelHeuristicsEngine.TotalPixels * 4];
        for (int y = 0; y < PixelHeuristicsEngine.Grid; y++)
        {
            for (int x = 0; x < PixelHeuristicsEngine.Grid; x++)
            {
                int off = ((y << 6) | x) * 4;
                // Smoothly sweep Cb from 94 to 122 (std ~ 8.1 > 5.0) and Cr from 140 to 166 while staying in skin bounds
                double cb = 94.0 + 28.0 * (x / 63.0);
                double cr = 140.0 + 26.0 * (y / 63.0);
                double lum = 155.0 + 20.0 * Math.Sin((x + y) * 0.08);
                int r = (int)Math.Clamp(Math.Round(lum + 1.402 * (cr - 128.0)), 0, 255);
                int g = (int)Math.Clamp(Math.Round(lum - 0.344136 * (cb - 128.0) - 0.714136 * (cr - 128.0)), 0, 255);
                int b = (int)Math.Clamp(Math.Round(lum + 1.772 * (cb - 128.0)), 0, 255);
                fullFrame[off] = (byte)r;
                fullFrame[off + 1] = (byte)g;
                fullFrame[off + 2] = (byte)b;
                fullFrame[off + 3] = 255;
            }
        }

        var verdict = engine.AnalyzeRgba64x64(fullFrame, intensity: 50.0);
        Assert.True(verdict.SkinRatio > 0.92, $"Expected SkinRatio > 0.92, got {verdict.SkinRatio}");
        Assert.True(verdict.SkinSmoothness > 0.75, $"Expected SkinSmoothness > 0.75, got {verdict.SkinSmoothness}");
        Assert.Equal(PixelVerdictAction.GrayEscalateToAi, verdict.Action);
    }

    [Fact]
    public void PixelHeuristics_Guard4_TightCloseupPortrait_EmptyBottomThird_Is_Damped()
    {
        var engine = new PixelHeuristicsEngine();
        // Close-up portrait face filling rows 4..38 (~33% skin), with ZERO skin in bottom third (rows 42..63).
        var portrait = BuildShadedSkinRectRgba64x64(x0: 12, y0: 4, width: 40, height: 34);

        var verdict = engine.AnalyzeRgba64x64(portrait, intensity: 40.0);
        Assert.True(verdict.PortraitDamped);
        Assert.NotEqual(PixelVerdictAction.Block, verdict.Action);
    }

    [Fact]
    public void PixelHeuristics_FallbackCurve_Matches_HalachicModestyProfile_Exponent_K090()
    {
        var binder = HalachicModestyPolicyBinder.CreateEmbeddedFallback();
        var table = ModestyCalibrationTable.Default;

        foreach (int i in new[] { 0, 15, 35, 50, 75, 90, 100 })
        {
            var hp = binder.Resolve(i);
            var pt = table.Lookup(i);
            Assert.Equal(hp.ModestyBlockCutoff0To100, pt.ModestyBlockCutoff0To100, precision: 2);
            Assert.Equal(hp.PixelHeuristics.SkinRatioBlock, pt.SkinRatioBlock, precision: 4);
            Assert.Equal(hp.PixelHeuristics.LargestBlobBlock, pt.LargestBlobBlock, precision: 4);
        }
    }

    [Fact]
    public void VideoStreamExtractor_Sniffs_Hls_MpegTs_DashManifest_And_DashSegment()
    {
        // 1. HLS .m3u8 playlist
        byte[] hlsBytes = Encoding.UTF8.GetBytes("#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:6\nseg0.ts\n");
        Assert.Equal(VideoContainerFormat.HlsPlaylist, VideoStreamExtractor.SniffFormat(hlsBytes));

        // 2. MPEG-TS 188-byte sync cadence (0x47 at byte 0 and byte 188)
        byte[] tsBytes = new byte[376];
        tsBytes[0] = 0x47;
        tsBytes[188] = 0x47;
        Assert.Equal(VideoContainerFormat.MpegTs, VideoStreamExtractor.SniffFormat(tsBytes));

        // 3. DASH .mpd XML manifest
        byte[] mpdBytes = Encoding.UTF8.GetBytes("<?xml version=\"1.0\"?><MPD xmlns=\"urn:mpeg:dash:schema:mpd:2011\"></MPD>");
        Assert.Equal(VideoContainerFormat.DashManifest, VideoStreamExtractor.SniffFormat(mpdBytes));

        // 4. DASH .m4s segment starting with 'styp' box
        byte[] m4sStyp = new byte[24];
        BinaryPrimitives.WriteUInt32BigEndian(m4sStyp.AsSpan(0, 4), 24u);
        Encoding.ASCII.GetBytes("styp").CopyTo(m4sStyp, 4);
        Encoding.ASCII.GetBytes("msdh").CopyTo(m4sStyp, 8);
        Assert.Equal(VideoContainerFormat.DashSegment, VideoStreamExtractor.SniffFormat(m4sStyp));

        // 5. DASH .m4s segment starting with 'moof' + URL hint
        byte[] m4sMoof = new byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(m4sMoof.AsSpan(0, 4), 16u);
        Encoding.ASCII.GetBytes("moof").CopyTo(m4sMoof, 4);
        Assert.Equal(
            VideoContainerFormat.DashSegment,
            VideoStreamExtractor.SniffFormat(m4sMoof, contentType: "video/iso.segment", urlPath: "/stream/chunk_001.m4s"));
    }

    // =========================================================================
    // 4. Ed25519 + SHA-256 Companion File Verification on REAL bundled vocab.txt
    // =========================================================================

    [Fact]
    public void ModelIntegrity_VerifyCompanionFile_Passes_On_Real_Bundled_Signed_VocabTxt()
    {
        var repoRoot = LocateRepoRoot();
        var vocabPath = Path.Combine(repoRoot, "src", "Magen.AI.Worker", "models", "vocab.txt");
        Assert.True(File.Exists(vocabPath), $"Expected bundled vocab.txt at {vocabPath}");
        Assert.True(File.Exists(vocabPath + ".sha256"), "Expected vocab.txt.sha256 sidecar");
        Assert.True(File.Exists(vocabPath + ".sig"), "Expected vocab.txt.sig Ed25519 signature");

        bool verified = ModelIntegrityGate.VerifyCompanionFile(vocabPath, out byte[] verifiedBytes, out string error);
        Assert.True(verified, $"Expected real signed vocab.txt to pass Ed25519 verification, got error: {error}");
        Assert.True(verifiedBytes.Length > 100_000, "Bundled DictaBERT vocab.txt should be >100 KB.");

        // Also verify tokenizer loads cleanly via FromVerifiedVocabFile
        var tokenizer = WordPieceGate.FromVerifiedVocabFile(vocabPath);
        Assert.True(tokenizer.VocabSize > 10_000);
    }

    [Fact]
    public void ModelIntegrity_VerifyCompanionFile_Rejects_Tampered_Or_Unsigned_VocabTxt()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"magen22-vocab-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var repoRoot = LocateRepoRoot();
            var modelsDir = Path.Combine(repoRoot, "src", "Magen.AI.Worker", "models");
            File.Copy(Path.Combine(modelsDir, "magen-model-signing.pub"), Path.Combine(tempDir, "magen-model-signing.pub"));
            var copyVocab = Path.Combine(tempDir, "vocab.txt");
            File.Copy(Path.Combine(modelsDir, "vocab.txt"), copyVocab);
            File.Copy(Path.Combine(modelsDir, "vocab.txt.sha256"), copyVocab + ".sha256");

            // Missing .sig must fail closed
            Assert.False(ModelIntegrityGate.VerifyCompanionFile(copyVocab, out string missingSigErr));
            Assert.Contains("signature missing", missingSigErr, StringComparison.OrdinalIgnoreCase);

            // Tampered byte with valid .sig copied must fail SHA-256 / Ed25519
            File.Copy(Path.Combine(modelsDir, "vocab.txt.sig"), copyVocab + ".sig");
            File.AppendAllText(copyVocab, "\nTAMPERED_TOKEN\n");
            Assert.False(ModelIntegrityGate.VerifyCompanionFile(copyVocab, out _));
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { /* best-effort */ }
        }
    }

    // ── Helpers ──

    private static string LocateRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !Directory.Exists(Path.Combine(dir.FullName, "src", "Magen.AI.Worker", "models")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }

    private static byte[] BuildFlatRectRgba64x64(
        byte bgR, byte bgG, byte bgB,
        byte fgR, byte fgG, byte fgB,
        int x0, int y0, int width, int height)
    {
        var buf = new byte[PixelHeuristicsEngine.TotalPixels * 4];
        for (int i = 0; i < buf.Length; i += 4)
        {
            buf[i] = bgR;
            buf[i + 1] = bgG;
            buf[i + 2] = bgB;
            buf[i + 3] = 255;
        }
        for (int y = y0; y < Math.Min(PixelHeuristicsEngine.Grid, y0 + height); y++)
        {
            for (int x = x0; x < Math.Min(PixelHeuristicsEngine.Grid, x0 + width); x++)
            {
                int off = ((y << 6) | x) * 4;
                buf[off] = fgR;
                buf[off + 1] = fgG;
                buf[off + 2] = fgB;
                buf[off + 3] = 255;
            }
        }
        return buf;
    }

    private static byte[] BuildShadedSkinRectRgba64x64(int x0, int y0, int width, int height)
    {
        var buf = new byte[PixelHeuristicsEngine.TotalPixels * 4];
        for (int i = 0; i < buf.Length; i += 4)
        {
            buf[i] = 30;
            buf[i + 1] = 60;
            buf[i + 2] = 190;
            buf[i + 3] = 255;
        }
        for (int y = y0; y < Math.Min(PixelHeuristicsEngine.Grid, y0 + height); y++)
        {
            for (int x = x0; x < Math.Min(PixelHeuristicsEngine.Grid, x0 + width); x++)
            {
                int off = ((y << 6) | x) * 4;
                int shade = (int)Math.Round(6.0 * Math.Sin((x - x0) * 0.14) + 5.0 * Math.Cos((y - y0) * 0.14));
                buf[off] = (byte)Math.Clamp(214 + shade, 175, 235);
                buf[off + 1] = (byte)Math.Clamp(168 + shade, 135, 192);
                buf[off + 2] = (byte)Math.Clamp(140 + (shade / 2), 110, 165);
                buf[off + 3] = 255;
            }
        }
        return buf;
    }
}
