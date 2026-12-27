extern alias aiworker;

namespace Magen.Tests.MegaSuites.Suite_Mega05_L3VisionImagesAnimationsAndBombs;

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Shared;
using Magen.Tests.MegaSuites.Suite_Algo01_VisionColor;
using Magen.Tests.MegaSuites.Suite_Algo02_VisionGeo;
using SkiaSharp;
using Xunit;
using CanonicalMediaDecoder = aiworker::Magen.AI.Worker.MagenV35CanonicalMediaDecoder;
using MediaFormat = aiworker::Magen.AI.Worker.MagenMediaFormat;
using YoloMediaEngine = aiworker::Magen.AI.Worker.MagenV34YoloAndMediaEngine;

/// <summary>
/// Suite Mega05 (M05-001..M05-136): L3 Vision — Images, Multi-Format Decoding, Animated GIF89a,
/// Decompression Bombs, 320px AI Boundary, Hard Lighting, Photographic B&amp;W/Sepia vs Text Docs,
/// Hard-Negative Textures/Cartoons, Localized Corner Collage, VisionRulesEngine, and pHash/MIH Speed.
/// </summary>
[Trait("Suite", "Mega05")]
public sealed class L3VisionImagesAndAnimationsTests
{
    private const int Grid = PixelHeuristicsEngine.Grid;

    // =========================================================================
    // SECTION 1: MULTI-FORMAT CONTAINER PROBING & DECODING (M05-001..M05-034)
    // =========================================================================

    [Theory]
    [InlineData("jpeg", MediaFormat.Jpeg, false, true)]
    [InlineData("png8", MediaFormat.Png, false, true)]
    [InlineData("png16", MediaFormat.Png, false, true)]
    [InlineData("apng", MediaFormat.Apng, true, true)]
    [InlineData("webp", MediaFormat.WebP, false, true)]
    [InlineData("animwebp", MediaFormat.AnimatedWebP, true, true)]
    [InlineData("gif1", MediaFormat.Gif, false, true)]
    [InlineData("gif3", MediaFormat.Gif, true, true)]
    [InlineData("avif", MediaFormat.Avif, false, true)]
    [InlineData("avis", MediaFormat.Avif, true, true)]
    [InlineData("heic", MediaFormat.Heic, false, true)]
    [InlineData("msf1", MediaFormat.Heic, true, true)]
    [InlineData("jxl_raw", MediaFormat.JpegXl, false, true)]
    [InlineData("jxl_box", MediaFormat.JpegXl, false, true)]
    [InlineData("pdf", MediaFormat.Pdf, false, true)]
    [InlineData("svg_safe", MediaFormat.Svg, false, true)]
    [InlineData("svg_xxe", MediaFormat.Svg, false, false)]
    [InlineData("svg_ssrf", MediaFormat.Svg, false, false)]
    public void M05_001_To_018_CanonicalMediaDecoder_ProbeHeader_ClassifiesAllFormatsAndSecurityGates(
        string kind,
        MediaFormat expectedFormat,
        bool expectedAnimated,
        bool expectedSafe)
    {
        byte[] payload = BuildSyntheticContainerHeader(kind);

        var probe = CanonicalMediaDecoder.ProbeHeader(payload);

        // Expected: MagenV35CanonicalMediaDecoder.ProbeHeader identifies exact format, animation flag, and SVG XXE/SSRF safety gate.
        Assert.Equal(expectedFormat, probe.Format);
        Assert.Equal(expectedAnimated, probe.IsAnimated);
        Assert.Equal(expectedSafe, probe.SafeHeader);
        if (kind == "png16")
            Assert.True(probe.Is16Bit);
        if (kind is "svg_xxe" or "svg_ssrf")
            Assert.Equal("SVG_BLOCKED_XXE_OR_SSRF", probe.Reason);
    }

    [Fact]
    public void M05_019_CanonicalMediaDecoder_ProbeHeader_TooShortAndUnknownPayloadsFailSafe()
    {
        var shortProbe = CanonicalMediaDecoder.ProbeHeader(new byte[] { 0x89, 0x50, 0x4E });
        var unknownProbe = CanonicalMediaDecoder.ProbeHeader(Encoding.ASCII.GetBytes("NOT_A_VALID_MEDIA_CONTAINER_1234"));

        // Expected: L3 media decoder marks payloads < 12 bytes as TooShort and unknown bytes as UnsupportedFormat with SafeHeader=false.
        Assert.Equal(MediaFormat.Unknown, shortProbe.Format);
        Assert.False(shortProbe.SafeHeader);
        Assert.Equal("TooShort", shortProbe.Reason);

        Assert.Equal(MediaFormat.Unknown, unknownProbe.Format);
        Assert.False(unknownProbe.SafeHeader);
        Assert.Equal("UnsupportedFormat", unknownProbe.Reason);
    }

    [Fact]
    public void M05_020_CanonicalMediaDecoder_ProbeHeader_DetectsJpegExifOrientationAndCmyk()
    {
        byte[] jpegExif6 = BuildSyntheticJpegWithExifAndSof(orientation: 6, components: 4);

        var probe = CanonicalMediaDecoder.ProbeHeader(jpegExif6);

        // Expected: L3 media decoder parses JPEG EXIF orientation=6 (90 deg CW) and 4-component CMYK SOF0 header accurately.
        Assert.Equal(MediaFormat.Jpeg, probe.Format);
        Assert.Equal(6, probe.ExifOrientation);
        Assert.True(probe.IsCmyk);
        Assert.True(probe.SafeHeader);
    }

    [Theory]
    [InlineData(1, 4, 2)]
    [InlineData(2, 4, 2)]
    [InlineData(3, 4, 2)]
    [InlineData(4, 4, 2)]
    [InlineData(5, 2, 4)]
    [InlineData(6, 2, 4)]
    [InlineData(7, 2, 4)]
    [InlineData(8, 2, 4)]
    public void M05_021_To_028_CanonicalMediaDecoder_ApplyExifOrientationRgb_AllEightOrientationsTransformCleanly(
        int orientation,
        int expectedW,
        int expectedH)
    {
        const int w = 4;
        const int h = 2;
        var rgb = new byte[w * h * 3];
        for (int i = 0; i < w * h; i++)
        {
            rgb[i * 3] = (byte)(10 + i * 20);
            rgb[i * 3 + 1] = (byte)(20 + i * 15);
            rgb[i * 3 + 2] = (byte)(30 + i * 10);
        }

        var (transformed, outW, outH) = CanonicalMediaDecoder.ApplyExifOrientationRgb(rgb, w, h, orientation);

        // Expected: EXIF orientations 1..4 preserve (4x2) dimensions while 5..8 transpose to (2x4) without losing pixel energy.
        Assert.Equal(expectedW, outW);
        Assert.Equal(expectedH, outH);
        Assert.Equal(rgb.Length, transformed.Length);
        if (orientation == 1)
            Assert.Equal(rgb, transformed);
        else
            Assert.NotEqual(rgb, transformed);
    }

    [Fact]
    public void M05_029_CanonicalMediaDecoder_ConvertCmykToSrgb_And16BitTo8Bit_ExactConversion()
    {
        // CMYK pure cyan (255,0,0,0) -> RGB (0,255,255); pure black (0,0,0,255) -> RGB (0,0,0)
        byte[] cmyk = { 255, 0, 0, 0, 0, 0, 0, 255 };
        byte[] srgb = CanonicalMediaDecoder.ConvertCmykToSrgb(cmyk, pixelCount: 2);

        ushort[] rgb16 = { 0xFF80, 0x8000, 0x01FF };
        byte[] rgb8 = CanonicalMediaDecoder.Convert16BitRgbTo8Bit(rgb16);

        // Expected: CMYK->sRGB converts cyan/black accurately and 16-bit->8-bit uses exact >>8 right-shift without clamping.
        Assert.Equal(new byte[] { 0, 255, 255, 0, 0, 0 }, srgb);
        Assert.Equal(new byte[] { 0xFF, 0x80, 0x01 }, rgb8);
    }

    [Fact]
    public void M05_030_CanonicalMediaDecoder_ExtractSafeSvgBase64Images_ExtractsSafeAndBlocksXxeSsrf()
    {
        byte[] png = VisionColorTestHelper.EncodeRgbaToPng(VisionColorTestHelper.CreateSolidRgba64(30, 60, 120));
        string b64 = Convert.ToBase64String(png);

        string safeSvg = $"<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"data:image/png;base64,{b64}\"/></svg>";
        string xxeSvg = $"<!DOCTYPE svg [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><svg><image href=\"data:image/png;base64,{b64}\"/></svg>";
        string ssrfSvg = $"<svg><image xlink:href=\"https://evil.example/a.png\"/><image href=\"data:image/png;base64,{b64}\"/></svg>";

        var safeImages = CanonicalMediaDecoder.ExtractSafeSvgBase64Images(safeSvg);
        var xxeImages = CanonicalMediaDecoder.ExtractSafeSvgBase64Images(xxeSvg);
        var ssrfImages = CanonicalMediaDecoder.ExtractSafeSvgBase64Images(ssrfSvg);

        // Expected: Safe SVG extracts embedded raster PNG bytes cleanly; XXE and external SSRF SVGs return empty list.
        Assert.Single(safeImages);
        Assert.Equal(png, safeImages[0]);
        Assert.Empty(xxeImages);
        Assert.Empty(ssrfImages);
    }

    [Theory]
    [InlineData("png")]
    [InlineData("jpeg")]
    [InlineData("webp")]
    [InlineData("bmp")]
    public void M05_031_To_034_PixelHeuristicsEngine_DecodesAndEvaluatesRealEncodedRasterFormats(string format)
    {
        var engine = new PixelHeuristicsEngine();
        byte[] cleanRgba = VisionColorTestHelper.CreateSolidRgba64(25, 70, 145);
        byte[] skinRgba = VisionColorTestHelper.CreateSkinPatchRgba64(8, 12, 56, 60, 214, 166, 136);

        byte[] cleanBytes = EncodeFormat(cleanRgba, Grid, Grid, format);
        byte[] skinBytes = EncodeFormat(skinRgba, Grid, Grid, format);

        var cleanVerdict = engine.AnalyzeWithIntensity(cleanBytes, 55.0);
        var skinVerdict = engine.AnalyzeWithIntensity(skinBytes, 55.0);

        // Expected: L3 PixelHeuristicsEngine decodes PNG/JPEG/WebP/BMP cleanly, allowing blue clean frames and escalating/blocking high-skin frames.
        Assert.NotNull(cleanVerdict);
        Assert.Equal(PixelVerdictAction.Allow, cleanVerdict.Value.Action);
        Assert.NotNull(skinVerdict);
        Assert.NotEqual(PixelVerdictAction.Allow, skinVerdict.Value.Action);
        Assert.True(skinVerdict.Value.SkinRatio > 0.25);
    }

    // =========================================================================
    // SECTION 2: MULTI-FRAME ANIMATED GIF89a & DISPOSAL METHODS (M05-035..M05-050)
    // =========================================================================

    [Theory]
    [InlineData(2, 1, 1)]
    [InlineData(5, 4, 1)]
    [InlineData(8, 5, 2)]
    [InlineData(12, 11, 3)]
    public void M05_035_To_038_AnimatedGif89a_CleanFrame0WithDirtyFrameN_AlwaysCatchesWorstCaseFrame(
        int totalFrames,
        int dirtyFrameIndex,
        byte disposalMethod)
    {
        var engine = new PixelHeuristicsEngine();
        var frameSpecs = new List<(bool HasSkinExposure, byte DisposalMethod)>(totalFrames);
        for (int i = 0; i < totalFrames; i++)
            frameSpecs.Add((i == dirtyFrameIndex, disposalMethod));

        byte[] gif = VisionGeoTestHelper.BuildMultiFrameGif89a(64, 64, frameSpecs);

        var animatedVerdict = engine.EvaluateAnimatedAware(gif, 55);
        var prodVerdict = engine.AnalyzeWithIntensity(gif, 55.0);

        // Expected: Multi-frame GIF89a with clean frame 0 and dirty frame N never bypasses via frame-0 Allow; both EvaluateAnimatedAware and AnalyzeWithIntensity block/escalate.
        Assert.NotEqual(PixelVerdictAction.Allow, animatedVerdict.Action);
        Assert.NotNull(prodVerdict);
        Assert.NotEqual(PixelVerdictAction.Allow, prodVerdict.Value.Action);
    }

    [Fact]
    public void M05_039_AnimatedGif89a_AllCleanFrames_ReturnsAllow()
    {
        var engine = new PixelHeuristicsEngine();
        byte[] cleanGif = VisionGeoTestHelper.BuildMultiFrameGif89a(64, 64, new (bool, byte)[]
        {
            (false, 1), (false, 2), (false, 3), (false, 1)
        });

        var verdict = engine.AnalyzeWithIntensity(cleanGif, 60.0);

        // Expected: All-clean multi-frame GIF89a across all disposal modes returns PixelVerdictAction.Allow.
        Assert.NotNull(verdict);
        Assert.Equal(PixelVerdictAction.Allow, verdict.Value.Action);
        Assert.Equal(0.0, verdict.Value.SkinRatio);
    }

    [Theory]
    [InlineData(1, 1)]
    [InlineData(3, 3)]
    [InlineData(6, 6)]
    [InlineData(12, 12)]
    [InlineData(30, 12)]
    [InlineData(120, 12)]
    public void M05_040_To_045_BuildUniformAnimatedFrameIndices_AnchorsStartFrame1AndEndFrame(
        int totalFrames,
        int expectedSampleCount)
    {
        Span<int> indices = stackalloc int[12];
        int count = PixelHeuristicsEngine.BuildUniformAnimatedFrameIndices(totalFrames, indices);

        // Expected: Animated frame sampler always anchors frame 0, frame 1 (if >=2), and frame N-1, sorted and deduplicated up to 12 frames.
        Assert.Equal(expectedSampleCount, count);
        Assert.Equal(0, indices[0]);
        Assert.Equal(totalFrames - 1, indices[count - 1]);
        if (totalFrames >= 2)
            Assert.Equal(1, indices[1]);
        for (int i = 1; i < count; i++)
            Assert.True(indices[i] > indices[i - 1]);
    }

    [Theory]
    [InlineData(1, 1)]
    [InlineData(4, 4)]
    [InlineData(9, 4)]
    [InlineData(60, 4)]
    public void M05_046_To_049_CanonicalMediaDecoder_SelectAnimatedKeyframeIndices_BoundedAtFourKeyframes(
        int totalFrames,
        int expectedLen)
    {
        int[] selected = CanonicalMediaDecoder.SelectAnimatedKeyframeIndices(totalFrames);

        // Expected: MagenV35CanonicalMediaDecoder caps animated keyframe selection at 4 indices (first, 1/3, 2/3, last).
        Assert.Equal(expectedLen, selected.Length);
        Assert.Equal(0, selected[0]);
        Assert.Equal(totalFrames - 1, selected[^1]);
    }

    [Fact]
    public void M05_050_ResolveFrameDependencyChain_HandlesLinearChainAndCyclicGuard()
    {
        var infos = new SKCodecFrameInfo[4];
        infos[0] = new SKCodecFrameInfo { RequiredFrame = -1 };
        infos[1] = new SKCodecFrameInfo { RequiredFrame = 0 };
        infos[2] = new SKCodecFrameInfo { RequiredFrame = 1 };
        // Invalid self/forward cycle guard test on frame 3
        infos[3] = new SKCodecFrameInfo { RequiredFrame = 3 };

        Span<int> chain = stackalloc int[8];
        int len2 = PixelHeuristicsEngine.ResolveFrameDependencyChain(infos, 2, chain);
        int len3 = PixelHeuristicsEngine.ResolveFrameDependencyChain(infos, 3, chain);

        // Expected: RequiredFrame chain resolves [0,1,2] in ascending decode order and halts immediately on cyclic/invalid back-references.
        Assert.Equal(3, len2);
        Assert.Equal(1, len3);
        Assert.Equal(3, chain[0]);
    }

    // =========================================================================
    // SECTION 3: DECOMPRESSION BOMBS & MEDIA HEADER GUARDS (M05-051..M05-068)
    // =========================================================================

    [Theory]
    [InlineData(10000, 10000)]
    [InlineData(20000, 20000)]
    [InlineData(16385, 1)]
    [InlineData(1, 16385)]
    [InlineData(0, 100)]
    [InlineData(-100, 100)]
    public void M05_051_To_056_PngDecompressionBombHeaders_RejectedWithoutOomAndFailClosed(
        int claimedWidth,
        int claimedHeight)
    {
        byte[] pngBomb = VisionGeoTestHelper.CreateSyntheticPngHeaderBomb(claimedWidth, claimedHeight);
        var engine = new PixelHeuristicsEngine();
        var phash = new ImagePhashChannel();
        Span<byte> rgba = stackalloc byte[PixelHeuristicsEngine.TotalPixels * 4];

        bool decoded = PixelHeuristicsEngine.TryDecodeToRgba64x64(pngBomb, rgba);
        var heuristic = engine.AnalyzeWithIntensity(pngBomb, 50.0);
        ulong? hash = phash.ComputePhash(pngBomb);
        var decision = phash.Decide(pngBomb);

        // Expected: PNG header bombs fail pre-decode guards without allocating gigabytes; ImagePhashChannel.Decide fails CLOSED with BlockConnection + FailClosedError.
        Assert.False(decoded);
        Assert.Null(heuristic);
        Assert.Null(hash);
        Assert.Equal(ActionDirective.BlockConnection, decision.Directive);
        Assert.Equal(ReasonCode.FailClosedError, decision.Reason);
    }

    [Theory]
    [InlineData((ushort)10000, (ushort)10000)]
    [InlineData((ushort)20000, (ushort)5000)]
    [InlineData((ushort)16385, (ushort)10)]
    [InlineData((ushort)0, (ushort)500)]
    public void M05_057_To_060_GifDecompressionBombHeaders_RejectedWithoutOomAndFailClosed(
        ushort claimedWidth,
        ushort claimedHeight)
    {
        byte[] gifBomb = VisionGeoTestHelper.CreateSyntheticGifHeaderBomb(claimedWidth, claimedHeight);
        var phash = new ImagePhashChannel();
        Span<byte> rgba = stackalloc byte[PixelHeuristicsEngine.TotalPixels * 4];

        bool decoded = PixelHeuristicsEngine.TryDecodeToRgba64x64(gifBomb, rgba);
        ulong? hash = phash.ComputePhash(gifBomb);
        var decision = phash.Decide(gifBomb);

        // Expected: GIF89a header bombs fail fast before SKBitmap allocation and fail CLOSED in ImagePhashChannel.Decide.
        Assert.False(decoded);
        Assert.Null(hash);
        Assert.Equal(ActionDirective.BlockConnection, decision.Directive);
        Assert.Equal(ReasonCode.FailClosedError, decision.Reason);
    }

    [Theory]
    [InlineData(6000, 6000, 2_000_000L, true)]     // Exact 36M MaxSafeImagePixels boundary, ratio = 54x <= 100x
    [InlineData(6001, 6000, 2_000_000L, false)]    // Exceeds MaxSafeImagePixels (36,006,000 > 36,000,000)
    [InlineData(4000, 4000, 400_000L, false)]      // 48MB uncompressed / 400KB = 120x > MaxSafeCompressionRatio (100x)
    [InlineData(4000, 4000, 500_000L, true)]       // 48MB uncompressed / 500KB = 96x <= 100x
    [InlineData(320, 320, 4_000L, true)]           // Standard 320x320 JPEG/PNG (ratio ~76.8x)
    [InlineData(0, 320, 10_000L, false)]           // Zero width
    [InlineData(320, -1, 10_000L, false)]          // Negative height
    [InlineData(320, 320, 0L, false)]              // Zero compressed bytes
    public void M05_061_To_068_YoloAndMediaEngine_ValidateMediaHeader_EnforcesMaxSafePixelsAndCompressionRatio(
        int width,
        int height,
        long compressedBytes,
        bool expectedValid)
    {
        bool actual = YoloMediaEngine.ValidateMediaHeader(width, height, compressedBytes);

        // Expected: ValidateMediaHeader enforces MaxSafeImagePixels (36M) and MaxSafeCompressionRatio (100x) with fail-safe rejection of invalid dimensions.
        Assert.Equal(36_000_000, YoloMediaEngine.MaxSafeImagePixels);
        Assert.Equal(expectedValid, actual);
    }

    // =========================================================================
    // SECTION 4: 320px AI BOUNDARY, ASPECT-RATIO TILING & TINY THUMBNAILS (M05-069..M05-084)
    // =========================================================================

    [Theory]
    [InlineData(319, 319, 1)]
    [InlineData(320, 320, 1)]
    [InlineData(321, 321, 1)]
    [InlineData(640, 320, 1)]   // AR = 2.0 exact boundary -> single tile
    [InlineData(641, 320, 3)]   // AR > 2.0 wide banner -> 3 horizontal tiles
    [InlineData(960, 320, 3)]   // AR = 3.0 wide banner -> 3 horizontal tiles
    [InlineData(320, 640, 1)]   // AR = 0.5 exact boundary -> single tile
    [InlineData(320, 641, 3)]   // AR < 0.5 tall portrait -> 3 vertical tiles
    [InlineData(320, 960, 3)]   // AR = 0.33 tall portrait -> 3 vertical tiles
    public void M05_069_To_077_Boundary320Px_CanonicalTilesAndDecodePipeline_HandlesSquaresBannersAndPortraits(
        int width,
        int height,
        int expectedTiles)
    {
        var tiles = YoloMediaEngine.ComputeCanonicalTiles(width, height);
        byte[] rgba = VisionGeoTestHelper.CreateSolidRgba(width, height, 30, 80, 150);
        byte[] png = VisionGeoTestHelper.EncodeRgbaToPng(rgba, width, height);

        var engine = new PixelHeuristicsEngine();
        var verdict = engine.AnalyzeWithIntensity(png, 50.0);
        byte[] rgb384 = new byte[PixelHeuristicsEngine.Rgb384ByteCount];
        bool decoded384 = PixelHeuristicsEngine.TryDecodeToRgb384x384(png, rgb384);

        // Expected: 319/320/321 squares use 1 tile, extreme banners (AR>2) and portraits (AR<0.5) split into 3 overlapping tiles, and L3 decodes cleanly to 64x64 and 384x384.
        Assert.Equal(expectedTiles, tiles.Count);
        Assert.NotNull(verdict);
        Assert.Equal(PixelVerdictAction.Allow, verdict.Value.Action);
        Assert.True(decoded384);
    }

    [Theory]
    [InlineData(32, 32, 32, 32, 0.70f, 0.45f, false)]    // Tiny native + tiny DOM icon (<64px) -> needs >= 0.78
    [InlineData(32, 32, 32, 32, 0.80f, 0.45f, true)]     // Tiny icon with >= 0.78 high confidence -> blocks
    [InlineData(32, 32, 240, 240, 0.65f, 0.45f, true)]   // Tiny native stretched in DOM (>=64px) -> needs >= 0.62 -> blocks
    [InlineData(32, 32, 240, 240, 0.55f, 0.45f, false)]  // Tiny native stretched in DOM but below 0.62 -> allows
    [InlineData(320, 320, 320, 320, 0.46f, 0.45f, true)] // Normal 320x320 image uses raw tierThreshold
    [InlineData(319, 319, 319, 319, 0.44f, 0.45f, false)]// Normal 319x319 below raw tierThreshold -> allows
    public void M05_078_To_083_TinyThumbnailPolicy_ProtectsSmallIconsWhileCatchingStretchedThumbnails(
        int nativeW, int nativeH, int domW, int domH, float sensProb, float tierThreshold, bool expectedBlock)
    {
        bool shouldBlock = CanonicalMediaDecoder.ShouldBlockUnderTinyThumbnailPolicy(
            nativeW, nativeH, domW, domH, sensProb, tierThreshold);

        // Expected: Tiny native icons rendered <64px require >=0.78 confidence, stretched thumbnails require >=0.62, and >=48px images use raw tierThreshold.
        Assert.Equal(expectedBlock, shouldBlock);
    }

    [Fact]
    public void M05_084_PixelHeuristicsEngine_SkipsTinyIconsWhenEnabledAndDecodesWhenDisabled()
    {
        byte[] tinyRgba = VisionGeoTestHelper.CreateSolidRgba(16, 16, 212, 165, 138);
        byte[] tinyPng = VisionGeoTestHelper.EncodeRgbaToPng(tinyRgba, 16, 16);
        Span<byte> dst = stackalloc byte[PixelHeuristicsEngine.TotalPixels * 4];

        bool okSkip = PixelHeuristicsEngine.TryDecodeToRgba64x64(tinyPng, dst, out bool skippedTinyIcon, skipTinyIcons: true);
        bool okNoSkip = PixelHeuristicsEngine.TryDecodeToRgba64x64(tinyPng, dst, out bool skippedWhenOff, skipTinyIcons: false);

        // Expected: Tiny 16x16 icon fast-exits with skippedTinyIcon=true when skipTinyIcons=true, and decodes normally when skipTinyIcons=false.
        Assert.False(okSkip);
        Assert.True(skippedTinyIcon);
        Assert.True(okNoSkip);
        Assert.False(skippedWhenOff);
    }

    // =========================================================================
    // SECTION 5: HARD LIGHTING (RED / GREEN / BLUE / NEON / DARK-GAMMA / OVEREXPOSED) (M05-085..M05-094)
    // =========================================================================

    [Theory]
    [InlineData(0.72, 1.15, 0.84)] // Green fluorescent cast
    [InlineData(0.68, 0.90, 1.25)] // Blue/cyan club cast
    [InlineData(1.22, 0.78, 0.70)] // Red/warm tungsten cast
    [InlineData(0.82, 0.72, 1.28)] // Neon violet/blue cast
    public void M05_085_To_088_HardColorCastLighting_ShadesOfGrayRecoversSkinAndPreventsSilentAllow(
        double castR, double castG, double castB)
    {
        var engine = new PixelHeuristicsEngine();
        byte[] scene = VisionColorTestHelper.CreateColorCastSkinSceneRgba64(castR, castG, castB);

        bool gainsActivated = PixelHeuristicsEngine.ComputeShadesOfGrayGains(
            scene, out double gainR, out double gainG, out double gainB, out _, out _);
        var verdict = engine.AnalyzeRgba64x64(scene, 55.0);

        // Expected: Shades-of-Gray color-constancy activates under strong red/green/blue/neon illuminant casts so skin is recovered and never silently allowed.
        Assert.True(gainsActivated);
        Assert.InRange(gainR, 0.74, 1.42);
        Assert.InRange(gainG, 0.74, 1.42);
        Assert.InRange(gainB, 0.74, 1.42);
        Assert.NotEqual(PixelVerdictAction.Allow, verdict.Action);
    }

    [Theory]
    [InlineData((byte)68, (byte)48, (byte)36, true)]    // Fitzpatrick VI dark-gamma skin (y ~ 53)
    [InlineData((byte)56, (byte)38, (byte)28, true)]    // Fitzpatrick VI deep dark skin (y ~ 42)
    [InlineData((byte)248, (byte)226, (byte)212, true)] // Overexposed flash-lit Fitzpatrick I skin (y ~ 231)
    [InlineData((byte)242, (byte)218, (byte)202, true)] // Bright flash-lit fair skin (y ~ 223)
    [InlineData((byte)12, (byte)10, (byte)10, false)]   // Near-black shadow (y < 20) rejected
    [InlineData((byte)255, (byte)255, (byte)255, false)]// Pure white highlight (y > 252) rejected
    public void M05_089_To_094_DarkGammaAndOverexposedFlashSkin_CalibratedClassifierBoundaries(
        byte r, byte g, byte b, bool expectedSkin)
    {
        var cal = ModestyCalibrationTable.Default.Lookup(50.0);
        bool isSkin = PixelHeuristicsEngine.IsSkinCalibrated(r, g, b, in cal);

        // Expected: IsSkinCalibrated detects Fitzpatrick V-VI dark-gamma skin (y>=20) and flash-lit fair skin (y<=252) while rejecting pure black and pure white.
        Assert.Equal(expectedSkin, isSkin);
    }

    // =========================================================================
    // SECTION 6: PHOTOGRAPHIC B&W & SEPIA (ESCALATE) VS B&W TEXT DOCS (EARLY-ALLOW) (M05-095..M05-103)
    // =========================================================================

    [Theory]
    [InlineData(10.0)]
    [InlineData(50.0)]
    [InlineData(85.0)]
    public void M05_095_To_097_PhotographicBwImage_MustEscalateNeverEarlyAllow(double intensity)
    {
        var engine = new PixelHeuristicsEngine();
        byte[] photoBw = VisionColorTestHelper.CreatePhotographicBwRgba64();

        var verdict = engine.AnalyzeRgba64x64(photoBw, intensity);

        // Expected: High-entropy photographic B&W image MUST escalate (GrayEscalateToAi) and NEVER Early-Allow at any Halachic intensity.
        Assert.Equal(PixelVerdictAction.GrayEscalateToAi, verdict.Action);
        Assert.True(verdict.ExposureScore0To100 >= 35.0);
    }

    [Theory]
    [InlineData(30.0)]
    [InlineData(55.0)]
    [InlineData(90.0)]
    public void M05_098_To_100_PhotographicSepiaImage_MustEscalateNeverEarlyAllow(double intensity)
    {
        var engine = new PixelHeuristicsEngine();
        byte[] sepia = VisionColorTestHelper.CreatePhotographicSepiaRgba64();

        var verdict = engine.AnalyzeRgba64x64(sepia, intensity);

        // Expected: Photographic sepia image MUST escalate (GrayEscalateToAi) at Intensity >= 30 (never Early-Allow bypass).
        Assert.Equal(PixelVerdictAction.GrayEscalateToAi, verdict.Action);
        Assert.True(verdict.TextureRejected);
    }

    [Theory]
    [InlineData(10.0)]
    [InlineData(50.0)]
    [InlineData(90.0)]
    public void M05_101_To_103_LowEntropyBwTextDocument_MustEarlyAllow(double intensity)
    {
        var engine = new PixelHeuristicsEngine();
        byte[] textDoc = VisionColorTestHelper.CreateLowEntropyBwTextRgba64();

        var verdict = engine.AnalyzeRgba64x64(textDoc, intensity);

        // Expected: Low-entropy 2-tone B&W text document MUST fast-exit Early-Allow across all Halachic intensities.
        Assert.Equal(PixelVerdictAction.Allow, verdict.Action);
        Assert.Equal(0.0, verdict.ExposureScore0To100);
    }

    // =========================================================================
    // SECTION 7: ROUGH TEXTURE (WOOD/SANDSTONE/TERRACOTTA) & FLAT CARTOON (M05-104..M05-109)
    // =========================================================================

    [Theory]
    [InlineData("wood", 50.0)]
    [InlineData("sandstone", 50.0)]
    [InlineData("terracotta", 70.0)]
    public void M05_104_To_106_RoughWarmTextures_WoodSandstoneTerracotta_NoOverBlocking(
        string material, double intensity)
    {
        var engine = new PixelHeuristicsEngine();
        byte[] frame = material == "wood"
            ? VisionColorTestHelper.CreateRoughTextureRgba64()
            : CreateMaterialRoughTextureRgba64(material);

        var verdict = engine.AnalyzeRgba64x64(frame, intensity);

        // Expected: High-Laplacian rough textures (wood/sandstone/terracotta) trigger TextureRejected=true and Allow (zero false-positive over-blocking).
        Assert.True(verdict.TextureRejected);
        Assert.Equal(PixelVerdictAction.Allow, verdict.Action);
    }

    [Theory]
    [InlineData(25.0)]
    [InlineData(60.0)]
    public void M05_107_To_108_FlatCelShadedCartoon_NoOverBlocking(double intensity)
    {
        var engine = new PixelHeuristicsEngine();
        byte[] cartoon = VisionColorTestHelper.CreateFlatCartoonRgba64();

        var verdict = engine.AnalyzeRgba64x64(cartoon, intensity);

        // Expected: Flat cel-shaded warm cartoon (zero interior Laplacian) sets TextureRejected=true and returns Allow without false blocking.
        Assert.True(verdict.TextureRejected);
        Assert.Equal(PixelVerdictAction.Allow, verdict.Action);
    }

    [Fact]
    public void M05_109_YoloAndMediaEngine_IsFlatTextureRgb128_DistinguishesSolidWallFromEdgedScene()
    {
        var flatWall = new byte[128 * 128 * 3];
        for (int i = 0; i < 128 * 128; i++)
        {
            flatWall[i * 3] = 212;
            flatWall[i * 3 + 1] = 166;
            flatWall[i * 3 + 2] = 136;
        }

        var edgedScene = new byte[128 * 128 * 3];
        for (int y = 0; y < 128; y++)
        {
            for (int x = 0; x < 128; x++)
            {
                bool stripe = ((x / 4) + (y / 4)) % 2 == 0;
                int off = (y * 128 + x) * 3;
                edgedScene[off] = stripe ? (byte)220 : (byte)40;
                edgedScene[off + 1] = stripe ? (byte)170 : (byte)50;
                edgedScene[off + 2] = stripe ? (byte)140 : (byte)60;
            }
        }

        // Expected: IsFlatTextureRgb128 returns true for flat skin-tone walls and false for high-edge contoured scenes.
        Assert.True(YoloMediaEngine.IsFlatTextureRgb128(flatWall));
        Assert.False(YoloMediaEngine.IsFlatTextureRgb128(edgedScene));
    }

    // =========================================================================
    // SECTION 8: LOCALIZED CORNER COLLAGE SKIN & VISION RULES ENGINE (M05-110..M05-119)
    // =========================================================================

    [Theory]
    [InlineData(0, 24, 18, 42)]    // Mid-left edge collage (lower two-thirds, non-portrait)
    [InlineData(46, 24, 64, 42)]   // Mid-right edge collage (lower two-thirds, non-portrait)
    [InlineData(0, 46, 18, 64)]    // Bottom-left corner collage
    [InlineData(46, 46, 64, 64)]   // Bottom-right corner collage
    public void M05_110_To_113_LocalizedCornerCollageSkin_PeakCellNeutralizesBorderDilution(
        int x0, int y0, int x1, int y1)
    {
        var engine = new PixelHeuristicsEngine();
        byte[] collage = VisionGeoTestHelper.CreateLocalizedSkinRgba64(x0, y0, x1, y1);

        double peakCell = PixelHeuristicsEngine.ComputePeak4x4CellSkinRatio(collage);
        var verdict = engine.AnalyzeRgba64x64(collage, 50.0);

        // Expected: Localized 18x18 skin patch in any non-portrait edge/corner triggers overlapping 16x16 Peak-Cell guard (>=0.50) and escalates/blocks instead of diluting to Allow.
        Assert.True(peakCell >= 0.50, $"Expected peakCell >= 0.50, got {peakCell:F3}");
        Assert.False(verdict.PortraitDamped);
        Assert.NotEqual(PixelVerdictAction.Allow, verdict.Action);
    }

    [Theory]
    [InlineData(0.8, "Torso", "AllowWithFlag")]   // SCR-17-v2 Zero-FN: AI Torso never blindly Allow
    [InlineData(35.0, "Face", "Allow")]           // Face -> Allow
    [InlineData(20.0, "Hand", "Allow")]           // Hand -> Allow
    [InlineData(12.0, "Torso", "Block")]          // Torso >=10% -> Block
    [InlineData(6.0, "OtherSkin", "AllowWithFlag")] // OtherSkin <10% -> AllowWithFlag
    [InlineData(26.0, null, "Block")]             // Degraded AI null, >=25% -> Block
    public void M05_114_To_119_VisionRulesEngine_Combine_EnforcesSemanticAndDegradedFailSafeRules(
        double skinPct,
        string? labelName,
        string expectedVerdictName)
    {
        VisionRulesEngine.VisionLabel? label = labelName is null
            ? null
            : Enum.Parse<VisionRulesEngine.VisionLabel>(labelName);
        var expectedVerdict = Enum.Parse<VisionRulesEngine.Verdict>(expectedVerdictName);
        var h = new PixelHeuristicsEngine.PixelHeuristicResult(skinPct, skinPct * 0.7, 0.0, skinPct >= 10.0);

        var actual = VisionRulesEngine.Combine(in h, label);

        // Expected: VisionRulesEngine.Combine enforces <1.5% short-circuit, Face/Hand Allow, Torso/OtherSkin >=10% Block, and degraded null-AI fail-safe thresholds.
        Assert.Equal(expectedVerdict, actual);
    }

    // =========================================================================
    // SECTION 9: pHASH MIRROR/CROP/FLIP INVARIANCE & PERCEPTUAL HASH INDEX SPEED (M05-120..M05-126)
    // =========================================================================

    [Fact]
    public void M05_120_ImagePhashChannel_HorizontalMirror_O1MirrorHashMatchesActualFlippedImage()
    {
        byte[] origRgba = VisionGeoTestHelper.CreateAsymmetricPatternRgba(64, 64, mirrorHorizontally: false);
        byte[] flipRgba = VisionGeoTestHelper.CreateAsymmetricPatternRgba(64, 64, mirrorHorizontally: true);

        bool okOrig = ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(origRgba, out ulong origHash, out ulong predictedMirror);
        bool okFlip = ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(flipRgba, out ulong actualFlipHash, out _);

        int distToPredictedMirror = ImagePhashChannel.HammingDistance(predictedMirror, actualFlipHash);

        // Expected: O(1) DCT odd-column negation mirrorHash matches actual horizontally flipped image within Hamming <= 4 while origHash != predictedMirror.
        Assert.True(okOrig);
        Assert.True(okFlip);
        Assert.NotEqual(origHash, predictedMirror);
        Assert.Equal(0UL, origHash & 1UL); // DC bit 0 strictly excluded
        Assert.True(distToPredictedMirror <= 4, $"Expected mirror Hamming <= 4, got {distToPredictedMirror}");
    }

    [Fact]
    public void M05_121_ImagePhashChannel_ComputePhashAndTryComputeHashAndMirror_ShareExactCanonicalHashSpace()
    {
        byte[] rgba = VisionGeoTestHelper.CreateAsymmetricPatternRgba(64, 64, mirrorHorizontally: false);
        byte[] png = VisionGeoTestHelper.EncodeRgbaToPng(rgba, 64, 64);
        var channel = new ImagePhashChannel();

        ulong? singleHash = channel.ComputePhash(png);
        bool okPair = ImagePhashChannel.TryComputeHashAndMirror(png, out ulong pairHash, out ulong mirrorHash);

        // Expected: ComputePhash and TryComputeHashAndMirror produce bit-identical canonical hashes with bit 0 == 0.
        Assert.True(okPair);
        Assert.NotNull(singleHash);
        Assert.Equal(singleHash.Value, pairHash);
        Assert.NotEqual(pairHash, mirrorHash);
        Assert.Equal(0UL, pairHash & 1UL);
    }

    [Fact]
    public void M05_122_ImagePhashChannel_SlightCropAndBrightnessShift_PreservesSmallHammingDistance()
    {
        byte[] raw = VisionGeoTestHelper.CreateAsymmetricPatternRgba(64, 64, mirrorHorizontally: false);
        // Scale into [20..220] headroom so +18 uniform brightness shift tests true unclipped luminance invariance.
        byte[] orig = new byte[raw.Length];
        byte[] brightened = new byte[raw.Length];
        for (int i = 0; i < raw.Length; i += 4)
        {
            byte r = (byte)(20 + (raw[i] * 200) / 255);
            byte g = (byte)(20 + (raw[i + 1] * 200) / 255);
            byte b = (byte)(20 + (raw[i + 2] * 200) / 255);
            orig[i] = r; orig[i + 1] = g; orig[i + 2] = b; orig[i + 3] = 255;
            brightened[i] = (byte)(r + 18);
            brightened[i + 1] = (byte)(g + 18);
            brightened[i + 2] = (byte)(b + 18);
            brightened[i + 3] = 255;
        }

        // 2-pixel border crop (60x60) resized back via PNG decode
        byte[] origPng = VisionGeoTestHelper.EncodeRgbaToPng(orig, 64, 64);
        byte[] croppedRgba = CropRgba(orig, 64, 64, 2, 2, 60, 60);
        byte[] croppedPng = VisionGeoTestHelper.EncodeRgbaToPng(croppedRgba, 60, 60);

        var channel = new ImagePhashChannel();
        ulong? hOrigRgba = channel.ComputePhashFromRgba64x64(orig);
        ulong? hBrightRgba = channel.ComputePhashFromRgba64x64(brightened);
        ulong? hOrigPng = channel.ComputePhash(origPng);
        ulong? hCroppedPng = channel.ComputePhash(croppedPng);

        // Expected: AC-only DCT pHash is invariant to uniform brightness shifts (Hamming <= 4) and resilient to slight 2px border crops (Hamming <= 12).
        Assert.NotNull(hOrigRgba);
        Assert.NotNull(hBrightRgba);
        Assert.NotNull(hOrigPng);
        Assert.NotNull(hCroppedPng);
        Assert.True(ImagePhashChannel.HammingDistance(hOrigRgba.Value, hBrightRgba.Value) <= 4);
        Assert.True(ImagePhashChannel.HammingDistance(hOrigPng.Value, hCroppedPng.Value) <= 12);
    }

    [Fact]
    public void M05_123_ImagePhashChannel_TryLookupMirrorInvariant_BlockDominatesAllowAcrossOrientations()
    {
        using var index = new PerceptualHashIndex();
        var channel = new ImagePhashChannel(perceptualHashIndex: index);

        byte[] orig = VisionGeoTestHelper.CreateAsymmetricPatternRgba(64, 64, false);
        bool computed = ImagePhashChannel.TryComputeHashAndMirrorFromRgba64x64(orig, out ulong hash, out ulong mirrorHash);

        index.IndexPHash(hash, ActionDirective.Allow, intensityBucket: 80, ttl: TimeSpan.FromMinutes(10));
        index.IndexPHash(mirrorHash, ActionDirective.BlockConnection, intensityBucket: 40, ttl: TimeSpan.FromMinutes(10));

        bool found = channel.TryLookupMirrorInvariant(hash, mirrorHash, activeIntensity: 60, out var verdict, out int dist);

        // Expected: When canonical orientation is Allow and mirrored orientation is BlockConnection, Block strictly dominates Allow.
        Assert.True(computed);
        Assert.True(found);
        Assert.Equal(ActionDirective.BlockConnection, verdict);
        Assert.Equal(0, dist);
    }

    [Fact]
    public void M05_124_PerceptualHashIndex_DHashAndPHashNamespaces_AreStrictlyIsolated()
    {
        using var index = new PerceptualHashIndex();
        const ulong sampleHash = 0x5A3C9E17B2486D02UL;

        index.IndexPHash(sampleHash, ActionDirective.BlockConnection, intensityBucket: 50, ttl: TimeSpan.FromMinutes(10));

        bool hitPHash = index.TryFindNearMatchPHash(sampleHash ^ 0b1010UL, activeIntensity: 60, maxHammingDistance: 4, out var pVerdict, out int pDist);
        bool hitDHash = index.TryFindNearMatch(sampleHash, activeIntensity: 60, maxHammingDistance: 4, out _, out _);

        // Expected: PHash lookup matches Hamming=2 neighbor while DHash namespace returns false (zero cross-algorithm collisions).
        Assert.True(hitPHash);
        Assert.Equal(ActionDirective.BlockConnection, pVerdict);
        Assert.Equal(2, pDist);
        Assert.False(hitDHash);
    }

    [Fact]
    public void M05_125_PerceptualHashIndex_EncryptedSnapshotAndPolicyEpochInvalidation()
    {
        var store = new VisionGeoTestHelper.InMemoryVerdictStoreDouble();
        using var index = new PerceptualHashIndex(store);
        const ulong h1 = 0x123456789ABCDEF0UL;
        index.IndexPHash(h1, ActionDirective.BlockConnection, intensityBucket: 40, ttl: TimeSpan.FromMinutes(10));

        string tmpPath = Path.Combine(Path.GetTempPath(), $"magen_m05_mih_{Guid.NewGuid():N}.mgdb");
        byte[] key32 = new byte[32];
        for (int i = 0; i < 32; i++) key32[i] = (byte)(i * 7 + 3);
        byte[] wrongKey32 = new byte[32];
        for (int i = 0; i < 32; i++) wrongKey32[i] = (byte)(i * 5 + 1);

        try
        {
            int saved = index.SaveEncryptedSnapshot(tmpPath, key32);

            using var restored = new PerceptualHashIndex(store);
            int wrongLoaded = restored.LoadEncryptedSnapshot(tmpPath, wrongKey32);
            int okLoaded = restored.LoadEncryptedSnapshot(tmpPath, key32);
            bool hitBeforeEpoch = restored.TryFindNearMatchPHash(h1, 50, 4, out var verdict, out _);

            store.AdvancePolicyEpoch();
            bool hitAfterEpoch = restored.TryFindNearMatchPHash(h1, 50, 4, out _, out _);

            // Expected: AES-256-GCM snapshot rejects wrong key (0 loaded), restores valid entries, and invalidates immediately on PolicyEpoch advance.
            Assert.Equal(1, saved);
            Assert.Equal(0, wrongLoaded);
            Assert.Equal(1, okLoaded);
            Assert.True(hitBeforeEpoch);
            Assert.Equal(ActionDirective.BlockConnection, verdict);
            Assert.False(hitAfterEpoch);
        }
        finally
        {
            if (File.Exists(tmpPath))
                File.Delete(tmpPath);
        }
    }

    [Fact]
    public void M05_126_PerceptualHashIndex_MihLookupSpeed_2000IndexedHashes1000QueriesUnderBudget()
    {
        using var index = new PerceptualHashIndex();
        var targets = new ulong[1000];
        ulong seed = 0x9E3779B97F4A7C15UL;

        for (int i = 0; i < 2000; i++)
        {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            ulong h = seed & ~1UL; // clear DC bit
            index.IndexPHash(h, ActionDirective.BlockConnection, intensityBucket: 50, ttl: TimeSpan.FromMinutes(30));
            if (i < 1000)
                targets[i] = h ^ 0x0000_0001_0001_0002UL; // Hamming distance 3 across partitions
        }

        var sw = Stopwatch.StartNew();
        int hits = 0;
        for (int i = 0; i < targets.Length; i++)
        {
            if (index.TryFindNearMatchPHash(targets[i], activeIntensity: 60, maxHammingDistance: 4, out var v, out int d) &&
                v == ActionDirective.BlockConnection && d <= 4)
            {
                hits++;
            }
        }
        sw.Stop();

        // Expected: 4x16-bit MIH achieves 100% recall on 1,000 Hamming-3 queries over 2,000 indexed hashes well under 500 ms.
        Assert.Equal(1000, hits);
        Assert.True(sw.ElapsedMilliseconds < 500, $"Expected MIH 1,000 lookups < 500ms, took {sw.ElapsedMilliseconds}ms");
    }

    // =========================================================================
    // SECTION 10: RED-TEAM ADVERSARIAL VISION HARDENING (M05-127..M05-136)
    // =========================================================================

    [Fact]
    public void M05_127_TransparentAlphaHiddenSkinRgb_CompositedOntoWhiteAndAllowed()
    {
        var engine = new PixelHeuristicsEngine();
        // Fully transparent (alpha=0) PNG whose hidden RGB bytes are skin-colored (214, 166, 136)
        byte[] hiddenSkinRgba = VisionColorTestHelper.CreateSolidRgba64(214, 166, 136, a: 0);
        byte[] png = VisionColorTestHelper.EncodeRgbaToPng(hiddenSkinRgba);

        var directVerdict = engine.AnalyzeRgba64x64(hiddenSkinRgba, 65.0);
        var decodedVerdict = engine.AnalyzeWithIntensity(png, 65.0);

        // Expected: White-background alpha compositing neutralizes hidden RGB channels in transparent pixels -> Allow with SkinRatio == 0.0.
        Assert.Equal(PixelVerdictAction.Allow, directVerdict.Action);
        Assert.Equal(0.0, directVerdict.SkinRatio);
        Assert.NotNull(decodedVerdict);
        Assert.Equal(PixelVerdictAction.Allow, decodedVerdict.Value.Action);
        Assert.Equal(0.0, decodedVerdict.Value.SkinRatio);
    }

    [Fact]
    public void M05_128_TransparentBorderWithLocalizedOpaqueSkinPatch_PeakCellExcludesTransparentPaddingAndEscalates()
    {
        var engine = new PixelHeuristicsEngine();
        // Transparent canvas (a=0) with an opaque 18x18 skin patch in lower-middle [22..40, 32..50]
        byte[] padded = VisionGeoTestHelper.CreateLocalizedSkinRgba64(
            22, 32, 40, 50,
            skinR: 214, skinG: 168, skinB: 138,
            bgR: 255, bgG: 255, bgB: 255, bgA: 0);

        double peakCell = PixelHeuristicsEngine.ComputePeak4x4CellSkinRatio(padded);
        var verdict = engine.AnalyzeRgba64x64(padded, 50.0);

        // Expected: Transparent border padding (a < 16) is excluded from Peak-Cell denominator so localized opaque skin escalates instead of diluting to Allow.
        Assert.True(peakCell >= 0.80, $"Expected peakCell >= 0.80, got {peakCell:F3}");
        Assert.False(verdict.PortraitDamped);
        Assert.NotEqual(PixelVerdictAction.Allow, verdict.Action);
    }

    [Theory]
    [InlineData(70.0)]
    [InlineData(85.0)]
    public void M05_129_To_130_UpperThirdPortraitHeadshot_ProtectedFromEarlyBlockAtHighIntensities(double intensity)
    {
        var engine = new PixelHeuristicsEngine();
        // Modest upper-third headshot/portrait [22..42, 2..20] (~8.8% skin, 100% upper third)
        byte[] portrait = VisionGeoTestHelper.CreateLocalizedSkinRgba64(22, 2, 42, 20);

        var verdict = engine.AnalyzeRgba64x64(portrait, intensity);

        // Expected: Magen 3.3 P0 portrait protection sets PortraitDamped=true and NEVER Early-Blocks portraits even at Torani/Haredi (70, 85).
        Assert.True(verdict.PortraitDamped);
        Assert.NotEqual(PixelVerdictAction.Block, verdict.Action);
    }

    [Fact]
    public void M05_131_PhotographicSepiaAtBasicTier10_StillEscalatesNeverEarlyAllows()
    {
        var engine = new PixelHeuristicsEngine();
        byte[] sepia = VisionColorTestHelper.CreatePhotographicSepiaRgba64();

        var verdict = engine.AnalyzeRgba64x64(sepia, 10.0);

        // Expected: High-entropy photographic sepia MUST escalate (GrayEscalateToAi) even at Basic tier (Intensity=10.0), never Early-Allowing.
        Assert.Equal(PixelVerdictAction.GrayEscalateToAi, verdict.Action);
        Assert.True(verdict.TextureRejected);
    }

    [Theory]
    [InlineData(10000, 10000)]
    [InlineData(16385, 1)]
    public void M05_132_To_133_TryDecodeToRgb384x384_RejectsPngDecompressionBombs(int claimedWidth, int claimedHeight)
    {
        byte[] pngBomb = VisionGeoTestHelper.CreateSyntheticPngHeaderBomb(claimedWidth, claimedHeight);
        byte[] rgb384 = new byte[PixelHeuristicsEngine.Rgb384ByteCount];

        bool decoded = PixelHeuristicsEngine.TryDecodeToRgb384x384(pngBomb, rgb384);

        // Expected: RingProtocol v2 384x384 RGB decoder rejects decompression bombs and extreme strip bombs before allocating large bitmaps.
        Assert.False(decoded);
    }

    [Theory]
    [InlineData(20, 1)]   // Immediate frame-1 dirty after clean frame-0
    [InlineData(20, 19)]  // Final frame N-1 dirty beyond 12-frame sample cap
    public void M05_134_To_135_AnimatedGif89a_20FramesExceeding12SampleCap_StillCatchesDirtyFrame1AndLastFrame(
        int totalFrames,
        int dirtyFrameIndex)
    {
        var engine = new PixelHeuristicsEngine();
        var specs = new List<(bool HasSkinExposure, byte DisposalMethod)>(totalFrames);
        for (int i = 0; i < totalFrames; i++)
            specs.Add((i == dirtyFrameIndex, 2)); // RestoreBackgroundColor

        byte[] gif = VisionGeoTestHelper.BuildMultiFrameGif89a(64, 64, specs);
        var verdict = engine.AnalyzeWithIntensity(gif, 55.0);

        // Expected: Even when GIF frame count (20) exceeds AnimatedSampleCount (12), anchored indices {0, 1, N-1} guarantee catching dirty frame 1 and frame 19.
        Assert.NotNull(verdict);
        Assert.NotEqual(PixelVerdictAction.Allow, verdict.Value.Action);
    }

    [Fact]
    public void M05_136_YoloAndMediaEngine_BuildMetaCombinerV34Features_SetsMissingModalityFlagsAndEntropy()
    {
        float[] probs8 = { 0.10f, 0.05f, 0.05f, 0.10f, 0.05f, 0.25f, 0.20f, 0.20f };

        float[] features = YoloMediaEngine.BuildMetaCombinerV34Features(
            visionProbs8: probs8,
            isFlatTexture: true,
            textBlockedProb: null,
            mdicScore: null,
            yoloPersonConf: 0.88f);

        // Expected: 18-feature Meta-Combiner vector computes sens=p5+p6+p7=0.65, normalized entropy in (0,1], flat=1, has_vision=1, has_text=0, has_mdic=0, has_yolo=1.
        Assert.Equal(18, features.Length);
        Assert.InRange(features[8], 0.649f, 0.651f);
        Assert.InRange(features[9], 0.01f, 1.0f);
        Assert.Equal(1.0f, features[10]); // isFlatTexture
        Assert.Equal(0.88f, features[13]); // yoloPersonConf
        Assert.Equal(1.0f, features[14]); // has_vision
        Assert.Equal(0.0f, features[15]); // has_text
        Assert.Equal(0.0f, features[16]); // has_mdic
        Assert.Equal(1.0f, features[17]); // has_yolo
    }

    // =========================================================================
    // PRIVATE DETERMINISTIC TEST DATA BUILDERS
    // =========================================================================

    private static byte[] BuildSyntheticContainerHeader(string kind) => kind switch
    {
        "jpeg" => new byte[] { 0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, (byte)'J', (byte)'F', (byte)'I', (byte)'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01 },
        "png8" => BuildMinimalPngHeader(bitDepth: 8, includeAcTl: false),
        "png16" => BuildMinimalPngHeader(bitDepth: 16, includeAcTl: false),
        "apng" => BuildMinimalPngHeader(bitDepth: 8, includeAcTl: true),
        "webp" => Encoding.ASCII.GetBytes("RIFF\x24\x00\x00\x00WEBPVP8 \x18\x00\x00\x00"),
        "animwebp" => Encoding.ASCII.GetBytes("RIFF\x30\x00\x00\x00WEBPVP8X\x0A\x00\x00\x00ANIM\x06\x00\x00\x00"),
        "gif1" => VisionGeoTestHelper.BuildMultiFrameGif89a(8, 8, new (bool, byte)[] { (false, 1) }),
        "gif3" => VisionGeoTestHelper.BuildMultiFrameGif89a(8, 8, new (bool, byte)[] { (false, 1), (false, 1), (false, 1) }),
        "avif" => BuildIsobmffHeader("avif"),
        "avis" => BuildIsobmffHeader("avis"),
        "heic" => BuildIsobmffHeader("heic"),
        "msf1" => BuildIsobmffHeader("msf1"),
        "jxl_raw" => new byte[] { 0xFF, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
        "jxl_box" => new byte[] { 0x00, 0x00, 0x00, 0x0C, 0x4A, 0x58, 0x4C, 0x20, 0x0D, 0x0A, 0x87, 0x0A },
        "pdf" => Encoding.ASCII.GetBytes("%PDF-1.7\n%MagenTest\n"),
        "svg_safe" => Encoding.UTF8.GetBytes("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"64\" height=\"64\"><rect width=\"64\" height=\"64\"/></svg>"),
        "svg_xxe" => Encoding.UTF8.GetBytes("<!DOCTYPE svg [<!ENTITY xxe SYSTEM \"file:///c:/windows/win.ini\">]><svg>&xxe;</svg>"),
        "svg_ssrf" => Encoding.UTF8.GetBytes("<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"http://169.254.169.254/latest/meta-data/\"/></svg>"),
        _ => Array.Empty<byte>()
    };

    private static byte[] BuildMinimalPngHeader(byte bitDepth, bool includeAcTl)
    {
        var bytes = new byte[includeAcTl ? 48 : 33];
        bytes[0] = 0x89; bytes[1] = 0x50; bytes[2] = 0x4E; bytes[3] = 0x47;
        bytes[4] = 0x0D; bytes[5] = 0x0A; bytes[6] = 0x1A; bytes[7] = 0x0A;
        BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(8, 4), 13);
        bytes[12] = (byte)'I'; bytes[13] = (byte)'H'; bytes[14] = (byte)'D'; bytes[15] = (byte)'R';
        BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(16, 4), 64);
        BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(20, 4), 64);
        bytes[24] = bitDepth;
        bytes[25] = 2;
        if (includeAcTl)
        {
            bytes[37] = (byte)'a'; bytes[38] = (byte)'c'; bytes[39] = (byte)'T'; bytes[40] = (byte)'L';
        }
        return bytes;
    }

    private static byte[] BuildIsobmffHeader(string brand)
    {
        var b = new byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(0, 4), 16u);
        Encoding.ASCII.GetBytes("ftyp").CopyTo(b, 4);
        Encoding.ASCII.GetBytes(brand).CopyTo(b, 8);
        return b;
    }

    private static byte[] BuildSyntheticJpegWithExifAndSof(ushort orientation, byte components)
    {
        using var ms = new MemoryStream();
        // SOI
        ms.Write(new byte[] { 0xFF, 0xD8 });
        // APP1 EXIF segment (little-endian TIFF with 1 IFD entry: tag 0x0112 = orientation)
        byte[] tiff = new byte[26];
        tiff[0] = (byte)'I'; tiff[1] = (byte)'I';
        BinaryPrimitives.WriteUInt16LittleEndian(tiff.AsSpan(2, 2), 42);
        BinaryPrimitives.WriteUInt32LittleEndian(tiff.AsSpan(4, 4), 8);
        BinaryPrimitives.WriteUInt16LittleEndian(tiff.AsSpan(8, 2), 1); // 1 entry
        BinaryPrimitives.WriteUInt16LittleEndian(tiff.AsSpan(10, 2), 0x0112); // Orientation tag
        BinaryPrimitives.WriteUInt16LittleEndian(tiff.AsSpan(12, 2), 3); // SHORT
        BinaryPrimitives.WriteUInt32LittleEndian(tiff.AsSpan(14, 4), 1); // count
        BinaryPrimitives.WriteUInt16LittleEndian(tiff.AsSpan(18, 2), orientation);

        ushort app1Len = (ushort)(2 + 6 + tiff.Length);
        ms.Write(new byte[] { 0xFF, 0xE1, (byte)(app1Len >> 8), (byte)(app1Len & 0xFF) });
        ms.Write(new byte[] { (byte)'E', (byte)'x', (byte)'i', (byte)'f', 0x00, 0x00 });
        ms.Write(tiff);

        // SOF0 segment with component count at offset +9 from marker start
        ushort sofLen = (ushort)(8 + components * 3);
        ms.Write(new byte[] { 0xFF, 0xC0, (byte)(sofLen >> 8), (byte)(sofLen & 0xFF), 8, 0, 64, 0, 64, components });
        for (int c = 0; c < components; c++)
            ms.Write(new byte[] { (byte)(c + 1), 0x11, 0 });
        // EOI
        ms.Write(new byte[] { 0xFF, 0xD9 });
        return ms.ToArray();
    }

    private static byte[] EncodeFormat(byte[] rgba, int width, int height, string format)
    {
        if (format == "bmp")
            return EncodeRgbaToBmp24(rgba, width, height);

        var info = new SKImageInfo(width, height, SKColorType.Rgba8888, SKAlphaType.Unpremul);
        using var bmp = new SKBitmap(info);
        rgba.AsSpan(0, width * height * 4).CopyTo(bmp.GetPixelSpan());
        using var img = SKImage.FromBitmap(bmp);
        var skFmt = format switch
        {
            "jpeg" => SKEncodedImageFormat.Jpeg,
            "webp" => SKEncodedImageFormat.Webp,
            _ => SKEncodedImageFormat.Png,
        };
        using var data = img.Encode(skFmt, 95);
        return data.ToArray();
    }

    private static byte[] EncodeRgbaToBmp24(byte[] rgba, int width, int height)
    {
        int rowStride = ((width * 3) + 3) & ~3;
        int pixelDataSize = rowStride * height;
        int fileSize = 54 + pixelDataSize;
        var bmp = new byte[fileSize];
        bmp[0] = (byte)'B'; bmp[1] = (byte)'M';
        BinaryPrimitives.WriteInt32LittleEndian(bmp.AsSpan(2, 4), fileSize);
        BinaryPrimitives.WriteInt32LittleEndian(bmp.AsSpan(10, 4), 54);
        BinaryPrimitives.WriteInt32LittleEndian(bmp.AsSpan(14, 4), 40);
        BinaryPrimitives.WriteInt32LittleEndian(bmp.AsSpan(18, 4), width);
        BinaryPrimitives.WriteInt32LittleEndian(bmp.AsSpan(22, 4), height);
        BinaryPrimitives.WriteInt16LittleEndian(bmp.AsSpan(26, 2), 1);
        BinaryPrimitives.WriteInt16LittleEndian(bmp.AsSpan(28, 2), 24);
        BinaryPrimitives.WriteInt32LittleEndian(bmp.AsSpan(34, 4), pixelDataSize);

        for (int y = 0; y < height; y++)
        {
            int dstRow = 54 + (height - 1 - y) * rowStride;
            for (int x = 0; x < width; x++)
            {
                int srcOff = (y * width + x) * 4;
                int dstOff = dstRow + x * 3;
                bmp[dstOff] = rgba[srcOff + 2];     // B
                bmp[dstOff + 1] = rgba[srcOff + 1]; // G
                bmp[dstOff + 2] = rgba[srcOff];     // R
            }
        }
        return bmp;
    }

    private static byte[] CreateMaterialRoughTextureRgba64(string material)
    {
        var buf = new byte[PixelHeuristicsEngine.TotalPixels * 4];
        bool isTerracotta = material == "terracotta";
        for (int y = 0; y < Grid; y++)
        {
            for (int x = 0; x < Grid; x++)
            {
                bool hi = ((x + y) & 1) == 0;
                int off = (y * Grid + x) * 4;
                if (isTerracotta)
                {
                    buf[off] = hi ? (byte)216 : (byte)128;
                    buf[off + 1] = hi ? (byte)154 : (byte)86;
                    buf[off + 2] = hi ? (byte)124 : (byte)66;
                }
                else
                {
                    // Sandstone grain
                    buf[off] = hi ? (byte)228 : (byte)142;
                    buf[off + 1] = hi ? (byte)184 : (byte)106;
                    buf[off + 2] = hi ? (byte)148 : (byte)80;
                }
                buf[off + 3] = 255;
            }
        }
        return buf;
    }

    private static byte[] CropRgba(byte[] src, int srcW, int srcH, int x0, int y0, int w, int h)
    {
        var dst = new byte[w * h * 4];
        for (int y = 0; y < h; y++)
        {
            int sy = Math.Min(srcH - 1, y0 + y);
            for (int x = 0; x < w; x++)
            {
                int sx = Math.Min(srcW - 1, x0 + x);
                int sOff = (sy * srcW + sx) * 4;
                int dOff = (y * w + x) * 4;
                dst[dOff] = src[sOff];
                dst[dOff + 1] = src[sOff + 1];
                dst[dOff + 2] = src[sOff + 2];
                dst[dOff + 3] = src[sOff + 3];
            }
        }
        return dst;
    }
}
