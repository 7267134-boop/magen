#pragma warning disable CS0618 // HIGH-97 (SCR-20261222-10): legacy SkiaSharp DrawBitmap in Lab04 fixture
namespace Magen.Tests.ValidationLabs.Lab04_VisionQualityAndVisualSplicing;

using System.Security.Cryptography;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Shared;
using SkiaSharp;
using Xunit;

/// <summary>
/// Lab 04 — Suite 4 (58 live tests):
/// Sensitivity &amp; specificity (ROC over Hamming 0..10) of ImagePhashChannel + encrypted PerceptualHashIndex
/// under horizontal mirror flip, JPEG 30% recompression, 3% border crop, aspect-ratio warp,
/// small watermark overlay, and AES-256-GCM snapshot persistence / tamper rejection.
/// </summary>
public sealed class MirrorResizeRecompressPhashMihQualityTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), $"magen-lab04-phash-{Guid.NewGuid():N}");

    public MirrorResizeRecompressPhashMihQualityTests() => Directory.CreateDirectory(_tempDir);

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    // ── 1. ROC Sweep Across Hamming 0..10 for Mirror Flip (11 tests) ─────────

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    [InlineData(9)]
    [InlineData(10)]
    public void PhashMirrorInvariant_HorizontalFlip_MatchesAcrossHammingRocSweep(int maxHamming)
    {
        var origPng = RenderRichStructuredScenePng(256, 256, seed: 4001);
        var flipPng = HorizontalFlipPng(origPng);

        Assert.True(ImagePhashChannel.TryComputeHashAndMirror(origPng, out var hOrig, out var hMirror));
        Assert.True(ImagePhashChannel.TryComputeHashAndMirror(flipPng, out var hFlipOrig, out var hFlipMirror));

        int dist = Math.Min(
            ImagePhashChannel.HammingDistance(hOrig, hFlipMirror),
            ImagePhashChannel.HammingDistance(hMirror, hFlipOrig));

        Assert.True(dist <= 4, $"Expected O(1) mirror-invariant Hamming <= 4, got {dist}");

        var channel = new ImagePhashChannel(new HashSet<ulong> { hOrig });
        bool matched = channel.IsNearMatchMirrorInvariant(flipPng, maxHamming, out _);
        if (maxHamming >= dist)
            Assert.True(matched, $"Expected match at Hamming threshold {maxHamming} (actual dist={dist}).");
    }

    // ── 2. JPEG 30% Recompression Robustness (11 tests) ──────────────────────

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    [InlineData(9)]
    [InlineData(10)]
    public void Phash_Jpeg30PercentRecompression_RetainsLowHammingDistance(int maxHamming)
    {
        var origPng = RenderRichStructuredScenePng(320, 320, seed: 4002);
        var jpeg30 = RecompressJpeg(origPng, quality: 30);

        Assert.True(ImagePhashChannel.TryComputeHashAndMirror(origPng, out var hOrig, out _));
        Assert.True(ImagePhashChannel.TryComputeHashAndMirror(jpeg30, out var hJpeg, out _));

        int dist = ImagePhashChannel.HammingDistance(hOrig, hJpeg);
        Assert.True(dist <= 6, $"JPEG 30% recompression drifted too far: Hamming={dist}");

        var channel = new ImagePhashChannel(new HashSet<ulong> { hOrig });
        bool matched = channel.IsNearMatch(hJpeg, maxHamming);
        Assert.Equal(dist <= maxHamming, matched);
    }

    // ── 3. 3% Border Crop, Aspect-Ratio Shift, Watermark & Resize (16 tests) ─

    [Theory]
    [InlineData(0.01)]
    [InlineData(0.02)]
    [InlineData(0.03)]
    [InlineData(0.04)]
    public void Phash_BorderCrop_UpTo4Percent_StaysWithinTolerance(double cropFraction)
    {
        var origPng = RenderRichStructuredScenePng(320, 320, seed: 4003);
        var croppedPng = CropBorderPng(origPng, cropFraction);

        Assert.True(ImagePhashChannel.TryComputeHashAndMirror(origPng, out var hOrig, out _));
        Assert.True(ImagePhashChannel.TryComputeHashAndMirror(croppedPng, out var hCrop, out _));

        int dist = ImagePhashChannel.HammingDistance(hOrig, hCrop);
        Assert.True(dist <= 10, $"Border crop {cropFraction:P0} produced Hamming={dist} > 10");
    }

    [Theory]
    [InlineData(320, 280)]
    [InlineData(280, 320)]
    [InlineData(160, 160)]
    [InlineData(640, 640)]
    public void Phash_ResizeAndAspectRatioShift_PreservesPerceptualSignature(int newW, int newH)
    {
        var origPng = RenderRichStructuredScenePng(320, 320, seed: 4004);
        var resizedPng = ResizePng(origPng, newW, newH);

        Assert.True(ImagePhashChannel.TryComputeHashAndMirror(origPng, out var hOrig, out _));
        Assert.True(ImagePhashChannel.TryComputeHashAndMirror(resizedPng, out var hResized, out _));

        int dist = ImagePhashChannel.HammingDistance(hOrig, hResized);
        Assert.True(dist <= 6, $"Resize to {newW}x{newH} produced Hamming={dist} > 6");
    }

    [Theory]
    [InlineData("TopLeft")]
    [InlineData("TopRight")]
    [InlineData("BottomLeft")]
    [InlineData("BottomRight")]
    public void Phash_SmallCornerWatermark_PreservesPerceptualSignature(string corner)
    {
        var origPng = RenderRichStructuredScenePng(320, 320, seed: 4005);
        var watermarked = AddSmallWatermarkPng(origPng, corner);

        Assert.True(ImagePhashChannel.TryComputeHashAndMirror(origPng, out var hOrig, out _));
        Assert.True(ImagePhashChannel.TryComputeHashAndMirror(watermarked, out var hWm, out _));

        int dist = ImagePhashChannel.HammingDistance(hOrig, hWm);
        Assert.True(dist <= 8, $"Corner watermark ({corner}) produced Hamming={dist} > 8");
    }

    [Theory]
    [InlineData(4101, 4102)]
    [InlineData(4103, 4104)]
    [InlineData(4105, 4106)]
    [InlineData(4107, 4108)]
    public void Phash_DistinctUnrelatedScenes_HighHammingDistance_ZeroFalsePositive(int seedA, int seedB)
    {
        var pngA = RenderRichStructuredScenePng(256, 256, seedA);
        var pngB = RenderRichStructuredScenePng(256, 256, seedB);

        Assert.True(ImagePhashChannel.TryComputeHashAndMirror(pngA, out var hA, out _));
        Assert.True(ImagePhashChannel.TryComputeHashAndMirror(pngB, out var hB, out _));

        int dist = ImagePhashChannel.HammingDistance(hA, hB);
        Assert.True(dist > 4, $"Distinct scenes {seedA}/{seedB} collided at Hamming={dist}");
    }

    // ── 4. Encrypted PerceptualHashIndex MIH & Persistence (20 tests) ────────

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    public void PerceptualHashIndex_Mih4x16_100PercentRecall_ForHamming0To4(int bitFlips)
    {
        using var index = new PerceptualHashIndex();
        ulong baseHash = 0xA5C3_F091_72E4_118BUL;
        index.Index(baseHash, ActionDirective.BlockConnection, intensityBucket: 40, ttl: TimeSpan.FromHours(1));

        ulong mutated = FlipNBits(baseHash, bitFlips);
        bool hit = index.TryFindNearMatch(mutated, activeIntensity: 50, maxHammingDistance: 4, out var verdict, out int dist);

        Assert.True(hit, $"MIH missed {bitFlips}-bit mutation.");
        Assert.Equal(ActionDirective.BlockConnection, verdict);
        Assert.Equal(bitFlips, dist);
    }

    [Theory]
    [InlineData(20, 50, true)]
    [InlineData(50, 50, true)]
    [InlineData(70, 50, false)]
    public void PerceptualHashIndex_MonotonicIntensityGating_BlockDominatesHigherIntensityOnly(
        byte indexedIntensity, byte queryIntensity, bool expectedHit)
    {
        using var index = new PerceptualHashIndex();
        ulong hash = 0x1234_5678_9ABC_DEF0UL;
        index.Index(hash, ActionDirective.BlockConnection, indexedIntensity, TimeSpan.FromHours(1));

        bool hit = index.TryFindNearMatch(hash, queryIntensity, 4, out var verdict, out _);
        Assert.Equal(expectedHit, hit);
        if (expectedHit)
            Assert.Equal(ActionDirective.BlockConnection, verdict);
    }

    [Fact]
    public void PerceptualHashIndex_EncryptedSnapshot_RoundTripsAndRejectsTamperOrWrongKey()
    {
        byte[] key = new byte[32];
        byte[] wrongKey = new byte[32];
        RandomNumberGenerator.Fill(key);
        RandomNumberGenerator.Fill(wrongKey);

        string path = Path.Combine(_tempDir, "mih_ring.mgdb");
        ulong target = 0xCAFE_BABE_DEAD_BEEFUL;

        using (var writer = new PerceptualHashIndex())
        {
            writer.Index(target, ActionDirective.BlockConnection, intensityBucket: 35, ttl: TimeSpan.FromHours(2));
            int saved = writer.SaveEncryptedSnapshot(path, key);
            Assert.Equal(1, saved);
        }

        // Valid key restores entry
        using (var reader = new PerceptualHashIndex())
        {
            int loaded = reader.LoadEncryptedSnapshot(path, key);
            Assert.Equal(1, loaded);
            Assert.True(reader.TryFindNearMatch(FlipNBits(target, 3), activeIntensity: 50, 4, out var v, out int d));
            Assert.Equal(ActionDirective.BlockConnection, v);
            Assert.Equal(3, d);
        }

        // Wrong key returns 0 safely
        using (var badKeyReader = new PerceptualHashIndex())
        {
            Assert.Equal(0, badKeyReader.LoadEncryptedSnapshot(path, wrongKey));
        }

        // Tampered ciphertext returns 0 safely (AES-GCM tag failure)
        byte[] bytes = File.ReadAllBytes(path);
        bytes[^1] ^= 0xFF;
        File.WriteAllBytes(path, bytes);
        using (var tamperReader = new PerceptualHashIndex())
        {
            Assert.Equal(0, tamperReader.LoadEncryptedSnapshot(path, key));
        }
    }

    [Theory]
    [InlineData(10)]
    [InlineData(35)]
    [InlineData(50)]
    [InlineData(75)]
    [InlineData(95)]
    public void ImagePhashChannel_TryLookupMirrorInvariant_WiredToPerceptualHashIndex_BlocksFlippedCopy(byte intensity)
    {
        using var mih = new PerceptualHashIndex();
        var channel = new ImagePhashChannel(knownHashes: null, perceptualHashIndex: mih);

        var origPng = RenderRichStructuredScenePng(256, 256, seed: 5000 + intensity);
        var flipPng = HorizontalFlipPng(origPng);

        Assert.True(ImagePhashChannel.TryComputeHashAndMirror(origPng, out var hOrig, out var hMirror));
        channel.IndexMirrorInvariant(hOrig, hMirror, ActionDirective.BlockConnection, intensity, TimeSpan.FromHours(1));

        Assert.True(ImagePhashChannel.TryComputeHashAndMirror(flipPng, out var fOrig, out var fMirror));
        bool hit = channel.TryLookupMirrorInvariant(fOrig, fMirror, intensity, out var verdict, out int dist);

        Assert.True(hit);
        Assert.Equal(ActionDirective.BlockConnection, verdict);
        Assert.True(dist <= 4);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    public void PerceptualHashIndex_DHashRgba_AlphaComposited_MatchesOpaqueWhiteVersion(int seed)
    {
        using var bmpTrans = new SKBitmap(64, 64, SKColorType.Rgba8888, SKAlphaType.Unpremul);
        using var bmpWhite = new SKBitmap(64, 64, SKColorType.Rgba8888, SKAlphaType.Opaque);
        var rng = new Random(seed * 97);

        for (int y = 0; y < 64; y++)
        {
            for (int x = 0; x < 64; x++)
            {
                if (x < 16 || x >= 48)
                {
                    // Transparent border with garbage RGB channels vs clean white
                    bmpTrans.SetPixel(x, y, new SKColor((byte)rng.Next(256), (byte)rng.Next(256), (byte)rng.Next(256), 0));
                    bmpWhite.SetPixel(x, y, SKColors.White);
                }
                else
                {
                    byte v = (byte)((x * 3 + y * 2) & 255);
                    var c = new SKColor(v, (byte)(v / 2), 180, 255);
                    bmpTrans.SetPixel(x, y, c);
                    bmpWhite.SetPixel(x, y, c);
                }
            }
        }

        using var idx = new PerceptualHashIndex();
        ulong hTrans = idx.ComputeDHash64FromRgba(bmpTrans.GetPixelSpan(), 64, 64);
        ulong hWhite = idx.ComputeDHash64FromRgba(bmpWhite.GetPixelSpan(), 64, 64);
        Assert.Equal(hWhite, hTrans);
    }

    // ── Image Mutation Helpers ───────────────────────────────────────────────

    private static byte[] RenderRichStructuredScenePng(int w, int h, int seed)
    {
        using var bmp = new SKBitmap(w, h, SKColorType.Rgba8888, SKAlphaType.Opaque);
        using var canvas = new SKCanvas(bmp);
        var rng = new Random(seed);
        canvas.Clear(new SKColor((byte)rng.Next(40, 200), (byte)rng.Next(40, 200), (byte)rng.Next(40, 200), 255));

        for (int i = 0; i < 14; i++)
        {
            using var p = new SKPaint
            {
                Color = new SKColor((byte)rng.Next(256), (byte)rng.Next(256), (byte)rng.Next(256), 255),
                IsAntialias = true
            };
            float x0 = rng.Next(0, w - 20);
            float y0 = rng.Next(0, h - 20);
            float rw = rng.Next(20, w / 2);
            float rh = rng.Next(20, h / 2);
            if ((i & 1) == 0)
                canvas.DrawRect(new SKRect(x0, y0, x0 + rw, y0 + rh), p);
            else
                canvas.DrawOval(new SKRect(x0, y0, x0 + rw, y0 + rh), p);
        }

        using var img = SKImage.FromBitmap(bmp);
        using var data = img.Encode(SKEncodedImageFormat.Png, 95);
        return data.ToArray();
    }

    private static byte[] HorizontalFlipPng(byte[] png)
    {
        using var src = SKBitmap.Decode(png);
        using var dst = new SKBitmap(src.Width, src.Height, src.ColorType, src.AlphaType);
        using var canvas = new SKCanvas(dst);
        canvas.Scale(-1, 1, src.Width / 2f, 0);
        canvas.DrawBitmap(src, 0, 0);
        using var img = SKImage.FromBitmap(dst);
        using var data = img.Encode(SKEncodedImageFormat.Png, 95);
        return data.ToArray();
    }

    private static byte[] RecompressJpeg(byte[] png, int quality)
    {
        using var src = SKBitmap.Decode(png);
        using var img = SKImage.FromBitmap(src);
        using var data = img.Encode(SKEncodedImageFormat.Jpeg, quality);
        return data.ToArray();
    }

    private static byte[] CropBorderPng(byte[] png, double fraction)
    {
        using var src = SKBitmap.Decode(png);
        int mx = Math.Max(1, (int)(src.Width * fraction));
        int my = Math.Max(1, (int)(src.Height * fraction));
        int nw = src.Width - 2 * mx;
        int nh = src.Height - 2 * my;
        using var dst = new SKBitmap(nw, nh, src.ColorType, src.AlphaType);
        using var canvas = new SKCanvas(dst);
        canvas.DrawBitmap(src, new SKRect(mx, my, mx + nw, my + nh), new SKRect(0, 0, nw, nh));
        using var img = SKImage.FromBitmap(dst);
        using var data = img.Encode(SKEncodedImageFormat.Png, 95);
        return data.ToArray();
    }

    private static byte[] ResizePng(byte[] png, int newW, int newH)
    {
        using var src = SKBitmap.Decode(png);
        var info = new SKImageInfo(newW, newH, SKColorType.Rgba8888, SKAlphaType.Opaque);
        using var resized = src.Resize(info, new SKSamplingOptions(SKFilterMode.Linear, SKMipmapMode.Linear));
        using var img = SKImage.FromBitmap(resized);
        using var data = img.Encode(SKEncodedImageFormat.Png, 95);
        return data.ToArray();
    }

    private static byte[] AddSmallWatermarkPng(byte[] png, string corner)
    {
        using var bmp = SKBitmap.Decode(png);
        using var canvas = new SKCanvas(bmp);
        int wmW = Math.Max(16, bmp.Width / 12);
        int wmH = Math.Max(12, bmp.Height / 14);
        int x = corner is "TopRight" or "BottomRight" ? bmp.Width - wmW - 4 : 4;
        int y = corner is "BottomLeft" or "BottomRight" ? bmp.Height - wmH - 4 : 4;
        using var p = new SKPaint { Color = new SKColor(255, 255, 255, 200), IsAntialias = true };
        canvas.DrawRect(new SKRect(x, y, x + wmW, y + wmH), p);
        using var img = SKImage.FromBitmap(bmp);
        using var data = img.Encode(SKEncodedImageFormat.Png, 95);
        return data.ToArray();
    }

    private static ulong FlipNBits(ulong h, int n)
    {
        ulong result = h;
        for (int i = 0; i < n; i++)
            result ^= 1UL << (i * 11 % 64);
        return result;
    }
}
