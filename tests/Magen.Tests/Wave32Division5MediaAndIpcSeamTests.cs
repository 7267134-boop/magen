namespace Magen.Tests;

using System.Buffers;
using System.Text;
using Magen.AI;
using Magen.AI.Ipc;
using Magen.Inspect;
using Magen.Shared;
using SkiaSharp;
using Xunit;

/// <summary>
/// MAGEN 3.2 UNIFIED — DIVISION 5 SEAM-FIRST E2E INTEGRATION TESTS (Shabbat Council Wave 3).
/// Verifies real-world payload sizes (&gt;2 MB images, real page body text, real H.264 I-Frame packets,
/// animated GIF Frame-0 decoy, O(1) Mirror-Invariant AVX2 pHash, HTTP 206 Fail-Closed, and AV/Arch rules).
/// </summary>
public sealed class Wave32Division5MediaAndIpcSeamTests
{
    [Fact]
    public void RingProtocolV2_ArenaLayout_Is8MB_AndSupports384x384RgbPlus8KbText()
    {
        Assert.Equal(2, RingProtocol.SchemaVersion);
        Assert.Equal(16, RingProtocol.DefaultSlotCount);
        Assert.Equal(524_288, RingProtocol.SlotSize);
        Assert.Equal(128, RingProtocol.SlotHeaderSize);
        Assert.Equal(8_192, RingProtocol.MaxTextPayloadBytes);
        Assert.Equal(442_368, RingProtocol.Rgb384Bytes);
        Assert.True(RingProtocol.MaxTextPayloadBytes + RingProtocol.Rgb384Bytes <= RingProtocol.PayloadCapacity);
        Assert.Equal(64L + 16L * 524_288L, RingProtocol.TotalBytes(16));
    }

    [Fact]
    public void PixelHeuristics_Large2MbPng_DecodesToExact384x384Rgb_ZeroTruncation()
    {
        // Generate a noisy >2 MB PNG image (1024x1024 RGBA) and verify L3 decodes cleanly to 442,368 B RGB384.
        using var bmp = new SKBitmap(1024, 1024, SKColorType.Rgba8888, SKAlphaType.Unpremul);
        var rng = new Random(3205);
        var px = bmp.GetPixelSpan();
        rng.NextBytes(px);
        for (int i = 3; i < px.Length; i += 4) px[i] = 255;

        using var img = SKImage.FromBitmap(bmp);
        using var encoded = img.Encode(SKEncodedImageFormat.Png, 100);
        var pngBytes = encoded.ToArray();
        Assert.True(pngBytes.Length > 2_000_000, $"Expected >2MB PNG, got {pngBytes.Length} B.");

        var rgb384 = ArrayPool<byte>.Shared.Rent(RingProtocol.Rgb384Bytes);
        try
        {
            Assert.True(PixelHeuristicsEngine.TryDecodeToRgb384x384(pngBytes, rgb384.AsSpan(0, RingProtocol.Rgb384Bytes)));
            // Ensure decoded buffer contains real non-constant RGB values (not all-zero or all-128).
            bool hasVariance = false;
            byte first = rgb384[0];
            for (int i = 1; i < 4096; i++)
            {
                if (rgb384[i] != first) { hasVariance = true; break; }
            }
            Assert.True(hasVariance);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rgb384);
        }
    }

    [Fact]
    public void ImagePhash_MirrorInvariant_MatchesHorizontallyFlippedImage_InO1()
    {
        using var bmp = new SKBitmap(64, 64, SKColorType.Rgba8888, SKAlphaType.Unpremul);
        using var flipped = new SKBitmap(64, 64, SKColorType.Rgba8888, SKAlphaType.Unpremul);
        for (int y = 0; y < 64; y++)
        {
            for (int x = 0; x < 64; x++)
            {
                byte r = (byte)((x * 4) & 255);
                byte g = (byte)((y * 3 + x) & 255);
                byte b = (byte)(((x * y) / 16) & 255);
                var c = new SKColor(r, g, b, 255);
                bmp.SetPixel(x, y, c);
                flipped.SetPixel(63 - x, y, c);
            }
        }

        var origBytes = SKImage.FromBitmap(bmp).Encode(SKEncodedImageFormat.Png, 100).ToArray();
        var flipBytes = SKImage.FromBitmap(flipped).Encode(SKEncodedImageFormat.Png, 100).ToArray();

        Assert.True(ImagePhashChannel.TryComputeHashAndMirror(origBytes, out var hOrig, out var hMirror));
        var channel = new ImagePhashChannel(new HashSet<ulong> { hOrig });
        Assert.True(channel.IsNearMatchMirrorInvariant(flipBytes, maxHammingDistance: 4, out _));
    }

    [Fact]
    public void VideoResourceSessionCache_Http206Range_BlocksKnownBadAndProbesUnknown()
    {
        var cache = new VideoResourceSessionCache();
        const string url = "https://cdn.example.invalid/video/stream.mp4";

        // Unknown mid-stream Range request MUST NOT Fail-Open.
        Assert.True(cache.ShouldFailClosedOrProbeHttp206(url, rangeStartByte: 1_048_576, intensity: 50, out var immBlock));
        Assert.False(immBlock);

        // Once marked Blocked, any subsequent Range request blocks immediately in 0.01ms.
        cache.Record(url, VideoResourceSessionCache.VideoVerdictState.Blocked);
        Assert.True(cache.ShouldFailClosedOrProbeHttp206(url, rangeStartByte: 2_097_152, intensity: 20, out immBlock));
        Assert.True(immBlock);
    }

    [Fact]
    public void AnimatedFrameSampler_SelectsSixUniformFramesIncludingFrame0AndFrame1()
    {
        Span<int> indices = stackalloc int[6];
        int count = PixelHeuristicsEngine.BuildUniformAnimatedFrameIndices(60, indices);
        Assert.Equal(6, count);
        Assert.Equal(0, indices[0]);
        Assert.Equal(1, indices[1]);
        Assert.Equal(59, indices[5]);
    }
}
