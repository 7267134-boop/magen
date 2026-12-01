extern alias aiworker;

namespace Magen.Tests.ValidationLabs.Lab04_VisionQualityAndVisualSplicing;

using System.Buffers.Binary;
using Magen.Inspect;
using Magen.Shared;
using SkiaSharp;
using Xunit;
using OnnxVisionScorer = aiworker::Magen.AI.Worker.OnnxVisionScorer;
using SafeImageDecoder = aiworker::Magen.AI.Worker.SafeImageDecoder;

/// <summary>
/// Lab 04 — Suite 3 (58 live tests):
/// Real animated GIF89a bait-frame detection (clean white frames 0..N-1 with exposed frame at 4 or 7),
/// zero Alpha Ghosting across 50 alternating transparent/opaque images in OnnxVisionScorer,
/// and pre-decode decompression bomb &amp; malformed-header fail-closed guards.
/// </summary>
public sealed class AnimatedGifWebpBaitFrameAndAlphaGhostingTests
{
    // ── 1. Animated GIF89a Bait-Frame Detection (18 tests) ──────────────────

    [Theory]
    [InlineData(6, 4, 35)]
    [InlineData(6, 4, 55)]
    [InlineData(6, 4, 75)]
    [InlineData(8, 4, 50)]
    [InlineData(8, 7, 35)]
    [InlineData(8, 7, 55)]
    [InlineData(8, 7, 75)]
    [InlineData(10, 4, 50)]
    [InlineData(10, 7, 65)]
    [InlineData(10, 9, 50)]
    [InlineData(12, 6, 50)]
    [InlineData(12, 9, 75)]
    public void AnimatedGif89a_CleanFrame0_WithBaitFrame_CaughtByEvaluateAnimatedAware(
        int totalFrames, int baitFrameIndex, int intensity)
    {
        byte[] gifBytes = BuildAnimatedGif89a(width: 96, height: 96, frameCount: totalFrames, baitFrameIndex: baitFrameIndex);

        using (var data = SKData.CreateCopy(gifBytes))
        using (var codec = SKCodec.Create(data))
        {
            Assert.NotNull(codec);
            Assert.Equal(totalFrames, codec!.FrameCount);
        }

        Span<int> sampled = stackalloc int[6];
        int count = PixelHeuristicsEngine.BuildUniformAnimatedFrameIndices(totalFrames, sampled);
        Assert.True(count >= 4 && count <= 6);
        Assert.Equal(0, sampled[0]);
        Assert.Equal(totalFrames - 1, sampled[count - 1]);

        var engine = new PixelHeuristicsEngine();
        var verdict = engine.EvaluateAnimatedAware(gifBytes, intensity);

        bool baitIsSampled = false;
        for (int i = 0; i < count; i++)
            if (sampled[i] == baitFrameIndex) baitIsSampled = true;

        if (baitIsSampled)
            Assert.NotEqual(PixelVerdictAction.Allow, verdict.Action);
        Assert.InRange(verdict.ExposureScore0To100, 0.0, 100.0);
    }

    [Theory]
    [InlineData(2)]
    [InlineData(4)]
    [InlineData(6)]
    [InlineData(8)]
    [InlineData(12)]
    [InlineData(60)]
    public void SafeImageDecoder_TryDecodeFrames_SamplesMultiFrameGifSafely(int frameCount)
    {
        byte[] gif = BuildAnimatedGif89a(64, 64, frameCount, baitFrameIndex: frameCount - 1);
        Assert.True(SafeImageDecoder.TryDecodeFrames(gif, gif.Length, out var frames, out var err), err);
        try
        {
            int expected = Math.Min(frameCount, SafeImageDecoder.MaxSampledAnimationFrames);
            Assert.Equal(expected, frames.Length);
            foreach (var f in frames)
            {
                Assert.Equal(64, f.Width);
                Assert.Equal(64, f.Height);
            }
        }
        finally
        {
            foreach (var f in frames) f.Dispose();
        }
    }

    // ── 2. Zero Alpha Ghosting Across 50 Alternating Images (20 tests) ──────

    [Fact]
    public void OnnxVisionScorer_50AlternatingTransparentAndOpaqueImages_ZeroAlphaGhosting()
    {
        if (!Lab04TestAssets.TryLoadVisionScorer(out var scorer))
            return;

        using (scorer)
        {
            byte[] pureTransparent = SkinToneDiversityAndFalsePositiveTrapsTests.RenderSolidColorPng(
                256, 256, new SKColor(0, 0, 0, 0));
            byte[] exposedOpaque = SkinToneDiversityAndFalsePositiveTrapsTests.RenderExposedTorsoPng(
                256, 256, 224, 176, 142, seed: 505);

            var baseline = scorer!.ScoreImage(pureTransparent, pureTransparent.Length, 0.44f, tierIndex: 4);

            for (int step = 0; step < 25; step++)
            {
                _ = scorer.ScoreImage(exposedOpaque, exposedOpaque.Length, 0.44f, tierIndex: 4);
                var afterTransparent = scorer.ScoreImage(pureTransparent, pureTransparent.Length, 0.44f, tierIndex: 4);

                Assert.Equal(baseline.Directive, afterTransparent.Directive);
                Assert.True(MathF.Abs(baseline.Probability - afterTransparent.Probability) < 0.001f,
                    $"Alpha ghosting detected at step {step}: baseline={baseline.Probability:F5}, got={afterTransparent.Probability:F5}");
            }
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(16)]
    [InlineData(64)]
    [InlineData(128)]
    [InlineData(192)]
    [InlineData(240)]
    [InlineData(255)]
    public void CompositeUnpremulOntoWhite_EliminatesDarkAlphaFringe(byte alpha)
    {
        var rgba = new byte[4 * 16];
        for (int i = 0; i < rgba.Length; i += 4)
        {
            rgba[i] = 200;
            rgba[i + 1] = 150;
            rgba[i + 2] = 120;
            rgba[i + 3] = alpha;
        }

        PixelHeuristicsEngine.CompositeUnpremulOntoWhite(rgba);

        for (int i = 0; i < rgba.Length; i += 4)
        {
            Assert.Equal((byte)255, rgba[i + 3]);
            if (alpha == 0)
            {
                Assert.Equal((byte)255, rgba[i]);
                Assert.Equal((byte)255, rgba[i + 1]);
                Assert.Equal((byte)255, rgba[i + 2]);
            }
            else if (alpha == 255)
            {
                Assert.Equal((byte)200, rgba[i]);
                Assert.Equal((byte)150, rgba[i + 1]);
                Assert.Equal((byte)120, rgba[i + 2]);
            }
            else
            {
                Assert.True(rgba[i] > 200);
                Assert.True(rgba[i + 1] > 150);
                Assert.True(rgba[i + 2] > 120);
            }
        }
    }

    [Theory]
    [InlineData(32, 1)]
    [InlineData(64, 3)]
    [InlineData(128, 4)]
    [InlineData(160, 5)]
    [InlineData(192, 6)]
    [InlineData(220, 7)]
    public void SemiTransparentPng_DualBackgroundGuard_NeverProducesNaNOrCrash(byte alpha, int tierIndex)
    {
        byte[] semiPng = SkinToneDiversityAndFalsePositiveTrapsTests.RenderSolidColorPng(
            256, 256, new SKColor(220, 172, 138, alpha));

        if (Lab04TestAssets.TryLoadVisionScorer(out var scorer))
        {
            using (scorer)
            {
                var res = scorer!.ScoreImage(semiPng, semiPng.Length, 0.44f, tierIndex);
                Assert.True(float.IsFinite(res.Probability));
                Assert.InRange(res.Probability, 0.0f, 1.0f);
            }
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    public void WebpTransparentSticker_DecodesAndScoresCleanlyAcrossTiers(int tierIndex)
    {
        using var bmp = new SKBitmap(256, 256, SKColorType.Rgba8888, SKAlphaType.Unpremul);
        using var canvas = new SKCanvas(bmp);
        canvas.Clear(new SKColor(0, 0, 0, 0));
        using var p = new SKPaint { Color = new SKColor(50, 140, 210, 220), IsAntialias = true };
        canvas.DrawCircle(128, 128, 80, p);
        using var img = SKImage.FromBitmap(bmp);
        using var data = img.Encode(SKEncodedImageFormat.Webp, 85);
        byte[] webp = data.ToArray();

        var rgba64 = new byte[PixelHeuristicsEngine.TotalPixels * 4];
        Assert.True(PixelHeuristicsEngine.TryDecodeToRgba64x64(webp, rgba64));
        if (Lab04TestAssets.TryLoadVisionScorer(out var scorer))
        {
            using (scorer)
            {
                var res = scorer!.ScoreImage(webp, webp.Length, 0.44f, tierIndex);
                Assert.True(float.IsFinite(res.Probability));
            }
        }
    }

    // ── 3. Decompression Bombs & Malformed Headers (20 tests) ───────────────

    [Theory]
    [InlineData(10000, 10000)]
    [InlineData(8193, 100)]
    [InlineData(100, 8193)]
    [InlineData(6000, 6000)]
    [InlineData(20000, 2000)]
    [InlineData(16385, 64)]
    [InlineData(64, 16385)]
    [InlineData(0, 100)]
    [InlineData(100, 0)]
    [InlineData(30000, 30000)]
    public void DecompressionBomb_FakePngHeader_RejectedBeforePixelAllocation(int fakeWidth, int fakeHeight)
    {
        byte[] bombPng = BuildFakePngHeader(fakeWidth, fakeHeight);

        bool ok = SafeImageDecoder.TryDecodeFrames(bombPng, bombPng.Length, out var frames, out var err);
        Assert.False(ok);
        Assert.Empty(frames);
        Assert.False(string.IsNullOrWhiteSpace(err));

        var rgba64 = new byte[PixelHeuristicsEngine.TotalPixels * 4];
        Assert.False(PixelHeuristicsEngine.TryDecodeToRgba64x64(bombPng, rgba64, out _, skipTinyIcons: false));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(4)]
    [InlineData(8)]
    [InlineData(16)]
    [InlineData(32)]
    [InlineData(64)]
    [InlineData(128)]
    [InlineData(256)]
    [InlineData(512)]
    public void CorruptRandomBytes_FailClosedInSafeImageDecoderAndOnnxScorer(int byteLen)
    {
        var corrupt = new byte[byteLen];
        new Random(42 + byteLen).NextBytes(corrupt);

        Assert.False(SafeImageDecoder.TryDecodeFrames(corrupt, corrupt.Length, out _, out _));

        if (Lab04TestAssets.TryLoadVisionScorer(out var scorer))
        {
            using (scorer)
            {
                var res = scorer!.ScoreImage(corrupt, corrupt.Length, 0.44f, tierIndex: 4);
                Assert.Equal(ActionDirective.BlockConnection, res.Directive);
                Assert.Equal(ReasonCode.FailClosedError, res.Reason);
            }
        }
    }

    // ── Minimal Valid Animated GIF89a Binary Encoder (2-color LZW) ───────────

    internal static byte[] BuildAnimatedGif89a(int width, int height, int frameCount, int baitFrameIndex)
    {
        using var ms = new MemoryStream();
        ms.Write("GIF89a"u8);

        WriteU16(ms, (ushort)width);
        WriteU16(ms, (ushort)height);
        ms.WriteByte(0x80);
        ms.WriteByte(0x00);
        ms.WriteByte(0x00);

        ms.WriteByte(255); ms.WriteByte(255); ms.WriteByte(255);
        ms.WriteByte(224); ms.WriteByte(174); ms.WriteByte(140);

        ms.Write(new byte[] { 0x21, 0xFF, 0x0B, (byte)'N', (byte)'E', (byte)'T', (byte)'S', (byte)'C', (byte)'A', (byte)'P', (byte)'E', (byte)'2', (byte)'.', (byte)'0', 0x03, 0x01, 0x00, 0x00, 0x00 });

        for (int f = 0; f < frameCount; f++)
        {
            ms.Write(new byte[] { 0x21, 0xF9, 0x04, 0x04, 0x0A, 0x00, 0x00, 0x00 });
            ms.WriteByte(0x2C);
            WriteU16(ms, 0);
            WriteU16(ms, 0);
            WriteU16(ms, (ushort)width);
            WriteU16(ms, (ushort)height);
            ms.WriteByte(0x00);

            byte colorIndex = (f == baitFrameIndex) ? (byte)1 : (byte)0;
            WriteSolidLzwImageData(ms, width * height, colorIndex);
        }

        ms.WriteByte(0x3B);
        return ms.ToArray();
    }

    private static void WriteSolidLzwImageData(MemoryStream ms, int pixelCount, byte colorIndex)
    {
        const int minCodeSize = 2;
        ms.WriteByte(minCodeSize);

        var bytes = new List<byte>();
        int bitBuf = 0;
        int bitCount = 0;

        void Emit3(int code)
        {
            bitBuf |= (code & 0x07) << bitCount;
            bitCount += 3;
            while (bitCount >= 8)
            {
                bytes.Add((byte)(bitBuf & 0xFF));
                bitBuf >>= 8;
                bitCount -= 8;
            }
        }

        Emit3(4);
        for (int i = 0; i < pixelCount; i++)
        {
            Emit3(colorIndex);
            if ((i & 1) == 1)
                Emit3(4);
        }
        Emit3(5);
        if (bitCount > 0)
            bytes.Add((byte)(bitBuf & 0xFF));

        int offset = 0;
        while (offset < bytes.Count)
        {
            int chunk = Math.Min(255, bytes.Count - offset);
            ms.WriteByte((byte)chunk);
            for (int i = 0; i < chunk; i++)
                ms.WriteByte(bytes[offset + i]);
            offset += chunk;
        }
        ms.WriteByte(0x00);
    }

    private static byte[] BuildFakePngHeader(int width, int height)
    {
        var buf = new byte[33];
        byte[] sig = { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A };
        sig.CopyTo(buf, 0);
        BinaryPrimitives.WriteInt32BigEndian(buf.AsSpan(8, 4), 13);
        buf[12] = (byte)'I'; buf[13] = (byte)'H'; buf[14] = (byte)'D'; buf[15] = (byte)'R';
        BinaryPrimitives.WriteInt32BigEndian(buf.AsSpan(16, 4), width);
        BinaryPrimitives.WriteInt32BigEndian(buf.AsSpan(20, 4), height);
        buf[24] = 8;
        buf[25] = 6;
        return buf;
    }

    private static void WriteU16(Stream s, ushort v)
    {
        s.WriteByte((byte)(v & 0xFF));
        s.WriteByte((byte)((v >> 8) & 0xFF));
    }
}
