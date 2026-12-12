namespace Magen.Tests.MegaSuites.Suite_Algo01_VisionColor;

using System;
using System.IO;
using Magen.Inspect;
using SkiaSharp;

/// <summary>
/// Deterministic synthetic image &amp; RGBA64x64 builders for Suite_Algo01_VisionColor (VCOL-001..VCOL-096).
/// </summary>
internal static class VisionColorTestHelper
{
    public const int Grid = PixelHeuristicsEngine.Grid;
    public const int RgbaLength = PixelHeuristicsEngine.TotalPixels * 4;

    public static byte[] CreateSolidRgba64(byte r, byte g, byte b, byte a = 255)
    {
        var buf = new byte[RgbaLength];
        for (int i = 0; i < RgbaLength; i += 4)
        {
            buf[i] = r;
            buf[i + 1] = g;
            buf[i + 2] = b;
            buf[i + 3] = a;
        }
        return buf;
    }

    /// <summary>
    /// Creates a 64x64 RGBA buffer with a neutral/non-skin background and a smooth photographic-gradient
    /// skin region (subtle curvature gradient so real skin is not mistaken for flat cel-shaded cartoon).
    /// </summary>
    public static byte[] CreateSkinPatchRgba64(
        int x0, int y0, int x1, int y1,
        byte skinR, byte skinG, byte skinB,
        byte bgR = 30, byte bgG = 60, byte bgB = 120)
    {
        var buf = CreateSolidRgba64(bgR, bgG, bgB, 255);
        for (int y = Math.Clamp(y0, 0, Grid); y < Math.Clamp(y1, 0, Grid); y++)
        {
            for (int x = Math.Clamp(x0, 0, Grid); x < Math.Clamp(x1, 0, Grid); x++)
            {
                // Subtle photographic shading (+-4 luma modulation) so interior Laplacian is non-zero (~1-3)
                int delta = ((x + y) % 5) - 2;
                int off = (y * Grid + x) * 4;
                buf[off] = (byte)Math.Clamp(skinR + delta, 0, 255);
                buf[off + 1] = (byte)Math.Clamp(skinG + delta, 0, 255);
                buf[off + 2] = (byte)Math.Clamp(skinB + delta, 0, 255);
                buf[off + 3] = 255;
            }
        }
        return buf;
    }

    /// <summary>
    /// Creates a photographic high-entropy grayscale (B&amp;W) 64x64 frame with rich multi-level shading.
    /// </summary>
    public static byte[] CreatePhotographicBwRgba64()
    {
        var buf = new byte[RgbaLength];
        for (int y = 0; y < Grid; y++)
        {
            for (int x = 0; x < Grid; x++)
            {
                // Smooth radial + diagonal sinusoidal shading spanning 16..240 across all 32 entropy bins
                double dx = (x - 31.5) / 31.5;
                double dy = (y - 31.5) / 31.5;
                double rad = Math.Sqrt(dx * dx + dy * dy);
                double wave = 0.5 + 0.35 * Math.Cos(rad * Math.PI * 1.4) + 0.15 * Math.Sin((x * 0.18) + (y * 0.12));
                byte lum = (byte)Math.Clamp((int)Math.Round(16.0 + wave * 224.0), 0, 255);
                int off = (y * Grid + x) * 4;
                buf[off] = lum;
                buf[off + 1] = lum;
                buf[off + 2] = lum;
                buf[off + 3] = 255;
            }
        }
        return buf;
    }

    /// <summary>
    /// Creates a low-entropy 2-tone B&amp;W text/UI diagram frame (white background with thin black bars).
    /// </summary>
    public static byte[] CreateLowEntropyBwTextRgba64()
    {
        var buf = CreateSolidRgba64(255, 255, 255, 255);
        for (int y = 8; y < 56; y += 8)
        {
            for (int x = 6; x < 58; x++)
            {
                int off = (y * Grid + x) * 4;
                buf[off] = 0;
                buf[off + 1] = 0;
                buf[off + 2] = 0;
            }
        }
        return buf;
    }

    /// <summary>
    /// Creates a sepia-toned photographic frame with constant warm chroma (stdCb &lt; 5, stdCr &lt; 5)
    /// and rich luminance shading.
    /// </summary>
    public static byte[] CreatePhotographicSepiaRgba64()
    {
        var buf = new byte[RgbaLength];
        for (int y = 0; y < Grid; y++)
        {
            for (int x = 0; x < Grid; x++)
            {
                double t = (x + y) / (double)(2 * (Grid - 1));
                double lum = 80.0 + t * 130.0;
                // Fixed warm sepia Cb ~ 110, Cr ~ 142 across varying luminance
                byte r = (byte)Math.Clamp((int)Math.Round(lum + 19.6), 0, 255);
                byte g = (byte)Math.Clamp((int)Math.Round(lum - 4.0), 0, 255);
                byte b = (byte)Math.Clamp((int)Math.Round(lum - 31.9), 0, 255);
                int off = (y * Grid + x) * 4;
                buf[off] = r;
                buf[off + 1] = g;
                buf[off + 2] = b;
                buf[off + 3] = 255;
            }
        }
        return buf;
    }

    /// <summary>
    /// Creates a rough high-Laplacian texture (wood/sand/brick) in skin-like hue range.
    /// </summary>
    public static byte[] CreateRoughTextureRgba64()
    {
        var buf = new byte[RgbaLength];
        for (int y = 0; y < Grid; y++)
        {
            for (int x = 0; x < Grid; x++)
            {
                bool hi = ((x + y) & 1) == 0;
                int off = (y * Grid + x) * 4;
                buf[off] = hi ? (byte)225 : (byte)135;
                buf[off + 1] = hi ? (byte)175 : (byte)98;
                buf[off + 2] = hi ? (byte)145 : (byte)76;
                buf[off + 3] = 255;
            }
        }
        return buf;
    }

    /// <summary>
    /// Creates a flat cel-shaded warm cartoon frame (zero interior Laplacian inside skin patch).
    /// </summary>
    public static byte[] CreateFlatCartoonRgba64()
    {
        var buf = CreateSolidRgba64(40, 90, 160, 255);
        for (int y = 10; y < 54; y++)
        {
            for (int x = 10; x < 54; x++)
            {
                int off = (y * Grid + x) * 4;
                buf[off] = 215;
                buf[off + 1] = 165;
                buf[off + 2] = 135;
                buf[off + 3] = 255;
            }
        }
        return buf;
    }

    /// <summary>
    /// Creates a color-cast scene (e.g., cyan/blue club lighting or green fluorescent lighting)
    /// containing both a cast-shifted neutral background and a cast-shifted skin torso patch.
    /// </summary>
    public static byte[] CreateColorCastSkinSceneRgba64(
        double castR, double castG, double castB,
        byte baseSkinR = 210, byte baseSkinG = 165, byte baseSkinB = 138)
    {
        var buf = new byte[RgbaLength];
        for (int y = 0; y < Grid; y++)
        {
            for (int x = 0; x < Grid; x++)
            {
                bool inSkin = x >= 12 && x < 52 && y >= 14 && y < 58;
                int delta = ((x + y) % 5) - 2;
                double r0, g0, b0;
                if (inSkin)
                {
                    r0 = baseSkinR + delta;
                    g0 = baseSkinG + delta;
                    b0 = baseSkinB + delta;
                }
                else
                {
                    // Neutral gray wall gradient shifted by the same illuminant
                    double wall = 70.0 + ((x * 2 + y) % 120);
                    r0 = wall;
                    g0 = wall;
                    b0 = wall;
                }

                int off = (y * Grid + x) * 4;
                buf[off] = (byte)Math.Clamp((int)Math.Round(r0 * castR), 0, 255);
                buf[off + 1] = (byte)Math.Clamp((int)Math.Round(g0 * castG), 0, 255);
                buf[off + 2] = (byte)Math.Clamp((int)Math.Round(b0 * castB), 0, 255);
                buf[off + 3] = 255;
            }
        }
        return buf;
    }

    /// <summary>
    /// Encodes a 64x64 RGBA8888 buffer into a real PNG byte array via SkiaSharp.
    /// </summary>
    public static byte[] EncodeRgbaToPng(byte[] rgba, int width = Grid, int height = Grid)
    {
        var info = new SKImageInfo(width, height, SKColorType.Rgba8888, SKAlphaType.Unpremul);
        using var bmp = new SKBitmap(info);
        rgba.AsSpan(0, width * height * 4).CopyTo(bmp.GetPixelSpan());
        using var image = SKImage.FromBitmap(bmp);
        using var data = image.Encode(SKEncodedImageFormat.Png, 100);
        return data.ToArray();
    }
}
