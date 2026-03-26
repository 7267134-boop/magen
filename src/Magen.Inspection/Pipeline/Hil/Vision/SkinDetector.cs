namespace Magen.Inspection.Pipeline.Hil.Vision;

using System;
using Magen.Shared.Inspection;
using Magen.Shared.Inspection.Models;

/// <summary>
/// Detects regions of exposed human skin in a raw pixel buffer using two
/// orthogonal colour-space filters applied simultaneously.
///
/// <para><b>YCbCr filter</b> ג€” isolates chrominance from luminance:
///   77 ג‰₪ Cb ג‰₪ 127  AND  133 ג‰₪ Cr ג‰₪ 173  (configurable)
/// </para>
///
/// <para><b>HSV filter</b> ג€” models perceptual hue/saturation:
///   (0ֲ° ג‰₪ H ג‰₪ 25ֲ° OR 335ֲ° ג‰₪ H ג‰₪ 360ֲ°)  AND  0.2 ג‰₪ S ג‰₪ 0.6  (configurable)
/// </para>
///
/// A pixel is classified as "skin" only if it passes <b>both</b> filters,
/// eliminating most common false positives (wood textures, sand, etc.).
///
/// <para>
/// The output is a <b>skin density ratio</b> (0.0 ג€“ 1.0) representing the
/// fraction of pixels in the bounding box classified as skin.
/// </para>
/// </summary>
internal sealed class SkinDetector
{
    private readonly HilConfiguration _config;

    public SkinDetector(HilConfiguration config)
    {
        _config = config ?? throw new ArgumentNullException(nameof(config));
    }

    /// <summary>
    /// Computes the skin pixel density for an image supplied as a flat
    /// RGBA (or RGB) byte array.
    /// </summary>
    /// <param name="pixels">Raw pixel data in RGBA or RGB order.</param>
    /// <param name="width">Image width in pixels.</param>
    /// <param name="height">Image height in pixels.</param>
    /// <param name="channels">Bytes per pixel (3 = RGB, 4 = RGBA).</param>
    /// <returns>Skin density in [0.0, 1.0].</returns>
    public double ComputeSkinDensity(ReadOnlySpan<byte> pixels, int width, int height, int channels = 4)
    {
        if (width <= 0 || height <= 0 || pixels.Length < width * height * channels)
            return 0.0;

        int totalPixels = width * height;
        int skinCount = 0;

        for (int i = 0; i < totalPixels; i++)
        {
            int offset = i * channels;
            byte r = pixels[offset];
            byte g = pixels[offset + 1];
            byte b = pixels[offset + 2];

            if (IsSkinYCbCr(r, g, b) && IsSkinHSV(r, g, b))
                skinCount++;
        }

        return (double)skinCount / totalPixels;
    }

    // ג”€ג”€ YCbCr filter ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// Tests whether the pixel (R,G,B) falls within the skin chrominance
    /// range in YCbCr space.
    /// Conversion: ITU-R BT.601
    /// </summary>
    private bool IsSkinYCbCr(byte r, byte g, byte b)
    {
        // Y  =  0.299R + 0.587G + 0.114B           (not used for filtering)
        // Cb = -0.169R - 0.331G + 0.500B + 128
        // Cr =  0.500R - 0.419G - 0.081B + 128

        int cb = ((-43 * r - 85 * g + 128 * b + 128) >> 8) + 128;
        int cr = ((128 * r - 107 * g - 21 * b + 128) >> 8) + 128;

        return cb >= _config.SkinCbMin && cb <= _config.SkinCbMax
            && cr >= _config.SkinCrMin && cr <= _config.SkinCrMax;
    }

    // ג”€ג”€ HSV filter ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// Tests whether the pixel (R,G,B) falls within the skin hue/saturation
    /// range in HSV space.
    /// </summary>
    private bool IsSkinHSV(byte r, byte g, byte b)
    {
        double rd = r / 255.0;
        double gd = g / 255.0;
        double bd = b / 255.0;

        double max = Math.Max(rd, Math.Max(gd, bd));
        double min = Math.Min(rd, Math.Min(gd, bd));
        double delta = max - min;

        // Saturation
        double s = max == 0 ? 0 : delta / max;
        if (s < _config.SkinSatMin || s > _config.SkinSatMax)
            return false;

        // Hue (degrees)
        double h;
        if (delta == 0)
        {
            h = 0;
        }
        else if (max == rd)
        {
            double mod6 = ((gd - bd) / delta) % 6.0;
            if (mod6 < 0) mod6 += 6.0; // C# % preserves sign; fix to proper modulus
            h = 60.0 * mod6;
        }
        else if (max == gd)
        {
            h = 60.0 * (((bd - rd) / delta) + 2.0);
        }
        else
        {
            h = 60.0 * (((rd - gd) / delta) + 4.0);
        }

        if (h < 0) h += 360.0;

        // Check hue ranges (low band + high band)
        bool hueMatch = (h >= _config.SkinHueMinLow && h <= _config.SkinHueMaxLow)
                     || (h >= _config.SkinHueMinHigh && h <= _config.SkinHueMaxHigh);

        return hueMatch;
    }
}

