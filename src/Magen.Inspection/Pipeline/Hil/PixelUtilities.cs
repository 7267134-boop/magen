namespace Magen.Inspection.Pipeline.Hil;

using System;
using Magen.Shared.Inspection;
using Magen.Shared.Inspection.Models;

/// <summary>
/// Shared pixel-processing utilities used by both the Image (Vision) and
/// Video analysis channels.
///
/// Replaces duplicated BT.601 greyscale conversion logic that previously
/// existed in both <c>VideoAnalyzer.ConvertToGreyscale</c> and
/// <c>PerceptualHasher.ResizeToGreyscale</c>.
///
/// All methods are static and allocation-lean (operate on caller-supplied
/// buffers or <see cref="Span{T}"/>).
/// </summary>
internal static class PixelUtilities
{
    /// <summary>
    /// Converts RGBA (or RGB) pixels to greyscale using BT.601 luminance:
    ///   Y = 0.299ֲ·R + 0.587ֲ·G + 0.114ֲ·B
    /// </summary>
    /// <param name="rgba">Source pixel data in RGBA or RGB order.</param>
    /// <param name="width">Image width in pixels.</param>
    /// <param name="height">Image height in pixels.</param>
    /// <param name="channels">Bytes per pixel (3 = RGB, 4 = RGBA).</param>
    /// <param name="outputGrey">
    /// Pre-allocated output buffer of at least <c>width ֳ— height</c> bytes.
    /// </param>
    public static void ConvertToGreyscale(
        ReadOnlySpan<byte> rgba,
        int width, int height, int channels,
        Span<byte> outputGrey)
    {
        int count = width * height;
        for (int i = 0; i < count; i++)
        {
            int off = i * channels;
            // BT.601 integer approximation: (R * 299 + G * 587 + B * 114) / 1000
            outputGrey[i] = (byte)((rgba[off] * 299 + rgba[off + 1] * 587 + rgba[off + 2] * 114) / 1000);
        }
    }

    /// <summary>
    /// Converts RGBA pixels to greyscale into a <c>byte[]</c> output buffer.
    /// Convenience overload for callers with array-typed parameters.
    /// </summary>
    public static void ConvertToGreyscale(
        byte[] rgba,
        int width, int height, int channels,
        byte[] outputGrey)
    {
        ConvertToGreyscale(
            new ReadOnlySpan<byte>(rgba),
            width, height, channels,
            new Span<byte>(outputGrey));
    }
}

