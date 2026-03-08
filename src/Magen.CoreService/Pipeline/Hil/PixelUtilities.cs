namespace Magen.CoreService.Pipeline.Hil;

using System;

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
public static class PixelUtilities
{
    /// <summary>
    /// Converts RGBA (or RGB) pixels to greyscale using BT.601 luminance:
    ///   Y = 0.299·R + 0.587·G + 0.114·B
    /// </summary>
    /// <param name="rgba">Source pixel data in RGBA or RGB order.</param>
    /// <param name="width">Image width in pixels.</param>
    /// <param name="height">Image height in pixels.</param>
    /// <param name="channels">Bytes per pixel (3 = RGB, 4 = RGBA).</param>
    /// <param name="outputGrey">
    /// Pre-allocated output buffer of at least <c>width × height</c> bytes.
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
            outputGrey[i] = (byte)(0.299 * rgba[off] + 0.587 * rgba[off + 1] + 0.114 * rgba[off + 2]);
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
