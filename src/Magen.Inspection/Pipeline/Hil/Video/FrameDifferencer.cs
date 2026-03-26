namespace Magen.Inspection.Pipeline.Hil.Video;

using System;
using Magen.Shared.Inspection;
using Magen.Shared.Inspection.Models;

/// <summary>
/// Filters redundant video frames using two orthogonal metrics, reducing
/// the number of frames that need to be analysed by the image pipeline.
///
/// <para><b>SAD (Sum of Absolute Differences)</b>:
///   ־” = (1/N) ֳ— ־£|I_curr(x,y) - I_prev(x,y)|
///   Measures per-pixel change between consecutive frames.
///   If ־” &lt; ֿ„_diff ג†’ frame is nearly identical to previous ג†’ skip.
/// </para>
///
/// <para><b>Shannon Entropy</b>:
///   H = -־£ p_i ֳ— logג‚‚(p_i)   over histogram bins
///   Measures information density.  Solid-colour transition frames
///   have H ג‰ˆ 0.  If H &lt; ֿ„_entropy ג†’ frame is uninformative ג†’ skip.
/// </para>
///
/// Both thresholds are configurable via <see cref="HilConfiguration"/>.
/// </summary>
internal sealed class FrameDifferencer
{
    private readonly HilConfiguration _config;

    public FrameDifferencer(HilConfiguration config)
    {
        _config = config ?? throw new ArgumentNullException(nameof(config));
    }

    /// <summary>
    /// Computes the normalised SAD between two greyscale frame buffers.
    /// Returns the mean absolute difference per pixel (0ג€“255 scale).
    /// </summary>
    /// <param name="current">Current frame greyscale pixels.</param>
    /// <param name="previous">Previous reference frame greyscale pixels.</param>
    /// <param name="pixelCount">Number of pixels in each buffer.</param>
    public double ComputeSAD(ReadOnlySpan<byte> current, ReadOnlySpan<byte> previous, int pixelCount)
    {
        if (pixelCount <= 0 || current.Length < pixelCount || previous.Length < pixelCount)
            return 0.0;

        long totalDiff = 0;
        for (int i = 0; i < pixelCount; i++)
        {
            totalDiff += Math.Abs(current[i] - previous[i]);
        }

        return (double)totalDiff / pixelCount;
    }

    /// <summary>
    /// Computes the Shannon entropy of a greyscale frame.
    /// Returns a value in bits (0 = uniform/solid, ~8 = maximum diversity).
    /// </summary>
    /// <param name="grey">Greyscale pixel buffer.</param>
    /// <param name="pixelCount">Number of pixels.</param>
    public double ComputeEntropy(ReadOnlySpan<byte> grey, int pixelCount)
    {
        if (pixelCount <= 0 || grey.Length < pixelCount)
            return 0.0;

        // Compute histogram (256 bins for 8-bit greyscale)
        Span<int> histogram = stackalloc int[256];
        histogram.Clear();

        for (int i = 0; i < pixelCount; i++)
            histogram[grey[i]]++;

        // Shannon entropy
        double entropy = 0.0;
        double invN = 1.0 / pixelCount;
        for (int i = 0; i < 256; i++)
        {
            if (histogram[i] == 0) continue;
            double p = histogram[i] * invN;
            entropy -= p * Math.Log2(p);
        }

        return entropy;
    }

    /// <summary>
    /// Determines whether a frame should be kept for analysis, based on both
    /// SAD (change from previous frame) and entropy (information content).
    /// </summary>
    /// <param name="currentGrey">Current frame greyscale pixels.</param>
    /// <param name="previousGrey">Previous keyframe greyscale pixels (may be empty for first frame).</param>
    /// <param name="pixelCount">Number of pixels in each buffer.</param>
    /// <returns><c>true</c> if the frame is a valid keyframe, <c>false</c> to skip.</returns>
    public bool IsKeyframe(ReadOnlySpan<byte> currentGrey, ReadOnlySpan<byte> previousGrey, int pixelCount)
    {
        // Entropy check: skip uninformative frames (solid colour / black)
        double entropy = ComputeEntropy(currentGrey, pixelCount);
        if (entropy < _config.VideoEntropyThreshold)
            return false;

        // SAD check: skip frames that are nearly identical to previous keyframe
        if (!previousGrey.IsEmpty && previousGrey.Length >= pixelCount)
        {
            double sad = ComputeSAD(currentGrey, previousGrey, pixelCount);
            if (sad < _config.VideoSadThreshold)
                return false;
        }

        return true; // frame carries new, informative content
    }
}

