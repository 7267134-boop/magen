namespace Magen.CoreService.Pipeline.Hil.Video;

using System;
using System.Collections.Generic;
using Microsoft.Extensions.Logging;
using Magen.CoreService.Pipeline.Hil.Vision;
using Magen.CoreService.Pipeline.Models;

/// <summary>
/// Analyses video elements by sub-sampling frames, filtering redundant ones
/// via <see cref="FrameDifferencer"/>, and running the image analysis pipeline
/// (skin detection + pHash) on surviving keyframes.
///
/// <para><b>Flow</b>:
///   1. Locate <c>&lt;video&gt;</c> DOM nodes.
///   2. Accept a stream of decoded greyscale frames via <see cref="AnalyzeFrameSequence"/>.
///   3. Apply temporal sub-sampling (target FPS from config).
///   4. For each candidate frame, <see cref="FrameDifferencer.IsKeyframe"/> filters duplicates.
///   5. Run <see cref="SkinDetector"/> on surviving keyframes.
///   6. Sliding-window temporal aggregation of skin densities.
///   7. Produce per-video-element <see cref="ObjectEvidence"/>.
/// </para>
///
/// <para><b>Note:</b>
///   Actual frame decoding and the connection to Windows.Graphics.Capture (WGC)
///   or DXGI are outside the scope of the HIL module.  The analyser consumes
///   raw greyscale/RGBA buffers supplied by the integration layer.
/// </para>
/// </summary>
public sealed class VideoAnalyzer
{
    private readonly ILogger<VideoAnalyzer> _logger;
    private readonly FrameDifferencer _frameDiff;
    private readonly SkinDetector _skinDetector;
    private readonly HilConfiguration _config;

    public VideoAnalyzer(
        ILogger<VideoAnalyzer> logger,
        FrameDifferencer frameDiff,
        SkinDetector skinDetector,
        HilConfiguration config)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _frameDiff = frameDiff;
        _skinDetector = skinDetector;
        _config = config;
    }

    /// <summary>
    /// Analyses a sequence of video frames for a single &lt;video&gt; element,
    /// returning an <see cref="ObjectEvidence"/> if the temporal skin density
    /// exceeds the threshold, or null if the video is considered safe.
    /// </summary>
    /// <param name="videoNode">The DOM node representing the video element.</param>
    /// <param name="frames">
    /// Enumerable of decoded frames. Each frame provides RGBA pixels, dimensions,
    /// and a presentation timestamp.
    /// </param>
    public ObjectEvidence? AnalyzeFrameSequence(DomNode videoNode, IEnumerable<VideoFrame> frames)
    {
        double windowSeconds = _config.VideoWindowSeconds;
        var windowDensities = new Queue<(double timestamp, double density)>();

        byte[] previousKeyframe = Array.Empty<byte>();
        double maxWindowAvg = 0.0;

        foreach (var frame in frames)
        {
            if (frame.Pixels == null || frame.Width <= 0 || frame.Height <= 0)
                continue;

            int pixelCount = frame.Width * frame.Height;

            // Convert to greyscale for SAD/entropy checks
            byte[] greyFrame = ConvertToGreyscale(frame.Pixels, frame.Width, frame.Height, 4);

            // Frame filtering: is this a valid keyframe?
            if (!_frameDiff.IsKeyframe(greyFrame, previousKeyframe, pixelCount))
                continue;

            // Update reference keyframe
            previousKeyframe = greyFrame;

            // Run skin detection on the RGBA pixels
            double density = _skinDetector.ComputeSkinDensity(
                frame.Pixels, frame.Width, frame.Height, 4);

            // Add to sliding window
            windowDensities.Enqueue((frame.TimestampSeconds, density));

            // Expire entries outside the window
            double windowStart = frame.TimestampSeconds - windowSeconds;
            while (windowDensities.Count > 0 && windowDensities.Peek().timestamp < windowStart)
                windowDensities.Dequeue();

            // Compute window average
            if (windowDensities.Count > 0)
            {
                double sum = 0;
                foreach (var (_, d) in windowDensities)
                    sum += d;
                double avg = sum / windowDensities.Count;

                if (avg > maxWindowAvg)
                    maxWindowAvg = avg;
            }
        }

        // Evaluate the maximum window-averaged skin density
        if (maxWindowAvg > _config.SkinDensityThreshold)
        {
            double lr = Math.Pow(maxWindowAvg / _config.SkinDensityThreshold, 3.0);

            _logger.LogTrace(
                "[HIL-Video] Max window skin density {Density:P1} for node {Id} (LR={LR:F1})",
                maxWindowAvg, videoNode.Id, lr);

            return new ObjectEvidence
            {
                ElementId = videoNode.Id,
                ElementType = videoNode.Tag,
                LikelihoodRatio = lr,
                IsDecisive = false,
                SourceUrl = videoNode.Src
            };
        }

        return null;
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    /// <summary>
    /// Converts RGBA pixels to greyscale (BT.601 luminance) for SAD/entropy.
    /// </summary>
    private static byte[] ConvertToGreyscale(byte[] rgba, int width, int height, int channels)
    {
        int count = width * height;
        var grey = new byte[count];
        for (int i = 0; i < count; i++)
        {
            int off = i * channels;
            grey[i] = (byte)(0.299 * rgba[off] + 0.587 * rgba[off + 1] + 0.114 * rgba[off + 2]);
        }
        return grey;
    }
}

/// <summary>
/// A single decoded video frame supplied to <see cref="VideoAnalyzer"/>.
/// </summary>
public sealed class VideoFrame
{
    /// <summary>Raw pixel data in RGBA order.</summary>
    public byte[]? Pixels { get; init; }
    /// <summary>Frame width in pixels.</summary>
    public int Width { get; init; }
    /// <summary>Frame height in pixels.</summary>
    public int Height { get; init; }
    /// <summary>Presentation timestamp in seconds from video start.</summary>
    public double TimestampSeconds { get; init; }
}
