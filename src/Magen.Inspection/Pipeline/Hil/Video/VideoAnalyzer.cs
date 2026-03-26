namespace Magen.Inspection.Pipeline.Hil.Video;

using System;
using Magen.Shared.Inspection;
using Magen.Shared.Inspection.Models;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Magen.Inspection.Pipeline.Hil.Vision;
using Magen.Shared.Inspection.Models;

/// <summary>
/// The Video analysis channel of the HIL pipeline.
///
/// Implements <see cref="IHilChannel"/> to detect suspicious video content
/// using temporal frame analysis:
///
/// <para><b>Frame Filtering (<see cref="FrameDifferencer"/>)</b>:
///   Reduces frame count by discarding redundant (SAD) and
///   uninformative (entropy) frames, keeping only keyframes.
/// </para>
///
/// <para><b>Skin Density Aggregation</b>:
///   Runs <see cref="SkinDetector"/> on surviving keyframes and
///   aggregates densities using a sliding temporal window.
///   Maximum window-averaged density above threshold generates evidence.
/// </para>
///
/// <para><b>Coverage</b>:
///   - &lt;video&gt; and &lt;source&gt; elements
/// </para>
///
/// <para><b>Note</b>:
///   Actual frame decoding and the connection to Windows.Graphics.Capture
///   (WGC) or DXGI are outside the scope of the HIL module.  The analyser
///   consumes raw RGBA buffers supplied by the integration layer.
/// </para>
///
/// <para><b>Extension points</b>:
///   - Inject a frame provider via DI to enable the channel for live analysis.
///   - Add new frame heuristics (e.g., motion patterns, scene classification)
///     alongside skin detection.
/// </para>
/// </summary>
internal sealed class VideoAnalyzer : IHilChannel
{
    public string ChannelName => "Video";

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

    /// <inheritdoc/>
    /// <remarks>
    /// Currently returns neutral ג€” frame sourcing is not yet wired.
    /// When integrated with WGC/DXGI, the orchestrator will call
    /// <see cref="AnalyzeFrameSequence"/> directly for each video node.
    /// </remarks>
    public Task<ChannelAnalysisResult> AnalyzeAsync(DomNode root, CancellationToken ct)
    {
        // Video analysis requires decoded frames not yet available from HTML alone.
        return Task.FromResult(ChannelAnalysisResult.Neutral(ChannelName));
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

        try
        {
            foreach (var frame in frames)
            {
                if (frame.Pixels == null || frame.Width <= 0 || frame.Height <= 0)
                    continue;

                int pixelCount = frame.Width * frame.Height;

                // Convert to greyscale using shared utility
                byte[] greyFrame = System.Buffers.ArrayPool<byte>.Shared.Rent(pixelCount);
                PixelUtilities.ConvertToGreyscale(frame.Pixels, frame.Width, frame.Height, 4, greyFrame);

                // Frame filtering: is this a valid keyframe?
                if (!_frameDiff.IsKeyframe(greyFrame, previousKeyframe, pixelCount))
                {
                    System.Buffers.ArrayPool<byte>.Shared.Return(greyFrame);
                    continue;
                }

                // Update reference keyframe
                if (previousKeyframe.Length > 0)
                {
                    System.Buffers.ArrayPool<byte>.Shared.Return(previousKeyframe);
                }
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
        }
        finally
        {
            if (previousKeyframe.Length > 0)
                System.Buffers.ArrayPool<byte>.Shared.Return(previousKeyframe);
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
}

/// <summary>
/// A single decoded video frame supplied to <see cref="VideoAnalyzer"/>.
/// </summary>
internal sealed class VideoFrame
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

