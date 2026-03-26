namespace Magen.Inspection.Pipeline.Tdl;

using System;
using Magen.Shared.Inspection;
using Magen.Shared.Inspection.Models;
using System.Text;
using Microsoft.Extensions.Logging;

/// <summary>
/// When the ActionableDirective calls for visual assets to be blocked (e.g., from ImageAnalyzer OCR/Skin),
/// dropping the image breaks site rendering (broken icon).
/// 
/// This class carries a lightweight generic "Blocked Image" base64 payload in memory.
/// The Proxy will rewrite the target response replacing the remote Image's bytes with this 
/// transparent or "blocked content" PNG, solving UI breakage instantly.
/// </summary>
internal sealed class ActiveImageReplacer
{
    private readonly ILogger<ActiveImageReplacer> _logger;
    private readonly byte[] _genericBlockedPngBytes;

    public ActiveImageReplacer(ILogger<ActiveImageReplacer> logger)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        
        // A minimal 1x1 transparent PNG. 
        // In reality, this would be read from an embedded assembly resource (e.g. Magen Logo).
        const string transparentPixelBase64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=";
        _genericBlockedPngBytes = Convert.FromBase64String(transparentPixelBase64);
    }

    /// <summary>
    /// Gets the payload size that will be injected as the new Content-Length.
    /// </summary>
    public int PayloadSize => _genericBlockedPngBytes.Length;

    /// <summary>
    /// Returns the active replacement image bytes.
    /// </summary>
    public byte[] GetReplacementBytes()
    {
        _logger.LogTrace("ActiveImageReplacer generated a visual block override (Size: {Size} bytes).", PayloadSize);
        return (byte[])_genericBlockedPngBytes.Clone();
    }
}

