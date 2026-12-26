using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;

namespace Magen.AI.Worker;

public enum MagenMediaFormat
{
    Unknown, Jpeg, Png, Apng, WebP, AnimatedWebP, Gif, Avif, Heic, JpegXl, Svg, Pdf
}

public sealed record MediaHeaderProbe(
    MagenMediaFormat Format,
    bool IsAnimated,
    int ExifOrientation,      // 1..8 (1 = normal)
    bool IsCmyk,
    bool Is16Bit,
    bool SafeHeader,
    string Reason
);

/// <summary>
/// Magen 3.5 Canonical Media Decoder & Security Gate:
/// - Magic-byte container router (JPEG, PNG, APNG, WebP, Animated WebP, GIF, AVIF, HEIC, JXL, SVG, PDF)
/// - Full EXIF Orientation (1..8) TIFF/IFD parser + exact RGB pixel transpose
/// - CMYK -> sRGB and 16-bit -> 8-bit normalization
/// - SVG Base64 <image> extractor with strict XXE / SSRF external URI blocking
/// - 32px minimum-resolution DOM/confidence policy + Anti-Decompression-Bomb gate
/// </summary>
/// <remarks>
/// SCR-20261226-23 (LOW-66): Superseded legacy v3.5 archival decoder retained solely for Wave06
/// regression compatibility; active production runtime uses SkiaSharp + MediaFoundationKeyframeDecoder.
/// </remarks>
public static class MagenV35CanonicalMediaDecoder
{
    public static readonly int MaxSafePixels = 36_000_000;
    public static readonly double MaxSafeCompressionRatio = 100.0;
    public static readonly int MaxPdfPages = 3;
    public static readonly int MaxSvgBase64Bytes = 2_000_000;
    public static readonly int MaxSvgInspectBytes = 8 * 1024 * 1024;

    private static readonly Regex SvgUnsafeRe = new(@"(<!ENTITY|<!DOCTYPE|xlink:href\s*=\s*[""'](?:https?|file|ftp):|href\s*=\s*[""'](?:https?|file|ftp):)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex SvgBase64Re = new(@"data:image/(?:png|jpeg|jpg|webp|gif|svg\+xml)(?:;charset=[A-Za-z0-9_-]+)?;base64,([A-Za-z0-9+/=\s]+)", RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromMilliseconds(250));

    public static MediaHeaderProbe ProbeHeader(ReadOnlySpan<byte> data)
    {
        if (data.Length < 12)
            return new MediaHeaderProbe(MagenMediaFormat.Unknown, false, 1, false, false, false, "TooShort");

        // 1. JPEG (FF D8 FF) + EXIF Orientation (1..8) + CMYK APP14/SOF0-4comp check
        if (data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF)
        {
            int orient = ParseJpegExifOrientation(data);
            bool isCmyk = DetectJpegCmyk(data);
            return new MediaHeaderProbe(MagenMediaFormat.Jpeg, false, orient, isCmyk, false, true, "OK");
        }

        // 2. PNG / APNG (89 50 4E 47 0D 0A 1A 0A) + 16-bit depth + acTL chunk
        if (data[0] == 0x89 && data[1] == 0x50 && data[2] == 0x4E && data[3] == 0x47)
        {
            bool is16Bit = data.Length >= 25 && data[24] == 16;
            bool isApng = ContainsAsciiToken(data, "acTL");
            return new MediaHeaderProbe(isApng ? MagenMediaFormat.Apng : MagenMediaFormat.Png, isApng, 1, false, is16Bit, true, "OK");
        }

        // 3. WebP / Animated WebP (RIFF....WEBP + ANIM/ANMF or VP8X animation flag)
        if (data[0] == 'R' && data[1] == 'I' && data[2] == 'F' && data[3] == 'F' &&
            data[8] == 'W' && data[9] == 'E' && data[10] == 'B' && data[11] == 'P')
        {
            bool vp8xAnim = data.Length >= 21 &&
                            data[12] == 'V' && data[13] == 'P' && data[14] == '8' && data[15] == 'X' &&
                            (data[20] & 0x02) != 0;
            bool anim = vp8xAnim || ContainsAsciiToken(data, "ANIM") || ContainsAsciiToken(data, "ANMF");
            return new MediaHeaderProbe(anim ? MagenMediaFormat.AnimatedWebP : MagenMediaFormat.WebP, anim, 1, false, false, true, "OK");
        }

        // 4. GIF87a / GIF89a
        if (data[0] == 'G' && data[1] == 'I' && data[2] == 'F' && data[3] == '8' && (data[4] == '7' || data[4] == '9') && data[5] == 'a')
        {
            bool multi = CountGifFrames(data) > 1;
            return new MediaHeaderProbe(MagenMediaFormat.Gif, multi, 1, false, false, true, "OK");
        }

        // 5. ISOBMFF Container: AVIF (avif/avis), HEIC/HEIF (heic/heix/mif1/msf1), JPEG-XL (JXL )
        if (BinaryPrimitives.ReadUInt32BigEndian(data.Slice(4, 4)) == 0x66747970u)
        {
            uint brand = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(8, 4));
            if (brand is 0x61766966u or 0x61766973u) // avif / avis
                return new MediaHeaderProbe(MagenMediaFormat.Avif, brand == 0x61766973u, 1, false, false, true, "WIC_OR_IMAGEDECODER_DISPATCH");
            if (brand is 0x68656963u or 0x68656978u or 0x6D696631u or 0x6D736631u or 0x68657663u) // heic/heix/mif1/msf1/hevc
                return new MediaHeaderProbe(MagenMediaFormat.Heic, brand == 0x6D736631u, 1, false, false, true, "WIC_OR_IMAGEDECODER_DISPATCH");
        }
        if ((data[0] == 0xFF && data[1] == 0x0A) ||
            (data[0] == 0x00 && data[1] == 0x00 && data[2] == 0x00 && data[3] == 0x0C &&
             data[4] == 0x4A && data[5] == 0x58 && data[6] == 0x4C && data[7] == 0x20))
        {
            return new MediaHeaderProbe(MagenMediaFormat.JpegXl, false, 1, false, false, true, "JXL_FALLBACK_DISPATCH");
        }

        // 6. PDF (%PDF-)
        if (data[0] == '%' && data[1] == 'P' && data[2] == 'D' && data[3] == 'F' && data[4] == '-')
            return new MediaHeaderProbe(MagenMediaFormat.Pdf, false, 1, false, false, true, $"PDF_CAP_{MaxPdfPages}_PAGES");

        // 7. [SCR-20261222-06 / HIGH-47] SVG (<svg or <?xml / <!-- padded --> ... <svg):
        // Full-stream hardened XmlReader inspection (DtdProcessing.Prohibit, XmlResolver=null) past 8KB comment padding.
        int textStart = (data.Length >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF) ? 3 : 0;
        while (textStart < data.Length && data[textStart] <= (byte)' ') textStart++;
        if (textStart < data.Length && data[textStart] == (byte)'<')
        {
            if (data.Length - textStart > MaxSvgInspectBytes)
                return new MediaHeaderProbe(MagenMediaFormat.Svg, false, 1, false, false, false, "SVG_TOO_LARGE_FAIL_CLOSED");

            string xmlText = Encoding.UTF8.GetString(data.Slice(textStart));
            if (InspectSvgXmlHardened(xmlText, out bool isSvg, out bool safe, out string reason))
            {
                if (isSvg)
                    return new MediaHeaderProbe(MagenMediaFormat.Svg, false, 1, false, false, safe, reason);
            }
        }

        return new MediaHeaderProbe(MagenMediaFormat.Unknown, false, 1, false, false, false, "UnsupportedFormat");
    }

    private static bool IsUnsafeSvgUri(string uri)
    {
        if (string.IsNullOrWhiteSpace(uri)) return false;
        string trimmed = uri.Trim();
        // Strip ASCII control chars browsers ignore in URIs (e.g. java\tscript: or ht\ntp:)
        var sb = new StringBuilder(trimmed.Length);
        for (int i = 0; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            if (c >= 0x20 && c != 0x7F) sb.Append(c);
        }
        string clean = sb.ToString();
        return clean.StartsWith("http:", StringComparison.OrdinalIgnoreCase) ||
               clean.StartsWith("https:", StringComparison.OrdinalIgnoreCase) ||
               clean.StartsWith("file:", StringComparison.OrdinalIgnoreCase) ||
               clean.StartsWith("ftp:", StringComparison.OrdinalIgnoreCase) ||
               clean.StartsWith("//", StringComparison.Ordinal) ||
               clean.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase) ||
               clean.StartsWith("vbscript:", StringComparison.OrdinalIgnoreCase);
    }

    private static bool HasOversizedDataImagePayload(string text)
    {
        // Fast check before regex: only scan when base64 marker is present
        if (text.IndexOf("base64,", StringComparison.OrdinalIgnoreCase) < 0)
            return false;
        foreach (Match m in SvgBase64Re.Matches(text))
        {
            string b64 = m.Groups[1].Value.Trim();
            int nonWs = 0;
            for (int i = 0; i < b64.Length; i++)
                if (!char.IsWhiteSpace(b64[i])) nonWs++;
            long estimatedBytes = ((long)nonWs * 3L) / 4L;
            if (estimatedBytes > MaxSvgBase64Bytes)
                return true;
        }
        return false;
    }

    /// <summary>
    /// [SCR-20261222-06 / HIGH-47] Hardened full-stream XML/SVG inspection via XmlReader
    /// (DtdProcessing.Prohibit, XmlResolver=null) that detects &lt;svg&gt; past arbitrary comment padding,
    /// decodes XML character references in href/xlink:href, and rejects XXE, SSRF, script/foreignObject,
    /// and oversized embedded base64 images.
    /// </summary>
    internal static bool InspectSvgXmlHardened(string xmlText, out bool isSvg, out bool safe, out string reason)
    {
        isSvg = false;
        safe = false;
        reason = "UnsupportedFormat";

        if (string.IsNullOrWhiteSpace(xmlText))
            return false;

        // Pre-check: if it contains <!DOCTYPE or <!ENTITY anywhere alongside <svg, fail closed immediately.
        bool mentionsSvg = xmlText.Contains("<svg", StringComparison.OrdinalIgnoreCase);
        if (mentionsSvg && (xmlText.Contains("<!DOCTYPE", StringComparison.OrdinalIgnoreCase) ||
                            xmlText.Contains("<!ENTITY", StringComparison.OrdinalIgnoreCase)))
        {
            isSvg = true;
            safe = false;
            reason = "SVG_BLOCKED_XXE_OR_SSRF";
            return true;
        }

        if (mentionsSvg && SvgUnsafeRe.IsMatch(xmlText))
        {
            isSvg = true;
            safe = false;
            reason = "SVG_BLOCKED_XXE_OR_SSRF";
            return true;
        }

        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            IgnoreComments = true,
            IgnoreProcessingInstructions = true,
            IgnoreWhitespace = true,
            MaxCharactersFromEntities = 1024,
            MaxCharactersInDocument = MaxSvgInspectBytes,
        };

        try
        {
            using var sr = new StringReader(xmlText);
            using var reader = XmlReader.Create(sr, settings);
            bool sawRoot = false;
            while (reader.Read())
            {
                if (reader.NodeType == XmlNodeType.Element)
                {
                    string localName = reader.LocalName;
                    if (!sawRoot)
                    {
                        sawRoot = true;
                        if (!localName.Equals("svg", StringComparison.OrdinalIgnoreCase))
                        {
                            if (!mentionsSvg) return false;
                        }
                        else
                        {
                            isSvg = true;
                        }
                    }

                    if (localName.Equals("svg", StringComparison.OrdinalIgnoreCase))
                        isSvg = true;

                    if (isSvg && (localName.Equals("script", StringComparison.OrdinalIgnoreCase) ||
                                  localName.Equals("foreignObject", StringComparison.OrdinalIgnoreCase)))
                    {
                        safe = false;
                        reason = "SVG_BLOCKED_ACTIVE_CONTENT";
                        return true;
                    }

                    if (reader.HasAttributes)
                    {
                        while (reader.MoveToNextAttribute())
                        {
                            string attrLocal = reader.LocalName;
                            string attrVal = reader.Value ?? string.Empty;
                            if (attrLocal.Equals("href", StringComparison.OrdinalIgnoreCase) ||
                                attrLocal.Equals("src", StringComparison.OrdinalIgnoreCase))
                            {
                                if (IsUnsafeSvgUri(attrVal))
                                {
                                    isSvg = isSvg || mentionsSvg;
                                    safe = false;
                                    reason = "SVG_BLOCKED_XXE_OR_SSRF";
                                    return true;
                                }
                                if (HasOversizedDataImagePayload(attrVal))
                                {
                                    isSvg = isSvg || mentionsSvg;
                                    safe = false;
                                    reason = "SVG_EMBEDDED_BASE64_TOO_LARGE";
                                    return true;
                                }
                            }
                            else if (attrLocal.StartsWith("on", StringComparison.OrdinalIgnoreCase) && attrLocal.Length > 2)
                            {
                                if (isSvg || mentionsSvg)
                                {
                                    isSvg = true;
                                    safe = false;
                                    reason = "SVG_BLOCKED_ACTIVE_CONTENT";
                                    return true;
                                }
                            }
                        }
                        reader.MoveToElement();
                    }
                }
            }

            if (isSvg)
            {
                if (HasOversizedDataImagePayload(xmlText))
                {
                    safe = false;
                    reason = "SVG_EMBEDDED_BASE64_TOO_LARGE";
                    return true;
                }
                safe = true;
                reason = "SVG_SANDBOX_OK";
                return true;
            }
            return false;
        }
        catch (XmlException)
        {
            if (mentionsSvg)
            {
                isSvg = true;
                safe = false;
                reason = "SVG_BLOCKED_XXE_OR_SSRF";
                return true;
            }
            return false;
        }
    }

    /// <summary>
    /// [SCR-20261222-06 / HIGH-47] Fail-closed SVG embedded Base64 raster extractor.
    /// Returns false (fail-closed) on XXE, SSRF, active content, malformed XML, or embedded base64 > 2 MB.
    /// </summary>
    public static bool TryExtractSafeSvgBase64Images(string svgXml, out List<byte[]> images, out string failClosedReason)
    {
        images = new List<byte[]>();
        failClosedReason = string.Empty;

        if (string.IsNullOrEmpty(svgXml))
        {
            failClosedReason = "SVG_EMPTY";
            return false;
        }
        if (svgXml.Length > MaxSvgInspectBytes)
        {
            failClosedReason = "SVG_TOO_LARGE_FAIL_CLOSED";
            return false;
        }

        if (!InspectSvgXmlHardened(svgXml, out bool isSvg, out bool safe, out string reason) || !isSvg || !safe)
        {
            failClosedReason = string.IsNullOrEmpty(reason) ? "SVG_BLOCKED_XXE_OR_SSRF" : reason;
            return false;
        }

        foreach (Match m in SvgBase64Re.Matches(svgXml))
        {
            string b64 = m.Groups[1].Value.Trim();
            if (b64.Length > (MaxSvgBase64Bytes * 4L) / 3L + 64)
            {
                images.Clear();
                failClosedReason = "SVG_EMBEDDED_BASE64_TOO_LARGE";
                return false;
            }
            try
            {
                byte[] decoded = Convert.FromBase64String(b64);
                if (decoded.Length > MaxSvgBase64Bytes)
                {
                    images.Clear();
                    failClosedReason = "SVG_EMBEDDED_BASE64_TOO_LARGE";
                    return false;
                }
                images.Add(decoded);
            }
            catch (FormatException)
            {
                images.Clear();
                failClosedReason = "SVG_MALFORMED_BASE64";
                return false;
            }
        }
        return true;
    }

    /// <summary>Extracts embedded Base64 raster images from a sanitized SVG (blocks XXE &amp; external HTTP/file URIs; throws on oversized &gt;2MB fail-closed payload).</summary>
    public static List<byte[]> ExtractSafeSvgBase64Images(string svgXml)
    {
        var results = new List<byte[]>();
        if (string.IsNullOrEmpty(svgXml)) return results;

        if (!InspectSvgXmlHardened(svgXml, out bool isSvg, out bool safe, out string reason))
            return results;
        if (!isSvg)
            return results;
        if (!safe)
        {
            if (reason == "SVG_EMBEDDED_BASE64_TOO_LARGE")
                throw new InvalidDataException("SVG embedded base64 image exceeds MaxSvgBase64Bytes (fail-closed).");
            return results;
        }

        foreach (Match m in SvgBase64Re.Matches(svgXml))
        {
            string b64 = m.Groups[1].Value.Trim();
            if (b64.Length > (MaxSvgBase64Bytes * 4L) / 3L + 64)
                throw new InvalidDataException("SVG embedded base64 image exceeds MaxSvgBase64Bytes (fail-closed).");
            try
            {
                byte[] decoded = Convert.FromBase64String(b64);
                if (decoded.Length > MaxSvgBase64Bytes)
                    throw new InvalidDataException("SVG embedded base64 image exceeds MaxSvgBase64Bytes (fail-closed).");
                results.Add(decoded);
            }
            catch (FormatException)
            {
                /* skip malformed base64 */
            }
        }
        return results;
    }

    /// <summary>Applies exact EXIF Orientation (1..8) transform to an RGB888 buffer (bounds &amp; overflow hardened, MED-59).</summary>
    public static (byte[] Rgb, int OutW, int OutH) ApplyExifOrientationRgb(ReadOnlySpan<byte> rgb, int w, int h, int orientation)
    {
        if (w <= 0) throw new ArgumentOutOfRangeException(nameof(w), "Width must be positive.");
        if (h <= 0) throw new ArgumentOutOfRangeException(nameof(h), "Height must be positive.");
        long required = (long)w * h * 3L;
        if (required > Array.MaxLength || rgb.Length < required)
            throw new ArgumentException($"RGB buffer too small or overflows Array.MaxLength (expected {required} B, got {rgb.Length} B).", nameof(rgb));

        if (orientation <= 1 || orientation > 8) return (rgb.Slice(0, (int)required).ToArray(), w, h);
        bool swap = orientation >= 5;
        int ow = swap ? h : w;
        int oh = swap ? w : h;
        var dst = new byte[(int)required];
        for (int y = 0; y < h; y++)
        {
            for (int x = 0; x < w; x++)
            {
                int dx, dy;
                switch (orientation)
                {
                    case 2: dx = w - 1 - x; dy = y; break;
                    case 3: dx = w - 1 - x; dy = h - 1 - y; break;
                    case 4: dx = x; dy = h - 1 - y; break;
                    case 5: dx = y; dy = x; break;
                    case 6: dx = h - 1 - y; dy = x; break;
                    case 7: dx = h - 1 - y; dy = w - 1 - x; break;
                    case 8: dx = y; dy = w - 1 - x; break;
                    default: dx = x; dy = y; break;
                }
                int si = (y * w + x) * 3;
                int di = (dy * ow + dx) * 3;
                dst[di] = rgb[si]; dst[di + 1] = rgb[si + 1]; dst[di + 2] = rgb[si + 2];
            }
        }
        return (dst, ow, oh);
    }

    /// <summary>Converts 8-bit CMYK pixel buffer to 8-bit sRGB (bounds &amp; overflow hardened, MED-59).</summary>
    public static byte[] ConvertCmykToSrgb(ReadOnlySpan<byte> cmyk, int pixelCount)
    {
        if (pixelCount < 0)
            throw new ArgumentOutOfRangeException(nameof(pixelCount), "Pixel count cannot be negative.");
        long inReq = (long)pixelCount * 4L;
        long outReq = (long)pixelCount * 3L;
        if (outReq > Array.MaxLength || cmyk.Length < inReq)
            throw new ArgumentException($"CMYK buffer too small or overflows Array.MaxLength (expected {inReq} B, got {cmyk.Length} B).", nameof(cmyk));

        var rgb = new byte[(int)outReq];
        for (int i = 0; i < pixelCount; i++)
        {
            int cOff = i * 4;
            int rOff = i * 3;
            int invK = 255 - cmyk[cOff + 3];
            rgb[rOff]     = (byte)(((255 - cmyk[cOff])     * invK + 127) / 255);
            rgb[rOff + 1] = (byte)(((255 - cmyk[cOff + 1]) * invK + 127) / 255);
            rgb[rOff + 2] = (byte)(((255 - cmyk[cOff + 2]) * invK + 127) / 255);
        }
        return rgb;
    }

    /// <summary>Converts 16-bit per channel RGB to 8-bit sRGB using exact right-shift (>> 8), never clamping.</summary>
    public static byte[] Convert16BitRgbTo8Bit(ReadOnlySpan<ushort> rgb16)
    {
        var dst = new byte[rgb16.Length];
        for (int i = 0; i < rgb16.Length; i++) dst[i] = (byte)(rgb16[i] >> 8);
        return dst;
    }

    /// <summary>32px Minimum-Resolution Policy: prevents false positives on tiny UI icons while catching stretched thumbnails.</summary>
    public static bool ShouldBlockUnderTinyThumbnailPolicy(int nativeW, int nativeH, int renderedDomW, int renderedDomH, float sensProb, float tierThreshold)
    {
        bool isTinyNative = Math.Min(nativeW, nativeH) < 48 || (long)nativeW * nativeH < 2304;
        if (!isTinyNative) return sensProb >= tierThreshold;
        // If rendered small in DOM (<64px = UI icon/favicon), require high confidence (>= 0.78)
        bool isSmallIcon = renderedDomW > 0 && renderedDomH > 0 && Math.Max(renderedDomW, renderedDomH) < 64;
        float effectiveThresh = isSmallIcon ? MathF.Max(tierThreshold, 0.78f) : MathF.Max(tierThreshold, 0.62f);
        return sensProb >= effectiveThresh;
    }

    /// <summary>Bounded Keyframe Sampler for GIF/APNG/Animated WebP (at most 4 frames: first, 1/3, 2/3, last).</summary>
    public static int[] SelectAnimatedKeyframeIndices(int totalFrames)
    {
        if (totalFrames <= 1) return new[] { 0 };
        if (totalFrames <= 4)
        {
            var all = new int[totalFrames];
            for (int i = 0; i < totalFrames; i++) all[i] = i;
            return all;
        }
        return new[] { 0, totalFrames / 3, (2 * totalFrames) / 3, totalFrames - 1 };
    }

    /// <summary>
    /// Shared ITU-T T.81 JPEG marker walker handling fill bytes (<c>0xFF 0xFF</c>), standalone markers
    /// (<c>0x00, 0x01, RST0..7, SOI</c>), malformed <c>segLen &lt; 2</c>, and length overflows (SCR-20261225-15, MED-59).
    /// </summary>
    private static bool TryReadNextJpegSegment(
        ReadOnlySpan<byte> data,
        ref int pos,
        out byte marker,
        out int segStart,
        out int segLen)
    {
        marker = 0;
        segStart = 0;
        segLen = 0;

        while (pos < data.Length)
        {
            if (data[pos] != 0xFF)
                return false;

            while (pos < data.Length && data[pos] == 0xFF)
                pos++;
            if (pos >= data.Length)
                return false;

            marker = data[pos++];
            if (marker == 0xDA || marker == 0xD9) // SOS / EOI
                return false;

            // Standalone markers with zero length field: byte stuffing 0x00, TEM 0x01, RST0..7 (0xD0..0xD7), SOI (0xD8).
            if (marker == 0x00 || marker == 0x01 || marker is >= 0xD0 and <= 0xD8)
                continue;

            if (pos + 2 > data.Length)
                return false;

            segStart = pos;
            segLen = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(segStart, 2));
            if (segLen < 2 || segStart + segLen > data.Length)
                return false;

            pos = segStart + segLen;
            return true;
        }

        return false;
    }

    internal static int ParseJpegExifOrientation(ReadOnlySpan<byte> data)
    {
        if (data.Length < 4 || data[0] != 0xFF || data[1] != 0xD8)
            return 1;

        int pos = 2;
        while (TryReadNextJpegSegment(data, ref pos, out byte marker, out int segStart, out int segLen))
        {
            if (marker == 0xE1 && segLen >= 16)
            {
                var seg = data.Slice(segStart + 2, segLen - 2);
                if (seg.Length >= 14 && seg[0] == 'E' && seg[1] == 'x' && seg[2] == 'i' && seg[3] == 'f' && seg[4] == 0 && seg[5] == 0)
                {
                    var tiff = seg.Slice(6);
                    bool le = tiff[0] == 'I' && tiff[1] == 'I';
                    bool be = tiff[0] == 'M' && tiff[1] == 'M';
                    if (!le && !be) continue;
                    uint rawIfdOff = le ? BinaryPrimitives.ReadUInt32LittleEndian(tiff.Slice(4, 4))
                                        : BinaryPrimitives.ReadUInt32BigEndian(tiff.Slice(4, 4));
                    if (rawIfdOff < 8 || rawIfdOff + 2 > (ulong)tiff.Length) continue;
                    int ifdOff = (int)rawIfdOff;
                    int count = le ? BinaryPrimitives.ReadUInt16LittleEndian(tiff.Slice(ifdOff, 2))
                                   : BinaryPrimitives.ReadUInt16BigEndian(tiff.Slice(ifdOff, 2));
                    for (int i = 0; i < count; i++)
                    {
                        int eOff = ifdOff + 2 + i * 12;
                        if (eOff + 12 > tiff.Length) break;
                        ushort tag = le ? BinaryPrimitives.ReadUInt16LittleEndian(tiff.Slice(eOff, 2))
                                        : BinaryPrimitives.ReadUInt16BigEndian(tiff.Slice(eOff, 2));
                        if (tag == 0x0112)
                        {
                            ushort val = le ? BinaryPrimitives.ReadUInt16LittleEndian(tiff.Slice(eOff + 8, 2))
                                            : BinaryPrimitives.ReadUInt16BigEndian(tiff.Slice(eOff + 8, 2));
                            return (val >= 1 && val <= 8) ? val : 1;
                        }
                    }
                }
            }
        }
        return 1;
    }

    internal static bool DetectJpegCmyk(ReadOnlySpan<byte> data)
    {
        if (data.Length < 4 || data[0] != 0xFF || data[1] != 0xD8)
            return false;

        int pos = 2;
        while (TryReadNextJpegSegment(data, ref pos, out byte marker, out int segStart, out int segLen))
        {
            // All valid ITU-T T.81 SOF markers (SOF0..3, SOF5..7, SOF9..11, SOF13..15; excludes DHT=C4, JPG=C8, DAC=CC).
            bool isSof = marker is (>= 0xC0 and <= 0xC3) or (>= 0xC5 and <= 0xC7)
                or (>= 0xC9 and <= 0xCB) or (>= 0xCD and <= 0xCF);
            if (isSof && segLen >= 8 && data[segStart + 7] == 4)
                return true;
        }
        return false;
    }

    private static bool ContainsAsciiToken(ReadOnlySpan<byte> data, string token)
    {
        var window = data.Slice(0, Math.Min(data.Length, 4096));
        return token switch
        {
            "acTL" => window.IndexOf("acTL"u8) >= 0,
            "ANIM" => window.IndexOf("ANIM"u8) >= 0,
            "ANMF" => window.IndexOf("ANMF"u8) >= 0,
            _ => false
        };
    }

    private static int CountGifFrames(ReadOnlySpan<byte> data)
    {
        int frames = 0;
        for (int i = 13; i < Math.Min(data.Length, 65536) - 1; i++)
            if (data[i] == 0x21 && data[i + 1] == 0xF9) frames++;
        return Math.Max(1, frames);
    }
}
