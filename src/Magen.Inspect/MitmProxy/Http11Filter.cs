namespace Magen.Inspect.MitmProxy;

using System.Buffers;
using System.IO.Compression;
using System.Text;
using Magen.Shared;

/// <summary>
/// HTTP/1.1 AWARENESS LAYER for the MITM proxy (Magen 2.1 QA-Verified + Security Hardened).
/// Span-based state-machine pieces, zero allocation on the hot path:
///
/// • ALPN DOWNGRADE happens in MitmProxyCore (HTTP/1.1 only) so all traffic
///   below this layer is plain-text framed HTTP.
/// • ANTI-SMUGGLING (RFC 9112 §5 &amp; §6.3): ValidateRequestFraming / ValidateResponseFraming
///   strictly reject CL+TE conflicts (CL.TE / TE.CL), invalid/conflicting Content-Length (CL.CL),
///   non-final/duplicate/unknown Transfer-Encoding (TE.TE), whitespace before ':' in header names,
///   obs-fold line continuation, bare CR/LF, and duplicate Host headers.
/// • REQUEST rewrite strips Accept-Encoding/Connection/Proxy-Connection and forces
///   identity + Connection: close — trimming BOTH \r and \n to prevent double CRLF corruption.
/// • RESPONSE gate parses Content-Type / Transfer-Encoding / Content-Length strictly on
///   header-name boundaries (never substring-scanning the whole header block).
/// • ChunkedDecoder enforces checked arithmetic, max chunk cap (16 MB), chunk-extension cap
///   (4 KB), strict CRLF validation (Phase.SizeCr), and bounded buffer flushing (64 KB).
/// • HtmlBodyInspector uses stateful UTF-8 decoding, CountFlaggedWordsStreaming, and raw byte
///   counts passed once to TextScoringEngine.PageDensityPoints (fixing double-counting bug).
/// Fail-safe: malformed headers or chunk framing => caller closes the flow (fail-closed, ADR-001).
/// </summary>
internal delegate void SpanEmit(ReadOnlySpan<byte> data);

internal enum HttpFramingKind
{
    None,
    ContentLength,
    Chunked,
    Invalid
}

internal enum SniffedMediaKind : byte
{
    None = 0,
    RasterImage = 1,
    Svg = 2,
    Video = 3
}

internal readonly record struct HttpFramingResult(
    HttpFramingKind Kind,
    long ContentLength,
    string? RejectionReason);

internal static class Http11
{
    /// <summary>Index just past the \r\n\r\n terminator, or -1 (SIMD IndexOf).</summary>
    public static int FindHeaderEnd(ReadOnlySpan<byte> buf)
    {
        int idx = buf.IndexOf("\r\n\r\n"u8);
        return idx >= 0 ? idx + 4 : -1;
    }

    /// <summary>ASCII case-insensitive containment (headers only, never UTF-8 bodies).</summary>
    public static bool ContainsIgnoreCase(ReadOnlySpan<byte> hay, ReadOnlySpan<byte> needle)
    {
        if (needle.Length > hay.Length) return false;
        for (var i = 0; i <= hay.Length - needle.Length; i++)
        {
            var match = true;
            for (var j = 0; j < needle.Length; j++)
            {
                if (AsciiLower(hay[i + j]) != AsciiLower(needle[j]))
                {
                    match = false;
                    break;
                }
            }
            if (match) return true;
        }
        return false;
    }

    /// <summary>ASCII case-insensitive exact span equality.</summary>
    public static bool EqualsIgnoreCase(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        if (a.Length != b.Length) return false;
        for (var i = 0; i < a.Length; i++)
            if (AsciiLower(a[i]) != AsciiLower(b[i])) return false;
        return true;
    }

    /// <summary>ASCII case-insensitive prefix check.</summary>
    public static bool StartsWithIgnoreCase(ReadOnlySpan<byte> span, ReadOnlySpan<byte> prefix)
    {
        if (span.Length < prefix.Length) return false;
        for (var i = 0; i < prefix.Length; i++)
            if (AsciiLower(span[i]) != AsciiLower(prefix[i])) return false;
        return true;
    }

    /// <summary>
    /// Strict RFC 9112 HTTP/1.1 request framing &amp; anti-smuggling validator.
    /// Rejects:
    /// • Bare CR or bare LF inside the header block
    /// • obs-fold (line starting with SP or HTAB)
    /// • Whitespace between header field-name and ':' (RFC 9112 §5.1)
    /// • Duplicate Host headers (RFC 9112 §3.2)
    /// • Simultaneous Transfer-Encoding and Content-Length headers (CL.TE / TE.CL)
    /// • Non-final, duplicate, empty, or unsupported Transfer-Encoding tokens (TE.TE)
    /// • Invalid, negative, overflowing, or conflicting Content-Length headers (CL.CL)
    /// </summary>
    public static HttpFramingResult ValidateRequestFraming(ReadOnlySpan<byte> headers)
        => ValidateFramingCore(headers, isRequest: true);

    /// <summary>
    /// Strict RFC 9112 HTTP/1.1 response framing validator (blocks response splitting/smuggling).
    /// </summary>
    public static HttpFramingResult ValidateResponseFraming(ReadOnlySpan<byte> headers)
        => ValidateFramingCore(headers, isRequest: false);

    private static readonly int MaxHeaderBlockBytes = 65_536;
    private static readonly int MaxHeaderLines = 256;

    private static HttpFramingResult ValidateFramingCore(ReadOnlySpan<byte> headers, bool isRequest)
    {
        if (headers.Length < 4)
            return new HttpFramingResult(HttpFramingKind.Invalid, 0, "Truncated header block.");
        if (headers.Length > MaxHeaderBlockBytes)
            return new HttpFramingResult(HttpFramingKind.Invalid, 0, "HTTP header block exceeded 64 KB safety cap.");

        // 1) Verify strict CRLF line delimiters and reject C0/DEL control bytes anywhere in head.
        for (var i = 0; i < headers.Length; i++)
        {
            var b = headers[i];
            if (b == 13)
            {
                if (i + 1 >= headers.Length || headers[i + 1] != 10)
                    return new HttpFramingResult(HttpFramingKind.Invalid, 0, "Bare CR in HTTP header block.");
                i++; // skip paired LF
            }
            else if (b == 10)
            {
                return new HttpFramingResult(HttpFramingKind.Invalid, 0, "Bare LF in HTTP header block.");
            }
            else if (b == 0)
            {
                return new HttpFramingResult(HttpFramingKind.Invalid, 0, "NUL byte in HTTP header block.");
            }
            else if ((b < 32 && b != 9) || b == 127)
            {
                return new HttpFramingResult(HttpFramingKind.Invalid, 0, "Illegal control byte in HTTP header block.");
            }
        }

        var hasTe = false;
        var teLastWasChunked = false;
        var teChunkedCount = 0;
        var teInvalid = false;
        string? teError = null;

        var hasCl = false;
        var clInvalid = false;
        var clParsedAny = false;
        long clValue = 0;
        string? clError = null;

        var hostCount = 0;
        var syntaxInvalid = false;
        string? syntaxError = null;
        var isHttp10 = false;
        var isOptionsRequest = false;

        // Zero-allocation single-pass header line scanner (no lambda closure or delegate allocation).
        var lineIndex = 0;
        var pos = 0;
        while (pos < headers.Length && !syntaxInvalid)
        {
            var relLf = headers[pos..].IndexOf((byte)10);
            int lineEnd;
            int nextPos;
            if (relLf < 0)
            {
                lineEnd = headers.Length;
                nextPos = headers.Length;
            }
            else
            {
                lineEnd = pos + relLf;
                nextPos = lineEnd + 1;
                if (lineEnd > pos && headers[lineEnd - 1] == 13)
                    lineEnd--;
            }

            var line = headers[pos..lineEnd];
            pos = nextPos;

            var currentIndex = lineIndex++;
            if (currentIndex >= MaxHeaderLines)
            {
                syntaxInvalid = true;
                syntaxError = "HTTP header line count exceeded safety cap.";
                break;
            }
            if (currentIndex == 0)
            {
                if (line.IsEmpty)
                {
                    syntaxInvalid = true;
                    syntaxError = "Empty HTTP start-line.";
                    break;
                }
                if (isRequest)
                {
                    // SCR-20261221-04 / HIGH-13: Strict RFC 9112 §3.1.1 request-line validation
                    // (METHOD SP request-target SP HTTP-version). Rejects leading/trailing OWS,
                    // double-space smuggling (e.g., "GET  /dns-query HTTP/1.1"), HTAB/CTL in target,
                    // and malformed HTTP versions without heap allocations.
                    if (line[0] == (byte)' ' || line[0] == (byte)'\t' ||
                        line[^1] == (byte)' ' || line[^1] == (byte)'\t')
                    {
                        syntaxInvalid = true;
                        syntaxError = "Leading or trailing whitespace on HTTP request-line rejected.";
                        break;
                    }
                    int sp1 = line.IndexOf((byte)' ');
                    if (sp1 <= 0)
                    {
                        syntaxInvalid = true;
                        syntaxError = "Malformed HTTP request-line (missing method delimiter).";
                        break;
                    }
                    var methodSpan = line[..sp1];
                    if (!IsValidHeaderFieldName(methodSpan))
                    {
                        syntaxInvalid = true;
                        syntaxError = "Invalid HTTP method token on request-line.";
                        break;
                    }
                    var afterMethod = line[(sp1 + 1)..];
                    if (afterMethod.IsEmpty || afterMethod[0] == (byte)' ')
                    {
                        syntaxInvalid = true;
                        syntaxError = "Malformed HTTP request-line (empty target or double space).";
                        break;
                    }
                    int sp2 = afterMethod.IndexOf((byte)' ');
                    if (sp2 <= 0)
                    {
                        syntaxInvalid = true;
                        syntaxError = "Malformed HTTP request-line (missing HTTP version delimiter).";
                        break;
                    }
                    var targetSpan = afterMethod[..sp2];
                    bool targetHasCtlOrSpace = false;
                    for (int ti = 0; ti < targetSpan.Length; ti++)
                    {
                        byte tb = targetSpan[ti];
                        if (tb <= 0x20 || tb == 0x7F)
                        {
                            targetHasCtlOrSpace = true;
                            break;
                        }
                    }
                    if (targetHasCtlOrSpace)
                    {
                        syntaxInvalid = true;
                        syntaxError = "Invalid whitespace or control byte in HTTP request-target.";
                        break;
                    }
                    var versionSpan = afterMethod[(sp2 + 1)..];
                    bool v11 = versionSpan.SequenceEqual("HTTP/1.1"u8);
                    bool v10 = !v11 && versionSpan.SequenceEqual("HTTP/1.0"u8);
                    if (!v11 && !v10)
                    {
                        syntaxInvalid = true;
                        syntaxError = "Unsupported or malformed HTTP version on request-line.";
                        break;
                    }
                    if (v10)
                        isHttp10 = true;
                    if (EqualsIgnoreCase(methodSpan, "options"u8) || EqualsIgnoreCase(methodSpan, "trace"u8))
                        isOptionsRequest = true;
                }
                else
                {
                    var startLineTrimmed = TrimOws(line);
                    if (startLineTrimmed.Length >= 8 && EqualsIgnoreCase(startLineTrimmed[..8], "http/1.0"u8))
                        isHttp10 = true;
                }
                continue;
            }

            if (line.IsEmpty) continue; // final CRLF terminator

            // RFC 9112 §5.2: Reject obs-fold (lines starting with SP or HTAB).
            if (line[0] == (byte)' ' || line[0] == (byte)'\t')
            {
                syntaxInvalid = true;
                syntaxError = "Obsolete line folding (obs-fold) rejected.";
                break;
            }

            var colon = line.IndexOf((byte)':');
            if (colon <= 0)
            {
                syntaxInvalid = true;
                syntaxError = "Malformed header line without field-name colon.";
                break;
            }

            var rawName = line[..colon];
            // RFC 9112 §5.1: No whitespace allowed in or after field-name before ':'.
            if (!IsValidHeaderFieldName(rawName))
            {
                syntaxInvalid = true;
                syntaxError = "Invalid header field-name or whitespace before colon.";
                break;
            }

            var value = TrimOws(line[(colon + 1)..]);

            if (isRequest && EqualsIgnoreCase(rawName, "host"u8))
            {
                hostCount++;
                if (value.IsEmpty || value.IndexOf((byte)' ') >= 0 || value.IndexOf((byte)'\t') >= 0)
                {
                    syntaxInvalid = true;
                    syntaxError = "Empty or malformed Host header value.";
                    break;
                }
            }
            else if (EqualsIgnoreCase(rawName, "transfer-encoding"u8))
            {
                hasTe = true;
                if (value.IsEmpty)
                {
                    teInvalid = true;
                    teError = "Empty Transfer-Encoding header.";
                    continue;
                }
                if (value[^1] == (byte)',')
                {
                    teInvalid = true;
                    teError = "Trailing comma in Transfer-Encoding header.";
                    continue;
                }

                var remaining = value;
                while (!remaining.IsEmpty)
                {
                    var comma = remaining.IndexOf((byte)',');
                    ReadOnlySpan<byte> token;
                    if (comma < 0)
                    {
                        token = TrimOws(remaining);
                        remaining = ReadOnlySpan<byte>.Empty;
                    }
                    else
                    {
                        token = TrimOws(remaining[..comma]);
                        remaining = remaining[(comma + 1)..];
                    }

                    if (token.IsEmpty)
                    {
                        teInvalid = true;
                        teError = "Empty token in Transfer-Encoding header.";
                        break;
                    }

                    if (EqualsIgnoreCase(token, "chunked"u8))
                    {
                        teChunkedCount++;
                        teLastWasChunked = true;
                    }
                    else
                    {
                        teLastWasChunked = false;
                        // MITM-06: Only 'chunked' transfer-coding is accepted on both requests and responses
                        // (prevents TE.TE smuggling and stacked Transfer-Encoding: gzip, chunked bypasses).
                        teInvalid = true;
                        teError = "Unsupported Transfer-Encoding token.";
                        break;
                    }
                }
            }
            else if (EqualsIgnoreCase(rawName, "content-length"u8))
            {
                hasCl = true;
                if (value.IsEmpty)
                {
                    clInvalid = true;
                    clError = "Empty Content-Length header.";
                    continue;
                }
                if (value[^1] == (byte)',')
                {
                    clInvalid = true;
                    clError = "Trailing comma in Content-Length header.";
                    continue;
                }

                // Parse comma-separated Content-Length values if present (RFC 9110 §8.6),
                // requiring all values to be identical valid non-negative integers.
                var remaining = value;
                while (!remaining.IsEmpty)
                {
                    var comma = remaining.IndexOf((byte)',');
                    ReadOnlySpan<byte> part;
                    if (comma < 0)
                    {
                        part = TrimOws(remaining);
                        remaining = ReadOnlySpan<byte>.Empty;
                    }
                    else
                    {
                        part = TrimOws(remaining[..comma]);
                        remaining = remaining[(comma + 1)..];
                    }

                    if (!TryParseNonNegativeInt64(part, out long parsedCl))
                    {
                        clInvalid = true;
                        clError = "Malformed or overflowing Content-Length value.";
                        break;
                    }

                    if (!clParsedAny)
                    {
                        clValue = parsedCl;
                        clParsedAny = true;
                    }
                    else if (clValue != parsedCl)
                    {
                        clInvalid = true;
                        clError = "Invalid or conflicting Content-Length headers (CL.CL smuggling defense).";
                        break;
                    }
                }
            }
        }

        if (syntaxInvalid)
            return new HttpFramingResult(HttpFramingKind.Invalid, 0, syntaxError);

        // CVE-2026-2833/2835/2836: HTTP/1.0 does not support Transfer-Encoding (reject smuggling downgrade).
        if (isHttp10 && hasTe)
            return new HttpFramingResult(HttpFramingKind.Invalid, 0, "Transfer-Encoding forbidden in HTTP/1.0 (CVE-2026-2833).");

        // CVE-2025-54142: OPTIONS requests carrying body framing headers (CL or TE) are rejected to prevent smuggling.
        if (isRequest && isOptionsRequest && (hasTe || hasCl))
            return new HttpFramingResult(HttpFramingKind.Invalid, 0, "OPTIONS request with body framing headers rejected (CVE-2025-54142).");

        // [R11-P0-02] RFC 9112 §3.2: HTTP/1.1 requests MUST include exactly one Host header (hostCount == 1).
        if (isRequest && hostCount == 0)
            return new HttpFramingResult(HttpFramingKind.Invalid, 0, "Missing required Host header (RFC 9112 §3.2).");
        if (isRequest && hostCount > 1)
            return new HttpFramingResult(HttpFramingKind.Invalid, 0, "Duplicate Host headers rejected.");

        // RFC 9112 §6.3: Message with BOTH Transfer-Encoding and Content-Length MUST be rejected.
        if (hasTe && hasCl)
            return new HttpFramingResult(HttpFramingKind.Invalid, 0,
                "Conflicting Transfer-Encoding and Content-Length headers (CL.TE/TE.CL smuggling defense).");

        if (hasTe)
        {
            if (teInvalid)
                return new HttpFramingResult(HttpFramingKind.Invalid, 0, teError);
            if (teChunkedCount > 1)
                return new HttpFramingResult(HttpFramingKind.Invalid, 0, "Duplicate chunked transfer-coding.");
            if (isRequest && !teLastWasChunked)
                return new HttpFramingResult(HttpFramingKind.Invalid, 0,
                    "Transfer-Encoding in request must terminate with chunked.");
            return teLastWasChunked
                ? new HttpFramingResult(HttpFramingKind.Chunked, 0, null)
                : new HttpFramingResult(HttpFramingKind.None, 0, null);
        }

        if (hasCl)
        {
            if (clInvalid || !clParsedAny)
                return new HttpFramingResult(HttpFramingKind.Invalid, 0,
                    clError ?? "Invalid or conflicting Content-Length headers (CL.CL smuggling defense).");

            return new HttpFramingResult(HttpFramingKind.ContentLength, clValue, null);
        }

        return new HttpFramingResult(HttpFramingKind.None, 0, null);
    }

    private static bool IsValidHeaderFieldName(ReadOnlySpan<byte> name)
    {
        if (name.IsEmpty) return false;
        foreach (var b in name)
        {
            // RFC 9110 §5.6.2 tchar: ALPHA / DIGIT / ! # $ % & ' * + - . ^ _ ` | ~
            var ok = (b is >= (byte)'a' and <= (byte)'z') ||
                     (b is >= (byte)'A' and <= (byte)'Z') ||
                     (b is >= (byte)'0' and <= (byte)'9') ||
                     b is (byte)'!' or (byte)'#' or (byte)'$' or (byte)'%' or (byte)'&' or (byte)'\''
                         or (byte)'*' or (byte)'+' or (byte)'-' or (byte)'.' or (byte)'^' or (byte)'_'
                         or (byte)'`' or (byte)'|' or (byte)'~';
            if (!ok) return false;
        }
        return true;
    }

    private static bool TryParseNonNegativeInt64(ReadOnlySpan<byte> trimmed, out long value)
    {
        value = 0;
        if (trimmed.IsEmpty) return false;
        long acc = 0;
        for (var i = 0; i < trimmed.Length; i++)
        {
            var b = trimmed[i];
            if (b is < (byte)'0' or > (byte)'9') return false;
            try
            {
                acc = checked(acc * 10 + (b - (byte)'0'));
            }
            catch (OverflowException)
            {
                return false;
            }
        }
        value = acc;
        return true;
    }

    /// <summary>
    /// Returns true if the response Content-Type header (parsed strictly on header-name boundary)
    /// specifies text/html or application/xhtml+xml.
    /// </summary>
    public static bool IsHtmlResponse(ReadOnlySpan<byte> headers)
    {
        var e = new HeaderFieldEnumerator(headers);
        while (e.MoveNext())
        {
            if (!EqualsIgnoreCase(e.Name, "content-type"u8)) continue;
            var mediaType = ExtractMediaType(e.Value);
            if (EqualsIgnoreCase(mediaType, "text/html"u8) ||
                EqualsIgnoreCase(mediaType, "application/xhtml+xml"u8))
                return true;
        }
        return false;
    }

    /// <summary>
    /// Returns true if the response Content-Type header (parsed strictly on header-name boundary)
    /// specifies an image/* media type.
    /// </summary>
    public static bool IsImageResponse(ReadOnlySpan<byte> headers)
    {
        var e = new HeaderFieldEnumerator(headers);
        while (e.MoveNext())
        {
            if (!EqualsIgnoreCase(e.Name, "content-type"u8)) continue;
            var mediaType = ExtractMediaType(e.Value);
            if (StartsWithIgnoreCase(mediaType, "image/"u8))
                return true;
        }
        return false;
    }

    /// <summary>
    /// Magen 2.4 Fix 2: Smart image pre-filter that fast-exits SVG, favicons (image/x-icon),
    /// and tiny non-skin tracking pixels/icons (&lt; 2 KB) BEFORE SkiaSharp/AI buffering.
    /// </summary>
    public static bool IsInspectableRasterImage(ReadOnlySpan<byte> headers, long contentLength, out bool isSvg)
    {
        bool foundSvg = false;
        bool isRaster = false;
        var e = new HeaderFieldEnumerator(headers);
        while (e.MoveNext())
        {
            if (!EqualsIgnoreCase(e.Name, "content-type"u8)) continue;
            var mt = ExtractMediaType(e.Value);
            if (EqualsIgnoreCase(mt, "image/svg+xml"u8))
            {
                foundSvg = true;
                continue;
            }
            if (EqualsIgnoreCase(mt, "image/x-icon"u8) ||
                EqualsIgnoreCase(mt, "image/vnd.microsoft.icon"u8))
            {
                continue;
            }
            if (StartsWithIgnoreCase(mt, "image/"u8))
                isRaster = true;
        }

        isSvg = foundSvg;
        if (!isRaster)
            return false;

        // [R11-P0-04] Never fast-exit compressed images (gzip/br/deflate) based on wire Content-Length,
        // because a large/repetitive image can compress below 2 KB on the wire. Decompressed length is checked post-decode.
        if (contentLength > 0 && contentLength < Magen.Shared.Constants.TinyImageMaxBytesFastExit &&
            !TryGetContentEncoding(headers, out _))
            return false;

        return true;
    }

    /// <summary>
    /// Returns true if a Transfer-Encoding header (parsed strictly on header-name boundary)
    /// contains the exact comma-delimited token "chunked".
    /// </summary>
    public static bool IsChunked(ReadOnlySpan<byte> headers)
    {
        var e = new HeaderFieldEnumerator(headers);
        while (e.MoveNext())
        {
            if (!EqualsIgnoreCase(e.Name, "transfer-encoding"u8)) continue;
            var remaining = e.Value;
            while (!remaining.IsEmpty)
            {
                var comma = remaining.IndexOf((byte)',');
                ReadOnlySpan<byte> token;
                if (comma < 0)
                {
                    token = TrimOws(remaining);
                    remaining = ReadOnlySpan<byte>.Empty;
                }
                else
                {
                    token = TrimOws(remaining[..comma]);
                    remaining = remaining[(comma + 1)..];
                }

                if (EqualsIgnoreCase(token, "chunked"u8))
                    return true;
            }
        }
        return false;
    }

    /// <summary>
    /// Parses the Content-Length header strictly on header-name boundaries.
    /// Rejects negative values, non-digit characters, overflows, or conflicting duplicate/comma headers.
    /// </summary>
    public static bool TryGetContentLength(ReadOnlySpan<byte> headers, out long contentLength)
    {
        var found = false;
        var invalid = false;
        long parsedValue = 0;

        // Zero-allocation header scan (no closure or delegate allocation).
        var pos = 0;
        var lineIndex = 0;
        while (pos < headers.Length && !invalid)
        {
            var relLf = headers[pos..].IndexOf((byte)10);
            int lineEnd;
            int nextPos;
            if (relLf < 0) { lineEnd = headers.Length; nextPos = headers.Length; }
            else { lineEnd = pos + relLf; nextPos = lineEnd + 1; if (lineEnd > pos && headers[lineEnd - 1] == 13) lineEnd--; }
            var line = headers[pos..lineEnd];
            pos = nextPos;
            if (lineIndex++ == 0 || line.IsEmpty || line[0] == (byte)' ' || line[0] == (byte)'\t') continue;
            var colon = line.IndexOf((byte)':');
            if (colon <= 0) continue;
            if (!EqualsIgnoreCase(line[..colon], "content-length"u8)) continue;

            var remaining = TrimOws(line[(colon + 1)..]);
            bool trailingComma = !remaining.IsEmpty && remaining[^1] == (byte)',';
            if (remaining.IsEmpty || trailingComma) { invalid = true; break; }

            while (!remaining.IsEmpty)
            {
                var comma = remaining.IndexOf((byte)',');
                ReadOnlySpan<byte> part;
                if (comma < 0) { part = TrimOws(remaining); remaining = ReadOnlySpan<byte>.Empty; }
                else { part = TrimOws(remaining[..comma]); remaining = remaining[(comma + 1)..]; }

                if (!TryParseNonNegativeInt64(part, out var val)) { invalid = true; break; }
                if (found && val != parsedValue) { invalid = true; break; }
                parsedValue = val;
                found = true;
            }
        }

        if (found && !invalid)
        {
            contentLength = parsedValue;
            return true;
        }

        contentLength = 0;
        return false;
    }

    /// <summary>Extracts the Host header value on exact header-name boundary, or null (fails if duplicate Host).</summary>
    public static bool TryGetHostHeader(ReadOnlySpan<byte> headers, out string? host)
    {
        string? result = null;
        var duplicate = false;
        ForEachHeaderField(headers, "host"u8, value =>
        {
            if (value.IsEmpty) return;
            if (result is not null)
            {
                duplicate = true;
                return;
            }
            result = Encoding.Latin1.GetString(value);
        });

        if (duplicate)
        {
            host = null;
            return false;
        }

        host = result;
        return !string.IsNullOrEmpty(result);
    }

    /// <summary>
    /// Extracts HTTP method and request target from the first request line.
    /// SCR-20261221-04 / HIGH-13: Rejects double-space smuggling, control bytes, or empty targets
    /// instead of silently defaulting to "/".
    /// </summary>
    public static bool TryGetRequestTarget(ReadOnlySpan<byte> headers, out string method, out string target)
    {
        method = string.Empty;
        target = "/";
        var eol = headers.IndexOf((byte)10);
        var firstLine = TrimCrLf(eol < 0 ? headers : headers[..eol]);
        if (firstLine.IsEmpty) return false;
        if (firstLine[0] == (byte)' ' || firstLine[0] == (byte)'\t' ||
            firstLine[^1] == (byte)' ' || firstLine[^1] == (byte)'\t')
            return false;

        var sp1 = firstLine.IndexOf((byte)' ');
        if (sp1 <= 0) return false;
        if (!IsValidHeaderFieldName(firstLine[..sp1])) return false;
        var rest = firstLine[(sp1 + 1)..];
        if (rest.IsEmpty || rest[0] == (byte)' ') return false;
        var sp2 = rest.IndexOf((byte)' ');
        if (sp2 <= 0) return false;
        var targetSpan = rest[..sp2];
        if (targetSpan.IsEmpty) return false;
        for (int i = 0; i < targetSpan.Length; i++)
        {
            byte b = targetSpan[i];
            if (b <= 0x20 || b == 0x7F) return false;
        }
        var ver = rest[(sp2 + 1)..];
        if (!ver.SequenceEqual("HTTP/1.1"u8) && !ver.SequenceEqual("HTTP/1.0"u8))
            return false;

        method = Encoding.ASCII.GetString(firstLine[..sp1]);
        target = Encoding.ASCII.GetString(targetSpan);
        return true;
    }

    private static ReadOnlySpan<byte> ExtractMediaType(ReadOnlySpan<byte> contentTypeValue)
    {
        var semi = contentTypeValue.IndexOf((byte)';');
        var raw = semi < 0 ? contentTypeValue : contentTypeValue[..semi];
        return TrimOws(raw);
    }

    private static byte AsciiLower(byte b) => b is >= (byte)'A' and <= (byte)'Z'
        ? (byte)(b + ('a' - 'A')) : b;

    /// <summary>Trims BOTH trailing \r (13) and \n (10) from a header line.</summary>
    internal static ReadOnlySpan<byte> TrimCrLf(ReadOnlySpan<byte> line)
    {
        while (line.Length > 0 && (line[^1] == 13 || line[^1] == 10))
            line = line[..^1];
        return line;
    }

    /// <summary>Trims leading and trailing optional whitespace (SP / HTAB).</summary>
    private static ReadOnlySpan<byte> TrimOws(ReadOnlySpan<byte> span)
    {
        var start = 0;
        var end = span.Length;
        while (start < end && (span[start] == (byte)' ' || span[start] == (byte)'\t'))
            start++;
        while (end > start && (span[end - 1] == (byte)' ' || span[end - 1] == (byte)'\t'))
            end--;
        return span[start..end];
    }

    /// <summary>
    /// Enumerates header lines from the head section with BOTH \r (13) and \n (10) trimmed.
    /// </summary>
    private static void ForEachLine(ReadOnlySpan<byte> head, SpanEmit visit)
    {
        var start = 0;
        while (start < head.Length)
        {
            var eol = head.Slice(start).IndexOf((byte)10);
            var end = eol < 0 ? head.Length : start + eol + 1;
            var line = TrimCrLf(head.Slice(start, end - start));
            visit(line);
            if (eol < 0) break;
            start = end;
        }
    }

    /// <summary>
    /// Iterates header fields matching <paramref name="headerName"/> strictly on the
    /// exact header-name boundary (start of line up to ':', no whitespace before ':'),
    /// skipping the request/status line.
    /// </summary>
    private static void ForEachHeaderField(ReadOnlySpan<byte> head, ReadOnlySpan<byte> headerName, SpanEmit onValue)
    {
        var lineIndex = 0;
        var start = 0;
        while (start < head.Length)
        {
            var eol = head[start..].IndexOf((byte)'\n');
            var end = eol < 0 ? head.Length : start + eol + 1;
            var line = TrimCrLf(head[start..end]);

            var currentIndex = lineIndex++;
            if (currentIndex > 0 && !line.IsEmpty)
            {
                var colon = line.IndexOf((byte)':');
                if (colon > 0)
                {
                    var name = line[..colon]; // RFC 9112 §5.1: exact field-name, no whitespace before ':'
                    if (EqualsIgnoreCase(name, headerName))
                    {
                        var value = TrimOws(line[(colon + 1)..]);
                        onValue(value);
                    }
                }
            }

            if (eol < 0) break;
            start = end;
        }
    }

    private static bool LineIs(ReadOnlySpan<byte> line, ReadOnlySpan<byte> token)
    {
        line = TrimCrLf(line);
        if (line.Length < token.Length) return false;
        for (var j = 0; j < token.Length; j++)
            if (AsciiLower(line[j]) != AsciiLower(token[j])) return false;
        return true;
    }

    /// <summary>
    /// Rewrites CLIENT request headers before upstream relay: drops
    /// Accept-Encoding / Connection / Proxy-Connection / Keep-Alive lines, appends
    /// `Accept-Encoding: identity` + `Connection: close`.
    /// Properly trims BOTH \r and \n so headers never receive double \r\n\r\n corruption.
    /// </summary>
    // What/How/Why (SCR-20261223-12, MED-15):
    // - What: Hardens HTTP/1.x status-line parsing per RFC 9112 §4.
    // - How: Requires exact case-sensitive "HTTP/1.0 " or "HTTP/1.1 " prefix, exactly 3 ASCII digits
    //   (100..599), and either end-of-line or SP immediately after the 3rd digit.
    // - Why: Blocks malformed/smuggled status lines like "HTTP/1.1 2040 OK" or "X 204" from triggering
    //   bodyless-response shortcuts or response-splitting desyncs.
    /// <summary>Extracts HTTP response status code (e.g., 200, 204, 304, 101) from status line (BUG-03, MED-15).</summary>
    public static bool TryGetStatusCode(ReadOnlySpan<byte> headPart, out int statusCode)
    {
        statusCode = 0;
        var eol = headPart.IndexOf((byte)'\n');
        var statusLine = TrimCrLf(eol < 0 ? headPart : headPart[..eol]);
        // Exact "HTTP/1.x NNN" is 12 bytes minimum.
        if (statusLine.Length < 12) return false;
        if (!statusLine.StartsWith("HTTP/1."u8)) return false;
        if (statusLine[7] is not ((byte)'0' or (byte)'1')) return false;
        if (statusLine[8] != (byte)' ') return false;
        var codeSpan = statusLine.Slice(9, 3);
        if (codeSpan[0] is < (byte)'1' or > (byte)'5' ||
            codeSpan[1] is < (byte)'0' or > (byte)'9' ||
            codeSpan[2] is < (byte)'0' or > (byte)'9')
            return false;
        if (statusLine.Length > 12 && statusLine[12] != (byte)' ')
            return false;
        statusCode = (codeSpan[0] - '0') * 100 + (codeSpan[1] - '0') * 10 + (codeSpan[2] - '0');
        return true;
    }

    /// <summary>True when HTTP response MUST NOT carry a message body (RFC 9112 §6.3: HEAD, 1xx, 204, 304).</summary>
    public static bool IsBodylessResponse(string? requestMethod, int statusCode)
    {
        if (string.Equals(requestMethod, "HEAD", StringComparison.OrdinalIgnoreCase))
            return true;
        return statusCode is (>= 100 and < 200) or 204 or 304;
    }

    private ref struct HeaderFieldEnumerator
    {
        private readonly ReadOnlySpan<byte> _head;
        private int _pos;
        private int _lineIndex;

        public ReadOnlySpan<byte> Name { get; private set; }
        public ReadOnlySpan<byte> Value { get; private set; }

        public HeaderFieldEnumerator(ReadOnlySpan<byte> head)
        {
            _head = head;
            _pos = 0;
            _lineIndex = 0;
            Name = default;
            Value = default;
        }

        public bool MoveNext()
        {
            while (_pos < _head.Length)
            {
                var relLf = _head[_pos..].IndexOf((byte)10);
                int lineEnd;
                int nextPos;
                if (relLf < 0)
                {
                    lineEnd = _head.Length;
                    nextPos = _head.Length;
                }
                else
                {
                    lineEnd = _pos + relLf;
                    nextPos = lineEnd + 1;
                    if (lineEnd > _pos && _head[lineEnd - 1] == 13)
                        lineEnd--;
                }

                var line = _head[_pos..lineEnd];
                _pos = nextPos;
                int cur = _lineIndex++;
                if (cur == 0 || line.IsEmpty)
                    continue;

                var colon = line.IndexOf((byte)':');
                if (colon > 0)
                {
                    Name = line[..colon];
                    Value = TrimOws(line[(colon + 1)..]);
                    return true;
                }
            }
            return false;
        }
    }

    private static bool ContainsTokenIgnoreCase(ReadOnlySpan<byte> commaSeparated, ReadOnlySpan<byte> expectedToken)
    {
        var rem = commaSeparated;
        while (!rem.IsEmpty)
        {
            var comma = rem.IndexOf((byte)',');
            ReadOnlySpan<byte> tok;
            if (comma < 0)
            {
                tok = TrimOws(rem);
                rem = ReadOnlySpan<byte>.Empty;
            }
            else
            {
                tok = TrimOws(rem[..comma]);
                rem = rem[(comma + 1)..];
            }
            if (EqualsIgnoreCase(tok, expectedToken))
                return true;
        }
        return false;
    }

    /// <summary>True when request asks for WebSocket protocol Upgrade (RFC 6455, BUG-03).</summary>
    public static bool IsWebSocketUpgradeRequest(ReadOnlySpan<byte> headPart)
    {
        bool hasWebSocketUpgrade = false;
        bool hasConnectionUpgrade = false;
        var e = new HeaderFieldEnumerator(headPart);
        while (e.MoveNext())
        {
            if (EqualsIgnoreCase(e.Name, "upgrade"u8))
            {
                if (ContainsTokenIgnoreCase(e.Value, "websocket"u8))
                    hasWebSocketUpgrade = true;
            }
            else if (EqualsIgnoreCase(e.Name, "connection"u8))
            {
                if (ContainsTokenIgnoreCase(e.Value, "upgrade"u8))
                    hasConnectionUpgrade = true;
            }
            if (hasWebSocketUpgrade && hasConnectionUpgrade)
                return true;
        }
        return false;
    }

    /// <summary>
    /// True when response media type is strictly <c>text/event-stream</c> (BUG-03 + MITM-03).
    /// Uses exact media-type extraction so parameter substrings like <c>text/html; x=text/event-stream</c>
    /// cannot bypass HTML inspection.
    /// </summary>
    public static bool IsSseResponse(ReadOnlySpan<byte> headPart)
    {
        var e = new HeaderFieldEnumerator(headPart);
        while (e.MoveNext())
        {
            if (!EqualsIgnoreCase(e.Name, "content-type"u8)) continue;
            var mediaType = ExtractMediaType(e.Value);
            if (EqualsIgnoreCase(mediaType, "text/event-stream"u8))
                return true;
        }
        return false;
    }

    /// <summary>
    /// True when response media type is strictly <c>video/*</c>, HLS (<c>.m3u8</c>), or MPEG-DASH (<c>.mpd</c>)
    /// (BUG-01 + MITM-03). Prevents Content-Type parameter spoofing (<c>text/html; x=video/mp4</c>).
    /// </summary>
    public static bool IsVideoResponse(ReadOnlySpan<byte> headPart)
    {
        var e = new HeaderFieldEnumerator(headPart);
        while (e.MoveNext())
        {
            if (!EqualsIgnoreCase(e.Name, "content-type"u8)) continue;
            var mediaType = ExtractMediaType(e.Value);
            if (StartsWithIgnoreCase(mediaType, "video/"u8) ||
                EqualsIgnoreCase(mediaType, "application/vnd.apple.mpegurl"u8) ||
                EqualsIgnoreCase(mediaType, "application/x-mpegurl"u8) ||
                EqualsIgnoreCase(mediaType, "application/dash+xml"u8))
                return true;
        }
        return false;
    }

    /// <summary>
    /// Extracts Content-Encoding header value(s) (gzip, deflate, br) per RFC 9110 §5.3 (BUG-02 + Magen 3.3).
    /// Accumulates multiple Content-Encoding headers so a trailing "Content-Encoding: identity"
    /// header can NEVER mask an earlier "Content-Encoding: gzip" header.
    /// </summary>
    public static bool TryGetContentEncoding(ReadOnlySpan<byte> headPart, out string encoding)
    {
        List<string>? encodings = null;
        bool isFirstLine = true;
        ForEachLine(headPart, line =>
        {
            // LOW-04 (SCR-20261226-21): Skip request/status start line so paths/phrases cannot masquerade as headers.
            if (isFirstLine) { isFirstLine = false; return; }
            var clean = TrimCrLf(line);
            if (LineIs(clean, "content-encoding:"u8))
            {
                var colon = clean.IndexOf((byte)':');
                if (colon >= 0 && colon + 1 < clean.Length)
                {
                    string rawVal = Encoding.ASCII.GetString(clean[(colon + 1)..]);
                    string[] parts = rawVal.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                    for (int i = 0; i < parts.Length; i++)
                    {
                        string tok = parts[i].ToLowerInvariant();
                        if (tok.Length > 0 && tok != "identity")
                        {
                            encodings ??= new List<string>(2);
                            encodings.Add(tok);
                        }
                    }
                }
            }
        });
        if (encodings is { Count: > 0 })
        {
            encoding = encodings.Count == 1 ? encodings[0] : string.Join(", ", encodings);
            return true;
        }
        encoding = string.Empty;
        return false;
    }

    /// <summary>True when headers request Connection: close.</summary>
    public static bool HasConnectionClose(ReadOnlySpan<byte> headPart)
    {
        var e = new HeaderFieldEnumerator(headPart);
        while (e.MoveNext())
        {
            if (EqualsIgnoreCase(e.Name, "connection"u8) && ContainsTokenIgnoreCase(e.Value, "close"u8))
                return true;
        }
        return false;
    }

    /// <summary>
    /// Decompresses gzip, deflate (RFC 9110 ZLib with raw-deflate fallback), or br payloads safely with
    /// an 8 MB default cap and up to 2 stacked comma-separated encodings in reverse order (BUG-02 + MITM-05).
    /// Throws <see cref="NotSupportedException"/> for unknown encodings so callers never strip Content-Encoding on raw bytes.
    /// </summary>
    public static byte[] DecompressContentEncoding(ReadOnlySpan<byte> compressed, string encoding, int maxOutputBytes = 8 * 1024 * 1024)
    {
        if (compressed.IsEmpty || string.IsNullOrWhiteSpace(encoding))
            return compressed.ToArray();

        var tokens = encoding.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (tokens.Length == 0)
            return compressed.ToArray();
        if (tokens.Length > 2)
            throw new NotSupportedException($"Unsupported stacked Content-Encoding depth ({tokens.Length}): '{encoding}'.");

        // Validate all encoding tokens BEFORE allocating/copying compressed input bytes.
        for (int i = 0; i < tokens.Length; i++)
        {
            var tok = tokens[i].ToLowerInvariant();
            if (tok is not ("identity" or "gzip" or "x-gzip" or "deflate" or "br" or "zstd"))
                throw new NotSupportedException($"Unsupported HTTP Content-Encoding: '{tok}'.");
        }

        byte[] current = compressed.ToArray();
        for (int i = tokens.Length - 1; i >= 0; i--)
        {
            var tok = tokens[i].ToLowerInvariant();
            if (tok == "identity")
                continue;
            current = DecompressSingleEncoding(current, tok, maxOutputBytes);
        }
        return current;
    }

    private static byte[] DecompressSingleEncoding(byte[] data, string encoding, int maxOutputBytes)
    {
        if (encoding == "deflate")
        {
            try
            {
                return DecompressWithStream(data, static s => new ZLibStream(s, CompressionMode.Decompress, leaveOpen: false), maxOutputBytes);
            }
            catch (InvalidDataException ex) when (!ex.Message.Contains("exceeded safety cap", StringComparison.Ordinal))
            {
                // Fallback for legacy non-RFC servers emitting raw deflate without zlib wrapper.
                return DecompressWithStream(data, static s => new DeflateStream(s, CompressionMode.Decompress, leaveOpen: false), maxOutputBytes);
            }
        }

        if (encoding == "zstd")
        {
            try
            {
                const int MaxZstdWindowLog = 22;
                return DecompressWithStream(data, static s =>
                {
                    var ds = new ZstdSharp.DecompressionStream(s);
                    ds.SetParameter(ZstdSharp.Unsafe.ZSTD_dParameter.ZSTD_d_windowLogMax, MaxZstdWindowLog);
                    return ds;
                }, maxOutputBytes);
            }
            catch (Exception ex) when (ex is ZstdSharp.ZstdException or EndOfStreamException)
            {
                throw new InvalidDataException($"Corrupt or truncated Zstandard HTTP body: {ex.Message}", ex);
            }
        }

        return encoding switch
        {
            "gzip" or "x-gzip" => DecompressWithStream(data, static s => new GZipStream(s, CompressionMode.Decompress, leaveOpen: false), maxOutputBytes),
            "br" => DecompressWithStream(data, static s => new BrotliStream(s, CompressionMode.Decompress, leaveOpen: false), maxOutputBytes),
            _ => throw new NotSupportedException($"Unsupported HTTP Content-Encoding: '{encoding}'.")
        };
    }

    // What/How/Why (SCR-20261223-12, MED-07):
    // - What: Eliminates double LOH allocation during HTTP body decompression.
    // - How: Accumulates decompressed output in 64 KB ArrayPool<byte> chunks (below the 85 KB LOH
    //   threshold), enforcing maxOutputBytes on every read, then allocates a SINGLE exact-sized
    //   result array at completion and returns all pooled chunks in finally.
    // - Why: Prevents MemoryStream 2x doubling + output.ToArray() from allocating >16 MB LOH per
    //   decompressed response under concurrent load.
    private static byte[] DecompressWithStream(byte[] data, Func<Stream, Stream> factory, int maxOutputBytes)
    {
        if (maxOutputBytes < 0)
            throw new ArgumentOutOfRangeException(nameof(maxOutputBytes));

        using var input = new MemoryStream(data, writable: false);
        using var decompressor = factory(input);
        const int ChunkSize = 64 * 1024;
        var chunks = new List<(byte[] Buffer, int Length)>(4);
        long total = 0;
        byte[]? current = null;
        int currentUsed = 0;
        try
        {
            while (true)
            {
                if (current is null)
                {
                    current = ArrayPool<byte>.Shared.Rent(ChunkSize);
                    currentUsed = 0;
                }

                int space = current.Length - currentUsed;
                int read = decompressor.Read(current, currentUsed, space);
                if (read <= 0)
                    break;

                if (total + read > maxOutputBytes)
                    throw new InvalidDataException("Decompressed HTTP body exceeded safety cap.");

                total += read;
                currentUsed += read;
                if (currentUsed == current.Length)
                {
                    chunks.Add((current, currentUsed));
                    current = null;
                    currentUsed = 0;
                }
            }

            if (total == 0)
                return Array.Empty<byte>();

            var result = GC.AllocateUninitializedArray<byte>((int)total);
            int offset = 0;
            for (int i = 0; i < chunks.Count; i++)
            {
                var (buf, len) = chunks[i];
                Buffer.BlockCopy(buf, 0, result, offset, len);
                offset += len;
            }
            if (current is not null && currentUsed > 0)
            {
                Buffer.BlockCopy(current, 0, result, offset, currentUsed);
            }
            return result;
        }
        finally
        {
            if (current is not null)
                ArrayPool<byte>.Shared.Return(current);
            for (int i = 0; i < chunks.Count; i++)
                ArrayPool<byte>.Shared.Return(chunks[i].Buffer);
        }
    }

    /// <summary>
    /// LOW-02 (SCR-20261226-21): Determines whether a client connection should be closed after the response.
    /// HTTP/1.0 defaults to close unless an explicit <c>Connection: keep-alive</c> header is present;
    /// HTTP/1.1 defaults to keep-alive unless <c>Connection: close</c> is present.
    /// </summary>
    public static bool ShouldCloseForClientRequest(ReadOnlySpan<byte> reqHeadPart)
    {
        if (HasConnectionClose(reqHeadPart))
            return true;

        int lineEnd = reqHeadPart.IndexOf((byte)'\n');
        var startLine = TrimCrLf(lineEnd >= 0 ? reqHeadPart[..lineEnd] : reqHeadPart);
        bool isHttp10 = startLine.EndsWith("HTTP/1.0"u8);
        if (!isHttp10)
            return false;

        bool hasKeepAlive = false;
        bool first = true;
        ForEachLine(reqHeadPart, line =>
        {
            if (first) { first = false; return; }
            if (hasKeepAlive) return;
            var clean = TrimCrLf(line);
            if (!LineIs(clean, "connection:"u8)) return;
            var colon = clean.IndexOf((byte)':');
            if (colon < 0 || colon + 1 >= clean.Length) return;
            var val = Encoding.ASCII.GetString(clean[(colon + 1)..]);
            if (val.Contains("keep-alive", StringComparison.OrdinalIgnoreCase))
                hasKeepAlive = true;
        });
        return !hasKeepAlive;
    }

    public static byte[] RewriteRequestHeaders(ReadOnlySpan<byte> headPart)
        => RewriteRequestHeaders(headPart, preserveKeepAlive: false);

    public static byte[] RewriteRequestHeaders(ReadOnlySpan<byte> headPart, bool preserveKeepAlive)
    {
        bool isUpgrade = IsWebSocketUpgradeRequest(headPart);
        bool isHttp10Close = ShouldCloseForClientRequest(headPart);
        bool effectiveKeepAlive = preserveKeepAlive && !isHttp10Close;
        using var ms = new MemoryStream(headPart.Length + 64);
        ForEachLine(headPart, line =>
        {
            var clean = TrimCrLf(line);
            if (clean.IsEmpty) return; // skip bare CRLF terminator
            // BUG-03 fix: preserve Connection: Upgrade for WebSockets instead of forcing Connection: close!
            var keep = !LineIs(clean, "accept-encoding:"u8) &&
                       !LineIs(clean, "proxy-connection:"u8) &&
                       !LineIs(clean, "keep-alive:"u8) &&
                       (isUpgrade || !LineIs(clean, "connection:"u8));
            if (keep)
            {
                ms.Write(clean);
                ms.Write("\r\n"u8);
            }
        });
        if (isUpgrade)
            ms.Write("Accept-Encoding: identity\r\n\r\n"u8);
        else if (effectiveKeepAlive)
            ms.Write("Accept-Encoding: identity\r\nConnection: keep-alive\r\n\r\n"u8);
        else
            ms.Write("Accept-Encoding: identity\r\nConnection: close\r\n\r\n"u8);
        return ms.ToArray();
    }

    /// <summary>
    /// Rewrites SERVER response headers for INSPECTED HTML bodies: removes
    /// Content-Length / Transfer-Encoding / Connection / Keep-Alive (rewriting changes
    /// length), adds Connection: close => close-delimited framing.
    /// Properly trims BOTH \r and \n so headers never receive double \r\n\r\n corruption.
    /// </summary>
    private static readonly bool _codePagesRegistered = RegisterCodePages();

    private static bool RegisterCodePages()
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        return true;
    }

    private static void EnsureCodePagesRegistered()
    {
        _ = _codePagesRegistered;
    }

    // What/How/Why (SCR-20261223-12, MED-04):
    // - What: Resolves HTTP charset names (including Hebrew windows-1255, iso-8859-8, iso-8859-8-i)
    //   using CodePagesEncodingProvider.
    // - How: Parses Content-Type charset= parameter first (RFC 9110), then inspects HTML <meta charset>
    //   and <meta http-equiv="content-type"> in the first 2 KB of body bytes, with UTF-8 fallback.
    // - Why: Legacy Israeli/Hebrew portals served in windows-1255 or iso-8859-8 were previously decoded
    //   as UTF-8 replacement chars (U+FFFD), blinding TextScoringEngine and DomTreeSurgicalFilter.
    internal static bool TryResolveCharsetEncoding(string? charsetName, out Encoding encoding)
    {
        encoding = Encoding.UTF8;
        if (string.IsNullOrWhiteSpace(charsetName))
            return false;

        EnsureCodePagesRegistered();
        var clean = charsetName.Trim().Trim('"', '\'', ' ', '\t').ToLowerInvariant();
        if (clean.Length == 0) return false;

        string mapped = clean switch
        {
            "utf8" or "utf-8" => "utf-8",
            "windows-1255" or "cp1255" or "x-cp1255" or "hebrew" or "csisolatinhebrew" => "windows-1255",
            "iso-8859-8" or "iso_8859-8" or "iso8859-8" or "iso-8859-8-i" or "iso-8859-8-e" or "logical" or "visual" => "iso-8859-8",
            "latin1" or "iso-8859-1" or "iso8859-1" => "iso-8859-1",
            "windows-1252" or "cp1252" => "windows-1252",
            _ => clean
        };

        try
        {
            encoding = Encoding.GetEncoding(mapped);
            return true;
        }
        catch (ArgumentException)
        {
            encoding = Encoding.UTF8;
            return false;
        }
    }

    /// <summary>Extracts the charset Encoding from HTTP Content-Type header parameters (MED-04).</summary>
    public static bool TryGetContentTypeCharset(ReadOnlySpan<byte> headPart, out Encoding encoding)
    {
        encoding = Encoding.UTF8;
        var e = new HeaderFieldEnumerator(headPart);
        while (e.MoveNext())
        {
            if (!EqualsIgnoreCase(e.Name, "content-type"u8)) continue;
            var valStr = Encoding.Latin1.GetString(e.Value);
            if (TryResolveFirstCharsetParam(valStr, out var resolved))
            {
                encoding = resolved;
                return true;
            }
        }
        return false;
    }

    private static List<string> SplitHeaderParametersQuoteAware(string headerValue)
    {
        var parts = new List<string>(4);
        int start = 0;
        bool inQuotes = false;
        bool escaped = false;
        for (int i = 0; i < headerValue.Length; i++)
        {
            char c = headerValue[i];
            if (inQuotes)
            {
                if (escaped) { escaped = false; continue; }
                if (c == '\\') { escaped = true; continue; }
                if (c == '"') { inQuotes = false; }
            }
            else
            {
                if (c == '"') { inQuotes = true; }
                else if (c == ';')
                {
                    parts.Add(headerValue[start..i]);
                    start = i + 1;
                }
            }
        }
        parts.Add(headerValue[start..]);
        return parts;
    }

    private static bool TryResolveFirstCharsetParam(string contentTypeValue, out Encoding encoding)
    {
        encoding = Encoding.UTF8;
        var parts = SplitHeaderParametersQuoteAware(contentTypeValue);
        for (int idx = 1; idx < parts.Count; idx++)
        {
            string segment = parts[idx].Trim();
            int eq = segment.IndexOf('=');
            if (eq > 0 && segment[..eq].Trim().Equals("charset", StringComparison.OrdinalIgnoreCase))
            {
                var rawVal = segment[(eq + 1)..].Trim().Trim('"', '\'');
                if (rawVal.Length > 0 && TryResolveCharsetEncoding(rawVal, out var resolved))
                {
                    encoding = resolved;
                    return true;
                }
            }
        }
        return false;
    }

    private static bool IsHtmlAsciiWhitespace(char c) => c is ' ' or '\t' or '\r' or '\n' or '\f';

    private static int FindTagEndQuoteAware(string html, int startIdx)
    {
        char quote = '\0';
        for (int i = startIdx; i < html.Length; i++)
        {
            char c = html[i];
            if (quote != '\0')
            {
                if (c == quote) quote = '\0';
            }
            else if (c is '"' or '\'')
            {
                quote = c;
            }
            else if (c == '>')
            {
                return i;
            }
        }
        return -1;
    }

    private static int FindRawTextEndTag(string html, int afterOpenGt, string closeTag)
    {
        int search = afterOpenGt;
        while (search < html.Length)
        {
            int idx = html.IndexOf(closeTag, search, StringComparison.OrdinalIgnoreCase);
            if (idx < 0) return html.Length;
            int after = idx + closeTag.Length;
            if (after >= html.Length || html[after] is '>' or '/' || IsHtmlAsciiWhitespace(html[after]))
            {
                int closeGt = html.IndexOf('>', after);
                return closeGt >= 0 ? closeGt + 1 : html.Length;
            }
            search = after;
        }
        return html.Length;
    }

    /// <summary>
    /// Detects HTML character encoding using BOM -> HTTP Content-Type charset -> HTML &lt;meta charset&gt;
    /// -> UTF-8 fallback (SCR-20261223-12, MED-04).
    /// </summary>
    public static Encoding DetectHtmlEncoding(ReadOnlySpan<byte> headPart, ReadOnlySpan<byte> bodySample)
    {
        // 1. BOM sniff
        if (bodySample.Length >= 3 && bodySample[0] == 0xEF && bodySample[1] == 0xBB && bodySample[2] == 0xBF)
            return Encoding.UTF8;
        if (bodySample.Length >= 2 && bodySample[0] == 0xFF && bodySample[1] == 0xFE)
            return Encoding.Unicode;
        if (bodySample.Length >= 2 && bodySample[0] == 0xFE && bodySample[1] == 0xFF)
            return Encoding.BigEndianUnicode;

        // 2. HTTP Content-Type charset (authoritative per RFC 9110 / WHATWG)
        if (!headPart.IsEmpty && TryGetContentTypeCharset(headPart, out var headerEnc))
            return headerEnc;

        // 3. HTML <meta charset="..."> or <meta http-equiv="content-type" content="...charset=...">
        if (!bodySample.IsEmpty)
        {
            int sniffLen = Math.Min(bodySample.Length, 2048);
            var sniff = Encoding.Latin1.GetString(bodySample[..sniffLen]);
            int pos = 0;
            while (pos < sniff.Length)
            {
                int lt = sniff.IndexOf('<', pos);
                if (lt < 0) break;

                // Skip HTML5 comments <!-- ... --> (including abruptly-closed <!-->, <!--->, and --!>)
                if (lt + 3 < sniff.Length && sniff.AsSpan(lt, 4).SequenceEqual("<!--"))
                {
                    if (lt + 4 < sniff.Length && sniff[lt + 4] == '>')
                    {
                        pos = lt + 5;
                        continue;
                    }
                    if (lt + 5 < sniff.Length && sniff[lt + 4] == '-' && sniff[lt + 5] == '>')
                    {
                        pos = lt + 6;
                        continue;
                    }
                    int endStd = sniff.IndexOf("-->", lt + 4, StringComparison.Ordinal);
                    int endBang = sniff.IndexOf("--!>", lt + 4, StringComparison.Ordinal);
                    if (endStd < 0 && endBang < 0) break;
                    if (endStd >= 0 && (endBang < 0 || endStd < endBang))
                        pos = endStd + 3;
                    else
                        pos = endBang + 4;
                    continue;
                }

                // Skip <![CDATA[ ... ]]> sections
                if (lt + 8 < sniff.Length && sniff.AsSpan(lt, 9).SequenceEqual("<![CDATA["))
                {
                    int cdataEnd = sniff.IndexOf("]]>", lt + 9, StringComparison.Ordinal);
                    if (cdataEnd < 0) break;
                    pos = cdataEnd + 3;
                    continue;
                }

                // Stop completely on <plaintext> (everything following is raw text per HTML5)
                if (lt + 10 < sniff.Length
                    && sniff.AsSpan(lt, 10).Equals("<plaintext", StringComparison.OrdinalIgnoreCase)
                    && (sniff[lt + 10] is '>' or '/' || IsHtmlAsciiWhitespace(sniff[lt + 10])))
                {
                    break;
                }

                // Skip HTML5 raw-text and RCDATA elements so decoy <meta> tags inside them cannot hijack decoding
                if (TrySkipRawTextOrRcdataElement(sniff, lt, out int afterRawElement))
                {
                    pos = afterRawElement;
                    continue;
                }

                if (lt + 5 < sniff.Length
                    && sniff.AsSpan(lt, 5).Equals("<meta", StringComparison.OrdinalIgnoreCase)
                    && (sniff[lt + 5] == '/' || IsHtmlAsciiWhitespace(sniff[lt + 5])))
                {
                    int gt = FindTagEndQuoteAware(sniff, lt + 5);
                    if (gt < 0) break;
                    var tag = sniff[lt..(gt + 1)];
                    pos = gt + 1;

                    if (TryExtractMetaCharset(tag, out var metaEnc))
                        return metaEnc;
                    continue;
                }

                pos = lt + 1;
            }
        }

        return Encoding.UTF8;
    }

    private static readonly string[] RawTextAndRcdataTagNames =
    [
        "script", "style", "title", "textarea", "xmp", "noscript", "iframe", "noembed", "noframes"
    ];

    private static bool TrySkipRawTextOrRcdataElement(string html, int lt, out int nextPos)
    {
        nextPos = lt + 1;
        foreach (var tagName in RawTextAndRcdataTagNames)
        {
            int endOfName = lt + 1 + tagName.Length;
            if (endOfName < html.Length
                && html.AsSpan(lt + 1, tagName.Length).Equals(tagName, StringComparison.OrdinalIgnoreCase)
                && (html[endOfName] is '>' or '/' || IsHtmlAsciiWhitespace(html[endOfName])))
            {
                int openGt = FindTagEndQuoteAware(html, endOfName);
                if (openGt < 0)
                {
                    nextPos = html.Length;
                    return true;
                }
                nextPos = FindRawTextEndTag(html, openGt + 1, "</" + tagName);
                return true;
            }
        }
        return false;
    }

    private static bool TryExtractMetaCharset(string tag, out Encoding encoding)
    {
        encoding = Encoding.UTF8;
        bool isHttpEquivContentType = false;
        string? contentValue = null;

        int i = 5; // right after "<meta"
        int end = tag.Length - 1; // exclude trailing '>'
        while (i < end)
        {
            while (i < end && (IsHtmlAsciiWhitespace(tag[i]) || tag[i] == '/')) i++;
            if (i >= end) break;

            int nameStart = i;
            while (i < end && tag[i] is not ('=' or '/' or '>') && !IsHtmlAsciiWhitespace(tag[i])) i++;
            if (i == nameStart) { i++; continue; }
            var attrName = tag.AsSpan(nameStart, i - nameStart);

            while (i < end && IsHtmlAsciiWhitespace(tag[i])) i++;
            string attrValue = string.Empty;
            if (i < end && tag[i] == '=')
            {
                i++;
                while (i < end && IsHtmlAsciiWhitespace(tag[i])) i++;
                if (i < end && tag[i] is '"' or '\'')
                {
                    char q = tag[i++];
                    int vStart = i;
                    while (i < end && tag[i] != q) i++;
                    attrValue = tag[vStart..i];
                    if (i < end && tag[i] == q) i++;
                }
                else
                {
                    int vStart = i;
                    while (i < end && tag[i] is not ('>' or '/') && !IsHtmlAsciiWhitespace(tag[i])) i++;
                    attrValue = tag[vStart..i];
                }
            }

            if (attrName.Equals("charset", StringComparison.OrdinalIgnoreCase))
            {
                var trimmed = attrValue.Trim();
                if (trimmed.Length > 0 && TryResolveCharsetEncoding(trimmed, out encoding))
                    return true;
            }
            else if (attrName.Equals("http-equiv", StringComparison.OrdinalIgnoreCase))
            {
                if (attrValue.Trim().Equals("content-type", StringComparison.OrdinalIgnoreCase))
                    isHttpEquivContentType = true;
            }
            else if (attrName.Equals("content", StringComparison.OrdinalIgnoreCase))
            {
                contentValue ??= attrValue;
            }
        }

        if (isHttpEquivContentType && !string.IsNullOrWhiteSpace(contentValue))
        {
            var parts = SplitHeaderParametersQuoteAware(contentValue);
            for (int p = 0; p < parts.Count; p++)
            {
                string seg = parts[p].Trim();
                int eq = seg.IndexOf('=');
                if (eq > 0 && seg[..eq].Trim().Equals("charset", StringComparison.OrdinalIgnoreCase))
                {
                    var rawVal = seg[(eq + 1)..].Trim().Trim('"', '\'');
                    if (rawVal.Length > 0 && TryResolveCharsetEncoding(rawVal, out encoding))
                        return true;
                }
            }
        }

        return false;
    }

    internal static string RewriteContentTypeCharsetToUtf8(string contentTypeValue)
    {
        var trimmed = contentTypeValue.Trim();
        if (trimmed.Length == 0)
            return "text/html; charset=utf-8";

        var parts = SplitHeaderParametersQuoteAware(trimmed);
        bool replaced = false;
        for (int i = 1; i < parts.Count; i++)
        {
            var seg = parts[i].Trim();
            int eq = seg.IndexOf('=');
            if (eq > 0 && seg[..eq].Trim().Equals("charset", StringComparison.OrdinalIgnoreCase))
            {
                parts[i] = " charset=utf-8";
                replaced = true;
            }
        }

        if (replaced)
            return string.Join(";", parts);
        return trimmed + "; charset=utf-8";
    }

    public static byte[] RewriteResponseHeadersForInspection(
        ReadOnlySpan<byte> headPart,
        bool stripContentEncoding = true,
        int? exactContentLength = null,
        string? cspNonce = null,
        bool forceUtf8Charset = false,
        bool preserveKeepAlive = true)
    {
        bool rewriteCsp = !string.IsNullOrWhiteSpace(cspNonce);
        using var ms = new MemoryStream(headPart.Length + (rewriteCsp ? 160 : 64));
        ForEachLine(headPart, line =>
        {
            var trimmed = TrimCrLf(line);
            if (trimmed.IsEmpty) return; // skip final bare CRLF
            if (LineIs(trimmed, "content-length:"u8) ||
                LineIs(trimmed, "transfer-encoding:"u8) ||
                LineIs(trimmed, "connection:"u8) ||
                LineIs(trimmed, "keep-alive:"u8) ||
                LineIs(trimmed, "alt-svc:"u8) ||
                LineIs(trimmed, "alt-used:"u8) ||
                (stripContentEncoding && LineIs(trimmed, "content-encoding:"u8)))
            {
                return;
            }

            // What/How/Why (SCR-20261223-12, MED-04 + MED-12):
            // Rewrite Content-Type charset to utf-8 when buffered HTML was re-encoded from windows-1255/iso-8859-8
            // to UTF-8, using Encoding.Latin1 to preserve any non-ASCII header bytes 1:1.
            if (forceUtf8Charset && LineIs(trimmed, "content-type:"u8))
            {
                var valStr = Encoding.Latin1.GetString(trimmed.Slice("content-type:".Length)).Trim();
                var patchedCt = RewriteContentTypeCharsetToUtf8(valStr);
                ms.Write(Encoding.Latin1.GetBytes($"Content-Type: {patchedCt}\r\n"));
                return;
            }

            // [R2-P0-05 + MED-12] Rewrite Content-Security-Policy (and Report-Only) headers using Encoding.Latin1
            // so any 0x80..0xFF bytes survive 1:1 without ASCII '?' corruption.
            if (rewriteCsp && LineIs(trimmed, "content-security-policy:"u8))
            {
                var valStr = Encoding.Latin1.GetString(trimmed.Slice("content-security-policy:".Length)).Trim();
                var patched = DomTreeSurgicalFilter.RewriteCspHeaderForNonce(valStr, cspNonce!);
                ms.Write(Encoding.Latin1.GetBytes($"Content-Security-Policy: {patched}\r\n"));
                return;
            }

            if (rewriteCsp && LineIs(trimmed, "content-security-policy-report-only:"u8))
            {
                var valStr = Encoding.Latin1.GetString(trimmed.Slice("content-security-policy-report-only:".Length)).Trim();
                var patched = DomTreeSurgicalFilter.RewriteCspHeaderForNonce(valStr, cspNonce!);
                ms.Write(Encoding.Latin1.GetBytes($"Content-Security-Policy-Report-Only: {patched}\r\n"));
                return;
            }

            ms.Write(trimmed);
            ms.Write("\r\n"u8);
        });
        if (exactContentLength.HasValue)
        {
            ms.Write(Encoding.Latin1.GetBytes(
                preserveKeepAlive
                    ? $"Content-Length: {exactContentLength.Value}\r\nConnection: keep-alive\r\n\r\n"
                    : $"Content-Length: {exactContentLength.Value}\r\nConnection: close\r\n\r\n"));
        }
        else
        {
            ms.Write("Connection: close\r\n\r\n"u8);
        }
        return ms.ToArray();
    }

    /// <summary>
    /// [R2-P0-06] Parses the starting byte offset from an HTTP 206 <c>Content-Range: bytes &lt;start&gt;-&lt;end&gt;/&lt;total&gt;</c>
    /// response header (zero heap allocation). Returns false when absent or malformed.
    /// </summary>
    public static bool TryParseContentRangeStart(ReadOnlySpan<byte> headPart, out long rangeStart)
    {
        long parsedStart = -1;
        ForEachLine(headPart, line =>
        {
            if (parsedStart >= 0) return;
            var trimmed = TrimCrLf(line);
            if (!LineIs(trimmed, "content-range:"u8)) return;
            var val = trimmed.Slice("content-range:".Length);
            int i = 0;
            while (i < val.Length && (val[i] == (byte)' ' || val[i] == (byte)'\t')) i++;
            if (i + 6 <= val.Length && StartsWithIgnoreCase(val.Slice(i), "bytes"u8))
            {
                i += 5;
                while (i < val.Length && (val[i] == (byte)' ' || val[i] == (byte)'\t')) i++;
                long acc = 0;
                bool anyDigit = false;
                try
                {
                    while (i < val.Length && val[i] >= (byte)'0' && val[i] <= (byte)'9')
                    {
                        anyDigit = true;
                        acc = checked((acc * 10L) + (val[i] - (byte)'0'));
                        i++;
                    }
                }
                catch (OverflowException)
                {
                    return;
                }
                if (anyDigit)
                    parsedStart = acc;
            }
        });
        rangeStart = parsedStart >= 0 ? parsedStart : 0;
        return parsedStart >= 0;
    }

    /// <summary>
    /// W3-MED-01: Rewrites response headers for chunked streaming passthrough when a compressed or
    /// DOM-filtered HTML body exceeds the 4 MB buffer cap, preserving Content-Encoding when requested.
    /// </summary>
    public static byte[] RewriteResponseHeadersForChunkedStreaming(
        ReadOnlySpan<byte> headPart,
        bool stripContentEncoding = false,
        bool preserveKeepAlive = true)
    {
        using var ms = new MemoryStream(headPart.Length + 64);
        ForEachLine(headPart, line =>
        {
            var trimmed = TrimCrLf(line);
            if (trimmed.IsEmpty) return;
            var keep = !LineIs(trimmed, "content-length:"u8) &&
                       !LineIs(trimmed, "transfer-encoding:"u8) &&
                       !LineIs(trimmed, "connection:"u8) &&
                       !LineIs(trimmed, "keep-alive:"u8) &&
                       !LineIs(trimmed, "alt-svc:"u8) &&
                       !LineIs(trimmed, "alt-used:"u8) &&
                       (!stripContentEncoding || !LineIs(trimmed, "content-encoding:"u8));
            if (keep)
            {
                ms.Write(trimmed);
                ms.Write("\r\n"u8);
            }
        });
        ms.Write("Transfer-Encoding: chunked\r\n"u8);
        ms.Write(preserveKeepAlive ? "Connection: keep-alive\r\n\r\n"u8 : "Connection: close\r\n\r\n"u8);
        return ms.ToArray();
    }

    /// <summary>
    /// [R11-P0-04] Zero-allocation Magic-Byte media sniffer over the initial response payload bytes.
    /// Detects JPEG, PNG, GIF, WebP, BMP, AVIF, SVG, MP4, and WebM even when served as
    /// <c>application/octet-stream</c>, <c>text/plain</c>, or with a missing Content-Type header.
    /// </summary>
    public static SniffedMediaKind SniffMagicMediaKind(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 4)
            return SniffedMediaKind.None;

        // JPEG: FF D8 FF
        if (payload[0] == 0xFF && payload[1] == 0xD8 && payload[2] == 0xFF)
            return SniffedMediaKind.RasterImage;

        // PNG: 89 50 4E 47 0D 0A 1A 0A
        if (payload.Length >= 8 &&
            payload[0] == 0x89 && payload[1] == 0x50 && payload[2] == 0x4E && payload[3] == 0x47 &&
            payload[4] == 0x0D && payload[5] == 0x0A && payload[6] == 0x1A && payload[7] == 0x0A)
            return SniffedMediaKind.RasterImage;

        // GIF: GIF87a / GIF89a
        if (payload.Length >= 6 &&
            payload[0] == (byte)'G' && payload[1] == (byte)'I' && payload[2] == (byte)'F' &&
            payload[3] == (byte)'8' && (payload[4] == (byte)'7' || payload[4] == (byte)'9') && payload[5] == (byte)'a')
            return SniffedMediaKind.RasterImage;

        // WebP: RIFF....WEBP
        if (payload.Length >= 12 &&
            payload[0] == (byte)'R' && payload[1] == (byte)'I' && payload[2] == (byte)'F' && payload[3] == (byte)'F' &&
            payload[8] == (byte)'W' && payload[9] == (byte)'E' && payload[10] == (byte)'B' && payload[11] == (byte)'P')
            return SniffedMediaKind.RasterImage;

        // BMP: BM + plausible file size
        if (payload.Length >= 14 && payload[0] == (byte)'B' && payload[1] == (byte)'M' && payload[6] == 0 && payload[7] == 0)
            return SniffedMediaKind.RasterImage;

        // ISO BMFF (AVIF / HEIC vs MP4): ....ftyp<brand>
        if (payload.Length >= 12 &&
            payload[4] == (byte)'f' && payload[5] == (byte)'t' && payload[6] == (byte)'y' && payload[7] == (byte)'p')
        {
            var brand = payload.Slice(8, 4);
            if (EqualsIgnoreCase(brand, "avif"u8) || EqualsIgnoreCase(brand, "avis"u8) ||
                EqualsIgnoreCase(brand, "mif1"u8) || EqualsIgnoreCase(brand, "heic"u8))
                return SniffedMediaKind.RasterImage;
            return SniffedMediaKind.Video;
        }

        // fMP4 / fragmented ISO BMFF segments (styp / sidx / moof / moov boxes)
        if (payload.Length >= 8)
        {
            var boxType = payload.Slice(4, 4);
            if (boxType.SequenceEqual("styp"u8) || boxType.SequenceEqual("sidx"u8) ||
                boxType.SequenceEqual("moof"u8) || boxType.SequenceEqual("moov"u8))
                return SniffedMediaKind.Video;
        }

        // MPEG-TS (188-byte packets starting with 0x47 sync byte) and M2TS (192-byte packets with 0x47 at +4)
        if ((payload.Length >= 189 && payload[0] == 0x47 && payload[188] == 0x47) ||
            (payload.Length >= 197 && payload[4] == 0x47 && payload[196] == 0x47))
            return SniffedMediaKind.Video;

        // WebM / Matroska EBML header: 1A 45 DF A3
        if (payload[0] == 0x1A && payload[1] == 0x45 && payload[2] == 0xDF && payload[3] == 0xA3)
            return SniffedMediaKind.Video;

        // Text-based manifests (HLS #EXTM3U, DASH <MPD) and SVG: skip leading UTF-8 BOM / ASCII whitespace
        var trimmed = payload;
        if (trimmed.Length >= 3 && trimmed[0] == 0xEF && trimmed[1] == 0xBB && trimmed[2] == 0xBF)
            trimmed = trimmed[3..];
        int ws = 0;
        while (ws < trimmed.Length && (trimmed[ws] == (byte)' ' || trimmed[ws] == (byte)'\t' || trimmed[ws] == 13 || trimmed[ws] == 10))
            ws++;
        trimmed = trimmed[ws..];
        // HLS playlist (#EXTM3U)
        if (StartsWithIgnoreCase(trimmed, "#EXTM3U"u8))
            return SniffedMediaKind.Video;

        // DASH manifest (<MPD ...)
        if (StartsWithIgnoreCase(trimmed, "<MPD"u8))
            return SniffedMediaKind.Video;

        if (StartsWithIgnoreCase(trimmed, "<svg"u8))
            return SniffedMediaKind.Svg;
        if (StartsWithIgnoreCase(trimmed, "<?xml"u8))
        {
            var probeWindow = trimmed[..Math.Min(trimmed.Length, 512)];
            if (ContainsIgnoreCase(probeWindow, "<MPD"u8))
                return SniffedMediaKind.Video;
            if (ContainsIgnoreCase(probeWindow, "<svg"u8))
                return SniffedMediaKind.Svg;
        }

        return SniffedMediaKind.None;
    }

    /// <summary>
    /// [R11-P0-01] Parses and strictly validates an explicit HTTP proxy <c>CONNECT authority HTTP/1.1</c> request.
    /// Rejects malformed authority, invalid port, or smuggled Content-Length / Transfer-Encoding on CONNECT.
    /// </summary>
    public static bool TryParseConnectRequest(
        ReadOnlySpan<byte> head,
        out string targetHost,
        out int targetPort,
        out string? error)
    {
        targetHost = string.Empty;
        targetPort = 0;
        error = null;

        var framing = ValidateRequestFraming(head);
        if (framing.Kind == HttpFramingKind.Invalid)
        {
            error = framing.RejectionReason ?? "Malformed CONNECT headers.";
            return false;
        }
        if (framing.Kind != HttpFramingKind.None)
        {
            error = "CONNECT request must not carry Content-Length or Transfer-Encoding.";
            return false;
        }

        if (!TryGetRequestTarget(head, out var method, out var authority) ||
            !string.Equals(method, "CONNECT", StringComparison.OrdinalIgnoreCase))
        {
            error = "Not a CONNECT request.";
            return false;
        }

        if (!TrySplitHostPort(authority, defaultPort: -1, out targetHost, out targetPort) || targetPort <= 0)
        {
            error = "Invalid CONNECT authority host:port.";
            return false;
        }

        // SCR-20261221-04 / CRIT-13: If a Host header is present on CONNECT, it must match
        // the request-target authority host (and port when specified) to prevent proxy/tunnel confusion.
        if (TryGetHostHeader(head, out var hostHeader) && !string.IsNullOrWhiteSpace(hostHeader))
        {
            if (!TrySplitHostPort(hostHeader, defaultPort: targetPort, out var hdrHost, out var hdrPort) ||
                !string.Equals(hdrHost, targetHost, StringComparison.OrdinalIgnoreCase) ||
                hdrPort != targetPort)
            {
                targetHost = string.Empty;
                targetPort = 0;
                error = "CONNECT Host header does not match request-target authority.";
                return false;
            }
        }

        return true;
    }

    private static bool ContainsForbiddenAuthorityChar(string host)
    {
        for (int i = 0; i < host.Length; i++)
        {
            char c = host[i];
            if (c <= 0x20 || c >= 0x7F || c == '@' || c == '/' || c == '\\' || c == '?' || c == '#')
                return true;
        }
        return false;
    }

    /// <summary>Splits host[:port] or [ipv6]:port safely.</summary>
    public static bool TrySplitHostPort(string authority, int defaultPort, out string host, out int port)
    {
        host = string.Empty;
        port = defaultPort;
        if (string.IsNullOrWhiteSpace(authority))
            return false;

        var s = authority.Trim();
        if (s.StartsWith('['))
        {
            int close = s.IndexOf(']');
            if (close <= 1) return false;
            host = s[1..close];
            if (ContainsForbiddenAuthorityChar(host)) return false;
            if (close + 1 < s.Length)
            {
                if (s[close + 1] != ':') return false;
                if (!int.TryParse(s[(close + 2)..], out port) || port is <= 0 or > 65535)
                    return false;
            }
            return host.Length > 0;
        }

        int colon = s.LastIndexOf(':');
        if (colon > 0 && s.IndexOf(':') == colon)
        {
            host = s[..colon].TrimEnd('.');
            if (ContainsForbiddenAuthorityChar(host)) return false;
            if (!int.TryParse(s[(colon + 1)..], out port) || port is <= 0 or > 65535)
                return false;
            return host.Length > 0;
        }

        host = s.TrimEnd('.');
        if (ContainsForbiddenAuthorityChar(host)) return false;
        return host.Length > 0 && port is > 0 and <= 65535;
    }

    /// <summary>
    /// [R11-P0-01] Detects explicit-proxy plain HTTP absolute-form requests (<c>GET http://host/path HTTP/1.1</c>)
    /// and rewrites the start-line to RFC 9112 origin-form (<c>GET /path HTTP/1.1</c>).
    /// </summary>
    /// <summary>
    /// SCR-20261221-04 / CRIT-13: Requires a complete header block (<c>\r\n\r\n</c>) before rewriting
    /// so fragmented first TCP packets can never drop the canonical Host header or leak a spoofed Host
    /// header from a subsequent segment. Handles IPv6 literals, query strings, and duplicate Host headers.
    /// </summary>
    public static bool TryRewriteAbsoluteFormRequest(
        ReadOnlySpan<byte> reqHead,
        out byte[] rewrittenHead,
        out string targetHost,
        out int targetPort)
    {
        rewrittenHead = Array.Empty<byte>();
        targetHost = string.Empty;
        targetPort = 80;

        // CRIT-13: Never rewrite a truncated/incomplete header block lacking \r\n\r\n.
        int headerEnd = FindHeaderEnd(reqHead);
        if (headerEnd <= 0) return false;

        var eol = reqHead.IndexOf((byte)'\n');
        if (eol <= 0) return false;
        var firstLine = TrimCrLf(reqHead[..eol]);
        if (firstLine.IsEmpty ||
            firstLine[0] == (byte)' ' || firstLine[0] == (byte)'\t' ||
            firstLine[^1] == (byte)' ' || firstLine[^1] == (byte)'\t')
            return false;

        var sp1 = firstLine.IndexOf((byte)' ');
        if (sp1 <= 0) return false;
        var methodSpan = firstLine[..sp1];
        if (!IsValidHeaderFieldName(methodSpan)) return false;

        var rest = firstLine[(sp1 + 1)..];
        if (rest.IsEmpty || rest[0] == (byte)' ') return false;
        var sp2 = rest.IndexOf((byte)' ');
        if (sp2 <= 0) return false;

        var targetSpan = rest[..sp2];
        var versionSpan = rest[(sp2 + 1)..];
        if (!versionSpan.SequenceEqual("HTTP/1.1"u8) && !versionSpan.SequenceEqual("HTTP/1.0"u8))
            return false;

        if (!StartsWithIgnoreCase(targetSpan, "http://"u8))
            return false;

        for (int i = 0; i < targetSpan.Length; i++)
        {
            byte b = targetSpan[i];
            if (b <= 0x20 || b == 0x7F || b == (byte)'#')
                return false;
        }

        var uriText = Encoding.ASCII.GetString(targetSpan);
        if (!Uri.TryCreate(uriText, UriKind.Absolute, out var uri) ||
            !string.Equals(uri.Scheme, "http", StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrWhiteSpace(uri.Host) ||
            !string.IsNullOrEmpty(uri.UserInfo))
            return false;

        targetHost = uri.HostNameType == UriHostNameType.IPv6
            ? uri.Host.Trim('[', ']')
            : uri.IdnHost.TrimEnd('.');
        if (string.IsNullOrWhiteSpace(targetHost))
            return false;

        if (uri.Port is <= 0 or > 65535)
            return false;
        var afterScheme = uriText["http://".Length..];
        int slashIdx = afterScheme.IndexOfAny(new[] { '/', '?', '#' });
        var rawAuthority = slashIdx >= 0 ? afterScheme[..slashIdx] : afterScheme;
        int portColon = rawAuthority.StartsWith('[')
            ? (rawAuthority.IndexOf(']') is int closeIdx && closeIdx > 0 && closeIdx + 1 < rawAuthority.Length && rawAuthority[closeIdx + 1] == ':' ? closeIdx + 1 : -1)
            : rawAuthority.LastIndexOf(':');
        if (portColon >= 0)
        {
            var rawPortStr = rawAuthority[(portColon + 1)..];
            if (rawPortStr.Length == 0 || rawPortStr[0] == '0' ||
                !int.TryParse(rawPortStr, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var parsedRawPort) ||
                parsedRawPort is <= 0 or > 65535)
                return false;
        }
        targetPort = uri.Port;
        var originTarget = string.IsNullOrEmpty(uri.PathAndQuery) ? "/" : uri.PathAndQuery;
        if (!originTarget.StartsWith('/'))
            originTarget = "/" + originTarget;

        string formattedHost = uri.HostNameType == UriHostNameType.IPv6 ? $"[{targetHost}]" : targetHost;
        string canonicalHostHeader = targetPort == 80 ? formattedHost : $"{formattedHost}:{targetPort}";
        byte[] hostHeaderBytes = Encoding.ASCII.GetBytes($"Host: {canonicalHostHeader}\r\n");

        using var ms = new MemoryStream(reqHead.Length + hostHeaderBytes.Length + 8);
        ms.Write(methodSpan);
        ms.Write(" "u8);
        ms.Write(Encoding.ASCII.GetBytes(originTarget));
        ms.Write(" "u8);
        ms.Write(versionSpan);
        ms.Write("\r\n"u8);

        // RFC 9112 §3.2.2: Rewrite/normalize Host header to match the absolute-form authority
        // so proxy Host-header spoofing / desync is impossible.
        ReadOnlySpan<byte> remainingHeaders = reqHead[(eol + 1)..];
        bool replacedHost = false;
        while (!remainingHeaders.IsEmpty)
        {
            int nextLf = remainingHeaders.IndexOf((byte)'\n');
            ReadOnlySpan<byte> line = nextLf >= 0 ? remainingHeaders[..(nextLf + 1)] : remainingHeaders;
            ReadOnlySpan<byte> trimmed = TrimCrLf(line);
            if (trimmed.IsEmpty)
            {
                if (!replacedHost)
                {
                    ms.Write(hostHeaderBytes);
                    replacedHost = true;
                }
                ms.Write(line);
                if (nextLf < 0) break;
                remainingHeaders = remainingHeaders[(nextLf + 1)..];
                if (!remainingHeaders.IsEmpty)
                    ms.Write(remainingHeaders);
                break;
            }

            int colon = trimmed.IndexOf((byte)':');
            if (colon > 0 && EqualsIgnoreCase(trimmed[..colon], "host"u8))
            {
                if (replacedHost)
                {
                    // Shabbat Council P1 (CRIT-13): Reject duplicate Host headers instead of
                    // silently deduplicating them before ValidateRequestFraming runs.
                    rewrittenHead = Array.Empty<byte>();
                    targetHost = string.Empty;
                    targetPort = 80;
                    return false;
                }
                ms.Write(hostHeaderBytes);
                replacedHost = true;
            }
            else
            {
                ms.Write(line);
            }

            if (nextLf < 0) break;
            remainingHeaders = remainingHeaders[(nextLf + 1)..];
        }
        rewrittenHead = ms.ToArray();
        return replacedHost;
    }

    /// <summary>True when an HTTP request is a DNS-over-HTTPS (DoH) query (/dns-query or application/dns-message).</summary>
    public static bool IsDohRequest(ReadOnlySpan<byte> reqHead, string requestTarget)
    {
        if (!string.IsNullOrEmpty(requestTarget))
        {
            if (requestTarget.Contains("/dns-query", StringComparison.OrdinalIgnoreCase))
                return true;
            if (requestTarget.Contains('%'))
            {
                try
                {
                    string decodedTarget = Uri.UnescapeDataString(requestTarget);
                    if (decodedTarget.Contains("/dns-query", StringComparison.OrdinalIgnoreCase))
                        return true;
                }
                catch (UriFormatException) { }
            }
        }

        var e = new HeaderFieldEnumerator(reqHead);
        while (e.MoveNext())
        {
            if (EqualsIgnoreCase(e.Name, "content-type"u8))
            {
                var mt = ExtractMediaType(e.Value);
                if (EqualsIgnoreCase(mt, "application/dns-message"u8) ||
                    EqualsIgnoreCase(mt, "application/dns-json"u8))
                    return true;
            }
            else if (EqualsIgnoreCase(e.Name, "accept"u8))
            {
                if (ContainsIgnoreCase(e.Value, "application/dns-message"u8) ||
                    ContainsIgnoreCase(e.Value, "application/dns-json"u8))
                    return true;
            }
        }
        return false;
    }

    /// <summary>True when response has missing or generic octet-stream/text-plain Content-Type eligible for magic-byte sniffing.</summary>
    public static bool ShouldSniffResponseBodyMagicBytes(ReadOnlySpan<byte> headPart)
    {
        bool hasAnyCt = false;
        bool isGeneric = false;
        ForEachHeaderField(headPart, "content-type"u8, val =>
        {
            hasAnyCt = true;
            var mt = ExtractMediaType(val);
            if (EqualsIgnoreCase(mt, "application/octet-stream"u8) ||
                EqualsIgnoreCase(mt, "binary/octet-stream"u8) ||
                EqualsIgnoreCase(mt, "text/plain"u8) ||
                mt.IsEmpty)
            {
                isGeneric = true;
            }
        });
        return !hasAnyCt || isGeneric;
    }

    /// <summary>Passthrough response headers verbatim (non-inspected bodies).</summary>
    public static byte[] CopyHead(ReadOnlySpan<byte> headPart)
    {
        var final = new byte[headPart.Length];
        headPart.CopyTo(final);
        return final;
    }
}

/// <summary>
/// Incremental Transfer-Encoding: chunked DECODER (strict state machine).
/// Feed raw upstream bytes; decoded payload emitted via callback slices.
/// Callback runs synchronously - copy out if retaining. Done = terminal
/// zero-size chunk consumed including any trailer section.
/// Hardened with checked arithmetic, max chunk size cap (16 MB), chunk-extension
/// cap (4 KB), strict CR->LF validation, and bounded streaming accumulator flushing (64 KB).
/// </summary>
internal sealed class ChunkedDecoder
{
    public const long MaxChunkSize = 16L * 1024 * 1024; // 16 MB per chunk cap
    public const int MaxAccBufferSize = 64 * 1024;      // 64 KB bounded streaming buffer
    public const int MaxSizeExtBytes = 4 * 1024;        // 4 KB chunk-extension cap (DoS guard)
    public const int MaxTrailerBytes = 16 * 1024;       // 16 KB trailer cap
    private const int MaxSizeHexDigits = 8;             // up to 0xFFFFFFFF, further capped by MaxChunkSize

    private enum Phase { Size, SizeBws, SizeExt, SizeCr, Data, DataCr, DataLf, Trailer }
    private Phase _phase = Phase.Size;
    private long _remaining;
    private int _sizeDigits;
    private int _sizeExtBytes;
    private int _trailerBytes;
    private int _trailerLineLen;
    private bool _trailerSeenColon;
    private readonly byte[] _trailerNameBuf = new byte[32];
    private int _trailerNameLen;
    private bool _trailerNameOverflow;
    private byte[] _acc = new byte[4096];
    private int _accLen;
    private readonly byte[] _win = new byte[4];
    private int _winLen;

    public bool Done { get; private set; }

    public bool Feed(ReadOnlySpan<byte> data, SpanEmit emit)
        => Feed(data, emit, out _);

    /// <summary>
    /// Feeds raw chunked wire bytes and reports exact <paramref name="bytesConsumed"/> up to and including
    /// the terminal 0-chunk trailer so callers never forward trailing smuggled bytes (MITM-01).
    /// </summary>
    public bool Feed(ReadOnlySpan<byte> data, SpanEmit emit, out int bytesConsumed)
    {
        bytesConsumed = 0;
        for (int idx = 0; idx < data.Length; idx++)
        {
            if (Done) break;
            var b = data[idx];
            bytesConsumed = idx + 1;
            switch (_phase)
            {
                case Phase.Size:
                    if (b == 13)
                    {
                        if (_sizeDigits == 0)
                            throw new InvalidDataException("Malformed chunked framing: empty chunk size.");
                        _phase = Phase.SizeCr;
                    }
                    else if (b == (byte)';')
                    {
                        if (_sizeDigits == 0)
                            throw new InvalidDataException("Malformed chunked framing: missing chunk size digits.");
                        _sizeExtBytes = 1;
                        _phase = Phase.SizeExt;
                    }
                    else if (b == (byte)' ' || b == (byte)'\t')
                    {
                        if (_sizeDigits == 0)
                            throw new InvalidDataException("Malformed chunked framing: missing chunk size digits.");
                        _sizeExtBytes = 1;
                        _phase = Phase.SizeBws;
                    }
                    else if (TryHexValue(b, out var hex))
                    {
                        if (++_sizeDigits > MaxSizeHexDigits)
                            throw new InvalidDataException("Malformed chunked framing: chunk size hex length exceeded.");
                        try
                        {
                            _remaining = checked(_remaining * 16L + hex);
                        }
                        catch (OverflowException ex)
                        {
                            throw new InvalidDataException("Malformed chunked framing: chunk size integer overflow.", ex);
                        }
                        if (_remaining > MaxChunkSize)
                            throw new InvalidDataException($"Chunk size {_remaining} exceeds maximum cap ({MaxChunkSize} bytes).");
                    }
                    else
                    {
                        throw new InvalidDataException($"Malformed chunked framing: unexpected byte 0x{b:X2} in chunk size.");
                    }
                    break;

                case Phase.SizeBws:
                    if (b == 13)
                    {
                        _phase = Phase.SizeCr;
                    }
                    else if (b == (byte)';')
                    {
                        _phase = Phase.SizeExt;
                    }
                    else if (b == (byte)' ' || b == (byte)'\t')
                    {
                        if (++_sizeExtBytes > MaxSizeExtBytes)
                            throw new InvalidDataException("Malformed chunked framing: chunk extension exceeded maximum cap.");
                    }
                    else
                    {
                        throw new InvalidDataException($"Malformed chunked framing: unexpected byte 0x{b:X2} before ';' after chunk size.");
                    }
                    break;

                case Phase.SizeExt:
                    if (b == 13)
                    {
                        _phase = Phase.SizeCr;
                    }
                    else if (b == 10)
                    {
                        throw new InvalidDataException("Malformed chunked framing: bare LF in chunk extension.");
                    }
                    else if (++_sizeExtBytes > MaxSizeExtBytes)
                    {
                        throw new InvalidDataException("Malformed chunked framing: chunk extension exceeded maximum cap.");
                    }
                    break;

                case Phase.SizeCr:
                    if (b != 10)
                        throw new InvalidDataException($"Malformed chunked framing: expected LF after CR in chunk size line, got 0x{b:X2}.");

                    if (_remaining == 0)
                    {
                        _phase = Phase.Trailer;
                        _trailerBytes = 0;
                        _trailerLineLen = 0;
                        _trailerSeenColon = false;
                        _trailerNameLen = 0;
                        _trailerNameOverflow = false;
                        // The zero-line CRLF is the FIRST CRLF of the trailer
                        // terminator - pre-seed so a bare final CRLF closes.
                        _win[0] = 13; _win[1] = 10; _winLen = 2;
                    }
                    else
                    {
                        _phase = Phase.Data;
                    }
                    break;

                case Phase.Data:
                    Append(b, emit);
                    if (--_remaining == 0) _phase = Phase.DataCr;
                    break;

                case Phase.DataCr:
                    if (b != 13)
                        throw new InvalidDataException($"Malformed chunked framing: expected CR after chunk data, got 0x{b:X2}.");
                    _phase = Phase.DataLf;
                    break;

                case Phase.DataLf:
                    if (b != 10)
                        throw new InvalidDataException($"Malformed chunked framing: expected LF after CR, got 0x{b:X2}.");
                    Flush(emit);
                    _phase = Phase.Size;
                    _remaining = 0;
                    _sizeDigits = 0;
                    _sizeExtBytes = 0;
                    break;

                // What/How/Why (SCR-20261223-12, MED-14):
                // - What: Enforces strict RFC 9112 §7.1.2 trailer-section validation matching ValidateFramingCore.
                // - How: Rejects all C0 control bytes (except HTAB/CR/LF) and DEL (0x7F), rejects obs-fold
                //   (lines starting with SP/HTAB), requires valid RFC 9110 token chars before ':', and
                //   requires every non-empty trailer line to contain ':'.
                // - Why: Blocks chunked trailer smuggling, control-char injection, and obs-fold desyncs.
                case Phase.Trailer:
                    if (++_trailerBytes > MaxTrailerBytes)
                        throw new InvalidDataException("Malformed chunked framing: trailer section exceeded maximum cap.");
                    if (b == 0)
                        throw new InvalidDataException("Malformed chunked framing: NUL byte in trailer.");
                    if (_winLen > 0 && _win[_winLen - 1] == 13 && b != 10)
                        throw new InvalidDataException("Malformed chunked framing: bare CR in trailer.");
                    if (b == 10 && (_winLen == 0 || _win[_winLen - 1] != 13))
                        throw new InvalidDataException("Malformed chunked framing: bare LF in trailer.");
                    if ((b < 0x20 && b != 9 && b != 10 && b != 13) || b == 0x7F)
                        throw new InvalidDataException($"Malformed chunked framing: control byte 0x{b:X2} in trailer.");

                    if (b == 13)
                    {
                        if (_trailerLineLen > 0 && !_trailerSeenColon)
                            throw new InvalidDataException("Malformed chunked framing: trailer line missing ':'.");
                    }
                    else if (b == 10)
                    {
                        _trailerLineLen = 0;
                        _trailerSeenColon = false;
                        _trailerNameLen = 0;
                        _trailerNameOverflow = false;
                    }
                    else
                    {
                        if (_trailerLineLen == 0 && (b == (byte)' ' || b == (byte)'\t'))
                            throw new InvalidDataException("Malformed chunked framing: obs-fold not allowed in trailer.");

                        if (!_trailerSeenColon)
                        {
                            if (b == (byte)':')
                            {
                                if (_trailerLineLen == 0)
                                    throw new InvalidDataException("Malformed chunked framing: empty trailer field name.");
                                if (!_trailerNameOverflow && IsForbiddenTrailerFieldName(_trailerNameBuf.AsSpan(0, _trailerNameLen)))
                                    throw new InvalidDataException("Malformed chunked framing: forbidden framing header in trailer section.");
                                _trailerSeenColon = true;
                            }
                            else if (!IsHttpTokenChar(b))
                            {
                                throw new InvalidDataException($"Malformed chunked framing: invalid byte 0x{b:X2} in trailer field name.");
                            }
                            else if (_trailerNameLen < _trailerNameBuf.Length)
                            {
                                _trailerNameBuf[_trailerNameLen++] = (b >= (byte)'A' && b <= (byte)'Z') ? (byte)(b | 0x20) : b;
                            }
                            else
                            {
                                _trailerNameOverflow = true;
                            }
                        }
                        _trailerLineLen++;
                    }

                    Shift(b);
                    if (_winLen == 4 && _win[0] == 13 && _win[1] == 10 && _win[2] == 13 && _win[3] == 10)
                        Done = true;
                    break;
            }
        }
        Flush(emit);
        return Done;
    }

    private static bool IsForbiddenTrailerFieldName(ReadOnlySpan<byte> lowerName)
    {
        return lowerName.SequenceEqual("content-length"u8)
            || lowerName.SequenceEqual("transfer-encoding"u8)
            || lowerName.SequenceEqual("host"u8)
            || lowerName.SequenceEqual("te"u8)
            || lowerName.SequenceEqual("trailer"u8)
            || lowerName.SequenceEqual("authorization"u8)
            || lowerName.SequenceEqual("proxy-authorization"u8)
            || lowerName.SequenceEqual("connection"u8)
            || lowerName.SequenceEqual("keep-alive"u8)
            || lowerName.SequenceEqual("upgrade"u8)
            || lowerName.SequenceEqual("content-encoding"u8)
            || lowerName.SequenceEqual("content-type"u8)
            || lowerName.SequenceEqual("content-range"u8)
            || lowerName.SequenceEqual("set-cookie"u8);
    }

    private static bool IsHttpTokenChar(byte b)
    {
        if (b is (>= (byte)'0' and <= (byte)'9') or (>= (byte)'A' and <= (byte)'Z') or (>= (byte)'a' and <= (byte)'z'))
            return true;
        return b is (byte)'!' or (byte)'#' or (byte)'$' or (byte)'%' or (byte)'&' or (byte)'\'' or (byte)'*'
            or (byte)'+' or (byte)'-' or (byte)'.' or (byte)'^' or (byte)'_' or (byte)'`' or (byte)'|' or (byte)'~';
    }

    private static bool TryHexValue(byte b, out int value)
    {
        if (b is >= (byte)'0' and <= (byte)'9') { value = b - (byte)'0'; return true; }
        if (b is >= (byte)'a' and <= (byte)'f') { value = b - (byte)'a' + 10; return true; }
        if (b is >= (byte)'A' and <= (byte)'F') { value = b - (byte)'A' + 10; return true; }
        value = 0;
        return false;
    }

    private void Shift(byte b)
    {
        if (_winLen < 4) _win[_winLen++] = b;
        else { _win[0] = _win[1]; _win[1] = _win[2]; _win[2] = _win[3]; _win[3] = b; }
    }

    private void Append(byte b, SpanEmit emit)
    {
        if (_accLen >= MaxAccBufferSize)
            Flush(emit);
        Ensure(_accLen + 1);
        _acc[_accLen++] = b;
    }

    private void Ensure(int needed)
    {
        if (needed <= _acc.Length) return;
        var nextSize = Math.Min(MaxAccBufferSize, Math.Max(_acc.Length * 2, needed));
        var bigger = new byte[nextSize];
        Array.Copy(_acc, bigger, _accLen);
        _acc = bigger;
    }

    private void Flush(SpanEmit emit)
    {
        if (_accLen == 0) return;
        emit(_acc.AsSpan(0, _accLen));
        _accLen = 0;
    }
}

/// <summary>
/// PER-RESPONSE HTML BODY INSPECTOR - wires the inspection engines into the
/// proxy data path (Magen 2.1 QA-Verified):
/// • Stateful Encoding.UTF8.GetDecoder() preserves split multi-byte UTF-8 (Hebrew) across chunks.
/// • TextScoringEngine.CountFlaggedWordsStreaming tracks boundary-straddling terms accurately.
/// • PageDensityPoints receives raw bytes and returns basePts + densityBonus (no double-counting).
/// • StreamingRewriter performs surgical suppression when targets exist.
/// • Enforces BlockConnection (Tripped) and flags GrayEscalation cleanly.
/// </summary>
internal sealed class HtmlBodyInspector
{
    private readonly TextScoringEngine _scoring;
    private readonly StreamingRewriter _rewriter;
    private readonly bool _headless;
    private readonly Encoding _bodyEncoding;
    private readonly Decoder _bodyDecoder;
    private string _carry = string.Empty;
    private int _carryScannedLen;
    private readonly HashSet<int> _seenPatterns = new();
    private long _bytesSeen;
    private int _hits;

    // What/How/Why (SCR-20261223-12, MED-04):
    // Supports arbitrary HTML encodings (windows-1255, iso-8859-8, UTF-8, etc.) via stateful Decoder
    // so legacy Hebrew sites are accurately scored rather than decoded as U+FFFD replacement chars.
    public HtmlBodyInspector(TextScoringEngine scoring, StreamingRewriter rewriter,
        bool headless = false, Encoding? bodyEncoding = null)
    {
        _scoring = scoring;
        _rewriter = rewriter;
        _headless = headless;
        _bodyEncoding = bodyEncoding ?? Encoding.UTF8;
        _bodyDecoder = _bodyEncoding.GetDecoder();
    }

    /// <summary>True once the intensity verdict demands fail-closed blocking.</summary>
    public bool Tripped { get; private set; }

    /// <summary>True when accumulated score enters the gray band for L4/pipeline escalation.</summary>
    public bool GrayEscalated { get; private set; }

    /// <summary>Most recent evaluated probability from TextScoringEngine.Decide.</summary>
    public double LastProbability { get; private set; }

    public long BytesSeen => _bytesSeen;
    public int TotalHits => _hits;

    /// <summary>Processes one decoded UTF-8 body chunk; returns possibly-rewritten bytes.</summary>
    public byte[] ProcessChunk(ReadOnlySpan<byte> utf8Chunk)
    {
        if (utf8Chunk.IsEmpty)
            return Array.Empty<byte>();

        _bytesSeen += utf8Chunk.Length;

        // Stateful UTF-8 decode: ALWAYS call GetChars so partial multi-byte lead bytes are buffered inside _utf8Decoder.
        var maxChars = _bodyEncoding.GetMaxCharCount(utf8Chunk.Length);
        string? rewrittenText = null;
        var chars = ArrayPool<char>.Shared.Rent(Math.Max(maxChars, 1));
        try
        {
            var written = _bodyDecoder.GetChars(utf8Chunk, chars, flush: false);
            if (written > 0)
            {
                _hits += _scoring.CountFlaggedWordsStreaming(
                    chars.AsSpan(0, written), ref _carry, _seenPatterns, isFinal: false, ref _carryScannedLen);
                if (_rewriter.HasTargets)
                    rewrittenText = _rewriter.ProcessChunk(new string(chars, 0, written));
            }
        }
        finally
        {
            ArrayPool<char>.Shared.Return(chars);
        }

        // MITM-16: Never call EvaluateVerdict(isFinal: true) mid-stream when a multi-byte UTF-8 sequence splits across chunks.
        EvaluateVerdict(isFinal: false);

        if (_rewriter.HasTargets && !Tripped)
            return !string.IsNullOrEmpty(rewrittenText) ? Encoding.UTF8.GetBytes(rewrittenText) : Array.Empty<byte>();

        return utf8Chunk.ToArray();
    }

    /// <summary>Flushes any buffered partial UTF-8 bytes and pending rewriter tags at EOF.</summary>
    public byte[] Flush()
    {
        var maxChars = _bodyDecoder.GetCharCount(ReadOnlySpan<byte>.Empty, flush: true);
        var tailText = string.Empty;
        bool scoredTail = false;
        if (maxChars > 0)
        {
            var chars = ArrayPool<char>.Shared.Rent(maxChars);
            try
            {
                var written = _bodyDecoder.GetChars(ReadOnlySpan<byte>.Empty, chars, flush: true);
                if (written > 0)
                {
                    _hits += _scoring.CountFlaggedWordsStreaming(
                        chars.AsSpan(0, written), ref _carry, _seenPatterns, isFinal: true, ref _carryScannedLen);
                    scoredTail = true;
                    if (_rewriter.HasTargets)
                        tailText = new string(chars, 0, written);
                }
            }
            finally
            {
                ArrayPool<char>.Shared.Return(chars);
            }
        }

        // Unconditionally flush any deferred trailing word in _carry at EOF even when maxChars == 0.
        if (!scoredTail && _carry.Length > 0)
        {
            _hits += _scoring.CountFlaggedWordsStreaming(
                ReadOnlySpan<char>.Empty, ref _carry, _seenPatterns, isFinal: true, ref _carryScannedLen);
        }

        if (!Tripped) EvaluateVerdict(isFinal: true);

        if (_rewriter.HasTargets && !Tripped)
        {
            var rewritten = (tailText.Length > 0 ? _rewriter.ProcessChunk(tailText) : string.Empty)
                            + _rewriter.Flush();
            return rewritten.Length > 0 ? Encoding.UTF8.GetBytes(rewritten) : Array.Empty<byte>();
        }

        return Array.Empty<byte>();
    }

    private void EvaluateVerdict(bool isFinal = false)
    {
        if (Tripped || _bytesSeen == 0) return;

        // BUG-10 fix: require >= 8 KB or EOF before applying +50 density bonus to avoid premature
        // false-positive 403 on small initial TCP segments of clean long articles.
        var rawBytes = (int)Math.Min(int.MaxValue, _bytesSeen);
        var totalPts = _scoring.PageDensityPoints(_hits, rawBytes, allowDensityBonus: isFinal || _bytesSeen >= 8192);
        var decision = _scoring.Decide(totalPts, _headless);
        LastProbability = decision.Probability;

        if (decision.Directive == ActionDirective.BlockConnection)
        {
            Tripped = true; // fail-closed enforcement
            GrayEscalated = false;
        }
        else if (decision.Gray == GrayBand.Yes || decision.Directive is null)
        {
            GrayEscalated = true; // signal proxy to escalate cleanly to pipeline/L4
        }
    }
}

/// <summary>Minimal local block / rejection pages served when a verdict trips or framing fails.</summary>
internal static class BlockPage
{
    public static byte[] Render(string host)
    {
        const string fmt =
            "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\n" +
            "Connection: close\r\n\r\n" +
            "<html><body><h1>403 - Blocked</h1>" +
            "<p>This page was blocked by Magen filtering (host: {HOST}).</p></body></html>";
        return Encoding.UTF8.GetBytes(fmt.Replace("{HOST}",
            System.Net.WebUtility.HtmlEncode(host)));
    }

    public static byte[] RenderImageBlock()
    {
        const string resp =
            "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\n" +
            "Content-Length: 23\r\nConnection: close\r\n\r\n" +
            "Image blocked by Magen.";
        return Encoding.ASCII.GetBytes(resp);
    }

    public static byte[] RenderBadRequest()
    {
        const string resp =
            "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\n" +
            "Content-Length: 12\r\nConnection: close\r\n\r\n" +
            "Bad Request.";
        return Encoding.ASCII.GetBytes(resp);
    }

    public static byte[] RenderForbidden(string reason)
    {
        var body = string.IsNullOrWhiteSpace(reason) ? "Forbidden by Magen." : reason;
        var bodyBytes = Encoding.UTF8.GetBytes(body);
        var head = $"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {bodyBytes.Length}\r\nConnection: close\r\n\r\n";
        var headBytes = Encoding.ASCII.GetBytes(head);
        var combined = new byte[headBytes.Length + bodyBytes.Length];
        Buffer.BlockCopy(headBytes, 0, combined, 0, headBytes.Length);
        Buffer.BlockCopy(bodyBytes, 0, combined, headBytes.Length, bodyBytes.Length);
        return combined;
    }

    public static byte[] RenderConnectEstablished()
        => "HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray();
}
