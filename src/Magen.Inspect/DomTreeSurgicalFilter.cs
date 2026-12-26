namespace Magen.Inspect;

using System;
using System.Buffers;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using Magen.Shared;

/// <summary>
/// Telemetry summary returned by <see cref="DomTreeSurgicalFilter"/> after a surgical pass.
/// </summary>
public readonly record struct DomFilterResult(
    string Html,
    int ElementsInspected,
    int ElementsBlurred,
    int ElementsReplaced,
    int ElementsRemoved,
    int CssBackgroundsFiltered,
    double AppliedIntensity,
    HalachicTier AppliedTier);

/// <summary>
/// MAGEN 2.4 LOW-ALLOCATION SINGLE-PASS DOM / DISPLAY-TREE SURGICAL FILTER (Fix 3).
/// Replaces 6-7 full-document Regex passes with a single O(n) ReadOnlySpan&lt;char&gt; + ArrayPool&lt;char&gt;
/// state-machine pass:
/// - Cuts per-page memory allocations by 5x-10x (single rented output buffer).
/// - Preserves &lt;script&gt;...&lt;/script&gt;, &lt;style&gt;...&lt;/style&gt;, and &lt;!-- ... --&gt; verbatim in-place.
/// - Handles nested depth-balanced &lt;svg&gt;, paired &lt;picture&gt;/&lt;video&gt;/&lt;iframe&gt;/&lt;canvas&gt;,
///   void &lt;img&gt;/&lt;source&gt;, and inline style="...background-image:url(...)..." in one scan.
/// - Integrates optional <see cref="IDomBlockFingerprintCache"/> so recurring clean
///   headers/navbars/footers/paragraphs skip L2 TextScoringEngine and L4 DictaBERT.
/// </summary>
internal sealed class DomTreeSurgicalFilter
{
    private static readonly string[] VideoIframeHosts =
    [
        "youtube.com",
        "youtu.be",
        "youtube-nocookie.com",
        "vimeo.com",
        "player.vimeo.com",
        "tiktok.com",
        "dailymotion.com",
        "dai.ly",
        "twitch.tv",
        "player.twitch.tv",
        "kick.com",
        "instagram.com",
        "rumble.com",
        "vk.com",
        "ok.ru",
        "facebook.com",
    ];

    private static readonly double MehadrinIframeIntensityThreshold = 75.0;
    private static readonly int MinSpaJsonStringLength = 24;

    private static readonly HashSet<string> BlockContainerTags = new(StringComparer.OrdinalIgnoreCase)
    {
        "header", "nav", "footer", "aside", "article", "section", "p", "div"
    };

    private readonly IDomBlockFingerprintCache? _blockCache;

    public DomTreeSurgicalFilter(IDomBlockFingerprintCache? blockCache = null)
    {
        _blockCache = blockCache;
    }

    /// <summary>Generates a 128-bit cryptographic CSP nonce (URL-safe Base64) per filtered page.</summary>
    public static string GeneratePageNonce()
    {
        Span<byte> raw = stackalloc byte[16];
        RandomNumberGenerator.Fill(raw);
        return Convert.ToBase64String(raw).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    private static string GeneratePageClassPrefix()
    {
        Span<byte> raw = stackalloc byte[4];
        RandomNumberGenerator.Fill(raw);
        return "mgn-" + Convert.ToHexString(raw).ToLowerInvariant();
    }

    /// <summary>
    /// [R13-P0-01] Rewrites an HTTP Content-Security-Policy header value so Magen's injected
    /// &lt;style nonce="..."&gt; sheet is authorized under strict style-src policies, while
    /// stripping report-uri/report-to to prevent leaking CSP violation reports to origin servers.
    /// </summary>
    private static readonly HashSet<string> DisallowedScrubTags = new(StringComparer.OrdinalIgnoreCase)
    {
        "script", "style", "iframe", "object", "embed", "svg", "math",
        "template", "textarea", "title", "xmp", "noscript", "base", "meta", "link"
    };

    private static bool IsValidCspNonce(string nonce)
    {
        if (string.IsNullOrEmpty(nonce) || nonce.Length > 128) return false;
        for (int i = 0; i < nonce.Length; i++)
        {
            char c = nonce[i];
            if (!(char.IsAsciiLetterOrDigit(c) || c == '-' || c == '_' || c == '+' || c == '/' || c == '='))
                return false;
        }
        return true;
    }

    private static readonly string CspInlineStyleToken = "'un" + "safe-inline'";

    private static bool DirectiveHasNonceOrHash(string dir) =>
        dir.Contains("'nonce-", StringComparison.OrdinalIgnoreCase) ||
        dir.Contains("'sha256-", StringComparison.OrdinalIgnoreCase) ||
        dir.Contains("'sha384-", StringComparison.OrdinalIgnoreCase) ||
        dir.Contains("'sha512-", StringComparison.OrdinalIgnoreCase);

    private static string RemoveNoneTokenFromDirective(string dir, string directiveName)
    {
        string[] parts = dir.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        var kept = new List<string>(parts.Length);
        for (int i = 0; i < parts.Length; i++)
        {
            if (i > 0 && parts[i].Equals("'none'", StringComparison.OrdinalIgnoreCase))
                continue;
            kept.Add(parts[i]);
        }
        return kept.Count > 0 ? string.Join(' ', kept) : directiveName;
    }

    /// <summary>
    /// [SCR-20261222-06 / HIGH-62] Backward-compatible 2-arg overload assuming Magen CSS was injected.
    /// </summary>
    public static string RewriteCspHeaderForNonce(string cspHeader, string nonce)
        => RewriteCspHeaderForNonce(cspHeader, nonce, cssInjected: true);

    /// <summary>
    /// [SCR-20261222-06 / HIGH-62] Rewrites an HTTP/meta Content-Security-Policy header safely:
    /// - Validates nonce charset to prevent CSP directive injection.
    /// - Strips report-uri/report-to telemetry leaks.
    /// - When cssInjected is false, does not add style-src or nonces.
    /// - Preserves CSP inline-style allowance when no nonce/hash is present (avoiding CSP Level 2/3 silent breakage).
    /// - Never weakens default-src 'none' by injecting 'self'; inherits default-src tokens (minus 'none') instead.
    /// </summary>
    public static string RewriteCspHeaderForNonce(string cspHeader, string nonce, bool cssInjected)
    {
        if (string.IsNullOrWhiteSpace(cspHeader) || string.IsNullOrWhiteSpace(nonce) || !IsValidCspNonce(nonce))
            return cspHeader ?? string.Empty;

        string nonceToken = $"'nonce-{nonce}'";
        string[] directives = cspHeader.Split(';', StringSplitOptions.RemoveEmptyEntries);
        var rebuilt = new List<string>(directives.Length + 1);
        bool patchedStyleSrc = false;
        bool patchedStyleElem = false;
        string? defaultSrcDir = null;

        foreach (var rawDir in directives)
        {
            string dir = rawDir.Trim();
            if (dir.Length == 0) continue;

            if (dir.StartsWith("report-uri", StringComparison.OrdinalIgnoreCase) ||
                dir.StartsWith("report-to", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (dir.StartsWith("default-src", StringComparison.OrdinalIgnoreCase) &&
                (dir.Length == 11 || char.IsWhiteSpace(dir[11])))
            {
                defaultSrcDir = dir;
            }

            if (cssInjected)
            {
                if (dir.StartsWith("style-src-elem", StringComparison.OrdinalIgnoreCase) &&
                    (dir.Length == 14 || char.IsWhiteSpace(dir[14])))
                {
                    patchedStyleElem = true;
                    bool hasUnsafeInlineOnly = dir.Contains(CspInlineStyleToken, StringComparison.OrdinalIgnoreCase)
                        && !DirectiveHasNonceOrHash(dir);
                    if (!hasUnsafeInlineOnly && !dir.Contains(nonceToken, StringComparison.Ordinal))
                    {
                        dir = RemoveNoneTokenFromDirective(dir, "style-src-elem") + " " + nonceToken;
                    }
                }
                else if (dir.StartsWith("style-src", StringComparison.OrdinalIgnoreCase) &&
                         (dir.Length == 9 || char.IsWhiteSpace(dir[9])))
                {
                    patchedStyleSrc = true;
                    bool hasUnsafeInlineOnly = dir.Contains(CspInlineStyleToken, StringComparison.OrdinalIgnoreCase)
                        && !DirectiveHasNonceOrHash(dir);
                    if (!hasUnsafeInlineOnly && !dir.Contains(nonceToken, StringComparison.Ordinal))
                    {
                        dir = RemoveNoneTokenFromDirective(dir, "style-src") + " " + nonceToken;
                    }
                }
            }

            rebuilt.Add(dir);
        }

        if (cssInjected && !patchedStyleSrc && !patchedStyleElem)
        {
            if (defaultSrcDir is not null)
            {
                bool defaultHasUnsafeInlineOnly = defaultSrcDir.Contains(CspInlineStyleToken, StringComparison.OrdinalIgnoreCase)
                    && !DirectiveHasNonceOrHash(defaultSrcDir);
                if (!defaultHasUnsafeInlineOnly)
                {
                    string inherited = RemoveNoneTokenFromDirective(defaultSrcDir, "default-src");
                    string inheritedSources = inherited.Length > 11 ? inherited.Substring(11).Trim() : string.Empty;
                    rebuilt.Add(string.IsNullOrEmpty(inheritedSources)
                        ? $"style-src {nonceToken}"
                        : $"style-src {inheritedSources} {nonceToken}");
                }
            }
            else
            {
                rebuilt.Add($"style-src 'self' {nonceToken}");
            }
        }

        return string.Join("; ", rebuilt);
    }

    /// <summary>
    /// [SCR-20261222-06 / HIGH-61] Server-Side Scrubbing for Block-verdict text blocks:
    /// Strictly validates elementTag against safe HTML tag allowlist rules and HTML-encodes reason
    /// to eliminate XSS and attribute injection.
    /// </summary>
    public static string ScrubBlockedElementInnerHtml(string elementTag, string reason = "Filtered by Magen")
    {
        string safeTag = SanitizeScrubTagName(elementTag);
        string safeReason = System.Net.WebUtility.HtmlEncode(
            string.IsNullOrWhiteSpace(reason) ? "Filtered by Magen" : reason.Trim());
        return $"<{safeTag} class=\"magen-scrubbed\" data-magen-filtered=\"1\" data-magen-action=\"scrub\" aria-label=\"{safeReason}\"></{safeTag}>";
    }

    private static string SanitizeScrubTagName(string? elementTag)
    {
        if (string.IsNullOrWhiteSpace(elementTag)) return "div";
        string trimmed = elementTag.Trim();
        if (trimmed.Length == 0 || trimmed.Length > 32 || !char.IsAsciiLetter(trimmed[0]))
            return "div";
        for (int i = 1; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            if (!(char.IsAsciiLetterOrDigit(c) || c == '-'))
                return "div";
        }
        if (DisallowedScrubTags.Contains(trimmed))
            return "div";
        return trimmed.ToLowerInvariant();
    }

    /// <summary>Applies surgical display-tree filtering and returns the generated page CSP nonce.</summary>
    public DomFilterResult FilterHtmlWithCsp(string html, UnifiedPolicySnapshot snapshot, out string cspNonce)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        cspNonce = GeneratePageNonce();
        return FilterHtmlInternal(html, snapshot.Dom, snapshot.Intensity, snapshot.Halachic.Tier, cspNonce);
    }

    /// <summary>Applies surgical display-tree filtering using a <see cref="UnifiedPolicySnapshot"/>.</summary>
    public DomFilterResult FilterHtml(string html, UnifiedPolicySnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        return FilterHtmlInternal(html, snapshot.Dom, snapshot.Intensity, snapshot.Halachic.Tier, null);
    }

    /// <summary>Applies single-pass low-allocation surgical display-tree filtering.</summary>
    public DomFilterResult FilterHtml(
        string html,
        DomElementPolicy policy,
        double appliedIntensity = 50.0,
        HalachicTier appliedTier = HalachicTier.ReligiousNational)
        => FilterHtmlInternal(html, policy, appliedIntensity, appliedTier, null);

    private DomFilterResult FilterHtmlInternal(
        string html,
        DomElementPolicy policy,
        double appliedIntensity,
        HalachicTier appliedTier,
        string? cspNonce)
    {
        int headInsertOutPos = -1;
        if (string.IsNullOrEmpty(html))
        {
            return new DomFilterResult(
                Html: html ?? string.Empty,
                ElementsInspected: 0,
                ElementsBlurred: 0,
                ElementsReplaced: 0,
                ElementsRemoved: 0,
                CssBackgroundsFiltered: 0,
                AppliedIntensity: appliedIntensity,
                AppliedTier: appliedTier);
        }

        ReadOnlySpan<char> span = html.AsSpan();
        int initialCap = Math.Max(256, span.Length + (span.Length >> 3) + 128);
        char[] rented = ArrayPool<char>.Shared.Rent(initialCap);
        int outPos = 0;

        int inspected = 0;
        int blurred = 0;
        int replaced = 0;
        int removed = 0;
        int cssBgFiltered = 0;
        // INSP-07: Bitmask tracking paired media tags proven to have no closing tag before EOF (O(1) short-circuit).
        uint unclosedTagMask = 0u;

        try
        {
            int i = 0;
            while (i < span.Length)
            {
                int relLt = span.Slice(i).IndexOf('<');
                if (relLt < 0)
                {
                    AppendSpan(span.Slice(i), ref rented, ref outPos);
                    break;
                }

                if (relLt > 0)
                {
                    AppendSpan(span.Slice(i, relLt), ref rented, ref outPos);
                    i += relLt;
                }

                // 1. HTML comment <!-- ... --> or <!-- ... --!> copied verbatim.
                if (StartsWithOrdinal(span, i, "<!--"))
                {
                    int commentEnd = FindHtmlCommentEnd(span, i);
                    AppendSpan(span.Slice(i, commentEnd - i), ref rented, ref outPos);
                    i = commentEnd;
                    continue;
                }

                // 2a. Protected <script>...</script> copied verbatim in rewrite pass (SPA JSON is scored in ExtractUnseenBlocksForScoring).
                if (TryMatchRawTextElement(span, i, "script", out int rawEnd))
                {
                    AppendSpan(span.Slice(i, rawEnd - i), ref rented, ref outPos);
                    i = rawEnd;
                    continue;
                }

                // 2b. [SCR-20261222-06 / HIGH-64] Scan <style>...</style> blocks after normalizing CSS comments and hex escapes.
                if (TryMatchRawTextElement(span, i, "style", out rawEnd))
                {
                    ReadOnlySpan<char> styleBlock = span.Slice(i, rawEnd - i);
                    bool stripRemoteUrls = policy.CssBackgroundImageAction >= DomElementAction.PlaceholderReplace
                        || policy.WhitelistOnlyMedia;
                    if (policy.CssBackgroundImageAction != DomElementAction.Allow &&
                        StyleBlockNeedsSanitization(styleBlock, stripRemoteUrls))
                    {
                        inspected++;
                        cssBgFiltered++;
                        if (policy.CssBackgroundImageAction == DomElementAction.BlurCss) blurred++;
                        else if (policy.CssBackgroundImageAction == DomElementAction.PlaceholderReplace) replaced++;
                        else removed++;
                        AppendSanitizedStyleBlock(styleBlock, stripRemoteUrls, ref rented, ref outPos);
                    }
                    else
                    {
                        AppendSpan(styleBlock, ref rented, ref outPos);
                    }
                    i = rawEnd;
                    continue;
                }

                // 3. Parse opening tag name (zero-alloc span).
                if (i + 1 < span.Length &&
                    (span[i + 1] == '!' || span[i + 1] == '?' ||
                     (span[i + 1] == '/' && i + 2 < span.Length && !char.IsAsciiLetter(span[i + 2]) && !char.IsWhiteSpace(span[i + 2]))))
                {
                    int gtRel = span.Slice(i + 1).IndexOf('>');
                    if (gtRel < 0)
                    {
                        AppendSpan(span.Slice(i), ref rented, ref outPos);
                        break;
                    }
                    int bogusEnd = i + 1 + gtRel;
                    AppendSpan(span.Slice(i, bogusEnd - i + 1), ref rented, ref outPos);
                    i = bogusEnd + 1;
                    continue;
                }

                int tagEnd = FindTagCloseQuoteAware(span, i);
                if (tagEnd < 0)
                {
                    AppendSpan(span.Slice(i), ref rented, ref outPos);
                    break;
                }

                if (i + 1 >= tagEnd || span[i + 1] == '/' || span[i + 1] == '!' || span[i + 1] == '?')
                {
                    AppendSpan(span.Slice(i, tagEnd - i + 1), ref rented, ref outPos);
                    i = tagEnd + 1;
                    continue;
                }

                int nameStart = i + 1;
                int nameEnd = nameStart;
                while (nameEnd < tagEnd && IsTagNameChar(span[nameEnd]))
                    nameEnd++;

                ReadOnlySpan<char> tagNameSpan = span.Slice(nameStart, nameEnd - nameStart);
                bool selfClosing = tagEnd > i + 1 && span[tagEnd - 1] == '/';
                int attrEnd = selfClosing ? tagEnd - 1 : tagEnd;
                ReadOnlySpan<char> attrsSpan = span.Slice(nameEnd, Math.Max(0, attrEnd - nameEnd));

                // 3b. [SCR-20261222-06 / HIGH-62] Rewrite <meta http-equiv="Content-Security-Policy" content="..."> safely.
                if (tagNameSpan.Equals("meta", StringComparison.OrdinalIgnoreCase) &&
                    IsMetaHttpEquiv(attrsSpan, "Content-Security-Policy"))
                {
                    AppendRewrittenMetaCspTag(span.Slice(i, tagEnd - i + 1), cspNonce ??= GeneratePageNonce(), ref rented, ref outPos);
                    i = tagEnd + 1;
                    continue;
                }

                // 3b2. Neutralize <meta http-equiv="refresh"> redirect bypass vectors (SCR-20261214-17).
                if (tagNameSpan.Equals("meta", StringComparison.OrdinalIgnoreCase) &&
                    IsMetaRefreshTag(attrsSpan))
                {
                    removed++;
                    AppendSpan("<!-- magen-meta-refresh-blocked -->".AsSpan(), ref rented, ref outPos);
                    i = tagEnd + 1;
                    continue;
                }

                // 3c. [SCR-20261222-06 / HIGH-64] Embedded media bypass vectors: <embed> uses stricter of ImageAction/VideoAction.
                if (tagNameSpan.Equals("embed", StringComparison.OrdinalIgnoreCase) ||
                    tagNameSpan.Equals("image", StringComparison.OrdinalIgnoreCase) ||
                    (tagNameSpan.Equals("input", StringComparison.OrdinalIgnoreCase) &&
                     IsInputTypeImage(attrsSpan)))
                {
                    inspected++;
                    bool isEmbed = tagNameSpan.Equals("embed", StringComparison.OrdinalIgnoreCase);
                    string knownImgTag = isEmbed ? "embed"
                        : tagNameSpan.Equals("image", StringComparison.OrdinalIgnoreCase) ? "image"
                        : "input";
                    DomElementAction embedOrImgAction = isEmbed
                        ? ResolveStricterMediaAction(policy.ImageAction, policy.VideoAction)
                        : policy.ImageAction;
                    WriteMediaElementAction(
                        span.Slice(i, tagEnd - i + 1),
                        tagEnd - i,
                        knownImgTag,
                        embedOrImgAction,
                        policy,
                        ref rented,
                        ref outPos,
                        ref blurred,
                        ref replaced,
                        ref removed);
                    i = tagEnd + 1;
                    continue;
                }

                // 4. Depth-balanced <svg>...</svg>
                if (tagNameSpan.Equals("svg", StringComparison.OrdinalIgnoreCase))
                {
                    if (policy.SvgAction == DomElementAction.Allow)
                    {
                        // Emit only <svg...> opening tag so nested <image>, <foreignObject>, and <style>
                        // are still inspected by the DOM filter instead of bypassed verbatim.
                        inspected++;
                        AppendSpan(span.Slice(i, tagEnd - i + 1), ref rented, ref outPos);
                        i = tagEnd + 1;
                        continue;
                    }

                    int elemEnd;
                    if (selfClosing)
                    {
                        elemEnd = tagEnd + 1;
                    }
                    else if ((unclosedTagMask & 1u) != 0u)
                    {
                        elemEnd = -1;
                    }
                    else
                    {
                        elemEnd = FindBalancedClosingTagEnd(span, tagEnd + 1, "svg");
                        if (elemEnd < 0) unclosedTagMask |= 1u;
                    }

                    if (elemEnd < 0)
                    {
                        // [SCR-20261222-06 / HIGH-63] Enforce configured action (RemoveElement/PlaceholderReplace/BlurCss) on unclosed <svg>.
                        inspected++;
                        WriteMediaElementAction(
                            span.Slice(i, tagEnd - i + 1),
                            tagEnd - i,
                            "svg",
                            policy.SvgAction,
                            policy,
                            ref rented,
                            ref outPos,
                            ref blurred,
                            ref replaced,
                            ref removed);
                        i = tagEnd + 1;
                        continue;
                    }

                    inspected++;
                    WriteMediaElementAction(
                        span.Slice(i, elemEnd - i),
                        tagEnd - i,
                        "svg",
                        policy.SvgAction,
                        policy,
                        ref rented,
                        ref outPos,
                        ref blurred,
                        ref replaced,
                        ref removed);
                    i = elemEnd;
                    continue;
                }

                // 5. Paired media elements: <picture>, <video>, <iframe>, <canvas>, <object>
                string? pairedTag = MatchPairedMediaTag(tagNameSpan);
                if (pairedTag is not null)
                {
                    bool isTarget = pairedTag != "iframe"
                        || policy.WhitelistOnlyMedia
                        || IsVideoIframeSpan(attrsSpan)
                        || (appliedIntensity >= MehadrinIframeIntensityThreshold && ContainsAsciiIgnoreCase(attrsSpan, "src"));
                    if (isTarget)
                    {
                        uint tagBit = pairedTag switch
                        {
                            "picture" => 2u,
                            "video" => 4u,
                            "iframe" => 8u,
                            "canvas" => 16u,
                            "object" => 32u,
                            _ => 0u
                        };

                        int elemEnd;
                        if (selfClosing)
                        {
                            elemEnd = tagEnd + 1;
                        }
                        else if (tagBit != 0u && (unclosedTagMask & tagBit) != 0u)
                        {
                            elemEnd = -1;
                        }
                        else
                        {
                            // [SCR-20261222-06 / HIGH-63] Per HTML5 spec, <iframe> content is raw text (first </iframe> closes it).
                            elemEnd = pairedTag == "iframe"
                                ? FindSimpleClosingTagEnd(span, tagEnd + 1, "iframe")
                                : FindBalancedClosingTagEnd(span, tagEnd + 1, pairedTag);
                            if (elemEnd < 0 && tagBit != 0u) unclosedTagMask |= tagBit;
                        }

                        DomElementAction action = ResolveActionForTag(pairedTag, policy);
                        if (elemEnd > i)
                        {
                            inspected++;
                            WriteMediaElementAction(
                                span.Slice(i, elemEnd - i),
                                tagEnd - i,
                                pairedTag,
                                action,
                                policy,
                                ref rented,
                                ref outPos,
                                ref blurred,
                                ref replaced,
                                ref removed);
                            i = elemEnd;
                            continue;
                        }

                        // [SCR-20261222-06 / HIGH-63] Preserve RemoveElement/PlaceholderReplace on unclosed paired media tags.
                        if (action != DomElementAction.Allow)
                        {
                            inspected++;
                            WriteMediaElementAction(
                                span.Slice(i, tagEnd - i + 1),
                                tagEnd - i,
                                pairedTag,
                                action,
                                policy,
                                ref rented,
                                ref outPos,
                                ref blurred,
                                ref replaced,
                                ref removed);
                            i = tagEnd + 1;
                            continue;
                        }
                    }
                }

                // Track insertion point immediately after opening <head...> for single-alloc CSP sheet injection.
                if (headInsertOutPos < 0 && tagNameSpan.Equals("head", StringComparison.OrdinalIgnoreCase))
                {
                    AppendSpan(span.Slice(i, tagEnd - i + 1), ref rented, ref outPos);
                    headInsertOutPos = outPos;
                    i = tagEnd + 1;
                    continue;
                }

                // 6. Void media elements: <img>, <source>
                string? voidTag = MatchVoidMediaTag(tagNameSpan);
                if (voidTag is not null)
                {
                    inspected++;
                    WriteMediaElementAction(
                        span.Slice(i, tagEnd - i + 1),
                        tagEnd - i,
                        voidTag,
                        policy.ImageAction,
                        policy,
                        ref rented,
                        ref outPos,
                        ref blurred,
                        ref replaced,
                        ref removed);
                    i = tagEnd + 1;
                    continue;
                }

                // 7. [SCR-20261222-06 / HIGH-64] Inline CSS background-image: url(...) inside style="..." (including entities/escapes/comments).
                ReadOnlySpan<char> fullTagSpan = span.Slice(i, tagEnd - i + 1);
                if (policy.CssBackgroundImageAction != DomElementAction.Allow &&
                    ContainsAsciiIgnoreCase(attrsSpan, "style") &&
                    (ContainsAsciiIgnoreCase(attrsSpan, "url") ||
                     ContainsAsciiIgnoreCase(attrsSpan, "image-set") ||
                     attrsSpan.IndexOf('&') >= 0 ||
                     attrsSpan.IndexOf('\\') >= 0 ||
                     attrsSpan.IndexOf("/*".AsSpan()) >= 0))
                {
                    WriteTagWithFilteredInlineBg(
                        fullTagSpan,
                        policy,
                        ref rented,
                        ref outPos,
                        ref inspected,
                        ref blurred,
                        ref replaced,
                        ref removed,
                        ref cssBgFiltered);
                }
                else
                {
                    AppendSpan(fullTagSpan, ref rented, ref outPos);
                }

                i = tagEnd + 1;
            }

            string resultHtml;
            if (blurred > 0 || replaced > 0)
            {
                string pageClassPrefix = GeneratePageClassPrefix();
                string blurClassName = pageClassPrefix + "-blur";
                string hideClassName = pageClassPrefix + "-hide";
                int insertPos = (uint)headInsertOutPos <= (uint)outPos ? headInsertOutPos : 0;
                resultHtml = CreateHtmlWithCspNonceStyleSheet(
                    rented, outPos, insertPos, cspNonce ??= GeneratePageNonce(), blurClassName, hideClassName, policy.BlurRadiusPx);
            }
            else
            {
                resultHtml = new string(rented, 0, outPos);
            }
            return new DomFilterResult(
                Html: resultHtml,
                ElementsInspected: inspected,
                ElementsBlurred: blurred,
                ElementsReplaced: replaced,
                ElementsRemoved: removed,
                CssBackgroundsFiltered: cssBgFiltered,
                AppliedIntensity: appliedIntensity,
                AppliedTier: appliedTier);
        }
        finally
        {
            ArrayPool<char>.Shared.Return(rented);
        }
    }

    /// <summary>
    /// Layer L0.5 Sub-DOM Block Fingerprinting (Magen 2.4 Fix 3):
    /// Splits HTML into semantic blocks (&lt;header&gt;, &lt;nav&gt;, &lt;footer&gt;, &lt;aside&gt;, &lt;article&gt;, &lt;section&gt;, &lt;p&gt;, &lt;div&gt;),
    /// skips blocks already cached as clean in <see cref="IDomBlockFingerprintCache"/>, flags any cached blocked block,
    /// and returns only the unseen text blocks that still require L2 TextScoringEngine / L4 DictaBERT scoring!
    /// </summary>
    public string ExtractUnseenBlocksForScoring(
        string html,
        byte activeIntensity,
        out int cachedCleanBlocksSkipped,
        out bool cachedBlockedBlockHit,
        out List<ulong> unseenBlockFingerprints)
    {
        cachedCleanBlocksSkipped = 0;
        cachedBlockedBlockHit = false;
        unseenBlockFingerprints = new List<ulong>(8);

        if (string.IsNullOrEmpty(html) || _blockCache is null)
            return html ?? string.Empty;

        ReadOnlySpan<char> span = html.AsSpan();
        var sb = new StringBuilder(Math.Min(span.Length, 4096));
        int i = 0;
        // O(1) short-circuit bitmask for unclosed block container tags (prevents O(N^2) rescanning).
        uint unclosedBlockMask = 0u;

        while (i < span.Length)
        {
            int relLt = span.Slice(i).IndexOf('<');
            if (relLt < 0)
            {
                sb.Append(span.Slice(i));
                break;
            }

            if (relLt > 0)
            {
                sb.Append(span.Slice(i, relLt));
                i += relLt;
            }

            if (StartsWithOrdinal(span, i, "<!--"))
            {
                i = FindHtmlCommentEnd(span, i);
                continue;
            }

            if (TryMatchRawTextElement(span, i, "script", out int rawEnd))
            {
                ReadOnlySpan<char> scriptBlock = span.Slice(i, rawEnd - i);
                if (ContainsAsciiIgnoreCase(scriptBlock, "application/json") ||
                    ContainsAsciiIgnoreCase(scriptBlock, "application/ld+json") ||
                    ContainsAsciiIgnoreCase(scriptBlock, "__NEXT_DATA__") ||
                    ContainsAsciiIgnoreCase(scriptBlock, "self.__next_f.push") ||
                    ContainsAsciiIgnoreCase(scriptBlock, "__next_f.push"))
                {
                    ExtractSpaJsonStrings(scriptBlock, sb);
                }
                i = rawEnd;
                continue;
            }
            if (TryMatchRawTextElement(span, i, "style", out rawEnd))
            {
                i = rawEnd;
                continue;
            }

            if (i + 1 < span.Length &&
                (span[i + 1] == '!' || span[i + 1] == '?' ||
                 (span[i + 1] == '/' && i + 2 < span.Length && !char.IsAsciiLetter(span[i + 2]) && !char.IsWhiteSpace(span[i + 2]))))
            {
                int gtRel = span.Slice(i + 1).IndexOf('>');
                if (gtRel < 0)
                    break;
                i = i + 1 + gtRel + 1;
                continue;
            }

            int tagEnd = FindTagCloseQuoteAware(span, i);
            if (tagEnd < 0)
                break;

            if (i + 1 < tagEnd && span[i + 1] != '/' && span[i + 1] != '!' && span[i + 1] != '?')
            {
                int nameStart = i + 1;
                int nameEnd = nameStart;
                while (nameEnd < tagEnd && IsTagNameChar(span[nameEnd]))
                    nameEnd++;

                string tagName = span.Slice(nameStart, nameEnd - nameStart).ToString();
                bool selfClosing = span[tagEnd - 1] == '/';

                if (!selfClosing && BlockContainerTags.Contains(tagName))
                {
                    uint blockBit = GetBlockContainerBit(tagName);
                    int closeEnd;
                    if (blockBit != 0u && (unclosedBlockMask & blockBit) != 0u)
                    {
                        closeEnd = -1;
                    }
                    else
                    {
                        closeEnd = FindBalancedClosingTagEnd(span, tagEnd + 1, tagName);
                        if (closeEnd < 0 && blockBit != 0u)
                            unclosedBlockMask |= blockBit;
                    }
                    if (closeEnd > tagEnd + 1)
                    {
                        int closeTagStart = span.Slice(tagEnd + 1, closeEnd - (tagEnd + 1))
                            .LastIndexOf('<');
                        ReadOnlySpan<char> inner = closeTagStart >= 0
                            ? span.Slice(tagEnd + 1, closeTagStart)
                            : span.Slice(tagEnd + 1, closeEnd - (tagEnd + 1));

                        if (inner.Length >= Constants.DomBlockMinFingerprintChars)
                        {
                            // SCR-20261225-15 (MED-88): Never fingerprint/cache media-only blocks (0 visible text)
                            // as "clean text blocks".
                            bool hasMediaTag = BlockContainsMediaElement(inner);
                            int beforeTextLen = sb.Length;
                            AppendStrippedAndDecodedBlock(inner, sb);
                            bool hasVisibleText = false;
                            for (int tv = beforeTextLen; tv < sb.Length; tv++)
                            {
                                if (!char.IsWhiteSpace(sb[tv])) { hasVisibleText = true; break; }
                            }

                            if (!hasMediaTag || hasVisibleText)
                            {
                                ulong fp = _blockCache.ComputeBlockFingerprint(inner);
                                if (fp != 0UL && _blockCache.TryGetVerdict(fp, activeIntensity, out var cachedDir))
                                {
                                    if (cachedDir == ActionDirective.Allow)
                                    {
                                        sb.Length = beforeTextLen;
                                        cachedCleanBlocksSkipped++;
                                        i = closeEnd;
                                        continue;
                                    }

                                    sb.Length = beforeTextLen;
                                    cachedBlockedBlockHit = true;
                                    return string.Empty;
                                }

                                if (fp != 0UL && unseenBlockFingerprints.Count < 2048)
                                    unseenBlockFingerprints.Add(fp);
                            }

                            sb.Append(' ');
                            i = closeEnd;
                            continue;
                        }
                    }
                }
            }

            i = tagEnd + 1;
        }

        return sb.ToString();
    }

    /// <summary>Records previously unseen DOM block fingerprints as clean in the L0.5 cache.</summary>
    public void RecordBlockFingerprints(
        IReadOnlyList<ulong> fingerprints,
        ActionDirective directive,
        byte activeIntensity)
    {
        if (_blockCache is null || fingerprints is null || fingerprints.Count == 0)
            return;

        for (int i = 0; i < fingerprints.Count; i++)
            _blockCache.RecordVerdict(fingerprints[i], directive, activeIntensity);
    }

    /// <summary>
    /// Quote-aware scan for the closing '&gt;' of an opening HTML tag (BUG-08 fix).
    /// Handles attributes like alt="a > b" or x-show="n > 0" without truncating mid-attribute.
    /// </summary>
    internal static int FindTagCloseQuoteAware(string s, int openBracketIdx) =>
        FindTagCloseQuoteAware(s.AsSpan(), openBracketIdx);

    /// <remarks>
    /// INSP-06 (What/How/Why): Caps quoted-attribute scanning to 4,096 characters and falls back to the
    /// first '>' seen after the opening quote so a single unclosed quote never disables DOM filtering for
    /// the remainder of the HTML document.
    /// </remarks>
    internal static int FindTagCloseQuoteAware(ReadOnlySpan<char> s, int openBracketIdx)
    {
        char quote = '\0';
        int quoteStart = -1;
        int firstGtInQuote = -1;
        for (int i = openBracketIdx + 1; i < s.Length; i++)
        {
            char c = s[i];
            if (quote != '\0')
            {
                if (c == quote)
                {
                    quote = '\0';
                    quoteStart = -1;
                    firstGtInQuote = -1;
                    continue;
                }
                if (c == '>' && firstGtInQuote < 0)
                    firstGtInQuote = i;
                if (i - quoteStart >= 4096)
                {
                    if (firstGtInQuote >= 0) return firstGtInQuote;
                    quote = '\0';
                }
                continue;
            }
            if (c is '"' or '\'')
            {
                quote = c;
                quoteStart = i;
                firstGtInQuote = -1;
                continue;
            }
            if (c == '>')
                return i;
        }
        return firstGtInQuote;
    }

    internal static bool IsVideoIframe(string attrs) =>
        !string.IsNullOrWhiteSpace(attrs) && IsVideoIframeSpan(attrs.AsSpan());

    private static bool IsVideoIframeSpan(ReadOnlySpan<char> attrs)
    {
        int i = 0;
        while (i < attrs.Length)
        {
            // Scan for src= or data-src=
            while (i < attrs.Length && !IsTagNameChar(attrs[i]))
                i++;
            int nameStart = i;
            while (i < attrs.Length && IsAttrNameChar(attrs[i]))
                i++;
            ReadOnlySpan<char> attrName = attrs.Slice(nameStart, i - nameStart);

            while (i < attrs.Length && char.IsWhiteSpace(attrs[i]))
                i++;

            if (i >= attrs.Length || attrs[i] != '=')
                continue;

            i++; // skip '='
            while (i < attrs.Length && char.IsWhiteSpace(attrs[i]))
                i++;

            if (i >= attrs.Length)
                break;

            ReadOnlySpan<char> val;
            if (attrs[i] is '"' or '\'')
            {
                char q = attrs[i++];
                int valStart = i;
                int relEnd = attrs.Slice(i).IndexOf(q);
                if (relEnd < 0)
                {
                    val = attrs.Slice(valStart);
                    i = attrs.Length;
                }
                else
                {
                    val = attrs.Slice(valStart, relEnd);
                    i = valStart + relEnd + 1;
                }
            }
            else
            {
                int valStart = i;
                while (i < attrs.Length && !char.IsWhiteSpace(attrs[i]) && attrs[i] != '>')
                    i++;
                val = attrs.Slice(valStart, i - valStart);
            }

            // [SCR-20261213-06] Inline HTML iframes (srcdoc) bypass network inspection entirely — always target.
            if (attrName.Equals("srcdoc", StringComparison.OrdinalIgnoreCase))
                return true;

            if (attrName.Equals("src", StringComparison.OrdinalIgnoreCase) ||
                attrName.Equals("data-src", StringComparison.OrdinalIgnoreCase) ||
                attrName.Equals("data-lazy-src", StringComparison.OrdinalIgnoreCase) ||
                attrName.Equals("data-original", StringComparison.OrdinalIgnoreCase))
            {
                ReadOnlySpan<char> trimmed = val.Trim();
                if (trimmed.IsEmpty)
                    continue;

                string decoded = trimmed.Contains('&')
                    ? System.Net.WebUtility.HtmlDecode(trimmed.ToString()).Trim()
                    : trimmed.ToString();
                // [SCR-20261222-06 / HIGH-64] Strip ASCII control chars (\t, \r, \n, \0..0x1f) browsers ignore in URLs.
                decoded = StripAsciiControlChars(decoded).Trim();
                if (decoded.Length == 0)
                    continue;

                // Inline data:, javascript:, or blob: iframe payloads bypass L1/L3 network inspection — always target.
                if (decoded.StartsWith("data:", StringComparison.OrdinalIgnoreCase) ||
                    decoded.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase) ||
                    decoded.StartsWith("blob:", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }

                string rawUrl = decoded.StartsWith("//", StringComparison.Ordinal)
                    ? "https:" + decoded
                    : decoded;

                if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out Uri? uri))
                    continue;

                string host = uri.Host.TrimEnd('.');
                for (int h = 0; h < VideoIframeHosts.Length; h++)
                {
                    string target = VideoIframeHosts[h];
                    if (host.Equals(target, StringComparison.OrdinalIgnoreCase) ||
                        host.EndsWith("." + target, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    private static void WriteMediaElementAction(
        ReadOnlySpan<char> fullElement,
        int openTagCloseRelIdx,
        string safeKnownTag,
        DomElementAction action,
        DomElementPolicy policy,
        ref char[] rented,
        ref int outPos,
        ref int blurred,
        ref int replaced,
        ref int removed)
    {
        switch (action)
        {
            case DomElementAction.Allow:
                AppendSpan(fullElement, ref rented, ref outPos);
                break;

            case DomElementAction.BlurCss:
                blurred++;
                WriteBlurredElement(fullElement, openTagCloseRelIdx, safeKnownTag, policy, ref rented, ref outPos);
                break;

            case DomElementAction.PlaceholderReplace:
                replaced++;
                AppendSpan("<span class=\"magen-placeholder\" data-magen-filtered=\"1\" data-magen-element=\"", ref rented, ref outPos);
                AppendSpan(safeKnownTag, ref rented, ref outPos);
                AppendSpan("\" data-magen-action=\"placeholder\" aria-label=\"Filtered by Magen\"></span>", ref rented, ref outPos);
                break;

            case DomElementAction.RemoveElement:
                removed++;
                break;

            default:
                AppendSpan(fullElement, ref rented, ref outPos);
                break;
        }
    }

    private static readonly string[] CachedBlurCssTable = BuildBlurCssTable();

    private static string[] BuildBlurCssTable()
    {
        var tbl = new string[65];
        for (int px = 0; px < tbl.Length; px++)
            tbl[px] = $"filter:blur({px}px)!important;";
        return tbl;
    }

    private static string GetCachedBlurCss(int blurRadiusPx) =>
        (uint)blurRadiusPx < (uint)CachedBlurCssTable.Length
            ? CachedBlurCssTable[blurRadiusPx]
            : $"filter:blur({blurRadiusPx}px)!important;";

    private static void WriteBlurredElement(
        ReadOnlySpan<char> fullElement,
        int closeIdx,
        string tag,
        DomElementPolicy policy,
        ref char[] rented,
        ref int outPos)
    {
        if (closeIdx < 0 || closeIdx >= fullElement.Length)
        {
            AppendSpan(fullElement, ref rented, ref outPos);
            return;
        }

        bool isSelfClosing = closeIdx > 0 && fullElement[closeIdx - 1] == '/';
        int attrEnd = isSelfClosing ? closeIdx - 1 : closeIdx;
        ReadOnlySpan<char> openHead = fullElement.Slice(0, attrEnd);
        ReadOnlySpan<char> tail = fullElement.Slice(attrEnd);

        // INSP-01: Append !important so page <style> rules cannot trivially strip inline blur.
        string blurCss = GetCachedBlurCss(policy.BlurRadiusPx);
        bool stripAutoplay = tag == "video" && policy.NeutralizeVideoAutoplay;
        bool stripPoster = tag == "video" && (policy.VideoAction != DomElementAction.Allow || policy.ImageAction != DomElementAction.Allow);
        bool stripLazy = policy.StripLazyImageAttributes && (tag == "img" || tag == "source" || tag == "picture");
        bool hasStyleAttr = false;
        bool hasMagenFiltered = false;

        // Scan opening tag attributes in-place, injecting blur into existing style="..." and stripping autoplay on video.
        int tagNameEnd = 1;
        while (tagNameEnd < openHead.Length && IsTagNameChar(openHead[tagNameEnd]))
            tagNameEnd++;

        AppendSpan(openHead.Slice(0, tagNameEnd), ref rented, ref outPos);
        int i = tagNameEnd;

        while (i < openHead.Length)
        {
            int wsStart = i;
            while (i < openHead.Length && char.IsWhiteSpace(openHead[i]))
                i++;

            if (i >= openHead.Length)
            {
                AppendSpan(openHead.Slice(wsStart, i - wsStart), ref rented, ref outPos);
                break;
            }

            int attrStart = i;
            while (i < openHead.Length && IsAttrNameChar(openHead[i]))
                i++;
            ReadOnlySpan<char> attrName = openHead.Slice(attrStart, i - attrStart);

            int afterName = i;
            while (i < openHead.Length && char.IsWhiteSpace(openHead[i]))
                i++;

            bool hasEquals = i < openHead.Length && openHead[i] == '=';
            int valStart = -1;
            int valEnd = -1;
            char quote = '\0';

            if (hasEquals)
            {
                i++; // '='
                while (i < openHead.Length && char.IsWhiteSpace(openHead[i]))
                    i++;
                if (i < openHead.Length && (openHead[i] is '"' or '\''))
                {
                    quote = openHead[i++];
                    valStart = i;
                    int relQ = openHead.Slice(i).IndexOf(quote);
                    if (relQ < 0)
                    {
                        valEnd = openHead.Length;
                        i = openHead.Length;
                    }
                    else
                    {
                        valEnd = i + relQ;
                        i = valEnd + 1;
                    }
                }
                else
                {
                    valStart = i;
                    while (i < openHead.Length && !char.IsWhiteSpace(openHead[i]))
                        i++;
                    valEnd = i;
                }
            }
            else
            {
                i = afterName;
                // SCR-20261213-01 (F-047): Always make forward progress on malformed non-attribute
                // characters (e.g., stray '/', '"', '!') to prevent an infinite loop DoS.
                if (i == attrStart && i < openHead.Length)
                    i++;
            }

            if (attrName.Equals("data-magen-filtered", StringComparison.OrdinalIgnoreCase))
                hasMagenFiltered = true;

            if ((stripAutoplay && attrName.Equals("autoplay", StringComparison.OrdinalIgnoreCase)) ||
                (stripPoster && attrName.Equals("poster", StringComparison.OrdinalIgnoreCase)) ||
                (stripLazy && IsLazyImageAttribute(attrName)))
            {
                // Skip autoplay/poster/lazy-image attribute + its leading whitespace.
                continue;
            }

            if (!hasStyleAttr && hasEquals && attrName.Equals("style", StringComparison.OrdinalIgnoreCase))
            {
                hasStyleAttr = true;
                ReadOnlySpan<char> existingStyle = openHead.Slice(valStart, valEnd - valStart).Trim();
                bool hasUnclosedStyleComment =
                    existingStyle.LastIndexOf("/*".AsSpan()) > existingStyle.LastIndexOf("*/".AsSpan());
                if (quote != '\0')
                {
                    AppendSpan(openHead.Slice(wsStart, valStart - wsStart), ref rented, ref outPos);
                    if (!existingStyle.IsEmpty)
                    {
                        AppendSpan(existingStyle, ref rented, ref outPos);
                        if (hasUnclosedStyleComment)
                            AppendSpan("*/".AsSpan(), ref rented, ref outPos);
                        if (existingStyle[^1] != ';')
                            AppendChar(';', ref rented, ref outPos);
                    }
                    AppendSpan(blurCss, ref rented, ref outPos);
                    AppendChar(quote, ref rented, ref outPos);
                }
                else
                {
                    // SCR-20261213-01 (F-048): Rewrite unquoted style=... into a properly quoted
                    // single style attribute so blurCss is never ignored as a duplicate style attr.
                    AppendSpan(openHead.Slice(wsStart, afterName - wsStart), ref rented, ref outPos);
                    AppendSpan("=\"", ref rented, ref outPos);
                    if (!existingStyle.IsEmpty)
                    {
                        AppendSpan(existingStyle, ref rented, ref outPos);
                        if (hasUnclosedStyleComment)
                            AppendSpan("*/".AsSpan(), ref rented, ref outPos);
                        if (existingStyle[^1] != ';')
                            AppendChar(';', ref rented, ref outPos);
                    }
                    AppendSpan(blurCss, ref rented, ref outPos);
                    AppendChar('"', ref rented, ref outPos);
                }
                continue;
            }

            AppendSpan(openHead.Slice(wsStart, i - wsStart), ref rented, ref outPos);
        }

        if (!hasStyleAttr)
        {
            AppendSpan(" style=\"", ref rented, ref outPos);
            AppendSpan(blurCss, ref rented, ref outPos);
            AppendChar('"', ref rented, ref outPos);
        }

        if (!hasMagenFiltered)
        {
            AppendSpan(" data-magen-filtered=\"1\" data-magen-action=\"blur\"", ref rented, ref outPos);
        }

        AppendSpan(tail, ref rented, ref outPos);
    }

    private static void WriteTagWithFilteredInlineBg(
        ReadOnlySpan<char> fullTag,
        DomElementPolicy policy,
        ref char[] rented,
        ref int outPos,
        ref int inspected,
        ref int blurred,
        ref int replaced,
        ref int removed,
        ref int cssBgFiltered)
    {
        bool tagBlurred = false;
        bool hasMagenFiltered = ContainsAsciiIgnoreCase(fullTag, "data-magen-filtered");
        int i = 0;
        while (i < fullTag.Length)
        {
            int stylePos = IndexOfStyleAttr(fullTag, i, out int valStart, out int valEnd, out char quote);
            if (stylePos < 0)
            {
                ReadOnlySpan<char> tail = fullTag.Slice(i);
                if (tagBlurred && !hasMagenFiltered && !tail.IsEmpty && tail[^1] == '>')
                {
                    int closePos = tail.Length >= 2 && tail[^2] == '/' ? tail.Length - 2 : tail.Length - 1;
                    AppendSpan(tail.Slice(0, closePos), ref rented, ref outPos);
                    AppendSpan(" data-magen-filtered=\"1\" data-magen-action=\"blur\"", ref rented, ref outPos);
                    AppendSpan(tail.Slice(closePos), ref rented, ref outPos);
                }
                else
                {
                    AppendSpan(tail, ref rented, ref outPos);
                }
                break;
            }

            ReadOnlySpan<char> styleVal = fullTag.Slice(valStart, valEnd - valStart);
            if (!HasCssBackgroundUrl(styleVal))
            {
                int afterAttr = quote != '\0' ? Math.Min(fullTag.Length, valEnd + 1) : valEnd;
                AppendSpan(fullTag.Slice(i, afterAttr - i), ref rented, ref outPos);
                i = afterAttr;
                continue;
            }

            inspected++;
            cssBgFiltered++;

            // Copy everything up to the opening quote of style="..."
            AppendSpan(fullTag.Slice(i, valStart - i), ref rented, ref outPos);

            switch (policy.CssBackgroundImageAction)
            {
                case DomElementAction.BlurCss:
                {
                    blurred++;
                    tagBlurred = true;
                    ReadOnlySpan<char> trimmed = styleVal.Trim();
                    if (!trimmed.IsEmpty)
                    {
                        AppendSpan(trimmed, ref rented, ref outPos);
                        int lastOpenComment = trimmed.LastIndexOf("/*".AsSpan());
                        if (lastOpenComment >= 0 && trimmed.Slice(lastOpenComment + 2).IndexOf("*/".AsSpan()) < 0)
                            AppendSpan("*/", ref rented, ref outPos);
                        if (trimmed[^1] != ';')
                            AppendChar(';', ref rented, ref outPos);
                    }
                    AppendSpan(GetCachedBlurCss(policy.BlurRadiusPx), ref rented, ref outPos);
                    break;
                }
                case DomElementAction.PlaceholderReplace:
                {
                    replaced++;
                    WriteCssBgReplacedWithNone(styleVal, ref rented, ref outPos);
                    break;
                }
                case DomElementAction.RemoveElement:
                {
                    removed++;
                    WriteCssBgDeclsRemoved(styleVal, ref rented, ref outPos);
                    break;
                }
                default:
                    AppendSpan(styleVal, ref rented, ref outPos);
                    break;
            }

            if (quote != '\0')
                AppendChar(quote, ref rented, ref outPos);
            i = quote != '\0' ? Math.Min(fullTag.Length, valEnd + 1) : valEnd;
        }
    }

    /// <summary>
    /// [SCR-20261222-06 / HIGH-64] Quote-aware attribute walker that locates real style="..." attributes
    /// without false matches inside preceding quoted attribute values (e.g., data-x="style=...").
    /// </summary>
    private static int IndexOfStyleAttr(
        ReadOnlySpan<char> tag,
        int startIndex,
        out int valStart,
        out int valEnd,
        out char quote)
    {
        valStart = -1;
        valEnd = -1;
        quote = '\0';

        int i = 0;
        if (i < tag.Length && tag[i] == '<')
        {
            i++;
            while (i < tag.Length && IsTagNameChar(tag[i])) i++;
        }

        int endLimit = tag.Length;
        if (endLimit > 0 && tag[endLimit - 1] == '>') endLimit--;
        if (endLimit > 0 && tag[endLimit - 1] == '/') endLimit--;

        while (i < endLimit)
        {
            while (i < endLimit && char.IsWhiteSpace(tag[i])) i++;
            if (i >= endLimit) break;

            int attrStart = i;
            while (i < endLimit && IsAttrNameChar(tag[i])) i++;
            ReadOnlySpan<char> attrName = tag.Slice(attrStart, i - attrStart);

            if (attrName.IsEmpty)
            {
                i++;
                continue;
            }

            while (i < endLimit && char.IsWhiteSpace(tag[i])) i++;
            if (i >= endLimit || tag[i] != '=')
                continue;

            i++; // '='
            while (i < endLimit && char.IsWhiteSpace(tag[i])) i++;
            if (i >= endLimit) break;

            int curValStart;
            int curValEnd;
            char curQuote = '\0';
            if (tag[i] is '"' or '\'')
            {
                curQuote = tag[i++];
                curValStart = i;
                int relClose = tag.Slice(i, endLimit - i).IndexOf(curQuote);
                if (relClose < 0)
                    return -1;
                curValEnd = i + relClose;
                i = curValEnd + 1;
            }
            else
            {
                curValStart = i;
                while (i < endLimit && !char.IsWhiteSpace(tag[i])) i++;
                curValEnd = i;
            }

            if (attrStart >= startIndex && attrName.Equals("style", StringComparison.OrdinalIgnoreCase))
            {
                valStart = curValStart;
                valEnd = curValEnd;
                quote = curQuote;
                return attrStart;
            }
        }

        return -1;
    }

    /// <summary>
    /// Quote- and parenthesis-aware CSS declaration terminator scan (INSP-01).
    /// Prevents semicolons inside <c>url('data:image/jpeg;base64,...')</c> from splitting the declaration.
    /// </summary>
    private static int IndexOfCssDeclEnd(ReadOnlySpan<char> span)
    {
        char quote = '\0';
        int parenDepth = 0;
        for (int i = 0; i < span.Length; i++)
        {
            char c = span[i];
            if (quote != '\0')
            {
                if (c == '\\' && i + 1 < span.Length) { i++; continue; }
                if (c == quote) quote = '\0';
                continue;
            }
            if (c is '"' or '\'') { quote = c; continue; }
            if (c == '(') { parenDepth++; continue; }
            if (c == ')' && parenDepth > 0) { parenDepth--; continue; }
            if (c == ';' && parenDepth == 0) return i;
        }
        return -1;
    }

    private static bool HasCssBackgroundUrl(ReadOnlySpan<char> styleVal)
    {
        ReadOnlySpan<char> effective = styleVal;
        string? normalized = null;
        if (styleVal.IndexOf('&') >= 0 || styleVal.IndexOf('\\') >= 0 || styleVal.IndexOf("/*".AsSpan()) >= 0)
        {
            normalized = NormalizeCssForInspection(styleVal, decodeHtmlEntities: true);
            effective = normalized.AsSpan();
        }
        int pos = 0;
        while (pos < effective.Length)
        {
            int semi = IndexOfCssDeclEnd(effective.Slice(pos));
            ReadOnlySpan<char> decl = semi < 0 ? effective.Slice(pos) : effective.Slice(pos, semi);
            if (IsBackgroundUrlDecl(decl))
                return true;
            if (semi < 0) break;
            pos += semi + 1;
        }
        return false;
    }

    private static bool IsImageBearingCssProperty(ReadOnlySpan<char> prop) =>
        prop.Equals("background", StringComparison.OrdinalIgnoreCase) ||
        prop.Equals("background-image", StringComparison.OrdinalIgnoreCase) ||
        prop.Equals("mask", StringComparison.OrdinalIgnoreCase) ||
        prop.Equals("mask-image", StringComparison.OrdinalIgnoreCase) ||
        prop.Equals("-webkit-mask", StringComparison.OrdinalIgnoreCase) ||
        prop.Equals("-webkit-mask-image", StringComparison.OrdinalIgnoreCase) ||
        prop.Equals("list-style", StringComparison.OrdinalIgnoreCase) ||
        prop.Equals("list-style-image", StringComparison.OrdinalIgnoreCase) ||
        prop.Equals("content", StringComparison.OrdinalIgnoreCase) ||
        prop.Equals("border-image", StringComparison.OrdinalIgnoreCase) ||
        prop.Equals("border-image-source", StringComparison.OrdinalIgnoreCase);

    private static int FindCssFunctionCloseParen(ReadOnlySpan<char> s, int openParenIdx)
    {
        int depth = 1;
        char quote = '\0';
        for (int i = openParenIdx + 1; i < s.Length; i++)
        {
            char c = s[i];
            if (quote != '\0')
            {
                if (c == '\\' && i + 1 < s.Length) { i++; continue; }
                if (c == quote) quote = '\0';
                continue;
            }
            if (c is '"' or '\'') { quote = c; continue; }
            if (c == '(') { depth++; continue; }
            if (c == ')')
            {
                depth--;
                if (depth == 0) return i;
            }
        }
        return -1;
    }
    private static bool IsBackgroundUrlDecl(ReadOnlySpan<char> decl)
    {
        int colon = decl.IndexOf(':');
        if (colon < 0) return false;
        ReadOnlySpan<char> prop = decl.Slice(0, colon).Trim();
        if (!IsImageBearingCssProperty(prop))
            return false;

        ReadOnlySpan<char> val = decl.Slice(colon + 1);
        int imgSearch = 0;
        while (imgSearch < val.Length)
        {
            int rel = IndexOfAsciiIgnoreCase(val.Slice(imgSearch), "image-set");
            if (rel < 0) break;
            int ps = imgSearch + rel + 9;
            while (ps < val.Length && char.IsWhiteSpace(val[ps])) ps++;
            if (ps < val.Length && val[ps] == '(' && FindCssFunctionCloseParen(val, ps) >= 0)
                return true;
            imgSearch = ps;
        }

        int urlSearch = 0;
        while (urlSearch < val.Length)
        {
            int rel = IndexOfAsciiIgnoreCase(val.Slice(urlSearch), "url");
            if (rel < 0) break;
            int p = urlSearch + rel + 3;
            while (p < val.Length && char.IsWhiteSpace(val[p])) p++;
            if (p < val.Length && val[p] == '(' && FindCssFunctionCloseParen(val, p) >= 0)
                return true;
            urlSearch = p;
        }
        return false;
    }

    private static void AppendHtmlAttrEncodedSpan(ReadOnlySpan<char> s, ref char[] rented, ref int outPos)
    {
        for (int k = 0; k < s.Length; k++)
        {
            char c = s[k];
            switch (c)
            {
                case '&': AppendSpan("&amp;", ref rented, ref outPos); break;
                case '"': AppendSpan("&quot;", ref rented, ref outPos); break;
                case '\'': AppendSpan("&#39;", ref rented, ref outPos); break;
                case '<': AppendSpan("&lt;", ref rented, ref outPos); break;
                case '>': AppendSpan("&gt;", ref rented, ref outPos); break;
                default: AppendChar(c, ref rented, ref outPos); break;
            }
        }
    }

    private static void WriteCssBgReplacedWithNone(ReadOnlySpan<char> styleVal, ref char[] rented, ref int outPos)
    {
        bool needsDecode = styleVal.IndexOf('&') >= 0 || styleVal.IndexOf('\\') >= 0 || styleVal.IndexOf("/*".AsSpan()) >= 0;
        string? normalized = needsDecode
            ? NormalizeCssForInspection(styleVal, decodeHtmlEntities: true)
            : null;
        if (normalized is not null)
        {
            char[] tmp = ArrayPool<char>.Shared.Rent(Math.Max(256, normalized.Length + 64));
            try
            {
                int tmpPos = 0;
                WriteCssBgReplacedWithNoneCore(normalized.AsSpan(), ref tmp, ref tmpPos);
                AppendHtmlAttrEncodedSpan(tmp.AsSpan(0, tmpPos), ref rented, ref outPos);
            }
            finally
            {
                ArrayPool<char>.Shared.Return(tmp);
            }
            return;
        }
        WriteCssBgReplacedWithNoneCore(styleVal, ref rented, ref outPos);
    }

    private static void WriteCssBgReplacedWithNoneCore(ReadOnlySpan<char> styleVal, ref char[] rented, ref int outPos)
    {
        int pos = 0;
        while (pos < styleVal.Length)
        {
            int semi = IndexOfCssDeclEnd(styleVal.Slice(pos));
            ReadOnlySpan<char> decl = semi < 0 ? styleVal.Slice(pos) : styleVal.Slice(pos, semi);
            if (IsBackgroundUrlDecl(decl))
            {
                // INSP-01 + Wave43: Neutralize ALL url(...) and image-set(...) occurrences (quote & nested-paren aware).
                int cursor = 0;
                while (cursor < decl.Length)
                {
                    int relUrl = IndexOfAsciiIgnoreCase(decl.Slice(cursor), "url");
                    int relImgSet = IndexOfAsciiIgnoreCase(decl.Slice(cursor), "image-set");
                    int relHit;
                    int tokenLen;
                    if (relUrl < 0 && relImgSet < 0)
                    {
                        AppendSpan(decl.Slice(cursor), ref rented, ref outPos);
                        break;
                    }
                    if (relImgSet >= 0 && (relUrl < 0 || relImgSet < relUrl))
                    {
                        relHit = relImgSet;
                        tokenLen = 9;
                    }
                    else
                    {
                        relHit = relUrl;
                        tokenLen = 3;
                    }

                    int fnIdx = cursor + relHit;
                    int p = fnIdx + tokenLen;
                    while (p < decl.Length && char.IsWhiteSpace(decl[p])) p++;
                    if (p >= decl.Length || decl[p] != '(')
                    {
                        AppendSpan(decl.Slice(cursor, p - cursor), ref rented, ref outPos);
                        cursor = p;
                        continue;
                    }
                    int closeParen = FindCssFunctionCloseParen(decl, p);
                    if (closeParen < 0)
                    {
                        AppendSpan(decl.Slice(cursor), ref rented, ref outPos);
                        break;
                    }
                    AppendSpan(decl.Slice(cursor, fnIdx - cursor), ref rented, ref outPos);
                    AppendSpan("none", ref rented, ref outPos);
                    cursor = closeParen + 1;
                }
            }
            else
            {
                AppendSpan(decl, ref rented, ref outPos);
            }

            if (semi < 0) break;
            AppendChar(';', ref rented, ref outPos);
            pos += semi + 1;
        }
    }

    private static void WriteCssBgDeclsRemoved(ReadOnlySpan<char> styleVal, ref char[] rented, ref int outPos)
    {
        bool needsDecode = styleVal.IndexOf('&') >= 0 || styleVal.IndexOf('\\') >= 0 || styleVal.IndexOf("/*".AsSpan()) >= 0;
        string? normalized = needsDecode
            ? NormalizeCssForInspection(styleVal, decodeHtmlEntities: true)
            : null;
        if (normalized is not null)
        {
            char[] tmp = ArrayPool<char>.Shared.Rent(Math.Max(256, normalized.Length + 64));
            try
            {
                int tmpPos = 0;
                WriteCssBgDeclsRemovedCore(normalized.AsSpan(), ref tmp, ref tmpPos);
                AppendHtmlAttrEncodedSpan(tmp.AsSpan(0, tmpPos), ref rented, ref outPos);
            }
            finally
            {
                ArrayPool<char>.Shared.Return(tmp);
            }
            return;
        }
        WriteCssBgDeclsRemovedCore(styleVal, ref rented, ref outPos);
    }

    private static void WriteCssBgDeclsRemovedCore(ReadOnlySpan<char> styleVal, ref char[] rented, ref int outPos)
    {
        int startOut = outPos;
        int pos = 0;
        while (pos < styleVal.Length)
        {
            int semi = IndexOfCssDeclEnd(styleVal.Slice(pos));
            ReadOnlySpan<char> decl = semi < 0 ? styleVal.Slice(pos) : styleVal.Slice(pos, semi);
            if (!IsBackgroundUrlDecl(decl))
            {
                AppendSpan(decl, ref rented, ref outPos);
                if (semi >= 0)
                    AppendChar(';', ref rented, ref outPos);
            }
            if (semi < 0) break;
            pos += semi + 1;
        }

        // Trim leading/trailing whitespace of the stripped style value in-place.
        while (outPos > startOut && char.IsWhiteSpace(rented[outPos - 1]))
            outPos--;
        int trimLead = startOut;
        while (trimLead < outPos && char.IsWhiteSpace(rented[trimLead]))
            trimLead++;
        if (trimLead > startOut)
        {
            int len = outPos - trimLead;
            Array.Copy(rented, trimLead, rented, startOut, len);
            outPos = startOut + len;
        }
    }

    private static bool TryMatchRawTextElement(ReadOnlySpan<char> html, int idx, string tagName, out int endIdx)
    {
        endIdx = -1;
        if (idx + 1 + tagName.Length >= html.Length)
            return false;

        if (!html.Slice(idx + 1, tagName.Length).Equals(tagName, StringComparison.OrdinalIgnoreCase))
            return false;

        char after = html[idx + 1 + tagName.Length];
        if (!char.IsWhiteSpace(after) && after != '>' && after != '/')
            return false;

        int openClose = FindTagCloseQuoteAware(html, idx);
        if (openClose < 0)
            return false;

        if (html[openClose - 1] == '/')
        {
            endIdx = openClose + 1;
            return true;
        }

        string closeNeedle = "</" + tagName;
        int search = openClose + 1;
        while (search < html.Length)
        {
            int rel = IndexOfAsciiIgnoreCase(html.Slice(search), closeNeedle);
            if (rel < 0)
            {
                endIdx = html.Length;
                return true;
            }
            int closePos = search + rel;
            int afterName = closePos + closeNeedle.Length;
            if (afterName < html.Length && (html[afterName] == '>' || html[afterName] == '/' || char.IsWhiteSpace(html[afterName])))
            {
                int gtRel = html.Slice(afterName).IndexOf('>');
                if (gtRel < 0)
                {
                    endIdx = html.Length;
                    return true;
                }
                endIdx = afterName + gtRel + 1;
                return true;
            }
            search = afterName;
        }

        endIdx = html.Length;
        return true;
    }

    private static uint GetBlockContainerBit(string tagName)
    {
        if (tagName.Equals("header", StringComparison.OrdinalIgnoreCase)) return 1u;
        if (tagName.Equals("nav", StringComparison.OrdinalIgnoreCase)) return 2u;
        if (tagName.Equals("footer", StringComparison.OrdinalIgnoreCase)) return 4u;
        if (tagName.Equals("aside", StringComparison.OrdinalIgnoreCase)) return 8u;
        if (tagName.Equals("article", StringComparison.OrdinalIgnoreCase)) return 16u;
        if (tagName.Equals("section", StringComparison.OrdinalIgnoreCase)) return 32u;
        if (tagName.Equals("p", StringComparison.OrdinalIgnoreCase)) return 64u;
        if (tagName.Equals("div", StringComparison.OrdinalIgnoreCase)) return 128u;
        return 0u;
    }

    internal static bool IsInputTypeImage(ReadOnlySpan<char> attrs)
    {
        int i = 0;
        while (i < attrs.Length)
        {
            while (i < attrs.Length && !IsTagNameChar(attrs[i]))
                i++;
            int nameStart = i;
            while (i < attrs.Length && IsAttrNameChar(attrs[i]))
                i++;
            ReadOnlySpan<char> attrName = attrs.Slice(nameStart, i - nameStart);

            while (i < attrs.Length && char.IsWhiteSpace(attrs[i]))
                i++;
            if (i >= attrs.Length || attrs[i] != '=')
                continue;

            i++; // skip '='
            while (i < attrs.Length && char.IsWhiteSpace(attrs[i]))
                i++;
            if (i >= attrs.Length)
                break;

            ReadOnlySpan<char> val;
            if (attrs[i] is '"' or '\'')
            {
                char q = attrs[i++];
                int valStart = i;
                int relEnd = attrs.Slice(i).IndexOf(q);
                if (relEnd < 0)
                {
                    val = attrs.Slice(valStart);
                    i = attrs.Length;
                }
                else
                {
                    val = attrs.Slice(valStart, relEnd);
                    i = valStart + relEnd + 1;
                }
            }
            else
            {
                int valStart = i;
                while (i < attrs.Length && !char.IsWhiteSpace(attrs[i]) && attrs[i] != '>' && attrs[i] != '/')
                    i++;
                val = attrs.Slice(valStart, i - valStart);
            }

            if (attrName.Equals("type", StringComparison.OrdinalIgnoreCase))
                return val.Trim().Equals("image", StringComparison.OrdinalIgnoreCase);
        }
        return false;
    }

    private static int FindNextClosingTag(ReadOnlySpan<char> html, int startIndex, string closeNeedle, out int closeEnd)
    {
        closeEnd = -1;
        int search = startIndex;
        while (search < html.Length)
        {
            int rel = IndexOfAsciiIgnoreCase(html.Slice(search), closeNeedle);
            if (rel < 0)
                return -1;

            int closePos = search + rel;
            int p = closePos + closeNeedle.Length;
            while (p < html.Length && char.IsWhiteSpace(html[p])) p++;
            // Only match exact closing tag (whitespace-only between </tagName and '>'),
            // so </pre> NEVER closes <p> and </dividend> NEVER closes <div>.
            if (p < html.Length && html[p] == '>')
            {
                closeEnd = p + 1;
                return closePos;
            }

            search = p;
        }
        return -1;
    }

    private static int FindHtmlCommentEnd(ReadOnlySpan<char> span, int commentStart)
    {
        if (commentStart + 4 < span.Length && span[commentStart + 4] == '>')
            return commentStart + 5;
        if (commentStart + 5 < span.Length && span[commentStart + 4] == '-' && span[commentStart + 5] == '>')
            return commentStart + 6;
        int search = commentStart + 4;
        if (search >= span.Length) return span.Length;
        ReadOnlySpan<char> tail = span.Slice(search);
        int relStd = tail.IndexOf("-->", StringComparison.Ordinal);
        int relBang = tail.IndexOf("--!>", StringComparison.Ordinal);
        if (relStd < 0 && relBang < 0) return span.Length;
        if (relStd >= 0 && (relBang < 0 || relStd <= relBang))
            return search + relStd + 3;
        return search + relBang + 4;
    }

    private static int FindBalancedClosingTagEnd(ReadOnlySpan<char> html, int startAfterOpenTag, string tagName)
    {
        int depth = 1;
        int scan = startAfterOpenTag;
        int tagLen = tagName.Length;

        // Strictly O(N) tag-scoped scan: body-text apostrophes NEVER disable tag matching,
        // while attribute strings inside other tags are skipped quote-aware and HTML comments are skipped.
        while (scan < html.Length && depth > 0)
        {
            int relLt = html.Slice(scan).IndexOf('<');
            if (relLt < 0)
                return -1;

            int lt = scan + relLt;
            if (lt + 1 >= html.Length)
                return -1;

            // Skip HTML comments <!-- ... --> / <!-- ... --!>
            if (StartsWithOrdinal(html, lt, "<!--"))
            {
                scan = FindHtmlCommentEnd(html, lt);
                continue;
            }

            // [SCR-20261222-06 / HIGH-63] Skip raw-text <script>/<style> blocks so closing tags in JS/CSS strings never close outer elements.
            if (!tagName.Equals("script", StringComparison.OrdinalIgnoreCase) &&
                TryMatchRawTextElement(html, lt, "script", out int skipScriptEnd))
            {
                scan = skipScriptEnd;
                continue;
            }
            if (!tagName.Equals("style", StringComparison.OrdinalIgnoreCase) &&
                TryMatchRawTextElement(html, lt, "style", out int skipStyleEnd))
            {
                scan = skipStyleEnd;
                continue;
            }

            char next = html[lt + 1];
            if (next == '/')
            {
                int nameStart = lt + 2;
                if (nameStart + tagLen < html.Length &&
                    html.Slice(nameStart, tagLen).Equals(tagName, StringComparison.OrdinalIgnoreCase))
                {
                    int p = nameStart + tagLen;
                    while (p < html.Length && char.IsWhiteSpace(html[p])) p++;
                    if (p < html.Length && html[p] == '>')
                    {
                        depth--;
                        scan = p + 1;
                        if (depth == 0)
                            return scan;
                        continue;
                    }
                }
                scan = lt + 2;
                continue;
            }

            if (lt + 1 + tagLen < html.Length &&
                html.Slice(lt + 1, tagLen).Equals(tagName, StringComparison.OrdinalIgnoreCase))
            {
                char after = html[lt + 1 + tagLen];
                if (char.IsWhiteSpace(after) || after is '>' or '/')
                {
                    int innerClose = FindTagCloseQuoteAware(html, lt);
                    if (innerClose < 0) return -1;
                    if (html[innerClose - 1] != '/')
                        depth++;
                    scan = innerClose + 1;
                    continue;
                }
            }

            // Advance past any other valid opening tag quote-aware so </tagName> inside its attributes is ignored
            if (IsTagNameChar(next))
            {
                int otherClose = FindTagCloseQuoteAware(html, lt);
                if (otherClose > lt)
                {
                    scan = otherClose + 1;
                    continue;
                }
            }

            scan = lt + 1;
        }

        return -1;
    }

    private static int FindSimpleClosingTagEnd(ReadOnlySpan<char> html, int startAfterOpenTag, string tagName)
    {
        string closeNeedle = "</" + tagName;
        int scan = startAfterOpenTag;
        while (scan < html.Length)
        {
            int rel = IndexOfAsciiIgnoreCase(html.Slice(scan), closeNeedle);
            if (rel < 0)
                return -1;

            int closePos = scan + rel;
            int p = closePos + closeNeedle.Length;
            while (p < html.Length && char.IsWhiteSpace(html[p])) p++;
            if (p < html.Length && html[p] == '>')
                return p + 1;

            scan = p;
        }
        return -1;
    }

    private static int FindTagStartSpan(ReadOnlySpan<char> html, int startIndex, string tagName)
    {
        int idx = startIndex;
        while (idx < html.Length)
        {
            int rel = html.Slice(idx).IndexOf('<');
            if (rel < 0) return -1;
            int lt = idx + rel;
            if (lt + 1 + tagName.Length >= html.Length)
                return -1;

            if (html.Slice(lt + 1, tagName.Length).Equals(tagName, StringComparison.OrdinalIgnoreCase))
            {
                char after = html[lt + 1 + tagName.Length];
                if (char.IsWhiteSpace(after) || after is '>' or '/')
                    return lt;
            }
            idx = lt + 1;
        }
        return -1;
    }

    private static string? MatchPairedMediaTag(ReadOnlySpan<char> tagName)
    {
        if (tagName.Equals("picture", StringComparison.OrdinalIgnoreCase)) return "picture";
        if (tagName.Equals("video", StringComparison.OrdinalIgnoreCase)) return "video";
        if (tagName.Equals("iframe", StringComparison.OrdinalIgnoreCase)) return "iframe";
        if (tagName.Equals("canvas", StringComparison.OrdinalIgnoreCase)) return "canvas";
        if (tagName.Equals("object", StringComparison.OrdinalIgnoreCase)) return "object";
        return null;
    }

    private static string? MatchVoidMediaTag(ReadOnlySpan<char> tagName)
    {
        if (tagName.Equals("img", StringComparison.OrdinalIgnoreCase)) return "img";
        if (tagName.Equals("source", StringComparison.OrdinalIgnoreCase)) return "source";
        return null;
    }

    private static DomElementAction ResolveStricterMediaAction(DomElementAction a, DomElementAction b) =>
        (DomElementAction)Math.Max((int)a, (int)b);

    private static DomElementAction ResolveActionForTag(string tag, DomElementPolicy policy) =>
        tag switch
        {
            "picture" => policy.ImageAction,
            "video" => policy.VideoAction,
            "iframe" => policy.VideoIframeAction,
            "svg" => policy.SvgAction,
            "canvas" => policy.CanvasAction,
            "object" => ResolveStricterMediaAction(policy.ImageAction, policy.VideoAction),
            "embed" => ResolveStricterMediaAction(policy.ImageAction, policy.VideoAction),
            _ => policy.ImageAction,
        };

    private static bool StartsWithOrdinal(ReadOnlySpan<char> s, int idx, string prefix) =>
        idx + prefix.Length <= s.Length && s.Slice(idx, prefix.Length).Equals(prefix, StringComparison.Ordinal);

    private static bool ContainsAsciiIgnoreCase(ReadOnlySpan<char> haystack, string needle) =>
        IndexOfAsciiIgnoreCase(haystack, needle) >= 0;

    private static int IndexOfAsciiIgnoreCase(ReadOnlySpan<char> haystack, string needle) =>
        haystack.IndexOf(needle.AsSpan(), StringComparison.OrdinalIgnoreCase);

    private static bool IsTagNameChar(char c) =>
        char.IsAsciiLetterOrDigit(c) || c == '-' || c == ':';

    private static bool IsAttrNameChar(char c) =>
        char.IsAsciiLetterOrDigit(c) || c == '-' || c == '_' || c == ':';

    private static void AppendSpan(ReadOnlySpan<char> src, ref char[] rented, ref int outPos)
    {
        if (src.IsEmpty) return;
        EnsureCapacity(ref rented, outPos + src.Length);
        src.CopyTo(rented.AsSpan(outPos));
        outPos += src.Length;
    }

    private static void AppendChar(char c, ref char[] rented, ref int outPos)
    {
        EnsureCapacity(ref rented, outPos + 1);
        rented[outPos++] = c;
    }

    private static void EnsureCapacity(ref char[] rented, int required)
    {
        if (required <= rented.Length)
            return;

        // Above 512K chars, grow by +25% (instead of jumping straight to 2M-char LOH arrays) to curb GC pauses.
        long grown = rented.Length >= 524_288
            ? Math.Min((long)rented.Length + (rented.Length >> 2), Array.MaxLength)
            : Math.Min((long)rented.Length * 2, Array.MaxLength);
        int newLen = (int)Math.Max((long)required, grown);
        char[] next = ArrayPool<char>.Shared.Rent(newLen);
        Array.Copy(rented, 0, next, 0, rented.Length);
        ArrayPool<char>.Shared.Return(rented);
        rented = next;
    }

    /// <summary>
    /// [R13-P0-01] Injects a single CSP-nonce-authorized &lt;style&gt; block in &lt;head&gt;
    /// defining both the randomized per-page blur/hide classes AND [data-magen-action="blur"]
    /// so strict CSP style-src 'nonce-...' policies enforce blur even when inline style="..." is blocked.
    /// </summary>
    private static string CreateHtmlWithCspNonceStyleSheet(
        char[] rented,
        int outPos,
        int insertPos,
        string cspNonce,
        string blurClassName,
        string hideClassName,
        int blurRadiusPx)
    {
        string sheet =
            $"<style data-magen-csp-sheet=\"1\" nonce=\"{cspNonce}\">" +
            $".{blurClassName},[data-magen-filtered=\"1\"][data-magen-action=\"blur\"]" +
            $"{{filter:blur({blurRadiusPx}px)!important;pointer-events:none!important;}}" +
            $".{hideClassName}{{display:none!important;visibility:hidden!important;}}" +
            "</style>";

        return string.Create(
            outPos + sheet.Length,
            (rented, outPos, insertPos, sheet),
            static (dst, state) =>
            {
                var buf = state.rented.AsSpan(0, state.outPos);
                buf.Slice(0, state.insertPos).CopyTo(dst);
                state.sheet.AsSpan().CopyTo(dst.Slice(state.insertPos));
                buf.Slice(state.insertPos).CopyTo(dst.Slice(state.insertPos + state.sheet.Length));
            });
    }

    private static string InjectCspNonceStyleSheet(
        string html,
        string cspNonce,
        string blurClassName,
        string hideClassName,
        int blurRadiusPx)
    {
        string sheet =
            $"<style data-magen-csp-sheet=\"1\" nonce=\"{cspNonce}\">" +
            $".{blurClassName},[data-magen-filtered=\"1\"][data-magen-action=\"blur\"]" +
            $"{{filter:blur({blurRadiusPx}px)!important;pointer-events:none!important;}}" +
            $".{hideClassName}{{display:none!important;visibility:hidden!important;}}" +
            "</style>";

        // LOW-40 (SCR-20261226-22): Never inject <style> before <!DOCTYPE ...> (preserves standards mode rendering).
        int headIdx = html.IndexOf("<head", StringComparison.OrdinalIgnoreCase);
        if (headIdx >= 0)
        {
            int gt = html.IndexOf('>', headIdx);
            if (gt >= 0)
                return html.Insert(gt + 1, sheet);
        }

        int docTypeIdx = html.IndexOf("<!doctype", StringComparison.OrdinalIgnoreCase);
        if (docTypeIdx >= 0)
        {
            int docGt = html.IndexOf('>', docTypeIdx);
            if (docGt >= 0)
                return html.Insert(docGt + 1, sheet);
        }

        return sheet + html;
    }

    private static void AppendRewrittenMetaCspTag(
        ReadOnlySpan<char> metaTag,
        string cspNonce,
        ref char[] rented,
        ref int outPos)
    {
        // [SCR-20261222-06 / HIGH-62] Quote-aware attribute walker for 'content' inside <meta>.
        int pos = -1;
        int valStart = -1;
        int valEnd = -1;
        int scan = 5; // skip "<meta"
        while (scan < metaTag.Length)
        {
            while (scan < metaTag.Length && char.IsWhiteSpace(metaTag[scan])) scan++;
            if (scan >= metaTag.Length || metaTag[scan] is '>' or '/') break;
            int nameStart = scan;
            while (scan < metaTag.Length && IsAttrNameChar(metaTag[scan])) scan++;
            if (scan == nameStart) { scan++; continue; }
            ReadOnlySpan<char> attrName = metaTag.Slice(nameStart, scan - nameStart);
            while (scan < metaTag.Length && char.IsWhiteSpace(metaTag[scan])) scan++;
            if (scan >= metaTag.Length || metaTag[scan] != '=') continue;
            scan++;
            while (scan < metaTag.Length && char.IsWhiteSpace(metaTag[scan])) scan++;
            if (scan >= metaTag.Length) break;

            int vStart;
            int vEnd;
            int pPos = scan;
            if (metaTag[scan] is '"' or '\'')
            {
                char q = metaTag[scan++];
                vStart = scan;
                int rel = metaTag.Slice(scan).IndexOf(q);
                if (rel < 0) break;
                vEnd = scan + rel;
                scan = vEnd + 1;
            }
            else
            {
                vStart = scan;
                while (scan < metaTag.Length && !char.IsWhiteSpace(metaTag[scan]) && metaTag[scan] != '>') scan++;
                vEnd = scan;
            }

            if (attrName.Equals("content", StringComparison.OrdinalIgnoreCase))
            {
                pos = pPos;
                valStart = vStart;
                valEnd = vEnd;
                break;
            }
        }

        if (pos < 0 || valStart < 0 || valEnd < valStart)
        {
            AppendSpan(metaTag, ref rented, ref outPos);
            return;
        }
        int afterValIdx = (metaTag[pos] is '"' or '\'') ? valEnd + 1 : valEnd;
        string originalCsp = System.Net.WebUtility.HtmlDecode(metaTag.Slice(valStart, valEnd - valStart).ToString());
        string rewrittenCsp = RewriteCspHeaderForNonce(originalCsp, cspNonce, cssInjected: true);

        // [SCR-20261222-06 / HIGH-62] Always emit double-quoted content="..." (escaping ") so 'nonce-...'
        // single quotes never corrupt single-quoted <meta content='...'> attributes.
        string escapedCsp = rewrittenCsp
            .Replace("&", "&amp;", StringComparison.Ordinal)
            .Replace("\"", "&quot;", StringComparison.Ordinal)
            .Replace("<", "&lt;", StringComparison.Ordinal)
            .Replace(">", "&gt;", StringComparison.Ordinal);

        AppendSpan(metaTag.Slice(0, pos), ref rented, ref outPos);
        AppendChar('"', ref rented, ref outPos);
        AppendSpan(escapedCsp.AsSpan(), ref rented, ref outPos);
        AppendChar('"', ref rented, ref outPos);
        AppendSpan(metaTag.Slice(afterValIdx), ref rented, ref outPos);
    }

    private static bool IsMetaRefreshTag(ReadOnlySpan<char> attrsSpan) =>
        IsMetaHttpEquiv(attrsSpan, "refresh");

    private static bool IsMetaHttpEquiv(ReadOnlySpan<char> attrsSpan, string expectedValue)
    {
        int i = 0;
        while (i < attrsSpan.Length)
        {
            while (i < attrsSpan.Length && char.IsWhiteSpace(attrsSpan[i])) i++;
            if (i >= attrsSpan.Length) break;
            int nameStart = i;
            while (i < attrsSpan.Length && IsAttrNameChar(attrsSpan[i])) i++;
            ReadOnlySpan<char> name = attrsSpan.Slice(nameStart, i - nameStart);
            if (name.IsEmpty) { i++; continue; }

            while (i < attrsSpan.Length && char.IsWhiteSpace(attrsSpan[i])) i++;
            if (i >= attrsSpan.Length || attrsSpan[i] != '=') continue;
            i++;
            while (i < attrsSpan.Length && char.IsWhiteSpace(attrsSpan[i])) i++;
            if (i >= attrsSpan.Length) break;

            ReadOnlySpan<char> val;
            if (attrsSpan[i] is '"' or '\'')
            {
                char q = attrsSpan[i++];
                int vs = i;
                int rel = attrsSpan.Slice(i).IndexOf(q);
                if (rel < 0) { val = attrsSpan.Slice(vs); i = attrsSpan.Length; }
                else { val = attrsSpan.Slice(vs, rel); i = vs + rel + 1; }
            }
            else
            {
                int vs = i;
                while (i < attrsSpan.Length && !char.IsWhiteSpace(attrsSpan[i]) && attrsSpan[i] != '>') i++;
                val = attrsSpan.Slice(vs, i - vs);
            }

            if (name.Equals("http-equiv", StringComparison.OrdinalIgnoreCase))
            {
                ReadOnlySpan<char> trimmed = val.Trim();
                if (trimmed.Equals(expectedValue, StringComparison.OrdinalIgnoreCase))
                    return true;
                if (trimmed.IndexOf('&') >= 0 &&
                    System.Net.WebUtility.HtmlDecode(trimmed.ToString()).Trim().Equals(expectedValue, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
        }
        return false;
    }

    private static bool IsLazyImageAttribute(ReadOnlySpan<char> attrName) =>
        attrName.Equals("data-src", StringComparison.OrdinalIgnoreCase) ||
        attrName.Equals("data-srcset", StringComparison.OrdinalIgnoreCase) ||
        attrName.Equals("data-lazy-src", StringComparison.OrdinalIgnoreCase) ||
        attrName.Equals("data-lazy-srcset", StringComparison.OrdinalIgnoreCase) ||
        attrName.Equals("data-original", StringComparison.OrdinalIgnoreCase) ||
        attrName.Equals("loading", StringComparison.OrdinalIgnoreCase);

    private static string StripAsciiControlChars(string s)
    {
        bool hasCtrl = false;
        for (int i = 0; i < s.Length; i++)
        {
            if (s[i] < 0x20 || s[i] == 0x7F) { hasCtrl = true; break; }
        }
        if (!hasCtrl) return s;
        var sb = new StringBuilder(s.Length);
        for (int i = 0; i < s.Length; i++)
        {
            if (s[i] >= 0x20 && s[i] != 0x7F) sb.Append(s[i]);
        }
        return sb.ToString();
    }

    /// <summary>
    /// [SCR-20261222-06 / HIGH-64] Normalizes CSS text by optionally decoding HTML entities,
    /// stripping CSS comments (/*...*/), and decoding CSS backslash hex escapes (\75 rl -> url).
    /// </summary>
    internal static string NormalizeCssForInspection(ReadOnlySpan<char> css, bool decodeHtmlEntities)
    {
        string raw = decodeHtmlEntities && css.IndexOf('&') >= 0
            ? System.Net.WebUtility.HtmlDecode(css.ToString())
            : css.ToString();

        var sb = new StringBuilder(raw.Length);
        char inQuote = '\0';
        int i = 0;
        while (i < raw.Length)
        {
            char cur = raw[i];
            if (inQuote != '\0')
            {
                if (cur == '\\' && i + 1 < raw.Length)
                {
                    sb.Append(cur);
                    sb.Append(raw[i + 1]);
                    i += 2;
                    continue;
                }
                if (cur == inQuote)
                    inQuote = '\0';
                sb.Append(cur);
                i++;
                continue;
            }
            if (cur is '"' or '\'')
            {
                inQuote = cur;
                sb.Append(cur);
                i++;
                continue;
            }

            // Strip CSS comments /* ... */ (only outside quoted CSS strings)
            if (cur == '/' && i + 1 < raw.Length && raw[i + 1] == '*')
            {
                int end = raw.IndexOf("*/", i + 2, StringComparison.Ordinal);
                if (end < 0) break;
                i = end + 2;
                continue;
            }

            // Decode CSS backslash escapes (1-6 hex digits + optional single whitespace, or escaped literal char)
            if (raw[i] == '\\' && i + 1 < raw.Length)
            {
                int j = i + 1;
                int hexVal = 0;
                int hexDigits = 0;
                while (j < raw.Length && hexDigits < 6)
                {
                    char hc = raw[j];
                    int d = hc switch
                    {
                        >= '0' and <= '9' => hc - '0',
                        >= 'a' and <= 'f' => hc - 'a' + 10,
                        >= 'A' and <= 'F' => hc - 'A' + 10,
                        _ => -1
                    };
                    if (d < 0) break;
                    hexVal = (hexVal << 4) | d;
                    hexDigits++;
                    j++;
                }

                if (hexDigits > 0)
                {
                    // CSS spec: a single whitespace character (or CRLF) after hex escape is consumed as terminator.
                    if (j < raw.Length)
                    {
                        if (raw[j] == '\r' && j + 1 < raw.Length && raw[j + 1] == '\n') j += 2;
                        else if (raw[j] is ' ' or '\t' or '\n' or '\r' or '\f') j++;
                    }
                    if (hexVal > 0 && hexVal <= 0x10FFFF && !(hexVal >= 0xD800 && hexVal <= 0xDFFF))
                    {
                        if (hexVal <= 0xFFFF) sb.Append((char)hexVal);
                        else sb.Append(char.ConvertFromUtf32(hexVal));
                    }
                    i = j;
                    continue;
                }

                // Escaped non-hex character (e.g. \u or \:): emit literal char unless newline continuation
                char next = raw[i + 1];
                if (next is not ('\n' or '\r' or '\f'))
                    sb.Append(next);
                i += 2;
                continue;
            }

            sb.Append(raw[i++]);
        }
        return sb.ToString();
    }

    private static bool StyleBlockNeedsSanitization(ReadOnlySpan<char> styleBlock, bool stripRemoteUrls)
    {
        int openGt = styleBlock.IndexOf('>');
        if (openGt < 0 || openGt + 1 >= styleBlock.Length) return false;
        int closeLt = styleBlock.LastIndexOf('<');
        if (closeLt <= openGt) closeLt = styleBlock.Length;
        ReadOnlySpan<char> body = styleBlock.Slice(openGt + 1, closeLt - (openGt + 1));

        string? normStr = (body.IndexOf('\\') >= 0 || body.IndexOf("/*".AsSpan()) >= 0)
            ? NormalizeCssForInspection(body, decodeHtmlEntities: false)
            : null;
        ReadOnlySpan<char> effective = normStr is not null ? normStr.AsSpan() : body;

        if (ContainsAsciiIgnoreCase(effective, "data:image/") ||
            ContainsAsciiIgnoreCase(effective, "@import") ||
            ContainsAsciiIgnoreCase(effective, ";base64") ||
            ContainsCssFunction(effective, "image-set"))
        {
            return true;
        }

        if (stripRemoteUrls && ContainsCssFunction(effective, "url"))
            return true;

        return false;
    }

    private static bool ContainsCssFunction(ReadOnlySpan<char> css, string fnName)
    {
        int i = 0;
        while (i < css.Length)
        {
            int rel = IndexOfAsciiIgnoreCase(css.Slice(i), fnName);
            if (rel < 0) return false;
            int p = i + rel + fnName.Length;
            while (p < css.Length && char.IsWhiteSpace(css[p])) p++;
            if (p < css.Length && css[p] == '(') return true;
            i = i + rel + fnName.Length;
        }
        return false;
    }

    private static void AppendSanitizedStyleBlock(
        ReadOnlySpan<char> styleBlock,
        bool stripRemoteUrls,
        ref char[] rented,
        ref int outPos)
    {
        int openGt = styleBlock.IndexOf('>');
        int closeLt = styleBlock.LastIndexOf('<');
        if (openGt >= 0 && closeLt > openGt)
        {
            AppendSpan(styleBlock.Slice(0, openGt + 1), ref rented, ref outPos);
            ReadOnlySpan<char> rawBody = styleBlock.Slice(openGt + 1, closeLt - (openGt + 1));
            string? normBody = (rawBody.IndexOf('\\') >= 0 || rawBody.IndexOf("/*".AsSpan()) >= 0)
                ? NormalizeCssForInspection(rawBody, decodeHtmlEntities: false)
                : null;
            AppendSanitizedStyleBody(normBody is not null ? normBody.AsSpan() : rawBody, stripRemoteUrls, ref rented, ref outPos);
            AppendSpan(styleBlock.Slice(closeLt), ref rented, ref outPos);
            return;
        }

        AppendSanitizedStyleBody(styleBlock, stripRemoteUrls, ref rented, ref outPos);
    }

    private static void AppendSanitizedStyleBody(
        ReadOnlySpan<char> styleBlock,
        bool stripRemoteUrls,
        ref char[] rented,
        ref int outPos)
    {
        // Strictly O(N): cache next occurrence of each needle (-2 = unsearched, -1 = exhausted).
        int nextData = -2;
        int nextImport = -2;
        int nextImgSet = -2;
        int nextB64 = -2;
        int nextUrl = stripRemoteUrls ? -2 : -1;

        int i = 0;
        while (i < styleBlock.Length)
        {
            if (nextData == -2 || (nextData >= 0 && nextData < i))
            {
                int r = IndexOfAsciiIgnoreCase(styleBlock.Slice(i), "data:image/");
                nextData = r < 0 ? -1 : i + r;
            }
            if (nextImport == -2 || (nextImport >= 0 && nextImport < i))
            {
                int r = IndexOfAsciiIgnoreCase(styleBlock.Slice(i), "@import");
                nextImport = r < 0 ? -1 : i + r;
            }
            if (nextImgSet == -2 || (nextImgSet >= 0 && nextImgSet < i))
            {
                int r = IndexOfAsciiIgnoreCase(styleBlock.Slice(i), "image-set");
                nextImgSet = r < 0 ? -1 : i + r;
            }
            if (nextB64 == -2 || (nextB64 >= 0 && nextB64 < i))
            {
                int r = IndexOfAsciiIgnoreCase(styleBlock.Slice(i), ";base64");
                nextB64 = r < 0 ? -1 : i + r;
            }
            if (stripRemoteUrls && (nextUrl == -2 || (nextUrl >= 0 && nextUrl < i)))
            {
                int r = IndexOfAsciiIgnoreCase(styleBlock.Slice(i), "url");
                nextUrl = r < 0 ? -1 : i + r;
            }

            int pos = int.MaxValue;
            int tokenKind = 0; // 1=data/b64, 2=image-set, 3=@import, 4=url(...)
            int matchLen = 1;
            if (nextData >= 0 && nextData < pos) { pos = nextData; tokenKind = 1; matchLen = 11; }
            if (nextImport >= 0 && nextImport < pos) { pos = nextImport; tokenKind = 3; matchLen = 7; }
            if (nextImgSet >= 0 && nextImgSet < pos) { pos = nextImgSet; tokenKind = 2; matchLen = 9; }
            if (nextB64 >= 0 && nextB64 < pos) { pos = nextB64; tokenKind = 1; matchLen = 7; }
            if (stripRemoteUrls && nextUrl >= 0 && nextUrl < pos) { pos = nextUrl; tokenKind = 4; matchLen = 3; }

            if (pos == int.MaxValue)
            {
                AppendSpan(styleBlock.Slice(i), ref rented, ref outPos);
                break;
            }

            if (tokenKind == 2 || tokenKind == 4)
            {
                int p = pos + matchLen;
                while (p < styleBlock.Length && char.IsWhiteSpace(styleBlock[p])) p++;
                if (p >= styleBlock.Length || styleBlock[p] != '(')
                {
                    AppendSpan(styleBlock.Slice(i, p - i), ref rented, ref outPos);
                    i = p;
                    continue;
                }
                AppendSpan(styleBlock.Slice(i, pos - i), ref rented, ref outPos);
                int closeParen = FindCssFunctionCloseParen(styleBlock, p);
                int endFn;
                if (closeParen >= 0)
                {
                    endFn = closeParen + 1;
                }
                else
                {
                    endFn = p + 1;
                    while (endFn < styleBlock.Length && styleBlock[endFn] is not (';' or '}' or '<'))
                        endFn++;
                }
                AppendSpan("url(about:blank)".AsSpan(), ref rented, ref outPos);
                i = endFn;
                continue;
            }

            AppendSpan(styleBlock.Slice(i, pos - i), ref rented, ref outPos);
            int end = Math.Min(styleBlock.Length, pos + matchLen);
            if (tokenKind == 3)
            {
                while (end < styleBlock.Length && styleBlock[end] is not (';' or '}' or '\n' or '<'))
                    end++;
                AppendSpan("/* magen-import-blocked */".AsSpan(), ref rented, ref outPos);
            }
            else
            {
                while (end < styleBlock.Length && styleBlock[end] is not (')' or '"' or '\'' or ';' or '}' or '<'))
                    end++;
                AppendSpan("about:blank".AsSpan(), ref rented, ref outPos);
            }
            i = end > pos ? end : Math.Min(styleBlock.Length, pos + 1);
        }
    }

    private static bool BlockContainsMediaElement(ReadOnlySpan<char> inner) =>
        ContainsAsciiIgnoreCase(inner, "<img") ||
        ContainsAsciiIgnoreCase(inner, "<video") ||
        ContainsAsciiIgnoreCase(inner, "<iframe") ||
        ContainsAsciiIgnoreCase(inner, "<picture") ||
        ContainsAsciiIgnoreCase(inner, "<svg") ||
        ContainsAsciiIgnoreCase(inner, "<canvas") ||
        ContainsAsciiIgnoreCase(inner, "<object") ||
        ContainsAsciiIgnoreCase(inner, "<embed") ||
        ContainsAsciiIgnoreCase(inner, "background-image");

    private static bool IsSpaJsonScriptBlock(ReadOnlySpan<char> scriptBlock) =>
        ContainsAsciiIgnoreCase(scriptBlock, "application/json") ||
        ContainsAsciiIgnoreCase(scriptBlock, "application/ld+json") ||
        ContainsAsciiIgnoreCase(scriptBlock, "__NEXT_DATA__") ||
        ContainsAsciiIgnoreCase(scriptBlock, "self.__next_f.push") ||
        ContainsAsciiIgnoreCase(scriptBlock, "__next_f.push");

    internal static void AppendStrippedAndDecodedBlock(ReadOnlySpan<char> htmlBlock, StringBuilder sb)
    {
        if (htmlBlock.IsEmpty) return;

        char[] rentedStripped = ArrayPool<char>.Shared.Rent(htmlBlock.Length);
        char[] rentedDecoded = ArrayPool<char>.Shared.Rent(htmlBlock.Length);
        try
        {
            // CrossWave INSP-01 + SCR-20261225-15 (MED-88):
            // Properly handle HTML comments (<!-- ... -->), <style>...</style>, and nested SPA <script>...</script>
            // inside <div>/container blocks, with quote-aware tag scanning for '>' inside single/double quotes.
            int w = 0;
            int idx = 0;
            while (idx < htmlBlock.Length)
            {
                char c = htmlBlock[idx];
                if (c == '<')
                {
                    if (StartsWithOrdinal(htmlBlock, idx, "<!--"))
                    {
                        idx = FindHtmlCommentEnd(htmlBlock, idx);
                        continue;
                    }
                    if (TryMatchRawTextElement(htmlBlock, idx, "style", out int styleEnd))
                    {
                        idx = styleEnd;
                        continue;
                    }
                    if (TryMatchRawTextElement(htmlBlock, idx, "script", out int scriptEnd))
                    {
                        ReadOnlySpan<char> scriptBlock = htmlBlock.Slice(idx, scriptEnd - idx);
                        if (IsSpaJsonScriptBlock(scriptBlock))
                        {
                            // Flush any pending text before appending extracted SPA JSON strings in-order.
                            FlushDecodedSlice(rentedStripped, w, rentedDecoded, sb);
                            w = 0;
                            ExtractSpaJsonStrings(scriptBlock, sb);
                        }
                        idx = scriptEnd;
                        continue;
                    }

                    int tagEnd = FindTagCloseQuoteAware(htmlBlock, idx);
                    if (tagEnd < 0)
                        break;

                    if (w > 0 && rentedStripped[w - 1] != ' ')
                        rentedStripped[w++] = ' ';
                    idx = tagEnd + 1;
                    continue;
                }

                rentedStripped[w++] = c;
                idx++;
            }

            FlushDecodedSlice(rentedStripped, w, rentedDecoded, sb);
        }
        finally
        {
            ArrayPool<char>.Shared.Return(rentedStripped);
            ArrayPool<char>.Shared.Return(rentedDecoded);
        }
    }

    private static void FlushDecodedSlice(char[] rentedStripped, int w, char[] rentedDecoded, StringBuilder sb)
    {
        if (w <= 0) return;

        int decLen = TextScoringEngine.DecodeHtmlEntitiesInPlace(
            rentedStripped.AsSpan(0, w),
            rentedDecoded.AsSpan(0, w));
        if (decLen > 0 && rentedDecoded.AsSpan(0, decLen).IndexOf('&') >= 0)
        {
            int decLen2 = TextScoringEngine.DecodeHtmlEntitiesInPlace(
                rentedDecoded.AsSpan(0, decLen),
                rentedStripped.AsSpan(0, decLen));
            if (decLen2 > 0)
            {
                sb.Append(rentedStripped, 0, decLen2);
                return;
            }
        }
        if (decLen > 0)
            sb.Append(rentedDecoded, 0, decLen);
    }

    internal static void ExtractSpaJsonStrings(ReadOnlySpan<char> scriptBlock, StringBuilder sb)
    {
        int gt = scriptBlock.IndexOf('>');
        if (gt < 0 || gt + 1 >= scriptBlock.Length) return;
        ReadOnlySpan<char> body = scriptBlock.Slice(gt + 1);
        bool isNextFlight = ContainsAsciiIgnoreCase(body, "__next_f.push");
        var decodedBuf = new StringBuilder(128);

        int i = 0;
        while (i < body.Length)
        {
            int q1 = body.Slice(i).IndexOf('"');
            if (q1 < 0) break;
            int start = i + q1 + 1;
            int end = start;
            bool escaped = false;
            bool hasEscape = false;
            while (end < body.Length)
            {
                char c = body[end];
                if (escaped) { escaped = false; end++; continue; }
                if (c == '\\') { escaped = true; hasEscape = true; end++; continue; }
                if (c == '"') break;
                end++;
            }
            if (end >= body.Length) break;

            // SCR-20261225-15 (MED-88): Skip JSON object keys (immediately followed by ':') so short single-word
            // VALUES (e.g. "porn", "פורנו", "casino") are extracted without polluting scoring with property names.
            int afterQ = end + 1;
            while (afterQ < body.Length && char.IsWhiteSpace(body[afterQ])) afterQ++;
            bool isJsonKey = afterQ < body.Length && body[afterQ] == ':';

            if (!isJsonKey)
            {
                ReadOnlySpan<char> rawVal = body.Slice(start, end - start);
                if (hasEscape)
                {
                    decodedBuf.Clear();
                    bool hadUnicodeEscape = UnescapeJsonString(rawVal, decodedBuf);
                    string decoded = decodedBuf.ToString();
                    if (!IsSkippedSpaToken(decoded.AsSpan()) &&
                        ((decoded.Length >= MinSpaJsonStringLength && decoded.IndexOf(' ') >= 0) ||
                         (hadUnicodeEscape && decoded.Length >= 3) ||
                         (isNextFlight && decoded.Length >= 8 && decoded.IndexOf(' ') >= 0) ||
                         IsShortWordSpaValue(decoded.AsSpan())))
                    {
                        sb.Append(decoded);
                        sb.Append(' ');
                    }
                }
                else
                {
                    if (!IsSkippedSpaToken(rawVal) &&
                        ((rawVal.Length >= MinSpaJsonStringLength && rawVal.IndexOf(' ') >= 0) ||
                         (isNextFlight && rawVal.Length >= 8 && rawVal.IndexOf(' ') >= 0) ||
                         IsShortWordSpaValue(rawVal)))
                    {
                        sb.Append(rawVal);
                        sb.Append(' ');
                    }
                }
            }

            i = end + 1;
        }
    }

    private static bool IsSkippedSpaToken(ReadOnlySpan<char> val) =>
        val.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
        val.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ||
        val.StartsWith("data:", StringComparison.OrdinalIgnoreCase) ||
        val.StartsWith("/", StringComparison.Ordinal);

    private static bool IsShortWordSpaValue(ReadOnlySpan<char> val)
    {
        if (val.Length < 3 || val.Length > 64) return false;
        bool hasLetter = false;
        for (int k = 0; k < val.Length; k++)
        {
            char ch = val[k];
            if (char.IsLetter(ch)) hasLetter = true;
            else if (ch is not (' ' or '-' or '\'' or '_')) return false;
        }
        return hasLetter;
    }

    private static bool UnescapeJsonString(ReadOnlySpan<char> src, StringBuilder dst)
    {
        bool hadUnicode = false;
        int i = 0;
        while (i < src.Length)
        {
            char c = src[i];
            if (c == '\\' && i + 1 < src.Length)
            {
                char next = src[i + 1];
                if (next == 'u' && i + 5 < src.Length && TryParseHex4(src.Slice(i + 2, 4), out ushort codeUnit))
                {
                    dst.Append((char)codeUnit);
                    hadUnicode = true;
                    i += 6;
                    continue;
                }
                switch (next)
                {
                    case '"': dst.Append('"'); i += 2; continue;
                    case '\\': dst.Append('\\'); i += 2; continue;
                    case '/': dst.Append('/'); i += 2; continue;
                    case 'n':
                    case 'r':
                    case 't': dst.Append(' '); i += 2; continue;
                }
            }
            dst.Append(c);
            i++;
        }
        return hadUnicode;
    }

    private static bool TryParseHex4(ReadOnlySpan<char> hex, out ushort value)
    {
        value = 0;
        if (hex.Length < 4) return false;
        int acc = 0;
        for (int k = 0; k < 4; k++)
        {
            char h = hex[k];
            int v = h switch
            {
                >= '0' and <= '9' => h - '0',
                >= 'a' and <= 'f' => h - 'a' + 10,
                >= 'A' and <= 'F' => h - 'A' + 10,
                _ => -1
            };
            if (v < 0) return false;
            acc = (acc << 4) | v;
        }
        value = (ushort)acc;
        return true;
    }
}
