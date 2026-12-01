namespace Magen.Inspect;

using System.Text;

/// <summary>
/// SURGICAL CSS ENFORCEMENT ⟲ — hardened port of legacy CssInjector ("Retroactive Dynamic
/// DOM control") with the v2.0 audit divergence applied
/// (docs/module-3-inspection/surgical-enforcement.md):
/// • DEFAULT: blur-first (filter:blur + pointer-events none) — layout-preserving.
/// • Legacy display:none kept as an explicit mode for compatibility fixtures.
/// • MutationObserver re-apply loop preserved verbatim in spirit ⟲ (SPA resilience).
/// • Injection point selection ⟲: before &lt;/head&gt;, else before &lt;/body&gt;, else append.
/// Magen 2.1 security fix:
/// • EscapeCss escapes '&lt;' (\3c ), '&gt;' (\3e ), '/' (\2f ), CSS delimiters, and strips
///   control chars so an attacker cannot break out of &lt;style&gt; via &lt;/style&gt;&lt;script&gt; (XSS).
/// • Non-static sealed class so it can be registered in DI while preserving static API.
/// </summary>
internal sealed class CssInjector
{
    internal enum HideMode { Blur = 0, LegacyDisplayNone = 1 }

    /// <summary>
    /// Generates the style+script blob to inject. Empty targets ⇒ empty string ⟲.
    /// </summary>
    public static string GenerateSurgicalOverride(
        IEnumerable<string> targetIds,
        HideMode mode = HideMode.Blur)
    {
        var ids = targetIds?.Where(static id => !string.IsNullOrEmpty(id)).ToList() ?? [];
        if (ids.Count == 0) return string.Empty;

        var sb = new StringBuilder();

        // ── Style block ────────────────────────────────────────────────
        sb.AppendLine("<style>");
        foreach (var id in ids)
        {
            var safeId = EscapeCss(id);
            if (safeId.Length == 0) continue;
            sb.AppendLine(mode == HideMode.Blur
                ? $"  [data-magen-id='{safeId}'] {{ filter: blur(24px); pointer-events: none; }}"
                : $"  [data-magen-id='{safeId}'] {{ display: none !important; visibility: hidden !important; }}");
        }
        sb.AppendLine("</style>");

        // ── MutationObserver script ⟲ — removes re-rendered nodes in SPAs ──
        sb.AppendLine("<script>");
        sb.AppendLine("  (function() {");
        sb.AppendLine("    const idList = new Set([");
        foreach (var id in ids)
        {
            // System.Text.Json escapes '<' as \u003C and '>' as \u003E by default;
            // additionally escape "</" as "<\/" for defense-in-depth against </script> breakout.
            var jsonId = System.Text.Json.JsonSerializer.Serialize(id)
                .Replace("</", "<\\/", StringComparison.Ordinal);
            sb.AppendLine($"      {jsonId},");
        }
        sb.AppendLine("    ]);");
        sb.AppendLine("    const observer = new MutationObserver(mutations => {");
        sb.AppendLine("      mutations.forEach(m => {");
        sb.AppendLine("        m.addedNodes.forEach(node => {");
        sb.AppendLine("          if (node.nodeType === 1 && node.getAttribute && idList.has(node.getAttribute('data-magen-id'))) { node.remove(); }");
        sb.AppendLine("        });");
        sb.AppendLine("      });");
        sb.AppendLine("    });");
        sb.AppendLine("    observer.observe(document.documentElement, { childList: true, subtree: true });");
        sb.AppendLine("  })();");
        sb.AppendLine("</script>");

        return sb.ToString();
    }

    /// <summary>Instance facade for DI consumers.</summary>
    public string BuildOverride(IEnumerable<string> targetIds, HideMode mode = HideMode.Blur) =>
        GenerateSurgicalOverride(targetIds, mode);

    /// <summary>
    /// Injection-point selection ⟲ RECOVERED: before &lt;/head&gt;, else before
    /// &lt;/body&gt;, else appended at end of document.
    /// </summary>
    public static string InjectIntoHtml(string html, string blob)
    {
        if (string.IsNullOrEmpty(blob)) return html;

        var headClose = html.IndexOf("</head>", StringComparison.OrdinalIgnoreCase);
        if (headClose != -1)
            return html.Insert(headClose, blob);

        var bodyClose = html.IndexOf("</body>", StringComparison.OrdinalIgnoreCase);
        if (bodyClose != -1)
            return html.Insert(bodyClose, blob);

        return html + blob; // fragment fallback ⟲
    }

    /// <summary>Instance facade for DI consumers.</summary>
    public string Inject(string html, string blob) => InjectIntoHtml(html, blob);

    /// <summary>
    /// Hardened CSS string escaping (CSS Syntax Level 3) preventing &lt;/style&gt; breakout XSS.
    /// Strips control characters and hex-escapes '&lt;' (\3c ), '&gt;' (\3e ), '/' (\2f ),
    /// quotes, backslashes, and CSS structural delimiters.
    /// </summary>
    internal static string EscapeCss(string id)
    {
        if (string.IsNullOrEmpty(id)) return string.Empty;

        var sb = new StringBuilder(id.Length + 16);
        foreach (var c in id)
        {
            if (char.IsControl(c)) continue; // strip \0, \r, \n, etc.

            switch (c)
            {
                case '\\': sb.Append("\\\\"); break;
                case '"':  sb.Append("\\\""); break;
                case '\'': sb.Append("\\'"); break;
                case '<':  sb.Append("\\3c "); break;
                case '>':  sb.Append("\\3e "); break;
                case '/':  sb.Append("\\2f "); break;
                case '{':  sb.Append("\\7b "); break;
                case '}':  sb.Append("\\7d "); break;
                case ';':  sb.Append("\\3b "); break;
                case '[':  sb.Append("\\5b "); break;
                case ']':  sb.Append("\\5d "); break;
                case '(':  sb.Append("\\28 "); break;
                case ')':  sb.Append("\\29 "); break;
                default:   sb.Append(c); break;
            }
        }
        return sb.ToString();
    }
}
