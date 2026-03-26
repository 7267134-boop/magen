namespace Magen.Inspection.Pipeline.Tdl;

using System;
using Magen.Shared.Inspection;
using Magen.Shared.Inspection.Models;
using System.Text;

/// <summary>
/// Implements Retroactive Dynamic DOM control (Shadow DOM).
/// 
/// For SPAs (React/Angular) that dynamically re-render content via JavaScript,
/// pure HTTP stream rewriting might get overwritten by the browser's client-side JS.
/// 
/// This class generates JavaScript injecting CSS "display: none !important" attributes
/// paired with a MutationObserver to actively delete offending elements as the React engine draws them.
/// /// </summary>
public static class CssInjector
{
    /// <summary>
    /// Generates the HTML Script string to be appended before the `</head>` tag.
    /// Uses the ActionableDirective's TargetNodeIds.
    /// </summary>
    public static string GenerateSurgicalCssOverride(ActionableDirective directive)
    {
        if (directive.TargetNodeIds.Count == 0) return string.Empty;

        var sb = new StringBuilder();
        sb.AppendLine("<style>");
        
        // CSS Force hide
        foreach (var id in directive.TargetNodeIds)
        {
            // Sanitize for CSS attribute selector safely
            string safeCssId = id.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("'", "\\'");
            sb.AppendLine($"  [data-magen-id='{safeCssId}'] {{ display: none !important; visibility: hidden !important; }}");
        }
        sb.AppendLine("</style>");
        
        // Mutation Observer to physically remove them from DOM (for deep SPAs)
        sb.AppendLine("<script>");
        sb.AppendLine("  (function() {");
        sb.AppendLine("    const idList = new Set([");
        foreach(var id in directive.TargetNodeIds) { sb.AppendLine($"{System.Text.Json.JsonSerializer.Serialize(id)},"); }
        sb.AppendLine("    ]);");
        sb.AppendLine("    const observer = new MutationObserver(mutations => {");
        sb.AppendLine("      mutations.forEach(m => {");
        sb.AppendLine("        m.addedNodes.forEach(node => {");
        sb.AppendLine("          if(node.nodeType === 1 && node.getAttribute('data-magen-id') && idList.has(node.getAttribute('data-magen-id'))) { node.remove(); }");
        sb.AppendLine("        });");
        sb.AppendLine("      });");
        sb.AppendLine("    });");
        sb.AppendLine("    observer.observe(document.documentElement, { childList: true, subtree: true });");
        sb.AppendLine("  })();");
        sb.AppendLine("</script>");

        return sb.ToString();
    }
}

