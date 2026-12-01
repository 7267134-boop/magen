namespace Magen.Inspect;

using System;
using System.Collections.Generic;
using System.Text;
using System.Text.RegularExpressions;

/// <summary>
/// What:
///   Archived legacy CSS injector compatibility shim (Magen 3.2 Unified — QA Report 13 [R13-P2-01]).
///   Full legacy implementation archived at <c>docs/archive/legacy-l2/CssInjector.legacy.cs</c>.
/// How:
///   Replaced in production by CSP-nonce-aware surgical filtering inside
///   <see cref="DomTreeSurgicalFilter"/>. Preserves <see cref="GenerateSurgicalOverride"/>
///   for backward compatibility with Division 3 and SecurityRegressionTests without triggering
///   CS0618 under TreatWarningsAsErrors=true.
/// Why:
///   Eliminates dead-code divergence while preserving 100% build compatibility across divisions.
/// </summary>
internal sealed partial class CssInjector
{
    private static readonly Regex SafeIdRegex = SafeIdPattern();

    [GeneratedRegex("^[A-Za-z0-9_-]{1,64}$", RegexOptions.CultureInvariant)]
    private static partial Regex SafeIdPattern();

    public static string GenerateSurgicalOverride(IEnumerable<string> targetMagenIds, string? cspNonce = null)
    {
        var sb = new StringBuilder(128);
        sb.Append(string.IsNullOrWhiteSpace(cspNonce)
            ? "<style data-magen-surgical=\"1\">"
            : $"<style data-magen-surgical=\"1\" nonce=\"{SanitizeAttrValue(cspNonce)}\">");

        bool any = false;
        foreach (var raw in targetMagenIds)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var id = raw.Trim();
            if (!SafeIdRegex.IsMatch(id))
            {
                id = SanitizeIdStrict(id);
                if (id.Length == 0) continue;
            }
            if (any) sb.Append(',');
            sb.Append("[data-magen-id=\"").Append(id).Append("\"]");
            any = true;
        }

        if (!any)
            return string.Empty;

        sb.Append("{display:none!important;visibility:hidden!important;}</style>");
        return sb.ToString();
    }

    private static string SanitizeIdStrict(string raw)
    {
        var sb = new StringBuilder(Math.Min(64, raw.Length));
        for (int i = 0; i < raw.Length && sb.Length < 64; i++)
        {
            char c = raw[i];
            if (char.IsAsciiLetterOrDigit(c) || c == '_' || c == '-')
                sb.Append(c);
        }
        return sb.ToString();
    }

    private static string SanitizeAttrValue(string raw)
    {
        var sb = new StringBuilder(raw.Length);
        foreach (char c in raw)
        {
            if (char.IsAsciiLetterOrDigit(c) || c is '+' or '/' or '=' or '-' or '_')
                sb.Append(c);
        }
        return sb.ToString();
    }
}
