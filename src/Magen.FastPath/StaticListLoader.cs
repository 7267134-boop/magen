namespace Magen.FastPath;

using System.IO;
using System.Net;

/// <summary>
/// STATIC LIST LOADER ⟲ (fast-path finalization prompt Part A).
/// Digests aggregated real-world list files into the fast-path structures:
///   • blacklist.txt / hosts-format  → BinaryFuseFilter keys
///   • whitelist.txt                 → RadixRuleSet Allow rules
/// Hosts-format lines ("0.0.0.0 domain # comment") and plain domains both accepted.
/// Inline and full-line comments (#) and blanks stripped. Malformed lines are counted, never fatal ⟲.
/// </summary>
internal static class StaticListLoader
{
    internal sealed record LoadResult(
        IReadOnlyList<string> BlockedDomains,
        IReadOnlyList<string> AllowedDomains,
        int SkippedLines);

    public static LoadResult Load(IEnumerable<string> filePaths)
    {
        var blocked = new List<string>();
        var allowed = new List<string>();
        var skipped = 0;

        foreach (var path in filePaths)
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) continue;
            // DNS-13: Inspect filename ONLY so a parent directory containing "white" never inverts a blacklist.
            var isWhitelist = Path.GetFileName(path).Contains("white", StringComparison.OrdinalIgnoreCase);

            IEnumerable<string> lines;
            try
            {
                // SCR-20261226-17 (MED-82): Materialize safely per-file so locked/unreadable files skip cleanly.
                lines = File.ReadAllLines(path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                skipped++;
                continue;
            }

            foreach (var raw in lines)
            {
                var line = raw.Trim();
                if (line.Length == 0 || line.StartsWith('#') || line.StartsWith("@@", StringComparison.Ordinal))
                    continue;

                // Strip inline '#' comments BEFORE splitting tokens so trailing
                // annotations (e.g. "0.0.0.0 evil.com # tracker") never corrupt extraction.
                var hashIdx = line.IndexOf('#');
                if (hashIdx >= 0)
                {
                    line = line[..hashIdx].Trim();
                    if (line.Length == 0) continue;
                }

                // SCR-20261226-17 (MED-82): Unwrap dnsmasq and Adblock rule syntax before tokenization.
                if (line.StartsWith("address=/", StringComparison.OrdinalIgnoreCase) ||
                    line.StartsWith("server=/", StringComparison.OrdinalIgnoreCase))
                {
                    var rest = line[(line.IndexOf('/') + 1)..];
                    var nextSlash = rest.IndexOf('/');
                    line = nextSlash >= 0 ? rest[..nextSlash] : rest;
                }
                else if (line.StartsWith("||", StringComparison.Ordinal))
                {
                    line = line[2..];
                    var stop = line.IndexOfAny(['^', '$', '/']);
                    if (stop >= 0) line = line[..stop];
                }

                // DNS-13 / MED-82: Parse hosts-format ("0.0.0.0 a.com b.com") AND multi-domain plain lines ("a.com b.com").
                var parts = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length == 0) continue;

                int startIdx = parts.Length >= 2 && IPAddress.TryParse(parts[0], out _) ? 1 : 0;
                for (int i = startIdx; i < parts.Length; i++)
                {
                    var tok = parts[i];
                    while (tok.StartsWith("*.", StringComparison.Ordinal))
                        tok = tok[2..];

                    var domain = DomainVerdictEngine.Normalize(tok);
                    if (domain.Length < 3 ||
                        !domain.Contains('.') ||
                        IPAddress.TryParse(domain, out _) ||
                        UrlPrefixRuleStore.IsBarePublicSuffix(domain.AsSpan()) ||
                        domain.Equals("localhost", StringComparison.Ordinal) ||
                        domain.StartsWith("localhost.", StringComparison.Ordinal) ||
                        domain.EndsWith(".localhost", StringComparison.Ordinal) ||
                        domain.Equals("localdomain", StringComparison.Ordinal) ||
                        domain.EndsWith(".localdomain", StringComparison.Ordinal))
                    {
                        skipped++;
                        continue;
                    }

                    if (isWhitelist)
                        allowed.Add(domain);
                    else
                        blocked.Add(domain);
                }
            }
        }

        return new LoadResult(blocked, allowed, skipped);
    }
}
