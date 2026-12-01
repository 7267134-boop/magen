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

            foreach (var raw in File.ReadLines(path))
            {
                var line = raw.Trim();
                if (line.Length == 0 || line.StartsWith('#')) continue;

                // Strip inline '#' comments BEFORE splitting tokens so trailing
                // annotations (e.g. "0.0.0.0 evil.com # tracker") never corrupt extraction.
                var hashIdx = line.IndexOf('#');
                if (hashIdx >= 0)
                {
                    line = line[..hashIdx].Trim();
                    if (line.Length == 0) continue;
                }

                // DNS-13: Parse hosts-format ("0.0.0.0 a.com b.com") via IPAddress.TryParse, ingesting all host tokens.
                var parts = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length == 0) continue;

                int startIdx = parts.Length >= 2 && IPAddress.TryParse(parts[0], out _) ? 1 : parts.Length - 1;
                for (int i = startIdx; i < parts.Length; i++)
                {
                    var domain = DomainVerdictEngine.Normalize(parts[i]);
                    if (domain.Length < 3 || !domain.Contains('.'))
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
