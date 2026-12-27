namespace Magen.FastPath;

using System.Text.Json;
using System.Text.Json.Serialization;

/// <summary>
/// DICTIONARY INGESTION ⟲ (docs/module-2-fastpath/blocklist-ingestion.md).
/// Reads the developer dictionary JSON (artifacts/datasets/text/dictionary-dev.json)
/// and builds the three runtime artifacts:
///   • Bloom membership filter  ← severity-3 terms ("block" action)
///   • Radix rule set           ← explicit domain rules (future; terms seed scoring)
///   • Scoring term set         ← severity 1–2 terms for TextScoringEngine
/// Fail-safe: malformed JSON ⇒ exception at startup (loud), never silent bypass.
/// </summary>
internal sealed record DictionaryTerm(
    string Term, string CategoryId, int Severity, string Lang);

internal sealed record DictionaryCategoryDto(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("severity")] int Severity,
    [property: JsonPropertyName("default_action")] string DefaultAction,
    [property: JsonPropertyName("terms")] Dictionary<string, List<string>> Terms);

internal sealed record DictionaryDocument(
    [property: JsonPropertyName("version")] string Version,
    [property: JsonPropertyName("categories")] List<DictionaryCategoryDto> Categories);

internal sealed class DictionaryIngestionResult
{
    public BloomFilter BlockFilter { get; set; } = null!;
    public RadixRuleSet Rules { get; set; } = null!;
    public HashSet<string> ScoreTerms { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, int> SeverityByTerm { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> AllowlistTerms { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public int TotalTerms { get; internal set; }
}

internal static class DictionaryIngestion
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true
    };

    /// <summary>Parses the dictionary document from disk.</summary>
    public static DictionaryDocument LoadDocument(string path)
    {
        var json = File.ReadAllText(path);
        return JsonSerializer.Deserialize<DictionaryDocument>(json, JsonOpts)
               ?? throw new InvalidDataException($"Dictionary parse failed: {path}");
    }

    /// <summary>
    /// Builds all fast-path structures from a document.
    /// Expected size hint scales with the number of block-action terms.
    /// </summary>
    public static DictionaryIngestionResult Ingest(DictionaryDocument doc)
    {
        ArgumentNullException.ThrowIfNull(doc);

        var blockTerms = new List<string>();
        var result = new DictionaryIngestionResult
        {
            Rules = new RadixRuleSet(),
            ScoreTerms = new HashSet<string>(StringComparer.OrdinalIgnoreCase),
            SeverityByTerm = new(StringComparer.OrdinalIgnoreCase)
        };

        foreach (var cat in doc.Categories ?? [])
        {
            foreach (var (lang, terms) in cat.Terms ?? [])
            {
                foreach (var raw in terms ?? [])
                {
                    if (raw is null) continue;
                    var term = raw.Trim();
                    // Skip review placeholders — they must never reach the filter.
                    if (term.Length == 0 || term.StartsWith("PLACEHOLDER", StringComparison.Ordinal))
                        continue;

                    result.TotalTerms++;
                    result.SeverityByTerm[term] = cat.Severity;

                    // SCR-20261226-17 (MED-81): Case-insensitive DefaultAction with loud failure on unknown action.
                    string action = (cat.DefaultAction ?? string.Empty).Trim().ToLowerInvariant();
                    switch (action)
                    {
                        case "block":
                            blockTerms.Add(term);
                            break;
                        case "score":
                            result.ScoreTerms.Add(term);
                            break;
                        case "allow":
                            result.AllowlistTerms.Add(term);
                            // Promote to RadixRuleSet ONLY if term is a syntactically valid non-public-suffix domain.
                            if (TryExtractValidDomainRule(term, out var normDomain))
                                result.Rules.Allow(normDomain);
                            break;
                        default:
                            throw new InvalidDataException($"Unknown dictionary default_action '{cat.DefaultAction}' in category '{cat.Id}'.");
                    }
                }
            }
        }

        // Size the filter generously: FP ≤1% at current volume, room to grow ×4.
        var expected = Math.Max(64, blockTerms.Count * 4);
        result.BlockFilter = new BloomFilter(expectedItems: expected, falsePositiveRate: 0.01);
        foreach (var t in blockTerms) result.BlockFilter.Add(t);

        return result;
    }

    private static bool TryExtractValidDomainRule(string rawTerm, out string normDomain)
    {
        normDomain = string.Empty;
        if (!rawTerm.Contains('.') || rawTerm.EndsWith('.') || rawTerm.StartsWith('.') || rawTerm.Contains(' ') || rawTerm.Contains('\t'))
            return false;

        string candidate = DomainVerdictEngine.Normalize(rawTerm);
        if (candidate.Length < 3 || !candidate.Contains('.'))
            return false;
        if (System.Net.IPAddress.TryParse(candidate, out _))
            return false;
        if (UrlPrefixRuleStore.IsBarePublicSuffix(candidate.AsSpan()))
            return false;

        var labels = candidate.Split('.');
        if (labels.Length < 2)
            return false;

        string tld = labels[^1];
        if (tld.Length < 2)
            return false;

        for (int i = 0; i < labels.Length; i++)
        {
            var lbl = labels[i];
            if (lbl.Length == 0 || lbl.Length > 63 || lbl[0] == '-' || lbl[^1] == '-')
                return false;
        }

        normDomain = candidate;
        return true;
    }

    /// <summary>Convenience: load + ingest in one call.</summary>
    public static DictionaryIngestionResult LoadAndIngest(string path)
        => Ingest(LoadDocument(path));
}
