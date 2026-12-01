namespace Magen.FastPath;

using System.IO;
using System.Security;
using System.Text.Json;
using Magen.Shared;
using Microsoft.Extensions.Logging;

/// <summary>
/// DYNAMIC PROFILE LOADER ⟲ (docs/DYNAMIC-INTENSITY.md §6 configuration &amp; migration,
/// §8.1 user-configurable budgets/retention). Loads the active
/// <see cref="IntensityProfile"/> from the first existing document in
/// <see cref="Constants.DynamicProfileSearchPaths"/> (deploy-time ProgramData override
/// wins over the repo seed, mirroring TrustPolicySearchPaths semantics).
///
/// SAFE-BEHAVIOR MATRIX (fail-safe ⟲ system doctrine — this loader NEVER throws):
///   • missing file            ⇒ documented safe default intensity 50
///   • unreadable/corrupt JSON ⇒ warning logged, next search path tried, else default
///   • unknown future schema   ⇒ do-not-guess ⟲ default (config doctrine 01.5)
///   • legacy v1 flat thresholds ⇒ MigrateFromV1() maps to intensity 50
/// Confidence thresholds ALWAYS derive from intensity alone; storage overrides apply
/// on top via <see cref="DynamicProfileConfig.ApplyTo"/> (strictness is not a knob).
/// </summary>
internal static class DynamicProfileLoader
{
    /// <summary>Documented safe default when no valid profile document is found.</summary>
    /// TUNING PLACEHOLDER (docs/TUNING.md §7); static readonly per Rule-5 doctrine
    /// (numeric literals outside Constants.cs must not be const).
    public static readonly double DefaultIntensity = 50.0;

    private const string KnownSchemaTag = "magen-dynamic-profile/1";

    /// <summary>Convenience overload using the deployment search paths.</summary>
    public static IntensityProfile Load(ILogger? logger = null) =>
        Load(Constants.DynamicProfileSearchPaths, logger);

    /// <summary>
    /// Scans candidate paths in order; first parsable document wins. Any fault is
    /// contained to that candidate (warning + continue) and the method always
    /// returns a usable immutable profile.
    /// </summary>
    public static IntensityProfile Load(IReadOnlyList<string> searchPaths, ILogger? logger = null)
    {
        ArgumentNullException.ThrowIfNull(searchPaths);

        foreach (var path in searchPaths)
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) continue;
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var doc = JsonDocument.Parse(
                    fs, new JsonDocumentOptions { AllowTrailingCommas = true });

                var profile = Parse(doc);
                if (profile is not null)
                {
                    logger?.LogInformation(
                        "Dynamic filtering profile loaded from {Path}: intensity={Intensity} (clamped={Clamped})",
                        path, profile.Intensity, profile.WasClamped);
                    return profile;
                }

                logger?.LogWarning(
                    "Dynamic filtering profile at {Path} uses an unknown schema - ignoring (do-not-guess ⟲).",
                    path);
            }
            catch (Exception ex) when (ex is JsonException or IOException
                                            or UnauthorizedAccessException or NotSupportedException
                                            or SecurityException or ArgumentException)
            {
                logger?.LogWarning(ex,
                    "Dynamic filtering profile at {Path} could not be read - trying next candidate.",
                    path);
            }
        }

        logger?.LogWarning(
            "No valid dynamic filtering profile found - falling back to safe default intensity {Default}.",
            DefaultIntensity);
        return SafeDefault();
    }

    /// <summary>
    /// Parses one dynamic-filtering document into a profile.
    /// Returns null when the document is not a recognizable schema (caller decides
    /// fallback policy). Unit-testable without touching the filesystem.
    /// </summary>
    public static IntensityProfile? Parse(JsonDocument doc)
    {
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object) return null;

        // Schema gate (STOR-20): require exact token boundary after KnownSchemaTag so /10 or /12 is rejected.
        if (root.TryGetProperty("$schema_note", out var schemaNote) &&
            schemaNote.ValueKind == JsonValueKind.String &&
            !HasExactSchemaTag(schemaNote.GetString()!))
            return null;

        // Legacy v1 flat-threshold configs migrate to intensity 50 (docs §6).
        if (!root.TryGetProperty("intensity", out var intensityEl))
            return IsLegacyV1(root)
                ? FromConfig(DynamicProfileConfig.MigrateFromV1())
                : null;

        if (intensityEl.ValueKind != JsonValueKind.Number ||
            !intensityEl.TryGetDouble(out var intensity) ||
            !double.IsFinite(intensity))
            return null;

        root.TryGetProperty("storage_overrides", out var overridesEl);
        var o = overridesEl.ValueKind == JsonValueKind.Object ? overridesEl : default;

        return FromConfig(new DynamicProfileConfig(
            Intensity: intensity,
            HistoryBudgetMb: Num<long>(o, "historyBudgetMb"),
            HistoryRetentionDays: Num<int>(o, "historyRetentionDays"),
            WhitelistBudgetKb: Num<long>(o, "whitelistBudgetKb"),
            WhitelistTtlDays: Num<int>(o, "whitelistTtlDays"),
            BlacklistBudgetKb: Num<long>(o, "blacklistBudgetKb"),
            BlacklistTtlDays: Num<int>(o, "blacklistTtlDays"),
            ScoreCacheBudgetMb: Num<long>(o, "scoreCacheBudgetMb")));
    }

    private static bool HasExactSchemaTag(string note)
    {
        int idx = note.IndexOf(KnownSchemaTag, StringComparison.OrdinalIgnoreCase);
        while (idx >= 0)
        {
            int end = idx + KnownSchemaTag.Length;
            bool leftOk = idx == 0 || !char.IsLetterOrDigit(note[idx - 1]);
            bool rightOk = end == note.Length || !char.IsLetterOrDigit(note[end]);
            if (leftOk && rightOk)
                return true;
            idx = note.IndexOf(KnownSchemaTag, end, StringComparison.OrdinalIgnoreCase);
        }
        return false;
    }

    private static bool IsLegacyV1(JsonElement root) =>
        root.TryGetProperty("pageBlockThreshold", out _) ||
        root.TryGetProperty("thresholds", out _);

    private static IntensityProfile FromConfig(DynamicProfileConfig cfg) =>
        cfg.ApplyTo(IntensityProfile.FromIntensity(cfg.Intensity ?? DefaultIntensity));

    private static IntensityProfile SafeDefault() =>
        DynamicProfileConfig.MigrateFromV1().ApplyTo(IntensityProfile.FromIntensity(DefaultIntensity));

    private static T? Num<T>(JsonElement obj, string name) where T : struct
    {
        if (obj.ValueKind != JsonValueKind.Object ||
            !obj.TryGetProperty(name, out var el) ||
            el.ValueKind != JsonValueKind.Number)
            return null;

        if (typeof(T) == typeof(int))
            return el.TryGetInt32(out var i) ? (T)(object)i : null;

        if (typeof(T) == typeof(long))
            return el.TryGetInt64(out var l) ? (T)(object)l : null;

        return null;
    }
}
