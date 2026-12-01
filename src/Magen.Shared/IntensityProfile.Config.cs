namespace Magen.Shared;

/// <summary>
/// Configuration DTO ⟲ schema 'magen-dynamic-profile/1' (dynamic-filtering.json).
/// User-facing knobs: budgets + retention override the intensity-derived defaults;
/// thresholds always derive from intensity (single source of truth for strictness).
/// All budgets and TTLs are clamped to safe non-negative bounds before bit-shifting
/// or TimeSpan construction to prevent negative values or integer overflow.
/// </summary>
public sealed record DynamicProfileConfig(
    double? Intensity,
    long? HistoryBudgetMb,
    int? HistoryRetentionDays,
    long? WhitelistBudgetKb,
    int? WhitelistTtlDays,
    long? BlacklistBudgetKb,
    int? BlacklistTtlDays,
    long? ScoreCacheBudgetMb)
{
    public const long MinHistoryBudgetMb = 1;
    public const long MaxHistoryBudgetMb = 4096;          // 4 GiB cap (prevents << 20 overflow)
    public const int MinHistoryRetentionDays = 1;
    public const int MaxHistoryRetentionDays = 365;
    public const long MinWhitelistBudgetKb = 1;
    public const long MaxWhitelistBudgetKb = 65_536;      // 64 MiB cap
    public const long MinBlacklistBudgetKb = 1;
    public const long MaxBlacklistBudgetKb = 262_144;     // 256 MiB cap
    public const long MinScoreCacheBudgetMb = 1;
    public const long MaxScoreCacheBudgetMb = 2048;       // 2 GiB cap
    public const int MinTtlDays = 1;
    public const int MaxTtlDays = 3650;                   // 10-year cap

    /// <summary>MIGRATION ⟲ (docs §6): v1 flat-threshold configs map to intensity=50.</summary>
    public static DynamicProfileConfig MigrateFromV1() =>
        new(Intensity: 50, null, null, null, null, null, null, null);

    /// <summary>Applies user storage overrides onto the derived defaults with safe clamping.</summary>
    public IntensityProfile ApplyTo(IntensityProfile baseProfile)
    {
        var historyMb = Math.Clamp(
            HistoryBudgetMb ?? Math.Max(MinHistoryBudgetMb, baseProfile.HistoryBudgetBytes >> 20),
            MinHistoryBudgetMb, MaxHistoryBudgetMb);

        var retentionDays = Math.Clamp(
            HistoryRetentionDays ?? baseProfile.HistoryRetentionDays,
            MinHistoryRetentionDays, MaxHistoryRetentionDays);

        var whitelistKb = Math.Clamp(
            WhitelistBudgetKb ?? Math.Max(MinWhitelistBudgetKb, baseProfile.WhitelistBudgetBytes >> 10),
            MinWhitelistBudgetKb, MaxWhitelistBudgetKb);

        var blacklistKb = Math.Clamp(
            BlacklistBudgetKb ?? Math.Max(MinBlacklistBudgetKb, baseProfile.BlacklistBudgetBytes >> 10),
            MinBlacklistBudgetKb, MaxBlacklistBudgetKb);

        var scoreCacheMb = Math.Clamp(
            ScoreCacheBudgetMb ?? Math.Max(MinScoreCacheBudgetMb, baseProfile.ScoreCacheBudgetBytes >> 20),
            MinScoreCacheBudgetMb, MaxScoreCacheBudgetMb);

        var whitelistTtl = WhitelistTtlDays is null
            ? baseProfile.WhitelistTtl
            : TimeSpan.FromDays(Math.Clamp(WhitelistTtlDays.Value, MinTtlDays, MaxTtlDays));

        var blacklistTtl = BlacklistTtlDays is null
            ? baseProfile.BlacklistTtl
            : TimeSpan.FromDays(Math.Clamp(BlacklistTtlDays.Value, MinTtlDays, MaxTtlDays));

        return baseProfile with
        {
            HistoryBudgetBytes = historyMb << 20,
            HistoryRetentionDays = retentionDays,
            WhitelistBudgetBytes = whitelistKb << 10,
            BlacklistBudgetBytes = blacklistKb << 10,
            ScoreCacheBudgetBytes = scoreCacheMb << 20,
            WhitelistTtl = whitelistTtl,
            BlacklistTtl = blacklistTtl,
        };
    }
}
