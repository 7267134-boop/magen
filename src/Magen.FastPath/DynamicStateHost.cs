namespace Magen.FastPath;

using Magen.Shared;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

/// <summary>
/// DYNAMIC STATE HOSTED SERVICE ⟲ task extension (user lists survive restarts).
/// Lifecycle contract:
///   • Start: restore persisted dynamic lists into <see cref="DynamicListStore"/>.
///     Current-schema load faults (corrupt/unknown) trigger ONE legacy-v1 migration
///     attempt before degrading to "fresh install" semantics. NEVER THROWS — a
///     broken state file must not prevent service startup (fail-safe matrix ⟲).
///   • Run: periodic atomic snapshot save (crash mid-save keeps last good state ⟲).
///   • Stop: final best-effort flush serialized against periodic timer ticks.
/// Persistence mechanics (atomic temp+rename, schema versioning, expired-entry
/// exclusion) live entirely in <see cref="DynamicStatePersistence"/> — single
/// responsibility, no duplication.
/// </summary>
internal sealed class DynamicStateHost : IHostedService, IDisposable
{
    /// <summary>
    /// Periodic save cadence. TUNING PLACEHOLDER (see docs/TUNING.md §state):
    /// safe default pending final calibration; restart-flush covers most churn.
    /// </summary>
    public static readonly TimeSpan SaveInterval = TimeSpan.FromMinutes(5);

    private readonly DynamicListStore _store;
    private readonly DynamicStatePersistence _persistence;
    private readonly ILogger<DynamicStateHost> _logger;
    private readonly IShardedVerdictStore? _verdictStore;
    private readonly object _saveLock = new();
    private Timer? _saveTimer;
    private long _saveFaults;
    private volatile bool _stopped;
    private volatile bool _startupLoadFaulted;

    public DynamicStateHost(DynamicListStore store,
                            DynamicStatePersistence persistence,
                            ILogger<DynamicStateHost> logger,
                            IShardedVerdictStore? verdictStore = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _persistence = persistence ?? throw new ArgumentNullException(nameof(persistence));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _verdictStore = verdictStore;
    }

    /// <summary>
    /// Restores dynamic lists on startup with transient-fault overwrite protection (STOR-16)
    /// and immediate MGD2 re-encryption after legacy v1 migration (STOR-12).
    /// </summary>
    public Task StartAsync(CancellationToken cancellationToken)
    {
        _stopped = false;
        _startupLoadFaulted = false;
        try
        {
            var restored = _persistence.Load(_store);
            if (_persistence.LastLoadFaults > 0)
            {
                // Corrupt/current-incompatible snapshot ⇒ one legacy migration attempt.
                // LOW-32 (SCR-20261226-22): Use LoadOrMigrate (supports encrypted v1 migration!) instead of plaintext-only LoadLegacyV1.
                var migrated = _persistence.LoadOrMigrate(_store);
                _logger.LogWarning(
                    "Dynamic-state snapshot unusable ({Faults} fault(s)); legacy-v1 migration restored {Migrated} entry(ies).",
                    _persistence.LastLoadFaults, migrated);
                if (migrated > 0)
                {
                    // STOR-12: Immediately upgrade migrated v1 plaintext entries to encrypted MGD2 on disk.
                    lock (_saveLock)
                    {
                        SaveCoreLocked();
                    }
                }
                else
                {
                    // STOR-16: Prevent periodic/shutdown saves from wiping an unreadable state file with an empty store.
                    _startupLoadFaulted = true;
                }
            }
            else
            {
                _logger.LogInformation(
                    "Dynamic lists restored from persistent state: {Count} live entry(ies).",
                    restored);
            }
        }
        catch (Exception ex)
        {
            // Belt-and-suspenders: persistence already contains its faults, but a
            // startup must survive even an unexpected failure mode ⟲.
            _startupLoadFaulted = true;
            _logger.LogError(ex, "Unexpected fault restoring dynamic state - starting with empty lists.");
        }

        // LOW-39 (SCR-20261226-22): Dispose any previous timer before starting a new one on restart.
        _saveTimer?.Dispose();
        _saveTimer = new Timer(SaveTick, null, DueTime(), SaveInterval);
        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        _saveTimer?.Change(Timeout.Infinite, Timeout.Infinite);
        lock (_saveLock)
        {
            _stopped = true;
            SaveCoreLocked(); // final flush serialized with any in-flight SaveTick
        }
        return Task.CompletedTask;
    }

    // ── internals ──

    private static TimeSpan DueTime() => SaveInterval; // first tick = first periodic save

    private void SaveTick(object? state)
    {
        lock (_saveLock)
        {
            if (_stopped) return;
            SaveCoreLocked();
        }
    }

    private void SaveCoreLocked()
    {
        if (_startupLoadFaulted)
        {
            if (_store.LiveCount(DateTime.UtcNow.Ticks) == 0)
            {
                _logger.LogWarning(
                    "Skipping dynamic-state save: startup load faulted and in-memory store is still empty (preserving on-disk file).");
                return;
            }
            _startupLoadFaulted = false;
        }

        try
        {
            _store.EvictExpired(DateTime.UtcNow.Ticks);
            var bytes = _persistence.Save(_store);
            _verdictStore?.Flush();
            _logger.LogDebug("Dynamic-state snapshot saved ({Bytes} bytes).", bytes);
        }
        catch (Exception ex)
        {
            Interlocked.Increment(ref _saveFaults);
            _logger.LogWarning(ex,
                "Dynamic-state save failed (cumulative faults: {Faults}) - last good state preserved.",
                Interlocked.Read(ref _saveFaults));
        }
    }

    public void Dispose()
    {
        lock (_saveLock)
        {
            _stopped = true;
            _saveTimer?.Dispose();
            _saveTimer = null;
        }
    }
}
