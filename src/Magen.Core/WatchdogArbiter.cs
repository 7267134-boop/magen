namespace Magen.Core;

using Magen.Shared;

/// <summary>
/// WATCHDOG RESTART ARBITER (Magen 3.2 Unified — [R06-P2-01]).
/// Thread-safe supervision policy:
/// • Rolling restart budget: 5 per minute — exhaustion => deliberate LOCKDOWN (WFP deny-all persists).
/// • Graded crash-loop backoff (1s -> 2s -> 5s -> 15s) via <see cref="ConsecutiveStartupFailures"/>.
/// • Supports signed short-lived upgrade maintenance windows (<see cref="EnterUpgradeWindow"/>) so
///   authorized upgrades (--prepare-upgrade) are not treated as tamper attacks.
/// </summary>
internal sealed class WatchdogArbiter
{
    public const int BudgetMaxRestarts = 5;
    public static readonly TimeSpan BudgetWindow = TimeSpan.FromMinutes(1);

    private readonly object _gate = new();
    private readonly Queue<DateTimeOffset> _recentRestarts = new();
    private readonly TimeSpan _cooldownAfterLockdown = TimeSpan.FromSeconds(30);
    private bool _inLockdown;
    private DateTimeOffset? _lockdownUntil;
    private DateTimeOffset? _upgradeWindowUntil;
    private DateTimeOffset _maxSeenUtc = DateTimeOffset.MinValue;
    private int _consecutiveStartupFailures;

    private DateTimeOffset NormalizeNowLocked(DateTimeOffset nowUtc)
    {
        if (nowUtc < _maxSeenUtc)
            return _maxSeenUtc;
        _maxSeenUtc = nowUtc;
        return nowUtc;
    }

    public bool InLockdown
    {
        get { lock (_gate) return _inLockdown; }
    }

    public int RecentRestarts
    {
        get { lock (_gate) return _recentRestarts.Count; }
    }

    public int ConsecutiveStartupFailures
    {
        get { lock (_gate) return _consecutiveStartupFailures; }
    }

    public DateTimeOffset? LockdownUntil
    {
        get { lock (_gate) return _lockdownUntil; }
    }

    /// <summary>Opens an authorized upgrade maintenance window (capped at 120s).</summary>
    public void EnterUpgradeWindow(DateTimeOffset nowUtc, TimeSpan duration)
    {
        var maxDur = TimeSpan.FromSeconds(Constants.UpgradeWindowSeconds);
        var clamped = duration <= TimeSpan.Zero ? maxDur : (duration > maxDur ? maxDur : duration);
        lock (_gate)
        {
            var effectiveNow = NormalizeNowLocked(nowUtc);
            _upgradeWindowUntil = effectiveNow + clamped;
        }
    }

    /// <summary>True while an authorized upgrade window is active.</summary>
    public bool IsInUpgradeWindow(DateTimeOffset nowUtc)
    {
        lock (_gate)
        {
            var effectiveNow = NormalizeNowLocked(nowUtc);
            return _upgradeWindowUntil.HasValue && effectiveNow < _upgradeWindowUntil.Value;
        }
    }

    /// <summary>Returns graded crash-loop backoff delay: 1s -> 2s -> 5s -> 15s ([R06-P2-01]).</summary>
    public TimeSpan GetNextBackoffDelay()
    {
        int failures;
        lock (_gate) failures = _consecutiveStartupFailures;
        int seconds = failures switch
        {
            <= 1 => Constants.WatchdogBackoffStep1Seconds,
            2 => Constants.WatchdogBackoffStep2Seconds,
            3 => Constants.WatchdogBackoffStep3Seconds,
            _ => Constants.WatchdogBackoffMaxSeconds,
        };
        return TimeSpan.FromSeconds(seconds);
    }

    public bool OnServiceDied(DateTimeOffset nowUtc)
    {
        lock (_gate)
        {
            var effectiveNow = NormalizeNowLocked(nowUtc);
            if (_upgradeWindowUntil.HasValue && effectiveNow < _upgradeWindowUntil.Value)
                return false;

            _consecutiveStartupFailures++;

            if (_inLockdown)
            {
                if (effectiveNow >= _lockdownUntil)
                {
                    _inLockdown = false;
                    _recentRestarts.Clear();
                    for (int i = 0; i < BudgetMaxRestarts; i++)
                        _recentRestarts.Enqueue(effectiveNow);
                    return true;
                }
                return false;
            }

            _recentRestarts.Enqueue(effectiveNow);
            TrimWindow(effectiveNow);

            if (_recentRestarts.Count > BudgetMaxRestarts)
            {
                EnterLockdown(effectiveNow);
                return false;
            }
            return true;
        }
    }

    public void OnHealthyHeartbeat(DateTimeOffset nowUtc)
    {
        lock (_gate)
        {
            var effectiveNow = NormalizeNowLocked(nowUtc);
            _inLockdown = false;
            _consecutiveStartupFailures = 0;
            while (_recentRestarts.Count > 0 &&
                   effectiveNow - _recentRestarts.Peek() > BudgetWindow * 2)
            {
                _recentRestarts.Dequeue();
            }
        }
    }

    private void TrimWindow(DateTimeOffset nowUtc)
    {
        while (_recentRestarts.Count > 0 && nowUtc - _recentRestarts.Peek() > BudgetWindow)
            _recentRestarts.Dequeue();
    }

    private void EnterLockdown(DateTimeOffset nowUtc)
    {
        _inLockdown = true;
        _lockdownUntil = nowUtc + _cooldownAfterLockdown;
    }
}
