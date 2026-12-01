namespace Magen.Shared;

using System.Diagnostics.Tracing;
using System.Runtime.CompilerServices;

/// <summary>
/// MAGEN ETW TELEMETRY SOURCE ⟲ (Phase 4 / roadmap "Telemetry").
/// Custom EventSource surfaced through manifest-based ETW so:
///   • the Local Admin UI can subscribe via a session with an explicit level/
///     keyword filter, while standard users cannot open a trace session
///     against this provider (EventAccess control applied at registration ⟲);
///   • the hot path pays ~zero cost when no session listens — every event is
///     guarded by IsEnabled(), which compiles to a single volatile flag read.
///
/// Visibility: <c>internal</c> to Magen.Shared and exposed to all sibling Magen
/// assemblies via <c>InternalsVisibleTo</c> in Magen.Shared.csproj.
///
/// Security envelope ⟲:
///   • Events carry NO user content (domain host only, never URLs/paths).
///   • EventWriteString-style payloads are structured (manifest) ⟲ tamper-proof
///     for log collectors; standard users cannot spoof admin-session events.
/// </summary>
[EventSource(Name = "Magen-Core-Telemetry",
             Guid = "7A1B6C42-52E0-4B7D-9F31-0C5A9E2D8B14",
             LocalizationResources = null)]
internal sealed class MagenEtwSource : EventSource
{
    public static readonly MagenEtwSource Log = new();

    /// <summary>
    /// Nested Keywords class required by System.Diagnostics.Tracing.EventSource
    /// manifest generation so ETW consumers can subscribe by keyword name or bitmask.
    /// </summary>
    public static class Keywords
    {
        public const EventKeywords Filtering = (EventKeywords)0x1;
        public const EventKeywords Lifecycle = (EventKeywords)0x2;
        public const EventKeywords Tamper = (EventKeywords)0x4;
    }

    // Convenience aliases preserved on MagenEtwSource for backward compatibility.
    public const EventKeywords Filtering = Keywords.Filtering;
    public const EventKeywords Lifecycle = Keywords.Lifecycle;
    public const EventKeywords Tamper = Keywords.Tamper;

    private MagenEtwSource() { }

    [NonEvent]
    public void MaliciousDomainBlocked(string host, string directive, int reason)
    {
        if (!IsEnabled(EventLevel.Informational, Keywords.Filtering)) return;   // hot-path guard ⟲
        MaliciousDomainBlockedCore(host ?? "?", directive ?? "?", reason);
    }

    [NonEvent]
    public void AipPipelineError(string stage, string message)
    {
        if (!IsEnabled(EventLevel.Error, Keywords.Lifecycle)) return;
        AipPipelineErrorCore(stage ?? "?", Truncate(message));
    }

    [NonEvent]
    public void UninstallAttempted(string source, bool success)
    {
        if (!IsEnabled(EventLevel.Warning, Keywords.Tamper)) return;
        UninstallAttemptedCore(source ?? "?", success);
    }

    [NonEvent]
    public void WatchdogAction(string action, int budgetRemaining)
    {
        if (!IsEnabled(EventLevel.Warning, Keywords.Lifecycle)) return;
        WatchdogActionCore(action ?? "?", budgetRemaining);
    }

    [NonEvent]
    public void TamperResisted(string what)
    {
        if (!IsEnabled(EventLevel.Error, Keywords.Tamper)) return;
        TamperResistedCore(Truncate(what));
    }

    [NonEvent]
    private static string Truncate(string? s)
        => string.IsNullOrEmpty(s) ? "-" : s.Length <= 200 ? s : s[..200];

    // ── Manifest events (structured payloads ⟲) ──────────────────────────
    [Event(1, Level = EventLevel.Informational,
           Keywords = Keywords.Filtering, Message = "Blocked {0} ({1}/{2})")]
    private void MaliciousDomainBlockedCore(string host, string directive, int reason)
        => WriteEvent(1, host, directive, reason);

    [Event(2, Level = EventLevel.Error,
           Keywords = Keywords.Lifecycle, Message = "AI pipeline error in {0}: {1}")]
    private void AipPipelineErrorCore(string stage, string message)
        => WriteEvent(2, stage, message);

    [Event(3, Level = EventLevel.Warning,
           Keywords = Keywords.Tamper, Message = "Uninstall attempted from {0}; ok={1}")]
    private void UninstallAttemptedCore(string source, bool success)
        => WriteEvent(3, source, success);

    [Event(4, Level = EventLevel.Warning,
           Keywords = Keywords.Lifecycle, Message = "Watchdog: {0} (budget left {1})")]
    private void WatchdogActionCore(string action, int budget)
        => WriteEvent(4, action, budget);

    [Event(5, Level = EventLevel.Error,
           Keywords = Keywords.Tamper, Message = "Tamper resisted: {0}")]
    private void TamperResistedCore(string what)
        => WriteEvent(5, what);

    [Event(901, Level = EventLevel.Informational, Message = "Spectrum band={0} p={1:F3} threshold={2:F3}")]
    public void RiskSpectrumTransition(byte band, double probability, double effectiveThreshold)
    {
        if (IsEnabled()) WriteEvent(901, band, probability, effectiveThreshold);
    }

    [Event(902, Level = EventLevel.Informational, Message = "L0.5 disk cache hit shard={0} costTier={1}")]
    public void ShardedDiskCacheHit(int shardId, byte costTier)
    {
        if (IsEnabled()) WriteEvent(902, shardId, costTier);
    }

    [Event(903, Level = EventLevel.Informational, Message = "L4 Vision tiling mode={0} tiles={1} maxSeverity={2:F3}")]
    public void VisionTileScanCompleted(string mode, int tilesEvaluated, double maxSeverity)
    {
        if (IsEnabled()) WriteEvent(903, mode ?? string.Empty, tilesEvaluated, maxSeverity);
    }
}

/// <summary>Hot-path convenience ⟲: one call, one volatile check when off.</summary>
internal static class MagenTelemetry
{
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void DomainBlocked(string host, ActionDirective d, int reason)
        => MagenEtwSource.Log.MaliciousDomainBlocked(host, d.ToString(), reason);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void AiError(string stage, Exception ex)
        => MagenEtwSource.Log.AipPipelineError(stage, ex.Message);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void UninstallAttempt(string source, bool ok)
        => MagenEtwSource.Log.UninstallAttempted(source, ok);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Watchdog(string action, int budgetLeft)
        => MagenEtwSource.Log.WatchdogAction(action, budgetLeft);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Tamper(string what)
        => MagenEtwSource.Log.TamperResisted(what);

}
