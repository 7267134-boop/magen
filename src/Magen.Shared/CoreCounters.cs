namespace Magen.Shared;

/// <summary>
/// PROCESS-WIDE RUNTIME COUNTERS surfaced over the STATUS command frame and /api/stats (Magen 3.2).
/// Lives in Magen.Shared so every module can increment without a host dependency.
/// All operations are Interlocked-based (lock-free on the hot path).
/// </summary>
public sealed class CoreCounters
{
    private long _flowsProcessed;
    private long _aiJobsCompleted;
    private long _dnsQueries;
    private long _l05CacheHits;
    private long _domFilteredPages;
    private long _aiTimeouts;

    public long FlowsProcessed => Interlocked.Read(ref _flowsProcessed);
    public long AiJobsCompleted => Interlocked.Read(ref _aiJobsCompleted);
    public long DnsQueries => Interlocked.Read(ref _dnsQueries);
    public long L05CacheHits => Interlocked.Read(ref _l05CacheHits);
    public long DomFilteredPages => Interlocked.Read(ref _domFilteredPages);
    public long AiTimeouts => Interlocked.Read(ref _aiTimeouts);

    public void IncrementFlow() => Interlocked.Increment(ref _flowsProcessed);
    public void IncrementAiJob() => Interlocked.Increment(ref _aiJobsCompleted);
    public void IncrementDnsQuery() => Interlocked.Increment(ref _dnsQueries);
    public void IncrementL05CacheHit() => Interlocked.Increment(ref _l05CacheHits);
    public void IncrementDomFilteredPage() => Interlocked.Increment(ref _domFilteredPages);
    public void IncrementAiTimeout() => Interlocked.Increment(ref _aiTimeouts);

    /// <summary>Backward-compatible snapshot for STATUS reply.</summary>
    public (long Flows, long AiJobs) Snapshot()
        => (FlowsProcessed, AiJobsCompleted);

    /// <summary>Extended telemetry snapshot for /api/stats (Task 8 contract).</summary>
    public (long Flows, long AiJobs, long DnsQueries, long L05CacheHits, long DomFilteredPages, long AiTimeouts) ExtendedSnapshot()
        => (FlowsProcessed, AiJobsCompleted, DnsQueries, L05CacheHits, DomFilteredPages, AiTimeouts);
}
