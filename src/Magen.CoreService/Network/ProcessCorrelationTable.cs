namespace Magen.CoreService.Network;

using System.Collections.Concurrent;
using System.Threading;
using Microsoft.Extensions.Logging;

/// <summary>
/// O(1) thread-safe high-speed lock-free dictionary for mapping NetworkTuples to Process IDs.
/// Includes TTL-based eviction to prevent unbounded memory growth from stale connections.
/// </summary>
public class ProcessCorrelationTable : IDisposable
{
    // C# tuple to store the PID, whether it was determined to be Headless, and when it was registered
    private readonly ConcurrentDictionary<NetworkTuple, (uint ProcessId, bool IsHeadless, DateTime RegisteredAt)> _table;
    private readonly ILogger<ProcessCorrelationTable> _logger;
    private readonly Timer _evictionTimer;
    private readonly TimeSpan _entryTtl = TimeSpan.FromMinutes(5); // Entries expire after 5 minutes
    private readonly TimeSpan _evictionInterval = TimeSpan.FromSeconds(60); // Run eviction every 60 seconds

    public ProcessCorrelationTable(ILogger<ProcessCorrelationTable> logger)
    {
        // Initialize with high concurrency level for performance
        int initialCapacity = 10000;
        int numProcs = Environment.ProcessorCount;
        _table = new ConcurrentDictionary<NetworkTuple, (uint, bool, DateTime)>(numProcs, initialCapacity);
        _logger = logger;
        
        // Start periodic eviction timer
        _evictionTimer = new Timer(EvictStaleEntries, null, _evictionInterval, _evictionInterval);
    }

    /// <summary>
    /// Stores the Process ID associated with a specific network tuple.
    /// Called by the WINDIVERT_LAYER_SOCKET interceptor.
    /// </summary>
    public void RegisterProcess(NetworkTuple tuple, uint processId, bool isHeadless)
    {
        // ConcurrentDictionary indexer is thread-safe for simple set operations
        _table[tuple] = (processId, isHeadless, DateTime.UtcNow);
        _logger.LogTrace("Registered tuple: {Tuple} to PID: {Pid} (Headless: {IsHeadless})", tuple, processId, isHeadless);
    }

    /// <summary>
    /// Retrieves the Process info for a given tuple.
    /// Called by the WINDIVERT_LAYER_NETWORK interceptor.
    /// </summary>
    public bool TryGetProcessInfo(NetworkTuple tuple, out uint processId, out bool isHeadless)
    {
        if (_table.TryGetValue(tuple, out var info))
        {
            processId = info.ProcessId;
            isHeadless = info.IsHeadless;
            return true;
        }

        processId = 0;
        isHeadless = true;
        return false;
    }
    
    /// <summary>
    /// Removes a tuple mapping when a connection closes.
    /// </summary>
    public void UnregisterProcess(NetworkTuple tuple)
    {
        if (_table.TryRemove(tuple, out var info))
        {
            _logger.LogTrace("Unregistered tuple: {Tuple} from PID: {Pid}", tuple, info.ProcessId);
        }
    }

    /// <summary>
    /// Periodically removes entries older than _entryTtl to prevent memory leaks.
    /// </summary>
    private void EvictStaleEntries(object? state)
    {
        int evicted = 0;
        DateTime cutoff = DateTime.UtcNow - _entryTtl;

        foreach (var kvp in _table)
        {
            if (kvp.Value.RegisteredAt < cutoff)
            {
                if (_table.TryRemove(kvp.Key, out _))
                {
                    evicted++;
                }
            }
        }

        if (evicted > 0)
        {
            _logger.LogDebug("Evicted {Count} stale entries from ProcessCorrelationTable. Remaining: {Remaining}", evicted, _table.Count);
        }
    }

    public void Dispose()
    {
        _evictionTimer.Dispose();
    }
}
