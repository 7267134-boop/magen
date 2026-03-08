namespace Magen.CoreService.Network;

using System.Collections.Concurrent;
using System.Threading;
using Microsoft.Extensions.Logging;

/// <summary>
/// O(1) thread-safe high-speed lock-free dictionary for mapping NetworkTuples to Process IDs.
/// Includes TTL-based eviction to prevent unbounded memory growth from stale connections.
/// 
/// Purpose: Maintains the critical state mapping between layer 3/4 network activity and 
/// layer 7 application identity (PID) so the proxy knows whether to fast-path or decrypt.
/// 
/// Dependencies:
///   - System.Collections.Concurrent
/// 
/// Side Effects:
///   - Spawns a background Timer for periodic stale entry eviction.
/// </summary>
public class ProcessCorrelationTable : IDisposable
{
    // C# tuple to store the PID, whether it was determined to be Headless, and when it was last seen
    private readonly ConcurrentDictionary<NetworkTuple, (uint ProcessId, bool IsHeadless, DateTime LastSeen)> _table;
    private readonly ConcurrentDictionary<(uint SrcAddr, ushort SrcPort, byte Protocol), NetworkTuple> _sourceIndex;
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
        _sourceIndex = new ConcurrentDictionary<(uint, ushort, byte), NetworkTuple>(numProcs, initialCapacity);
        _logger = logger;
        
        // Start periodic eviction timer
        _evictionTimer = new Timer(EvictStaleEntries, null, _evictionInterval, _evictionInterval);
    }

    /// <summary>
    /// Stores the Process ID associated with a specific network tuple.
    /// Called by the WINDIVERT_LAYER_SOCKET interceptor.
    /// 
    /// Inputs:
    ///   - tuple: The 5-tuple network identifier.
    ///   - processId: The originating PID.
    ///   - isHeadless: Boolean indicating if the process lacks a visible UI.
    /// Side Effects: Inserts or updates two concurrent dictionaries.
    /// </summary>
    public void RegisterProcess(NetworkTuple tuple, uint processId, bool isHeadless)
    {
        // ConcurrentDictionary indexer is thread-safe for simple set operations
        _table[tuple] = (processId, isHeadless, DateTime.UtcNow);
        _sourceIndex[(tuple.SourceAddress, tuple.SourcePort, tuple.Protocol)] = tuple;
        _logger.LogTrace("Registered tuple: {Tuple} to PID: {Pid} (Headless: {IsHeadless})", tuple, processId, isHeadless);
    }

    /// <summary>
    /// Retrieves the Process info for a given tuple.
    /// Called by the WINDIVERT_LAYER_NETWORK interceptor.
    /// 
    /// Inputs:
    ///   - tuple: The network 5-tuple.
    /// Outputs:
    ///   - processId: The mapped PID, or 0 if unknown.
    ///   - isHeadless: True if headless, false if UI or unknown (defaults to Proxy Route).
    /// Returns: True if mapping found, false otherwise.
    /// Side Effects: Refreshes the TTL timestamp on successful lookup.
    /// </summary>
    public bool TryGetProcessInfo(NetworkTuple tuple, out uint processId, out bool isHeadless)
    {
        if (_table.TryGetValue(tuple, out var info))
        {
            processId = info.ProcessId;
            isHeadless = info.IsHeadless;
            // Update timestamp to ensure active connections are not evicted
            _table[tuple] = (processId, isHeadless, DateTime.UtcNow);
            return true;
        }

        processId = 0;
        isHeadless = false; // Fix: Unknown traffic MUST be routed to Proxy (Fail-Closed)
        return false;
    }

    /// <summary>
    /// Retrieves the Process info using only the original source characteristics (used by Proxy).
    /// </summary>
    public bool TryGetProcessInfoBySource(uint srcAddr, ushort srcPort, byte protocol, out uint processId, out bool isHeadless)
    {
        if (_sourceIndex.TryGetValue((srcAddr, srcPort, protocol), out var tuple))
        {
            return TryGetProcessInfo(tuple, out processId, out isHeadless);
        }
        processId = 0;
        isHeadless = false;
        return false;
    }
    
    /// <summary>
    /// Removes a tuple mapping when a connection closes.
    /// </summary>
    public void UnregisterProcess(NetworkTuple tuple)
    {
        if (_table.TryRemove(tuple, out var info))
        {
            _sourceIndex.TryRemove((tuple.SourceAddress, tuple.SourcePort, tuple.Protocol), out _);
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
            if (kvp.Value.LastSeen < cutoff)
            {
                if (_table.TryRemove(kvp.Key, out _))
                {
                    _sourceIndex.TryRemove((kvp.Key.SourceAddress, kvp.Key.SourcePort, kvp.Key.Protocol), out _);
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
