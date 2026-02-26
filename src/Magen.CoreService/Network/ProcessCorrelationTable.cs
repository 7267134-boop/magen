namespace Magen.CoreService.Network;

using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;

/// <summary>
/// O(1) thread-safe high-speed lock-free dictionary for mapping NetworkTuples to Process IDs.
/// </summary>
public class ProcessCorrelationTable
{
    // C# tuple to store the PID and whether it was determined to be Headless
    private readonly ConcurrentDictionary<NetworkTuple, (uint ProcessId, bool IsHeadless)> _table;
    private readonly ILogger<ProcessCorrelationTable> _logger;

    public ProcessCorrelationTable(ILogger<ProcessCorrelationTable> logger)
    {
        // Initialize with high concurrency level for performance
        int initialCapacity = 10000;
        int numProcs = Environment.ProcessorCount;
        _table = new ConcurrentDictionary<NetworkTuple, (uint, bool)>(numProcs, initialCapacity);
        _logger = logger;
    }

    /// <summary>
    /// Stores the Process ID associated with a specific network tuple.
    /// Called by the WINDIVERT_LAYER_SOCKET interceptor.
    /// </summary>
    public void RegisterProcess(NetworkTuple tuple, uint processId, bool isHeadless)
    {
        // AddOrUpdate so we don't throw if a port is rapidly reused
        _table.AddOrUpdate(tuple, (processId, isHeadless), (key, existingVal) => (processId, isHeadless));
        _logger.LogTrace($"Registered tuple: {tuple} to PID: {processId} (Headless: {isHeadless})");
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
            _logger.LogTrace($"Unregistered tuple: {tuple} from PID: {info.ProcessId}");
        }
    }
}
