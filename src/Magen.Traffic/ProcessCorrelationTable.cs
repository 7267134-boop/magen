namespace Magen.Traffic;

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
internal class ProcessCorrelationTable : IProcessCorrelation, IDisposable
{
    // C# tuple to store the PID, whether it was determined to be Headless, and when it was last seen
    private readonly ConcurrentDictionary<NetworkTuple, (uint ProcessId, bool IsHeadless, DateTime LastSeen)> _table;
    private readonly ConcurrentDictionary<(uint SrcAddr, ushort SrcPort, byte Protocol), NetworkTuple> _sourceIndex;
    private readonly ILogger<ProcessCorrelationTable> _logger;
    private readonly Timer _evictionTimer;
    private readonly TimeSpan _entryTtl = TimeSpan.FromMinutes(5); // Entries expire after 5 minutes
    private readonly TimeSpan _evictionInterval = TimeSpan.FromSeconds(60); // Run eviction every 60 seconds

    private readonly IProcessAnalyzer _processAnalyzer;
    private readonly CancellationTokenSource _pollingCts = new();
    private Task? _pollingTask;

    [System.Runtime.InteropServices.DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize, bool bOrder, int ulAf, int tableClass, uint reserved);

    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential, Pack = 4)]
    private unsafe struct MIB_TCPROW_OWNER_PID
    {
        public uint state;
        public uint localAddr;
        public fixed byte localPort[4];
        public uint remoteAddr;
        public fixed byte remotePort[4];
        public uint owningPid;
    }

    public ProcessCorrelationTable(ILogger<ProcessCorrelationTable> logger, IProcessAnalyzer processAnalyzer)
    {
        int initialCapacity = 10000;
        int numProcs = Environment.ProcessorCount;
        _table = new ConcurrentDictionary<NetworkTuple, (uint, bool, DateTime)>(numProcs, initialCapacity);
        _sourceIndex = new ConcurrentDictionary<(uint, ushort, byte), NetworkTuple>(numProcs, initialCapacity);
        _logger = logger;
        _processAnalyzer = processAnalyzer;
        
        _evictionTimer = new Timer(EvictStaleEntries, null, _evictionInterval, _evictionInterval);
        _pollingTask = Task.Run(() => PollingLoop(_pollingCts.Token));
    }

    private void PollingLoop(CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            try
            {
                PollTcpTable();
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Error polling TCP table");
            }

            // Sleep 50ms - frequent enough to catch short-lived connections,
            // cheap enough to consume ~0.1% CPU.
            Thread.Sleep(50);
        }
    }

    private void PollTcpTable()
    {
        int size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, true, 2, 5, 0); // AF_INET = 2, TCP_TABLE_OWNER_PID_ALL = 5
        if (size == 0) return;

        IntPtr tcpTable = System.Runtime.InteropServices.Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(tcpTable, ref size, true, 2, 5, 0) == 0)
            {
                int numberOfEntries = System.Runtime.InteropServices.Marshal.ReadInt32(tcpTable);
                IntPtr rowPtr = tcpTable + 4; // Skip dwNumEntries

                unsafe
                {
                    for (int i = 0; i < numberOfEntries; i++)
                    {
                        MIB_TCPROW_OWNER_PID* row = (MIB_TCPROW_OWNER_PID*)rowPtr;
                        rowPtr += sizeof(MIB_TCPROW_OWNER_PID);

                        if (row->owningPid == 0 || row->owningPid == 4) continue; // Skip System
                        if (row->localAddr == 0x0100007F || row->remoteAddr == 0x0100007F) continue; // Skip localhost

                        // WinDivert feeds us network-byte-order `ushort`s where ushort memory bytes are swapped.
                        // Because row->localPort is a fixed byte array (which internally lives as contiguous memory), 
                        // we can cast its address to get exactly the first two bytes in memory as a ushort.
                        ushort localPortNet = *(ushort*)row->localPort;
                        ushort remotePortNet = *(ushort*)row->remotePort;

                        var tuple = new NetworkTuple(row->localAddr, row->remoteAddr, localPortNet, remotePortNet, 6); // 6 = TCP
                        
                        // Register if not exist — use TryAdd to avoid TOCTOU race
                        if (!_table.ContainsKey(tuple))
                        {
                            bool isHeadless = !_processAnalyzer.HasVisibleWindow(row->owningPid);
                            _table.TryAdd(tuple, (row->owningPid, isHeadless, DateTime.UtcNow));
                            _sourceIndex.TryAdd((tuple.SourceAddress, tuple.SourcePort, tuple.Protocol), tuple);
                        }
                    }
                }
            }
        }
        finally
        {
            System.Runtime.InteropServices.Marshal.FreeHGlobal(tcpTable);
        }
    }

    public void RegisterProcess(NetworkTuple tuple, uint processId, bool isHeadless)
    {
        _table[tuple] = (processId, isHeadless, DateTime.UtcNow);
        _sourceIndex[(tuple.SourceAddress, tuple.SourcePort, tuple.Protocol)] = tuple;
        _logger.LogTrace("Registered tuple: {Tuple} to PID: {Pid} (Headless: {IsHeadless})", tuple, processId, isHeadless);
    }

    public bool TryGetProcessInfo(NetworkTuple tuple, out uint processId, out bool isHeadless)
    {
        if (_table.TryGetValue(tuple, out var info))
        {
            processId = info.ProcessId;
            isHeadless = info.IsHeadless;
            // Touch LastSeen to prevent eviction of active connections.
            // ConcurrentDictionary uses fine-grained per-bucket locking, not a global lock,
            // so the write contention here is minimal.
            _table[tuple] = (processId, isHeadless, DateTime.UtcNow);
            return true;
        }

        processId = 0;
        isHeadless = false;
        return false;
    }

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
    
    public void UnregisterProcess(NetworkTuple tuple)
    {
        if (_table.TryRemove(tuple, out var info))
        {
            _sourceIndex.TryRemove((tuple.SourceAddress, tuple.SourcePort, tuple.Protocol), out _);
            _logger.LogTrace("Unregistered tuple: {Tuple} from PID: {Pid}", tuple, info.ProcessId);
        }
    }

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
        _pollingCts.Cancel();
        if (_pollingTask != null)
        {
            try { _pollingTask.Wait(1000); } catch { }
        }
        _pollingCts.Dispose();
        _evictionTimer.Dispose();
    }
}
