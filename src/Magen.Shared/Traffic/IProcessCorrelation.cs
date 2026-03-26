namespace Magen.Shared.Traffic;

/// <summary>
/// Abstracts the process correlation table that maps network connections
/// to OS process IDs. Used by the proxy to associate HTTP sessions
/// with their originating processes.
/// </summary>
public interface IProcessCorrelation
{
    /// <summary>
    /// Attempts to find PID and headless status for a given source connection.
    /// </summary>
    bool TryGetProcessInfoBySource(uint sourceAddr, ushort sourcePort, byte protocol, out uint pid, out bool isHeadless);
}
