namespace Magen.Shared.Traffic;

/// <summary>
/// Abstracts the process visibility analysis used by the traffic interceptor
/// to determine if a process is headless (no visible UI window).
/// </summary>
public interface IProcessAnalyzer
{
    /// <summary>
    /// Returns true if the given PID owns at least one visible, uncloaked window.
    /// </summary>
    bool HasVisibleWindow(uint processId);
}
