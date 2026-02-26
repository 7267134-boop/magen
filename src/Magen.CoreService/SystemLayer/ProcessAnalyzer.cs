namespace Magen.CoreService.SystemLayer;

using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Extensions.Logging;

/// <summary>
/// Uses Win32 APIs to analyze if a process has a visible GUI window.
/// Includes a cache to prevent kernel bottlenecking during high network load.
/// </summary>
public class ProcessAnalyzer
{
    private readonly ILogger<ProcessAnalyzer> _logger;
    private readonly ConcurrentDictionary<uint, ProcessState> _cache = new();
    private readonly TimeSpan _cacheExpiration = TimeSpan.FromSeconds(5); // TTL

    public ProcessAnalyzer(ILogger<ProcessAnalyzer> logger)
    {
        _logger = logger;
    }

    private class ProcessState
    {
        public bool HasVisibleWindow { get; set; }
        public DateTime LastChecked { get; set; }
    }

    /// <summary>
    /// Determines if the given PID belongs to an application with a visible, uncloaked window.
    /// Fast path: checks local cache. Slow path: P/Invokes into Windows Kernel.
    /// </summary>
    public bool HasVisibleWindow(uint processId)
    {
        if (_cache.TryGetValue(processId, out ProcessState? state))
        {
            if (DateTime.UtcNow - state.LastChecked < _cacheExpiration)
            {
                return state.HasVisibleWindow;
            }
        }

        bool hasWindow = EvaluateWindowVisibility(processId);
        
        _cache[processId] = new ProcessState 
        { 
            HasVisibleWindow = hasWindow, 
            LastChecked = DateTime.UtcNow 
        };

        return hasWindow;
    }

    private bool EvaluateWindowVisibility(uint targetPid)
    {
        bool foundVisibleWindow = false;

        // EnumWindows iterates through all top-level windows on the screen.
        NativeMethods.EnumWindows((hwnd, lParam) =>
        {
            NativeMethods.GetWindowThreadProcessId(hwnd, out uint windowPid);
            
            if (windowPid == targetPid)
            {
                if (NativeMethods.IsWindowVisible(hwnd) && !IsWindowCloaked(hwnd))
                {
                    foundVisibleWindow = true;
                    return false; // Stop iterating, we found what we needed
                }
            }
            return true; // Continue iterating
        }, IntPtr.Zero);

        _logger.LogTrace($"PID {targetPid} UI Visibility: {foundVisibleWindow}");
        return foundVisibleWindow;
    }

    private static bool IsWindowCloaked(IntPtr hwnd)
    {
        int cloaked = 0;
        int result = NativeMethods.DwmGetWindowAttribute(hwnd, NativeMethods.DWMWA_CLOAKED, out cloaked, Marshal.SizeOf(typeof(int)));
        if (result == 0) // S_OK
        {
            return cloaked != 0;
        }
        return false;
    }

    private static class NativeMethods
    {
        public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool IsWindowVisible(IntPtr hWnd);

        [DllImport("dwmapi.dll")]
        public static extern int DwmGetWindowAttribute(IntPtr hwnd, int dwAttribute, out int pvAttribute, int cbAttribute);

        public const int DWMWA_CLOAKED = 14;
    }
}
