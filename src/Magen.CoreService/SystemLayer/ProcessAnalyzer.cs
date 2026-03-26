namespace Magen.CoreService.SystemLayer;

using System;
using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Extensions.Logging;

/// <summary>
/// Determines if a process has a visible GUI window.
///
/// Architecture: hybrid push + pull strategy for optimal performance:
///   - Push: SetWinEventHook subscribes to EVENT_OBJECT_SHOW/HIDE to invalidate cache
///     entries when windows appear or disappear (no polling required).
///   - Pull: On cache miss, EnumWindows performs a one-time full scan.
///   - TTL: 30-second cache expiration as safety net for missed events.
///
/// Purpose: Facilitates the "Load Management" phase by identifying background UI-less 
/// processes (like svchost) whose traffic can be fast-pathed without deep HTTP inspection.
/// 
/// Dependencies:
///   - user32.dll, dwmapi.dll (P/Invoke)
/// 
/// Side Effects:
///   - Installs a global WinEvent hooks on a dedicated background thread.
///   - Maintains a concurrent dictionary cache of PID visibility states.
/// </summary>
public class ProcessAnalyzer : Magen.Shared.Traffic.IProcessAnalyzer, IDisposable
{
    private readonly ILogger<ProcessAnalyzer> _logger;
    private readonly ConcurrentDictionary<uint, ProcessState> _cache = new();
    private readonly TimeSpan _cacheExpiration = TimeSpan.FromSeconds(30);
    private readonly Timer _cacheEvictionTimer;

    // Win event hook handles — must be stored to prevent GC collection
    private IntPtr _showHook = IntPtr.Zero;
    private IntPtr _hideHook = IntPtr.Zero;
    private NativeMethods.WinEventDelegate? _hookDelegate;
    private Thread? _hookThread;
    private uint _hookThreadId;
    private readonly ManualResetEventSlim _hooksInstalled = new(false);

    public ProcessAnalyzer(ILogger<ProcessAnalyzer> logger)
    {
        _logger = logger;
        InstallEventHooks();
        
        // Periodic eviction of stale PIDs (processes that exited without visibility events)
        _cacheEvictionTimer = new Timer(EvictStaleCache, null, TimeSpan.FromMinutes(2), TimeSpan.FromMinutes(2));
    }

    private class ProcessState
    {
        public bool HasVisibleWindow { get; set; }
        public DateTime LastChecked { get; set; }
    }

    /// <summary>
    /// Returns true if the given PID owns a visible, uncloaked window.
    /// Fast path: checks local cache. Slow path: P/Invokes EnumWindows.
    /// 
    /// Inputs:
    ///   - processId: The PID to evaluate.
    /// Returns: True if at least one visible window is owned by the PID.
    /// Side Effects: Triggers a pull-based enum scan on cache misses and updates the cache.
    /// </summary>
    public bool HasVisibleWindow(uint processId)
    {
        if (_cache.TryGetValue(processId, out ProcessState? state))
        {
            if (DateTime.UtcNow - state.LastChecked < _cacheExpiration)
                return state.HasVisibleWindow;
        }

        bool hasWindow = EvaluateWindowVisibility(processId);
        
        // Use AddOrUpdate for thread-safety — the WinEvent hook thread
        // may invalidate (TryRemove) this entry between our TryGetValue and this write.
        _cache.AddOrUpdate(processId,
            _ => new ProcessState { HasVisibleWindow = hasWindow, LastChecked = DateTime.UtcNow },
            (_, existing) => { existing.HasVisibleWindow = hasWindow; existing.LastChecked = DateTime.UtcNow; return existing; });

        return hasWindow;
    }

    // ─── Push-based cache invalidation via WinEvent hooks ───

    private void InstallEventHooks()
    {
        _hookThread = new Thread(HookThreadProc)
        {
            IsBackground = true,
            Name = "MagenWinEventHookThread"
        };
        _hookThread.Start();
        
        // Wait briefly for hooks to install
        _hooksInstalled.Wait(TimeSpan.FromSeconds(2));
    }

    private void HookThreadProc()
    {
        _hookThreadId = NativeMethods.GetCurrentThreadId();

        try
        {
            // Must store delegate to prevent GC from collecting it while the hook is active
            _hookDelegate = OnWinEvent;

            // EVENT_OBJECT_SHOW = 0x8002, EVENT_OBJECT_HIDE = 0x8003
            // WINEVENT_OUTOFCONTEXT = 0x0000 (callback runs in our thread, not the target process)
            _showHook = NativeMethods.SetWinEventHook(
                0x8002, 0x8002, IntPtr.Zero, _hookDelegate, 0, 0, 0x0000);
            _hideHook = NativeMethods.SetWinEventHook(
                0x8003, 0x8003, IntPtr.Zero, _hookDelegate, 0, 0, 0x0000);

            if (_showHook != IntPtr.Zero && _hideHook != IntPtr.Zero)
                _logger.LogInformation("ProcessAnalyzer: WinEvent hooks installed. UI caching is active.");
            else
                _logger.LogWarning("ProcessAnalyzer: Failed to install WinEvent hooks. Falling back to poll-only mode.");
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "ProcessAnalyzer: Could not install WinEvent hooks.");
        }
        finally
        {
            _hooksInstalled.Set();
        }

        // Standard Win32 Message Pump required for WINEVENT_OUTOFCONTEXT
        int bRet;
        while ((bRet = NativeMethods.GetMessage(out var msg, IntPtr.Zero, 0, 0)) != 0)
        {
            if (bRet == -1) break; // Error occurred
            NativeMethods.TranslateMessage(ref msg);
            NativeMethods.DispatchMessage(ref msg);
        }

        // Thread exiting - clean up hooks ON THE SAME THREAD that created them
        if (_showHook != IntPtr.Zero) NativeMethods.UnhookWinEvent(_showHook);
        if (_hideHook != IntPtr.Zero) NativeMethods.UnhookWinEvent(_hideHook);
        _showHook = IntPtr.Zero;
        _hideHook = IntPtr.Zero;
        _logger.LogInformation("ProcessAnalyzer: WinEvent loop terminated gracefully.");
    }

    private void OnWinEvent(IntPtr hWinEventHook, uint eventType, IntPtr hwnd, int idObject, int idChild, uint dwEventThread, uint dwmsEventTime)
    {
        // idObject == 0 (OBJID_WINDOW) means it's the window itself, not a child/scrollbar
        if (idObject != 0 || hwnd == IntPtr.Zero) return;

        NativeMethods.GetWindowThreadProcessId(hwnd, out uint pid);
        if (pid > 0 && pid != 4)
        {
            // Invalidate the cache entry so next packet lookup gets fresh data
            _cache.TryRemove(pid, out _);
        }
    }

    // ─── Pull-based evaluation (fallback on cache miss) ───

    private bool EvaluateWindowVisibility(uint targetPid)
    {
        bool foundVisibleWindow = false;

        NativeMethods.EnumWindows((hwnd, lParam) =>
        {
            NativeMethods.GetWindowThreadProcessId(hwnd, out uint windowPid);
            
            if (windowPid == targetPid)
            {
                if (NativeMethods.IsWindowVisible(hwnd) && !IsWindowCloaked(hwnd))
                {
                    foundVisibleWindow = true;
                    return false; // Stop iterating
                }
            }
            return true;
        }, IntPtr.Zero);

        _logger.LogTrace("PID {Pid} UI Visibility: {Visible}", targetPid, foundVisibleWindow);
        return foundVisibleWindow;
    }

    private static bool IsWindowCloaked(IntPtr hwnd)
    {
        int cloaked = 0;
        int result = NativeMethods.DwmGetWindowAttribute(hwnd, NativeMethods.DWMWA_CLOAKED, out cloaked, sizeof(int));
        return result == 0 && cloaked != 0;
    }

    public void Dispose()
    {
        if (_hookThreadId != 0)
        {
            // Post WM_QUIT to break the GetMessage loop causing thread cleanup
            NativeMethods.PostThreadMessage(_hookThreadId, NativeMethods.WM_QUIT, UIntPtr.Zero, IntPtr.Zero);
            _hookThread?.Join(2000);
        }
        
        _cacheEvictionTimer.Dispose();
        _hooksInstalled.Dispose();
    }

    private void EvictStaleCache(object? state)
    {
        int evicted = 0;
        DateTime cutoff = DateTime.UtcNow - _cacheExpiration;
        foreach (var kvp in _cache)
        {
            if (kvp.Value.LastChecked < cutoff)
            {
                if (_cache.TryRemove(kvp.Key, out _))
                    evicted++;
            }
        }
        if (evicted > 0)
            _logger.LogDebug("Evicted {Count} stale entries from ProcessAnalyzer cache.", evicted);
    }

    private static class NativeMethods
    {
        public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
        public delegate void WinEventDelegate(IntPtr hWinEventHook, uint eventType, IntPtr hwnd, int idObject, int idChild, uint dwEventThread, uint dwmsEventTime);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool IsWindowVisible(IntPtr hWnd);

        [DllImport("user32.dll")]
        public static extern IntPtr SetWinEventHook(uint eventMin, uint eventMax, IntPtr hmodWinEventProc, WinEventDelegate lpfnWinEventProc, uint idProcess, uint idThread, uint dwFlags);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool UnhookWinEvent(IntPtr hWinEventHook);

        [DllImport("dwmapi.dll")]
        public static extern int DwmGetWindowAttribute(IntPtr hwnd, int dwAttribute, out int pvAttribute, int cbAttribute);

        public const int DWMWA_CLOAKED = 14;

        [DllImport("kernel32.dll")]
        public static extern uint GetCurrentThreadId();

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool PostThreadMessage(uint idThread, uint Msg, UIntPtr wParam, IntPtr lParam);

        [DllImport("user32.dll")]
        public static extern int GetMessage(out MSG lpMsg, IntPtr hWnd, uint wMsgFilterMin, uint wMsgFilterMax);

        [DllImport("user32.dll")]
        public static extern bool TranslateMessage(ref MSG lpMsg);

        [DllImport("user32.dll")]
        public static extern IntPtr DispatchMessage(ref MSG lpMsg);

        public const uint WM_QUIT = 0x0012;

        [StructLayout(LayoutKind.Sequential)]
        public struct MSG
        {
            public IntPtr hwnd;
            public uint message;
            public UIntPtr wParam;
            public IntPtr lParam;
            public uint time;
            public POINT pt;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct POINT
        {
            public int x;
            public int y;
        }
    }
}
