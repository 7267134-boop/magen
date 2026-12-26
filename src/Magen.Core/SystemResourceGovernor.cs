namespace Magen.Core;

using System.Diagnostics;
using System.Runtime.InteropServices;
using Magen.Shared;

/// <summary>
/// LIVE SYSTEM RESOURCE GOVERNOR (Magen 3.2 Unified — [R06-P3-01]).
/// Monitors real-time battery state (Win32 GetSystemPowerStatus), GC memory load,
/// process CPU utilization, and MMF ring-buffer queue depth (<see cref="ReportPendingRingJobs"/>).
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why):
/// - What: Implements <see cref="IResourceBudgetProvider"/> in <c>Magen.Core</c> (internal per Rule 2).
/// - How: Samples Win32 <c>GetSystemPowerStatus</c>, <c>GC.GetGCMemoryInfo()</c>, process CPU delta,
///   and atomic MMF queue counter; derives adaptive tiling/video multipliers while NEVER relaxing
///   Fail-Closed guarantees on Mehadrin tiers.
/// - Why: Prevents laptop battery drain and CPU saturation during dense crowd/video scanning.
/// </remarks>
internal sealed class SystemResourceGovernor : IResourceBudgetProvider
{
    private readonly object _cpuLock = new();
    // LOW-05 (SCR-20261226-21): Use monotonic Stopwatch ticks so backward NTP clock jumps never freeze CPU sampling.
    private long _lastCpuSampleTimestamp = Stopwatch.GetTimestamp();
    private TimeSpan _lastTotalProcessorTime = GetCurrentProcessTotalProcessorTime();
    private double _lastCpuPercent;
    private int _pendingRingJobs;

    public void ReportPendingRingJobs(int pendingJobs)
        => Interlocked.Exchange(ref _pendingRingJobs, Math.Max(0, pendingJobs));

    public SystemResourceSnapshot GetCurrentSnapshot()
    {
        var now = DateTimeOffset.UtcNow;
        var (onBattery, batteryPct, batterySaver) = QueryPowerStatus();
        double cpuPct = SampleCpuPercent();
        double memLoad = SampleMemoryLoadRatio();
        int pendingJobs = Volatile.Read(ref _pendingRingJobs);

        ResourcePressureLevel pressure = ClassifyPressure(onBattery, batteryPct, batterySaver, cpuPct, memLoad, pendingJobs);
        (double tileMult, double videoMult) = pressure switch
        {
            ResourcePressureLevel.Critical => (0.35, 0.40),
            ResourcePressureLevel.Elevated => (0.60, 0.65),
            ResourcePressureLevel.PowerSaving => (0.70, 0.75),
            _ => (1.00, 1.00),
        };

        return new SystemResourceSnapshot(
            Pressure: pressure,
            IsOnBattery: onBattery,
            BatteryPercent: batteryPct,
            IsBatterySaverActive: batterySaver,
            CpuUsagePercent: Math.Round(cpuPct, 1),
            MemoryLoadRatio: Math.Round(memLoad, 3),
            PendingRingJobs: pendingJobs,
            TileBudgetMultiplier: tileMult,
            VideoSampleBudgetMultiplier: videoMult,
            CapturedAtUtc: now);
    }

    internal static ResourcePressureLevel ClassifyPressure(
        bool onBattery, int batteryPct, bool batterySaver,
        double cpuPct, double memLoad, int pendingJobs)
    {
        if (cpuPct >= Constants.ResourceCriticalCpuPercent ||
            memLoad >= 0.92 ||
            (onBattery && batteryPct <= Constants.ResourceCriticalBatteryPercent))
        {
            return ResourcePressureLevel.Critical;
        }

        if (cpuPct >= Constants.ResourceHighCpuPercent ||
            memLoad >= Constants.ResourceHighMemoryLoadRatio ||
            pendingJobs >= Constants.ResourceHighQueueDepth)
        {
            return ResourcePressureLevel.Elevated;
        }

        if (batterySaver || (onBattery && batteryPct <= Constants.ResourceLowBatteryPercent))
        {
            return ResourcePressureLevel.PowerSaving;
        }

        return ResourcePressureLevel.Nominal;
    }

    private double SampleCpuPercent()
    {
        lock (_cpuLock)
        {
            var currentTimestamp = Stopwatch.GetTimestamp();
            var elapsedMs = Stopwatch.GetElapsedTime(_lastCpuSampleTimestamp, currentTimestamp).TotalMilliseconds;
            if (elapsedMs < 250.0)
                return _lastCpuPercent;

            var currentCpu = GetCurrentProcessTotalProcessorTime();
            var cpuDeltaMs = (currentCpu - _lastTotalProcessorTime).TotalMilliseconds;
            _lastCpuSampleTimestamp = currentTimestamp;
            _lastTotalProcessorTime = currentCpu;

            double raw = (cpuDeltaMs / (elapsedMs * Math.Max(1, Environment.ProcessorCount))) * 100.0;
            _lastCpuPercent = double.IsFinite(raw) ? Math.Clamp(raw, 0.0, 100.0) : 0.0;
            return _lastCpuPercent;
        }
    }

    private static TimeSpan GetCurrentProcessTotalProcessorTime()
    {
        using var proc = Process.GetCurrentProcess();
        return proc.TotalProcessorTime;
    }

    private static double SampleMemoryLoadRatio()
    {
        var info = GC.GetGCMemoryInfo();
        if (info.HighMemoryLoadThresholdBytes <= 0)
            return 0.0;
        double ratio = (double)info.MemoryLoadBytes / info.HighMemoryLoadThresholdBytes;
        return double.IsFinite(ratio) ? Math.Clamp(ratio, 0.0, 1.0) : 0.0;
    }

    private static (bool OnBattery, int Percent, bool BatterySaver) QueryPowerStatus()
    {
        if (!OperatingSystem.IsWindows())
            return (false, 100, false);

        try
        {
            if (GetSystemPowerStatus(out var status))
            {
                bool onBattery = status.ACLineStatus == 0;
                int pct = status.BatteryLifePercent <= 100 ? status.BatteryLifePercent : 100;
                bool saver = (status.SystemStatusFlag & 1) != 0;
                return (onBattery, pct, saver);
            }
        }
        catch { }

        return (false, 100, false);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SYSTEM_POWER_STATUS
    {
        public byte ACLineStatus;
        public byte BatteryFlag;
        public byte BatteryLifePercent;
        public byte SystemStatusFlag;
        public uint BatteryLifeTime;
        public uint BatteryFullLifeTime;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetSystemPowerStatus(out SYSTEM_POWER_STATUS lpSystemPowerStatus);
}
