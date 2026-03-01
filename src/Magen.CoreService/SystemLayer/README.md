# Magen Core Service - SystemLayer Module

This module forms the bedrock of the "Active Protection" and "Survivability" characteristics of the Magen architecture. It interacts directly with deep-level Windows components (WMI, Windows API via P/Invoke, and IPC) to ensure that the core service operates with extreme resilience, avoids unnecessary resource consumption, and resists administrative termination attempts.

## Core Objective

1. Discern background processes from user-facing ones (Load Management).
2. Provide IPC capability to notify the Watchdog that the service is alive.
3. Automatically revive dead ecosystem processes (WMI Tracking).
4. Lock down the service definition (SDDL) to prevent rogue/administrator shutdown commands.

## Key Files & Functions

### `ProcessAnalyzer.cs` -> Load Management (Phase 4)

Using Win32 API interactions, this class determines whether an active process identifier (PID) is tied to a visible user interface window.

* **`EnumWindowsProc` / `EnumWindows`**: P/Invokes into user32.dll to iterate over all active desktop windows.
* **`GetWindowThreadProcessId`**: Determines which process owns a specific enumerated window.
* **`HasVisibleWindow(uint processId)`**: Main entry point. Caches results for performance (critical for network traffic). If a process (like `svchost.exe`) has no visible GUI, it evaluates to `true` (Headless). The network interceptor uses this to apply a "Fast-Path", skipping heavy HTTP Proxy inspection for background services, preserving CPU/RAM processing power.

### `SecurityDescriptorHelper.cs` -> Self-Defense (Phase 5)

Leverages Windows Access Control Lists (DACLs) through Security Descriptor Definition Language (SDDL) manipulations.

* **`HardenServiceSecurity(string serviceName)`**: Uses `Advapi32.dll` (specifically `OpenSCManager`, `OpenService`, `SetServiceObjectSecurity`) to dynamically rewrite the service's permissions while it's running.
* It injects the SDDL string `D:(D;;WPDTDC;;;BA)`. This string explicitly **Denies** `Create`, `Stop`, and `Delete` actions against the service to the `BUILTIN\Administrators` group (`BA`). Thus, ordinary CLI commands like `sc stop MagenCore` result in an `Access Denied` error, even in an elevated prompt.

### `HeartbeatEmitter.cs` -> IPC Watchdog Signal (Phase 5)

Responsible for proving to the Watchdog Service that the Core is intact.

* **`Start()` / `EmitterLoopAsync()`**: Provisions an asynchronous `NamedPipeServerStream` (Named `MagenHeartbeatPipe`).
* Emits a constant stream of `HEARTBEAT|<timestamp>` messages every 500 milliseconds to any connected client. If the Core crashes or freezes, the loop halts, causing the client (Watchdog) to violently restart the service via the SCM API.

### `WmiProcessMonitor.cs` -> Immediate Crash Detection (Phase 5)

Acts as a secondary, instantaneous protective membrane utilizing Windows Management Instrumentation (WMI).

* **`Start()` / `OnProcessStopped(...)`**: Uses `ManagementEventWatcher` hooked into the WMI querying language `Win32_ProcessStopTrace`.
* Listens specifically for the termination of `MagenWatchdog.exe`. If a malicious actor successfully kills the Watchdog (before the Watchdog can restart the Core), the Core detects the death within milliseconds and spawns a new instance of the Watchdog immediately. This creates a mutually reinforcing "Dual-Process" lock mechanism.
