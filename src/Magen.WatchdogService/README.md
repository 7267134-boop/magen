# Magen Watchdog Service

This independent Worker Service project acts as the infallible Guardian for the `Magen.CoreService`. Because `Magen.CoreService` is susceptible to crash loops, intense memory pressure (from the proxy), or intentional termination attempts by sophisticated users/malware, the Watchdog operates in an enclosed, lightweight vacuum merely measuring the Core's vital signs.

## Core Objective

1. Monitor the life-pulse of the Core Service using Named Pipes.
2. Terminate the Core violently upon cardiac arrest.
3. Automatically revive the Core Service using native Service Control Manager functions if it's dead.
4. Mutually lock the entire system (Dual-Process architecture).

## Key Files & Functions

### `Program.cs`

The standard entry point bootstrapping the .NET 8 Worker. Configured strictly as a `Windows Service`. It registers `Worker.cs` into the background hosted service execution model with minimal footprints.

### `Worker.cs` -> The Guardian (Phase 5)

The absolute pulse-monitor of the `Magen` protection suite. Extremely slim, devoid of heavy processing or network dependencies.

* **`ExecuteAsync(CancellationToken)`**: Triggered at service sequence startup limit.
  1. *WMI Secondary Monitor*: Automatically instantiates an external tracker (`WmiProcessMonitor`) pointing backward at `MagenCore.exe`. Therefore, the Watchdog itself receives instantaneous notification if the Core process trace halts.
  2. *Named Pipe Client*: Launches a perpetual connection loop targeting the `MagenHeartbeatPipe` stream.
  3. *The Heartbeat Loop*: Once connected, sets a strict Read-Timeout (`2000` milliseconds). It attempts to read arbitrary byte signals blasted by the Core service.
  4. *The Extinction Event*: If 2 seconds elapse and no data stream is read from the pipe (indicating the Core is frozen, overloaded, deadlocked, or murdered), it intentionally traps an `IOException` or `TimeoutException`. It instantly terminates the pipe stream, generates an Error, and invokes `RestartCoreService()`.
* **`RestartCoreService()`**:
  * Leverages standard `System.Diagnostics.Process` calls targeting the `sc.exe` (Service Controller) native utility.
  * Attempts `sc stop MagenCore`, and follows immediately with `sc start MagenCore`.
  * If the Core is entirely locked down via SDDL, the SCM recovery model intervenes to violently restore the process namespace.

### Dual-Node Symbiosis

Because `Magen.CoreService` possesses a completely identical logic block (in its `WmiProcessMonitor.cs` scanning the execution trace of `MagenWatchdog.exe`), it behaves biologically.

* If a User kills the Core: The Watchdog detects the pulse-loss and Restarts the Core.
* If a User kills the Watchdog: The Core detects the trace-death and Restarts the Watchdog.
Neither can be terminated concurrently by a single administrator CLI command, mathematically prohibiting non-simultaneous service bypass strategies.
