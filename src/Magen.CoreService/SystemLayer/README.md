# 1. Module/Project Name

Magen SystemLayer Module

## 2. Objective

Forms the bedrock of the "Active Protection" and "Survivability" characteristics of the architecture. It interacts directly with Windows components (WMI, Windows API via P/Invoke) to ensure resilient operation, manage load, and resist administrative termination.

## 3. Architecture Overview

Operates at the intersection of user-mode service security and desktop windowing. Uses push/pull strategies for UI tracking (EnumWindows + WinEvent hooks) and leverages kernel notification mechanisms (WMI StopTrace) alongside SDDL injection for unbreakable dual-service mutual protection.

## 4. Data/Execution Flow

1. **Load Management:** `ProcessAnalyzer` is queried by the Network module. It checks if the PID corresponds to a visible UI window.
2. **Fast-Pathing:** If headless, traffic avoids payload inspection.
3. **Survivability (Boot):** `SecurityDescriptorHelper` injects a Deny ACE into the service's DACL, blocking `sc stop`.
4. **Survivability (Runtime):** `HeartbeatEmitter` streams a signal over an IPC Named Pipe to the Watchdog.
5. **Crash Detection:** `WmiProcessMonitor` listens to `Win32_ProcessStopTrace` events. If a partner process dies, it instantly spawns a new one via `sc start`.

## 5. Key Components

- `ProcessAnalyzer.cs`: P/Invokes `user32.dll` to manage UI visibility caching.
- `SecurityDescriptorHelper.cs`: Adjusts Service DACL via SDDL (`D:(D;;WPDTDC;;;BA)`).
- `HeartbeatEmitter.cs`: Asynchronous `NamedPipeServerStream` broadcasting lifecycle state.
- `WmiProcessMonitor.cs`: Uses `ManagementEventWatcher` hooked into WMI query language.

## 6. Dependencies

- **External:** Windows API (`user32.dll`, `advapi32.dll`, `dwmapi.dll`), System.Management (WMI).
- **Internal:** Relies on Magen.Shared definitions and the cross-process Watchdog service.

## 7. Security Posture

- **Tamper-Proofing:** Explicitly denies `Create`, `Stop`, and `Delete` actions against the service to the `BUILTIN\Administrators` group.
- **Fail-Closed Dual-Process:** If the Core crashes or freezes, Watchdog violently restarts it. If Watchdog dies, Core detects and revives it instantly.

## 8. Known Limitations/Edge Cases

- The `ProcessAnalyzer` relies on WinEvent hooks, which can miss events out-of-context. A 30s TTL cache limits the window of incorrect background-process classification.
- Requires Administrative privileges (LocalSystem in prod) to rewrite SDDL and subscribe to WMI kernel traces.

## 9. Configuration/Environment

- The process analyzer's WinEvent hook must run on a dedicated background thread with an active message loop (`GetMessage`/`DispatchMessage`).

## 10. Testing/Verification

- `SCM Tests`: Try to run `sc stop MagenCore` from an Admin prompt. It must fail with `Access Denied`.
- `Survivability Tests`: Terminate `MagenWatchdog.exe` forcefully; verify `Magen.CoreService` automatically resurrects it within 1 second.
