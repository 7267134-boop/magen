# Magen.WatchdogService

Lightweight guardian service that monitors `Magen.CoreService` and restarts it if terminated. Part of the Dual-Service survivability architecture.

## Architecture

- **Heartbeat Client**: Connects to CoreService's Named Pipe and expects periodic heartbeat messages. If heartbeat times out, restarts CoreService via SCM.
- **WMI Process Monitor**: Subscribes to `Win32_ProcessStopTrace` for instantaneous crash detection (from `Magen.Shared`).
- **Lightweight Deployment**: References only `Magen.Shared` — no WinDivert, Titanium, or WFP dependencies.

## Dependencies

| Package | Purpose |
|---|---|
| `Microsoft.Extensions.Hosting.WindowsServices` | Windows Service hosting |
| **`Magen.Shared`** (project ref) | `WmiProcessMonitor` |

## Key Design Decisions

- **No CoreService reference**: Previously referenced the full CoreService project, pulling in WinDivert and Titanium transitive dependencies. Now uses `Magen.Shared` for minimal footprint.
- **DI-injected WmiProcessMonitor**: Registered as singleton via factory delegate in `Program.cs`, targeting `MagenCore.exe`.
