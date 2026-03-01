# Magen — Fail-Closed Network Filtering System

A Windows kernel-level network filtering system built on WFP (Windows Filtering Platform) and WinDivert. Implements a **fail-closed** architecture where internet access is blocked by default and only permitted while the service is actively running.

## Prerequisites

- **Windows 10/11 x64** (kernel driver support required)
- **.NET 8.0 SDK** (target: `net8.0-windows`)
- **Administrator privileges** (required for WFP, WinDivert driver, and service installation)
- **WinDivert driver** (installed automatically via the `WinDivertSharp` NuGet package)

## Project Structure

```text
Magen.sln
├── Magen.CoreService        — Network Brain (WFP, WinDivert, MITM proxy, DNS sinkhole, IPC)
├── Magen.WatchdogService    — Guardian (heartbeat monitor, process resurrection)
└── Magen.Shared             — Shared library (WmiProcessMonitor, SecurityDescriptorHelper)
```

## Build

```powershell
dotnet build Magen.sln -c Release -r win-x64
```

## Service Installation

```powershell
# Install services (run as Administrator)
sc.exe create MagenCore binPath="C:\Program Files\Magen\Magen.CoreService.exe" start=auto obj=LocalSystem
sc.exe create MagenWatchdog binPath="C:\Program Files\Magen\Magen.WatchdogService.exe" start=auto obj=LocalSystem

# Apply Safe Mode and NTFS hardening
powershell -ExecutionPolicy Bypass -File .\src\Magen.CoreService\Install-Shielding.ps1

# Start services
sc.exe start MagenCore
sc.exe start MagenWatchdog
```

## Architecture

See the `docs` folder for comprehensive documentation:

- [System Architecture](docs/system_architecture_documentation.md) (Detailed engineering rationale for Phases 1-7)
- [System Design Diagram](docs/system_design.md) (Visual Mermaid diagram)
- [Project Files Overview](docs/project_files_overview.md) (High-level explanation of each project file)
- [Functions Reference](docs/functions_reference.md) (Detailed breakdown of core methods across the system)

### Core Phases

| Phase | Component | Description |
| --- | --- | --- |
| 1 | WFP (Fail-Closed) | Persistent block filters + dynamic permit filters |
| 2 | WinDivert | Dual-handle packet interception + PID correlation |
| 3 | MITM Proxy | Titanium Web Proxy for SSL termination |
| 4 | Process Analyzer | Push-based UI detection for load management |
| 5 | Survivability | Heartbeat IPC, WMI crash detection, SDDL hardening |
| 6 | IPC Commands | Password-protected uninstall (DPAPI + PBKDF2) |
| 7 | DNS Sinkhole | Local DNS proxy with domain blacklist |

## License

All rights reserved.
