# Magen Core Service - Root Application

This directory contains the root initialization layer of the `Magen.CoreService`, functioning as the central nervous system for the entire network security apparatus. The service is designed to run silently as a `Windows Service` under the `LocalSystem` account (Session 0) to ensure maximum privileges and separation from standard user boundaries.

## Core Objective

To host all background interception routines asynchronously, initialize security mechanisms (Fail-Closed, Watchdog IPC), and orchestrate the dependency injection (DI) container where the Proxy, DNS Sinkhole, and Packet Sniffer modules reside.

## Key Files & Functions

### `Program.cs`

The entry point of the application. It bootstraps the .NET 8 Generic Host, allowing the application to run as a Windows Service.

* **Component Registration:** It configures the Dependency Injection (DI) system, registering all internal Phase-based modules as `Singleton` services.
  * Registers: `ProcessCorrelationTable`, `WfpManager`, `WinDivertManager`.
  * Registers: `ProxyManager`, `DnsProxyManager`.
  * Registers: `SecurityDescriptorHelper`, `HeartbeatEmitter`, `WmiProcessMonitor`.
* **Host Execution:** Finally, it adds `Worker.cs` as a hosted background service, instructing Windows SCM (Service Control Manager) to start it.

### `Worker.cs`

The main orchestrator and lifecycle manager. It executes the core background loop of the Magen service.

* **`ExecuteAsync(CancellationToken)`**: Triggered when the service starts. It executes the initialization logically and sequentially:
  1. *SDDL Hardening*: Instantly triggers `SecurityDescriptorHelper.HardenServiceSecurity()` to lock the service permissions from Administrator tampering.
  2. *Active Defense (Watchdog)*: Fluffs up the Named Pipe server (`HeartbeatEmitter.Start()`) and WMI Tracker (`WmiProcessMonitor.Start()`) to establish reciprocal IPC protection with the Watchdog Service.
  3. *Fail-Closed Policy*: Initializes `WfpManager.Initialize()` to inject the 'Permit' rules over the persistent block layer, ensuring the PC can now browse the internet.
  4. *Proxy Initialization*: Spins up `ProxyManager` and `DnsProxyManager`.
  5. *Sniffer Initialization*: Fires `WinDivertManager.Start()` to begin routing raw TCP/UDP traffic dynamically to the proxies.
* **`StopAsync(CancellationToken)`**: Triggered gracefully during system shutdown or (theoretical) manual stop. Dismantles the sniffers (`WinDivertManager.Stop()`) and closes the proxies. Crucially, it calls `WfpManager.Dispose()`, dropping the active "Permit" filters and causing the machine to safely fail-closed.

## Execution Flow (Lifecycle)

1. OS boots up, WFP blocks all network traffic (Phase 1).
2. Service Control Manager triggers `Magen.CoreService.exe`.
3. `Program.cs` loads DI -> builds Host.
4. `Worker.cs` Starts -> Applies SDDL -> Enables WMI -> Opens proxy ports.
5. `Worker.cs` calls `WfpManager.Initialize()` -> Network access is temporarily granted while the service lives.
6. Internet is now routed via internal interception engines inside sub-directories (`Network/`, `Proxy/`, `Wfp/`).
