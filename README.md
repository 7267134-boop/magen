# Magen — Fail-Closed Network Filtering System

## 1. Objective

A Windows kernel-level network filtering system built on WFP and WinDivert. It implements a fail-closed architecture to provide MITM proxying and DNS sinkholing, where internet access is blocked by default and only permitted while the service actively runs.

## 2. Architecture Overview

The system is built as a **modular monolith** — a single deployable unit with strict internal module boundaries. It uses a dual-service architecture: `Magen.CoreService` (Composition Root) and `Magen.WatchdogService` (Guardian), backed by domain-oriented modules for content analysis and traffic interception.

### Project Structure

```
Magen.sln
├── Magen.Shared             Contracts: interfaces, DTOs, enums (public API for all modules)
├── Magen.Inspection         Content analysis: Pipeline, HIL, TDL (all internal)
├── Magen.Traffic            Network interception: WFP, WinDivert, Proxy, DNS (all internal)
├── Magen.CoreService        Host: DI composition root, IPC, SystemLayer
└── Magen.WatchdogService    Guardian: heartbeat monitor, process resurrection
```

### Dependency Graph

```
CoreService → Inspection → Shared
CoreService → Traffic    → Shared
                Traffic  → Inspection
WatchdogService → Shared
```

No cycles. Inspection and Traffic have no dependency on each other's internals.

### Module Boundaries

- **Magen.Shared:** All public interfaces (`IPipelineOrchestrator`, `IFilteringStage`, `IProcessCorrelation`, etc.) and DTOs (`FilteringContextObject`, `UnifiedVerdictDataModel`, `ScoringContext`, etc.).
- **Magen.Inspection:** All implementation classes are `internal`. Single public entry point: `services.AddInspectionModule()`.
- **Magen.Traffic:** All implementation classes are `internal`. Single public entry point: `services.AddTrafficModule()`.
- **Magen.CoreService:** Composition root — calls `AddInspectionModule()` + `AddTrafficModule()`, registers host-level services (IPC, SystemLayer).

## 3. Data/Execution Flow

1. **WFP Enforcement:** Persistent WFP boot-time filters block all egress; dynamic permit filters open egress only when CoreService runs.
2. **DNS Sinkhole:** WinDivert intercepts UDP Port 53; DnsProxyManager resolves or blocks domains based on reputation.
3. **Traffic Interception:** WinDivert intercepts TCP Port 80/443; ContextInterceptor maps 5-tuples to originating processes.
4. **Fast-Path/Inspection:** ProcessAnalyzer checks if the process is headless. If yes, traffic is fast-pathed. If no, traffic routes to the local MITM proxy.
5. **MITM & Pipeline:** Proxy intercepts HTTP(S), decrypts, and passes HTML to the PipelineManager for DNS, HIL, and AI scoring.
6. **Verdict Enforcement:** StatisticalDecisionEngine yields an Allow, Block, or Surgical (StreamingRewriter) directive.
7. **Survivability/Watchdog:** WatchdogService monitors CoreService via WMI and reverse IPC heartbeat. If Core dies, WFP cuts the internet, and Watchdog restarts Core.

## 4. Key Components

- **Magen.Inspection:** PipelineManager, StatisticalDecisionEngine, HIL (Text/Link/Image/Video channels), TDL (StreamingRewriter, CssInjector).
- **Magen.Traffic:** WfpManager, WinDivert dual-handle, Titanium Web Proxy, DNS sinkhole, ProcessCorrelationTable.
- **Magen.CoreService:** Worker lifecycle, IPC ring buffer, ProcessAnalyzer, HeartbeatEmitter, IpcCommandListener.
- **Magen.WatchdogService:** Monitors the Core mechanism and handles native Service recovery.
- **Magen.Shared:** Module contracts (interfaces + DTOs), WmiProcessMonitor, SecurityDescriptorHelper.

## 5. Dependencies

- **External:** Windows 10/11 x64, .NET 8.0 SDK, WinDivert (driver), Titanium.Web.Proxy, AngleSharp.
- **Internal:** Magen.Shared, Magen.Inspection, Magen.Traffic, Magen.CoreService, Magen.WatchdogService.

## 6. Security Posture

- **Fail-Closed:** Dynamic WFP permits are tied to process lifecycle. Crash equals instant network lockdown.
- **Anti-Tamper (SDDL):** Service descriptors are hardened to prevent Administrator termination via `sc stop`.
- **Dual-Service Monitoree:** Both Core and Watchdog monitor each other via WMI ProcessStopTrace.
- **Safe Uninstall:** Requires DPAPI-protected password check over IPC.

## 7. Known Limitations/Edge Cases

- Heavy UI processes may cause high load on EnumWindows if WinEventHooks drop (mitigated by 30s TTL).
- QUIC protocol is blocked by default to force fallback to inspectable TCP/TLS.
- Requires WinDivert driver installation, which necessitates disabling Secure Boot in some strict corporate environments unless the driver is signed by an EV cert trusted by the enterprise.

## 8. Configuration/Environment

- **Runtime:** Requires `Administrator` or `LocalSystem` privileges.
- **Build:** `dotnet build Magen.sln -c Release -r win-x64`
- **Installation:**

  ```powershell
  sc.exe create MagenCore binPath="C:\Program Files\Magen\Magen.CoreService.exe" start=auto obj=LocalSystem
  sc.exe create MagenWatchdog binPath="C:\Program Files\Magen\Magen.WatchdogService.exe" start=auto obj=LocalSystem
  powershell -ExecutionPolicy Bypass -File .\src\Magen.CoreService\Install-Shielding.ps1
  sc.exe start MagenCore
  sc.exe start MagenWatchdog
  ```

## 9. Testing/Verification

- Run `sc stop MagenCore` as Admin; it should fail with "Access Denied" (SDDL hardening).
- Kill the `Magen.CoreService.exe` process via Task Manager; internet should instantly drop (WFP Fail-Closed).
- Wait 2 seconds; internet should restore automatically (Watchdog revival).

## 10. License

All rights reserved.
