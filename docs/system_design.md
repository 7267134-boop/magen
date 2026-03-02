# Magen System Architecture Diagram

**Last Updated:** March 2, 2026

This document provides a visual overview of the Magen filtering system architecture.
For comprehensive engineering documentation, see [`System_Architecture_Documentation.md`](../System_Architecture_Documentation.md).

---

## Project Structure

```text
Magen.sln
├── Magen.CoreService        (Network Brain — interception, proxy, WFP, IPC)
├── Magen.WatchdogService    (Guardian — heartbeat monitor, process resurrection)
└── Magen.Shared             (Shared library — WmiProcessMonitor, SecurityDescriptorHelper)
```

**Dependency Graph:**

- `Magen.CoreService` → `Magen.Shared`
- `Magen.WatchdogService` → `Magen.Shared`
- No direct dependency between CoreService and WatchdogService

---

## System Architecture

```mermaid
graph TB
    subgraph "Magen.Shared"
        WMI["WmiProcessMonitor"]
        SDDL["SecurityDescriptorHelper"]
    end

    subgraph "Magen.WatchdogService"
        WD_Worker["Worker"]
        WD_HB["Heartbeat Client"]
        WD_WMI["WMI Monitor (Core)"]
    end

    subgraph "Magen.CoreService"
        Worker["Worker (BackgroundService)"]

        subgraph "Phase 1: Fail-Closed (WFP)"
            WfpNative["WfpNative (P/Invoke + SafeHandle)"]
            WfpManager["WfpManager"]
            WfpManager --> WfpNative
        end

        subgraph "Phase 2: Network Interception"
            WDM["WinDivertManager"]
            CTX["ContextInterceptor (Socket Layer - IDisposable)"]
            NET["NetworkInterceptor (Network Layer - IDisposable)"]
            PCT["ProcessCorrelationTable"]
            NT["NetworkTuple (5-tuple key)"]
            CTX -->|"PID mapping"| PCT
            NET -->|"PID lookup"| PCT
            PCT --> NT
            WDM --> CTX
            WDM --> NET
        end

        subgraph "Phase 3: Transparent Proxy"
            PM["ProxyManager (Titanium MITM)"]
            PR["ProxyRouter (BinaryPrimitives)"]
            NET -->|"MutateToProxy"| PR
            PR --> PM
        end

        subgraph "Phase 4: Process Analysis"
            PA["ProcessAnalyzer (WinEvent push + EnumWindows pull)"]
            CTX -->|"HasVisibleWindow"| PA
        end

        subgraph "Phase 5: Survivability"
            HB["HeartbeatEmitter"]
            IPC["IpcCommandListener (DPAPI + PBKDF2)"]
            Core_WMI["WMI Monitor (Watchdog)"]
            Core_SDDL["SDDL Hardening"]
        end

        subgraph "Phase 6: Live Content Manipulation (TDL)"
            SRW["StreamingRewriter (HTML Lexical Parser)"]
            PM --> SRW
        end

        subgraph "Phase 7: Decision Engine"
            SDE["StatisticalDecisionEngine"]
            FD["FrameDifferencer (Video HIL)"]
            SC["ScoringContext"]
            PM --> SDE
            SDE --> FD
            SDE --> SC
            SDE -->|"Directive"| SRW
        end

        subgraph "Phase 8: DNS Sinkhole"
            DNS["DnsProxyManager"]
            NET -->|"MutateUdpToProxy"| DNS
        end

        Worker --> WfpManager
        Worker --> WDM
        Worker --> PM
        Worker --> DNS
        Worker --> HB
        Worker --> IPC
        Worker --> Core_WMI
        Worker --> Core_SDDL
        Worker --> SDE
        Worker --> SRW
    end

    %% Cross-service relationships
    HB -.->|"Named Pipe heartbeat"| WD_HB
    WD_WMI -.->|"WMI Win32_ProcessStopTrace"| Worker
    Core_WMI -.->|"WMI Win32_ProcessStopTrace"| WD_Worker
    Core_SDDL --> SDDL
    Core_WMI --> WMI
    WD_WMI --> WMI

    %% External
    Internet["Internet"] <-->|"WinDivert"| NET
    Kernel["Windows Kernel (WFP BFE)"] <--> WfpNative
    Registry["HKLM\\SOFTWARE\\Magen"] <-->|"DPAPI hash"| IPC
```

---

## Key Design Decisions (Current Phase)

| Decision | Rationale |
| --- | --- |
| **SafeHandle for WFP** | Guarantees `FwpmEngineClose0` even on crash — critical for Fail-Closed |
| **NatKey record struct** | Prevents collisions from ephemeral port reuse across PIDs |
| **Push-based ProcessAnalyzer** | `SetWinEventHook` invalidates cache instantly, `EnumWindows` only on miss |
| **DPAPI + PBKDF2 password** | Uninstall credential never in plaintext; only SYSTEM can decrypt |
| **Magen.Shared library** | Decouples WatchdogService from CoreService, eliminates transitive deps |
| **Timer-based eviction** | All ConcurrentDictionary caches (NAT, PID, Process) prevent unbounded growth |
| **Structured logging** | Zero allocation on hot-path when log level is disabled |
| **HashCode.Combine** | JIT-optimized hash for NetworkTuple dictionary keys |
