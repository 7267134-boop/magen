# Magen System Architecture Diagram

**Last Updated:** March 2, 2026

This document provides a visual overview of the Magen filtering system architecture.
For comprehensive engineering documentation, see [`system_architecture_documentation.md`](system_architecture_documentation.md).

---

## Project Structure

```text
Magen.sln
├── Magen.CoreService        (Network Brain — interception, proxy, WFP, IPC)
├── Magen.WatchdogService    (Guardian — heartbeat monitor, process resurrection)
└── Magen.Shared             (Shared library — WmiProcessMonitor, SDDL)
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
        RingBuffer["SharedRingBuffer (IPC)"]
    end

    subgraph "Magen.WatchdogService"
        WD_Worker["Worker"]
        WD_HB["Heartbeat Client"]
        WD_WMI["WMI Monitor (Core)"]
    end

    subgraph "Magen.Analyzer (Out of Process)"
        AI_Worker["YOLO/NMS AI Engine"]
        IPC_Cons["IpcConsumer"]
        IPC_Cons <--> AI_Worker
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
            CTX["ContextInterceptor (Socket Layer)"]
            NET["NetworkInterceptor (Network Layer)"]
            PCT["ProcessCorrelationTable"]
            CTX -->|"PID mapping"| PCT
            NET -->|"PID lookup"| PCT
            WDM --> CTX
            WDM --> NET
        end

        subgraph "Phase 3: Transparent Proxy"
            PM["ProxyManager (Titanium MITM)"]
            PR["ProxyRouter (Reverse NAT)"]
            NET -->|"MutateToProxy"| PR
            PR --> PM
        end

        subgraph "Phase 4: Process Analysis"
            PA["ProcessAnalyzer (WinEvent push + EnumWindows)"]
            CTX -->|"HasVisibleWindow"| PA
        end

        subgraph "Phase 5: Survivability"
            HB["HeartbeatEmitter"]
            IPC["IpcCommandListener (Admin Configs)"]
            Core_WMI["WMI Monitor (Watchdog)"]
            Core_SDDL["SDDL Hardening"]
        end

        subgraph "Phase 6 & 8: Pipeline & Rewriter (TDL)"
            PIPE["PipelineManager (Orchestrator)"]
            SRW["StreamingRewriter (HTML Lexical Parser)"]
            SDE["StatisticalDecisionEngine"]
            PM --> PIPE
            PIPE --> SDE
            SDE -->|"Directive"| SRW
            SRW --> PM
        end

        subgraph "Phase 7: DNS Sinkhole"
            DNS["DnsProxyManager"]
            NET -->|"MutateUdpToProxy"| DNS
        end

        subgraph "Phase 9: IPC to AI"
            IPC_Prod["IpcProducer"]
            PIPE <-->|"FCO / HTML"| IPC_Prod
        end

        Worker --> WfpManager
        Worker --> WDM
        Worker --> PM
        Worker --> DNS
        Worker --> HB
        Worker --> IPC
    end

    %% Cross-service relationships
    HB -.->|"Named Pipe heartbeat"| WD_HB
    WD_WMI -.->|"WMI Win32_ProcessStopTrace"| Worker
    Core_WMI -.->|"WMI Win32_ProcessStopTrace"| WD_Worker
    
    %% Analytics
    IPC_Prod <-->|"Zero-Copy RAM"| RingBuffer
    RingBuffer <-->|"Zero-Copy RAM"| IPC_Cons

    %% External
    Internet["Internet"] <-->|"WinDivert"| NET
    Kernel["Windows Kernel (WFP BFE)"] <--> WfpNative
```

---

## Key Design Decisions (Current Phase)

| Decision | Rationale |
| --- | --- |
| **SafeHandle for WFP** | Guarantees `FwpmEngineClose0` even on crash — critical for Fail-Closed |
| **NatKey record struct** | Prevents collisions from ephemeral port reuse across PIDs |
| **Push-based ProcessAnalyzer** | `SetWinEventHook` invalidates cache instantly, `EnumWindows` only on miss |
| **Zero-Copy IPC** | Shared memory blocks prevent local TCP bottleneck during AI ML evaluation |
| **Magen.Shared library** | Decouples WatchdogService from CoreService, eliminates transitive deps |
| **Timer-based eviction** | All ConcurrentDictionary caches (NAT, PID, Process) prevent unbounded growth |
| **Integer Pixel Math** | BT.601 integer expansion replaces double-precision floats in PixelUtilities (Audit Fix) |
| **2-Channel HIL** | Optimized HIL stage running Text and Link analyzers (Vision/Video channels inert/disabled) |
