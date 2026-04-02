# Magen System Architecture Diagram

**Last Updated:** April 2, 2026

This document provides a visual overview of the Magen filtering system architecture.
For comprehensive engineering documentation, see [`system_architecture_documentation.md`](system_architecture_documentation.md).

---

## Project Structure (Strict Modular Monolith)

```text
Magen.sln
├── Magen.Shared             Contracts: interfaces, DTOs, enums
├── Magen.Inspection         Content analysis: Pipeline, HIL, TDL (all strict internal)
├── Magen.Traffic            Network interception: WFP, WinDivert, Proxy, DNS (all strict internal)
├── Magen.CoreService        Host: DI composition root, OS SystemLayer
├── Magen.Tests              Architectural boundary validation (ArchUnitNET) + Unit Tests
└── Magen.WatchdogService    Guardian: heartbeat monitor, process resurrection
```

**Dependency Graph Rules:**

- `Magen.CoreService` → References `Magen.Inspection` and `Magen.Traffic` ONLY for Dependency Injection registration.
- `Magen.Inspection` → References `Magen.Shared`. **CANNOT REFERENCE Traffic.**
- `Magen.Traffic` → References `Magen.Shared`. **CANNOT REFERENCE Inspection.**
- Enforced algorithmically via `ArchUnitNET` rules built into `Magen.Tests`.

---

## System Architecture

```mermaid
graph TB
    subgraph "Magen.Shared (Contracts Layer)"
        SDDL["SecurityDescriptorHelper"]
        Contracts["Interfaces: IPipelineOrchestrator,<br/>IFilteringStage, IProcessCorrelation,<br/>IProcessAnalyzer, IHilChannel"]
        DTOs["DTOs: FilteringContextObject,<br/>UnifiedVerdictDataModel, ScoringContext"]
    end

    subgraph "Magen.WatchdogService"
        WD_Worker["Worker"]
        WD_HB["Heartbeat Client"]
        WD_WMI["WMI Monitor (Core)"]
    end

    subgraph "Magen.Inspection (Internal API)"
        subgraph "Pipeline"
            PIPE["PipelineManager"]
            SDE["StatisticalDecisionEngine"]
            CACHE["PipelineCache"]
        end

        subgraph "HIL Stage"
            HIL["HilStage"]
            TXT["TextAnalyzer (Aho-Corasick + NaiveBayes)"]
            LINK["LinkAnalyzer (BloomFilter + DummyLinkDatabase)"]
            VIS["ImageAnalyzer & VideoAnalyzer"]
            HIL --> TXT
            HIL --> LINK
            HIL --> VIS
        end

        subgraph "TDL (Enforcement)"
            SRW["StreamingRewriter"]
            CSS["CssInjector"]
        end

        PIPE --> SDE
        PIPE --> HIL
        PIPE --> SRW
    end

    subgraph "Magen.Traffic (Internal API)"
        subgraph "WFP (Fail-Closed Core)"
            WfpNative["WfpNative (P/Invoke)"]
            WfpManager["WfpManager"]
            WfpManager --> WfpNative
        end

        subgraph "WinDivert (Interception)"
            WDM["WinDivertManager (v1.4 API hook)"]
            CTX["ContextInterceptor (Socket Layer)"]
            NET["NetworkInterceptor (Network Layer)"]
            PCT["ProcessCorrelationTable"]
            CTX -->|"PID mapping"| PCT
            NET -->|"PID lookup"| PCT
            WDM --> CTX
            WDM --> NET
        end

        subgraph "Proxy System"
            PM["ProxyManager (Titanium MITM)"]
            PR["ProxyRouter (Reverse NAT)"]
            DNS["DnsProxyManager (Sinkhole)"]
            NET -->|"Mutate TCP to Proxy"| PR
            NET -->|"Mutate UDP 53 to DNS"| DNS
            PR --> PM
        end
    end

    subgraph "Magen.CoreService (Host Root)"
        Worker["Worker (BackgroundService)"]
        
        subgraph "SystemLayer"
            PA["ProcessAnalyzer (implements IProcessAnalyzer)"]
            HB["HeartbeatEmitter"]
            IPC["IpcCommandListener (Named Pipe)"]
        end

        Worker -->|"Start"| WfpManager
        Worker -->|"Start"| WDM
        Worker -->|"Start"| PM
        Worker -->|"Start"| DNS
        Worker -->|"Start"| HB
        Worker -->|"Start"| IPC
    end

    %% Contract Inversion Dependencies
    PM -.->|"Calls"| IPipelineOrchestrator
    PIPE -.->|"Implements"| IPipelineOrchestrator

    CTX -.->|"Calls"| IProcessAnalyzer
    PA -.->|"Implements"| IProcessAnalyzer

    HB -.->|"Named Pipe telemetry"| WD_HB
    WD_WMI -.->|"WMI Win32_ProcessStopTrace"| Worker

    %% External
    Internet["Internet Context"] <-->|"WinDivert"| NET
    Kernel["Windows Kernel (WFP BFE)"] <--> WfpNative
```

---

## Key Design Decisions

| Decision | Rationale |
| --- | --- |
| **Strict Modular Monolith** | Single deployment with strict compile-time enforced boundaries (`internal` classes, interface-based DI) via `ArchUnitNET`. |
| **Complete Elimination of Zero-Copy IPC** | Replaced complex unsafe memory-mapped buffers with clean, isolated in-process dependencies. Radically simplifies testing and stability. |
| **Domain-Oriented Modules** | Modules are defined strictly by logical business questions ("Is it mathematically safe?" vs "How do we intercept traffic"), avoiding technical-layer coupling. |
| **Interface-Based Inversion** | `Traffic` has entirely zero knowledge of how `Inspection` works, and only communicates through primitive `IPipelineOrchestrator` contracts. |
| **SafeHandle for WFP** | Guarantees `FwpmEngineClose0` even on fatal crash — absolutely critical for the Fail-Closed directive. |
| **Deterministic Service Management** | Uses `ServiceController` API instead of shell-based `sc.exe` for reliable, atomic service state transitions and lifecycle management. |
| **Zero-Allocation Process Correlation** | Leverages `unsafe` pointer access to native TCP tables and atomic `TryAdd` patterns to eliminate heap allocations and TOCTOU races in the high-frequency packet interception path. |
| **NatKey Record Struct** | Prevents structural collisions from ephemeral port reuse across PIDs during socket interception. |
| **Push-based ProcessAnalyzer** | `SetWinEventHook` invalidates headless/GUI caches instantly, while `EnumWindows` gracefully triggers only on cache misses. |
