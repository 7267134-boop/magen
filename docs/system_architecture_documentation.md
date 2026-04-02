# Magen System - Comprehensive Architecture & Engineering Documentation

**Date:** April 2, 2026

**Purpose:** This document is embedded within the project to serve as the historical, engineering, and architectural baseline for any development team participating in the "Magen" filtering ecosystem. It explains the core system, which has been recently refactored into a **Strict Modular Monolith** and hardened with deterministic service management.

---

## 1. System Overview

The core project of "Magen" operates as a high-security, fail-closed network interceptor and content filter for Windows environments. It is designed to act as a "Rigid Pipeline" that imposes absolute control over network traffic, preventing administrative bypass.

### Immutable Architectural Principles

1. **Modular Monolith Boundaries:** The system is compiled as a single deployable service but is strictly divided into four distinct domain libraries (`Magen.Shared`, `Magen.Inspection`, `Magen.Traffic`, `Magen.CoreService`). Dependencies are enforced mathematically via `ArchUnitNET`.
2. **Fail-Closed Security:** If any critical subsystem crashes, the Windows Filtering Platform (WFP) dynamically revokes permit rules, ensuring the user's internet connection collapses securely.
3. **Survivability:** Lightweight watchdogs and SDDL restrictions ensure the processes aggressively maintain each other's lifecycles against administrative termination attempts.

---

## 2. Theoretical Modulith Architecture

The Monolith is structured into strict bounded contexts to achieve compile-time isolation and clear separation of concerns.

```mermaid
graph TD
    classDef module fill:#f9f6f6,stroke:#ccc,stroke-width:2px,color:#333;
    classDef host fill:#e1f5fe,stroke:#03a9f4,stroke-width:2px,color:#333;
    classDef contract fill:#f3e5f5,stroke:#9c27b0,stroke-width:2px,color:#333;

    CS[Magen.CoreService<br>Host & Composition Root]:::host
    T[Magen.Traffic<br>Network Interception Blackbox]:::module
    I[Magen.Inspection<br>Content Analysis Blackbox]:::module
    S[Magen.Shared<br>Interfaces & DTOs]:::contract

    CS -->|Registers & Starts| T
    CS -->|Registers & Starts| I
    CS -->|Depends on| S

    T -->|Implements & Uses| S
    I -->|Implements & Uses| S

    T -->|"Cannot Reference" (Enforced)"| I
    I -->|"Cannot Reference" (Enforced)| T
```

---

## 3. High-Level Module Responsibilities

### Magen.Shared
The foundational contract layer. It contains NO logic dependencies, ONLY interfaces and Data Transfer Objects (DTOs). All communication between modules flows strictly through these abstractions.
- **Key Files**: `IPipelineOrchestrator.cs`, `IProcessCorrelation.cs`, `UnifiedVerdictDataModel.cs`, `FilteringContextObject.cs`.

### Magen.Traffic
The "Pump". Interacts directly with the Windows kernel to extract packets before they are sent/received physically.
- **WFP (Windows Filtering Platform)**: Locks the network on boot and injects authorized tracking via `WfpManager`.
- **WinDivert**: Sniffs and intercepts socket flows in `NetworkInterceptor` without proxy overhead.
- **Titanium Proxy / Sinkholing**: Transparently breaks SSL for HTTP/S via MITM and reroutes unauthorized DNS queries via `DnsProxyManager`.
- **Process Correlator**: Maps raw packets directly to the originating Process ID (PID) via `ProcessCorrelationTable`.

### Magen.Inspection
The "Brain". Responsible for extracting the payload texts and enforcing Data Loss Prevention or Policy Restrictions via unified heuristics.
- **Pipeline Orchestrator**: Unifies diverse analyzers and directs modifications to the incoming HTML.
- **HIL (Heuristics Inference Layer)**: Implements fast algorithms for domain categorization (e.g., `AhoCorasickMatcher`, `NaiveBayesClassifier`).
- **TDL (Traffic Defense Layer)**: Evasively rewrites DOM elements directly using `StreamingRewriter` in-memory.

### Magen.CoreService
The Composition Root. Responsible for initializing the system, executing Dependency Injection, and listening for remote IPC control patterns (via Named Pipes).
- **Worker**: Orchestrates module startup.
- **IpcCommandListener**: Listens securely on `MagenCommandPipe` for status or uninstallation invocations.

---

## 4. Operational Control & Enforcement

1. **`internal` Class Hardening:** Deep implementations (e.g., `ProxyManager`, `StreamingRewriter`) are strictly declared `internal` inside their respective libraries. No external DLLs can instantiate them directly.
2. **ArchUnitNET Enforcement:** The `Magen.Tests` test suite contains structural tests verifying that `Magen.Inspection` and `Magen.Traffic` have no reference linkages whatsoever.
3. **Privilege Evaporation (SDDL Injector)**: We invoke the Windows OS Security API (`SecurityDescriptorHelper.cs`) and inject the draconian rule `D:(D;;WPDTDC;;;BA)` to yield an absolute locked Discretionary Access Control List (DACL) object. Even if manipulating a native CMD terminal as the system Administrator, stopping the `MagenCore` service forces `Access Denied`.
