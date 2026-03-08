# Magen System - Comprehensive Architecture & Engineering Documentation

**Date:** February 26, 2026

**Purpose:** This document is embedded within the project to serve as the historical, engineering, and architectural baseline for any development team participating in the "Magen" filtering ecosystem. Its purpose is to explain in meticulous detail the core system and all the development phases that currently construct it.

---

## 1. System Overview

The core project of "Magen" is divided into multiple processes and engines designed to monitor, intercept, and reroute the network traffic of an end-user (Windows environment) without granting administrative-level users the ability to bypass, delete, or terminate the system. The Core system does not perform AI classification itself; rather, it functions as a "Rigid Pipeline" for seizing data (HTML, DNS) and imposing absolute control.

### Immutable Architectural Principles

1. **Separation of Concerns:** The Core strictly pumps traffic, the MITM Proxy decrypts traffic, and the external AI Analyzes traffic.
2. **Fail-Closed Security:** If the Core component crashes, the user's internet connection collapses alongside it (Network Lockout). Not a single byte exits to the internet without explicit approval and system viability.
3. **Survivability:** Implement IPC (Inter-Process Communication), WMI Event tracking, and lightweight watchdogs ensuring the distinct processes aggressively maintain each other's lifecycles.

---

## 2. Service Topology

The system is currently built as two background Windows Services registered within the Operating System, running silently as `LocalSystem` (or `SYSTEM`—the highest security ring).

1. **`Magen.CoreService.exe`**: The Network Brain. Interacts with the kernel, hosts the interceptor driver, the internal proxy, and our internal DNS Sinkhole server. This is the "Pump."
2. **`Magen.WatchdogService.exe`**: The Guardian. A microscopic service whose singular purpose is to listen to the CoreService heartbeat and resurrect it violently and immediately if it crashes via exception or is assassinated by an attacker/user.

---

## 3. Engineering Phases Breakdown (Phases 1-7)

Below is a comprehensive overview of every code segment, component, and logic incorporated during the Core development phases.

### Phase 1: Fail-Closed Network Lockdown (WFP)

To establish a "Fail-Closed" state, we leveraged the native Windows Filtering Platform (WFP) engine.

* **Mechanism of Action:** We registered critical priority filter blocks (`FWPM_FILTER_FLAG_BOOTTIME` and `FWPM_FILTER_FLAG_PERSISTENT`). Consequently, during Operating System boot initialization (before the user logs in or Magen even starts), the Microsoft kernel driver discards all network packets.
* **The Injection:** When `Magen.CoreService` stabilizes (via `WfpManager.cs`), it instances its own *Dynamic Session* and injects an array of *Permit* rules wielding higher authoritative weight.
* **The Collapse:** If our service drops, throws an exception, or the execution halts, the dynamic session is purged automatically by the kernel. Permit rules evaporate, and the baseline block rules assume dominion, severing internet connectivity instantaneously.

### Phase 2: Network Interception Engine & Process Correlator (WinDivert & PID Correlation)

We established a layer within `NetworkInterceptor.cs` utilizing the WinDivert library to descend to the network adapter abstraction and extract data packets before they are emitted physically.

* **Socket Level (`ContextInterceptor.cs`)**: Each time an application opens a socket, we record the destination and source addresses (The 5-Tuple: Src IP, Dst IP, Src Port, Dst Port, Protocol) and match it to the originating Process ID (PID).
* **Advanced Match Caching (`ProcessCorrelationTable.cs`)**: Retains state data within a highly optimized `ConcurrentDictionary` to instantly map circulating network packets to their executing applications.

### Phase 3: The Transparent Proxy (SSL Termination)

Traffic is unblocked above WFP, but filtering necessitates deep packet inspection (DPI).
We integrated a MITM (Man in the Middle) proxy engine based on Titanium Web Proxy located in `ProxyManager.cs`.

* The **`ProxyRouter.cs`** (Routing Mutator) queries the Phase 2 interceptor to determine if a packet targets HTTP/S ports (80/443). If so, it Hijacks (Mutates) the packet, rapidly hot-swaps the destination IP to `127.0.0.1` and port to `8080`, recalculates the localized TCP/IPv4 Network Checksum, and re-injects it. The browser proceeds, unaware of the redirection.
* The local Proxy unwraps the SSL/TLS encryption, reads the returning HTML payloads, and suspends them pending the future AI engine's verdict (Preparation for external filtering arrays).

### Phase 4: Load Management, Exclusions & Performance Optimization

A robust network filtering pipeline cannot afford excessive RAM and processing latency overhead (which might trigger core collapse).

* **Background Service Exclusion (Session 0)**: Inside `ProcessAnalyzer.cs`, we conduct Win32 API `P/Invoke` calls to deduce if an application requesting internet access owns a visible window (UI). If it possesses no GUI (Headless procedures like `svchost.exe` or silent Windows Updates), the `NetworkInterceptor` dictates a **Fast-Path**, bypassing the MITM SSL decryption completely and permitting native transit. This shields the engine from processing gigabytes of OS updates with AI classifiers.
* **Large File & Binary Exclusions**: Inside `ProxyManager.cs`, we query returning server headers (`Content-Length > 15MB` or specific Video/ZIP `Content-Types`). Upon detection, we trigger the "Stream Passthrough Mode", evading payload string-conversion and piping raw bytes directly back to the browser, preempting total memory exhaustion during expansive downloads.

### Phase 5: Active Defense Mechanisms (Survivability & SDDL Shielding)

This phase ensured that hackers, inquisitive users, or misconfigured anti-malware suites face extreme friction when attempting to dismantle the filtering network.

1. **Heartbeat IPC Mechanism**: The Core Service transmits lifepulses (Pings) via Named Pipes (`HeartbeatEmitter.cs`) to `Magen.WatchdogService`. If the watchdog's clock registers a 2-second heartbeat absence, it initiates a hard `Process Kill` sequence to the engine trace and invokes the Windows Service Manager to ignite a restart.
2. **WMI Open-Crash Monitor**: To guarantee immediate mutual recovery functionality, we subscribe to base system metrics (`WmiProcessMonitor.cs`). A `Win32_ProcessStopTrace` WMI filter flags immediately if the complementary service PID is assassinated, resulting in millisecond-response restorations of the defensive suite.
3. **Privilege Evaporation (SDDL Injector)**: We invoke the Windows OS Security API (`SecurityDescriptorHelper.cs`) and inject the draconian rule `D:(D;;WPDTDC;;;BA)` to yield an absolute locked Discretionary Access Control List (DACL) object. Even if manipulating a native CMD terminal as the system `Administrator`, typing `sc stop MagenCore` responds violently with an `Access Denied` status.

### Phase 6: Modern Protocol Evasion & Error Confinement

1. **QUIC Deflection (UDP 443 Block)**: Modern browsers (like Google Chrome) construct pipelines over HTTP/3 (QUIC/UDP), notoriously difficult to decrypt implicitly. Within `NetworkInterceptor.cs`, we locate outbound UDP packets to port 443 and intentionally DROP them. Browsers interpret this as native UDP exhaustion and elegantly fallback to the older, secure, sniffable TCP protocols.
2. **Absolute Fail-Closed Coding**: We encase crucial packet evaluation logic segments within stringent `try...catch` loops. If mathematical incongruence occurs (e.g., failed buffer allocation), the code halts the sequence. Crucially, the packet is NEVER re-injected back to the adapter upon exception—resulting in a localized network request block rather than a catastrophic "Crash Open" state.
3. **WebSocket Observation**: Implemented the scaffolding and internal classifications inside the proxy module for future WebSocket interception/terminations, resolving asynchronous stream evasion.

### Phase 7: Persistent DNS Interception (Sinkholing)

Safeguards against end-users overriding AI filtering abilities by arbitrarily changing network adapter DNS entries (e.g., manually routing to Google `8.8.8.8`).

* **Routing Mutation**: Bypassing complex driver construction, we augment the Phase 2 intercept loop: when outbound UDP traffic targeting Port 53 is observed, we capture it, and mutate the delivery coordinates specifically to our Localhost endpoint at a custom unprivileged port.
* **Internal Sinkhole Engine (`DnsProxyManager.cs`)**: Constructed a localized engine that deconstructs the raw UDP format to isolate the requested Domain String.
* If the domain inherently matches a secondary, hardcoded disaster-list (e.g., the AI service is offline but an adult site is hit), it artificially crafts a response packet stipulating the server's IP is `0.0.0.0` and releases it to the user. The browser natively terminates the request (DNS Block).
* All secure traffic bypasses the sinkhole matrix and correctly forwards over external trusted pipelines (e.g., `1.1.1.1`), normalizing the experience.

### Phase 8: Central Filtering Pipeline (UVDM & Bayesian Math)

To intelligently parse intercepted HTML payloads, we established an orchestrator that mathematically unifies arbitrary evidence from external heuristic engines and internal sensors.

1. **PipelineManager (`PipelineManager.cs`)**: Serves as the central governor. Routes intercepted strings through active filtering modules (like `DomParser` and internal DNS checks).
2. **Bayesian Decision Engine (`StatisticalDecisionEngine.cs`)**: Utilizes Log-Odds formulations to aggregate risk scores from distinct layers. Includes dynamic thresholds based on environmental context (headless process vs interactive user).
3. **Unified Verdict Data Model (UVDM)**: An explicit schema contract guaranteeing standard directives (`Allow`, `Block`, `Surgical`) passed back to the `ProxyManager` for enforcement.
4. **Surgical Rewriter (`StreamingRewriter.cs`)**: Removes specific malicious elements natively from the HTML stream on-the-fly without corrupting the rendering of surrounding site structures.

---

## 4. Operational Architecture Segregation (Next Steps)

With the baseline architecture stabilized, the Core Pipeline is engineered to mathematically avoid crashing under severe algorithmic calculations and is devoid of "User Experience" code-flow. Responsibilities now shift towards lighter, localized application structures utilizing the secured Inter-Process Pipelines (IPC):

1. **Analysis Edge (Magen.Analyzer)**: Bootstrapping an AI classification tier to securely acquire stripped HTML sequences from the `Core` proxy pipeline.
2. **UI & Configuration Gateway**: Instantiating a Windows Presentation Foundation (WPF) Tray Application structure to negotiate Administrator passwords and clearance rules traversing natively across Named Pipes or secured gRPC endpoints *(Documented conceptually within `api_integration.md`)*.
