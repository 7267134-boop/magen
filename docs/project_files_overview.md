# Magen Project Files Overview – Comprehensive Guide

The Magen project is structured as a **Strict Modular Monolith** — a single deployable unit with rigid structural boundaries. Below is a detailed explanation of every file's role in the architecture:

## Core Project Files

- **`Magen.sln`** – The Visual Studio Solution binding the 4 modules and tests together.
- **`README.md`** – Primary instructions, build steps, and basic context.
- **`docs/system_design.md`** – High-level diagram and boundary logic for the system.
- **`docs/system_architecture_documentation.md`** – The extended engineering explainer of the Modular Monolith principles.
- **`docs/ADRs/`** – Architectural Decision Records documenting core choices (WFP, WinDivert).

---

## 1. Magen.Shared (Contracts & Models)

The absolute interface layer. Contains ONLY abstractions (`interfaces`, `enums`, `records`, `classes` as DTOs).

### Inspection Contracts (`Inspection/`)
- **`IPipelineOrchestrator.cs`** – Single entry point into the `Magen.Inspection` black-box.
- **`IFilteringStage.cs`** – Pluggable analysis stage structure.
- **`IStatisticalDecisionEngine.cs`** – Bayesian engine interface.
- **`ITtlCacheManager.cs`** – High-speed TTL verification cache.
- **`IHilChannel.cs`** – Interface for HIL media channels (text, links, vision).
- **`ILinkDatabase.cs`** – Interface for malicious link validation.

### Models (`Inspection/Models/`)
- **`FilteringContextObject.cs`** – Context of the request (PID, URL, Headless state).
- **`UnifiedVerdictDataModel.cs`** – Protocol struct for actions (`Allow`, `Block`, `Remove`).
- **`ScoringContext.cs`** – Log-odds dual-scoring state (Page vs Object).
- **`StageResult.cs`** / **`ObjectEvidence.cs`** – Evidence packages yielded by stages.
- **`FilteringThresholds.cs`** – Adjustable boundary policies.
- **`ActionableDirective.cs`** – Enforcement orders for `StreamingRewriter`.
- **`DomNode.cs`** – Lightweight memory-efficient representation of an HTML element.
- **`ChannelAnalysisResult.cs`** – Summarized output from HIL channels.

### Traffic Contracts (`Traffic/`)
- **`IProcessCorrelation.cs`** – Access interface to map UDP/TCP sockets to PIDs.
- **`ITrafficManager.cs`** – Traffic module orchestrator.
- **`IProcessAnalyzer.cs`** – System-level analyzer to detect GUI-less (headless) background tasks.

### SystemLayer
- **`SecurityDescriptorHelper.cs`** – Enforces SDDL DACL permissions so `Administrators` cannot terminate the service.
- **`WmiProcessMonitor.cs`** – Uses WMI to instantly detect Watchdog crash.

---

## 2. Magen.Inspection (Content Analysis)

The Content Analysis module. Answers: **"Is this snippet of HTML/Network traffic safe?"**
> **Rule:** All classes are `internal`. The module is injected via `services.AddInspectionModule()`.

### Pipeline
- **`PipelineManager.cs`** – Orchestrator (implements `IPipelineOrchestrator`). Routes data across internal stages.
- **`StatisticalDecisionEngine.cs`** – Bayesian log-odds threshold calculator (implements `IStatisticalDecisionEngine`).
- **`PipelineCache.cs`** – In-memory hot verdict caching (implements `ITtlCacheManager`).

### HIL (Heuristic Intermediate Layer)
- **`HilStage.cs`** – Orchestrates channels (implements `IFilteringStage`).
- **`DomParser.cs`** – Reconstructs HTML DOM via AngleSharp.
- **`HilAggregator.cs`** – Merges probabilities from multiple HIL processors.
- **HIL Channels**: `TextAnalyzer.cs`, `LinkAnalyzer.cs`, `ImageAnalyzer.cs`, `VideoAnalyzer.cs`.
- **HIL Algorithms**: `AhoCorasickMatcher.cs`, `NaiveBayesClassifier.cs`, `BloomFilter.cs`, `SkinDetector.cs`, `PerceptualHasher.cs`, `FrameDifferencer.cs`.
- **`DummyLinkDatabase.cs`** – Stub DB implementation of `ILinkDatabase`.

### TDL (Traffic Defense Layer)
- **`StreamingRewriter.cs`** – Rebuilds raw HTML on-the-fly to execute `Remove` or `Blur` directives without breaking page functionality.
- **`CssInjector.cs`** – Employs CSS overlays for SPA application filtering.

---

## 3. Magen.Traffic (Network Interception)

The Network Router. Extracts raw bytes from the kernel and injects them back.
> **Rule:** All classes are `internal`. The module is injected via `services.AddTrafficModule()`.

### WFP (Windows Filtering Platform)
- **`WfpManager.cs`** – Responsible for the Fail-Closed kernel network lockout.
- **`WfpNative.cs`** – Safe P/Invoke wrappers locking the C++ FWPM structs.

### WinDivert Interception
- **`WinDivertManager.cs`** – Invokes and shuts down the core WinDivert 1.4 API hook.
- **`NetworkInterceptor.cs`** – Blocks malicious QUIC/UDP, performs rapid IP mutative NAT to `localhost`.

### Proxy Flow
- **`ProxyManager.cs`** – MITM Engine via Titanium Web Proxy. Evaluates exceptions (Large Files, Binary), breaks SSL, extracts HTML, and asks `IPipelineOrchestrator` for a verdict.
- **`DnsProxyManager.cs`** – Local DNS Server hijacking UDP 53 to block arbitrary domain overrides.

### Helpers
- **`ProcessCorrelationTable.cs`** – High-speed `ConcurrentDictionary` TTL store mapping active open ephemeral ports to Windows PIDs (implements `IProcessCorrelation`).
- **`NetworkTuple.cs`** – Read-only optimized 5-tuple struct.
- **`ProxyRouter.cs`** – Endian-safe packet manipulation calculator for IPv4 Checksums.

---

## 4. Magen.CoreService (Composition Root)

The `Host`. It contains zero domain logic, only `DependencyInjection` glue and OS interactions.

- **`Program.cs`** – The standard .NET Worker bootstrapper. Calls `AddTrafficModule()` and `AddInspectionModule()`.
- **`Worker.cs`** – Coordinates lifecycle: Starts Traffic → Start Watchdog connection.
- **`SystemLayer/ProcessAnalyzer.cs`** – Uses pure `P/Invoke` (EnumWindows) to detect if a specific process has an active UI. (implements `IProcessAnalyzer`).
- **`SystemLayer/IpcCommandListener.cs`** – Named Pipe endpoint to receive commands (`PING`, `STATUS`, `UNINSTALL`). Ensures strict uninstallation sequence using DPAPI password logic.

---

## 5. Magen.Tests

Centralized xUnit testing and architectural enforcement project.

- **`ArchitectureTests.cs`** – Employs `ArchUnitNET`. Mathematically proves that `Traffic` and `Inspection` contain strictly 0 cross-dependencies and only communicate via `Shared` contracts.
- **Unit Tests (`Pipeline/`, `Wfp/`)** – Code-coverage and algorithmic correctness verifiers for individual modules.
