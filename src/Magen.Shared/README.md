# Magen.Shared

Shared contracts library — the **public API surface** for all Magen modules. Contains interfaces, DTOs, enums, and cross-cutting utilities used by `Magen.Inspection`, `Magen.Traffic`, `Magen.CoreService`, and `Magen.WatchdogService`.

## Purpose

Defines the boundaries between modules. Any type that crosses a module boundary must live here. Implementation classes remain `internal` in their respective modules.

## Contents

### Inspection Contracts (`Inspection/`)

| Type | Purpose |
|---|---|
| `IPipelineOrchestrator` | Single entry point for content analysis |
| `IFilteringStage` | Pluggable pipeline stage (DNS, HIL, AI) |
| `IStatisticalDecisionEngine` | Applies Bayesian evidence, makes decisions |
| `ITtlCacheManager` | Verdict caching |
| `IHilChannel` | Pluggable HIL analysis channel |
| `ILinkDatabase` | Link reputation data source |

### Inspection Models (`Inspection/Models/`)

| Type | Purpose |
|---|---|
| `FilteringContextObject` | Operational identity (PID, URL, headless) |
| `UnifiedVerdictDataModel` | Verdict egress protocol (UVDM) |
| `ScoringContext` | Dual-track Bayesian scoring state |
| `StageResult` / `ObjectEvidence` | Stage output evidence |
| `FilteringThresholds` | Configurable certainty thresholds |
| `ActionableDirective` | TDL enforcement instructions |
| `DomNode` | Lightweight DOM element representation |
| `ChannelAnalysisResult` | HIL channel unified result |

### Traffic Contracts (`Traffic/`)

| Type | Purpose |
|---|---|
| `IProcessCorrelation` | Maps network connections to OS process IDs |
| `IProcessAnalyzer` | UI visibility detection for headless/GUI classification |

### System Layer (`SystemLayer/`)

| Type | Purpose |
|---|---|
| `WmiProcessMonitor` | WMI `Win32_ProcessStopTrace` listener |
| `SecurityDescriptorHelper` | SDDL hardening for anti-tamper |

## Design Principles

- Uses `Microsoft.Extensions.Logging.Abstractions` (not full hosting) for minimal dependency footprint.
- No NuGet packages beyond standard .NET — keeps the contracts layer dependency-free.
- All types are `public` — this IS the public API surface for other modules.
