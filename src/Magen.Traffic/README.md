# Magen.Traffic

Network interception module — answers the question **"Capture and route network traffic."**

All implementation classes are `internal`. The only public entry point is:

```csharp
services.AddTrafficModule();
```

## Architecture

```
Magen.Traffic
├── DependencyInjection.cs      ← PUBLIC: registers all services
├── GlobalUsings.cs
├── ProcessCorrelationTable.cs   ← Thread-safe PID↔tuple mapping (implements IProcessCorrelation)
├── NetworkTuple.cs              ← readonly struct for network 5-tuple
├── ProxyRouter.cs               ← Static NAT mutation engine (BinaryPrimitives)
├── Proxy/
│   ├── ProxyManager.cs          ← Titanium.Web.Proxy MITM transparent proxy
│   └── DnsProxyManager.cs       ← Raw UDP DNS proxy with sinkhole blacklist
├── Wfp/                         ← Windows Filtering Platform (Fail-Closed)
│   ├── WfpManager.cs            ← Dual-session (persistent block + dynamic permit)
│   └── WfpNative.cs             ← P/Invoke + SafeHandle definitions
└── WinDivert/                   ← Packet interception (dual-handle architecture)
    ├── WinDivertManager.cs      ← Orchestrator for dual-handle lifecycle
    ├── ContextInterceptor.cs    ← Socket-layer PID correlation (uses IProcessAnalyzer)
    └── NetworkInterceptor.cs    ← Packet mutation, QUIC kill, DNS redirect, NAT
```

## Dependencies

| Package | Purpose |
|---|---|
| `WinDivertSharp` | Kernel-level packet interception |
| `Titanium.Web.Proxy` | SSL MITM transparent proxy |
| **`Magen.Shared`** (project ref) | Interfaces and DTOs |
| **`Magen.Inspection`** (project ref) | `IPipelineOrchestrator` for content analysis, `StreamingRewriter`/`CssInjector` for enforcement |

## Design

- **Fail-Closed:** WFP persistent filters block all traffic at boot. Dynamic permits are tied to service lifecycle.
- **Dual-handle WinDivert:** Socket-layer for PID correlation, Network-layer for packet mutation.
- **Zero-allocation NAT:** `BinaryPrimitives.ReverseEndianness` compiles to single BSWAP instruction.
- **`IProcessAnalyzer` interface:** Depends on abstraction for UI visibility detection, not the concrete `ProcessAnalyzer` in CoreService.
- **`InternalsVisibleTo`** for `Magen.CoreService` and `Magen.CoreService.Tests`.

## Known Issue

The WinDivert-related files (`ContextInterceptor`, `NetworkInterceptor`, `ProxyRouter`) have pre-existing compilation errors due to the code being written against a WinDivert 2.x API while the NuGet package is `WinDivertSharp 1.4.3.3`. This predates the modular monolith refactoring and needs to be resolved by either upgrading the NuGet package or adapting the code to the 1.4.x API.
