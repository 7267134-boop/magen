# Magen.CoreService

The primary Windows Service for the Magen network security system. Implements a **Fail-Closed** architecture where internet access is blocked by default and only permitted while this service is actively running.

## Architecture

```
Magen.CoreService
├── Network/          ← Packet interception (WinDivert dual-handle)
│   ├── ContextInterceptor.cs     — Socket-layer PID correlation
│   ├── NetworkInterceptor.cs     — Packet mutation, QUIC kill, DNS redirect, Reverse NAT
│   ├── ProcessCorrelationTable.cs — Thread-safe PID↔tuple mapping with TTL eviction
│   ├── ProxyRouter.cs            — Header mutation engine (BinaryPrimitives endianness)
│   ├── NetworkTuple.cs           — High-perf readonly struct for network 5-tuple
│   └── WinDivertManager.cs       — Orchestrator for dual-handle lifecycle
├── Proxy/            ← SSL termination & DNS sinkhole
│   ├── ProxyManager.cs           — Titanium.Web.Proxy MITM transparent proxy
│   └── DnsProxyManager.cs        — Raw UDP DNS proxy with sinkhole blacklist
├── SystemLayer/      ← Process analysis & IPC (Core-specific)
│   ├── ProcessAnalyzer.cs        — Push-based (SetWinEventHook) + pull (EnumWindows) UI detection
│   ├── HeartbeatEmitter.cs       — Named Pipe heartbeat to Watchdog
│   └── IpcCommandListener.cs     — Named Pipe command interface (DPAPI password-protected uninstall)
└── Wfp/              ← Windows Filtering Platform (Fail-Closed core)
    ├── WfpNative.cs              — P/Invoke, SafeHandle (WfpEngineHandle), struct definitions
    └── WfpManager.cs             — Dual-session (persistent block + dynamic permit) lifecycle
```

## Dependencies

| Package | Purpose |
|---|---|
| `Microsoft.Extensions.Hosting.WindowsServices` | Windows Service hosting |
| `WinDivertSharp` | Packet interception |
| `Titanium.Web.Proxy` | MITM transparent proxy |
| `System.Security.Cryptography.ProtectedData` | DPAPI for password-protected uninstall |
| **`Magen.Shared`** (project ref) | `WmiProcessMonitor`, `SecurityDescriptorHelper` |

## Key Design Decisions

- **SafeHandle for WFP**: `WfpEngineHandle` guarantees engine cleanup even during crashes — critical because a leaked dynamic session keeps PERMIT filters alive.
- **NatKey record struct**: Reverse NAT uses `(SrcAddr, SrcPort, Protocol)` as key, preventing port collision on ephemeral port reuse.
- **BinaryPrimitives**: All byte-order conversions use `ReverseEndianness` (compiles to single BSWAP instruction).
- **Push-based ProcessAnalyzer**: `SetWinEventHook` for EVENT_OBJECT_SHOW/HIDE eliminates polling overhead.
- **DPAPI password**: Uninstall password stored as PBKDF2 hash encrypted via DPAPI in registry — not hardcoded.
