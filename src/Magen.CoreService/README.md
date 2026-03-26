# Magen.CoreService

The **composition root** and host for the Magen network security system. After the modular monolith refactoring, CoreService is slimmed down to host-level concerns only — it no longer contains the Pipeline, Network, or Proxy implementations directly.

## Role

CoreService is the **DI composition root** that wires together the domain modules and manages lifecycle:

```csharp
builder.Services.AddInspectionModule();  // Magen.Inspection — Pipeline, HIL, TDL
builder.Services.AddTrafficModule();     // Magen.Traffic — WFP, WinDivert, Proxy, DNS
```

## Architecture

```
Magen.CoreService
├── Program.cs               ← DI composition root (AddInspectionModule + AddTrafficModule)
├── Worker.cs                ← Lifecycle orchestrator (startup/shutdown)
├── DummyLinkDatabase.cs     ← Stub ILinkDatabase implementation
├── Ipc/                     ← Zero-Copy shared memory for AI out-of-process
│   ├── SharedMemoryManager.cs
│   ├── IpcProducer.cs
│   ├── IpcConsumer.cs
│   ├── SharedRingBuffer.cs
│   └── Models/
├── Pipeline/Tdl/
│   └── FilteringContext.cs  ← Bridge: connects IPC (FCO*) to Pipeline verdicts
└── SystemLayer/             ← Host-level OS integration
    ├── ProcessAnalyzer.cs   ← Push-based UI visibility detection (implements IProcessAnalyzer)
    ├── HeartbeatEmitter.cs  ← Named Pipe heartbeat to Watchdog
    └── IpcCommandListener.cs ← DPAPI password-protected uninstall commands
```

## What Moved Where

| Former Location | New Module | Why |
|---|---|---|
| `Pipeline/` | **Magen.Inspection** | Content analysis is its own domain |
| `Network/` | **Magen.Traffic** | Packet interception is its own domain |
| `Proxy/` | **Magen.Traffic** | HTTP/DNS proxying is part of traffic handling |
| `Wfp/` | **Magen.Traffic** | Firewall management is part of traffic handling |
| `Pipeline/Models/` | **Magen.Shared** | DTOs shared across module boundaries |
| Interfaces | **Magen.Shared** | Cross-module contracts |

## What Stays Here

- **IPC:** Unsafe memory-mapped structures, `IpcProducer`/`IpcConsumer` — too tightly coupled to the host process.
- **SystemLayer:** `ProcessAnalyzer` (P/Invoke WinEvent hooks), `HeartbeatEmitter`, `IpcCommandListener` — all depend directly on OS features.
- **FilteringContext bridge:** Connects IPC's `FCO*` pointers to the Pipeline — host-level glue.

## Dependencies

| Package | Purpose |
|---|---|
| `Microsoft.Extensions.Hosting.WindowsServices` | Windows Service hosting |
| `System.Security.Cryptography.ProtectedData` | DPAPI for password-protected uninstall |
| **`Magen.Shared`** (project ref) | Contracts, `WmiProcessMonitor`, `SecurityDescriptorHelper` |
| **`Magen.Inspection`** (project ref) | Content analysis module |
| **`Magen.Traffic`** (project ref) | Network interception module |
