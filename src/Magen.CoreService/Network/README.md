# Network Module

Packet interception, correlation, and routing engine using WinDivert's dual-handle architecture.

## Components

| File | Role |
|---|---|
| `ContextInterceptor.cs` | Socket-layer (WINDIVERT_LAYER_SOCKET) — correlates PIDs to network tuples |
| `NetworkInterceptor.cs` | Network-layer — packet mutation, QUIC drop, DNS redirect, Reverse NAT |
| `ProcessCorrelationTable.cs` | Thread-safe `ConcurrentDictionary` with TTL-based eviction |
| `ProxyRouter.cs` | Static header mutation using `BinaryPrimitives.ReverseEndianness` |
| `NetworkTuple.cs` | `readonly record struct` for high-perf dictionary key usage |
| `WinDivertManager.cs` | Orchestrates dual-handle lifecycle |

## Key Design Decisions

- **Reverse NAT key**: Uses `NatKey(SrcAddr, SrcPort, Protocol)` record struct instead of bare port ushort. Prevents collisions from ephemeral port reuse.
- **BinaryPrimitives**: Port byte-swapping uses `ReverseEndianness` (single `BSWAP` instruction on x64).
- **Loopback byte order**: `0x0100007F` (network byte order) for consistent comparison.
- **TTL eviction**: 5-minute `Timer` purges stale entries from `ProcessCorrelationTable`.
- **Universal interception**: QUIC (UDP 443) and DNS (UDP 53/853) apply to ALL processes, not per-PID.
- **Fail-Closed error handling**: Any exception in `HandleNetworkPacket` drops the packet.
