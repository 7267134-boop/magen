# 1. Module/Project Name

Magen Network Module

## 2. Objective

Packet interception, correlation, and routing engine using WinDivert's dual-handle architecture. It associates outbound HTTP/HTTPS packets with OS-level Process IDs (PIDs) and routes traffic to the local MITM proxy for payload inspection.

## 3. Architecture Overview

Employs a Dual-Handle WinDivert initialization strategy:

- **Socket Handle:** Listens to `WINDIVERT_LAYER_SOCKET` to capture the socket binding event (5-tuples) and tie it to the originating PID.
- **Network Handle:** Intercepts live IP packets at `WINDIVERT_LAYER_NETWORK` to perform Reverse NAT caching and payload routing (diverting packets to the MITM Proxy).

## 4. Data/Execution Flow

1. Process requests an outbound connection.
2. `ContextInterceptor` captures the socket correlation event and maps the network 5-tuple to the PID via `ProcessCorrelationTable`.
3. `ProcessAnalyzer` is invoked to check if the PID corresponds to a headless/background service.
4. Outbound packet is intercepted by `NetworkInterceptor`.
5. If traffic is QUIC (UDP 443), it is dropped. If DNS (UDP 53/853), it is routed.
6. If the traffic is HTTP(S) and not from a headless process, `ProxyRouter` rewrites the destination to the local MITM proxy.
7. Original IP/Port context is stored for Reverse NAT.
8. Inbound responses are matched against the Reverse NAT cache and the destination is rewritten back to the original client.

## 5. Key Components

- `ContextInterceptor.cs`: Socket-layer (WINDIVERT_LAYER_SOCKET) — correlates PIDs to network tuples.
- `NetworkInterceptor.cs`: Network-layer — packet mutation, QUIC drop, DNS redirect, Reverse NAT.
- `ProcessCorrelationTable.cs`: Thread-safe `ConcurrentDictionary` with TTL-based eviction.
- `ProxyRouter.cs`: Static header mutation using `BinaryPrimitives.ReverseEndianness`.
- `NetworkTuple.cs`: `readonly struct` for high-perf dictionary key usage.
- `WinDivertManager.cs`: Orchestrates dual-handle lifecycle.

## 6. Dependencies

- **External:** `WinDivertSharp` (P/Invoke wrapper over WinDivert device driver), `System.Buffers.Binary` for efficient byte swaps.
- **Internal:** `ProcessAnalyzer` for UI/headless resolution.

## 7. Security Posture

- **Fail-Closed:** Any exception within packet handling drops the packet, preventing network leakages during instability.
- **Protocol Enforcement:** Implicitly blocks QUIC to force browsers to fallback gracefully to TCP-based TLS, which can be intercepted.
- **Anti-Collision:** Reverse NAT key leverages a specialized `NatKey` struct (SrcAddr, SrcPort, Protocol) to prevent port reuse hijacking.

## 8. Known Limitations/Edge Cases

- The `ProcessCorrelationTable` operates on a 5-minute TTL; highly long-lived idle connections might expire if no packets flow, requiring a soft fail-open or re-handshake depending on the edge case fix.
- Extreme concurrent connection volume places heavy stress on WinDivert packet queuing (kernel-to-user context switches).
- Loopback (Network Byte Order `0x0100007F`) filtering logic must precisely ignore Magen's own Proxy requests to prevent infinitely looping traffic.

## 9. Configuration/Environment

- Expects WinDivert system driver to be installed and loaded in the kernel.
- Thread scaling: Background tasks are spun up for both Socket and Network loop queues.
- Endianness: Uses explicit `BinaryPrimitives.ReverseEndianness` for performance on x64 platforms.

## 10. Testing/Verification

- `Socket-layer Tests`: Assert 5-tuple correlations accurately map to PID 4 (System) or the originating Browser PID.
- `Proxy Reverse Routing Tests`: Assert packet checksums are correctly recalculated after IPs and Ports are swapped.
