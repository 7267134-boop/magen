# ADR 002: WinDivert Dual-Handle Architecture

## Status

Accepted

## Context

To perform active MITM proxying and HTTP inspection, we need to intercept traffic, redirect it, and know which underlying OS Process ID (PID) originated the traffic. However, WinDivert's `NETWORK` layer (where packets can be modified and redirected) does not inherently contain process information for all packets. The `SOCKET` layer contains PID data but cannot drop/modify established packets effectively for NAT.

## Decision

We utilize a dual-handle approach to WinDivert:

1. **Socket Interceptor (`WINDIVERT_LAYER_SOCKET`):** Sniffs socket binding events to correlate 5-tuples (Source IP, Source Port, Dest IP, Dest Port, Protocol) to the originating PID. This data is cached in a concurrent `ProcessCorrelationTable`.
2. **Network Interceptor (`WINDIVERT_LAYER_NETWORK`):** Intercepts live outbound/inbound packets. It queries the `ProcessCorrelationTable` to attribute the packet to a PID, and performs Reverse NAT to redirect HTTP/S traffic to the local `ProxyManager`.

## Consequences

- **Positive:** Allows for granular, PID-aware filtering and "Fast-Pathing" of headless processes while still maintaining the ability to aggressively mutate packet headers at the network layer.
- **Negative:** Requires background synchronization between two distinct WinDivert queues. The `ProcessCorrelationTable` introduces state that must be carefully managed with TTL evictions to prevent memory leaks from rapid, short-lived ephemeral sockets.
