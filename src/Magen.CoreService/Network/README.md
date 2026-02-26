# Magen Core Service - Network Module

This module forms the absolute core of the packet interception pipeline. Functioning deeply at the OS kernel boundary (WINDIVERT_LAYER_NETWORK and WINDIVERT_LAYER_SOCKET), it is responsible for stealing packets out of the networking stack in real-time, matching them to their originating processes, and changing their routing paths (NAT).

## Core Objective

1. Record application Socket behaviors dynamically to map packets to Process IDs (Dual-Handle PID verification).
2. Intercept and examine raw TCP/UDP outbound packets.
3. Execute Network Address Translation (NAT) to force HTTP to the MITM Proxy, and port 53 to the Local Sinkhole.
4. Execute primitive Evasion Halts (Dropping QUIC to force TCP fallback).

## Key Files & Functions

### `ProcessCorrelationTable.cs` -> Caching

A thread-safe caching unit (`ConcurrentDictionary`) that retains states for active network tuples.

* **`Register(...)`**: Executed when a socket is opened. Maps the 5-tuple layout (Source IP, Destination IP, Source Port, Destination Port, Protocol) to the originating Process ID (`pid`) and stores a boolean signifying if the app possesses a UI (`isHeadless`).
* **`TryGetProcessInfo(...)`**: Executed during packet interception to rapidly link an unknown packet to a known application. Highly optimized. `O(1)` complexity lock-free access.

### `ContextInterceptor.cs` -> Sniffing Socket Bindings (Phase 2)

Hooks into `WINDIVERT_LAYER_SOCKET` mode using WinDivert.

* **`Start()` / `CaptureLoop()`**: Listens for socket bind/connect events asynchronously. Unlike standard packet capture, this only watches the *context* connecting to the internet.
* When a socket connects, it rips the `ProcessId` property returned by WinDivert, contacts the `ProcessAnalyzer` (SystemLayer) to map visibility, and feeds the resulting tuple directly into the `ProcessCorrelationTable`.

### `ProxyRouter.cs` -> Network Address Translation [NAT] (Phase 3 & 7)

A static engine used strictly for Header Field Modification under `unsafe` memory operations.

* **`MutateToProxy(...)`**: Changes the IPv4 Destination Address to `127.0.0.1` and changes the TCP destination Port to the designated Proxy intercept Port (`8080`).
* **`MutateToClient(...)`**: Performs SNAT (Source NAT). Falsifies the return journey connection so the end-user browser believes the communication arrived from the original external IP Server (Reverse proxy-flow logic).
* **`MutateUdpToProxy(...)`**: Modifies forged UDP headers for Port 53, executing manual bitwise endianness flips to redirect OS-Native DNS traffic natively to the internal `DnsProxyManager` port. Crucially invokes `WinDivertHelperCalcChecksums`—failing to correct IPv4 checksums after modification results in silent Windows Kernel packet drops.

### `NetworkInterceptor.cs` -> Core Routing Sniffer (Phase 4, 6 & 7)

The central nervous system of traffic manipulation. Hooks into `WINDIVERT_LAYER_NETWORK`. Modifies live packets before they hit the physical adapter.

* **`CaptureLoop()`**: Ingests bytes via `WinDivertRecv`. This thread holds up internet access globally—it must be executed flawlessly to prevent network latency.
* **`HandleNetworkPacket(...)`**:
  1. *Evasion Handling (QUIC Block)*: Detects UDP destination port 443. Immediately `Returns` without packet reinjection (Drops), which forces modern web browsers to fallback to stable TLS/TCP for active inspection.
  2. *DNS Redirection*: Detects UDP Port 53. Invokes `ProxyRouter.MutateUdpToProxy`, then violently recalculates the checksum and reinjects the packet to the internal Sinkhole, overriding local network configurations.
  3. *HTTP Routing & Fast Path*: Parses the returning Process Correlation. If it recognizes a `Headless` (invisible GUI) background service, the proxy bypass mechanism triggers and it re-injects the payload natively to reduce latency. If it has a UI, it invokes `MutateToProxy` forcing the packet into the MITM `ProxyManager`.
  4. *Fail-Closed Catch*: Everything inside the engine resides inside an absolute `try...catch`. Any exception swallowed results in no packet re-injection (hard drop), securing the environment from "Crash Open" vulnerabilities.
