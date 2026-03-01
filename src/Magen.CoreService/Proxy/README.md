# Magen Core Service - Proxy Module

This module is responsible for the dissection and analysis of intercepted application layer protocols (HTTP, HTTPS, WebSockets) and Domain Name Resolution (DNS). It sits functionally 'above' the Network Interceptor module, receiving streams that have been forcibly routed here by Network Address Translation (NAT) mutations.

## Core Objective

1. Serve as a Transparent Man-In-The-Middle (MITM) proxy to intercept, decrypt, and extract HTML content from outgoing HTTPS requests.
2. Filter oversized files entirely via Stream-Passthrough mechanisms.
3. Serve as a DNS Sinkhole to halt access to dangerous domains natively, circumventing OS-level user DNS overrides (Phase 7).

## Key Files & Functions

### `ProxyManager.cs` -> The Deep Packet Inspector (Phase 3 & 4)

Hosts the **Titanium Web Proxy** instance, actively terminating SSL connections by utilizing dynamically generated proxy certificates which are implicitly trusted by the local machine.

* **`Start()`**: Generates the root certificates, initializes endpoint bindings on `127.0.0.1:8080` (Transparent mode via SNI hostname detection), and subscribes to the `BeforeRequest` and `BeforeResponse` events.
* **`OnRequest(SessionEventArgs e)`**: Processes outbound requests.
  * Identifies `UpgradeToWebSocket` requests (Phase 6). WebSockets are currently allowed to prevent breakage of chat applications but are heavily logged for future drop-policies.
* **`OnResponse(SessionEventArgs e)`**: The extraction workhorse.
  * Checks payload weight (`ContentLength > 15MB`) and binary `ContentType` (like `octet-stream`, `zip`, video). If identified as heavy media, it refuses to call `GetResponseBodyAsString()`, inducing a native stream-passthrough. This prevents severe memory starvation during large downloads.
  * If the content is `text/html`, it extracts the body, preparing it for upcoming AI module classification.

### `DnsProxyManager.cs` -> Local Sinkhole & DNS Relay (Phase 7)

A tightly written, asynchronous UDP server using only `System.Net.Sockets` (no external NuGet packages), listening specifically on `127.0.0.1:53353` for forged DNS requests routed from the WinDivert engine.

* **`HandleQueryAsync(byte[], IPEndPoint, CancellationToken)`**: Receives raw UDP payload originating from any OS application seeking name resolution.
* **`ParseDnsDomain(byte[] buffer)`**: Byte-shifts through the raw DNS Header framework to cleanly decode and extract the ASCII domain name string (e.g. `google.com`) requested.
* **Sinkhole Logic**: Contains a hardcoded safety net. If a known adult domain is detected, it does not consult external engines. Instead, it triggers `CreateSinkholeResponse()`.
* **`CreateSinkholeResponse(byte[] request)`**: Artificially constructs a valid DNS answer record, forging an IP address response of `0.0.0.0`. Upon ingestion, the client browser instantly collapses the connection (Block).
* **Upstream Forwarding**: If the domain is deemed safe, a secondary internal `UdpClient` bounces the query via standard pathways toward Cloudflare (`1.1.1.1`), ensuring the system resolves securely and completely ignoring custom networking adapter definitions.
