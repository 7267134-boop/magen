# 1. Module/Project Name

Magen Proxy Module

## 2. Objective

Serves as a Transparent Man-In-The-Middle (MITM) proxy for TLS inspection and as a local DNS sinkhole. It intercepts outbound HTTPS requests (routed via WinDivert) and unencrypted DNS queries to filter threats natively.

## 3. Architecture Overview

Functions as the application-layer enforcement engine. It hosts a local Titanium Web Proxy for HTTP(S) decryption and payload extraction, and a dedicated asynchronous UDP server (`DnsProxyManager`) strictly for DNS interception and spoofing.

## 4. Data/Execution Flow

1. **DNS Phase:** `DnsProxyManager` binds to `127.0.0.1:53353`. WinDivert routes UDP 53 traffic here.
2. The domain is parsed. If hazardous, a forged `0.0.0.0` A-record is returned. If safe, it forwards to Cloudflare (`1.1.1.1`).
3. **HTTP(S) Phase:** `ProxyManager` binds to `127.0.0.1:8080`.
4. WinDivert routes TCP 80/443 traffic here. `ProxyManager` dynamically generates trusted certificates for MITM.
5. `OnRequest` event captures metadata. WebSockets are allowed to pass through without deep inspection.
6. `OnResponse` event captures the payload. Heavy binary streams bypass memory extraction. Active HTML bodies are dispatched to `PipelineManager`.
7. Verdicts from the pipeline (Allow, Block, Surgical) dictate if the proxy forwards the payload or terminates the connection.

## 5. Key Components

- `ProxyManager.cs`: The Deep Packet Inspector orchestrating Titanium Web Proxy.
- `DnsProxyManager.cs`: The standalone UDP parsing server and DNS Sinkhole.

## 6. Dependencies

- **External:** `Titanium.Web.Proxy` for mature MITM SSL termination.
- **Internal:** Relies heavily on the routing capabilities of the `Network` module, and dispatches to the `Pipeline` module.

## 7. Security Posture

- **Certificate Pinning Bypass:** Intercepts traffic at the OS level, meaning applications employing strict certificate pinning may fail to connect unless manually exempted.
- **Stream Passthrough:** Enforces memory safety by ignoring large binary files (video, zips) to prevent High Memory bounds exceptions.

## 8. Known Limitations/Edge Cases

- Heavy dependence on generating and validating dynamic Root CAs on the fly. If the local trust store is locked down, the service will irreparably fail to decrypt traffic.
- Transparent SNI host detection can fail on very heavily obfuscated non-standard HTTP(s) packets.

## 9. Configuration/Environment

- Automatically trusts the Magen Root CA in the Windows Certificate Store upon `Start()`.
- Ports bound locally: `8080` (TCP for HTTP/S) and `53353` (UDP for DNS).

## 10. Testing/Verification

- `Sinkhole Tests`: Use `nslookup blocked-domain.com 127.0.0.1 -port=53353` and confirm it returns `0.0.0.0`.
- `MITM Tests`: Verify that navigating to `https://google.com` displays the Magen Root Certificate in the browser's certificate chain.
