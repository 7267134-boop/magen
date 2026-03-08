# Magen Data Flow - Packet Lifespan

Below is a detailed sequence diagram illustrating the lifecycle of a single HTTP payload traversing the Fail-Closed Magen architecture.

```mermaid
sequenceDiagram
    participant Browser
    participant WFP as WFP Engine (Kernel)
    participant Divert as WinDivert (Kernel)
    participant Core as Magen.CoreService
    participant Proxy as Titanium Web Proxy
    participant Pipe as PipelineManager
    participant AI as Magen.Analyzer (IPC)

    Browser->>WFP: 1. TCP 443 Request
    WFP-->>WFP: 2. Evaluates PERSISTENT Block vs DYNAMIC Permit
    WFP->>Divert: 3. Permitted Traffic flows down stack
    Divert->>Core: 4. Intercepts (Src IP:Port -> Dst IP:443)
    Core-->>Core: 5. NetworkReverseNat (Mutates to 127.0.0.1:8080)
    Core->>Divert: 6. Re-inject mutating packet
    Divert->>Proxy: 7. Packet arrives at local MITM Server
    Proxy->>Proxy: 8. SSL Termination (Decrypts payload)
    Proxy->>Pipe: 9. OnResponse(HTML)
    Pipe->>Pipe: 10. Cache Check / DNS Sensor
    Pipe->>AI: 11. Write payload to SharedRingBuffer (IPC)
    AI-->>AI: 12. Local ML Inference (YOLO / Vision)
    AI->>Pipe: 13. Write UVDM Verdict to SharedRingBuffer
    Pipe->>Pipe: 14. StatisticalDecisionEngine (Log-Odds)
    Pipe->>Proxy: 15. Enforce Verdict (Allow/Block/RemoveNode)
    Proxy->>Divert: 16. Re-encrypt & Mutate back to Original IPs
    Divert->>Browser: 17. Final Inspected Content
```
