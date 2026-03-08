# ADR 001: Fail-Closed WFP Strategy

## Status

Accepted

## Context

Magen requires a guarantee that no network traffic can bypass the inspection engine, even if the Magen services crash, are forcefully terminated, or suffer from unhandled exceptions. Standard firewall rules or Proxy settings can be easily bypassed or disabled by users/malware, leading to a "Fail-Open" vulnerability.

## Decision

We elected to implement a dual-session WFP (Windows Filtering Platform) strategy to ensure a true Fail-Closed system:

1. **Persistent Session:** Registers boot-time BLOCK filters targeting `FWPM_LAYER_ALE_AUTH_CONNECT_V4` and `V6`. These filters use deterministic GUIDs and survive reboots and service crashes. They block all outbound connections by default.
2. **Dynamic Session:** Registers PERMIT filters with a higher priority weight. Crucially, these filters are tied to the lifecycle of the WFP engine handle (`WfpEngineHandle`).

## Consequences

- **Positive:** If `Magen.CoreService.exe` crashes, the dynamic handle is torn down by the OS kernel, instantly destroying the PERMIT filters. The persistent BLOCK filters take over immediately, preventing any network egress.
- **Negative:** If the service goes down, the entire machine loses internet connectivity until the service is restored (by the Watchdog). Complete uninstallation requires a dedicated cleanup routine (`CleanupPersistentFilters`) to prevent bricking network access.
