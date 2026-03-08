# 1. Module/Project Name

Magen WFP Module

## 2. Objective

Integrates with the Windows Filtering Platform (WFP) to enforce kernel-level default-deny rules, creating the system's core "Fail-Closed" network lockdown.

## 3. Architecture Overview

Utilizes a powerful Dual-Session WFP strategy:

- A Persistent Session registers OS-level boot-time BLOCK filters tied to deterministic GUIDs.
- A Dynamic Session opens PERMIT filters with higher weights. Dynamic filters are implicitly bound to the lifetime of the session's OS handle.

## 4. Data/Execution Flow

1. CoreService boots and `WfpManager.Initialize()` is called.
2. A persistent WFP engine handle is opened. A sublayer is created if it doesn't exist.
3. Persistent BLOCK filters are added via atomic transactions using deterministic GUIDs (survives crashes/reboots).
4. A dynamic WFP engine handle is opened.
5. Dynamic PERMIT filters (with higher Priority weight) are injected. Network traffic can now flow.
6. If the CoreService process terminates (gracefully or forcefully), the dynamic handle is reclaimed by the OS, deleting the PERMIT filters instantly.
7. The persistently registered BLOCK filters remain active, trapping all egress network traffic instantly.

## 5. Key Components

- `WfpManager.cs`: Dual-session lifecycle, deterministic GUID filters, and atomic WFP transactions.
- `WfpNative.cs`: P/Invoke signatures, `WfpEngineHandle` `SafeHandle` implementations, and raw struct layouts for `fwpuclnt.dll`.

## 6. Dependencies

- **External:** Windows Native API (`fwpuclnt.dll`).
- **Internal:** None.

## 7. Security Posture

- **Fail-Closed:** Unbreakable network isolation guarantees that zero traffic can escape the machine if the analytical engines are compromised or dead.
- **Idempotent Filters:** Deterministic GUIDs prevent overlapping filter duplication and runaway OS resource leaks across unexpected restarts.

## 8. Known Limitations/Edge Cases

- The service requires System or Administrator authority to negotiate with the WFP kernel endpoints.
- Uninstallation strictly requires `WfpManager.CleanupPersistentFilters()` to be called gracefully; otherwise, the host machine remains perpetually offline.

## 9. Configuration/Environment

- The layer configurations exclusively target `FWPM_LAYER_ALE_AUTH_CONNECT_V4` and `V6` to block the initiation of outbound connections.

## 10. Testing/Verification

- `Filter Tests`: Hard-kill the `Magen.CoreService.exe` process via Task Manager while a continuous `ping 8.8.8.8 -t` is running. The ping should immediately transition to `General failure` or `Transmit failed` until Watchdog revives it.
