# Magen Core Service - WFP Module (Windows Filtering Platform)

This module implements the absolute foundation of the Magen architecture: The "Fail-Closed" imperative. Operating at the lowest configurable network boundaries provided by Microsoft, it dictates that if the Magen service dies, the computer loses internet access. Period.

## Core Objective

1. Establish Boot-Time network isolation.
2. Establish Persistent network isolation blocking rules.
3. Dynamically inject "Permit" rules during runtime to allow active interception.
4. Auto-collapse upon service termination.

## Key Files & Functions

### `WfpNative.cs` -> Kernel Interop

A massive bridge class required to interact with the raw C/C++ Windows Filtering Platform API via P/Invoke (`fwpuclnt.dll`).

* **Structures**: Contains definitions for `FWPM_SESSION0`, `FWPM_FILTER0`, `FWPM_SUBLAYER0`, `FWP_CONDITION_VALUE0`, and `FWPM_DISPLAY_DATA0`.
* **API Calls**: Exposes raw methods such as `FwpmEngineOpen0`, `FwpmSessionCreate0`, `FwpmFilterAdd0`, `FwpmFilterDeleteById0`, and `FwpmEngineClose0`.
* **Constants**: Maps critical GUIDs (like `FWPM_LAYER_ALE_AUTH_CONNECT_V4` for connecting IP traffic, and `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4` for incoming connections) required to bind the rules to the operating system networking stack.

### `WfpManager.cs` -> The Isolation Engine (Phase 1)

Orchestrates the raw API calls from `WfpNative` into logical, protective mechanics.

* **`Initialize()`**: The primary setup entry point.
  1. Opens an RPC session to the BFE (Base Filtering Engine).
  2. Ensures that the static `Magen Persistent SubLayer` exists.
  3. Verifies that the absolute 'Block All' filters are registered correctly in the persistent layer.
  4. Creates a new, volatile, dynamic `FWPM_SESSION0`.
  5. Injects temporary 'Permit All' rules into the dynamic session with a higher evaluation weight than the persistent block rules.
* **`AddBlockAllFilter()` / `ConfigurePersistentBlockRules()`**: Defines the baseline state of the OS. Explicitly sets `FWPM_FILTER_FLAG_BOOTTIME` and `FWPM_FILTER_FLAG_PERSISTENT`. This means even before the Windows Desktop loads (and before Magen loads), all IP traffic is destroyed.
* **`Dispose()`**: Closes the dynamic engine session. Because the session was created with the `FWPM_SESSION_FLAG_DYNAMIC` flag, the OS automatically garbage-collects and destroys the 'Permit' rules the moment the handle is closed. The persistent block rules reinstate immediately, achieving sudden, perfect network severance.
