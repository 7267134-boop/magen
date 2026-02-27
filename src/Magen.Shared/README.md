# Magen.Shared

Shared class library containing types used by both `Magen.CoreService` and `Magen.WatchdogService`.

## Purpose

Decouples shared functionality from the CoreService so the Watchdog can consume it without pulling in heavy dependencies like WinDivert, Titanium Proxy, or WFP.

## Contents

| Type | Purpose |
|---|---|
| `WmiProcessMonitor` | Subscribes to WMI `Win32_ProcessStopTrace` for instant kill detection |
| `SecurityDescriptorHelper` | SDDL manipulation — hardens services against admin termination; restores during uninstall |

## Design

- Uses `Microsoft.Extensions.Logging.Abstractions` (not full hosting) for minimal dependency footprint.
- `SecurityDescriptorHelper` is refactored with extracted helper methods (`ReadServiceSddl`, `ApplyServiceSddl`, `MergeDenyAce`) for clarity and testability.
- Idempotent hardening: checks for existing deny ACE before insertion.
