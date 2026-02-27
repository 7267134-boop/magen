# WFP Module

Windows Filtering Platform integration for Fail-Closed network lockdown.

## Components

| File | Role |
|---|---|
| `WfpNative.cs` | P/Invoke definitions, `WfpEngineHandle : SafeHandle`, WFP struct layouts |
| `WfpManager.cs` | Dual-session lifecycle, deterministic GUID filters, WFP transactions |

## Key Design Decisions

- **SafeHandle** (`WfpEngineHandle`): Replaces raw `IntPtr` with `SafeHandleZeroOrMinusOneIsInvalid` subclass. Guarantees `FwpmEngineClose0` is called even on unhandled exceptions or finalizer runs. Critical because a leaked dynamic session keeps PERMIT filters alive.
- **Deterministic GUIDs**: Persistent block filters use fixed GUIDs (`MAGEN_BLOCK_V4_GUID`, `MAGEN_BLOCK_V6_GUID`). `FwpmFilterAdd0` returns `FWP_E_ALREADY_EXISTS` on duplicate — prevents filter accumulation.
- **GUID-based deletion**: `CleanupPersistentFilters` uses `FwpmFilterDeleteByKey0` instead of `FwpmFilterDeleteById0`, working correctly even when filter IDs are 0 (due to pre-existing filters).
- **WFP Transactions**: Persistent block filter insertion is wrapped in `FwpmTransactionBegin0`/`Commit0`/`Abort0` for atomicity.
- **Correct struct layout**: `FWPM_FILTER0.filterId` is `ulong` (not `Guid`), `rawContext` is `ulong`. FWP_ACTION constants include `FWP_ACTION_FLAG_TERMINATING`.
