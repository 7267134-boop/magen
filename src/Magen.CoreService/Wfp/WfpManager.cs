namespace Magen.CoreService.Wfp;

using System;
using Microsoft.Extensions.Logging;

/// <summary>
/// Manages the WFP (Windows Filtering Platform) engine sessions and filter lifecycle.
///
/// Architecture: Fail-Closed via dual-session strategy:
///   - Persistent session: owns BLOCK filters with deterministic GUIDs (survive reboot)
///   - Dynamic session: owns PERMIT filters (auto-deleted when handle is closed/leaked)
///
/// Net effect: internet only works while this service is alive. Service death = instant lockdown.
/// 
/// Purpose: Enforces system-wide Fail-Closed security at the OS kernel level, ensuring
/// that if the Magen service crashes or is killed, all network egress is blocked by WFP.
/// 
/// Dependencies:
///   - WfpNative (P/Invoke wrappers for fwpuclnt.dll)
/// 
/// Side Effects:
///   - Alters the Windows Firewall/WFP filter graph.
///   - Drops network connectivity immediately if the dynamic session is disposed.
/// </summary>
public class WfpManager : IDisposable
{
    private readonly ILogger<WfpManager> _logger;
    private WfpNative.WfpEngineHandle? _persistentEngine;
    private WfpNative.WfpEngineHandle? _dynamicEngine;
    private bool _isDisposed;

    // Deterministic GUIDs ensure idempotent filter registration.
    // FwpmFilterAdd0 returns FWP_E_ALREADY_EXISTS (0x8032001A) if the filter is already present,
    // preventing duplicate accumulation across restarts.
    private static readonly Guid MAGEN_SUBLAYER_GUID = new("ab3e9f4d-1111-4444-8888-000000000000");
    private static readonly Guid MAGEN_BLOCK_V4_GUID = new("ab3e9f4d-2222-4444-8888-000000000001");
    private static readonly Guid MAGEN_BLOCK_V6_GUID = new("ab3e9f4d-2222-4444-8888-000000000002");

    private const uint FWP_E_ALREADY_EXISTS = 0x8032001A;

    public WfpManager(ILogger<WfpManager> logger)
    {
        _logger = logger;
    }

    /// <summary>
    /// Opens the dual WFP engine sessions and establishes the Fail-Closed filter state.
    /// 
    /// Side Effects: Commits persistent Block filters and dynamic Permit filters to the OS.
    /// Errors/Exceptions: Throws if the WFP engine cannot be opened (typically requires admin/SYSTEM privileges).
    /// </summary>
    public void Initialize()
    {
        _logger.LogInformation("Initializing WFP Manager...");

        // 1. Persistent engine (non-dynamic) — owns boot-time and persistent block filters
        uint status = WfpNative.FwpmEngineOpen0(
            null, WfpNative.RPC_C_AUTHN_WINNT, IntPtr.Zero, IntPtr.Zero, out var persistentHandle);
        if (status != 0) throw new Exception($"Failed to open persistent WFP engine: 0x{status:X8}");
        _persistentEngine = persistentHandle;

        // 2. Dynamic engine — filters auto-deleted when SafeHandle is disposed/finalized
        var dynamicSession = new WfpNative.FWPM_SESSION0 { flags = WfpNative.FWPM_SESSION_FLAG_DYNAMIC };
        status = WfpNative.FwpmEngineOpen0(
            null, WfpNative.RPC_C_AUTHN_WINNT, IntPtr.Zero, ref dynamicSession, out var dynamicHandle);
        if (status != 0) throw new Exception($"Failed to open dynamic WFP engine: 0x{status:X8}");
        _dynamicEngine = dynamicHandle;

        // 3. Ensure sublayer exists
        AddSubLayer();

        // 4. Persistent block filters (idempotent, wrapped in WFP transaction)
        AddPersistentBlockFilters();

        // 5. Dynamic permit filters (higher weight overrides block)
        AddDynamicPermitFilters();

        _logger.LogInformation("WFP initialization complete. Fail-Closed architecture active.");
    }

    private void AddSubLayer()
    {
        var subLayer = new WfpNative.FWPM_SUBLAYER0
        {
            subLayerKey = MAGEN_SUBLAYER_GUID,
            displayData = new WfpNative.FWPM_DISPLAY_DATA0
            {
                name = "Magen SubLayer",
                description = "Sublayer for Magen Filtering Core"
            },
            weight = 0xFFFF
        };

        uint status = WfpNative.FwpmSubLayerAdd0(_persistentEngine!, ref subLayer, IntPtr.Zero);
        if (status != 0 && status != FWP_E_ALREADY_EXISTS)
            _logger.LogWarning("FwpmSubLayerAdd0 returned 0x{Status:X8}", status);
    }

    private void AddPersistentBlockFilters()
    {
        // Atomic insertion via WFP transaction
        uint txnStatus = WfpNative.FwpmTransactionBegin0(_persistentEngine!, 0);
        if (txnStatus != 0)
            _logger.LogWarning("FwpmTransactionBegin0 failed: 0x{Status:X8}. Proceeding without transaction.", txnStatus);

        bool committed = false;
        try
        {
            AddBlockFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, MAGEN_BLOCK_V4_GUID, "V4");
            AddBlockFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, MAGEN_BLOCK_V6_GUID, "V6");

            if (txnStatus == 0)
            {
                WfpNative.FwpmTransactionCommit0(_persistentEngine!);
                committed = true;
            }
        }
        finally
        {
            if (txnStatus == 0 && !committed)
                WfpNative.FwpmTransactionAbort0(_persistentEngine!);
        }
    }

    private void AddBlockFilter(Guid layerKey, Guid filterGuid, string label)
    {
        var filter = new WfpNative.FWPM_FILTER0
        {
            filterKey = filterGuid,
            displayData = new WfpNative.FWPM_DISPLAY_DATA0
            {
                name = $"Magen Fail-Closed Block {label}",
                description = $"Blocks all IP{label} outside of Magen"
            },
            flags = WfpNative.FWPM_FILTER_FLAG_BOOTTIME | WfpNative.FWPM_FILTER_FLAG_PERSISTENT,
            layerKey = layerKey,
            subLayerKey = MAGEN_SUBLAYER_GUID,
            weight = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, value = 1 },
            action = new WfpNative.FWPM_ACTION0 { type = WfpNative.FWP_ACTION_BLOCK }
        };

        uint status = WfpNative.FwpmFilterAdd0(_persistentEngine!, ref filter, IntPtr.Zero, out _);
        if (status == FWP_E_ALREADY_EXISTS)
            _logger.LogInformation("{Label} block filter already exists (idempotent). OK.", label);
        else if (status != 0)
            throw new Exception($"FATAL: Failed to add {label} block filter: 0x{status:X8}. Aborting startup.");
    }

    private void AddDynamicPermitFilters()
    {
        AddPermitFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, "V4");
        AddPermitFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, "V6");
    }

    private void AddPermitFilter(Guid layerKey, string label)
    {
        var filter = new WfpNative.FWPM_FILTER0
        {
            filterKey = Guid.NewGuid(), // Random GUID — session-scoped, auto-deleted on crash
            displayData = new WfpNative.FWPM_DISPLAY_DATA0
            {
                name = $"Magen Dynamic Permit {label}",
                description = $"Permits IP{label} while service runs"
            },
            flags = 0,
            layerKey = layerKey,
            subLayerKey = MAGEN_SUBLAYER_GUID,
            weight = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, value = 15 },
            action = new WfpNative.FWPM_ACTION0 { type = WfpNative.FWP_ACTION_PERMIT }
        };

        uint status = WfpNative.FwpmFilterAdd0(_dynamicEngine!, ref filter, IntPtr.Zero, out _);
        if (status != 0)
            throw new Exception($"FATAL: Failed to add {label} permit filter: 0x{status:X8}. Aborting startup.");
    }

    /// <summary>
    /// Removes persistent block filters by deterministic GUID.
    /// Called ONLY during password-protected uninstallation (Phase 6).
    /// Uses FwpmFilterDeleteByKey0 which works regardless of filter ID state.
    /// 
    /// Side Effects: Restores normal unbound internet connectivity.
    /// </summary>
    public void CleanupPersistentFilters()
    {
        if (_isDisposed || _persistentEngine == null || _persistentEngine.IsInvalid)
        {
            _logger.LogWarning("CleanupPersistentFilters called on disposed or invalid engine. Skipping.");
            return;
        }

        Guid v4 = MAGEN_BLOCK_V4_GUID;
        Guid v6 = MAGEN_BLOCK_V6_GUID;

        uint status = WfpNative.FwpmFilterDeleteByKey0(_persistentEngine, ref v4);
        if (status != 0)
            _logger.LogWarning("Failed to delete V4 block filter by GUID: 0x{Status:X8}", status);

        status = WfpNative.FwpmFilterDeleteByKey0(_persistentEngine, ref v6);
        if (status != 0)
            _logger.LogWarning("Failed to delete V6 block filter by GUID: 0x{Status:X8}", status);

        _logger.LogInformation("Cleaned up persistent Block filters. Internet access will be open now.");
    }

    /// <summary>
    /// Closes engine sessions. Dynamic session closure causes OS to auto-delete PERMIT filters,
    /// immediately reinstating the persistent BLOCK rules (Fail-Closed).
    /// SafeHandle guarantees this happens even during unhandled exceptions.
    /// 
    /// Side Effects: OS immediately enforces the persistent Block rules, cutting off the internet.
    /// </summary>
    public void Dispose()
    {
        if (_isDisposed) return;
        _isDisposed = true;

        _dynamicEngine?.Dispose();
        _dynamicEngine = null;

        _persistentEngine?.Dispose();
        _persistentEngine = null;

        GC.SuppressFinalize(this);
    }
}
