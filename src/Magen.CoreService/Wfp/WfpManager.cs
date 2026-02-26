namespace Magen.CoreService.Wfp;

using System;
using System.Runtime.InteropServices;
using Microsoft.Extensions.Logging;

public class WfpManager : IDisposable
{
    private readonly ILogger<WfpManager> _logger;
    private IntPtr _persistentEngine = IntPtr.Zero;
    private IntPtr _dynamicEngine = IntPtr.Zero;
    
    private ulong _v4BlockId = 0;
    private ulong _v6BlockId = 0;
    private ulong _v4PermitId = 0;
    private ulong _v6PermitId = 0;

    private static readonly Guid MAGEN_SUBLAYER_GUID = new Guid("ab3e9f4d-1111-4444-8888-000000000000");

    public WfpManager(ILogger<WfpManager> logger)
    {
        _logger = logger;
    }

    public void Initialize()
    {
        _logger.LogInformation("Initializing WFP Manager...");
        
        // 1. Open persistent engine session
        uint status = WfpNative.FwpmEngineOpen0(null, WfpNative.RPC_C_AUTHN_WINNT, IntPtr.Zero, IntPtr.Zero, out _persistentEngine);
        if (status != 0) throw new Exception($"Failed to open persistent WFP engine: {status}");

        // 2. Open dynamic engine session
        WfpNative.FWPM_SESSION0 dynamicSession = new WfpNative.FWPM_SESSION0 { flags = WfpNative.FWPM_SESSION_FLAG_DYNAMIC };
        status = WfpNative.FwpmEngineOpen0(null, WfpNative.RPC_C_AUTHN_WINNT, IntPtr.Zero, ref dynamicSession, out _dynamicEngine);
        if (status != 0) throw new Exception($"Failed to open dynamic WFP engine: {status}");

        // 3. Ensure sublayer exists
        AddSubLayer(_persistentEngine);

        // 4. Add persistent block filters
        AddPersistentBlockFilters();

        // 5. Add dynamic permit filters
        AddDynamicPermitFilters();
        
        _logger.LogInformation("WFP initialization complete.");
    }

    private void AddSubLayer(IntPtr engine)
    {
        WfpNative.FWPM_SUBLAYER0 subLayer = new WfpNative.FWPM_SUBLAYER0
        {
            subLayerKey = MAGEN_SUBLAYER_GUID,
            displayData = new WfpNative.FWPM_DISPLAY_DATA0 { name = "Magen SubLayer", description = "Sublayer for Magen Filtering Core" },
            weight = 0xFFFF // Highest weight
        };

        uint status = WfpNative.FwpmSubLayerAdd0(engine, ref subLayer, IntPtr.Zero);
        // Error 0x8032001A (FWP_E_ALREADY_EXISTS) is fine
        if (status != 0 && status != 0x8032001A)
        {
            _logger.LogWarning($"FwpmSubLayerAdd0 returned {status}");
        }
    }

    private void AddPersistentBlockFilters()
    {
        WfpNative.FWPM_FILTER0 filterV4 = new WfpNative.FWPM_FILTER0
        {
            filterKey = Guid.NewGuid(),
            displayData = new WfpNative.FWPM_DISPLAY_DATA0 { name = "Magen Fail-Closed Block V4", description = "Blocks all IPv4 outside of Magen" },
            flags = WfpNative.FWPM_FILTER_FLAG_BOOTTIME | WfpNative.FWPM_FILTER_FLAG_PERSISTENT,
            layerKey = WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            subLayerKey = MAGEN_SUBLAYER_GUID,
            weight = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, value = 1 }, 
            action = new WfpNative.FWPM_ACTION0 { type = WfpNative.FWP_ACTION_BLOCK }
        };

        uint status = WfpNative.FwpmFilterAdd0(_persistentEngine, ref filterV4, IntPtr.Zero, out _v4BlockId);
        if (status != 0 && status != 0x8032001A) _logger.LogError($"Failed to add V4 block filter: {status}");

        WfpNative.FWPM_FILTER0 filterV6 = filterV4;
        filterV6.filterKey = Guid.NewGuid();
        filterV6.displayData.name = "Magen Fail-Closed Block V6";
        filterV6.layerKey = WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6;
        
        status = WfpNative.FwpmFilterAdd0(_persistentEngine, ref filterV6, IntPtr.Zero, out _v6BlockId);
        if (status != 0 && status != 0x8032001A) _logger.LogError($"Failed to add V6 block filter: {status}");
    }

    private void AddDynamicPermitFilters()
    {
        WfpNative.FWPM_FILTER0 filterV4 = new WfpNative.FWPM_FILTER0
        {
            filterKey = Guid.NewGuid(),
            displayData = new WfpNative.FWPM_DISPLAY_DATA0 { name = "Magen Dynamic Permit V4", description = "Permits IPv4 while service runs" },
            flags = 0, // Dynamic
            layerKey = WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            subLayerKey = MAGEN_SUBLAYER_GUID,
            weight = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, value = 15 }, 
            action = new WfpNative.FWPM_ACTION0 { type = WfpNative.FWP_ACTION_PERMIT }
        };

        uint status = WfpNative.FwpmFilterAdd0(_dynamicEngine, ref filterV4, IntPtr.Zero, out _v4PermitId);
        if (status != 0) _logger.LogError($"Failed to add V4 permit filter: {status}");

        WfpNative.FWPM_FILTER0 filterV6 = filterV4;
        filterV6.filterKey = Guid.NewGuid();
        filterV6.displayData.name = "Magen Dynamic Permit V6";
        filterV6.layerKey = WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6;
        
        status = WfpNative.FwpmFilterAdd0(_dynamicEngine, ref filterV6, IntPtr.Zero, out _v6PermitId);
        if (status != 0) _logger.LogError($"Failed to add V6 permit filter: {status}");
    }

    public void CleanupPersistentFilters()
    {
        if (_persistentEngine != IntPtr.Zero)
        {
            if (_v4BlockId != 0) WfpNative.FwpmFilterDeleteById0(_persistentEngine, _v4BlockId);
            if (_v6BlockId != 0) WfpNative.FwpmFilterDeleteById0(_persistentEngine, _v6BlockId);
            _v4BlockId = 0;
            _v6BlockId = 0;
            _logger.LogInformation("Cleaned up persistent Block filters. Internet access will be open now.");
        }
    }

    public void Dispose()
    {
        if (_dynamicEngine != IntPtr.Zero)
        {
            WfpNative.FwpmEngineClose0(_dynamicEngine);
            _dynamicEngine = IntPtr.Zero;
        }
        if (_persistentEngine != IntPtr.Zero)
        {
            WfpNative.FwpmEngineClose0(_persistentEngine);
            _persistentEngine = IntPtr.Zero;
        }
    }
}
