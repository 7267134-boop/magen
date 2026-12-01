namespace Magen.Interception.Native;

using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

/// <summary>
/// P/Invoke definitions for the Windows Filtering Platform (WFP) API (Magen 2.4).
/// Struct layouts precisely aligned with Windows SDK headers (fwpmtypes.h, fwptypes.h, fwpmu.h).
/// </summary>
internal static class WfpNative
{
    // ─── Layer GUIDs (fwpmu.h) ───
    public static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    public static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");

    // ─── Condition Field GUIDs (fwpmu.h) ───
    public static readonly Guid FWPM_CONDITION_FLAGS = new("632ce23b-5167-435c-86d7-e903684aa80c");
    public static readonly Guid FWPM_CONDITION_IP_REMOTE_ADDRESS = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    public static readonly Guid FWPM_CONDITION_IP_PROTOCOL = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    public static readonly Guid FWPM_CONDITION_IP_LOCAL_PORT = new("0c1ba1af-5765-453f-af22-a8f791ac775b");
    public static readonly Guid FWPM_CONDITION_IP_REMOTE_PORT = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    public static readonly Guid FWPM_CONDITION_ALE_APP_ID = new("d78e1e87-8644-4ea5-9437-d809ecefc971");

    // ─── Action types (fwptypes.h): TERMINATING flag | BLOCK/PERMIT ───
    public const uint FWP_ACTION_BLOCK = 0x00001001;
    public const uint FWP_ACTION_PERMIT = 0x00001002;

    // ─── Sublayer flags (fwpmtypes.h) ───
    public const uint FWPM_SUBLAYER_FLAG_PERSISTENT = 0x00000001;

    // ─── Filter flags (fwpmtypes.h) ───
    public const uint FWPM_FILTER_FLAG_PERSISTENT = 0x00000001;
    public const uint FWPM_FILTER_FLAG_BOOTTIME = 0x00000002;

    // ─── Session flags (fwpmtypes.h) ───
    public const uint FWPM_SESSION_FLAG_DYNAMIC = 0x00000001;

    // ─── FWP_MATCH_TYPE values (fwptypes.h) ───
    public const int FWP_MATCH_EQUAL = 0;
    public const int FWP_MATCH_FLAGS_ALL_SET = 6;

    // ─── Condition flags (fwptypes.h) ───
    public const uint FWP_CONDITION_FLAG_IS_LOOPBACK = 0x00000001;

    // ─── FWP_DATA_TYPE values (FWP_VALUE0.type, fwptypes.h) ───
    public const int FWP_EMPTY = 0;
    public const int FWP_UINT8 = 1;
    public const int FWP_UINT16 = 2;
    public const int FWP_UINT32 = 3;
    public const int FWP_UINT64 = 4;
    // INT-01: Windows SDK fwptypes.h FWP_DATA_TYPE: FWP_BYTE_BLOB_TYPE = 12 (6 is FWP_INT16).
    public const int FWP_BYTE_BLOB_TYPE = 12;

    public const uint RPC_C_AUTHN_WINNT = 10;

    /// <summary>
    /// SafeHandle for WFP engine handles. Guarantees FwpmEngineClose0 even during
    /// unhandled exceptions/finalization — a leaked DYNAMIC session handle would keep
    /// dynamic PERMIT filters alive indefinitely (breaks fail-closed).
    /// </summary>
    internal sealed class WfpEngineHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public WfpEngineHandle() : base(ownsHandle: true) { }

        protected override bool ReleaseHandle() => FwpmEngineClose0(handle) == 0;
    }

    // ─── Structs (ABI-exact: fwpmtypes.h / fwptypes.h) ───

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_SESSION0
    {
        public Guid sessionKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public uint txnWaitTimeoutInMSec;
        public uint processId;
        public IntPtr sid;
        [MarshalAs(UnmanagedType.LPWStr)] public string username;
        [MarshalAs(UnmanagedType.Bool)] public bool kernelMode;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_VALUE0
    {
        public int type;
        public ulong value; // tagged union, pointer-sized payload on x64
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_FILTER_CONDITION0
    {
        public Guid fieldKey;
        public int matchType;
        public FWP_VALUE0 conditionValue;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_ACTION0
    {
        public uint type;
        public Guid filterType;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_DISPLAY_DATA0
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string name;
        [MarshalAs(UnmanagedType.LPWStr)] public string description;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_BYTE_BLOB
    {
        public uint size;
        public IntPtr data;
    }

    /// <summary>
    /// Exact 16-byte anonymous union in FWPM_FILTER0 (fwpmtypes.h):
    /// union { UINT64 rawContext; GUID providerContextKey; }.
    /// Fixes BUG-03 (1A): ensures Marshal.SizeOf&lt;FWPM_FILTER0&gt;() == 200 bytes on x64.
    /// </summary>
    [StructLayout(LayoutKind.Explicit, Size = 16)]
    public struct FWPM_FILTER0_CONTEXT_UNION
    {
        [FieldOffset(0)] public ulong rawContext;
        [FieldOffset(0)] public Guid providerContextKey;
    }

    /// <summary>FWPM_FILTER0 - layout matches fwpmtypes.h exactly (200 bytes on x64).</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_FILTER0
    {
        public Guid filterKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public IntPtr providerKey;
        public FWP_BYTE_BLOB providerData;
        public Guid layerKey;
        public Guid subLayerKey;
        public FWP_VALUE0 weight;
        public uint numFilterConditions;
        public IntPtr filterCondition;
        public FWPM_ACTION0 action;
        public FWPM_FILTER0_CONTEXT_UNION context;
        public IntPtr reserved;
        public ulong filterId;
        public FWP_VALUE0 effectiveWeight;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_SUBLAYER0
    {
        public Guid subLayerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public IntPtr providerKey;
        public FWP_BYTE_BLOB providerData;
        public ushort weight;
    }

    private const string FwpuclntDll = "Fwpuclnt.dll";

    // Persistent session overload (no session struct)
    [DllImport(FwpuclntDll, ExactSpelling = true, CallingConvention = CallingConvention.Winapi)]
    public static extern uint FwpmEngineOpen0(
        [MarshalAs(UnmanagedType.LPWStr)] string? serverName,
        uint authnService, IntPtr authIdentity, IntPtr session,
        out WfpEngineHandle engineHandle);

    // Dynamic session overload (FWPM_SESSION0)
    [DllImport(FwpuclntDll, ExactSpelling = true, CallingConvention = CallingConvention.Winapi)]
    public static extern uint FwpmEngineOpen0(
        [MarshalAs(UnmanagedType.LPWStr)] string? serverName,
        uint authnService, IntPtr authIdentity, ref FWPM_SESSION0 session,
        out WfpEngineHandle engineHandle);

    [DllImport(FwpuclntDll, ExactSpelling = true)]
    public static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport(FwpuclntDll, ExactSpelling = true)]
    public static extern uint FwpmFilterAdd0(
        WfpEngineHandle engineHandle, ref FWPM_FILTER0 filter, IntPtr sd, out ulong id);

    [DllImport(FwpuclntDll, ExactSpelling = true)]
    public static extern uint FwpmFilterDeleteByKey0(
        WfpEngineHandle engineHandle, ref Guid key);

    [DllImport(FwpuclntDll, ExactSpelling = true)]
    public static extern uint FwpmSubLayerAdd0(
        WfpEngineHandle engineHandle, ref FWPM_SUBLAYER0 subLayer, IntPtr sd);

    [DllImport(FwpuclntDll, ExactSpelling = true)]
    public static extern uint FwpmSubLayerDeleteByKey0(
        WfpEngineHandle engineHandle, ref Guid key);

    [DllImport(FwpuclntDll, ExactSpelling = true)]
    public static extern uint FwpmTransactionBegin0(WfpEngineHandle engineHandle, uint flags);

    [DllImport(FwpuclntDll, ExactSpelling = true)]
    public static extern uint FwpmTransactionCommit0(WfpEngineHandle engineHandle);

    [DllImport(FwpuclntDll, ExactSpelling = true)]
    public static extern uint FwpmTransactionAbort0(WfpEngineHandle engineHandle);

    [DllImport(FwpuclntDll, ExactSpelling = true, CharSet = CharSet.Unicode)]
    public static extern uint FwpmGetAppIdFromFileName0(
        [MarshalAs(UnmanagedType.LPWStr)] string fileName,
        out IntPtr appId);

    [DllImport(FwpuclntDll, ExactSpelling = true)]
    public static extern void FwpmFreeMemory0(ref IntPtr p);
}
