namespace Magen.CoreService.Wfp;

using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

/// <summary>
/// P/Invoke definitions for the Windows Filtering Platform (WFP) API.
/// Struct layouts are precisely aligned with the Windows SDK headers (fwpmtypes.h, fwptypes.h).
/// </summary>
public static class WfpNative
{
    // ─── Layer GUIDs (from fwpmu.h) ───
    public static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    public static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");

    // ─── Action Types (from fwptypes.h) ───
    // FWP_ACTION_FLAG_TERMINATING = 0x00001000
    // FWP_ACTION_BLOCK  = FWP_ACTION_FLAG_TERMINATING | 0x0001
    // FWP_ACTION_PERMIT = FWP_ACTION_FLAG_TERMINATING | 0x0002
    public const uint FWP_ACTION_BLOCK  = 0x00001001;
    public const uint FWP_ACTION_PERMIT = 0x00001002;

    // ─── Filter Flags ───
    public const uint FWPM_FILTER_FLAG_PERSISTENT = 0x00000001;
    public const uint FWPM_FILTER_FLAG_BOOTTIME   = 0x00000002;

    // ─── Session Flags ───
    public const uint FWPM_SESSION_FLAG_DYNAMIC = 0x00000001;

    // ─── FWP_DATA_TYPE enum values (for FWP_VALUE0.type) ───
    public const int FWP_EMPTY  = 0;
    public const int FWP_UINT8  = 1;
    public const int FWP_UINT64 = 5;

    // ─── SafeHandle for WFP Engine ───

    /// <summary>
    /// SafeHandle wrapper for WFP engine handles (IntPtr returned by FwpmEngineOpen0).
    /// Guarantees FwpmEngineClose0 is called even during unhandled exceptions or
    /// finalizer runs — critical for Fail-Closed architecture, since a leaked dynamic
    /// session handle keeps dynamic PERMIT filters alive indefinitely.
    /// </summary>
    public sealed class WfpEngineHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public WfpEngineHandle() : base(ownsHandle: true) { }

        protected override bool ReleaseHandle()
        {
            return FwpmEngineClose0(handle) == 0;
        }
    }

    // ─── Structs ───

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_SESSION0
    {
        public Guid sessionKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public uint txnWaitTimeoutInMSec;
        public uint processId;
        public IntPtr sid;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string username;
        public bool kernelMode;
    }

    /// <summary>
    /// FWP_VALUE0: tagged union. 'type' selects the active union member.
    /// Union payload is pointer-sized (8 bytes on x64) — ulong covers all variants.
    /// </summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_VALUE0
    {
        public int type;
        public ulong value;
    }

    /// <summary>
    /// FWPM_ACTION0: action type + union of filterType/calloutKey GUIDs.
    /// For BLOCK/PERMIT we only use 'type'; the GUID union is zeroed.
    /// </summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_ACTION0
    {
        public uint type;
        public Guid filterType;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_DISPLAY_DATA0
    {
        [MarshalAs(UnmanagedType.LPWStr)]
        public string name;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string description;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_BYTE_BLOB
    {
        public uint size;
        public IntPtr data;
    }

    /// <summary>
    /// FWPM_FILTER0 — core filter struct passed to FwpmFilterAdd0.
    /// Layout matches Windows SDK fwpmtypes.h exactly.
    /// filterId is UINT64 (output, set by BFE), NOT a GUID.
    /// rawContext is UINT64 (union with providerContextKey GUID).
    /// </summary>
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
        public ulong rawContext;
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

    // ─── DLL Imports ───

    public const string FwpuclntDll = "Fwpuclnt.dll";

    // Overload 1: persistent session (no session struct → IntPtr.Zero)
    [DllImport(FwpuclntDll, ExactSpelling = true, CallingConvention = CallingConvention.Winapi)]
    public static extern uint FwpmEngineOpen0(
        [MarshalAs(UnmanagedType.LPWStr)] string? serverName,
        uint authnService,
        IntPtr authIdentity,
        IntPtr session,
        out WfpEngineHandle engineHandle);

    // Overload 2: dynamic session (with FWPM_SESSION0 struct)
    [DllImport(FwpuclntDll, ExactSpelling = true, CallingConvention = CallingConvention.Winapi)]
    public static extern uint FwpmEngineOpen0(
        [MarshalAs(UnmanagedType.LPWStr)] string? serverName,
        uint authnService,
        IntPtr authIdentity,
        ref FWPM_SESSION0 session,
        out WfpEngineHandle engineHandle);

    [DllImport(FwpuclntDll, ExactSpelling = true)]
    public static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport(FwpuclntDll, ExactSpelling = true)]
    public static extern uint FwpmFilterAdd0(
        WfpEngineHandle engineHandle,
        ref FWPM_FILTER0 filter,
        IntPtr sd,
        out ulong id);

    [DllImport(FwpuclntDll, ExactSpelling = true)]
    public static extern uint FwpmFilterDeleteById0(
        WfpEngineHandle engineHandle,
        ulong id);

    [DllImport(FwpuclntDll, ExactSpelling = true)]
    public static extern uint FwpmFilterDeleteByKey0(
        WfpEngineHandle engineHandle,
        ref Guid key);

    [DllImport(FwpuclntDll, ExactSpelling = true)]
    public static extern uint FwpmSubLayerAdd0(
        WfpEngineHandle engineHandle,
        ref FWPM_SUBLAYER0 subLayer,
        IntPtr sd);

    [DllImport(FwpuclntDll, ExactSpelling = true)]
    public static extern uint FwpmTransactionBegin0(
        WfpEngineHandle engineHandle,
        uint flags);

    [DllImport(FwpuclntDll, ExactSpelling = true)]
    public static extern uint FwpmTransactionCommit0(WfpEngineHandle engineHandle);

    [DllImport(FwpuclntDll, ExactSpelling = true)]
    public static extern uint FwpmTransactionAbort0(WfpEngineHandle engineHandle);

    // ─── Constants ───
    public const uint RPC_C_AUTHN_WINNT = 10;
    public const uint RPC_C_AUTHN_DEFAULT = 0xFFFFFFFF;
}
