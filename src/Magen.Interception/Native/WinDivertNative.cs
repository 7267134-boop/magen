namespace Magen.Interception.Native;

using System.Runtime.InteropServices;

/// <summary>
/// Crash-safe wrapper over a WinDivert driver handle (docs 02.2).
/// ReleaseHandle calls WinDivertClose even during finalization - the fail-closed
/// guarantee depends on this handle dying WITH the process.
/// </summary>
internal sealed class WinDivertSafeHandle : SafeHandle
{
    public WinDivertSafeHandle(IntPtr handle) : base(IntPtr.Zero, ownsHandle: true) => SetHandle(handle);

    public override bool IsInvalid =>
        handle == IntPtr.Zero || handle == new IntPtr(-1);

    protected override bool ReleaseHandle() => WinDivertNative.WinDivertClose(handle);
}

/// <summary>
/// Self-contained P/Invoke surface for the WinDivert 2.2 ABI (Magen 2.3).
/// </summary>
internal static class WinDivertNative
{
    private const string Dll = "WinDivert.dll";

    // WinDivert 2.2 WINDIVERT_LAYER enum values (windivert.h — 32-bit C enum, BUG-13 fix)
    public const int LayerNetwork = 0;
    public const int LayerNetworkForward = 1;
    public const int LayerFlow = 2;
    public const int LayerSocket = 3;
    public const int LayerReflect = 4;

    // WinDivert 2.2 WINDIVERT_EVENT_SOCKET_* enum values (windivert.h)
    public const byte EventSocketBind = 0;
    public const byte EventSocketConnect = 1;
    public const byte EventSocketListen = 2;
    public const byte EventSocketAccept = 3;
    public const byte EventSocketClose = 4;

    // WinDivert 2.2 WINDIVERT_FLAG_* bitmask values (windivert.h)
    public const ulong WINDIVERT_FLAG_SNIFF = 0x0001;
    public const ulong WINDIVERT_FLAG_DROP = 0x0002;
    public const ulong WINDIVERT_FLAG_RECV_ONLY = 0x0004;
    public const ulong WINDIVERT_FLAG_SEND_ONLY = 0x0008;
    public const ulong WINDIVERT_FLAG_NO_INSTALL = 0x0010;
    public const ulong WINDIVERT_FLAG_FRAGMENTS = 0x0020;

    // Legacy alias kept for source compatibility across Magen.Interception
    public const ulong FlagSniff = WINDIVERT_FLAG_SNIFF;
    public const ulong FlagDrop = WINDIVERT_FLAG_DROP;

    public const int ParamQueueLength = 0;
    public const int ParamQueueTime = 1;

    // WinDivert 2.2 WINDIVERT_SHUTDOWN enum values (windivert.h)
    public const int ShutdownRecv = 1;
    public const int ShutdownSend = 2;
    public const int ShutdownBoth = 3;

    // Win32 error codes for WinDivertRecv error classification (BUG-09)
    public const int ErrorInvalidHandle = 6;
    public const int ErrorInsufficientBuffer = 122;
    public const int ErrorNoData = 232;
    public const int ErrorOperationAborted = 995;

    [DllImport(Dll, SetLastError = true, CharSet = CharSet.Ansi)]
    internal static extern IntPtr WinDivertOpen(string filter, int layer,
        short priority, ulong flags);

    [DllImport(Dll, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool WinDivertRecv(IntPtr handle, byte[] packet,
        uint packetLen, out uint recvLen, ref WindivertAddress address);

    [DllImport(Dll, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool WinDivertSend(IntPtr handle, byte[] packet,
        uint packetLen, out uint sendLen, ref WindivertAddress address);

    [DllImport(Dll, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool WinDivertSetParam(IntPtr handle, int param, ulong value);

    [DllImport(Dll, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool WinDivertShutdown(IntPtr handle, int how);

    [DllImport(Dll, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool WinDivertClose(IntPtr handle);

    /// <summary>Recalculates IPv4/TCP/UDP checksums after header mutation.</summary>
    [DllImport(Dll, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool WinDivertHelperCalcChecksums(byte[] packet,
        uint packetLen, ref WindivertAddress address, ulong flags);
}

/// <summary>
/// Exact 80-byte WinDivert 2.2 WINDIVERT_ADDRESS ABI layout (windivert.h).
/// </summary>
[StructLayout(LayoutKind.Explicit, Size = 80)]
internal struct WindivertAddress
{
    [FieldOffset(0)]  public long Timestamp;
    [FieldOffset(8)]  public uint FlagsBitfield;
    [FieldOffset(12)] public uint Reserved2;

    // ── WINDIVERT_DATA_NETWORK union view (offset 16) ──
    [FieldOffset(16)] public uint IfIdx;
    [FieldOffset(20)] public uint SubIfIdx;

    // ── WINDIVERT_DATA_SOCKET union view (offset 16) ──
    [FieldOffset(16)] public ulong EndpointId;
    [FieldOffset(24)] public ulong ParentEndpointId;
    [FieldOffset(32)] public uint ProcessId;

    [FieldOffset(36)] public uint LocalAddr0;
    [FieldOffset(40)] public uint LocalAddr1;
    [FieldOffset(44)] public uint LocalAddr2;
    [FieldOffset(48)] public uint LocalAddr3;

    [FieldOffset(52)] public uint RemoteAddr0;
    [FieldOffset(56)] public uint RemoteAddr1;
    [FieldOffset(60)] public uint RemoteAddr2;
    [FieldOffset(64)] public uint RemoteAddr3;

    [FieldOffset(68)] public ushort LocalPort;
    [FieldOffset(70)] public ushort RemotePort;
    [FieldOffset(72)] public byte Protocol;

    public readonly byte Layer => (byte)(FlagsBitfield & 0xFF);
    public readonly byte Event => (byte)((FlagsBitfield >> 8) & 0xFF);
    public readonly bool Sniffed => (FlagsBitfield & (1u << 16)) != 0;
    public readonly bool Outbound => (FlagsBitfield & (1u << 17)) != 0;
    public readonly bool Loopback => (FlagsBitfield & (1u << 18)) != 0;
    public readonly bool Impostor => (FlagsBitfield & (1u << 19)) != 0;
    public readonly bool IPv6 => (FlagsBitfield & (1u << 20)) != 0;

    /// <summary>Sets or clears the Outbound bit (bit 17).</summary>
    public void SetOutbound(bool outbound)
    {
        if (outbound) FlagsBitfield |= (1u << 17);
        else FlagsBitfield &= ~(1u << 17);
    }

    /// <summary>Sets or clears the Loopback bit (bit 18).</summary>
    public void SetLoopback(bool loopback)
    {
        if (loopback) FlagsBitfield |= (1u << 18);
        else FlagsBitfield &= ~(1u << 18);
    }

    /// <summary>Sets or clears the Impostor bit (bit 19).</summary>
    public void SetImpostor(bool impostor)
    {
        if (impostor) FlagsBitfield |= (1u << 19);
        else FlagsBitfield &= ~(1u << 19);
    }

    public readonly uint LocalIpv4HostOrder() => LocalAddr0;
    public readonly uint RemoteIpv4HostOrder() => RemoteAddr0;
    public readonly ushort LocalPortHostOrder() => LocalPort;
    public readonly ushort RemotePortHostOrder() => RemotePort;
}
