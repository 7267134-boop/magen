namespace Magen.CoreService.Ipc;

using System;
using System.Runtime.InteropServices;

/// <summary>
/// Filtering Context Object (FCO).
/// The exact memory layout of a single request slot within the Shared Memory Ring Buffer.
/// 
/// <para>
/// Because this struct lives directly in Memory-Mapped Files, it must contain 
/// NO managed references (strings, arrays, classes) and have a completely fixed layout.
/// </para>
/// </summary>
[StructLayout(LayoutKind.Sequential)]
public struct FCO
{
    // ── Header (Metadata) ─────────────────────────────────────────────────
    
    /// <summary>Unique request identifier matching the proxy stream.</summary>
    public ulong RequestId;
    
    /// <summary>
    /// Tick count when the proxy wrote this request. Used for TTL/Eviction 
    /// tracking inside the Ring Buffer to clear stalled slots.
    /// </summary>
    public long TimestampTicks;

    /// <summary>Generation counter to detect aggressive recycling by producers.</summary>
    public int Generation;

    /// <summary>Atomic lifecycle state of this slot in the Ring Buffer.</summary>
    public FcoStatus Status;
    
    /// <summary>The OS Process ID that initiated this network request (from WFP).</summary>
    public uint SourcePid;

    // ── Input Payload (Proxy -> Pipeline) ─────────────────────────────────
    
    /// <summary>Exact size in bytes of the UTF-8 HTML payload written to the Payload buffer.</summary>
    public int HtmlPayloadLength;

    // ── Output Verdicts (Pipeline -> TDL -> Proxy) ────────────────────────
    
    /// <summary>
    /// The aggregated safety score computed by the HIL (0.0 to 1.0).
    /// </summary>
    public float GlobalSafetyScore;

    /// <summary>
    /// Number of populated UVDM instances in the verdicts array.
    /// </summary>
    public int UvdmCount;

    // ── Fixed Buffers ─────────────────────────────────────────────────────

    /// <summary>
    /// Array of up to 32 UVDM verdicts. 32 * 104 bytes = 3,328 bytes.
    /// </summary>
    public unsafe fixed byte UvdmVerdictsBuffer[3328];

    /// <summary>
    /// Statically-sized buffer for the incoming HTML/Text payload from the proxy.
    /// 1MB limit per FCO slot. Larger files are ignored or streamed differently.
    /// </summary>
    public unsafe fixed byte HtmlPayloadBuffer[1024 * 1024];

    // ── Total Size ────────────────────────────────────────────────────────
    // 1(Status) + 8(Req) + 4(PID) + 8(Ticks) + 4(Len) + 4(Score) + 4(Count) + 1536(UVDM: 32×48) + 1,048,576(HTML) = ~1,050,145 bytes (~1MB per slot).
    // With a 50MB shared memory pool, we can hold ~47 concurrent requests in transit simultaneously.
}
