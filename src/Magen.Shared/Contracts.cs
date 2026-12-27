namespace Magen.Shared;

using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

// ============================================================================
// PUBLIC CONTRACTS — the only types other modules may bind to (Magen 3.2 Unified).
// All public interfaces live strictly in Magen.Shared per ArchitectureTests Rule 4.
// ============================================================================

/// <summary>Terminal enforcement directives (exact legacy numeric values kept for wire compat).</summary>
public enum ActionDirective : byte
{
    Allow = 0,
    BlockConnection = 1,
    RemoveNode = 2,
    BlurNode = 3
}

/// <summary>Evidence provenance (incl. recovered CacheHit=5).</summary>
public enum SourceLayer : byte
{
    None = 0,
    DnsReputation = 1,
    StaticRules = 2,
    HeuristicHIL = 3,
    AiModel = 4,
    CacheHit = 5
}

/// <summary>End-of-funnel uncertainty behavior.</summary>
public enum BorderlinePolicy : byte
{
    Block = 0,
    AllowWithFlag = 1,   // default — feeds HITL instead of silently allowing
    Allow = 2
}

/// <summary>Closed-vocabulary reason for audit/HITL (stable enum, never free-text).</summary>
public enum ReasonCode : byte
{
    None = 0,
    DomainBlocked = 1,
    DomainAllowed = 2,
    DecisiveBlock = 3,
    DecisiveAllow = 4,
    ThresholdBlock = 5,
    ThresholdAllow = 6,
    GrayEscalation = 7,
    SafeDefaultOverload = 8,
    FailClosedError = 9
}

/// <summary>Routing decision produced by Module 1's TrafficRouter.</summary>
public enum RouteAction : byte
{
    PassThrough = 0,
    RedirectToMitm = 1,
    RedirectToDnsSinkhole = 2,
    DropQuic = 3,
    /// <summary>Explicit policy denial (trust layer) — distinct from QUIC deflection.</summary>
    PolicyDrop = 4
}

/// <summary>
/// Per-flow classification used by routing policy.
/// Supports both IPv4 and IPv6 while preserving 100% backward compatibility with legacy IPv4 constructors.
/// </summary>
public readonly record struct FlowInfo
{
    public const byte ProtoTcp = 6;
    public const byte ProtoUdp = 17;

    public IPAddress SrcIp { get; init; }
    public ushort SourcePort { get; init; }
    public IPAddress DstIp { get; init; }
    public ushort DestPort { get; init; }
    public byte Protocol { get; init; }
    public bool IsTcp { get; init; }
    public bool IsUdp { get; init; }
    public uint ProcessId { get; init; }
    public bool IsHeadless { get; init; }

    public AddressFamily AddressFamily => (SrcIp ?? DstIp)?.AddressFamily ?? AddressFamily.InterNetwork;
    public bool IsIPv4 => AddressFamily == AddressFamily.InterNetwork;
    public bool IsIPv6 => AddressFamily == AddressFamily.InterNetworkV6;
    public uint SourceIp => IpToUInt32(SrcIp);
    public uint DestIp => IpToUInt32(DstIp);

    public FlowInfo(
        IPAddress SrcIp, ushort SourcePort, IPAddress DstIp, ushort DestPort,
        byte Protocol, bool IsTcp, bool IsUdp, uint ProcessId, bool IsHeadless)
    {
        this.SrcIp = SrcIp ?? IPAddress.Any;
        this.SourcePort = SourcePort;
        this.DstIp = DstIp ?? IPAddress.Any;
        this.DestPort = DestPort;
        this.Protocol = Protocol;
        this.IsTcp = IsTcp;
        this.IsUdp = IsUdp;
        this.ProcessId = ProcessId;
        this.IsHeadless = IsHeadless;
    }

    public FlowInfo(IPAddress SrcIp, ushort SourcePort, IPAddress DstIp, ushort DestPort)
        : this(SrcIp, SourcePort, DstIp, DestPort, ProtoTcp, true, false, 0u, false) { }

    public FlowInfo(IPAddress SrcIp, ushort SourcePort, IPAddress DstIp, ushort DestPort, byte Protocol)
        : this(SrcIp, SourcePort, DstIp, DestPort, Protocol, Protocol == ProtoTcp, Protocol == ProtoUdp, 0u, false) { }

    public FlowInfo(
        uint SourceIp, ushort SourcePort, uint DestIp, ushort DestPort,
        byte Protocol, bool IsTcp, bool IsUdp, uint ProcessId, bool IsHeadless)
        : this(Ipv4HostOrderToIpAddress(SourceIp), SourcePort, Ipv4HostOrderToIpAddress(DestIp), DestPort,
               Protocol, IsTcp, IsUdp, ProcessId, IsHeadless) { }

    /// <summary>
    /// What/How/Why (SCR-20261225-13, MED-34):
    /// Converts a host-order uint32 IPv4 address (e.g. 0x7F000001 for 127.0.0.1) into network byte order
    /// before constructing IPAddress, preventing octet reversal on little-endian x64 hosts.
    /// </summary>
    internal static IPAddress Ipv4HostOrderToIpAddress(uint hostOrderIpv4)
    {
        Span<byte> buf = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(buf, hostOrderIpv4);
        return new IPAddress(buf);
    }

    public FlowInfo(uint SourceIp, ushort SourcePort, uint DestIp, ushort DestPort)
        : this(SourceIp, SourcePort, DestIp, DestPort, ProtoTcp, true, false, 0u, false) { }

    public FlowInfo(uint SourceIp, ushort SourcePort, uint DestIp, ushort DestPort, byte Protocol)
        : this(SourceIp, SourcePort, DestIp, DestPort, Protocol, Protocol == ProtoTcp, Protocol == ProtoUdp, 0u, false) { }

    public bool TryWriteSrcIpBytes(Span<byte> destination, out int bytesWritten)
        => (SrcIp ?? IPAddress.Any).TryWriteBytes(destination, out bytesWritten);

    public bool TryWriteDstIpBytes(Span<byte> destination, out int bytesWritten)
        => (DstIp ?? IPAddress.Any).TryWriteBytes(destination, out bytesWritten);

    public ReadOnlyMemory<byte> GetSrcIpBytes() => (SrcIp ?? IPAddress.Any).GetAddressBytes();
    public ReadOnlyMemory<byte> GetDstIpBytes() => (DstIp ?? IPAddress.Any).GetAddressBytes();

    private static uint IpToUInt32(IPAddress? ip)
    {
        if (ip is null || ip.AddressFamily != AddressFamily.InterNetwork)
            return 0u;
        Span<byte> buf = stackalloc byte[4];
        return ip.TryWriteBytes(buf, out var written) && written == 4
            ? BinaryPrimitives.ReadUInt32BigEndian(buf)
            : 0u;
    }
}

/// <summary>Domain fast-path verdicts (Module 2 output).</summary>
public enum VerdictKind : byte
{
    Unclear = 0,
    Allow = 1,
    Block = 2
}

/// <summary>
/// Magen 3.2 Unified AI inspection job contract carrying full UTF-8 text payload (<see cref="Utf8TextSample"/>),
/// calibrated threshold, and cross-stage log-odds prior to <see cref="IAiInferenceChannel"/> ([R02-P0-03]).
/// </summary>
public readonly record struct AiInspectionJob(
    Guid RequestId,
    string Url,
    ReadOnlyMemory<byte> Utf8TextSample,
    float PriorLogOdds,
    float EffectiveBlockThreshold,
    byte Intensity = 50)
{
    /// <summary>Creates an <see cref="AiInspectionJob"/> from a <see cref="FilteringContextObject"/>.</summary>
    public static AiInspectionJob FromContext(
        FilteringContextObject ctx,
        float priorLogOdds = 0f,
        float? overrideThreshold = null,
        byte intensity = 50)
    {
        string text = string.IsNullOrWhiteSpace(ctx.TextSample) ? ctx.Url : ctx.TextSample;
        float threshold = overrideThreshold
            ?? (ctx.EffectiveBlockThreshold.HasValue ? (float)ctx.EffectiveBlockThreshold.Value : 0.50f);
        return new AiInspectionJob(
            RequestId: ctx.RequestId,
            Url: ctx.Url,
            Utf8TextSample: Encoding.UTF8.GetBytes(text),
            PriorLogOdds: float.IsFinite(priorLogOdds) ? priorLogOdds : 0f,
            EffectiveBlockThreshold: float.IsFinite(threshold) ? Math.Clamp(threshold, 0.05f, 0.95f) : 0.50f,
            Intensity: Math.Clamp(intensity, (byte)0, (byte)100));
    }
}

/// <summary>System resource pressure classification reported by <see cref="IResourceBudgetProvider"/>.</summary>
public enum ResourcePressureLevel : byte
{
    Nominal = 0,
    PowerSaving = 1,
    Elevated = 2,
    Critical = 3
}

/// <summary>
/// Live telemetry snapshot of battery, CPU, GC memory, and MMF ring-queue pressure.
/// Drives adaptive tiling/video budgets without EVER compromising Fail-Closed on Mehadrin tiers.
/// </summary>
public readonly record struct SystemResourceSnapshot(
    ResourcePressureLevel Pressure,
    bool IsOnBattery,
    int BatteryPercent,
    bool IsBatterySaverActive,
    double CpuUsagePercent,
    double MemoryLoadRatio,
    int PendingRingJobs,
    double TileBudgetMultiplier,
    double VideoSampleBudgetMultiplier,
    DateTimeOffset CapturedAtUtc);

// ============================================================================
// FROZEN MODULE INTERFACES — FINAL-BLUEPRINT.md §3 + Magen 3.2 Unified Seams.
// ============================================================================

/// <summary>
/// Controls network interception lifecycle (WinDivert or WfpAndSystemProxy).
/// Magen 3.2 ([R06-P0-01]): Adds default-implemented <see cref="IsActivelyRoutingTraffic"/> and
/// <see cref="VerifySelfLoopbackProbeAsync"/> so <c>Worker.cs</c> NEVER opens universal WFP permits
/// while interception is a no-op!
/// </summary>
public interface IInterceptionEngine
{
    Task StartAsync(CancellationToken ct);
    Task StopAsync();

    /// <summary>True ONLY when packets/connections are actively being routed through Magen's proxy/sinkhole.</summary>
    bool IsActivelyRoutingTraffic => false;

    /// <summary>Performs a live loopback self-probe verifying the interception path is genuinely active.</summary>
    Task<bool> VerifySelfLoopbackProbeAsync(CancellationToken ct = default)
        => Task.FromResult(IsActivelyRoutingTraffic);
}

/// <summary>
/// Optional WFP/SystemProxy enforcement seam coordinated by <c>Worker.cs</c> when running in
/// driverless <see cref="InterceptionMode.WfpAndSystemProxy"/> mode ([R06-P0-01]).
/// </summary>
public interface ISystemProxyEnforcement
{
    /// <summary>Applies per-app WFP enforcement allowing direct 80/443 ONLY for MagenCore PID and blocking bypass.</summary>
    bool TryApplySystemProxyEnforcementRules(int magenCorePid, int mitmProxyPort, int dnsSinkholePort);
}

/// <summary>
/// Cross-module live resource budget provider (battery/CPU/GC/MMF queue depth) ([R06-P3-01]).
/// Implemented in <c>Magen.Core</c>; consumed by <c>Magen.Inspect</c> and <c>Magen.AI</c>.
/// </summary>
public interface IResourceBudgetProvider
{
    SystemResourceSnapshot GetCurrentSnapshot();
    void ReportPendingRingJobs(int pendingJobs);
}

public interface IRoutingPolicy
{
    RouteAction Decide(in FlowInfo flow);
}

public interface IFastPathEngine
{
    VerdictKind EvaluateDomain(string domain);
}

public interface IDnsSinkhole : IAsyncDisposable
{
    Task StartAsync(CancellationToken ct);
}

public interface IPipelineOrchestrator
{
    Task<UnifiedVerdict> ProcessAsync(FilteringContextObject ctx, Stream body, CancellationToken ct);
}

/// <summary>
/// Cross-module seam allowing <c>Magen.AI</c> to decode oversized compressed images (&gt; 515,968 B)
/// into a clean, white-composited 384x384 RGB matrix (442,368 B) without violating the module DAG
/// (Magen.AI depends strictly on Magen.Shared; Magen.Inspect registers the SkiaSharp implementation).
/// </summary>
public interface IRgb384ImageDecoder
{
    bool TryDecodeToRgb384(ReadOnlySpan<byte> compressedImageBytes, Span<byte> destinationRgb384);
}

public interface IAiInferenceChannel
{
    Task<UnifiedVerdict?> InferAsync(FilteringContextObject job, CancellationToken ct);

    /// <summary>
    /// Magen 3.2 ([R02-P0-03] / [R2-P0-03]): Submits a full <see cref="AiInspectionJob"/> with
    /// <see cref="AiInspectionJob.Utf8TextSample"/>, calibrated <see cref="AiInspectionJob.EffectiveBlockThreshold"/>,
    /// and Halachic <see cref="AiInspectionJob.Intensity"/> to DictaBERT v2.
    /// </summary>
    Task<UnifiedVerdict?> InferJobAsync(AiInspectionJob job, CancellationToken ct)
    {
        var text = job.Utf8TextSample.IsEmpty
            ? job.Url
            : Encoding.UTF8.GetString(job.Utf8TextSample.Span);
        var fco = FilteringContextObject.Create(
            pid: 0,
            url: job.Url,
            isHeadless: false,
            prior: PipelinePriorFusion.Sigmoid(job.PriorLogOdds),
            textSample: text,
            effectiveBlockThreshold: job.EffectiveBlockThreshold,
            intensity: job.Intensity) with { RequestId = job.RequestId };
        return InferAsync(fco, ct);
    }

    Task<UnifiedVerdict?> InferImageAsync(
        Guid requestId,
        ReadOnlyMemory<byte> imageBytes,
        CancellationToken ct,
        float priorLogOdds = 0f,
        float blockThreshold = 0.5f)
        => Task.FromResult<UnifiedVerdict?>(null);

    /// <summary>
    /// Magen 3.2 ([R2-P0-03]): Intensity-aware image inference overload propagating Halachic intensity (0..100)
    /// into RingProtocol v2 <c>OffIntensity</c> for 7-tier Vision policy enforcement.
    /// </summary>
    Task<UnifiedVerdict?> InferImageAsync(
        Guid requestId,
        ReadOnlyMemory<byte> imageBytes,
        CancellationToken ct,
        float priorLogOdds,
        float blockThreshold,
        int intensity)
        => InferImageAsync(requestId, imageBytes, ct, priorLogOdds, blockThreshold);

    /// <summary>
    /// Magen 3.2 ([R2-P0-03]): Submits a pre-decoded 384x384x3 RGB matrix (442,368 B) directly via
    /// RingProtocol v2 <c>ContentTypeRgb384</c> with 0% truncation and zero double-decode.
    /// </summary>
    Task<UnifiedVerdict?> InferRgb384Async(
        Guid requestId,
        ReadOnlyMemory<byte> rgb384Bytes,
        CancellationToken ct,
        float priorLogOdds = 0f,
        float blockThreshold = 0.5f,
        int intensity = 50)
        => InferImageAsync(requestId, rgb384Bytes, ct, priorLogOdds, blockThreshold, intensity);

    /// <summary>
    /// Magen 3.2 ([R2-P0-06]): Submits an extracted compressed video I-Frame ([CodecExtradata][IDR NALU])
    /// for isolated Media Foundation decoding and Vision AI scoring inside Magen.AI.Worker.
    /// </summary>
    Task<UnifiedVerdict?> InferVideoKeyframeAsync(
        Guid requestId,
        ReadOnlyMemory<byte> extradataAndIdrNalu,
        ushort codecTag,
        ushort extradataLength,
        CancellationToken ct,
        float priorLogOdds = 0f,
        float blockThreshold = 0.5f,
        int intensity = 50)
        => Task.FromResult<UnifiedVerdict?>(null);
}

public interface ITrafficSteeringEngine
{
}

public interface IDnsFeedbackReporter
{
    void Report(string domain, ActionDirective directive);

    /// <summary>Reports a downstream verdict with its observed URL path for distinct-path quorum promotion.</summary>
    void Report(string domain, ActionDirective directive, string? observedPath)
        => Report(domain, directive);
}

public interface IReverseNatTable
{
    bool TryResolve(uint srcAddr, ushort srcPort, byte proto, long nowTicks,
        out uint origDstIp, out ushort origDstPort);
}
