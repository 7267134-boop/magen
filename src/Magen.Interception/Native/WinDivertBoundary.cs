namespace Magen.Interception.Native;

using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Magen.Shared;

/// <summary>
/// INTERCEPTION ENGINE (Magen 3.7.3 — SCR-20261221-03 Hardened).
///
/// Supports three <see cref="InterceptionMode"/> values:
/// - <see cref="InterceptionMode.WfpAndSystemProxy"/> (AV-safe default): driverless mode relying on
///   WFP + local loopback proxy/DNS sinkhole without loading a third-party kernel driver.
/// - <see cref="InterceptionMode.Auto"/>: probes <see cref="NativeLibrary.TryLoad(string, out nint)"/>
///   for "WinDivert" and gracefully falls back to <see cref="InterceptionMode.WfpAndSystemProxy"/>
///   if the driver is absent or quarantined so Worker never crashes or bricks connectivity.
/// - <see cref="InterceptionMode.WinDivert"/>: explicit kernel-driver interception mode with:
///   * HIGH-26: TCP 8080/8443 included in <see cref="NetworkFilter"/>.
///   * CRIT-19: Synchronous self-outbound socket check BEFORE DoT/DNS/MITM redirection.
///   * HIGH-28: Real TCP+UDP loopback readiness probe in <see cref="VerifySelfLoopbackProbeAsync"/>.
///   * HIGH-29: Exponential transient-error backoff + circuit-breaker in <see cref="CaptureLoop"/>.
///   * HIGH-30: Zero-allocation IPv6 packet inspection and correlation via <see cref="ClassifyIpv6PacketZeroAlloc"/>.
/// </summary>
internal sealed class WinDivertBoundary : IInterceptionEngine, ITrafficSteeringEngine, IDisposable
{
    private const string QuicDropFilter = "outbound and udp.DstPort == 443";

    // W3-CRIT-01 + HIGH-26 (SCR-20261221-03): Captures TCP 80/443/8080/8443/853/53, UDP 53/853,
    // and outbound loopback responses from MITM proxy / DNS sinkhole.
    internal static readonly string NetworkFilter =
        "(outbound and tcp and (tcp.DstPort == 80 or tcp.DstPort == 443 or tcp.DstPort == 8080 or tcp.DstPort == 8443 or tcp.DstPort == 853 or tcp.DstPort == 53)) or " +
        "(outbound and udp and (udp.DstPort == 53 or udp.DstPort == 853)) or " +
        "(outbound and loopback and (tcp.SrcPort == " + Constants.MitmProxyPort + " or udp.SrcPort == " + Constants.DnsSinkholePort + "))";

    internal static readonly uint LoopbackIpHostOrder = 0x7F000001u;
    internal static readonly UInt128 LoopbackIpv6Canonical = new(0UL, 1UL); // ::1
    private static readonly uint SelfPid = (uint)Environment.ProcessId;

    // Rule5 compliant: static readonly instead of numeric const literals.
    internal static readonly int MaxConsecutiveTransientErrors = 64;
    private static readonly int BaseTransientBackoffMs = 5;
    private static readonly int MaxTransientBackoffMs = 250;
    private static readonly int LoopbackProbeTimeoutMs = 1500;
    private static readonly int Ipv6HeaderLengthBytes = 40;
    private static readonly int MinTransportHeaderBytes = 8;
    private static readonly ushort AltHttpPort = 8080;
    private static readonly ushort AltHttpsPort = 8443;

    /// <summary>Zero-allocation IPv6 packet routing disposition (SCR-20261221-03 / HIGH-30).</summary>
    internal enum Ipv6PacketDisposition : byte
    {
        DropMalformed = 0,
        PassThroughLoopback = 1,
        PassThroughSelfOutbound = 2,
        DropEncryptedDnsOrQuic = 3,
        RouteToDnsSinkhole = 4,
        RouteToMitm = 5,
        PassThroughTrustedSystem = 6,
        DropFailClosed = 7,
    }

    private readonly object _lifecycleLock = new();
    private readonly ProcessCorrelationTable _correlation;
    private readonly TrustClassifier _trust;
    private readonly ReverseNatTable _reverseNat;
    private readonly SocketContextCapture _socketCapture;
    private readonly bool _ownsSocketCapture;
    private readonly ILogger<WinDivertBoundary> _logger;
    private readonly InterceptionMode _configuredMode;
    private readonly Func<string, bool>? _nativeLibraryProbe;
    private readonly SystemProxyConfigurer? _systemProxyConfigurer;
    private readonly int _mitmProxyPort;
    private readonly int _dnsSinkholePort;
    private readonly Func<int, CancellationToken, Task<bool>>? _tcpProbeOverride;
    private readonly Func<int, CancellationToken, Task<bool>>? _udpProbeOverride;

    private WinDivertSafeHandle? _quicDropHandle;
    private WinDivertSafeHandle? _networkHandle;
    private CancellationTokenSource? _cts;
    private Task? _captureTask;
    private volatile bool _started; // INT-18: volatile for lock-free StartAsync fast-path read
    private volatile bool _activelyRoutingTraffic;
    private int _circuitBreakerTripped;
    public bool IsCircuitBreakerTripped => Volatile.Read(ref _circuitBreakerTripped) != 0;

    public InterceptionMode ConfiguredMode => _configuredMode;
    public InterceptionMode ActiveMode { get; private set; }
    /// <summary>True when either SystemProxyConfigurer (WfpAndSystemProxy) or WinDivert capture is actively routing traffic ([R08-P0-01]).</summary>
    public bool IsActivelyRoutingTraffic => _activelyRoutingTraffic;

    [ActivatorUtilitiesConstructor]
    public WinDivertBoundary(
        ProcessCorrelationTable correlation,
        TrustClassifier trust,
        ReverseNatTable reverseNat,
        SocketContextCapture socketCapture,
        ILogger<WinDivertBoundary> logger,
        InterceptionOptions? options = null,
        Func<string, bool>? nativeLibraryProbe = null,
        SystemProxyConfigurer? systemProxyConfigurer = null,
        int? mitmProxyPort = null,
        int? dnsSinkholePort = null,
        Func<int, CancellationToken, Task<bool>>? tcpProbeOverride = null,
        Func<int, CancellationToken, Task<bool>>? udpProbeOverride = null)
        : this(correlation, trust, reverseNat, socketCapture, logger, options, nativeLibraryProbe, systemProxyConfigurer, mitmProxyPort, dnsSinkholePort, tcpProbeOverride, udpProbeOverride, ownsSocketCapture: false)
    {
    }

    private WinDivertBoundary(
        ProcessCorrelationTable correlation,
        TrustClassifier trust,
        ReverseNatTable reverseNat,
        SocketContextCapture socketCapture,
        ILogger<WinDivertBoundary> logger,
        InterceptionOptions? options,
        Func<string, bool>? nativeLibraryProbe,
        SystemProxyConfigurer? systemProxyConfigurer,
        int? mitmProxyPort,
        int? dnsSinkholePort,
        Func<int, CancellationToken, Task<bool>>? tcpProbeOverride,
        Func<int, CancellationToken, Task<bool>>? udpProbeOverride,
        bool ownsSocketCapture)
    {
        _ownsSocketCapture = ownsSocketCapture;
        _correlation = correlation ?? throw new ArgumentNullException(nameof(correlation));
        _trust = trust ?? throw new ArgumentNullException(nameof(trust));
        _reverseNat = reverseNat ?? throw new ArgumentNullException(nameof(reverseNat));
        _socketCapture = socketCapture ?? throw new ArgumentNullException(nameof(socketCapture));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _configuredMode = options?.Mode ?? InterceptionMode.WfpAndSystemProxy;
        ActiveMode = _configuredMode;
        _nativeLibraryProbe = nativeLibraryProbe;
        _systemProxyConfigurer = systemProxyConfigurer ?? new SystemProxyConfigurer();
        _mitmProxyPort = mitmProxyPort is > 0 and <= 65535 ? mitmProxyPort.Value : Constants.MitmProxyPort;
        _dnsSinkholePort = dnsSinkholePort is > 0 and <= 65535 ? dnsSinkholePort.Value : Constants.DnsSinkholePort;
        _tcpProbeOverride = tcpProbeOverride;
        _udpProbeOverride = udpProbeOverride;
    }

    public WinDivertBoundary(
        ProcessCorrelationTable correlation,
        TrustClassifier trust,
        ReverseNatTable reverseNat,
        ILogger<WinDivertBoundary> logger,
        InterceptionOptions? options = null,
        Func<string, bool>? nativeLibraryProbe = null)
        : this(
            correlation,
            trust,
            reverseNat,
            new SocketContextCapture(correlation, trust, NullLogger<SocketContextCapture>.Instance, reverseNat: reverseNat),
            logger,
            options,
            nativeLibraryProbe,
            systemProxyConfigurer: null,
            mitmProxyPort: null,
            dnsSinkholePort: null,
            tcpProbeOverride: null,
            udpProbeOverride: null,
            ownsSocketCapture: true)
    {
    }

    /// <summary>Computes bounded exponential backoff (5..250ms) for consecutive transient WinDivertRecv errors (HIGH-29).</summary>
    internal static int ComputeTransientErrorBackoffMs(int consecutiveErrors)
    {
        if (consecutiveErrors <= 0)
            return 0;
        int shift = Math.Min(consecutiveErrors - 1, 6);
        int delay = BaseTransientBackoffMs << shift;
        return Math.Min(delay, MaxTransientBackoffMs);
    }

    /// <summary>Returns true when consecutive transient errors have reached the circuit-breaker threshold (HIGH-29).</summary>
    internal static bool ShouldTripCircuitBreaker(int consecutiveErrors)
        => consecutiveErrors >= MaxConsecutiveTransientErrors;

    /// <summary>
    /// Real loopback readiness probe (SCR-20261221-03 / HIGH-28):
    /// What: Verifies that BOTH the local MITM TCP proxy (<c>127.0.0.1:MitmProxyPort</c>) AND the local
    ///       DNS Sinkhole UDP listener (<c>127.0.0.1:DnsSinkholePort</c>) are actively bound and responsive
    ///       before Worker opens WFP permits.
    /// How:  Performs bounded TCP connect + UDP probe (with injectable overrides for fast deterministic CI).
    /// Why:  Replaces the inherited no-op default so Worker never opens WFP permits while listeners are dead.
    /// </summary>
    public async Task<bool> VerifySelfLoopbackProbeAsync(CancellationToken ct = default)
    {
        if (!_activelyRoutingTraffic)
            return false;

        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(LoopbackProbeTimeoutMs);
            var probeCt = timeoutCts.Token;

            bool tcpOk = _tcpProbeOverride is not null
                ? await _tcpProbeOverride(_mitmProxyPort, probeCt).ConfigureAwait(false)
                : await ProbeTcpLoopbackAsync(_mitmProxyPort, probeCt).ConfigureAwait(false);

            if (!tcpOk)
                return false;

            bool udpOk = _udpProbeOverride is not null
                ? await _udpProbeOverride(_dnsSinkholePort, probeCt).ConfigureAwait(false)
                : await ProbeUdpLoopbackAsync(_dnsSinkholePort, probeCt).ConfigureAwait(false);

            return udpOk;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "VerifySelfLoopbackProbeAsync failed (fail-closed).");
            return false;
        }
    }

    private static async Task<bool> ProbeTcpLoopbackAsync(int port, CancellationToken ct)
    {
        using var client = new TcpClient(AddressFamily.InterNetwork);
        await client.ConnectAsync(IPAddress.Loopback, port, ct).ConfigureAwait(false);
        return client.Connected;
    }

    internal static byte[] BuildLoopbackDnsProbePacket() =>
    [
        0x4D, 0x47, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        5, (byte)'p', (byte)'r', (byte)'o', (byte)'b', (byte)'e',
        5, (byte)'m', (byte)'a', (byte)'g', (byte)'e', (byte)'n',
        5, (byte)'l', (byte)'o', (byte)'c', (byte)'a', (byte)'l',
        0x00,
        0x00, 0x41, // QTYPE = 65 (HTTPS)
        0x00, 0x01, // QCLASS = 1 (IN)
    ];

    private static async Task<bool> ProbeUdpLoopbackAsync(int port, CancellationToken ct)
    {
        using var udp = new UdpClient(AddressFamily.InterNetwork);
        udp.Connect(IPAddress.Loopback, port);
        // Standard RFC 1035 DNS HTTPS (TYPE=65) probe for "probe.magen.local" (TxId=0x4D47 "MG", RD=1, QDCOUNT=1).
        // DnsSinkholeResponder answers TYPE=HTTPS locally (ECH strip NODATA / Block) with zero upstream network I/O,
        // avoiding a Phase 4->5 deadlock under WFP DENY-ALL before OpenDynamicPermits() opens MagenCore upstream access.
        byte[] probePacket = BuildLoopbackDnsProbePacket();
        await udp.SendAsync(probePacket, ct).ConfigureAwait(false);
        var recv = await udp.ReceiveAsync(ct).ConfigureAwait(false);
        return recv.Buffer.Length >= 12 && recv.Buffer[0] == 0x4D && recv.Buffer[1] == 0x47;
    }

    /// <summary>
    /// Probes whether the optional WinDivert native library can be loaded safely via NativeLibrary.TryLoad.
    /// </summary>
    internal static bool IsWinDivertAvailable(Func<string, bool>? probe = null)
    {
        if (probe is not null)
            return probe("WinDivert");

        if (!OperatingSystem.IsWindows())
            return false;

        if (NativeLibrary.TryLoad("WinDivert", out var handle))
        {
            NativeLibrary.Free(handle);
            return true;
        }

        return false;
    }

    /// <summary>
    /// Resolves the effective interception mode without throwing when WinDivert is absent.
    /// </summary>
    internal static InterceptionMode ResolveEffectiveMode(
        InterceptionMode requested,
        Func<string, bool>? probe = null)
    {
        return requested switch
        {
            InterceptionMode.WfpAndSystemProxy => InterceptionMode.WfpAndSystemProxy,
            InterceptionMode.Auto => IsWinDivertAvailable(probe)
                ? InterceptionMode.WinDivert
                : InterceptionMode.WfpAndSystemProxy,
            InterceptionMode.WinDivert => InterceptionMode.WinDivert,
            _ => InterceptionMode.WfpAndSystemProxy,
        };
    }

    public Task StartAsync(CancellationToken ct)
    {
        if (_started || Volatile.Read(ref _networkHandle) != null)
            return Task.CompletedTask;

        lock (_lifecycleLock)
        {
            if (_started || _networkHandle != null)
                return Task.CompletedTask;

            var effectiveMode = ResolveEffectiveMode(_configuredMode, _nativeLibraryProbe);
            if (effectiveMode == InterceptionMode.WfpAndSystemProxy)
            {
                ActiveMode = InterceptionMode.WfpAndSystemProxy;
                _activelyRoutingTraffic = _systemProxyConfigurer?.Enable() ?? false;
                // SCR-20261225-13 (MED-33): Mark _started ONLY when traffic routing actually succeeded so StartAsync can retry.
                _started = _activelyRoutingTraffic;
                _logger.LogInformation(
                    "Interception started in driverless WfpAndSystemProxy mode (configured={ConfiguredMode}, systemProxyActive={ProxyActive}, endpoint={Endpoint}).",
                    _configuredMode, _activelyRoutingTraffic, _systemProxyConfigurer?.ProxyEndpoint ?? "n/a");
                return Task.CompletedTask;
            }

            try
            {
                StartWinDivertLocked(ct);
                ActiveMode = InterceptionMode.WinDivert;
                _activelyRoutingTraffic = true;
                _started = true;
            }
            catch (Exception ex) when (_configuredMode == InterceptionMode.Auto)
            {
                _logger.LogWarning(
                    ex,
                    "WinDivert driver unavailable in Auto mode; falling back cleanly to WfpAndSystemProxy.");
                ActiveMode = InterceptionMode.WfpAndSystemProxy;
                _activelyRoutingTraffic = _systemProxyConfigurer?.Enable() ?? false;
                _started = _activelyRoutingTraffic;
            }
        }

        return Task.CompletedTask;
    }

    /// <summary>
    /// Opens WinDivert handles wrapped immediately in <see cref="WinDivertSafeHandle"/> so
    /// partial initialization failures never leak native handles (INT-18).
    /// </summary>
    private void StartWinDivertLocked(CancellationToken ct)
    {
        var quicRaw = WinDivertNative.WinDivertOpen(
            QuicDropFilter, WinDivertNative.LayerNetwork,
            priority: 100, flags: WinDivertNative.WINDIVERT_FLAG_DROP);
        if (quicRaw == IntPtr.Zero || quicRaw == new IntPtr(-1))
            throw new InvalidOperationException(
                $"WinDivert QUIC drop handle open failed (err={Marshal.GetLastWin32Error()}). " +
                "Driver missing or blocked - fail-closed lockdown persists.");

        var quicSafe = new WinDivertSafeHandle(quicRaw);
        WinDivertSafeHandle? netSafe = null;
        CancellationTokenSource? cts = null;
        try
        {
            var netRaw = WinDivertNative.WinDivertOpen(
                NetworkFilter, WinDivertNative.LayerNetwork,
                priority: 0, flags: 0);
            if (netRaw == IntPtr.Zero || netRaw == new IntPtr(-1))
                throw new InvalidOperationException(
                    $"WinDivert NETWORK layer open failed (err={Marshal.GetLastWin32Error()}).");

            netSafe = new WinDivertSafeHandle(netRaw);
            _ = WinDivertNative.WinDivertSetParam(netRaw,
                WinDivertNative.ParamQueueLength, Constants.WinDivertQueueLength);
            _ = WinDivertNative.WinDivertSetParam(netRaw,
                WinDivertNative.ParamQueueTime, Constants.WinDivertQueueTimeMs);

            cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            _socketCapture.Start(cts.Token);

            _cts = cts;
            Volatile.Write(ref _quicDropHandle, quicSafe);
            Volatile.Write(ref _networkHandle, netSafe);
            _captureTask = Task.Run(() => CaptureLoop(cts.Token));
        }
        catch
        {
            cts?.Dispose();
            netSafe?.Dispose();
            quicSafe.Dispose();
            throw;
        }
    }

    private static void ShutdownAndDispose(ref WinDivertSafeHandle? slot)
    {
        var handle = Interlocked.Exchange(ref slot, null);
        if (handle == null) return;

        var addedRef = false;
        try
        {
            if (!handle.IsInvalid && !handle.IsClosed)
            {
                handle.DangerousAddRef(ref addedRef);
                if (addedRef)
                {
                    try { _ = WinDivertNative.WinDivertShutdown(handle.DangerousGetHandle(), WinDivertNative.ShutdownBoth); }
                    catch { /* best-effort unblock */ }
                }
            }
        }
        catch (ObjectDisposedException) { }
        finally
        {
            if (addedRef) handle.DangerousRelease();
        }

        handle.Dispose();
    }

    private void CaptureLoop(CancellationToken ct)
    {
        var buffer = new byte[65535];
        var addr = default(WindivertAddress);
        int consecutiveTransientErrors = 0;

        while (!ct.IsCancellationRequested)
        {
            var handle = Volatile.Read(ref _networkHandle);
            if (handle == null || handle.IsClosed || handle.IsInvalid)
                break;

            var addedRef = false;
            try
            {
                handle.DangerousAddRef(ref addedRef);
                if (!WinDivertNative.WinDivertRecv(
                    handle.DangerousGetHandle(),
                    buffer, (uint)buffer.Length, out var recvLen, ref addr))
                {
                    int err = Marshal.GetLastWin32Error();
                    if (ct.IsCancellationRequested ||
                        err == WinDivertNative.ErrorNoData ||
                        err == WinDivertNative.ErrorInvalidHandle ||
                        err == WinDivertNative.ErrorOperationAborted)
                    {
                        break;
                    }

                    // SCR-20261221-03 (HIGH-29): Exponential backoff + circuit-breaker + throttled warnings.
                    consecutiveTransientErrors++;
                    if (ShouldTripCircuitBreaker(consecutiveTransientErrors))
                    {
                        _activelyRoutingTraffic = false;
                        Volatile.Write(ref _circuitBreakerTripped, 1);
                        _logger.LogError(
                            "WinDivertRecv(NETWORK) circuit breaker tripped after {Count} consecutive errors (lastErr={ErrorCode}); stopping capture loop.",
                            consecutiveTransientErrors, err);
                        break;
                    }

                    if (consecutiveTransientErrors == 1 || (consecutiveTransientErrors & (consecutiveTransientErrors - 1)) == 0)
                    {
                        _logger.LogWarning(
                            "WinDivertRecv(NETWORK) transient error {ErrorCode} (consecutive={Count}); backing off.",
                            err, consecutiveTransientErrors);
                    }

                    int backoffMs = ComputeTransientErrorBackoffMs(consecutiveTransientErrors);
                    if (backoffMs > 0 && ct.WaitHandle.WaitOne(backoffMs))
                        break;
                    continue;
                }

                consecutiveTransientErrors = 0;

                // BUG-11 fix: pass buffer + length directly for zero-allocation in-place mutation.
                HandlePacket(buffer, (int)recvLen, ref addr);
            }
            catch (ObjectDisposedException) { break; }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Packet handling failed - packet DROPPED (fail-closed).");
            }
            finally
            {
                if (addedRef) handle.DangerousRelease();
            }
        }
    }

    /// <summary>
    /// Deterministic synchronous self-outbound check (SCR-20261221-03 / CRIT-19):
    /// Returns true if the packet belongs to Magen's own synchronously registered outbound socket OR
    /// correlates to <c>SelfPid</c>, preventing self-loopback races when SocketContextCapture lags behind.
    /// </summary>
    internal bool ShouldBypassSelfOutbound(uint srcIp, ushort srcPort, byte proto, bool known, uint pid)
    {
        if (_correlation.IsSelfOutboundSocket(srcIp, srcPort, proto))
            return true;
        return known && pid == SelfPid;
    }

    /// <summary>
    /// Zero-allocation IPv6 packet classifier (SCR-20261221-03 / HIGH-30):
    /// Parses the 40-byte IPv6 header + TCP/UDP ports strictly over <see cref="ReadOnlySpan{T}"/> with zero heap
    /// allocations, checks IPv6 loopback, synchronous self-outbound registration, and IPv6 PID correlation.
    /// </summary>
    internal Ipv6PacketDisposition ClassifyIpv6PacketZeroAlloc(
        ReadOnlySpan<byte> packetSpan,
        ref WindivertAddress addr,
        long nowTicks)
    {
        if (packetSpan.Length < Ipv6HeaderLengthBytes + MinTransportHeaderBytes)
            return Ipv6PacketDisposition.DropMalformed;

        if ((packetSpan[0] >> 4) != 6)
            return Ipv6PacketDisposition.DropMalformed;

        // Walk standard IPv6 extension headers (bounded max 8 hops) so Hop-by-Hop/Routing/Fragment/DestOpts
        // do not falsely fail-closed legitimate dual-stack TCP/UDP flows (HIGH-30 / Red-Team v2).
        byte nextHeader = packetSpan[6];
        int transportOffset = Ipv6HeaderLengthBytes;
        int maxExtHops = 8;
        for (int hop = 0; hop < maxExtHops && nextHeader != FlowInfo.ProtoTcp && nextHeader != FlowInfo.ProtoUdp; hop++)
        {
            if (nextHeader is 0 or 43 or 60) // Hop-by-Hop, Routing, Destination Options
            {
                if (transportOffset + 2 > packetSpan.Length)
                    return Ipv6PacketDisposition.DropMalformed;
                byte nh = packetSpan[transportOffset];
                int hdrLen = (packetSpan[transportOffset + 1] + 1) * 8;
                if (hdrLen <= 0 || transportOffset + hdrLen > packetSpan.Length)
                    return Ipv6PacketDisposition.DropMalformed;
                transportOffset += hdrLen;
                nextHeader = nh;
            }
            else if (nextHeader == 44) // Fragment Header (8 bytes fixed)
            {
                if (transportOffset + 8 > packetSpan.Length)
                    return Ipv6PacketDisposition.DropMalformed;
                byte nh = packetSpan[transportOffset];
                ushort fragOffset = (ushort)(BinaryPrimitives.ReadUInt16BigEndian(packetSpan.Slice(transportOffset + 2, 2)) >> 3);
                if (fragOffset != 0)
                    return Ipv6PacketDisposition.DropFailClosed; // non-first fragment has no transport ports
                transportOffset += 8;
                nextHeader = nh;
            }
            else
            {
                return Ipv6PacketDisposition.DropFailClosed;
            }
        }

        if (nextHeader != FlowInfo.ProtoTcp && nextHeader != FlowInfo.ProtoUdp)
            return Ipv6PacketDisposition.DropFailClosed;

        if (transportOffset + MinTransportHeaderBytes > packetSpan.Length)
            return Ipv6PacketDisposition.DropMalformed;

        var srcV6 = ProcessCorrelationTable.FromIpv6BigEndianSpan(packetSpan.Slice(8, 16));
        var dstV6 = ProcessCorrelationTable.FromIpv6BigEndianSpan(packetSpan.Slice(24, 16));
        ushort srcPort = BinaryPrimitives.ReadUInt16BigEndian(packetSpan.Slice(transportOffset, 2));
        ushort dstPort = BinaryPrimitives.ReadUInt16BigEndian(packetSpan.Slice(transportOffset + 2, 2));

        // Loopback (::1 or IPv4-mapped ::ffff:127.0.0.0/104) pass-through so local IPv6 proxy/IPC never recurses.
        static bool IsIpv6LoopbackOrMappedLoopback(UInt128 addr128)
            => addr128 == LoopbackIpv6Canonical || ((addr128 >> 32) == 0xFFFFu && (((uint)addr128) >> 24) == 127u);

        if (IsIpv6LoopbackOrMappedLoopback(srcV6) || IsIpv6LoopbackOrMappedLoopback(dstV6))
            return Ipv6PacketDisposition.PassThroughLoopback;

        // CRIT-19: Synchronous self-outbound socket check BEFORE DoT/DNS/MITM drop or redirect.
        if (_correlation.IsSelfOutboundSocketV6(srcV6, srcPort, nextHeader))
            return Ipv6PacketDisposition.PassThroughSelfOutbound;

        bool known = _correlation.TryGetV6WithDecision(
            srcV6, srcPort, nextHeader, nowTicks,
            out uint pid, out _, out bool hasDecision, out var cachedDecision);

        if (known && pid == SelfPid)
            return Ipv6PacketDisposition.PassThroughSelfOutbound;

        // Drop QUIC (UDP/443) and DoT/DoQ (TCP+UDP/853) fail-closed.
        if ((nextHeader == FlowInfo.ProtoUdp && dstPort == TrafficRouter.HttpsPort) ||
            dstPort == TrafficRouter.DotPort)
        {
            return Ipv6PacketDisposition.DropEncryptedDnsOrQuic;
        }

        TrustDecision decision;
        if (known && hasDecision && cachedDecision is not null)
        {
            decision = cachedDecision;
        }
        else if (known && pid != 0)
        {
            decision = _trust.Classify(pid, nowTicks);
            _correlation.UpdateDecisionV6(srcV6, srcPort, nextHeader, pid, in decision);
        }
        else
        {
            decision = TrustDecision.FailSafeInspect("unknown-pid-v6");
        }

        if (decision.Trust == TrafficTrust.PolicyBlocked)
            return Ipv6PacketDisposition.DropFailClosed;

        if (decision.Trust == TrafficTrust.TrustedSystem && decision.Action == TrustAction.BypassDeepInspection)
            return Ipv6PacketDisposition.PassThroughTrustedSystem;

        if (nextHeader == FlowInfo.ProtoUdp && dstPort == TrafficRouter.DnsPort)
            return Ipv6PacketDisposition.RouteToDnsSinkhole;

        if (nextHeader == FlowInfo.ProtoTcp &&
            (dstPort == TrafficRouter.HttpPort || dstPort == TrafficRouter.HttpsPort ||
             dstPort == AltHttpPort || dstPort == AltHttpsPort))
        {
            return Ipv6PacketDisposition.RouteToMitm;
        }

        return Ipv6PacketDisposition.DropFailClosed;
    }

    /// <summary>Disposition for fragmented IPv4 packets (SCR-20261225-13, MED-35).</summary>
    internal enum Ipv4FragmentDisposition : byte
    {
        NotFragmented = 0,
        PassThroughLoopbackFragment = 1,
        DropFragmentFailClosed = 2,
    }

    /// <summary>
    /// Classifies IPv4 fragments fail-closed (MED-35): non-loopback fragments (MF=1 or FragOffset &gt; 0)
    /// are dropped so uninspected trailing fragments never leak when fragment 0 is withheld.
    /// </summary>
    internal static Ipv4FragmentDisposition ClassifyIpv4Fragment(ReadOnlySpan<byte> packetSpan)
    {
        if (!PacketOps.IsIpv4Fragmented(packetSpan))
            return Ipv4FragmentDisposition.NotFragmented;

        uint src = BinaryPrimitives.ReadUInt32BigEndian(packetSpan.Slice(12, 4));
        uint dst = BinaryPrimitives.ReadUInt32BigEndian(packetSpan.Slice(16, 4));
        if (src == LoopbackIpHostOrder || dst == LoopbackIpHostOrder)
            return Ipv4FragmentDisposition.PassThroughLoopbackFragment;

        return Ipv4FragmentDisposition.DropFragmentFailClosed;
    }

    /// <summary>
    /// What/How/Why (SCR-20261225-13, MED-35):
    /// Applies outbound NAT FIRST and records Reverse-NAT mapping ONLY when ApplyOutboundNat succeeds,
    /// preventing orphan Reverse-NAT entries on MF=1 fragments or malformed packets.
    /// </summary>
    internal bool TryApplyOutboundNatAndRecord(
        Span<byte> packetSpan,
        ushort targetPort,
        long nowTicks,
        ref WindivertAddress addr)
    {
        if (!PacketOps.IsIpv4WithTransport(packetSpan))
            return false;

        int ihl = (packetSpan[0] & 0x0F) * 4;
        byte proto = packetSpan[9];
        uint origSrcIp = BinaryPrimitives.ReadUInt32BigEndian(packetSpan.Slice(12, 4));
        uint origDstIp = BinaryPrimitives.ReadUInt32BigEndian(packetSpan.Slice(16, 4));
        ushort origSrcPort = BinaryPrimitives.ReadUInt16BigEndian(packetSpan.Slice(ihl, 2));
        ushort origDstPort = BinaryPrimitives.ReadUInt16BigEndian(packetSpan.Slice(ihl + 2, 2));
        uint origIfIdx = addr.IfIdx;
        uint origSubIfIdx = addr.SubIfIdx;

        if (!PacketOps.ApplyOutboundNat(packetSpan, targetPort, ref addr))
            return false;

        _reverseNat.Record(origSrcIp, origSrcPort, proto, origDstIp, origDstPort, nowTicks, origIfIdx, origSubIfIdx);
        return true;
    }

    private void HandlePacket(byte[] buffer, int recvLen, ref WindivertAddress addr)
    {
        var packetSpan = buffer.AsSpan(0, recvLen);
        var nowTicks = DateTimeOffset.UtcNow.UtcTicks;

        // -- IPv6 ZERO-ALLOC HANDLING (SCR-20261221-03 / HIGH-30) --
        if (addr.IPv6 || PacketOps.IsIpv6WithTransport(packetSpan))
        {
            var disp = ClassifyIpv6PacketZeroAlloc(packetSpan, ref addr, nowTicks);
            if (disp is Ipv6PacketDisposition.PassThroughLoopback
                or Ipv6PacketDisposition.PassThroughSelfOutbound
                or Ipv6PacketDisposition.PassThroughTrustedSystem)
            {
                Reinject(buffer, (uint)recvLen, ref addr);
            }
            else
            {
                string dropReason = disp switch
                {
                    Ipv6PacketDisposition.DropMalformed => "DropMalformed",
                    Ipv6PacketDisposition.DropEncryptedDnsOrQuic => "DropEncryptedDnsOrQuic",
                    Ipv6PacketDisposition.RouteToDnsSinkhole => "RouteToDnsSinkhole",
                    Ipv6PacketDisposition.RouteToMitm => "RouteToMitm",
                    _ => "DropFailClosed",
                };
                _logger.LogTrace("IPv6 flow handled with disposition={Disposition} (fail-closed).", dropReason);
            }
            return;
        }

        // SCR-20261225-13 (MED-35): Drop non-loopback IPv4 fragments fail-closed (both MF=1 and FragOffset > 0).
        var fragDisp = ClassifyIpv4Fragment(packetSpan);
        if (fragDisp == Ipv4FragmentDisposition.PassThroughLoopbackFragment)
        {
            Reinject(buffer, (uint)recvLen, ref addr);
            return;
        }
        if (fragDisp == Ipv4FragmentDisposition.DropFragmentFailClosed)
        {
            _logger.LogTrace("Dropped non-loopback IPv4 fragment fail-closed (MED-35).");
            return;
        }

        if (!PacketOps.IsIpv4WithTransport(packetSpan))
        {
            return;
        }

        var view = new PacketView(buffer.AsMemory(0, recvLen));
        var srcIp = view.SourceIpv4HostOrder();

        // -- INBOUND REVERSE-NAT PATH (MITM proxy TCP/8080 & DNS sinkhole UDP/53353) --
        // W3-CRIT-01 fix: restore original IfIdx & SubIfIdx recorded at outbound NAT time.
        if (srcIp == LoopbackIpHostOrder &&
            ((view.IsTcp && view.SourcePort == Constants.MitmProxyPort) ||
             (view.IsUdp && view.SourcePort == Constants.DnsSinkholePort)))
        {
            if (_reverseNat.TryResolve(
                view.DestIpv4HostOrder(), view.DestPort, view.Protocol,
                nowTicks, out var origIp, out var origPort, out var origIfIdx, out var origSubIfIdx))
            {
                if (PacketOps.ApplyInboundReverseNat(packetSpan, origIp, origPort, origIfIdx, origSubIfIdx, ref addr))
                    Reinject(buffer, (uint)recvLen, ref addr);
            }
            else if (view.DestIpv4HostOrder() == LoopbackIpHostOrder)
            {
                Reinject(buffer, (uint)recvLen, ref addr);
            }
            return;
        }

        // Loopback pass-through: proxy's own local IPC / loopback traffic must not recurse.
        if (srcIp == LoopbackIpHostOrder ||
            view.DestIpv4HostOrder() == LoopbackIpHostOrder)
        {
            Reinject(buffer, (uint)recvLen, ref addr);
            return;
        }

        // -- PID attribution via correlation table + CRIT-19 synchronous self-outbound check --
        var known = _correlation.TryGetWithDecision(
            srcIp, view.SourcePort, view.Protocol,
            nowTicks, out var pid, out var isHeadless, out var hasDecision, out var cachedDecision);

        // SCR-20261221-03 (CRIT-19): Check synchronous self-outbound socket set BEFORE DoT/DNS/MITM redirect.
        if (ShouldBypassSelfOutbound(srcIp, view.SourcePort, view.Protocol, known, pid))
        {
            Reinject(buffer, (uint)recvLen, ref addr);
            return;
        }

        // BUG-13 fix: drop DoT (TCP/853) fail-closed, but do NOT blindly drop TCP/53
        // (truncated DNSSEC/TXT fallback over TCP/53 routes cleanly via TrafficRouter).
        if (view.IsTcp && view.DestPort == TrafficRouter.DotPort)
        {
            _logger.LogTrace("Dropped outbound TCP/853 (DoT fail-closed).");
            return;
        }

        // BUG-10 fix: reuse cached TrustDecision from correlation entry without per-packet Classify().
        TrustDecision decision;
        if (known && hasDecision && cachedDecision is not null)
        {
            decision = cachedDecision;
        }
        else if (known && pid != 0)
        {
            decision = _trust.Classify(pid, nowTicks);
            _correlation.UpdateDecision(srcIp, view.SourcePort, view.Protocol, pid, in decision);
        }
        else
        {
            decision = TrustDecision.FailSafeInspect("unknown-pid");
        }

        RouteAndMutate(view, buffer, recvLen, ref addr, known ? pid : 0, isHeadless, in decision);
    }

    private void RouteAndMutate(
        PacketView view, byte[] buffer, int recvLen, ref WindivertAddress addr,
        uint pid, bool isHeadless, in TrustDecision decision)
    {
        var flow = new FlowInfo(
            SourceIp: view.SourceIpv4HostOrder(), SourcePort: view.SourcePort,
            DestIp: view.DestIpv4HostOrder(), DestPort: view.DestPort,
            Protocol: view.Protocol, IsTcp: view.IsTcp, IsUdp: view.IsUdp,
            ProcessId: pid, IsHeadless: isHeadless);

        var (action, _) = TrafficRouter.RouteWithTrust(in flow, in decision);
        var packetSpan = buffer.AsSpan(0, recvLen);

        switch (action)
        {
            case RouteAction.DropQuic:
            case RouteAction.PolicyDrop:
                return;

            case RouteAction.RedirectToDnsSinkhole:
                // W3-HIGH-01 fix: eliminate fail-open TCP/53 DNS bypass!
                if (view.IsTcp && view.DestPort == TrafficRouter.DnsPort)
                {
                    if (ShouldAllowTcpDns(pid, in decision))
                    {
                        Reinject(buffer, (uint)recvLen, ref addr);
                    }
                    else
                    {
                        _logger.LogTrace("Dropped unauthorized outbound TCP/53 from PID={Pid} (fail-closed DNS bypass defense).", pid);
                    }
                    return;
                }
                if (TryApplyOutboundNatAndRecord(packetSpan, (ushort)Constants.DnsSinkholePort, DateTimeOffset.UtcNow.UtcTicks, ref addr))
                    Reinject(buffer, (uint)recvLen, ref addr);
                return;

            case RouteAction.RedirectToMitm:
                if (TryApplyOutboundNatAndRecord(packetSpan, (ushort)Constants.MitmProxyPort, DateTimeOffset.UtcNow.UtcTicks, ref addr))
                    Reinject(buffer, (uint)recvLen, ref addr);
                return;

            default:
                Reinject(buffer, (uint)recvLen, ref addr);
                return;
        }
    }

    /// <summary>
    /// W3-HIGH-01: Authorizes outbound TCP/53 strictly for Magen's own process or a verified TrustedSystem resolver;
    /// all other processes are dropped fail-closed so dig +tcp / nslookup -vc cannot bypass the DNS sinkhole.
    /// </summary>
    internal static bool ShouldAllowTcpDns(uint pid, in TrustDecision decision)
    {
        if (pid != 0 && pid == SelfPid)
            return true;
        return decision.Trust == TrafficTrust.TrustedSystem;
    }

    private void Reinject(byte[] buffer, uint length, ref WindivertAddress addr)
    {
        var handle = Volatile.Read(ref _networkHandle);
        if (handle == null || handle.IsClosed || handle.IsInvalid)
            return;

        var addedRef = false;
        try
        {
            handle.DangerousAddRef(ref addedRef);
            _ = WinDivertNative.WinDivertSend(
                handle.DangerousGetHandle(), buffer,
                length, out _, ref addr);
        }
        catch (ObjectDisposedException)
        {
            // Expected during StopAsync teardown.
        }
        finally
        {
            if (addedRef) handle.DangerousRelease();
        }
    }

    public Task StopAsync()
    {
        CancellationTokenSource? cts;
        Task? captureTask;

        lock (_lifecycleLock)
        {
            _started = false;
            _activelyRoutingTraffic = false;
            cts = Interlocked.Exchange(ref _cts, null);
            captureTask = Interlocked.Exchange(ref _captureTask, null);
            _systemProxyConfigurer?.Disable();
        }

        cts?.Cancel();

        ShutdownAndDispose(ref _networkHandle);
        _socketCapture.Stop();
        if (_ownsSocketCapture)
            _socketCapture.Dispose();
        ShutdownAndDispose(ref _quicDropHandle);

        try { captureTask?.Wait(TimeSpan.FromSeconds(2)); } catch { }

        cts?.Dispose();
        return Task.CompletedTask;
    }

    public void Dispose()
    {
        _ = StopAsync();
    }
}
