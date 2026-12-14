namespace Magen.Interception.Native;

using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Magen.Shared;

/// <summary>
/// INTERCEPTION ENGINE (Magen 2.4 AV-Safe Hardened).
///
/// Supports three <see cref="InterceptionMode"/> values:
/// - <see cref="InterceptionMode.WfpAndSystemProxy"/> (AV-safe default): driverless mode relying on
///   WFP + local loopback proxy/DNS sinkhole without loading a third-party kernel driver.
/// - <see cref="InterceptionMode.Auto"/>: probes <see cref="NativeLibrary.TryLoad(string, out nint)"/>
///   for "WinDivert" and gracefully falls back to <see cref="InterceptionMode.WfpAndSystemProxy"/>
///   if the driver is absent or quarantined so Worker never crashes or bricks connectivity.
/// - <see cref="InterceptionMode.WinDivert"/>: explicit kernel-driver interception mode.
/// </summary>
internal sealed class WinDivertBoundary : IInterceptionEngine, ITrafficSteeringEngine, IDisposable
{
    private const string QuicDropFilter = "outbound and udp.DstPort == 443";

    // W3-CRIT-01 fix: per WinDivert 2.2 docs, loopback packets are ALWAYS outbound (NEVER 'inbound and loopback').
    internal static readonly string NetworkFilter =
        "(outbound and tcp and (tcp.DstPort == 80 or tcp.DstPort == 443 or tcp.DstPort == 853 or tcp.DstPort == 53)) or " +
        "(outbound and udp and (udp.DstPort == 53 or udp.DstPort == 853)) or " +
        "(outbound and loopback and (tcp.SrcPort == " + Constants.MitmProxyPort + " or udp.SrcPort == " + Constants.DnsSinkholePort + "))";

    internal static readonly uint LoopbackIpHostOrder = 0x7F000001u;
    private static readonly uint SelfPid = (uint)Environment.ProcessId;

    private readonly object _lifecycleLock = new();
    private readonly ProcessCorrelationTable _correlation;
    private readonly TrustClassifier _trust;
    private readonly ReverseNatTable _reverseNat;
    private readonly SocketContextCapture _socketCapture;
    private readonly ILogger<WinDivertBoundary> _logger;
    private readonly InterceptionMode _configuredMode;
    private readonly Func<string, bool>? _nativeLibraryProbe;
    private readonly SystemProxyConfigurer? _systemProxyConfigurer;

    private WinDivertSafeHandle? _quicDropHandle;
    private WinDivertSafeHandle? _networkHandle;
    private CancellationTokenSource? _cts;
    private Task? _captureTask;
    private volatile bool _started; // INT-18: volatile for lock-free StartAsync fast-path read
    private volatile bool _activelyRoutingTraffic;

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
        SystemProxyConfigurer? systemProxyConfigurer = null)
    {
        _correlation = correlation ?? throw new ArgumentNullException(nameof(correlation));
        _trust = trust ?? throw new ArgumentNullException(nameof(trust));
        _reverseNat = reverseNat ?? throw new ArgumentNullException(nameof(reverseNat));
        _socketCapture = socketCapture ?? throw new ArgumentNullException(nameof(socketCapture));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _configuredMode = options?.Mode ?? InterceptionMode.WfpAndSystemProxy;
        ActiveMode = _configuredMode;
        _nativeLibraryProbe = nativeLibraryProbe;
        _systemProxyConfigurer = systemProxyConfigurer ?? new SystemProxyConfigurer();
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
            nativeLibraryProbe)
    {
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
                _started = true;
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
                // Graceful fallback: if WinDivert driver is quarantined or blocked at load time,
                // keep the service healthy in driverless WfpAndSystemProxy mode instead of crashing Worker.
                _logger.LogWarning(
                    ex,
                    "WinDivert driver unavailable in Auto mode; falling back cleanly to WfpAndSystemProxy.");
                ActiveMode = InterceptionMode.WfpAndSystemProxy;
                _activelyRoutingTraffic = _systemProxyConfigurer?.Enable() ?? false;
                _started = true;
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
                    // BUG-09 fix: classify Win32 error before breaking the loop.
                    int err = Marshal.GetLastWin32Error();
                    if (ct.IsCancellationRequested ||
                        err == WinDivertNative.ErrorNoData ||
                        err == WinDivertNative.ErrorInvalidHandle ||
                        err == WinDivertNative.ErrorOperationAborted)
                    {
                        break;
                    }

                    _logger.LogWarning("WinDivertRecv(NETWORK) transient error {ErrorCode}; continuing loop.", err);
                    continue;
                }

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

    private void HandlePacket(byte[] buffer, int recvLen, ref WindivertAddress addr)
    {
        var packetSpan = buffer.AsSpan(0, recvLen);

        // -- IPv6 FAIL-CLOSED HANDLING --
        if (addr.IPv6 || PacketOps.IsIpv6WithTransport(packetSpan))
        {
            _logger.LogTrace("Dropped IPv6 intercepted flow (fail-closed).");
            return;
        }

        // BUG-08 fix: non-first IPv4 fragments carry payload without L4 headers; reinject untouched.
        if (PacketOps.IsIpv4NonFirstFragment(packetSpan))
        {
            Reinject(buffer, (uint)recvLen, ref addr);
            return;
        }

        if (!PacketOps.IsIpv4WithTransport(packetSpan))
        {
            return;
        }

        var view = new PacketView(buffer.AsMemory(0, recvLen));
        var nowTicks = DateTimeOffset.UtcNow.UtcTicks;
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
            else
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

        // -- PID attribution via correlation table (BUG-01 + BUG-10 + INT-12 fix) --
        var known = _correlation.TryGetWithDecision(
            srcIp, view.SourcePort, view.Protocol,
            nowTicks, out var pid, out var isHeadless, out var hasDecision, out var cachedDecision);

        // BUG-01 / INT-12 fix: Magen's own PID MUST bypass interception BEFORE TCP/853 DoT drop, DNS sinkhole, or MITM redirect.
        if (known && pid == SelfPid)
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
                // Drop unauthorized outbound TCP/53 fail-closed (only SelfPid or TrustedSystem local resolver allowed).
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
                _reverseNat.Record(
                    view.SourceIpv4HostOrder(), view.SourcePort, view.Protocol,
                    view.DestIpv4HostOrder(), view.DestPort,
                    DateTimeOffset.UtcNow.UtcTicks,
                    addr.IfIdx, addr.SubIfIdx);
                if (PacketOps.ApplyOutboundNat(packetSpan, (ushort)Constants.DnsSinkholePort, ref addr))
                    Reinject(buffer, (uint)recvLen, ref addr);
                return;

            case RouteAction.RedirectToMitm:
                _reverseNat.Record(
                    view.SourceIpv4HostOrder(), view.SourcePort, view.Protocol,
                    view.DestIpv4HostOrder(), view.DestPort,
                    DateTimeOffset.UtcNow.UtcTicks,
                    addr.IfIdx, addr.SubIfIdx);
                if (PacketOps.ApplyOutboundNat(packetSpan, (ushort)Constants.MitmProxyPort, ref addr))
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
