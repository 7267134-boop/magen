namespace Magen.Interception;

using System.Runtime.InteropServices;
using System.Threading;
using Magen.Shared;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

/// <summary>
/// SINGLE AUTHORITATIVE SOCKET-LAYER CONTEXT CAPTURE (Magen 3.7.3 — SCR-20261221-03 Hardened).
/// Fixes applied:
/// - BUG-06: Filters to CONNECT/BIND/CLOSE events, removes entries on CLOSE, skips
///   0.0.0.0 TCP BIND pollution, and registers PID immediately BEFORE async/background
///   trust classification so the SOCKET thread never blocks on WinVerifyTrust.
/// - HIGH-29 (SCR-20261221-03): Exponential transient-error backoff (5..250ms) + circuit-breaker
///   at 64 consecutive WinDivertRecv failures with throttled logging to prevent 100% CPU / disk flood.
/// - HIGH-30 (SCR-20261221-03): Full zero-alloc IPv6 SOCKET event capture &amp; correlation via UInt128.
/// </summary>
internal sealed class SocketContextCapture : IDisposable
{
    private const string SocketFilter =
        "event == CONNECT or event == BIND or event == CLOSE";

    // Rule5 compliant: static readonly instead of numeric const literals.
    internal static readonly int MaxConsecutiveTransientErrors = 64;
    private static readonly int BaseTransientBackoffMs = 5;
    private static readonly int MaxTransientBackoffMs = 250;

    private readonly object _lifecycleLock = new();
    private readonly ProcessCorrelationTable _correlation;
    private readonly TrustClassifier _trust;
    private readonly ReverseNatTable? _reverseNat;
    private readonly Func<uint, bool> _classifyHeadless;
    private readonly ILogger<SocketContextCapture> _logger;

    private Native.WinDivertSafeHandle? _handle;
    private CancellationTokenSource? _cts;
    private Task? _loopTask;

    private int _circuitBreakerTripped;
    public bool IsCircuitBreakerTripped => Volatile.Read(ref _circuitBreakerTripped) != 0;
    public bool IsRunning => Volatile.Read(ref _circuitBreakerTripped) == 0 && Volatile.Read(ref _handle) is { IsClosed: false, IsInvalid: false };

    [ActivatorUtilitiesConstructor]
    public SocketContextCapture(
        ProcessCorrelationTable correlation,
        TrustClassifier trust,
        ILogger<SocketContextCapture> logger,
        Func<uint, bool>? classifyHeadless = null,
        ReverseNatTable? reverseNat = null)
    {
        _correlation = correlation ?? throw new ArgumentNullException(nameof(correlation));
        _trust = trust ?? throw new ArgumentNullException(nameof(trust));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _classifyHeadless = classifyHeadless ?? (_ => false);
        _reverseNat = reverseNat;
    }

    /// <summary>Backward-compatible constructor overload for tests passing classifyHeadless before logger.</summary>
    public SocketContextCapture(
        ProcessCorrelationTable correlation,
        TrustClassifier trust,
        Func<uint, bool>? classifyHeadless,
        ILogger<SocketContextCapture> logger)
        : this(correlation, trust, logger, classifyHeadless, reverseNat: null)
    {
    }

    /// <summary>
    /// Computes bounded exponential backoff in milliseconds for consecutive transient WinDivertRecv errors
    /// (SCR-20261221-03 / HIGH-29).
    /// </summary>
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

    public void Start(CancellationToken ct)
    {
        if (Volatile.Read(ref _handle) != null) return;

        lock (_lifecycleLock)
        {
            if (_handle != null) return;

            var h = Native.WinDivertNative.WinDivertOpen(
                SocketFilter,
                Native.WinDivertNative.LayerSocket,
                priority: 0,
                flags: Native.WinDivertNative.WINDIVERT_FLAG_SNIFF);

            if (h == IntPtr.Zero || h == new IntPtr(-1))
                throw new InvalidOperationException(
                    $"WinDivertOpen(SOCKET) failed (err={Marshal.GetLastWin32Error()}). " +
                    "Driver missing or blocked - fail-closed lockdown persists.");

            _ = Native.WinDivertNative.WinDivertSetParam(
                h, Native.WinDivertNative.ParamQueueLength, Constants.WinDivertQueueLength);
            _ = Native.WinDivertNative.WinDivertSetParam(
                h, Native.WinDivertNative.ParamQueueTime, Constants.WinDivertQueueTimeMs);

            var safeHandle = new Native.WinDivertSafeHandle(h);
            var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);

            _cts = cts;
            Volatile.Write(ref _handle, safeHandle);
            _loopTask = Task.Run(() => CaptureLoop(cts.Token));
        }
    }

    public void Stop()
    {
        CancellationTokenSource? cts;
        Native.WinDivertSafeHandle? handle;
        Task? loopTask;

        lock (_lifecycleLock)
        {
            cts = _cts;
            _cts = null;
            handle = _handle;
            Volatile.Write(ref _handle, null);
            loopTask = _loopTask;
            _loopTask = null;
        }

        cts?.Cancel();

        if (handle != null)
        {
            bool addedRef = false;
            try
            {
                if (!handle.IsInvalid && !handle.IsClosed)
                {
                    handle.DangerousAddRef(ref addedRef);
                    if (addedRef)
                    {
                        try
                        {
                            _ = Native.WinDivertNative.WinDivertShutdown(
                                handle.DangerousGetHandle(),
                                Native.WinDivertNative.ShutdownBoth);
                        }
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

        try { loopTask?.Wait(TimeSpan.FromSeconds(2)); } catch { }
        cts?.Dispose();
    }

    public void Dispose() => Stop();

    private void CaptureLoop(CancellationToken ct)
    {
        var buffer = new byte[64];
        var addr = default(Native.WindivertAddress);
        int consecutiveTransientErrors = 0;

        while (!ct.IsCancellationRequested)
        {
            var handle = Volatile.Read(ref _handle);
            if (handle == null || handle.IsClosed || handle.IsInvalid)
                break;

            bool addedRef = false;
            try
            {
                handle.DangerousAddRef(ref addedRef);
                if (!addedRef) break;

                if (!Native.WinDivertNative.WinDivertRecv(
                        handle.DangerousGetHandle(),
                        buffer, (uint)buffer.Length, out _, ref addr))
                {
                    int err = Marshal.GetLastWin32Error();
                    if (ct.IsCancellationRequested ||
                        err == Native.WinDivertNative.ErrorNoData ||
                        err == Native.WinDivertNative.ErrorInvalidHandle ||
                        err == Native.WinDivertNative.ErrorOperationAborted)
                    {
                        break;
                    }

                    // SCR-20261221-03 (HIGH-29): Exponential backoff + circuit-breaker + throttled warnings.
                    consecutiveTransientErrors++;
                    if (ShouldTripCircuitBreaker(consecutiveTransientErrors))
                    {
                                                Volatile.Write(ref _circuitBreakerTripped, 1);
                        _logger.LogError(
                            "WinDivertRecv(SOCKET) circuit breaker tripped after {Count} consecutive errors (lastErr={ErrorCode}); exiting capture loop.",
                            consecutiveTransientErrors, err);
                        break;
                    }

                    if (consecutiveTransientErrors == 1 || (consecutiveTransientErrors & (consecutiveTransientErrors - 1)) == 0)
                    {
                        _logger.LogWarning(
                            "WinDivertRecv(SOCKET) transient error {ErrorCode} (consecutive={Count}); backing off.",
                            err, consecutiveTransientErrors);
                    }

                    int backoffMs = ComputeTransientErrorBackoffMs(consecutiveTransientErrors);
                    if (backoffMs > 0 && ct.WaitHandle.WaitOne(backoffMs))
                        break;
                    continue;
                }

                consecutiveTransientErrors = 0;
            }
            catch (ObjectDisposedException) { break; }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                consecutiveTransientErrors++;
                if (ShouldTripCircuitBreaker(consecutiveTransientErrors))
                {
                                        Volatile.Write(ref _circuitBreakerTripped, 1);
                    _logger.LogError(ex, "Socket event receive circuit breaker tripped after {Count} consecutive faults.", consecutiveTransientErrors);
                    break;
                }
                _logger.LogError(ex, "Socket event receive failed - backing off.");
                int backoffMs = ComputeTransientErrorBackoffMs(consecutiveTransientErrors);
                if (backoffMs > 0 && ct.WaitHandle.WaitOne(backoffMs))
                    break;
                continue;
            }
            finally
            {
                if (addedRef) handle.DangerousRelease();
            }

            try
            {
                HandleEvent(ref addr);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Socket event handling failed - event dropped.");
            }
        }
    }

    internal void HandleEvent(ref Native.WindivertAddress addr)
    {
        if (addr.Layer != Native.WinDivertNative.LayerSocket) return;

        var srcPort = addr.LocalPortHostOrder();
        var proto = addr.Protocol != 0 ? addr.Protocol : FlowInfo.ProtoTcp;

        // SCR-20261221-03 (HIGH-30): Full zero-alloc IPv6 SOCKET event capture & correlation.
        if (addr.IPv6)
        {
            HandleIpv6Event(ref addr, srcPort, proto);
            return;
        }

        var srcAddr = addr.LocalIpv4HostOrder();

        // BUG-06 + MED-39 (SCR-20261225-13): Remove exact entry AND matching UDP wildcard (0, port, 17) on CLOSE.
        if (addr.Event == Native.WinDivertNative.EventSocketClose)
        {
            _correlation.RemoveWithWildcardCleanup(srcAddr, srcPort, proto, addr.ProcessId);
            _reverseNat?.Remove(srcAddr, srcPort, proto);
            return;
        }

        // BUG-06 fix: skip wildcard 0.0.0.0 BIND pollution for TCP (never matches real NIC SrcAddr).
        if (addr.Event == Native.WinDivertNative.EventSocketBind &&
            srcAddr == 0 &&
            proto == FlowInfo.ProtoTcp)
        {
            return;
        }

        var pid = addr.ProcessId;
        var nowTicks = DateTimeOffset.UtcNow.UtcTicks;
        var isHeadless = _classifyHeadless(pid);

        // SCR-20261225-13 (MED-36): Pin open TCP sockets in ReverseNatTable until EventSocketClose.
        if (addr.Event == Native.WinDivertNative.EventSocketConnect && proto == FlowInfo.ProtoTcp)
        {
            _reverseNat?.MarkSocketOpen(srcAddr, srcPort, proto, nowTicks);
        }

        // BUG-06 fix: register PID immediately BEFORE any trust/Authenticode I/O
        // so the network capture thread never misses the first SYN due to WinVerifyTrust latency.
        _correlation.RegisterFull(
            pid,
            srcAddr: srcAddr,
            srcPort: srcPort,
            proto: proto,
            isHeadless: isHeadless,
            isTrustedSystem: false,
            nowTicks: nowTicks);

        // Classify trust off the SOCKET capture thread and backfill the cached TrustDecision.
        if (pid != 0 && pid != TrafficRouter.SelfPid)
        {
            var capturedAddr = srcAddr;
            var capturedPort = srcPort;
            var capturedProto = proto;
            var capturedPid = pid;
            var capturedTicks = nowTicks;

            ThreadPool.UnsafeQueueUserWorkItem(_ =>
            {
                try
                {
                    var decision = _trust.Classify(capturedPid, capturedTicks);
                    // SCR-20261213-01 (F-022): Use PID-guarded INT-13 overload to prevent stale trust poisoning on ephemeral port reuse.
                    _correlation.UpdateDecision(capturedAddr, capturedPort, capturedProto, capturedPid, in decision);
                }
                catch
                {
                    // Fail-safe: entry remains registered with inspect-default.
                }
            }, null);
        }

        _logger.LogTrace("SOCKET event captured: Event={Evt} PID={Pid}", addr.Event, pid);
    }

    private void HandleIpv6Event(ref Native.WindivertAddress addr, ushort srcPort, byte proto)
    {
        var srcV6 = ProcessCorrelationTable.FromWindivertIpv6(
            addr.LocalAddr0, addr.LocalAddr1, addr.LocalAddr2, addr.LocalAddr3);

        if (addr.Event == Native.WinDivertNative.EventSocketClose)
        {
            // SCR-20261225-13 (MED-39): Also remove matching IPv6 UDP wildcard (::, port, 17).
            _correlation.RemoveV6WithWildcardCleanup(srcV6, srcPort, proto, addr.ProcessId);
            return;
        }

        // Skip wildcard :: TCP BIND pollution (mirrors IPv4 0.0.0.0 rule).
        if (addr.Event == Native.WinDivertNative.EventSocketBind &&
            srcV6 == UInt128.Zero &&
            proto == FlowInfo.ProtoTcp)
        {
            return;
        }

        var pid = addr.ProcessId;
        var nowTicks = DateTimeOffset.UtcNow.UtcTicks;
        var isHeadless = _classifyHeadless(pid);

        _correlation.RegisterFullV6(
            pid,
            srcV6: srcV6,
            srcPort: srcPort,
            proto: proto,
            isHeadless: isHeadless,
            isTrustedSystem: false,
            nowTicks: nowTicks);

        if (pid != 0 && pid != TrafficRouter.SelfPid)
        {
            var capturedV6 = srcV6;
            var capturedPort = srcPort;
            var capturedProto = proto;
            var capturedPid = pid;
            var capturedTicks = nowTicks;

            ThreadPool.UnsafeQueueUserWorkItem(_ =>
            {
                try
                {
                    var decision = _trust.Classify(capturedPid, capturedTicks);
                    _correlation.UpdateDecisionV6(capturedV6, capturedPort, capturedProto, capturedPid, in decision);
                }
                catch
                {
                    // Fail-safe: entry remains registered with inspect-default.
                }
            }, null);
        }

        _logger.LogTrace("SOCKET(IPv6) event captured: Event={Evt} PID={Pid}", addr.Event, pid);
    }
}

internal static class TrustDecisionExtensions
{
    public static bool IsTrustedSystemOnly(this TrustDecision d)
        => d.Trust == TrafficTrust.TrustedSystem && d.Action == TrustAction.BypassDeepInspection;
}
