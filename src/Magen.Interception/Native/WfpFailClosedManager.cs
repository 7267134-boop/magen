namespace Magen.Interception.Native;

using System.Runtime.InteropServices;
using Magen.Shared;

/// <summary>
/// WFP FAIL-CLOSED MANAGER (Magen 3.7.3 — SCR-20261221-03 Hardened).
///
/// SESSION STRATEGY:
/// - Standard consumer mode (<see cref="UseDynamicWfpSession"/> = true, default for AV-safe consumer compliance):
///   Uses a dynamic WFP session so consumer machines never strand offline on crash.
/// - Opt-in enterprise fail-closed mode (<see cref="UseDynamicWfpSession"/> = false):
///   Uses a persistent sublayer + persistent DENY-ALL + persistent QUIC/DoT/DoQ blocks paired with dynamic PERMITs
///   so crashes keep base fail-closed blocks active until Watchdog recovers (CRIT-17).
/// - Deterministic teardown ordering (<see cref="CleanupPersistentFilters"/>) closes dynamic engine and removes
///   dynamic session filters BEFORE deleting persistent filters and the SubLayer, preventing FWP_E_IN_USE (HIGH-25).
/// - Scoped high-weight exemptions:
///   1. Loopback (127.0.0.1 / ::1) — Weight 15
///   2. Loopback DNS Sinkhole (127.0.0.1:53353 / [::1]:53353 &amp; svchost.exe loopback :53) — Weight 14 (CRIT-18)
///   3. DHCP / DHCPv6 strictly scoped to svchost.exe + Broadcast (255.255.255.255) / Link-Local (ff02::1:2) — Weight 15 (HIGH-24)
///   4. Windows Defender (MsMpEng.exe) &amp; Magen.Core.exe via ALE_APP_ID — Weight 15
///   5. CRL/OCSP checks (TCP/80) strictly scoped to svchost.exe / lsass.exe via ALE_APP_ID — Weight 15
///   6. Zero blanket Weight-5 PERMIT in WfpAndSystemProxy mode (HIGH-23); WinDivert baseline permit lowered to Weight 5
///      strictly below Weight 12 QUIC/DoT/DoQ blocks (HIGH-26).
/// </summary>
internal sealed class WfpFailClosedManager : IDisposable
{
    public static readonly Guid SubLayerKey = new("ab3e9f4d-1111-4444-8888-000000000000");
    public static readonly Guid BlockV4Key = new("ab3e9f4d-2222-4444-8888-000000000001");
    public static readonly Guid BlockV6Key = new("ab3e9f4d-2222-4444-8888-000000000002");
    public static readonly Guid PermitLoopbackV4Key = new("ab3e9f4d-2222-4444-8888-000000000003");
    public static readonly Guid PermitLoopbackV6Key = new("ab3e9f4d-2222-4444-8888-000000000004");
    public static readonly Guid PermitDhcpV4Key = new("ab3e9f4d-2222-4444-8888-000000000005");
    public static readonly Guid PermitDhcpV6Key = new("ab3e9f4d-2222-4444-8888-000000000006");
    public static readonly Guid PermitDefenderV4Key = new("ab3e9f4d-2222-4444-8888-000000000007");
    public static readonly Guid PermitDefenderV6Key = new("ab3e9f4d-2222-4444-8888-000000000008");
    public static readonly Guid PermitCrlOcspV4Key = new("ab3e9f4d-2222-4444-8888-000000000009");
    public static readonly Guid PermitCrlOcspV6Key = new("ab3e9f4d-2222-4444-8888-00000000000a");
    public static readonly Guid PermitCrlOcspLsassV4Key = new("ab3e9f4d-2222-4444-8888-00000000000b");
    public static readonly Guid PermitCrlOcspLsassV6Key = new("ab3e9f4d-2222-4444-8888-00000000000c");
    public static readonly Guid PermitMagenCoreV4Key = new("ab3e9f4d-2222-4444-8888-000000000010");
    public static readonly Guid PermitMagenCoreV6Key = new("ab3e9f4d-2222-4444-8888-000000000011");
    internal static readonly Guid PermitWinDivertBaselineV4Key = new("A4C90040-7E3A-4D88-9F1A-1B2C3D4E5F40");
    internal static readonly Guid PermitWinDivertBaselineV6Key = new("A4C90041-7E3A-4D88-9F1A-1B2C3D4E5F41");
    public static readonly Guid BlockQuicUdp443V4Key = new("ab3e9f4d-2222-4444-8888-000000000012");
    public static readonly Guid BlockQuicUdp443V6Key = new("ab3e9f4d-2222-4444-8888-000000000013");
    public static readonly Guid BlockDotTcp853V4Key = new("ab3e9f4d-2222-4444-8888-000000000014");
    public static readonly Guid BlockDotTcp853V6Key = new("ab3e9f4d-2222-4444-8888-000000000015");
    public static readonly Guid BlockDoqUdp853V4Key = new("ab3e9f4d-2222-4444-8888-000000000016");
    public static readonly Guid BlockDoqUdp853V6Key = new("ab3e9f4d-2222-4444-8888-000000000017");
    public static readonly Guid BlockDirectHttp80V4Key = new("ab3e9f4d-2222-4444-8888-000000000018");
    public static readonly Guid BlockDirectHttp80V6Key = new("ab3e9f4d-2222-4444-8888-000000000019");
    public static readonly Guid BlockDirectHttps443V4Key = new("ab3e9f4d-2222-4444-8888-00000000001a");
    public static readonly Guid BlockDirectHttps443V6Key = new("ab3e9f4d-2222-4444-8888-00000000001b");
    public static readonly Guid BlockDirectAlt8080V4Key = new("ab3e9f4d-2222-4444-8888-00000000001c");
    public static readonly Guid BlockDirectAlt8080V6Key = new("ab3e9f4d-2222-4444-8888-00000000001d");
    public static readonly Guid BlockDirectAlt8443V4Key = new("ab3e9f4d-2222-4444-8888-00000000001e");
    public static readonly Guid BlockDirectAlt8443V6Key = new("ab3e9f4d-2222-4444-8888-00000000001f");
    public static readonly Guid BlockDirectDnsUdp53V4Key = new("ab3e9f4d-2222-4444-8888-000000000020");
    public static readonly Guid BlockDirectDnsUdp53V6Key = new("ab3e9f4d-2222-4444-8888-000000000021");
    public static readonly Guid BlockDirectDnsTcp53V4Key = new("ab3e9f4d-2222-4444-8888-000000000022");
    public static readonly Guid BlockDirectDnsTcp53V6Key = new("ab3e9f4d-2222-4444-8888-000000000023");

    // SCR-20261221-03 (CRIT-18): Loopback DNS Sinkhole & svchost loopback DNS permits (Weight 14).
    public static readonly Guid PermitDnsSinkholeLoopbackV4Key = new("ab3e9f4d-2222-4444-8888-000000000024");
    public static readonly Guid PermitDnsSinkholeLoopbackV6Key = new("ab3e9f4d-2222-4444-8888-000000000025");
    public static readonly Guid PermitSvchostLoopbackDnsV4Key = new("ab3e9f4d-2222-4444-8888-000000000026");
    public static readonly Guid PermitSvchostLoopbackDnsV6Key = new("ab3e9f4d-2222-4444-8888-000000000027");

    // SCR-20261221-03 (HIGH-23): Explicit blocks for common proxy/SOCKS/Tor/alt-HTTP bypass ports (Weight 10).
    public static readonly Guid BlockBypassSocks1080V4Key = new("ab3e9f4d-2222-4444-8888-000000000028");
    public static readonly Guid BlockBypassSocks1080V6Key = new("ab3e9f4d-2222-4444-8888-000000000029");
    public static readonly Guid BlockBypassProxy3128V4Key = new("ab3e9f4d-2222-4444-8888-00000000002a");
    public static readonly Guid BlockBypassProxy3128V6Key = new("ab3e9f4d-2222-4444-8888-00000000002b");
    public static readonly Guid BlockBypassAltQuic4433V4Key = new("ab3e9f4d-2222-4444-8888-00000000002c");
    public static readonly Guid BlockBypassAltQuic4433V6Key = new("ab3e9f4d-2222-4444-8888-00000000002d");
    public static readonly Guid BlockBypassAltHttp8000V4Key = new("ab3e9f4d-2222-4444-8888-00000000002e");
    public static readonly Guid BlockBypassAltHttp8000V6Key = new("ab3e9f4d-2222-4444-8888-00000000002f");
    public static readonly Guid BlockBypassAltHttp8888V4Key = new("ab3e9f4d-2222-4444-8888-000000000030");
    public static readonly Guid BlockBypassAltHttp8888V6Key = new("ab3e9f4d-2222-4444-8888-000000000031");
    public static readonly Guid BlockBypassTor9050V4Key = new("ab3e9f4d-2222-4444-8888-000000000032");
    public static readonly Guid BlockBypassTor9050V6Key = new("ab3e9f4d-2222-4444-8888-000000000033");
    public static readonly Guid BlockBypassTor9150V4Key = new("ab3e9f4d-2222-4444-8888-000000000034");
    public static readonly Guid BlockBypassTor9150V6Key = new("ab3e9f4d-2222-4444-8888-000000000035");

    private const uint FwpEAlreadyExists = 0x80320009;
    private const uint FwpEFilterNotFound = 0x80320003;
    private const uint FwpESubLayerNotFound = 0x80320007;
    private const int FwpByteArray16Type = 11; // fwptypes.h FWP_BYTE_ARRAY16_TYPE
    private const uint Ipv4BroadcastHostOrder = 0xFFFFFFFFu; // 255.255.255.255

    private static readonly byte[] DhcpV6MulticastAllRelayAgentsAndServers =
    {
        0xFF, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02
    };

    private const byte ProtoAny = 0;
    private const byte ProtoTcp = 6;
    private const byte ProtoUdp = 17;
    private const ushort HttpCrlOcspPort = 80;
    private const ushort HttpsPort = 443;
    private const ushort AltHttpPort = 8080;
    private const ushort AltHttpsPort = 8443;
    private const ushort DnsPort = 53;
    private const ushort DotDoqPort = 853;
    private const ushort DhcpClientPortV4 = 68;
    private const ushort DhcpServerPortV4 = 67;
    private const ushort DhcpClientPortV6 = 546;
    private const ushort DhcpServerPortV6 = 547;
    private const ushort BypassSocksPort = 1080;
    private const ushort BypassProxyPort = 3128;
    private const ushort BypassAltQuicPort = 4433;
    private const ushort BypassAltHttp8000Port = 8000;
    private const ushort BypassAltHttp8888Port = 8888;
    private const ushort BypassTorSocksPort = 9050;
    private const ushort BypassTorBrowserPort = 9150;

    internal const byte WeightMaxPermit = 15;
    internal const byte WeightLoopbackDnsPermit = 14;
    internal const byte WeightQuicAndDotBlock = 12;
    internal const byte WeightDirectBypassBlock = 10;
    internal const byte WeightWinDivertBaselinePermit = 5;
    internal const byte WeightDenyAll = 0;

    // What/How/Why (SCR-20261225-13, MED-27):
    // Highest FWPM_SUBLAYER0 priority weight (Rule 5 compliant static readonly) so external AV/firewall
    // sublayers with CLEAR_ACTION_RIGHT do not preempt Magen enforcement rules.
    internal static readonly ushort SubLayerWeight = ushort.MaxValue;

    private readonly object _lifecycleLock = new();
    private readonly bool _useDynamicWfpSession;
    private readonly InterceptionMode _interceptionMode;
    private readonly bool _allowDirectSvchostCrlOcsp;
    private readonly List<Guid> _dynamicSessionFilterKeys = new();
    private WfpNative.WfpEngineHandle? _persistentEngine;
    private WfpNative.WfpEngineHandle? _dynamicEngine;
    private bool _dynamicPermitsOnBaseSession;
    private bool _disposed;

    public WfpFailClosedManager(InterceptionOptions? options = null)
        : this(options, allowDirectSvchostCrlOcsp: false)
    {
    }

    internal WfpFailClosedManager(InterceptionOptions? options, bool allowDirectSvchostCrlOcsp)
    {
        _useDynamicWfpSession = options?.UseDynamicWfpSession ?? true;
        _interceptionMode = options?.Mode ?? InterceptionMode.WfpAndSystemProxy;
        _allowDirectSvchostCrlOcsp = allowDirectSvchostCrlOcsp;
    }

    public WfpFailClosedManager(bool useDynamicWfpSession)
        : this(useDynamicWfpSession, allowDirectSvchostCrlOcsp: false)
    {
    }

    internal WfpFailClosedManager(bool useDynamicWfpSession, bool allowDirectSvchostCrlOcsp)
    {
        _useDynamicWfpSession = useDynamicWfpSession;
        _interceptionMode = InterceptionMode.WfpAndSystemProxy;
        _allowDirectSvchostCrlOcsp = allowDirectSvchostCrlOcsp;
    }

    /// <summary>Descriptor for deterministic CI verification of WFP proxy-enforcement rules without Fwpuclnt.dll.</summary>
    internal readonly record struct WfpRuleDescriptor(
        Guid Key,
        string Name,
        uint Action,
        byte Weight,
        byte Protocol,
        ushort RemotePort,
        bool RequiresAppIdCondition,
        string? ScopedExecutablePath);

    /// <summary>Address scope constraint for WFP rule simulation (SCR-20261221-03).</summary>
    internal enum WfpAddressScope : byte
    {
        Any = 0,
        LoopbackOnly = 1,
        BroadcastOrLinkLocalOnly = 2,
    }

    /// <summary>Full rule plan entry used by the cross-platform WFP rule-weight simulator (SCR-20261221-03).</summary>
    internal readonly record struct WfpRulePlanEntry(
        Guid Key,
        string Name,
        bool IsIpv6,
        uint Action,
        byte Weight,
        byte Protocol,
        ushort LocalPort,
        ushort RemotePort,
        WfpAddressScope AddressScope,
        bool RequiresAppIdCondition,
        string? ScopedExecutablePath,
        bool SurvivesProcessCrash);

    /// <summary>Deterministic WFP rule-set snapshot for a given session persistence &amp; interception mode.</summary>
    internal sealed record WfpRuleSetPlan(
        bool UseDynamicWfpSession,
        InterceptionMode Mode,
        Guid SubLayerId,
        bool SubLayerPersistent,
        IReadOnlyList<WfpRulePlanEntry> Rules,
        ushort SubLayerWeight = ushort.MaxValue);

    /// <summary>Synthetic outbound flow probe evaluated against <see cref="WfpRuleSetPlan"/>.</summary>
    internal readonly record struct WfpPacketProbe(
        bool IsIpv6,
        byte Protocol,
        ushort LocalPort,
        ushort RemotePort,
        bool IsLoopback,
        bool IsBroadcastOrLinkLocal,
        string? ExecutablePath);

    /// <summary>Result of deterministic WFP weight-ordered rule evaluation.</summary>
    internal readonly record struct WfpEvaluationResult(
        uint Action,
        byte WinningWeight,
        string WinningRuleName,
        Guid WinningRuleKey,
        bool MatchedExplicitRule);

    /// <summary>Ordered teardown step descriptor for FWP_E_IN_USE prevention verification (HIGH-25).</summary>
    internal enum WfpTeardownStage : byte
    {
        CloseDynamicEngine = 1,
        DeleteDynamicSessionFilter = 2,
        DeleteStaticFilter = 3,
        DeleteSubLayer = 4,
    }

    internal readonly record struct WfpTeardownStep(WfpTeardownStage Stage, Guid TargetKey, string Description);

    /// <summary>
    /// True in standard consumer mode (dynamic WFP session); false in opt-in enterprise persistent mode.
    /// </summary>
    public bool UseDynamicWfpSession => _useDynamicWfpSession;

    /// <summary>
    /// Installs sublayer, high-weight loopback, app+broadcast-scoped DHCP, Windows Defender (MsMpEng.exe),
    /// CRL/OCSP exemptions, Loopback DNS Sinkhole permits, QUIC/DoT/DoQ blocks, and base DENY-ALL rules
    /// for IPv4 + IPv6 inside a single atomic WFP transaction.
    /// </summary>
    public void InstallPersistentDenyAll()
    {
        lock (_lifecycleLock)
        {
            InstallPersistentDenyAllLocked();
        }
    }

    private void InstallPersistentDenyAllLocked()
    {
        if (_persistentEngine != null && !_persistentEngine.IsInvalid && !_persistentEngine.IsClosed)
            return;

        WfpNative.WfpEngineHandle baseEngine;
        uint rc;
        if (_useDynamicWfpSession)
        {
            var session = new WfpNative.FWPM_SESSION0
            {
                flags = WfpNative.FWPM_SESSION_FLAG_DYNAMIC,
                displayData = new WfpNative.FWPM_DISPLAY_DATA0
                {
                    name = "Magen Dynamic Base Session",
                    description = "Magen 3.7.3 standard dynamic WFP session (auto-cleans on exit)"
                }
            };
            rc = WfpNative.FwpmEngineOpen0(null, WfpNative.RPC_C_AUTHN_WINNT,
                IntPtr.Zero, ref session, out baseEngine);
        }
        else
        {
            rc = WfpNative.FwpmEngineOpen0(null, WfpNative.RPC_C_AUTHN_WINNT,
                IntPtr.Zero, IntPtr.Zero, out baseEngine);
        }

        if (rc != 0)
            throw new InvalidOperationException($"FwpmEngineOpen0(base) failed: 0x{rc:X8}");

        var isPersistent = !_useDynamicWfpSession;
        try
        {
            using var txn = new WfpTransaction(baseEngine);

            // BUG-05 fix: AddSubLayer runs inside the transaction for full atomicity.
            AddSubLayer(baseEngine, isPersistent);

            // Exempt loopback (127.0.0.1 / ::1) with max weight (15) so local MITM/DNS/IPC never break.
            AddLoopbackPermit(baseEngine, PermitLoopbackV4Key,
                WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, "V4", isPersistent);
            AddLoopbackPermit(baseEngine, PermitLoopbackV6Key,
                WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, "V6", isPersistent);

            // SCR-20261221-03 (CRIT-18): Explicitly permit loopback DNS Sinkhole (53353) and svchost loopback DNS (53) at Weight 14
            // so Windows Dnscache resolves through Magen's sinkhole while external port 53 remains blocked at Weight 10.
            AddLoopbackDnsSinkholePermits(baseEngine, isPersistent);

            // SCR-20261221-03 (HIGH-24): Scope DHCP (UDP 68->67) & DHCPv6 (UDP 546->547) strictly to svchost.exe
            // AND Broadcast (255.255.255.255) / Link-Local multicast (ff02::1:2) to block UDP 68->67 remote tunneling.
            var svchostPath = TryResolveSystem32ExecutablePath("svchost.exe");
            AddDhcpPermit(baseEngine, PermitDhcpV4Key,
                WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, DhcpClientPortV4, DhcpServerPortV4,
                isIpv6: false, svchostPath, "V4", isPersistent);
            AddDhcpPermit(baseEngine, PermitDhcpV6Key,
                WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, DhcpClientPortV6, DhcpServerPortV6,
                isIpv6: true, svchostPath, "V6", isPersistent);

            // Exempt Windows Defender (MsMpEng.exe) cloud protection & signature updates + app-scoped CRL/OCSP checks.
            AddDefenderAndRevocationExemptions(baseEngine, isPersistent);

            // SCR-20261221-03 (CRIT-17): Always block QUIC (UDP/443) and DoT/DoQ (TCP+UDP/853) at Weight 12
            // with persistent flag when !_useDynamicWfpSession so crash never opens QUIC/DoT bypass.
            AddQuicAndEncryptedDnsBlocks(baseEngine, isPersistent);

            // Fail-closed DENY-ALL at lowest weight (0).
            AddFilter(baseEngine, BlockV4Key,
                WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                WfpNative.FWP_ACTION_BLOCK, persistent: isPersistent);
            AddFilter(baseEngine, BlockV6Key,
                WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                WfpNative.FWP_ACTION_BLOCK, persistent: isPersistent);

            txn.Commit();

            // Assign field ONLY after commit succeeds so failed calls can be retried without leaking handles.
            _persistentEngine = baseEngine;
        }
        catch
        {
            baseEngine.Dispose();
            throw;
        }
    }

    private static string? TryResolveSystem32ExecutablePath(string fileName)
    {
        var system32Dir = Environment.GetFolderPath(Environment.SpecialFolder.System);
        if (string.IsNullOrWhiteSpace(system32Dir))
            return null;
        var full = Path.Combine(system32Dir, fileName);
        return File.Exists(full) ? full : null;
    }

    /// <summary>
    /// Installs Weight-14 Loopback DNS Sinkhole permits (CRIT-18) so local DNS traffic to Magen's
    /// sinkhole (127.0.0.1:53353 / [::1]:53353) and svchost.exe loopback :53 never deadlock.
    /// </summary>
    private void AddLoopbackDnsSinkholePermits(WfpNative.WfpEngineHandle engine, bool persistent)
    {
        AddLoopbackPortPermit(engine, PermitDnsSinkholeLoopbackV4Key,
            WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, ProtoUdp, (ushort)Constants.DnsSinkholePort,
            WeightLoopbackDnsPermit, "Magen DNS Sinkhole Loopback V4", persistent);
        AddLoopbackPortPermit(engine, PermitDnsSinkholeLoopbackV6Key,
            WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, ProtoUdp, (ushort)Constants.DnsSinkholePort,
            WeightLoopbackDnsPermit, "Magen DNS Sinkhole Loopback V6", persistent);

        var svchostPath = TryResolveSystem32ExecutablePath("svchost.exe");
        if (!string.IsNullOrWhiteSpace(svchostPath))
        {
            AddLoopbackAppPortPermit(engine, PermitSvchostLoopbackDnsV4Key,
                WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, ProtoUdp, DnsPort,
                svchostPath, WeightLoopbackDnsPermit, "Magen Svchost Loopback DNS V4", persistent);
            AddLoopbackAppPortPermit(engine, PermitSvchostLoopbackDnsV6Key,
                WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, ProtoUdp, DnsPort,
                svchostPath, WeightLoopbackDnsPermit, "Magen Svchost Loopback DNS V6", persistent);
        }
    }

    /// <summary>
    /// Installs high-weight (15) WFP PERMIT rules for Windows Defender (MsMpEng.exe) and
    /// CRL/OCSP HTTP checks so security updates and certificate revocation validation are never blocked.
    /// </summary>
    internal void AddDefenderAndRevocationExemptions(WfpNative.WfpEngineHandle engine, bool persistent)
    {
        var defenderPath = TryResolveDefenderExecutablePath();
        if (!string.IsNullOrWhiteSpace(defenderPath))
        {
            TryAddAppIdPermit(engine, PermitDefenderV4Key,
                WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, defenderPath, "Windows Defender V4", persistent);
            TryAddAppIdPermit(engine, PermitDefenderV6Key,
                WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, defenderPath, "Windows Defender V6", persistent);
        }

        // What/How/Why (SCR-20261225-13, MED-26):
        // - What: Stops granting svchost.exe unrestricted external TCP/80 bypass by default.
        // - How:  Only lsass.exe retains direct scoped TCP/80 CRL/OCSP permit unless allowDirectSvchostCrlOcsp
        //         is explicitly enabled; svchost (BITS/WinHTTP/WPAD) routes through the local proxy.
        // - Why:  Prevents BITS/WinHTTP arbitrary HTTP content transfer bypassing Magen MITM inspection.
        var svchostPath = TryResolveSystem32ExecutablePath("svchost.exe");
        var lsassPath = TryResolveSystem32ExecutablePath("lsass.exe");
        if (_allowDirectSvchostCrlOcsp && !string.IsNullOrWhiteSpace(svchostPath))
        {
            AddCrlOcspPermit(engine, PermitCrlOcspV4Key,
                WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, svchostPath, "V4-svchost", persistent);
            AddCrlOcspPermit(engine, PermitCrlOcspV6Key,
                WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, svchostPath, "V6-svchost", persistent);
        }
        if (!string.IsNullOrWhiteSpace(lsassPath))
        {
            AddCrlOcspPermit(engine, PermitCrlOcspLsassV4Key,
                WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, lsassPath, "V4-lsass", persistent);
            AddCrlOcspPermit(engine, PermitCrlOcspLsassV6Key,
                WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, lsassPath, "V6-lsass", persistent);
        }
    }

    /// <summary>
    /// Resolves the active Windows Defender engine executable (MsMpEng.exe) from the
    /// Defender Platform directory or fallback ProgramFiles location. Returns null if absent.
    /// </summary>
    internal static string? TryResolveDefenderExecutablePath(
        string? programDataRoot = null,
        string? programFilesRoot = null)
    {
        var progData = string.IsNullOrWhiteSpace(programDataRoot)
            ? Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
            : programDataRoot;

        if (!string.IsNullOrWhiteSpace(progData))
        {
            var platformRoot = Path.Combine(progData, "Microsoft", "Windows Defender", "Platform");
            if (Directory.Exists(platformRoot))
            {
                try
                {
                    // INT-15: Sort Defender Platform version directories numerically (Version.TryParse) rather than lexicographically.
                    var latest = Directory.GetDirectories(platformRoot)
                        .OrderByDescending(d => Version.TryParse(Path.GetFileName(d), out var parsed) ? parsed : new Version(0, 0, 0, 0))
                        .ThenByDescending(d => d, StringComparer.OrdinalIgnoreCase)
                        .Select(d => Path.Combine(d, "MsMpEng.exe"))
                        .FirstOrDefault(File.Exists);
                    if (!string.IsNullOrWhiteSpace(latest))
                        return latest;
                }
                catch (Exception)
                {
                    // Fall through to ProgramFiles fallback.
                }
            }
        }

        var progFiles = string.IsNullOrWhiteSpace(programFilesRoot)
            ? Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)
            : programFilesRoot;

        if (!string.IsNullOrWhiteSpace(progFiles))
        {
            var fallback = Path.Combine(progFiles, "Windows Defender", "MsMpEng.exe");
            if (File.Exists(fallback))
                return fallback;
        }

        return null;
    }

    /// <summary>
    /// Opens the DYNAMIC session and installs higher-weight PERMIT overrides.
    /// Call ONLY after listeners + interception are live. Permits die with this handle.
    /// SCR-20261213-01 (F-023): Accepts resolved runtime mode so InterceptionMode.Auto
    /// installs WinDivert permits when WinDivert is actually active.
    /// </summary>
    public void OpenDynamicPermits(InterceptionMode? activeModeOverride = null)
    {
        lock (_lifecycleLock)
        {
            OpenDynamicPermitsLocked(activeModeOverride ?? _interceptionMode);
        }
    }

    private void OpenDynamicPermitsLocked(InterceptionMode effectiveMode)
    {
        if ((_dynamicEngine != null && !_dynamicEngine.IsInvalid && !_dynamicEngine.IsClosed) ||
            _dynamicPermitsOnBaseSession)
            return; // idempotent: never leak an existing dynamic permit session

        // Standard consumer dynamic mode: SubLayerKey was created dynamically on _persistentEngine.
        // Windows BFE rejects referencing a dynamic sublayer from a different dynamic session with
        // 0x8032000C (FWP_E_DYNAMIC_SESSION_IN_PROGRESS), so add permit/enforcement filters directly
        // on _persistentEngine inside an atomic transaction and track their GUIDs for RemovePermits().
        if (_useDynamicWfpSession &&
            _persistentEngine != null && !_persistentEngine.IsInvalid && !_persistentEngine.IsClosed)
        {
            var addedKeys = new List<Guid>(32);
            using var txn = new WfpTransaction(_persistentEngine);
            if (effectiveMode == InterceptionMode.WinDivert)
            {
                // SCR-20261221-03 (HIGH-26): Weight 5 baseline permit sits strictly below Weight 12 QUIC/DoT/DoQ blocks.
                addedKeys.Add(AddPermit(_persistentEngine, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, "V4"));
                addedKeys.Add(AddPermit(_persistentEngine, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, "V6"));
            }
            else
            {
                ApplyProxyEnforcementRulesLocked(_persistentEngine, Environment.ProcessPath, addedKeys);
            }
            txn.Commit();

            _dynamicSessionFilterKeys.Clear();
            _dynamicSessionFilterKeys.AddRange(addedKeys);
            _dynamicPermitsOnBaseSession = true;
            return;
        }

        var session = new WfpNative.FWPM_SESSION0 { flags = WfpNative.FWPM_SESSION_FLAG_DYNAMIC };

        uint rc = WfpNative.FwpmEngineOpen0(null, WfpNative.RPC_C_AUTHN_WINNT,
            IntPtr.Zero, ref session, out var dynamicEngine);
        if (rc != 0)
            throw new InvalidOperationException($"FwpmEngineOpen0(dynamic) failed: 0x{rc:X8}");

        try
        {
            if (effectiveMode == InterceptionMode.WinDivert)
            {
                // SCR-20261221-03 (HIGH-26): Weight 5 baseline permit sits strictly below Weight 12 QUIC/DoT/DoQ blocks.
                _ = AddPermit(dynamicEngine, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, "V4");
                _ = AddPermit(dynamicEngine, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, "V6");
            }
            else
            {
                // SCR-20261221-03 (HIGH-23 / CRIT-18): Hermetic proxy-enforcement rules with ZERO blanket Weight-5 PERMIT.
                ApplyProxyEnforcementRulesLocked(dynamicEngine, Environment.ProcessPath);
            }

            // BUG-05 fix: assign ONLY after all rules succeed.
            _dynamicEngine = dynamicEngine;
        }
        catch
        {
            dynamicEngine.Dispose();
            throw;
        }
    }

    /// <summary>Removes PERMIT overrides immediately (shutdown phase 1 / panic).</summary>
    public void RemovePermits()
    {
        WfpNative.WfpEngineHandle? dyn;
        lock (_lifecycleLock)
        {
            dyn = RemovePermitsLocked();
        }
        dyn?.Dispose();
    }

    /// <summary>
    /// What/How/Why (SCR-20261225-13, MED-29):
    /// Clears tracked dynamic filter keys and active flag strictly AFTER the WFP transaction commit succeeds,
    /// so transient FwpmTransactionCommit0 failures preserve keys for retry instead of stranding live filters.
    /// </summary>
    internal static void RemoveDynamicSessionKeysTransactional(
        List<Guid> trackedKeys,
        ref bool permitsActive,
        Action<Guid> deleteFilter,
        Action commitTransaction)
    {
        ArgumentNullException.ThrowIfNull(trackedKeys);
        ArgumentNullException.ThrowIfNull(deleteFilter);
        ArgumentNullException.ThrowIfNull(commitTransaction);

        var keys = trackedKeys.ToArray();
        for (int i = 0; i < keys.Length; i++)
            deleteFilter(keys[i]);

        commitTransaction();

        trackedKeys.Clear();
        permitsActive = false;
    }

    private WfpNative.WfpEngineHandle? RemovePermitsLocked()
    {
        var dyn = _dynamicEngine;
        _dynamicEngine = null;

        if (_dynamicPermitsOnBaseSession)
        {
            if (_persistentEngine != null && !_persistentEngine.IsInvalid && !_persistentEngine.IsClosed && _dynamicSessionFilterKeys.Count > 0)
            {
                using var txn = new WfpTransaction(_persistentEngine);
                RemoveDynamicSessionKeysTransactional(
                    _dynamicSessionFilterKeys,
                    ref _dynamicPermitsOnBaseSession,
                    k =>
                    {
                        var keyCopy = k;
                        DeleteFilterIgnoreNotFound(_persistentEngine, ref keyCopy);
                    },
                    () => txn.Commit());
            }
            else
            {
                _dynamicSessionFilterKeys.Clear();
                _dynamicPermitsOnBaseSession = false;
            }
        }

        return dyn;
    }

    /// <summary>
    /// Uninstall-time cleanup (SCR-20261221-03 / HIGH-25):
    /// What: Acquires <c>_lifecycleLock</c>, closes the dynamic permit session and removes all dynamic
    ///       session filter keys FIRST, then deletes every static/persistent filter and finally deletes SubLayerKey.
    /// How:  Releases dynamic handles before opening the cleanup transaction so Windows BFE never rejects
    ///       <c>FwpmSubLayerDeleteByKey0</c> with <c>FWP_E_IN_USE (0x8032000A)</c>.
    /// Why:  Previously <c>CleanupPersistentFilters</c> left dynamic permits attached to the sublayer, causing
    ///       transaction rollback that stranded <c>DENY-ALL</c> and severed internet access after uninstall.
    /// </summary>
    public void CleanupPersistentFilters()
    {
        WfpNative.WfpEngineHandle? dynToDispose = null;
        WfpNative.WfpEngineHandle? persistentToDispose = null;

        lock (_lifecycleLock)
        {
            // Phase 1 (HIGH-25 / Red-Team v2): Detach dynamic permit engine & purge dynamic session keys BEFORE deleting sublayer.
            dynToDispose = RemovePermitsLocked();

            WfpNative.WfpEngineHandle? ownedEngine = null;
            var engine = _persistentEngine;

            if (engine == null || engine.IsInvalid || engine.IsClosed)
            {
                uint rc = WfpNative.FwpmEngineOpen0(null, WfpNative.RPC_C_AUTHN_WINNT,
                    IntPtr.Zero, IntPtr.Zero, out ownedEngine);
                if (rc != 0)
                {
                    dynToDispose?.Dispose();
                    throw new InvalidOperationException($"FwpmEngineOpen0(cleanup) failed: 0x{rc:X8}");
                }
                engine = ownedEngine;
            }

            try
            {
                // Ensure dynamic handle is closed before deleting the shared sublayer (prevents FWP_E_IN_USE).
                dynToDispose?.Dispose();
                dynToDispose = null;

                using var txn = new WfpTransaction(engine);

                var allStaticKeys = GetAllStaticFilterKeys();
                for (int i = 0; i < allStaticKeys.Length; i++)
                {
                    var k = allStaticKeys[i];
                    DeleteFilterIgnoreNotFound(engine, ref k);
                }

                Guid subLayer = SubLayerKey;
                uint subRc = WfpNative.FwpmSubLayerDeleteByKey0(engine, ref subLayer);
                if (subRc != 0 && subRc != FwpESubLayerNotFound)
                    throw new InvalidOperationException($"FwpmSubLayerDeleteByKey0 failed: 0x{subRc:X8}");

                txn.Commit();

                // Reset _persistentEngine so a subsequent InstallPersistentDenyAll() re-initializes cleanly.
                persistentToDispose = _persistentEngine;
                _persistentEngine = null;
            }
            finally
            {
                ownedEngine?.Dispose();
            }
        }

        dynToDispose?.Dispose();
        persistentToDispose?.Dispose();
    }

    /// <summary>Returns all deterministic static filter GUIDs managed by Magen for complete teardown.</summary>
    internal static Guid[] GetAllStaticFilterKeys() =>
    [
        BlockV4Key, BlockV6Key,
        PermitLoopbackV4Key, PermitLoopbackV6Key,
        PermitDnsSinkholeLoopbackV4Key, PermitDnsSinkholeLoopbackV6Key,
        PermitSvchostLoopbackDnsV4Key, PermitSvchostLoopbackDnsV6Key,
        PermitDhcpV4Key, PermitDhcpV6Key,
        PermitDefenderV4Key, PermitDefenderV6Key,
        PermitCrlOcspV4Key, PermitCrlOcspV6Key,
        PermitCrlOcspLsassV4Key, PermitCrlOcspLsassV6Key,
        PermitMagenCoreV4Key, PermitMagenCoreV6Key,
        PermitWinDivertBaselineV4Key,
        PermitWinDivertBaselineV6Key,
        BlockQuicUdp443V4Key, BlockQuicUdp443V6Key,
        BlockDotTcp853V4Key, BlockDotTcp853V6Key,
        BlockDoqUdp853V4Key, BlockDoqUdp853V6Key,
        BlockDirectHttp80V4Key, BlockDirectHttp80V6Key,
        BlockDirectHttps443V4Key, BlockDirectHttps443V6Key,
        BlockDirectAlt8080V4Key, BlockDirectAlt8080V6Key,
        BlockDirectAlt8443V4Key, BlockDirectAlt8443V6Key,
        BlockDirectDnsUdp53V4Key, BlockDirectDnsUdp53V6Key,
        BlockDirectDnsTcp53V4Key, BlockDirectDnsTcp53V6Key,
        BlockBypassSocks1080V4Key, BlockBypassSocks1080V6Key,
        BlockBypassProxy3128V4Key, BlockBypassProxy3128V6Key,
        BlockBypassAltQuic4433V4Key, BlockBypassAltQuic4433V6Key,
        BlockBypassAltHttp8000V4Key, BlockBypassAltHttp8000V6Key,
        BlockBypassAltHttp8888V4Key, BlockBypassAltHttp8888V6Key,
        BlockBypassTor9050V4Key, BlockBypassTor9050V6Key,
        BlockBypassTor9150V4Key, BlockBypassTor9150V6Key,
    ];

    /// <summary>
    /// Pure deterministic teardown sequence builder (SCR-20261221-03 / HIGH-25) for cross-platform CI verification
    /// that dynamic sessions and dynamic filter keys are ALWAYS released before static filters and SubLayer deletion.
    /// </summary>
    internal static IReadOnlyList<WfpTeardownStep> BuildTeardownSequence(
        bool hasDynamicEngine,
        IReadOnlyList<Guid>? dynamicSessionKeys = null)
    {
        var steps = new List<WfpTeardownStep>(64);
        if (hasDynamicEngine)
            steps.Add(new WfpTeardownStep(WfpTeardownStage.CloseDynamicEngine, Guid.Empty, "Close dynamic permit WFP engine handle"));

        if (dynamicSessionKeys is not null)
        {
            for (int i = 0; i < dynamicSessionKeys.Count; i++)
                steps.Add(new WfpTeardownStep(WfpTeardownStage.DeleteDynamicSessionFilter, dynamicSessionKeys[i], "Delete dynamic session filter"));
        }

        var staticKeys = GetAllStaticFilterKeys();
        for (int i = 0; i < staticKeys.Length; i++)
            steps.Add(new WfpTeardownStep(WfpTeardownStage.DeleteStaticFilter, staticKeys[i], "Delete static/persistent filter"));

        steps.Add(new WfpTeardownStep(WfpTeardownStage.DeleteSubLayer, SubLayerKey, "Delete Magen SubLayer"));
        return steps;
    }

    // ---- internals ----

    private static void DeleteFilterIgnoreNotFound(WfpNative.WfpEngineHandle engine, ref Guid key)
    {
        uint rc = WfpNative.FwpmFilterDeleteByKey0(engine, ref key);
        if (rc != 0 && rc != FwpEFilterNotFound)
            throw new InvalidOperationException($"FwpmFilterDeleteByKey0({key}) failed: 0x{rc:X8}");
    }

    /// <summary>
    /// Builds the FWPM_SUBLAYER0 definition with maximum priority weight (SCR-20261225-13, MED-27).
    /// </summary>
    internal static WfpNative.FWPM_SUBLAYER0 BuildSubLayerStruct(bool persistent) =>
        new()
        {
            subLayerKey = SubLayerKey,
            weight = SubLayerWeight,
            flags = persistent ? WfpNative.FWPM_SUBLAYER_FLAG_PERSISTENT : 0u,
            displayData = new WfpNative.FWPM_DISPLAY_DATA0
            {
                name = "Magen Sublayer",
                description = "Magen 3.7.3 content protection filtering sublayer"
            }
        };

    private void AddSubLayer(WfpNative.WfpEngineHandle engine, bool persistent)
    {
        var sub = BuildSubLayerStruct(persistent);
        uint rc = WfpNative.FwpmSubLayerAdd0(engine, ref sub, IntPtr.Zero);
        if (rc != 0 && rc != FwpEAlreadyExists)
            throw new InvalidOperationException($"FwpmSubLayerAdd0 failed: 0x{rc:X8}");
    }

    private void AddLoopbackPermit(
        WfpNative.WfpEngineHandle engine, Guid key, Guid layer, string label, bool persistent)
    {
        var condition = new WfpNative.FWPM_FILTER_CONDITION0
        {
            fieldKey = WfpNative.FWPM_CONDITION_FLAGS,
            matchType = WfpNative.FWP_MATCH_FLAGS_ALL_SET,
            conditionValue = new WfpNative.FWP_VALUE0
            {
                type = WfpNative.FWP_UINT32,
                value = WfpNative.FWP_CONDITION_FLAG_IS_LOOPBACK
            }
        };

        IntPtr condPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WfpNative.FWPM_FILTER_CONDITION0>());
        try
        {
            Marshal.StructureToPtr(condition, condPtr, fDeleteOld: false);

            var filter = new WfpNative.FWPM_FILTER0
            {
                filterKey = key,
                layerKey = layer,
                subLayerKey = SubLayerKey,
                flags = persistent ? WfpNative.FWPM_FILTER_FLAG_PERSISTENT : 0u,
                action = new WfpNative.FWPM_ACTION0 { type = WfpNative.FWP_ACTION_PERMIT },
                weight = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, value = WeightMaxPermit },
                numFilterConditions = 1,
                filterCondition = condPtr,
                displayData = new WfpNative.FWPM_DISPLAY_DATA0
                {
                    name = $"Magen Loopback Permit {label}",
                    description = "Loopback exemption (127.0.0.1 / ::1) for local MITM/DNS/IPC"
                }
            };

            uint rc = WfpNative.FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out _);
            if (rc != 0 && rc != FwpEAlreadyExists)
                throw new InvalidOperationException($"Loopback permit add ({label}) failed: 0x{rc:X8}");
        }
        finally
        {
            Marshal.FreeHGlobal(condPtr);
        }
    }

    private void AddLoopbackPortPermit(
        WfpNative.WfpEngineHandle engine,
        Guid key,
        Guid layer,
        byte protocol,
        ushort remotePort,
        byte weight,
        string name,
        bool persistent)
    {
        var condSize = Marshal.SizeOf<WfpNative.FWPM_FILTER_CONDITION0>();
        var conditions = new[]
        {
            new WfpNative.FWPM_FILTER_CONDITION0
            {
                fieldKey = WfpNative.FWPM_CONDITION_FLAGS,
                matchType = WfpNative.FWP_MATCH_FLAGS_ALL_SET,
                conditionValue = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT32, value = WfpNative.FWP_CONDITION_FLAG_IS_LOOPBACK }
            },
            new WfpNative.FWPM_FILTER_CONDITION0
            {
                fieldKey = WfpNative.FWPM_CONDITION_IP_PROTOCOL,
                matchType = WfpNative.FWP_MATCH_EQUAL,
                conditionValue = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, value = protocol }
            },
            new WfpNative.FWPM_FILTER_CONDITION0
            {
                fieldKey = WfpNative.FWPM_CONDITION_IP_REMOTE_PORT,
                matchType = WfpNative.FWP_MATCH_EQUAL,
                conditionValue = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT16, value = remotePort }
            }
        };

        IntPtr condPtr = Marshal.AllocHGlobal(condSize * conditions.Length);
        try
        {
            for (int i = 0; i < conditions.Length; i++)
                Marshal.StructureToPtr(conditions[i], IntPtr.Add(condPtr, i * condSize), fDeleteOld: false);

            var filter = new WfpNative.FWPM_FILTER0
            {
                filterKey = key,
                layerKey = layer,
                subLayerKey = SubLayerKey,
                flags = persistent ? WfpNative.FWPM_FILTER_FLAG_PERSISTENT : 0u,
                action = new WfpNative.FWPM_ACTION0 { type = WfpNative.FWP_ACTION_PERMIT },
                weight = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, value = weight },
                numFilterConditions = (uint)conditions.Length,
                filterCondition = condPtr,
                displayData = new WfpNative.FWPM_DISPLAY_DATA0
                {
                    name = name,
                    description = "Loopback DNS Sinkhole permit (CRIT-18)"
                }
            };

            uint rc = WfpNative.FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out _);
            if (rc != 0 && rc != FwpEAlreadyExists)
                throw new InvalidOperationException($"{name} add failed: 0x{rc:X8}");
        }
        finally
        {
            Marshal.FreeHGlobal(condPtr);
        }
    }

    private void AddLoopbackAppPortPermit(
        WfpNative.WfpEngineHandle engine,
        Guid key,
        Guid layer,
        byte protocol,
        ushort remotePort,
        string executablePath,
        byte weight,
        string name,
        bool persistent)
    {
        IntPtr appIdBlobPtr = IntPtr.Zero;
        uint appIdRc = WfpNative.FwpmGetAppIdFromFileName0(executablePath, out appIdBlobPtr);
        if (appIdRc != 0 || appIdBlobPtr == IntPtr.Zero)
            return;

        var condSize = Marshal.SizeOf<WfpNative.FWPM_FILTER_CONDITION0>();
        var conditions = new[]
        {
            new WfpNative.FWPM_FILTER_CONDITION0
            {
                fieldKey = WfpNative.FWPM_CONDITION_FLAGS,
                matchType = WfpNative.FWP_MATCH_FLAGS_ALL_SET,
                conditionValue = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT32, value = WfpNative.FWP_CONDITION_FLAG_IS_LOOPBACK }
            },
            new WfpNative.FWPM_FILTER_CONDITION0
            {
                fieldKey = WfpNative.FWPM_CONDITION_IP_PROTOCOL,
                matchType = WfpNative.FWP_MATCH_EQUAL,
                conditionValue = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, value = protocol }
            },
            new WfpNative.FWPM_FILTER_CONDITION0
            {
                fieldKey = WfpNative.FWPM_CONDITION_IP_REMOTE_PORT,
                matchType = WfpNative.FWP_MATCH_EQUAL,
                conditionValue = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT16, value = remotePort }
            },
            new WfpNative.FWPM_FILTER_CONDITION0
            {
                fieldKey = WfpNative.FWPM_CONDITION_ALE_APP_ID,
                matchType = WfpNative.FWP_MATCH_EQUAL,
                conditionValue = new WfpNative.FWP_VALUE0
                {
                    type = WfpNative.FWP_BYTE_BLOB_TYPE,
                    value = unchecked((ulong)appIdBlobPtr.ToInt64())
                }
            }
        };

        IntPtr condPtr = Marshal.AllocHGlobal(condSize * conditions.Length);
        try
        {
            for (int i = 0; i < conditions.Length; i++)
                Marshal.StructureToPtr(conditions[i], IntPtr.Add(condPtr, i * condSize), fDeleteOld: false);

            var filter = new WfpNative.FWPM_FILTER0
            {
                filterKey = key,
                layerKey = layer,
                subLayerKey = SubLayerKey,
                flags = persistent ? WfpNative.FWPM_FILTER_FLAG_PERSISTENT : 0u,
                action = new WfpNative.FWPM_ACTION0 { type = WfpNative.FWP_ACTION_PERMIT },
                weight = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, value = weight },
                numFilterConditions = (uint)conditions.Length,
                filterCondition = condPtr,
                displayData = new WfpNative.FWPM_DISPLAY_DATA0
                {
                    name = name,
                    description = "App-scoped loopback DNS permit for Windows Dnscache (CRIT-18)"
                }
            };

            uint rc = WfpNative.FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out _);
            if (rc != 0 && rc != FwpEAlreadyExists)
                throw new InvalidOperationException($"{name} add failed: 0x{rc:X8}");
        }
        finally
        {
            Marshal.FreeHGlobal(condPtr);
            if (appIdBlobPtr != IntPtr.Zero)
                WfpNative.FwpmFreeMemory0(ref appIdBlobPtr);
        }
    }

    /// <summary>
    /// Installs a high-weight (15) PERMIT filter for DHCP (UDP 68->67 or DHCPv6 546->547)
    /// strictly scoped to <c>svchost.exe</c> (<c>ALE_APP_ID</c>) AND Broadcast (<c>255.255.255.255</c>) /
    /// Link-Local Multicast (<c>ff02::1:2</c>) (SCR-20261221-03 / HIGH-24).
    /// </summary>
    /// <remarks>
    /// What: Constrains DHCP permits by both application identity and destination scope.
    /// How:  Adds FWPM_CONDITION_IP_REMOTE_ADDRESS (255.255.255.255 / ff02::1:2) and FWPM_CONDITION_ALE_APP_ID (svchost.exe).
    /// Why:  Closes HIGH-24 where any VPN/tunnel binding local UDP/68 -> remote internet UDP/67 bypassed DENY-ALL at Weight 15.
    /// </remarks>
    private void AddDhcpPermit(
        WfpNative.WfpEngineHandle engine,
        Guid key,
        Guid layer,
        ushort localPort,
        ushort remotePort,
        bool isIpv6,
        string? svchostExecutablePath,
        string label,
        bool persistent)
    {
        // SCR-20261221-03 (HIGH-24 / Red-Team v2): Fail-closed — NEVER install an unscoped DHCP permit without ALE_APP_ID.
        if (string.IsNullOrWhiteSpace(svchostExecutablePath))
            return;

        uint appIdRc = WfpNative.FwpmGetAppIdFromFileName0(svchostExecutablePath, out IntPtr appIdBlobPtr);
        if (appIdRc != 0 || appIdBlobPtr == IntPtr.Zero)
            return;

        IntPtr ipv6AddrPtr = IntPtr.Zero;
        var condList = new List<WfpNative.FWPM_FILTER_CONDITION0>(5)
        {
            new()
            {
                fieldKey = WfpNative.FWPM_CONDITION_IP_PROTOCOL,
                matchType = WfpNative.FWP_MATCH_EQUAL,
                conditionValue = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, value = ProtoUdp }
            },
            new()
            {
                fieldKey = WfpNative.FWPM_CONDITION_IP_LOCAL_PORT,
                matchType = WfpNative.FWP_MATCH_EQUAL,
                conditionValue = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT16, value = localPort }
            },
            new()
            {
                fieldKey = WfpNative.FWPM_CONDITION_IP_REMOTE_PORT,
                matchType = WfpNative.FWP_MATCH_EQUAL,
                conditionValue = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT16, value = remotePort }
            }
        };

        try
        {
            if (!isIpv6)
            {
                condList.Add(new WfpNative.FWPM_FILTER_CONDITION0
                {
                    fieldKey = WfpNative.FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType = WfpNative.FWP_MATCH_EQUAL,
                    conditionValue = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT32, value = Ipv4BroadcastHostOrder }
                });
            }
            else
            {
                ipv6AddrPtr = Marshal.AllocHGlobal(DhcpV6MulticastAllRelayAgentsAndServers.Length);
                Marshal.Copy(DhcpV6MulticastAllRelayAgentsAndServers, 0, ipv6AddrPtr, DhcpV6MulticastAllRelayAgentsAndServers.Length);
                condList.Add(new WfpNative.FWPM_FILTER_CONDITION0
                {
                    fieldKey = WfpNative.FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType = WfpNative.FWP_MATCH_EQUAL,
                    conditionValue = new WfpNative.FWP_VALUE0
                    {
                        type = FwpByteArray16Type,
                        value = unchecked((ulong)ipv6AddrPtr.ToInt64())
                    }
                });
            }

            if (appIdBlobPtr != IntPtr.Zero)
            {
                condList.Add(new WfpNative.FWPM_FILTER_CONDITION0
                {
                    fieldKey = WfpNative.FWPM_CONDITION_ALE_APP_ID,
                    matchType = WfpNative.FWP_MATCH_EQUAL,
                    conditionValue = new WfpNative.FWP_VALUE0
                    {
                        type = WfpNative.FWP_BYTE_BLOB_TYPE,
                        value = unchecked((ulong)appIdBlobPtr.ToInt64())
                    }
                });
            }

            var condSize = Marshal.SizeOf<WfpNative.FWPM_FILTER_CONDITION0>();
            IntPtr condPtr = Marshal.AllocHGlobal(condSize * condList.Count);
            try
            {
                for (int i = 0; i < condList.Count; i++)
                    Marshal.StructureToPtr(condList[i], IntPtr.Add(condPtr, i * condSize), fDeleteOld: false);

                var filter = new WfpNative.FWPM_FILTER0
                {
                    filterKey = key,
                    layerKey = layer,
                    subLayerKey = SubLayerKey,
                    flags = persistent ? WfpNative.FWPM_FILTER_FLAG_PERSISTENT : 0u,
                    action = new WfpNative.FWPM_ACTION0 { type = WfpNative.FWP_ACTION_PERMIT },
                    weight = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, value = WeightMaxPermit },
                    numFilterConditions = (uint)condList.Count,
                    filterCondition = condPtr,
                    displayData = new WfpNative.FWPM_DISPLAY_DATA0
                    {
                        name = $"Magen DHCP Permit {label}",
                        description = $"Scoped DHCP exemption (UDP {localPort}->{remotePort}, Broadcast/LinkLocal + svchost)"
                    }
                };

                uint rc = WfpNative.FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out _);
                if (rc != 0 && rc != FwpEAlreadyExists)
                    throw new InvalidOperationException($"DHCP permit add ({label}) failed: 0x{rc:X8}");
            }
            finally
            {
                Marshal.FreeHGlobal(condPtr);
            }
        }
        finally
        {
            if (ipv6AddrPtr != IntPtr.Zero)
                Marshal.FreeHGlobal(ipv6AddrPtr);
            if (appIdBlobPtr != IntPtr.Zero)
                WfpNative.FwpmFreeMemory0(ref appIdBlobPtr);
        }
    }

    /// <summary>
    /// Installs a high-weight (15) ALE App ID PERMIT filter for a specific security binary (e.g., MsMpEng.exe).
    /// </summary>
    private bool TryAddAppIdPermit(
        WfpNative.WfpEngineHandle engine,
        Guid key,
        Guid layer,
        string executablePath,
        string label,
        bool persistent)
    {
        IntPtr appIdBlobPtr = IntPtr.Zero;
        uint appIdRc = WfpNative.FwpmGetAppIdFromFileName0(executablePath, out appIdBlobPtr);
        if (appIdRc != 0 || appIdBlobPtr == IntPtr.Zero)
            return false;

        IntPtr condPtr = IntPtr.Zero;
        try
        {
            var condition = new WfpNative.FWPM_FILTER_CONDITION0
            {
                fieldKey = WfpNative.FWPM_CONDITION_ALE_APP_ID,
                matchType = WfpNative.FWP_MATCH_EQUAL,
                conditionValue = new WfpNative.FWP_VALUE0
                {
                    type = WfpNative.FWP_BYTE_BLOB_TYPE,
                    value = unchecked((ulong)appIdBlobPtr.ToInt64())
                }
            };

            condPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WfpNative.FWPM_FILTER_CONDITION0>());
            Marshal.StructureToPtr(condition, condPtr, fDeleteOld: false);

            var filter = new WfpNative.FWPM_FILTER0
            {
                filterKey = key,
                layerKey = layer,
                subLayerKey = SubLayerKey,
                flags = persistent ? WfpNative.FWPM_FILTER_FLAG_PERSISTENT : 0u,
                action = new WfpNative.FWPM_ACTION0 { type = WfpNative.FWP_ACTION_PERMIT },
                weight = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, value = WeightMaxPermit },
                numFilterConditions = 1,
                filterCondition = condPtr,
                displayData = new WfpNative.FWPM_DISPLAY_DATA0
                {
                    name = $"Magen Security Exemption {label}",
                    description = "High-weight app-scoped security exemption"
                }
            };

            uint rc = WfpNative.FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out _);
            if (rc != 0 && rc != FwpEAlreadyExists)
                throw new InvalidOperationException($"AppId permit add ({label}) failed: 0x{rc:X8}");
        }
        finally
        {
            if (condPtr != IntPtr.Zero)
                Marshal.FreeHGlobal(condPtr);
            if (appIdBlobPtr != IntPtr.Zero)
                WfpNative.FwpmFreeMemory0(ref appIdBlobPtr);
        }
            return true;
    }

private void AddCrlOcspPermit(
        WfpNative.WfpEngineHandle engine,
        Guid key,
        Guid layer,
        string executablePath,
        string label,
        bool persistent)
    {
        IntPtr appIdBlobPtr = IntPtr.Zero;
        uint appIdRc = WfpNative.FwpmGetAppIdFromFileName0(executablePath, out appIdBlobPtr);
        if (appIdRc != 0 || appIdBlobPtr == IntPtr.Zero)
            return;

        var condSize = Marshal.SizeOf<WfpNative.FWPM_FILTER_CONDITION0>();
        var conditions = new[]
        {
            new WfpNative.FWPM_FILTER_CONDITION0
            {
                fieldKey = WfpNative.FWPM_CONDITION_IP_PROTOCOL,
                matchType = WfpNative.FWP_MATCH_EQUAL,
                conditionValue = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, value = ProtoTcp }
            },
            new WfpNative.FWPM_FILTER_CONDITION0
            {
                fieldKey = WfpNative.FWPM_CONDITION_IP_REMOTE_PORT,
                matchType = WfpNative.FWP_MATCH_EQUAL,
                conditionValue = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT16, value = HttpCrlOcspPort }
            },
            new WfpNative.FWPM_FILTER_CONDITION0
            {
                fieldKey = WfpNative.FWPM_CONDITION_ALE_APP_ID,
                matchType = WfpNative.FWP_MATCH_EQUAL,
                conditionValue = new WfpNative.FWP_VALUE0
                {
                    type = WfpNative.FWP_BYTE_BLOB_TYPE,
                    value = unchecked((ulong)appIdBlobPtr.ToInt64())
                }
            }
        };

        IntPtr condPtr = Marshal.AllocHGlobal(condSize * conditions.Length);
        try
        {
            for (int i = 0; i < conditions.Length; i++)
                Marshal.StructureToPtr(conditions[i], IntPtr.Add(condPtr, i * condSize), fDeleteOld: false);

            var filter = new WfpNative.FWPM_FILTER0
            {
                filterKey = key,
                layerKey = layer,
                subLayerKey = SubLayerKey,
                flags = persistent ? WfpNative.FWPM_FILTER_FLAG_PERSISTENT : 0u,
                action = new WfpNative.FWPM_ACTION0 { type = WfpNative.FWP_ACTION_PERMIT },
                weight = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, value = WeightMaxPermit },
                numFilterConditions = (uint)conditions.Length,
                filterCondition = condPtr,
                displayData = new WfpNative.FWPM_DISPLAY_DATA0
                {
                    name = $"Magen CRL/OCSP Permit {label}",
                    description = "App-scoped (ALE_APP_ID) exemption for Windows CRL/OCSP validation"
                }
            };

            uint rc = WfpNative.FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out _);
            if (rc != 0 && rc != FwpEAlreadyExists)
                throw new InvalidOperationException($"CRL/OCSP permit add ({label}) failed: 0x{rc:X8}");
        }
        finally
        {
            Marshal.FreeHGlobal(condPtr);
            if (appIdBlobPtr != IntPtr.Zero)
                WfpNative.FwpmFreeMemory0(ref appIdBlobPtr);
        }
    }

    /// <summary>
    /// Installs weight-12 BLOCK filters for QUIC (UDP/443) and DoT/DoQ (TCP+UDP/853) on IPv4 + IPv6 ([R08-P1-01]).
    /// </summary>
    private void AddQuicAndEncryptedDnsBlocks(WfpNative.WfpEngineHandle engine, bool persistent)
    {
        AddProtocolPortBlock(engine, BlockQuicUdp443V4Key, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            ProtoUdp, HttpsPort, WeightQuicAndDotBlock, "Magen Block QUIC UDP/443 V4", persistent);
        AddProtocolPortBlock(engine, BlockQuicUdp443V6Key, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ProtoUdp, HttpsPort, WeightQuicAndDotBlock, "Magen Block QUIC UDP/443 V6", persistent);
        AddProtocolPortBlock(engine, BlockDotTcp853V4Key, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            ProtoTcp, DotDoqPort, WeightQuicAndDotBlock, "Magen Block DoT TCP/853 V4", persistent);
        AddProtocolPortBlock(engine, BlockDotTcp853V6Key, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ProtoTcp, DotDoqPort, WeightQuicAndDotBlock, "Magen Block DoT TCP/853 V6", persistent);
        AddProtocolPortBlock(engine, BlockDoqUdp853V4Key, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            ProtoUdp, DotDoqPort, WeightQuicAndDotBlock, "Magen Block DoQ UDP/853 V4", persistent);
        AddProtocolPortBlock(engine, BlockDoqUdp853V6Key, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ProtoUdp, DotDoqPort, WeightQuicAndDotBlock, "Magen Block DoQ UDP/853 V6", persistent);
    }

    /// <summary>
    /// Applies hermetic WFP proxy-enforcement rules for driverless <see cref="InterceptionMode.WfpAndSystemProxy"/>
    /// (SCR-20261221-03 — closes CRIT-18 and HIGH-23):
    /// 1. Weight 15 ALE_APP_ID PERMIT for Magen.Core.exe so the local MITM proxy and DNS sinkhole can reach upstream.
    /// 2. Weight 14 Loopback DNS Sinkhole permit (127.0.0.1:53353 / [::1]:53353 + svchost loopback :53).
    /// 3. Weight 12 BLOCK for QUIC (UDP/443) and DoT/DoQ (TCP+UDP/853).
    /// 4. Weight 10 BLOCK for direct outbound TCP 80/443/8080/8443, TCP+UDP 53, and common proxy/SOCKS/Tor/alt-HTTP
    ///    bypass ports (1080, 3128, 4433, 8000, 8888, 9050, 9150).
    /// 5. ZERO blanket Weight-5 PERMIT — all unmatched external ports fall through to Weight-0 DENY-ALL!
    /// </summary>
    /// <summary>
    /// What/How/Why (SCR-20261225-13, MED-28):
    /// Installs mandatory ALE_APP_ID permits for Magen.Core.exe (IPv4 + IPv6) and fails explicitly
    /// without mutating trackedKeys if resolution/registration fails, preventing Magen.Core self-lockout.
    /// </summary>
    internal static void InstallRequiredCoreAppIdPermits(
        string? magenCoreExecutablePath,
        Func<Guid, Guid, string, string, bool> tryAddPermit,
        List<Guid>? trackedKeys = null)
    {
        ArgumentNullException.ThrowIfNull(tryAddPermit);

        if (string.IsNullOrWhiteSpace(magenCoreExecutablePath))
            throw new InvalidOperationException("Magen.Core executable path is empty; refusing to install WFP proxy blocks without self-permit (MED-28).");

        var pending = new List<Guid>(2);
        if (!tryAddPermit(PermitMagenCoreV4Key, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, magenCoreExecutablePath, "Magen.Core V4"))
            throw new InvalidOperationException($"Failed to install required WFP ALE_APP_ID permit (V4) for '{magenCoreExecutablePath}' (MED-28).");
        pending.Add(PermitMagenCoreV4Key);

        if (!tryAddPermit(PermitMagenCoreV6Key, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, magenCoreExecutablePath, "Magen.Core V6"))
            throw new InvalidOperationException($"Failed to install required WFP ALE_APP_ID permit (V6) for '{magenCoreExecutablePath}' (MED-28).");
        pending.Add(PermitMagenCoreV6Key);

        trackedKeys?.AddRange(pending);
    }

    private void ApplyProxyEnforcementRulesLocked(
        WfpNative.WfpEngineHandle dynamicEngine,
        string? magenCoreExecutablePath,
        List<Guid>? trackedKeys = null)
    {
        if (string.IsNullOrWhiteSpace(magenCoreExecutablePath) || !File.Exists(magenCoreExecutablePath))
            throw new InvalidOperationException($"Magen.Core executable '{magenCoreExecutablePath}' not found; aborting proxy enforcement to prevent self-lockout (MED-28).");

        InstallRequiredCoreAppIdPermits(
            magenCoreExecutablePath,
            (key, layer, exePath, label) => TryAddAppIdPermit(dynamicEngine, key, layer, exePath, label, persistent: false),
            trackedKeys);
        // Note: QUIC/DoT/DoQ Weight-12 blocks are already installed in InstallPersistentDenyAllLocked().

        void BlockBoth(Guid v4Key, Guid v6Key, byte proto, ushort port, string label)
        {
            AddProtocolPortBlock(dynamicEngine, v4Key, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                proto, port, WeightDirectBypassBlock, $"{label} V4", persistent: false);
            trackedKeys?.Add(v4Key);
            AddProtocolPortBlock(dynamicEngine, v6Key, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                proto, port, WeightDirectBypassBlock, $"{label} V6", persistent: false);
            trackedKeys?.Add(v6Key);
        }

        BlockBoth(BlockDirectHttp80V4Key, BlockDirectHttp80V6Key, ProtoTcp, HttpCrlOcspPort, "Magen Block Direct HTTP/80");
        BlockBoth(BlockDirectHttps443V4Key, BlockDirectHttps443V6Key, ProtoTcp, HttpsPort, "Magen Block Direct HTTPS/443");
        BlockBoth(BlockDirectAlt8080V4Key, BlockDirectAlt8080V6Key, ProtoTcp, AltHttpPort, "Magen Block Direct Alt-HTTP/8080");
        BlockBoth(BlockDirectAlt8443V4Key, BlockDirectAlt8443V6Key, ProtoTcp, AltHttpsPort, "Magen Block Direct Alt-HTTPS/8443");
        BlockBoth(BlockDirectDnsUdp53V4Key, BlockDirectDnsUdp53V6Key, ProtoUdp, DnsPort, "Magen Block Direct DNS UDP/53");
        BlockBoth(BlockDirectDnsTcp53V4Key, BlockDirectDnsTcp53V6Key, ProtoTcp, DnsPort, "Magen Block Direct DNS TCP/53");

        // SCR-20261221-03 (HIGH-23): Explicitly block common proxy/SOCKS5/Tor/alt-HTTP bypass ports and DO NOT install
        // a blanket Weight-5 PERMIT-ALL rule; unmatched external ports fall through fail-closed to Weight-0 DENY-ALL.
        BlockBoth(BlockBypassSocks1080V4Key, BlockBypassSocks1080V6Key, ProtoTcp, BypassSocksPort, "Magen Block Bypass SOCKS/1080");
        BlockBoth(BlockBypassProxy3128V4Key, BlockBypassProxy3128V6Key, ProtoTcp, BypassProxyPort, "Magen Block Bypass Proxy/3128");
        BlockBoth(BlockBypassAltQuic4433V4Key, BlockBypassAltQuic4433V6Key, ProtoUdp, BypassAltQuicPort, "Magen Block Bypass Alt-QUIC/4433");
        BlockBoth(BlockBypassAltHttp8000V4Key, BlockBypassAltHttp8000V6Key, ProtoTcp, BypassAltHttp8000Port, "Magen Block Bypass Alt-HTTP/8000");
        BlockBoth(BlockBypassAltHttp8888V4Key, BlockBypassAltHttp8888V6Key, ProtoTcp, BypassAltHttp8888Port, "Magen Block Bypass Alt-HTTP/8888");
        BlockBoth(BlockBypassTor9050V4Key, BlockBypassTor9050V6Key, ProtoTcp, BypassTorSocksPort, "Magen Block Bypass Tor/9050");
        BlockBoth(BlockBypassTor9150V4Key, BlockBypassTor9150V6Key, ProtoTcp, BypassTorBrowserPort, "Magen Block Bypass Tor/9150");
    }

    private void AddProtocolPortBlock(
        WfpNative.WfpEngineHandle engine,
        Guid key,
        Guid layer,
        byte protocol,
        ushort remotePort,
        byte weight,
        string name,
        bool persistent)
    {
        var condSize = Marshal.SizeOf<WfpNative.FWPM_FILTER_CONDITION0>();
        var conditions = new[]
        {
            new WfpNative.FWPM_FILTER_CONDITION0
            {
                fieldKey = WfpNative.FWPM_CONDITION_IP_PROTOCOL,
                matchType = WfpNative.FWP_MATCH_EQUAL,
                conditionValue = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, value = protocol }
            },
            new WfpNative.FWPM_FILTER_CONDITION0
            {
                fieldKey = WfpNative.FWPM_CONDITION_IP_REMOTE_PORT,
                matchType = WfpNative.FWP_MATCH_EQUAL,
                conditionValue = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT16, value = remotePort }
            }
        };

        IntPtr condPtr = Marshal.AllocHGlobal(condSize * conditions.Length);
        try
        {
            for (int i = 0; i < conditions.Length; i++)
                Marshal.StructureToPtr(conditions[i], IntPtr.Add(condPtr, i * condSize), fDeleteOld: false);

            var filter = new WfpNative.FWPM_FILTER0
            {
                filterKey = key,
                layerKey = layer,
                subLayerKey = SubLayerKey,
                flags = persistent ? WfpNative.FWPM_FILTER_FLAG_PERSISTENT : 0u,
                action = new WfpNative.FWPM_ACTION0 { type = WfpNative.FWP_ACTION_BLOCK },
                weight = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, value = weight },
                numFilterConditions = (uint)conditions.Length,
                filterCondition = condPtr,
                displayData = new WfpNative.FWPM_DISPLAY_DATA0
                {
                    name = name,
                    description = "Magen 3.7.3 anti-bypass block (forces traffic through local MITM proxy/DNS sinkhole)"
                }
            };

            uint rc = WfpNative.FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out _);
            if (rc != 0 && rc != FwpEAlreadyExists)
                throw new InvalidOperationException($"{name} add failed: 0x{rc:X8}");
        }
        finally
        {
            Marshal.FreeHGlobal(condPtr);
        }
    }

    /// <summary>
    /// Pure deterministic plan builder for cross-platform CI verification of Magen 3.7.3 WFP proxy enforcement
    /// (verifies zero blind weight-15 PERMIT-ALL, zero blanket Weight-5 PERMIT, ALE_APP_ID scoping on Magen.Core &amp;
    /// CRL/OCSP, Weight-14 Loopback DNS Sinkhole permits, and QUIC/853/direct-web/bypass-port blocks).
    /// </summary>
    internal static IReadOnlyList<WfpRuleDescriptor> BuildProxyEnforcementPlan(
        string? magenCoreExecutablePath,
        string? svchostExecutablePath = null,
        string? lsassExecutablePath = null,
        bool allowDirectSvchostCrlOcsp = false)
    {
        var coreExe = string.IsNullOrWhiteSpace(magenCoreExecutablePath) ? @"C:\Program Files\Magen\Magen.Core.exe" : magenCoreExecutablePath;
        var svchostExe = string.IsNullOrWhiteSpace(svchostExecutablePath) ? @"C:\Windows\System32\svchost.exe" : svchostExecutablePath;
        var lsassExe = string.IsNullOrWhiteSpace(lsassExecutablePath) ? @"C:\Windows\System32\lsass.exe" : lsassExecutablePath;
        var plan = new List<WfpRuleDescriptor>
        {
            new(PermitMagenCoreV4Key, "Magen.Core V4 Permit", WfpNative.FWP_ACTION_PERMIT, WeightMaxPermit, ProtoAny, 0, true, coreExe),
            new(PermitMagenCoreV6Key, "Magen.Core V6 Permit", WfpNative.FWP_ACTION_PERMIT, WeightMaxPermit, ProtoAny, 0, true, coreExe),
            // SCR-20261225-13 (MED-26): Only lsass.exe gets direct scoped CRL/OCSP TCP/80 by default; svchost (BITS/WinHTTP) is opt-in.
            new(PermitCrlOcspLsassV4Key, "CRL/OCSP V4 Lsass App-Scoped Permit", WfpNative.FWP_ACTION_PERMIT, WeightMaxPermit, ProtoTcp, HttpCrlOcspPort, true, lsassExe),
            new(PermitCrlOcspLsassV6Key, "CRL/OCSP V6 Lsass App-Scoped Permit", WfpNative.FWP_ACTION_PERMIT, WeightMaxPermit, ProtoTcp, HttpCrlOcspPort, true, lsassExe),
        };
        if (allowDirectSvchostCrlOcsp)
        {
            plan.Add(new(PermitCrlOcspV4Key, "CRL/OCSP V4 App-Scoped Permit", WfpNative.FWP_ACTION_PERMIT, WeightMaxPermit, ProtoTcp, HttpCrlOcspPort, true, svchostExe));
            plan.Add(new(PermitCrlOcspV6Key, "CRL/OCSP V6 App-Scoped Permit", WfpNative.FWP_ACTION_PERMIT, WeightMaxPermit, ProtoTcp, HttpCrlOcspPort, true, svchostExe));
        }
        plan.AddRange(new WfpRuleDescriptor[]
        {
            new(PermitDnsSinkholeLoopbackV4Key, "DNS Sinkhole Loopback V4 Permit", WfpNative.FWP_ACTION_PERMIT, WeightLoopbackDnsPermit, ProtoUdp, (ushort)Constants.DnsSinkholePort, false, null),
            new(PermitDnsSinkholeLoopbackV6Key, "DNS Sinkhole Loopback V6 Permit", WfpNative.FWP_ACTION_PERMIT, WeightLoopbackDnsPermit, ProtoUdp, (ushort)Constants.DnsSinkholePort, false, null),
            new(PermitSvchostLoopbackDnsV4Key, "Svchost Loopback DNS V4 Permit", WfpNative.FWP_ACTION_PERMIT, WeightLoopbackDnsPermit, ProtoUdp, DnsPort, true, svchostExe),
            new(PermitSvchostLoopbackDnsV6Key, "Svchost Loopback DNS V6 Permit", WfpNative.FWP_ACTION_PERMIT, WeightLoopbackDnsPermit, ProtoUdp, DnsPort, true, svchostExe),
            new(BlockQuicUdp443V4Key, "Block QUIC UDP/443 V4", WfpNative.FWP_ACTION_BLOCK, WeightQuicAndDotBlock, ProtoUdp, HttpsPort, false, null),
            new(BlockQuicUdp443V6Key, "Block QUIC UDP/443 V6", WfpNative.FWP_ACTION_BLOCK, WeightQuicAndDotBlock, ProtoUdp, HttpsPort, false, null),
            new(BlockDotTcp853V4Key, "Block DoT TCP/853 V4", WfpNative.FWP_ACTION_BLOCK, WeightQuicAndDotBlock, ProtoTcp, DotDoqPort, false, null),
            new(BlockDotTcp853V6Key, "Block DoT TCP/853 V6", WfpNative.FWP_ACTION_BLOCK, WeightQuicAndDotBlock, ProtoTcp, DotDoqPort, false, null),
            new(BlockDoqUdp853V4Key, "Block DoQ UDP/853 V4", WfpNative.FWP_ACTION_BLOCK, WeightQuicAndDotBlock, ProtoUdp, DotDoqPort, false, null),
            new(BlockDoqUdp853V6Key, "Block DoQ UDP/853 V6", WfpNative.FWP_ACTION_BLOCK, WeightQuicAndDotBlock, ProtoUdp, DotDoqPort, false, null),
            new(BlockDirectHttp80V4Key, "Block Direct HTTP/80 V4", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoTcp, HttpCrlOcspPort, false, null),
            new(BlockDirectHttp80V6Key, "Block Direct HTTP/80 V6", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoTcp, HttpCrlOcspPort, false, null),
            new(BlockDirectHttps443V4Key, "Block Direct HTTPS/443 V4", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoTcp, HttpsPort, false, null),
            new(BlockDirectHttps443V6Key, "Block Direct HTTPS/443 V6", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoTcp, HttpsPort, false, null),
            new(BlockDirectAlt8080V4Key, "Block Direct Alt-HTTP/8080 V4", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoTcp, AltHttpPort, false, null),
            new(BlockDirectAlt8080V6Key, "Block Direct Alt-HTTP/8080 V6", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoTcp, AltHttpPort, false, null),
            new(BlockDirectAlt8443V4Key, "Block Direct Alt-HTTPS/8443 V4", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoTcp, AltHttpsPort, false, null),
            new(BlockDirectAlt8443V6Key, "Block Direct Alt-HTTPS/8443 V6", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoTcp, AltHttpsPort, false, null),
            new(BlockDirectDnsUdp53V4Key, "Block Direct DNS UDP/53 V4", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoUdp, DnsPort, false, null),
            new(BlockDirectDnsUdp53V6Key, "Block Direct DNS UDP/53 V6", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoUdp, DnsPort, false, null),
            new(BlockDirectDnsTcp53V4Key, "Block Direct DNS TCP/53 V4", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoTcp, DnsPort, false, null),
            new(BlockDirectDnsTcp53V6Key, "Block Direct DNS TCP/53 V6", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoTcp, DnsPort, false, null),
            new(BlockBypassSocks1080V4Key, "Block Bypass SOCKS/1080 V4", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoTcp, BypassSocksPort, false, null),
            new(BlockBypassSocks1080V6Key, "Block Bypass SOCKS/1080 V6", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoTcp, BypassSocksPort, false, null),
            new(BlockBypassProxy3128V4Key, "Block Bypass Proxy/3128 V4", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoTcp, BypassProxyPort, false, null),
            new(BlockBypassProxy3128V6Key, "Block Bypass Proxy/3128 V6", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoTcp, BypassProxyPort, false, null),
            new(BlockBypassAltQuic4433V4Key, "Block Bypass Alt-QUIC/4433 V4", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoUdp, BypassAltQuicPort, false, null),
            new(BlockBypassAltQuic4433V6Key, "Block Bypass Alt-QUIC/4433 V6", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoUdp, BypassAltQuicPort, false, null),
            new(BlockBypassAltHttp8000V4Key, "Block Bypass Alt-HTTP/8000 V4", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoTcp, BypassAltHttp8000Port, false, null),
            new(BlockBypassAltHttp8000V6Key, "Block Bypass Alt-HTTP/8000 V6", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoTcp, BypassAltHttp8000Port, false, null),
            new(BlockBypassAltHttp8888V4Key, "Block Bypass Alt-HTTP/8888 V4", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoTcp, BypassAltHttp8888Port, false, null),
            new(BlockBypassAltHttp8888V6Key, "Block Bypass Alt-HTTP/8888 V6", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoTcp, BypassAltHttp8888Port, false, null),
            new(BlockBypassTor9050V4Key, "Block Bypass Tor/9050 V4", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoTcp, BypassTorSocksPort, false, null),
            new(BlockBypassTor9050V6Key, "Block Bypass Tor/9050 V6", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoTcp, BypassTorSocksPort, false, null),
            new(BlockBypassTor9150V4Key, "Block Bypass Tor/9150 V4", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoTcp, BypassTorBrowserPort, false, null),
            new(BlockBypassTor9150V6Key, "Block Bypass Tor/9150 V6", WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, ProtoTcp, BypassTorBrowserPort, false, null),
        });
        return plan;
    }

    /// <summary>
    /// Builds the complete cross-platform WFP rule-set plan mirroring the exact filters installed by
    /// <see cref="InstallPersistentDenyAll"/> + <see cref="OpenDynamicPermits"/> (SCR-20261221-03).
    /// Enables deterministic simulation on Linux across crash survival (CRIT-17), DNS sinkhole (CRIT-18),
    /// Weight-5 elimination (HIGH-23), DHCP tunneling (HIGH-24), and WinDivert weight precedence (HIGH-26).
    /// </summary>
    internal static WfpRuleSetPlan BuildRuleSetPlan(
        bool useDynamicWfpSession,
        InterceptionMode mode,
        string? magenCoreExe = null,
        string? svchostExe = null,
        string? lsassExe = null,
        string? defenderExe = null,
        bool allowDirectSvchostCrlOcsp = false)
    {
        var core = string.IsNullOrWhiteSpace(magenCoreExe) ? @"C:\Program Files\Magen\Magen.Core.exe" : magenCoreExe;
        var svchost = string.IsNullOrWhiteSpace(svchostExe) ? @"C:\Windows\System32\svchost.exe" : svchostExe;
        var lsass = string.IsNullOrWhiteSpace(lsassExe) ? @"C:\Windows\System32\lsass.exe" : lsassExe;
        var defender = string.IsNullOrWhiteSpace(defenderExe) ? @"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe" : defenderExe;
        bool baseSurvivesCrash = !useDynamicWfpSession;

        var rules = new List<WfpRulePlanEntry>(64)
        {
            // Base session rules (persistent when !useDynamicWfpSession)
            new(PermitLoopbackV4Key, "Loopback Permit V4", false, WfpNative.FWP_ACTION_PERMIT, WeightMaxPermit, ProtoAny, 0, 0, WfpAddressScope.LoopbackOnly, false, null, baseSurvivesCrash),
            new(PermitLoopbackV6Key, "Loopback Permit V6", true, WfpNative.FWP_ACTION_PERMIT, WeightMaxPermit, ProtoAny, 0, 0, WfpAddressScope.LoopbackOnly, false, null, baseSurvivesCrash),
            new(PermitDnsSinkholeLoopbackV4Key, "DNS Sinkhole Loopback V4", false, WfpNative.FWP_ACTION_PERMIT, WeightLoopbackDnsPermit, ProtoUdp, 0, (ushort)Constants.DnsSinkholePort, WfpAddressScope.LoopbackOnly, false, null, baseSurvivesCrash),
            new(PermitDnsSinkholeLoopbackV6Key, "DNS Sinkhole Loopback V6", true, WfpNative.FWP_ACTION_PERMIT, WeightLoopbackDnsPermit, ProtoUdp, 0, (ushort)Constants.DnsSinkholePort, WfpAddressScope.LoopbackOnly, false, null, baseSurvivesCrash),
            new(PermitSvchostLoopbackDnsV4Key, "Svchost Loopback DNS V4", false, WfpNative.FWP_ACTION_PERMIT, WeightLoopbackDnsPermit, ProtoUdp, 0, DnsPort, WfpAddressScope.LoopbackOnly, true, svchost, baseSurvivesCrash),
            new(PermitSvchostLoopbackDnsV6Key, "Svchost Loopback DNS V6", true, WfpNative.FWP_ACTION_PERMIT, WeightLoopbackDnsPermit, ProtoUdp, 0, DnsPort, WfpAddressScope.LoopbackOnly, true, svchost, baseSurvivesCrash),
            new(PermitDhcpV4Key, "Scoped DHCP Permit V4", false, WfpNative.FWP_ACTION_PERMIT, WeightMaxPermit, ProtoUdp, DhcpClientPortV4, DhcpServerPortV4, WfpAddressScope.BroadcastOrLinkLocalOnly, true, svchost, baseSurvivesCrash),
            new(PermitDhcpV6Key, "Scoped DHCP Permit V6", true, WfpNative.FWP_ACTION_PERMIT, WeightMaxPermit, ProtoUdp, DhcpClientPortV6, DhcpServerPortV6, WfpAddressScope.BroadcastOrLinkLocalOnly, true, svchost, baseSurvivesCrash),
            new(PermitDefenderV4Key, "Defender Permit V4", false, WfpNative.FWP_ACTION_PERMIT, WeightMaxPermit, ProtoAny, 0, 0, WfpAddressScope.Any, true, defender, baseSurvivesCrash),
            new(PermitDefenderV6Key, "Defender Permit V6", true, WfpNative.FWP_ACTION_PERMIT, WeightMaxPermit, ProtoAny, 0, 0, WfpAddressScope.Any, true, defender, baseSurvivesCrash),
            new(PermitCrlOcspLsassV4Key, "CRL/OCSP Lsass V4", false, WfpNative.FWP_ACTION_PERMIT, WeightMaxPermit, ProtoTcp, 0, HttpCrlOcspPort, WfpAddressScope.Any, true, lsass, baseSurvivesCrash),
            new(PermitCrlOcspLsassV6Key, "CRL/OCSP Lsass V6", true, WfpNative.FWP_ACTION_PERMIT, WeightMaxPermit, ProtoTcp, 0, HttpCrlOcspPort, WfpAddressScope.Any, true, lsass, baseSurvivesCrash),
            new(BlockQuicUdp443V4Key, "Block QUIC UDP/443 V4", false, WfpNative.FWP_ACTION_BLOCK, WeightQuicAndDotBlock, ProtoUdp, 0, HttpsPort, WfpAddressScope.Any, false, null, baseSurvivesCrash),
            new(BlockQuicUdp443V6Key, "Block QUIC UDP/443 V6", true, WfpNative.FWP_ACTION_BLOCK, WeightQuicAndDotBlock, ProtoUdp, 0, HttpsPort, WfpAddressScope.Any, false, null, baseSurvivesCrash),
            new(BlockDotTcp853V4Key, "Block DoT TCP/853 V4", false, WfpNative.FWP_ACTION_BLOCK, WeightQuicAndDotBlock, ProtoTcp, 0, DotDoqPort, WfpAddressScope.Any, false, null, baseSurvivesCrash),
            new(BlockDotTcp853V6Key, "Block DoT TCP/853 V6", true, WfpNative.FWP_ACTION_BLOCK, WeightQuicAndDotBlock, ProtoTcp, 0, DotDoqPort, WfpAddressScope.Any, false, null, baseSurvivesCrash),
            new(BlockDoqUdp853V4Key, "Block DoQ UDP/853 V4", false, WfpNative.FWP_ACTION_BLOCK, WeightQuicAndDotBlock, ProtoUdp, 0, DotDoqPort, WfpAddressScope.Any, false, null, baseSurvivesCrash),
            new(BlockDoqUdp853V6Key, "Block DoQ UDP/853 V6", true, WfpNative.FWP_ACTION_BLOCK, WeightQuicAndDotBlock, ProtoUdp, 0, DotDoqPort, WfpAddressScope.Any, false, null, baseSurvivesCrash),
            new(BlockV4Key, "Deny-All V4", false, WfpNative.FWP_ACTION_BLOCK, WeightDenyAll, ProtoAny, 0, 0, WfpAddressScope.Any, false, null, baseSurvivesCrash),
            new(BlockV6Key, "Deny-All V6", true, WfpNative.FWP_ACTION_BLOCK, WeightDenyAll, ProtoAny, 0, 0, WfpAddressScope.Any, false, null, baseSurvivesCrash),
        };
        if (allowDirectSvchostCrlOcsp)
        {
            rules.Add(new(PermitCrlOcspV4Key, "CRL/OCSP Svchost V4", false, WfpNative.FWP_ACTION_PERMIT, WeightMaxPermit, ProtoTcp, 0, HttpCrlOcspPort, WfpAddressScope.Any, true, svchost, baseSurvivesCrash));
            rules.Add(new(PermitCrlOcspV6Key, "CRL/OCSP Svchost V6", true, WfpNative.FWP_ACTION_PERMIT, WeightMaxPermit, ProtoTcp, 0, HttpCrlOcspPort, WfpAddressScope.Any, true, svchost, baseSurvivesCrash));
        }

        // Dynamic session rules (always die with process crash)
        if (mode == InterceptionMode.WinDivert)
        {
            // HIGH-26: Weight 5 baseline permit sits strictly below Weight 12 QUIC/DoT/DoQ blocks.
            rules.Add(new(PermitWinDivertBaselineV4Key, "WinDivert Baseline Permit V4", false, WfpNative.FWP_ACTION_PERMIT, WeightWinDivertBaselinePermit, ProtoAny, 0, 0, WfpAddressScope.Any, false, null, false));
            rules.Add(new(PermitWinDivertBaselineV6Key, "WinDivert Baseline Permit V6", true, WfpNative.FWP_ACTION_PERMIT, WeightWinDivertBaselinePermit, ProtoAny, 0, 0, WfpAddressScope.Any, false, null, false));
        }
        else
        {
            rules.Add(new(PermitMagenCoreV4Key, "Magen.Core Permit V4", false, WfpNative.FWP_ACTION_PERMIT, WeightMaxPermit, ProtoAny, 0, 0, WfpAddressScope.Any, true, core, false));
            rules.Add(new(PermitMagenCoreV6Key, "Magen.Core Permit V6", true, WfpNative.FWP_ACTION_PERMIT, WeightMaxPermit, ProtoAny, 0, 0, WfpAddressScope.Any, true, core, false));

            void AddDynamicBlock(Guid v4, Guid v6, byte proto, ushort port, string label)
            {
                rules.Add(new(v4, $"{label} V4", false, WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, proto, 0, port, WfpAddressScope.Any, false, null, false));
                rules.Add(new(v6, $"{label} V6", true, WfpNative.FWP_ACTION_BLOCK, WeightDirectBypassBlock, proto, 0, port, WfpAddressScope.Any, false, null, false));
            }

            AddDynamicBlock(BlockDirectHttp80V4Key, BlockDirectHttp80V6Key, ProtoTcp, HttpCrlOcspPort, "Block Direct HTTP/80");
            AddDynamicBlock(BlockDirectHttps443V4Key, BlockDirectHttps443V6Key, ProtoTcp, HttpsPort, "Block Direct HTTPS/443");
            AddDynamicBlock(BlockDirectAlt8080V4Key, BlockDirectAlt8080V6Key, ProtoTcp, AltHttpPort, "Block Direct Alt-HTTP/8080");
            AddDynamicBlock(BlockDirectAlt8443V4Key, BlockDirectAlt8443V6Key, ProtoTcp, AltHttpsPort, "Block Direct Alt-HTTPS/8443");
            AddDynamicBlock(BlockDirectDnsUdp53V4Key, BlockDirectDnsUdp53V6Key, ProtoUdp, DnsPort, "Block Direct DNS UDP/53");
            AddDynamicBlock(BlockDirectDnsTcp53V4Key, BlockDirectDnsTcp53V6Key, ProtoTcp, DnsPort, "Block Direct DNS TCP/53");
            AddDynamicBlock(BlockBypassSocks1080V4Key, BlockBypassSocks1080V6Key, ProtoTcp, BypassSocksPort, "Block Bypass SOCKS/1080");
            AddDynamicBlock(BlockBypassProxy3128V4Key, BlockBypassProxy3128V6Key, ProtoTcp, BypassProxyPort, "Block Bypass Proxy/3128");
            AddDynamicBlock(BlockBypassAltQuic4433V4Key, BlockBypassAltQuic4433V6Key, ProtoUdp, BypassAltQuicPort, "Block Bypass Alt-QUIC/4433");
            AddDynamicBlock(BlockBypassAltHttp8000V4Key, BlockBypassAltHttp8000V6Key, ProtoTcp, BypassAltHttp8000Port, "Block Bypass Alt-HTTP/8000");
            AddDynamicBlock(BlockBypassAltHttp8888V4Key, BlockBypassAltHttp8888V6Key, ProtoTcp, BypassAltHttp8888Port, "Block Bypass Alt-HTTP/8888");
            AddDynamicBlock(BlockBypassTor9050V4Key, BlockBypassTor9050V6Key, ProtoTcp, BypassTorSocksPort, "Block Bypass Tor/9050");
            AddDynamicBlock(BlockBypassTor9150V4Key, BlockBypassTor9150V6Key, ProtoTcp, BypassTorBrowserPort, "Block Bypass Tor/9150");
        }

        return new WfpRuleSetPlan(useDynamicWfpSession, mode, SubLayerKey, baseSurvivesCrash, rules, SubLayerWeight);
    }

    /// <summary>
    /// Evaluates a synthetic outbound connection against <paramref name="plan"/> using Windows WFP weight precedence
    /// (highest matching weight wins; BLOCK beats PERMIT on equal weight; if <paramref name="processCrashed"/> is true,
    /// non-persistent rules are purged by BFE; if no rule matches, Windows default permits).
    /// </summary>
    internal static WfpEvaluationResult EvaluateRuleSetPlan(
        WfpRuleSetPlan plan,
        in WfpPacketProbe probe,
        bool processCrashed = false)
    {
        ArgumentNullException.ThrowIfNull(plan);

        bool matched = false;
        WfpRulePlanEntry winner = default;

        for (int i = 0; i < plan.Rules.Count; i++)
        {
            var rule = plan.Rules[i];
            if (processCrashed && !rule.SurvivesProcessCrash)
                continue;
            if (rule.IsIpv6 != probe.IsIpv6)
                continue;
            if (rule.Protocol != ProtoAny && rule.Protocol != probe.Protocol)
                continue;
            if (rule.LocalPort != 0 && rule.LocalPort != probe.LocalPort)
                continue;
            if (rule.RemotePort != 0 && rule.RemotePort != probe.RemotePort)
                continue;
            if (rule.AddressScope == WfpAddressScope.LoopbackOnly && !probe.IsLoopback)
                continue;
            if (rule.AddressScope == WfpAddressScope.BroadcastOrLinkLocalOnly && !probe.IsBroadcastOrLinkLocal)
                continue;
            if (rule.RequiresAppIdCondition)
            {
                if (string.IsNullOrWhiteSpace(probe.ExecutablePath) ||
                    string.IsNullOrWhiteSpace(rule.ScopedExecutablePath) ||
                    !string.Equals(probe.ExecutablePath.Trim(), rule.ScopedExecutablePath.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
            }

            if (!matched ||
                rule.Weight > winner.Weight ||
                (rule.Weight == winner.Weight && rule.Action == WfpNative.FWP_ACTION_BLOCK && winner.Action != WfpNative.FWP_ACTION_BLOCK))
            {
                matched = true;
                winner = rule;
            }
        }

        if (!matched)
        {
            return new WfpEvaluationResult(
                WfpNative.FWP_ACTION_PERMIT,
                0,
                "Windows-Default-Permit-No-Active-Filter",
                Guid.Empty,
                MatchedExplicitRule: false);
        }

        return new WfpEvaluationResult(
            winner.Action,
            winner.Weight,
            winner.Name,
            winner.Key,
            MatchedExplicitRule: true);
    }

    /// <summary>
    /// Builds an <see cref="WfpNative.FWPM_FILTER0"/> struct with weight and display name derived
    /// from <paramref name="action"/> so BLOCK filters always sit at weight 0 below PERMIT (weight 15),
    /// even in dynamic consumer WFP sessions (INT-02).
    /// </summary>
    internal static WfpNative.FWPM_FILTER0 BuildFilterStruct(
        Guid key, Guid layer, uint action, bool persistent)
    {
        bool isBlock = action == WfpNative.FWP_ACTION_BLOCK;
        var filter = new WfpNative.FWPM_FILTER0
        {
            filterKey = key,
            layerKey = layer,
            subLayerKey = SubLayerKey,
            action = new WfpNative.FWPM_ACTION0 { type = action },
            weight = new WfpNative.FWP_VALUE0
            {
                type = WfpNative.FWP_UINT8,
                value = isBlock ? WeightDenyAll : WeightMaxPermit
            },
            displayData = new WfpNative.FWPM_DISPLAY_DATA0
            {
                name = isBlock ? "Magen Deny-All" : "Magen Permit"
            }
        };
        if (persistent) filter.flags |= WfpNative.FWPM_FILTER_FLAG_PERSISTENT;
        return filter;
    }

    /// <summary>Shared add helper. Persistent filters get the PERSISTENT flag.</summary>
    public void AddFilter(WfpNative.WfpEngineHandle engine, Guid key, Guid layer,
        uint action, bool persistent)
    {
        var filter = BuildFilterStruct(key, layer, action, persistent);

        uint rc2 = WfpNative.FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out _);
        if (rc2 != 0 && rc2 != FwpEAlreadyExists)
            throw new InvalidOperationException($"FwpmFilterAdd0 failed: 0x{rc2:X8}");
    }

    /// <summary>
    /// Installs the WinDivert baseline permit at Weight 5 (SCR-20261221-03 / HIGH-26) so it always sits
    /// strictly BELOW Weight-12 QUIC (UDP/443) and DoT/DoQ (TCP+UDP/853) blocks.
    /// </summary>
    private Guid AddPermit(WfpNative.WfpEngineHandle engine, Guid layer, string label)
    {
        var key = layer == WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4 ? PermitWinDivertBaselineV4Key : PermitWinDivertBaselineV6Key;
        var filter = new WfpNative.FWPM_FILTER0
        {
            filterKey = key,
            layerKey = layer,
            subLayerKey = SubLayerKey,
            action = new WfpNative.FWPM_ACTION0 { type = WfpNative.FWP_ACTION_PERMIT },
            weight = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, value = WeightWinDivertBaselinePermit },
            displayData = new WfpNative.FWPM_DISPLAY_DATA0
            {
                name = $"Magen WinDivert Baseline Permit {label}",
                description = "Weight-5 baseline permit strictly below Weight-12 QUIC/DoT blocks (dies with engine session)"
            }
        };
        uint prc = WfpNative.FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out _);
        if (prc != 0)
            throw new InvalidOperationException($"Permit add failed: 0x{prc:X8}");
        return key;
    }

    public void Dispose()
    {
        WfpNative.WfpEngineHandle? dyn;
        WfpNative.WfpEngineHandle? persistent;
        lock (_lifecycleLock)
        {
            if (_disposed) return;
            _disposed = true;

            dyn = _dynamicEngine;
            _dynamicEngine = null;
            persistent = _persistentEngine;
            _persistentEngine = null;
        }

        dyn?.Dispose(); // permits die FIRST - ordering invariant
        persistent?.Dispose();
    }
}

/// <summary>Scoped WFP transaction: Begin on construct; Abort only runs if Commit() did not succeed (INT-15).</summary>
internal struct WfpTransaction : IDisposable
{
    private readonly WfpNative.WfpEngineHandle _engine;
    private bool _committed;

    public WfpTransaction(WfpNative.WfpEngineHandle engine)
    {
        _engine = engine;
        _committed = false;
        uint rc = WfpNative.FwpmTransactionBegin0(engine, 0);
        if (rc != 0) throw new InvalidOperationException($"TransactionBegin failed: 0x{rc:X8}");
    }

    public void Commit()
    {
        uint rc = WfpNative.FwpmTransactionCommit0(_engine);
        if (rc != 0) throw new InvalidOperationException($"TransactionCommit failed: 0x{rc:X8}");
        _committed = true;
    }

    public void Dispose()
    {
        if (!_committed)
            _ = WfpNative.FwpmTransactionAbort0(_engine);
    }
}
