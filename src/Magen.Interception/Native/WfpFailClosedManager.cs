namespace Magen.Interception.Native;

using System.Runtime.InteropServices;
using Magen.Shared;

/// <summary>
/// WFP FAIL-CLOSED MANAGER (Magen 2.4 AV-Safe Hardened).
///
/// SESSION STRATEGY:
/// - Standard consumer mode (<see cref="UseDynamicWfpSession"/> = true, default):
///   Uses a dynamic WFP session so all filters release automatically on clean exit
///   or crash without stranding consumer machines offline.
/// - Opt-in enterprise mode (<see cref="UseDynamicWfpSession"/> = false):
///   Uses a persistent sublayer + persistent DENY-ALL filters paired with dynamic PERMITs.
/// - High-weight (15) PERMIT exemptions are always installed for:
///   1. Loopback (127.0.0.1 / ::1)
///   2. DHCP / DHCPv6 (UDP 68->67 / 546->547)
///   3. Windows Defender Antivirus (MsMpEng.exe) via ALE App ID
///   4. Certificate revocation / OCSP checks (TCP/80) so security updates and trust checks never fail.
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

    private const uint FwpEAlreadyExists = 0x80320009;
    private const uint FwpEFilterNotFound = 0x80320003;
    private const uint FwpESubLayerNotFound = 0x80320007;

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

    private const byte WeightMaxPermit = 15;
    private const byte WeightQuicAndDotBlock = 12;
    private const byte WeightDirectBypassBlock = 10;

    private readonly object _lifecycleLock = new();
    private readonly bool _useDynamicWfpSession;
    private readonly InterceptionMode _interceptionMode;
    private readonly List<Guid> _dynamicSessionFilterKeys = new();
    private WfpNative.WfpEngineHandle? _persistentEngine;
    private WfpNative.WfpEngineHandle? _dynamicEngine;
    private bool _dynamicPermitsOnBaseSession;
    private bool _disposed;

    public WfpFailClosedManager(InterceptionOptions? options = null)
    {
        _useDynamicWfpSession = options?.UseDynamicWfpSession ?? true;
        _interceptionMode = options?.Mode ?? InterceptionMode.WfpAndSystemProxy;
    }

    public WfpFailClosedManager(bool useDynamicWfpSession)
    {
        _useDynamicWfpSession = useDynamicWfpSession;
        _interceptionMode = InterceptionMode.WfpAndSystemProxy;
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

    /// <summary>
    /// True in standard consumer mode (dynamic WFP session); false in opt-in enterprise persistent mode.
    /// </summary>
    public bool UseDynamicWfpSession => _useDynamicWfpSession;

    /// <summary>
    /// Installs sublayer, high-weight loopback, DHCP, Windows Defender (MsMpEng.exe),
    /// and CRL/OCSP exemptions, plus base DENY-ALL rules for IPv4 + IPv6 inside a single atomic WFP transaction.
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
                    description = "Magen 2.4 standard dynamic WFP session (auto-cleans on exit)"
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

            // Exempt DHCP (UDP 68->67) & DHCPv6 (UDP 546->547) so reboot/sleep never locks LAN IP renewal.
            AddDhcpPermit(baseEngine, PermitDhcpV4Key,
                WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, DhcpClientPortV4, DhcpServerPortV4, "V4", isPersistent);
            AddDhcpPermit(baseEngine, PermitDhcpV6Key,
                WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, DhcpClientPortV6, DhcpServerPortV6, "V6", isPersistent);

            // Exempt Windows Defender (MsMpEng.exe) cloud protection & signature updates + app-scoped CRL/OCSP checks.
            AddDefenderAndRevocationExemptions(baseEngine, isPersistent);

            // [R08-P1-01] Always block QUIC (UDP/443) and DoT/DoQ (TCP+UDP/853) at weight 12 in ALL modes.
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

        // [R08-P0-02] Scope CRL/OCSP TCP/80 strictly to Windows crypto host processes (svchost.exe / lsass.exe)
        // via ALE_APP_ID AND condition — NEVER open TCP/80 globally to browsers or arbitrary user processes!
        var system32Dir = Environment.GetFolderPath(Environment.SpecialFolder.System);
        if (!string.IsNullOrWhiteSpace(system32Dir))
        {
            var svchostPath = Path.Combine(system32Dir, "svchost.exe");
            var lsassPath = Path.Combine(system32Dir, "lsass.exe");
            if (File.Exists(svchostPath))
            {
                AddCrlOcspPermit(engine, PermitCrlOcspV4Key,
                    WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, svchostPath, "V4-svchost", persistent);
                AddCrlOcspPermit(engine, PermitCrlOcspV6Key,
                    WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, svchostPath, "V6-svchost", persistent);
            }
            if (File.Exists(lsassPath))
            {
                AddCrlOcspPermit(engine, PermitCrlOcspLsassV4Key,
                    WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, lsassPath, "V4-lsass", persistent);
                AddCrlOcspPermit(engine, PermitCrlOcspLsassV6Key,
                    WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, lsassPath, "V6-lsass", persistent);
            }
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
            var addedKeys = new List<Guid>(18);
            using var txn = new WfpTransaction(_persistentEngine);
            if (effectiveMode == InterceptionMode.WinDivert)
            {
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
                // Explicit WinDivert kernel-driver mode: WinDivert intercepts outbound 80/443/53/853/QUIC directly.
                _ = AddPermit(dynamicEngine, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, "V4");
                _ = AddPermit(dynamicEngine, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, "V6");
            }
            else
            {
                // [R08-P0-01] Driverless WfpAndSystemProxy mode: NEVER install a blind PERMIT-ALL at weight 15!
                // Instead, install hermetic proxy-enforcement rules:
                // - Weight 15 PERMIT ONLY for Magen.Core.exe (ALE_APP_ID) so the local MITM proxy + DNS sinkhole can reach upstream.
                // - Weight 12 BLOCK for UDP/443 (QUIC) and TCP+UDP/853 (DoT/DoQ) for all processes.
                // - Weight 10 BLOCK for direct outbound TCP 80/443/8080/8443 and TCP+UDP 53 (forces all browsers/apps through 127.0.0.1:8080).
                // - Weight 5 PERMIT for non-web/non-DNS ports (e.g., RDP/SSH/VPN/LAN) while direct web/DNS bypass remains blocked at weight 10.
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
            dyn = _dynamicEngine;
            _dynamicEngine = null;

            if (_dynamicPermitsOnBaseSession)
            {
                var keys = _dynamicSessionFilterKeys.ToArray();
                _dynamicSessionFilterKeys.Clear();
                _dynamicPermitsOnBaseSession = false;

                if (_persistentEngine != null && !_persistentEngine.IsInvalid && !_persistentEngine.IsClosed && keys.Length > 0)
                {
                    using var txn = new WfpTransaction(_persistentEngine);
                    for (int i = 0; i < keys.Length; i++)
                    {
                        var k = keys[i];
                        DeleteFilterIgnoreNotFound(_persistentEngine, ref k);
                    }
                    txn.Commit();
                }
            }
        }
        dyn?.Dispose();
    }

    /// <summary>
    /// Uninstall-time cleanup: opens the persistent WFP engine if not already open,
    /// deletes all filters (DENY-ALL + loopback + DHCP + Defender + CRL/OCSP permits), and deletes the sublayer.
    /// </summary>
    public void CleanupPersistentFilters()
    {
        WfpNative.WfpEngineHandle? ownedEngine = null;
        var engine = _persistentEngine;

        if (engine == null || engine.IsInvalid || engine.IsClosed)
        {
            uint rc = WfpNative.FwpmEngineOpen0(null, WfpNative.RPC_C_AUTHN_WINNT,
                IntPtr.Zero, IntPtr.Zero, out ownedEngine);
            if (rc != 0)
                throw new InvalidOperationException($"FwpmEngineOpen0(cleanup) failed: 0x{rc:X8}");
            engine = ownedEngine;
        }

        try
        {
            using var txn = new WfpTransaction(engine);

            Guid v4Block = BlockV4Key;
            Guid v6Block = BlockV6Key;
            Guid v4Loop = PermitLoopbackV4Key;
            Guid v6Loop = PermitLoopbackV6Key;
            Guid v4Dhcp = PermitDhcpV4Key;
            Guid v6Dhcp = PermitDhcpV6Key;
            Guid v4Def = PermitDefenderV4Key;
            Guid v6Def = PermitDefenderV6Key;
            Guid v4Crl = PermitCrlOcspV4Key;
            Guid v6Crl = PermitCrlOcspV6Key;
            Guid subLayer = SubLayerKey;

            DeleteFilterIgnoreNotFound(engine, ref v4Block);
            DeleteFilterIgnoreNotFound(engine, ref v6Block);
            DeleteFilterIgnoreNotFound(engine, ref v4Loop);
            DeleteFilterIgnoreNotFound(engine, ref v6Loop);
            DeleteFilterIgnoreNotFound(engine, ref v4Dhcp);
            DeleteFilterIgnoreNotFound(engine, ref v6Dhcp);
            DeleteFilterIgnoreNotFound(engine, ref v4Def);
            DeleteFilterIgnoreNotFound(engine, ref v6Def);
            DeleteFilterIgnoreNotFound(engine, ref v4Crl);
            DeleteFilterIgnoreNotFound(engine, ref v6Crl);
            var extraKeys = new[]
            {
                PermitCrlOcspLsassV4Key, PermitCrlOcspLsassV6Key,
                PermitMagenCoreV4Key, PermitMagenCoreV6Key,
                BlockQuicUdp443V4Key, BlockQuicUdp443V6Key,
                BlockDotTcp853V4Key, BlockDotTcp853V6Key,
                BlockDoqUdp853V4Key, BlockDoqUdp853V6Key,
                BlockDirectHttp80V4Key, BlockDirectHttp80V6Key,
                BlockDirectHttps443V4Key, BlockDirectHttps443V6Key,
                BlockDirectAlt8080V4Key, BlockDirectAlt8080V6Key,
                BlockDirectAlt8443V4Key, BlockDirectAlt8443V6Key,
                BlockDirectDnsUdp53V4Key, BlockDirectDnsUdp53V6Key,
                BlockDirectDnsTcp53V4Key, BlockDirectDnsTcp53V6Key,
            };
            for (int i = 0; i < extraKeys.Length; i++)
            {
                var k = extraKeys[i];
                DeleteFilterIgnoreNotFound(engine, ref k);
            }

            uint subRc = WfpNative.FwpmSubLayerDeleteByKey0(engine, ref subLayer);
            if (subRc != 0 && subRc != FwpESubLayerNotFound)
                throw new InvalidOperationException($"FwpmSubLayerDeleteByKey0 failed: 0x{subRc:X8}");

            txn.Commit();
        }
        finally
        {
            ownedEngine?.Dispose();
        }
    }

    // ---- internals ----

    private static void DeleteFilterIgnoreNotFound(WfpNative.WfpEngineHandle engine, ref Guid key)
    {
        uint rc = WfpNative.FwpmFilterDeleteByKey0(engine, ref key);
        if (rc != 0 && rc != FwpEFilterNotFound)
            throw new InvalidOperationException($"FwpmFilterDeleteByKey0({key}) failed: 0x{rc:X8}");
    }

    private void AddSubLayer(WfpNative.WfpEngineHandle engine, bool persistent)
    {
        var sub = new WfpNative.FWPM_SUBLAYER0
        {
            subLayerKey = SubLayerKey,
            flags = persistent ? WfpNative.FWPM_SUBLAYER_FLAG_PERSISTENT : 0u,
            displayData = new WfpNative.FWPM_DISPLAY_DATA0
            {
                name = "Magen Sublayer",
                description = "Magen 2.4 content protection filtering sublayer"
            }
        };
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
                weight = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, value = 15 },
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

    /// <summary>
    /// Installs a high-weight (15) PERMIT filter for DHCP (UDP 68->67 or DHCPv6 546->547)
    /// so network interface lease acquisition/renewal never deadlocks.
    /// </summary>
    private void AddDhcpPermit(
        WfpNative.WfpEngineHandle engine,
        Guid key,
        Guid layer,
        ushort localPort,
        ushort remotePort,
        string label,
        bool persistent)
    {
        var condSize = Marshal.SizeOf<WfpNative.FWPM_FILTER_CONDITION0>();
        var conditions = new[]
        {
            new WfpNative.FWPM_FILTER_CONDITION0
            {
                fieldKey = WfpNative.FWPM_CONDITION_IP_PROTOCOL,
                matchType = WfpNative.FWP_MATCH_EQUAL,
                conditionValue = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, value = ProtoUdp }
            },
            new WfpNative.FWPM_FILTER_CONDITION0
            {
                fieldKey = WfpNative.FWPM_CONDITION_IP_LOCAL_PORT,
                matchType = WfpNative.FWP_MATCH_EQUAL,
                conditionValue = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT16, value = localPort }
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
                weight = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, value = 15 },
                numFilterConditions = (uint)conditions.Length,
                filterCondition = condPtr,
                displayData = new WfpNative.FWPM_DISPLAY_DATA0
                {
                    name = $"Magen DHCP Permit {label}",
                    description = $"DHCP exemption (UDP {localPort}->{remotePort}) for LAN lease acquisition"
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

    /// <summary>
    /// Installs a high-weight (15) ALE App ID PERMIT filter for a specific security binary (e.g., MsMpEng.exe).
    /// </summary>
    private void TryAddAppIdPermit(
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
                weight = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, value = 15 },
                numFilterConditions = 1,
                filterCondition = condPtr,
                displayData = new WfpNative.FWPM_DISPLAY_DATA0
                {
                    name = $"Magen Security Exemption {label}",
                    description = "High-weight Windows Defender cloud/signature update exemption"
                }
            };

            uint rc = WfpNative.FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out _);
            if (rc != 0 && rc != FwpEAlreadyExists)
                throw new InvalidOperationException($"Defender permit add ({label}) failed: 0x{rc:X8}");
        }
        finally
        {
            if (condPtr != IntPtr.Zero)
                Marshal.FreeHGlobal(condPtr);
            if (appIdBlobPtr != IntPtr.Zero)
                WfpNative.FwpmFreeMemory0(ref appIdBlobPtr);
        }
    }

    /// <summary>
    /// Installs a high-weight (15) PERMIT filter for outbound TCP/80 CRL/OCSP certificate revocation checks
    /// strictly scoped via <c>FWP_CONDITION_ALE_APP_ID</c> (AND condition) to a verified Windows crypto host
    /// binary (<c>svchost.exe</c> / <c>lsass.exe</c>), closing [R08-P0-02].
    /// </summary>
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
    /// Applies hermetic WFP proxy-enforcement rules for driverless <see cref="InterceptionMode.WfpAndSystemProxy"/> ([R08-P0-01]):
    /// 1. Weight 15 ALE_APP_ID PERMIT for Magen.Core.exe so the local MITM proxy and DNS sinkhole can reach upstream.
    /// 2. Weight 12 BLOCK for QUIC (UDP/443) and DoT/DoQ (TCP+UDP/853).
    /// 3. Weight 10 BLOCK for direct outbound TCP 80, 443, 8080, 8443 and TCP+UDP 53 (forces all browsers/apps via 127.0.0.1:8443).
    /// 4. Weight 5 dynamic PERMIT for non-web/non-DNS ports so legitimate non-HTTP services stay operational.
    /// </summary>
    private void ApplyProxyEnforcementRulesLocked(
        WfpNative.WfpEngineHandle dynamicEngine,
        string? magenCoreExecutablePath,
        List<Guid>? trackedKeys = null)
    {
        if (!string.IsNullOrWhiteSpace(magenCoreExecutablePath) && File.Exists(magenCoreExecutablePath))
        {
            TryAddAppIdPermit(dynamicEngine, PermitMagenCoreV4Key,
                WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, magenCoreExecutablePath, "Magen.Core V4", persistent: false);
            trackedKeys?.Add(PermitMagenCoreV4Key);
            TryAddAppIdPermit(dynamicEngine, PermitMagenCoreV6Key,
                WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, magenCoreExecutablePath, "Magen.Core V6", persistent: false);
            trackedKeys?.Add(PermitMagenCoreV6Key);
        }

        AddQuicAndEncryptedDnsBlocks(dynamicEngine, persistent: false);

        AddProtocolPortBlock(dynamicEngine, BlockDirectHttp80V4Key, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            ProtoTcp, HttpCrlOcspPort, WeightDirectBypassBlock, "Magen Block Direct HTTP/80 V4", persistent: false);
        trackedKeys?.Add(BlockDirectHttp80V4Key);
        AddProtocolPortBlock(dynamicEngine, BlockDirectHttp80V6Key, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ProtoTcp, HttpCrlOcspPort, WeightDirectBypassBlock, "Magen Block Direct HTTP/80 V6", persistent: false);
        trackedKeys?.Add(BlockDirectHttp80V6Key);
        AddProtocolPortBlock(dynamicEngine, BlockDirectHttps443V4Key, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            ProtoTcp, HttpsPort, WeightDirectBypassBlock, "Magen Block Direct HTTPS/443 V4", persistent: false);
        trackedKeys?.Add(BlockDirectHttps443V4Key);
        AddProtocolPortBlock(dynamicEngine, BlockDirectHttps443V6Key, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ProtoTcp, HttpsPort, WeightDirectBypassBlock, "Magen Block Direct HTTPS/443 V6", persistent: false);
        trackedKeys?.Add(BlockDirectHttps443V6Key);
        AddProtocolPortBlock(dynamicEngine, BlockDirectAlt8080V4Key, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            ProtoTcp, AltHttpPort, WeightDirectBypassBlock, "Magen Block Direct Alt-HTTP/8080 V4", persistent: false);
        trackedKeys?.Add(BlockDirectAlt8080V4Key);
        AddProtocolPortBlock(dynamicEngine, BlockDirectAlt8080V6Key, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ProtoTcp, AltHttpPort, WeightDirectBypassBlock, "Magen Block Direct Alt-HTTP/8080 V6", persistent: false);
        trackedKeys?.Add(BlockDirectAlt8080V6Key);
        AddProtocolPortBlock(dynamicEngine, BlockDirectAlt8443V4Key, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            ProtoTcp, AltHttpsPort, WeightDirectBypassBlock, "Magen Block Direct Alt-HTTPS/8443 V4", persistent: false);
        trackedKeys?.Add(BlockDirectAlt8443V4Key);
        AddProtocolPortBlock(dynamicEngine, BlockDirectAlt8443V6Key, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ProtoTcp, AltHttpsPort, WeightDirectBypassBlock, "Magen Block Direct Alt-HTTPS/8443 V6", persistent: false);
        trackedKeys?.Add(BlockDirectAlt8443V6Key);
        AddProtocolPortBlock(dynamicEngine, BlockDirectDnsUdp53V4Key, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            ProtoUdp, DnsPort, WeightDirectBypassBlock, "Magen Block Direct DNS UDP/53 V4", persistent: false);
        trackedKeys?.Add(BlockDirectDnsUdp53V4Key);
        AddProtocolPortBlock(dynamicEngine, BlockDirectDnsUdp53V6Key, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ProtoUdp, DnsPort, WeightDirectBypassBlock, "Magen Block Direct DNS UDP/53 V6", persistent: false);
        trackedKeys?.Add(BlockDirectDnsUdp53V6Key);
        AddProtocolPortBlock(dynamicEngine, BlockDirectDnsTcp53V4Key, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            ProtoTcp, DnsPort, WeightDirectBypassBlock, "Magen Block Direct DNS TCP/53 V4", persistent: false);
        trackedKeys?.Add(BlockDirectDnsTcp53V4Key);
        AddProtocolPortBlock(dynamicEngine, BlockDirectDnsTcp53V6Key, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ProtoTcp, DnsPort, WeightDirectBypassBlock, "Magen Block Direct DNS TCP/53 V6", persistent: false);
        trackedKeys?.Add(BlockDirectDnsTcp53V6Key);

        // Weight 5 baseline permit strictly BELOW weight 10 direct-web/DNS blocks and weight 12 QUIC/DoT blocks.
        trackedKeys?.Add(AddWeightedPermit(dynamicEngine, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, "V4-NonWeb", weight: 5));
        trackedKeys?.Add(AddWeightedPermit(dynamicEngine, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, "V6-NonWeb", weight: 5));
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
                    description = "Magen 3.2 anti-bypass block (forces traffic through local MITM proxy/DNS sinkhole)"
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

    private Guid AddWeightedPermit(WfpNative.WfpEngineHandle engine, Guid layer, string label, byte weight)
    {
        var key = Guid.NewGuid();
        var filter = new WfpNative.FWPM_FILTER0
        {
            filterKey = key,
            layerKey = layer,
            subLayerKey = SubLayerKey,
            action = new WfpNative.FWPM_ACTION0 { type = WfpNative.FWP_ACTION_PERMIT },
            weight = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, value = weight },
            displayData = new WfpNative.FWPM_DISPLAY_DATA0
            {
                name = $"Magen Dynamic Permit {label}",
                description = "Scoped baseline permit below weight-10 web/DNS blocks (dies with engine session)"
            }
        };
        uint prc = WfpNative.FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out _);
        if (prc != 0)
            throw new InvalidOperationException($"Permit add ({label}) failed: 0x{prc:X8}");
        return key;
    }

    /// <summary>
    /// Pure deterministic plan builder for cross-platform CI verification of Magen 3.2 WFP proxy enforcement
    /// (verifies zero blind weight-15 PERMIT-ALL, ALE_APP_ID scoping on Magen.Core &amp; CRL/OCSP, and QUIC/853/direct-web blocks).
    /// </summary>
    internal static IReadOnlyList<WfpRuleDescriptor> BuildProxyEnforcementPlan(
        string? magenCoreExecutablePath,
        string? svchostExecutablePath = null)
    {
        var coreExe = string.IsNullOrWhiteSpace(magenCoreExecutablePath) ? @"C:\Program Files\Magen\Magen.Core.exe" : magenCoreExecutablePath;
        var svchostExe = string.IsNullOrWhiteSpace(svchostExecutablePath) ? @"C:\Windows\System32\svchost.exe" : svchostExecutablePath;
        return new List<WfpRuleDescriptor>
        {
            new(PermitMagenCoreV4Key, "Magen.Core V4 Permit", WfpNative.FWP_ACTION_PERMIT, WeightMaxPermit, 0, 0, true, coreExe),
            new(PermitMagenCoreV6Key, "Magen.Core V6 Permit", WfpNative.FWP_ACTION_PERMIT, WeightMaxPermit, 0, 0, true, coreExe),
            new(PermitCrlOcspV4Key, "CRL/OCSP V4 App-Scoped Permit", WfpNative.FWP_ACTION_PERMIT, WeightMaxPermit, ProtoTcp, HttpCrlOcspPort, true, svchostExe),
            new(PermitCrlOcspV6Key, "CRL/OCSP V6 App-Scoped Permit", WfpNative.FWP_ACTION_PERMIT, WeightMaxPermit, ProtoTcp, HttpCrlOcspPort, true, svchostExe),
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
        };
    }

    /// <summary>
    /// Builds an <see cref="WfpNative.FWPM_FILTER0"/> struct with weight and display name derived
    /// from <paramref name="action"/> so BLOCK filters always sit at weight 0 below PERMIT (weight 15),
    /// even in dynamic consumer WFP sessions (INT-02).
    /// </summary>
    /// <remarks>
    /// What: Derives filter weight (0 for BLOCK, 15 for PERMIT) and display name from action rather than persistence flag.
    /// How: Extracted as a pure internal helper so managed tests can assert exact ABI fields without Fwpuclnt.dll.
    /// Why: Previously dynamic mode installed DENY-ALL filters at weight 15, colliding with weight-15 PERMIT exemptions.
    /// </remarks>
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
                value = isBlock ? (byte)0 : (byte)15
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

    private Guid AddPermit(WfpNative.WfpEngineHandle engine, Guid layer, string label)
    {
        var key = Guid.NewGuid();
        var filter = new WfpNative.FWPM_FILTER0
        {
            filterKey = key,
            layerKey = layer,
            subLayerKey = SubLayerKey,
            action = new WfpNative.FWPM_ACTION0 { type = WfpNative.FWP_ACTION_PERMIT },
            weight = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, value = 15 },
            displayData = new WfpNative.FWPM_DISPLAY_DATA0
            {
                name = $"Magen Dynamic Permit {label}",
                description = "Dies with engine session (fail-closed)"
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
