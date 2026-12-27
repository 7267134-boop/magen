namespace Magen.Core;

using System.ComponentModel;
using System.Runtime.InteropServices;
using Magen.Shared;

/// <summary>
/// SERVICE SDDL HARDENING &amp; TAMPER DETECTION (Magen 3.2 Unified — [R06-P1-01]).
/// Preserves AV-safe default (<see cref="DefaultEnableRuntimeServiceDaclLockdown"/> = false)
/// while enforcing seeded-credential verification and live DACL tamper auditing (<see cref="IsHardened"/>).
/// </summary>
internal static class ServiceSecurity
{
    public const string InstallerGroup = "MagenInstaller";
    public const bool DefaultEnableRuntimeServiceDaclLockdown = false;
    private const string LocalSystemSid = "S-1-5-18";

    internal static string BuildHardenedSddl(string installerSid) =>
        "D:P" +
        "(D;;WPDTDCWDWOSD;;;BU)" +
        "(D;;WPDTDCWDWOSD;;;BA)" +
        $"(A;;FA;;;{installerSid})" +
        "(A;;FA;;;SY)" +
        "(A;;LCRPRC;;;BA)" +
        "(A;;LCRPRC;;;BU)";

    /// <summary>Verifies that <c>%ProgramData%\Magen\secrets\uninstall.hash.bin</c> exists and is non-empty.</summary>
    public static bool IsUninstallCredentialSeeded()
    {
        try
        {
            var path = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Magen", "secrets", "uninstall.hash.bin");
            return File.Exists(path) && new FileInfo(path).Length > 0;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Magen 3.2 ([R06-P1-01]): Only hardens service DACL when enabled AND an uninstall credential is seeded,
    /// guaranteeing a machine can never be locked without a valid uninstall path.
    /// </summary>
    public static bool TryHardenIfSeededAndEnabled(
        string serviceName,
        bool enableRuntimeServiceDaclLockdown,
        bool hasSeededUninstallCredential,
        string? installerSid = null)
    {
        if (!enableRuntimeServiceDaclLockdown || !hasSeededUninstallCredential)
            return false;

        Harden(serviceName, string.IsNullOrWhiteSpace(installerSid) ? LocalSystemSid : installerSid);
        return true;
    }

    public static bool TryHardenIfEnabled(
        string serviceName,
        bool enableRuntimeServiceDaclLockdown = DefaultEnableRuntimeServiceDaclLockdown,
        string? installerSid = null)
    {
        if (!enableRuntimeServiceDaclLockdown)
            return false;

        Harden(serviceName, string.IsNullOrWhiteSpace(installerSid) ? LocalSystemSid : installerSid);
        return true;
    }

    public static void Harden(string serviceName, string installerSid)
    {
        MagenTelemetry.Tamper("service-hardening applied");
        Apply(serviceName, BuildHardenedSddl(installerSid));
    }

    public static void Harden(string serviceName)
        => Harden(serviceName, LocalSystemSid);

    /// <summary>
    /// Magen 3.2 ([R06-P1-01]): Queries the live SCM DACL SDDL of <paramref name="serviceName"/>
    /// and verifies the explicit deny ACEs for Builtin Administrators (BA) and Users (BU) remain intact.
    /// Called every 60s by <see cref="MagenWatchdogService"/> to detect unauthorized DACL erosion.
    /// </summary>
    public static bool IsHardened(string serviceName)
    {
        if (!OperatingSystem.IsWindows())
            return true;

        var sddl = TryQuerySddl(serviceName);
        return IsHardenedSddl(sddl);
    }

    private static readonly string[] RequiredDenyRights = ["WP", "DT", "DC", "WD", "WO", "SD"];
    private static readonly string[] DangerousAllowRights = ["FA", "GA", "GW", "WP", "DT", "DC", "WD", "WO", "SD"];

    private static readonly HashSet<string> ForbiddenPrivilegedOrBroadSids = new(StringComparer.OrdinalIgnoreCase)
    {
        "WD", "S-1-1-0",       // Everyone
        "AU", "S-1-5-11",      // Authenticated Users
        "IU", "S-1-5-4",       // Interactive Users
        "PU", "S-1-5-32-547",  // Power Users
        "SO", "S-1-5-32-549",  // Server Operators
        "AO", "S-1-5-32-548",  // Account Operators
        "BO", "S-1-5-32-551",  // Backup Operators
        "BG", "S-1-5-32-546",  // Builtin Guests
        "AN", "S-1-5-7",       // Anonymous Logon
        "NU", "S-1-5-2",       // Network
        "SU", "S-1-5-6",       // Service
        "LS", "S-1-5-19",      // Local Service
        "NS", "S-1-5-20",      // Network Service
        "DA", "DG", "DU", "EA", "PA", "CO", "CG", "OW", "RD", "AC", "WR", "PS", "S-1-5-18-0"
    };

    /// <summary>
    /// What/How/Why (HIGH-18 / SCR-20261221-01): Fail-closed SDDL DACL parser verifying:
    /// 1) Protected DACL (D:P),
    /// 2) Rejects dangerous Allow ACEs (A/XA/OA) for ANY non-SY SID (including custom S-1-5-21-* users,
    ///    PU/SO/DA/AO/BO/WD/AU/IU) before BA+BU Deny ACEs, and rejects non-installer SIDs anywhere,
    /// 3) Fails closed on malformed/odd-length rights tokens or broken ACE fields,
    /// 4) Verifies all 6 required service-tamper deny rights (WP, DT, DC, WD, WO, SD) for BA and BU.
    /// </summary>
    internal static bool IsHardenedSddl(string? sddl, string? allowedInstallerSid = null)
    {
        if (string.IsNullOrWhiteSpace(sddl))
            return false;

        int dIdx = sddl.IndexOf("D:", StringComparison.OrdinalIgnoreCase);
        if (dIdx < 0)
            return false;

        int firstParen = sddl.IndexOf('(', dIdx + 2);
        if (firstParen < 0)
            return false;

        ReadOnlySpan<char> daclFlags = sddl.AsSpan(dIdx + 2, firstParen - (dIdx + 2));
        if (daclFlags.IndexOf('P') < 0 && daclFlags.IndexOf('p') < 0)
            return false;

        bool baDenied = false;
        bool buDenied = false;
        int postDenyCustomInstallerAllowCount = 0;

        int pos = firstParen;
        while (pos < sddl.Length)
        {
            if (sddl[pos] != '(')
            {
                // Stop if we reached another SDDL section (e.g. S: SACL, O: Owner, G: Group)
                if (pos + 1 < sddl.Length && sddl[pos + 1] == ':')
                    break;
                if (char.IsWhiteSpace(sddl[pos]))
                {
                    pos++;
                    continue;
                }
                // Fail-closed: reject unexpected non-whitespace garbage between ACEs.
                return false;
            }

            int close = sddl.IndexOf(')', pos + 1);
            if (close < 0)
                return false;

            string ace = sddl.Substring(pos + 1, close - pos - 1);
            pos = close + 1;

            string[] fields = ace.Split(';');
            if (fields.Length < 6)
                return false;

            string aceType = fields[0].Trim();
            string aceFlags = fields[1].Trim();
            string rights = fields[2].Trim();
            string sid = fields[5].Trim();

            if (string.IsNullOrEmpty(sid))
                return false;

            bool isInheritOnly = HasAceFlagToken(aceFlags, "IO");
            bool isSy = sid.Equals("SY", StringComparison.OrdinalIgnoreCase) ||
                        sid.Equals(LocalSystemSid, StringComparison.OrdinalIgnoreCase);
            bool isBa = sid.Equals("BA", StringComparison.OrdinalIgnoreCase) ||
                        sid.Equals("S-1-5-32-544", StringComparison.OrdinalIgnoreCase);
            bool isBu = sid.Equals("BU", StringComparison.OrdinalIgnoreCase) ||
                        sid.Equals("S-1-5-32-545", StringComparison.OrdinalIgnoreCase);

            bool isAllowAce = aceType.Equals("A", StringComparison.OrdinalIgnoreCase) ||
                              aceType.Equals("XA", StringComparison.OrdinalIgnoreCase) ||
                              aceType.Equals("OA", StringComparison.OrdinalIgnoreCase);
            bool isDenyAce = aceType.Equals("D", StringComparison.OrdinalIgnoreCase) ||
                             aceType.Equals("XD", StringComparison.OrdinalIgnoreCase) ||
                             aceType.Equals("OD", StringComparison.OrdinalIgnoreCase);

            if (isAllowAce && !isInheritOnly)
            {
                if (isSy)
                    continue;

                if (!ContainsAnyDangerousRight(rights))
                    continue;

                // Any Allow ACE with dangerous rights for BA/BU before their Deny ACE bypasses hardening.
                if (isBa)
                {
                    if (!baDenied) return false;
                    continue;
                }
                if (isBu)
                {
                    if (!buDenied) return false;
                    continue;
                }

                // Always reject known broad/privileged non-SY SIDs and domain admin/user well-known RIDs (-512/-513/-519).
                if (ForbiddenPrivilegedOrBroadSids.Contains(sid) || IsForbiddenDomainRidSid(sid))
                    return false;

                // Custom SID (e.g. S-1-5-21-...): NEVER allowed before both BA and BU Deny ACEs are in place.
                if (!baDenied || !buDenied)
                    return false;

                if (!string.IsNullOrWhiteSpace(allowedInstallerSid))
                {
                    if (!sid.Equals(allowedInstallerSid, StringComparison.OrdinalIgnoreCase))
                        return false;
                }
                else
                {
                    // Without an explicit installerSid parameter, permit at most ONE valid numeric S-1-5-21-... installer ACE
                    // after BA/BU denies (matches BuildHardenedSddl(installerSid)); reject any additional or malformed SID.
                    if (!IsValidCustomDomainSid(sid))
                        return false;
                    postDenyCustomInstallerAllowCount++;
                    if (postDenyCustomInstallerAllowCount > 1)
                        return false;
                }
            }
            else if (isDenyAce && !isInheritOnly && (isBa || isBu))
            {
                if (ContainsAllRightTokens(rights, RequiredDenyRights))
                {
                    if (isBa) baDenied = true;
                    if (isBu) buDenied = true;
                }
            }
        }

        return baDenied && buDenied;
    }

    private static bool HasAceFlagToken(string aceFlags, string twoCharFlag)
    {
        if (string.IsNullOrEmpty(aceFlags) || (aceFlags.Length & 1) != 0)
            return false;
        for (int i = 0; i < aceFlags.Length; i += 2)
        {
            if (string.Compare(aceFlags, i, twoCharFlag, 0, 2, StringComparison.OrdinalIgnoreCase) == 0)
                return true;
        }
        return false;
    }

    private static bool IsValidCustomDomainSid(string sid)
    {
        if (!sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase))
            return false;
        var rest = sid.AsSpan("S-1-5-21-".Length);
        int subAuthCount = 0;
        while (!rest.IsEmpty)
        {
            int dash = rest.IndexOf('-');
            var part = dash < 0 ? rest : rest.Slice(0, dash);
            if (part.IsEmpty || !uint.TryParse(part, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out _))
                return false;
            subAuthCount++;
            if (dash < 0)
                break;
            rest = rest.Slice(dash + 1);
            if (rest.IsEmpty)
                return false;
        }
        return subAuthCount == 4;
    }

    private static bool IsForbiddenDomainRidSid(string sid)
    {
        if (!sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase))
            return false;
        return sid.EndsWith("-500", StringComparison.Ordinal) || // Built-in Domain Administrator
               sid.EndsWith("-512", StringComparison.Ordinal) || // Domain Admins
               sid.EndsWith("-513", StringComparison.Ordinal) || // Domain Users
               sid.EndsWith("-514", StringComparison.Ordinal) || // Domain Guests
               sid.EndsWith("-516", StringComparison.Ordinal) || // Domain Controllers
               sid.EndsWith("-518", StringComparison.Ordinal) || // Schema Admins
               sid.EndsWith("-519", StringComparison.Ordinal) || // Enterprise Admins
               sid.EndsWith("-520", StringComparison.Ordinal);   // Group Policy Creator Owners
    }

    private static readonly uint DangerousServiceMaskBits =
        0x10000000u | // GENERIC_ALL
        0x40000000u | // GENERIC_WRITE
        0x00010000u | // DELETE (SD)
        0x00040000u | // WRITE_DAC (WD)
        0x00080000u | // WRITE_OWNER (WO)
        0x00000002u | // SERVICE_CHANGE_CONFIG (DC)
        0x00000020u | // SERVICE_STOP (DT)
        0x00000040u;  // SERVICE_PAUSE_CONTINUE (WP)

    private static readonly uint RequiredDenyMaskBits =
        0x00010000u | // SD
        0x00040000u | // WD
        0x00080000u | // WO
        0x00000002u | // DC
        0x00000020u | // DT
        0x00000040u;  // WP

    internal static bool ContainsAnyDangerousRight(string rights)
    {
        // Fail-closed: empty or malformed rights token in an Allow ACE is treated as dangerous.
        if (string.IsNullOrWhiteSpace(rights))
            return true;

        if (rights.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            if (!uint.TryParse(rights.AsSpan(2), System.Globalization.NumberStyles.HexNumber, null, out uint mask))
                return true;
            return (mask & DangerousServiceMaskBits) != 0;
        }

        if (rights.Length < 2 || (rights.Length & 1) != 0)
            return true;

        for (int i = 0; i < rights.Length; i++)
        {
            if (!char.IsAsciiLetter(rights[i]))
                return true;
        }

        return ContainsAnyRightToken(rights, DangerousAllowRights);
    }

    private static bool ContainsAllRightTokens(string rights, string[] required)
    {
        if (string.IsNullOrWhiteSpace(rights))
            return false;
        if (rights.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            return uint.TryParse(rights.AsSpan(2), System.Globalization.NumberStyles.HexNumber, null, out uint mask) &&
                   (mask & RequiredDenyMaskBits) == RequiredDenyMaskBits;
        }
        foreach (var req in required)
        {
            if (!ContainsRightToken(rights, req))
                return false;
        }
        return true;
    }

    private static bool ContainsAnyRightToken(string rights, string[] tokens)
    {
        foreach (var tok in tokens)
        {
            if (ContainsRightToken(rights, tok))
                return true;
        }
        return false;
    }

    private static bool ContainsRightToken(string rights, string twoCharToken)
    {
        if (rights.Length < 2 || (rights.Length & 1) != 0)
            return false;
        for (int i = 0; i < rights.Length; i += 2)
        {
            if (string.Compare(rights, i, twoCharToken, 0, 2, StringComparison.OrdinalIgnoreCase) == 0)
                return true;
        }
        return false;
    }

    internal static string? TryQuerySddl(string serviceName)
    {
        if (!OperatingSystem.IsWindows())
            return null;

        var sc = OpenSCManager(null, null, ScManagerConnect);
        if (sc == IntPtr.Zero) return null;
        try
        {
            var svc = OpenService(sc, serviceName, ReadControl);
            if (svc == IntPtr.Zero) return null;
            try
            {
                QueryServiceObjectSecurity(svc, DaclSecurityInformation, IntPtr.Zero, 0, out uint needed);
                if (needed == 0 || needed > 65536) return null;

                var buf = Marshal.AllocHGlobal((int)needed);
                try
                {
                    if (!QueryServiceObjectSecurity(svc, DaclSecurityInformation, buf, needed, out _))
                        return null;

                    if (ConvertSecurityDescriptorToStringSecurityDescriptor(
                            buf, 1, DaclSecurityInformation, out var strPtr, out _) == 0 || strPtr == IntPtr.Zero)
                        return null;

                    try
                    {
                        return Marshal.PtrToStringUni(strPtr);
                    }
                    finally
                    {
                        LocalFree(strPtr);
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(buf);
                }
            }
            finally
            {
                CloseServiceHandle(svc);
            }
        }
        finally
        {
            CloseServiceHandle(sc);
        }
    }

    private const string RestoreSddl = "D:(A;;FA;;;BA)(A;;FA;;;SY)";
    private const uint ScManagerConnect = 0x0001;
    private const uint ScManagerAllAccess = 0xF003F;
    private const uint ServiceAllAccess = 0xF01FF;
    private const uint ReadControl = 0x20000;
    private const uint WriteDacl = 0x40000;
    private const uint DaclSecurityInformation = 4;

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenSCManager(string? machine, string? db, uint access);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenService(IntPtr sc, string name, uint access);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetServiceObjectSecurity(IntPtr service, uint secInfo, IntPtr pSecDesc);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceObjectSecurity(
        IntPtr service, uint secInfo, IntPtr pSecDesc, uint bufSize, out uint bytesNeeded);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr handle);

    // LOW-10 (SCR-20261226-21): PULONG is 32-bit unsigned (uint) on Windows x64, not pointer-sized IntPtr.
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern int ConvertStringSecurityDescriptorToSecurityDescriptor(
        string sddl, uint rev, out IntPtr pSecDesc, out uint len);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern int ConvertSecurityDescriptorToStringSecurityDescriptor(
        IntPtr pSecDesc, uint rev, uint secInfo, out IntPtr stringSecDesc, out uint stringSecDescLen);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);

    public static void Restore(string serviceName) => Apply(serviceName, RestoreSddl);

    private static void Apply(string serviceName, string sddl)
    {
        var sc = OpenSCManager(null, null, ScManagerAllAccess);
        if (sc == IntPtr.Zero)
            throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenSCManager failed.");
        try
        {
            var svc = OpenService(sc, serviceName, WriteDacl | ServiceAllAccess);
            if (svc == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastWin32Error(), $"OpenService({serviceName}) failed.");
            try
            {
                if (ConvertStringSecurityDescriptorToSecurityDescriptor(
                        sddl, 1, out var pSecDesc, out _) == 0 || pSecDesc == IntPtr.Zero)
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "SDDL convert failed.");
                }

                try
                {
                    if (!SetServiceObjectSecurity(svc, DaclSecurityInformation, pSecDesc))
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "SetServiceObjectSecurity failed.");
                }
                finally
                {
                    LocalFree(pSecDesc);
                }
            }
            finally
            {
                CloseServiceHandle(svc);
            }
        }
        finally
        {
            CloseServiceHandle(sc);
        }
    }
}
