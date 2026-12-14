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

    /// <summary>
    /// Wave43 G5: Parses SDDL DACL ACEs in order to verify protected DACL (D:P),
    /// reject ACE-reordering bypasses where Allow precedes Deny for BA/BU, and verify
    /// all 6 required service-tamper deny rights (WP, DT, DC, WD, WO, SD) regardless of ordering.
    /// </summary>
    internal static bool IsHardenedSddl(string? sddl)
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

        int pos = firstParen;
        while (pos < sddl.Length)
        {
            if (sddl[pos] != '(')
            {
                // Stop if we reached another SDDL section (e.g. S: SACL)
                if (pos + 1 < sddl.Length && sddl[pos + 1] == ':')
                    break;
                pos++;
                continue;
            }

            int close = sddl.IndexOf(')', pos + 1);
            if (close < 0)
                return false;

            string ace = sddl.Substring(pos + 1, close - pos - 1);
            pos = close + 1;

            string[] fields = ace.Split(';');
            if (fields.Length < 6)
                continue;

            string aceType = fields[0].Trim();
            string aceFlags = fields[1].Trim();
            string rights = fields[2].Trim();
            string sid = fields[5].Trim();

            bool isInheritOnly = aceFlags.Contains("IO", StringComparison.OrdinalIgnoreCase);
            bool isBa = sid.Equals("BA", StringComparison.OrdinalIgnoreCase) ||
                        sid.Equals("S-1-5-32-544", StringComparison.OrdinalIgnoreCase);
            bool isBu = sid.Equals("BU", StringComparison.OrdinalIgnoreCase) ||
                        sid.Equals("S-1-5-32-545", StringComparison.OrdinalIgnoreCase);
            bool isBroadNonAdmin = sid.Equals("WD", StringComparison.OrdinalIgnoreCase) ||
                                   sid.Equals("S-1-1-0", StringComparison.OrdinalIgnoreCase) ||
                                   sid.Equals("AU", StringComparison.OrdinalIgnoreCase) ||
                                   sid.Equals("S-1-5-11", StringComparison.OrdinalIgnoreCase) ||
                                   sid.Equals("IU", StringComparison.OrdinalIgnoreCase) ||
                                   sid.Equals("S-1-5-4", StringComparison.OrdinalIgnoreCase);

            bool isAllowAce = aceType.Equals("A", StringComparison.OrdinalIgnoreCase) ||
                              aceType.Equals("XA", StringComparison.OrdinalIgnoreCase);
            bool isDenyAce = aceType.Equals("D", StringComparison.OrdinalIgnoreCase) ||
                             aceType.Equals("XD", StringComparison.OrdinalIgnoreCase);

            if (isAllowAce && !isInheritOnly)
            {
                // Allow ACE granting dangerous rights BEFORE the matching Deny ACE (or to Everyone/AU/IU) bypasses hardening!
                if ((isBa && !baDenied) || (isBu && !buDenied) || isBroadNonAdmin)
                {
                    if (ContainsAnyDangerousRight(rights))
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

    private static readonly uint DangerousServiceMaskBits =
        0x10000000u | // GENERIC_ALL
        0x40000000u | // GENERIC_WRITE
        0x00010000u | // DELETE (SD)
        0x00040000u | // WRITE_DAC (WD)
        0x00080000u | // WRITE_OWNER (WO)
        0x00000002u | // SERVICE_CHANGE_CONFIG (DC)
        0x00000020u | // SERVICE_STOP (DT)
        0x00000040u;  // SERVICE_PAUSE_CONTINUE (WP)

    private static bool ContainsAnyDangerousRight(string rights)
    {
        if (rights.StartsWith("0x", StringComparison.OrdinalIgnoreCase) &&
            uint.TryParse(rights.AsSpan(2), System.Globalization.NumberStyles.HexNumber, null, out uint mask))
        {
            return (mask & DangerousServiceMaskBits) != 0;
        }
        return ContainsAnyRightToken(rights, DangerousAllowRights);
    }

    private static bool ContainsAllRightTokens(string rights, string[] required)
    {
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

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern int ConvertStringSecurityDescriptorToSecurityDescriptor(
        string sddl, uint rev, out IntPtr pSecDesc, out IntPtr len);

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
