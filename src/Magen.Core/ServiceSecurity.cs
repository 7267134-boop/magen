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
        if (string.IsNullOrWhiteSpace(sddl))
            return false;

        return sddl.Contains("(D;;WPDTDCWDWOSD;;;BA)", StringComparison.OrdinalIgnoreCase) &&
               sddl.Contains("(D;;WPDTDCWDWOSD;;;BU)", StringComparison.OrdinalIgnoreCase);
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
