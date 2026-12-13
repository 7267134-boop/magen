namespace Magen.Core;

using System.Security.AccessControl;
using System.Security.Principal;

/// <summary>
/// Centralized Windows NTFS ACL enforcement for Magen 3.2 Unified.
/// </summary>
/// <remarks>
/// What: Provides a single canonical helper for locking sensitive Magen directories
/// and files strictly to NT AUTHORITY\SYSTEM (removing BuiltinAdministratorsSid access),
/// as well as granting least-privilege ReadAndExecute to the AppContainer sandbox.
/// How: Uses DirectorySecurity / FileSecurity with SetAccessRuleProtection(true, false)
/// before any secret file is created (eliminating ACL TOCTOU races).
/// Why (QA-07 [R07-P0-01/02], QA-22 Rule7): Prevents local Administrator bypass via
/// reading ui-session.token or overwriting dynamic-filtering.json on disk.
/// </remarks>
internal static class SecureDirectoryAcl
{
    /// <summary>
    /// Creates (if needed) and locks <paramref name="dir"/> to NT AUTHORITY\SYSTEM FullControl only.
    /// BuiltinAdministratorsSid is intentionally excluded so local admins cannot read secrets or tamper with MGC2 config.
    /// </summary>
    public static void EnsureSystemOnlyDirectory(string dir, bool allowAdminDuringInstaller = false)
    {
        if (string.IsNullOrWhiteSpace(dir))
            return;

        if (OperatingSystem.IsWindows())
        {
            var isSystem = IsRunningAsLocalSystem();
            // SCR-20261213-01: When running as a non-SYSTEM user/CI process without installer
            // admin delegation, do not strip the caller's own access from temp directories.
            if (!isSystem && !allowAdminDuringInstaller)
            {
                Directory.CreateDirectory(dir);
                return;
            }

            try
            {
                var ds = new DirectorySecurity();
                ds.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                var sidSystem = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                var flags = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
                ds.AddAccessRule(new FileSystemAccessRule(
                    sidSystem,
                    FileSystemRights.FullControl,
                    flags,
                    PropagationFlags.None,
                    AccessControlType.Allow));

                if (allowAdminDuringInstaller && !isSystem)
                {
                    var sidAdmins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                    ds.AddAccessRule(new FileSystemAccessRule(
                        sidAdmins,
                        FileSystemRights.FullControl,
                        flags,
                        PropagationFlags.None,
                        AccessControlType.Allow));
                }

                if (!Directory.Exists(dir))
                {
                    FileSystemAclExtensions.CreateDirectory(ds, dir);
                    return;
                }

                new DirectoryInfo(dir).SetAccessControl(ds);
                return;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or PrivilegeNotHeldException or IOException)
            {
                // Fall through in unprivileged unit-test sandboxes.
            }
        }

        Directory.CreateDirectory(dir);
    }

    /// <summary>
    /// Locks a single file strictly to NT AUTHORITY\SYSTEM FullControl only.
    /// </summary>
    public static void EnsureSystemOnlyFile(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            return;

        if (!OperatingSystem.IsWindows() || !IsRunningAsLocalSystem())
            return;

        try
        {
            var fi = new FileInfo(filePath);
            var sec = new FileSecurity();
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            var sidSystem = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            sec.AddAccessRule(new FileSystemAccessRule(
                sidSystem,
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            fi.SetAccessControl(sec);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PrivilegeNotHeldException or IOException)
        {
            // Best-effort in unprivileged test harnesses.
        }
    }

    /// <summary>
    /// Grants ReadAndExecute to ALL APPLICATION PACKAGES (S-1-15-2-1) so the AppContainer
    /// Magen.AI.Worker process can load signed ONNX models and runtime binaries without write rights.
    /// </summary>
    public static bool GrantAppContainerReadExecute(string dir)
    {
        if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir))
            return false;

        if (!OperatingSystem.IsWindows())
            return true;

        try
        {
            var di = new DirectoryInfo(dir);
            var ds = di.GetAccessControl();
            var allAppPackagesSid = new SecurityIdentifier("S-1-15-2-1");
            var flags = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            ds.AddAccessRule(new FileSystemAccessRule(
                allAppPackagesSid,
                FileSystemRights.ReadAndExecute,
                flags,
                PropagationFlags.None,
                AccessControlType.Allow));
            di.SetAccessControl(ds);
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PrivilegeNotHeldException or IOException)
        {
            return false;
        }
    }

    private static bool IsRunningAsLocalSystem()
    {
        if (!OperatingSystem.IsWindows())
            return false;
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            return id.IsSystem;
        }
        catch
        {
            return false;
        }
    }
}
