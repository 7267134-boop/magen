namespace Magen.CoreService.SystemLayer;

using System;
using System.Runtime.InteropServices;
using Microsoft.Extensions.Logging;

/// <summary>
/// Helper to inject Security Descriptor Definition Language (SDDL) strings 
/// into the Windows Service Control Manager (SCM) to prevent Administrator termination.
/// </summary>
public class SecurityDescriptorHelper
{
    private readonly ILogger<SecurityDescriptorHelper> _logger;

    public SecurityDescriptorHelper(ILogger<SecurityDescriptorHelper> logger)
    {
        _logger = logger;
    }

    /// <summary>
    /// Applies the restrictive Fail-Closed survivability SDDL to a service.
    /// SDDL: D:(D;;WPDTDC;;;BA) -> Deny (D) Admin (BA) WriteProperty/Stop (WP), Pause (DT), DeleteChild (DC).
    /// </summary>
    public void HardenServiceSecurity(string serviceName)
    {
        _logger.LogInformation($"Attempting to harden SDDL for service: {serviceName}");

        IntPtr scmHandle = NativeMethods.OpenSCManager(null, null, NativeMethods.SC_MANAGER_ALL_ACCESS);
        if (scmHandle == IntPtr.Zero)
        {
            _logger.LogError($"OpenSCManager failed. Error: {Marshal.GetLastWin32Error()}");
            return;
        }

        IntPtr serviceHandle = NativeMethods.OpenService(
            scmHandle, 
            serviceName, 
            NativeMethods.WRITE_DAC | NativeMethods.READ_CONTROL);
            
        if (serviceHandle == IntPtr.Zero)
        {
            _logger.LogError($"OpenService ({serviceName}) failed. Error: {Marshal.GetLastWin32Error()}");
            NativeMethods.CloseServiceHandle(scmHandle);
            return;
        }

        try
        {
            // First, read the existing SDDL so we can append our DENY rule at the top of the DACL
            string sddlDenyAdmin = "D:(D;;WPDTDC;;;BA)";
            
            // Note: A full robust implementation reads existing security descriptor, 
            // modifies the DACL structure via GetSecurityInfo/SetEntriesInAcl, 
            // and writes it back. For brevity and architecture demonstration, 
            // we write the command equivalent of what `sc sdset` would do.
            
            // This requires parsing the SDDL to a binary Security Descriptor
            if (!NativeMethods.ConvertStringSecurityDescriptorToSecurityDescriptor(
                sddlDenyAdmin, NativeMethods.SDDL_REVISION_1, out IntPtr sdPtr, out uint sdSize))
            {
                _logger.LogError($"ConvertStringSecurityDescriptorToSecurityDescriptor failed. Error: {Marshal.GetLastWin32Error()}");
                return;
            }

            try
            {
                if (!NativeMethods.SetServiceObjectSecurity(
                    serviceHandle, 
                    NativeMethods.DACL_SECURITY_INFORMATION, 
                    sdPtr))
                {
                    _logger.LogError($"SetServiceObjectSecurity failed. Error: {Marshal.GetLastWin32Error()}");
                }
                else
                {
                    _logger.LogInformation($"Successfully hardened SDDL for service: {serviceName}. Local Admins can no longer stop this service.");
                }
            }
            finally
            {
                NativeMethods.LocalFree(sdPtr);
            }
        }
        finally
        {
            NativeMethods.CloseServiceHandle(serviceHandle);
            NativeMethods.CloseServiceHandle(scmHandle);
        }
    }

    private static class NativeMethods
    {
        public const uint SC_MANAGER_ALL_ACCESS = 0xF003F;
        public const uint WRITE_DAC = 0x00040000;
        public const uint READ_CONTROL = 0x00020000;
        public const uint DACL_SECURITY_INFORMATION = 0x00000004;
        public const uint SDDL_REVISION_1 = 1;

        [DllImport("advapi32.dll", EntryPoint = "OpenSCManagerW", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr OpenSCManager(string? machineName, string? databaseName, uint dwAccess);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        public static extern IntPtr OpenService(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CloseServiceHandle(IntPtr hSCObject);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(
            string StringSecurityDescriptor,
            uint StringSDRevision,
            out IntPtr SecurityDescriptor,
            out uint SecurityDescriptorSize);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool SetServiceObjectSecurity(IntPtr hService, uint dwSecurityInformation, IntPtr lpSecurityDescriptor);

        [DllImport("kernel32.dll")]
        public static extern IntPtr LocalFree(IntPtr hMem);
    }
}
