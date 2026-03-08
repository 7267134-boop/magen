namespace Magen.Shared.SystemLayer;

using System;
using System.Runtime.InteropServices;
using Microsoft.Extensions.Logging;

/// <summary>
/// Manages Windows Service DACL (Discretionary Access Control List) manipulation via SDDL.
/// Used to prevent Administrator termination of Magen services (Phase 5 survivability)
/// and to restore DACL during safe uninstallation (Phase 6).
///
/// Shared between CoreService and WatchdogService via the Magen.Shared assembly.
/// 
/// Purpose: Enforces the Anti-Tamper mechanism by dynamically injecting an SDDL Deny ACE 
/// into the live service descriptor, breaking standard `sc stop` commands.
/// 
/// Dependencies:
///   - advapi32.dll (P/Invoke)
/// 
/// Exceptions:
///   - Catches Win32 API errors internally and logs them; does not throw.
/// </summary>
public class SecurityDescriptorHelper
{
    private readonly ILogger<SecurityDescriptorHelper> _logger;

    /// <summary>
    /// The SDDL deny ACE applied during hardening.
    /// D = Deny, WPDTDC = WriteProperty/Stop + Pause + DeleteChild, BA = Builtin Administrators.
    /// </summary>
    private const string MagenDenyAce = "(D;;WPDTDC;;;BA)";

    public SecurityDescriptorHelper(ILogger<SecurityDescriptorHelper> logger)
    {
        _logger = logger;
    }

    /// <summary>
    /// Applies the Fail-Closed survivability SDDL deny ACE to a service.
    /// Idempotent: skips insertion if the deny rule already exists.
    /// 
    /// Inputs:
    ///   - serviceName: The short name of the Windows service to harden.
    /// Side Effects: Modifies the live DACL of the target service in the SCM database.
    /// </summary>
    public void HardenServiceSecurity(string serviceName)
    {
        _logger.LogInformation("Attempting to harden SDDL for service: {Service}", serviceName);

        IntPtr scmHandle = NativeMethods.OpenSCManager(null, null, NativeMethods.SC_MANAGER_ALL_ACCESS);
        if (scmHandle == IntPtr.Zero)
        {
            _logger.LogError("OpenSCManager failed. Error: {Error}", Marshal.GetLastWin32Error());
            return;
        }

        IntPtr serviceHandle = NativeMethods.OpenService(
            scmHandle, serviceName, NativeMethods.WRITE_DAC | NativeMethods.READ_CONTROL);
            
        if (serviceHandle == IntPtr.Zero)
        {
            _logger.LogError("OpenService ({Service}) failed. Error: {Error}", serviceName, Marshal.GetLastWin32Error());
            NativeMethods.CloseServiceHandle(scmHandle);
            return;
        }

        try
        {
            string? currentSddl = ReadServiceSddl(serviceHandle);
            if (currentSddl == null) return;

            // Idempotency guard — skip if already hardened
            if (currentSddl.Contains(MagenDenyAce))
            {
                _logger.LogInformation("SDDL for {Service} already contains deny rule. Skipping.", serviceName);
                return;
            }

            // Insert deny ACE before the first existing ACE in the DACL
            string newSddl = MergeDenyAce(currentSddl);
            ApplyServiceSddl(serviceHandle, newSddl);

            _logger.LogInformation("Successfully hardened SDDL for service: {Service}", serviceName);
        }
        finally
        {
            NativeMethods.CloseServiceHandle(serviceHandle);
            NativeMethods.CloseServiceHandle(scmHandle);
        }
    }

    /// <summary>
    /// Restores the service DACL by removing the Magen deny ACE.
    /// Called during safe uninstallation (Phase 6).
    /// 
    /// Inputs:
    ///   - serviceName: The short name of the Windows service to restore.
    /// Side Effects: Modifies the live DACL to remove the Anti-Tamper blocks.
    /// </summary>
    public void RestoreServiceSecurity(string serviceName)
    {
        _logger.LogInformation("Restoring SDDL for service: {Service}...", serviceName);
        
        IntPtr scmHandle = NativeMethods.OpenSCManager(null, null, NativeMethods.SC_MANAGER_ALL_ACCESS);
        if (scmHandle == IntPtr.Zero)
        {
            _logger.LogError("Failed to open SCM for SDDL restore. Error: {Error}", Marshal.GetLastWin32Error());
            return;
        }

        IntPtr serviceHandle = NativeMethods.OpenService(scmHandle, serviceName, NativeMethods.WRITE_DAC | NativeMethods.READ_CONTROL);
        if (serviceHandle == IntPtr.Zero)
        {
            _logger.LogError("Failed to open service '{Service}' for SDDL restore. Error: {Error}", serviceName, Marshal.GetLastWin32Error());
            NativeMethods.CloseServiceHandle(scmHandle);
            return;
        }

        try
        {
            string? currentSddl = ReadServiceSddl(serviceHandle);
            if (currentSddl == null) return;

            string restoredSddl = currentSddl.Replace(MagenDenyAce, "");
            if (restoredSddl == currentSddl)
            {
                _logger.LogInformation("No Magen deny ACE found in SDDL for {Service}. Nothing to restore.", serviceName);
                return;
            }

            ApplyServiceSddl(serviceHandle, restoredSddl);
            _logger.LogInformation("Successfully restored SDDL for service: {Service}", serviceName);
        }
        finally
        {
            NativeMethods.CloseServiceHandle(serviceHandle);
            NativeMethods.CloseServiceHandle(scmHandle);
        }
    }

    // ─── Private helpers ───

    private string MergeDenyAce(string currentSddl)
    {
        int insertionIndex = currentSddl.IndexOf('(');
        if (insertionIndex != -1)
            return currentSddl.Insert(insertionIndex, MagenDenyAce);
        if (currentSddl.StartsWith("D:"))
            return currentSddl + MagenDenyAce;
        return "D:" + MagenDenyAce + currentSddl;
    }

    private string? ReadServiceSddl(IntPtr serviceHandle)
    {
        NativeMethods.QueryServiceObjectSecurity(
            serviceHandle, NativeMethods.DACL_SECURITY_INFORMATION, IntPtr.Zero, 0, out uint bytesNeeded);
        if (Marshal.GetLastWin32Error() != NativeMethods.ERROR_INSUFFICIENT_BUFFER)
        {
            _logger.LogError("QueryServiceObjectSecurity (size probe) failed.");
            return null;
        }

        IntPtr sdPtr = Marshal.AllocHGlobal((int)bytesNeeded);
        try
        {
            if (!NativeMethods.QueryServiceObjectSecurity(
                serviceHandle, NativeMethods.DACL_SECURITY_INFORMATION, sdPtr, bytesNeeded, out bytesNeeded))
            {
                _logger.LogError("QueryServiceObjectSecurity failed. Error: {Error}", Marshal.GetLastWin32Error());
                return null;
            }

            if (!NativeMethods.ConvertSecurityDescriptorToStringSecurityDescriptor(
                sdPtr, NativeMethods.SDDL_REVISION_1, NativeMethods.DACL_SECURITY_INFORMATION,
                out IntPtr stringSdPtr, out _))
            {
                _logger.LogError("ConvertSecurityDescriptorToStringSD failed. Error: {Error}", Marshal.GetLastWin32Error());
                return null;
            }

            string? sddl = Marshal.PtrToStringUni(stringSdPtr);
            NativeMethods.LocalFree(stringSdPtr);

            if (string.IsNullOrEmpty(sddl))
            {
                _logger.LogError("Current SDDL string is empty.");
                return null;
            }

            return sddl;
        }
        finally
        {
            Marshal.FreeHGlobal(sdPtr);
        }
    }

    private void ApplyServiceSddl(IntPtr serviceHandle, string sddl)
    {
        if (!NativeMethods.ConvertStringSecurityDescriptorToSecurityDescriptor(
            sddl, NativeMethods.SDDL_REVISION_1, out IntPtr newSdPtr, out _))
        {
            _logger.LogError("ConvertStringSDToSecurityDescriptor failed. Error: {Error}", Marshal.GetLastWin32Error());
            return;
        }

        try
        {
            if (!NativeMethods.SetServiceObjectSecurity(serviceHandle, NativeMethods.DACL_SECURITY_INFORMATION, newSdPtr))
                _logger.LogError("SetServiceObjectSecurity failed. Error: {Error}", Marshal.GetLastWin32Error());
        }
        finally
        {
            NativeMethods.LocalFree(newSdPtr);
        }
    }

    // ─── P/Invoke ───

    private static class NativeMethods
    {
        public const uint SC_MANAGER_ALL_ACCESS = 0xF003F;
        public const uint WRITE_DAC = 0x00040000;
        public const uint READ_CONTROL = 0x00020000;
        public const uint DACL_SECURITY_INFORMATION = 0x00000004;
        public const uint SDDL_REVISION_1 = 1;
        public const int ERROR_INSUFFICIENT_BUFFER = 122;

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
            string StringSecurityDescriptor, uint StringSDRevision,
            out IntPtr SecurityDescriptor, out uint SecurityDescriptorSize);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool ConvertSecurityDescriptorToStringSecurityDescriptor(
            IntPtr SecurityDescriptor, uint RequestedStringSDRevision, uint SecurityInformation,
            out IntPtr StringSecurityDescriptor, out uint StringSecurityDescriptorLen);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool QueryServiceObjectSecurity(
            IntPtr hService, uint dwSecurityInformation, IntPtr lpSecurityDescriptor,
            uint cbBufSize, out uint pcbBytesNeeded);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool SetServiceObjectSecurity(IntPtr hService, uint dwSecurityInformation, IntPtr lpSecurityDescriptor);

        [DllImport("kernel32.dll")]
        public static extern IntPtr LocalFree(IntPtr hMem);
    }
}
