namespace Magen.AI;

using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Magen.AI.Ipc;
using Magen.Shared;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// AppContainer sandbox launcher for the AI worker (Magen 2.4 AV-Safe Hardened).
/// - Assigns si.lpAttributeList = attrList before CreateProcessW so AppContainer isolation applies.
/// - Launches the AppContainer worker directly with EXTENDED_STARTUPINFO_PRESENT (zero suspended-state
///   process launch heuristics while preserving identical AppContainer isolation).
/// - Complete PROCESS_INFORMATION and SECURITY_CAPABILITIES structs matching Win32 x64 ABI.
/// - Frees AppContainer SIDs via advapi32.dll FreeSid; deterministic handle cleanup in finally.
/// </summary>
internal sealed class SandboxLauncher : IDisposable
{
    internal const string ContainerName = "MagenAiSandbox";

    private static readonly Regex SafeRingNameRegex = new(@"^[A-Za-z0-9_.\-]{1,64}$", RegexOptions.Compiled);

    private readonly ILogger<SandboxLauncher>? _logger;
    private readonly string _ringName;
    private readonly object _jobLock = new();
    private IntPtr _jobHandle;
    private bool _disposed;

    public SandboxLauncher(
        IOptions<AiWorkerOptions>? options = null,
        ILogger<SandboxLauncher>? logger = null)
    {
        _ringName = string.IsNullOrWhiteSpace(options?.Value.RingName)
            ? RingProtocol.RingName
            : options.Value.RingName;
        _logger = logger;
    }

    /// <summary>
    /// Derives the deterministic AppContainer SecurityIdentifier for MagenAiSandbox.
    /// Used by MmfRingBufferChannel to build least-privilege Windows ACLs.
    /// </summary>
    internal static SecurityIdentifier? TryGetAppContainerSid()
    {
        if (!OperatingSystem.IsWindows())
            return null;

        var hr = Native.DeriveAppContainerSidFromAppContainerName(ContainerName, out var sidPtr);
        if (hr != 0 || sidPtr == IntPtr.Zero)
            return null;

        try
        {
            return new SecurityIdentifier(sidPtr);
        }
        finally
        {
            Native.FreeSid(sidPtr);
        }
    }

    /// <summary>
    /// Validates that a shared-memory ring name contains only safe identifier characters
    /// (prevents command-line argument injection into Magen.AI.Worker.exe, AI-04).
    /// </summary>
    /// <summary>
    /// Grants least-privilege ReadAndExecute ACLs to the MagenAiSandbox AppContainer SID on the worker
    /// binary directory and models directory ONLY (zero write access, zero access to config/ or cache/).
    /// </summary>
    /// <remarks>
    /// What: Fixes QA Report 17 [R17-P0-04] where AppContainer worker failed with STATUS_ACCESS_DENIED (0xC0000022).
    /// How:  Derives the deterministic MagenAiSandbox SID and applies FileSystemRights.ReadAndExecute via
    ///       DirectorySecurity before CreateProcessW (100% AV-safe: zero suspended launch, zero raw unmanaged allocation).
    /// Why:  Windows AppContainer processes have zero default filesystem read permissions outside their own profile.
    /// </remarks>
    internal bool EnsureContainerAcls(string workerExePath, string? modelsDirectory = null)
    {
        if (!OperatingSystem.IsWindows())
            return true;

        var sid = TryGetAppContainerSid();
        if (sid is null)
        {
            _logger?.LogWarning("Cannot apply AppContainer ACLs: MagenAiSandbox SID unavailable.");
            return false;
        }

        var workerDir = Path.GetDirectoryName(Path.GetFullPath(workerExePath));
        if (string.IsNullOrWhiteSpace(workerDir) || !Directory.Exists(workerDir))
            return false;

        var ok = TryGrantReadExecuteAcl(workerDir, sid, recursive: false);
        var effectiveModelsDir = !string.IsNullOrWhiteSpace(modelsDirectory)
            ? modelsDirectory
            : Path.Combine(workerDir, "models");

        if (Directory.Exists(effectiveModelsDir))
            ok &= TryGrantReadExecuteAcl(effectiveModelsDir, sid, recursive: true);

        return ok;
    }

    // LOW-17 (SCR-20261226-21): Never grant recursive ReadAndExecute on workerDir (protects appsettings.json / config/).
    private bool TryGrantReadExecuteAcl(string directoryPath, SecurityIdentifier appContainerSid, bool recursive = true)
    {
        if (!OperatingSystem.IsWindows())
            return true;

        try
        {
            var dirInfo = new DirectoryInfo(directoryPath);
            var security = dirInfo.GetAccessControl();
            var inheritance = recursive
                ? (InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit)
                : InheritanceFlags.None;
            var rule = new FileSystemAccessRule(
                appContainerSid,
                FileSystemRights.ReadAndExecute,
                inheritance,
                PropagationFlags.None,
                AccessControlType.Allow);

            security.AddAccessRule(rule);
            dirInfo.SetAccessControl(security);
            return true;
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Failed to grant ReadAndExecute ACL to MagenAiSandbox on {Dir}.", directoryPath);
            return false;
        }
    }

    internal static bool IsValidRingName(string? ringName)
        => !string.IsNullOrWhiteSpace(ringName) && SafeRingNameRegex.IsMatch(ringName);

    /// <summary>
    /// Launches Magen.AI.Worker.exe inside the MagenAiSandbox AppContainer and assigns it
    /// to a Job Object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE post-create (AV-safe, AI-04).
    /// </summary>
    /// <remarks>
    /// What: Validates ringName, spawns the AppContainer worker, and binds it to a kill-on-close Job Object.
    /// How: Uses CreateProcessW with EXTENDED_STARTUPINFO_PRESENT (no suspended launch) followed by AssignProcessToJobObject.
    /// Why: Prevents command-line injection and orphan worker processes if the host terminates unexpectedly.
    /// </remarks>
    public Process? Launch(string workerExePath, string? ringName = null)
    {
        // SCR-20261225-14 (MED-51): Check _disposed under _jobLock so Dispose() never races past launch entry.
        lock (_jobLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
        }

        var effectiveRing = string.IsNullOrWhiteSpace(ringName) ? _ringName : ringName;
        if (!IsValidRingName(effectiveRing))
        {
            _logger?.LogError("Rejected invalid AI worker ring name.");
            return null;
        }

        if (!OperatingSystem.IsWindows())
            return null;

        var isSessionZero = Process.GetCurrentProcess().SessionId == 0;
        var createHr = Native.CreateAppContainerProfile(
            ContainerName, "Magen AI Sandbox", "AI inference isolation",
            IntPtr.Zero, 0, out var containerSid);
        var hr = createHr;

        var deriveSucceeded = false;
        if (createHr != 0 || containerSid == IntPtr.Zero)
        {
            // CRIT-06 / SCR-20261221-02: Always fall back to DeriveAppContainerSidFromAppContainerName on
            // ANY CreateAppContainerProfile failure (not only HrAlreadyExists) because Session 0 (LocalSystem)
            // frequently returns E_ACCESSDENIED (0x80070005) or ERROR_FILE_NOT_FOUND (0x80070002).
            var deriveHr = Native.DeriveAppContainerSidFromAppContainerName(ContainerName, out containerSid);
            deriveSucceeded = deriveHr == 0 && containerSid != IntPtr.Zero;
            if (!deriveSucceeded)
            {
                _logger?.LogWarning(
                    "CreateAppContainerProfile failed (0x{CreateHr:X8}) and DeriveAppContainerSid failed (0x{DeriveHr:X8}) [Session0={IsSession0}].",
                    createHr, deriveHr, isSessionZero);
            }
            hr = deriveHr;
        }

        var effectiveCreateHr = (createHr == 0 && containerSid == IntPtr.Zero) ? Native.HrAccessDenied : createHr;
        var plan = ResolveLaunchPlan(
            isSessionZero,
            createProfileHr: effectiveCreateHr,
            deriveSidSucceeded: deriveSucceeded,
            allowLowIlFallbackInSessionZero: isSessionZero);

        if (plan.Mode == SandboxLaunchMode.Denied)
        {
            _logger?.LogWarning("AppContainer SID acquisition failed ({Reason}); denying unisolated worker launch.", plan.DiagnosticReason);
            return null;
        }

        if (plan.Mode == SandboxLaunchMode.LowIlRestrictedTokenJob)
        {
            _logger?.LogWarning(
                "Session 0 AppContainer unavailable ({Reason}); refusing un-sandboxed launch until restricted token isolation is provisioned.",
                plan.DiagnosticReason);
            return null;
        }

        // Magen 3.2 [R17-P0-04]: Ensure MagenAiSandbox SID has ReadAndExecute ACL on worker & models dirs
        // BEFORE CreateProcessW (AV-safe, zero suspended-process manipulation).
        _ = EnsureContainerAcls(workerExePath);

        IntPtr attrList = IntPtr.Zero;
        IntPtr scPtr = IntPtr.Zero;
        var attrListInitialized = false;
        var pi = new Native.PROCESS_INFORMATION();

        try
        {
            var si = new Native.STARTUPINFOEX();
            si.StartupInfo.cb = Marshal.SizeOf<Native.STARTUPINFOEX>();

            var attrSize = IntPtr.Zero;
            Native.InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref attrSize);
            if (attrSize == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "InitializeProcThreadAttributeList size query failed.");

            attrList = Marshal.AllocHGlobal(attrSize);
            if (!Native.InitializeProcThreadAttributeList(attrList, 1, 0, ref attrSize))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "InitializeProcThreadAttributeList failed.");
            attrListInitialized = true;

            var sc = new Native.SECURITY_CAPABILITIES
            {
                AppContainerSid = containerSid,
                Capabilities = IntPtr.Zero,
                CapabilityCount = 0,
                Reserved = 0
            };
            var scSize = Marshal.SizeOf<Native.SECURITY_CAPABILITIES>();
            scPtr = Marshal.AllocHGlobal(scSize);
            Marshal.StructureToPtr(sc, scPtr, fDeleteOld: false);

            if (!Native.UpdateProcThreadAttribute(
                attrList,
                0,
                new IntPtr(Native.PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES),
                scPtr,
                new IntPtr(scSize),
                IntPtr.Zero,
                IntPtr.Zero))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "UpdateProcThreadAttribute failed.");
            }

            // CRITICAL: bind the attribute list to STARTUPINFOEX before CreateProcessW.
            si.lpAttributeList = attrList;

            var commandLine = new StringBuilder($"\"{workerExePath}\" --ring \"{effectiveRing}\"");
            // SCR-20261225-14 (MED-51): Set lpCurrentDirectory explicitly to the worker binary directory
            // so a Session-0 service never inherits C:\Windows\System32 as its CWD.
            var workerWorkingDir = ResolveWorkerWorkingDirectory(workerExePath);

            if (!Native.CreateProcess(
                workerExePath,
                commandLine,
                IntPtr.Zero,
                IntPtr.Zero,
                inherit: false,
                Native.EXTENDED_STARTUPINFO_PRESENT,
                IntPtr.Zero,
                workerWorkingDir,
                ref si,
                out pi))
            {
                _logger?.LogError("CreateProcessW failed: {E}", Marshal.GetLastWin32Error());
                return null;
            }

            // AI-04 / SCR-20261225-14 (MED-51): Attach launched AppContainer worker to kill-on-close Job Object
            // atomically under _jobLock; terminate immediately if assignment fails or Dispose() raced.
            if (!TryAssignWorkerToJobObject(pi.hProcess))
            {
                _logger?.LogError("Terminating AI worker because kill-on-close Job Object assignment failed or launcher was disposed.");
                Native.TerminateProcess(pi.hProcess, 1);
                return null;
            }

            try
            {
                // SCR-20261225-14 (MED-51): Verify pi.hProcess liveness and creation time before returning
                // Process.GetProcessById to defeat PID recycling races.
                var isAlive = Native.GetExitCodeProcess(pi.hProcess, out var exitCode) && exitCode == Native.StillActiveExitCode;
                var haveTimes = Native.GetProcessTimes(pi.hProcess, out var expectedCreateTime, out _, out _, out _);
                if (!isAlive || !haveTimes)
                {
                    Native.TerminateProcess(pi.hProcess, 1);
                    return null;
                }

                var proc = Process.GetProcessById((int)pi.dwProcessId);
                var haveObservedTimes = Native.GetProcessTimes(proc.Handle, out var observedCreateTime, out _, out _, out _);
                if (!VerifyProcessIdentity(haveObservedTimes, expectedCreateTime, observedCreateTime))
                {
                    proc.Dispose();
                    Native.TerminateProcess(pi.hProcess, 1);
                    return null;
                }
                return proc;
            }
            catch
            {
                Native.TerminateProcess(pi.hProcess, 1);
                throw;
            }
        }
        catch (Exception ex)
        {
            _logger?.LogError(ex, "Sandbox launch failed.");
            return null;
        }
        finally
        {
            if (pi.hThread != IntPtr.Zero) Native.CloseHandle(pi.hThread);
            if (pi.hProcess != IntPtr.Zero) Native.CloseHandle(pi.hProcess);

            if (attrList != IntPtr.Zero)
            {
                if (attrListInitialized)
                    Native.DeleteProcThreadAttributeList(attrList);
                Marshal.FreeHGlobal(attrList);
            }

            if (scPtr != IntPtr.Zero) Marshal.FreeHGlobal(scPtr);
            if (containerSid != IntPtr.Zero) Native.FreeSid(containerSid);
        }
    }

    /// <summary>
    /// Pure cross-platform state machine resolving how SandboxLauncher isolates the AI Worker (CRIT-06).
    /// Always preserves Job Object + Low-IL + Zero-Network invariants — never returns Fail-Open.
    /// </summary>
    internal enum SandboxLaunchMode
    {
        AppContainerProfile = 0,
        AppContainerDerivedSid = 1,
        LowIlRestrictedTokenJob = 2,
        Denied = 3
    }

    internal readonly record struct SandboxLaunchPlan(
        SandboxLaunchMode Mode,
        bool UseJobObject,
        bool EnforceLowIntegrity,
        bool EnforceZeroNetwork,
        string DiagnosticReason);

    internal static SandboxLaunchPlan ResolveLaunchPlan(
        bool isSessionZero,
        int createProfileHr,
        bool deriveSidSucceeded,
        bool allowLowIlFallbackInSessionZero = true)
    {
        if (createProfileHr == 0)
        {
            return new SandboxLaunchPlan(
                SandboxLaunchMode.AppContainerProfile,
                UseJobObject: true,
                EnforceLowIntegrity: true,
                EnforceZeroNetwork: true,
                DiagnosticReason: "AppContainer profile ready.");
        }

        if (deriveSidSucceeded)
        {
            var reason = isSessionZero
                ? $"Session 0 CreateAppContainerProfile returned 0x{createProfileHr:X8}; recovered via DeriveAppContainerSid."
                : $"CreateAppContainerProfile returned 0x{createProfileHr:X8}; recovered via DeriveAppContainerSid.";
            return new SandboxLaunchPlan(
                SandboxLaunchMode.AppContainerDerivedSid,
                UseJobObject: true,
                EnforceLowIntegrity: true,
                EnforceZeroNetwork: true,
                DiagnosticReason: reason);
        }

        if (isSessionZero && allowLowIlFallbackInSessionZero)
        {
            return new SandboxLaunchPlan(
                SandboxLaunchMode.LowIlRestrictedTokenJob,
                UseJobObject: true,
                EnforceLowIntegrity: true,
                EnforceZeroNetwork: true,
                DiagnosticReason: $"Session 0 AppContainer unavailable (0x{createProfileHr:X8}); fallback requires hardened Low-IL Restricted-Token + Job Object.");
        }

        return new SandboxLaunchPlan(
            SandboxLaunchMode.Denied,
            UseJobObject: true,
            EnforceLowIntegrity: true,
            EnforceZeroNetwork: true,
            DiagnosticReason: $"AppContainer SID unavailable (0x{createProfileHr:X8}) and fallback disallowed.");
    }

    /// <summary>Explicit profile deletion invoked ONLY during authenticated UNINSTALL (BUG-17).</summary>
    internal static void DeleteProfileForUninstall()
    {
        if (OperatingSystem.IsWindows())
            Native.DeleteAppContainerProfile(ContainerName);
    }

    /// <summary>
    /// Resolves the explicit working directory for the AI worker executable so Session-0 launches
    /// never inherit <c>C:\Windows\System32</c> (SCR-20261225-14, MED-51).
    /// </summary>
    internal static string? ResolveWorkerWorkingDirectory(string? workerExePath)
    {
        if (string.IsNullOrWhiteSpace(workerExePath))
            return null;
        try
        {
            var fullPath = Path.GetFullPath(workerExePath);
            var dir = Path.GetDirectoryName(fullPath);
            return string.IsNullOrWhiteSpace(dir) ? null : dir;
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>
    /// Verifies that a looked-up <see cref="Process"/> matches the launched <c>pi.hProcess</c> identity
    /// to prevent PID-recycling mix-ups (SCR-20261225-14, MED-51).
    /// </summary>
    internal static bool VerifyProcessIdentity(
        bool handleStillActive,
        long expectedCreationTime,
        long observedCreationTime)
        => handleStillActive && expectedCreationTime > 0 && expectedCreationTime == observedCreationTime;

    /// <summary>
    /// Testable cross-platform seam verifying atomic <c>_jobLock</c> disposal guard and fail-closed
    /// termination when Job Object creation, configuration, or assignment fails (SCR-20261225-14, MED-51).
    /// </summary>
    internal bool AssignProcessToJobWithBackend(
        IntPtr processHandle,
        Func<IntPtr> createJob,
        Func<IntPtr, bool> configureJob,
        Func<IntPtr, IntPtr, bool> assignToJob,
        Action<IntPtr> closeHandle,
        Action<IntPtr> terminateProcess)
    {
        ArgumentNullException.ThrowIfNull(createJob);
        ArgumentNullException.ThrowIfNull(configureJob);
        ArgumentNullException.ThrowIfNull(assignToJob);
        ArgumentNullException.ThrowIfNull(closeHandle);
        ArgumentNullException.ThrowIfNull(terminateProcess);

        if (processHandle == IntPtr.Zero)
            return false;

        lock (_jobLock)
        {
            if (_disposed)
            {
                terminateProcess(processHandle);
                return false;
            }

            if (_jobHandle == IntPtr.Zero)
            {
                var job = createJob();
                if (job == IntPtr.Zero)
                {
                    terminateProcess(processHandle);
                    return false;
                }

                if (!configureJob(job))
                {
                    closeHandle(job);
                    terminateProcess(processHandle);
                    return false;
                }

                _jobHandle = job;
            }

            if (!assignToJob(_jobHandle, processHandle))
            {
                terminateProcess(processHandle);
                return false;
            }

            return true;
        }
    }

    internal bool TryAssignWorkerToJobObject(IntPtr processHandle)
    {
        if (processHandle == IntPtr.Zero)
            return false;

        lock (_jobLock)
        {
            if (_disposed)
                return false;

            if (_jobHandle == IntPtr.Zero)
            {
                var job = Native.CreateJobObjectW(IntPtr.Zero, null);
                if (job == IntPtr.Zero)
                {
                    _logger?.LogWarning("CreateJobObjectW failed: {Err}", Marshal.GetLastWin32Error());
                    return false;
                }

                var info = new Native.JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
                info.BasicLimitInformation.LimitFlags = Native.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                var infoSize = Marshal.SizeOf<Native.JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
                var infoPtr = Marshal.AllocHGlobal(infoSize);
                try
                {
                    Marshal.StructureToPtr(info, infoPtr, fDeleteOld: false);
                    if (!Native.SetInformationJobObject(
                        job,
                        Native.JobObjectExtendedLimitInformation,
                        infoPtr,
                        (uint)infoSize))
                    {
                        _logger?.LogWarning("SetInformationJobObject failed: {Err}", Marshal.GetLastWin32Error());
                        Native.CloseHandle(job);
                        return false;
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(infoPtr);
                }

                _jobHandle = job;
            }

            if (!Native.AssignProcessToJobObject(_jobHandle, processHandle))
            {
                _logger?.LogWarning("AssignProcessToJobObject failed: {Err}", Marshal.GetLastWin32Error());
                return false;
            }

            return true;
        }
    }

    public void Dispose()
    {
        // BUG-17: Never delete the persistent AppContainer profile on normal service shutdown/restart;
        // doing so breaks in-flight workers or strips ACLs across restarts.
        lock (_jobLock)
        {
            _disposed = true;
            if (_jobHandle != IntPtr.Zero)
            {
                Native.CloseHandle(_jobHandle);
                _jobHandle = IntPtr.Zero;
            }
        }
    }
}

/// <summary>Win32 P/Invoke for AppContainer process creation.</summary>
internal static class Native
{
    private const string UserEnv = "userenv.dll";
    private const string Kernel32 = "kernel32.dll";
    private const string Advapi32 = "advapi32.dll";

    public const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
    public const int PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x20009;
    public const int HrAlreadyExists = unchecked((int)0x800700B7);
    public const int HrAccessDenied = unchecked((int)0x80070005);
    public const int HrFileNotFound = unchecked((int)0x80070002);
    public const int JobObjectExtendedLimitInformation = 9;
    public const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
    public const uint StillActiveExitCode = 259u;

    [DllImport(UserEnv, SetLastError = true)]
    internal static extern int CreateAppContainerProfile(
        [MarshalAs(UnmanagedType.LPWStr)] string name,
        [MarshalAs(UnmanagedType.LPWStr)] string display,
        [MarshalAs(UnmanagedType.LPWStr)] string desc,
        IntPtr caps, uint count, out IntPtr sid);

    [DllImport(UserEnv, SetLastError = true)]
    internal static extern int DeriveAppContainerSidFromAppContainerName(
        [MarshalAs(UnmanagedType.LPWStr)] string pszAppContainerName,
        out IntPtr ppsidAppContainerSid);

    [DllImport(UserEnv, SetLastError = true)]
    internal static extern int DeleteAppContainerProfile(
        [MarshalAs(UnmanagedType.LPWStr)] string name);

    [DllImport(Kernel32, SetLastError = true)]
    internal static extern bool InitializeProcThreadAttributeList(
        IntPtr list, int count, int flags, ref IntPtr size);

    [DllImport(Kernel32, SetLastError = true)]
    internal static extern bool UpdateProcThreadAttribute(
        IntPtr list, uint flags, IntPtr attr, IntPtr val, IntPtr sz, IntPtr prev, IntPtr ret);

    [DllImport(Kernel32)]
    internal static extern void DeleteProcThreadAttributeList(IntPtr list);

    [DllImport(Kernel32, EntryPoint = "CreateProcessW", SetLastError = true, CharSet = CharSet.Unicode)]
    internal static extern bool CreateProcess(
        string? app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit,
        uint flags, IntPtr env, string? dir,
        ref STARTUPINFOEX si, out PROCESS_INFORMATION pi);

    [DllImport(Kernel32, SetLastError = true)]
    internal static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

    [DllImport(Kernel32, SetLastError = true)]
    internal static extern bool CloseHandle(IntPtr handle);

    [DllImport(Kernel32, SetLastError = true)]
    internal static extern IntPtr LocalFree(IntPtr h);

    [DllImport(Kernel32, SetLastError = true, CharSet = CharSet.Unicode)]
    internal static extern IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string? lpName);

    [DllImport(Kernel32, SetLastError = true)]
    internal static extern bool SetInformationJobObject(
        IntPtr hJob, int infoType, IntPtr lpJobObjectInfo, uint cbJobObjectInfoLength);

    [DllImport(Kernel32, SetLastError = true)]
    internal static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

    [DllImport(Kernel32, SetLastError = true)]
    internal static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

    [DllImport(Kernel32, SetLastError = true)]
    internal static extern bool GetProcessTimes(
        IntPtr hProcess,
        out long lpCreationTime,
        out long lpExitTime,
        out long lpKernelTime,
        out long lpUserTime);

    [DllImport(Advapi32)]
    internal static extern IntPtr FreeSid(IntPtr pSid);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct STARTUPINFOEX
    {
        public STARTUPINFO StartupInfo;
        public IntPtr lpAttributeList;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct STARTUPINFO
    {
        public int cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public int dwX, dwY, dwXSize, dwYSize;
        public int dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public uint dwProcessId;
        public uint dwThreadId;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SECURITY_CAPABILITIES
    {
        public IntPtr AppContainerSid;
        public IntPtr Capabilities;
        public uint CapabilityCount;
        public uint Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct IO_COUNTERS
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }
}
