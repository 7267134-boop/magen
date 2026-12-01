namespace Magen.Interception;

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using Magen.Shared;

/// <summary>
/// Production <see cref="IProcessReputationProvider"/> backed by cache-only WinVerifyTrust
/// Authenticode + Windows Catalog verification and X.509 signer extraction (BUG-07 fix).
/// </summary>
internal sealed class AuthenticodeProcessReputationProvider : IProcessReputationProvider
{
    public static readonly AuthenticodeProcessReputationProvider Instance = new();

    public string? GetImagePath(uint pid) => ProcessAuthenticator.GetImagePath(pid);

    public bool? IsSignatureValid(string imagePath)
    {
        if (string.IsNullOrWhiteSpace(imagePath)) return null;
        try
        {
            if (!File.Exists(imagePath)) return null;
            return ProcessAuthenticator.VerifyAuthenticode(imagePath);
        }
        catch
        {
            return null; // fail-closed
        }
    }

    public string? GetSignerPublisher(string imagePath)
        => ProcessAuthenticator.GetSignerPublisher(imagePath);
}

/// <summary>
/// SOFTWARE AUTHENTICATION (Magen 2.3 — BUG-07 fix).
/// - Uses OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) + QueryFullProcessImageNameW +
///   GetProcessTimes on Windows so PPL protected processes (e.g. MsMpEng.exe) succeed
///   without PROCESS_VM_READ and at ~10x lower overhead than Process.GetProcessById.
/// - Uses WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT so
///   WinVerifyTrust NEVER blocks the network path on live CRL/OCSP network downloads.
/// - Supports Windows Catalog signatures (CryptCATAdmin* + WTD_CHOICE_CATALOG) when
///   embedded PE signature returns TRUST_E_NOSIGNATURE (fixes System32 binaries).
/// - Caches verification results per (imagePath, lastWriteTimeUtcTicks) to eliminate
///   duplicate WinVerifyTrust calls per check.
/// </summary>
internal static class ProcessAuthenticator
{
    private static readonly uint WtdUiNone = 2u;
    private static readonly uint WtdRevokeWholeChain = 1u;
    private static readonly uint WtdChoiceFile = 1u;
    private static readonly uint WtdChoiceCatalog = 2u;
    private static readonly uint WtdStateActionVerify = 1u;
    private static readonly uint WtdStateActionClose = 2u;
    private static readonly uint WtdRevocationCheckChainExcludeRoot = 0x00000080u;
    private static readonly uint WtdCacheOnlyUrlRetrieval = 0x00001000u;
    private static readonly uint TrustENoSignature = unchecked(0x800B0100u);

    private static readonly uint ProcessQueryLimitedInformation = 0x1000u;
    private static readonly int MaxVerifyCacheEntries = 4096;

    private readonly record struct FileVerifyKey(string Path, long LastWriteUtcTicks);
    private readonly record struct FileVerifyResult(bool IsValid, string? Publisher);

    private static readonly ConcurrentDictionary<FileVerifyKey, FileVerifyResult> VerifyCache = new();

    /// <summary>
    /// Returns the full executable image path for <paramref name="pid"/>, or null if exited / access denied.
    /// Uses PROCESS_QUERY_LIMITED_INFORMATION on Windows for PPL compatibility (BUG-07).
    /// </summary>
    public static string? GetImagePath(uint pid)
    {
        if (pid == 0 || pid > int.MaxValue) return null;

        if (OperatingSystem.IsWindows())
        {
            var nativePath = TryQueryFullProcessImageNameWindows(pid);
            if (!string.IsNullOrWhiteSpace(nativePath))
                return nativePath;
        }

        try
        {
            using var proc = Process.GetProcessById((int)pid);
            var exePath = proc.MainModule?.FileName;
            return string.IsNullOrWhiteSpace(exePath) ? null : exePath;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Returns the process creation time in UTC ticks for PID-reuse defense, or null if unavailable.
    /// Uses PROCESS_QUERY_LIMITED_INFORMATION + GetProcessTimes on Windows (BUG-07).
    /// </summary>
    public static long? TryGetProcessStartTimeUtcTicks(uint pid)
    {
        if (pid == 0 || pid > int.MaxValue) return null;

        if (OperatingSystem.IsWindows())
        {
            var nativeTicks = TryGetProcessStartTimeWindows(pid);
            if (nativeTicks.HasValue)
                return nativeTicks;
        }

        try
        {
            using var proc = Process.GetProcessById((int)pid);
            return proc.StartTime.ToUniversalTime().Ticks;
        }
        catch
        {
            return null;
        }
    }

    public static bool IsTrusted(int processId, IReadOnlyCollection<string>? allowedPublishers = null)
    {
        if (processId <= 0 || allowedPublishers == null || allowedPublishers.Count == 0)
            return false;

        try
        {
            var exePath = GetImagePath((uint)processId);
            if (string.IsNullOrEmpty(exePath)) return false;

            var res = VerifyAndExtractCached(exePath);
            if (!res.IsValid || string.IsNullOrWhiteSpace(res.Publisher))
                return false;

            var trimmedPublisher = res.Publisher.Trim();
            foreach (var allowed in allowedPublishers)
            {
                if (!string.IsNullOrWhiteSpace(allowed) &&
                    string.Equals(trimmedPublisher, allowed.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Extracts the Authenticode signer publisher ONLY after verifying the file's
    /// Authenticode/Catalog signature (cached per file path + mtime so WinVerifyTrust runs once).
    /// </summary>
    public static string? GetSignerPublisher(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath)) return null;
        var res = VerifyAndExtractCached(filePath);
        return res.IsValid ? res.Publisher : null;
    }

    /// <summary>True iff the file carries a valid, non-revoked Authenticode or Windows Catalog signature.</summary>
    public static bool VerifyAuthenticode(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath)) return false;
        return VerifyAndExtractCached(filePath).IsValid;
    }

    private static FileVerifyResult VerifyAndExtractCached(string filePath)
    {
        try
        {
            if (!File.Exists(filePath))
                return new FileVerifyResult(false, null);

            long mtime = File.GetLastWriteTimeUtc(filePath).Ticks;
            // INT-16: Normalize cache key path case so Windows case variations share one cache entry.
            var key = new FileVerifyKey(filePath.ToLowerInvariant(), mtime);
            if (VerifyCache.TryGetValue(key, out var cached))
                return cached;

            bool valid = VerifyAuthenticodeRaw(filePath) == 0;
            string? publisher = valid ? ExtractPublisherSafe(filePath) : null;
            var result = new FileVerifyResult(valid, publisher);

            if (VerifyCache.Count >= MaxVerifyCacheEntries)
                VerifyCache.Clear();
            VerifyCache[key] = result;
            return result;
        }
        catch
        {
            return new FileVerifyResult(false, null);
        }
    }

    private static string? ExtractPublisherSafe(string filePath)
    {
        try
        {
#pragma warning disable SYSLIB0057
            using var baseCert = X509Certificate2.CreateFromSignedFile(filePath);
#pragma warning restore SYSLIB0057
            using var cert = X509CertificateLoader.LoadCertificate(baseCert.GetRawCertData());

            var simpleName = cert.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
            if (!string.IsNullOrWhiteSpace(simpleName))
                return simpleName.Trim();

            return string.IsNullOrWhiteSpace(cert.Subject) ? null : cert.Subject.Trim();
        }
        catch
        {
            // Catalog-signed System32 binaries may not embed a PE signature;
            // if catalog verification succeeded under Windows System32, return Microsoft Windows fallback.
            // INT-08: Enforce directory-separator boundary so C:\Windows\System32_evil never matches System32.
            if (OperatingSystem.IsWindows() &&
                IsPathUnderPrefix(filePath, Environment.SystemDirectory))
            {
                return "Microsoft Windows";
            }
            return null;
        }
    }

    // ── Windows kernel32 PPL-safe process query P/Invoke ──

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, char[] lpExeName, ref uint lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessTimes(IntPtr hProcess, out long lpCreationTime, out long lpExitTime, out long lpKernelTime, out long lpUserTime);

    /// <summary>
    /// Enforces a strict directory-separator boundary on path prefix checks so sibling directories
    /// like <c>System32_evil</c> never match <c>System32</c> (INT-08).
    /// </summary>
    internal static bool IsPathUnderPrefix(string path, string prefix)
    {
        if (string.IsNullOrWhiteSpace(path) || string.IsNullOrWhiteSpace(prefix))
            return false;

        var normPath = path.Replace('/', '\\');
        var normPrefix = prefix.Replace('/', '\\');
        if (!normPath.StartsWith(normPrefix, StringComparison.OrdinalIgnoreCase))
            return false;

        if (normPrefix.EndsWith('\\'))
            return true;

        return normPath.Length == normPrefix.Length || normPath[normPrefix.Length] == '\\';
    }

    /// <summary>
    /// Queries both image path and process creation time from a SINGLE OpenProcess handle
    /// to eliminate the PID-reuse TOCTOU window between separate queries (INT-07).
    /// </summary>
    internal static bool TryGetProcessIdentityWindows(uint pid, out string? imagePath, out long? startTimeUtcTicks)
    {
        imagePath = null;
        startTimeUtcTicks = null;
        if (!OperatingSystem.IsWindows() || pid == 0 || pid > int.MaxValue)
            return false;

        IntPtr hProc = IntPtr.Zero;
        try
        {
            hProc = OpenProcess(ProcessQueryLimitedInformation, false, pid);
            if (hProc == IntPtr.Zero) return false;

            if (GetProcessTimes(hProc, out var creationFileTime, out _, out _, out _))
                startTimeUtcTicks = DateTime.FromFileTimeUtc(creationFileTime).Ticks;

            uint size = 1024;
            var buf = new char[size];
            if (QueryFullProcessImageNameW(hProc, 0, buf, ref size) && size > 0)
                imagePath = new string(buf, 0, (int)size);

            return startTimeUtcTicks.HasValue || !string.IsNullOrWhiteSpace(imagePath);
        }
        catch
        {
            return false;
        }
        finally
        {
            if (hProc != IntPtr.Zero) CloseHandle(hProc);
        }
    }

    private static string? TryQueryFullProcessImageNameWindows(uint pid)
    {
        IntPtr hProc = IntPtr.Zero;
        try
        {
            hProc = OpenProcess(ProcessQueryLimitedInformation, false, pid);
            if (hProc == IntPtr.Zero) return null;

            uint size = 1024;
            var buf = new char[size];
            if (QueryFullProcessImageNameW(hProc, 0, buf, ref size) && size > 0)
                return new string(buf, 0, (int)size);
            return null;
        }
        catch
        {
            return null;
        }
        finally
        {
            if (hProc != IntPtr.Zero) CloseHandle(hProc);
        }
    }

    private static long? TryGetProcessStartTimeWindows(uint pid)
    {
        IntPtr hProc = IntPtr.Zero;
        try
        {
            hProc = OpenProcess(ProcessQueryLimitedInformation, false, pid);
            if (hProc == IntPtr.Zero) return null;

            if (GetProcessTimes(hProc, out var creationFileTime, out _, out _, out _))
                return DateTime.FromFileTimeUtc(creationFileTime).Ticks;
            return null;
        }
        catch
        {
            return null;
        }
        finally
        {
            if (hProc != IntPtr.Zero) CloseHandle(hProc);
        }
    }

    // ── Authenticode + Windows Catalog (wintrust.dll) ──

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern uint WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, ref WINTRUST_DATA pWVTData);

    [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminAcquireContext2(
        out IntPtr phCatAdmin, IntPtr pgSubsystem, string? pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(
        IntPtr hCatAdmin, IntPtr hFile, ref uint pcbHash, byte[]? pbHash, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(
        IntPtr hCatAdmin, byte[] pbHash, uint cbHash, uint dwFlags, IntPtr phPrevCatInfo);

    [DllImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CATALOG_INFO psCatInfo, uint dwFlags);

    private static readonly Guid TrustProviderAction =
        new("00AAC56B-CD44-11D0-BC22-004049C50FB5"); // WINTRUST_ACTION_GENERIC_VERIFY_V2

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pChoice; // WINTRUST_FILE_INFO* or WINTRUST_CATALOG_INFO*
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pURLSettings;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_CATALOG_INFO
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        public string pcwszCatalogFilePath;
        public string pcwszMemberTag;
        public string pcwszMemberFilePath;
        public IntPtr hMemberFile;
        public IntPtr pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public IntPtr pcCatalogContext;
        public IntPtr hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CATALOG_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string wszCatalogFile;
    }

    internal static uint VerifyAuthenticodeRaw(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
            return TrustENoSignature;

        uint fileResult = VerifyEmbeddedFileRaw(filePath);
        if (fileResult == 0)
            return 0;

        // BUG-07 fix: fallback to Windows Catalog verification when embedded PE signature is absent.
        if (OperatingSystem.IsWindows() && fileResult == TrustENoSignature)
            return VerifyCatalogSignedRaw(filePath);

        return fileResult;
    }

    private static uint VerifyEmbeddedFileRaw(string filePath)
    {
        IntPtr fiPtr = IntPtr.Zero;
        var fiMarshaled = false;
        var wtd = default(WINTRUST_DATA);
        var stateOpened = false;

        try
        {
            var fi = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
                pcwszFilePath = filePath,
            };

            fiPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
            Marshal.StructureToPtr(fi, fiPtr, fDeleteOld: false);
            fiMarshaled = true;

            wtd = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = WtdUiNone,
                fdwRevocationChecks = WtdRevokeWholeChain,
                dwUnionChoice = WtdChoiceFile,
                pChoice = fiPtr,
                dwStateAction = WtdStateActionVerify,
                // BUG-07 fix: cache-only revocation check avoids blocking packet path on network CRL/OCSP.
                dwProvFlags = WtdCacheOnlyUrlRetrieval | WtdRevocationCheckChainExcludeRoot,
            };

            Guid actionId = TrustProviderAction;
            var result = WinVerifyTrust(IntPtr.Zero, ref actionId, ref wtd);
            stateOpened = wtd.hWVTStateData != IntPtr.Zero;
            return result;
        }
        catch
        {
            return TrustENoSignature;
        }
        finally
        {
            CloseWinVerifyTrustState(ref wtd, stateOpened);
            if (fiMarshaled) Marshal.DestroyStructure<WINTRUST_FILE_INFO>(fiPtr);
            if (fiPtr != IntPtr.Zero) Marshal.FreeHGlobal(fiPtr);
        }
    }

    private static uint VerifyCatalogSignedRaw(string filePath)
    {
        IntPtr catAdmin = IntPtr.Zero;
        IntPtr catInfo = IntPtr.Zero;
        IntPtr ciPtr = IntPtr.Zero;
        var ciMarshaled = false;
        var wtd = default(WINTRUST_DATA);
        var stateOpened = false;

        try
        {
            if (!CryptCATAdminAcquireContext2(out catAdmin, IntPtr.Zero, "SHA256", IntPtr.Zero, 0))
                return TrustENoSignature;

            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            // INT-16: Pin SafeFileHandle refcount across native catalog hash & WinVerifyTrust P/Invoke calls.
            var handleRefAdded = false;
            try
            {
                fs.SafeFileHandle.DangerousAddRef(ref handleRefAdded);
                IntPtr hFile = fs.SafeFileHandle.DangerousGetHandle();

                uint hashLen = 0;
                _ = CryptCATAdminCalcHashFromFileHandle2(catAdmin, hFile, ref hashLen, null, 0);
                if (hashLen == 0 || hashLen > 128)
                    return TrustENoSignature;

                var hash = new byte[hashLen];
                if (!CryptCATAdminCalcHashFromFileHandle2(catAdmin, hFile, ref hashLen, hash, 0))
                    return TrustENoSignature;

                catInfo = CryptCATAdminEnumCatalogFromHash(catAdmin, hash, hashLen, 0, IntPtr.Zero);
                if (catInfo == IntPtr.Zero)
                    return TrustENoSignature;

                var info = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>() };
                if (!CryptCATCatalogInfoFromContext(catInfo, ref info, 0) || string.IsNullOrWhiteSpace(info.wszCatalogFile))
                    return TrustENoSignature;

                var memberTag = Convert.ToHexString(hash, 0, (int)hashLen);
                var wci = new WINTRUST_CATALOG_INFO
                {
                    cbStruct = (uint)Marshal.SizeOf<WINTRUST_CATALOG_INFO>(),
                    pcwszCatalogFilePath = info.wszCatalogFile,
                    pcwszMemberTag = memberTag,
                    pcwszMemberFilePath = filePath,
                    hMemberFile = hFile,
                    hCatAdmin = catAdmin,
                };

                ciPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_CATALOG_INFO>());
                Marshal.StructureToPtr(wci, ciPtr, fDeleteOld: false);
                ciMarshaled = true;

                wtd = new WINTRUST_DATA
                {
                    cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                    dwUIChoice = WtdUiNone,
                    fdwRevocationChecks = WtdRevokeWholeChain,
                    dwUnionChoice = WtdChoiceCatalog,
                    pChoice = ciPtr,
                    dwStateAction = WtdStateActionVerify,
                    dwProvFlags = WtdCacheOnlyUrlRetrieval | WtdRevocationCheckChainExcludeRoot,
                };

                Guid actionId = TrustProviderAction;
                var result = WinVerifyTrust(IntPtr.Zero, ref actionId, ref wtd);
                stateOpened = wtd.hWVTStateData != IntPtr.Zero;
                return result;
            }
            finally
            {
                if (handleRefAdded) fs.SafeFileHandle.DangerousRelease();
            }
        }
        catch
        {
            return TrustENoSignature;
        }
        finally
        {
            CloseWinVerifyTrustState(ref wtd, stateOpened);
            if (ciMarshaled) Marshal.DestroyStructure<WINTRUST_CATALOG_INFO>(ciPtr);
            if (ciPtr != IntPtr.Zero) Marshal.FreeHGlobal(ciPtr);
            if (catInfo != IntPtr.Zero && catAdmin != IntPtr.Zero)
                _ = CryptCATAdminReleaseCatalogContext(catAdmin, catInfo, 0);
            if (catAdmin != IntPtr.Zero)
                _ = CryptCATAdminReleaseContext(catAdmin, 0);
        }
    }

    private static void CloseWinVerifyTrustState(ref WINTRUST_DATA wtd, bool stateOpened)
    {
        if (!stateOpened) return;
        try
        {
            wtd.dwStateAction = WtdStateActionClose;
            Guid closeActionId = TrustProviderAction;
            _ = WinVerifyTrust(IntPtr.Zero, ref closeActionId, ref wtd);
        }
        catch
        {
            // Best-effort cleanup of WinVerifyTrust state handle.
        }
    }
}
