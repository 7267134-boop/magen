namespace Magen.Interception;

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using Microsoft.Win32.SafeHandles;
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
    private static readonly string CodeSigningEkuOid = "1.3.6.1.5.5.7.3.3";
    private static readonly string WindowsSystemComponentEkuOid = "1.3.6.1.4.1.311.10.3.6";
    private static readonly string SubjectCommonNameOid = "2.5.4.3";

    // Known Microsoft Root CA SHA-256 / SHA-1 thumbprints for anti-spoofing chain validation (SCR-20261225-13, MED-38).
    private static readonly HashSet<string> TrustedMicrosoftRootThumbprints = new(StringComparer.OrdinalIgnoreCase)
    {
        // Microsoft Root Certificate Authority 2010 (SHA-256 / SHA-1)
        "DF545BF919A2439C36983B54CDFC903DFA4F37D3996D8D84B4C31EEC6F3C163E",
        "3B1EFD3A66EA28B16697394703A72CA340A05BD5",
        // Microsoft Root Certificate Authority 2011 (SHA-256 / SHA-1)
        "2796BAE63F1801E277261BA0D77770028F20EEE4",
        "8F43288AD272F3103B6FB1428485EA3014C0BCFE",
        // Microsoft Root Authority (legacy SHA-1)
        "A43489159A520F0D93D032CCAF37E7FE20A8B419",
        // Microsoft Code Verification Root (SHA-1)
        "8FBE4D070EF8AB1BCCAF2A9D5CCAE7282A2C66B3",
    };

    // What/How/Why (SCR-20261225-13, MED-37):
    // Key cache by (normalizedPath, fileLength, contentSha256Hex) instead of LastWriteTimeUtc so timestomping
    // attacks cannot reuse a cached IsValid=true verdict, and evict bounded FIFO batches instead of Clear().
    internal readonly record struct FileVerifyKey(string NormalizedPath, long FileLength, string ContentSha256Hex);
    internal readonly record struct FileVerifyResult(bool IsValid, string? Publisher);

    private static readonly ConcurrentDictionary<FileVerifyKey, FileVerifyResult> VerifyCache = new();
    private static readonly ConcurrentQueue<FileVerifyKey> VerifyCacheOrder = new();
    private static int _verifyCacheEvicting;

    internal static int VerifyCacheCount => VerifyCache.Count;

    internal static void ClearVerifyCacheForTesting()
    {
        VerifyCache.Clear();
        while (VerifyCacheOrder.TryDequeue(out _)) { }
    }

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

    internal static bool TryComputeFileVerifyKey(FileStream fs, string filePath, out FileVerifyKey key)
    {
        key = default;
        try
        {
            long length = fs.Length;
            fs.Position = 0;
            byte[] hash = SHA256.HashData(fs);
            fs.Position = 0;
            key = new FileVerifyKey(filePath.ToLowerInvariant(), length, Convert.ToHexString(hash));
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static void StoreVerifyCacheBounded(in FileVerifyKey key, in FileVerifyResult result)
    {
        if (VerifyCache.Count >= MaxVerifyCacheEntries)
            EvictVerifyCacheBatch();

        if (VerifyCache.TryAdd(key, result))
            VerifyCacheOrder.Enqueue(key);
        else
            VerifyCache[key] = result;
    }

    private static void EvictVerifyCacheBatch()
    {
        if (Interlocked.CompareExchange(ref _verifyCacheEvicting, 1, 0) != 0)
            return;
        try
        {
            int targetRemove = Math.Max(1, MaxVerifyCacheEntries / 10);
            int removed = 0;
            while (removed < targetRemove && VerifyCacheOrder.TryDequeue(out var oldKey))
            {
                if (VerifyCache.TryRemove(oldKey, out _))
                    removed++;
            }
            if (VerifyCache.Count >= MaxVerifyCacheEntries)
            {
                foreach (var kv in VerifyCache)
                {
                    if (removed >= targetRemove) break;
                    if (VerifyCache.TryRemove(new KeyValuePair<FileVerifyKey, FileVerifyResult>(kv.Key, kv.Value)))
                        removed++;
                }
            }
        }
        finally
        {
            Volatile.Write(ref _verifyCacheEvicting, 0);
        }
    }

    internal static (bool IsValid, string? Publisher) VerifyAndExtractForTesting(
        string filePath,
        Func<string, FileVerifyKey, (bool IsValid, string? Publisher)> customVerifier)
    {
        ArgumentNullException.ThrowIfNull(customVerifier);
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            return (false, null);

        using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (!TryComputeFileVerifyKey(fs, filePath, out var key))
            return (false, null);

        if (VerifyCache.TryGetValue(key, out var cached))
            return (cached.IsValid, cached.Publisher);

        var (valid, publisher) = customVerifier(filePath, key);
        StoreVerifyCacheBounded(in key, new FileVerifyResult(valid, publisher));
        return (valid, publisher);
    }

    private static FileVerifyResult VerifyAndExtractCached(string filePath)
    {
        try
        {
            if (!File.Exists(filePath))
                return new FileVerifyResult(false, null);

            // SCR-20261225-13 (MED-37): Single FileStream open shared for SHA-256 identity key + WinVerifyTrust hFile (anti-TOCTOU).
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (!TryComputeFileVerifyKey(fs, filePath, out var key))
                return new FileVerifyResult(false, null);

            if (VerifyCache.TryGetValue(key, out var cached))
                return cached;

            uint rawRc = VerifyAuthenticodeRawWithHandle(filePath, fs.SafeFileHandle, out bool viaCatalog, out string? catalogFilePath);
            bool valid = rawRc == 0;
            string? publisher = valid ? ExtractPublisherSafe(filePath, viaCatalog, catalogFilePath) : null;
            var result = new FileVerifyResult(valid, publisher);

            StoreVerifyCacheBounded(in key, in result);
            return result;
        }
        catch
        {
            return new FileVerifyResult(false, null);
        }
    }

    /// <summary>
    /// Validates trust of Windows system directories: System32, SysWOW64, servicing, and WinSxS (SCR-20261225-13, MED-38).
    /// Strictly enforces directory-separator boundaries and rejects path traversal ('..').
    /// </summary>
    internal static bool IsTrustedWindowsSystemDirectory(
        string filePath,
        string? windowsDir = null,
        string? system32Dir = null,
        string? sysWow64Dir = null)
    {
        if (string.IsNullOrWhiteSpace(filePath))
            return false;

        var norm = filePath.Replace('/', '\\');
        if (norm.Contains("\\..\\", StringComparison.Ordinal) || norm.EndsWith("\\..", StringComparison.Ordinal))
            return false;

        string sys32 = !string.IsNullOrWhiteSpace(system32Dir)
            ? system32Dir
            : Environment.SystemDirectory;
        if (!string.IsNullOrWhiteSpace(sys32) && IsPathUnderPrefix(norm, sys32))
            return true;

        string winDir = !string.IsNullOrWhiteSpace(windowsDir)
            ? windowsDir
            : (OperatingSystem.IsWindows() ? Environment.GetFolderPath(Environment.SpecialFolder.Windows) : string.Empty);

        string wow64 = !string.IsNullOrWhiteSpace(sysWow64Dir)
            ? sysWow64Dir
            : (!string.IsNullOrWhiteSpace(winDir) ? Path.Combine(winDir, "SysWOW64") : string.Empty);
        if (!string.IsNullOrWhiteSpace(wow64) && IsPathUnderPrefix(norm, wow64))
            return true;

        if (!string.IsNullOrWhiteSpace(winDir))
        {
            if (IsPathUnderPrefix(norm, Path.Combine(winDir, "servicing")))
                return true;
            if (IsPathUnderPrefix(norm, Path.Combine(winDir, "WinSxS")))
                return true;
        }

        return false;
    }

    /// <summary>
    /// Validates the signing certificate chain &amp; EKU before trusting a publisher name (SCR-20261225-13, MED-38).
    /// Rejects self-signed or rogue-CA certificates spoofing CN=Microsoft Windows unless anchored to a genuine
    /// Microsoft Root CA (or explicit test root thumbprint in unit tests) with Code Signing / Windows System Component EKU.
    /// </summary>
    internal static bool ValidatePublisherCertificate(
        X509Certificate2 cert,
        X509Certificate2Collection? extraChainStore,
        out string? publisher,
        string? extraTrustedRootThumbprint = null)
    {
        publisher = null;
        if (cert is null)
            return false;

        string? cn = TryExtractSingleSubjectCn(cert);
        if (string.IsNullOrWhiteSpace(cn))
            return false;

        bool claimsMicrosoft = cn.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase);
        if (claimsMicrosoft)
        {
            bool hasAllowedEku = cert.Extensions.OfType<X509EnhancedKeyUsageExtension>()
                .SelectMany(e => e.EnhancedKeyUsages.Cast<Oid>())
                .Any(oid => string.Equals(oid.Value, CodeSigningEkuOid, StringComparison.Ordinal) ||
                            string.Equals(oid.Value, WindowsSystemComponentEkuOid, StringComparison.Ordinal));
            if (!hasAllowedEku)
                return false;

            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.VerificationFlags = string.IsNullOrWhiteSpace(extraTrustedRootThumbprint)
                ? X509VerificationFlags.NoFlag
                : X509VerificationFlags.AllowUnknownCertificateAuthority;
            if (extraChainStore is { Count: > 0 })
                chain.ChainPolicy.ExtraStore.AddRange(extraChainStore);

            bool chainBuilt = chain.Build(cert);
            if (!chainBuilt || chain.ChainElements.Count < 2)
                return false;

            var rootCert = chain.ChainElements[^1].Certificate;
            string rootSha1 = rootCert.GetCertHashString(HashAlgorithmName.SHA1);
            string rootSha256 = rootCert.GetCertHashString(HashAlgorithmName.SHA256);
            bool isTrustedMsRoot =
                TrustedMicrosoftRootThumbprints.Contains(rootSha1) ||
                TrustedMicrosoftRootThumbprints.Contains(rootSha256) ||
                (!string.IsNullOrWhiteSpace(extraTrustedRootThumbprint) &&
                 (string.Equals(rootSha1, extraTrustedRootThumbprint, StringComparison.OrdinalIgnoreCase) ||
                  string.Equals(rootSha256, extraTrustedRootThumbprint, StringComparison.OrdinalIgnoreCase)));
            if (!isTrustedMsRoot)
                return false;
        }

        publisher = cn.Trim();
        return true;
    }

    private static string? TryExtractSingleSubjectCn(X509Certificate2 cert)
    {
        string? found = null;
        foreach (var rdn in cert.SubjectName.EnumerateRelativeDistinguishedNames())
        {
            if (rdn.HasMultipleElements)
                return null;
            if (string.Equals(rdn.GetSingleElementType().Value, SubjectCommonNameOid, StringComparison.Ordinal))
            {
                if (found is not null)
                    return null;
                found = rdn.GetSingleElementValue();
            }
        }
        return found;
    }

    private static string? ExtractPublisherSafe(string filePath, bool viaCatalog = false, string? catalogFilePath = null)
    {
        string sourcePath = viaCatalog && !string.IsNullOrWhiteSpace(catalogFilePath) && File.Exists(catalogFilePath)
            ? catalogFilePath
            : filePath;

        try
        {
#pragma warning disable SYSLIB0057
            using var baseCert = X509Certificate2.CreateFromSignedFile(sourcePath);
#pragma warning restore SYSLIB0057
            using var cert = X509CertificateLoader.LoadCertificate(baseCert.GetRawCertData());
            if (ValidatePublisherCertificate(cert, extraChainStore: null, out var validatedPublisher))
                return validatedPublisher;
            return null;
        }
        catch
        {
            // Catalog-signed Windows binaries under System32/SysWOW64/servicing/WinSxS may lack embedded PE certs.
            if (OperatingSystem.IsWindows() &&
                viaCatalog &&
                IsTrustedWindowsSystemDirectory(filePath))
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

            // LOW-15 (SCR-20261226-21): Grow buffer dynamically on ERROR_INSUFFICIENT_BUFFER (122) for long Windows paths.
            int cap = 1024;
            while (cap <= 32768)
            {
                uint size = (uint)cap;
                var buf = new char[cap];
                if (QueryFullProcessImageNameW(hProc, 0, buf, ref size) && size > 0)
                    return new string(buf, 0, (int)size);
                if (Marshal.GetLastWin32Error() != 122)
                    break;
                cap = cap < 4096 ? 4096 : (cap < 32768 ? 32768 : cap + 1);
            }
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
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            return TrustENoSignature;

        using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        return VerifyAuthenticodeRawWithHandle(filePath, fs.SafeFileHandle, out _, out _);
    }

    private static uint VerifyAuthenticodeRawWithHandle(
        string filePath,
        SafeFileHandle safeHandle,
        out bool viaCatalog,
        out string? catalogFilePath)
    {
        viaCatalog = false;
        catalogFilePath = null;
        if (string.IsNullOrWhiteSpace(filePath))
            return TrustENoSignature;

        uint fileResult = VerifyEmbeddedFileRaw(filePath, safeHandle);
        if (fileResult == 0)
            return 0;

        // BUG-07 fix: fallback to Windows Catalog verification when embedded PE signature is absent.
        if (OperatingSystem.IsWindows() && fileResult == TrustENoSignature)
        {
            uint catRc = VerifyCatalogSignedRaw(filePath, safeHandle, out catalogFilePath);
            if (catRc == 0)
                viaCatalog = true;
            return catRc;
        }

        return fileResult;
    }

    private static uint VerifyEmbeddedFileRaw(string filePath, SafeFileHandle safeHandle)
    {
        IntPtr fiPtr = IntPtr.Zero;
        var fiMarshaled = false;
        var wtd = default(WINTRUST_DATA);
        var stateOpened = false;
        var handleRefAdded = false;

        try
        {
            safeHandle.DangerousAddRef(ref handleRefAdded);
            var fi = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
                pcwszFilePath = filePath,
                hFile = safeHandle.DangerousGetHandle(),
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
            if (handleRefAdded) safeHandle.DangerousRelease();
        }
    }

    private static uint VerifyCatalogSignedRaw(string filePath, SafeFileHandle safeHandle, out string? catalogFilePath)
    {
        catalogFilePath = null;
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

            // INT-16 + MED-37: Pin the caller's single SafeFileHandle refcount across catalog hash & WinVerifyTrust.
            var handleRefAdded = false;
            try
            {
                safeHandle.DangerousAddRef(ref handleRefAdded);
                IntPtr hFile = safeHandle.DangerousGetHandle();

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

                catalogFilePath = info.wszCatalogFile;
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
                if (handleRefAdded) safeHandle.DangerousRelease();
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
