namespace Magen.Inspect.MitmProxy;

using System.Collections.Concurrent;
using System.Net;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

/// <summary>
/// Local CA + leaf certificate forging for MITM (Magen 2.4 AV-Safe Hardened).
///
/// Security &amp; Lifecycle Hardening:
/// 1. Read-only runtime default (<see cref="DefaultAutoInstallRootCaAtRuntime"/> = false):
///    Background service startup NEVER silently writes to LocalMachine\Root.
///    Use explicit user-consented CLI verbs (--install-ca / --uninstall-ca) for store provisioning.
/// 2. Private-key isolation: Root CA WITH private key is stored ONLY in LocalMachine\My
///    with a SYSTEM-only private key ACL; ONLY the public certificate (no private key)
///    is exported and installed into LocalMachine\Root when explicitly requested.
/// 3. Expiry-aware bounded leaf cache: strict O(1) amortized FIFO/second-chance LRU eviction
///    under CacheCap (5,000).
/// 4. Bounded retired-cert disposal queue (MaxRetiredCerts = 256) with 60s grace window.
/// 5. IP literal SAN support + X.500 DN injection defense + .NET 10 X509CertificateLoader compliance.
/// </summary>
internal sealed class CertificateAuthority : IDisposable
{
    internal const string CaCommonName = "Magen Local Filtering CA";
    internal const bool DefaultAutoInstallRootCaAtRuntime = false;
    internal const int CacheCap = 5000;
    internal const int MaxRetiredCerts = 256;
    private static readonly TimeSpan ExpiryRenewalMargin = TimeSpan.FromHours(24);
    internal static readonly TimeSpan RetiredDisposeGrace = TimeSpan.FromSeconds(60);
    // What/How/Why (SCR-20261222-11, MED-08):
    // Emergency retired-cert grace window (25s) strictly exceeds MitmProxyCore.HandshakeTimeout (15s) + 10s margin
    // so high cert churn (> 1024 retired) never disposes a cert mid-TLS handshake (ObjectDisposedException).
    internal static readonly TimeSpan EmergencyRetiredDisposeGrace = TimeSpan.FromSeconds(25);
    private static readonly long HotEntryProtectionMs = 30_000; // 30s second-chance LRU window

    private sealed class LeafCacheEntry
    {
        public readonly X509Certificate2 Cert;
        public long LastAccessTick;

        public LeafCacheEntry(X509Certificate2 cert)
        {
            Cert = cert;
            LastAccessTick = Environment.TickCount64;
        }
    }

    private readonly X509Certificate2 _rootCa;
    private readonly ConcurrentDictionary<string, LeafCacheEntry> _leafCache =
        new(StringComparer.OrdinalIgnoreCase);
    // MITM-10: Fixed 256-stripe SemaphoreSlim array eliminates unbounded dictionary growth and handle leaks.
    private readonly SemaphoreSlim[] _hostForgeStripes = Enumerable.Range(0, 256).Select(_ => new SemaphoreSlim(1, 1)).ToArray();
    // [R12-P2-02] ECDSA P-256 leaf key (~15x faster leaf signing & lower TLS handshake latency than RSA-2048).
    private readonly ECDsa _sharedLeafEcdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ConcurrentQueue<string> _evictionQueue = new();
    private readonly object _evictionLock = new();
    private readonly object _retiredLock = new();
    private readonly Queue<(X509Certificate2 Cert, DateTimeOffset RetiredAt)> _retired = new();
    // Wave 04 (HIGH-09): Lifecycle RW lock prevents Dispose() racing with active ForgeServerCertificate() calls;
    // _signingLock serializes access to shared _sharedLeafEcdsa and _rootCa signing handles across threads.
    private readonly ReaderWriterLockSlim _lifecycleLock = new(LockRecursionPolicy.NoRecursion);
    private readonly object _signingLock = new();
    private int _retiredCount;
    private int _disposed;

    public bool AutoInstallRootCaAtRuntime { get; }

    /// <summary>
    /// [R12-P1-02] Read-only check verifying whether this instance's Root CA is trusted in LocalMachine\Root.
    /// Allows /api/status and the UI to surface a clear warning instead of failing silently with an ephemeral CA.
    /// </summary>
    private void EnterLifecycleReadLockOrThrowDisposed()
    {
        ThrowIfDisposed();
        try
        {
            _lifecycleLock.EnterReadLock();
        }
        catch (ObjectDisposedException)
        {
            throw new ObjectDisposedException(nameof(CertificateAuthority));
        }
    }

    public bool IsRootCaTrustedInMachineStore()
    {
        EnterLifecycleReadLockOrThrowDisposed();
        try
        {
            ThrowIfDisposed();
            using var rootStore = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
            rootStore.Open(OpenFlags.ReadOnly);
            var matches = rootStore.Certificates.Find(
                X509FindType.FindByThumbprint, _rootCa.Thumbprint, validOnly: false);
            var trusted = matches.Count > 0;
            foreach (var c in matches) c.Dispose();
            return trusted;
        }
        catch (ObjectDisposedException)
        {
            throw;
        }
        catch
        {
            return false;
        }
        finally
        {
            _lifecycleLock.ExitReadLock();
        }
    }

    public CertificateAuthority(bool autoInstallRootCaAtRuntime = DefaultAutoInstallRootCaAtRuntime)
    {
        AutoInstallRootCaAtRuntime = autoInstallRootCaAtRuntime;
        _rootCa = EnsureRootCa(autoInstallRootCaAtRuntime);
    }

    public X509Certificate2 RootCa
    {
        get
        {
            ThrowIfDisposed();
            return _rootCa;
        }
    }

    /// <summary>
    /// Loads an existing Root CA from LocalMachine\My (read-only) or creates an in-memory CA.
    /// When <paramref name="autoInstallRootCaAtRuntime"/> is false (default), this method NEVER
    /// writes to LocalMachine\Root or LocalMachine\My during background service startup.
    /// </summary>
    internal static X509Certificate2 EnsureRootCa(
        bool autoInstallRootCaAtRuntime = DefaultAutoInstallRootCaAtRuntime,
        Action<X509Certificate2>? rootStoreInstaller = null,
        bool throwOnStoreFailure = false)
    {
        // 1) Read-only lookup for an existing Root CA with private key in LocalMachine\My.
        var existing = FindCaWithPrivateKeyInMyStore();
        if (existing is not null)
        {
            if (autoInstallRootCaAtRuntime)
            {
                try
                {
                    if (OperatingSystem.IsWindows())
                        TryLockPrivateKeyToSystemOnly(existing, throwOnFailure: throwOnStoreFailure);

                    if (rootStoreInstaller is not null)
                        rootStoreInstaller(existing);
                    else
                        TryEnsurePublicCertInRootStore(existing, throwOnFailure: throwOnStoreFailure);
                }
                catch
                {
                    existing.Dispose();
                    throw;
                }
            }
            return existing;
        }

        // 2) Generate fresh RSA-4096 self-signed Root CA.
        using var rsa = RSA.Create(4096);
        var dnBuilder = new X500DistinguishedNameBuilder();
        dnBuilder.AddCommonName(CaCommonName);

        var req = new CertificateRequest(
            dnBuilder.Build(), rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));

        var ephemeral = req.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddYears(10));

        // AV-Safe default: never silently inject certificates into Windows trust stores at runtime.
        if (!autoInstallRootCaAtRuntime)
        {
            return ephemeral;
        }

        // 3) Explicit opt-in / interactive install: persist private-key copy ONLY in LocalMachine\My
        //    (SYSTEM-only ACL), and install PUBLIC-ONLY certificate into LocalMachine\Root.
        try
        {
            var pfxBytes = ephemeral.Export(X509ContentType.Pfx);
            X509Certificate2 persisted;
            try
            {
                persisted = X509CertificateLoader.LoadPkcs12(
                    pfxBytes,
                    password: null,
                    keyStorageFlags: X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet);
            }
            finally
            {
                // Wipe raw PFX bytes from memory immediately.
                CryptographicOperations.ZeroMemory(pfxBytes);
            }

            bool addedToMyStore = false;
            try
            {
                // Wave 04 (HIGH-08): Lock private key ACL to SYSTEM-only BEFORE adding to LocalMachine\My
                // to close the TOCTOU window, and propagate failures when throwOnStoreFailure is true.
                if (OperatingSystem.IsWindows())
                    TryLockPrivateKeyToSystemOnly(persisted, throwOnFailure: throwOnStoreFailure);

                using (var myStore = new X509Store(StoreName.My, StoreLocation.LocalMachine))
                {
                    myStore.Open(OpenFlags.ReadWrite);
                    myStore.Add(persisted);
                    addedToMyStore = true;
                }

                // Install PUBLIC-ONLY cert (zero private key) into LocalMachine\Root.
                if (rootStoreInstaller is not null)
                    rootStoreInstaller(persisted);
                else
                    TryEnsurePublicCertInRootStore(persisted, throwOnFailure: throwOnStoreFailure);
            }
            catch
            {
                if (addedToMyStore)
                {
                    try
                    {
                        using var cleanupStore = new X509Store(StoreName.My, StoreLocation.LocalMachine);
                        cleanupStore.Open(OpenFlags.ReadWrite);
                        var matches = cleanupStore.Certificates.Find(X509FindType.FindByThumbprint, persisted.Thumbprint, validOnly: false);
                        foreach (var c in matches)
                        {
                            try { cleanupStore.Remove(c); } finally { c.Dispose(); }
                        }
                    }
                    catch { /* best-effort rollback on failed root store install */ }
                }
                // Shabbat Council P1 (HIGH-08): Never leak the persisted cert handle on install failure.
                persisted.Dispose();
                throw;
            }

            // Dispose ephemeral cert now that persisted copy owns the handle.
            ephemeral.Dispose();
            return persisted;
        }
        catch (Exception)
        {
            if (throwOnStoreFailure)
            {
                ephemeral.Dispose();
                throw;
            }
            // Not elevated / store locked -> in-memory fallback for dev/unit tests.
            return ephemeral;
        }
    }

    /// <summary>
    /// Explicit user-consented interactive installation invoked via `Magen.Core.exe --install-ca`.
    /// MITM-08: Propagates store persistence failures instead of falsely reporting Success with an ephemeral cert.
    /// </summary>
    internal static (bool Success, string Thumbprint, string Message) InstallRootCaInteractive()
    {
        try
        {
            using var ca = EnsureRootCa(autoInstallRootCaAtRuntime: true, throwOnStoreFailure: true);
            if (OperatingSystem.IsWindows())
                TryConfigureFirefoxEnterpriseRoots(enable: true);
            return (true, ca.Thumbprint, "Magen Local Filtering CA provisioned in LocalMachine\\My, LocalMachine\\Root, and Firefox ImportEnterpriseRoots.");
        }
        catch (Exception ex)
        {
            return (false, string.Empty, $"Failed to install Magen Local Filtering CA: {ex.Message}");
        }
    }

    /// <summary>
    /// Explicit interactive teardown invoked via `Magen.Core.exe --uninstall-ca`.
    /// Removes all exact CN="Magen Local Filtering CA" certificates from LocalMachine\Root and LocalMachine\My
    /// and cleans up Firefox ImportEnterpriseRoots policy if created by Magen.
    /// </summary>
    internal static (int RemovedFromRoot, int RemovedFromMy) UninstallRootCaInteractive()
    {
        var removedRoot = RemoveExactCaFromStore(StoreName.Root, StoreLocation.LocalMachine);
        var removedMy = RemoveExactCaFromStore(StoreName.My, StoreLocation.LocalMachine);
        if (OperatingSystem.IsWindows())
            TryConfigureFirefoxEnterpriseRoots(enable: false);
        return (removedRoot, removedMy);
    }

    [SupportedOSPlatform("windows")]
    private static void TryConfigureFirefoxEnterpriseRoots(bool enable)
    {
        const string firefoxPolicySubKey = @"SOFTWARE\Policies\Mozilla\Firefox";
        const string magenSubKey = @"SOFTWARE\Magen";
        try
        {
            if (enable)
            {
                using var ffKey = Registry.LocalMachine.CreateSubKey(firefoxPolicySubKey, writable: true);
                if (ffKey is null) return;
                var existing = ffKey.GetValue("ImportEnterpriseRoots");
                ffKey.SetValue("ImportEnterpriseRoots", 1, RegistryValueKind.DWord);
                if (existing is not int existingInt || existingInt != 1)
                {
                    using var magenKey = Registry.LocalMachine.CreateSubKey(magenSubKey, writable: true);
                    magenKey?.SetValue("FirefoxEnterpriseRootsManaged", 1, RegistryValueKind.DWord);
                }
            }
            else
            {
                using var magenKey = Registry.LocalMachine.OpenSubKey(magenSubKey, writable: true);
                if (magenKey?.GetValue("FirefoxEnterpriseRootsManaged") is int managed && managed == 1)
                {
                    using var ffKey = Registry.LocalMachine.OpenSubKey(firefoxPolicySubKey, writable: true);
                    ffKey?.DeleteValue("ImportEnterpriseRoots", throwOnMissingValue: false);
                    magenKey.DeleteValue("FirefoxEnterpriseRootsManaged", throwOnMissingValue: false);
                }
            }
        }
        catch
        {
            // Best-effort when non-elevated.
        }
    }

    /// <summary>
    /// What/How/Why (SCR-20261222-11, MED-11):
    /// Extracts the exact Common Name (OID 2.5.4.3) strictly from the X.500 Subject DN without
    /// falling back to SAN entries as X509Certificate2.GetNameInfo(SimpleName) does.
    /// </summary>
    internal static string? TryExtractExactSubjectCommonName(X509Certificate2 cert)
    {
        if (cert is null) return null;
        string? found = null;
        foreach (var rdn in cert.SubjectName.EnumerateRelativeDistinguishedNames())
        {
            if (rdn.HasMultipleElements)
                return null;
            var oid = rdn.GetSingleElementType();
            if (string.Equals(oid.Value, "2.5.4.3", StringComparison.Ordinal))
            {
                if (found is not null)
                    return null; // Reject duplicate CN RDNs
                found = rdn.GetSingleElementValue();
            }
        }
        return found;
    }

    /// <summary>
    /// What/How/Why (SCR-20261222-11, MED-11):
    /// Verifies exact Subject CN == CaCommonName, self-signed (SubjectName DER == IssuerName DER),
    /// BasicConstraints.CertificateAuthority == true, and KeyUsage.KeyCertSign.
    /// </summary>
    internal static bool IsExactMagenRootCaCertificate(X509Certificate2 cert)
    {
        if (cert is null) return false;
        var cn = TryExtractExactSubjectCommonName(cert);
        if (!string.Equals(cn, CaCommonName, StringComparison.Ordinal))
            return false;
        if (!cert.SubjectName.RawData.AsSpan().SequenceEqual(cert.IssuerName.RawData.AsSpan()))
            return false;
        var isCa = cert.Extensions.OfType<X509BasicConstraintsExtension>().Any(e => e.CertificateAuthority);
        if (!isCa)
            return false;
        var hasKeyCertSign = cert.Extensions.OfType<X509KeyUsageExtension>()
            .Any(e => (e.KeyUsages & X509KeyUsageFlags.KeyCertSign) != 0);
        if (!hasKeyCertSign)
            return false;

        // What/How/Why (SCR-20261222-11 v2, MED-11):
        // Cryptographically verify that the certificate's signature validates under its own public key,
        // blocking forged certificates that copy SubjectName == IssuerName without being truly self-signed.
        return VerifySelfSignedSignature(cert);
    }

    private static bool VerifySelfSignedSignature(X509Certificate2 cert)
    {
        try
        {
            // What/How/Why (SCR-20261222-11 v2, MED-11):
            // Directly verify the X.509 DER tbsCertificate signature against cert's own public key
            // using AsnReader (X509Chain skips signature verification on trust anchors themselves).
            var reader = new System.Formats.Asn1.AsnReader(cert.RawData, System.Formats.Asn1.AsnEncodingRules.DER);
            var certSeq = reader.ReadSequence();
            var tbsBytes = certSeq.ReadEncodedValue();
            var algSeq = certSeq.ReadSequence();
            var sigOid = algSeq.ReadObjectIdentifier();
            var sigBytes = certSeq.ReadBitString(out int unusedBits);
            if (unusedBits != 0 || sigBytes.Length == 0)
                return false;

            HashAlgorithmName hashAlg = sigOid switch
            {
                "1.2.840.10045.4.3.2" or "1.2.840.113549.1.1.11" => HashAlgorithmName.SHA256,
                "1.2.840.10045.4.3.3" or "1.2.840.113549.1.1.12" => HashAlgorithmName.SHA384,
                "1.2.840.10045.4.3.4" or "1.2.840.113549.1.1.13" => HashAlgorithmName.SHA512,
                _ => default
            };
            if (string.IsNullOrEmpty(hashAlg.Name))
                return false;

            using var ecdsa = cert.GetECDsaPublicKey();
            if (ecdsa is not null)
                return ecdsa.VerifyData(tbsBytes.Span, sigBytes, hashAlg, DSASignatureFormat.Rfc3279DerSequence);

            using var rsa = cert.GetRSAPublicKey();
            if (rsa is not null)
                return rsa.VerifyData(tbsBytes.Span, sigBytes, hashAlg, RSASignaturePadding.Pkcs1);

            return false;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// What/How/Why (SCR-20261222-11, MED-09 &amp; MED-11):
    /// Evaluates whether a stored Root CA certificate is valid for runtime use.
    /// Accepts any non-expired trusted Root CA (NotAfter &gt; utcNow) instead of prematurely rejecting
    /// it 30 days before expiry (which caused fallback to an untrusted ephemeral CA), while setting
    /// <paramref name="renewalWarning"/> when &lt;= 30 days remain.
    /// </summary>
    internal static bool IsValidRootCaCandidate(
        X509Certificate2 cert,
        DateTime utcNow,
        out bool renewalWarning,
        bool requirePrivateKey = true)
    {
        renewalWarning = false;
        if (!IsExactMagenRootCaCertificate(cert))
            return false;
        if (requirePrivateKey && (!cert.HasPrivateKey || !CanAccessPrivateKey(cert)))
            return false;
        var notBeforeUtc = cert.NotBefore.ToUniversalTime();
        var notAfterUtc = cert.NotAfter.ToUniversalTime();
        if (notBeforeUtc > utcNow || notAfterUtc <= utcNow)
            return false;
        renewalWarning = notAfterUtc <= utcNow.AddDays(30);
        return true;
    }

    internal static bool LastLoadedRootCaNearExpiry { get; private set; }
    internal static Action<string>? RenewalWarningSink { get; set; }

    private static int RemoveExactCaFromStore(StoreName storeName, StoreLocation storeLocation)
    {
        var removed = 0;
        try
        {
            using var store = new X509Store(storeName, storeLocation);
            store.Open(OpenFlags.ReadWrite);
            var matches = store.Certificates.Find(
                X509FindType.FindBySubjectName, CaCommonName, validOnly: false);

            foreach (var cert in matches)
            {
                try
                {
                    if (IsExactMagenRootCaCertificate(cert))
                    {
                        store.Remove(cert);
                        removed++;
                    }
                }
                finally
                {
                    cert.Dispose();
                }
            }
        }
        catch (Exception)
        {
            // Non-elevated or unsupported platform store.
        }

        return removed;
    }

    private static X509Certificate2? FindCaWithPrivateKeyInMyStore()
    {
        try
        {
            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly);
            var matches = store.Certificates.Find(
                X509FindType.FindBySubjectName, CaCommonName, validOnly: false);

            var utcNow = DateTime.UtcNow;
            X509Certificate2? selected = null;
            bool selectedRenewalWarning = false;
            foreach (var cert in matches)
            {
                if (IsValidRootCaCandidate(cert, utcNow, out var renewalWarn, requirePrivateKey: true))
                {
                    // Prefer the valid Root CA with the longest remaining validity window.
                    if (selected is null || cert.NotAfter.ToUniversalTime() > selected.NotAfter.ToUniversalTime())
                    {
                        selected?.Dispose();
                        selected = cert;
                        selectedRenewalWarning = renewalWarn;
                    }
                    else
                    {
                        cert.Dispose();
                    }
                }
                else
                {
                    cert.Dispose();
                }
            }

            LastLoadedRootCaNearExpiry = selected is not null && selectedRenewalWarning;
            if (LastLoadedRootCaNearExpiry && selected is not null)
            {
                var warnMsg = $"[Magen CA] Root CA '{CaCommonName}' expires on {selected.NotAfter.ToUniversalTime():O} (<= 30 days remaining); schedule renewal.";
                System.Diagnostics.Trace.TraceWarning(warnMsg);
                RenewalWarningSink?.Invoke(warnMsg);
            }
            return selected;
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>
    /// Exports ONLY the public certificate (DER X509ContentType.Cert — NO private key)
    /// and ensures it is present in LocalMachine\Root.
    /// </summary>
    private static bool CanAccessPrivateKey(X509Certificate2 cert)
    {
        try
        {
            using var rsa = cert.GetRSAPrivateKey();
            if (rsa is not null) return true;
            using var ecdsa = cert.GetECDsaPrivateKey();
            return ecdsa is not null;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static void TryEnsurePublicCertInRootStore(X509Certificate2 caCert, bool throwOnFailure = false)
    {
        try
        {
            var publicDer = caCert.Export(X509ContentType.Cert);
            using var publicOnlyCert = X509CertificateLoader.LoadCertificate(publicDer);

            using var rootStore = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
            rootStore.Open(OpenFlags.ReadWrite);

            var existing = rootStore.Certificates.Find(
                X509FindType.FindByThumbprint, publicOnlyCert.Thumbprint, validOnly: false);
            var alreadyInstalled = existing.Count > 0;
            foreach (var c in existing)
                c.Dispose();

            if (!alreadyInstalled)
                rootStore.Add(publicOnlyCert);
        }
        catch (Exception)
        {
            if (throwOnFailure)
                throw;
            // Best-effort when non-elevated.
        }
    }

    /// <summary>
    /// Wave 04 (HIGH-08): Extracts the persisted Windows CNG or CAPI unique key container filename
    /// across RSACng, RSACryptoServiceProvider, and ECDsaCng providers.
    /// </summary>
    [SupportedOSPlatform("windows")]
    internal static string? TryGetWindowsUniqueKeyName(X509Certificate2 cert)
    {
        using (var rsa = cert.GetRSAPrivateKey())
        {
            if (rsa is RSACng cng && !string.IsNullOrWhiteSpace(cng.Key.UniqueName))
                return cng.Key.UniqueName;
            if (rsa is RSACryptoServiceProvider csp && !string.IsNullOrWhiteSpace(csp.CspKeyContainerInfo?.UniqueKeyContainerName))
                return csp.CspKeyContainerInfo.UniqueKeyContainerName;
        }
        using (var ecdsa = cert.GetECDsaPrivateKey())
        {
            if (ecdsa is ECDsaCng ecCng && !string.IsNullOrWhiteSpace(ecCng.Key.UniqueName))
                return ecCng.Key.UniqueName;
        }
        return null;
    }

    /// <summary>
    /// Restricts the persisted Windows CNG/CAPI private key file ACL strictly to NT AUTHORITY\SYSTEM.
    /// </summary>
    [SupportedOSPlatform("windows")]
    private static bool TryLockPrivateKeyToSystemOnly(X509Certificate2 cert, bool throwOnFailure = false)
    {
        try
        {
            var uniqueKeyName = TryGetWindowsUniqueKeyName(cert);
            if (string.IsNullOrWhiteSpace(uniqueKeyName))
            {
                if (throwOnFailure)
                    throw new CryptographicException("Root CA private key container name could not be resolved for ACL hardening.");
                return false;
            }

            var commonAppData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string[] candidateDirs =
            {
                Path.Combine(commonAppData, "Microsoft", "Crypto", "Keys"),
                Path.Combine(commonAppData, "Microsoft", "Crypto", "RSA", "MachineKeys"),
            };

            foreach (var dir in candidateDirs)
            {
                var keyPath = Path.Combine(dir, uniqueKeyName);
                if (!File.Exists(keyPath)) continue;

                var fileInfo = new FileInfo(keyPath);
                var security = new FileSecurity();
                // Disable inheritance and purge inherited ACEs.
                security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

                var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                bool isSystem = false;
                try
                {
                    using var identity = WindowsIdentity.GetCurrent();
                    isSystem = identity.IsSystem;
                }
                catch
                {
                    isSystem = false;
                }
                if (isSystem)
                    security.SetOwner(systemSid);
                security.AddAccessRule(new FileSystemAccessRule(
                    systemSid,
                    FileSystemRights.FullControl,
                    AccessControlType.Allow));

                fileInfo.SetAccessControl(security);
                return true;
            }

            if (throwOnFailure)
                throw new CryptographicException($"Persisted private key file '{uniqueKeyName}' was not found in Windows Crypto key stores.");
            return false;
        }
        catch (Exception)
        {
            if (throwOnFailure)
                throw;
            // Non-admin or non-persisted key container -> skip silently.
            return false;
        }
    }

    /// <summary>
    /// Returns a valid cached or freshly forged RSA-2048 leaf certificate signed by the Root CA.
    /// Automatically evicts and regenerates leaf certificates within 24h of expiry, enforces a strict
    /// CacheCap with O(1) amortized eviction, supports IP literals via SAN AddIpAddress, and defends
    /// CN= against X.500 DN injection.
    /// </summary>
    public X509Certificate2 ForgeServerCertificate(string hostname)
    {
        EnterLifecycleReadLockOrThrowDisposed();
        try
        {
            ThrowIfDisposed();
            return ForgeServerCertificateCore(hostname);
        }
        finally
        {
            _lifecycleLock.ExitReadLock();
        }
    }

    private X509Certificate2 ForgeServerCertificateCore(string hostname)
    {
        SweepRetiredCerts();

        var (normalizedHost, isIp, ipAddress) = NormalizeAndSanitizeHost(hostname);

        if (_leafCache.TryGetValue(normalizedHost, out var cachedEntry))
        {
            if (IsCertFresh(cachedEntry.Cert))
            {
                Volatile.Write(ref cachedEntry.LastAccessTick, Environment.TickCount64);
                return cachedEntry.Cert;
            }

            // Expiring within 24h or already expired -> evict and retire safely.
            if (_leafCache.TryRemove(new KeyValuePair<string, LeafCacheEntry>(normalizedHost, cachedEntry)))
                RetireCert(cachedEntry.Cert);
        }

        // BUG-09 + MITM-10 fix: fixed 256-stripe SemaphoreSlim prevents Thundering Herd with zero handle leaks.
        var stripeIdx = (StringComparer.OrdinalIgnoreCase.GetHashCode(normalizedHost) & int.MaxValue) & 255;
        var hostLock = _hostForgeStripes[stripeIdx];
        hostLock.Wait();
        X509Certificate2 exported;
        try
        {
            if (_leafCache.TryGetValue(normalizedHost, out var recheck) && IsCertFresh(recheck.Cert))
            {
                Volatile.Write(ref recheck.LastAccessTick, Environment.TickCount64);
                return recheck.Cert;
            }
            exported = CreateSignedLeafCert(normalizedHost, isIp, ipAddress);
        }
        finally
        {
            hostLock.Release();
        }

        EnforceCacheCap();

        var newEntry = new LeafCacheEntry(exported);
        while (true)
        {
            if (_leafCache.TryAdd(normalizedHost, newEntry))
            {
                _evictionQueue.Enqueue(normalizedHost);
                return exported;
            }

            if (_leafCache.TryGetValue(normalizedHost, out var existingEntry))
            {
                if (IsCertFresh(existingEntry.Cert))
                {
                    // Another thread won the race with a valid cert; dispose our duplicate once.
                    exported.Dispose();
                    Volatile.Write(ref existingEntry.LastAccessTick, Environment.TickCount64);
                    return existingEntry.Cert;
                }

                if (_leafCache.TryUpdate(normalizedHost, newEntry, existingEntry))
                {
                    RetireCert(existingEntry.Cert);
                    _evictionQueue.Enqueue(normalizedHost);
                    return exported;
                }
            }
        }
    }

    private static bool IsCertFresh(X509Certificate2 cert)
        => cert.NotAfter.ToUniversalTime() > DateTime.UtcNow.Add(ExpiryRenewalMargin);

    private X509Certificate2 CreateSignedLeafCert(string normalizedHost, bool isIp, IPAddress? ipAddress)
    {
        var sanBuilder = new SubjectAlternativeNameBuilder();
        if (isIp && ipAddress is not null)
            sanBuilder.AddIpAddress(ipAddress);
        else
            sanBuilder.AddDnsName(normalizedHost);

        // X.500 DN injection defense: use X500DistinguishedNameBuilder instead of raw string interpolation.
        var cnValue = normalizedHost.Length > 64 ? normalizedHost[..64] : normalizedHost;
        var dnBuilder = new X500DistinguishedNameBuilder();
        dnBuilder.AddCommonName(cnValue);
        var subjectDn = dnBuilder.Build();
        var sanExt = sanBuilder.Build();

        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F; // positive ASN.1 integer per RFC 5280

        byte[] pfx;
        // Wave 04 (HIGH-09): Serialize all access to shared _sharedLeafEcdsa and _rootCa signing handles
        // so 64+ concurrent forging threads never race on native CNG/OpenSSL handles.
        lock (_signingLock)
        {
            ThrowIfDisposed();

            var req = new CertificateRequest(subjectDn, _sharedLeafEcdsa, HashAlgorithmName.SHA256);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            req.CertificateExtensions.Add(sanExt);
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                new OidCollection { new("1.3.6.1.5.5.7.3.1") }, true));

            // Ensure leaf validity window is strictly within the Root CA validity period (NotBefore -1d, NotAfter +90d <= 397d).
            var nowUtc = DateTimeOffset.UtcNow;
            var rootNotBefore = new DateTimeOffset(_rootCa.NotBefore.ToUniversalTime(), TimeSpan.Zero);
            var rootNotAfter = new DateTimeOffset(_rootCa.NotAfter.ToUniversalTime(), TimeSpan.Zero);
            var leafNotBefore = nowUtc.AddDays(-1);
            if (leafNotBefore < rootNotBefore)
                leafNotBefore = rootNotBefore;
            var leafNotAfter = nowUtc.AddDays(90);
            if (leafNotAfter > rootNotAfter)
                leafNotAfter = rootNotAfter;

            if (leafNotBefore >= leafNotAfter)
                throw new InvalidOperationException("Root CA certificate is expired or has no remaining validity window.");

            X509SignatureGenerator issuerGen;
            using var rootRsa = _rootCa.GetRSAPrivateKey();
            using var rootEcdsa = rootRsa is null ? _rootCa.GetECDsaPrivateKey() : null;
            if (rootRsa is not null)
                issuerGen = X509SignatureGenerator.CreateForRSA(rootRsa, RSASignaturePadding.Pkcs1);
            else if (rootEcdsa is not null)
                issuerGen = X509SignatureGenerator.CreateForECDsa(rootEcdsa);
            else
                throw new InvalidOperationException("Root CA certificate does not expose an RSA or ECDSA private key.");

            using var signedPublic = req.Create(
                _rootCa.SubjectName,
                issuerGen,
                leafNotBefore,
                leafNotAfter,
                serial);
            using var signedWithKey = signedPublic.CopyWithPrivateKey(_sharedLeafEcdsa);

            pfx = signedWithKey.Export(X509ContentType.Pfx);
        }

        try
        {
            // SCR-20261213-02: Windows Schannel (SslStream.AuthenticateAsServerAsync) rejects
            // certificates loaded with X509KeyStorageFlags.EphemeralKeySet (SEC_E_NO_CREDENTIALS),
            // causing immediate TLS EOF on every intercepted HTTPS connection.
            // Use non-persisted UserKeySet (fallback MachineKeySet with immediate SYSTEM-only ACL lock
            // for profile-less service tokens) on Windows so Schannel can sign handshakes and Dispose() removes temp keys.
            if (OperatingSystem.IsWindows())
            {
                try
                {
                    return X509CertificateLoader.LoadPkcs12(
                        pfx,
                        password: null,
                        keyStorageFlags: X509KeyStorageFlags.UserKeySet);
                }
                catch (CryptographicException)
                {
                    var machineLeaf = X509CertificateLoader.LoadPkcs12(
                        pfx,
                        password: null,
                        keyStorageFlags: X509KeyStorageFlags.MachineKeySet);
                    // Shabbat Council Defense (Windows CI): Only lock ephemeral MachineKeySet leaf
                    // strictly to SYSTEM when running as SYSTEM so non-SYSTEM elevated contexts
                    // (e.g. CI runneradmin) do not lose SChannel read access to their own leaf key.
                    using var identity = WindowsIdentity.GetCurrent();
                    if (identity.IsSystem)
                        TryLockPrivateKeyToSystemOnly(machineLeaf, throwOnFailure: false);
                    return machineLeaf;
                }
            }

            return X509CertificateLoader.LoadPkcs12(
                pfx,
                password: null,
                keyStorageFlags: X509KeyStorageFlags.EphemeralKeySet);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pfx);
        }
    }

    /// <summary>
    /// Enforces CacheCap in O(1) amortized time using a FIFO/second-chance LRU queue,
    /// avoiding O(N) ConcurrentDictionary.Keys allocations and preventing concurrent cap overflow.
    /// </summary>
    private void EnforceCacheCap()
    {
        if (_leafCache.Count < CacheCap)
            return;

        lock (_evictionLock)
        {
            var nowTick = Environment.TickCount64;
            var secondChanceBudget = 16;

            while (_leafCache.Count >= CacheCap)
            {
                if (_evictionQueue.TryDequeue(out var candidateKey))
                {
                    if (!_leafCache.TryGetValue(candidateKey, out var entry))
                        continue; // already evicted

                    // Give recently-accessed hot entries one second chance before evicting.
                    var ageMs = nowTick - Volatile.Read(ref entry.LastAccessTick);
                    if (ageMs < HotEntryProtectionMs && secondChanceBudget > 0 && IsCertFresh(entry.Cert))
                    {
                        secondChanceBudget--;
                        _evictionQueue.Enqueue(candidateKey);
                        continue;
                    }

                    if (_leafCache.TryRemove(new KeyValuePair<string, LeafCacheEntry>(candidateKey, entry)))
                        RetireCert(entry.Cert);
                }
                else
                {
                    // Fallback if queue was drained: evict first live entry via lock-free enumerator (no .Keys copy).
                    var evictedAny = false;
                    foreach (var kvp in _leafCache)
                    {
                        if (_leafCache.TryRemove(kvp))
                        {
                            RetireCert(kvp.Value.Cert);
                            evictedAny = true;
                            break;
                        }
                    }
                    if (!evictedAny) break;
                }
            }
        }
    }

    /// <summary>
    /// What/How/Why (SCR-20261222-11, MED-10):
    /// Validates RFC 1035 / RFC 1123 DNS syntax strictly without stripping invalid characters
    /// (which previously merged 'foo!bar.com' into 'foobar.com' and allowed '..', leading/trailing '-',
    /// or >63-char labels that threw ArgumentException in SubjectAlternativeNameBuilder.AddDnsName).
    /// Any invalid hostname falls back safely to "unknown.localhost".
    /// </summary>
    internal static (string Host, bool IsIp, IPAddress? Ip) NormalizeAndSanitizeHost(string? rawHost)
    {
        var trimmed = (rawHost ?? string.Empty).Trim();
        if (trimmed.Length == 0)
            return ("unknown.localhost", false, null);

        // Strip brackets from IPv6 literals like "[::1]"
        if (trimmed.StartsWith('[') && trimmed.EndsWith(']') && trimmed.Length > 2)
            trimmed = trimmed[1..^1];

        // Reject IPv6 zone IDs (e.g. fe80::1%eth0 or fe80::1%12) before IPAddress.TryParse,
        // because on Linux unknown interface names can parse with ScopeId == 0.
        if (trimmed.Contains('%'))
            return ("unknown.localhost", false, null);

        if (IPAddress.TryParse(trimmed, out var ip))
        {
            if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && ip.ScopeId != 0)
                return ("unknown.localhost", false, null);
            return (ip.ToString(), true, ip);
        }

        // Allow at most one trailing FQDN root dot (e.g., "example.com.")
        if (trimmed.EndsWith('.'))
            trimmed = trimmed[..^1];

        if (trimmed.Length == 0 || trimmed.Length > 253)
            return ("unknown.localhost", false, null);

        if (trimmed[0] == '.' || trimmed[^1] == '.')
            return ("unknown.localhost", false, null);

        // Validate every RFC 1035/1123 label: 1..63 chars, [a-zA-Z0-9-], no leading/trailing '-'.
        int labelStart = 0;
        var lowered = new char[trimmed.Length];
        for (int i = 0; i <= trimmed.Length; i++)
        {
            if (i == trimmed.Length || trimmed[i] == '.')
            {
                int labelLen = i - labelStart;
                if (labelLen <= 0 || labelLen > 63)
                    return ("unknown.localhost", false, null);
                if (trimmed[labelStart] == '-' || trimmed[i - 1] == '-')
                    return ("unknown.localhost", false, null);
                if (i < trimmed.Length)
                    lowered[i] = '.';
                labelStart = i + 1;
            }
            else
            {
                char ch = trimmed[i];
                if (ch >= 'A' && ch <= 'Z')
                    lowered[i] = (char)(ch + 32);
                else if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-')
                    lowered[i] = ch;
                else
                    return ("unknown.localhost", false, null);
            }
        }

        return (new string(lowered), false, null);
    }

    internal int RetiredCount => Volatile.Read(ref _retiredCount);

    internal void RetireCertForTesting(X509Certificate2 cert, DateTimeOffset retiredAtUtc)
    {
        lock (_retiredLock)
        {
            _retired.Enqueue((cert, retiredAtUtc));
            _retiredCount = _retired.Count;
        }
    }

    private void RetireCert(X509Certificate2 cert)
    {
        var now = DateTimeOffset.UtcNow;
        lock (_retiredLock)
        {
            _retired.Enqueue((cert, now));
            _retiredCount = _retired.Count;
        }
        SweepRetiredCerts(now);
    }

    private void SweepRetiredCerts() => SweepRetiredCerts(DateTimeOffset.UtcNow);

    internal void SweepRetiredCerts(DateTimeOffset nowUtc)
    {
        List<X509Certificate2>? toDispose = null;
        var cutoff = nowUtc - RetiredDisposeGrace;
        var emergencyCutoff = nowUtc - EmergencyRetiredDisposeGrace;

        // What/How/Why (SCR-20261222-11 v2, MED-08):
        // Serialize peek+dequeue under _retiredLock to eliminate the TryPeek/TryDequeue TOCTOU race
        // that could otherwise dispose a newly retired cert still inside the 25s handshake grace window.
        lock (_retiredLock)
        {
            while (_retired.Count > 0 && _retired.Peek().RetiredAt <= cutoff)
            {
                (toDispose ??= new List<X509Certificate2>()).Add(_retired.Dequeue().Cert);
            }

            while (_retired.Count > MaxRetiredCerts * 4 && _retired.Peek().RetiredAt <= emergencyCutoff)
            {
                (toDispose ??= new List<X509Certificate2>()).Add(_retired.Dequeue().Cert);
            }

            _retiredCount = _retired.Count;
        }

        if (toDispose is not null)
        {
            foreach (var cert in toDispose)
            {
                try { cert.Dispose(); } catch { }
            }
        }
    }

    private void ThrowIfDisposed()
    {
        if (Volatile.Read(ref _disposed) != 0)
            throw new ObjectDisposedException(nameof(CertificateAuthority));
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        _lifecycleLock.EnterWriteLock();
        try
        {
            lock (_signingLock)
            {
                try { _sharedLeafEcdsa.Dispose(); } catch { }
                try { _rootCa.Dispose(); } catch { }
            }

            foreach (var kvp in _leafCache)
            {
                if (_leafCache.TryRemove(kvp))
                {
                    try { kvp.Value.Cert.Dispose(); } catch { }
                }
            }

            List<X509Certificate2> retiredToDispose;
            lock (_retiredLock)
            {
                retiredToDispose = new List<X509Certificate2>(_retired.Count);
                while (_retired.Count > 0)
                    retiredToDispose.Add(_retired.Dequeue().Cert);
                _retiredCount = 0;
            }
            foreach (var cert in retiredToDispose)
            {
                try { cert.Dispose(); } catch { }
            }

            for (int i = 0; i < _hostForgeStripes.Length; i++)
            {
                try { _hostForgeStripes[i].Dispose(); } catch { }
            }
        }
        finally
        {
            _lifecycleLock.ExitWriteLock();
            _lifecycleLock.Dispose();
        }
    }
}
