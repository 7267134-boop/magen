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
    private static readonly TimeSpan RetiredDisposeGrace = TimeSpan.FromSeconds(60);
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
    private readonly ConcurrentQueue<(X509Certificate2 Cert, DateTimeOffset RetiredAt)> _retired = new();
    private int _retiredCount;
    private int _disposed;

    public bool AutoInstallRootCaAtRuntime { get; }

    /// <summary>
    /// [R12-P1-02] Read-only check verifying whether this instance's Root CA is trusted in LocalMachine\Root.
    /// Allows /api/status and the UI to surface a clear warning instead of failing silently with an ephemeral CA.
    /// </summary>
    public bool IsRootCaTrustedInMachineStore()
    {
        ThrowIfDisposed();
        try
        {
            using var rootStore = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
            rootStore.Open(OpenFlags.ReadOnly);
            var matches = rootStore.Certificates.Find(
                X509FindType.FindByThumbprint, _rootCa.Thumbprint, validOnly: false);
            var trusted = matches.Count > 0;
            foreach (var c in matches) c.Dispose();
            return trusted;
        }
        catch
        {
            return false;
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
                if (rootStoreInstaller is not null)
                    rootStoreInstaller(existing);
                else
                    TryEnsurePublicCertInRootStore(existing);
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

            using (var myStore = new X509Store(StoreName.My, StoreLocation.LocalMachine))
            {
                myStore.Open(OpenFlags.ReadWrite);
                myStore.Add(persisted);
            }

            if (OperatingSystem.IsWindows())
                TryLockPrivateKeyToSystemOnly(persisted);

            // Install PUBLIC-ONLY cert (zero private key) into LocalMachine\Root.
            if (rootStoreInstaller is not null)
                rootStoreInstaller(persisted);
            else
                TryEnsurePublicCertInRootStore(persisted);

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
                    var simpleName = cert.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
                    if (string.Equals(simpleName, CaCommonName, StringComparison.Ordinal))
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

            X509Certificate2? selected = null;
            foreach (var cert in matches)
            {
                // Exact SimpleName (CN) match prevents substring spoofing in LocalMachine\My.
                var simpleName = cert.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
                // MITM-08: Verify NotBefore <= now and BasicConstraints.CertificateAuthority == true.
                var isCa = cert.Extensions.OfType<X509BasicConstraintsExtension>().Any(e => e.CertificateAuthority);
                if (selected is null &&
                    string.Equals(simpleName, CaCommonName, StringComparison.Ordinal) &&
                    cert.HasPrivateKey &&
                    isCa &&
                    cert.NotBefore.ToUniversalTime() <= DateTime.UtcNow &&
                    cert.NotAfter.ToUniversalTime() > DateTime.UtcNow.AddDays(30))
                {
                    selected = cert;
                }
                else
                {
                    cert.Dispose();
                }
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
    private static void TryEnsurePublicCertInRootStore(X509Certificate2 caCert)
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
            // Best-effort when non-elevated.
        }
    }

    /// <summary>
    /// Restricts the persisted Windows CNG/CAPI private key file ACL strictly to NT AUTHORITY\SYSTEM.
    /// </summary>
    [SupportedOSPlatform("windows")]
    private static void TryLockPrivateKeyToSystemOnly(X509Certificate2 cert)
    {
        try
        {
            string? uniqueKeyName = null;
            using (var rsa = cert.GetRSAPrivateKey())
            {
                if (rsa is RSACng cng)
                    uniqueKeyName = cng.Key.UniqueName;
            }

            if (string.IsNullOrWhiteSpace(uniqueKeyName))
                return;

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
                security.SetOwner(systemSid);
                security.AddAccessRule(new FileSystemAccessRule(
                    systemSid,
                    FileSystemRights.FullControl,
                    AccessControlType.Allow));

                fileInfo.SetAccessControl(security);
                break;
            }
        }
        catch (Exception)
        {
            // Non-admin or non-persisted key container -> skip silently.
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
        ThrowIfDisposed();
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
        // [R12-P2-02] Reuse per-instance ECDSA P-256 leaf key (~15x faster signing & smaller TLS Certificate messages).
        var leafEcdsa = _sharedLeafEcdsa;
        var sanBuilder = new SubjectAlternativeNameBuilder();
        if (isIp && ipAddress is not null)
            sanBuilder.AddIpAddress(ipAddress);
        else
            sanBuilder.AddDnsName(normalizedHost);

        // X.500 DN injection defense: use X500DistinguishedNameBuilder instead of raw string interpolation.
        var cnValue = normalizedHost.Length > 64 ? normalizedHost[..64] : normalizedHost;
        var dnBuilder = new X500DistinguishedNameBuilder();
        dnBuilder.AddCommonName(cnValue);

        var req = new CertificateRequest(dnBuilder.Build(), leafEcdsa, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(sanBuilder.Build());
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new("1.3.6.1.5.5.7.3.1") }, true));

        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F; // positive ASN.1 integer per RFC 5280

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
        using var signedWithKey = signedPublic.CopyWithPrivateKey(leafEcdsa);

        var pfx = signedWithKey.Export(X509ContentType.Pfx);
        try
        {
            // SCR-20261213-02: Windows Schannel (SslStream.AuthenticateAsServerAsync) rejects
            // certificates loaded with X509KeyStorageFlags.EphemeralKeySet (SEC_E_NO_CREDENTIALS),
            // causing immediate TLS EOF on every intercepted HTTPS connection.
            // Use non-persisted UserKeySet (fallback MachineKeySet for profile-less service tokens)
            // on Windows so Schannel can sign handshakes and Dispose() removes the temp key container.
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
                    return X509CertificateLoader.LoadPkcs12(
                        pfx,
                        password: null,
                        keyStorageFlags: X509KeyStorageFlags.MachineKeySet);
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

    private static (string Host, bool IsIp, IPAddress? Ip) NormalizeAndSanitizeHost(string? rawHost)
    {
        var trimmed = (rawHost ?? string.Empty).Trim();
        if (trimmed.Length == 0)
            return ("unknown.localhost", false, null);

        // Strip brackets from IPv6 literals like "[::1]"
        if (trimmed.StartsWith('[') && trimmed.EndsWith(']') && trimmed.Length > 2)
            trimmed = trimmed[1..^1];

        if (IPAddress.TryParse(trimmed, out var ip))
            return (ip.ToString(), true, ip);

        // Strip any characters disallowed in DNS names (prevents X.500 DN injection & malformed SANs).
        var sb = new StringBuilder(trimmed.Length);
        foreach (var ch in trimmed)
        {
            if ((ch >= 'a' && ch <= 'z') ||
                (ch >= 'A' && ch <= 'Z') ||
                (ch >= '0' && ch <= '9') ||
                ch == '.' || ch == '-' || ch == '_')
            {
                sb.Append(char.ToLowerInvariant(ch));
            }
        }

        var sanitized = sb.ToString().Trim('.');
        if (sanitized.Length == 0 || sanitized.Length > 253)
            return ("unknown.localhost", false, null);

        return (sanitized, false, null);
    }

    private void RetireCert(X509Certificate2 cert)
    {
        _retired.Enqueue((cert, DateTimeOffset.UtcNow));
        Interlocked.Increment(ref _retiredCount);
        SweepRetiredCerts();
    }

    private void SweepRetiredCerts()
    {
        var cutoff = DateTimeOffset.UtcNow - RetiredDisposeGrace;

        // 1) Dispose retired certs past the 60s grace window.
        while (_retired.TryPeek(out var head) && head.RetiredAt <= cutoff)
        {
            if (_retired.TryDequeue(out var item))
            {
                Interlocked.Decrement(ref _retiredCount);
                try { item.Cert.Dispose(); } catch { }
            }
        }

        // BUG-09 fix: never prematurely dispose certs still within RetiredDisposeGrace (prevents
        // ObjectDisposedException on in-flight SslStream.AuthenticateAsServerAsync handshakes).
        // Only trim beyond 4x MaxRetiredCerts if retired at least 5 seconds ago.
        var emergencyCutoff = DateTimeOffset.UtcNow - TimeSpan.FromSeconds(5);
        while (Volatile.Read(ref _retiredCount) > MaxRetiredCerts * 4 &&
               _retired.TryPeek(out var emergencyHead) && emergencyHead.RetiredAt <= emergencyCutoff)
        {
            if (_retired.TryDequeue(out var item))
            {
                Interlocked.Decrement(ref _retiredCount);
                try { item.Cert.Dispose(); } catch { }
            }
            else break;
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
        try { _sharedLeafEcdsa.Dispose(); } catch { }

        foreach (var kvp in _leafCache)
        {
            if (_leafCache.TryRemove(kvp))
            {
                try { kvp.Value.Cert.Dispose(); } catch { }
            }
        }

        while (_retired.TryDequeue(out var item))
        {
            Interlocked.Decrement(ref _retiredCount);
            try { item.Cert.Dispose(); } catch { }
        }

        for (int i = 0; i < _hostForgeStripes.Length; i++)
        {
            try { _hostForgeStripes[i].Dispose(); } catch { }
        }

        try { _rootCa.Dispose(); } catch { }
    }
}
