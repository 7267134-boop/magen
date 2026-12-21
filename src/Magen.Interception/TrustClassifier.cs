namespace Magen.Interception;

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using Magen.Shared;

/// <summary>
/// TRUST CLASSIFIER (Magen 3.7.3 — SCR-20261221-03 Hardened).
///
/// Layer L0 Ultra-Funnel:
/// - O(1) RAM cache keyed by (PID, ProcessStartTimeUtcTicks) with extended 10-min TTL for TrustedSystem.
/// - Optional persistent disk-backed <see cref="IPersistentProcessTrustLedger"/> pinned strictly by real
///   Authenticode SHA-256 certificate thumbprint (CRIT-20 — never empty string or publisher display name).
/// - Comprehensive deny-bypass pinning for browsers, WebView2, and 40+ Microsoft/dual-use LOLBins (HIGH-31).
/// </summary>
internal sealed class TrustClassifier
{
    private readonly record struct ProcessCacheKey(uint Pid, long ProcessStartTimeUtcTicks);

    private static readonly HashSet<string> PinnedBrowserExecutables = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
        "brave.exe",
        "opera.exe",
        "vivaldi.exe",
        "arc.exe",
        "tor.exe",
        "waterfox.exe",
        "librewolf.exe",
    };

    /// <summary>
    /// [R08-P1-02 / SCR-20261221-03 / HIGH-31] Dual-use Living-Off-The-Land Binaries (LOLBins),
    /// WebView2 hosts, and script/dev runtimes capable of fetching arbitrary web content.
    /// Even with a valid Microsoft Authenticode signature under System32, these binaries MUST NEVER
    /// receive TrustedSystem bypass and ALWAYS inspect via MITM.
    /// </summary>
    private static readonly HashSet<string> DualUseSignedBinariesDenyBypass = new(StringComparer.OrdinalIgnoreCase)
    {
        "curl.exe",
        "powershell.exe",
        "pwsh.exe",
        "certutil.exe",
        "certreq.exe",
        "bitsadmin.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "winget.exe",
        "wsl.exe",
        "wslhost.exe",
        "hh.exe",
        "msedgewebview2.exe",
        "wscript.exe",
        "cscript.exe",
        "msiexec.exe",
        "msbuild.exe",
        "tar.exe",
        "robocopy.exe",
        "python.exe",
        "python3.exe",
        "pythonw.exe",
        "node.exe",
        "cmd.exe",
        "ftp.exe",
        "ssh.exe",
        "scp.exe",
        "sftp.exe",
        "finger.exe",
        "esentutl.exe",
        "expand.exe",
        "extrac32.exe",
        "makecab.exe",
        "replace.exe",
        "findstr.exe",
        "desktopimgdownldr.exe",
        "installutil.exe",
        "regasm.exe",
        "regsvcs.exe",
        "cmstp.exe",
        "odbcconf.exe",
        "forfiles.exe",
        "pcalua.exe",
    };

    internal static IReadOnlyCollection<string> DualUseDenyBypassList => DualUseSignedBinariesDenyBypass;

    private static readonly int MaxEvictionQueueEntries = Constants.TrustCacheCapacity * 2;

    private readonly IProcessReputationProvider _reputation;
    private readonly TrustPolicyDocument _policy;
    private readonly Func<uint, long?> _getProcessStartTimeUtcTicks;
    private readonly Func<string, string?> _getCertSha256Thumbprint;
    private readonly bool _useAtomicWindowsIdentity;
    private readonly IPersistentProcessTrustLedger? _processLedger;

    private readonly ConcurrentDictionary<ProcessCacheKey, (TrustDecision Decision, long ExpiresTicks)> _cache = new();
    private readonly ConcurrentQueue<ProcessCacheKey> _evictionQueue = new();
    private int _evicting;

    public TrustClassifier(
        IProcessReputationProvider reputation,
        TrustPolicyDocument? policy = null,
        Func<uint, long?>? getProcessStartTimeUtcTicks = null,
        IPersistentProcessTrustLedger? processLedger = null,
        Func<string, string?>? getCertSha256Thumbprint = null)
    {
        _reputation = reputation ?? throw new ArgumentNullException(nameof(reputation));
        _policy = policy ?? TrustPolicyDocument.AllInspect;
        _getProcessStartTimeUtcTicks = getProcessStartTimeUtcTicks ?? ProcessAuthenticator.TryGetProcessStartTimeUtcTicks;
        _getCertSha256Thumbprint = getCertSha256Thumbprint ?? TryGetSignerCertSha256Thumbprint;
        _useAtomicWindowsIdentity = OperatingSystem.IsWindows()
            && getProcessStartTimeUtcTicks is null
            && ReferenceEquals(_reputation, AuthenticodeProcessReputationProvider.Instance);
        _processLedger = processLedger;
    }

    /// <summary>
    /// Extracts the real SHA-256 certificate thumbprint from an Authenticode-signed PE binary (CRIT-20).
    /// Returns null if the file is missing, unsigned, or cannot be parsed.
    /// </summary>
    internal static string? TryGetSignerCertSha256Thumbprint(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            return null;

        try
        {
#pragma warning disable SYSLIB0057
            using var baseCert = X509Certificate2.CreateFromSignedFile(filePath);
#pragma warning restore SYSLIB0057
            using var cert = X509CertificateLoader.LoadCertificate(baseCert.GetRawCertData());
            string hash = cert.GetCertHashString(HashAlgorithmName.SHA256);
            return string.IsNullOrWhiteSpace(hash) ? null : hash;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>Evaluate once per flow. Never throws (fail-safe doctrine).</summary>
    public TrustDecision Classify(uint pid, long nowTicks)
    {
        try
        {
            long? startTimeTicks = null;
            string? preResolvedImagePath = null;

            if (pid != 0)
            {
                // INT-07: Acquire startTime + imagePath from one OpenProcess handle to prevent PID-reuse TOCTOU.
                if (_useAtomicWindowsIdentity &&
                    ProcessAuthenticator.TryGetProcessIdentityWindows(pid, out var atomicPath, out var atomicTicks))
                {
                    preResolvedImagePath = atomicPath;
                    startTimeTicks = atomicTicks;
                }
                else
                {
                    startTimeTicks = _getProcessStartTimeUtcTicks(pid);
                }
            }

            if (startTimeTicks.HasValue)
            {
                var key = new ProcessCacheKey(pid, startTimeTicks.Value);
                if (_cache.TryGetValue(key, out var cached))
                {
                    if (nowTicks < cached.ExpiresTicks)
                        return cached.Decision;
                    _cache.TryRemove(key, out _);
                }

                var decision = Evaluate(pid, preResolvedImagePath);

                // Magen 2.4 Layer L0: TrustedSystem pinned by (pid, startTimeTicks) uses extended 10-min RAM TTL.
                var ttl = decision.Trust switch
                {
                    TrafficTrust.TrustedSystem => Constants.ProcessCacheTtlTrustedSystem,
                    TrafficTrust.KnownApplication or TrafficTrust.UntrustedWeb => TimeSpan.FromSeconds(60),
                    _ => TimeSpan.FromSeconds(15),
                };

                if (_cache.Count >= Constants.TrustCacheCapacity || _evictionQueue.Count >= MaxEvictionQueueEntries)
                    EvictBatch(nowTicks);

                _cache[key] = (decision, nowTicks + ttl.Ticks);
                if (_evictionQueue.Count < MaxEvictionQueueEntries)
                    _evictionQueue.Enqueue(key);
                return decision;
            }

            // Start time unavailable: evaluate directly without caching under bare PID.
            return Evaluate(pid, preResolvedImagePath);
        }
        catch (Exception)
        {
            return TrustDecision.FailSafeInspect("classifier-exception");
        }
    }

    /// <summary>BUG-12 fix: O(1)-amortized FIFO/batch eviction without allocating Lists or O(N^2) scans.</summary>
    private void EvictBatch(long nowTicks)
    {
        if (Interlocked.CompareExchange(ref _evicting, 1, 0) != 0)
            return;

        try
        {
            int targetRemove = Math.Max(1, Constants.TrustCacheCapacity / 10);
            int removed = 0;

            while (removed < targetRemove && _evictionQueue.TryDequeue(out var key))
            {
                if (_cache.TryRemove(key, out _))
                    removed++;
            }

            if (_cache.Count >= Constants.TrustCacheCapacity)
            {
                foreach (var kv in _cache)
                {
                    if (removed >= targetRemove) break;
                    if (kv.Value.ExpiresTicks <= nowTicks || _cache.Count >= Constants.TrustCacheCapacity)
                    {
                        if (_cache.TryRemove(kv.Key, out _))
                            removed++;
                    }
                }
            }
        }
        finally
        {
            Volatile.Write(ref _evicting, 0);
        }
    }

    private TrustDecision Evaluate(uint pid, string? preResolvedImagePath = null)
    {
        if (!_policy.TrustEnabled || pid == 0)
            return TrustDecision.FailSafeInspect(_policy.TrustEnabled ? "pid-0" : "trust-disabled");

        string? imagePath = preResolvedImagePath;
        if (string.IsNullOrWhiteSpace(imagePath))
        {
            try { imagePath = _reputation.GetImagePath(pid); }
            catch { return TrustDecision.FailSafeInspect("provider-throw"); }
        }

        if (string.IsNullOrWhiteSpace(imagePath))
            return TrustDecision.FailSafeInspect("no-image-path");

        var lowerPath = imagePath.ToLowerInvariant();
        bool isPinnedBrowser = IsPinnedBrowser(imagePath);
        bool isDualUseLolBin = !isPinnedBrowser && IsDualUseLolBin(imagePath);
        bool denyTrustedBypass = isPinnedBrowser || isDualUseLolBin;

        // BUG-07 fix: memoize signer publisher, signature validity, and real SHA-256 cert thumbprint per Evaluate() call.
        bool publisherFetched = false;
        string? cachedPublisher = null;
        bool signatureFetched = false;
        bool? cachedSignatureValid = null;
        bool thumbprintFetched = false;
        string? cachedThumbprint = null;

        string? GetPublisherOnce()
        {
            if (!publisherFetched)
            {
                publisherFetched = true;
                try { cachedPublisher = _reputation.GetSignerPublisher(imagePath); }
                catch { cachedPublisher = null; }
            }
            return cachedPublisher;
        }

        bool? IsSignatureValidOnce()
        {
            if (!signatureFetched)
            {
                signatureFetched = true;
                try { cachedSignatureValid = _reputation.IsSignatureValid(imagePath); }
                catch { cachedSignatureValid = null; }
            }
            return cachedSignatureValid;
        }

        string? GetCertThumbprintOnce()
        {
            if (!thumbprintFetched)
            {
                thumbprintFetched = true;
                try { cachedThumbprint = _getCertSha256Thumbprint(imagePath); }
                catch { cachedThumbprint = null; }
            }
            return cachedThumbprint;
        }

        // ── PASS 1 (INT-04): PolicyBlocked rules ALWAYS run FIRST — strictly BEFORE persistent ledger fast-path.
        foreach (var rule in _policy.Rules)
        {
            if (rule.GrantedTrust != TrafficTrust.PolicyBlocked) continue;
            if (MatchesRule(rule, lowerPath, GetPublisherOnce))
                return new TrustDecision(TrafficTrust.PolicyBlocked, TrustAction.Block, rule.Id, imagePath);
        }

        // Layer L0 Persistent Signed-Process Ledger fast-path (SCR-20261221-03 / CRIT-20):
        // Browsers & LOLBins are NEVER eligible; lookup REQUIRES a real non-empty SHA-256 certificate thumbprint.
        ProcessTrustIdentity fileIdentity = default;
        bool hasFileIdentity = false;
        if (_processLedger is not null && !denyTrustedBypass)
        {
            var thumbprint = GetCertThumbprintOnce();
            if (!string.IsNullOrWhiteSpace(thumbprint))
            {
                hasFileIdentity = PersistentSignedProcessTrustLedger.TryBuildIdentityFromFile(
                    imagePath, certSha256Thumbprint: thumbprint, out fileIdentity);
                if (hasFileIdentity && _processLedger.TryLookup(in fileIdentity, out var persisted) &&
                    persisted.Trust == TrafficTrust.TrustedSystem &&
                    persisted.Action == TrustAction.BypassDeepInspection)
                {
                    return persisted;
                }
            }
        }

        // ── PASS 2: Positive trust / known-app rules (signature required by default).
        foreach (var rule in _policy.Rules)
        {
            if (rule.GrantedTrust == TrafficTrust.PolicyBlocked) continue;
            if (!MatchesRule(rule, lowerPath, GetPublisherOnce)) continue;

            if (rule.RequireSignature)
            {
                if (IsSignatureValidOnce() != true)
                    return TrustDecision.FailSafeInspect($"unsigned:{rule.Id}");
            }

            var resolved = rule.GrantedTrust switch
            {
                TrafficTrust.TrustedSystem when isPinnedBrowser => new TrustDecision(
                    TrafficTrust.UntrustedWeb, TrustAction.InspectFull, $"browser-pinned:{rule.Id}", imagePath),
                TrafficTrust.TrustedSystem when isDualUseLolBin => new TrustDecision(
                    TrafficTrust.UntrustedWeb, TrustAction.InspectFull, $"lolbin-pinned:{rule.Id}", imagePath),
                TrafficTrust.TrustedSystem => TrustDecision.TrustedSystem(rule.Id, imagePath),
                TrafficTrust.KnownApplication => new TrustDecision(
                    TrafficTrust.KnownApplication, TrustAction.InspectMetadata, rule.Id, imagePath),
                TrafficTrust.UntrustedWeb => new TrustDecision(
                    TrafficTrust.UntrustedWeb, TrustAction.InspectFull, rule.Id, imagePath),
                _ => TrustDecision.FailSafeInspect($"unsupported-trust:{rule.Id}")
            };

            // SCR-20261221-03 (CRIT-20): Persist strictly with verified SHA-256 cert thumbprint (never publisher name).
            if (_processLedger is not null &&
                !denyTrustedBypass &&
                hasFileIdentity &&
                !string.IsNullOrWhiteSpace(fileIdentity.CertSha256Thumbprint) &&
                resolved.Trust == TrafficTrust.TrustedSystem &&
                resolved.Action == TrustAction.BypassDeepInspection)
            {
                _processLedger.Record(in fileIdentity, resolved);
            }

            return resolved;
        }

        return new TrustDecision(TrafficTrust.Unknown, TrustAction.InspectFull,
            "no-rule", lowerPath);
    }

    /// <summary>
    /// Returns true if the executable is a pinned browser by filename OR PE OriginalFilename
    /// metadata (prevents copy/rename bypass of browser pinning, INT-06).
    /// </summary>
    internal static bool IsPinnedBrowser(string imagePath)
        => MatchesPinnedExecutableSet(imagePath, PinnedBrowserExecutables);

    /// <summary>
    /// Returns true if the executable is a dual-use LOLBin or WebView2 host (by filename or PE OriginalFilename)
    /// that must never bypass MITM inspection ([R08-P1-02 / HIGH-31]).
    /// </summary>
    internal static bool IsDualUseLolBin(string imagePath)
        => MatchesPinnedExecutableSet(imagePath, DualUseSignedBinariesDenyBypass);

    private static bool MatchesPinnedExecutableSet(string imagePath, HashSet<string> set)
    {
        string fileName = CanonicalizeFileName(imagePath);
        if (!string.IsNullOrEmpty(fileName) && set.Contains(fileName))
            return true;

        try
        {
            if (File.Exists(imagePath))
            {
                var origName = FileVersionInfo.GetVersionInfo(imagePath).OriginalFilename;
                if (!string.IsNullOrWhiteSpace(origName) &&
                    set.Contains(origName.Trim()))
                {
                    return true;
                }
            }
        }
        catch
        {
            // Non-PE or unreadable metadata: fall back to filename check above.
        }

        return false;
    }

    private static bool MatchesRule(TrustRule rule, string lowerPath, Func<string?> getPublisher)
    {
        if (string.IsNullOrWhiteSpace(rule.Pattern)) return false;

        return rule.MatchType switch
        {
            TrustRuleMatchType.PathPrefix =>
                ProcessAuthenticator.IsPathUnderPrefix(lowerPath, rule.Pattern.ToLowerInvariant()),
            TrustRuleMatchType.FileNameExact =>
                string.Equals(ExtractFileNameCrossPlatform(lowerPath), rule.Pattern, StringComparison.OrdinalIgnoreCase),
            TrustRuleMatchType.PublisherExact =>
                MatchesPublisher(rule.Pattern, getPublisher()),
            _ => false
        };
    }

    internal static string CanonicalizeFileName(string imagePath)
    {
        if (string.IsNullOrWhiteSpace(imagePath)) return string.Empty;
        int lastSep = imagePath.LastIndexOfAny(new[] { '\\', '/' });
        string name = lastSep >= 0 ? imagePath[(lastSep + 1)..] : imagePath;
        int ads = name.IndexOf(':');
        if (ads >= 0) name = name[..ads];
        return name.TrimEnd(' ', '.');
    }

    private static string ExtractFileNameCrossPlatform(string path)
    {
        if (string.IsNullOrEmpty(path)) return string.Empty;
        return CanonicalizeFileName(path);
    }

    private static bool MatchesPublisher(string publisherPattern, string? pub)
    {
        if (string.IsNullOrWhiteSpace(publisherPattern) || string.IsNullOrWhiteSpace(pub))
            return false;

        return string.Equals(pub.Trim(), publisherPattern.Trim(), StringComparison.OrdinalIgnoreCase);
    }
}
