namespace Magen.Interception;

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Threading;
using Magen.Shared;

/// <summary>
/// TRUST CLASSIFIER (Magen 2.4).
///
/// Layer L0 Ultra-Funnel:
/// - O(1) RAM cache keyed by (PID, ProcessStartTimeUtcTicks) with extended 10-min TTL for TrustedSystem.
/// - Optional persistent disk-backed <see cref="IPersistentProcessTrustLedger"/> so legitimate signed
///   background apps (Windows Update, Defender, OneDrive, Office, Teams, Zoom, VS Code) verify ONCE
///   and bypass MITM/AI in nanoseconds, while browsers remain pinned to UntrustedWeb.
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
    /// [R08-P1-02] Microsoft-signed dual-use Living-Off-The-Land Binaries (LOLBins) capable of
    /// fetching arbitrary web content. Even with a valid Microsoft Authenticode signature under
    /// System32, these binaries MUST NEVER receive TrustedSystem bypass and always inspect via MITM.
    /// </summary>
    private static readonly HashSet<string> DualUseSignedBinariesDenyBypass = new(StringComparer.OrdinalIgnoreCase)
    {
        "curl.exe",
        "powershell.exe",
        "pwsh.exe",
        "certutil.exe",
        "bitsadmin.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "winget.exe",
        "wsl.exe",
        "wslhost.exe",
        "hh.exe",
    };

    private static readonly int MaxEvictionQueueEntries = Constants.TrustCacheCapacity * 2;

    private readonly IProcessReputationProvider _reputation;
    private readonly TrustPolicyDocument _policy;
    private readonly Func<uint, long?> _getProcessStartTimeUtcTicks;
    private readonly bool _useAtomicWindowsIdentity;
    private readonly IPersistentProcessTrustLedger? _processLedger;

    private readonly ConcurrentDictionary<ProcessCacheKey, (TrustDecision Decision, long ExpiresTicks)> _cache = new();
    private readonly ConcurrentQueue<ProcessCacheKey> _evictionQueue = new();
    private int _evicting;

    public TrustClassifier(
        IProcessReputationProvider reputation,
        TrustPolicyDocument? policy = null,
        Func<uint, long?>? getProcessStartTimeUtcTicks = null,
        IPersistentProcessTrustLedger? processLedger = null)
    {
        _reputation = reputation ?? throw new ArgumentNullException(nameof(reputation));
        _policy = policy ?? TrustPolicyDocument.AllInspect;
        _getProcessStartTimeUtcTicks = getProcessStartTimeUtcTicks ?? ProcessAuthenticator.TryGetProcessStartTimeUtcTicks;
        _useAtomicWindowsIdentity = OperatingSystem.IsWindows()
            && getProcessStartTimeUtcTicks is null
            && ReferenceEquals(_reputation, AuthenticodeProcessReputationProvider.Instance);
        _processLedger = processLedger;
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

        // BUG-07 fix: memoize signer publisher & signature validity per Evaluate() call
        // so WinVerifyTrust is never invoked twice for the same imagePath.
        bool publisherFetched = false;
        string? cachedPublisher = null;
        bool signatureFetched = false;
        bool? cachedSignatureValid = null;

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

        // ── PASS 1 (INT-04): PolicyBlocked rules ALWAYS run FIRST — strictly BEFORE persistent ledger fast-path.
        foreach (var rule in _policy.Rules)
        {
            if (rule.GrantedTrust != TrafficTrust.PolicyBlocked) continue;
            if (MatchesRule(rule, lowerPath, GetPublisherOnce))
                return new TrustDecision(TrafficTrust.PolicyBlocked, TrustAction.Block, rule.Id, imagePath);
        }

        // Layer L0 Persistent Signed-Process Ledger fast-path:
        // Browsers are NEVER eligible for TrustedSystem bypass (always pinned to UntrustedWeb/full policy).
        ProcessTrustIdentity fileIdentity = default;
        bool hasFileIdentity = false;
        if (_processLedger is not null && !denyTrustedBypass)
        {
            hasFileIdentity = PersistentSignedProcessTrustLedger.TryBuildIdentityFromFile(
                imagePath, certSha256Thumbprint: string.Empty, out fileIdentity);
            if (hasFileIdentity && _processLedger.TryLookup(in fileIdentity, out var persisted) &&
                persisted.Trust == TrafficTrust.TrustedSystem)
            {
                return persisted;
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

            if (_processLedger is not null &&
                !denyTrustedBypass &&
                hasFileIdentity &&
                resolved.Trust == TrafficTrust.TrustedSystem)
            {
                var recordId = fileIdentity with { CertSha256Thumbprint = GetPublisherOnce() ?? string.Empty };
                _processLedger.Record(in recordId, resolved);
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
    /// Returns true if the executable is a Microsoft-signed dual-use LOLBin (by filename or PE OriginalFilename)
    /// that must never bypass MITM inspection ([R08-P1-02]).
    /// </summary>
    internal static bool IsDualUseLolBin(string imagePath)
        => MatchesPinnedExecutableSet(imagePath, DualUseSignedBinariesDenyBypass);

    private static bool MatchesPinnedExecutableSet(string imagePath, HashSet<string> set)
    {
        int lastSep = imagePath.LastIndexOfAny(new[] { '\\', '/' });
        string fileName = lastSep >= 0 ? imagePath[(lastSep + 1)..] : imagePath;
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

    private static string ExtractFileNameCrossPlatform(string path)
    {
        if (string.IsNullOrEmpty(path)) return string.Empty;
        int sep = path.LastIndexOfAny(['\\', '/']);
        return sep >= 0 ? path[(sep + 1)..] : path;
    }

    private static bool MatchesPublisher(string publisherPattern, string? pub)
    {
        if (string.IsNullOrWhiteSpace(publisherPattern) || string.IsNullOrWhiteSpace(pub))
            return false;

        return string.Equals(pub.Trim(), publisherPattern.Trim(), StringComparison.OrdinalIgnoreCase);
    }
}
