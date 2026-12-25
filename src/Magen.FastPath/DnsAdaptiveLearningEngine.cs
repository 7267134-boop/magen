namespace Magen.FastPath;

using System.Collections.Concurrent;
using Magen.Shared;

/// <summary>
/// MAGEN 3.2 HARDENED ADAPTIVE DNS LEARNING ENGINE.
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why):
/// - What: Hardens DnsAdaptiveLearningEngine per Shabbat Council Division-3 Verdict ([R10-P0-02], [R10-P0-03], [R01-P0-03]):
///   1. NEVER writes adaptive clean promotions into DynamicListStore (which is strictly reserved for
///      password-authenticated Admin/User rules so adaptive learning can NEVER bypass DNS categories or WhitelistOnlyMode).
///   2. Clean performance-hint promotion requires &gt;= 50 distinct content URLs (ignoring static assets .css/.js/.woff2/
///      favicon.ico/robots.txt/manifest.json) across &gt;= 3 distinct 10-minute time windows, and records ONLY a
///      tier-scoped SiteReputationStore hint (never a DNS category bypass!).
///   3. Uses keyed 128-bit ComputeBlindKey(VerdictNamespace.Domain, canonical) everywhere instead of unkeyed
///      HashStringKey ([R01-P0-03]), eliminating 100% cache-miss disconnect with ShardedDiskVerdictStore.
///   4. Fixes SharedHostingGuard with hierarchical suffix matching (IsSharedHostingOrPublicSuffix) so deep cloud
///      hosts like bucket1.s3.eu-central-1.amazonaws.com NEVER escalate to block s3.eu-central-1.amazonaws.com.
///   5. Bounds _tracker to 16,384 domains and _blockedSubdomainsByParent to 4,096 parents with oldest-entry eviction,
///      eliminating unbounded 24/7 RAM leaks.
/// - How: Uses ConcurrentDictionary with bounded eviction, hierarchical suffix checks, and Blind-Indexed disk writes.
/// - Why: Closes [R10-P0-02] (3-request whitelist bypass), [R10-P0-03] (cloud-wide S3 blocking + RAM leak), and
///   [R01-P0-03] (HMAC-128 vs XxHash64 key mismatch).
/// </remarks>
internal sealed class DnsAdaptiveLearningEngine
{
    public static readonly int CleanPromotionQuorum = 50;
    public static readonly int CleanPromotionMinTimeWindows = 3;
    public static readonly long CleanTimeWindowTicks = TimeSpan.FromMinutes(10).Ticks;
    public static readonly int BlockPromotionQuorum = 2;
    public static readonly int ParentEscalationSubdomainQuorum = 3;
    public static readonly int MaxTrackedDomains = 16_384;
    public static readonly int MaxTrackedParents = 4_096;

    // ProtectedAllowMask infrastructure suffixes that adaptive learning may NEVER auto-blacklist.
    private static readonly string[] ProtectedInfrastructureSuffixes =
    [
        "gov.il", "muni.il", "edu.il", "ac.il", "clalit.co.il", "maccabi4u.co.il",
        "leumi.co.il", "bankhapoalim.co.il", "discountbank.co.il", "btl.gov.il",
        "microsoft.com", "windowsupdate.com", "apple.com", "google.com"
    ];

    private static bool IsProtectedInfrastructure(string canonical)
    {
        for (int i = 0; i < ProtectedInfrastructureSuffixes.Length; i++)
        {
            string s = ProtectedInfrastructureSuffixes[i];
            if (canonical.Equals(s, StringComparison.Ordinal) ||
                (canonical.Length > s.Length && canonical.EndsWith(s, StringComparison.Ordinal) && canonical[canonical.Length - s.Length - 1] == '.'))
                return true;
        }
        return false;
    }

    private static string StripTrackingQuery(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return string.Empty;
        string trimmed = path.Trim();
        int hashIdx = trimmed.IndexOf('#');
        if (hashIdx >= 0) trimmed = trimmed[..hashIdx];
        int qIdx = trimmed.IndexOf('?');
        if (qIdx < 0) return trimmed.ToLowerInvariant();
        string basePath = trimmed[..qIdx];
        string query = trimmed[(qIdx + 1)..];
        var kept = new System.Collections.Generic.List<string>();
        foreach (string part in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            string lower = part.ToLowerInvariant();
            if (lower.StartsWith("utm_", StringComparison.Ordinal) ||
                lower.StartsWith("fbclid=", StringComparison.Ordinal) ||
                lower.StartsWith("gclid=", StringComparison.Ordinal) ||
                lower.StartsWith("mc_cid=", StringComparison.Ordinal) ||
                lower.StartsWith("mc_eid=", StringComparison.Ordinal))
                continue;
            kept.Add(lower);
        }
        return kept.Count == 0
            ? basePath.ToLowerInvariant()
            : basePath.ToLowerInvariant() + "?" + string.Join('&', kept);
    }

    // Multi-tenant cloud/hosting suffixes: neither the suffix nor any subdomain under it
    // should be domain-wide blocked or parent-escalated by adaptive learning.
    private static readonly string[] MultiTenantSharedHostSuffixes =
    [
        "amazonaws.com", "cloudfront.net", "github.io", "gitlab.io", "pages.dev",
        "workers.dev", "vercel.app", "netlify.app", "web.app", "firebaseapp.com",
        "azurewebsites.net", "herokuapp.com", "googleapis.com", "googleusercontent.com",
        "githubusercontent.com", "appspot.com", "blogspot.com", "wordpress.com",
        "wixsite.com", "squarespace.com", "shopify.com", "tumblr.com", "medium.com",
        "substack.com", "cloudflare.net", "fastly.net", "akamaiedge.net", "edgekey.net",
        "r2.dev", "blob.core.windows.net", "docs.google.com", "drive.google.com",
        "storage.googleapis.com", "cdn.discordapp.com", "discordapp.com", "discord.com",
        "telegra.ph", "t.me", "telegram.org", "fly.dev", "onrender.com", "railway.app",
        "replit.app", "glitch.me", "notion.so", "notion.site", "digitaloceanspaces.com",
        "backblazeb2.com", "b-cdn.net", "akamaized.net", "pastebin.com"
    ];

    // Effective-TLD public suffixes (SCR-20261213-03 P1 fix): ONLY exact matches (e.g. "co.il")
    // are protected from parent-escalation/blocking — individual registrable domains under them
    // (e.g. "example.co.il") MUST remain eligible for adaptive blocking and reputation hints.
    private static readonly string[] PublicSuffixes =
    [
        "co.il", "org.il", "net.il", "gov.il", "ac.il", "muni.il", "idf.il", "k12.il",
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.nz", "org.nz", "net.nz", "govt.nz",
        "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
        "co.kr", "or.kr", "go.kr", "ac.kr",
        "com.br", "org.br", "net.br", "gov.br",
        "com.mx", "org.mx", "gob.mx",
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
        "com.tw", "org.tw", "gov.tw", "edu.tw",
        "com.hk", "org.hk", "gov.hk", "edu.hk",
        "com.sg", "org.sg", "gov.sg", "edu.sg",
        "co.in", "org.in", "net.in", "gov.in", "ac.in",
        "co.za", "org.za", "gov.za", "ac.za",
        "com.tr", "org.tr", "gov.tr", "edu.tr",
        "com.ar", "org.ar", "gob.ar",
        "com.ua", "org.ua", "gov.ua",
        "com.pl", "net.pl", "org.pl", "gov.pl"
    ];

    private static readonly string[] IgnoredAssetSuffixes =
    [
        ".css", ".js", ".mjs", ".map", ".woff", ".woff2", ".ttf", ".otf", ".eot",
        ".ico", ".svg", "/favicon.ico", "/robots.txt", "/manifest.json", "/site.webmanifest"
    ];

    private sealed class DomainTrackState
    {
        public readonly object Sync = new();
        public int CleanHits;
        public int BlockHits;
        public long LastUpdatedTicks;
        public readonly HashSet<int> UniqueContentUrlHashes = new();
        public readonly HashSet<long> DistinctTimeWindows = new();
        public readonly HashSet<int> UniqueBlockPathHashes = new();
        public readonly HashSet<long> DistinctBlockTimeWindows = new();
        public bool HintPromoted;
    }

    private readonly ConcurrentDictionary<string, DomainTrackState> _tracker = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ConcurrentDictionary<string, byte>> _blockedSubdomainsByParent =
        new(StringComparer.Ordinal);

    private readonly DnsFeedbackCache _feedbackCache;
    private readonly DynamicListStore? _dynamicLists;
    private readonly IShardedVerdictStore? _diskStore;
    private readonly IUnifiedPolicyProvider? _policyProvider;
    private readonly ISiteReputationStore? _reputationStore;

    private long _cleanPromotions;
    private long _blockPromotions;
    private long _parentEscalations;
    private long _regressionDemotions;

    public DnsAdaptiveLearningEngine(
        DnsFeedbackCache feedbackCache,
        DynamicListStore? dynamicLists = null,
        IShardedVerdictStore? diskStore = null,
        IUnifiedPolicyProvider? policyProvider = null,
        ISiteReputationStore? reputationStore = null)
    {
        _feedbackCache = feedbackCache ?? throw new ArgumentNullException(nameof(feedbackCache));
        _dynamicLists = dynamicLists;
        _diskStore = diskStore;
        _policyProvider = policyProvider;
        _reputationStore = reputationStore;
    }

    public long CleanPromotions => Volatile.Read(ref _cleanPromotions);
    public long BlockPromotions => Volatile.Read(ref _blockPromotions);
    public long ParentEscalations => Volatile.Read(ref _parentEscalations);
    public long RegressionDemotions => Volatile.Read(ref _regressionDemotions);
    public int TrackedDomainCount => _tracker.Count;

    /// <summary>
    /// Returns true if the given parent domain equals or ends with a protected multi-tenant cloud
    /// or public suffix (e.g., "s3.eu-central-1.amazonaws.com" matches "amazonaws.com").
    /// </summary>
    internal static bool IsSharedHostingOrPublicSuffix(string parent)
    {
        if (string.IsNullOrEmpty(parent))
            return true;

        for (int i = 0; i < MultiTenantSharedHostSuffixes.Length; i++)
        {
            string suffix = MultiTenantSharedHostSuffixes[i];
            if (parent.Equals(suffix, StringComparison.Ordinal))
                return true;
            if (parent.Length > suffix.Length &&
                parent.EndsWith(suffix, StringComparison.Ordinal) &&
                parent[parent.Length - suffix.Length - 1] == '.')
            {
                return true;
            }
        }

        for (int i = 0; i < PublicSuffixes.Length; i++)
        {
            if (parent.Equals(PublicSuffixes[i], StringComparison.Ordinal))
                return true;
        }
        return false;
    }

    internal static bool IsIgnoredStaticAssetPath(string? pathAndQuery)
    {
        if (string.IsNullOrWhiteSpace(pathAndQuery))
            return false;

        string p = pathAndQuery.Trim();
        int q = p.IndexOfAny(['?', '#']);
        if (q >= 0) p = p[..q];

        for (int i = 0; i < IgnoredAssetSuffixes.Length; i++)
        {
            if (p.EndsWith(IgnoredAssetSuffixes[i], StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    /// <summary>
    /// Records a downstream verdict (from MITM/DOM/Vision/AI) and updates RAM feedback,
    /// Blind-Indexed L0.5 disk store, tier-scoped reputation hints, and parent escalation.
    /// </summary>
    public void RecordDownstreamVerdict(
        string domain,
        ActionDirective directive,
        double confidence = 0.85,
        string reason = "downstream-inspection",
        long? nowTicksOverride = null,
        string? observedPath = null)
    {
        var canonical = DomainVerdictEngine.Normalize(domain);
        if (canonical.Length == 0)
            return;

        var nowTicks = nowTicksOverride ?? DateTime.UtcNow.Ticks;
        var nowUtc = new DateTimeOffset(nowTicks, TimeSpan.Zero);
        byte intensityBucket = _policyProvider is not null
            ? (byte)Math.Clamp((int)Math.Round(_policyProvider.Current.Intensity), 0, 100)
            : (byte)50;

        if (_tracker.Count >= MaxTrackedDomains && !_tracker.ContainsKey(canonical))
        {
            EvictOldestTrackedDomain();
        }

        var state = _tracker.GetOrAdd(canonical, static _ => new DomainTrackState());
        Volatile.Write(ref state.LastUpdatedTicks, nowTicks);

        if (directive == ActionDirective.BlockConnection)
        {
            bool isSharedHost = IsSharedHostingOrPublicSuffix(canonical);
            long blockWindow = nowTicks / CleanTimeWindowTicks;
            string normObservedPath = StripTrackingQuery(observedPath);
            string blockKeyPath = normObservedPath.Length > 0
                ? normObservedPath
                : $"__root__:{blockWindow}";
            int blockPathHash = StringComparer.Ordinal.GetHashCode(blockKeyPath);

            int distinctBlocks;
            int priorCleans;
            lock (state.Sync)
            {
                if (state.UniqueBlockPathHashes.Count < 128)
                    state.UniqueBlockPathHashes.Add(blockPathHash);
                if (state.DistinctBlockTimeWindows.Count < 32)
                    state.DistinctBlockTimeWindows.Add(blockWindow);
                state.BlockHits = state.UniqueBlockPathHashes.Count;
                distinctBlocks = state.UniqueBlockPathHashes.Count;
                priorCleans = state.CleanHits;
                state.CleanHits = 0;
                state.UniqueContentUrlHashes.Clear();
                state.DistinctTimeWindows.Clear();
                state.HintPromoted = false;
            }

            // 1. Instant Regression Demotion: record negative evidence in SiteReputationStore (path-prefix isolated).
            if (priorCleans > 0)
            {
                Interlocked.Increment(ref _regressionDemotions);
            }

            if (_reputationStore is SiteReputationStore concreteRep)
            {
                concreteRep.RecordObservationForIntensity(
                    canonical, observedPath ?? "/", isSafe: false, ComputeCostTier.L4OnnxText, Math.Clamp(confidence, 0.85, 1.0), intensityBucket);
            }
            else
            {
                _reputationStore?.RecordObservation(canonical, observedPath ?? "/", isSafe: false, ComputeCostTier.L4OnnxText, Math.Clamp(confidence, 0.85, 1.0));
            }

            // 2. Magen 3.3 P0 Anti-Poisoning & Single-Hit Guard:
            //    NEVER block an entire domain for 30 days (or write domain-wide Block) from a single hit
            //    or on a multi-tenant shared host (r2.dev, docs.google.com, cdn.discordapp.com, etc.)!
            //    Require >= BlockPromotionQuorum distinct blocked paths on a dedicated domain.
            if (!isSharedHost && !IsProtectedInfrastructure(canonical) && distinctBlocks >= BlockPromotionQuorum)
            {
                _feedbackCache.Report(canonical, VerdictKind.Block, nowTicks);
                PersistBlindDomainVerdict(canonical, ActionDirective.BlockConnection, intensityBucket, Constants.DiskCacheTtlDomainBlock);

                if (_dynamicLists is not null)
                {
                    var entry = new DynamicListStore.DynamicEntry(
                        Domain: canonical,
                        IsBlock: true,
                        Priority: DynamicListStore.PriorityCloud,
                        Source: "adaptive-learning",
                        AddedUtc: nowUtc,
                        ExpiresUtc: nowUtc.AddDays(30),
                        Reason: $"{reason} (distinctBlocks={distinctBlocks}, conf={confidence:F2})");
                    if (_dynamicLists.Add(ListKind.Blacklist, entry, nowTicks))
                        Interlocked.Increment(ref _blockPromotions);
                }

                // 3. Parent-Domain Risk Escalation (strictly guarded by hierarchical SharedHostingGuard!).
                TryEscalateParentDomain(canonical, intensityBucket, nowTicks, nowUtc, reason);
            }
        }
        else if (directive == ActionDirective.RemoveNode || directive == ActionDirective.BlurNode)
        {
            // SCR-20261222-08 / HIGH-50 (What/How/Why):
            // - What: Treat partial moderation directives (RemoveNode / BlurNode) as negative/gray evidence,
            //   NEVER as a clean Allow pass.
            // - How: Resets clean-promotion streaks, increments regression demotions if prior cleans existed,
            //   removes any stale Allow entry in _feedbackCache (without downgrading an existing Block), and
            //   records negative observation in SiteReputationStore.
            // - Why: Prevents sites containing blurred/removed immodest elements from accumulating FastAllow.
            int priorCleans;
            lock (state.Sync)
            {
                priorCleans = state.CleanHits;
                state.CleanHits = 0;
                state.UniqueContentUrlHashes.Clear();
                state.DistinctTimeWindows.Clear();
                state.HintPromoted = false;
            }

            if (priorCleans > 0)
            {
                Interlocked.Increment(ref _regressionDemotions);
            }

            if (_feedbackCache.TryGet(canonical, nowTicks, out var existingFb) && existingFb == VerdictKind.Allow)
            {
                _feedbackCache.Remove(canonical);
            }

            double partialRisk = Math.Clamp(confidence, 0.65, 0.90);
            if (_reputationStore is SiteReputationStore concreteRep)
            {
                concreteRep.RecordObservationForIntensity(
                    canonical, observedPath ?? "/", isSafe: false, ComputeCostTier.L2DomText, partialRisk, intensityBucket);
            }
            else
            {
                _reputationStore?.RecordObservation(canonical, observedPath ?? "/", isSafe: false, ComputeCostTier.L2DomText, partialRisk);
            }
        }
        else if (directive == ActionDirective.Allow)
        {
            // Clean downstream pass (strictly ActionDirective.Allow only): ignore static boilerplate assets (.css/.js/favicon.ico/robots.txt).
            if (IsIgnoredStaticAssetPath(observedPath))
                return;

            bool shouldPromoteHint = false;
            lock (state.Sync)
            {
                if (state.BlockHits > 0)
                    return;

                state.CleanHits++;
                string cleanNormPath = StripTrackingQuery(observedPath);
                if (cleanNormPath.Length > 0)
                {
                    if (state.UniqueContentUrlHashes.Count < 128)
                        state.UniqueContentUrlHashes.Add(StringComparer.Ordinal.GetHashCode(cleanNormPath));
                }
                else
                {
                    // Magen 3.3 P0 Anti-Poisoning: When path is omitted, deduplicate by 10-minute time window
                    // so rapid repeated null-path calls can NEVER fabricate 50 distinct URLs!
                    long winBucket = nowTicks / CleanTimeWindowTicks;
                    if (state.UniqueContentUrlHashes.Count < 128)
                        state.UniqueContentUrlHashes.Add(winBucket.GetHashCode());
                }

                long windowBucket = nowTicks / CleanTimeWindowTicks;
                if (state.DistinctTimeWindows.Count < 16)
                    state.DistinctTimeWindows.Add(windowBucket);

                // [R10-P0-02]: Require >= 50 unique content pages across >= 3 distinct time windows,
                // AND NEVER write to DynamicListStore! Emit ONLY a tier-scoped SiteReputationStore hint.
                if (!state.HintPromoted &&
                    confidence >= 0.80 &&
                    state.UniqueContentUrlHashes.Count >= CleanPromotionQuorum &&
                    state.DistinctTimeWindows.Count >= CleanPromotionMinTimeWindows)
                {
                    state.HintPromoted = true;
                    shouldPromoteHint = true;
                }
            }

            if (shouldPromoteHint)
            {
                Interlocked.Increment(ref _cleanPromotions);
                if (!IsSharedHostingOrPublicSuffix(canonical))
                {
                    if (_reputationStore is SiteReputationStore concreteRep)
                    {
                        concreteRep.RecordObservationForIntensity(
                            canonical, "/", isSafe: true, ComputeCostTier.L2DomText, 1.0 - Math.Clamp(confidence, 0.80, 0.99), intensityBucket);
                    }
                    else
                    {
                        _reputationStore?.RecordObservation(canonical, "/", isSafe: true, ComputeCostTier.L2DomText, 1.0 - Math.Clamp(confidence, 0.80, 0.99));
                    }
                }
            }
        }
    }

    private void PersistBlindDomainVerdict(string canonical, ActionDirective directive, byte intensityBucket, TimeSpan ttl)
    {
        if (_diskStore is null)
            return;

        // [R01-P0-03]: Always use 128-bit keyed ComputeBlindKey consistently with DomainVerdictEngine & UnifiedFastAccessGate.
        var (lo, hi) = _diskStore.ComputeBlindKey(VerdictNamespace.Domain, canonical);
        if (lo == 0UL)
            return;

        _diskStore.PutCostAware(
            VerdictNamespace.Domain,
            lo,
            directive,
            intensityBucket,
            ComputeCostTier.L2DomText,
            ContentVolatility.SemiStatic,
            isGraylist: false,
            baseTtlOverride: ttl,
            secondaryHash64: hi);
    }

    private void TryEscalateParentDomain(
        string canonical,
        byte intensityBucket,
        long nowTicks,
        DateTimeOffset nowUtc,
        string reason)
    {
        var firstDot = canonical.IndexOf('.');
        if (firstDot <= 0) return;

        var parent = canonical[(firstDot + 1)..];
        var nextDot = parent.IndexOf('.');
        if (nextDot <= 0) return; // Parent would be a bare TLD

        // [R10-P0-03]: Hierarchical suffix check prevents blocking s3.eu-central-1.amazonaws.com, cloudfront.net, etc.!
        if (IsSharedHostingOrPublicSuffix(parent))
            return;

        if (_blockedSubdomainsByParent.Count >= MaxTrackedParents && !_blockedSubdomainsByParent.ContainsKey(parent))
        {
            foreach (var kv in _blockedSubdomainsByParent)
            {
                _blockedSubdomainsByParent.TryRemove(kv.Key, out _);
                break;
            }
        }

        var subs = _blockedSubdomainsByParent.GetOrAdd(parent, static _ => new ConcurrentDictionary<string, byte>(StringComparer.Ordinal));
        if (subs.Count < 32)
            subs[canonical] = 1;

        if (subs.Count >= ParentEscalationSubdomainQuorum)
        {
            _feedbackCache.Report(parent, VerdictKind.Block, nowTicks);
            PersistBlindDomainVerdict(parent, ActionDirective.BlockConnection, intensityBucket, Constants.DiskCacheTtlDomainBlock);

            if (_dynamicLists is not null)
            {
                var entry = new DynamicListStore.DynamicEntry(
                    Domain: parent,
                    IsBlock: true,
                    Priority: DynamicListStore.PriorityCloud,
                    Source: "adaptive-parent-escalation",
                    AddedUtc: nowUtc,
                    ExpiresUtc: nowUtc.AddDays(14),
                    Reason: $"parent-escalation ({subs.Count} blocked subdomains; {reason})");
                if (_dynamicLists.Add(ListKind.Blacklist, entry, nowTicks))
                    Interlocked.Increment(ref _parentEscalations);
            }
        }
    }

    private void EvictOldestTrackedDomain()
    {
        string? oldestKey = null;
        long oldestTicks = long.MaxValue;
        int inspected = 0;

        foreach (var kv in _tracker)
        {
            long ts = Volatile.Read(ref kv.Value.LastUpdatedTicks);
            if (ts < oldestTicks)
            {
                oldestTicks = ts;
                oldestKey = kv.Key;
            }
            if (++inspected >= 32)
                break;
        }

        if (oldestKey is not null)
            _tracker.TryRemove(oldestKey, out _);
    }
}
