namespace Magen.FastPath;

using System.Globalization;
using System.Text;
using Magen.Shared;

/// <summary>
/// Domain fast-path engine (Magen 3.2 Unified Layer L1 Ultra-Gate Categorized Bidirectional DNS).
/// Surgically merges 2.6.2-Hardened (DNS-04 parent suffix walk, DNS-05 128-bit ComputeBlindKey,
/// DNS-10 ASCII-fast-pathed IDN Punycode) with 2.5-DNS (16-bit CategorizedDomainIndex including
/// DualUseRequireDeepInspect 0x8000, EvaluateDetailed, and Scunthorpe-safe DnsHeuristicAnalyzer).
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why):
/// - What: Unifies DomainVerdictEngine across 2.6.2 and 2.5-DNS without regressing any 2.6.2 hardening.
/// - How: Preserves ComputeBlindKey(VerdictNamespace.Domain, canonical) for all L0.5 disk reads/writes,
///   preserves ContainsConfirmedOrParentSuffix on _blockedFilter (DNS-04) and IDN Punycode (DNS-10),
///   and integrates CategorizedDnsIndexProvider + DnsHeuristicAnalyzer + EvaluateDetailed.
/// - Why: Closes [R01-P0-01], [R01-P0-03], and [R10-P0-01].
/// </remarks>
internal sealed class DomainVerdictEngine : IFastPathEngine, IDisposable
{
    /// <summary>⟲ RECOVERED: BaseBloomMatchLR = 6.0 per membership hit (evidence coupling).</summary>
    public const double BaseMatchLikelihoodRatio = 6.0;

    private const string DomainCacheHash = "dns-fastpath";
    private static readonly string[] IntensityCacheKeys = BuildIntensityCacheKeys();

    private static string[] BuildIntensityCacheKeys()
    {
        var keys = new string[101];
        for (int i = 0; i < keys.Length; i++)
            keys[i] = $"{DomainCacheHash}:i{i}";
        return keys;
    }
    private static readonly IdnMapping Idn = new();

    private static readonly string[] ShortFormVideoSuffixes =
    [
        "tiktok.com", "tiktokv.com", "tiktokcdn.com", "tiktokcdn-us.com",
        "musical.ly", "byteoversea.com", "ibytedtos.com", "ibyteimg.com",
        "kwai.com", "kuaishou.com", "likee.video", "triller.co",
        "snapchat.com", "sc-cdn.net", "snap-dev.net"
    ];

    private static readonly string[] UnverifiedMediaCdnSuffixes =
    [
        "fbcdn.net", "cdninstagram.com", "twimg.com", "redd.it", "reddmedia.com",
        "imgur.com", "giphy.com", "tenor.com", "gfycat.com", "vimeocdn.com",
        "dmcdn.net", "pinimg.com", "tiktokcdn.com", "tiktokcdn-us.com"
    ];

    private readonly IMembershipFilter _blockedFilter;
    private readonly IMembershipFilter? _allowedFilter;
    private readonly CategorizedDnsIndexProvider? _categorizedIndex;
    private readonly IShardedVerdictStore? _diskVerdictStore;
    private readonly VerdictCache _cache;
    private readonly RadixRuleSet _rules;
    private readonly DynamicListStore? _dynamicLists;
    private readonly IUnifiedPolicyProvider? _policyProvider;
    private readonly Func<long> _nowTicks;
    private readonly bool _enableHeuristics;
    private uint _policyEpoch;
    private int _disposed;

    public DomainVerdictEngine(
        IMembershipFilter blockedFilter,
        RadixRuleSet rules,
        VerdictCache? cache = null,
        DynamicListStore? dynamicLists = null,
        Func<long>? nowTicks = null,
        IUnifiedPolicyProvider? policyProvider = null,
        IMembershipFilter? allowedFilter = null,
        IShardedVerdictStore? diskVerdictStore = null,
        CategorizedDnsIndexProvider? categorizedIndex = null,
        bool enableHeuristics = true)
    {
        _blockedFilter = blockedFilter ?? throw new ArgumentNullException(nameof(blockedFilter));
        _rules = rules ?? throw new ArgumentNullException(nameof(rules));
        _cache = cache ?? new VerdictCache();
        _dynamicLists = dynamicLists;
        _nowTicks = nowTicks ?? (() => DateTime.UtcNow.Ticks);
        _policyProvider = policyProvider;
        _allowedFilter = allowedFilter;
        _diskVerdictStore = diskVerdictStore;
        _categorizedIndex = categorizedIndex;
        _enableHeuristics = enableHeuristics;

        if (_policyProvider is not null)
            _policyProvider.PolicyChanged += OnPolicyChanged;
    }

    private void OnPolicyChanged(UnifiedPolicySnapshot _) => AdvancePolicyEpoch();

    /// <summary>
    /// Canonicalize a domain with ASCII fast-pathed IDN punycode conversion (DNS-10).
    /// </summary>
    public static string Normalize(string domain)
    {
        if (string.IsNullOrEmpty(domain))
            return string.Empty;

        // Zero-allocation fast path: already lowercase ASCII without leading/trailing whitespace,
        // leading/trailing/consecutive dots, or "www." prefix (SCR-20261226-16, MED-68).
        int dLen = domain.Length;
        if (dLen <= 255 && domain[0] > ' ' && domain[0] != '.' && domain[dLen - 1] > ' ' && domain[dLen - 1] != '.' &&
            !(dLen > 4 && domain[0] == 'w' && domain[1] == 'w' && domain[2] == 'w' && domain[3] == '.'))
        {
            bool fastClean = true;
            for (int i = 0; i < dLen; i++)
            {
                char ch = domain[i];
                if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '-') ||
                    (ch == '.' && i > 0 && domain[i - 1] == '.'))
                {
                    fastClean = false;
                    break;
                }
            }
            if (fastClean)
                return domain;
        }

        if (string.IsNullOrWhiteSpace(domain))
            return string.Empty;

        var d = domain.Trim();
        if (d.Length == 0)
            return string.Empty;

        // SCR-20261221-04 / CRIT-11: Strip [IPv6]:port brackets or host:port suffix before
        // dot normalization so "blocked.com:80", "blocked.com.:80", and "[2606:...]:443"
        // cannot bypass L1 domain/DoH/URL filters.
        if (d[0] == '[')
        {
            int closeBracket = d.IndexOf(']');
            if (closeBracket > 1)
                d = d[1..closeBracket];
        }
        else if (!System.Net.IPAddress.TryParse(d, out _))
        {
            int firstColon = d.IndexOf(':');
            if (firstColon > 0)
                d = d[..firstColon];
        }

        // UTS-46 dot-equivalent normalization before TrimEnd('.') so trailing '\u3002'/'\uFF0E'/'\uFF61' cannot bypass.
        if (d.AsSpan().IndexOfAny('\u3002', '\uFF0E', '\uFF61') >= 0)
            d = d.Replace('\u3002', '.').Replace('\uFF0E', '.').Replace('\uFF61', '.');

        d = d.TrimEnd('.');
        // SCR-20261226-16 (MED-68): Reject leading or consecutive dots fail-closed.
        if (d.Length == 0 || d[0] == '.' || d.Contains("..", StringComparison.Ordinal))
            return string.Empty;

        if (!Ascii.IsValid(d))
        {
            try { d = Idn.GetAscii(d).TrimEnd('.'); }
            catch (ArgumentException) { return string.Empty; } // Fail-closed on invalid IDN/control sequences.

            if (d.Length == 0 || d[0] == '.' || d.Contains("..", StringComparison.Ordinal) || !Ascii.IsValid(d))
                return string.Empty;
        }

        d = d.ToLowerInvariant();
        if (d.Length > 4 && d.StartsWith("www.", StringComparison.Ordinal))
            d = d[4..];
        if (d.Length == 0 || d.Length > 255 || d[0] == '.' || d.Contains("..", StringComparison.Ordinal))
            return string.Empty;
        for (int i = 0; i < d.Length; i++)
        {
            char ch = d[i];
            if (ch <= 0x20 || ch >= 0x7F)
                return string.Empty;
        }
        return d;
    }

    /// <summary>Advances the cache epoch when underlying static lists or policies reload.</summary>
    public void AdvancePolicyEpoch() => Interlocked.Increment(ref _policyEpoch);

    /// <summary>SCR-20261222-08 / HIGH-48: Exposes the live policy epoch so DnsSinkholeResponder invalidates _wireCache.</summary>
    internal uint CurrentPolicyEpoch => Volatile.Read(ref _policyEpoch);

    /// <summary>Persists a learned domain verdict to the L0.5 disk store using 128-bit ComputeBlindKey (DNS-05)
    /// and immediately evicts stale RAM VerdictCache entries for the host (SCR-20261226-16, MED-67).</summary>
    public void RecordLearnedVerdict(string domain, ActionDirective directive, byte intensityBucket = 50)
    {
        string canonical = Normalize(domain);
        if (canonical.Length == 0)
            return;

        // SCR-20261226-16 (MED-67): Evict RAM VerdictCache unconditionally even if disk store is absent
        // so stale Allow verdicts can never survive up to 60 minutes after a learned Block.
        _cache.InvalidateHost(canonical);

        if (_diskVerdictStore is null)
            return;

        var (lo, hi) = _diskVerdictStore.ComputeBlindKey(VerdictNamespace.Domain, canonical);
        if (lo == 0UL)
            return;
        TimeSpan ttl = directive == ActionDirective.Allow
            ? Constants.DiskCacheTtlDomainAllow
            : Constants.DiskCacheTtlDomainBlock;
        _diskVerdictStore.Put(VerdictNamespace.Domain, lo, directive, intensityBucket, ttl, secondaryHash64: hi);
    }

    public VerdictKind EvaluateDomain(string domain) => Evaluate(domain);

    /// <summary>Intensity-aware overload honoring caller-supplied activeIntensity (0..100).</summary>
    public VerdictKind EvaluateDomain(string domain, byte activeIntensity) => Evaluate(domain, activeIntensity);

    public VerdictKind Evaluate(string domain) => Evaluate(domain, activeIntensityOverride: null);

    public VerdictKind Evaluate(string domain, byte activeIntensity) => Evaluate(domain, (byte?)activeIntensity);

    private VerdictKind Evaluate(string domain, byte? activeIntensityOverride)
    {
        if (string.IsNullOrWhiteSpace(domain))
            return VerdictKind.Unclear;

        var canonical = Normalize(domain);
        if (canonical.Length == 0)
            return VerdictKind.Unclear;

        if (_dynamicLists is not null)
        {
            var dynamicVerdict = _dynamicLists.ResolveNormalized(canonical, _nowTicks());
            if (dynamicVerdict.HasValue)
                return dynamicVerdict.Value;
        }

        return EvaluateStaticDetailed(canonical, activeIntensityOverride).Verdict;
    }

    /// <summary>
    /// Full explainable DNS evaluation returning verdict, matched <see cref="DnsCategory"/> bitmask,
    /// matched parent/exact rule, source layer, and heuristic risk score.
    /// </summary>
    public DnsDecision EvaluateDetailed(string domain) => EvaluateDetailed(domain, activeIntensityOverride: null);

    public DnsDecision EvaluateDetailed(string domain, byte? activeIntensityOverride)
    {
        if (string.IsNullOrWhiteSpace(domain))
            return DnsDecision.Unclear;

        var canonical = Normalize(domain);
        if (canonical.Length == 0)
            return DnsDecision.Unclear;

        if (_dynamicLists is not null)
        {
            var dynamicVerdict = _dynamicLists.ResolveNormalized(canonical, _nowTicks());
            if (dynamicVerdict.HasValue)
            {
                return new DnsDecision(
                    dynamicVerdict.Value,
                    DnsCategory.None,
                    canonical,
                    DnsDecisionSource.DynamicOverride,
                    dynamicVerdict.Value == VerdictKind.Block ? 1.0 : 0.0);
            }
        }

        return EvaluateStaticDetailed(canonical, activeIntensityOverride);
    }

    internal VerdictKind EvaluateStaticOnly(string canonical) =>
        EvaluateStaticDetailed(canonical, activeIntensityOverride: null).Verdict;

    internal DnsDecision EvaluateStaticDetailed(string canonical, byte? activeIntensityOverride = null)
    {
        if (string.IsNullOrEmpty(canonical))
            return DnsDecision.Unclear;

        var epoch = Volatile.Read(ref _policyEpoch);
        double activeIntensity = activeIntensityOverride.HasValue
            ? Math.Clamp((double)activeIntensityOverride.Value, 0.0, 100.0)
            : (_policyProvider?.Current.Intensity ?? 50.0);
        byte intensityBucket = (byte)Math.Clamp((int)Math.Round(activeIntensity), 0, 100);
        string cacheKey = IntensityCacheKeys[intensityBucket];
        // SCR-20261222-08 / HIGH-49 (What/How/Why):
        // - What: Derive DnsFilteringPolicy from activeIntensity whenever activeIntensityOverride is supplied
        //   or _policyProvider is null, rather than reusing a lower-tier provider's Dns flags or default(struct).
        // - How: Uses DnsFilteringPolicy.FromHalachicProfile(HalachicModestyProfile.FromIntensity(activeIntensity)).
        // - Why: Ensures Mehadrin (>= 90) and strict overrides enforce WhitelistOnlyMode, BlockShortFormVideoDomains,
        //   and BlockUnverifiedMediaCdn consistently.
        var dnsPolicy = (activeIntensityOverride.HasValue || _policyProvider is null)
            ? DnsFilteringPolicy.FromHalachicProfile(HalachicModestyProfile.FromIntensity(activeIntensity))
            : _policyProvider.Current.Dns;

        // 2. VerdictCache lookup for previously evaluated static verdicts (zero-alloc directive lookup).
        if (_cache.TryGetDirective(
                isHeadless: false,
                host: canonical,
                contentHash: cacheKey,
                epoch: epoch,
                out var cachedDirective))
        {
            var v = cachedDirective != ActionDirective.Allow
                ? VerdictKind.Block
                : VerdictKind.Allow;
            return new DnsDecision(v, DnsCategory.None, canonical, DnsDecisionSource.VerdictCache, v == VerdictKind.Block ? 1.0 : 0.0);
        }

        // 3. RadixRuleSet: longest-match explicit rules (pre-normalized span, lock-free).
        var radixVerdict = _rules.EvaluateNormalized(canonical.AsSpan());
        if (radixVerdict == VerdictKind.Allow)
        {
            CacheVerdict(canonical, cacheKey, epoch, VerdictKind.Allow);
            return new DnsDecision(VerdictKind.Allow, DnsCategory.None, canonical, DnsDecisionSource.RadixRule, 0.0);
        }

        if (radixVerdict == VerdictKind.Block)
        {
            CacheVerdict(canonical, cacheKey, epoch, VerdictKind.Block);
            return new DnsDecision(VerdictKind.Block, DnsCategory.None, canonical, DnsDecisionSource.RadixRule, 1.0);
        }

        // 4. Magen 3.2 CategorizedDomainIndex (16-bit DnsCategory including DualUseRequireDeepInspect 0x8000).
        if (_categorizedIndex is not null)
        {
            var idx = _categorizedIndex.Current;
            if (idx.Count > 0 && idx.TryLookupWithSuffixes(canonical.AsSpan(), out var categories, out var matchedOffset))
            {
                var catVerdict = DnsCategoryPolicy.Evaluate(categories, activeIntensity, in dnsPolicy);
                var matchedRule = matchedOffset == 0 ? canonical : canonical[matchedOffset..];
                if (catVerdict != VerdictKind.Unclear)
                {
                    CacheVerdict(canonical, cacheKey, epoch, catVerdict);
                    return new DnsDecision(
                        catVerdict,
                        categories,
                        matchedRule,
                        DnsDecisionSource.CategorizedIndex,
                        catVerdict == VerdictKind.Block ? 1.0 : 0.0);
                }

                // DualUseRequireDeepInspect at 0..85 explicitly returns Unclear (mandatory MITM L2-L4 inspection)
                // without falling through to legacy allowlists or WhitelistOnlyMode override.
                if ((categories & DnsCategory.DualUseRequireDeepInspect) != 0)
                {
                    return new DnsDecision(
                        VerdictKind.Unclear,
                        categories,
                        matchedRule,
                        DnsDecisionSource.CategorizedIndex,
                        0.50);
                }
            }
        }

        // 5. Legacy Blacklist membership filter with DNS-04 parent-suffix walking:
        //    STRICTLY checked BEFORE Whitelist so Blacklist ALWAYS wins on collision!
        bool confirmedBlocked = ContainsConfirmedOrParentSuffix(_blockedFilter, canonical);
        if (confirmedBlocked)
        {
            CacheVerdict(canonical, cacheKey, epoch, VerdictKind.Block);
            return new DnsDecision(VerdictKind.Block, DnsCategory.None, canonical, DnsDecisionSource.LegacyBlacklist, 1.0);
        }

        // 6. Legacy Whitelist membership filter:
        if (_allowedFilter is not null && ContainsConfirmed(_allowedFilter, canonical))
        {
            CacheVerdict(canonical, cacheKey, epoch, VerdictKind.Allow);
            return new DnsDecision(VerdictKind.Allow, DnsCategory.None, canonical, DnsDecisionSource.LegacyWhitelist, 0.0);
        }

        // 7. Layer L0.5 ShardedDiskVerdictStore persistence using 128-bit ComputeBlindKey (DNS-05).
        if (_diskVerdictStore is not null)
        {
            var (lo, hi) = _diskVerdictStore.ComputeBlindKey(VerdictNamespace.Domain, canonical);
            if (lo != 0UL &&
                _diskVerdictStore.TryGet(VerdictNamespace.Domain, lo, intensityBucket, out var diskEntry, secondaryHash64: hi))
            {
                // Magen 3.3 P0 fix: NEVER promote a Graylist disk entry to FastAllow!
                if (diskEntry.IsGraylist)
                {
                    return new DnsDecision(
                        VerdictKind.Unclear,
                        DnsCategory.None,
                        canonical,
                        DnsDecisionSource.DiskVerdictStore,
                        diskEntry.RiskScore);
                }

                var persistedVerdict = diskEntry.Directive != ActionDirective.Allow
                    ? VerdictKind.Block
                    : VerdictKind.Allow;
                CacheVerdict(canonical, cacheKey, epoch, persistedVerdict);
                return new DnsDecision(
                    persistedVerdict,
                    DnsCategory.None,
                    canonical,
                    DnsDecisionSource.DiskVerdictStore,
                    persistedVerdict == VerdictKind.Block ? 1.0 : 0.0);
            }
        }

        // 8. Magen 3.2 Scunthorpe-safe Zero-Day Heuristic Analyzer (unknown domains only).
        DnsDecision? heuristicSoftPrior = null;
        if (_enableHeuristics)
        {
            var heuristic = DnsHeuristicAnalyzer.Analyze(canonical, activeIntensity);
            if (heuristic.Verdict == VerdictKind.Block)
            {
                CacheVerdict(canonical, cacheKey, epoch, VerdictKind.Block);
                return heuristic;
            }
            if (heuristic.RiskScore > 0.0)
            {
                // Propagate L1 HeuristicPrior (SoftPrior) downstream to L2/L3/PriorFusion.
                heuristicSoftPrior = heuristic;
            }
        }

        // 9. SCR-20261222-08 / HIGH-49: Live/derived DnsFilteringPolicy enforcement (active even when
        //    _policyProvider is null if activeIntensityOverride or derived policy enables tier flags).
        if (_policyProvider is not null || activeIntensityOverride.HasValue)
        {
            if (dnsPolicy.BlockShortFormVideoDomains && MatchesAnySuffix(canonical, ShortFormVideoSuffixes))
            {
                CacheVerdict(canonical, cacheKey, epoch, VerdictKind.Block);
                return new DnsDecision(VerdictKind.Block, DnsCategory.ShortFormVideo, canonical, DnsDecisionSource.UnifiedPolicy, 0.95);
            }

            if (dnsPolicy.BlockUnverifiedMediaCdn && MatchesAnySuffix(canonical, UnverifiedMediaCdnSuffixes))
            {
                CacheVerdict(canonical, cacheKey, epoch, VerdictKind.Block);
                return new DnsDecision(VerdictKind.Block, DnsCategory.SocialMedia, canonical, DnsDecisionSource.UnifiedPolicy, 0.90);
            }

            if (dnsPolicy.WhitelistOnlyMode)
            {
                CacheVerdict(canonical, cacheKey, epoch, VerdictKind.Block);
                return new DnsDecision(VerdictKind.Block, DnsCategory.None, "whitelist-only", DnsDecisionSource.UnifiedPolicy, 1.0);
            }
        }

        return heuristicSoftPrior ?? DnsDecision.Unclear;
    }

    private static bool ContainsConfirmed(IMembershipFilter filter, string canonical) =>
        filter switch
        {
            BinaryFuseFilter bf => bf.ContainsConfirmed(canonical),
            DnsBlocklistProvider provider => provider.ContainsConfirmed(canonical),
            _ => filter.MayContain(canonical)
        };

    private static bool ContainsConfirmedOrParentSuffix(IMembershipFilter filter, string canonical)
    {
        if (ContainsConfirmed(filter, canonical))
            return true;

        ReadOnlySpan<char> span = canonical.AsSpan();
        while (true)
        {
            int dot = span.IndexOf('.');
            if (dot < 0 || dot + 1 >= span.Length)
                return false;

            span = span[(dot + 1)..];
            if (span.IndexOf('.') <= 0)
                return false;

            bool hit = filter switch
            {
                BinaryFuseFilter bf => bf.ContainsConfirmed(span),
                DnsBlocklistProvider provider => provider.ContainsConfirmed(span),
                _ => filter.MayContain(span)
            };
            if (hit)
                return true;
        }
    }

    private static bool MatchesAnySuffix(string canonical, string[] suffixes)
    {
        for (var i = 0; i < suffixes.Length; i++)
        {
            var s = suffixes[i];
            if (canonical.Equals(s, StringComparison.Ordinal))
                return true;
            if (canonical.Length > s.Length &&
                canonical.EndsWith(s, StringComparison.Ordinal) &&
                canonical[canonical.Length - s.Length - 1] == '.')
                return true;
        }
        return false;
    }

    private void CacheVerdict(string canonical, string cacheKey, uint epoch, VerdictKind verdict)
    {
        var unified = verdict == VerdictKind.Block
            ? UnifiedVerdict.CreateBlock(
                Guid.Empty,
                SourceLayer.DnsReputation,
                1.0,
                Constants.VerdictSeverityThresholdBlock,
                ReasonCode.DomainBlocked)
            : UnifiedVerdict.CreateAllow(
                Guid.Empty,
                SourceLayer.StaticRules,
                0.0);

        _cache.Store(
            isHeadless: false,
            host: canonical,
            contentHash: cacheKey,
            epoch: epoch,
            verdict: unified);
    }

    public double EvidenceLikelihoodRatio() => BaseMatchLikelihoodRatio;

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        if (_policyProvider is not null)
            _policyProvider.PolicyChanged -= OnPolicyChanged;
    }
}
