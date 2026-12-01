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
        if (string.IsNullOrWhiteSpace(domain))
            return string.Empty;

        var d = domain.Trim().TrimEnd('.');
        if (d.Length == 0)
            return string.Empty;

        if (!Ascii.IsValid(d))
        {
            try { d = Idn.GetAscii(d); }
            catch (ArgumentException) { }
        }

        d = d.ToLowerInvariant();
        if (d.Length > 4 && d.StartsWith("www.", StringComparison.Ordinal))
            d = d[4..];
        return d;
    }

    /// <summary>Advances the cache epoch when underlying static lists or policies reload.</summary>
    public void AdvancePolicyEpoch() => Interlocked.Increment(ref _policyEpoch);

    /// <summary>Persists a learned domain verdict to the L0.5 disk store using 128-bit ComputeBlindKey (DNS-05).</summary>
    public void RecordLearnedVerdict(string domain, ActionDirective directive, byte intensityBucket = 50)
    {
        if (_diskVerdictStore is null)
            return;

        string canonical = Normalize(domain);
        if (canonical.Length == 0)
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

    public VerdictKind Evaluate(string domain)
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

        return EvaluateStaticOnly(canonical);
    }

    /// <summary>
    /// Full explainable DNS evaluation returning verdict, matched <see cref="DnsCategory"/> bitmask,
    /// matched parent/exact rule, source layer, and heuristic risk score.
    /// </summary>
    public DnsDecision EvaluateDetailed(string domain)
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

        return EvaluateStaticDetailed(canonical);
    }

    internal VerdictKind EvaluateStaticOnly(string canonical) =>
        EvaluateStaticDetailed(canonical).Verdict;

    internal DnsDecision EvaluateStaticDetailed(string canonical)
    {
        if (string.IsNullOrEmpty(canonical))
            return DnsDecision.Unclear;

        var epoch = Volatile.Read(ref _policyEpoch);

        // 2. VerdictCache lookup for previously evaluated static verdicts.
        var cached = _cache.TryGet(
            isHeadless: false,
            host: canonical,
            contentHash: DomainCacheHash,
            epoch: epoch,
            currentRequestId: Guid.Empty);
        if (cached is not null)
        {
            var v = cached.Directive != ActionDirective.Allow
                ? VerdictKind.Block
                : VerdictKind.Allow;
            return new DnsDecision(v, DnsCategory.None, canonical, DnsDecisionSource.VerdictCache, v == VerdictKind.Block ? 1.0 : 0.0);
        }

        // 3. RadixRuleSet: longest-match explicit rules (subdomain Block overrides parent Allow).
        var radixVerdict = _rules.Evaluate(canonical);
        if (radixVerdict == VerdictKind.Allow)
        {
            CacheVerdict(canonical, epoch, VerdictKind.Allow);
            return new DnsDecision(VerdictKind.Allow, DnsCategory.None, canonical, DnsDecisionSource.RadixRule, 0.0);
        }

        if (radixVerdict == VerdictKind.Block)
        {
            CacheVerdict(canonical, epoch, VerdictKind.Block);
            return new DnsDecision(VerdictKind.Block, DnsCategory.None, canonical, DnsDecisionSource.RadixRule, 1.0);
        }

        double activeIntensity = _policyProvider?.Current.Intensity ?? 50.0;
        var dnsPolicy = _policyProvider?.Current.Dns ?? default;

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
                    CacheVerdict(canonical, epoch, catVerdict);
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
            CacheVerdict(canonical, epoch, VerdictKind.Block);
            return new DnsDecision(VerdictKind.Block, DnsCategory.None, canonical, DnsDecisionSource.LegacyBlacklist, 1.0);
        }

        // 6. Legacy Whitelist membership filter:
        if (_allowedFilter is not null && ContainsConfirmed(_allowedFilter, canonical))
        {
            CacheVerdict(canonical, epoch, VerdictKind.Allow);
            return new DnsDecision(VerdictKind.Allow, DnsCategory.None, canonical, DnsDecisionSource.LegacyWhitelist, 0.0);
        }

        // 7. Layer L0.5 ShardedDiskVerdictStore persistence using 128-bit ComputeBlindKey (DNS-05).
        if (_diskVerdictStore is not null)
        {
            byte intensityBucket = (byte)Math.Clamp((int)Math.Round(activeIntensity), 0, 100);
            var (lo, hi) = _diskVerdictStore.ComputeBlindKey(VerdictNamespace.Domain, canonical);
            if (lo != 0UL &&
                _diskVerdictStore.TryGet(VerdictNamespace.Domain, lo, intensityBucket, out var diskEntry, secondaryHash64: hi))
            {
                var persistedVerdict = diskEntry.Directive != ActionDirective.Allow
                    ? VerdictKind.Block
                    : VerdictKind.Allow;
                CacheVerdict(canonical, epoch, persistedVerdict);
                return new DnsDecision(
                    persistedVerdict,
                    DnsCategory.None,
                    canonical,
                    DnsDecisionSource.DiskVerdictStore,
                    persistedVerdict == VerdictKind.Block ? 1.0 : 0.0);
            }
        }

        // 8. Magen 3.2 Scunthorpe-safe Zero-Day Heuristic Analyzer (unknown domains only).
        if (_enableHeuristics)
        {
            var heuristic = DnsHeuristicAnalyzer.Analyze(canonical, activeIntensity);
            if (heuristic.Verdict == VerdictKind.Block)
            {
                CacheVerdict(canonical, epoch, VerdictKind.Block);
                return heuristic;
            }
        }

        // 9. Live UnifiedPolicySnapshot DNS enforcement.
        if (_policyProvider is not null)
        {
            if (dnsPolicy.BlockShortFormVideoDomains && MatchesAnySuffix(canonical, ShortFormVideoSuffixes))
            {
                CacheVerdict(canonical, epoch, VerdictKind.Block);
                return new DnsDecision(VerdictKind.Block, DnsCategory.ShortFormVideo, canonical, DnsDecisionSource.UnifiedPolicy, 0.95);
            }

            if (dnsPolicy.BlockUnverifiedMediaCdn && MatchesAnySuffix(canonical, UnverifiedMediaCdnSuffixes))
            {
                CacheVerdict(canonical, epoch, VerdictKind.Block);
                return new DnsDecision(VerdictKind.Block, DnsCategory.SocialMedia, canonical, DnsDecisionSource.UnifiedPolicy, 0.90);
            }

            if (dnsPolicy.WhitelistOnlyMode)
            {
                CacheVerdict(canonical, epoch, VerdictKind.Block);
                return new DnsDecision(VerdictKind.Block, DnsCategory.None, "whitelist-only", DnsDecisionSource.UnifiedPolicy, 1.0);
            }
        }

        return DnsDecision.Unclear;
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
                _ => filter.MayContain(new string(span))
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

    private void CacheVerdict(string canonical, uint epoch, VerdictKind verdict)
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
            contentHash: DomainCacheHash,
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
