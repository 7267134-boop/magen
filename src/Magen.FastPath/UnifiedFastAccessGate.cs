namespace Magen.FastPath;

using System.Buffers;
using Magen.Shared;

/// <summary>
/// Magen 3.2 Unified Fast-Access Gate: synchronizes L1 Categorized Bidirectional DNS,
/// Intensity-Aware Site Reputation (Beta-Binomial/EWMA/Graylist), Zero-Alloc URL-Prefix Radix Rules,
/// and the L0.5 Encrypted Sharded Disk Cache into a single microsecond entry point before L2/L3/L4.
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why):
/// - What: Hardens UnifiedFastAccessGate per Shabbat Council Division-3 Verdict ([R09-P0-01], [R09-P1-02]):
///   1. Preserves semantic query string parameters (?q=, ?v=, ?id=, ?k=, ?SearchText=, etc.) in zero-alloc
///      Span&lt;char&gt; canonical URL normalization, stripping ONLY #fragment and a closed allowlist of pure
///      marketing/tracking parameters (utm_*, fbclid, gclid, msclkid, _ga, mc_cid, mc_eid, yclid, ref_src).
///   2. Caps Allow cache TTL on dynamic search/watch/API endpoints (/search, /watch, /results, /s, /api/,
///      /graphql) to 60 seconds to prevent stale search-result poisoning.
///   3. Passes activeIntensity to SiteReputationStore so raising Halachic tier never inherits lenient FastAllow.
/// - How: Uses stackalloc char[512] (with ArrayPool fallback) for zero-allocation query parameter filtering
///   and deterministic key construction; keeps all ArchitectureTests Rule 2/3/5 invariants intact.
/// - Why: Closes [R09-P0-01] where IndexOf('?') stripped query strings so google.com/search?q=torah
///   poisoned google.com/search?q=porn with a cached Allow verdict.
/// </remarks>
internal sealed class UnifiedFastAccessGate : IUnifiedFastAccessGate
{
    private static readonly int StackUrlBufferChars = 512;
    private static readonly TimeSpan DynamicSearchAllowMaxTtl = TimeSpan.FromSeconds(60);

    private static readonly string[] TrackingQueryParams =
    [
        "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "utm_id",
        "fbclid", "gclid", "msclkid", "_ga", "_gl", "mc_cid", "mc_eid", "yclid", "ref_src"
    ];

    private static readonly string[] DynamicSearchPathPrefixes =
    [
        "/search", "/watch", "/results", "/s", "/api/", "/graphql", "/images/search"
    ];

    private readonly IFastPathEngine _dnsEngine;
    private readonly IShardedVerdictStore _verdictStore;
    private readonly ISiteReputationStore _reputationStore;
    private readonly IUrlPrefixRuleStore? _urlPrefixRules;

    public UnifiedFastAccessGate(
        IFastPathEngine dnsEngine,
        IShardedVerdictStore verdictStore,
        ISiteReputationStore reputationStore,
        IUrlPrefixRuleStore? urlPrefixRules = null)
    {
        _dnsEngine = dnsEngine ?? throw new ArgumentNullException(nameof(dnsEngine));
        _verdictStore = verdictStore ?? throw new ArgumentNullException(nameof(verdictStore));
        _reputationStore = reputationStore ?? throw new ArgumentNullException(nameof(reputationStore));
        _urlPrefixRules = urlPrefixRules;
    }

    public FastAccessDecision EvaluateDomainFast(string domain, byte activeIntensity)
    {
        string canonical = DomainVerdictEngine.Normalize(domain);
        if (canonical.Length == 0)
        {
            return new FastAccessDecision(
                IsResolved: false,
                Directive: ActionDirective.Allow,
                DomainVerdict: VerdictKind.Unclear,
                ReputationState: SiteReputationState.Graylist,
                ConfidenceScore: 0.5,
                SourceStage: "EmptyDomain",
                NeedsBackgroundRevalidation: false);
        }

        // 1. L1 Bidirectional Categorized DNS (intensity-aware, preserving DualUseRequireDeepInspect).
        VerdictKind dnsVerdict;
        if (_dnsEngine is DomainVerdictEngine concreteDns)
        {
            var detailed = concreteDns.EvaluateDetailed(canonical, activeIntensity);
            if ((detailed.Categories & DnsCategory.DualUseRequireDeepInspect) != 0 && detailed.Verdict != VerdictKind.Block)
            {
                return new FastAccessDecision(
                    IsResolved: false,
                    Directive: ActionDirective.Allow,
                    DomainVerdict: VerdictKind.Unclear,
                    ReputationState: SiteReputationState.Graylist,
                    ConfidenceScore: 0.5,
                    SourceStage: "L1_DualUseRequireDeepInspect",
                    NeedsBackgroundRevalidation: false,
                    ContinuousRiskPrior: Math.Max(0.45, detailed.RiskScore),
                    SpectrumBand: RiskSpectrumBand.AmberSuspicious);
            }
            dnsVerdict = detailed.Verdict;
        }
        else
        {
            dnsVerdict = _dnsEngine.EvaluateDomain(canonical);
        }
        return EvaluateDomainFastCore(canonical, activeIntensity, dnsVerdict);
    }

    private FastAccessDecision EvaluateDomainFastCore(string canonical, byte activeIntensity, VerdictKind dnsVerdict)
    {
        if (dnsVerdict == VerdictKind.Block)
        {
            return new FastAccessDecision(
                IsResolved: true,
                Directive: ActionDirective.BlockConnection,
                DomainVerdict: VerdictKind.Block,
                ReputationState: SiteReputationState.FastBlock,
                ConfidenceScore: 1.0,
                SourceStage: "L1_DnsBlock",
                NeedsBackgroundRevalidation: false,
                ContinuousRiskPrior: 0.99,
                SpectrumBand: RiskSpectrumBand.RedConfirmedBlock);
        }

        // 2. Blind-indexed L0.5 Encrypted Sharded Disk Store check for learned domain verdicts.
        var (blindLo, blindHi) = _verdictStore.ComputeBlindKey(VerdictNamespace.Domain, canonical);
        if (blindLo != 0UL &&
            _verdictStore.TryGet(VerdictNamespace.Domain, blindLo, activeIntensity, out var cachedDomain, blindHi))
        {
            bool isBlock = cachedDomain.Directive != ActionDirective.Allow;
            if (cachedDomain.IsGraylist)
            {
                return new FastAccessDecision(
                    IsResolved: false,
                    Directive: cachedDomain.Directive,
                    DomainVerdict: VerdictKind.Unclear,
                    ReputationState: SiteReputationState.Graylist,
                    ConfidenceScore: 1.0 - Math.Abs(cachedDomain.RiskScore - 0.5) * 2.0,
                    SourceStage: "L05_EncryptedGrayPrior",
                    NeedsBackgroundRevalidation: true,
                    ContinuousRiskPrior: cachedDomain.RiskScore,
                    SpectrumBand: ClassifyPriorBand(cachedDomain.RiskScore));
            }
            return new FastAccessDecision(
                IsResolved: true,
                Directive: cachedDomain.Directive,
                DomainVerdict: isBlock ? VerdictKind.Block : VerdictKind.Allow,
                ReputationState: isBlock ? SiteReputationState.FastBlock : SiteReputationState.FastAllow,
                ConfidenceScore: isBlock ? 0.95 : 0.90,
                SourceStage: cachedDomain.IsHighCostAi ? "L05_EncryptedAiCache" : "L05_EncryptedDiskCache",
                NeedsBackgroundRevalidation: false,
                ContinuousRiskPrior: cachedDomain.RiskScore,
                SpectrumBand: ClassifyPriorBand(cachedDomain.RiskScore));
        }

        if (dnsVerdict == VerdictKind.Allow)
        {
            return new FastAccessDecision(
                IsResolved: true,
                Directive: ActionDirective.Allow,
                DomainVerdict: VerdictKind.Allow,
                ReputationState: SiteReputationState.FastAllow,
                ConfidenceScore: 0.95,
                SourceStage: "L1_DnsWhitelist",
                NeedsBackgroundRevalidation: false,
                ContinuousRiskPrior: 0.05,
                SpectrumBand: RiskSpectrumBand.GreenClean);
        }

        // 3. Intensity-Aware Continuous Site Reputation (Beta-Binomial + EWMA + Graylist).
        SiteReputationSnapshot rep = _reputationStore is SiteReputationStore concreteRep
            ? concreteRep.GetReputationForIntensity(canonical, "/", activeIntensity)
            : _reputationStore.GetReputation(canonical);

        if (rep.State == SiteReputationState.FastBlock)
        {
            return new FastAccessDecision(
                IsResolved: true,
                Directive: ActionDirective.BlockConnection,
                DomainVerdict: VerdictKind.Block,
                ReputationState: SiteReputationState.FastBlock,
                ConfidenceScore: 1.0 - rep.UpperBound95,
                SourceStage: "L1_SiteReputationBlock",
                NeedsBackgroundRevalidation: false);
        }

        if (rep.State == SiteReputationState.FastAllow &&
            activeIntensity <= 75 &&
            !SiteReputationStore.IsMultiTenantSharedHost(canonical))
        {
            return new FastAccessDecision(
                IsResolved: true,
                Directive: ActionDirective.Allow,
                DomainVerdict: VerdictKind.Allow,
                ReputationState: SiteReputationState.FastAllow,
                ConfidenceScore: rep.LowerBound95,
                SourceStage: "L1_SiteReputationAllow",
                NeedsBackgroundRevalidation: false);
        }

        double continuousRisk = rep.TotalVisits > 0
            ? Math.Clamp(0.60 * (1.0 - rep.ExpectedSafety) + 0.40 * rep.EwmaRisk, 0.05, 0.95)
            : 0.50;
        return new FastAccessDecision(
            IsResolved: false,
            Directive: ActionDirective.Allow,
            DomainVerdict: VerdictKind.Unclear,
            ReputationState: rep.State,
            ConfidenceScore: rep.ExpectedSafety,
            SourceStage: "Phase1_GraylistEscalate",
            NeedsBackgroundRevalidation: rep.TotalVisits > 0,
            ContinuousRiskPrior: continuousRisk,
            SpectrumBand: ClassifyPriorBand(continuousRisk));
    }

    /// <summary>
    /// Evaluates URL fast-access with L1 DNS Block strictly preceding URL-prefix/cache Allow (DNS-06),
    /// preserving semantic query parameters in the blind-indexed L0.5 URL cache key ([R09-P0-01]).
    /// </summary>
    public FastAccessDecision EvaluateUrlFast(string host, string pathAndQuery, byte activeIntensity)
    {
        string canonicalHost = DomainVerdictEngine.Normalize(host);
        if (canonicalHost.Length == 0)
            return EvaluateDomainFast(host, activeIntensity);

        // 0. DNS-06 & SCR-20261222-08 / HIGH-56 (What/How/Why):
        // - What: Evaluate detailed L1 DNS categories in EvaluateUrlFast so DualUseRequireDeepInspect is enforced.
        // - How: Calls EvaluateDetailed(canonicalHost, activeIntensity), capturing isDualUse & dualUseRiskPrior.
        // - Why: Prevents Dual-Use UGC domains (youtube.com, reddit.com, x.com) from receiving domain-level
        //   FastAllow from SiteReputationStore or VerdictNamespace.Domain disk cache on uninspected URLs.
        VerdictKind dnsVerdict;
        bool isDualUse = false;
        double dualUseRiskPrior = 0.50;
        if (_dnsEngine is DomainVerdictEngine concreteDns)
        {
            var detailed = concreteDns.EvaluateDetailed(canonicalHost, activeIntensity);
            dnsVerdict = detailed.Verdict;
            isDualUse = (detailed.Categories & DnsCategory.DualUseRequireDeepInspect) != 0;
            dualUseRiskPrior = Math.Max(0.45, detailed.RiskScore);
        }
        else
        {
            dnsVerdict = _dnsEngine.EvaluateDomain(canonicalHost);
        }

        if (dnsVerdict == VerdictKind.Block)
        {
            return new FastAccessDecision(
                IsResolved: true,
                Directive: ActionDirective.BlockConnection,
                DomainVerdict: VerdictKind.Block,
                ReputationState: SiteReputationState.FastBlock,
                ConfidenceScore: 1.0,
                SourceStage: "L1_DnsBlock",
                NeedsBackgroundRevalidation: false,
                ContinuousRiskPrior: 0.99,
                SpectrumBand: RiskSpectrumBand.RedConfirmedBlock);
        }

        // 1. Sub-path URL-Prefix Radix Rule (longest-prefix, Deny-Bias).
        if (_urlPrefixRules is not null &&
            _urlPrefixRules.TryEvaluate(canonicalHost, pathAndQuery, activeIntensity, out var prefixDirective))
        {
            bool isBlock = prefixDirective != ActionDirective.Allow;
            return new FastAccessDecision(
                IsResolved: true,
                Directive: prefixDirective,
                DomainVerdict: isBlock ? VerdictKind.Block : VerdictKind.Allow,
                ReputationState: isBlock ? SiteReputationState.FastBlock : SiteReputationState.FastAllow,
                ConfidenceScore: 0.96,
                SourceStage: "L05_UrlPrefixRadix",
                NeedsBackgroundRevalidation: false);
        }

        // 2. Blind-indexed L0.5 Encrypted Cache check for exact canonical host + path + semantic query.
        string normKey = NormalizeUrlCacheKey(canonicalHost, pathAndQuery, out _);
        var (blindLo, blindHi) = _verdictStore.ComputeBlindKey(VerdictNamespace.UrlPrefix, normKey);
        if (blindLo != 0UL &&
            _verdictStore.TryGet(VerdictNamespace.UrlPrefix, blindLo, activeIntensity, out var cachedUrl, blindHi))
        {
            bool isBlock = cachedUrl.Directive != ActionDirective.Allow;
            if (cachedUrl.IsGraylist)
            {
                return new FastAccessDecision(
                    IsResolved: false,
                    Directive: cachedUrl.Directive,
                    DomainVerdict: VerdictKind.Unclear,
                    ReputationState: SiteReputationState.Graylist,
                    ConfidenceScore: 0.5,
                    SourceStage: "L05_UrlGrayPrior",
                    NeedsBackgroundRevalidation: true,
                    ContinuousRiskPrior: cachedUrl.RiskScore,
                    SpectrumBand: ClassifyPriorBand(cachedUrl.RiskScore));
            }
            return new FastAccessDecision(
                IsResolved: true,
                Directive: cachedUrl.Directive,
                DomainVerdict: isBlock ? VerdictKind.Block : VerdictKind.Allow,
                ReputationState: isBlock ? SiteReputationState.FastBlock : SiteReputationState.FastAllow,
                ConfidenceScore: isBlock ? 0.95 : 0.92,
                SourceStage: cachedUrl.IsHighCostAi ? "L05_UrlAiCache" : "L05_UrlDiskCache",
                NeedsBackgroundRevalidation: false,
                ContinuousRiskPrior: cachedUrl.RiskScore,
                SpectrumBand: ClassifyPriorBand(cachedUrl.RiskScore));
        }

        // 3. SCR-20261222-08 / HIGH-56: For DualUseRequireDeepInspect domains, NEVER fall back to
        //    domain-level FastAllow (SiteReputationStore or VerdictNamespace.Domain cache) on uninspected URLs.
        if (isDualUse)
        {
            return new FastAccessDecision(
                IsResolved: false,
                Directive: ActionDirective.Allow,
                DomainVerdict: VerdictKind.Unclear,
                ReputationState: SiteReputationState.Graylist,
                ConfidenceScore: 0.5,
                SourceStage: "L1_DualUseRequireDeepInspect",
                NeedsBackgroundRevalidation: false,
                ContinuousRiskPrior: dualUseRiskPrior,
                SpectrumBand: RiskSpectrumBand.AmberSuspicious);
        }

        // 4. Fall back to unified domain + reputation evaluation reusing the already-computed dnsVerdict.
        return EvaluateDomainFastCore(canonicalHost, activeIntensity, dnsVerdict);
    }

    public void RecordVerdictFeedback(
        string host,
        string pathAndQuery,
        ActionDirective directive,
        byte intensityBucket,
        ComputeCostTier costTier,
        ContentVolatility volatility,
        double riskScore,
        bool isGraylist = false)
    {
        string canonicalHost = DomainVerdictEngine.Normalize(host);
        if (canonicalHost.Length == 0)
            return;

        bool isSafe = directive == ActionDirective.Allow;

        // 1. Update intensity-aware Beta-Binomial + EWMA Site Reputation.
        SiteReputationSnapshot rep = _reputationStore is SiteReputationStore concreteRep
            ? concreteRep.RecordObservationForIntensity(canonicalHost, pathAndQuery, isSafe, costTier, riskScore, intensityBucket)
            : _reputationStore.RecordObservation(canonicalHost, pathAndQuery, isSafe, costTier, riskScore);

        // 2. Write back to L0.5 Encrypted Sharded Store preserving semantic query parameters ([R09-P0-01]).
        string normUrlKey = NormalizeUrlCacheKey(canonicalHost, pathAndQuery, out bool isDynamicSearchPath);
        var (urlLo, urlHi) = _verdictStore.ComputeBlindKey(VerdictNamespace.UrlPrefix, normUrlKey);
        if (urlLo != 0UL)
        {
            // Cap Allow TTL on dynamic search/watch/API endpoints to 60s to prevent stale result poisoning.
            TimeSpan? ttlOverride = (isSafe && isDynamicSearchPath) ? DynamicSearchAllowMaxTtl : null;
            _verdictStore.PutCostAware(
                VerdictNamespace.UrlPrefix,
                urlLo,
                directive,
                intensityBucket,
                costTier,
                isDynamicSearchPath ? ContentVolatility.Volatile : volatility,
                isGraylist: isGraylist,
                baseTtlOverride: ttlOverride,
                secondaryHash64: urlHi,
                riskScore: riskScore);
        }

        // 3. DNS-06 & SCR-20261222-08 / HIGH-58 (What/How/Why):
        // - What: Require isSafe == true && !isGraylist before promoting FastAllow to VerdictNamespace.Domain.
        // - How: Gates allowDomainPromote on isSafe && !isGraylist in addition to rep.State == FastAllow.
        // - Why: Guarantees a homepage block (directive != Allow) can NEVER persist domain-wide ActionDirective.Allow.
        bool isRootPath = normUrlKey.Length == canonicalHost.Length + 1 && normUrlKey[^1] == '/';
        bool allowDomainPromote = isSafe &&
                                  !isGraylist &&
                                  rep.State == SiteReputationState.FastAllow &&
                                  intensityBucket <= 75 &&
                                  isRootPath &&
                                  !SiteReputationStore.IsMultiTenantSharedHost(canonicalHost);
        if (rep.State == SiteReputationState.FastBlock || allowDomainPromote)
        {
            var (domLo, domHi) = _verdictStore.ComputeBlindKey(VerdictNamespace.Domain, canonicalHost);
            if (domLo != 0UL)
            {
                ActionDirective domDir = rep.State == SiteReputationState.FastBlock
                    ? ActionDirective.BlockConnection
                    : ActionDirective.Allow;
                _verdictStore.PutCostAware(
                    VerdictNamespace.Domain,
                    domLo,
                    domDir,
                    intensityBucket,
                    costTier,
                    ContentVolatility.SemiStatic,
                    isGraylist: false,
                    secondaryHash64: domHi,
                    riskScore: 1.0 - rep.ExpectedSafety);
            }
        }
    }

    /// <summary>
    /// Zero-allocation canonical URL normalizer ([R09-P0-01]):
    /// - Strips ONLY client-side #fragment and closed allowlist of marketing tracking parameters.
    /// - Preserves ALL semantic query parameters (?q=, ?v=, ?id=, ?k=, ?page=, etc.) intact.
    /// - Detects dynamic search/watch/API endpoints for short-TTL enforcement.
    /// </summary>
    internal static bool TryNormalizeUrlCacheKey(
        ReadOnlySpan<char> canonicalHost,
        ReadOnlySpan<char> pathAndQuery,
        Span<char> destination,
        out int written,
        out bool isDynamicSearchPath)
    {
        written = 0;
        isDynamicSearchPath = false;

        if (canonicalHost.IsEmpty)
            return false;

        ReadOnlySpan<char> trimmed = pathAndQuery.Trim();
        if (trimmed.IsEmpty || (trimmed.Length == 1 && trimmed[0] == '/'))
        {
            if (canonicalHost.Length + 1 > destination.Length)
                return false;
            canonicalHost.CopyTo(destination);
            destination[canonicalHost.Length] = '/';
            written = canonicalHost.Length + 1;
            return true;
        }

        // Strip #fragment only (never sent to server).
        int hashIdx = trimmed.IndexOf('#');
        if (hashIdx >= 0)
            trimmed = trimmed[..hashIdx];

        int qIdx = trimmed.IndexOf('?');
        ReadOnlySpan<char> pathPart = qIdx >= 0 ? trimmed[..qIdx] : trimmed;
        ReadOnlySpan<char> queryPart = qIdx >= 0 ? trimmed[(qIdx + 1)..] : ReadOnlySpan<char>.Empty;

        // CrossWave FP-01: Reject control chars and backslashes; normalize host (lowercase + trim trailing '.').
        ReadOnlySpan<char> normHost = canonicalHost.TrimEnd('.');
        if (normHost.IsEmpty)
            return false;
        for (int i = 0; i < normHost.Length; i++)
        {
            char hc = normHost[i];
            if (hc < 0x20 || hc == 0x7F || hc == '\\')
                return false;
        }

        int pos = 0;
        if (normHost.Length + 1 > destination.Length)
            return false;

        for (int i = 0; i < normHost.Length; i++)
            destination[pos++] = char.ToLowerInvariant(normHost[i]);

        int pathStart = pos;
        if (pos >= destination.Length) return false;
        destination[pos++] = '/';

        // Single-pass path normalization: reject control chars/'\', decode unreserved ASCII, '/', and
        // double-encoded %25XX (up to 2 passes), strip matrix params (;...), collapse '//', and resolve
        // '.'/'..' segments (SCR-20261226-17, MED-76).
        int pIdx = (!pathPart.IsEmpty && pathPart[0] == '/') ? 1 : 0;
        while (pIdx < pathPart.Length)
        {
            char c = pathPart[pIdx++];
            if (c < 0x20 || c == 0x7F || c == '\\')
                return false;

            if (c == '%' && pIdx + 1 < pathPart.Length)
            {
                int hi = FromHexDigit(pathPart[pIdx]);
                int lo = FromHexDigit(pathPart[pIdx + 1]);
                if (hi >= 0 && lo >= 0)
                {
                    int decoded = (hi << 4) | lo;
                    int consumed = 2;
                    // Handle single double-encoding pass (%25XX -> %XX -> decoded ASCII).
                    if (decoded == '%' && pIdx + 3 < pathPart.Length)
                    {
                        int hi2 = FromHexDigit(pathPart[pIdx + 2]);
                        int lo2 = FromHexDigit(pathPart[pIdx + 3]);
                        if (hi2 >= 0 && lo2 >= 0)
                        {
                            decoded = (hi2 << 4) | lo2;
                            consumed = 4;
                        }
                    }

                    if (decoded < 0x20 || decoded == 0x7F || decoded == '\\')
                        return false;

                    if ((decoded >= 'A' && decoded <= 'Z') || (decoded >= 'a' && decoded <= 'z') ||
                        (decoded >= '0' && decoded <= '9') || decoded == '-' || decoded == '.' ||
                        decoded == '_' || decoded == '~' || decoded == '/')
                    {
                        c = (char)decoded;
                        pIdx += consumed;
                    }
                }
            }

            // Strip RFC 3986 path matrix parameters (e.g. /search;jsessionid=123 -> /search).
            if (c == ';')
            {
                while (pIdx < pathPart.Length && pathPart[pIdx] != '/')
                    pIdx++;
                continue;
            }

            if (c == '/')
            {
                if (pos > pathStart && destination[pos - 1] == '/')
                    continue;
                // Resolve trailing "/." or "/.."
                int segStart = pos;
                while (segStart > pathStart && destination[segStart - 1] != '/')
                    segStart--;
                int segLen = pos - segStart;
                if (segLen == 1 && destination[segStart] == '.')
                {
                    pos = segStart;
                    continue;
                }
                if (segLen == 2 && destination[segStart] == '.' && destination[segStart + 1] == '.')
                {
                    pos = segStart;
                    if (pos > pathStart + 1)
                    {
                        pos--; // skip previous '/'
                        while (pos > pathStart + 1 && destination[pos - 1] != '/')
                            pos--;
                    }
                    continue;
                }
            }

            if (pos >= destination.Length) return false;
            destination[pos++] = char.ToLowerInvariant(c);
        }

        // Handle final segment "." or ".." without trailing '/'
        {
            int segStart = pos;
            while (segStart > pathStart && destination[segStart - 1] != '/')
                segStart--;
            int segLen = pos - segStart;
            if (segLen == 1 && destination[segStart] == '.')
            {
                pos = segStart;
            }
            else if (segLen == 2 && destination[segStart] == '.' && destination[segStart + 1] == '.')
            {
                pos = segStart;
                if (pos > pathStart + 1)
                {
                    pos--;
                    while (pos > pathStart + 1 && destination[pos - 1] != '/')
                        pos--;
                }
            }
        }

        ReadOnlySpan<char> loweredPath = destination[pathStart..pos];
        isDynamicSearchPath = IsDynamicSearchPath(loweredPath);

        // Preserve all semantic query parameters; filter out ONLY closed tracking-parameter allowlist.
        if (!queryPart.IsEmpty)
        {
            bool wroteQuerySeparator = false;
            int cursor = 0;
            while (cursor < queryPart.Length)
            {
                int ampRel = queryPart[cursor..].IndexOf('&');
                ReadOnlySpan<char> pair = ampRel >= 0
                    ? queryPart.Slice(cursor, ampRel)
                    : queryPart[cursor..];
                cursor = ampRel >= 0 ? cursor + ampRel + 1 : queryPart.Length;

                if (pair.IsEmpty)
                    continue;

                int eqIdx = pair.IndexOf('=');
                ReadOnlySpan<char> keySpan = eqIdx >= 0 ? pair[..eqIdx] : pair;
                if (IsTrackingParam(keySpan))
                    continue;

                if (pos + 1 + pair.Length > destination.Length)
                    return false;

                destination[pos++] = wroteQuerySeparator ? '&' : '?';
                wroteQuerySeparator = true;

                // Magen 3.3 P0 fix: Lowercase ONLY parameter name; preserve exact case of value
                // (e.g., YouTube ?v=dQw4w9WgXcQ vs ?v=dqw4w9wgxcq are distinct videos!).
                if (eqIdx >= 0)
                {
                    for (int i = 0; i <= eqIdx; i++)
                        destination[pos++] = char.ToLowerInvariant(pair[i]);
                    for (int i = eqIdx + 1; i < pair.Length; i++)
                        destination[pos++] = pair[i];
                }
                else
                {
                    for (int i = 0; i < pair.Length; i++)
                        destination[pos++] = char.ToLowerInvariant(pair[i]);
                }
            }
        }

        written = pos;
        return true;
    }

    internal static string NormalizeUrlCacheKey(string canonicalHost, string pathAndQuery, out bool isDynamicSearchPath)
    {
        int needed = canonicalHost.Length + (pathAndQuery?.Length ?? 0) + 2;
        if (needed <= StackUrlBufferChars)
        {
            Span<char> buf = stackalloc char[StackUrlBufferChars];
            if (TryNormalizeUrlCacheKey(canonicalHost.AsSpan(), pathAndQuery.AsSpan(), buf, out int written, out isDynamicSearchPath))
                return new string(buf[..written]);
        }

        int rentSize = Math.Max(needed + 16, StackUrlBufferChars * 2);
        char[] rented = ArrayPool<char>.Shared.Rent(rentSize);
        try
        {
            if (TryNormalizeUrlCacheKey(canonicalHost.AsSpan(), pathAndQuery.AsSpan(), rented, out int written, out isDynamicSearchPath))
                return new string(rented, 0, written);

            // Never collapse a non-root URL to canonicalHost + "/" (prevents root cache poisoning!).
            string safePath = string.IsNullOrEmpty(pathAndQuery) ? "/" : pathAndQuery.Trim();
            if (!safePath.StartsWith('/'))
                safePath = "/" + safePath;
            isDynamicSearchPath = true;
            return canonicalHost + safePath;
        }
        finally
        {
            ArrayPool<char>.Shared.Return(rented);
        }
    }

    private static int FromHexDigit(char ch) => ch switch
    {
        >= '0' and <= '9' => ch - '0',
        >= 'a' and <= 'f' => ch - 'a' + 10,
        >= 'A' and <= 'F' => ch - 'A' + 10,
        _ => -1
    };

    private static bool IsTrackingParam(ReadOnlySpan<char> paramName)
    {
        // CrossWave FP-02: Preserve empty-key query params (e.g. /?=foo) instead of silently collapsing to '/'.
        if (paramName.IsEmpty)
            return false;

        for (int i = 0; i < TrackingQueryParams.Length; i++)
        {
            if (paramName.Equals(TrackingQueryParams[i].AsSpan(), StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    internal static bool IsDynamicSearchPath(ReadOnlySpan<char> loweredPath)
    {
        for (int i = 0; i < DynamicSearchPathPrefixes.Length; i++)
        {
            string prefix = DynamicSearchPathPrefixes[i];
            if (loweredPath.Equals(prefix.AsSpan(), StringComparison.Ordinal))
                return true;

            if (loweredPath.StartsWith(prefix.AsSpan(), StringComparison.Ordinal))
            {
                // Segment boundary guard: "/s" must match "/s" or "/s/...", NEVER "/static/" or "/settings"!
                if (prefix[^1] == '/' || loweredPath[prefix.Length] == '/')
                    return true;
            }
        }
        return false;
    }

    private static RiskSpectrumBand ClassifyPriorBand(double riskProb) => riskProb switch
    {
        <= 0.16 => RiskSpectrumBand.GreenClean,
        <= 0.34 => RiskSpectrumBand.TealLowRisk,
        < 0.62 => RiskSpectrumBand.AmberSuspicious,
        < 0.82 => RiskSpectrumBand.OrangeHighSuspicion,
        _ => RiskSpectrumBand.RedConfirmedBlock,
    };
}
