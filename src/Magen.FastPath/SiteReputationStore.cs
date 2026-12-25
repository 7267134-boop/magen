namespace Magen.FastPath;

using System.Collections.Concurrent;
using System.Collections.Frozen;
using Magen.Shared;

/// <summary>
/// Magen 3.2 Intensity-Aware Continuous Site Reputation &amp; Graylist Engine (Beta-Binomial + EWMA + Multi-Tenant CDN Guard).
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why):
/// - What: Hardens SiteReputationStore per Shabbat Council Division-3 Verdict ([R09-P1-02]):
///   1. Tracks MinEvaluatedTier (7-tier Halachic bucket 0..6) on every site state; whenever activeIntensity
///      maps to a stricter tier than recorded (newTier &gt; MinEvaluatedTier), FastAllow is never granted
///      and positive evidence is recalibrated/reset so lenient-tier history cannot leak into Mehadrin.
///   2. Excludes multi-tenant CDN / shared-hosting suffixes (cloudfront.net, googleapis.com, jsdelivr.net,
///      s3.amazonaws.com, githubusercontent.com, pages.dev, vercel.app, etc.) from ever attaining
///      domain-wide FastAllow status.
/// - How: Preserves 100% backward compatibility with ISiteReputationStore while exposing intensity-aware
///   GetReputationForIntensity and RecordObservationForIntensity used by UnifiedFastAccessGate.
/// - Why: Closes [R09-P1-02] (Intensity-Blindness + multi-tenant CDN FastAllow poisoning).
/// </remarks>
internal sealed class SiteReputationStore : ISiteReputationStore
{
    // Multi-tenant CDN, cloud storage, and shared hosting suffixes that MUST NEVER receive domain-wide FastAllow.
    private static readonly string[] MultiTenantSharedHostSuffixes =
    [
        "cloudfront.net", "amazonaws.com", "googleapis.com", "googleusercontent.com",
        "gstatic.com", "jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com",
        "githubusercontent.com", "github.io", "gitlab.io", "pages.dev", "workers.dev",
        "vercel.app", "netlify.app", "web.app", "firebaseapp.com", "azurewebsites.net",
        "appspot.com", "herokuapp.com", "blogspot.com", "wordpress.com", "wixsite.com",
        "squarespace.com", "shopify.com", "tumblr.com", "medium.com", "substack.com",
        "dropbox.com", "dropboxusercontent.com", "notion.so", "notion.site", "drive.google.com",
        "docs.google.com", "sites.google.com", "storage.googleapis.com", "r2.dev", "blob.core.windows.net",
        "cdn.discordapp.com", "discordapp.com", "discord.com", "telegra.ph", "t.me", "telegram.org",
        "fly.dev", "onrender.com", "railway.app", "replit.app", "glitch.me",
        "digitaloceanspaces.com", "backblazeb2.com", "b-cdn.net", "akamaized.net", "fastly.net",
        "pastebin.com"
    ];

    private static readonly FrozenSet<string> MultiTenantHostSet =
        MultiTenantSharedHostSuffixes.ToFrozenSet(StringComparer.Ordinal);

    private sealed class MutableSiteState
    {
        public readonly object Sync = new();
        public string CanonicalKey = string.Empty;
        public bool IsMultiTenant;
        public double AlphaSafe = Constants.ReputationPriorAlpha;
        public double BetaUnsafe = Constants.ReputationPriorBeta;
        public double EwmaRisk = 0.5;
        public SiteReputationState State = SiteReputationState.Graylist;
        public uint TotalVisits;
        public uint LastUpdatedUnixSeconds;
        public uint LastDecayUnixSeconds;
        public byte MinEvaluatedTier;
        public bool HasTierObservation;
        public bool IsPropagatedRoot;
        public readonly HashSet<ulong> SeenSafePathWindowKeys = new();
        public readonly HashSet<int> DistinctSafePathHashes = new();
        public readonly HashSet<uint> DistinctSafeTimeBuckets = new();
        public readonly HashSet<int> DistinctUnsafePathHashes = new();
    }

    private static readonly int MaxSeenSafePathWindowKeys = 256;
    private readonly ConcurrentDictionary<string, MutableSiteState> _sites = new(StringComparer.Ordinal);
    private readonly Func<uint> _nowUnixSeconds;

    public SiteReputationStore(Func<uint>? nowUnixSeconds = null)
    {
        _nowUnixSeconds = nowUnixSeconds ?? (() => (uint)Math.Max(0L, DateTimeOffset.UtcNow.ToUnixTimeSeconds()));
    }

    public int TrackedSiteCount => _sites.Count;

    /// <summary>Maps 0..100 Halachic intensity onto the 7 canonical tiers (0..6).</summary>
    internal static byte MapIntensityToTier(byte intensity) => intensity switch
    {
        < 15 => 0,
        < 30 => 1,
        < 45 => 2,
        < 60 => 3,
        < 75 => 4,
        < 90 => 5,
        _ => 6,
    };

    /// <summary>Returns true if host matches or is a subdomain of a multi-tenant CDN / shared-hosting suffix.</summary>
    internal static bool IsMultiTenantSharedHost(string canonicalHost)
    {
        if (string.IsNullOrEmpty(canonicalHost))
            return false;

        var span = canonicalHost.AsSpan();
        var lookup = MultiTenantHostSet.GetAlternateLookup<ReadOnlySpan<char>>();
        if (lookup.Contains(span))
            return true;

        int pos = 0;
        while (true)
        {
            int dot = span.Slice(pos).IndexOf('.');
            if (dot < 0) break;
            pos += dot + 1;
            if (pos < span.Length && lookup.Contains(span.Slice(pos)))
                return true;
        }
        return false;
    }

    public SiteReputationSnapshot GetReputation(string host, string pathPrefix = "/") =>
        GetReputationForIntensity(host, pathPrefix, activeIntensity: 50);

    public SiteReputationSnapshot GetReputationForIntensity(string host, string pathPrefix, byte activeIntensity)
    {
        Span<char> stackKey = stackalloc char[256];
        MutableSiteState? state = null;
        string? heapKey = null;

        if (TryBuildSiteKeySpan(host, pathPrefix, stackKey, out int keyLen))
        {
            if (keyLen == 0)
                return CreateDefaultSnapshot(string.Empty, _nowUnixSeconds());

            var alt = _sites.GetAlternateLookup<ReadOnlySpan<char>>();
            if (!alt.TryGetValue(stackKey.Slice(0, keyLen), out state))
                return CreateDefaultSnapshot(new string(stackKey.Slice(0, keyLen)), _nowUnixSeconds());
        }
        else
        {
            heapKey = BuildSiteKey(host, pathPrefix);
            if (heapKey.Length == 0 || !_sites.TryGetValue(heapKey, out state))
                return CreateDefaultSnapshot(heapKey, _nowUnixSeconds());
        }

        byte activeTier = MapIntensityToTier(activeIntensity);
        bool isMultiTenant = state.IsMultiTenant;
        string canonicalKey = state.CanonicalKey;

        lock (state.Sync)
        {
            uint now = _nowUnixSeconds();
            ApplyTimeDecayLocked(state, now);

            var snap = ToSnapshotLocked(canonicalKey, state);

            // [R09-P1-02] Intensity-monotonicity & multi-tenant guard:
            // If user raised intensity above the recorded tier OR host is multi-tenant CDN,
            // never return FastAllow (demote returned view to Graylist while preserving FastBlock).
            if (snap.State == SiteReputationState.FastAllow &&
                (isMultiTenant || (state.HasTierObservation && activeTier > state.MinEvaluatedTier)))
            {
                return snap with { State = SiteReputationState.Graylist };
            }

            return snap;
        }
    }

    public SiteReputationSnapshot RecordObservation(
        string host,
        string pathPrefix,
        bool isSafe,
        ComputeCostTier costTier,
        double riskScore) =>
        RecordObservationForIntensity(host, pathPrefix, isSafe, costTier, riskScore, intensityBucket: 50);

    public SiteReputationSnapshot RecordObservationForIntensity(
        string host,
        string pathPrefix,
        bool isSafe,
        ComputeCostTier costTier,
        double riskScore,
        byte intensityBucket)
    {
        string key = BuildSiteKey(host, pathPrefix);
        uint now = _nowUnixSeconds();
        if (key.Length == 0)
            return CreateDefaultSnapshot(string.Empty, now);

        string normHost = DomainVerdictEngine.Normalize(host);
        bool isMultiTenant = IsMultiTenantSharedHost(normHost);
        byte tier = MapIntensityToTier(intensityBucket);

        if (_sites.Count >= Constants.ReputationMaxTrackedSites && !_sites.ContainsKey(key))
        {
            EvictOldestBatchIfOverCap();
        }

        var state = _sites.GetOrAdd(key, k => new MutableSiteState
        {
            CanonicalKey = k,
            IsMultiTenant = isMultiTenant,
            LastUpdatedUnixSeconds = now
        });

        double clampedRisk = double.IsFinite(riskScore) ? Math.Clamp(riskScore, 0.0, 1.0) : (isSafe ? 0.0 : 1.0);
        double evidenceWeight = costTier switch
        {
            ComputeCostTier.PinnedRule => 6.0,
            ComputeCostTier.L4OnnxVision or ComputeCostTier.L4OnnxText => 4.0,
            ComputeCostTier.L3PixelVideo => 2.0,
            ComputeCostTier.L2DomText => 1.0,
            _ => 0.5,
        };

        lock (state.Sync)
        {
            ApplyTimeDecayLocked(state, now);

            // [R09-P1-02]: If user escalated to a stricter tier, recalibrate positive Allow evidence
            // so clean pages earned under lenient Intensity=15 never bias Mehadrin 95!
            if (state.HasTierObservation && tier > state.MinEvaluatedTier)
            {
                state.AlphaSafe = Constants.ReputationPriorAlpha;
                state.SeenSafePathWindowKeys.Clear();
                state.DistinctSafePathHashes.Clear();
                state.DistinctSafeTimeBuckets.Clear();
                if (state.State == SiteReputationState.FastAllow)
                    state.State = SiteReputationState.Graylist;
                state.MinEvaluatedTier = tier;
            }
            else if (!state.HasTierObservation)
            {
                state.MinEvaluatedTier = tier;
                state.HasTierObservation = true;
            }
            else if (isSafe && tier < state.MinEvaluatedTier)
            {
                // Lower-tier safe observation must not claim higher-tier clearance.
                state.MinEvaluatedTier = tier;
            }

            string normObsPath = string.IsNullOrWhiteSpace(pathPrefix) ? "/" : pathPrefix.Trim().ToLowerInvariant();
            int pathHash = StringComparer.Ordinal.GetHashCode(normObsPath);
            uint timeBucket = now / 300U; // 5-minute spread window
            ulong dedupKey = ((ulong)(uint)pathHash << 32) | timeBucket;

            bool isFreshSafeSample = true;
            if (isSafe)
            {
                // Magen 3.3 P0 Anti-Poisoning: Deduplicate identical path observations within the same
                // 5-minute window so rapid-fire clean hits on one URL cannot poison AlphaSafe into FastAllow.
                if (state.SeenSafePathWindowKeys.Count >= MaxSeenSafePathWindowKeys)
                {
                    EvictOldestSafePathWindowKeysLocked(state, timeBucket);
                }
                isFreshSafeSample = state.SeenSafePathWindowKeys.Count < MaxSeenSafePathWindowKeys &&
                                    state.SeenSafePathWindowKeys.Add(dedupKey);
                if (state.DistinctSafePathHashes.Count < 64)
                    state.DistinctSafePathHashes.Add(pathHash);
                if (state.DistinctSafeTimeBuckets.Count < 32)
                    state.DistinctSafeTimeBuckets.Add(timeBucket);

                if (isFreshSafeSample)
                {
                    state.AlphaSafe += evidenceWeight;
                    state.EwmaRisk = Constants.ReputationEwmaLambdaAllow * clampedRisk
                        + (1.0 - Constants.ReputationEwmaLambdaAllow) * state.EwmaRisk;
                }
            }
            else
            {
                if (state.DistinctUnsafePathHashes.Count < 64)
                    state.DistinctUnsafePathHashes.Add(pathHash);
                state.BetaUnsafe += evidenceWeight;
                state.EwmaRisk = Constants.ReputationEwmaLambdaBlock * Math.Max(clampedRisk, 0.85)
                    + (1.0 - Constants.ReputationEwmaLambdaBlock) * state.EwmaRisk;
            }

            state.IsPropagatedRoot = false;
            state.TotalVisits++;
            Volatile.Write(ref state.LastUpdatedUnixSeconds, now);
            state.State = EvaluateHysteresisState(state, isSafe, costTier, isMultiTenant);
            var snap = ToSnapshotLocked(key, state);
            string hostKey = BuildSiteKey(host, "/");
            if (!isMultiTenant && hostKey.Length > 0 && hostKey != key)
            {
                // Propagate path-scoped observation to root host/ key read by EvaluateDomainFastCore.
                string prefixKey = key;
                if (hostKey != prefixKey)
                {
                    if (_sites.Count >= Constants.ReputationMaxTrackedSites && !_sites.ContainsKey(hostKey))
                        EvictOldestBatchIfOverCap();
                    var hostState = _sites.GetOrAdd(hostKey, k => new MutableSiteState { CanonicalKey = k, IsMultiTenant = false, IsPropagatedRoot = true, LastUpdatedUnixSeconds = now });
                    if (!ReferenceEquals(hostState, state))
                    {
                        lock (hostState.Sync)
                        {
                            ApplyTimeDecayLocked(hostState, now);

                            // SCR-20261222-08 / HIGH-57 (What/How/Why):
                            // - What: Preserve Tier monotonicity, EWMA risk, and Safe/Unsafe PathSpread when
                            //   propagating sub-path observations to the root host/ state.
                            // - How: Updates HasTierObservation/MinEvaluatedTier (recalibrating on tier escalation),
                            //   EwmaRisk, SeenSafePathWindowKeys/DistinctSafePathHashes/DistinctSafeTimeBuckets,
                            //   and DistinctUnsafePathHashes under hostState.Sync.
                            // - Why: Ensures intensity-monotonicity checks in GetReputationForIntensity apply to
                            //   propagated roots and distinct blocked sub-paths contribute to FastBlock quorum.
                            if (hostState.HasTierObservation && tier > hostState.MinEvaluatedTier)
                            {
                                hostState.AlphaSafe = Constants.ReputationPriorAlpha;
                                hostState.SeenSafePathWindowKeys.Clear();
                                hostState.DistinctSafePathHashes.Clear();
                                hostState.DistinctSafeTimeBuckets.Clear();
                                if (hostState.State == SiteReputationState.FastAllow)
                                    hostState.State = SiteReputationState.Graylist;
                                hostState.MinEvaluatedTier = tier;
                            }
                            else if (!hostState.HasTierObservation)
                            {
                                hostState.MinEvaluatedTier = tier;
                                hostState.HasTierObservation = true;
                            }
                            else if (isSafe && tier < hostState.MinEvaluatedTier)
                            {
                                hostState.MinEvaluatedTier = tier;
                            }

                            if (isSafe)
                            {
                                if (hostState.SeenSafePathWindowKeys.Count >= MaxSeenSafePathWindowKeys)
                                {
                                    EvictOldestSafePathWindowKeysLocked(hostState, timeBucket);
                                }
                                bool hostFreshSafe = isFreshSafeSample &&
                                                     hostState.SeenSafePathWindowKeys.Count < MaxSeenSafePathWindowKeys &&
                                                     hostState.SeenSafePathWindowKeys.Add(dedupKey);
                                if (hostState.DistinctSafePathHashes.Count < 64)
                                    hostState.DistinctSafePathHashes.Add(pathHash);
                                if (hostState.DistinctSafeTimeBuckets.Count < 32)
                                    hostState.DistinctSafeTimeBuckets.Add(timeBucket);

                                if (hostFreshSafe)
                                {
                                    hostState.AlphaSafe += evidenceWeight * 0.5;
                                    hostState.EwmaRisk = Constants.ReputationEwmaLambdaAllow * clampedRisk
                                        + (1.0 - Constants.ReputationEwmaLambdaAllow) * hostState.EwmaRisk;
                                }
                            }
                            else
                            {
                                if (hostState.DistinctUnsafePathHashes.Count < 64)
                                    hostState.DistinctUnsafePathHashes.Add(pathHash);
                                hostState.BetaUnsafe += evidenceWeight;
                                hostState.EwmaRisk = Constants.ReputationEwmaLambdaBlock * Math.Max(clampedRisk, 0.85)
                                    + (1.0 - Constants.ReputationEwmaLambdaBlock) * hostState.EwmaRisk;
                            }
                            hostState.TotalVisits++;
                            Volatile.Write(ref hostState.LastUpdatedUnixSeconds, now);
                            hostState.State = EvaluateHysteresisState(hostState, isSafe, costTier, isMultiTenant: false);
                        }
                    }
                }
            }
            return snap;
        }
    }

    /// <summary>
    /// Selects top-K Graylist or aging domains ranked by (visit_frequency * decay_urgency) for idle-time pre-warming.
    /// </summary>
    public IReadOnlyList<SiteReputationSnapshot> GetIdleRevalidationCandidates(int maxCount = 32)
    {
        int cap = Math.Clamp(maxCount, 1, 256);
        uint now = _nowUnixSeconds();
        var scored = new List<(double Priority, SiteReputationSnapshot Snapshot)>();

        foreach (var kv in _sites)
        {
            var state = kv.Value;
            SiteReputationSnapshot snap;
            double ageHours;
            lock (state.Sync)
            {
                if (state.IsPropagatedRoot)
                    continue;
                ageHours = now > state.LastUpdatedUnixSeconds
                    ? (now - state.LastUpdatedUnixSeconds) / 3600.0
                    : 0.0;
                snap = ToSnapshotLocked(kv.Key, state);
            }

            double stateBoost = snap.State == SiteReputationState.Graylist ? 3.0 : 1.0;
            double priority = stateBoost * Math.Log(1.0 + snap.TotalVisits) * (1.0 + ageHours / 12.0);
            if (snap.State == SiteReputationState.Graylist || ageHours >= 6.0)
            {
                scored.Add((priority, snap));
            }
        }

        scored.Sort((a, b) => b.Priority.CompareTo(a.Priority));
        int take = Math.Min(cap, scored.Count);
        var result = new List<SiteReputationSnapshot>(take);
        for (int i = 0; i < take; i++)
            result.Add(scored[i].Snapshot);
        return result;
    }

    private static void EvictOldestSafePathWindowKeysLocked(MutableSiteState state, uint currentTimeBucket)
    {
        uint cutoffBucket = currentTimeBucket > 6U ? currentTimeBucket - 6U : 0U;
        state.SeenSafePathWindowKeys.RemoveWhere(k => (uint)(k & 0xFFFFFFFFUL) < cutoffBucket);
        if (state.SeenSafePathWindowKeys.Count >= MaxSeenSafePathWindowKeys)
        {
            state.SeenSafePathWindowKeys.Clear();
        }
    }

    private static void ApplyTimeDecayLocked(MutableSiteState state, uint nowUnixSeconds)
    {
        uint anchor = state.LastDecayUnixSeconds != 0 ? state.LastDecayUnixSeconds : state.LastUpdatedUnixSeconds;
        if (anchor == 0 || nowUnixSeconds <= anchor)
            return;

        double elapsedDays = (nowUnixSeconds - anchor) / 86400.0;
        if (elapsedDays < 0.04)
            return;

        double decay = Math.Pow(Constants.ReputationDailyDecayFactor, elapsedDays);
        state.AlphaSafe = Math.Max(Constants.ReputationPriorAlpha, state.AlphaSafe * decay);
        state.BetaUnsafe = Math.Max(Constants.ReputationPriorBeta, state.BetaUnsafe * decay);
        state.LastDecayUnixSeconds = nowUnixSeconds;

        ComputeBounds(state.AlphaSafe, state.BetaUnsafe, out _, out double l95, out double u95, out double nEff);
        if (state.State == SiteReputationState.FastAllow &&
            (l95 < Constants.ReputationFastAllowLowerBound || nEff < Constants.ReputationMinEffectiveObservations))
        {
            state.State = SiteReputationState.Graylist;
        }
        else if (state.State == SiteReputationState.FastBlock &&
                 (u95 > Constants.ReputationFastBlockUpperBound || nEff < 4.0))
        {
            state.State = SiteReputationState.Graylist;
        }
    }

    private static SiteReputationState EvaluateHysteresisState(
        MutableSiteState state,
        bool lastObservationSafe,
        ComputeCostTier costTier,
        bool isMultiTenant)
    {
        ComputeBounds(state.AlphaSafe, state.BetaUnsafe, out _, out double l95, out double u95, out double nEff);

        // Magen 3.3 P0: Never promote to FastBlock from a single isolated page hit (require >= 2 distinct flagged
        // paths or >= 2 flagged observations on non-multi-tenant hosts) to prevent single-hit domain blocking.
        bool hasMultiHitUnsafeQuorum = state.DistinctUnsafePathHashes.Count >= 2 ||
                                       (state.BetaUnsafe >= Constants.ReputationPriorBeta + 6.0 && !isMultiTenant);

        if (!lastObservationSafe && costTier >= ComputeCostTier.L4OnnxText && hasMultiHitUnsafeQuorum && !isMultiTenant)
        {
            return (u95 <= Constants.ReputationFastBlockUpperBound || state.EwmaRisk >= 0.75)
                ? SiteReputationState.FastBlock
                : SiteReputationState.Graylist;
        }

        if (!isMultiTenant && hasMultiHitUnsafeQuorum && u95 <= Constants.ReputationFastBlockUpperBound && nEff >= 4.0)
            return SiteReputationState.FastBlock;

        // Multi-tenant CDNs and shared hosting platforms can NEVER attain domain-wide FastAllow.
        // Require either distinct path spread (>= 2 paths) OR time spread (>= 2 distinct 5-minute buckets).
        // SCR-20261222-08 / HIGH-58: NEVER return FastAllow when lastObservationSafe is false (immediate demotion on block).
        bool hasSafeSpread = state.DistinctSafePathHashes.Count >= 2 || state.DistinctSafeTimeBuckets.Count >= 2;
        if (lastObservationSafe &&
            !isMultiTenant &&
            hasSafeSpread &&
            l95 >= Constants.ReputationFastAllowLowerBound &&
            nEff >= Constants.ReputationMinEffectiveObservations &&
            state.EwmaRisk <= 0.25)
        {
            return SiteReputationState.FastAllow;
        }

        return SiteReputationState.Graylist;
    }

    private static void ComputeBounds(
        double alpha,
        double beta,
        out double mean,
        out double l95,
        out double u95,
        out double nEff)
    {
        nEff = alpha + beta;
        mean = alpha / nEff;
        double variance = (alpha * beta) / (nEff * nEff * (nEff + 1.0));
        double margin = 1.96 * Math.Sqrt(Math.Max(0.0, variance));
        l95 = Math.Clamp(mean - margin, 0.0, 1.0);
        u95 = Math.Clamp(mean + margin, 0.0, 1.0);
    }

    private static SiteReputationSnapshot ToSnapshotLocked(string key, MutableSiteState state)
    {
        ComputeBounds(state.AlphaSafe, state.BetaUnsafe, out double mean, out double l95, out double u95, out _);
        return new SiteReputationSnapshot(
            key,
            state.AlphaSafe,
            state.BetaUnsafe,
            mean,
            l95,
            u95,
            state.EwmaRisk,
            state.State,
            state.TotalVisits,
            state.LastUpdatedUnixSeconds);
    }

    private static SiteReputationSnapshot CreateDefaultSnapshot(string key, uint now)
    {
        ComputeBounds(Constants.ReputationPriorAlpha, Constants.ReputationPriorBeta, out double mean, out double l95, out double u95, out _);
        return new SiteReputationSnapshot(
            key,
            Constants.ReputationPriorAlpha,
            Constants.ReputationPriorBeta,
            mean,
            l95,
            u95,
            0.5,
            SiteReputationState.Graylist,
            0,
            now);
    }

    private int _evicting;

    private void EvictOldestBatchIfOverCap()
    {
        if (Interlocked.CompareExchange(ref _evicting, 1, 0) != 0)
            return;
        try
        {
            int excess = _sites.Count - Constants.ReputationMaxTrackedSites + 64;
            if (excess <= 0)
                return;
            int targetRemove = Math.Min(excess, 512);
            var sample = new List<(int IsBlock, string Key, uint Ts)>(Math.Min(targetRemove * 4, 2048));
            int inspected = 0;
            int maxInspect = Math.Min(_sites.Count, Math.Max(256, targetRemove * 4));
            foreach (var kv in _sites)
            {
                int isBlock = kv.Value.State == SiteReputationState.FastBlock ? 1 : 0;
                sample.Add((isBlock, kv.Key, Volatile.Read(ref kv.Value.LastUpdatedUnixSeconds)));
                if (++inspected >= maxInspect)
                    break;
            }
            sample.Sort(static (a, b) =>
            {
                int cmp = a.IsBlock.CompareTo(b.IsBlock);
                return cmp != 0 ? cmp : a.Ts.CompareTo(b.Ts);
            });
            int removed = 0;
            for (int i = 0; i < sample.Count && removed < targetRemove; i++)
            {
                if (_sites.TryRemove(sample[i].Key, out _))
                    removed++;
            }
        }
        finally
        {
            Volatile.Write(ref _evicting, 0);
        }
    }

    private static bool IsMultiTenantContainerSegment(ReadOnlySpan<char> seg) =>
        seg.Equals("view", StringComparison.OrdinalIgnoreCase) ||
        seg.Equals("site", StringComparison.OrdinalIgnoreCase) ||
        seg.Equals("a", StringComparison.OrdinalIgnoreCase) ||
        seg.Equals("u", StringComparison.OrdinalIgnoreCase) ||
        seg.Equals("user", StringComparison.OrdinalIgnoreCase) ||
        seg.Equals("users", StringComparison.OrdinalIgnoreCase) ||
        seg.Equals("r", StringComparison.OrdinalIgnoreCase) ||
        seg.Equals("c", StringComparison.OrdinalIgnoreCase) ||
        seg.Equals("channel", StringComparison.OrdinalIgnoreCase) ||
        seg.Equals("document", StringComparison.OrdinalIgnoreCase) ||
        seg.Equals("spreadsheets", StringComparison.OrdinalIgnoreCase) ||
        seg.Equals("presentation", StringComparison.OrdinalIgnoreCase) ||
        seg.Equals("forms", StringComparison.OrdinalIgnoreCase);

    private static bool TryBuildSiteKeySpan(string host, string pathPrefix, Span<char> dst, out int written)
    {
        written = 0;
        string normHost = DomainVerdictEngine.Normalize(host);
        if (normHost.Length == 0)
            return true;

        if (string.IsNullOrWhiteSpace(pathPrefix) || pathPrefix == "/")
        {
            if (normHost.Length + 1 > dst.Length) return false;
            normHost.AsSpan().CopyTo(dst);
            dst[normHost.Length] = '/';
            written = normHost.Length + 1;
            return true;
        }

        ReadOnlySpan<char> trimmed = pathPrefix.AsSpan().Trim();
        int q = trimmed.IndexOfAny('?', '#');
        if (q >= 0) trimmed = trimmed.Slice(0, q);
        if (trimmed.IsEmpty || (trimmed.Length == 1 && trimmed[0] == '/'))
        {
            if (normHost.Length + 1 > dst.Length) return false;
            normHost.AsSpan().CopyTo(dst);
            dst[normHost.Length] = '/';
            written = normHost.Length + 1;
            return true;
        }

        int start = 0;
        while (start < trimmed.Length && trimmed[start] == '/') start++;
        ReadOnlySpan<char> rest = trimmed.Slice(start);
        int nextSlash = rest.IndexOf('/');
        ReadOnlySpan<char> firstSeg = nextSlash > 0 ? rest.Slice(0, nextSlash)
            : (nextSlash == 0 ? ReadOnlySpan<char>.Empty : rest);

        if (firstSeg.IsEmpty)
        {
            if (normHost.Length + 1 > dst.Length) return false;
            normHost.AsSpan().CopyTo(dst);
            dst[normHost.Length] = '/';
            written = normHost.Length + 1;
            return true;
        }

        ReadOnlySpan<char> secondSeg = ReadOnlySpan<char>.Empty;
        if (nextSlash > 0 && IsMultiTenantContainerSegment(firstSeg) && IsMultiTenantSharedHost(normHost))
        {
            int s2Start = nextSlash + 1;
            while (s2Start < rest.Length && rest[s2Start] == '/') s2Start++;
            if (s2Start < rest.Length)
            {
                ReadOnlySpan<char> tail = rest.Slice(s2Start);
                int slash2 = tail.IndexOf('/');
                secondSeg = slash2 > 0 ? tail.Slice(0, slash2)
                    : (slash2 == 0 ? ReadOnlySpan<char>.Empty : tail);
            }
        }

        int totalLen = normHost.Length + 1 + firstSeg.Length + 1 +
            (secondSeg.IsEmpty ? 0 : secondSeg.Length + 1);
        if (totalLen > dst.Length) return false;
        normHost.AsSpan().CopyTo(dst);
        dst[normHost.Length] = '/';
        int pos = normHost.Length + 1;
        for (int i = 0; i < firstSeg.Length; i++)
            dst[pos + i] = char.ToLowerInvariant(firstSeg[i]);
        pos += firstSeg.Length;
        dst[pos++] = '/';
        if (!secondSeg.IsEmpty)
        {
            for (int i = 0; i < secondSeg.Length; i++)
                dst[pos + i] = char.ToLowerInvariant(secondSeg[i]);
            pos += secondSeg.Length;
            dst[pos++] = '/';
        }
        written = totalLen;
        return true;
    }

    private static string BuildSiteKey(string host, string pathPrefix)
    {
        string normHost = DomainVerdictEngine.Normalize(host);
        if (normHost.Length == 0)
            return string.Empty;

        if (string.IsNullOrWhiteSpace(pathPrefix) || pathPrefix == "/")
            return normHost + "/";

        string trimmed = pathPrefix.Trim();
        int q = trimmed.IndexOfAny(['?', '#']);
        if (q >= 0) trimmed = trimmed[..q];
        if (trimmed.Length == 0 || trimmed == "/")
            return normHost + "/";

        int start = 0;
        while (start < trimmed.Length && trimmed[start] == '/') start++;
        if (start >= trimmed.Length) return normHost + "/";
        int nextSlash = trimmed.IndexOf('/', start);
        string firstSeg = nextSlash > start ? trimmed[start..nextSlash] : trimmed[start..];
        if (firstSeg.Length == 0)
            return normHost + "/";

        string secondSeg = string.Empty;
        if (nextSlash > start && IsMultiTenantContainerSegment(firstSeg.AsSpan()) && IsMultiTenantSharedHost(normHost))
        {
            int s2Start = nextSlash + 1;
            while (s2Start < trimmed.Length && trimmed[s2Start] == '/') s2Start++;
            if (s2Start < trimmed.Length)
            {
                int slash2 = trimmed.IndexOf('/', s2Start);
                secondSeg = slash2 > s2Start ? trimmed[s2Start..slash2] : trimmed[s2Start..];
            }
        }

        return secondSeg.Length > 0
            ? $"{normHost}/{firstSeg.ToLowerInvariant()}/{secondSeg.ToLowerInvariant()}/"
            : $"{normHost}/{firstSeg.ToLowerInvariant()}/";
    }
}
