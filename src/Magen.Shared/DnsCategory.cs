namespace Magen.Shared;

/// <summary>
/// 16-bit categorized DNS classification flags for Magen 3.2 Unified DNS Ultra-Gate.
/// Enables intensity-aware (0..100) policy evaluation and explainable verdicts in O(1) RAM.
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why — Magen 3.2 Unified Merge):
/// - What: Unifies Division 1 (Rule-5 Constants compliance, NaN-safe intensity, DatingChat=30)
///   and Division 3 (bit 0x8000 DualUseRequireDeepInspect for global UGC/cloud/search platforms).
/// - How: Bit 0x0001 (IlEssential) is strictly scoped to verified Israeli essential infrastructure;
///   Bit 0x8000 (DualUseRequireDeepInspect) never returns Allow: at 0..85 it returns Unclear
///   (forcing MITM L2-L4 inspection), and at 86..100 or WhitelistOnlyMode it returns Block unless
///   explicitly exempted by an Admin DynamicListStore rule. All numeric cutoffs reference Constants.
/// - Why: Closes [R10-P0-01] and QA 02 without magic constants or cross-division regression.
/// </remarks>
[Flags]
public enum DnsCategory : ushort
{
    None                      = 0x0000,
    IlEssential               = 0x0001, // Verified Israeli Gov, HMOs, Hospitals, Banks, Emergency (0..100 ALWAYS ALLOW)
    TorahEdu                  = 0x0002, // Torah, Halacha, Jewish Learning, IL Universities, Global Edu (0..100 ALWAYS ALLOW)
    IlCommerceServices        = 0x0004, // Clean Israeli Commerce, News, Jobs, Tech, Services (0..85 ALLOW, 86..100 INSPECT)
    GlobalClean               = 0x0008, // Verified Global Clean & OS/PKI Trust Infrastructure (0..85 ALLOW, 86..100 INSPECT)
    Adult                     = 0x0010, // Adult / NSFW / Pornography (0..100 BLOCK)
    MalwarePhishing           = 0x0020, // Malware, Phishing, C2, Scams, Fake (0..100 BLOCK)
    DohVpnBypass              = 0x0040, // DoH/DoT/DoQ, VPN, Tor, Proxy Bypass (0..100 BLOCK)
    Gambling                  = 0x0080, // Online Casinos, Betting, Poker (15..100 BLOCK)
    PiracyWarez               = 0x0100, // Piracy, Torrents, Illegal Streaming (35..100 BLOCK)
    AdsTrackers               = 0x0200, // Ads, Popups, Trackers, EasyList Hebrew (20..100 BLOCK)
    SocialMedia               = 0x0400, // Social Networks (0..75 INSPECT, 76..100 BLOCK)
    ShortFormVideo            = 0x0800, // Short-Form & Unverified Video (Tiered >= 40)
    DatingChat                = 0x1000, // Dating & Random Chat (30..100 BLOCK — aligned to Tier 3 Traditional Advanced)
    DrugsViolence             = 0x2000, // Drugs, Weapons, Violence (25..100 BLOCK)
    DynDnsShortener           = 0x4000, // Abused DynDNS & URL Shorteners (70..100 BLOCK)
    DualUseRequireDeepInspect = 0x8000, // Global UGC/Cloud/Search/File-Sharing (0..85 UNCLEAR -> MITM L2-L4; 86..100 BLOCK)

    ProtectedAllowMask  = IlEssential | TorahEdu,
    AnyAllowMask        = IlEssential | TorahEdu | IlCommerceServices | GlobalClean,
    HardBlockMask       = Adult | MalwarePhishing | DohVpnBypass,
    AnyBlockOrGrayMask  = Adult | MalwarePhishing | DohVpnBypass | Gambling | PiracyWarez |
                          AdsTrackers | SocialMedia | ShortFormVideo | DatingChat |
                          DrugsViolence | DynDnsShortener | DualUseRequireDeepInspect,
}

public enum DnsDecisionSource : byte
{
    None = 0,
    DynamicOverride = 1,
    VerdictCache = 2,
    RadixRule = 3,
    CategorizedIndex = 4,
    LegacyBlacklist = 5,
    LegacyWhitelist = 6,
    DiskVerdictStore = 7,
    AdaptiveFeedback = 8,
    HeuristicAnalyzer = 9,
    UnifiedPolicy = 10,
    CnameCloaking = 11,
}

/// <summary>Rich explainable DNS verdict returned by <c>DomainVerdictEngine.EvaluateDetailed</c>.</summary>
public readonly record struct DnsDecision(
    VerdictKind Verdict,
    DnsCategory Categories,
    string MatchedRule,
    DnsDecisionSource Source,
    double RiskScore)
{
    public static readonly DnsDecision Unclear = new(VerdictKind.Unclear, DnsCategory.None, string.Empty, DnsDecisionSource.None, 0.0);
}

/// <summary>
/// Deterministic 0..100 intensity-aware evaluator for <see cref="DnsCategory"/> bitmasks.
/// Security invariants:
/// 1. HardBlock categories always override standard allowlists.
/// 2. ProtectedAllow (Israeli Essential &amp; Torah/Edu) is preserved 0..100 unless HardBlock.
/// 3. DualUseRequireDeepInspect (0x8000) NEVER returns Allow: at 0..85 returns Unclear
///    (forcing MITM L2-L4 inspection), and at 86..100 or WhitelistOnlyMode returns Block.
/// </summary>
public static class DnsCategoryPolicy
{
    public static VerdictKind Evaluate(DnsCategory categories, double intensity, in DnsFilteringPolicy dnsPolicy)
    {
        if (categories == DnsCategory.None)
            return VerdictKind.Unclear;

        double safeIntensity = double.IsFinite(intensity)
            ? Math.Clamp(intensity, 0.0, 100.0)
            : Constants.DefaultNeutralIntensity;

        // SCR-20261225-14 (MED-47): Enforce HardBlock, tiered block categories, and DualUseRequireDeepInspect
        // BEFORE ProtectedAllowMask so allow masks never shadow active risk flags.
        if ((categories & DnsCategory.HardBlockMask) != 0)
            return VerdictKind.Block;

        if ((categories & DnsCategory.Gambling) != 0 && safeIntensity >= Constants.DnsCategoryGamblingMinIntensity)
            return VerdictKind.Block;

        if ((categories & DnsCategory.AdsTrackers) != 0 && safeIntensity >= Constants.DnsCategoryAdsTrackersMinIntensity)
            return VerdictKind.Block;

        if ((categories & DnsCategory.DrugsViolence) != 0 && safeIntensity >= Constants.DnsCategoryDrugsViolenceMinIntensity)
            return VerdictKind.Block;

        if ((categories & DnsCategory.DatingChat) != 0 && safeIntensity >= Constants.DnsCategoryDatingChatMinIntensity)
            return VerdictKind.Block;

        if ((categories & DnsCategory.PiracyWarez) != 0 && safeIntensity >= Constants.DnsCategoryPiracyWarezMinIntensity)
            return VerdictKind.Block;

        if ((categories & DnsCategory.ShortFormVideo) != 0 &&
            (dnsPolicy.BlockShortFormVideoDomains || safeIntensity >= Constants.DnsCategoryShortFormVideoMinIntensity))
            return VerdictKind.Block;

        if ((categories & DnsCategory.DynDnsShortener) != 0 && safeIntensity >= Constants.DnsCategoryDynDnsShortenerMinIntensity)
            return VerdictKind.Block;

        if ((categories & DnsCategory.SocialMedia) != 0 && safeIntensity >= Constants.DnsCategorySocialMediaMinIntensity)
            return VerdictKind.Block;

        if ((categories & DnsCategory.DualUseRequireDeepInspect) != 0)
        {
            return (safeIntensity > Constants.DnsCategoryStandardAllowMaxIntensity || dnsPolicy.WhitelistOnlyMode)
                ? VerdictKind.Block
                : VerdictKind.Unclear;
        }

        if ((categories & DnsCategory.ProtectedAllowMask) != 0)
        {
            return (categories & DnsCategory.AnyBlockOrGrayMask) != 0
                ? VerdictKind.Unclear
                : VerdictKind.Allow;
        }

        if ((categories & (DnsCategory.IlCommerceServices | DnsCategory.GlobalClean)) != 0)
        {
            if ((categories & DnsCategory.AnyBlockOrGrayMask) != 0)
                return VerdictKind.Unclear;

            return (!dnsPolicy.WhitelistOnlyMode && safeIntensity <= Constants.DnsCategoryStandardAllowMaxIntensity)
                ? VerdictKind.Allow
                : VerdictKind.Unclear;
        }

        return VerdictKind.Unclear;
    }
}
