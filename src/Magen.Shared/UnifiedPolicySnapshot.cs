using System.Runtime.CompilerServices;

namespace Magen.Shared;

/// <summary>
/// Surgical action applied to a DOM display-tree media element by <c>DomTreeSurgicalFilter</c>.
/// Ordered monotonically by strictness (0 = least strict .. 3 = strictest).
/// </summary>
public enum DomElementAction : byte
{
    Allow = 0,
    BlurCss = 1,
    PlaceholderReplace = 2,
    RemoveElement = 3,
}

/// <summary>
/// Immutable DOM / display-tree surgical filtering policy derived from a single 0..100 Halachic level
/// across all 7 Halachic tiers (Magen 3.2 Unified).
/// </summary>
public readonly record struct DomElementPolicy(
    DomElementAction ImageAction,
    DomElementAction VideoAction,
    DomElementAction VideoIframeAction,
    DomElementAction SvgAction,
    DomElementAction CanvasAction,
    DomElementAction CssBackgroundImageAction,
    int BlurRadiusPx,
    bool StripLazyImageAttributes,
    bool NeutralizeVideoAutoplay,
    bool WhitelistOnlyMedia)
{
    /// <summary>
    /// Derives a monotonically stricter <see cref="DomElementPolicy"/> across all 7 Halachic tiers (0..100).
    /// </summary>
    public static DomElementPolicy FromHalachicProfile(in HalachicModestyProfile profile) =>
        profile.Tier switch
        {
            HalachicTier.BasicSafe => new DomElementPolicy(
                ImageAction: DomElementAction.Allow,
                VideoAction: DomElementAction.Allow,
                VideoIframeAction: DomElementAction.Allow,
                SvgAction: DomElementAction.Allow,
                CanvasAction: DomElementAction.Allow,
                CssBackgroundImageAction: DomElementAction.Allow,
                BlurRadiusPx: 0,
                StripLazyImageAttributes: false,
                NeutralizeVideoAutoplay: false,
                WhitelistOnlyMedia: false),

            HalachicTier.FamilyProtected => new DomElementPolicy(
                ImageAction: DomElementAction.Allow,
                VideoAction: DomElementAction.BlurCss,
                VideoIframeAction: DomElementAction.BlurCss,
                SvgAction: DomElementAction.Allow,
                CanvasAction: DomElementAction.Allow,
                CssBackgroundImageAction: DomElementAction.Allow,
                BlurRadiusPx: 10,
                StripLazyImageAttributes: false,
                NeutralizeVideoAutoplay: true,
                WhitelistOnlyMedia: false),

            HalachicTier.TraditionalAdvanced => new DomElementPolicy(
                ImageAction: DomElementAction.Allow,
                VideoAction: DomElementAction.BlurCss,
                VideoIframeAction: DomElementAction.PlaceholderReplace,
                SvgAction: DomElementAction.Allow,
                CanvasAction: DomElementAction.Allow,
                CssBackgroundImageAction: DomElementAction.Allow,
                BlurRadiusPx: 14,
                StripLazyImageAttributes: false,
                NeutralizeVideoAutoplay: true,
                WhitelistOnlyMedia: false),

            HalachicTier.ReligiousNational => new DomElementPolicy(
                ImageAction: DomElementAction.BlurCss,
                VideoAction: DomElementAction.BlurCss,
                VideoIframeAction: DomElementAction.PlaceholderReplace,
                SvgAction: DomElementAction.Allow,
                CanvasAction: DomElementAction.BlurCss,
                CssBackgroundImageAction: DomElementAction.BlurCss,
                BlurRadiusPx: 18,
                StripLazyImageAttributes: true,
                NeutralizeVideoAutoplay: true,
                WhitelistOnlyMedia: false),

            HalachicTier.ToraniStrict => new DomElementPolicy(
                ImageAction: DomElementAction.BlurCss,
                VideoAction: DomElementAction.PlaceholderReplace,
                VideoIframeAction: DomElementAction.PlaceholderReplace,
                SvgAction: DomElementAction.BlurCss,
                CanvasAction: DomElementAction.PlaceholderReplace,
                CssBackgroundImageAction: DomElementAction.BlurCss,
                BlurRadiusPx: 22,
                StripLazyImageAttributes: true,
                NeutralizeVideoAutoplay: true,
                WhitelistOnlyMedia: false),

            HalachicTier.HarediMehadrin => new DomElementPolicy(
                ImageAction: DomElementAction.PlaceholderReplace,
                VideoAction: DomElementAction.RemoveElement,
                VideoIframeAction: DomElementAction.RemoveElement,
                SvgAction: DomElementAction.PlaceholderReplace,
                CanvasAction: DomElementAction.RemoveElement,
                CssBackgroundImageAction: DomElementAction.PlaceholderReplace,
                BlurRadiusPx: 28,
                StripLazyImageAttributes: true,
                NeutralizeVideoAutoplay: true,
                WhitelistOnlyMedia: false),

            _ => new DomElementPolicy(
                ImageAction: DomElementAction.RemoveElement,
                VideoAction: DomElementAction.RemoveElement,
                VideoIframeAction: DomElementAction.RemoveElement,
                SvgAction: DomElementAction.RemoveElement,
                CanvasAction: DomElementAction.RemoveElement,
                CssBackgroundImageAction: DomElementAction.RemoveElement,
                BlurRadiusPx: 32,
                StripLazyImageAttributes: true,
                NeutralizeVideoAutoplay: true,
                WhitelistOnlyMedia: true),
        };
}

/// <summary>Immutable DNS / FastPath filtering policy synchronized to the active 7-tier 0..100 Halachic intensity.</summary>
public readonly record struct DnsFilteringPolicy(
    double Intensity,
    HalachicTier Tier,
    bool StrictSafeSearchEnforced,
    bool BlockShortFormVideoDomains,
    bool BlockUnverifiedMediaCdn,
    bool WhitelistOnlyMode,
    double DomainBlockLikelihoodThreshold,
    int SinkholeTtlSeconds)
{
    public static DnsFilteringPolicy FromHalachicProfile(in HalachicModestyProfile profile)
    {
        double k = profile.Intensity / 100.0;
        double threshold = Math.Round(0.90 - 0.65 * k, 3);
        int ttl = 60 + (int)Math.Round(240.0 * k, MidpointRounding.AwayFromZero);

        return new DnsFilteringPolicy(
            Intensity: profile.Intensity,
            Tier: profile.Tier,
            StrictSafeSearchEnforced: profile.Tier >= HalachicTier.FamilyProtected,
            BlockShortFormVideoDomains: profile.Tier >= HalachicTier.ReligiousNational,
            BlockUnverifiedMediaCdn: profile.Tier >= HalachicTier.HarediMehadrin,
            WhitelistOnlyMode: profile.Tier >= HalachicTier.MehadrinAbsolute,
            DomainBlockLikelihoodThreshold: threshold,
            SinkholeTtlSeconds: ttl);
    }
}

/// <summary>Immutable AI escalation and decision threshold policy synchronized to the active 7-tier 0..100 intensity.</summary>
public readonly record struct AiEscalationPolicy(
    double CalibratedModelThreshold0To100,
    double PageBlockThreshold,
    double PageAllowThresholdGui,
    double PageAllowThresholdHeadless,
    double ObjectBlockThreshold,
    int MaxInFlight,
    int SlowPathBudgetMs,
    bool DenyBiasOnGrayZone,
    double PageBlockThresholdHeadless = Constants.PageBlockThresholdHeadless)
{
    public static AiEscalationPolicy FromHalachicProfile(in HalachicModestyProfile profile) =>
        new(
            CalibratedModelThreshold0To100: profile.CalibratedModelThreshold0To100,
            PageBlockThreshold: profile.PageBlockThreshold,
            PageAllowThresholdGui: profile.PageAllowThresholdGui,
            PageAllowThresholdHeadless: profile.PageAllowThresholdHeadless,
            ObjectBlockThreshold: profile.ObjectBlockThreshold,
            MaxInFlight: profile.IntensityProfile.AiMaxInFlight,
            SlowPathBudgetMs: profile.SlowPathBudgetMs,
            DenyBiasOnGrayZone: profile.Tier >= HalachicTier.HarediMehadrin,
            PageBlockThresholdHeadless: Math.Max(0.40, Math.Round(profile.PageBlockThreshold - 0.15, 3)));
}

/// <summary>
/// MAGEN 3.2 UNIFIED POLICY SNAPSHOT (7-Tier Halachic + 8-Class Vision Calibrated).
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why — [R02-P0-01] / [R02-P1-01]):
/// - What: Extends <see cref="UnifiedPolicySnapshot"/> with calibrated <see cref="VisionModelBlockThreshold0To1"/>
///   and v2 calibration policy fields (<see cref="CatalogOnlySwimwearAction"/>, <see cref="ModestWomenPolicy"/>,
///   <see cref="CrowdTilingMode"/>) across all 7 Halachic tiers.
/// - Why: Ensures DNS, DOM, PixelHeuristics, Video, and ONNX Vision v4.1/v4.2 share one single source of
///   schema truth with zero scale drift.
/// </remarks>
public sealed record UnifiedPolicySnapshot(
    long Version,
    DateTimeOffset UpdatedAtUtc,
    double Intensity,
    bool WasClamped,
    HalachicModestyProfile Halachic,
    IntensityProfile IntensityProfile,
    DnsFilteringPolicy Dns,
    DomElementPolicy Dom,
    PixelHeuristicThresholds PixelHeuristics,
    HalachicVideoSamplingPolicy VideoSampling,
    AiEscalationPolicy Ai)
{
    /// <summary>
    /// Calibrated Vision v4.1/v4.2 block threshold on [0..1] scale derived directly from the active
    /// 7-tier modesty curve (0.880 at Basic -> 0.534 at Religious-National -> 0.105 at Mehadrin 100).
    /// </summary>
    public double VisionModelBlockThreshold0To1 { get; init; } =
        HalachicModestyProfile.ComputeCanonicalVisionThreshold0To1(Intensity);

    /// <summary>Active v2 policy for Class 4 catalog-only swimwear/lingerie ("Allow", "BorderlineScore", "Block").</summary>
    public string CatalogOnlySwimwearAction { get; init; } = Halachic.CatalogOnlySwimwearAction;

    /// <summary>Active v2 policy for Class 3 modest women ("Allow", "AllowStrictModest", "BlockProminent", "BlockAllWomen").</summary>
    public string ModestWomenPolicy { get; init; } = Halachic.ModestWomenPolicy;

    /// <summary>Active v2 crowd tiling policy ("2x2_SevereOnly", "2x2_Standard", "2x2_And_3x3_Wide", "3x3_FullScan").</summary>
    public string CrowdTilingMode { get; init; } = Halachic.CrowdTilingMode;

    /// <summary>Creates a fully synchronized <see cref="UnifiedPolicySnapshot"/> from a single 0..100 intensity.</summary>
    public static UnifiedPolicySnapshot Create(
        double intensity,
        long version = 1,
        HalachicModestyPolicyBinder? binder = null,
        DateTimeOffset? updatedAtUtc = null)
    {
        var activeBinder = binder ?? HalachicModestyPolicyBinder.Default;
        HalachicModestyProfile halachic = activeBinder.Resolve(intensity);
        var dns = DnsFilteringPolicy.FromHalachicProfile(in halachic);
        var dom = DomElementPolicy.FromHalachicProfile(in halachic);
        var ai = AiEscalationPolicy.FromHalachicProfile(in halachic);

        return new UnifiedPolicySnapshot(
            Version: version < 1 ? 1 : version,
            UpdatedAtUtc: updatedAtUtc ?? DateTimeOffset.UtcNow,
            Intensity: halachic.Intensity,
            WasClamped: halachic.WasClamped,
            Halachic: halachic,
            IntensityProfile: halachic.IntensityProfile,
            Dns: dns,
            Dom: dom,
            PixelHeuristics: halachic.PixelHeuristics,
            VideoSampling: halachic.VideoSampling,
            Ai: ai)
        {
            VisionModelBlockThreshold0To1 = HalachicModestyProfile.ComputeCanonicalVisionThreshold0To1(halachic.Intensity),
            CatalogOnlySwimwearAction = halachic.CatalogOnlySwimwearAction,
            ModestWomenPolicy = halachic.ModestWomenPolicy,
            CrowdTilingMode = halachic.CrowdTilingMode,
        };
    }
}

/// <summary>Cross-module contract for reading and atomically updating the active <see cref="UnifiedPolicySnapshot"/>.</summary>
public interface IUnifiedPolicyProvider
{
    UnifiedPolicySnapshot Current { get; }
    long Version { get; }
    UnifiedPolicySnapshot UpdateIntensity(double intensity);
    event Action<UnifiedPolicySnapshot>? PolicyChanged;
}

/// <summary>Lock-free unified policy coordinator backed by Volatile.Read and strictly monotonic Version.</summary>
public sealed class UnifiedPolicyCoordinator : IUnifiedPolicyProvider
{
    private readonly HalachicModestyPolicyBinder? _binder;
    private readonly Lock _updateLock = new();
    private UnifiedPolicySnapshot _current;
    private long _version;

    public UnifiedPolicyCoordinator(
        double initialIntensity = 50.0,
        HalachicModestyPolicyBinder? binder = null)
    {
        _binder = binder;
        _version = 1;
        _current = UnifiedPolicySnapshot.Create(initialIntensity, version: 1, binder: _binder);
    }

    public UnifiedPolicySnapshot Current
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => Volatile.Read(ref _current);
    }

    public long Version
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => Volatile.Read(ref _current).Version;
    }

    public event Action<UnifiedPolicySnapshot>? PolicyChanged;

    public UnifiedPolicySnapshot UpdateIntensity(double intensity)
    {
        UnifiedPolicySnapshot next;
        Action<UnifiedPolicySnapshot>? handlers;

        lock (_updateLock)
        {
            long nextVersion = Interlocked.Increment(ref _version);
            next = UnifiedPolicySnapshot.Create(
                intensity,
                version: nextVersion,
                binder: _binder);
            Volatile.Write(ref _current, next);
            handlers = PolicyChanged;
        }

        // SCR-20261225-14 (MED-52): Invoke subscriber callbacks OUTSIDE _updateLock to prevent re-entrant deadlocks.
        if (handlers is not null)
        {
            foreach (Delegate d in handlers.GetInvocationList())
            {
                try { ((Action<UnifiedPolicySnapshot>)d)(next); }
                catch { /* Isolate faulty subscriber */ }
            }
        }

        return next;
    }
}
