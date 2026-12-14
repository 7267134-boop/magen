namespace Magen.Shared;

using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

/// <summary>
/// Network interception transport mode (Magen 2.4 AV-safe hardening).
/// WfpAndSystemProxy is the AV-safe driverless default using Windows Filtering Platform (WFP)
/// and local loopback proxy without requiring a third-party kernel packet-diversion driver.
/// Auto probes NativeLibrary.TryLoad("WinDivert") and gracefully falls back to WfpAndSystemProxy
/// if the driver is absent or quarantined.
/// </summary>
public enum InterceptionMode
{
    WfpAndSystemProxy = 0,
    WinDivert = 1,
    Auto = 2,
}

/// <summary>
/// Namespaces partitioned inside the Layer L0.5 sharded disk-backed verdict store.
/// </summary>
public enum VerdictNamespace : byte
{
    UrlPrefix = 1,
    AssetHash = 2,
    PerceptualDHash = 3,
    DomBlock = 4,
    Domain = 5,
}

/// <summary>
/// Compute-cost tier of the stage that produced a cached verdict (Magen 2.5 AI-Cost-Aware Eviction).
/// </summary>
/// <remarks>
/// Used by the W-TinyLFU RAM admission gate and Cost-Weighted CLOCK + Hyperbolic eviction algorithm
/// to protect expensive L4 ONNX AI verdicts (45-180 ms) from being evicted by cheap L2/L3 heuristics (&lt;2 ms).
/// </remarks>
public enum ComputeCostTier : byte
{
    /// <summary>L1 DNS / BinaryFuse16 (&lt;1 us) — stays in RAM only, never written to SSD.</summary>
    L1Dns = 0,
    /// <summary>L2 DOM / Text heuristics (0.5-2 ms) — gated by 2-hit W-TinyLFU admission.</summary>
    L2DomText = 1,
    /// <summary>L3 Skia / Pixel / Video heuristics (2-4 ms) — direct on Block, 2-hit on Allow.</summary>
    L3PixelVideo = 2,
    /// <summary>L4 ONNX DictaBERT bilingual text inference (45-120 ms) — direct SSD, max CLOCK credit.</summary>
    L4OnnxText = 3,
    /// <summary>L4 ONNX Vision MobileNetV3 inference (45-180 ms) — direct SSD, max CLOCK credit.</summary>
    L4OnnxVision = 4,
    /// <summary>Pinned user/admin rule — maximum retention priority.</summary>
    PinnedRule = 5,
}

/// <summary>
/// Content volatility classification driving dynamic quota TTL elasticity (Magen 2.5).
/// </summary>
public enum ContentVolatility : byte
{
    /// <summary>Content-addressed immutable assets (Exact Asset Hash, PDQ/dHash) — scales fully with 0-4 GB quota.</summary>
    Immutable = 0,
    /// <summary>Semi-static articles, scripts, sub-DOM blocks — moderate quota elasticity (alpha=0.50).</summary>
    SemiStatic = 1,
    /// <summary>Dynamic news homepages, social feeds, DNS — tightly capped for freshness (alpha=0.15).</summary>
    Volatile = 2,
}

/// <summary>
/// Three-state site reputation band managed by the Beta-Binomial + EWMA hysteresis state machine (Magen 2.5).
/// </summary>
public enum SiteReputationState : byte
{
    /// <summary>High-confidence clean site (L95 &gt;= 0.92, n_eff &gt;= 10) — eligible for Fast-Allow with drift sampling.</summary>
    FastAllow = 0,
    /// <summary>Uncertain, newly seen, or volatile site — inspected and eligible for SWR / Idle Pre-Warming.</summary>
    Graylist = 1,
    /// <summary>High-confidence risky site (U95 &lt;= 0.20) — immediate Fast-Block.</summary>
    FastBlock = 2,
}

/// <summary>
/// Immutable snapshot of a site/prefix reputation profile (Magen 2.5 Beta-Binomial + EWMA).
/// </summary>
public readonly record struct SiteReputationSnapshot(
    string CanonicalSiteKey,
    double AlphaSafe,
    double BetaUnsafe,
    double ExpectedSafety,
    double LowerBound95,
    double UpperBound95,
    double EwmaRisk,
    SiteReputationState State,
    uint TotalVisits,
    uint LastUpdatedUnixSeconds);

/// <summary>
/// Unified result returned by the Phase 1 Unified Fast-Access Gate (L1 DNS + Site Reputation + L0.5 Encrypted Cache).
/// </summary>
public readonly record struct FastAccessDecision(
    bool IsResolved,
    ActionDirective Directive,
    VerdictKind DomainVerdict,
    SiteReputationState ReputationState,
    double ConfidenceScore,
    string SourceStage,
    bool NeedsBackgroundRevalidation,
    double ContinuousRiskPrior = 0.5,
    RiskSpectrumBand SpectrumBand = RiskSpectrumBand.AmberSuspicious);

/// <summary>
/// Fixed 32-byte disk-serialized verdict slot (2 entries per 64-byte CPU cache line;
/// 126 entries per AES-256-GCM encrypted 4 KB SSD page + 32B envelope + 32B header = 4,096 B exact).
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why):
/// - Fixes Magen 2.4.1 audit bug [HIGH-01]: <see cref="WithClockRef"/> and <see cref="WithClockCredit"/>
///   now construct <see cref="CachedVerdictEntry"/> directly with recalculated CRC32C instead of calling
///   <see cref="Create"/> (which unconditionally re-enabled the CLOCK reference bit).
/// - Packs 4-bit Cost-Weighted CLOCK credit (bits 4..7) + HighCostAi (bit 2) + Graylist (bit 3) into
///   <see cref="Flags"/> with zero record-size expansion (stays exactly 32 bytes).
/// </remarks>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public readonly struct CachedVerdictEntry
{
    private static readonly uint[] Crc32CTable = BuildCrc32CTable();

    /// <summary>Primary 64-bit key hash (HMAC-SHA256-128 Blind Index Lo / dHash64 / XxHash64).</summary>
    public ulong KeyHash64 { get; }

    /// <summary>Secondary 64-bit hash (HMAC-SHA256-128 Blind Index Hi / XxHash128 Hi / 0).</summary>
    public ulong SecondaryHash64 { get; }

    /// <summary>Packed Namespace (high nibble) + ActionDirective (low nibble) -> 1 byte.</summary>
    public byte Namespace { get; }

    /// <summary>Raw <see cref="ActionDirective"/> byte (0=Allow, 1=BlockConnection, 2=RemoveNode, 3=BlurNode).</summary>
    public byte Verdict { get; }

    /// <summary>
    /// Continuous quantized gray-scale risk score (0..255 -> 0.000..1.000) persisted in wire byte 17
    /// (zero extra disk bytes: wire byte 16 packs Namespace:4 | Verdict:4, byte 17 stores RiskScoreByte).
    /// </summary>
    public byte RiskScoreByte { get; }

    /// <summary>Active Halachic intensity bucket (0..100) at the time this verdict was computed.</summary>
    public byte IntensityBucket { get; }

    /// <summary>
    /// Packed slot metadata flags:
    /// bit0=Occupied, bit1=ClockRef, bit2=HighCostAi (L4 ONNX), bit3=Graylist, bits4..7=Cost-Weighted CLOCK credit (0..15).
    /// </summary>
    public byte Flags { get; }

    /// <summary>Policy epoch version for O(1) logical invalidation without wiping disk shards.</summary>
    public uint PolicyEpoch { get; }

    /// <summary>Expiration timestamp in Unix seconds (UTC).</summary>
    public uint TtlExpiryUnix { get; }

    /// <summary>CRC32C (Castagnoli) checksum over bytes 0..27.</summary>
    public uint Crc32 { get; }

    public CachedVerdictEntry(
        ulong keyHash64,
        ulong secondaryHash64,
        VerdictNamespace ns,
        ActionDirective verdict,
        byte intensityBucket,
        byte flags,
        uint policyEpoch,
        uint ttlExpiryUnix,
        uint crc32,
        byte riskScoreByte = 128)
    {
        KeyHash64 = keyHash64;
        SecondaryHash64 = secondaryHash64;
        Namespace = (byte)ns;
        Verdict = (byte)verdict;
        RiskScoreByte = riskScoreByte;
        IntensityBucket = intensityBucket > 100 ? (byte)100 : intensityBucket;
        Flags = flags;
        PolicyEpoch = policyEpoch;
        TtlExpiryUnix = ttlExpiryUnix;
        Crc32 = crc32;
    }

    public VerdictNamespace VerdictNamespace => (VerdictNamespace)Namespace;
    public ActionDirective Directive => (ActionDirective)Verdict;
    public bool IsOccupied => (Flags & Constants.VerdictSlotFlagOccupied) != 0;
    public bool HasClockRef => (Flags & Constants.VerdictSlotFlagClockRef) != 0;
    public bool IsHighCostAi => (Flags & Constants.VerdictSlotFlagHighCostAi) != 0;
    public bool IsGraylist => (Flags & Constants.VerdictSlotFlagGraylist) != 0;
    public byte ClockCredit => (byte)((Flags & Constants.VerdictSlotClockCreditMask) >> Constants.VerdictSlotClockCreditShift);
    public double RiskScore => RiskScoreByte / 255.0;

    /// <summary>Creates a new occupied entry with a freshly computed CRC32C checksum.</summary>
    public static CachedVerdictEntry Create(
        ulong keyHash64,
        VerdictNamespace ns,
        ActionDirective verdict,
        byte intensityBucket,
        uint policyEpoch,
        uint ttlExpiryUnix,
        ulong secondaryHash64 = 0,
        byte flags = 0)
    {
        byte effectiveFlags = (byte)(flags | Constants.VerdictSlotFlagOccupied | Constants.VerdictSlotFlagClockRef);
        if ((effectiveFlags & Constants.VerdictSlotClockCreditMask) == 0)
        {
            byte defaultCredit = verdict == ActionDirective.Allow
                ? Constants.ClockCreditL2Dom
                : Constants.ClockCreditL3Pixel;
            effectiveFlags = (byte)((effectiveFlags & ~Constants.VerdictSlotClockCreditMask)
                | (defaultCredit << Constants.VerdictSlotClockCreditShift));
        }

        byte defaultRisk = verdict == ActionDirective.Allow ? (byte)15 : (byte)242;
        return BuildWithExactFlags(
            keyHash64, secondaryHash64, ns, verdict, intensityBucket, effectiveFlags, policyEpoch, ttlExpiryUnix, defaultRisk);
    }

    /// <summary>
    /// Creates an AI-cost-aware occupied entry packing <see cref="ComputeCostTier"/> and initial CLOCK credit.
    /// </summary>
    public static CachedVerdictEntry CreateCostAware(
        ulong keyHash64,
        VerdictNamespace ns,
        ActionDirective verdict,
        byte intensityBucket,
        uint policyEpoch,
        uint ttlExpiryUnix,
        ComputeCostTier costTier,
        bool isGraylist = false,
        ulong secondaryHash64 = 0,
        double? riskScore = null)
    {
        byte credit = costTier switch
        {
            ComputeCostTier.L4OnnxVision or ComputeCostTier.L4OnnxText or ComputeCostTier.PinnedRule => Constants.ClockCreditL4Ai,
            ComputeCostTier.L3PixelVideo => Constants.ClockCreditL3Pixel,
            ComputeCostTier.L2DomText => Constants.ClockCreditL2Dom,
            _ => Constants.ClockCreditL1Dns,
        };

        if (verdict != ActionDirective.Allow && credit < Constants.ClockCreditL4Ai)
            credit = (byte)Math.Min(15, credit + 2);

        byte flags = (byte)(Constants.VerdictSlotFlagOccupied
            | Constants.VerdictSlotFlagClockRef
            | ((credit & 0x0F) << Constants.VerdictSlotClockCreditShift));

        if (costTier >= ComputeCostTier.L4OnnxText)
            flags |= Constants.VerdictSlotFlagHighCostAi;
        if (isGraylist)
            flags |= Constants.VerdictSlotFlagGraylist;

        byte riskByte = riskScore.HasValue && double.IsFinite(riskScore.Value)
            ? (byte)Math.Round(Math.Clamp(riskScore.Value, 0.0, 1.0) * 255.0)
            : (isGraylist ? (byte)128 : (verdict == ActionDirective.Allow ? (byte)15 : (byte)242));
        return BuildWithExactFlags(
            keyHash64, secondaryHash64, ns, verdict, intensityBucket, flags, policyEpoch, ttlExpiryUnix, riskByte);
    }

    /// <summary>
    /// Returns a copy with the CLOCK reference bit updated and CRC32C recomputed.
    /// FIX [HIGH-01]: preserves cleared ClockRef bit directly without calling Create().
    /// </summary>
    public CachedVerdictEntry WithClockRef(bool referenced)
    {
        byte newFlags = referenced
            ? (byte)(Flags | Constants.VerdictSlotFlagOccupied | Constants.VerdictSlotFlagClockRef)
            : (byte)((Flags | Constants.VerdictSlotFlagOccupied) & ~Constants.VerdictSlotFlagClockRef);

        return BuildWithExactFlags(
            KeyHash64, SecondaryHash64, VerdictNamespace, Directive, IntensityBucket, newFlags, PolicyEpoch, TtlExpiryUnix, RiskScoreByte);
    }

    /// <summary>
    /// Returns a copy with updated 4-bit Cost-Weighted CLOCK credit (0..15) and CRC32C recomputed.
    /// </summary>
    public CachedVerdictEntry WithClockCredit(byte credit)
    {
        byte clamped = credit > 15 ? (byte)15 : credit;
        byte newFlags = (byte)(((Flags | Constants.VerdictSlotFlagOccupied) & ~Constants.VerdictSlotClockCreditMask)
            | (clamped << Constants.VerdictSlotClockCreditShift));
        if (clamped == 0)
            newFlags = (byte)(newFlags & ~Constants.VerdictSlotFlagClockRef);
        else
            newFlags = (byte)(newFlags | Constants.VerdictSlotFlagClockRef);

        return BuildWithExactFlags(
            KeyHash64, SecondaryHash64, VerdictNamespace, Directive, IntensityBucket, newFlags, PolicyEpoch, TtlExpiryUnix, RiskScoreByte);
    }

    private static CachedVerdictEntry BuildWithExactFlags(
        ulong keyHash64,
        ulong secondaryHash64,
        VerdictNamespace ns,
        ActionDirective verdict,
        byte intensityBucket,
        byte exactFlags,
        uint policyEpoch,
        uint ttlExpiryUnix,
        byte riskScoreByte)
    {
        byte clampedIntensity = intensityBucket > 100 ? (byte)100 : intensityBucket;
        Span<byte> buf = stackalloc byte[Constants.VerdictSlotSizeBytes];
        WritePayload(buf, keyHash64, secondaryHash64, (byte)ns, (byte)verdict, riskScoreByte, clampedIntensity, exactFlags, policyEpoch, ttlExpiryUnix);
        uint crc = ComputeCrc32C(buf[..Constants.VerdictSlotPayloadBytes]);
        return new CachedVerdictEntry(
            keyHash64,
            secondaryHash64,
            ns,
            verdict,
            clampedIntensity,
            exactFlags,
            policyEpoch,
            ttlExpiryUnix,
            crc,
            riskScoreByte);
    }

    /// <summary>
    /// Enforces Intensity Monotonicity:
    /// - Allow stored at intensity I_stored is valid for any less-strict activeIntensity &lt;= I_stored.
    /// - Block/Remove/Blur stored at intensity I_stored is valid for any stricter activeIntensity &gt;= I_stored.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool IsValidForIntensity(byte activeIntensity)
    {
        return Directive == ActionDirective.Allow
            ? activeIntensity <= IntensityBucket
            : activeIntensity >= IntensityBucket;
    }

    /// <summary>Returns true if this slot is occupied, non-expired, matches policyEpoch, and passes CRC32C.</summary>
    public bool IsLive(uint currentPolicyEpoch, uint nowUnixSeconds)
    {
        return IsOccupied
            && PolicyEpoch == currentPolicyEpoch
            && TtlExpiryUnix > nowUnixSeconds
            && VerifyCrc32();
    }

    /// <summary>Verifies the stored CRC32C against bytes 0..27.</summary>
    public bool VerifyCrc32()
    {
        Span<byte> buf = stackalloc byte[Constants.VerdictSlotSizeBytes];
        WritePayload(buf, KeyHash64, SecondaryHash64, Namespace, Verdict, RiskScoreByte, IntensityBucket, Flags, PolicyEpoch, TtlExpiryUnix);
        return ComputeCrc32C(buf[..Constants.VerdictSlotPayloadBytes]) == Crc32;
    }

    /// <summary>Serializes this 32-byte entry in little-endian wire order (100% safe managed).</summary>
    public void WriteTo(Span<byte> destination)
    {
        if (destination.Length < Constants.VerdictSlotSizeBytes)
            throw new ArgumentException("Destination span must be at least 32 bytes.", nameof(destination));

        WritePayload(destination, KeyHash64, SecondaryHash64, Namespace, Verdict, RiskScoreByte, IntensityBucket, Flags, PolicyEpoch, TtlExpiryUnix);
        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(Constants.VerdictSlotPayloadBytes, 4), Crc32);
    }

    /// <summary>Deserializes a 32-byte entry and validates occupancy + CRC32C integrity.</summary>
    public static bool TryRead(ReadOnlySpan<byte> source, out CachedVerdictEntry entry)
    {
        if (source.Length < Constants.VerdictSlotSizeBytes)
        {
            entry = default;
            return false;
        }

        ulong keyLo = BinaryPrimitives.ReadUInt64LittleEndian(source.Slice(0, 8));
        ulong keyHi = BinaryPrimitives.ReadUInt64LittleEndian(source.Slice(8, 8));
        byte packedNsVerdict = source[16];
        byte ns = (byte)((packedNsVerdict >> 4) & 0x0F);
        byte verdict = (byte)(packedNsVerdict & 0x0F);
        byte riskScoreByte = source[17];
        byte intensity = source[18];
        byte flags = source[19];
        uint epoch = BinaryPrimitives.ReadUInt32LittleEndian(source.Slice(20, 4));
        uint expiry = BinaryPrimitives.ReadUInt32LittleEndian(source.Slice(24, 4));
        uint storedCrc = BinaryPrimitives.ReadUInt32LittleEndian(source.Slice(28, 4));

        if ((flags & Constants.VerdictSlotFlagOccupied) == 0 || intensity > 100)
        {
            entry = default;
            return false;
        }

        uint computedCrc = ComputeCrc32C(source[..Constants.VerdictSlotPayloadBytes]);
        if (computedCrc != storedCrc)
        {
            entry = default;
            return false;
        }

        entry = new CachedVerdictEntry(
            keyLo,
            keyHi,
            (VerdictNamespace)ns,
            (ActionDirective)verdict,
            intensity,
            flags,
            epoch,
            expiry,
            storedCrc,
            riskScoreByte);
        return true;
    }

    /// <summary>Computes Castagnoli CRC32C over the given span (100% safe managed).</summary>
    public static uint ComputeCrc32C(ReadOnlySpan<byte> data)
    {
        uint crc = 0xFFFFFFFFu;
        var table = Crc32CTable;
        for (int i = 0; i < data.Length; i++)
        {
            crc = table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
        }
        return ~crc;
    }

    private static void WritePayload(
        Span<byte> dst,
        ulong keyLo,
        ulong keyHi,
        byte ns,
        byte verdict,
        byte riskScoreByte,
        byte intensity,
        byte flags,
        uint epoch,
        uint expiry)
    {
        BinaryPrimitives.WriteUInt64LittleEndian(dst.Slice(0, 8), keyLo);
        BinaryPrimitives.WriteUInt64LittleEndian(dst.Slice(8, 8), keyHi);
        dst[16] = (byte)(((ns & 0x0F) << 4) | (verdict & 0x0F));
        dst[17] = riskScoreByte;
        dst[18] = intensity;
        dst[19] = flags;
        BinaryPrimitives.WriteUInt32LittleEndian(dst.Slice(20, 4), epoch);
        BinaryPrimitives.WriteUInt32LittleEndian(dst.Slice(24, 4), expiry);
    }

    private static uint[] BuildCrc32CTable()
    {
        const uint poly = Constants.Crc32CPolynomial;
        var table = new uint[256];
        for (uint i = 0; i < 256; i++)
        {
            uint crc = i;
            for (int bit = 0; bit < 8; bit++)
            {
                crc = (crc & 1u) != 0 ? (crc >> 1) ^ poly : crc >> 1;
            }
            table[i] = crc;
        }
        return table;
    }
}

/// <summary>
/// Layer L0.5 configurable encrypted sharded disk-backed O(1) verdict store (Magen 2.5: 0 GB disabled up to 4 GB).
/// Fronted by Per-Shard Cuckoo Filters (O(1) deletion), W-TinyLFU RAM admission gate, and Hot RAM LRU.
/// </summary>
public interface IShardedVerdictStore : IDisposable
{
    uint CurrentPolicyEpoch { get; }
    void AdvancePolicyEpoch();

    bool TryGet(
        VerdictNamespace ns,
        ulong keyHash64,
        byte activeIntensity,
        out CachedVerdictEntry entry,
        ulong secondaryHash64 = 0);

    void Put(
        VerdictNamespace ns,
        ulong keyHash64,
        ActionDirective verdict,
        byte intensityBucket,
        TimeSpan ttl,
        ulong secondaryHash64 = 0);

    /// <summary>
    /// Magen 2.5 AI-cost-aware Put: applies W-TinyLFU admission gating, dynamic quota TTL scaling,
    /// and packs Cost-Weighted CLOCK credit for L4 ONNX AI protection.
    /// </summary>
    void PutCostAware(
        VerdictNamespace ns,
        ulong keyHash64,
        ActionDirective verdict,
        byte intensityBucket,
        ComputeCostTier costTier,
        ContentVolatility volatility,
        bool isGraylist = false,
        TimeSpan? baseTtlOverride = null,
        ulong secondaryHash64 = 0,
        double? riskScore = null)
    {
        Put(ns, keyHash64, verdict, intensityBucket, baseTtlOverride ?? Constants.DiskCacheTtlDomainAllow, secondaryHash64);
    }

    /// <summary>Computes a privacy-preserving 128-bit keyed Blind Index (HMAC-SHA256-128) for a string key.</summary>
    (ulong KeyLo, ulong KeyHi) ComputeBlindKey(VerdictNamespace ns, string canonicalKey) => (0UL, 0UL);

    /// <summary>Dynamically resizes the disk cache allocation online (0 bytes = disabled up to 4 GB).</summary>
    void ResizeQuotaBytes(long newMaxDiskBytes) { }

    /// <summary>Returns true when disk-backed storage is active (Quota &gt; 0); false in 0 GB RAM-only mode.</summary>
    bool IsDiskEnabled => true;

    /// <summary>Current user-configured disk quota in bytes (0 .. 4 GB).</summary>
    long ActiveQuotaBytes => Constants.VerdictStoreDefaultMaxDiskBytes;

    /// <summary>True when AES-256-GCM page-level encryption + 24-byte AAD is active.</summary>
    bool IsEncryptionEnabled => false;

    void Flush();

    long RamHitCount { get; }
    long DiskHitCount { get; }
    long BloomMissSkipCount { get; }
    long TamperDetectedCount => 0;
    long AiProtectedEvictionSkipCount => 0;
}

/// <summary>
/// Continuous client-side Site Reputation &amp; Graylist engine (Magen 2.5: Beta-Binomial + EWMA + Idle Pre-Warming).
/// </summary>
public interface ISiteReputationStore
{
    SiteReputationSnapshot GetReputation(string host, string pathPrefix = "/");

    SiteReputationSnapshot RecordObservation(
        string host,
        string pathPrefix,
        bool isSafe,
        ComputeCostTier costTier,
        double riskScore);

    IReadOnlyList<SiteReputationSnapshot> GetIdleRevalidationCandidates(int maxCount = 32);

    int TrackedSiteCount { get; }
}

/// <summary>
/// Phase 1 Unified Fast-Access Gate combining L1 Bidirectional DNS, Site Reputation (Beta-Binomial/EWMA/Graylist),
/// and L0.5 Encrypted Sharded Cache into a single synchronized microsecond entry point before L2/L3/L4.
/// </summary>
public interface IUnifiedFastAccessGate
{
    FastAccessDecision EvaluateDomainFast(string domain, byte activeIntensity);

    FastAccessDecision EvaluateUrlFast(string host, string pathAndQuery, byte activeIntensity);

    void RecordVerdictFeedback(
        string host,
        string pathAndQuery,
        ActionDirective directive,
        byte intensityBucket,
        ComputeCostTier costTier,
        ContentVolatility volatility,
        double riskScore,
        bool isGraylist = false);
}

/// <summary>
/// Layer L0.5 bidirectional (Allow + Block) URL-path/prefix radix matcher backed by
/// an optional persistent <see cref="IShardedVerdictStore"/>.
/// </summary>
public interface IUrlPrefixRuleStore
{
    void AddRule(string hostAndPathPrefix, ActionDirective directive, byte intensityBucket = 50, bool persistToStore = false);

    bool TryEvaluate(string host, string pathAndQuery, byte activeIntensity, out ActionDirective directive);

    bool TryEvaluateUrl(string url, byte activeIntensity, out ActionDirective directive);
}

/// <summary>
/// Layer L0.5 perceptual image hash index using 64-bit dHash + 4x16-bit Multi-Index Hashing (MIH)
/// guaranteeing 100% recall for Hamming distance &lt;= 4 in microseconds, with PDQ-style quality gating.
/// </summary>
public interface IPerceptualHashIndex
{
    ulong ComputeDHash64FromGrayscale(ReadOnlySpan<byte> grayscalePixels, int width, int height);

    ulong ComputeDHash64FromRgba(ReadOnlySpan<byte> rgbaPixels, int width, int height);

    /// <summary>Computes a PDQ-style gradient quality score (0..100) to reject flat/solid UI tiles from false collisions.</summary>
    int ComputeQualityScoreFromRgba(ReadOnlySpan<byte> rgbaPixels, int width, int height) => 100;

    void Index(ulong dHash64, ActionDirective verdict, byte intensityBucket, TimeSpan ttl);

    bool TryFindNearMatch(
        ulong dHash64,
        byte activeIntensity,
        int maxHammingDistance,
        out ActionDirective verdict,
        out int matchedDistance);

    /// <summary>Indexes a 64-bit DCT pHash into the isolated PHash MIH namespace (SCR-20261214-17).</summary>
    void IndexPHash(ulong pHash64, ActionDirective verdict, byte intensityBucket, TimeSpan ttl)
        => Index(pHash64, verdict, intensityBucket, ttl);

    /// <summary>Queries the isolated PHash MIH namespace so pHash and dHash never collide.</summary>
    bool TryFindNearMatchPHash(
        ulong pHash64,
        byte activeIntensity,
        int maxHammingDistance,
        out ActionDirective verdict,
        out int matchedDistance)
        => TryFindNearMatch(pHash64, activeIntensity, maxHammingDistance, out verdict, out matchedDistance);
}

/// <summary>
/// Layer L0.5 Sub-DOM block fingerprinting cache (XxHash64 of normalized HTML/text blocks)
/// enabling recurring clean headers/navbars/footers/paragraphs to skip L2/L4 scoring.
/// </summary>
public interface IDomBlockFingerprintCache
{
    ulong ComputeBlockFingerprint(ReadOnlySpan<char> blockText);

    bool TryGetVerdict(ulong blockFingerprint, byte activeIntensity, out ActionDirective directive);

    void RecordVerdict(ulong blockFingerprint, ActionDirective directive, byte intensityBucket, TimeSpan? ttl = null);
}

/// <summary>
/// Anti-TOCTOU composite identity for a verified signed binary in Layer L0.
/// </summary>
public readonly record struct ProcessTrustIdentity(
    string NormalizedPath,
    long FileSizeBytes,
    long LastWriteTimeUtcTicks,
    string CertSha256Thumbprint,
    ulong PeHeaderXxHash64);

/// <summary>
/// Layer L0 persistent signed-process trust ledger: verifies legitimate signed background apps
/// ONCE, persists their tamper-evident identity to disk, and serves O(1) RAM lookups thereafter.
/// </summary>
public interface IPersistentProcessTrustLedger : IDisposable
{
    bool TryLookup(in ProcessTrustIdentity identity, out TrustDecision decision);

    void Record(in ProcessTrustIdentity identity, TrustDecision decision);

    void Flush();

    int Count { get; }
}
