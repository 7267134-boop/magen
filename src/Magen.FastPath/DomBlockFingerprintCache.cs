namespace Magen.FastPath;

using System;
using System.Buffers;
using System.Collections.Concurrent;
using System.IO.Hashing;
using System.Text;
using Magen.Shared;

/// <summary>
/// What:
///   Layer L0.5 Sub-DOM Block Fingerprinting Cache (Magen 3.2 Unified — Tier-Scoped).
///   Computes normalized XxHash64 fingerprints of recurring HTML/text blocks (headers, navbars,
///   footers, sidebars, repeated paragraphs) scoped by Halachic 7-tier index (<c>tierIndex 0..6</c>)
///   so previously verified blocks short-circuit L2 TextScoringEngine and L4 DictaBERT safely.
/// How:
///   - Maps active intensity [0..100] onto 7 Halachic tiers via <see cref="ComputeTierIndex(byte)"/>.
///   - Scopes both RAM fallback keys <c>(Fingerprint, TierIndex)</c> and persistent
///     <see cref="IShardedVerdictStore"/> keys via <see cref="MixTierIntoKey(ulong, byte)"/>.
///   - Replaces nuclear <c>_ramFallback.Clear()</c> with bounded expired-entry sweep + 25% eviction.
/// Why:
///   Resolves QA Report 13 [R13-P2-02]: guarantees that a block cached as Allow at intensity 20
///   (tier 1) is immediately re-evaluated when the user raises intensity to 85 (tier 5), without
///   cross-tier poisoning or full-cache eviction storms.
/// </summary>
internal sealed class DomBlockFingerprintCache : IDomBlockFingerprintCache
{
    private readonly record struct TierKey(ulong Fingerprint, byte TierIndex);
    private readonly record struct MemEntry(ActionDirective Directive, byte IntensityBucket, long ExpiresUtcTicks);

    private static readonly int DefaultRamFallbackCap = 16_384;
    private static readonly int MinRamFallbackCap = 256;
    private static readonly int StackAllocByteLimit = 1024;
    private static readonly byte MaxIntensity = 100;
    private static readonly ulong SplitMixGamma = 0x9E3779B97F4A7C15UL;
    private static readonly ulong SplitMixMul1 = 0xBF58476D1CE4E5B9UL;
    private static readonly ulong SplitMixMul2 = 0x94D049BB133111EBUL;

    private readonly IShardedVerdictStore? _verdictStore;
    private readonly ConcurrentDictionary<TierKey, MemEntry> _ramFallback = new();
    private readonly int _ramFallbackCap;
    private int _trimming;

    internal int RamEntryCount => _ramFallback.Count;

    public DomBlockFingerprintCache(
        IShardedVerdictStore? verdictStore = null,
        int ramFallbackCap = 16_384)
    {
        _verdictStore = verdictStore;
        _ramFallbackCap = Math.Max(MinRamFallbackCap, ramFallbackCap > 0 ? ramFallbackCap : DefaultRamFallbackCap);
    }

    /// <summary>
    /// Maps intensity [0..100] onto the canonical 7-tier Halachic modesty spectrum (0..6):
    /// 0..14 -> 0, 15..29 -> 1, 30..44 -> 2, 45..59 -> 3, 60..74 -> 4, 75..89 -> 5, 90..100 -> 6.
    /// </summary>
    internal static byte ComputeTierIndex(byte intensity)
    {
        byte clamped = intensity > MaxIntensity ? MaxIntensity : intensity;
        if (clamped >= 90) return 6;
        return (byte)(clamped / 15);
    }

    /// <summary>
    /// Mixes <paramref name="tierIndex"/> into the 64-bit block fingerprint using SplitMix64
    /// so persistent disk-cache entries are strictly isolated per Halachic tier.
    /// </summary>
    internal static ulong MixTierIntoKey(ulong blockFingerprint, byte tierIndex)
    {
        ulong z = blockFingerprint ^ ((ulong)(tierIndex + 1) * SplitMixGamma);
        z = (z ^ (z >> 30)) * SplitMixMul1;
        z = (z ^ (z >> 27)) * SplitMixMul2;
        ulong mixed = z ^ (z >> 31);
        return mixed == 0UL ? 1UL : mixed;
    }

    public ulong ComputeBlockFingerprint(ReadOnlySpan<char> blockText)
    {
        if (blockText.IsEmpty)
            return 0UL;

        int maxChars = blockText.Length;
        char[] rentedChars = ArrayPool<char>.Shared.Rent(maxChars);
        byte[]? rentedBytes = null;
        try
        {
            int normLen = 0;
            bool prevSpace = true;

            for (int i = 0; i < blockText.Length; i++)
            {
                char c = blockText[i];
                // SCR-20261214-17: Strip Zero-Width & soft-hyphen evasion characters before fingerprinting.
                if (c is '\u200B' or '\u200C' or '\u200D' or '\uFEFF' or '\u00AD')
                    continue;
                if (char.IsWhiteSpace(c))
                {
                    if (!prevSpace)
                    {
                        rentedChars[normLen++] = ' ';
                        prevSpace = true;
                    }
                    continue;
                }

                prevSpace = false;
                if (c is >= 'A' and <= 'Z')
                    c = (char)(c + 32);
                rentedChars[normLen++] = c;
            }

            if (normLen > 0 && rentedChars[normLen - 1] == ' ')
                normLen--;

            if (normLen == 0)
                return 0UL;

            int maxBytes = Encoding.UTF8.GetMaxByteCount(normLen);
            Span<byte> utf8Span = maxBytes <= StackAllocByteLimit
                ? stackalloc byte[maxBytes]
                : (rentedBytes = ArrayPool<byte>.Shared.Rent(maxBytes)).AsSpan(0, maxBytes);

            int written = Encoding.UTF8.GetBytes(rentedChars.AsSpan(0, normLen), utf8Span);
            return XxHash64.HashToUInt64(utf8Span[..written]);
        }
        finally
        {
            ArrayPool<char>.Shared.Return(rentedChars);
            if (rentedBytes is not null)
                ArrayPool<byte>.Shared.Return(rentedBytes);
        }
    }

    public bool TryGetVerdict(ulong blockFingerprint, byte activeIntensity, out ActionDirective directive)
    {
        activeIntensity = (byte)Math.Clamp(activeIntensity, (byte)0, (byte)100);
        directive = ActionDirective.Allow;
        if (blockFingerprint == 0UL)
            return false;

        activeIntensity = (byte)Math.Clamp((int)activeIntensity, 0, 100);
        byte tierIndex = ComputeTierIndex(activeIntensity);
        ulong tierScopedKey = MixTierIntoKey(blockFingerprint, tierIndex);

        if (_verdictStore is not null)
        {
            if (_verdictStore.TryGet(VerdictNamespace.DomBlock, tierScopedKey, activeIntensity, out var entry))
            {
                bool monotonic = entry.Directive == ActionDirective.Allow
                    ? activeIntensity <= entry.IntensityBucket
                    : activeIntensity >= entry.IntensityBucket;
                if (monotonic)
                {
                    directive = entry.Directive;
                    return true;
                }
            }
            return false;
        }

        var key = new TierKey(blockFingerprint, tierIndex);
        if (_ramFallback.TryGetValue(key, out var mem))
        {
            if (DateTime.UtcNow.Ticks < mem.ExpiresUtcTicks)
            {
                bool monotonic = mem.Directive == ActionDirective.Allow
                    ? activeIntensity <= mem.IntensityBucket
                    : activeIntensity >= mem.IntensityBucket;
                if (monotonic)
                {
                    directive = mem.Directive;
                    return true;
                }
            }
            else
            {
                _ramFallback.TryRemove(new KeyValuePair<TierKey, MemEntry>(key, mem));
            }
        }

        return false;
    }

    public void RecordVerdict(
        ulong blockFingerprint,
        ActionDirective directive,
        byte intensityBucket,
        TimeSpan? ttl = null)
    {
        if (blockFingerprint == 0UL)
            return;

        byte clampedIntensity = intensityBucket > MaxIntensity ? MaxIntensity : intensityBucket;
        byte tierIndex = ComputeTierIndex(clampedIntensity);
        ulong tierScopedKey = MixTierIntoKey(blockFingerprint, tierIndex);

        TimeSpan effectiveTtl = ttl ?? (directive == ActionDirective.Allow
            ? Constants.DiskCacheTtlDomBlockAllow
            : Constants.DiskCacheTtlDomBlockBlock);

        if (_verdictStore is not null)
        {
            _verdictStore.Put(VerdictNamespace.DomBlock, tierScopedKey, directive, clampedIntensity, effectiveTtl);
            return;
        }

        if (_ramFallback.Count >= _ramFallbackCap)
        {
            EvictExpiredOrQuarter();
            if (_ramFallback.Count >= _ramFallbackCap + (_ramFallbackCap / 4))
                return; // Hard ceiling under concurrent flood while another thread is trimming
        }

        var key = new TierKey(blockFingerprint, tierIndex);
        _ramFallback[key] = new MemEntry(
            directive,
            clampedIntensity,
            DateTime.UtcNow.Ticks + effectiveTtl.Ticks);
    }

    /// <summary>Bounded eviction: removes expired entries first, then at most 25% of cap (never full Clear).</summary>
    private void EvictExpiredOrQuarter()
    {
        // SCR-20261214-17: Single-flight guard prevents concurrent Eviction Stampede wiping 100% of cache.
        if (System.Threading.Interlocked.CompareExchange(ref _trimming, 1, 0) != 0)
            return;
        try
        {
            EvictExpiredOrQuarterCore();
        }
        finally
        {
            System.Threading.Volatile.Write(ref _trimming, 0);
        }
    }

    private void EvictExpiredOrQuarterCore()
    {
        long nowTicks = DateTime.UtcNow.Ticks;
        int removed = 0;
        int targetRemove = Math.Max(1, _ramFallbackCap / 4);

        foreach (var kv in _ramFallback)
        {
            if (nowTicks >= kv.Value.ExpiresUtcTicks)
            {
                if (_ramFallback.TryRemove(kv.Key, out _))
                    removed++;
            }
        }

        if (removed >= targetRemove)
            return;

        foreach (var kv in _ramFallback)
        {
            if (_ramFallback.TryRemove(kv.Key, out _))
            {
                removed++;
                if (removed >= targetRemove)
                    break;
            }
        }
    }
}
