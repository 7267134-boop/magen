namespace Magen.FastPath;

using System.Buffers;
using System.IO.Hashing;
using System.Runtime.CompilerServices;
using System.Text;
using Magen.Shared;

/// <summary>
/// MAGEN 3.2 CATEGORIZED BINARY FUSE-16 INDEX WITH ZERO-ALLOCATION PARENT-SUFFIX WALKING.
/// Combines:
///   1. O(1) 3-probe BinaryFuse16 pre-filter (rejects 99.9985% of non-members in ~4 ns).
///   2. Parallel sorted (ulong[] exactHashes, ushort[] categoryMasks) for ZERO false positives
///      and exact 16-bit <see cref="DnsCategory"/> retrieval (including DualUseRequireDeepInspect 0x8000).
///   3. Zero-allocation <see cref="ReadOnlySpan{T}"/> parent-domain suffix walking guarded against
///      both country-code public suffixes (.co.il, .org.il, .co.uk) AND multi-tenant cloud suffixes
///      (github.io, pages.dev, amazonaws.com, cloudfront.net, vercel.app, netlify.app, etc.).
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why):
/// - What: Imports CategorizedDomainIndex from 2.5-DNS into Magen 3.2 Unified and extends the
///   suffix-walk boundary with multi-tenant cloud/shared-hosting suffixes ([R10-P0-01], [R10-P0-03]).
/// - How: Adds MultiTenantCloudSuffixes to the parent-walk stop guard so a block on one tenant
///   cannot propagate onto shared cloud suffixes while still allowing exact DualUseRequireDeepInspect matches.
/// - Why: Prevents over-blocking shared cloud platforms while preserving zero-allocation O(1) lookups.
/// </remarks>
internal sealed class CategorizedDomainIndex
{
    private static readonly int MaxSeedRetries = 16;

    // Common two-label public suffixes where walking further up would match an entire country TLD.
    private static readonly HashSet<string> TwoLabelPublicSuffixes = new(StringComparer.Ordinal)
    {
        "co.il", "org.il", "net.il", "ac.il", "k12.il", "gov.il", "muni.il", "idf.il",
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "com.br", "org.br", "gov.br", "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
        "com.cn", "net.cn", "org.cn", "com.tr", "com.mx", "com.ar", "com.ua",
        "co.nz", "co.za", "co.kr", "co.in", "com.sg", "com.hk", "com.tw", "com.pl",
        "com.es", "com.fr", "com.de", "co.id", "com.my", "com.vn", "com.ph", "com.sa",
    };

    // SCR-20261226-16 (MED-64): Multi-tenant cloud/hosting suffixes centralized in Magen.Shared.SharedDomainLists.

    private ushort[] _fingerprints = Array.Empty<ushort>();
    private ulong[] _exactHashes = Array.Empty<ulong>();
    private ushort[] _categoryMasks = Array.Empty<ushort>();
    private ulong _seed;
    private uint _segmentLength;
    private uint _segmentLengthMask;
    private uint _segmentCount;
    private uint _segmentCountLength;
    private uint _arrayLength;
    private bool _hasFuse;

    public int Count { get; private set; }
    public int AllowCount { get; private set; }
    public int BlockCount { get; private set; }

    public static readonly CategorizedDomainIndex Empty = new();

    private CategorizedDomainIndex() { }

    /// <summary>
    /// Builds an immutable categorized index from (domain, DnsCategory) pairs.
    /// </summary>
    public static CategorizedDomainIndex Build(IEnumerable<KeyValuePair<string, DnsCategory>>? entries)
    {
        if (entries is null)
            return Empty;

        var merged = new Dictionary<ulong, ushort>();
        foreach (var kv in entries)
        {
            if (kv.Value == DnsCategory.None || string.IsNullOrWhiteSpace(kv.Key))
                continue;

            var canonical = DomainVerdictEngine.Normalize(kv.Key);
            if (canonical.Length == 0)
                continue;

            var hash = HashSpan(canonical.AsSpan());
            if (merged.TryGetValue(hash, out var existing))
                merged[hash] = (ushort)(existing | (ushort)kv.Value);
            else
                merged[hash] = (ushort)kv.Value;
        }

        return BuildFromHashMap(merged);
    }

    internal static CategorizedDomainIndex BuildFromHashMap(Dictionary<ulong, ushort> merged)
    {
        if (merged.Count == 0)
            return Empty;

        var count = merged.Count;
        var hashes = new ulong[count];
        var masks = new ushort[count];
        var idx = 0;
        var allowCount = 0;
        var blockCount = 0;

        foreach (var kv in merged)
        {
            hashes[idx] = kv.Key;
            masks[idx] = kv.Value;
            idx++;
            var cat = (DnsCategory)kv.Value;
            if ((cat & DnsCategory.AnyAllowMask) != 0) allowCount++;
            if ((cat & DnsCategory.AnyBlockOrGrayMask) != 0) blockCount++;
        }

        Array.Sort(hashes, masks, 0, count);

        var index = new CategorizedDomainIndex
        {
            _exactHashes = hashes,
            _categoryMasks = masks,
            Count = count,
            AllowCount = allowCount,
            BlockCount = blockCount,
        };

        for (var round = 0; round < MaxSeedRetries; round++)
        {
            index._seed = Mix64(0x9E3779B97F4A7C15UL * (ulong)(round + 1) + 0xBF58476D1CE4E5B9UL);
            if (index.TryBuildFuse(hashes, extraFactor: round * 0.04))
            {
                index._hasFuse = true;
                return index;
            }
        }

        index._hasFuse = false;
        return index;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool TryGetExact(ReadOnlySpan<char> canonical, out DnsCategory categories)
    {
        if (Count == 0 || canonical.IsEmpty)
        {
            categories = DnsCategory.None;
            return false;
        }

        var hash = HashSpan(canonical);
        if (_hasFuse && !QueryFuse(hash))
        {
            categories = DnsCategory.None;
            return false;
        }

        var pos = Array.BinarySearch(_exactHashes, hash);
        if (pos >= 0)
        {
            categories = (DnsCategory)_categoryMasks[pos];
            return true;
        }

        categories = DnsCategory.None;
        return false;
    }

    public bool TryLookupWithSuffixes(
        ReadOnlySpan<char> canonical,
        out DnsCategory categories,
        out int matchedStartOffset)
    {
        categories = DnsCategory.None;
        matchedStartOffset = -1;

        if (Count == 0 || canonical.IsEmpty)
            return false;

        // 1. Exact domain probe first (deepest match).
        if (TryGetExact(canonical, out var exactCat))
        {
            categories = exactCat;
            matchedStartOffset = 0;
            if ((exactCat & (DnsCategory.HardBlockMask | DnsCategory.ProtectedAllowMask)) != 0)
                return true;
        }

        // 2. Walk parent labels, stopping at country public suffixes and guarding multi-tenant clouds.
        var offset = 0;
        var pubLookup = TwoLabelPublicSuffixes.GetAlternateLookup<ReadOnlySpan<char>>();

        while (true)
        {
            var relDot = canonical[offset..].IndexOf('.');
            if (relDot < 0)
                break;

            var nextOffset = offset + relDot + 1;
            var parent = canonical[nextOffset..];

            var nextDot = parent.IndexOf('.');
            if (nextDot < 0)
                break;

            var isTwoLabel = parent[(nextDot + 1)..].IndexOf('.') < 0;
            var isPublicSuffix = isTwoLabel && pubLookup.Contains(parent);

            if (isPublicSuffix)
            {
                if (TryGetExact(parent, out var psCat) && (psCat & DnsCategory.ProtectedAllowMask) != 0)
                {
                    if (categories == DnsCategory.None)
                    {
                        categories = psCat;
                        matchedStartOffset = nextOffset;
                    }
                }
                break;
            }

            if (SharedDomainLists.IsMultiTenantCloudSuffix(parent))
            {
                // SCR-20261226-16 (MED-64): Never inherit HardBlock/Allow across unrelated cloud tenants
                // (including regional sub-suffixes like s3.eu-central-1.amazonaws.com). Walk remaining
                // multi-tenant ancestors ONLY to propagate DualUseRequireDeepInspect.
                if ((categories & DnsCategory.ProtectedAllowMask) == 0)
                {
                    int cloudOffset = nextOffset;
                    while (true)
                    {
                        var cloudCandidate = canonical[cloudOffset..];
                        var cloudDot = cloudCandidate.IndexOf('.');
                        if (cloudDot < 0)
                            break;

                        bool cloudTwoLabel = cloudCandidate[(cloudDot + 1)..].IndexOf('.') < 0;
                        if (cloudTwoLabel && pubLookup.Contains(cloudCandidate))
                            break;

                        if (!SharedDomainLists.IsMultiTenantCloudSuffix(cloudCandidate))
                            break;

                        if (TryGetExact(cloudCandidate, out var cloudCat) &&
                            (cloudCat & DnsCategory.DualUseRequireDeepInspect) != 0)
                        {
                            categories |= DnsCategory.DualUseRequireDeepInspect;
                            if (matchedStartOffset < 0)
                                matchedStartOffset = cloudOffset;
                        }

                        cloudOffset += cloudDot + 1;
                    }
                }
                break;
            }

            if (TryGetExact(parent, out var parentCat))
            {
                if (categories == DnsCategory.None)
                {
                    categories = parentCat;
                    matchedStartOffset = nextOffset;
                    if ((parentCat & (DnsCategory.HardBlockMask | DnsCategory.ProtectedAllowMask)) != 0)
                        return true;
                }
                else if ((parentCat & DnsCategory.AnyBlockOrGrayMask) != 0)
                {
                    // SCR-20261222-08 / HIGH-51 (What/How/Why):
                    // - What: Propagate ALL tiered parent block/gray flags (Gambling, DrugsViolence, DatingChat,
                    //   PiracyWarez, ShortFormVideo, SocialMedia, DynDnsShortener, DualUseRequireDeepInspect,
                    //   AdsTrackers, and HardBlockMask) onto subdomains classified only as non-protected categories.
                    // - How: ORs parentCat & DnsCategory.AnyBlockOrGrayMask into categories and updates matchedStartOffset;
                    //   explicit ProtectedAllowMask subdomains already exited early above.
                    // - Why: Prevents static.casino.com (GlobalClean) from bypassing casino.com (Gambling / DualUse).
                    categories |= parentCat & DnsCategory.AnyBlockOrGrayMask;
                    matchedStartOffset = nextOffset;
                    if ((parentCat & DnsCategory.HardBlockMask) != 0)
                        return true;
                }
            }

            offset = nextOffset;
        }

        return categories != DnsCategory.None;
    }

    private bool TryBuildFuse(ulong[] keyHashes, double extraFactor)
    {
        var size = (ulong)keyHashes.Length;
        _segmentLength = CalculateSegmentLength(size);
        if (_segmentLength > 262144u)
            _segmentLength = 262144u;
        _segmentLengthMask = _segmentLength - 1u;

        var sizeFactor = CalculateSizeFactor(size) + extraFactor;
        var capacity = size <= 1 ? 0u : (uint)Math.Round(size * sizeFactor);

        var initSegmentCount = (capacity + _segmentLength - 1u) / _segmentLength;
        if (initSegmentCount < 3u)
            initSegmentCount = 3u;

        _arrayLength = initSegmentCount * _segmentLength;
        _segmentCount = initSegmentCount - 2u;
        _segmentCountLength = _segmentCount * _segmentLength;

        var arrLen = (int)_arrayLength;
        var keyLen = keyHashes.Length;

        var t2count = ArrayPool<int>.Shared.Rent(arrLen);
        var t2hash = ArrayPool<ulong>.Shared.Rent(arrLen);
        var alone = ArrayPool<uint>.Shared.Rent(arrLen);
        var reverseOrder = ArrayPool<ulong>.Shared.Rent(keyLen);
        var reverseH = ArrayPool<byte>.Shared.Rent(keyLen);

        try
        {
            Array.Clear(t2count, 0, arrLen);
            Array.Clear(t2hash, 0, arrLen);

            for (var i = 0; i < keyLen; i++)
            {
                var h = Mix64(keyHashes[i] + _seed);
                GetHashSlots(h, out var h0, out var h1, out var h2);
                t2count[h0]++; t2hash[h0] ^= h;
                t2count[h1]++; t2hash[h1] ^= h;
                t2count[h2]++; t2hash[h2] ^= h;
            }

            var alonePos = 0;
            for (uint i = 0; i < _arrayLength; i++)
            {
                if (t2count[i] == 1)
                    alone[alonePos++] = i;
            }

            var stackSize = 0;
            while (alonePos > 0)
            {
                var index = alone[--alonePos];
                if (t2count[index] != 1) continue;

                var h = t2hash[index];
                GetHashSlots(h, out var h0, out var h1, out var h2);

                byte found = index == h0 ? (byte)0 : (index == h1 ? (byte)1 : (byte)2);
                reverseOrder[stackSize] = h;
                reverseH[stackSize] = found;
                stackSize++;

                t2hash[h0] ^= h; if (--t2count[h0] == 1) alone[alonePos++] = h0;
                t2hash[h1] ^= h; if (--t2count[h1] == 1) alone[alonePos++] = h1;
                t2hash[h2] ^= h; if (--t2count[h2] == 1) alone[alonePos++] = h2;
            }

            if (stackSize != keyLen)
                return false;

            var fingerprints = new ushort[_arrayLength];
            for (var i = stackSize - 1; i >= 0; i--)
            {
                var h = reverseOrder[i];
                var fp = Fingerprint(h);
                GetHashSlots(h, out var h0, out var h1, out var h2);
                switch (reverseH[i])
                {
                    case 0: fingerprints[h0] = (ushort)(fp ^ fingerprints[h1] ^ fingerprints[h2]); break;
                    case 1: fingerprints[h1] = (ushort)(fp ^ fingerprints[h0] ^ fingerprints[h2]); break;
                    default: fingerprints[h2] = (ushort)(fp ^ fingerprints[h0] ^ fingerprints[h1]); break;
                }
            }

            _fingerprints = fingerprints;
            return true;
        }
        finally
        {
            ArrayPool<int>.Shared.Return(t2count);
            ArrayPool<ulong>.Shared.Return(t2hash);
            ArrayPool<uint>.Shared.Return(alone);
            ArrayPool<ulong>.Shared.Return(reverseOrder);
            ArrayPool<byte>.Shared.Return(reverseH);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private bool QueryFuse(ulong keyHash)
    {
        var h = Mix64(keyHash + _seed);
        GetHashSlots(h, out var h0, out var h1, out var h2);
        var fp = Fingerprint(h);
        return (ushort)(_fingerprints[h0] ^ _fingerprints[h1] ^ _fingerprints[h2]) == fp;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void GetHashSlots(ulong h, out uint h0, out uint h1, out uint h2)
    {
        var hi = Math.BigMul(h, _segmentCountLength, out _);
        h0 = (uint)hi;
        h1 = h0 + _segmentLength;
        h2 = h1 + _segmentLength;
        h1 ^= (uint)((h >> 18) & _segmentLengthMask);
        h2 ^= (uint)(h & _segmentLengthMask);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ushort Fingerprint(ulong h) => (ushort)(h ^ (h >> 32));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong Mix64(ulong z)
    {
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9UL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBUL;
        return z ^ (z >> 31);
    }

    private static uint CalculateSegmentLength(ulong size)
    {
        if (size == 0) return 4u;
        var exp = (int)Math.Floor(Math.Log(size) / Math.Log(3.33) + 2.25);
        return 1u << Math.Clamp(exp, 2, 18);
    }

    private static double CalculateSizeFactor(ulong size)
    {
        if (size <= 1) return 1.125;
        return Math.Max(1.125, 0.875 + 0.25 * Math.Log(1_000_000.0) / Math.Log(Math.Max(2.0, size)));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static ulong HashSpan(ReadOnlySpan<char> canonical)
    {
        var maxBytes = Encoding.UTF8.GetMaxByteCount(canonical.Length);
        if (maxBytes <= 512)
        {
            Span<byte> buf = stackalloc byte[maxBytes];
            var len = Encoding.UTF8.GetBytes(canonical, buf);
            return XxHash64.HashToUInt64(buf[..len]);
        }

        int fallbackMaxBytes = Encoding.UTF8.GetMaxByteCount(canonical.Length);
        byte[] rented = ArrayPool<byte>.Shared.Rent(fallbackMaxBytes);
        try
        {
            int written = Encoding.UTF8.GetBytes(canonical, rented);
            return XxHash64.HashToUInt64(rented.AsSpan(0, written));
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }
}

/// <summary>
/// Lock-free volatile singleton holder for the active <see cref="CategorizedDomainIndex"/>.
/// Background refreshes build a brand-new immutable index and swap atomically.
/// </summary>
internal sealed class CategorizedDnsIndexProvider
{
    private volatile CategorizedDomainIndex _current = CategorizedDomainIndex.Empty;

    public CategorizedDomainIndex Current => _current;
    public int Count => _current.Count;

    public void Swap(CategorizedDomainIndex next) =>
        _current = next ?? throw new ArgumentNullException(nameof(next));
}
