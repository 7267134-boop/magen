namespace Magen.FastPath;

using System.Buffers;
using System.IO.Hashing;
using System.Runtime.CompilerServices;
using System.Text;

/// <summary>
/// BINARY FUSE-16 MEMBERSHIP FILTER WITH EXACT 64-BIT CONFIRMATION (Graf &amp; Lemire, 2022).
/// Three-wise segmented XOR filter with 16-bit fingerprints stored in <see cref="ushort"/>[]
/// (FPR ≈ 0.0015%, ~0.77 MB for 341K domains) plus pooled peeling arrays (<see cref="ArrayPool{T}"/>)
/// and optional exact sorted 64-bit hash verification (<see cref="ContainsConfirmed"/>)
/// to eliminate false-positive terminal DNS blocks (Wave-2B 1C-BUG-08 + PERF-02).
/// </summary>
internal sealed class BinaryFuseFilter : IMembershipFilter
{
    private const int MaxSeedRetries = 16;

    private ushort[] _fingerprints = Array.Empty<ushort>();
    private ulong[] _exactHashes = Array.Empty<ulong>();
    private ulong _seed;
    private uint _segmentLength;
    private uint _segmentLengthMask;
    private uint _segmentCount;
    private uint _segmentCountLength;
    private uint _arrayLength;

    private BloomFilter? _bloomFallback;
    public int Count { get; private set; }

    private BinaryFuseFilter() { }

    public static BinaryFuseFilter Create(IEnumerable<string>? keys)
    {
        if (keys is null)
            return new BinaryFuseFilter();

        var list = keys
            .Where(static k => !string.IsNullOrWhiteSpace(k))
            .Select(NormalizeKey)
            .Where(static k => k.Length > 0)
            .Distinct(StringComparer.Ordinal)
            .ToList();

        return CreateFromNormalizedUnique(list);
    }

    /// <summary>
    /// Fast-path builder for callers (such as <see cref="DnsSourceFetcher"/>) that already
    /// hold deduplicated, normalized domains — avoids allocating duplicate HashSet/List copies
    /// (~55-65 MB peak RAM savings during daily refresh, PERF-02).
    /// </summary>
    internal static BinaryFuseFilter CreateFromNormalizedUnique(IReadOnlyList<string>? normalizedUniqueKeys)
    {
        var filter = new BinaryFuseFilter();
        if (normalizedUniqueKeys is null || normalizedUniqueKeys.Count == 0)
        {
            filter.Count = 0;
            return filter;
        }

        // Pre-hash each unique normalized key once to avoid repeated UTF-8 encoding across retries.
        var keyHashes = new ulong[normalizedUniqueKeys.Count];
        var hashCount = 0;
        for (var i = 0; i < normalizedUniqueKeys.Count; i++)
        {
            var normalized = NormalizeKey(normalizedUniqueKeys[i]);
            if (normalized.Length == 0) continue;
            keyHashes[hashCount++] = HashNormalizedKey(normalized);
        }

        if (hashCount == 0)
        {
            filter.Count = 0;
            return filter;
        }

        // Deduplicate 64-bit hashes (guard against ultra-rare 64-bit hash collision during peeling).
        Array.Sort(keyHashes, 0, hashCount);
        var uniqueCount = 0;
        for (var i = 0; i < hashCount; i++)
        {
            if (i == 0 || keyHashes[i] != keyHashes[i - 1])
                keyHashes[uniqueCount++] = keyHashes[i];
        }

        if (uniqueCount != keyHashes.Length)
            Array.Resize(ref keyHashes, uniqueCount);

        filter._exactHashes = keyHashes;

        for (var round = 0; round < MaxSeedRetries; round++)
        {
            filter._seed = Mix64(0x9E3779B97F4A7C15UL * (ulong)(round + 1) + 0xBF58476D1CE4E5B9UL);
            if (filter.TryBuild(keyHashes, extraFactor: round * 0.04))
            {
                filter.Count = uniqueCount;
                return filter;
            }
        }

        // FALLBACK (mandate 3): degrade to Bloom-backed membership instead of throwing.
        filter._fingerprints = Array.Empty<ushort>();
        filter._arrayLength = 0;
        filter._bloomFallback = new BloomFilter(Math.Max(64, uniqueCount * 2));
        for (var i = 0; i < normalizedUniqueKeys.Count; i++)
        {
            var normalized = NormalizeKey(normalizedUniqueKeys[i]);
            if (normalized.Length > 0)
                filter._bloomFallback.Add(normalized);
        }
        filter.Count = uniqueCount;
        return filter;
    }

    private bool TryBuild(ulong[] keyHashes, double extraFactor)
    {
        var size = (ulong)keyHashes.Length;
        var aritySegmentLength = CalculateSegmentLength(size);
        _segmentLength = aritySegmentLength;
        if (_segmentLength > 262144u)
            _segmentLength = 262144u;
        _segmentLengthMask = _segmentLength - 1u;

        var sizeFactor = CalculateSizeFactor(size) + extraFactor;
        var capacity = size <= 1
            ? 0u
            : (uint)Math.Round(size * sizeFactor);

        var initSegmentCount = (capacity + _segmentLength - 1u) / _segmentLength;
        if (initSegmentCount < 3u)
            initSegmentCount = 3u;

        _arrayLength = initSegmentCount * _segmentLength;
        _segmentCount = initSegmentCount - 2u;
        _segmentCountLength = _segmentCount * _segmentLength;

        var arrLen = (int)_arrayLength;
        var keyLen = keyHashes.Length;

        // PERF-02: Rent peeling scratch arrays from ArrayPool to eliminate LOH churn on refresh.
        var t2count = ArrayPool<int>.Shared.Rent(arrLen);
        var t2hash = ArrayPool<ulong>.Shared.Rent(arrLen);
        var alone = ArrayPool<uint>.Shared.Rent(arrLen);
        var reverseOrder = ArrayPool<ulong>.Shared.Rent(keyLen);
        var reverseH = ArrayPool<byte>.Shared.Rent(keyLen);

        try
        {
            Array.Clear(t2count, 0, arrLen);
            Array.Clear(t2hash, 0, arrLen);

            // Pass 1: Insert all keys into the 3-partite segmented hypergraph — O(N).
            for (var i = 0; i < keyLen; i++)
            {
                var h = Mix64(keyHashes[i] + _seed);
                GetHashSlots(h, out var h0, out var h1, out var h2);

                t2count[h0]++;
                t2hash[h0] ^= h;
                t2count[h1]++;
                t2hash[h1] ^= h;
                t2count[h2]++;
                t2hash[h2] ^= h;
            }

            // Pass 2: Seed stack with all degree-1 slots — O(M).
            var alonePos = 0;
            for (uint i = 0; i < _arrayLength; i++)
            {
                if (t2count[i] == 1)
                    alone[alonePos++] = i;
            }

            // Pass 3: O(N) stack-based peeling.
            var stackSize = 0;
            while (alonePos > 0)
            {
                var index = alone[--alonePos];
                if (t2count[index] != 1)
                    continue;

                var h = t2hash[index];
                GetHashSlots(h, out var h0, out var h1, out var h2);

                byte found;
                if (index == h0)
                    found = 0;
                else if (index == h1)
                    found = 1;
                else
                    found = 2;

                reverseOrder[stackSize] = h;
                reverseH[stackSize] = found;
                stackSize++;

                t2hash[h0] ^= h;
                if (--t2count[h0] == 1)
                    alone[alonePos++] = h0;

                t2hash[h1] ^= h;
                if (--t2count[h1] == 1)
                    alone[alonePos++] = h1;

                t2hash[h2] ^= h;
                if (--t2count[h2] == 1)
                    alone[alonePos++] = h2;
            }

            if (stackSize != keyLen)
                return false; // Cyclic residue: retry with a new seed / slight growth.

            // Pass 4: Assign 16-bit fingerprints in reverse peeling order — O(N).
            var fingerprints = new ushort[_arrayLength];
            for (var i = stackSize - 1; i >= 0; i--)
            {
                var h = reverseOrder[i];
                var fp = Fingerprint(h);
                GetHashSlots(h, out var h0, out var h1, out var h2);

                switch (reverseH[i])
                {
                    case 0:
                        fingerprints[h0] = (ushort)(fp ^ fingerprints[h1] ^ fingerprints[h2]);
                        break;
                    case 1:
                        fingerprints[h1] = (ushort)(fp ^ fingerprints[h0] ^ fingerprints[h2]);
                        break;
                    default:
                        fingerprints[h2] = (ushort)(fp ^ fingerprints[h0] ^ fingerprints[h1]);
                        break;
                }
            }

            _fingerprints = fingerprints;

            // Pass 5: Self-verify zero false negatives before publish — O(N).
            for (var i = 0; i < keyLen; i++)
            {
                if (!QueryHash(keyHashes[i]))
                    return false;
            }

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

    public bool MayContain(string key)
    {
        if (string.IsNullOrWhiteSpace(key))
            return false;

        var normalized = NormalizeKey(key);
        if (normalized.Length == 0)
            return false;

        if (_bloomFallback is not null)
            return _bloomFallback.MayContain(normalized);

        if (Count == 0 || _arrayLength == 0)
            return false;

        return QueryHash(HashNormalizedKey(normalized));
    }

    /// <summary>
    /// Two-stage exact confirmation (Wave-2B 1C-BUG-08):
    /// 1. O(1) 3-probe BinaryFuse16 pre-filter (rejects 99.9985% of non-members in ~4ns).
    /// 2. On positive hit, O(log N) binary search over sorted 64-bit hashes confirms exact
    ///    membership before issuing a terminal 24h DNS Block (eliminates 0.39% FPR false blocks).
    /// </summary>
    public bool ContainsConfirmed(string key)
    {
        if (string.IsNullOrWhiteSpace(key))
            return false;

        var normalized = NormalizeKey(key);
        if (normalized.Length == 0 || Count == 0)
            return false;

        var hash = HashNormalizedKey(normalized);

        if (_bloomFallback is not null)
        {
            if (!_bloomFallback.MayContain(normalized))
                return false;
        }
        else
        {
            if (_arrayLength == 0 || !QueryHash(hash))
                return false;
        }

        return Array.BinarySearch(_exactHashes, hash) >= 0;
    }

    /// <summary>
    /// Zero-allocation exact confirmation overload for already-normalized domain spans (DNS-04).
    /// What/How/Why: Enables parent-suffix walks on ReadOnlySpan&lt;char&gt; without per-label string allocations.
    /// </summary>
    public bool ContainsConfirmed(ReadOnlySpan<char> normalizedKey)
    {
        if (normalizedKey.IsEmpty || Count == 0)
            return false;

        var hash = HashNormalizedKey(normalizedKey);

        if (_bloomFallback is not null)
        {
            if (!_bloomFallback.MayContain(new string(normalizedKey)))
                return false;
        }
        else
        {
            if (_arrayLength == 0 || !QueryHash(hash))
                return false;
        }

        return Array.BinarySearch(_exactHashes, hash) >= 0;
    }

    void IMembershipFilter.Add(string key) => throw new NotSupportedException(
        "Binary-fuse filters are static. Build a new generation and atomically swap the IMembershipFilter reference (doc 03.6).");

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private bool QueryHash(ulong keyHash)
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

    /// <summary>Unified normalization matching <see cref="DomainVerdictEngine.Normalize"/> (1C-BUG-08).</summary>
    internal static string NormalizeKey(string key) => DomainVerdictEngine.Normalize(key);

    private static ulong HashNormalizedKey(string normalized) =>
        HashNormalizedKey(normalized.AsSpan());

    private static ulong HashNormalizedKey(ReadOnlySpan<char> normalized)
    {
        var maxBytes = Encoding.UTF8.GetMaxByteCount(normalized.Length);
        if (maxBytes <= 512)
        {
            Span<byte> buf = stackalloc byte[maxBytes];
            var len = Encoding.UTF8.GetBytes(normalized, buf);
            return XxHash64.HashToUInt64(buf[..len]);
        }

        byte[] rented = ArrayPool<byte>.Shared.Rent(maxBytes);
        try
        {
            var len = Encoding.UTF8.GetBytes(normalized, rented);
            return XxHash64.HashToUInt64(rented.AsSpan(0, len));
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }
}
