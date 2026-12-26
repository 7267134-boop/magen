namespace Magen.FastPath;

using System.IO.Hashing;
using System.Text;

/// <summary>
/// Probabilistic set-membership filter ⟲ — faithful reimplementation of legacy
/// BloomFilter using Kirsch–Mitzenmacher enhanced double hashing:
///     h_i(x) = h1(x) + i·h2(x)  (mod m)
/// with h1 = XxHash64, h2 = XxHash3 (System.IO.Hashing).
/// GUARANTEE (one-sided): no false negatives — "definitely-not-present" is always correct.
/// Thread-safe lock-free reads/writes via Interlocked.Or / Volatile.Read, with consistent
/// casing/whitespace normalization matching BinaryFuseFilter.
/// </summary>
internal interface IMembershipFilter
{
    void Add(string key);
    bool MayContain(string key);
    bool MayContain(ReadOnlySpan<char> key) => MayContain(key.ToString());
    int Count { get; }
}

internal sealed class BloomFilter : IMembershipFilter
{
    private readonly ulong[] _bits;
    private readonly int _bitCount;
    private readonly int _hashCount;
    private int _count;

    public int Count => Volatile.Read(ref _count);

    public BloomFilter(int expectedItems, double falsePositiveRate = 0.01)
    {
        if (expectedItems <= 0) throw new ArgumentOutOfRangeException(nameof(expectedItems));
        if (!double.IsFinite(falsePositiveRate) || falsePositiveRate is <= 0 or >= 1)
            throw new ArgumentOutOfRangeException(nameof(falsePositiveRate));

        // Optimal sizing: m = -n·ln(p)/ln²2 ; k = round(m/n·ln2)  ⟲ exact legacy formulas.
        var m = (long)Math.Ceiling(-expectedItems * Math.Log(falsePositiveRate) /
                                   (Math.Log(2) * Math.Log(2)));
        _bitCount = checked((int)Math.Min(Math.Max(m, 64L), int.MaxValue - 7));
        _hashCount = Math.Max(1, (int)Math.Round((double)_bitCount / expectedItems * Math.Log(2)));
        _bits = new ulong[((long)_bitCount + 63L) / 64L];
    }

    public void Add(string key)
    {
        if (string.IsNullOrWhiteSpace(key)) return;

        var normalized = NormalizeKey(key);
        if (normalized.Length == 0) return;
        var (h1, h2) = ComputeBaseHashes(normalized);
        for (var i = 0; i < _hashCount; i++)
        {
            var idx = BitIndex(h1, h2, i);
            Interlocked.Or(ref _bits[idx >> 6], 1UL << (idx & 63));
        }
        Interlocked.Increment(ref _count);
    }

    /// <summary>True = MAY be present (verify downstream). False = DEFINITELY absent (safe allow).</summary>
    public bool MayContain(string key)
        => !string.IsNullOrWhiteSpace(key) && MayContain(key.AsSpan());

    public bool MayContain(ReadOnlySpan<char> key)
    {
        if (Count == 0) return false;
        key = key.Trim();
        if (key.IsEmpty) return false;

        // SCR-20261226-17 (MED-79): Zero-alloc fast path for already-canonical lowercase ASCII keys
        // without www., leading/trailing/double dots, or spaces.
        bool fastCanonical = key.Length <= 255 && key[0] != '.' && key[^1] != '.' &&
                             !(key.Length > 4 && key[0] == 'w' && key[1] == 'w' && key[2] == 'w' && key[3] == '.');
        if (fastCanonical)
        {
            for (int i = 0; i < key.Length; i++)
            {
                char ch = key[i];
                if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '-') ||
                    (ch == '.' && i > 0 && key[i - 1] == '.'))
                {
                    fastCanonical = false;
                    break;
                }
            }
        }

        if (fastCanonical)
        {
            var (h1, h2) = ComputeBaseHashes(key);
            for (var i = 0; i < _hashCount; i++)
            {
                var idx = BitIndex(h1, h2, i);
                if ((Volatile.Read(ref _bits[idx >> 6]) & (1UL << (idx & 63))) == 0)
                    return false;
            }
            return true;
        }

        string normalized = NormalizeKey(key.ToString());
        if (normalized.Length == 0) return false;
        var (nh1, nh2) = ComputeBaseHashes(normalized.AsSpan());
        for (var i = 0; i < _hashCount; i++)
        {
            var idx = BitIndex(nh1, nh2, i);
            if ((Volatile.Read(ref _bits[idx >> 6]) & (1UL << (idx & 63))) == 0)
                return false;
        }
        return true;
    }

    private static string NormalizeKey(string key)
    {
        string trimmed = key.Trim();
        if (trimmed.Length == 0) return string.Empty;

        // SCR-20261226-17 (MED-79): Delegate domain-shaped keys to DomainVerdictEngine.Normalize
        // (www., UTS-46 dots, IDN Punycode), while preserving non-domain text phrases for DictionaryIngestion.
        bool isPhrase = false;
        for (int i = 0; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            if (char.IsWhiteSpace(c) || c == '_')
            {
                isPhrase = true;
                break;
            }
        }

        if (isPhrase)
            return trimmed.TrimEnd('.').ToLowerInvariant();

        if (!trimmed.Contains('.') && !trimmed.Contains('\u3002') && !trimmed.Contains('\uFF0E') && !trimmed.Contains('\uFF61'))
            return trimmed.ToLowerInvariant();

        return DomainVerdictEngine.Normalize(trimmed);
    }

    private int BitIndex(ulong h1, ulong h2, int i)
        => (int)((h1 + (ulong)i * h2) % (ulong)_bitCount);

    private static (ulong h1, ulong h2) ComputeBaseHashes(ReadOnlySpan<char> normalized)
    {
        var maxBytes = Encoding.UTF8.GetMaxByteCount(normalized.Length);
        if (maxBytes <= 512)
        {
            Span<byte> buf = stackalloc byte[maxBytes];
            var len = Encoding.UTF8.GetBytes(normalized, buf);
            var slice = buf[..len];
            return (XxHash64.HashToUInt64(slice), XxHash3.HashToUInt64(slice) | 1UL);
        }

        var bytes = System.Buffers.ArrayPool<byte>.Shared.Rent(maxBytes);
        try
        {
            var len = Encoding.UTF8.GetBytes(normalized, bytes);
            var slice = bytes.AsSpan(0, len);
            return (XxHash64.HashToUInt64(slice), XxHash3.HashToUInt64(slice) | 1UL);
        }
        finally
        {
            System.Buffers.ArrayPool<byte>.Shared.Return(bytes);
        }
    }
}
