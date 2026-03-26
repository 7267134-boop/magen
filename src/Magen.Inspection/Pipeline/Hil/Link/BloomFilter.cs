namespace Magen.Inspection.Pipeline.Hil.Link;

using System;
using Magen.Shared.Inspection;
using Magen.Shared.Inspection.Models;
using System.IO.Hashing;
using System.Text;

/// <summary>
/// Probabilistic set-membership data structure for ultra-fast domain blacklist lookups.
///
/// <para><b>Properties</b>:
///   - False Negatives = 0 (if a domain was added, <see cref="MayContain"/> always returns true).
///   - False Positives ג‰₪ configured rate (default 1%).
///   - Memory: ~1.2 MB for 10M-bit array (default).
/// </para>
///
/// <para><b>Hash strategy</b>:
///   Uses the enhanced double-hashing technique by Kirschג€“Mitzenmacher (2006):
///   h_i(x) = (h1(x) + i ֳ— h2(x)) mod m
///   where h1 = XxHash64 and h2 = XxHash3, both from System.IO.Hashing.
///   This provides k independent hash functions from only two base hashes.
/// </para>
///
/// <para>
/// The filter is <b>empty at construction</b>.  Call <see cref="Add"/> to
/// populate it with known-bad domains, or <see cref="LoadFromFile"/> to
/// restore a previously-saved filter.
/// </para>
/// </summary>
internal sealed class BloomFilter
{
    private readonly byte[] _bits;   // bit-array stored as byte[]
    private readonly int _bitCount;
    private readonly int _hashCount;

    /// <summary>Number of items that have been added.</summary>
    public int Count { get; private set; }

    /// <summary>Total number of bits in the filter.</summary>
    public int BitCount => _bitCount;

    /// <summary>Number of hash functions (k).</summary>
    public int HashCount => _hashCount;

    public BloomFilter(int bitCount, int hashCount)
    {
        if (bitCount <= 0) throw new ArgumentOutOfRangeException(nameof(bitCount));
        if (hashCount <= 0) throw new ArgumentOutOfRangeException(nameof(hashCount));

        _bitCount = bitCount;
        _hashCount = hashCount;
        _bits = new byte[(bitCount + 7) / 8]; // ceil division
    }

    /// <summary>
    /// Creates a Bloom filter with parameters derived from the expected
    /// number of items and desired false-positive rate.
    /// </summary>
    public static BloomFilter CreateOptimal(int expectedItems, double falsePositiveRate = 0.01)
    {
        // m = -n ֳ— ln(p) / (ln2)ֲ²
        int m = (int)Math.Ceiling(-expectedItems * Math.Log(falsePositiveRate) / (Math.Log(2) * Math.Log(2)));
        // k = (m/n) ֳ— ln2
        int k = Math.Max(1, (int)Math.Round((double)m / expectedItems * Math.Log(2)));
        return new BloomFilter(m, k);
    }

    // ג”€ג”€ Core operations ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// Adds a domain (or any string key) to the filter.
    /// </summary>
    public void Add(string key)
    {
        var (h1, h2) = ComputeBaseHashes(key);
        for (int i = 0; i < _hashCount; i++)
        {
            int bit = GetBitIndex(h1, h2, i);
            SetBit(bit);
        }
        Count++;
    }

    /// <summary>
    /// Tests whether <paramref name="key"/> was possibly added to this filter.
    /// A return of <c>false</c> is DEFINITIVE (never in the set).
    /// A return of <c>true</c> is PROBABILISTIC (might be a false positive).
    /// </summary>
    public bool MayContain(string key)
    {
        var (h1, h2) = ComputeBaseHashes(key);
        for (int i = 0; i < _hashCount; i++)
        {
            int bit = GetBitIndex(h1, h2, i);
            if (!GetBit(bit))
                return false; // definitive negative
        }
        return true; // probably in the set
    }

    // ג”€ג”€ Persistence ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>Saves the bit-array and parameters to a binary file.</summary>
    public void SaveToFile(string path)
    {
        using var fs = System.IO.File.Create(path);
        using var bw = new System.IO.BinaryWriter(fs);
        bw.Write(_bitCount);
        bw.Write(_hashCount);
        bw.Write(Count);
        bw.Write(_bits.Length);
        bw.Write(_bits);
    }

    /// <summary>Loads a previously-saved filter from a binary file.</summary>
    public static BloomFilter LoadFromFile(string path)
    {
        using var fs = System.IO.File.OpenRead(path);
        using var br = new System.IO.BinaryReader(fs);
        int bitCount = br.ReadInt32();
        int hashCount = br.ReadInt32();
        int count = br.ReadInt32();
        int byteLen = br.ReadInt32();
        var filter = new BloomFilter(bitCount, hashCount) { Count = count };
        br.Read(filter._bits, 0, byteLen);
        return filter;
    }

    // ג”€ג”€ Hash helpers ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// Computes two independent 64-bit hashes using XxHash64 (h1) and XxHash3 (h2).
    /// Both are non-cryptographic, fast, and have excellent distribution.
    /// </summary>
    private static (ulong h1, ulong h2) ComputeBaseHashes(string key)
    {
        Span<byte> keyBytes = stackalloc byte[Encoding.UTF8.GetByteCount(key)];
        Encoding.UTF8.GetBytes(key.AsSpan(), keyBytes);

        ulong h1 = XxHash64.HashToUInt64(keyBytes);
        ulong h2 = XxHash3.HashToUInt64(keyBytes);

        // Ensure h2 is odd so that the modular sequence covers all positions
        if (h2 % 2 == 0) h2++;

        return (h1, h2);
    }

    /// <summary>
    /// Kirschג€“Mitzenmacher double-hashing: h_i(x) = (h1 + iֳ—h2) mod m
    /// </summary>
    private int GetBitIndex(ulong h1, ulong h2, int i)
    {
        return (int)((h1 + (ulong)i * h2) % (ulong)_bitCount);
    }

    private void SetBit(int index)
    {
        _bits[index >> 3] |= (byte)(1 << (index & 7));
    }

    private bool GetBit(int index)
    {
        return (_bits[index >> 3] & (1 << (index & 7))) != 0;
    }
}

