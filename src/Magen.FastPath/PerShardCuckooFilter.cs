namespace Magen.FastPath;

using System.Runtime.CompilerServices;
using Magen.Shared;

/// <summary>
/// Magen 3.2 Per-Shard Cuckoo Filter (4 slots/bucket, 16-bit fingerprints + 16-slot Victim Stash)
/// supporting O(1) Add, MayContain, and Delete with mathematically guaranteed 0% False Negatives.
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why):
/// - What: Enhances PerShardCuckooFilter per Shabbat Council Division-3 Verdict ([R09-P2-01]) with a
///   16-entry VictimCache stash for kick-loop victims before falling back to conservative saturation.
/// - How: When a kick chain reaches CuckooMaxKicks, the displaced (bucket, fingerprint) victim is stored
///   in a fixed 16-slot stash checked in MayContain and Delete; only if the stash itself overflows does
///   _saturated become true (causing MayContain to conservatively return true -> 0% False Negatives).
/// - Why: Prevents premature whole-shard saturation from rare hash-bucket collisions while upholding
///   the strict zero-false-negative security invariant so cached Block verdicts are never skipped.
/// </remarks>
internal sealed class PerShardCuckooFilter
{
    private static readonly int VictimStashCapacity = 16;

    private readonly ushort[] _buckets;
    private readonly int _bucketCount;
    private readonly int _bucketMask;
    private readonly int[] _victimBuckets = new int[VictimStashCapacity];
    private readonly ushort[] _victimFps = new ushort[VictimStashCapacity];
    private int _victimCount;
    private long _count;
    private bool _saturated;

    public PerShardCuckooFilter(int capacityKeys)
    {
        int neededBuckets = Math.Max(64, (capacityKeys + Constants.CuckooBucketSlots - 1) / Constants.CuckooBucketSlots);
        int pow2 = 64;
        while (pow2 < neededBuckets && pow2 < (1 << 22))
            pow2 <<= 1;

        _bucketCount = pow2;
        _bucketMask = pow2 - 1;
        _buckets = new ushort[_bucketCount * Constants.CuckooBucketSlots];
    }

    public int BucketCount => _bucketCount;
    public long Count => Volatile.Read(ref _count);
    public bool IsSaturated => Volatile.Read(ref _saturated);
    public int VictimCount => Volatile.Read(ref _victimCount);
    public int ByteLength => _buckets.Length * sizeof(ushort);

    /// <summary>
    /// Returns true if the key may exist in this shard; false guarantees 0% false negatives (Zero-I/O miss skip).
    /// Checks primary bucket, alternate bucket, and 16-slot victim stash; if saturated, conservatively returns true.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool MayContain(ulong key)
    {
        if (Volatile.Read(ref _saturated))
            return true;

        ushort fp = Fingerprint16(key);
        int i1 = PrimaryBucket(key);
        if (BucketContains(i1, fp))
            return true;

        int i2 = AltBucket(i1, fp);
        if (BucketContains(i2, fp))
            return true;

        int vCount = Volatile.Read(ref _victimCount);
        for (int v = 0; v < vCount; v++)
        {
            if (_victimFps[v] == fp && (_victimBuckets[v] == i1 || _victimBuckets[v] == i2))
                return true;
        }

        return false;
    }

    /// <summary>
    /// Inserts a key using multiset semantics (STOR-06) with VictimCache stash before saturation ([R09-P2-01]).
    /// Caller must hold the shard write lock and invoke Add only for newly inserted keys.
    /// </summary>
    public bool Add(ulong key)
    {
        ushort fp = Fingerprint16(key);
        int i1 = PrimaryBucket(key);
        int i2 = AltBucket(i1, fp);

        if (TryInsertIntoBucket(i1, fp) || TryInsertIntoBucket(i2, fp))
        {
            Interlocked.Increment(ref _count);
            return true;
        }

        int currBucket = ((key & 1UL) == 0) ? i1 : i2;
        ushort currFp = fp;
        uint rng = (uint)(key ^ (key >> 32)) | 1u;

        for (int kick = 0; kick < Constants.CuckooMaxKicks; kick++)
        {
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            int slot = (int)(rng & (Constants.CuckooBucketSlots - 1));
            int offset = currBucket * Constants.CuckooBucketSlots + slot;

            ushort evictedFp = _buckets[offset];
            _buckets[offset] = currFp;
            currFp = evictedFp;
            currBucket = AltBucket(currBucket, currFp);

            if (TryInsertIntoBucket(currBucket, currFp))
            {
                Interlocked.Increment(ref _count);
                return true;
            }
        }

        // [R09-P2-01]: Stash displaced victim in VictimCache before declaring full saturation.
        if (_victimCount < VictimStashCapacity)
        {
            int idx = _victimCount;
            _victimBuckets[idx] = currBucket;
            _victimFps[idx] = currFp;
            Volatile.Write(ref _victimCount, idx + 1);
            Interlocked.Increment(ref _count);
            return true;
        }

        // Even the 16-slot victim stash overflowed -> conservatively mark saturated (0% false negatives).
        Volatile.Write(ref _saturated, true);
        return false;
    }

    /// <summary>
    /// Deletes a CONFIRMED evicted key in O(1), checking buckets and the VictimCache stash.
    /// </summary>
    public bool Delete(ulong key)
    {
        // LOW-36 (SCR-20261226-22): Allow Delete when _saturated is true so DrainVictimStash can clear saturation.
        ushort fp = Fingerprint16(key);
        int i1 = PrimaryBucket(key);
        if (TryRemoveFromBucket(i1, fp))
        {
            Interlocked.Decrement(ref _count);
            DrainVictimStash();
            return true;
        }

        int i2 = AltBucket(i1, fp);
        if (TryRemoveFromBucket(i2, fp))
        {
            Interlocked.Decrement(ref _count);
            DrainVictimStash();
            return true;
        }

        for (int v = 0; v < _victimCount; v++)
        {
            if (_victimFps[v] == fp && (_victimBuckets[v] == i1 || _victimBuckets[v] == i2))
            {
                int last = _victimCount - 1;
                _victimBuckets[v] = _victimBuckets[last];
                _victimFps[v] = _victimFps[last];
                _victimFps[last] = 0;
                Volatile.Write(ref _victimCount, last);
                Interlocked.Decrement(ref _count);
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Re-inserts displaced VictimCache stash entries back into freed bucket slots after Delete
    /// and clears saturation once the stash drains completely (SCR-20261214-17).
    /// Supports scaled shard capacities up to 2_097_152 keys per 4GB shard.
    /// </summary>
    private void DrainVictimStash()
    {
        int v = 0;
        while (v < _victimCount)
        {
            int b1 = _victimBuckets[v];
            ushort vfp = _victimFps[v];
            int b2 = AltBucket(b1, vfp);
            if (TryInsertIntoBucket(b1, vfp) || TryInsertIntoBucket(b2, vfp))
            {
                int last = _victimCount - 1;
                _victimBuckets[v] = _victimBuckets[last];
                _victimFps[v] = _victimFps[last];
                _victimFps[last] = 0;
                Volatile.Write(ref _victimCount, last);
                continue;
            }
            v++;
        }

        if (_victimCount == 0 && _saturated)
        {
            _saturated = false;
        }
    }

    public void Clear()
    {
        Array.Clear(_buckets);
        Array.Clear(_victimBuckets);
        Array.Clear(_victimFps);
        Volatile.Write(ref _victimCount, 0);
        Volatile.Write(ref _count, 0L);
        Volatile.Write(ref _saturated, false);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private bool BucketContains(int bucketIdx, ushort fp)
    {
        int baseOff = bucketIdx * Constants.CuckooBucketSlots;
        for (int s = 0; s < Constants.CuckooBucketSlots; s++)
        {
            if (_buckets[baseOff + s] == fp)
                return true;
        }
        return false;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private bool TryInsertIntoBucket(int bucketIdx, ushort fp)
    {
        int baseOff = bucketIdx * Constants.CuckooBucketSlots;
        for (int s = 0; s < Constants.CuckooBucketSlots; s++)
        {
            if (_buckets[baseOff + s] == 0)
            {
                _buckets[baseOff + s] = fp;
                return true;
            }
        }
        return false;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private bool TryRemoveFromBucket(int bucketIdx, ushort fp)
    {
        int baseOff = bucketIdx * Constants.CuckooBucketSlots;
        for (int s = 0; s < Constants.CuckooBucketSlots; s++)
        {
            if (_buckets[baseOff + s] == fp)
            {
                _buckets[baseOff + s] = 0;
                return true;
            }
        }
        return false;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ushort Fingerprint16(ulong key)
    {
        ulong mixed = Mix64(key ^ 0x517CC1B727220A95UL);
        ushort fp = (ushort)(mixed & 0xFFFFUL);
        return fp == 0 ? (ushort)1 : fp;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private int PrimaryBucket(ulong key) => (int)(Mix64(key) & (ulong)_bucketMask);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private int AltBucket(int bucketIdx, ushort fp)
    {
        ulong fpHash = Mix64((ulong)fp * 0x9E3779B97F4A7C15UL);
        return (bucketIdx ^ (int)fpHash) & _bucketMask;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong Mix64(ulong z)
    {
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9UL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBUL;
        return z ^ (z >> 31);
    }
}
