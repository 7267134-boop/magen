namespace Magen.FastPath;

using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using Magen.Shared;

/// <summary>
/// Layer L0.5 Perceptual Image Hash Index (Magen 3.2 Hardened):
/// - Computes 64-bit horizontal difference hash (dHash) from grayscale or RGBA pixel buffers with zero heap allocation
///   and proper white-background Alpha compositing ([R09-P1-03]).
/// - Uses a fixed 65,536-slot Ring Buffer (~1 MB) with O(1) slot eviction replacing ClearTablesLocked() ([R09-P1-03]).
/// - Persists and restores an AES-256-GCM encrypted mih_ring.mgdb snapshot across service restarts (&lt;5 ms).
/// - Guarantees 100% recall for Hamming distance &lt;= 4 via 4x16-bit Multi-Index Hashing (MIH).
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why):
/// - What: Eliminates the 50,000-entry Cache Cliff (ClearTablesLocked), fixes transparent PNG/WebP RGBA
///   luma distortion, and adds encrypted ring-snapshot persistence across reboots.
/// - How: Fixed 65,536-slot MihSlot[] ring array (16 bytes/slot = 1 MB); each MIH table stores List&lt;ushort&gt;
///   slot indices so overwriting slot `head` removes it from its 4 old partition buckets in O(1) without clearing.
///   RGBA pixels are alpha-composited against white (255,255,255) before Rec.601 luma.
/// - Why: Closes [R09-P1-03] so near-duplicate image blocking (Hamming 1..4) never suffers cliff resets
///   and survives service restarts.
/// </remarks>
internal sealed class PerceptualHashIndex : IPerceptualHashIndex, IDisposable
{
    internal static readonly int RingCapacity = 65_536;
    private static readonly byte[] SnapshotMagic = "MIH1"u8.ToArray();
    private static readonly byte[] SnapshotAad = "magen:v3.2:mih-ring-snapshot:v1"u8.ToArray();
    private static readonly int SnapshotNonceBytes = 12;
    private static readonly int SnapshotTagBytes = 16;
    private static readonly int SerializedSlotBytes = 16;

    private struct MihSlot
    {
        public ulong DHash64;
        public uint ExpiresUnixSeconds;
        public byte Verdict;
        public byte IntensityBucket;
        public byte Occupied;
        public byte Reserved;
    }

    private readonly MihSlot[] _ring = new MihSlot[RingCapacity];
    private readonly Dictionary<ulong, ushort> _hashToSlot = new();
    private readonly Dictionary<ushort, List<ushort>>[] _tables;
    private readonly ReaderWriterLockSlim _lock = new(LockRecursionPolicy.NoRecursion);
    private readonly IShardedVerdictStore? _verdictStore;
    private readonly Func<uint> _nowUnixSeconds;
    private int _ringHead;
    private int _entryCount;
    private uint _lastEpoch;
    private int _disposed;

    public PerceptualHashIndex(
        IShardedVerdictStore? verdictStore = null,
        Func<uint>? nowUnixSeconds = null)
    {
        _verdictStore = verdictStore;
        _nowUnixSeconds = nowUnixSeconds ?? (() => (uint)Math.Max(0L, DateTimeOffset.UtcNow.ToUnixTimeSeconds()));
        _tables = new Dictionary<ushort, List<ushort>>[Constants.MihTableCount];
        for (int t = 0; t < Constants.MihTableCount; t++)
            _tables[t] = new Dictionary<ushort, List<ushort>>();
    }

    public int EntryCount
    {
        get
        {
            _lock.EnterReadLock();
            try { return _entryCount; }
            finally { _lock.ExitReadLock(); }
        }
    }

    public ulong ComputeDHash64FromGrayscale(ReadOnlySpan<byte> grayscalePixels, int width, int height)
    {
        if (width <= 0 || height <= 0 || (long)width * height > grayscalePixels.Length)
            return 0UL;

        Span<int> grid = stackalloc int[Constants.DHashWidth * Constants.DHashHeight];
        for (int gy = 0; gy < Constants.DHashHeight; gy++)
        {
            int y0 = gy * height / Constants.DHashHeight;
            int y1 = Math.Max(y0 + 1, (gy + 1) * height / Constants.DHashHeight);
            if (y1 > height) y1 = height;

            for (int gx = 0; gx < Constants.DHashWidth; gx++)
            {
                int x0 = gx * width / Constants.DHashWidth;
                int x1 = Math.Max(x0 + 1, (gx + 1) * width / Constants.DHashWidth);
                if (x1 > width) x1 = width;

                long sum = 0;
                int count = 0;
                for (int y = y0; y < y1; y++)
                {
                    int row = y * width;
                    for (int x = x0; x < x1; x++)
                    {
                        sum += grayscalePixels[row + x];
                        count++;
                    }
                }

                grid[gy * Constants.DHashWidth + gx] = count > 0 ? (int)(sum / count) : 0;
            }
        }

        return PackDHashBits(grid);
    }

    /// <summary>
    /// Computes 64-bit dHash from RGBA pixels with white-background Alpha compositing ([R09-P1-03]).
    /// Prevents transparent PNG/WebP hidden RGB channels from distorting perceptual hashes.
    /// </summary>
    public ulong ComputeDHash64FromRgba(ReadOnlySpan<byte> rgbaPixels, int width, int height)
    {
        if (width <= 0 || height <= 0 || (long)width * height * 4 > rgbaPixels.Length)
            return 0UL;

        Span<int> grid = stackalloc int[Constants.DHashWidth * Constants.DHashHeight];
        for (int gy = 0; gy < Constants.DHashHeight; gy++)
        {
            int y0 = gy * height / Constants.DHashHeight;
            int y1 = Math.Max(y0 + 1, (gy + 1) * height / Constants.DHashHeight);
            if (y1 > height) y1 = height;

            for (int gx = 0; gx < Constants.DHashWidth; gx++)
            {
                int x0 = gx * width / Constants.DHashWidth;
                int x1 = Math.Max(x0 + 1, (gx + 1) * width / Constants.DHashWidth);
                if (x1 > width) x1 = width;

                long sum = 0;
                int count = 0;
                for (int y = y0; y < y1; y++)
                {
                    int row = y * width;
                    for (int x = x0; x < x1; x++)
                    {
                        int off = (row + x) * 4;
                        sum += ComputeAlphaCompositedLuma(
                            rgbaPixels[off], rgbaPixels[off + 1], rgbaPixels[off + 2], rgbaPixels[off + 3]);
                        count++;
                    }
                }

                grid[gy * Constants.DHashWidth + gx] = count > 0 ? (int)(sum / count) : 0;
            }
        }

        return PackDHashBits(grid);
    }

    /// <summary>
    /// Computes a PDQ-style gradient quality score (0..100) from RGBA pixels with white-background Alpha compositing.
    /// </summary>
    public int ComputeQualityScoreFromRgba(ReadOnlySpan<byte> rgbaPixels, int width, int height)
    {
        if (width <= 1 || height <= 1 || (long)width * height * 4 > rgbaPixels.Length)
            return 0;

        Span<int> grid = stackalloc int[Constants.DHashWidth * Constants.DHashHeight];
        for (int gy = 0; gy < Constants.DHashHeight; gy++)
        {
            int y0 = gy * height / Constants.DHashHeight;
            int y1 = Math.Max(y0 + 1, (gy + 1) * height / Constants.DHashHeight);
            if (y1 > height) y1 = height;

            for (int gx = 0; gx < Constants.DHashWidth; gx++)
            {
                int x0 = gx * width / Constants.DHashWidth;
                int x1 = Math.Max(x0 + 1, (gx + 1) * width / Constants.DHashWidth);
                if (x1 > width) x1 = width;

                long sum = 0;
                int count = 0;
                for (int y = y0; y < y1; y++)
                {
                    int row = y * width;
                    for (int x = x0; x < x1; x++)
                    {
                        int off = (row + x) * 4;
                        sum += ComputeAlphaCompositedLuma(
                            rgbaPixels[off], rgbaPixels[off + 1], rgbaPixels[off + 2], rgbaPixels[off + 3]);
                        count++;
                    }
                }
                grid[gy * Constants.DHashWidth + gx] = count > 0 ? (int)(sum / count) : 0;
            }
        }

        long gradSum = 0;
        for (int y = 0; y < Constants.DHashHeight; y++)
        {
            int row = y * Constants.DHashWidth;
            for (int x = 0; x < Constants.DHashWidth - 1; x++)
                gradSum += Math.Abs(grid[row + x] - grid[row + x + 1]);
        }

        double avgGrad = gradSum / 64.0;
        return (int)Math.Clamp(Math.Round(avgGrad * 100.0 / 24.0), 0.0, 100.0);
    }

    /// <summary>
    /// Indexes a perceptual dHash into the 65,536-slot ring buffer + 4 MIH tables with O(1) ring eviction
    /// (zero bulk ClearTablesLocked cliff, [R09-P1-03]).
    /// </summary>
    public void Index(ulong dHash64, ActionDirective verdict, byte intensityBucket, TimeSpan ttl)
    {
        if (Volatile.Read(ref _disposed) != 0)
            return;

        byte clampedIntensity = intensityBucket > 100 ? (byte)100 : intensityBucket;
        uint now = _nowUnixSeconds();
        uint ttlSec = (uint)Math.Clamp((long)Math.Ceiling(ttl.TotalSeconds), 1L, 365L * 86400L * 10L);
        uint expiry = (uint)Math.Min((ulong)uint.MaxValue, (ulong)now + ttlSec);

        _lock.EnterWriteLock();
        try
        {
            if (_verdictStore is not null)
            {
                uint currentEpoch = _verdictStore.CurrentPolicyEpoch;
                if (currentEpoch != _lastEpoch)
                {
                    ResetRingLocked();
                    _lastEpoch = currentEpoch;
                }
            }

            UpsertRingSlotLocked(dHash64, verdict, clampedIntensity, expiry);
        }
        finally
        {
            _lock.ExitWriteLock();
        }

        _verdictStore?.Put(VerdictNamespace.PerceptualDHash, dHash64, verdict, clampedIntensity, ttl);
    }

    private void UpsertRingSlotLocked(ulong dHash64, ActionDirective verdict, byte clampedIntensity, uint expiry)
    {
        // 1. Update in place if hash is already present in the ring.
        if (_hashToSlot.TryGetValue(dHash64, out ushort existingSlot))
        {
            _ring[existingSlot].Verdict = (byte)verdict;
            _ring[existingSlot].IntensityBucket = clampedIntensity;
            _ring[existingSlot].ExpiresUnixSeconds = expiry;
            _ring[existingSlot].Occupied = 1;
            return;
        }

        // 2. Allocate next ring slot in O(1), evicting ONLY the single oldest slot if occupied!
        ushort slotIdx = (ushort)_ringHead;
        _ringHead = (_ringHead + 1) & (RingCapacity - 1);

        if (_ring[slotIdx].Occupied != 0)
        {
            ulong oldHash = _ring[slotIdx].DHash64;
            RemoveSlotFromTablesLocked(slotIdx, oldHash);
            _hashToSlot.Remove(oldHash);
            _entryCount--;
        }

        _ring[slotIdx] = new MihSlot
        {
            DHash64 = dHash64,
            ExpiresUnixSeconds = expiry,
            Verdict = (byte)verdict,
            IntensityBucket = clampedIntensity,
            Occupied = 1,
            Reserved = 0,
        };
        _hashToSlot[dHash64] = slotIdx;
        AddSlotToTablesLocked(slotIdx, dHash64);
        _entryCount++;
    }

    private void AddSlotToTablesLocked(ushort slotIdx, ulong dHash64)
    {
        for (int t = 0; t < Constants.MihTableCount; t++)
        {
            ushort part = ExtractPartition16(dHash64, t);
            var table = _tables[t];
            if (!table.TryGetValue(part, out var bucket))
            {
                bucket = new List<ushort>(4);
                table[part] = bucket;
            }
            bucket.Add(slotIdx);
        }
    }

    private void RemoveSlotFromTablesLocked(ushort slotIdx, ulong dHash64)
    {
        for (int t = 0; t < Constants.MihTableCount; t++)
        {
            ushort part = ExtractPartition16(dHash64, t);
            var table = _tables[t];
            if (!table.TryGetValue(part, out var bucket))
                continue;

            int idx = bucket.IndexOf(slotIdx);
            if (idx >= 0)
            {
                int last = bucket.Count - 1;
                bucket[idx] = bucket[last];
                bucket.RemoveAt(last);
                if (bucket.Count == 0)
                    table.Remove(part);
            }
        }
    }

    private void ResetRingLocked()
    {
        Array.Clear(_ring);
        _hashToSlot.Clear();
        for (int t = 0; t < Constants.MihTableCount; t++)
            _tables[t].Clear();
        _ringHead = 0;
        _entryCount = 0;
    }

    /// <summary>
    /// Saves all live non-expired ring entries into an AES-256-GCM authenticated snapshot (mih_ring.mgdb)
    /// so near-duplicate Hamming &lt;= 4 recall survives service restarts in &lt;5 ms ([R09-P1-03]).
    /// </summary>
    public int SaveEncryptedSnapshot(string filePath, ReadOnlySpan<byte> key32)
    {
        if (string.IsNullOrWhiteSpace(filePath) || key32.Length < Constants.CacheCryptoKeyBytes)
            return 0;

        uint now = _nowUnixSeconds();
        byte[] plain;
        int writtenCount = 0;

        _lock.EnterReadLock();
        try
        {
            var live = new List<MihSlot>(_entryCount);
            for (int i = 0; i < RingCapacity; i++)
            {
                var s = _ring[i];
                if (s.Occupied != 0 && s.ExpiresUnixSeconds > now)
                    live.Add(s);
            }

            writtenCount = live.Count;
            plain = new byte[8 + writtenCount * SerializedSlotBytes];
            BinaryPrimitives.WriteUInt32LittleEndian(plain.AsSpan(0, 4), _lastEpoch);
            BinaryPrimitives.WriteInt32LittleEndian(plain.AsSpan(4, 4), writtenCount);

            int off = 8;
            for (int i = 0; i < writtenCount; i++)
            {
                var s = live[i];
                BinaryPrimitives.WriteUInt64LittleEndian(plain.AsSpan(off, 8), s.DHash64);
                BinaryPrimitives.WriteUInt32LittleEndian(plain.AsSpan(off + 8, 4), s.ExpiresUnixSeconds);
                plain[off + 12] = s.Verdict;
                plain[off + 13] = s.IntensityBucket;
                plain[off + 14] = 1;
                plain[off + 15] = 0;
                off += SerializedSlotBytes;
            }
        }
        finally
        {
            _lock.ExitReadLock();
        }

        var dir = Path.GetDirectoryName(Path.GetFullPath(filePath));
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        byte[] envelope = new byte[SnapshotMagic.Length + SnapshotNonceBytes + SnapshotTagBytes + plain.Length];
        SnapshotMagic.CopyTo(envelope, 0);
        Span<byte> nonce = envelope.AsSpan(SnapshotMagic.Length, SnapshotNonceBytes);
        RandomNumberGenerator.Fill(nonce);
        Span<byte> tag = envelope.AsSpan(SnapshotMagic.Length + SnapshotNonceBytes, SnapshotTagBytes);
        Span<byte> cipher = envelope.AsSpan(SnapshotMagic.Length + SnapshotNonceBytes + SnapshotTagBytes);

        using var aes = new AesGcm(key32[..Constants.CacheCryptoKeyBytes], SnapshotTagBytes);
        aes.Encrypt(nonce, plain, cipher, tag, SnapshotAad);

        string tmp = $"{filePath}.{Guid.NewGuid():N}.tmp";
        File.WriteAllBytes(tmp, envelope);
        File.Move(tmp, filePath, overwrite: true);
        return writtenCount;
    }

    /// <summary>
    /// Restores live ring entries from an AES-256-GCM authenticated mih_ring.mgdb snapshot.
    /// Rejects tampered, truncated, or wrong-key files safely (returns 0 without throwing).
    /// </summary>
    public int LoadEncryptedSnapshot(string filePath, ReadOnlySpan<byte> key32)
    {
        if (string.IsNullOrWhiteSpace(filePath) ||
            key32.Length < Constants.CacheCryptoKeyBytes ||
            !File.Exists(filePath))
        {
            return 0;
        }

        try
        {
            byte[] envelope = File.ReadAllBytes(filePath);
            int headerLen = SnapshotMagic.Length + SnapshotNonceBytes + SnapshotTagBytes;
            if (envelope.Length < headerLen + 8)
                return 0;

            if (!envelope.AsSpan(0, SnapshotMagic.Length).SequenceEqual(SnapshotMagic))
                return 0;

            ReadOnlySpan<byte> nonce = envelope.AsSpan(SnapshotMagic.Length, SnapshotNonceBytes);
            ReadOnlySpan<byte> tag = envelope.AsSpan(SnapshotMagic.Length + SnapshotNonceBytes, SnapshotTagBytes);
            ReadOnlySpan<byte> cipher = envelope.AsSpan(headerLen);

            byte[] plain = new byte[cipher.Length];
            using (var aes = new AesGcm(key32[..Constants.CacheCryptoKeyBytes], SnapshotTagBytes))
            {
                aes.Decrypt(nonce, cipher, tag, plain, SnapshotAad);
            }

            uint epoch = BinaryPrimitives.ReadUInt32LittleEndian(plain.AsSpan(0, 4));
            int count = BinaryPrimitives.ReadInt32LittleEndian(plain.AsSpan(4, 4));
            if (count < 0 || count > RingCapacity || 8 + count * SerializedSlotBytes > plain.Length)
                return 0;

            uint now = _nowUnixSeconds();
            int loaded = 0;

            _lock.EnterWriteLock();
            try
            {
                _lastEpoch = epoch;
                int off = 8;
                for (int i = 0; i < count; i++)
                {
                    ulong hash = BinaryPrimitives.ReadUInt64LittleEndian(plain.AsSpan(off, 8));
                    uint expiry = BinaryPrimitives.ReadUInt32LittleEndian(plain.AsSpan(off + 8, 4));
                    var verdict = (ActionDirective)plain[off + 12];
                    byte intensity = plain[off + 13] > 100 ? (byte)100 : plain[off + 13];
                    off += SerializedSlotBytes;

                    if (expiry <= now)
                        continue;

                    UpsertRingSlotLocked(hash, verdict, intensity, expiry);
                    loaded++;
                }
            }
            finally
            {
                _lock.ExitWriteLock();
            }

            return loaded;
        }
        catch (Exception)
        {
            return 0;
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
            _lock.Dispose();
    }

    public bool TryFindNearMatch(
        ulong dHash64,
        byte activeIntensity,
        int maxHammingDistance,
        out ActionDirective verdict,
        out int matchedDistance)
    {
        verdict = ActionDirective.Allow;
        matchedDistance = int.MaxValue;

        int maxDist = Math.Clamp(maxHammingDistance, 0, Constants.MihDefaultMaxHamming);
        uint now = _nowUnixSeconds();

        bool foundBlock = false;
        int bestBlockDist = int.MaxValue;
        ActionDirective bestBlockDirective = ActionDirective.BlockConnection;

        bool foundAllow = false;
        int bestAllowDist = int.MaxValue;

        void ScanBucket(Dictionary<ushort, List<ushort>> table, ushort key)
        {
            if (!table.TryGetValue(key, out var bucket))
                return;

            for (int i = 0; i < bucket.Count; i++)
            {
                var e = _ring[bucket[i]];
                if (e.Occupied == 0 || e.ExpiresUnixSeconds <= now)
                    continue;

                int dist = BitOperations.PopCount(e.DHash64 ^ dHash64);
                if (dist > maxDist)
                    continue;

                var entryVerdict = (ActionDirective)e.Verdict;
                bool monotonicValid = entryVerdict == ActionDirective.Allow
                    ? activeIntensity <= e.IntensityBucket
                    : activeIntensity >= e.IntensityBucket;
                if (!monotonicValid)
                    continue;

                if (entryVerdict != ActionDirective.Allow)
                {
                    if (dist < bestBlockDist)
                    {
                        foundBlock = true;
                        bestBlockDist = dist;
                        bestBlockDirective = entryVerdict;
                    }
                }
                else
                {
                    if (dist < bestAllowDist)
                    {
                        foundAllow = true;
                        bestAllowDist = dist;
                    }
                }
            }
        }

        if (_verdictStore is not null && _verdictStore.CurrentPolicyEpoch != _lastEpoch)
            return false;

        _lock.EnterReadLock();
        try
        {
            for (int t = 0; t < Constants.MihTableCount; t++)
            {
                ScanBucket(_tables[t], ExtractPartition16(dHash64, t));
            }

            if (maxDist >= 4 && (!foundBlock || bestBlockDist > 3))
            {
                ushort p0 = ExtractPartition16(dHash64, 0);
                var t0 = _tables[0];
                for (int bit = 0; bit < 16; bit++)
                {
                    ushort neighbor = (ushort)(p0 ^ (1 << bit));
                    ScanBucket(t0, neighbor);
                }
            }
        }
        finally
        {
            _lock.ExitReadLock();
        }

        if (foundBlock)
        {
            verdict = bestBlockDirective;
            matchedDistance = bestBlockDist;
            return true;
        }

        if (foundAllow)
        {
            verdict = ActionDirective.Allow;
            matchedDistance = bestAllowDist;
            return true;
        }

        if (_verdictStore is not null &&
            _verdictStore.TryGet(VerdictNamespace.PerceptualDHash, dHash64, activeIntensity, out var diskEntry))
        {
            verdict = diskEntry.Directive;
            matchedDistance = 0;
            return true;
        }

        return false;
    }

    private static int ComputeAlphaCompositedLuma(byte r, byte g, byte b, byte a)
    {
        if (a < 255)
        {
            int inv = 255 - a;
            int cr = (r * a + 255 * inv + 127) / 255;
            int cg = (g * a + 255 * inv + 127) / 255;
            int cb = (b * a + 255 * inv + 127) / 255;
            return (77 * cr + 150 * cg + 29 * cb) >> 8;
        }

        return (77 * r + 150 * g + 29 * b) >> 8;
    }

    private static ulong PackDHashBits(ReadOnlySpan<int> grid)
    {
        ulong hash = 0UL;
        int bit = 0;
        for (int y = 0; y < Constants.DHashHeight; y++)
        {
            int row = y * Constants.DHashWidth;
            for (int x = 0; x < Constants.DHashWidth - 1; x++)
            {
                if (grid[row + x] > grid[row + x + 1])
                    hash |= 1UL << bit;
                bit++;
            }
        }
        return hash;
    }

    private static ushort ExtractPartition16(ulong hash, int tableIdx) =>
        (ushort)((hash >> (tableIdx * 16)) & 0xFFFFUL);
}
