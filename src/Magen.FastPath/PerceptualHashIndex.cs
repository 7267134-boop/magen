namespace Magen.FastPath;

using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using Magen.Shared;

/// <summary>
/// Logical perceptual hash namespace separating horizontal difference hashes (dHash)
/// from 2D-DCT perceptual hashes (pHash) inside <see cref="PerceptualHashIndex"/>.
/// </summary>
public enum PerceptualHashSpace : byte
{
    DHash = 0,
    PHash = 1,
}

/// <summary>
/// Layer L0.5 Perceptual Image Hash Index (Magen 3.3 Hardened):
/// - Computes 64-bit horizontal difference hash (dHash) from grayscale or RGBA pixel buffers with zero heap allocation
///   and proper white-background Alpha compositing ([R09-P1-03]).
/// - Separates dHash and pHash spaces with independent 4x16-bit MIH partition tables and slot-level namespace tags
///   so cross-algorithm Hamming collisions are mathematically impossible.
/// - Uses a fixed 65,536-slot Ring Buffer (~1 MB) with O(1) slot eviction replacing ClearTablesLocked() ([R09-P1-03]).
/// - Enforces thread-safe PolicyEpoch validation strictly inside ReaderWriterLockSlim.
/// - Persists and restores an AES-256-GCM encrypted mih_ring.mgdb snapshot across service restarts (&lt;5 ms).
/// - Guarantees 100% recall for Hamming distance &lt;= 4 via 4x16-bit Multi-Index Hashing (MIH).
/// </summary>
internal sealed class PerceptualHashIndex : IPerceptualHashIndex, IDisposable
{
    internal static readonly int RingCapacity = 65_536;
    private static readonly byte[] SnapshotMagic = "MIH1"u8.ToArray();
    private static readonly byte[] SnapshotAad = "magen:v3.2:mih-ring-snapshot:v1"u8.ToArray();
    private static readonly int SnapshotNonceBytes = 12;
    private static readonly int SnapshotTagBytes = 16;
    private static readonly int SerializedSlotBytes = 16;
    private static readonly int HashSpaceCount = 2;
    private static readonly ulong PHashDiskDomainMask = 0x50484153485F4E53UL; // "PHASH_NS" domain separation for disk store

    private struct MihSlot
    {
        public ulong Hash64;
        public uint ExpiresUnixSeconds;
        public byte Verdict;
        public byte IntensityBucket;
        public byte Occupied;
        public byte HashSpace; // 0 = DHash, 1 = PHash (backward compatible with legacy Reserved = 0)
    }

    private readonly MihSlot[] _ring = new MihSlot[RingCapacity];
    private readonly Dictionary<(PerceptualHashSpace Space, ulong Hash), ushort> _hashToSlot = new();
    private readonly Dictionary<ushort, List<ushort>>[][] _tablesBySpace;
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
        _lastEpoch = verdictStore?.CurrentPolicyEpoch ?? 0u;
        _tablesBySpace = new Dictionary<ushort, List<ushort>>[HashSpaceCount][];
        for (int s = 0; s < HashSpaceCount; s++)
        {
            _tablesBySpace[s] = new Dictionary<ushort, List<ushort>>[Constants.MihTableCount];
            for (int t = 0; t < Constants.MihTableCount; t++)
                _tablesBySpace[s][t] = new Dictionary<ushort, List<ushort>>();
        }
    }

    public int EntryCount
    {
        get
        {
            if (Volatile.Read(ref _disposed) != 0)
                return 0;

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
            int y0 = (int)((long)gy * height / Constants.DHashHeight);
            int y1 = Math.Max(y0 + 1, (int)((long)(gy + 1) * height / Constants.DHashHeight));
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
            int y0 = (int)((long)gy * height / Constants.DHashHeight);
            int y1 = Math.Max(y0 + 1, (int)((long)(gy + 1) * height / Constants.DHashHeight));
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
            int y0 = (int)((long)gy * height / Constants.DHashHeight);
            int y1 = Math.Max(y0 + 1, (int)((long)(gy + 1) * height / Constants.DHashHeight));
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
    /// Indexes a perceptual dHash into the 65,536-slot ring buffer + DHash MIH tables with O(1) ring eviction.
    /// </summary>
    public void Index(ulong dHash64, ActionDirective verdict, byte intensityBucket, TimeSpan ttl)
        => Index(dHash64, PerceptualHashSpace.DHash, verdict, intensityBucket, ttl);

    /// <summary>
    /// Indexes a 64-bit pHash into the isolated <see cref="PerceptualHashSpace.PHash"/> MIH tables.
    /// </summary>
    public void IndexPHash(ulong pHash64, ActionDirective verdict, byte intensityBucket, TimeSpan ttl)
        => Index(pHash64, PerceptualHashSpace.PHash, verdict, intensityBucket, ttl);

    /// <summary>
    /// Indexes a perceptual hash into the specified namespace (<see cref="PerceptualHashSpace.DHash"/> or
    /// <see cref="PerceptualHashSpace.PHash"/>) with O(1) ring eviction and thread-safe PolicyEpoch tracking.
    /// </summary>
    public static readonly int MinIndexableQualityScore = 15;

    public static bool IsDegenerateHash(ulong hash64)
    {
        if (hash64 == 0UL || hash64 == ulong.MaxValue)
            return true;
        int pop = System.Numerics.BitOperations.PopCount(hash64);
        return pop <= 2 || pop >= 62;
    }

    public void Index(
        ulong hash64,
        PerceptualHashSpace space,
        ActionDirective verdict,
        byte intensityBucket,
        TimeSpan ttl)
    {
        if (Volatile.Read(ref _disposed) != 0 || IsDegenerateHash(hash64))
            return;

        PerceptualHashSpace normalizedSpace = NormalizeSpace(space);
        byte clampedIntensity = intensityBucket > 100 ? (byte)100 : intensityBucket;
        uint now = _nowUnixSeconds();
        uint ttlSec = (uint)Math.Clamp((long)Math.Ceiling(ttl.TotalSeconds), 1L, 365L * 86400L * 10L);
        uint expiry = (uint)Math.Min((ulong)uint.MaxValue, (ulong)now + ttlSec);

        uint capturedEpoch = 0;
        _lock.EnterWriteLock();
        try
        {
            if (_verdictStore is not null)
            {
                uint currentEpoch = _verdictStore.CurrentPolicyEpoch;
                capturedEpoch = currentEpoch;
                if (currentEpoch != _lastEpoch)
                {
                    ResetRingLocked();
                    _lastEpoch = currentEpoch;
                }
            }

            UpsertRingSlotLocked(hash64, normalizedSpace, verdict, clampedIntensity, expiry);
        }
        finally
        {
            _lock.ExitWriteLock();
        }

        if (_verdictStore is not null && capturedEpoch == _verdictStore.CurrentPolicyEpoch)
        {
            _verdictStore.Put(
                VerdictNamespace.PerceptualDHash,
                GetDiskStoreKey(hash64, normalizedSpace),
                verdict,
                clampedIntensity,
                ttl);
        }
    }

    private void UpsertRingSlotLocked(
        ulong hash64,
        PerceptualHashSpace space,
        ActionDirective verdict,
        byte clampedIntensity,
        uint expiry)
    {
        var key = (space, hash64);

        // 1. Update in place if (space, hash) is already present in the ring.
        if (_hashToSlot.TryGetValue(key, out ushort existingSlot))
        {
            _ring[existingSlot].Verdict = (byte)verdict;
            _ring[existingSlot].IntensityBucket = clampedIntensity;
            _ring[existingSlot].ExpiresUnixSeconds = expiry;
            _ring[existingSlot].Occupied = 1;
            _ring[existingSlot].HashSpace = (byte)space;
            return;
        }

        // 2. Allocate next ring slot in O(1), protecting live Block slots against Allow floods (bounded 64-probe scan).
        ushort slotIdx = (ushort)_ringHead;
        if (verdict == ActionDirective.Allow)
        {
            uint nowSec = _nowUnixSeconds();
            for (int p = 0; p < 64; p++)
            {
                ushort cand = (ushort)((_ringHead + p) & (RingCapacity - 1));
                ref readonly MihSlot cur = ref _ring[cand];
                if (cur.Occupied == 0 || cur.Verdict == (byte)ActionDirective.Allow || cur.ExpiresUnixSeconds <= nowSec)
                {
                    slotIdx = cand;
                    break;
                }
            }
        }
        _ringHead = (slotIdx + 1) & (RingCapacity - 1);

        if (_ring[slotIdx].Occupied != 0)
        {
            ulong oldHash = _ring[slotIdx].Hash64;
            PerceptualHashSpace oldSpace = NormalizeSpace((PerceptualHashSpace)_ring[slotIdx].HashSpace);
            RemoveSlotFromTablesLocked(slotIdx, oldHash, oldSpace);
            _hashToSlot.Remove((oldSpace, oldHash));
            _entryCount--;
        }

        _ring[slotIdx] = new MihSlot
        {
            Hash64 = hash64,
            ExpiresUnixSeconds = expiry,
            Verdict = (byte)verdict,
            IntensityBucket = clampedIntensity,
            Occupied = 1,
            HashSpace = (byte)space,
        };
        _hashToSlot[key] = slotIdx;
        AddSlotToTablesLocked(slotIdx, hash64, space);
        _entryCount++;
    }

    private void AddSlotToTablesLocked(ushort slotIdx, ulong hash64, PerceptualHashSpace space)
    {
        var tables = _tablesBySpace[(int)space];
        for (int t = 0; t < Constants.MihTableCount; t++)
        {
            ushort part = ExtractPartition16(hash64, t);
            var table = tables[t];
            if (!table.TryGetValue(part, out var bucket))
            {
                bucket = new List<ushort>(4);
                table[part] = bucket;
            }
            bucket.Add(slotIdx);
        }
    }

    private void RemoveSlotFromTablesLocked(ushort slotIdx, ulong hash64, PerceptualHashSpace space)
    {
        var tables = _tablesBySpace[(int)space];
        for (int t = 0; t < Constants.MihTableCount; t++)
        {
            ushort part = ExtractPartition16(hash64, t);
            var table = tables[t];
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
        for (int s = 0; s < HashSpaceCount; s++)
        {
            for (int t = 0; t < Constants.MihTableCount; t++)
                _tablesBySpace[s][t].Clear();
        }
        _ringHead = 0;
        _entryCount = 0;
    }

    /// <summary>
    /// Saves all live non-expired ring entries (including their <see cref="PerceptualHashSpace"/> tag)
    /// into an AES-256-GCM authenticated snapshot (mih_ring.mgdb) in &lt;5 ms.
    /// </summary>
    public int SaveEncryptedSnapshot(string filePath, ReadOnlySpan<byte> key32)
    {
        if (Volatile.Read(ref _disposed) != 0 ||
            string.IsNullOrWhiteSpace(filePath) ||
            key32.Length < Constants.CacheCryptoKeyBytes)
            return 0;

        uint now = _nowUnixSeconds();
        byte[] plain;
        int writtenCount = 0;

        // SCR-20261226-17 (MED-72): Synchronize _lastEpoch & reset stale ring BEFORE saving snapshot
        // so persisted snapshots never carry an obsolete epoch that fails LoadEncryptedSnapshot on boot.
        if (_verdictStore is not null && _verdictStore.CurrentPolicyEpoch != Volatile.Read(ref _lastEpoch))
        {
            _lock.EnterWriteLock();
            try
            {
                if (_verdictStore.CurrentPolicyEpoch != _lastEpoch)
                {
                    ResetRingLocked();
                    _lastEpoch = _verdictStore.CurrentPolicyEpoch;
                }
            }
            finally
            {
                _lock.ExitWriteLock();
            }
        }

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
                BinaryPrimitives.WriteUInt64LittleEndian(plain.AsSpan(off, 8), s.Hash64);
                BinaryPrimitives.WriteUInt32LittleEndian(plain.AsSpan(off + 8, 4), s.ExpiresUnixSeconds);
                plain[off + 12] = s.Verdict;
                plain[off + 13] = s.IntensityBucket;
                plain[off + 14] = 1;
                plain[off + 15] = s.HashSpace;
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
        try
        {
            // LOW-35 (SCR-20261226-22): fsync temp snapshot and clean up .tmp on failure.
            using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                fs.Write(envelope, 0, envelope.Length);
                fs.Flush(flushToDisk: true);
            }
            File.Move(tmp, filePath, overwrite: true);
        }
        catch
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
        return writtenCount;
    }

    /// <summary>
    /// Restores live ring entries from an AES-256-GCM authenticated mih_ring.mgdb snapshot.
    /// Rejects tampered, truncated, wrong-key, or stale-PolicyEpoch files safely (returns 0 without throwing).
    /// </summary>
    public int LoadEncryptedSnapshot(string filePath, ReadOnlySpan<byte> key32)
    {
        if (Volatile.Read(ref _disposed) != 0 ||
            string.IsNullOrWhiteSpace(filePath) ||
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
                if (_verdictStore is not null && epoch != _verdictStore.CurrentPolicyEpoch)
                    return 0;

                _lastEpoch = epoch;
                int off = 8;
                for (int i = 0; i < count; i++)
                {
                    ulong hash = BinaryPrimitives.ReadUInt64LittleEndian(plain.AsSpan(off, 8));
                    uint expiry = BinaryPrimitives.ReadUInt32LittleEndian(plain.AsSpan(off + 8, 4));
                    var verdict = (ActionDirective)plain[off + 12];
                    byte intensity = plain[off + 13] > 100 ? (byte)100 : plain[off + 13];
                    var space = NormalizeSpace((PerceptualHashSpace)plain[off + 15]);
                    off += SerializedSlotBytes;

                    if (expiry <= now)
                        continue;

                    UpsertRingSlotLocked(hash, space, verdict, intensity, expiry);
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
        out ActionDirective verdict)
        => TryFindNearMatch(
            dHash64,
            activeIntensity,
            Constants.MihDefaultMaxHamming,
            out verdict,
            out _);

    public bool TryFindNearMatch(
        ulong dHash64,
        byte activeIntensity,
        int maxHammingDistance,
        out ActionDirective verdict,
        out int matchedDistance)
        => TryFindNearMatch(
            dHash64,
            PerceptualHashSpace.DHash,
            activeIntensity,
            maxHammingDistance,
            out verdict,
            out matchedDistance);

    /// <summary>
    /// Searches the isolated <see cref="PerceptualHashSpace.PHash"/> MIH tables for near matches within Hamming &lt;= 4.
    /// </summary>
    public bool TryFindNearMatchPHash(
        ulong pHash64,
        byte activeIntensity,
        int maxHammingDistance,
        out ActionDirective verdict,
        out int matchedDistance)
        => TryFindNearMatch(
            pHash64,
            PerceptualHashSpace.PHash,
            activeIntensity,
            maxHammingDistance,
            out verdict,
            out matchedDistance);

    /// <summary>
    /// Searches only the specified <see cref="PerceptualHashSpace"/> (DHash or PHash) with thread-safe
    /// PolicyEpoch validation strictly inside <see cref="_lock"/>.
    /// </summary>
    public bool TryFindNearMatch(
        ulong hash64,
        PerceptualHashSpace space,
        byte activeIntensity,
        int maxHammingDistance,
        out ActionDirective verdict,
        out int matchedDistance)
    {
        verdict = ActionDirective.Allow;
        matchedDistance = int.MaxValue;

        if (Volatile.Read(ref _disposed) != 0)
            return false;

        PerceptualHashSpace normalizedSpace = NormalizeSpace(space);
        byte spaceByte = (byte)normalizedSpace;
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
                if (e.Occupied == 0 || e.HashSpace != spaceByte || e.ExpiresUnixSeconds <= now)
                    continue;

                int dist = BitOperations.PopCount(e.Hash64 ^ hash64);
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

        bool epochStale = false;
        _lock.EnterReadLock();
        try
        {
            // Thread-safe PolicyEpoch validation strictly inside the read lock (eliminates TOCTOU race).
            if (_verdictStore is not null && _verdictStore.CurrentPolicyEpoch != _lastEpoch)
            {
                epochStale = true;
            }
            else
            {
                var tables = _tablesBySpace[(int)normalizedSpace];
                for (int t = 0; t < Constants.MihTableCount; t++)
                {
                    ScanBucket(tables[t], ExtractPartition16(hash64, t));
                }

                if (maxDist >= 4 && (!foundBlock || bestBlockDist > 3))
                {
                    ushort p0 = ExtractPartition16(hash64, 0);
                    var t0 = tables[0];
                    for (int bit = 0; bit < 16; bit++)
                    {
                        ushort neighbor = (ushort)(p0 ^ (1 << bit));
                        ScanBucket(t0, neighbor);
                    }
                }
            }
        }
        finally
        {
            _lock.ExitReadLock();
        }

        if (epochStale)
        {
            // SCR-20261226-17 (MED-72): Reset stale ring and advance _lastEpoch, then fall through to
            // _verdictStore.TryGet so persisted current-epoch verdicts are served immediately.
            _lock.EnterWriteLock();
            try
            {
                if (_verdictStore is not null && _verdictStore.CurrentPolicyEpoch != _lastEpoch)
                {
                    ResetRingLocked();
                    _lastEpoch = _verdictStore.CurrentPolicyEpoch;
                }
            }
            finally
            {
                _lock.ExitWriteLock();
            }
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
            _verdictStore.TryGet(
                VerdictNamespace.PerceptualDHash,
                GetDiskStoreKey(hash64, normalizedSpace),
                activeIntensity,
                out var diskEntry))
        {
            verdict = diskEntry.Directive;
            matchedDistance = 0;
            return true;
        }

        return false;
    }

    private static PerceptualHashSpace NormalizeSpace(PerceptualHashSpace space)
        => space == PerceptualHashSpace.PHash ? PerceptualHashSpace.PHash : PerceptualHashSpace.DHash;

    private static ulong GetDiskStoreKey(ulong hash64, PerceptualHashSpace space)
        => space == PerceptualHashSpace.PHash ? hash64 ^ PHashDiskDomainMask : hash64;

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
