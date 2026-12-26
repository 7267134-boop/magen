namespace Magen.FastPath;

using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO.Hashing;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using Magen.Shared;
using Microsoft.Win32.SafeHandles;

/// <summary>
/// Magen 2.5 Layer L0.5 Encrypted Sharded Disk-Backed O(1) Verdict Store (0 GB Disabled up to 4 GB Max).
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why):
/// - What: Upgrades Magen 2.4's ShardedDiskVerdictStore with:
///   (1) User-selectable 0 GB (RAM-only, zero disk files) to 20 GB dynamic quota with live online resizing;
///   (2) Page-level AES-256-GCM authenticated encryption + 24-byte AAD (Version|ShardId|PageIdx|Epoch|WriteSeq)
///       on every 4 KB SSD page (32B envelope + 32B header + 126 x 32B slots = 4,096 B exact);
///   (3) HMAC-SHA256-128 Blind Indexing via CacheKeyHierarchy (DPAPI LocalMachine + HKDF-SHA256);
///   (4) Per-Shard Cuckoo Filters supporting O(1) deletion upon eviction and fast per-shard crash recovery;
///   (5) W-TinyLFU 4-bit Count-Min Sketch RAM admission gate + Cost-Weighted CLOCK / Hyperbolic AI-Cost-Aware eviction;
///   (6) Full remediation of Magen 2.4.1 audit bugs [HIGH-01] and [HIGH-02] (Dispose write-lock, unique .tmp files,
///       dirty-flag crash recovery with zero False Negatives).
/// - How: 100% safe managed C# 14 over System.IO.RandomAccess and System.Security.Cryptography.AesGcm (0 unmanaged pointers).
/// - Why: Protects user browsing privacy on disk, eliminates tampering/page-swapping, and prioritizes retaining
///   expensive L4 ONNX AI verdicts (45-180 ms) over cheap heuristics (&lt;2 ms) within the optimal 0-20 GB range.
/// </remarks>
internal sealed class ShardedDiskVerdictStore : IShardedVerdictStore
{
    /// <summary>
    /// Thread-safe, lock-free 4-bit Count-Min Sketch (W-TinyLFU) using atomic 32-bit CAS words
    /// (8 nibbles per int) to eliminate data races during concurrent increments and halving resets.
    /// </summary>
    private sealed class TinyLfuSketch
    {
        private readonly int[] _words = new int[Math.Max(1, Constants.TinyLfuSketchWidth / 4)];
        private readonly int _mask = Constants.TinyLfuSketchWidth - 1;
        private int _sampleCount;

        public int IncrementAndEstimate(ulong key)
        {
            if (Interlocked.Increment(ref _sampleCount) >= Constants.TinyLfuResetInterval)
            {
                if (Interlocked.Exchange(ref _sampleCount, 0) >= Constants.TinyLfuResetInterval)
                {
                    for (int i = 0; i < _words.Length; i++)
                    {
                        int oldWord, newWord;
                        do
                        {
                            oldWord = Volatile.Read(ref _words[i]);
                            newWord = (int)(((uint)oldWord >> 1) & 0x77777777U);
                        } while (Interlocked.CompareExchange(ref _words[i], newWord, oldWord) != oldWord);
                    }
                }
            }

            int i1 = (int)(Mix64(key) & (ulong)_mask);
            int i2 = (int)(Mix64(key ^ 0x9E3779B97F4A7C15UL) & (ulong)_mask);

            int c1 = IncrementNibble(i1, low: true);
            int c2 = IncrementNibble(i2, low: false);
            return Math.Min(c1, c2);
        }

        private int IncrementNibble(int idx, bool low)
        {
            int wordIdx = idx >> 2;
            int shift = ((idx & 3) << 3) + (low ? 0 : 4);
            uint nibbleMask = 0xFU << shift;

            while (true)
            {
                int oldWord = Volatile.Read(ref _words[wordIdx]);
                int nibble = (int)(((uint)oldWord >> shift) & 0xFU);
                if (nibble >= 15)
                    return 15;

                int nextNibble = nibble + 1;
                int newWord = (int)(((uint)oldWord & ~nibbleMask) | ((uint)nextNibble << shift));
                if (Interlocked.CompareExchange(ref _words[wordIdx], newWord, oldWord) == oldWord)
                    return nextNibble;
            }
        }
    }

    private readonly record struct HotKey(VerdictNamespace Ns, ulong KeyHash64, ulong SecondaryHash64);

    private sealed class ShardState : IDisposable
    {
        public readonly ushort ShardId;
        public readonly string FilePath;
        public readonly SafeFileHandle Handle;
        public readonly ReaderWriterLockSlim Lock = new(LockRecursionPolicy.NoRecursion);
        public readonly object CipherSync = new();
        private readonly object _hotSync = new();
        public readonly ConcurrentDictionary<HotKey, CachedVerdictEntry> HotLru = new();
        public readonly ConcurrentQueue<HotKey> HotOrder = new();
        public readonly PerShardCuckooFilter Cuckoo;
        private sealed record CipherHolder(uint Epoch, AesGcm Cipher);

        public readonly int HotCapacity;
        public long AllocatedPages;
        private ulong _noncePrefix;
        private uint _writeCounter;
        private CipherHolder? _cipherHolder;
        private List<AesGcm>? _retiredCiphers;
        private ulong[]? _epochWrittenBitmap;

        public void ResetEpochPageBitmap(long pagesPerShard)
        {
            int words = (int)((Math.Max(0L, pagesPerShard) + 63L) >> 6);
            if (_epochWrittenBitmap is null || _epochWrittenBitmap.Length != words)
                _epochWrittenBitmap = words > 0 ? new ulong[words] : Array.Empty<ulong>();
            else
                Array.Clear(_epochWrittenBitmap);
        }

        public bool IsPageWrittenInCurrentEpoch(long pageIdx)
        {
            var bmp = _epochWrittenBitmap;
            if (bmp is null) return true;
            ulong idx = (ulong)pageIdx;
            ulong wordIdx = idx >> 6;
            return wordIdx < (ulong)bmp.Length && (bmp[wordIdx] & (1UL << (int)(idx & 63))) != 0;
        }

        public void MarkPageWrittenInCurrentEpoch(long pageIdx)
        {
            var bmp = _epochWrittenBitmap;
            if (bmp is null) return;
            ulong idx = (ulong)pageIdx;
            ulong wordIdx = idx >> 6;
            if (wordIdx < (ulong)bmp.Length)
                bmp[wordIdx] |= 1UL << (int)(idx & 63);
        }

        public ShardState(
            ushort shardId,
            string filePath,
            SafeFileHandle handle,
            int hotCapacity,
            long initialPages,
            int cuckooCapacityKeys)
        {
            ShardId = shardId;
            FilePath = filePath;
            Handle = handle;
            HotCapacity = Math.Max(16, hotCapacity);
            AllocatedPages = initialPages;
            Cuckoo = new PerShardCuckooFilter(cuckooCapacityKeys);
            RotateNoncePrefix();
        }

        /// <summary>
        /// Generates a fresh 64-bit CSPRNG session nonce prefix (STOR-01).
        /// What/How/Why: Eliminates AES-256-GCM nonce reuse across restarts, resizes, and counter wraps.
        /// </summary>
        public void RotateNoncePrefix()
        {
            Span<byte> buf = stackalloc byte[8];
            RandomNumberGenerator.Fill(buf);
            _noncePrefix = BinaryPrimitives.ReadUInt64LittleEndian(buf);
        }

        /// <summary>Returns the next unique (NoncePrefix, WriteCounter) pair under shard write lock (STOR-01).</summary>
        public (ulong Prefix, uint Counter) NextNoncePartsLocked()
        {
            uint seq = ++_writeCounter;
            if (seq == 0)
            {
                RotateNoncePrefix();
                seq = ++_writeCounter;
            }
            return (_noncePrefix, seq);
        }

        /// <summary>
        /// Returns an immutable epoch-scoped AesGcm cipher without disposing active reader ciphers (STOR-02).
        /// What/How/Why: Single atomic CipherHolder read eliminates torn epoch/cipher pairs; retired ciphers
        /// are queued and disposed only under shard write lock.
        /// </summary>
        public AesGcm GetOrCreateCipherLocked(CacheKeyHierarchy keys, uint epoch)
        {
            var holder = Volatile.Read(ref _cipherHolder);
            if (holder is not null && holder.Epoch == epoch)
                return holder.Cipher;

            lock (CipherSync)
            {
                if (_cipherHolder is not null && _cipherHolder.Epoch == epoch)
                    return _cipherHolder.Cipher;

                if (_cipherHolder is not null)
                    (_retiredCiphers ??= new List<AesGcm>()).Add(_cipherHolder.Cipher);

                Span<byte> key32 = stackalloc byte[Constants.CacheCryptoKeyBytes];
                try
                {
                    keys.DeriveShardKey(ShardId, epoch, key32);
                    var created = new AesGcm(key32, Constants.EncryptedPageTagBytes);
                    Volatile.Write(ref _cipherHolder, new CipherHolder(epoch, created));
                    return created;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(key32);
                }
            }
        }

        /// <summary>Disposes retired AesGcm instances safely while holding the shard write lock (STOR-02).</summary>
        public void DisposeRetiredCiphersUnderWriteLock()
        {
            lock (CipherSync)
            {
                if (_retiredCiphers is null || _retiredCiphers.Count == 0)
                    return;
                for (int i = 0; i < _retiredCiphers.Count; i++)
                    _retiredCiphers[i].Dispose();
                _retiredCiphers.Clear();
            }
        }

        /// <summary>Updates hot RAM cache atomically without zombie entries or stale Allow downgrades over Block.</summary>
        public void PutHot(HotKey key, CachedVerdictEntry entry, bool allowOverwriteBlock = true)
        {
            lock (_hotSync)
            {
                if (!allowOverwriteBlock &&
                    HotLru.TryGetValue(key, out var existing) &&
                    existing.Directive != ActionDirective.Allow &&
                    entry.Directive == ActionDirective.Allow &&
                    existing.PolicyEpoch == entry.PolicyEpoch)
                {
                    return;
                }

                if (HotLru.TryAdd(key, entry))
                    HotOrder.Enqueue(key);
                else
                    HotLru[key] = entry;

                while (HotLru.Count > HotCapacity && HotOrder.TryDequeue(out var evict))
                    HotLru.TryRemove(evict, out _);
            }
        }

        public void Dispose()
        {
            Lock.EnterWriteLock();
            try
            {
                lock (CipherSync)
                {
                    _cipherHolder?.Cipher.Dispose();
                    _cipherHolder = null;
                    if (_retiredCiphers is not null)
                    {
                        for (int i = 0; i < _retiredCiphers.Count; i++)
                            _retiredCiphers[i].Dispose();
                        _retiredCiphers.Clear();
                    }
                }
                Handle.Dispose();
            }
            finally
            {
                Lock.ExitWriteLock();
                Lock.Dispose();
            }
        }
    }

    private readonly string _directory;
    private readonly bool _enableEncryption;
    private readonly int _hotLruCapacity;
    private readonly int _requestedShardCount;
    private readonly Func<uint> _nowUnixSeconds;
    private CacheKeyHierarchy _keys;
    private bool _hasPersistentKey;
    private readonly List<CacheKeyHierarchy> _retiredKeys = new();
    private readonly TinyLfuSketch _admissionSketch = new();
    private readonly object _metaIoLock = new();
    private readonly ReaderWriterLockSlim _topologyLock = new(LockRecursionPolicy.NoRecursion);

    // RAM-only hot tier used when ActiveQuotaBytes == 0 (0 GB Disabled mode).
    private readonly object _ramOnlySync = new();
    private readonly ConcurrentDictionary<HotKey, CachedVerdictEntry> _ramOnlyMap = new();
    private readonly ConcurrentQueue<HotKey> _ramOnlyOrder = new();

    private static readonly int MetaV2BodyBytes = 20;
    private int _persistedShardCount;
    private long _persistedPagesPerShard;
    private long _activeQuotaBytes;
    private int _shardCount;
    private long _pagesPerShard;
    private ShardState[] _shards = Array.Empty<ShardState>();

    private readonly object _epochLock = new();
    private uint _policyEpoch;
    private long _ramHitCount;
    private long _diskHitCount;
    private long _bloomMissSkipCount;
    private long _tamperDetectedCount;
    private long _aiProtectedEvictionSkipCount;
    private int _disposed;

    public ShardedDiskVerdictStore(
        string directory,
        long maxDiskBytes = Constants.VerdictStoreDefaultMaxDiskBytes,
        int shardCount = Constants.VerdictStoreDefaultShardCount,
        int bloomBytes = Constants.VerdictStoreDefaultBloomBytes,
        int hotLruCapacity = Constants.VerdictStoreDefaultHotLruCapacity,
        Func<uint>? nowUnixSeconds = null,
        bool enableEncryption = true)
    {
        if (string.IsNullOrWhiteSpace(directory))
            throw new ArgumentException("Store directory is required.", nameof(directory));

        _directory = directory;
        _enableEncryption = enableEncryption;
        _hotLruCapacity = Math.Max(64, hotLruCapacity);
        _requestedShardCount = Math.Max(1, shardCount);
        _nowUnixSeconds = nowUnixSeconds ?? (() => (uint)Math.Max(0L, DateTimeOffset.UtcNow.ToUnixTimeSeconds()));

        // In 0 GB (Disabled) mode, create ZERO files and ZERO directories on disk!
        if (maxDiskBytes <= 0)
        {
            _activeQuotaBytes = Constants.VerdictStoreDisabledDiskBytes;
            _keys = new CacheKeyHierarchy(keyDirectory: null);
            _hasPersistentKey = false;
            _policyEpoch = 1u;
            _shardCount = 0;
            _pagesPerShard = 0;
            _shards = Array.Empty<ShardState>();
            return;
        }

        Directory.CreateDirectory(_directory);
        _keys = new CacheKeyHierarchy(keyDirectory: _directory);
        _hasPersistentKey = true;
        _policyEpoch = LoadMetadataEpoch();

        InitializeDiskShardsLocked(maxDiskBytes);
    }

    public uint CurrentPolicyEpoch => Volatile.Read(ref _policyEpoch);
    public long RamHitCount => Volatile.Read(ref _ramHitCount);
    public long DiskHitCount => Volatile.Read(ref _diskHitCount);
    public long BloomMissSkipCount => Volatile.Read(ref _bloomMissSkipCount);
    public long TamperDetectedCount => Volatile.Read(ref _tamperDetectedCount);
    public long AiProtectedEvictionSkipCount => Volatile.Read(ref _aiProtectedEvictionSkipCount);
    public bool IsDiskEnabled => Volatile.Read(ref _activeQuotaBytes) > 0;
    public long ActiveQuotaBytes => Volatile.Read(ref _activeQuotaBytes);
    public bool IsEncryptionEnabled => _enableEncryption;
    internal int ShardCount => Volatile.Read(ref _shardCount);
    internal long PagesPerShard => Volatile.Read(ref _pagesPerShard);

    /// <summary>Computes the keyed HMAC-SHA256-128 blind index safely against concurrent Dispose (STOR-10).</summary>
    public (ulong KeyLo, ulong KeyHi) ComputeBlindKey(VerdictNamespace ns, string canonicalKey)
    {
        if (Volatile.Read(ref _disposed) != 0)
            return (0UL, 0UL);
        try
        {
            return Volatile.Read(ref _keys).ComputeBlindIndex(ns, canonicalKey);
        }
        catch (ObjectDisposedException) when (Volatile.Read(ref _disposed) != 0)
        {
            return (0UL, 0UL);
        }
    }

    /// <summary>
    /// Computes the dynamic effective TTL scaled by the user's 0-20 GB disk allocation and content volatility:
    /// S(Q) = (Q_GB / 2.0)^0.65, TTL_eff = clamp(TTL_base * S(Q)^alpha_vol, 60s, 90d).
    /// </summary>
    public TimeSpan ComputeDynamicTtl(
        TimeSpan baseTtl,
        ComputeCostTier costTier,
        ContentVolatility volatility)
    {
        long quota = Volatile.Read(ref _activeQuotaBytes);
        double quotaGb = quota <= 0 ? 0.5 : Math.Clamp(quota / (1024.0 * 1024.0 * 1024.0), 0.25, 20.0);
        double scaleQ = Math.Pow(quotaGb / Constants.QuotaScaleRefGb, Constants.QuotaScaleExponent);
        double alphaVol = volatility switch
        {
            ContentVolatility.Immutable => Constants.VolatilityElasticityImmutable,
            ContentVolatility.SemiStatic => Constants.VolatilityElasticitySemiStatic,
            _ => Constants.VolatilityElasticityVolatile,
        };

        double multiplier = Math.Pow(scaleQ, alphaVol);
        double scaledSec = baseTtl.TotalSeconds * multiplier;
        double maxSec = costTier >= ComputeCostTier.L4OnnxText
            ? 90.0 * 86400.0
            : (volatility == ContentVolatility.Volatile ? 3600.0 : 30.0 * 86400.0);
        double clamped = Math.Clamp(scaledSec, 60.0, maxSec);
        return TimeSpan.FromSeconds(clamped);
    }

    public void AdvancePolicyEpoch()
    {
        if (Volatile.Read(ref _disposed) != 0)
            return;

        uint next;
        lock (_epochLock)
        {
            try
            {
                _topologyLock.EnterWriteLock();
            }
            catch (ObjectDisposedException) when (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }
            try
            {
                if (Volatile.Read(ref _disposed) != 0)
                    return;

                next = Interlocked.Increment(ref _policyEpoch);
                lock (_ramOnlySync)
                {
                    _ramOnlyMap.Clear();
                    while (_ramOnlyOrder.TryDequeue(out _)) { }
                }

                for (int i = 0; i < _shards.Length; i++)
                {
                    _shards[i].HotLru.Clear();
                    while (_shards[i].HotOrder.TryDequeue(out _)) { }
                    _shards[i].Lock.EnterWriteLock();
                    try
                    {
                        _shards[i].Cuckoo.Clear();
                        _shards[i].ResetEpochPageBitmap(_pagesPerShard);
                        _shards[i].DisposeRetiredCiphersUnderWriteLock();
                    }
                    finally
                    {
                        _shards[i].Lock.ExitWriteLock();
                    }
                }

                if (IsDiskEnabled)
                    SaveMetadataEpoch(next);
            }
            finally
            {
                _topologyLock.ExitWriteLock();
            }
        }
    }

    /// <summary>
    /// Dynamically resizes disk cache allocation online across the scientifically optimal 0 GB .. 20 GB range.
    /// When shrinking (including down to 0 GB), migrates live L4 AI and Block verdicts before retiring shard files.
    /// </summary>
    public void ResizeQuotaBytes(long newMaxDiskBytes)
    {
        if (Volatile.Read(ref _disposed) != 0)
            return;

        long clampedNew = newMaxDiskBytes <= 0
            ? Constants.VerdictStoreDisabledDiskBytes
            : Math.Clamp(newMaxDiskBytes, Constants.VerdictStoreMinDiskBytes, Constants.VerdictStoreMaxDiskBytesCap);

        try
        {
            _topologyLock.EnterWriteLock();
        }
        catch (ObjectDisposedException) when (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }
        try
        {
            if (Volatile.Read(ref _disposed) != 0 || clampedNew == _activeQuotaBytes)
                return;

            // Harvest live high-value verdicts (L4 AI + Block) from existing shards before topology change.
            var protectedVerdicts = new List<CachedVerdictEntry>();
            uint epoch = Volatile.Read(ref _policyEpoch);
            uint now = _nowUnixSeconds();

            if (_shards.Length > 0)
            {
                HarvestProtectedVerdictsLocked(protectedVerdicts, epoch, now);
                // STOR-03 / SCR-20261226-17 (MED-78): Always delete or truncate retired shard files on topology change
                // so shrunk quotas reclaim disk space and new (shardIdx, pageIdx) mappings never read stale pages.
                for (int i = 0; i < _shards.Length; i++)
                {
                    string oldPath = _shards[i].FilePath;
                    _shards[i].Dispose();
                    try { File.Delete(oldPath); }
                    catch (Exception)
                    {
                        try { using var _ = new FileStream(oldPath, FileMode.Truncate, FileAccess.Write, FileShare.ReadWrite); }
                        catch (Exception ex)
            {
                // LOW-34 (SCR-20261226-22): Surface metadata epoch persistence failures instead of silently swallowing.
                Interlocked.Increment(ref _tamperDetectedCount);
                System.Diagnostics.Trace.TraceWarning($"ShardedDiskVerdictStore.SaveMetadataEpoch failed: {ex.Message}");
            }
                    }
                }
                _shards = Array.Empty<ShardState>();
            }

            if (clampedNew == 0)
            {
                _activeQuotaBytes = 0;
                _shardCount = 0;
                _pagesPerShard = 0;
                // Promote harvested L4 AI / Block entries into RAM-only tier so zero AI work is lost!
                for (int i = 0; i < protectedVerdicts.Count; i++)
                {
                    var e = protectedVerdicts[i];
                    PutRamOnly(new HotKey(e.VerdictNamespace, e.KeyHash64, e.SecondaryHash64), e);
                }
                return;
            }

            Directory.CreateDirectory(_directory);

            // SCR-20261222-08 / HIGH-59 (What/How/Why):
            // - What: Upgrade ephemeral 0 GB CacheKeyHierarchy to a persistent _directory-backed key on live resize > 0.
            // - How: Under _topologyLock write lock, creates CacheKeyHierarchy(_directory), swaps _keys atomically,
            //   retires the ephemeral key for safe Dispose, clears ephemeral RAM-only entries, and synchronizes metadata epoch.
            // - Why: Prevents shards written after 0 GB -> ResizeQuotaBytes(>0) from failing AES-GCM authentication on restart.
            if (!_hasPersistentKey)
            {
                var persistentKeys = new CacheKeyHierarchy(keyDirectory: _directory);
                var oldKeys = Interlocked.Exchange(ref _keys, persistentKeys);
                _retiredKeys.Add(oldKeys);
                _hasPersistentKey = true;

                lock (_ramOnlySync)
                {
                    _ramOnlyMap.Clear();
                    while (_ramOnlyOrder.TryDequeue(out _)) { }
                }

                uint loadedEpoch = LoadMetadataEpoch();
                Volatile.Write(ref _policyEpoch, loadedEpoch);
                SaveMetadataEpoch(loadedEpoch);
            }
            else if (_activeQuotaBytes == 0)
            {
                // SCR-20261222-08 / HIGH-59 Round-2 (FINDING-R1): When toggling Positive -> 0 GB -> Positive,
                // _hasPersistentKey is already true; harvest live RAM-only entries back into protectedVerdicts
                // and clear _ramOnlyMap so zero live verdicts are lost and zero stale RAM entries remain.
                lock (_ramOnlySync)
                {
                    foreach (var kv in _ramOnlyMap)
                    {
                        var e = kv.Value;
                        if (e.TtlExpiryUnix > now && e.PolicyEpoch == epoch)
                            protectedVerdicts.Add(e);
                    }
                    _ramOnlyMap.Clear();
                    while (_ramOnlyOrder.TryDequeue(out _)) { }
                }
            }

            InitializeDiskShardsLocked(clampedNew);
            // SCR-20261226-17 (MED-78): Persist updated (ShardCount, PagesPerShard) topology in store_meta.mgdb.
            SaveMetadataEpoch(Volatile.Read(ref _policyEpoch));

            // Re-insert harvested L4 AI / Block verdicts into the resized encrypted topology.
            for (int i = 0; i < protectedVerdicts.Count; i++)
            {
                var e = protectedVerdicts[i];
                if (e.TtlExpiryUnix <= now) continue;
                TimeSpan remaining = TimeSpan.FromSeconds(e.TtlExpiryUnix - now);
                WriteEntryToShardLocked(e, remaining);
            }
        }
        finally
        {
            _topologyLock.ExitWriteLock();
        }
    }

    public bool TryGet(
        VerdictNamespace ns,
        ulong keyHash64,
        byte activeIntensity,
        out CachedVerdictEntry entry,
        ulong secondaryHash64 = 0)
    {
        entry = default;
        if (Volatile.Read(ref _disposed) != 0)
            return false;

        uint now = _nowUnixSeconds();
        var hotKey = new HotKey(ns, keyHash64, secondaryHash64);

        // 0 GB (RAM-Only) fast-path.
        if (Volatile.Read(ref _activeQuotaBytes) == 0)
        {
            uint ramEpoch = Volatile.Read(ref _policyEpoch);
            if (_ramOnlyMap.TryGetValue(hotKey, out var ramOnly) &&
                ramOnly.IsLive(ramEpoch, now) &&
                ramOnly.IsValidForIntensity(activeIntensity))
            {
                Interlocked.Increment(ref _ramHitCount);
                entry = ramOnly;
                return true;
            }

            Interlocked.Increment(ref _bloomMissSkipCount);
            return false;
        }

        try
        {
            _topologyLock.EnterReadLock();
        }
        catch (ObjectDisposedException) when (Volatile.Read(ref _disposed) != 0)
        {
            return false;
        }
        try
        {
            if (Volatile.Read(ref _disposed) != 0 || _shards.Length == 0)
                return false;

            uint epoch = Volatile.Read(ref _policyEpoch);

            ulong composite = ComputeCompositeKey(ns, keyHash64, secondaryHash64);
            int shardIdx = (int)(composite & (ulong)(_shardCount - 1));
            var shard = _shards[shardIdx];

            // 1. Hot RAM LRU fast-path (< 200 ns, 0 disk I/O).
            if (shard.HotLru.TryGetValue(hotKey, out var ramEntry) &&
                ramEntry.IsLive(epoch, now) &&
                ramEntry.IsValidForIntensity(activeIntensity))
            {
                Interlocked.Increment(ref _ramHitCount);
                entry = ramEntry;
                return true;
            }

            // 2. Per-Shard Cuckoo Filter miss shield (< 100 ns, 0 disk I/O, 0 ArrayPool rent on miss - STOR-27!).
            long pageIdx = (long)((composite >> 16) % (ulong)_pagesPerShard);
            long pageOffset = pageIdx * Constants.VerdictPageSizeBytes;

            byte[]? pageBuf = null;
            byte[]? plainBuf = null;
            try
            {
                int bytesRead;
                shard.Lock.EnterReadLock();
                try
                {
                    if (Volatile.Read(ref _disposed) != 0)
                        return false;

                    if (!shard.Cuckoo.MayContain(composite))
                    {
                        Interlocked.Increment(ref _bloomMissSkipCount);
                        return false;
                    }

                    if (pageIdx >= shard.AllocatedPages || !shard.IsPageWrittenInCurrentEpoch(pageIdx))
                        return false;

                    pageBuf = ArrayPool<byte>.Shared.Rent(Constants.VerdictPageSizeBytes);
                    bytesRead = RandomAccess.Read(shard.Handle, pageBuf.AsSpan(0, Constants.VerdictPageSizeBytes), pageOffset);
                }
                finally
                {
                    shard.Lock.ExitReadLock();
                }

                if (bytesRead < Constants.VerdictPageSizeBytes)
                    return false;

                ReadOnlySpan<byte> payloadSpan;
                int slotLimit;
                if (_enableEncryption)
                {
                    plainBuf = ArrayPool<byte>.Shared.Rent(Constants.EncryptedPageCiphertextBytes);
                    if (!TryDecryptPage(shard, pageBuf.AsSpan(0, Constants.VerdictPageSizeBytes), (uint)pageIdx, epoch, plainBuf.AsSpan(0, Constants.EncryptedPageCiphertextBytes)))
                        return false;

                    payloadSpan = plainBuf.AsSpan(0, Constants.EncryptedPageCiphertextBytes);
                    slotLimit = Constants.EncryptedPageSlotsPerPage;
                }
                else
                {
                    if (BinaryPrimitives.ReadUInt32LittleEndian(pageBuf.AsSpan(0, 4)) != Constants.VerdictPageMagic)
                        return false;
                    payloadSpan = pageBuf.AsSpan(0, Constants.VerdictPageSizeBytes);
                    slotLimit = Constants.VerdictSlotsPerPage;
                }

                int headerBytes = _enableEncryption ? Constants.EncryptedPageHeaderBytes : Constants.VerdictPageHeaderBytes;
                for (int s = 0; s < slotLimit; s++)
                {
                    int slotOff = headerBytes + s * Constants.VerdictSlotSizeBytes;
                    if (!CachedVerdictEntry.TryRead(payloadSpan.Slice(slotOff, Constants.VerdictSlotSizeBytes), out var candidate))
                        continue;

                    if (candidate.VerdictNamespace == ns &&
                        candidate.KeyHash64 == keyHash64 &&
                        candidate.SecondaryHash64 == secondaryHash64 &&
                        candidate.IsLive(epoch, now) &&
                        candidate.IsValidForIntensity(activeIntensity))
                    {
                        Interlocked.Increment(ref _diskHitCount);
                        shard.PutHot(hotKey, candidate, allowOverwriteBlock: false);
                        entry = candidate;
                        return true;
                    }
                }

                return false;
            }
            finally
            {
                if (pageBuf is not null)
                    ArrayPool<byte>.Shared.Return(pageBuf);
                if (plainBuf is not null)
                    ArrayPool<byte>.Shared.Return(plainBuf, clearArray: true);
            }
        }
        finally
        {
            _topologyLock.ExitReadLock();
        }
    }

    public void Put(
        VerdictNamespace ns,
        ulong keyHash64,
        ActionDirective verdict,
        byte intensityBucket,
        TimeSpan ttl,
        ulong secondaryHash64 = 0)
    {
        if (Volatile.Read(ref _disposed) != 0)
            return;

        uint epoch = Volatile.Read(ref _policyEpoch);
        uint now = _nowUnixSeconds();
        uint ttlSeconds = (uint)Math.Clamp((long)Math.Ceiling(ttl.TotalSeconds), 1L, 365L * 86400L * 10L);
        uint expiry = (uint)Math.Min((ulong)uint.MaxValue, (ulong)now + ttlSeconds);

        var newEntry = CachedVerdictEntry.Create(
            keyHash64: keyHash64,
            ns: ns,
            verdict: verdict,
            intensityBucket: intensityBucket,
            policyEpoch: epoch,
            ttlExpiryUnix: expiry,
            secondaryHash64: secondaryHash64);

        WriteEntry(newEntry, ttl);
    }

    public void PutCostAware(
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
        if (Volatile.Read(ref _disposed) != 0)
            return;

        uint epoch = Volatile.Read(ref _policyEpoch);
        uint now = _nowUnixSeconds();
        TimeSpan baseTtl = baseTtlOverride ?? SelectBaseTtl(costTier, volatility, verdict, isGraylist);
        TimeSpan effTtl = ComputeDynamicTtl(baseTtl, costTier, volatility);
        uint ttlSeconds = (uint)Math.Clamp((long)Math.Ceiling(effTtl.TotalSeconds), 1L, 365L * 86400L * 10L);
        uint expiry = (uint)Math.Min((ulong)uint.MaxValue, (ulong)now + ttlSeconds);

        var newEntry = CachedVerdictEntry.CreateCostAware(
            keyHash64: keyHash64,
            ns: ns,
            verdict: verdict,
            intensityBucket: intensityBucket,
            policyEpoch: epoch,
            ttlExpiryUnix: expiry,
            costTier: costTier,
            isGraylist: isGraylist,
            secondaryHash64: secondaryHash64,
            riskScore: riskScore);

        ulong composite = ComputeCompositeKey(ns, keyHash64, secondaryHash64);

        // W-TinyLFU RAM Admission Gate:
        // - L1 DNS stays RAM-only (recomputing BinaryFuse16 in <1us beats SSD I/O).
        // - L4 ONNX AI, PinnedRule, and any Block verdict bypass probation straight to SSD!
        // - Cheap L2/L3 Allow verdicts require 2 hits before writing to SSD (minimizes SSD TBW).
        if (costTier == ComputeCostTier.L1Dns)
        {
            PutRamOrShardHot(new HotKey(ns, keyHash64, secondaryHash64), composite, newEntry);
            return;
        }

        if (verdict == ActionDirective.Allow && costTier <= ComputeCostTier.L3PixelVideo)
        {
            int freq = _admissionSketch.IncrementAndEstimate(composite);
            bool bypassForLargeQuota = costTier == ComputeCostTier.L3PixelVideo
                && Volatile.Read(ref _activeQuotaBytes) >= Constants.VerdictStoreDefaultMaxDiskBytes;
            if (freq < 2 && !bypassForLargeQuota)
            {
                PutRamOrShardHot(new HotKey(ns, keyHash64, secondaryHash64), composite, newEntry);
                return;
            }
        }

        WriteEntry(newEntry, effTtl);
    }

    /// <summary>Flushes shard handles and authenticated epoch metadata to disk (STOR-04).</summary>
    public void Flush()
    {
        if (Volatile.Read(ref _disposed) != 0 || !IsDiskEnabled)
            return;

        try
        {
            _topologyLock.EnterReadLock();
        }
        catch (ObjectDisposedException) when (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }
        try
        {
            for (int i = 0; i < _shards.Length; i++)
            {
                try { RandomAccess.FlushToDisk(_shards[i].Handle); } catch (Exception) { }
            }
        }
        finally
        {
            _topologyLock.ExitReadLock();
        }

        SaveMetadataEpoch(Volatile.Read(ref _policyEpoch));
        TryClearDirtyFlag();
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        _topologyLock.EnterWriteLock();
        try
        {
            if (_activeQuotaBytes > 0)
            {
                for (int i = 0; i < _shards.Length; i++)
                {
                    try { RandomAccess.FlushToDisk(_shards[i].Handle); } catch (Exception) { }
                }
                SaveMetadataEpoch(Volatile.Read(ref _policyEpoch));
                TryClearDirtyFlag();
            }

            for (int i = 0; i < _shards.Length; i++)
                _shards[i].Dispose();

            _shards = Array.Empty<ShardState>();
        }
        finally
        {
            _topologyLock.ExitWriteLock();
            _topologyLock.Dispose();
            _keys.Dispose();
            for (int i = 0; i < _retiredKeys.Count; i++)
                _retiredKeys[i].Dispose();
            _retiredKeys.Clear();
        }
    }

    /// <summary>Computes a 64-bit XxHash64 of raw bytes for NS-2 AssetHash lookups.</summary>
    public static ulong HashAssetBytes(ReadOnlySpan<byte> bytes) => XxHash64.HashToUInt64(bytes);

    /// <summary>Computes a 64-bit XxHash64 of a UTF-8 string key.</summary>
    public static ulong HashStringKey(string key)
    {
        if (string.IsNullOrEmpty(key))
            return 0UL;

        int maxBytes = System.Text.Encoding.UTF8.GetMaxByteCount(key.Length);
        if (maxBytes <= 512)
        {
            Span<byte> buf = stackalloc byte[maxBytes];
            int written = System.Text.Encoding.UTF8.GetBytes(key, buf);
            return XxHash64.HashToUInt64(buf[..written]);
        }

        byte[] rented = ArrayPool<byte>.Shared.Rent(maxBytes);
        try
        {
            int written = System.Text.Encoding.UTF8.GetBytes(key, rented);
            return XxHash64.HashToUInt64(rented.AsSpan(0, written));
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private void InitializeDiskShardsLocked(long requestedDiskBytes)
    {
        long clampedDisk = Math.Clamp(requestedDiskBytes, Constants.VerdictStoreMinDiskBytes, Constants.VerdictStoreMaxDiskBytesCap);
        _activeQuotaBytes = clampedDisk;

        int maxShardsForBudget = (int)Math.Min(Constants.VerdictStoreDefaultShardCount, clampedDisk / Constants.VerdictPageSizeBytes);
        int requested = Math.Clamp(_requestedShardCount, 1, Math.Max(1, maxShardsForBudget));
        int pow2Shards = 1;
        while ((pow2Shards << 1) <= requested)
            pow2Shards <<= 1;
        _shardCount = pow2Shards;

        long totalPages = clampedDisk / Constants.VerdictPageSizeBytes;
        _pagesPerShard = Math.Max(1L, totalPages / _shardCount);

        int perShardHot = Math.Max(16, _hotLruCapacity / _shardCount);
        long entriesPerShard = _pagesPerShard * Constants.EncryptedPageSlotsPerPage;
        int perShardCuckooCap = (int)Math.Clamp(entriesPerShard, 256L, 2_097_152L);

        // SCR-20261226-17 (MED-78): Detect disk topology changes (quota / shardCount / pagesPerShard)
        // between restarts, harvest live protected entries under the old geometry, clear stale shard
        // files, and re-insert cleanly under the new geometry.
        bool topologyChanged = false;
        long maxShardBytes = _pagesPerShard * Constants.VerdictPageSizeBytes;
        try
        {
            if (Directory.Exists(_directory))
            {
                if (_persistedShardCount > 0 && _persistedPagesPerShard > 0 &&
                    (_persistedShardCount != _shardCount || _persistedPagesPerShard != _pagesPerShard))
                {
                    topologyChanged = true;
                }
                else
                {
                    foreach (var existingFile in Directory.EnumerateFiles(_directory, "verdict_shard_*.mgdb"))
                    {
                        var fileName = Path.GetFileNameWithoutExtension(existingFile);
                        if (fileName.Length > 14 &&
                            int.TryParse(fileName[14..], out int idx) &&
                            idx >= _shardCount)
                        {
                            topologyChanged = true;
                            break;
                        }
                        if (new FileInfo(existingFile).Length > maxShardBytes)
                        {
                            topologyChanged = true;
                            break;
                        }
                    }
                }
            }
        }
        catch (Exception) { }

        List<CachedVerdictEntry>? migratedVerdicts = null;
        uint epoch = Volatile.Read(ref _policyEpoch);
        uint now = _nowUnixSeconds();
        if (topologyChanged)
        {
            if (_persistedShardCount > 0 && _persistedPagesPerShard > 0)
            {
                migratedVerdicts = new List<CachedVerdictEntry>();
                int oldShardCount = _persistedShardCount;
                long oldPagesPerShard = _persistedPagesPerShard;
                var tempShards = new List<ShardState>(oldShardCount);
                try
                {
                    for (int i = 0; i < oldShardCount; i++)
                    {
                        string oldPath = Path.Combine(_directory, $"verdict_shard_{i:D2}.mgdb");
                        if (!File.Exists(oldPath)) continue;
                        var h = File.OpenHandle(oldPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, FileOptions.RandomAccess);
                        long oldPages = RandomAccess.GetLength(h) / Constants.VerdictPageSizeBytes;
                        tempShards.Add(new ShardState((ushort)i, oldPath, h, 16, oldPages, 256));
                    }

                    int savedShardCount = _shardCount;
                    long savedPagesPerShard = _pagesPerShard;
                    _shards = tempShards.ToArray();
                    _pagesPerShard = oldPagesPerShard;
                    try
                    {
                        HarvestProtectedVerdictsLocked(migratedVerdicts, epoch, now);
                    }
                    finally
                    {
                        _shardCount = savedShardCount;
                        _pagesPerShard = savedPagesPerShard;
                        _shards = Array.Empty<ShardState>();
                    }
                }
                catch (Exception ex)
            {
                // LOW-34 (SCR-20261226-22): Surface metadata epoch persistence failures instead of silently swallowing.
                Interlocked.Increment(ref _tamperDetectedCount);
                System.Diagnostics.Trace.TraceWarning($"ShardedDiskVerdictStore.SaveMetadataEpoch failed: {ex.Message}");
            }
                finally
                {
                    for (int i = 0; i < tempShards.Count; i++)
                        tempShards[i].Dispose();
                }
            }

            WipeExistingShardFilesBestEffort();
        }

        _shards = new ShardState[_shardCount];
        for (int i = 0; i < _shardCount; i++)
        {
            string shardPath = Path.Combine(_directory, $"verdict_shard_{i:D2}.mgdb");
            var handle = File.OpenHandle(
                shardPath,
                topologyChanged ? FileMode.Create : FileMode.OpenOrCreate,
                FileAccess.ReadWrite,
                FileShare.Read,
                FileOptions.RandomAccess);
            long existingLen = RandomAccess.GetLength(handle);
            long existingPages = existingLen / Constants.VerdictPageSizeBytes;
            _shards[i] = new ShardState((ushort)i, shardPath, handle, perShardHot, existingPages, perShardCuckooCap);
        }

        // STOR-04 / MED-78: Persist authenticated epoch + topology metadata on first boot, legacy upgrade, or migration.
        if (topologyChanged || _persistedShardCount == 0 || !File.Exists(Path.Combine(_directory, "store_meta.mgdb")))
            SaveMetadataEpoch(epoch);

        if (migratedVerdicts is { Count: > 0 })
        {
            for (int i = 0; i < migratedVerdicts.Count; i++)
            {
                var entry = migratedVerdicts[i];
                var ttl = entry.TtlExpiryUnix > now
                    ? TimeSpan.FromSeconds(entry.TtlExpiryUnix - now)
                    : TimeSpan.FromMinutes(1);
                WriteEntryToShardLocked(entry, ttl);
            }
        }
        else
        {
            // Rebuild Per-Shard Cuckoo Filters from existing on-disk pages (crash-safe: 0 False Negatives!).
            RebuildCuckooFiltersFromExistingShardsLocked();
        }
    }

    private void WriteEntry(CachedVerdictEntry newEntry, TimeSpan ttl)
    {
        var hotKey = new HotKey(newEntry.VerdictNamespace, newEntry.KeyHash64, newEntry.SecondaryHash64);
        if (Volatile.Read(ref _activeQuotaBytes) == 0)
        {
            PutRamOnly(hotKey, newEntry);
            return;
        }

        try
        {
            _topologyLock.EnterReadLock();
        }
        catch (ObjectDisposedException) when (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }
        try
        {
            if (Volatile.Read(ref _disposed) != 0 || _shards.Length == 0)
                return;
            WriteEntryToShardLocked(newEntry, ttl);
        }
        finally
        {
            _topologyLock.ExitReadLock();
        }
    }

    private void WriteEntryToShardLocked(CachedVerdictEntry newEntry, TimeSpan _)
    {
        uint now = _nowUnixSeconds();
        ulong composite = ComputeCompositeKey(newEntry.VerdictNamespace, newEntry.KeyHash64, newEntry.SecondaryHash64);
        int shardIdx = (int)(composite & (ulong)(_shardCount - 1));
        long pageIdx = (long)((composite >> 16) % (ulong)_pagesPerShard);
        long pageOffset = pageIdx * Constants.VerdictPageSizeBytes;

        var shard = _shards[shardIdx];
        byte[] pageBuf = ArrayPool<byte>.Shared.Rent(Constants.VerdictPageSizeBytes);
        byte[] plainBuf = ArrayPool<byte>.Shared.Rent(Constants.EncryptedPageCiphertextBytes);
        try
        {
            shard.Lock.EnterWriteLock();
            try
            {
                if (Volatile.Read(ref _disposed) != 0)
                    return;

                uint epoch = Volatile.Read(ref _policyEpoch);
                if (newEntry.PolicyEpoch != 0 && newEntry.PolicyEpoch != epoch)
                    return;

                Span<byte> diskSpan = pageBuf.AsSpan(0, Constants.VerdictPageSizeBytes);
                Span<byte> workSpan = _enableEncryption
                    ? plainBuf.AsSpan(0, Constants.EncryptedPageCiphertextBytes)
                    : diskSpan;
                int slotCount = _enableEncryption ? Constants.EncryptedPageSlotsPerPage : Constants.VerdictSlotsPerPage;
                int headerBytes = _enableEncryption ? Constants.EncryptedPageHeaderBytes : Constants.VerdictPageHeaderBytes;

                bool hasExistingPage = false;
                if (pageIdx < shard.AllocatedPages && shard.IsPageWrittenInCurrentEpoch(pageIdx))
                {
                    int read = RandomAccess.Read(shard.Handle, diskSpan, pageOffset);
                    if (read == Constants.VerdictPageSizeBytes)
                    {
                        hasExistingPage = _enableEncryption
                            ? TryDecryptPageLocked(shard, diskSpan, (uint)pageIdx, epoch, workSpan)
                            : BinaryPrimitives.ReadUInt32LittleEndian(diskSpan[0..4]) == Constants.VerdictPageMagic;
                    }
                }

                if (!hasExistingPage)
                {
                    workSpan.Clear();
                    BinaryPrimitives.WriteUInt32LittleEndian(workSpan[0..4], _enableEncryption ? Constants.EncryptedPageMagic : Constants.VerdictPageMagic);
                }

                int targetSlot = -1;
                int firstFreeOrStaleSlot = -1;
                ulong? staleSlotComposite = null;
                byte clockHand = workSpan[6];
                int activeCount = 0;
                ulong? evictedComposite = null;

                for (int s = 0; s < slotCount; s++)
                {
                    int slotOff = headerBytes + s * Constants.VerdictSlotSizeBytes;
                    if (!CachedVerdictEntry.TryRead(workSpan.Slice(slotOff, Constants.VerdictSlotSizeBytes), out var existing))
                    {
                        if (firstFreeOrStaleSlot < 0)
                        {
                            firstFreeOrStaleSlot = s;
                            staleSlotComposite = null;
                        }
                        continue;
                    }

                    if (!existing.IsLive(epoch, now))
                    {
                        if (firstFreeOrStaleSlot < 0)
                        {
                            firstFreeOrStaleSlot = s;
                            // SCR-20261226-17 (MED-74): Only delete from Cuckoo if the stale slot belonged to
                            // the current epoch (and was therefore indexed during RebuildCuckooFiltersFromExistingShardsLocked).
                            staleSlotComposite = existing.PolicyEpoch == epoch
                                ? ComputeCompositeKey(existing.VerdictNamespace, existing.KeyHash64, existing.SecondaryHash64)
                                : null;
                        }
                        continue;
                    }

                    activeCount++;

                    if (existing.VerdictNamespace == newEntry.VerdictNamespace &&
                        existing.KeyHash64 == newEntry.KeyHash64 &&
                        existing.SecondaryHash64 == newEntry.SecondaryHash64)
                    {
                        targetSlot = s;
                    }
                }

                bool isNewKey = targetSlot < 0;
                if (isNewKey)
                {
                    if (firstFreeOrStaleSlot >= 0)
                    {
                        targetSlot = firstFreeOrStaleSlot;
                        if (staleSlotComposite.HasValue)
                            evictedComposite = staleSlotComposite;
                        activeCount = Math.Min(slotCount, activeCount + 1);
                    }
                    else
                    {
                        // Cost-Weighted CLOCK + Hyperbolic AI-Cost-Aware Eviction!
                        targetSlot = SelectAiCostAwareEvictionSlot(workSpan, headerBytes, slotCount, now, ref clockHand, out evictedComposite);
                    }
                }

                int writeOff = headerBytes + targetSlot * Constants.VerdictSlotSizeBytes;
                newEntry.WriteTo(workSpan.Slice(writeOff, Constants.VerdictSlotSizeBytes));

                BinaryPrimitives.WriteUInt32LittleEndian(workSpan[0..4], _enableEncryption ? Constants.EncryptedPageMagic : Constants.VerdictPageMagic);
                BinaryPrimitives.WriteUInt16LittleEndian(workSpan[4..6], (ushort)activeCount);
                workSpan[6] = clockHand;

                if (_enableEncryption)
                {
                    EncryptPageLocked(shard, workSpan, (uint)pageIdx, epoch, diskSpan);
                }

                RandomAccess.Write(shard.Handle, diskSpan, pageOffset);
                shard.MarkPageWrittenInCurrentEpoch(pageIdx);
                if (pageIdx + 1 > shard.AllocatedPages)
                    shard.AllocatedPages = pageIdx + 1;

                if (evictedComposite.HasValue)
                    shard.Cuckoo.Delete(evictedComposite.Value);
                if (isNewKey)
                    shard.Cuckoo.Add(composite);

                shard.PutHot(new HotKey(newEntry.VerdictNamespace, newEntry.KeyHash64, newEntry.SecondaryHash64), newEntry, allowOverwriteBlock: true);
            }
            finally
            {
                shard.Lock.ExitWriteLock();
            }
        }
        finally
        {
            // LOW-37 (SCR-20261226-22): Zero pageBuf on return to ArrayPool.
            ArrayPool<byte>.Shared.Return(pageBuf, clearArray: true);
            ArrayPool<byte>.Shared.Return(plainBuf, clearArray: true);
        }
    }

    private void EncryptPageLocked(
        ShardState shard,
        ReadOnlySpan<byte> plaintext4064,
        uint pageIdx,
        uint policyEpoch,
        Span<byte> diskPage4096)
    {
        var (noncePrefix, writeCounter) = shard.NextNoncePartsLocked();
        // 4B plaintext prefix: Magic (2B) + Version (1B) + Flags (1B)
        diskPage4096[0] = (byte)'M';
        diskPage4096[1] = (byte)'G';
        diskPage4096[2] = Constants.EncryptedPageFormatVersion;
        diskPage4096[3] = 1; // Active flag

        // STOR-01: 12B CSPRNG session prefix (8B) || monotonic counter (4B) -> zero nonce reuse across restarts/resizes.
        Span<byte> nonce12 = diskPage4096.Slice(Constants.EncryptedPagePrefixBytes, Constants.EncryptedPageNonceBytes);
        BinaryPrimitives.WriteUInt64LittleEndian(nonce12[0..8], noncePrefix);
        BinaryPrimitives.WriteUInt32LittleEndian(nonce12[8..12], writeCounter);
        ulong aadSeq = BinaryPrimitives.ReadUInt64LittleEndian(nonce12[4..12]);

        Span<byte> tag16 = diskPage4096.Slice(Constants.EncryptedPagePrefixBytes + Constants.EncryptedPageNonceBytes, Constants.EncryptedPageTagBytes);
        Span<byte> cipher4064 = diskPage4096.Slice(Constants.EncryptedPageEnvelopeBytes, Constants.EncryptedPageCiphertextBytes);

        Span<byte> aad24 = stackalloc byte[Constants.EncryptedPageAadBytes];
        BuildAad24(diskPage4096[2], diskPage4096[3], shard.ShardId, pageIdx, policyEpoch, aadSeq, aad24);

        var cipher = shard.GetOrCreateCipherLocked(_keys, policyEpoch);
        cipher.Encrypt(nonce12, plaintext4064, cipher4064, tag16, aad24);
    }

    private bool TryDecryptPage(
        ShardState shard,
        ReadOnlySpan<byte> diskPage4096,
        uint pageIdx,
        uint policyEpoch,
        Span<byte> plaintext4064)
    {
        shard.Lock.EnterReadLock();
        try
        {
            if (Volatile.Read(ref _disposed) != 0)
                return false;
            return TryDecryptPageLocked(shard, diskPage4096, pageIdx, policyEpoch, plaintext4064);
        }
        finally
        {
            shard.Lock.ExitReadLock();
        }
    }

    private bool TryDecryptPageLocked(
        ShardState shard,
        ReadOnlySpan<byte> diskPage4096,
        uint pageIdx,
        uint policyEpoch,
        Span<byte> plaintext4064)
    {
        if (diskPage4096[0] != (byte)'M' ||
            diskPage4096[1] != (byte)'G' ||
            diskPage4096[2] != Constants.EncryptedPageFormatVersion)
        {
            return false;
        }

        ReadOnlySpan<byte> nonce12 = diskPage4096.Slice(Constants.EncryptedPagePrefixBytes, Constants.EncryptedPageNonceBytes);
        ReadOnlySpan<byte> tag16 = diskPage4096.Slice(Constants.EncryptedPagePrefixBytes + Constants.EncryptedPageNonceBytes, Constants.EncryptedPageTagBytes);
        ReadOnlySpan<byte> cipher4064 = diskPage4096.Slice(Constants.EncryptedPageEnvelopeBytes, Constants.EncryptedPageCiphertextBytes);
        ulong writeSeq = BinaryPrimitives.ReadUInt64LittleEndian(nonce12[4..12]);

        Span<byte> aad24 = stackalloc byte[Constants.EncryptedPageAadBytes];
        BuildAad24(diskPage4096[2], diskPage4096[3], shard.ShardId, pageIdx, policyEpoch, writeSeq, aad24);

        try
        {
            var aes = shard.GetOrCreateCipherLocked(_keys, policyEpoch);
            aes.Decrypt(nonce12, cipher4064, tag16, plaintext4064, aad24);
            return true;
        }
        catch (CryptographicException)
        {
            Interlocked.Increment(ref _tamperDetectedCount);
            return false;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void BuildAad24(
        byte version,
        byte flags,
        ushort shardId,
        uint pageIdx,
        uint policyEpoch,
        ulong writeSeq,
        Span<byte> aad24)
    {
        aad24[0] = version;
        aad24[1] = flags;
        BinaryPrimitives.WriteUInt16LittleEndian(aad24[2..4], shardId);
        BinaryPrimitives.WriteUInt32LittleEndian(aad24[4..8], pageIdx);
        BinaryPrimitives.WriteUInt64LittleEndian(aad24[8..16], policyEpoch);
        BinaryPrimitives.WriteUInt64LittleEndian(aad24[16..24], writeSeq);
    }

    /// <summary>
    /// Cost-Weighted CLOCK + Hyperbolic AI-Cost-Aware Eviction over the 126 slots of a 4 KB page (&lt;300 ns).
    /// Protects L4 ONNX AI verdicts (W_cost=16.0, credit=15) and Block verdicts (W_risk=1.5) from eviction by cheap L2 Allow entries.
    /// </summary>
    private int SelectAiCostAwareEvictionSlot(
        Span<byte> pageSpan,
        int headerBytes,
        int slotCount,
        uint nowUnix,
        ref byte clockHand,
        out ulong? evictedComposite)
    {
        evictedComposite = null;
        int start = clockHand % slotCount;
        int bestVictimIdx = start;
        double lowestRetentionScore = double.MaxValue;
        ulong bestVictimComposite = 0UL;

        for (int step = 0; step < slotCount; step++)
        {
            int idx = (start + step) % slotCount;
            int off = headerBytes + idx * Constants.VerdictSlotSizeBytes;
            if (!CachedVerdictEntry.TryRead(pageSpan.Slice(off, Constants.VerdictSlotSizeBytes), out var e))
            {
                clockHand = (byte)((idx + 1) % slotCount);
                return idx;
            }

            // Compute Hyperbolic AI-Cost-Aware Retention Score R(e, t).
            double wCost = e.IsHighCostAi
                ? Constants.ComputeCostWeightL4Ai
                : (e.ClockCredit >= Constants.ClockCreditL3Pixel
                    ? Constants.ComputeCostWeightL3Pixel
                    : Constants.ComputeCostWeightL2Dom);
            double wRisk = e.IsGraylist
                ? Constants.RiskWeightGraylist
                : (e.Directive == ActionDirective.Allow ? Constants.RiskWeightAllow : Constants.RiskWeightBlock);
            double creditFactor = 1.0 + e.ClockCredit * 0.5;
            double remainingSec = e.TtlExpiryUnix > nowUnix ? (e.TtlExpiryUnix - nowUnix) : 0.0;
            double freshnessFactor = Math.Sqrt(Math.Min(1.0, remainingSec / 86400.0 + 0.05));
            double score = wCost * wRisk * creditFactor * freshnessFactor;

            // Cost-Weighted CLOCK decrement: preserve HighCostAi entries by decrementing their credit slowly.
            if (e.ClockCredit > 0)
            {
                byte dec = e.IsHighCostAi ? (byte)1 : (byte)2;
                byte nextCredit = e.ClockCredit > dec ? (byte)(e.ClockCredit - dec) : (byte)0;
                if (e.IsHighCostAi)
                    Interlocked.Increment(ref _aiProtectedEvictionSkipCount);
                var updated = e.WithClockCredit(nextCredit);
                updated.WriteTo(pageSpan.Slice(off, Constants.VerdictSlotSizeBytes));
            }

            if (score < lowestRetentionScore)
            {
                lowestRetentionScore = score;
                bestVictimIdx = idx;
                bestVictimComposite = ComputeCompositeKey(e.VerdictNamespace, e.KeyHash64, e.SecondaryHash64);
            }
        }

        evictedComposite = bestVictimComposite;
        clockHand = (byte)((bestVictimIdx + 1) % slotCount);
        return bestVictimIdx;
    }

    private void RebuildCuckooFiltersFromExistingShardsLocked()
    {
        uint epoch = Volatile.Read(ref _policyEpoch);
        uint now = _nowUnixSeconds();
        byte[] pageBuf = ArrayPool<byte>.Shared.Rent(Constants.VerdictPageSizeBytes);
        byte[] plainBuf = ArrayPool<byte>.Shared.Rent(Constants.EncryptedPageCiphertextBytes);
        try
        {
            for (int i = 0; i < _shards.Length; i++)
            {
                var shard = _shards[i];
                shard.Cuckoo.Clear();
                long pages = Math.Min(shard.AllocatedPages, _pagesPerShard);
                for (long p = 0; p < pages; p++)
                {
                    if (!shard.IsPageWrittenInCurrentEpoch(p)) continue;
                    int read = RandomAccess.Read(shard.Handle, pageBuf.AsSpan(0, Constants.VerdictPageSizeBytes), p * Constants.VerdictPageSizeBytes);
                    if (read < Constants.VerdictPageSizeBytes) continue;

                    ReadOnlySpan<byte> payload;
                    int slotLimit;
                    int headerBytes;
                    if (_enableEncryption)
                    {
                        if (!TryDecryptPageLocked(shard, pageBuf.AsSpan(0, Constants.VerdictPageSizeBytes), (uint)p, epoch, plainBuf.AsSpan(0, Constants.EncryptedPageCiphertextBytes)))
                            continue;
                        payload = plainBuf.AsSpan(0, Constants.EncryptedPageCiphertextBytes);
                        slotLimit = Constants.EncryptedPageSlotsPerPage;
                        headerBytes = Constants.EncryptedPageHeaderBytes;
                    }
                    else
                    {
                        if (BinaryPrimitives.ReadUInt32LittleEndian(pageBuf.AsSpan(0, 4)) != Constants.VerdictPageMagic)
                            continue;
                        payload = pageBuf.AsSpan(0, Constants.VerdictPageSizeBytes);
                        slotLimit = Constants.VerdictSlotsPerPage;
                        headerBytes = Constants.VerdictPageHeaderBytes;
                    }

                    for (int s = 0; s < slotLimit; s++)
                    {
                        int off = headerBytes + s * Constants.VerdictSlotSizeBytes;
                        // SCR-20261226-17 (MED-74): Index ALL current-epoch slots (including expired) so lazy
                        // overwrite Cuckoo.Delete maintains strict 1:1 parity without colliding live Blocks.
                        if (CachedVerdictEntry.TryRead(payload.Slice(off, Constants.VerdictSlotSizeBytes), out var e) &&
                            e.PolicyEpoch == epoch)
                        {
                            shard.Cuckoo.Add(ComputeCompositeKey(e.VerdictNamespace, e.KeyHash64, e.SecondaryHash64));
                        }
                    }
                }
            }
        }
        finally
        {
            // LOW-37 (SCR-20261226-22): Zero pageBuf on return to ArrayPool.
            ArrayPool<byte>.Shared.Return(pageBuf, clearArray: true);
            ArrayPool<byte>.Shared.Return(plainBuf, clearArray: true);
        }
    }

    private void HarvestProtectedVerdictsLocked(List<CachedVerdictEntry> dst, uint epoch, uint now)
    {
        byte[] pageBuf = ArrayPool<byte>.Shared.Rent(Constants.VerdictPageSizeBytes);
        byte[] plainBuf = ArrayPool<byte>.Shared.Rent(Constants.EncryptedPageCiphertextBytes);
        try
        {
            for (int i = 0; i < _shards.Length; i++)
            {
                var shard = _shards[i];
                long pages = Math.Min(shard.AllocatedPages, _pagesPerShard);
                for (long p = 0; p < pages; p++)
                {
                    if (!shard.IsPageWrittenInCurrentEpoch(p)) continue;
                    int read = RandomAccess.Read(shard.Handle, pageBuf.AsSpan(0, Constants.VerdictPageSizeBytes), p * Constants.VerdictPageSizeBytes);
                    if (read < Constants.VerdictPageSizeBytes) continue;

                    ReadOnlySpan<byte> payload;
                    int slotLimit;
                    int headerBytes;
                    if (_enableEncryption)
                    {
                        if (!TryDecryptPageLocked(shard, pageBuf.AsSpan(0, Constants.VerdictPageSizeBytes), (uint)p, epoch, plainBuf.AsSpan(0, Constants.EncryptedPageCiphertextBytes)))
                            continue;
                        payload = plainBuf.AsSpan(0, Constants.EncryptedPageCiphertextBytes);
                        slotLimit = Constants.EncryptedPageSlotsPerPage;
                        headerBytes = Constants.EncryptedPageHeaderBytes;
                    }
                    else
                    {
                        if (BinaryPrimitives.ReadUInt32LittleEndian(pageBuf.AsSpan(0, 4)) != Constants.VerdictPageMagic)
                            continue;
                        payload = pageBuf.AsSpan(0, Constants.VerdictPageSizeBytes);
                        slotLimit = Constants.VerdictSlotsPerPage;
                        headerBytes = Constants.VerdictPageHeaderBytes;
                    }

                    for (int s = 0; s < slotLimit; s++)
                    {
                        int off = headerBytes + s * Constants.VerdictSlotSizeBytes;
                        if (CachedVerdictEntry.TryRead(payload.Slice(off, Constants.VerdictSlotSizeBytes), out var e) &&
                            e.IsLive(epoch, now) &&
                            (e.IsHighCostAi || e.Directive != ActionDirective.Allow))
                        {
                            dst.Add(e);
                        }
                    }
                }
            }
        }
        finally
        {
            // LOW-37 (SCR-20261226-22): Zero pageBuf on return to ArrayPool.
            ArrayPool<byte>.Shared.Return(pageBuf, clearArray: true);
            ArrayPool<byte>.Shared.Return(plainBuf, clearArray: true);
        }
    }

    /// <summary>
    /// Routes RAM-only/probation verdicts into shard.HotLru when disk mode is active (STOR-05),
    /// or _ramOnlyMap in 0 GB mode so TryGet always observes them with zero extra lookups.
    /// </summary>
    private void PutRamOrShardHot(HotKey key, ulong composite, CachedVerdictEntry entry)
    {
        if (Volatile.Read(ref _activeQuotaBytes) == 0)
        {
            PutRamOnly(key, entry);
            return;
        }

        try
        {
            _topologyLock.EnterReadLock();
        }
        catch (ObjectDisposedException) when (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }
        try
        {
            if (Volatile.Read(ref _disposed) != 0 || _shards.Length == 0)
                return;
            int shardIdx = (int)(composite & (ulong)(_shardCount - 1));
            _shards[shardIdx].PutHot(key, entry);
        }
        finally
        {
            _topologyLock.ExitReadLock();
        }
    }

    private void PutRamOnly(HotKey key, CachedVerdictEntry entry)
    {
        lock (_ramOnlySync)
        {
            if (_ramOnlyMap.TryAdd(key, entry))
                _ramOnlyOrder.Enqueue(key);
            else
                _ramOnlyMap[key] = entry;

            int probes = 0;
            while (_ramOnlyMap.Count > _hotLruCapacity && _ramOnlyOrder.TryDequeue(out var evict))
            {
                if (probes < 16 &&
                    _ramOnlyMap.TryGetValue(evict, out var existing) &&
                    (existing.IsHighCostAi || existing.Directive != ActionDirective.Allow) &&
                    entry.Directive == ActionDirective.Allow)
                {
                    probes++;
                    _ramOnlyOrder.Enqueue(evict);
                    continue;
                }
                _ramOnlyMap.TryRemove(evict, out _);
            }
        }
    }

    private static TimeSpan SelectBaseTtl(
        ComputeCostTier costTier,
        ContentVolatility volatility,
        ActionDirective verdict,
        bool isGraylist)
    {
        if (isGraylist)
        {
            return volatility switch
            {
                ContentVolatility.Immutable => TimeSpan.FromHours(24),
                ContentVolatility.SemiStatic => TimeSpan.FromHours(2),
                _ => TimeSpan.FromMinutes(5),
            };
        }

        bool isBlock = verdict != ActionDirective.Allow;
        return costTier switch
        {
            ComputeCostTier.L4OnnxVision or ComputeCostTier.L4OnnxText or ComputeCostTier.PinnedRule => volatility switch
            {
                ContentVolatility.Immutable => isBlock ? TimeSpan.FromDays(30) : TimeSpan.FromDays(14),
                ContentVolatility.SemiStatic => isBlock ? TimeSpan.FromHours(72) : TimeSpan.FromHours(24),
                _ => TimeSpan.FromMinutes(30),
            },
            ComputeCostTier.L3PixelVideo => volatility == ContentVolatility.Immutable
                ? (isBlock ? TimeSpan.FromDays(7) : TimeSpan.FromDays(3))
                : TimeSpan.FromMinutes(15),
            ComputeCostTier.L2DomText => volatility == ContentVolatility.Volatile
                ? TimeSpan.FromMinutes(10)
                : (isBlock ? TimeSpan.FromHours(12) : TimeSpan.FromHours(6)),
            _ => TimeSpan.FromMinutes(15),
        };
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong ComputeCompositeKey(VerdictNamespace ns, ulong keyHash64, ulong secondaryHash64)
    {
        ulong mixed = keyHash64 ^ ((ulong)ns * 0x9E3779B97F4A7C15UL) ^ BitRotateLeft(secondaryHash64, 17);
        return Mix64(mixed);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong BitRotateLeft(ulong value, int offset) =>
        (value << offset) | (value >> (64 - offset));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong Mix64(ulong z)
    {
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9UL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBUL;
        return z ^ (z >> 31);
    }

    private uint LoadMetadataEpoch()
    {
        lock (_metaIoLock)
        {
            _persistedShardCount = 0;
            _persistedPagesPerShard = 0;
            string metaPath = Path.Combine(_directory, "store_meta.mgdb");
            try
            {
                if (!File.Exists(metaPath))
                    return 1u;
                byte[] bytes = File.ReadAllBytes(metaPath);
                // SCR-20261226-17 (MED-78): Supports legacy 8B/40B and v2 20B/52B (with ShardCount + PagesPerShard).
                if (bytes.Length >= 8)
                {
                    uint magic = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(0, 4));
                    if (magic == Constants.EncryptedPageMagic && bytes.Length >= 40)
                    {
                        bool isV2 = bytes.Length >= MetaV2BodyBytes + 32;
                        int bodyLen = isV2 ? MetaV2BodyBytes : 8;
                        if (!_keys.VerifyManifestHmac(bytes.AsSpan(0, bodyLen), bytes.AsSpan(bodyLen, 32)))
                        {
                            Interlocked.Increment(ref _tamperDetectedCount);
                            WipeExistingShardFilesBestEffort();
                            return 1u;
                        }
                        uint epoch = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(4, 4));
                        if (isV2)
                        {
                            _persistedShardCount = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(8, 4));
                            _persistedPagesPerShard = BinaryPrimitives.ReadInt64LittleEndian(bytes.AsSpan(12, 8));
                        }
                        return epoch == 0u ? 1u : epoch;
                    }
                    if (!_enableEncryption && magic == Constants.VerdictPageMagic)
                    {
                        uint epoch = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(4, 4));
                        if (bytes.Length >= MetaV2BodyBytes)
                        {
                            _persistedShardCount = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(8, 4));
                            _persistedPagesPerShard = BinaryPrimitives.ReadInt64LittleEndian(bytes.AsSpan(12, 8));
                        }
                        return epoch == 0u ? 1u : epoch;
                    }
                    if (_enableEncryption)
                    {
                        // STOR-04: Reject unauthenticated v4 downgrade / malformed metadata in encrypted mode.
                        Interlocked.Increment(ref _tamperDetectedCount);
                        WipeExistingShardFilesBestEffort();
                        return 1u;
                    }
                }
            }
            catch (Exception ex)
            {
                // LOW-34 (SCR-20261226-22): Surface metadata epoch persistence failures instead of silently swallowing.
                Interlocked.Increment(ref _tamperDetectedCount);
                System.Diagnostics.Trace.TraceWarning($"ShardedDiskVerdictStore.SaveMetadataEpoch failed: {ex.Message}");
            }
            return 1u;
        }
    }

    private void SaveMetadataEpoch(uint epoch)
    {
        lock (_metaIoLock)
        {
            string metaPath = Path.Combine(_directory, "store_meta.mgdb");
            try
            {
                byte[] full = new byte[_enableEncryption ? MetaV2BodyBytes + 32 : MetaV2BodyBytes];
                BinaryPrimitives.WriteUInt32LittleEndian(
                    full.AsSpan(0, 4),
                    _enableEncryption ? Constants.EncryptedPageMagic : Constants.VerdictPageMagic);
                BinaryPrimitives.WriteUInt32LittleEndian(full.AsSpan(4, 4), epoch);
                BinaryPrimitives.WriteInt32LittleEndian(full.AsSpan(8, 4), _shardCount);
                BinaryPrimitives.WriteInt64LittleEndian(full.AsSpan(12, 8), _pagesPerShard);
                if (_enableEncryption)
                    _keys.ComputeManifestHmac(full.AsSpan(0, MetaV2BodyBytes), full.AsSpan(MetaV2BodyBytes, 32));
                string tmp = $"{metaPath}.{Guid.NewGuid():N}.tmp";
                try
                {
                    using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
                    {
                        fs.Write(full, 0, full.Length);
                        fs.Flush(flushToDisk: true);
                    }
                    File.Move(tmp, metaPath, overwrite: true);
                    _persistedShardCount = _shardCount;
                    _persistedPagesPerShard = _pagesPerShard;
                }
                catch
                {
                    try { File.Delete(tmp); } catch (Exception) { }
                    throw;
                }
            }
            catch (Exception ex)
            {
                // LOW-34 (SCR-20261226-22): Surface metadata epoch persistence failures instead of silently swallowing.
                Interlocked.Increment(ref _tamperDetectedCount);
                System.Diagnostics.Trace.TraceWarning($"ShardedDiskVerdictStore.SaveMetadataEpoch failed: {ex.Message}");
            }
        }
    }

    private void WipeExistingShardFilesBestEffort()
    {
        try
        {
            if (!Directory.Exists(_directory))
                return;
            foreach (var shardFile in Directory.EnumerateFiles(_directory, "verdict_shard_*.mgdb"))
            {
                try { File.Delete(shardFile); }
                catch (Exception)
                {
                    try { using var _ = new FileStream(shardFile, FileMode.Truncate, FileAccess.Write, FileShare.ReadWrite); }
                    catch (Exception ex)
            {
                // LOW-34 (SCR-20261226-22): Surface metadata epoch persistence failures instead of silently swallowing.
                Interlocked.Increment(ref _tamperDetectedCount);
                System.Diagnostics.Trace.TraceWarning($"ShardedDiskVerdictStore.SaveMetadataEpoch failed: {ex.Message}");
            }
                }
            }
        }
        catch (Exception) { }
    }

    private void TryClearDirtyFlag()
    {
        try
        {
            string flag = Path.Combine(_directory, "store_dirty.flag");
            if (File.Exists(flag))
                File.Delete(flag);
        }
        catch (Exception) { }
    }
}
