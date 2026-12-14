using System.Buffers.Binary;
using System.Diagnostics;
using System.Text;
using Magen.AI;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave43;

/// <summary>
/// Wave 43 — Suite 04: Cache Flood Eviction Protection (SiteReputation, DynamicList, PerceptualHashIndex,
/// ShardedDiskVerdictStore, VisitHistory, VerdictCache, DomBlockFingerprint), MmfRingBufferChannel UTF-8 Cap,
/// and VideoStreamExtractor DRM / Cover-Art Non-Starvation.
/// </summary>
public sealed class Wave43_04_VideoSvgAndCacheFloodCapsTests
{
    [Fact]
    public void Wave43_04_01_SiteReputationStore_BoundedCap_FastBlockProtected_AndPropagatedRootDedup()
    {
        uint now = 1_700_000_000u;
        var store = new SiteReputationStore(() => now);

        // 1) Propagated root AlphaSafe must deduplicate identical path reports within same 5-minute window
        store.RecordObservation("dup.example.com", "/p1", isSafe: true, ComputeCostTier.L2DomText, 0.01);
        double rootAlphaAfter1 = store.GetReputation("dup.example.com", "/").AlphaSafe;
        for (int i = 0; i < 10; i++)
            store.RecordObservation("dup.example.com", "/p1", isSafe: true, ComputeCostTier.L2DomText, 0.01);
        double rootAlphaAfter11 = store.GetReputation("dup.example.com", "/").AlphaSafe;
        Assert.Equal(rootAlphaAfter1, rootAlphaAfter11, precision: 8);

        // 2) Establish 10 FastBlock sites across distinct paths
        for (int s = 0; s < 10; s++)
        {
            string host = $"blocked-{s}.evil.test";
            for (int p = 0; p < 6; p++)
                store.RecordObservation(host, $"/bad/{p}", isSafe: false, ComputeCostTier.L4OnnxVision, 0.99);
            Assert.Equal(SiteReputationState.FastBlock, store.GetReputation(host, "/").State);
        }

        // 3) High-cardinality host+subpath flood past ReputationMaxTrackedSites
        int floodCount = Constants.ReputationMaxTrackedSites + 1_500;
        for (int i = 0; i < floodCount; i++)
        {
            store.RecordObservation($"flood-{i}.example.net", $"/sub/{i}", isSafe: true, ComputeCostTier.L2DomText, 0.25);
        }

        Assert.True(store.TrackedSiteCount <= Constants.ReputationMaxTrackedSites + 512,
            $"TrackedSiteCount ({store.TrackedSiteCount}) exceeded bounded cap.");

        for (int s = 0; s < 10; s++)
        {
            var snap = store.GetReputation($"blocked-{s}.evil.test", "/");
            Assert.Equal(SiteReputationState.FastBlock, snap.State);
        }
    }

    [Fact]
    public void Wave43_04_02_DynamicListStore_AdminEntriesSurviveGiantReasonAndUserFlood()
    {
        var gov = new ResourceGovernor(IntensityProfile.FromIntensity(50.0));
        gov.UpdateBudgets(historyBytes: 64_000, scoreCacheBytes: 64_000, whitelistBytes: 64_000, blacklistBytes: 48_000);
        using var store = new DynamicListStore(gov);

        var now = new DateTimeOffset(2026, 12, 14, 12, 0, 0, TimeSpan.Zero);
        long nowTicks = now.UtcTicks;

        for (int i = 0; i < 100; i++)
        {
            var adminEntry = new DynamicListStore.DynamicEntry(
                Domain: $"admin-{i}.bad.test",
                IsBlock: true,
                Priority: DynamicListStore.PriorityAdmin,
                Source: "admin",
                AddedUtc: now,
                ExpiresUtc: now.AddHours(24),
                Reason: "policy-admin");
            Assert.True(store.Add(ListKind.Blacklist, adminEntry, nowTicks));
        }

        string giantReason = new('R', 4_000);
        for (int i = 0; i < 2_000; i++)
        {
            var userEntry = new DynamicListStore.DynamicEntry(
                Domain: $"user-flood-{i}.example.test",
                IsBlock: true,
                Priority: DynamicListStore.PriorityUser,
                Source: "user",
                AddedUtc: now,
                ExpiresUtc: now.AddHours(1),
                Reason: giantReason);
            store.Add(ListKind.Blacklist, userEntry, nowTicks);
        }

        for (int i = 0; i < 100; i++)
            Assert.Equal(VerdictKind.Block, store.Resolve($"admin-{i}.bad.test", nowTicks));

        var exported = store.Export(ListKind.Blacklist, nowTicks);
        foreach (var e in exported)
            Assert.True(e.Reason.Length <= 512, $"Exported Reason exceeded 512-char clamp ({e.Reason.Length}).");
    }

    [Fact]
    public void Wave43_04_03_PerceptualHashIndex_LiveBlocksSurviveAllowRingWrapFlood()
    {
        uint now = 1_700_000_000u;
        using var index = new PerceptualHashIndex(nowUnixSeconds: () => now);

        var blockedHashes = new List<ulong>(32);
        ulong seed = 0x9E37_79B9_7F4A_7C15UL;
        int n = 0;
        while (blockedHashes.Count < 32)
        {
            seed += 0x9E37_79B9_7F4A_7C15UL;
            ulong h = MixHash64(seed);
            if (!PerceptualHashIndex.IsDegenerateHash(h))
            {
                index.Index(h, ActionDirective.BlockConnection, intensityBucket: 50, TimeSpan.FromHours(12));
                blockedHashes.Add(h);
            }
            n++;
        }

        // Flood 66,000 Allow hashes to trigger full 65,536-slot ring wrap-around
        int flooded = 0;
        ulong allowSeed = 0xD1B5_4A32_D192_ED03UL;
        while (flooded < 66_000)
        {
            allowSeed += 0x9E37_79B9_7F4A_7C15UL;
            ulong h = MixHash64(allowSeed);
            if (!PerceptualHashIndex.IsDegenerateHash(h) && !blockedHashes.Contains(h))
            {
                index.Index(h, ActionDirective.Allow, intensityBucket: 50, TimeSpan.FromMinutes(10));
                flooded++;
            }
        }

        foreach (ulong bh in blockedHashes)
        {
            bool matched = index.TryFindNearMatch(bh ^ 0x1UL, activeIntensity: 50, maxHammingDistance: 4, out var verdict, out int dist);
            Assert.True(matched, $"Live Block dHash {bh:X16} was evicted during Allow ring wrap-around flood.");
            Assert.Equal(ActionDirective.BlockConnection, verdict);
            Assert.Equal(1, dist);
        }
    }

    [Fact]
    public async Task Wave43_04_04_ShardedDiskVerdictStore_RamOnlyBlockProtection_DiskRehydration_AndConcurrentEpochAdvance()
    {
        var ct = TestContext.Current.CancellationToken;
        string dir = Path.Combine(Path.GetTempPath(), $"magen_w43_shard_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            // Part A: RAM-only (maxDiskBytes == 0) protects Block entries against Allow flood
            using (var ramStore = new ShardedDiskVerdictStore(
                directory: Path.Combine(dir, "ram"),
                maxDiskBytes: 0,
                shardCount: 4,
                bloomBytes: 4096,
                hotLruCapacity: 64,
                enableEncryption: false))
            {
                for (ulong k = 1; k <= 16; k++)
                    ramStore.Put(VerdictNamespace.AssetHash, k, ActionDirective.BlockConnection, 50, TimeSpan.FromHours(4));

                for (ulong k = 100; k < 600; k++)
                    ramStore.Put(VerdictNamespace.AssetHash, k, ActionDirective.Allow, 50, TimeSpan.FromMinutes(30));

                for (ulong k = 1; k <= 16; k++)
                {
                    Assert.True(ramStore.TryGet(VerdictNamespace.AssetHash, k, 50, out var entry),
                        $"RAM-only Block entry {k} was lost during Allow flood.");
                    Assert.Equal(ActionDirective.BlockConnection, entry.Directive);
                }
            }

            // Part B: Encrypted disk persistence & HotLru eviction re-hydration + concurrent AdvancePolicyEpoch
            using var diskStore = new ShardedDiskVerdictStore(
                directory: Path.Combine(dir, "disk"),
                maxDiskBytes: 2 * 1024 * 1024,
                shardCount: 4,
                bloomBytes: 4096,
                hotLruCapacity: 16,
                enableEncryption: true);

            for (ulong k = 1; k <= 8; k++)
                diskStore.Put(VerdictNamespace.AssetHash, k, ActionDirective.BlockConnection, 50, TimeSpan.FromHours(4));

            for (ulong k = 100; k < 228; k++)
                diskStore.Put(VerdictNamespace.AssetHash, k, ActionDirective.Allow, 50, TimeSpan.FromMinutes(30));

            for (ulong k = 1; k <= 8; k++)
            {
                Assert.True(diskStore.TryGet(VerdictNamespace.AssetHash, k, 50, out var entry));
                Assert.Equal(ActionDirective.BlockConnection, entry.Directive);
            }
            Assert.True(diskStore.DiskHitCount > 0, "Expected disk rehydration hits after HotLru eviction.");
            Assert.Equal(0L, diskStore.TamperDetectedCount);

            // Part C: Concurrent Put/TryGet across threads while advancing policy epoch 15 times
            var exceptions = new System.Collections.Concurrent.ConcurrentQueue<Exception>();
            var writerReaders = Enumerable.Range(0, 8).Select(tid => Task.Run(() =>
            {
                try
                {
                    for (int i = 0; i < 60; i++)
                    {
                        ulong key = (ulong)(tid * 1000 + i + 1);
                        diskStore.Put(VerdictNamespace.AssetHash, key, ActionDirective.Allow, 50, TimeSpan.FromMinutes(10));
                        diskStore.TryGet(VerdictNamespace.AssetHash, key, 50, out _);
                    }
                }
                catch (Exception ex) { exceptions.Enqueue(ex); }
            }, ct)).ToArray();

            for (int e = 0; e < 15; e++)
            {
                diskStore.AdvancePolicyEpoch();
                await Task.Delay(2, ct);
            }

            await Task.WhenAll(writerReaders);
            Assert.Empty(exceptions);
            Assert.Equal(0L, diskStore.TamperDetectedCount);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Wave43_04_05_VisitHistoryCache_HighVisitCountDoesNotStallEviction()
    {
        var profile = IntensityProfile.FromIntensity(50.0);
        var gov = new ResourceGovernor(profile);
        gov.UpdateBudgets(historyBytes: 16_384, scoreCacheBytes: 64_000, whitelistBytes: 64_000, blacklistBytes: 64_000);
        using var cache = new VisitHistoryCache(gov, profile);

        var now = new DateTimeOffset(2026, 12, 14, 12, 0, 0, TimeSpan.Zero);
        for (int i = 0; i < 200; i++)
        {
            var rec = new VisitHistoryCache.VisitRecord(
                $"hot-{i}.example.com", ActionDirective.Allow, 0.05, $"h{i}", Array.Empty<string>(), now, now, VisitCount: 500);
            cache.Record(rec, policyEpoch: 1, now.UtcTicks);
        }

        var sw = Stopwatch.StartNew();
        for (int i = 0; i < 2_000; i++)
        {
            var rec = new VisitHistoryCache.VisitRecord(
                $"flood-{i}.example.com", ActionDirective.Allow, 0.1, $"f{i}", Array.Empty<string>(), now.AddSeconds(i), now.AddSeconds(i), VisitCount: 1);
            cache.Record(rec, policyEpoch: 1, now.AddSeconds(i).UtcTicks);
        }
        sw.Stop();

        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(3),
            $"VisitHistoryCache bounded eviction took {sw.Elapsed.TotalMilliseconds:F0} ms (expected < 3000 ms).");
        Assert.True(cache.Count <= 256, $"VisitHistoryCache.Count={cache.Count} exceeded tight budget cap.");
    }

    [Fact]
    public void Wave43_04_06_VerdictCache_TryGetIncrementsHitCountAndProtectsHotEntry()
    {
        var now = new DateTimeOffset(2026, 12, 14, 12, 0, 0, TimeSpan.Zero);
        using var cache = new VerdictCache(capacity: 8, utcNow: () => now);

        var blockVerdict = UnifiedVerdict.CreateBlock(Guid.NewGuid(), SourceLayer.HeuristicHIL, 0.95, 8, ReasonCode.ThresholdBlock);
        cache.Store(false, "hot.example.com", "hash-hot", 1, blockVerdict);
        for (int i = 0; i < 7; i++)
            cache.Store(false, $"cold-{i}.example.com", $"hash-cold-{i}", 1, blockVerdict);

        // Warm HitCount on hot.example.com
        for (int i = 0; i < 20; i++)
        {
            var hit = cache.TryGet(false, "hot.example.com", "hash-hot", 1, Guid.NewGuid());
            Assert.NotNull(hit);
        }

        // Flood 12 new entries to evict initial 0-hit entries while hot entry retains second-chance protection
        for (int i = 0; i < 12; i++)
        {
            now = now.AddSeconds(1);
            cache.Store(false, $"scan-{i}.example.com", $"hash-scan-{i}", 1, blockVerdict);
        }

        Assert.True(cache.TryGetDirective(false, "hot.example.com", "hash-hot", 1, out var dir));
        Assert.Equal(ActionDirective.BlockConnection, dir);
    }

    [Fact]
    public void Wave43_04_07_DomBlockFingerprintCache_HardRamCeilingUnder16ThreadFlood()
    {
        var cache = new DomBlockFingerprintCache(verdictStore: null, ramFallbackCap: 256);

        Parallel.For(0, 16, t =>
        {
            for (int i = 0; i < 1_000; i++)
            {
                ulong fp = (ulong)(t * 100_000 + i + 1);
                cache.RecordVerdict(fp, ActionDirective.Allow, 50, TimeSpan.FromMinutes(30));
            }
        });

        Assert.True(cache.RamEntryCount <= 256 + 64 + 64,
            $"DomBlockFingerprintCache.RamEntryCount={cache.RamEntryCount} breached hard ceiling under 16-thread flood.");
    }

    [Fact]
    public void Wave43_04_08_MmfRingBufferChannel_EncodeUtf8Bounded_HugeHebrewAndSingleByteCap()
    {
        string hugeHebrew = new('ש', 2_000_000);
        byte[] encoded = MmfRingBufferChannel.EncodeUtf8Bounded(hugeHebrew, 8192);
        Assert.InRange(encoded.Length, 8190, 8192);

        string decoded = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(encoded);
        Assert.DoesNotContain('\uFFFD', decoded);

        // 1-byte cap on a 2-byte UTF-8 char must never throw ArgumentException
        byte[] singleByteResult = MmfRingBufferChannel.EncodeUtf8Bounded("ש", 1);
        Assert.Empty(singleByteResult);
    }

    [Fact]
    public void Wave43_04_09_VideoStreamExtractor_AndBridge_DrmEncryptedMp4FailsClosedToBlock()
    {
        byte[] drmMp4 = BuildDrmEncryptedMp4Bytes();
        var extractor = new VideoStreamExtractor();
        using var extraction = extractor.ExtractFromSpan(drmMp4, TestContext.Current.CancellationToken);

        Assert.True(extraction.IsEncryptedOrDrmProtected,
            "DRM-encrypted MP4 with encv/sinf must be flagged as encrypted/DRM-protected.");

        var bridge = new MagenInspectV3Bridge(
            extractor,
            new FastVideoFrameScanner(),
            HalachicModestyPolicyBinder.Default,
            50.0);

        var report = bridge.ScanBufferedSpan(drmMp4, cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(VideoScanDecision.Block, report.Decision);
    }

    [Fact]
    public void Wave43_04_10_VideoStreamExtractor_CovrPrecedingMdat_DoesNotStarveMdatWithMaxFrames1()
    {
        byte[] mp4WithCovrAndMdat = BuildMp4WithCovrAndMdatIdr();
        var extractor = new VideoStreamExtractor(new VideoExtractorOptions { MaxFramesPerStream = 1 });

        using var result = extractor.ExtractFromSpan(mp4WithCovrAndMdat, TestContext.Current.CancellationToken);

        Assert.Contains(result.Frames, f => f.Descriptor.SourceTag.Contains("covr", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Frames, f => f.Descriptor.SourceTag.Contains("mdat", StringComparison.OrdinalIgnoreCase));
    }

    private static ulong MixHash64(ulong z)
    {
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9UL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBUL;
        return z ^ (z >> 31);
    }

    private static byte[] MakeBox(string fourCc, ReadOnlySpan<byte> payload)
    {
        byte[] box = new byte[8 + payload.Length];
        BinaryPrimitives.WriteUInt32BigEndian(box.AsSpan(0, 4), (uint)box.Length);
        Encoding.ASCII.GetBytes(fourCc, box.AsSpan(4, 4));
        payload.CopyTo(box.AsSpan(8));
        return box;
    }

    private static byte[] Concat(params byte[][] parts)
    {
        int total = parts.Sum(p => p.Length);
        byte[] buf = new byte[total];
        int off = 0;
        foreach (var p in parts)
        {
            p.CopyTo(buf, off);
            off += p.Length;
        }
        return buf;
    }

    private static byte[] BuildDrmEncryptedMp4Bytes()
    {
        byte[] ftyp = MakeBox("ftyp", Encoding.ASCII.GetBytes("isom\0\0\0\0isom"));
        byte[] sinf = MakeBox("sinf", new byte[12]);

        // stsd FullBox (4B) + entry_count=1 (4B) + VisualSampleEntry('encv') minimal header + sinf
        byte[] stsdPayload = new byte[8 + 16];
        stsdPayload[7] = 1; // entry_count = 1
        BinaryPrimitives.WriteUInt32BigEndian(stsdPayload.AsSpan(8, 4), 16);
        Encoding.ASCII.GetBytes("encv", stsdPayload.AsSpan(12, 4));
        byte[] stsd = MakeBox("stsd", stsdPayload);

        byte[] stbl = MakeBox("stbl", Concat(stsd, sinf));
        byte[] minf = MakeBox("minf", stbl);
        byte[] mdia = MakeBox("mdia", minf);
        byte[] trak = MakeBox("trak", mdia);
        byte[] moov = MakeBox("moov", trak);
        return Concat(ftyp, moov);
    }

    private static byte[] BuildMp4WithCovrAndMdatIdr()
    {
        byte[] ftyp = MakeBox("ftyp", Encoding.ASCII.GetBytes("isom\0\0\0\0isom"));

        // covr -> data (8B type+locale header + 32B dummy image payload so payloadLength > 12)
        byte[] dataPayload = new byte[8 + 32];
        dataPayload[3] = 13; // JPEG data type
        for (int i = 8; i < dataPayload.Length; i++) dataPayload[i] = (byte)(i * 7);
        byte[] dataBox = MakeBox("data", dataPayload);
        byte[] covr = MakeBox("covr", dataBox);
        byte[] ilst = MakeBox("ilst", covr);

        // meta is FullBox: 4 zero bytes (version+flags) before child boxes
        byte[] meta = MakeBox("meta", Concat(new byte[4], ilst));
        byte[] udta = MakeBox("udta", meta);
        byte[] moov = MakeBox("moov", udta);

        // mdat with AVCC length-prefixed H.264 IDR NALU (nalLen=32, header 0x65)
        byte[] mdatPayload = new byte[36];
        BinaryPrimitives.WriteUInt32BigEndian(mdatPayload.AsSpan(0, 4), 32);
        mdatPayload[4] = 0x65; // H.264 IDR slice
        for (int i = 5; i < mdatPayload.Length; i++) mdatPayload[i] = (byte)(i + 11);
        byte[] mdat = MakeBox("mdat", mdatPayload);

        return Concat(ftyp, moov, mdat);
    }
}
