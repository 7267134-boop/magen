namespace Magen.Tests;

using System;
using System.IO;
using System.Text;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Interception;
using Magen.Shared;
using Xunit;

/// <summary>
/// Magen 2.4 Stage-2A comprehensive xUnit v3 verification suite:
/// - Layer L0.5 ShardedDiskVerdictStore (persistence, Blocked Bloom zero-I/O shield, CRC32C, Intensity Monotonicity, PolicyEpoch)
/// - Layer L0.5 UrlPrefixRuleStore (bidirectional Allow/Block longest-prefix precedence + persistence)
/// - Layer L0.5 PerceptualHashIndex (64-bit dHash + 4x16-bit MIH exact &amp; Hamming &lt;= 4 worst-case 1+1+1+1 split)
/// - Layer L0 PersistentSignedProcessTrustLedger (verify-once persistence + anti-TOCTOU tamper invalidation + browser pinning)
/// - Layer L1 DomainVerdictEngine (bidirectional Whitelist + Blacklist collision precedence + disk persistence)
/// - High-Intensity Latency Fixes 1-3 (PipelinePriorFusion triple-counting fix, Smart Image pre-filter, Single-pass DOM + Block Fingerprint Cache)
/// </summary>
public sealed class Wave24UltraFunnelTests
{
    private static string CreateTempDir(string prefix)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen24_{prefix}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void SafeDeleteDir(string dir)
    {
        try { if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true); }
        catch { }
    }

    // =========================================================================
    // 1. ShardedDiskVerdictStore (L0.5)
    // =========================================================================

    [Fact]
    public void ShardedDiskVerdictStore_PersistsAcrossReopen_WithBloomMissShield_AndIntensityMonotonicity()
    {
        string dir = CreateTempDir("store");
        try
        {
            uint now = 1_800_000_000u;
            ulong allowKey = 0x1122334455667788UL;
            ulong blockKey = 0x8877665544332211UL;

            using (var store = new ShardedDiskVerdictStore(
                dir,
                maxDiskBytes: 512 * 1024,
                shardCount: 8,
                bloomBytes: 16 * 1024,
                hotLruCapacity: 256,
                nowUnixSeconds: () => now))
            {
                // Unseen keys must be cut off by the in-RAM Blocked Bloom Filter (0 disk I/O).
                long beforeSkips = store.BloomMissSkipCount;
                for (ulong k = 1; k <= 50; k++)
                {
                    Assert.False(store.TryGet(VerdictNamespace.AssetHash, k * 999983UL, activeIntensity: 50, out _));
                }
                Assert.True(store.BloomMissSkipCount >= beforeSkips + 45);
                Assert.Equal(0L, store.DiskHitCount);

                // Store Allow@80 and Block@35.
                store.Put(VerdictNamespace.AssetHash, allowKey, ActionDirective.Allow, intensityBucket: 80, TimeSpan.FromHours(12));
                store.Put(VerdictNamespace.AssetHash, blockKey, ActionDirective.BlockConnection, intensityBucket: 35, TimeSpan.FromDays(7));
                store.Flush();
            }

            // Reopen fresh instance (cold RAM LRU -> must read from 4 KB SSD shard pages).
            using (var reopened = new ShardedDiskVerdictStore(
                dir,
                maxDiskBytes: 512 * 1024,
                shardCount: 8,
                bloomBytes: 16 * 1024,
                hotLruCapacity: 256,
                nowUnixSeconds: () => now))
            {
                // Intensity Monotonicity for Allow@80: valid at 50 and 80, NOT at 95.
                Assert.True(reopened.TryGet(VerdictNamespace.AssetHash, allowKey, activeIntensity: 50, out var eAllow50));
                Assert.Equal(ActionDirective.Allow, eAllow50.Directive);
                Assert.True(reopened.DiskHitCount >= 1);

                Assert.True(reopened.TryGet(VerdictNamespace.AssetHash, allowKey, activeIntensity: 80, out _));
                Assert.False(reopened.TryGet(VerdictNamespace.AssetHash, allowKey, activeIntensity: 95, out _));

                // Intensity Monotonicity for Block@35: valid at 35, 80, 95, NOT at 15.
                Assert.True(reopened.TryGet(VerdictNamespace.AssetHash, blockKey, activeIntensity: 35, out var eBlock35));
                Assert.Equal(ActionDirective.BlockConnection, eBlock35.Directive);
                Assert.True(reopened.TryGet(VerdictNamespace.AssetHash, blockKey, activeIntensity: 80, out _));
                Assert.True(reopened.TryGet(VerdictNamespace.AssetHash, blockKey, activeIntensity: 95, out _));
                Assert.False(reopened.TryGet(VerdictNamespace.AssetHash, blockKey, activeIntensity: 15, out _));

                // Instant O(1) PolicyEpoch invalidation without deleting disk shards.
                uint oldEpoch = reopened.CurrentPolicyEpoch;
                reopened.AdvancePolicyEpoch();
                Assert.Equal(oldEpoch + 1, reopened.CurrentPolicyEpoch);
                Assert.False(reopened.TryGet(VerdictNamespace.AssetHash, allowKey, activeIntensity: 50, out _));
                Assert.False(reopened.TryGet(VerdictNamespace.AssetHash, blockKey, activeIntensity: 80, out _));
            }
        }
        finally
        {
            SafeDeleteDir(dir);
        }
    }

    [Fact]
    public void ShardedDiskVerdictStore_RejectsCorruptCrc32Slot_FailSafe()
    {
        string dir = CreateTempDir("crc");
        try
        {
            uint now = 1_800_000_000u;
            ulong key = 0xCAFEBABEDEADBEEFUL;

            using (var store = new ShardedDiskVerdictStore(
                dir, maxDiskBytes: 256 * 1024, shardCount: 1, bloomBytes: 8 * 1024, nowUnixSeconds: () => now, enableEncryption: false))
            {
                store.Put(VerdictNamespace.AssetHash, key, ActionDirective.BlockConnection, 50, TimeSpan.FromDays(1));
                store.Flush();
            }

            // Flip a payload byte in shard 0 to simulate torn write / bitrot.
            string shard0 = Path.Combine(dir, "verdict_shard_00.mgdb");
            byte[] raw = File.ReadAllBytes(shard0);
            bool corrupted = false;
            for (int off = Constants.VerdictPageHeaderBytes; off + Constants.VerdictSlotSizeBytes <= raw.Length; off += Constants.VerdictSlotSizeBytes)
            {
                if (CachedVerdictEntry.TryRead(raw.AsSpan(off, Constants.VerdictSlotSizeBytes), out var parsed) &&
                    parsed.KeyHash64 == key)
                {
                    raw[off + 17] ^= 0xFF; // corrupt Verdict byte
                    corrupted = true;
                    break;
                }
            }
            Assert.True(corrupted);
            File.WriteAllBytes(shard0, raw);

            using (var reopened = new ShardedDiskVerdictStore(
                dir, maxDiskBytes: 256 * 1024, shardCount: 1, bloomBytes: 8 * 1024, nowUnixSeconds: () => now, enableEncryption: false))
            {
                Assert.False(reopened.TryGet(VerdictNamespace.AssetHash, key, activeIntensity: 50, out _));
            }
        }
        finally
        {
            SafeDeleteDir(dir);
        }
    }

    // =========================================================================
    // 2. UrlPrefixRuleStore (L0.5 Bidirectional Sub-Path Precedence)
    // =========================================================================

    [Fact]
    public void UrlPrefixRuleStore_LongestPrefixSubPathBlock_OverridesParentAllow()
    {
        string dir = CreateTempDir("urlprefix");
        try
        {
            using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 256 * 1024, shardCount: 4, bloomBytes: 8 * 1024);
            var rules = new UrlPrefixRuleStore(store);

            rules.AddRule("news.co.il/", ActionDirective.Allow, intensityBucket: 90, persistToStore: true);
            rules.AddRule("news.co.il/economy/", ActionDirective.Allow, intensityBucket: 95, persistToStore: true);
            rules.AddRule("news.co.il/gossip/", ActionDirective.BlockConnection, intensityBucket: 30, persistToStore: true);
            rules.AddRule("youtube.com/shorts/", ActionDirective.BlockConnection, intensityBucket: 40, persistToStore: true);
            rules.AddRule("cdn.example.com/icons/", ActionDirective.Allow, intensityBucket: 100, persistToStore: true);

            // news.co.il/gossip/ Block overrides news.co.il/ Allow
            Assert.True(rules.TryEvaluate("www.news.co.il", "/gossip/celebrity-123?utm_source=x", activeIntensity: 80, out var dGossip));
            Assert.Equal(ActionDirective.BlockConnection, dGossip);

            // news.co.il/economy/ Allow passes
            Assert.True(rules.TryEvaluate("news.co.il", "/economy/markets", activeIntensity: 80, out var dEcon));
            Assert.Equal(ActionDirective.Allow, dEcon);

            // youtube.com/shorts/ Block
            Assert.True(rules.TryEvaluateUrl("https://www.youtube.com/shorts/abc123", activeIntensity: 80, out var dShorts));
            Assert.Equal(ActionDirective.BlockConnection, dShorts);

            // cdn.example.com/icons/ Allow even at Mehadrin=95
            Assert.True(rules.TryEvaluate("cdn.example.com", "/icons/logo.png", activeIntensity: 95, out var dIcon));
            Assert.Equal(ActionDirective.Allow, dIcon);

            // Fresh UrlPrefixRuleStore (empty RAM trie) resolves persisted rules from ShardedDiskVerdictStore!
            var coldRules = new UrlPrefixRuleStore(store);
            Assert.True(coldRules.TryEvaluate("news.co.il", "/gossip/item", activeIntensity: 80, out var dColdGossip));
            Assert.Equal(ActionDirective.BlockConnection, dColdGossip);
        }
        finally
        {
            SafeDeleteDir(dir);
        }
    }

    // =========================================================================
    // 3. PerceptualHashIndex (64-bit dHash + 4x16-bit MIH)
    // =========================================================================

    [Fact]
    public void PerceptualHashIndex_ComputesDHash_AndFindsExactAndHamming4MihMatches()
    {
        var index = new PerceptualHashIndex();

        // Build a deterministic 32x32 horizontal gradient grayscale image and matching RGBA image.
        const int w = 32, h = 32;
        byte[] gray = new byte[w * h];
        byte[] rgba = new byte[w * h * 4];
        for (int y = 0; y < h; y++)
        {
            for (int x = 0; x < w; x++)
            {
                byte v = (byte)((x * 7 + y * 3) & 0xFF);
                gray[y * w + x] = v;
                int o = (y * w + x) * 4;
                rgba[o] = v;
                rgba[o + 1] = v;
                rgba[o + 2] = v;
                rgba[o + 3] = 255;
            }
        }

        ulong dGray = index.ComputeDHash64FromGrayscale(gray, w, h);
        ulong dRgba = index.ComputeDHash64FromRgba(rgba, w, h);
        Assert.NotEqual(0UL, dGray);
        Assert.Equal(dGray, dRgba);

        index.Index(dGray, ActionDirective.BlockConnection, intensityBucket: 50, TimeSpan.FromDays(10));

        // Exact match (Hamming == 0)
        Assert.True(index.TryFindNearMatch(dGray, activeIntensity: 80, maxHammingDistance: 4, out var v0, out int dist0));
        Assert.Equal(ActionDirective.BlockConnection, v0);
        Assert.Equal(0, dist0);

        // Worst-case Hamming == 4 with 1 bit flipped in EACH of the 4 x 16-bit partitions (1+1+1+1 split)!
        ulong split4 = dGray ^ (1UL << 2) ^ (1UL << 19) ^ (1UL << 37) ^ (1UL << 55);
        Assert.True(index.TryFindNearMatch(split4, activeIntensity: 80, maxHammingDistance: 4, out var v4, out int dist4));
        Assert.Equal(ActionDirective.BlockConnection, v4);
        Assert.Equal(4, dist4);

        // Hamming == 5 must NOT match when maxHammingDistance == 4
        ulong diff5 = split4 ^ (1UL << 10);
        Assert.False(index.TryFindNearMatch(diff5, activeIntensity: 80, maxHammingDistance: 4, out _, out _));

        // Intensity monotonicity: Block@50 does NOT apply at intensity 20
        Assert.False(index.TryFindNearMatch(dGray, activeIntensity: 20, maxHammingDistance: 4, out _, out _));
    }

    // =========================================================================
    // 4. PersistentSignedProcessTrustLedger (L0 Verify-Once + Tamper Invalidation)
    // =========================================================================

    private sealed class CountingReputationProvider : IProcessReputationProvider
    {
        private readonly string _path;
        private readonly string _publisher;
        public int SignatureChecks { get; private set; }

        public CountingReputationProvider(string path, string publisher)
        {
            _path = path;
            _publisher = publisher;
        }

        public string? GetImagePath(uint pid) => _path;
        public string? GetSignerPublisher(string imagePath) => _publisher;
        public bool? IsSignatureValid(string imagePath)
        {
            SignatureChecks++;
            return true;
        }
    }

    [Fact]
    public void PersistentSignedProcessTrustLedger_VerifiesOnce_Persists_AndInvalidatesOnTamper()
    {
        string dir = CreateTempDir("ledger");
        try
        {
            string fakeExe = Path.Combine(dir, "OneDrive.exe");
            File.WriteAllBytes(fakeExe, Encoding.UTF8.GetBytes("MZ-FAKE-PE-HEADER-VERSION-1-SIGNED-MICROSOFT"));
            string ledgerPath = Path.Combine(dir, "process-ledger.mgdb");

            var policy = new TrustPolicyDocument(
                TrustEnabled: true,
                Rules:
                [
                    new TrustRule("ms-onedrive", TrustRuleMatchType.FileNameExact, "OneDrive.exe", TrafficTrust.TrustedSystem, RequireSignature: true),
                    new TrustRule("chrome-rule", TrustRuleMatchType.FileNameExact, "chrome.exe", TrafficTrust.TrustedSystem, RequireSignature: true),
                ]);

            const string fakeCertThumbprint = "A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F90";
            var rep = new CountingReputationProvider(fakeExe, "Microsoft Corporation");
            using (var ledger = new PersistentSignedProcessTrustLedger(ledgerPath))
            {
                var classifier = new TrustClassifier(rep, policy, getProcessStartTimeUtcTicks: _ => null, processLedger: ledger, getCertSha256Thumbprint: _ => fakeCertThumbprint);

                var d1 = classifier.Classify(1001, DateTime.UtcNow.Ticks);
                Assert.Equal(TrafficTrust.TrustedSystem, d1.Trust);
                Assert.Equal(TrustAction.BypassDeepInspection, d1.Action);
                Assert.Equal(1, rep.SignatureChecks);

                // Second evaluation hits L0 ledger without calling IsSignatureValid again!
                var d2 = classifier.Classify(1002, DateTime.UtcNow.Ticks);
                Assert.Equal(TrafficTrust.TrustedSystem, d2.Trust);
                Assert.Equal(1, rep.SignatureChecks);

                ledger.Flush();
            }

            // Reopen ledger from disk -> still 0 extra signature checks!
            using (var reopened = new PersistentSignedProcessTrustLedger(ledgerPath))
            {
                var classifier2 = new TrustClassifier(rep, policy, getProcessStartTimeUtcTicks: _ => null, processLedger: reopened, getCertSha256Thumbprint: _ => fakeCertThumbprint);
                var d3 = classifier2.Classify(1003, DateTime.UtcNow.Ticks);
                Assert.Equal(TrafficTrust.TrustedSystem, d3.Trust);
                Assert.Equal(1, rep.SignatureChecks);

                // Tamper PE header content (even keeping same file length!) -> invalidates ledger -> forces re-verify!
                byte[] tampered = Encoding.UTF8.GetBytes("MZ-EVIL-PE-HEADER-VERSION-2-TAMPERED-PAYLOAD");
                DateTime origMtime = File.GetLastWriteTimeUtc(fakeExe);
                File.WriteAllBytes(fakeExe, tampered);
                File.SetLastWriteTimeUtc(fakeExe, origMtime); // simulate timestomping attack!

                _ = classifier2.Classify(1004, DateTime.UtcNow.Ticks);
                Assert.Equal(2, rep.SignatureChecks);
            }

            // Browsers (chrome.exe) must NEVER bypass via TrustedSystem even if signed!
            string fakeChrome = Path.Combine(dir, "chrome.exe");
            File.WriteAllBytes(fakeChrome, Encoding.UTF8.GetBytes("MZ-CHROME-SIGNED"));
            var chromeRep = new CountingReputationProvider(fakeChrome, "Google LLC");
            var chromeClassifier = new TrustClassifier(chromeRep, policy, getProcessStartTimeUtcTicks: _ => null);
            var chromeDecision = chromeClassifier.Classify(2001, DateTime.UtcNow.Ticks);
            Assert.Equal(TrafficTrust.UntrustedWeb, chromeDecision.Trust);
            Assert.Equal(TrustAction.InspectFull, chromeDecision.Action);
        }
        finally
        {
            SafeDeleteDir(dir);
        }
    }

    // =========================================================================
    // 5. DomainVerdictEngine (L1 Bidirectional Whitelist + Blacklist Collision)
    // =========================================================================

    [Fact]
    public void DomainVerdictEngine_BidirectionalWhitelistAndBlacklist_BlacklistAlwaysWinsOnCollision()
    {
        string dir = CreateTempDir("dns");
        try
        {
            var blacklist = BinaryFuseFilter.Create(["evil.example", "collision.example"]);
            var whitelist = BinaryFuseFilter.Create(["sefaria.org", "gov.il", "collision.example"]);
            using var diskStore = new ShardedDiskVerdictStore(dir, maxDiskBytes: 256 * 1024, shardCount: 4, bloomBytes: 8 * 1024);

            using var engine = new DomainVerdictEngine(
                blockedFilter: blacklist,
                rules: new RadixRuleSet(),
                allowedFilter: whitelist,
                diskVerdictStore: diskStore);

            Assert.Equal(VerdictKind.Allow, engine.EvaluateDomain("www.sefaria.org"));
            Assert.Equal(VerdictKind.Allow, engine.EvaluateDomain("gov.il"));
            Assert.Equal(VerdictKind.Block, engine.EvaluateDomain("evil.example"));
            // Security invariant: Blacklist ALWAYS beats Whitelist on collision!
            Assert.Equal(VerdictKind.Block, engine.EvaluateDomain("collision.example"));
            Assert.Equal(VerdictKind.Unclear, engine.EvaluateDomain("unknown-neutral.example"));

            // Learned domain verdict persists in ShardedDiskVerdictStore across engine restart.
            engine.RecordLearnedVerdict("learned-bad.example", ActionDirective.BlockConnection, intensityBucket: 50);
            using var engine2 = new DomainVerdictEngine(
                blockedFilter: blacklist,
                rules: new RadixRuleSet(),
                allowedFilter: whitelist,
                diskVerdictStore: diskStore);
            Assert.Equal(VerdictKind.Block, engine2.EvaluateDomain("learned-bad.example"));
        }
        finally
        {
            SafeDeleteDir(dir);
        }
    }

    // =========================================================================
    // 6. High-Intensity Latency Fixes 1 & 2 (PipelinePriorFusion + Smart Image Pre-Filter)
    // =========================================================================

    [Theory]
    [InlineData(80.0)]
    [InlineData(95.0)]
    public void PipelinePriorFusion_HighIntensity_MaintainsOver98PctFastExit_And100PctRiskRecall(double intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);

        // 100 realistic benign/mild requests (99 benign/mild + 1 genuinely ambiguous gray item -> 99% Fast-Exit!)
        int fastExitCount = 0;
        for (int i = 0; i < 99; i++)
        {
            double benignL3 = 0.01 + (i % 10) * 0.01; // 0.01 .. 0.10 (clean / mild beige)
            double domainPrior = (i % 3 == 0) ? StageSignalContext.TrustedDomainPrior : StageSignalContext.NeutralDomainPrior;
            var ctx = StageSignalContext.FromSnapshot(snap, domainReputationPrior: domainPrior, l3VisualHeuristicScore: benignL3);
            var res = PipelinePriorFusion.FuseLogOdds(in ctx, snap);
            if (res.Decision == PriorFusionDecision.FastExitAllow)
                fastExitCount++;
        }

        // 1 genuinely ambiguous item (L3=0.45) escalates to GrayBand
        var grayCtx = StageSignalContext.FromSnapshot(snap, l3VisualHeuristicScore: 0.45);
        var grayRes = PipelinePriorFusion.FuseLogOdds(in grayCtx, snap);
        Assert.True(grayRes.Decision is PriorFusionDecision.EscalateGrayBand or PriorFusionDecision.FastExitBlock, $"Expected EscalateGrayBand or FastExitBlock at high intensity, got {grayRes.Decision}");

        double fastExitRate = fastExitCount / 100.0;
        Assert.True(fastExitRate >= 0.98, $"Expected >= 98% Fast-Exit at intensity {intensity}, got {fastExitRate:P1}");

        // 100% recall on actual risky content (L3=0.85 -> FastExitBlock or EscalateGrayBand, NEVER Allow!)
        var riskyCtx = StageSignalContext.FromSnapshot(snap, l3VisualHeuristicScore: 0.85);
        var riskyRes = PipelinePriorFusion.FuseLogOdds(in riskyCtx, snap);
        Assert.NotEqual(PriorFusionDecision.FastExitAllow, riskyRes.Decision);
    }

    [Fact]
    public void SmartImagePreFilter_FastExitsSvgFaviconTinyIcons_AndFixesModestyGrayCutoff()
    {
        // SVG & Favicon & < 2 KB fast-exit in Http11.IsInspectableRasterImage
        byte[] svgHead = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\nContent-Length: 5000\r\n\r\n");
        Assert.False(Http11.IsInspectableRasterImage(svgHead, 5000, out bool isSvg));
        Assert.True(isSvg);

        byte[] icoHead = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: image/x-icon\r\nContent-Length: 4096\r\n\r\n");
        Assert.False(Http11.IsInspectableRasterImage(icoHead, 4096, out _));

        byte[] tinyPngHead = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 512\r\n\r\n");
        Assert.False(Http11.IsInspectableRasterImage(tinyPngHead, 512, out _));

        byte[] realJpgHead = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: 24576\r\n\r\n");
        Assert.True(Http11.IsInspectableRasterImage(realJpgHead, 24576, out _));

        // 32x32 PNG tiny icon & 1x1 GIF tracking pixel fast-exit before Skia decode/resize!
        byte[] png32x32Header =
        [
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
            0x00, 0x00, 0x00, 0x0D, (byte)'I', (byte)'H', (byte)'D', (byte)'R',
            0x00, 0x00, 0x00, 0x20, // width = 32
            0x00, 0x00, 0x00, 0x20, // height = 32
        ];
        byte[] gif1x1 = [(byte)'G', (byte)'I', (byte)'F', (byte)'8', (byte)'9', (byte)'a', 0x01, 0x00, 0x01, 0x00];
        byte[] rgba64 = new byte[PixelHeuristicsEngine.TotalPixels * 4];

        bool decodedPng = PixelHeuristicsEngine.TryDecodeToRgba64x64(png32x32Header, rgba64, out bool skippedPng, skipTinyIcons: true);
        Assert.False(decodedPng);
        Assert.True(skippedPng);

        bool decodedGif = PixelHeuristicsEngine.TryDecodeToRgba64x64(gif1x1, rgba64, out bool skippedGif, skipTinyIcons: true);
        Assert.False(decodedGif);
        Assert.True(skippedGif);

        // SCR-20261225-14 (MED-43): Under canonical v2 curve (88.0..10.5), blockCutoff is 13.79 at I=80
        // and 11.25 at I=95, so proportional grayCutoff (0.58 * blockCutoff) stays strictly positive,
        // strictly decreasing (I=95 < I=80), and strictly below blockCutoff without collapsing to 4.00.
        var cal80 = ModestyCalibrationTable.Default.Lookup(80.0);
        var cal95 = ModestyCalibrationTable.Default.Lookup(95.0);
        Assert.InRange(cal80.ModestyGrayCutoff0To100, 6.0, cal80.ModestyBlockCutoff0To100 - 0.1);
        Assert.InRange(cal95.ModestyGrayCutoff0To100, 5.0, cal80.ModestyGrayCutoff0To100 - 0.1);
        Assert.True(cal95.ModestyGrayCutoff0To100 < cal95.ModestyBlockCutoff0To100);

        // ImagePhashChannel skips DCT when empty
        var emptyPhash = new ImagePhashChannel();
        Assert.False(emptyPhash.HasKnownHashes);
    }

    // =========================================================================
    // 7. DomTreeSurgicalFilter Single-Pass Correctness + Block Fingerprint Cache
    // =========================================================================

    [Fact]
    public void DomTreeSurgicalFilter_SinglePassPreservesScriptsStyles_AndSkipsCachedCleanBlocks()
    {
        var blockCache = new DomBlockFingerprintCache();
        var filter = new DomTreeSurgicalFilter(blockCache);
        var snap = UnifiedPolicySnapshot.Create(85.0);

        string html =
            "<html><head>" +
            "<style>.title { color: navy; } .hero { background-image: url('https://cdn.example/bg.jpg'); }</style>" +
            "<script>var s = '<img src=\"secret.jpg\">';</script>" +
            "</head><body>" +
            "<!-- <img src=\"commented.jpg\"> -->" +
            "<header>Welcome to the daily Torah and science news portal with full navigation menu and archive links.</header>" +
            "<nav>Home | Economics | Technology | Science | Literature | Education | Community | About Us</nav>" +
            "<img src=\"photo.jpg\" alt=\"a > b\">" +
            "<video src=\"clip.mp4\" autoplay></video>" +
            "<div style=\"color:red; background-image: url('https://cdn.example/card.jpg')\">Card</div>" +
            "<footer>Copyright 2026 Magen Research Portal. All rights reserved across all editions and platforms.</footer>" +
            "</body></html>";

        var result = filter.FilterHtml(html, snap);

        // Safe style rules, <script>, and <!-- --> remain verbatim; Wave 06 HIGH-64 sanitizes background-image url(...) at I=85
        Assert.Contains(".title { color: navy; }", result.Html);
        Assert.DoesNotContain("cdn.example/bg.jpg", result.Html);
        Assert.Contains("<script>var s = '<img src=\"secret.jpg\">';</script>", result.Html);
        Assert.Contains("<!-- <img src=\"commented.jpg\"> -->", result.Html);
        Assert.True(result.ElementsInspected >= 3);
        Assert.True(result.CssBackgroundsFiltered >= 1);

        // First page visit: extracts unseen semantic blocks and caches them as Allow.
        string unseen1 = filter.ExtractUnseenBlocksForScoring(html, activeIntensity: 85, out int skipped1, out bool hitBlock1, out var fps1);
        Assert.Equal(0, skipped1);
        Assert.False(hitBlock1);
        Assert.True(fps1.Count >= 3);
        Assert.Contains("Welcome to the daily Torah", unseen1);

        filter.RecordBlockFingerprints(fps1, ActionDirective.Allow, activeIntensity: 85);

        // Second page visit with identical recurring header/nav/footer: skips all 3 cached clean blocks!
        string unseen2 = filter.ExtractUnseenBlocksForScoring(html, activeIntensity: 85, out int skipped2, out bool hitBlock2, out _);
        Assert.True(skipped2 >= 3, $"Expected >= 3 cached clean blocks skipped, got {skipped2}");
        Assert.False(hitBlock2);
        Assert.DoesNotContain("Welcome to the daily Torah", unseen2);

        // Cached blocked block immediately triggers hitBlock == true!
        filter.RecordBlockFingerprints([fps1[0]], ActionDirective.BlockConnection, activeIntensity: 85);
        _ = filter.ExtractUnseenBlocksForScoring(html, activeIntensity: 85, out _, out bool hitBlock3, out _);
        Assert.True(hitBlock3);
    }
}
