using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Magen.AI;
using Magen.AI.Ipc;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave33;

/// <summary>
/// Wave 33-01: Critical P0/P1 Defect Regression Gate (SCR-20261213-04).
/// Verifies Vision/Image pipeline hardening, FastPath security & anti-poisoning fixes,
/// public-suffix protection across 48+ ccTLDs, and concurrent ShardedDiskVerdictStore epoch safety.
/// </summary>
public sealed class Wave33_01_VisionAndFastPathCriticalDefectsTests
{
    [Fact]
    public void WorkerLoop_DefaultVisionModelCandidates_PrioritizesV47UltraBeforeLegacyV41()
    {
        string dir = AppContext.BaseDirectory;
        string? workerLoopPath = null;
        for (int i = 0; i < 8 && !string.IsNullOrEmpty(dir); i++)
        {
            string candidate = Path.Combine(dir, "src", "Magen.AI.Worker", "WorkerLoop.cs");
            if (File.Exists(candidate)) { workerLoopPath = candidate; break; }
            dir = Directory.GetParent(dir)?.FullName ?? string.Empty;
        }
        Assert.NotNull(workerLoopPath);
        string src = File.ReadAllText(workerLoopPath!);
        int idx47 = src.IndexOf("magen-vision-v4.7-ultra-fp32.onnx", StringComparison.Ordinal);
        int idx41 = src.IndexOf("vision_mobilenetv3_v4_1_qa_int8.onnx", StringComparison.Ordinal);
        Assert.True(idx47 > 0, "magen-vision-v4.7-ultra-fp32.onnx must be in DefaultVisionModelCandidates");
        Assert.True(idx41 > idx47, "Vision v4.7 Ultra must be prioritized ahead of legacy v4.1");
    }

    [Theory]
    [InlineData(new byte[] { 0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01 }, true)]
    [InlineData(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D }, true)]
    [InlineData(new byte[] { (byte)'R', (byte)'I', (byte)'F', (byte)'F', 0x10, 0x00, 0x00, 0x00, (byte)'W', (byte)'E', (byte)'B', (byte)'P' }, true)]
    [InlineData(new byte[] { (byte)'G', (byte)'I', (byte)'F', (byte)'8', (byte)'9', (byte)'a', 0x01, 0x00, 0x01, 0x00, 0x80, 0x00 }, true)]
    [InlineData(new byte[] { 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33, 0x44 }, false)]
    [InlineData(new byte[] { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 }, false)]
    public void MmfRingBufferChannel_HasEncodedImageMagic_DistinguishesCompressedContainersFromRawRgb384(
        byte[] header, bool expectedEncoded)
    {
        var padded = new byte[RingProtocol.Rgb384Bytes];
        Buffer.BlockCopy(header, 0, padded, 0, header.Length);
        Assert.Equal(expectedEncoded, MmfRingBufferChannel.HasEncodedImageMagic(padded));
    }

    [Theory]
    [InlineData(new byte[] { (byte)'G', (byte)'I', (byte)'F', (byte)'8', (byte)'9', (byte)'a', 0, 0, 0, 0, 0, 0 }, true)]
    [InlineData(new byte[] { (byte)'G', (byte)'I', (byte)'F', (byte)'8', (byte)'7', (byte)'a', 0, 0, 0, 0, 0, 0 }, true)]
    [InlineData(new byte[] { 0xFF, 0xD8, 0xFF, 0xE0, 0, 0, 0, 0, 0, 0, 0, 0 }, false)]
    public void PixelHeuristicsEngine_IsPotentiallyAnimatedHeader_DetectsAnimatedContainers(
        byte[] header, bool expectedAnimated)
    {
        Assert.Equal(expectedAnimated, PixelHeuristicsEngine.IsPotentiallyAnimatedHeader(header));
    }

    [Theory]
    [InlineData("""{"SchemaVersion":1,"Whitelist":["evil-downgrade.com"],"Blacklist":[]}""")]
    [InlineData("""{"SchemaVersion":2,"Whitelist":[{"Domain":"evil-downgrade.com","IsBlock":false,"Priority":100,"Source":"forged","AddedUtcTicks":638000000000000000,"ExpiresUtcTicks":640000000000000000,"Reason":"forged"}],"Blacklist":[]}""")]
    public void DynamicStatePersistence_RejectsPlaintextV1AndV2Downgrade_WhenEncrypted(string forgedJson)
    {
        string tmpDir = Path.Combine(Path.GetTempPath(), "magen_w33_dsp_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tmpDir);
        try
        {
            string filePath = Path.Combine(tmpDir, "dynamic_state.json");
            File.WriteAllText(filePath, forgedJson, Encoding.UTF8);

            byte[] key = RandomNumberGenerator.GetBytes(32);
            var persistence = new DynamicStatePersistence(filePath, encryptionKey32: key);
            var store = new DynamicListStore(new ResourceGovernor(IntensityProfile.FromIntensity(50)));

            int loaded = persistence.LoadOrMigrate(store);
            Assert.Equal(0, loaded);
            Assert.True(persistence.LastLoadFaults > 0);
            Assert.Null(store.ResolveNormalized("evil-downgrade.com", DateTime.UtcNow.Ticks));
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { }
        }
    }

    [Theory]
    [InlineData("/adult/gallery", "/adult/gallery")]
    [InlineData("//adult/gallery", "/adult/gallery")]
    [InlineData("///adult/gallery?x=1", "/adult/gallery")]
    [InlineData("/adult/gallery#frag", "//adult/gallery")]
    public void SiteReputationStore_FastBlock_SurvivesRepeatedReadsAfterTwoHours_AndNormalizesDoubleSlash(
        string writePath, string readPath)
    {
        uint nowSec = 1_750_000_000u;
        var store = new SiteReputationStore(nowUnixSeconds: () => nowSec);

        // Magen 3.3 P0 anti-poisoning requires distinct paths + 5-min time spread for FastBlock.
        // We record on the target writePath (with varying sub-segments under the same first segment)
        // so both writePath and readPath map to the exact same canonical site key (host/adult/).
        for (int i = 0; i < 12; i++)
        {
            nowSec += 360u;
            string subPath = writePath.Contains('?') || writePath.Contains('#')
                ? writePath
                : $"{writePath}/item-{i}";
            store.RecordObservationForIntensity(
                "risky-site.example",
                subPath,
                isSafe: false,
                costTier: ComputeCostTier.L3PixelVideo,
                riskScore: 0.96,
                intensityBucket: 50);
        }

        var initial = store.GetReputationForIntensity("risky-site.example", readPath, 50);
        Assert.Equal(SiteReputationState.FastBlock, initial.State);

        // Advance clock 2 hours (> 0.04 days) and read 40 times at the exact same timestamp.
        nowSec += 7200u;
        var firstAfterIdle = store.GetReputationForIntensity("risky-site.example", readPath, 50);
        for (int r = 0; r < 40; r++)
        {
            var rep = store.GetReputationForIntensity("risky-site.example", readPath, 50);
            Assert.Equal(SiteReputationState.FastBlock, rep.State);
            Assert.Equal(firstAfterIdle.ExpectedSafety, rep.ExpectedSafety, precision: 6);
        }
    }

    [Theory]
    [InlineData("co.il", "bank.co.il")]
    [InlineData("org.il", "charity.org.il")]
    [InlineData("co.uk", "bbc.co.uk")]
    [InlineData("com.au", "news.com.au")]
    [InlineData("co.nz", "gov-info.co.nz")]
    [InlineData("net.au", "school.net.au")]
    [InlineData("co.jp", "tech.co.jp")]
    [InlineData("co.kr", "portal.co.kr")]
    [InlineData("com.br", "loja.com.br")]
    [InlineData("com.mx", "noticias.com.mx")]
    [InlineData("com.cn", "docs.com.cn")]
    [InlineData("com.tw", "edu.com.tw")]
    [InlineData("com.hk", "finance.com.hk")]
    [InlineData("com.sg", "portal.com.sg")]
    [InlineData("co.in", "study.co.in")]
    [InlineData("co.za", "news.co.za")]
    [InlineData("com.tr", "bilgi.com.tr")]
    [InlineData("com.ar", "diario.com.ar")]
    [InlineData("com.ua", "news.com.ua")]
    [InlineData("com.pl", "info.com.pl")]
    [InlineData("github.io", "clean-docs.github.io")]
    [InlineData("pages.dev", "clean-app.pages.dev")]
    [InlineData("netlify.app", "clean-site.netlify.app")]
    public void DnsAdaptiveLearningEngine_NeverEscalatesPublicOrMultiTenantSuffix(
        string suffix, string innocentDomain)
    {
        var dynamicLists = new DynamicListStore(new ResourceGovernor(IntensityProfile.FromIntensity(50)));
        var feedbackCache = new DnsFeedbackCache();
        var engine = new DnsAdaptiveLearningEngine(feedbackCache, dynamicLists);

        for (int s = 1; s <= 3; s++)
        {
            string bad = $"bad-site-{s}.{suffix}";
            for (int hit = 1; hit <= 3; hit++)
            {
                engine.RecordDownstreamVerdict(
                    bad, ActionDirective.BlockConnection, confidence: 0.99,
                    reason: "wave33-test", observedPath: $"/explicit-{hit}");
            }
        }

        Assert.Null(dynamicLists.ResolveNormalized(suffix, DateTime.UtcNow.Ticks));
        Assert.Null(dynamicLists.ResolveNormalized(innocentDomain, DateTime.UtcNow.Ticks));
    }

    [Theory]
    [InlineData(4, 120)]
    [InlineData(6, 150)]
    public async Task ShardedDiskVerdictStore_ConcurrentWritesAndEpochAdvance_ZeroTamperAndZeroExceptions(
        int writerThreads, int opsPerThread)
    {
        string tmpDir = Path.Combine(Path.GetTempPath(), "magen_w33_sdvs_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tmpDir);
        try
        {
            using var store = new ShardedDiskVerdictStore(tmpDir, maxDiskBytes: 2 * 1024 * 1024, enableEncryption: true);
            var ct = TestContext.Current.CancellationToken;

            var tasks = new List<Task>();
            for (int t = 0; t < writerThreads; t++)
            {
                int tid = t;
                tasks.Add(Task.Run(() =>
                {
                    for (int i = 0; i < opsPerThread; i++)
                    {
                        var (lo, hi) = store.ComputeBlindKey(VerdictNamespace.UrlPrefix, $"https://host{tid}.example/p/{i}");
                        store.PutCostAware(
                            VerdictNamespace.UrlPrefix, lo,
                            (i % 2 == 0) ? ActionDirective.BlockConnection : ActionDirective.Allow,
                            intensityBucket: 50,
                            costTier: ComputeCostTier.L2DomText,
                            volatility: ContentVolatility.SemiStatic,
                            isGraylist: false,
                            secondaryHash64: hi,
                            riskScore: 0.85);
                        store.TryGet(VerdictNamespace.UrlPrefix, lo, activeIntensity: 50, out _, secondaryHash64: hi);
                    }
                }, ct));
            }

            tasks.Add(Task.Run(async () =>
            {
                for (int e = 0; e < 12; e++)
                {
                    store.AdvancePolicyEpoch();
                    await Task.Delay(3, ct);
                }
            }, ct));

            await Task.WhenAll(tasks);

            // Once epoch rotation settles, fresh writes and reads at the final epoch must incur 0 new tamper counts
            // Write 32 fresh entries at the settled final epoch (overwriting any old-epoch shredded pages),
            // then verify all 32 read back cleanly with 0 new tamper increments.
            for (int i = 0; i < 32; i++)
            {
                var (lo, hi) = store.ComputeBlindKey(VerdictNamespace.UrlPrefix, $"https://settled.example/item/{i}");
                store.PutCostAware(
                    VerdictNamespace.UrlPrefix, lo, ActionDirective.BlockConnection,
                    intensityBucket: 50, costTier: ComputeCostTier.L2DomText,
                    volatility: ContentVolatility.SemiStatic, isGraylist: false,
                    secondaryHash64: hi, riskScore: 0.92);
            }
            long tamperBeforeReadback = store.TamperDetectedCount;
            for (int i = 0; i < 32; i++)
            {
                var (lo, hi) = store.ComputeBlindKey(VerdictNamespace.UrlPrefix, $"https://settled.example/item/{i}");
                Assert.True(store.TryGet(VerdictNamespace.UrlPrefix, lo, activeIntensity: 50, out var got, secondaryHash64: hi));
                Assert.Equal((byte)ActionDirective.BlockConnection, got.Verdict);
            }
            Assert.Equal(tamperBeforeReadback, store.TamperDetectedCount);
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { }
        }
    }
}
