using System;
using System.IO;
using System.Text;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave41_AlgoOptimization;

/// <summary>
/// SCR-20261214-17-v2: Algorithmic, Database, Cache, Eviction &amp; Pipeline I/O Convergence Tests.
/// Zero overlap with SCR-20261214-16 (Vision AI Wave34/37-40); validates cross-patch ABI parity.
/// </summary>
public sealed class AlgoDbCachePipelineTests
{
    [Fact]
    public void VerdictCache_ScanResistantEviction_RetainsHotZipfianKeys()
    {
        var now = new DateTimeOffset(2026, 12, 14, 12, 0, 0, TimeSpan.Zero);
        using var cache = new VerdictCache(capacity: 32, utcNow: () => now);

        for (int i = 0; i < 8; i++)
        {
            cache.Store(false, $"hot{i}.example.org", "h", 1u,
                UnifiedVerdict.CreateAllow(Guid.NewGuid(), SourceLayer.DnsReputation, 0.05));
            for (int hit = 0; hit < 5; hit++)
            {
                Assert.True(cache.TryGetDirective(false, $"hot{i}.example.org", "h", 1u, out _));
            }
        }

        for (int s = 0; s < 100; s++)
        {
            cache.Store(false, $"scan{s}.bad.example", "h", 1u,
                UnifiedVerdict.CreateBlock(Guid.NewGuid(), SourceLayer.DnsReputation, 0.99,
                    Constants.VerdictSeverityThresholdBlock, ReasonCode.DomainBlocked));
        }

        int survived = 0;
        for (int i = 0; i < 8; i++)
        {
            if (cache.TryGetDirective(false, $"hot{i}.example.org", "h", 1u, out _))
                survived++;
        }
        Assert.True(survived >= 4, $"Expected hot Zipfian keys to survive 1-hit scan flood, got {survived}/8.");
    }

    [Fact]
    public void RadixRuleSet_EnforcesDenyBias_WhenAllowAndBlockShareExactDepth()
    {
        using var radix = new RadixRuleSet();
        radix.Allow("dual.example.com");
        radix.Block("dual.example.com");
        Assert.Equal(VerdictKind.Block, radix.Evaluate("dual.example.com"));
    }

    [Fact]
    public void DnsHeuristicAnalyzer_DetectsDohEndpointsAndIpLiterals()
    {
        var doh = DnsHeuristicAnalyzer.Analyze("1.1.1.1", 50.0);
        Assert.Equal(VerdictKind.Block, doh.Verdict);
        Assert.Equal(DnsCategory.DohVpnBypass, doh.Categories);

        var ipLit = DnsHeuristicAnalyzer.Analyze("203.0.113.42", 50.0);
        Assert.Equal(VerdictKind.Block, ipLit.Verdict);
    }

    [Fact]
    public void Http11Filter_BlocksH2cUpgradeSmuggling_AndTrailingCommaContentLength()
    {
        byte[] h2c = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: x.com\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n");
        Assert.False(Http11Filter.IsWebSocketUpgradeRequest(h2c));

        byte[] ws = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: x.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
        Assert.True(Http11Filter.IsWebSocketUpgradeRequest(ws));

        byte[] badCl = Encoding.ASCII.GetBytes("POST / HTTP/1.1\r\nHost: x.com\r\nContent-Length: 42,\r\n\r\n");
        Assert.False(Http11Filter.TryGetContentLength(badCl, out _));
    }

    [Fact]
    public void ScriptDetector_IgnoresHtmlTagsOnNonLatinMarkup()
    {
        string arabicHtml = "<div class=\"article-wrapper\" data-id=\"12345\"><p>مرحبا بكم في موقع الأخبار اليومي</p></div>";
        Assert.Equal(ScriptTag.Arabic, ScriptDetector.Detect(arabicHtml));
    }

    [Fact]
    public void TextScoringEngine_DecodesUrlPercentAndJsonUnicode()
    {
        Assert.Equal("porn", TextScoringEngine.DecodeUrlPercent("%70%6f%72%6e"));
        Assert.Equal("porn", TextScoringEngine.DecodeJsonUnicode("\\u0070\\u006f\\u0072\\u006e"));
    }

    [Fact]
    public void VisionRulesEngine_NeverBlindlyAllowsWhenAiFlagsTorsoOrOtherSkin()
    {
        var lowSkin = new PixelHeuristicsEngine.PixelHeuristicResult(SkinPercent: 0.8, LargestBlobPercent: 0.5, AnomalyPercent: 0.0, Escalate: true);
        var verdict = VisionRulesEngine.Combine(in lowSkin, VisionRulesEngine.VisionLabel.Torso);
        Assert.Equal(VisionRulesEngine.Verdict.AllowWithFlag, verdict);
    }

    [Fact]
    public void HalachicModestyProfile_All101PointsAndFractionalBoundariesAreMonotonic()
    {
        double prev = HalachicModestyProfile.ComputeCanonicalVisionThreshold0To1(0.0);
        for (int i = 1; i <= 100; i++)
        {
            double cur = HalachicModestyProfile.ComputeCanonicalVisionThreshold0To1(i);
            Assert.True(prev >= cur - 1e-12, $"Non-monotonic jump between intensity {i - 1} ({prev}) and {i} ({cur}).");
            prev = cur;
        }

        double t140 = HalachicModestyProfile.ComputeCanonicalVisionThreshold0To1(14.0);
        double t144 = HalachicModestyProfile.ComputeCanonicalVisionThreshold0To1(14.4);
        double t150 = HalachicModestyProfile.ComputeCanonicalVisionThreshold0To1(15.0);
        Assert.True(t140 >= t144 && t144 >= t150, $"Non-monotonic fractional thresholds: 14.0={t140}, 14.4={t144}, 15.0={t150}");
    }

    [Fact]
    public void SniExtractor_DetectsEncryptedClientHelloExtension()
    {
        byte[] ch = new byte[5 + 4 + 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + 4];
        ch[0] = 0x16; ch[1] = 0x03; ch[2] = 0x01;
        ch[43] = 0; // session id len
        ch[44] = 0; ch[45] = 2; // cipher suites len = 2
        ch[48] = 1; // compression len = 1
        ch[50] = 0; ch[51] = 4; // extensions len = 4
        ch[52] = 0xFE; ch[53] = 0x0D; // ECH extension type
        ch[54] = 0x00; ch[55] = 0x00; // ECH length = 0
        Assert.True(SniExtractor.HasEchExtension(ch));
    }

    [Fact]
    public void VideoStreamExtractor_CodecTagAbi_MatchesCanonicalMediaFoundationContract()
    {
        // Canonical ABI shared with SCR-20261214-16 MediaFoundationKeyframeDecoder:
        // 1=H264, 2=HEVC, 3=VP8, 4=VP9, 5=AV1
        Assert.Equal((ushort)1, VideoStreamExtractor.ResolveCodecTag("avc1"));
        Assert.Equal((ushort)1, VideoStreamExtractor.ResolveCodecTag("H264"));
        Assert.Equal((ushort)2, VideoStreamExtractor.ResolveCodecTag("hvc1"));
        Assert.Equal((ushort)2, VideoStreamExtractor.ResolveCodecTag("V_MPEGH/ISO/HEVC"));
        Assert.Equal((ushort)3, VideoStreamExtractor.ResolveCodecTag("vp08"));
        Assert.Equal((ushort)3, VideoStreamExtractor.ResolveCodecTag("V_VP8"));
        Assert.Equal((ushort)4, VideoStreamExtractor.ResolveCodecTag("vp09"));
        Assert.Equal((ushort)4, VideoStreamExtractor.ResolveCodecTag("V_VP9"));
        Assert.Equal((ushort)5, VideoStreamExtractor.ResolveCodecTag("av01"));
        Assert.Equal((ushort)5, VideoStreamExtractor.ResolveCodecTag("V_AV1"));
    }

    [Fact]
    public void PerShardCuckooFilter_AddLookupDelete_MaintainsIntegrity()
    {
        var filter = new PerShardCuckooFilter(capacityKeys: 1024);
        for (ulong k = 1; k <= 250; k++)
        {
            Assert.True(filter.Add(k * 0x9E3779B97F4A7C15UL));
        }

        for (ulong k = 1; k <= 250; k++)
        {
            Assert.True(filter.MayContain(k * 0x9E3779B97F4A7C15UL));
        }

        Assert.True(filter.Delete(1UL * 0x9E3779B97F4A7C15UL));
        Assert.True(filter.Count >= 249);
    }

    [Fact]
    public void PerceptualHashIndex_RejectsDegenerateHashes_AndRoundTripsEncryptedSnapshotOnDisk()
    {
        Assert.True(PerceptualHashIndex.IsDegenerateHash(0UL));
        Assert.True(PerceptualHashIndex.IsDegenerateHash(ulong.MaxValue));
        Assert.False(PerceptualHashIndex.IsDegenerateHash(0xA5A5_5A5A_3C3C_C3C3UL));
        Assert.True(PerceptualHashIndex.MinIndexableQualityScore > 0);

        string tempFile = Path.Combine(Path.GetTempPath(), $"magen-phash-gate-{Guid.NewGuid():N}.bin");
        byte[] key32 = new byte[32];
        for (int i = 0; i < key32.Length; i++) key32[i] = (byte)(i + 17);

        try
        {
            using (var writer = new PerceptualHashIndex(capacity: 64))
            {
                writer.Index(0xA5A5_5A5A_3C3C_C3C3UL, ActionDirective.BlockConnection, 50, TimeSpan.FromHours(1));
                int saved = writer.SaveEncryptedSnapshot(tempFile, key32);
                Assert.Equal(1, saved);
            }

            using (var reader = new PerceptualHashIndex(capacity: 64))
            {
                int loaded = reader.LoadEncryptedSnapshot(tempFile, key32);
                Assert.Equal(1, loaded);
                Assert.True(reader.TryFindNearMatch(0xA5A5_5A5A_3C3C_C3C3UL, 50, out var directive));
                Assert.Equal(ActionDirective.BlockConnection, directive);
            }
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }

    [Fact]
    public void UrlPrefixRuleStore_RejectsBarePublicSuffix_AndEnforcesNormalization()
    {
        Assert.True(UrlPrefixRuleStore.IsBarePublicSuffix("co.il".AsSpan()));
        Assert.True(UrlPrefixRuleStore.IsBarePublicSuffix("com".AsSpan()));
        Assert.False(UrlPrefixRuleStore.IsBarePublicSuffix("news.co.il".AsSpan()));
        Assert.Equal("/safe/path", UrlPrefixRuleStore.NormalizePath("/safe/./sub/../path"));
    }

    [Fact]
    public void SiteReputationStore_IdentifiesMultiTenantSharedHosts()
    {
        Assert.True(SiteReputationStore.IsMultiTenantSharedHost("github.io"));
        Assert.True(SiteReputationStore.IsMultiTenantSharedHost("sites.google.com"));
        Assert.False(SiteReputationStore.IsMultiTenantSharedHost("dedicated-single-owner.example.org"));
    }
}
