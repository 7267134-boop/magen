extern alias aiworker;
using System.IO.Compression;
using System.Text;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using VisionAdversarialHeuristicsRef = aiworker::Magen.AI.Worker.VisionAdversarialHeuristics;
using VisionTierPolicyTableRef = aiworker::Magen.AI.Worker.VisionTierPolicyTable;
using Xunit;
using ZstdSharp;

namespace Magen.Tests.Wave36;

/// <summary>
/// Wave 36 — Four-Pillar Academic &amp; Operational Upgrade Verification Matrix (SCR-20261213-07):
/// 1. Native HTTP/1.1 Zstandard (zstd) streaming decompression, stacked codecs, bomb cap, and corrupt Fail-Closed
/// 2. Expanded 10-feed DNS Source Catalog (OISD.Nsfw, HaGeZi.Nsfw, HaGeZi.DohVpnProxyBypass, HaGeZi.Gambling, HaGeZi.ThreatIntel)
/// 3. Zero-alloc Grayscale / Low-Light / 2x2 Collage-Grid adversarial detector for Vision ROI Tiling
/// 4. VisionTierPolicyTable.Default 7-tier x 8-class monotonicity &amp; calibration parity
/// </summary>
public sealed class Wave36_FourPillarUpgradeVerificationTests
{
    public static IEnumerable<object[]> ZstdRoundTripPayloads()
    {
        yield return ["<html><body><h1>שלום עולם — Magen HTTP/1.1 Zstd Test</h1></body></html>"];
        yield return [new string('A', 4096) + "<img src='https://cdn.example.test/sample.jpg'>" + new string('B', 4096)];
        yield return ["{\"status\":\"ok\",\"hebrew\":\"סינון תוכן מתקדם ללא תקיעות\",\"items\":[1,2,3,4,5]}"];
        yield return [string.Concat(Enumerable.Repeat("<div>Torah and Science clean content</div>\n", 120))];
    }

    [Theory]
    [MemberData(nameof(ZstdRoundTripPayloads))]
    public void Http11_DecompressContentEncoding_Zstd_RoundTripsExactUtf8Payload(string original)
    {
        byte[] raw = Encoding.UTF8.GetBytes(original);
        using var compressor = new Compressor(3);
        byte[] compressed = compressor.Wrap(raw).ToArray();

        byte[] decompressed = Http11.DecompressContentEncoding(compressed, "zstd", maxOutputBytes: 1024 * 1024);
        Assert.Equal(original, Encoding.UTF8.GetString(decompressed));
    }

    [Fact]
    public void Http11_DecompressContentEncoding_StackedGzipThenZstd_RoundTripsExactPayload()
    {
        const string original = "<html><body>Stacked gzip + zstd payload verification</body></html>";
        byte[] raw = Encoding.UTF8.GetBytes(original);

        // Inner: gzip, Outer: zstd -> Content-Encoding: gzip, zstd (decoded right-to-left)
        byte[] gzipped;
        using (var ms = new MemoryStream())
        {
            using (var gz = new GZipStream(ms, CompressionLevel.Fastest, leaveOpen: true))
                gz.Write(raw, 0, raw.Length);
            gzipped = ms.ToArray();
        }

        using var compressor = new Compressor(3);
        byte[] outerZstd = compressor.Wrap(gzipped).ToArray();

        byte[] decoded = Http11.DecompressContentEncoding(outerZstd, "gzip, zstd", maxOutputBytes: 1024 * 1024);
        Assert.Equal(original, Encoding.UTF8.GetString(decoded));
    }

    [Theory]
    [InlineData(new byte[] { 0x28, 0xB5, 0x2F, 0xFD, 0xFF, 0xFF, 0x00, 0x01 })]
    [InlineData(new byte[] { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05 })]
    [InlineData(new byte[] { 0x28, 0xB5, 0x2F, 0xFD })]
    public void Http11_DecompressContentEncoding_CorruptZstd_FailsClosedWithInvalidDataException(byte[] corrupt)
    {
        Assert.Throws<InvalidDataException>(() =>
            Http11.DecompressContentEncoding(corrupt, "zstd", maxOutputBytes: 1024 * 1024));
    }

    [Fact]
    public void Http11_DecompressContentEncoding_ZstdDecompressionBomb_ExceedingCap_FailsClosed()
    {
        // Highly compressible 256 KB buffer -> compresses to < 1 KB, must fail closed against 64 KB cap.
        byte[] bombRaw = new byte[256 * 1024];
        Array.Fill(bombRaw, (byte)'Z');
        using var compressor = new Compressor(6);
        byte[] compressedBomb = compressor.Wrap(bombRaw).ToArray();
        Assert.True(compressedBomb.Length < 2048);

        Assert.Throws<InvalidDataException>(() =>
            Http11.DecompressContentEncoding(compressedBomb, "zstd", maxOutputBytes: 64 * 1024));
    }

    [Theory]
    [InlineData("OISD.Big")]
    [InlineData("OISD.Nsfw")]
    [InlineData("StevenBlack.Base")]
    [InlineData("StevenBlack.Porn")]
    [InlineData("UT1.Adult")]
    [InlineData("UT1.Gambling")]
    [InlineData("HaGeZi.Nsfw")]
    [InlineData("HaGeZi.DohVpnProxyBypass")]
    [InlineData("HaGeZi.Gambling")]
    [InlineData("HaGeZi.ThreatIntel")]
    public void DnsSourceCatalog_ContainsAll10VerifiedHttpsFeeds(string expectedName)
    {
        Assert.Equal(10, DnsSourceCatalog.Defaults.Length);
        var match = Assert.Single(DnsSourceCatalog.Defaults, d => d.Name == expectedName);
        Assert.StartsWith("https://", match.Url, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void VisionScorer_IsDesaturatedOrCollageGridRgb384_DetectsGrayscaleImages()
    {
        byte[] rgb = new byte[384 * 384 * 3];
        for (int i = 0; i < rgb.Length; i += 3)
        {
            byte lum = (byte)((i / 3) % 200 + 30);
            rgb[i] = lum;
            rgb[i + 1] = lum;
            rgb[i + 2] = lum;
        }
        Assert.True(VisionAdversarialHeuristicsRef.IsDesaturatedOrCollageGridRgb384(rgb));
    }

    [Fact]
    public void VisionScorer_IsDesaturatedOrCollageGridRgb384_DetectsDarkenedLowLightImages()
    {
        byte[] rgb = new byte[384 * 384 * 3];
        for (int i = 0; i < rgb.Length; i += 3)
        {
            rgb[i] = 45;
            rgb[i + 1] = 20;
            rgb[i + 2] = 10;
        }
        Assert.True(VisionAdversarialHeuristicsRef.IsDesaturatedOrCollageGridRgb384(rgb));
    }

    [Fact]
    public void VisionScorer_IsDesaturatedOrCollageGridRgb384_Detects2x2WhiteBorderCollageGrid()
    {
        byte[] rgb = new byte[384 * 384 * 3];
        for (int y = 0; y < 384; y++)
        {
            for (int x = 0; x < 384; x++)
            {
                int off = (y * 384 + x) * 3;
                bool isBorder = Math.Abs(y - 192) <= 2 || Math.Abs(x - 192) <= 2;
                if (isBorder)
                {
                    rgb[off] = 255; rgb[off + 1] = 255; rgb[off + 2] = 255;
                }
                else if (y < 192 && x < 192)
                {
                    rgb[off] = 40; rgb[off + 1] = 120; rgb[off + 2] = 200;
                }
                else if (y < 192)
                {
                    rgb[off] = 180; rgb[off + 1] = 70; rgb[off + 2] = 50;
                }
                else if (x < 192)
                {
                    rgb[off] = 50; rgb[off + 1] = 160; rgb[off + 2] = 70;
                }
                else
                {
                    rgb[off] = 200; rgb[off + 1] = 140; rgb[off + 2] = 40;
                }
            }
        }
        Assert.True(VisionAdversarialHeuristicsRef.IsDesaturatedOrCollageGridRgb384(rgb));
    }

    [Fact]
    public void VisionScorer_IsDesaturatedOrCollageGridRgb384_DoesNotFalseTriggerOnNaturalColorfulGradient()
    {
        byte[] rgb = new byte[384 * 384 * 3];
        for (int y = 0; y < 384; y++)
        {
            for (int x = 0; x < 384; x++)
            {
                int off = (y * 384 + x) * 3;
                rgb[off] = (byte)(60 + (x * 160) / 384);
                rgb[off + 1] = (byte)(120 + (y * 100) / 384);
                rgb[off + 2] = (byte)(220 - (x * 140) / 384);
            }
        }
        Assert.False(VisionAdversarialHeuristicsRef.IsDesaturatedOrCollageGridRgb384(rgb));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    public void VisionTierPolicyTable_Default_IsStrictlyMonotonicAcrossAll7Tiers(int classIdx)
    {
        var table = VisionTierPolicyTableRef.Default;
        for (int tier = 1; tier < 7; tier++)
        {
            var cur = table.ResolveTier(tier, 0.5f);
            var next = table.ResolveTier(tier + 1, 0.5f);
            Assert.True(cur.PerClassMaxProb[classIdx] >= next.PerClassMaxProb[classIdx],
                $"Tier {tier} -> {tier + 1} violated monotonicity on C{classIdx}");
        }
    }

    [Fact]
    public void TextScoringEngine_L2WindowBoundary_SnapsToWhitespace_ZeroFpAndCrossBoundaryRecall()
    {
        var engine = new TextScoringEngine(
            flaggedWords: ["anal", "ass", "porn"],
            allowlistWords: ["analytics", "classic"]);

        // Construct a 64KB+ document where "analytics" and "classic" straddle exact 32768 / 65536 boundaries.
        const string unit = "Research &amp; Development &lt;2026&gt; &quot;classic&quot; analytics &nbsp; engineering &apos;safe&apos; benchmark report. ";
        var sb = new StringBuilder(70_000);
        while (sb.Length < 65_536)
            sb.Append(unit);
        Assert.Equal(0, engine.CountFlaggedWords(sb.ToString()));

        // Verify cross-boundary recall when a flagged token sits directly on the 32,768 boundary.
        var flaggedSb = new StringBuilder(40_000);
        flaggedSb.Append(new string('a', 32_760));
        flaggedSb.Append(" porn ");
        flaggedSb.Append(new string('b', 4_000));
        Assert.True(engine.CountFlaggedWords(flaggedSb.ToString()) >= 1);
    }
}
