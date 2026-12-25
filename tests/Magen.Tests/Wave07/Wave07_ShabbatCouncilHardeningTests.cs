using System;
using System.Buffers.Binary;
using System.IO;
using System.Threading.Tasks;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Shared;
using Magen.Tests.MegaSuites.Suite_Algo01_VisionColor;
using SkiaSharp;
using Xunit;

namespace Magen.Tests.Wave07;

/// <summary>
/// Wave 07 (SCR-20261222-07) Shabbat Council Cross-Agent Hardening Suite.
/// Stress-tests boundary conditions, adversarial byte patterns, intensity monotonicity,
/// Fitzpatrick I-VI ramp detection, buffer alignment bounds, and pHash/DHash space isolation
/// across all 7 remediated bugs (CRIT-16, HIGH-69, HIGH-70, HIGH-71, HIGH-72, HIGH-73, HIGH-74).
/// </summary>
public sealed class Wave07_ShabbatCouncilHardeningTests
{
    private static byte[] BuildAvccNalu(params byte[] body)
    {
        byte[] buf = new byte[4 + body.Length];
        BinaryPrimitives.WriteUInt32BigEndian(buf, (uint)body.Length);
        body.CopyTo(buf, 4);
        return buf;
    }

    private static byte[] BuildMp4Box(string type, byte[] payload)
    {
        byte[] box = new byte[8 + payload.Length];
        BinaryPrimitives.WriteUInt32BigEndian(box, (uint)box.Length);
        box[4] = (byte)type[0];
        box[5] = (byte)type[1];
        box[6] = (byte)type[2];
        box[7] = (byte)type[3];
        payload.CopyTo(box, 8);
        return box;
    }

    private static byte[] BuildMp4WithMdat(byte[] mdatPayload)
    {
        byte[] ftypPayload = new byte[8];
        "isom"u8.CopyTo(ftypPayload);
        byte[] ftyp = BuildMp4Box("ftyp", ftypPayload);
        byte[] mdat = BuildMp4Box("mdat", mdatPayload);
        byte[] combined = new byte[ftyp.Length + mdat.Length];
        ftyp.CopyTo(combined, 0);
        mdat.CopyTo(combined, ftyp.Length);
        return combined;
    }

    private static byte[] BuildHvcC(byte lengthSizeMinusOne = 3)
    {
        byte[] h = new byte[23];
        h[0] = 0x01;
        h[21] = (byte)(0xFC | (lengthSizeMinusOne & 0x03));
        return h;
    }

    // =========================================================================
    // 1. CRIT-16: Full Intensity Curve Parity (0..100) for ScanStreamAsync vs ScanBufferedSpan
    // =========================================================================

    [Theory]
    [InlineData(0.0)]
    [InlineData(5.0)]
    [InlineData(10.0)]
    [InlineData(20.0)]
    [InlineData(25.0)]
    [InlineData(35.0)]
    [InlineData(45.0)]
    [InlineData(50.0)]
    [InlineData(60.0)]
    [InlineData(70.0)]
    [InlineData(75.0)]
    [InlineData(80.0)]
    [InlineData(85.0)]
    [InlineData(90.0)]
    [InlineData(95.0)]
    [InlineData(100.0)]
    public async Task W07S_001_Crit16_FullIntensityCurve_StreamAndSpanNeverAllowUnscanned(double intensity)
    {
        byte[] mp4 = BuildMp4WithMdat(BuildAvccNalu(0x65, 0x88, 0x84, 0x21, 0xDE, 0xAD, 0xBE, 0xEF));
        using var bridge = new MagenInspectV3Bridge(
            new VideoStreamExtractor(),
            new FastVideoFrameScanner(),
            HalachicModestyPolicyBinder.Default,
            initialIntensity: intensity);

        using var ms = new MemoryStream(mp4);
        var streamRep = await bridge.ScanStreamAsync(ms, TestContext.Current.CancellationToken);
        var spanRep = bridge.ScanBufferedSpan(mp4, intensity, TestContext.Current.CancellationToken);

        Assert.NotEqual(VideoScanDecision.Allow, streamRep.Decision);
        Assert.NotEqual(VideoScanDecision.Allow, spanRep.Decision);
        Assert.Equal(spanRep.Decision, streamRep.Decision);
        Assert.Equal(0, streamRep.FramesScanned);
    }

    // =========================================================================
    // 2. HIGH-70: Exhaustive H.264 Non-IDR Slice vs HEVC Parameter Set Byte Matrix
    // =========================================================================

    [Theory]
    [InlineData(0x41, 0x9A)]
    [InlineData(0x41, 0x9B)]
    [InlineData(0x41, 0x9E)]
    [InlineData(0x41, 0xE0)]
    [InlineData(0x41, 0x00)]
    [InlineData(0x41, 0x02)]
    [InlineData(0x41, 0x44)]
    [InlineData(0x41, 0x88)]
    [InlineData(0x21, 0x9A)]
    [InlineData(0x01, 0x9A)]
    [InlineData(0x61, 0x9A)]
    [InlineData(0x06, 0x05)]
    [InlineData(0x09, 0x10)]
    [InlineData(0x43, 0x9A)]
    [InlineData(0x45, 0x9A)]
    public void W07S_002_High70_H264LeadingNalusBeforeIdr_NeverMisclassifiedAsHevc(byte nal0, byte nal1)
    {
        byte[] lead = BuildAvccNalu(nal0, nal1, 0x11, 0x22, 0x33);
        byte[] idr = BuildAvccNalu(0x65, 0x88, 0x84, 0x21, 0xAA, 0xBB);
        byte[] mdat = new byte[lead.Length + idr.Length];
        lead.CopyTo(mdat, 0);
        idr.CopyTo(mdat, lead.Length);

        byte[] mp4 = BuildMp4WithMdat(mdat);
        var extractor = new VideoStreamExtractor();
        using var res = extractor.ExtractFromSpan(mp4, TestContext.Current.CancellationToken);

        Assert.NotEmpty(res.Frames);
        Assert.StartsWith("mp4:mdat:avc-idr", res.Frames[0].Descriptor.SourceTag);
        Assert.DoesNotContain("hevc", res.Frames[0].Descriptor.SourceTag, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(0x20, 0x01)] // HEVC BLA_W_LP (16)
    [InlineData(0x22, 0x01)] // HEVC BLA_W_RADL (17)
    [InlineData(0x24, 0x01)] // HEVC BLA_N_LP (18)
    [InlineData(0x26, 0x01)] // HEVC IDR_W_RADL (19)
    [InlineData(0x28, 0x01)] // HEVC IDR_N_LP (20)
    [InlineData(0x2A, 0x01)] // HEVC CRA_NUT (21)
    public void W07S_003_High70_GenuineHevcVpsAndIrap_ClassifiedAsHevcWith4BytePrefix(byte irap0, byte irap1)
    {
        byte[] vps = BuildAvccNalu(0x40, 0x01, 0x0C, 0x01, 0xFF);
        byte[] irap = BuildAvccNalu(irap0, irap1, 0xAF, 0x11, 0x22, 0x33);
        byte[] mdat = new byte[vps.Length + irap.Length];
        vps.CopyTo(mdat, 0);
        irap.CopyTo(mdat, vps.Length);

        byte[] mp4 = BuildMp4WithMdat(mdat);
        var extractor = new VideoStreamExtractor();
        using var res = extractor.ExtractFromSpan(mp4, TestContext.Current.CancellationToken);

        Assert.Single(res.Frames);
        Assert.StartsWith("mp4:mdat:hevc-", res.Frames[0].Descriptor.SourceTag);
        var payload = res.Frames[0].KeyframeMetadataMemory.Span;
        Assert.Equal(5u, BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(0, 4)));
        Assert.Equal((byte)0x40, payload[4]);
    }

    [Theory]
    [InlineData(256)]
    [InlineData(257)]
    [InlineData(258)]
    [InlineData(260)]
    [InlineData(270)]
    [InlineData(320)]
    [InlineData(400)]
    [InlineData(510)]
    public void W07S_004_High70_HvccLengthPrefix0x000001xx_NeverFalseMatchesAnnexB(int fillerLen)
    {
        byte[] trail = new byte[fillerLen];
        trail[0] = 0x02; // HEVC TRAIL_R (type 1)
        trail[1] = 0x01;
        for (int i = 2; i < trail.Length; i++) trail[i] = 0x33;

        byte[] idr = new byte[] { 0x26, 0x01, 0xAF, 0x44, 0x55, 0x66 };
        byte[] n1 = BuildAvccNalu(trail);
        byte[] n2 = BuildAvccNalu(idr);
        byte[] stream = new byte[n1.Length + n2.Length];
        n1.CopyTo(stream, 0);
        n2.CopyTo(stream, n1.Length);

        byte[] hvcC = BuildHvcC(lengthSizeMinusOne: 3);
        bool ok = VideoStreamExtractor.TryExtractCompressedKeyframePacket(
            stream, hvcC, codecTag: 2, out byte[]? packet, out ushort extraLen);

        Assert.True(ok);
        Assert.NotNull(packet);
        Assert.Equal(hvcC.Length, extraLen);
        ReadOnlySpan<byte> payload = packet.AsSpan(extraLen);
        Assert.Equal(6u, BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(0, 4)));
        Assert.Equal((byte)0x26, payload[4]);
    }

    // =========================================================================
    // 3. HIGH-71: VideoResourceSessionCache Intensity Monotonicity Matrix
    // =========================================================================

    [Theory]
    [InlineData(10, 10, true)]
    [InlineData(10, 25, false)]
    [InlineData(25, 10, true)]
    [InlineData(50, 50, true)]
    [InlineData(50, 85, false)]
    [InlineData(85, 50, true)]
    [InlineData(85, 100, false)]
    [InlineData(100, 10, true)]
    [InlineData(100, 100, true)]
    [InlineData(0, 1, false)]
    public void W07S_005_High71_CleanCacheIntensityMonotonicityMatrix(int recordedIntensity, int activeIntensity, bool expectCleanApplies)
    {
        var cache = new VideoResourceSessionCache();
        string url = $"https://cdn.example.test/v_{recordedIntensity}_{activeIntensity}.mp4";
        cache.Record(url, VideoResourceSessionCache.VideoVerdictState.Clean, codecExtradata: null, intensity: recordedIntensity);

        var state = cache.GetState(url, out _, out int storedIntensity);
        Assert.Equal(VideoResourceSessionCache.VideoVerdictState.Clean, state);
        Assert.Equal(recordedIntensity, storedIntensity);

        // Verify real VideoResourceSessionCache enforcement via ShouldFailClosedOrProbeHttp206 (not inline tautology)
        bool needsProbe = cache.ShouldFailClosedOrProbeHttp206(url, rangeStartByte: 65536, intensity: activeIntensity, out bool immediateBlock);
        Assert.False(immediateBlock);
        Assert.Equal(!expectCleanApplies, needsProbe);
    }

    [Theory]
    [InlineData(10, 10)]
    [InlineData(10, 100)]
    [InlineData(50, 10)]
    [InlineData(85, 25)]
    [InlineData(100, 0)]
    public void W07S_006_High71_BlockedStateAlwaysReturnedAndImmediateBlockOn206(int recordedIntensity, int activeIntensity)
    {
        var cache = new VideoResourceSessionCache();
        string url = $"https://cdn.example.test/blk_{recordedIntensity}_{activeIntensity}.mp4";
        cache.Record(url, VideoResourceSessionCache.VideoVerdictState.Blocked, codecExtradata: null, intensity: recordedIntensity);

        Assert.Equal(VideoResourceSessionCache.VideoVerdictState.Blocked, cache.GetState(url, out _, out _));
        bool failClosed = cache.ShouldFailClosedOrProbeHttp206(url, rangeStartByte: 65536, intensity: activeIntensity, out bool immediateBlock);
        Assert.True(failClosed);
        Assert.True(immediateBlock);
    }

    [Theory]
    [InlineData(10, 85, true)]   // Clean @ 10, active @ 85 -> must NOT trust Clean for 206 Range bypass
    [InlineData(50, 100, true)]  // Clean @ 50, active @ 100 -> must NOT trust Clean for 206 Range bypass
    [InlineData(85, 50, false)]  // Clean @ 85, active @ 50 -> Clean applies, no probe needed
    [InlineData(100, 100, false)]
    public void W07S_007_High71_Http206RangeDecisionRespectsCleanIntensity(int recordedIntensity, int activeIntensity, bool expectFailClosedOrProbe)
    {
        var cache = new VideoResourceSessionCache();
        string url = $"https://cdn.example.test/r206_{recordedIntensity}_{activeIntensity}.mp4";
        cache.Record(url, VideoResourceSessionCache.VideoVerdictState.Clean, codecExtradata: null, intensity: recordedIntensity);

        bool needsProbe = cache.ShouldFailClosedOrProbeHttp206(url, rangeStartByte: 65536, intensity: activeIntensity, out bool immediateBlock);
        Assert.False(immediateBlock);
        Assert.Equal(expectFailClosedOrProbe, needsProbe);
    }

    // =========================================================================
    // 4. HIGH-72: TryResolveFrameDependencyChain & Animated Frame Budget Matrix
    // =========================================================================

    [Theory]
    [InlineData(1)]
    [InlineData(5)]
    [InlineData(32)]
    [InlineData(64)]
    [InlineData(65)]
    [InlineData(128)]
    [InlineData(256)]
    [InlineData(511)]
    public void W07S_008_High72_TryResolveFrameDependencyChain_LinearChainsUpTo512Frames(int targetFrame)
    {
        int total = targetFrame + 1;
        var infos = new SKCodecFrameInfo[total];
        infos[0] = new SKCodecFrameInfo { RequiredFrame = -1 };
        for (int i = 1; i < total; i++)
            infos[i] = new SKCodecFrameInfo { RequiredFrame = i - 1 };

        Span<int> chain = stackalloc int[PixelHeuristicsEngine.MaxAnimatedFrameCount];
        bool ok = PixelHeuristicsEngine.TryResolveFrameDependencyChain(
            infos,
            targetFrame,
            chain,
            out int length,
            out bool truncated);

        Assert.True(ok);
        Assert.False(truncated);
        Assert.Equal(total, length);
        Assert.Equal(0, chain[0]);
        Assert.Equal(targetFrame, chain[length - 1]);
        for (int i = 1; i < length; i++)
            Assert.Equal(chain[i - 1] + 1, chain[i]);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(-100)]
    [InlineData(512)]
    [InlineData(1000)]
    public void W07S_009_High72_TryResolveFrameDependencyChain_HandlesOutOfBoundsTargetSafely(int badTarget)
    {
        var infos = new SKCodecFrameInfo[64];
        Span<int> chain = stackalloc int[PixelHeuristicsEngine.MaxAnimatedFrameCount];
        bool ok = PixelHeuristicsEngine.TryResolveFrameDependencyChain(
            infos,
            badTarget,
            chain,
            out int length,
            out _);

        if (badTarget < 0)
        {
            Assert.False(ok);
            Assert.Equal(0, length);
        }
        else
        {
            Assert.True(ok);
            Assert.Equal(1, length);
            Assert.Equal(badTarget, chain[0]);
        }
    }

    [Theory]
    [InlineData(1, 1)]   // self-cycle
    [InlineData(5, 6)]   // forward reference
    [InlineData(10, 10)] // self-cycle
    [InlineData(20, 25)] // forward reference
    [InlineData(5, -2)]  // invalid negative < -1
    public void W07S_010_High72_TryResolveFrameDependencyChain_RejectsCyclesAndInvalidReqFrames(int target, int badReq)
    {
        var infos = new SKCodecFrameInfo[target + 10];
        infos[0] = new SKCodecFrameInfo { RequiredFrame = -1 };
        for (int i = 1; i < infos.Length; i++)
            infos[i] = new SKCodecFrameInfo { RequiredFrame = i == target ? badReq : i - 1 };

        Span<int> chain = stackalloc int[PixelHeuristicsEngine.MaxAnimatedFrameCount];
        bool ok = PixelHeuristicsEngine.TryResolveFrameDependencyChain(
            infos,
            target,
            chain,
            out int length,
            out _);

        // Breaks cycle/forward-ref/invalid negative cleanly without infinite loop
        Assert.True(ok);
        Assert.Equal(1, length);
        Assert.Equal(target, chain[0]);
    }

    // =========================================================================
    // 5. HIGH-69: PerceptualHashSpace Strict Isolation Across Hamming Distances & Intensities
    // =========================================================================

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    public void W07S_011_High69_PHashNearMatchWithinDistance_NeverMatchesInDHashSpace(int flippedBits)
    {
        using var index = new PerceptualHashIndex();
        var channel = new ImagePhashChannel(perceptualHashIndex: index);
        const ulong baseHash = 0x5A3C_96A5_F00F_1230UL;
        const ulong mirrorHash = 0xA5C3_695A_0FF0_3210UL;

        channel.IndexMirrorInvariant(baseHash, mirrorHash, ActionDirective.BlockConnection, 50, TimeSpan.FromMinutes(10));

        ulong perturbed = baseHash;
        for (int b = 0; b < flippedBits; b++)
            perturbed ^= 1UL << (b * 9);

        bool pHit = channel.TryLookupMirrorInvariant(perturbed, mirrorHash ^ 0xFFFF_FFFF_FFFF_FFFFUL, 50, out var verdict, out _);
        bool dHit = index.TryFindNearMatch(perturbed, 50, out _);

        Assert.False(dHit);
        if (flippedBits <= 4)
        {
            Assert.True(pHit);
            Assert.Equal(ActionDirective.BlockConnection, verdict);
        }
        else
        {
            Assert.False(pHit);
        }
    }

    [Theory]
    [InlineData(10, 10, true)]
    [InlineData(10, 50, true)]
    [InlineData(50, 10, false)]
    [InlineData(50, 85, true)]
    [InlineData(85, 50, false)]
    [InlineData(100, 85, false)]
    [InlineData(100, 100, true)]
    public void W07S_012_High69_PHashBlockIntensityMatrix_IsolatedFromDHash(byte indexedBucket, byte queryBucket, bool expectHit)
    {
        using var index = new PerceptualHashIndex();
        var channel = new ImagePhashChannel(perceptualHashIndex: index);
        const ulong h = 0x69A5_5A96_C33C_0F00UL;
        const ulong m = 0x965A_A569_3CC3_F0F0UL;

        channel.IndexMirrorInvariant(h, m, ActionDirective.BlockConnection, indexedBucket, TimeSpan.FromMinutes(10));

        bool pHit = channel.TryLookupMirrorInvariant(h, m, queryBucket, out var v, out _);
        Assert.Equal(expectHit, pHit);
        if (expectHit) Assert.Equal(ActionDirective.BlockConnection, v);

        // DHash space must NEVER see PHash entry at any intensity
        Assert.False(index.TryFindNearMatch(h, queryBucket, out _));
        Assert.False(index.TryFindNearMatch(m, queryBucket, out _));
    }

    // =========================================================================
    // 6. HIGH-73 & HIGH-74: Exhaustive Buffer Bounds + Fitzpatrick I-VI Chroma + FastPath Cap
    // =========================================================================

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(63)]
    [InlineData(64)]
    [InlineData(65)]
    [InlineData(255)]
    [InlineData(1023)]
    [InlineData(4095)]
    [InlineData(16381)]
    [InlineData(16382)]
    [InlineData(16383)]
    [InlineData(16384)]
    [InlineData(16385)]
    [InlineData(16386)]
    [InlineData(16387)]
    [InlineData(16388)]
    [InlineData(20000)]
    [InlineData(32767)]
    [InlineData(32768)]
    [InlineData(32769)]
    [InlineData(65535)]
    [InlineData(65536)]
    [InlineData(65537)]
    [InlineData(131072)]
    public void W07S_013_High74_ScanRgba64x64Frame_NeverThrowsAcrossAllBufferSizes(int byteLength)
    {
        var profile = HalachicModestyPolicyBinder.Default.Resolve(50.0).IntensityProfile;
        var scanner = new FastVideoFrameScanner();
        byte[] buf = new byte[byteLength];
        for (int i = 0; i + 3 < buf.Length; i += 4)
        {
            buf[i] = 220;
            buf[i + 1] = 165;
            buf[i + 2] = 130;
            buf[i + 3] = 255;
        }

        // Short buffers (<16384) reject cleanly with ArgumentException; >=16384 (including unaligned/oversized) never throw OOB
        if (byteLength < 16384)
        {
            Assert.Throws<ArgumentException>(() => scanner.ScanRgba64x64Frame(buf, 1000, true, profile));
        }
        else
        {
            var verdict = scanner.ScanRgba64x64Frame(buf, 1000, true, profile);
            Assert.True(double.IsFinite(verdict.InstantExposure0To100));
        }
    }

    [Theory]
    [InlineData(240, 200, 175)] // Fitzpatrick I
    [InlineData(225, 178, 145)] // Fitzpatrick II
    [InlineData(205, 152, 115)] // Fitzpatrick III
    [InlineData(170, 118, 84)]  // Fitzpatrick IV
    [InlineData(125, 82, 56)]   // Fitzpatrick V
    [InlineData(88, 56, 38)]    // Fitzpatrick VI (r < 95!)
    [InlineData(72, 46, 32)]    // Deep Fitzpatrick VI (r < 95!)
    [InlineData(58, 38, 26)]    // Very Deep Fitzpatrick VI (r < 95!)
    public void W07S_014_High73_FitzpatrickAllSixTones_BreaksStaticFastPathOnChromaShift(byte r, byte g, byte b)
    {
        var profile = HalachicModestyPolicyBinder.Default.Resolve(85.0).IntensityProfile;
        var scanner = new FastVideoFrameScanner();

        // Anchor with a neutral gray frame of identical luminance to the target skin tone
        byte luma = (byte)Math.Clamp((int)(0.299 * r + 0.587 * g + 0.114 * b), 20, 240);
        byte[] anchor = VisionColorTestHelper.CreateSolidRgba64(luma, luma, luma);
        var v0 = scanner.ScanRgba64x64Frame(anchor, 0, true, profile);
        Assert.False(v0.UsedStaticFastPath);

        // Next frame has identical luminance (pHash/luma diff ~ 0) but shifts chroma to Fitzpatrick I-VI skin!
        byte[] chromaShift = VisionColorTestHelper.CreateSolidRgba64(r, g, b);
        var v1 = scanner.ScanRgba64x64Frame(chromaShift, 1000, true, profile);
        Assert.False(v1.UsedStaticFastPath);
    }

    [Theory]
    [InlineData(20, 60, 180)]
    [InlineData(30, 150, 50)]
    [InlineData(240, 240, 240)]
    [InlineData(15, 15, 15)]
    [InlineData(128, 128, 128)]
    [InlineData(180, 180, 180)]
    [InlineData(40, 180, 190)]
    [InlineData(100, 40, 160)]
    public void W07S_015_High73_IdenticalNonSkinFrames_StillUseStaticFastPath(byte r, byte g, byte b)
    {
        var profile = HalachicModestyPolicyBinder.Default.Resolve(50.0).IntensityProfile;
        var scanner = new FastVideoFrameScanner();
        byte[] clean = VisionColorTestHelper.CreateSolidRgba64(r, g, b);

        var v0 = scanner.ScanRgba64x64Frame(clean, 0, true, profile);
        var v1 = scanner.ScanRgba64x64Frame(clean, 1000, true, profile);

        Assert.False(v0.UsedStaticFastPath);
        Assert.True(v1.UsedStaticFastPath);
        Assert.Equal(PixelVerdictAction.Allow, v1.Action);
    }

    [Fact]
    public void W07S_016_High73_MaxConsecutiveFastPathFrames_ForcesReEvalAtFrame65()
    {
        var profile = HalachicModestyPolicyBinder.Default.Resolve(50.0).IntensityProfile;
        var scanner = new FastVideoFrameScanner();
        byte[] cleanBlue = VisionColorTestHelper.CreateSolidRgba64(25, 85, 195);

        // Frame 0: anchor full eval
        var v0 = scanner.ScanRgba64x64Frame(cleanBlue, 0, true, profile);
        Assert.False(v0.UsedStaticFastPath);

        // Frames 1..64: static fast-path allowed
        int fastPathHits = 0;
        for (int i = 1; i <= 64; i++)
        {
            var v = scanner.ScanRgba64x64Frame(cleanBlue, i * 1000L, true, profile);
            if (v.UsedStaticFastPath) fastPathHits++;
        }
        Assert.Equal(64, fastPathHits);

        // Frame 65: exceeds MaxConsecutiveFastPathFrames (64) -> MUST force full re-evaluation!
        var v65 = scanner.ScanRgba64x64Frame(cleanBlue, 65_000L, true, profile);
        Assert.False(v65.UsedStaticFastPath);
    }

    [Theory]
    [InlineData(50.0)]
    [InlineData(75.0)]
    [InlineData(85.0)]
    [InlineData(100.0)]
    public void W07S_017_High73_TerminalBlocked_RemainsStickyUntilExplicitReset(double intensity)
    {
        var profile = HalachicModestyPolicyBinder.Default.Resolve(intensity).IntensityProfile;
        var scanner = new FastVideoFrameScanner();
        byte[] skinPatch = VisionColorTestHelper.CreateSkinPatchRgba64(4, 6, 60, 62, 214, 166, 136);
        byte[] cleanBlue = VisionColorTestHelper.CreateSolidRgba64(25, 80, 200);

        long ts = 0;
        for (int i = 0; i < 20 && !scanner.IsTerminated; i++)
        {
            scanner.ScanRgba64x64Frame(skinPatch, ts, true, profile);
            ts += 1000;
        }
        Assert.True(scanner.IsTerminated);

        // 10 clean scene cuts must never clear IsTerminated
        for (int c = 0; c < 10; c++)
        {
            scanner.ScanRgba64x64Frame(cleanBlue, ts, true, profile);
            ts += 1000;
            Assert.True(scanner.IsTerminated);
        }

        scanner.ResetStream();
        Assert.False(scanner.IsTerminated);
    }

    [Theory]
    [InlineData(16385)]
    [InlineData(20480)]
    [InlineData(32768)]
    [InlineData(65536)]
    public void W07S_018_High74_ScanRgba64x64Frame_OversizedBuffersNeverThrowAndMatchExact16384(int oversizedLen)
    {
        var profile = HalachicModestyPolicyBinder.Default.Resolve(85.0).IntensityProfile;
        byte[] exact = VisionColorTestHelper.CreateSkinPatchRgba64(4, 6, 60, 62, 214, 166, 136);
        byte[] oversized = new byte[oversizedLen];
        exact.CopyTo(oversized, 0);
        for (int i = 16384; i + 3 < oversized.Length; i += 4)
        {
            oversized[i] = 10; oversized[i + 1] = 20; oversized[i + 2] = 250; oversized[i + 3] = 255;
        }

        var s1 = new FastVideoFrameScanner();
        var s2 = new FastVideoFrameScanner();
        var v1 = s1.ScanRgba64x64Frame(exact, 1000, true, profile);
        var v2 = s2.ScanRgba64x64Frame(oversized, 1000, true, profile);

        Assert.Equal(v1.Action, v2.Action);
        Assert.Equal(v1.InstantExposure0To100, v2.InstantExposure0To100);
    }
}
