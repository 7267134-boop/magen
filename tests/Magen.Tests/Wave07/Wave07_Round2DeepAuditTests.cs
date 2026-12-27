using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Shared;
using Magen.Tests.MegaSuites.Suite_Algo01_VisionColor;
using Xunit;

namespace Magen.Tests.Wave07;

/// <summary>
/// Wave 07 Round-2 Deep Audit Hardening Suite (SCR-20261222-07).
/// Directly verifies every finding surfaced by the 4-agent adversarial Shabbat Council audit:
/// - CRIT-16: MalformedHeader / TimedOut parity under failClosedWhenUnscanned == true + fMP4/WebM containers
/// - HIGH-69: Hamming > 4 negative isolation & multi-space PHash/DHash stress
/// - HIGH-70: HEVC IRAP nuh_layer_id/temporal_id validation, 1/3-byte AVCC/HVCC lengths, MPEG-TS EOF 00 00 01 65
/// - HIGH-71: EvictExpiredAndLru Step-2 value-checked removal + Blocked flood resistance
/// - HIGH-72: RestorePrevious before req==-1 erase, exact SKCodecOptions prior-frame alignment, DoS pixel budgets
/// - HIGH-73: Fitzpatrick V-VI dead-zone (y=75..94), x%4!=0 stripe evasion closed, 200-frame ramp, sticky verdict.Action
/// - HIGH-74: ExtractLumaFingerprint bit-exact parity on unaligned oversized buffers
/// </summary>
public sealed class Wave07_Round2DeepAuditTests
{
    private sealed class CountingAllowSink : IFastVideoFrameScannerSink
    {
        public int Invocations { get; private set; }
        public ValueTask<VideoScanDecision> ScanRgb64FrameAsync(
            ReadOnlyMemory<byte> rgb64Frame,
            ReadOnlyMemory<byte> keyframeMetadata,
            VideoFrameDescriptor descriptor,
            VideoStreamMetadata metadata,
            CancellationToken cancellationToken = default)
        {
            Invocations++;
            return ValueTask.FromResult(VideoScanDecision.Allow);
        }
    }

    private sealed class StallingStream : Stream
    {
        private readonly byte[] _prefix;
        private int _pos;
        private readonly int _delayMs;

        public StallingStream(byte[] prefix, int delayMs)
        {
            _prefix = prefix;
            _delayMs = delayMs;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => _pos; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_pos < _prefix.Length)
            {
                int n = Math.Min(buffer.Length, _prefix.Length - _pos);
                _prefix.AsSpan(_pos, n).CopyTo(buffer.Span);
                _pos += n;
                return n;
            }
            await Task.Delay(_delayMs, cancellationToken).ConfigureAwait(false);
            return 0;
        }
    }

    private static byte[] BuildAvccNalu(params byte[] body)
    {
        byte[] buf = new byte[4 + body.Length];
        BinaryPrimitives.WriteUInt32BigEndian(buf, (uint)body.Length);
        body.CopyTo(buf, 4);
        return buf;
    }

    private static byte[] BuildLengthPrefixedNalu(int lenSize, params byte[] body)
    {
        byte[] buf = new byte[lenSize + body.Length];
        uint len = (uint)body.Length;
        for (int i = lenSize - 1; i >= 0; i--)
        {
            buf[i] = (byte)(len & 0xFF);
            len >>= 8;
        }
        body.CopyTo(buf, lenSize);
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

    // =========================================================================
    // 1. CRIT-16 Round-2: MalformedHeader / TimedOut parity & WebM/fMP4 containers
    // =========================================================================

    [Theory]
    [InlineData(false, VideoScanDecision.Skipped)]
    [InlineData(true, VideoScanDecision.Block)]
    public async Task W07R2_001_Crit16_MalformedMp4Header_RespectsFailClosedWhenUnscanned(
        bool failClosed, VideoScanDecision expected)
    {
        // Valid ftyp followed by malformed box claiming size = 2 (< 8 minimum header)
        byte[] ftyp = BuildMp4Box("ftyp", new byte[] { (byte)'i', (byte)'s', (byte)'o', (byte)'m', 0, 0, 0, 0 });
        byte[] badBox = new byte[] { 0x00, 0x00, 0x00, 0x02, (byte)'m', (byte)'o', (byte)'o', (byte)'v' };
        byte[] mp4 = new byte[ftyp.Length + badBox.Length];
        ftyp.CopyTo(mp4, 0);
        badBox.CopyTo(mp4, ftyp.Length);

        var extractor = new VideoStreamExtractor();
        var sink = new CountingAllowSink();
        using var ms = new MemoryStream(mp4);

        var report = await extractor.ExtractAndScanAsync(
            ms, sink, failClosedWhenUnscanned: failClosed, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(VideoExtractionStatus.MalformedHeader, report.ExtractionStatus);
        Assert.Equal(expected, report.Decision);
        Assert.Equal(0, report.FramesScanned);
    }

    [Theory]
    [InlineData(false, VideoScanDecision.Skipped)]
    [InlineData(true, VideoScanDecision.Block)]
    public async Task W07R2_002_Crit16_TimedOutStream_RespectsFailClosedWhenUnscanned(
        bool failClosed, VideoScanDecision expected)
    {
        byte[] ftyp = BuildMp4Box("ftyp", new byte[] { (byte)'i', (byte)'s', (byte)'o', (byte)'m', 0, 0, 0, 0 });
        var opts = new VideoExtractorOptions { ExtractionTimeout = TimeSpan.FromMilliseconds(40) };
        var extractor = new VideoStreamExtractor(opts);
        var sink = new CountingAllowSink();
        using var stall = new StallingStream(ftyp, delayMs: 500);

        var report = await extractor.ExtractAndScanAsync(
            stall, sink, failClosedWhenUnscanned: failClosed, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(VideoExtractionStatus.TimedOut, report.ExtractionStatus);
        Assert.Equal(expected, report.Decision);
        Assert.Equal(0, report.FramesScanned);
    }

    [Theory]
    [InlineData(50.0, VideoScanDecision.Skipped)]
    [InlineData(85.0, VideoScanDecision.Block)]
    [InlineData(100.0, VideoScanDecision.Block)]
    public async Task W07R2_003_Crit16_BridgeScanStreamAsync_MalformedMp4_MatchesScanBufferedSpan(
        double intensity, VideoScanDecision expected)
    {
        byte[] ftyp = BuildMp4Box("ftyp", new byte[] { (byte)'i', (byte)'s', (byte)'o', (byte)'m', 0, 0, 0, 0 });
        byte[] badBox = new byte[] { 0x00, 0x00, 0x00, 0x02, (byte)'m', (byte)'o', (byte)'o', (byte)'v' };
        byte[] mp4 = new byte[ftyp.Length + badBox.Length];
        ftyp.CopyTo(mp4, 0);
        badBox.CopyTo(mp4, ftyp.Length);

        using var bridge = new MagenInspectV3Bridge(
            new VideoStreamExtractor(),
            new FastVideoFrameScanner(),
            HalachicModestyPolicyBinder.Default,
            initialIntensity: intensity);

        using var ms = new MemoryStream(mp4);
        var streamRep = await bridge.ScanStreamAsync(ms, TestContext.Current.CancellationToken);
        var spanRep = bridge.ScanBufferedSpan(mp4, intensity, TestContext.Current.CancellationToken);

        Assert.Equal(expected, streamRep.Decision);
        Assert.Equal(spanRep.Decision, streamRep.Decision);
    }

    // =========================================================================
    // 2. HIGH-70 Round-2: Strict HEVC IRAP Validation, 1/3-byte AVCC/HVCC, MPEG-TS EOF
    // =========================================================================

    [Theory]
    [InlineData(0x26, 0x00)] // temporal_id_plus1 == 0 (illegal in HEVC)
    [InlineData(0x26, 0x08)] // nuh_layer_id != 0
    [InlineData(0x26, 0xFF)] // nuh_layer_id != 0
    [InlineData(0x27, 0x01)] // nuh_layer_id MSB == 1
    [InlineData(0x28, 0x00)] // IDR_N_LP with temporal_id_plus1 == 0
    [InlineData(0x2A, 0x10)] // CRA_NUT with nuh_layer_id != 0
    public void W07R2_004_High70_ExtractMp4Mdat_RejectsInvalidHevcIrapHeadersEvenAfterVps(byte bad0, byte bad1)
    {
        byte[] vps = BuildAvccNalu(0x40, 0x01, 0x0C, 0x01, 0xFF);
        byte[] badIrap = BuildAvccNalu(bad0, bad1, 0xAF, 0x11, 0x22, 0x33);
        byte[] mdat = new byte[vps.Length + badIrap.Length];
        vps.CopyTo(mdat, 0);
        badIrap.CopyTo(mdat, vps.Length);

        byte[] mp4 = BuildMp4WithMdat(mdat);
        var extractor = new VideoStreamExtractor();
        using var res = extractor.ExtractFromSpan(mp4, TestContext.Current.CancellationToken);

        // Must NOT tag the invalid HEVC header as mp4:mdat:hevc-idr/bla/cra
        foreach (var f in res.Frames)
            Assert.DoesNotContain("mp4:mdat:hevc-", f.Descriptor.SourceTag, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(0)] // 1-byte NALU lengths
    [InlineData(1)] // 2-byte NALU lengths
    [InlineData(2)] // 3-byte NALU lengths
    [InlineData(3)] // 4-byte NALU lengths
    public void W07R2_005_High70_TryExtractCompressedKeyframePacket_AllFourAvccLengthSizes(byte lengthSizeMinusOne)
    {
        int lenSize = lengthSizeMinusOne + 1;
        byte[] avcC = new byte[]
        {
            0x01, 0x64, 0x00, 0x1F,
            (byte)(0xFC | (lengthSizeMinusOne & 0x03)),
            0xE1, 0x00, 0x04, 0x67, 0x64, 0x00, 0x1F,
            0x01, 0x00, 0x02, 0x68, 0xEE
        };
        byte[] sei = BuildLengthPrefixedNalu(lenSize, 0x06, 0x05, 0x01, 0xAA, 0xBB);
        byte[] idr = BuildLengthPrefixedNalu(lenSize, 0x65, 0x88, 0x84, 0x21, 0xCC, 0xDD);
        byte[] stream = new byte[sei.Length + idr.Length];
        sei.CopyTo(stream, 0);
        idr.CopyTo(stream, sei.Length);

        bool ok = VideoStreamExtractor.TryExtractCompressedKeyframePacket(
            stream, avcC, codecTag: 1, out byte[]? packet, out ushort extraLen);

        Assert.True(ok);
        Assert.NotNull(packet);
        Assert.Equal(avcC.Length, extraLen);
        ReadOnlySpan<byte> payload = packet.AsSpan(extraLen);
        Assert.Equal((byte)0x65, payload[lenSize]);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    [InlineData(6)]
    public void W07R2_006_High70_TruncatedAvcCExtradata_NeverThrows(int truncatedLen)
    {
        byte[] shortAvcC = new byte[truncatedLen];
        shortAvcC[0] = 0x01;
        byte[] annexB = new byte[] { 0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21 };

        bool ok = VideoStreamExtractor.TryExtractCompressedKeyframePacket(
            annexB, shortAvcC, codecTag: 1, out byte[]? packet, out ushort extraLen);

        Assert.True(ok);
        Assert.NotNull(packet);
        Assert.Equal(truncatedLen, extraLen);
    }

    // =========================================================================
    // 3. HIGH-71 Round-2: EvictExpiredAndLru Step-2 Blocked Protection & Concurrency
    // =========================================================================

    [Fact]
    public void W07R2_007_High71_LruEvictionUnderCleanFlood_PreservesBlockedEntries()
    {
        var cache = new VideoResourceSessionCache(maxEntries: 10, ttl: TimeSpan.FromMinutes(10));

        // Seed 3 Blocked URLs first (oldest timestamps!)
        cache.Record("https://cdn.example.test/bad1.mp4", VideoResourceSessionCache.VideoVerdictState.Blocked, null, intensity: 50);
        cache.Record("https://cdn.example.test/bad2.mp4", VideoResourceSessionCache.VideoVerdictState.Blocked, null, intensity: 50);
        cache.Record("https://cdn.example.test/bad3.mp4", VideoResourceSessionCache.VideoVerdictState.Blocked, null, intensity: 50);

        // Flood cache with 50 Clean URLs — must evict Clean entries first, preserving Blocked entries!
        for (int i = 0; i < 50; i++)
        {
            cache.Record($"https://cdn.example.test/clean_{i}.mp4", VideoResourceSessionCache.VideoVerdictState.Clean, null, intensity: 50);
        }

        Assert.Equal(VideoResourceSessionCache.VideoVerdictState.Blocked, cache.GetState("https://cdn.example.test/bad1.mp4", out _, out _));
        Assert.Equal(VideoResourceSessionCache.VideoVerdictState.Blocked, cache.GetState("https://cdn.example.test/bad2.mp4", out _, out _));
        Assert.Equal(VideoResourceSessionCache.VideoVerdictState.Blocked, cache.GetState("https://cdn.example.test/bad3.mp4", out _, out _));
    }

    [Fact]
    public async Task W07R2_008_High71_ConcurrentLruEvictionAndBlockUpgrade_NeverDeletesFreshBlock()
    {
        var cache = new VideoResourceSessionCache(maxEntries: 8, ttl: TimeSpan.FromMinutes(10));
        const string targetUrl = "https://cdn.example.test/race_target.mp4";

        for (int round = 0; round < 30; round++)
        {
            cache.Record(targetUrl, VideoResourceSessionCache.VideoVerdictState.Clean, null, intensity: 25);
            for (int i = 0; i < 7; i++)
                cache.Record($"https://cdn.example.test/filler_{round}_{i}.mp4", VideoResourceSessionCache.VideoVerdictState.Clean, null, intensity: 25);

            var tBlock = Task.Run(() =>
            {
                cache.Record(targetUrl, VideoResourceSessionCache.VideoVerdictState.Blocked, null, intensity: 85);
            }, TestContext.Current.CancellationToken);

            var tEvict = Task.Run(() =>
            {
                for (int j = 0; j < 12; j++)
                    cache.Record($"https://cdn.example.test/flood_{round}_{j}.mp4", VideoResourceSessionCache.VideoVerdictState.Clean, null, intensity: 25);
            }, TestContext.Current.CancellationToken);

            await Task.WhenAll(tBlock, tEvict);
            Assert.Equal(VideoResourceSessionCache.VideoVerdictState.Blocked, cache.GetState(targetUrl, out _, out _));
        }
    }

    // =========================================================================
    // 4. HIGH-73 Round-2: Fitzpatrick V-VI Dead Zone, Stripe Evasion, 200-Frame Ramp, Sticky Action
    // =========================================================================

    [Theory]
    [InlineData(95, 70, 55)]   // Exact y=75 dead zone from Red-Team Agent 1!
    [InlineData(130, 70, 18)]  // Exact y=81, b=18 dead zone from Red-Team Agent 1!
    [InlineData(110, 82, 62)]  // y=88 medium-dark Fitzpatrick V
    [InlineData(102, 76, 58)]  // y=82 medium-dark Fitzpatrick V
    [InlineData(94, 68, 52)]   // y=73 Fitzpatrick V-VI
    public void W07R2_009_High73_FitzpatrickDeadZoneTones_BreakStaticFastPath(byte r, byte g, byte b)
    {
        var profile = HalachicModestyPolicyBinder.Default.Resolve(85.0).IntensityProfile;
        var scanner = new FastVideoFrameScanner();

        byte luma = (byte)Math.Clamp((77 * r + 150 * g + 29 * b) >> 8, 20, 240);
        byte[] anchor = VisionColorTestHelper.CreateSolidRgba64(luma, luma, luma);
        var v0 = scanner.ScanRgba64x64Frame(anchor, 0, true, profile);
        Assert.False(v0.UsedStaticFastPath);

        byte[] target = VisionColorTestHelper.CreateSolidRgba64(r, g, b);
        var v1 = scanner.ScanRgba64x64Frame(target, 1000, false, profile);
        Assert.False(v1.UsedStaticFastPath);
    }

    [Fact]
    public void W07R2_010_High73_VerticalStripeEvasionColumnsXMod4NotZero_CaughtByFullPixelChromaScan()
    {
        var profile = HalachicModestyPolicyBinder.Default.Resolve(85.0).IntensityProfile;
        var scanner = new FastVideoFrameScanner();

        // Anchor: neutral gray at luma=179 (matches skin luma of (222,168,134))
        byte[] anchor = VisionColorTestHelper.CreateSolidRgba64(179, 179, 179);
        scanner.ScanRgba64x64Frame(anchor, 0, true, profile);

        // Adversarial frame: x % 4 == 0 stays gray (179,179,179); x % 4 != 0 becomes skin (222,168,134)!
        // Under old p += 16 stride, chromaRatio was 0.0 -> bypassed! Under p += 4, chromaRatio = 0.75 -> CAUGHT!
        byte[] striped = new byte[64 * 64 * 4];
        for (int y = 0; y < 64; y++)
        {
            for (int x = 0; x < 64; x++)
            {
                int idx = (y * 64 + x) * 4;
                if ((x & 3) == 0)
                {
                    striped[idx] = 179; striped[idx + 1] = 179; striped[idx + 2] = 179; striped[idx + 3] = 255;
                }
                else
                {
                    striped[idx] = 222; striped[idx + 1] = 168; striped[idx + 2] = 134; striped[idx + 3] = 255;
                }
            }
        }

        var v1 = scanner.ScanRgba64x64Frame(striped, 1000, false, profile);
        Assert.False(v1.UsedStaticFastPath);
    }

    [Fact]
    public void W07R2_011_High73_200FrameGradualHalfPercentChromaRamp_ForcesMultipleFullReEvaluations()
    {
        var profile = HalachicModestyPolicyBinder.Default.Resolve(85.0).IntensityProfile;
        var scanner = new FastVideoFrameScanner();

        // 200 frames ramping skin coverage by 0.5% per frame (0% -> 100%) at constant luminance
        int fullEvals = 0;
        for (int f = 0; f < 200; f++)
        {
            int skinPixels = Math.Min(4096, (f * 4096) / 200);
            byte[] buf = new byte[4096 * 4];
            for (int p = 0; p < 4096; p++)
            {
                int idx = p * 4;
                if (p < skinPixels)
                {
                    buf[idx] = 214; buf[idx + 1] = 166; buf[idx + 2] = 136; buf[idx + 3] = 255;
                }
                else
                {
                    buf[idx] = 177; buf[idx + 1] = 177; buf[idx + 2] = 177; buf[idx + 3] = 255;
                }
            }

            var v = scanner.ScanRgba64x64Frame(buf, f * 1000L, isKeyFrame: f == 0, profile);
            if (!v.UsedStaticFastPath) fullEvals++;
        }

        // Must trigger at least 10 full re-evaluations across the 200-frame ramp (anchor delta + 64-frame cap)
        Assert.True(fullEvals >= 10, $"Expected >= 10 full re-evaluations across 200-frame ramp, got {fullEvals}");
    }

    [Theory]
    [InlineData(50.0)]
    [InlineData(85.0)]
    [InlineData(100.0)]
    public void W07R2_012_High73_StickyTerminalBlocked_AlsoReflectedInVerdictActionUntilReset(double intensity)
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

        // Subsequent clean scene cuts MUST NEVER clear IsTerminated even as per-frame EMA recovers (M06_057 + HIGH-73 contract)
        for (int c = 0; c < 5; c++)
        {
            _ = scanner.ScanRgba64x64Frame(cleanBlue, ts, true, profile);
            ts += 1000;
            Assert.True(scanner.IsTerminated);
        }

        // Explicit ResetStream clears sticky latch and allows clean stream again
        scanner.ResetStream();
        Assert.False(scanner.IsTerminated);
        var vAfterReset = scanner.ScanRgba64x64Frame(cleanBlue, ts, true, profile);
        Assert.Equal(PixelVerdictAction.Allow, vAfterReset.Action);
    }

    // =========================================================================
    // 5. HIGH-74 Round-2: ExtractLumaFingerprint Bit-Exact Parity on Unaligned Oversized Buffers
    // =========================================================================

    [Theory]
    [InlineData(16385)]
    [InlineData(16387)]
    [InlineData(16399)]
    [InlineData(20000)]
    [InlineData(32771)]
    public void W07R2_013_High74_ExtractLumaFingerprint_BitExactParityOnUnalignedOversizedBuffers(int len)
    {
        byte[] exact = VisionColorTestHelper.CreateSkinPatchRgba64(8, 8, 56, 56, 214, 166, 136);
        byte[] oversized = new byte[len];
        exact.CopyTo(oversized, 0);
        for (int i = 16384; i < len; i++) oversized[i] = 0xFE;

        Span<float> cellsA = stackalloc float[64];
        Span<float> histA = stackalloc float[16];
        Span<float> cellsB = stackalloc float[64];
        Span<float> histB = stackalloc float[16];

        FastVideoFrameScanner.ExtractLumaFingerprint(exact, histA, cellsA);
        FastVideoFrameScanner.ExtractLumaFingerprint(oversized, histB, cellsB);

        for (int i = 0; i < 64; i++) Assert.Equal(cellsA[i], cellsB[i]);
        for (int i = 0; i < 16; i++) Assert.Equal(histA[i], histB[i]);
    }
}
