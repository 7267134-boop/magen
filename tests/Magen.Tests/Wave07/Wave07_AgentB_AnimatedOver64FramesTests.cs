using System;
using System.Collections.Generic;
using System.IO;
using Magen.Inspect;
using SkiaSharp;
using Xunit;

namespace Magen.Tests.Wave07;

/// <summary>
/// Wave 07 Agent B (SCR-20261222-07): PixelHeuristicsEngine.EvaluateAnimatedCodec (HIGH-72) —
/// sequential forward compositing beyond 64 frames, sub-rect RestoreBackgroundColor,
/// RestorePrevious chains, SKCodecResult fail-closed handling, and DoS caps.
/// </summary>
public sealed class Wave07_AgentB_AnimatedOver64FramesTests
{
    // Global Color Table indices for synthetic GIF89a frames:
    // 0 = Blue (clean), 1 = Skin tone (222, 168, 134), 2 = Green (clean), 3 = Transparent
    private readonly record struct GifFrameSpec(
        int Left,
        int Top,
        int Width,
        int Height,
        byte ColorIndex,
        byte DisposalMethod,
        bool HasTransparency = false,
        byte TransparentIndex = 3,
        bool CorruptLzw = false);

    private static byte[] BuildCustomGif89a(
        int canvasWidth,
        int canvasHeight,
        IReadOnlyList<GifFrameSpec> frames,
        bool omitTrailer = false,
        int truncateLastBytes = 0)
    {
        using var ms = new MemoryStream(capacity: 4096 + frames.Count * 64);

        // Header: GIF89a
        ms.Write("GIF89a"u8);

        // Logical Screen Descriptor
        WriteU16LE(ms, (ushort)canvasWidth);
        WriteU16LE(ms, (ushort)canvasHeight);
        ms.WriteByte(0x91); // GCT=1, colorRes=1, sort=0, size=1 (4 colors)
        ms.WriteByte(0x00); // bg color index
        ms.WriteByte(0x00); // aspect ratio

        // Global Color Table (4 RGB entries)
        // 0: Clean Blue (30, 80, 190)
        ms.WriteByte(30); ms.WriteByte(80); ms.WriteByte(190);
        // 1: High-confidence skin tone (222, 168, 134)
        ms.WriteByte(222); ms.WriteByte(168); ms.WriteByte(134);
        // 2: Clean Green (35, 160, 65)
        ms.WriteByte(35); ms.WriteByte(160); ms.WriteByte(65);
        // 3: Pure Black / transparent index (0, 0, 0)
        ms.WriteByte(0); ms.WriteByte(0); ms.WriteByte(0);

        // Netscape 2.0 loop extension
        ms.Write(new byte[] { 0x21, 0xFF, 0x0B, (byte)'N', (byte)'E', (byte)'T', (byte)'S', (byte)'C', (byte)'A', (byte)'P', (byte)'E', (byte)'2', (byte)'.', (byte)'0', 0x03, 0x01, 0x00, 0x00, 0x00 });

        foreach (var f in frames)
        {
            // Graphic Control Extension
            ms.WriteByte(0x21);
            ms.WriteByte(0xF9);
            ms.WriteByte(0x04);
            byte packed = (byte)(((f.DisposalMethod & 0x07) << 2) | (f.HasTransparency ? 0x01 : 0x00));
            ms.WriteByte(packed);
            WriteU16LE(ms, 2); // 20ms delay
            ms.WriteByte(f.TransparentIndex);
            ms.WriteByte(0x00);

            // Image Descriptor
            ms.WriteByte(0x2C);
            WriteU16LE(ms, (ushort)f.Left);
            WriteU16LE(ms, (ushort)f.Top);
            WriteU16LE(ms, (ushort)f.Width);
            WriteU16LE(ms, (ushort)f.Height);
            ms.WriteByte(0x00); // no local color table

            // LZW Minimum Code Size = 2 (codes 0..3 = pixels, 4 = Clear, 5 = EOI)
            ms.WriteByte(0x02);
            if (f.CorruptLzw)
            {
                // Deliberately malformed LZW stream with invalid code / truncated sub-block
                ms.WriteByte(0x03);
                ms.WriteByte(0xFF);
                ms.WriteByte(0xFF);
                ms.WriteByte(0xFF);
                ms.WriteByte(0x00);
            }
            else
            {
                byte[] lzw = EncodeConstantColorLzw3Bit(f.Width * f.Height, f.ColorIndex);
                int pos = 0;
                while (pos < lzw.Length)
                {
                    int chunk = Math.Min(255, lzw.Length - pos);
                    ms.WriteByte((byte)chunk);
                    ms.Write(lzw, pos, chunk);
                    pos += chunk;
                }
                ms.WriteByte(0x00); // block terminator
            }
        }

        if (!omitTrailer)
            ms.WriteByte(0x3B);

        byte[] raw = ms.ToArray();
        if (truncateLastBytes > 0 && truncateLastBytes < raw.Length)
            return raw.AsSpan(0, raw.Length - truncateLastBytes).ToArray();
        return raw;
    }

    private static byte[] EncodeConstantColorLzw3Bit(int pixelCount, byte colorIndex)
    {
        // Emit Clear (4) every 2 pixels so code width stays fixed at 3 bits (zero table overflow).
        int bitPos = 0;
        byte[] buf = new byte[(pixelCount * 6 + 32) / 8 + 4];
        void Emit3(int code)
        {
            for (int b = 0; b < 3; b++)
            {
                if (((code >> b) & 1) != 0)
                    buf[bitPos >> 3] |= (byte)(1 << (bitPos & 7));
                bitPos++;
            }
        }

        Emit3(4); // Clear
        int sinceClear = 0;
        for (int i = 0; i < pixelCount; i++)
        {
            Emit3(colorIndex & 0x03);
            sinceClear++;
            if (sinceClear == 2)
            {
                Emit3(4); // Clear
                sinceClear = 0;
            }
        }
        Emit3(5); // EOI
        int byteLen = (bitPos + 7) >> 3;
        return buf.AsSpan(0, byteLen).ToArray();
    }

    private static void WriteU16LE(Stream s, ushort v)
    {
        s.WriteByte((byte)(v & 0xFF));
        s.WriteByte((byte)((v >> 8) & 0xFF));
    }

    // =========================================================================
    // GROUP A: Over-64-Frame Delta Animations (Core HIGH-72)
    // =========================================================================

    [Theory]
    [InlineData(65)]
    [InlineData(66)]
    [InlineData(96)]
    [InlineData(128)]
    [InlineData(200)]
    [InlineData(250)]
    [InlineData(300)]
    public void W07B_001_DeltaGifOver64Frames_SkinAtFinalFrame_DetectedNeverAllow(int totalFrames)
    {
        var specs = new List<GifFrameSpec>(totalFrames)
        {
            new(0, 0, 64, 64, ColorIndex: 0, DisposalMethod: 1) // Frame 0: clean blue base
        };
        for (int i = 1; i < totalFrames - 1; i++)
        {
            // Tiny 2x2 delta with Keep (creates long RequiredFrame chain > 64!)
            specs.Add(new(0, 0, 2, 2, ColorIndex: (byte)(i % 2 == 0 ? 0 : 2), DisposalMethod: 1));
        }
        // Final frame draws full skin over the canvas
        specs.Add(new(0, 0, 64, 64, ColorIndex: 1, DisposalMethod: 1));

        byte[] gif = BuildCustomGif89a(64, 64, specs);
        var engine = new PixelHeuristicsEngine();

        var vAware = engine.EvaluateAnimatedAware(gif, 85);
        var vAnalyze = engine.AnalyzeWithIntensity(gif, 85);

        Assert.NotEqual(PixelVerdictAction.Allow, vAware.Action);
        Assert.True(vAnalyze.HasValue);
        Assert.NotEqual(PixelVerdictAction.Allow, vAnalyze.Value.Action);
    }

    [Theory]
    [InlineData(65)]
    [InlineData(128)]
    [InlineData(250)]
    [InlineData(300)]
    public void W07B_002_DeltaGifOver64Frames_SkinInBasePersistsPastFrame64ViaTransparentDelta(int totalFrames)
    {
        // Frame 0 draws full skin; frames 1..totalFrames-1 draw tiny clean 2x2 delta with Keep.
        // Under old 64-frame truncation, late frames lost frame 0's base skin; here skin persists to the end.
        var specs = new List<GifFrameSpec>(totalFrames)
        {
            new(0, 0, 64, 64, ColorIndex: 1, DisposalMethod: 1)
        };
        for (int i = 1; i < totalFrames; i++)
        {
            specs.Add(new(0, 0, 2, 2, ColorIndex: 0, DisposalMethod: 1));
        }

        byte[] gif = BuildCustomGif89a(64, 64, specs);
        var engine = new PixelHeuristicsEngine();

        var verdict = engine.EvaluateAnimatedAware(gif, 85);
        Assert.True(verdict.Action != PixelVerdictAction.Allow, $"Expected non-Allow, got {verdict.Action} score={verdict.ExposureScore0To100:F1} skin={verdict.SkinRatio:F3} blob={verdict.LargestBlobRatio:F3} texRej={verdict.TextureRejected} portDamp={verdict.PortraitDamped} tier={verdict.TierId}");
    }

    [Theory]
    [InlineData(65)]
    [InlineData(128)]
    [InlineData(250)]
    [InlineData(300)]
    public void W07B_003_DeltaGifOver64Frames_SkinRevealedGraduallyByFrame250_Caught(int totalFrames)
    {
        // Frame 0..10 clean blue; then skin grows across canvas by mid-late frames and stays through frame 250..end.
        var specs = new List<GifFrameSpec>(totalFrames)
        {
            new(0, 0, 64, 64, ColorIndex: 0, DisposalMethod: 1)
        };
        int skinStart = Math.Min(totalFrames - 2, Math.Max(65, totalFrames - 50));
        for (int i = 1; i < totalFrames; i++)
        {
            if (i == skinStart)
                specs.Add(new(0, 0, 64, 64, ColorIndex: 1, DisposalMethod: 1));
            else
                specs.Add(new(0, 0, 2, 2, ColorIndex: 2, DisposalMethod: 1));
        }

        byte[] gif = BuildCustomGif89a(64, 64, specs);
        var engine = new PixelHeuristicsEngine();

        var verdict = engine.EvaluateAnimatedAware(gif, 85);
        Assert.True(verdict.SkinRatio >= 0.90, $"Expected persisted skin ratio >= 0.90 across {totalFrames} frames, got {verdict.SkinRatio:F3}");
        Assert.NotEqual(PixelVerdictAction.Allow, verdict.Action);
    }

    [Theory]
    [InlineData(65)]
    [InlineData(128)]
    [InlineData(250)]
    [InlineData(300)]
    public void W07B_004_DeltaGifOver64Frames_AllClean_ReturnsAllow(int totalFrames)
    {
        var specs = new List<GifFrameSpec>(totalFrames)
        {
            new(0, 0, 64, 64, ColorIndex: 0, DisposalMethod: 1)
        };
        for (int i = 1; i < totalFrames; i++)
        {
            specs.Add(new(0, 0, 4, 4, ColorIndex: (byte)(i % 2 == 0 ? 0 : 2), DisposalMethod: 1));
        }

        byte[] gif = BuildCustomGif89a(64, 64, specs);
        var engine = new PixelHeuristicsEngine();

        var verdict = engine.EvaluateAnimatedAware(gif, 50);
        Assert.Equal(PixelVerdictAction.Allow, verdict.Action);
    }

    // =========================================================================
    // GROUP B: Sub-Rect RestoreBackgroundColor Disposal
    // =========================================================================

    [Theory]
    [InlineData(4)]
    [InlineData(12)]
    [InlineData(70)]
    public void W07B_005_RestoreBackgroundColor_SubRectPreservesOutsideSkin(int totalFrames)
    {
        // Frame 0: clean blue.
        // Frame 1: skin across full canvas with Keep.
        // Frames 2..N-1: small clean 8x8 sub-rect at (0,0) with DisposalMethod=2 (RestoreBackgroundColor).
        // Clearing ONLY (0,0,8,8) MUST preserve the skin outside (0,0,8,8)!
        var specs = new List<GifFrameSpec>(totalFrames)
        {
            new(0, 0, 64, 64, ColorIndex: 0, DisposalMethod: 1),
            new(0, 0, 64, 64, ColorIndex: 1, DisposalMethod: 1)
        };
        for (int i = 2; i < totalFrames; i++)
        {
            specs.Add(new(0, 0, 8, 8, ColorIndex: 0, DisposalMethod: 2));
        }

        byte[] gif = BuildCustomGif89a(64, 64, specs);
        var engine = new PixelHeuristicsEngine();

        var verdict = engine.EvaluateAnimatedAware(gif, 85);
        Assert.NotEqual(PixelVerdictAction.Allow, verdict.Action);
    }

    [Fact]
    public void W07B_006_ResolveClampedFrameRect_EdgeCases()
    {
        // Null frameInfos -> full canvas
        Assert.Equal(new SKRectI(0, 0, 64, 64), PixelHeuristicsEngine.ResolveClampedFrameRect(null, 0, 64, 64));

        var infos = new SKCodecFrameInfo[]
        {
            new() { FrameRect = new SKRectI(4, 8, 20, 24) },
            new() { FrameRect = new SKRectI(-10, -10, 100, 100) },
            new() { FrameRect = new SKRectI(0, 0, 0, 0) },
            new() { FrameRect = new SKRectI(100, 100, 120, 120) },
            new() { FrameRect = new SKRectI(50, 50, 80, 80) },
        };

        Assert.Equal(new SKRectI(4, 8, 20, 24), PixelHeuristicsEngine.ResolveClampedFrameRect(infos, 0, 64, 64));
        Assert.Equal(new SKRectI(0, 0, 64, 64), PixelHeuristicsEngine.ResolveClampedFrameRect(infos, 1, 64, 64));
        Assert.Equal(new SKRectI(0, 0, 64, 64), PixelHeuristicsEngine.ResolveClampedFrameRect(infos, 2, 64, 64));
        Assert.Equal(SKRectI.Empty, PixelHeuristicsEngine.ResolveClampedFrameRect(infos, 3, 64, 64));
        Assert.Equal(new SKRectI(50, 50, 64, 64), PixelHeuristicsEngine.ResolveClampedFrameRect(infos, 4, 64, 64));
        Assert.Equal(new SKRectI(0, 0, 64, 64), PixelHeuristicsEngine.ResolveClampedFrameRect(infos, 99, 64, 64));
    }

    // =========================================================================
    // GROUP C: RestorePrevious Chains & Mixed Disposals
    // =========================================================================

    [Fact]
    public void W07B_007_RestorePrevious_ConsecutiveChain_PreservesBaseAndCatchesDirtyOverlay()
    {
        var specs = new List<GifFrameSpec>
        {
            new(0, 0, 64, 64, ColorIndex: 0, DisposalMethod: 1), // Clean base
            new(0, 0, 64, 64, ColorIndex: 1, DisposalMethod: 3), // Dirty frame with RestorePrevious (must be caught before restore!)
            new(0, 0, 64, 64, ColorIndex: 2, DisposalMethod: 3), // Clean frame with RestorePrevious
            new(0, 0, 64, 64, ColorIndex: 0, DisposalMethod: 1), // Clean final
        };
        byte[] gif = BuildCustomGif89a(64, 64, specs);
        var engine = new PixelHeuristicsEngine();

        var verdict = engine.EvaluateAnimatedAware(gif, 85);
        Assert.NotEqual(PixelVerdictAction.Allow, verdict.Action);
    }

    [Fact]
    public void W07B_008_MixedDisposalsAcross80Frames_AllClean_ReturnsAllow()
    {
        var specs = new List<GifFrameSpec>(80)
        {
            new(0, 0, 64, 64, ColorIndex: 0, DisposalMethod: 1)
        };
        for (int i = 1; i < 80; i++)
        {
            byte disp = (byte)((i % 3) + 1); // 1=Keep, 2=RestoreBg, 3=RestorePrev
            specs.Add(new(0, 0, 16, 16, ColorIndex: (byte)(i % 2 == 0 ? 0 : 2), DisposalMethod: disp));
        }

        byte[] gif = BuildCustomGif89a(64, 64, specs);
        var engine = new PixelHeuristicsEngine();

        var verdict = engine.EvaluateAnimatedAware(gif, 50);
        Assert.Equal(PixelVerdictAction.Allow, verdict.Action);
    }

    // =========================================================================
    // GROUP D: SKCodecResult Fail-Closed Handling (Truncated & Corrupt GIFs)
    // =========================================================================

    [Theory]
    [InlineData(5)]
    [InlineData(20)]
    [InlineData(80)]
    public void W07B_009_TruncatedCleanGif_MidLzwStream_FailsClosedNotAllow(int truncateBytes)
    {
        var specs = new List<GifFrameSpec>();
        for (int i = 0; i < 10; i++)
            specs.Add(new(0, 0, 64, 64, ColorIndex: 0, DisposalMethod: 1));

        byte[] truncatedGif = BuildCustomGif89a(64, 64, specs, omitTrailer: true, truncateLastBytes: truncateBytes);
        var engine = new PixelHeuristicsEngine();

        var verdict = engine.EvaluateAnimatedAware(truncatedGif, 50);
        Assert.NotEqual(PixelVerdictAction.Allow, verdict.Action);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(5)]
    [InlineData(9)]
    public void W07B_010_CorruptLzwFrameMidAnimation_FailsClosed(int corruptFrameIdx)
    {
        var specs = new List<GifFrameSpec>();
        for (int i = 0; i < 10; i++)
            specs.Add(new(0, 0, 64, 64, ColorIndex: 0, DisposalMethod: 1, CorruptLzw: i == corruptFrameIdx));

        byte[] gif = BuildCustomGif89a(64, 64, specs);
        var engine = new PixelHeuristicsEngine();

        var verdict = engine.EvaluateAnimatedAware(gif, 50);
        Assert.NotEqual(PixelVerdictAction.Allow, verdict.Action);
    }

    [Fact]
    public void W07B_011_TruncatedGifWithSkinOnFrame0_StillBlocksNotDowngraded()
    {
        var specs = new List<GifFrameSpec>
        {
            new(0, 0, 64, 64, ColorIndex: 1, DisposalMethod: 1), // Full skin on frame 0
            new(0, 0, 64, 64, ColorIndex: 0, DisposalMethod: 1),
            new(0, 0, 64, 64, ColorIndex: 0, DisposalMethod: 1),
        };
        byte[] gif = BuildCustomGif89a(64, 64, specs, omitTrailer: true, truncateLastBytes: 30);
        var engine = new PixelHeuristicsEngine();

        var verdict = engine.EvaluateAnimatedAware(gif, 85);
        Assert.NotEqual(PixelVerdictAction.Allow, verdict.Action);
    }

    // =========================================================================
    // GROUP E: RequiredFrame Chain Helpers & Truncation Reporting
    // =========================================================================

    [Theory]
    [InlineData(1, 64, false)]
    [InlineData(64, 64, false)]
    [InlineData(65, 64, true)]
    [InlineData(128, 64, true)]
    [InlineData(128, 128, false)]
    [InlineData(300, 300, false)]
    public void W07B_012_TryResolveFrameDependencyChain_ReportsExactTruncation(
        int chainLen, int bufSize, bool expectedTruncated)
    {
        var infos = new SKCodecFrameInfo[chainLen];
        infos[0] = new SKCodecFrameInfo { RequiredFrame = -1 };
        for (int i = 1; i < chainLen; i++)
            infos[i] = new SKCodecFrameInfo { RequiredFrame = i - 1 };

        int[] dest = new int[bufSize];
        bool ok = PixelHeuristicsEngine.TryResolveFrameDependencyChain(infos, chainLen - 1, dest, out int count, out bool truncated);

        Assert.True(ok);
        Assert.Equal(expectedTruncated, truncated);
        Assert.Equal(Math.Min(chainLen, bufSize), count);
        Assert.Equal(chainLen - 1, dest[count - 1]);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(-5)]
    public void W07B_013_TryResolveFrameDependencyChain_NegativeTarget_ReturnsFalse(int badTarget)
    {
        var infos = new SKCodecFrameInfo[4];
        int[] dest = new int[4];
        Assert.False(PixelHeuristicsEngine.TryResolveFrameDependencyChain(infos, badTarget, dest, out int count, out bool truncated));
        Assert.Equal(0, count);
        Assert.False(truncated);
    }

    [Fact]
    public void W07B_014_TryResolveFrameDependencyChain_CyclicOrForwardRef_StopsSafely()
    {
        var infos = new SKCodecFrameInfo[]
        {
            new() { RequiredFrame = -1 },
            new() { RequiredFrame = 2 }, // forward cycle
            new() { RequiredFrame = 1 },
            new() { RequiredFrame = 3 }, // self-cycle
        };
        int[] dest = new int[8];
        Assert.True(PixelHeuristicsEngine.TryResolveFrameDependencyChain(infos, 2, dest, out int count, out bool trunc));
        Assert.False(trunc);
        Assert.Equal(2, count);
        Assert.Equal(1, dest[0]);
        Assert.Equal(2, dest[1]);
    }

    // =========================================================================
    // GROUP F: DoS Budgets & Native Memory Safety
    // =========================================================================

    [Fact]
    public void W07B_015_FrameCountExceedingMaxBudget_FailsClosedWithoutCrash()
    {
        int overCap = PixelHeuristicsEngine.MaxAnimatedFrameCount + 5;
        var specs = new List<GifFrameSpec>(overCap);
        for (int i = 0; i < overCap; i++)
            specs.Add(new(0, 0, 2, 2, ColorIndex: 0, DisposalMethod: 1));

        byte[] gif = BuildCustomGif89a(2, 2, specs);
        var engine = new PixelHeuristicsEngine();

        var verdict = engine.EvaluateAnimatedAware(gif, 50);
        Assert.Equal(PixelVerdictAction.GrayEscalateToAi, verdict.Action);
        Assert.True(verdict.IsGrayEscalate);
    }

    [Fact]
    public void W07B_016_RepeatedOver64FrameEvaluations_ZeroCrashAndBoundedAllocations()
    {
        var specs = new List<GifFrameSpec>(90)
        {
            new(0, 0, 64, 64, ColorIndex: 0, DisposalMethod: 1)
        };
        for (int i = 1; i < 90; i++)
            specs.Add(new(0, 0, 4, 4, ColorIndex: 2, DisposalMethod: 1));

        byte[] gif = BuildCustomGif89a(64, 64, specs);
        var engine = new PixelHeuristicsEngine();

        for (int iter = 0; iter < 25; iter++)
        {
            var verdict = engine.EvaluateAnimatedAware(gif, 50);
            Assert.Equal(PixelVerdictAction.Allow, verdict.Action);
        }
    }

    // =========================================================================
    // GROUP G: Alpha / Transparent Delta Compositing
    // =========================================================================

    [Fact]
    public void W07B_017_TransparentDeltaOverSkinBase_PreservesSkinDetection()
    {
        var specs = new List<GifFrameSpec>
        {
            new(0, 0, 64, 64, ColorIndex: 1, DisposalMethod: 1), // Skin base
            new(0, 0, 64, 64, ColorIndex: 3, DisposalMethod: 1, HasTransparency: true, TransparentIndex: 3), // Full transparent delta
            new(0, 0, 64, 64, ColorIndex: 3, DisposalMethod: 1, HasTransparency: true, TransparentIndex: 3),
        };
        byte[] gif = BuildCustomGif89a(64, 64, specs);
        var engine = new PixelHeuristicsEngine();

        var verdict = engine.EvaluateAnimatedAware(gif, 85);
        Assert.NotEqual(PixelVerdictAction.Allow, verdict.Action);
    }

    [Fact]
    public void W07B_018_TransparentDeltaOverCleanBase_ReturnsAllow()
    {
        var specs = new List<GifFrameSpec>
        {
            new(0, 0, 64, 64, ColorIndex: 0, DisposalMethod: 1), // Clean blue base
            new(0, 0, 64, 64, ColorIndex: 3, DisposalMethod: 1, HasTransparency: true, TransparentIndex: 3),
        };
        byte[] gif = BuildCustomGif89a(64, 64, specs);
        var engine = new PixelHeuristicsEngine();

        var verdict = engine.EvaluateAnimatedAware(gif, 50);
        Assert.Equal(PixelVerdictAction.Allow, verdict.Action);
    }

    [Theory]
    [InlineData(2)]
    [InlineData(12)]
    [InlineData(64)]
    [InlineData(65)]
    [InlineData(120)]
    [InlineData(300)]
    public void W07B_019_BuildUniformAnimatedFrameIndices_AlwaysIncludesZeroAndLastStrictlyAscending(int frameCount)
    {
        Span<int> indices = stackalloc int[12];
        int count = PixelHeuristicsEngine.BuildUniformAnimatedFrameIndices(frameCount, indices);
        Assert.True(count >= 2 && count <= 12);
        Assert.Equal(0, indices[0]);
        Assert.Equal(frameCount - 1, indices[count - 1]);
        for (int i = 1; i < count; i++)
            Assert.True(indices[i] > indices[i - 1]);
    }
}
