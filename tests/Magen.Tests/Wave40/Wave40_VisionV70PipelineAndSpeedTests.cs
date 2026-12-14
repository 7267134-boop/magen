extern alias aiworker;

using System;
using System.IO;
using Magen.Inspect;
using Xunit;
using MagenV34YoloAndMediaEngine = aiworker::Magen.AI.Worker.MagenV34YoloAndMediaEngine;
using MediaFoundationKeyframeDecoder = aiworker::Magen.AI.Worker.Native.MediaFoundationKeyframeDecoder;
using VisionAdversarialHeuristics = aiworker::Magen.AI.Worker.VisionAdversarialHeuristics;
using VisionTierPolicyTable = aiworker::Magen.AI.Worker.VisionTierPolicyTable;
using WorkerMain = aiworker::Magen.AI.Worker.WorkerMain;

namespace Magen.Tests.Wave40;

/// <summary>
/// [SCR-20261214-16] Wave 40 — Verifies Vision v7.0 Ultra unfrozen-backbone wiring,
/// canonical VideoStreamExtractor <-> MediaFoundationKeyframeDecoder codec tag parity (1..5),
/// TOCTOU-free YOLO-1C loading & MAGEN_YOLO_MODEL path-traversal rejection,
/// grayscale-statue YOLO-1C gate preservation, and Tier 2/3 ResolveTier alignment.
/// </summary>
public sealed class Wave40_VisionV70PipelineAndSpeedTests
{
    [Fact]
    public void DefaultVisionModelCandidates_PrioritizesV70UltraInt8FastAndFp32_WithFullFallbackLadder()
    {
        var ladder = WorkerMain.DefaultVisionModelCandidates;
        Assert.True(ladder.Length >= 9);
        Assert.Equal("magen-vision-v7.0-ultra-int8-fast.onnx", ladder[0]);
        Assert.Equal("magen-vision-v7.0-ultra-fp32.onnx", ladder[1]);
        Assert.Equal("magen-vision-v6.0-ultra-int8-fast.onnx", ladder[2]);
        Assert.Equal("magen-vision-v4.7-ultra-fp32.onnx", ladder[6]);
        Assert.Contains("vision_mobilenetv3_v4_1_qa_int8.onnx", ladder);
    }

    [Fact]
    public void MediaFoundationKeyframeDecoder_CodecTags_MatchVideoStreamExtractorCanonicalIds()
    {
        Assert.Equal(VideoStreamExtractor.ResolveCodecTag("avc1"), MediaFoundationKeyframeDecoder.CodecTagH264);
        Assert.Equal(VideoStreamExtractor.ResolveCodecTag("hvc1"), MediaFoundationKeyframeDecoder.CodecTagHevc);
        Assert.Equal(VideoStreamExtractor.ResolveCodecTag("vp08"), MediaFoundationKeyframeDecoder.CodecTagVp8);
        Assert.Equal(VideoStreamExtractor.ResolveCodecTag("vp09"), MediaFoundationKeyframeDecoder.CodecTagVp9);
        Assert.Equal(VideoStreamExtractor.ResolveCodecTag("av01"), MediaFoundationKeyframeDecoder.CodecTagAv1);

        Assert.Equal((ushort)1, MediaFoundationKeyframeDecoder.CodecTagH264);
        Assert.Equal((ushort)2, MediaFoundationKeyframeDecoder.CodecTagHevc);
        Assert.Equal((ushort)3, MediaFoundationKeyframeDecoder.CodecTagVp8);
        Assert.Equal((ushort)4, MediaFoundationKeyframeDecoder.CodecTagVp9);
        Assert.Equal((ushort)5, MediaFoundationKeyframeDecoder.CodecTagAv1);

        // VP8/VP9/AV1 must pass elementary frames verbatim without H.264 Annex-B mangling.
        byte[] sample = { 0xDE, 0xAD, 0xBE, 0xEF };
        Assert.Equal(sample, MediaFoundationKeyframeDecoder.BuildAnnexBFrameBuffer(ReadOnlySpan<byte>.Empty, sample, MediaFoundationKeyframeDecoder.CodecTagVp8));
        Assert.Equal(sample, MediaFoundationKeyframeDecoder.BuildAnnexBFrameBuffer(ReadOnlySpan<byte>.Empty, sample, MediaFoundationKeyframeDecoder.CodecTagVp9));
        Assert.Equal(sample, MediaFoundationKeyframeDecoder.BuildAnnexBFrameBuffer(ReadOnlySpan<byte>.Empty, sample, MediaFoundationKeyframeDecoder.CodecTagAv1));
    }

    [Fact]
    public void TryCreateVerifiedYoloEngine_RejectsPathTraversalEnvVar_FailClosed()
    {
        string? prev = Environment.GetEnvironmentVariable("MAGEN_YOLO_MODEL");
        try
        {
            Environment.SetEnvironmentVariable("MAGEN_YOLO_MODEL", "..\\..\\windows\\system32\\evil.onnx");
            var engine = WorkerMain.TryCreateVerifiedYoloEngine(string.Empty);
            Assert.Null(engine);
        }
        finally
        {
            Environment.SetEnvironmentVariable("MAGEN_YOLO_MODEL", prev);
        }
    }

    [Fact]
    public void VisionAdversarialHeuristics_GrayscaleStatue_AllowsYoloGate_WhileCollageGridDisablesIt()
    {
        // Uniform mid-gray (140,140,140) marble statue: desaturated (triggers 2x2 tiling), NOT darkened, NOT collage.
        var gray = new byte[384 * 384 * 3];
        Array.Fill(gray, (byte)140);
        Assert.True(VisionAdversarialHeuristics.IsDesaturatedOrCollageGridRgb384(gray));
        Assert.False(VisionAdversarialHeuristics.IsSeverelyDarkenedRgb384(gray));
        Assert.False(VisionAdversarialHeuristics.IsCollageGridRgb384(gray));

        // Severely darkened (10,10,10) image: disables YOLO gate (Fail-Closed).
        var dark = new byte[384 * 384 * 3];
        Array.Fill(dark, (byte)10);
        Assert.True(VisionAdversarialHeuristics.IsSeverelyDarkenedRgb384(dark));
    }

    [Fact]
    public void VisionTierPolicyTable_ResolveTier_AlignsTier2AndTier3Boundary()
    {
        var table = VisionTierPolicyTable.Default;
        Assert.Equal(1, table.ResolveTier(0, 0.80f).TierIndex);
        Assert.Equal(2, table.ResolveTier(0, 0.72f).TierIndex);
        Assert.Equal(3, table.ResolveTier(0, 0.68f).TierIndex);
        Assert.Equal(4, table.ResolveTier(0, 0.44f).TierIndex);
    }

    [Fact]
    public void MagenV34YoloAndMediaEngine_ByteCtor_RejectsEmptyBytesFailClosed()
    {
        Assert.Throws<ArgumentException>(() => new MagenV34YoloAndMediaEngine(Array.Empty<byte>()));
    }
}
