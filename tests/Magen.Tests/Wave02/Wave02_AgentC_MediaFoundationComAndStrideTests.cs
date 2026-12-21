extern alias aiworker;

using aiworker::Magen.AI.Worker.Native;
using Xunit;

namespace Magen.Tests.Wave02;

/// <summary>
/// Wave 02 / Agent C — MediaFoundation COM Vtable Indices, CLSID Mapping &amp; Stride/16px-Alignment Decoder Tests.
/// Covers: CRIT-07, HIGH-42, HIGH-43 (SCR-20261221-02).
/// </summary>
public sealed class Wave02_AgentC_MediaFoundationComAndStrideTests
{
    private static readonly Guid MfVideoFormatNv12 = new("3231564E-0000-0010-8000-00AA00389B71");
    private static readonly Guid MfVideoFormatIyuv = new("56555949-0000-0010-8000-00AA00389B71");
    private static readonly Guid MfVideoFormatRgb24 = new("00000014-0000-0010-8000-00AA00389B71");

    // -------------------------------------------------------------------------
    // CRIT-07: Official Windows SDK COM VTable Slot Verification
    // -------------------------------------------------------------------------
    [Fact]
    public void Crit07_ImfTransform_GetOutputStreamInfo_IsVtableSlot7_NotSlot8()
    {
        // mftransform.h:
        // 0:QueryInterface, 1:AddRef, 2:Release,
        // 3:GetStreamLimits, 4:GetStreamCount, 5:GetStreamIDs,
        // 6:GetInputStreamInfo, 7:GetOutputStreamInfo, 8:GetAttributes
        Assert.Equal(7, MediaFoundationKeyframeDecoder.VtblImfTransformGetOutputStreamInfo);
        Assert.NotEqual(8, MediaFoundationKeyframeDecoder.VtblImfTransformGetOutputStreamInfo);
    }

    [Theory]
    [InlineData("GetUint32", 7)]
    [InlineData("GetUint64", 8)]
    [InlineData("GetGuid", 10)]
    [InlineData("SetUint32", 21)]
    [InlineData("SetUint64", 22)]
    [InlineData("SetGuid", 24)]
    public void Crit07_ImfAttributes_VtableSlots_MatchMfObjectsIdl(string method, int expectedSlot)
    {
        int actual = method switch
        {
            "GetUint32" => MediaFoundationKeyframeDecoder.VtblAttributesGetUint32,
            "GetUint64" => MediaFoundationKeyframeDecoder.VtblAttributesGetUint64,
            "GetGuid" => MediaFoundationKeyframeDecoder.VtblAttributesGetGuid,
            "SetUint32" => MediaFoundationKeyframeDecoder.VtblAttributesSetUint32,
            "SetUint64" => MediaFoundationKeyframeDecoder.VtblAttributesSetUint64,
            "SetGuid" => MediaFoundationKeyframeDecoder.VtblAttributesSetGuid,
            _ => -1
        };
        Assert.Equal(expectedSlot, actual);
    }

    [Theory]
    [InlineData("GetOutputStreamInfo", 7)]
    [InlineData("GetOutputAvailableType", 14)]
    [InlineData("SetInputType", 15)]
    [InlineData("SetOutputType", 16)]
    [InlineData("GetOutputCurrentType", 18)]
    [InlineData("ProcessMessage", 23)]
    [InlineData("ProcessInput", 24)]
    [InlineData("ProcessOutput", 25)]
    public void Crit07_ImfTransform_VtableSlots_MatchMfTransformIdl(string method, int expectedSlot)
    {
        int actual = method switch
        {
            "GetOutputStreamInfo" => MediaFoundationKeyframeDecoder.VtblImfTransformGetOutputStreamInfo,
            "GetOutputAvailableType" => MediaFoundationKeyframeDecoder.VtblImfTransformGetOutputAvailableType,
            "SetInputType" => MediaFoundationKeyframeDecoder.VtblImfTransformSetInputType,
            "SetOutputType" => MediaFoundationKeyframeDecoder.VtblImfTransformSetOutputType,
            "GetOutputCurrentType" => MediaFoundationKeyframeDecoder.VtblImfTransformGetOutputCurrentType,
            "ProcessMessage" => MediaFoundationKeyframeDecoder.VtblImfTransformProcessMessage,
            "ProcessInput" => MediaFoundationKeyframeDecoder.VtblImfTransformProcessInput,
            "ProcessOutput" => MediaFoundationKeyframeDecoder.VtblImfTransformProcessOutput,
            _ => -1
        };
        Assert.Equal(expectedSlot, actual);
    }

    [Theory]
    [InlineData("SetSampleTime", 36)]
    [InlineData("SetSampleDuration", 38)]
    [InlineData("ConvertToContiguousBuffer", 41)]
    [InlineData("AddBuffer", 42)]
    [InlineData("Lock", 3)]
    [InlineData("Unlock", 4)]
    [InlineData("SetCurrentLength", 6)]
    public void Crit07_ImfSampleAndBuffer_VtableSlots_MatchMfObjectsIdl(string method, int expectedSlot)
    {
        int actual = method switch
        {
            "SetSampleTime" => MediaFoundationKeyframeDecoder.VtblImfSampleSetSampleTime,
            "SetSampleDuration" => MediaFoundationKeyframeDecoder.VtblImfSampleSetSampleDuration,
            "ConvertToContiguousBuffer" => MediaFoundationKeyframeDecoder.VtblImfSampleConvertToContiguousBuffer,
            "AddBuffer" => MediaFoundationKeyframeDecoder.VtblImfSampleAddBuffer,
            "Lock" => MediaFoundationKeyframeDecoder.VtblImfMediaBufferLock,
            "Unlock" => MediaFoundationKeyframeDecoder.VtblImfMediaBufferUnlock,
            "SetCurrentLength" => MediaFoundationKeyframeDecoder.VtblImfMediaBufferSetCurrentLength,
            _ => -1
        };
        Assert.Equal(expectedSlot, actual);
    }

    // -------------------------------------------------------------------------
    // HIGH-42: Codec CLSID Mapping & Explicit Rejection of Unmapped VP8 / AV1
    // -------------------------------------------------------------------------
    [Theory]
    [InlineData(1, true, "62ce7e72-4c71-4d20-b15d-452831a87d9d")] // H.264
    [InlineData(2, true, "66858268-3349-4136-9253-8323d8652f68")] // HEVC
    [InlineData(4, true, "e3aaf548-c9a4-4c6e-234d-5ada374b0000")] // VP9
    [InlineData(3, false, "00000000-0000-0000-0000-000000000000")] // VP8 MUST NOT map to VP9!
    [InlineData(5, false, "00000000-0000-0000-0000-000000000000")] // AV1 MUST NOT map to VP9!
    [InlineData(0, false, "00000000-0000-0000-0000-000000000000")]
    [InlineData(6, false, "00000000-0000-0000-0000-000000000000")]
    [InlineData(99, false, "00000000-0000-0000-0000-000000000000")]
    public void High42_TryResolveDecoderClsid_RejectsVp8Av1AndUnknown(
        ushort codecTag, bool expectedSupported, string expectedGuid)
    {
        Assert.Equal(expectedSupported, MediaFoundationKeyframeDecoder.IsDecoderSupported(codecTag));
        var ok = MediaFoundationKeyframeDecoder.TryResolveDecoderClsid(codecTag, out var clsid);
        Assert.Equal(expectedSupported, ok);
        Assert.Equal(new Guid(expectedGuid), clsid);
        Assert.Equal(new Guid(expectedGuid), MediaFoundationKeyframeDecoder.ResolveDecoderClsid(codecTag));
    }

    // -------------------------------------------------------------------------
    // HIGH-43: AlignUp16 & Stride / Macroblock Alignment Matrix
    // -------------------------------------------------------------------------
    [Theory]
    [InlineData(0, 0)]
    [InlineData(-1, 0)]
    [InlineData(1, 16)]
    [InlineData(15, 16)]
    [InlineData(16, 16)]
    [InlineData(17, 32)]
    [InlineData(360, 368)]
    [InlineData(720, 720)]
    [InlineData(1080, 1088)]
    [InlineData(1088, 1088)]
    [InlineData(1920, 1920)]
    [InlineData(2160, 2160)]
    public void High43_AlignUp16_RoundsToMacroblockBoundary(int input, int expected)
    {
        Assert.Equal(expected, MediaFoundationKeyframeDecoder.AlignUp16(input));
    }

    [Theory]
    [InlineData(16, 10, 16, 16)]
    [InlineData(16, 10, 32, 16)]
    [InlineData(32, 18, 48, 32)]
    [InlineData(64, 34, 80, 48)]
    [InlineData(128, 70, 160, 80)]
    public void High43_ConvertNv12_PaddedStrideAndAlignedHeight_PreservesNeutralWhiteAndColor(
        int width, int height, int yStride, int alignedHeight)
    {
        int uvHeight = (height + 1) >> 1;
        var surface = new byte[(yStride * alignedHeight) + (yStride * uvHeight)];
        // Fill padding with distinct garbage (0xAA) that would corrupt output if stride/alignedH were ignored!
        Array.Fill(surface, (byte)0xAA);

        // Fill active Y plane with studio white (Y=235) and UV with neutral (128, 128).
        for (int y = 0; y < height; y++)
            for (int x = 0; x < width; x++)
                surface[y * yStride + x] = 235;

        int uvOff = yStride * alignedHeight;
        for (int y = 0; y < uvHeight; y++)
            for (int x = 0; x < width; x++)
                surface[uvOff + y * yStride + x] = 128;

        var outRgb = new byte[width * height * 3];
        Assert.True(MediaFoundationKeyframeDecoder.ConvertDecodedSurfaceToRgb24(
            surface, width, height, MfVideoFormatNv12, outRgb, yStride, alignedHeight));

        for (int i = 0; i < width * height; i++)
        {
            Assert.InRange(outRgb[i * 3 + 0], (byte)250, (byte)255);
            Assert.InRange(outRgb[i * 3 + 1], (byte)250, (byte)255);
            Assert.InRange(outRgb[i * 3 + 2], (byte)250, (byte)255);
        }
    }

    [Fact]
    public void High43_ConvertNv12_1080pWith1088MacroblockHeight_DecodesWithoutPlaneShift()
    {
        const int w = 32; // compact horizontal for speed, exact 1080->1088 vertical alignment!
        const int h = 1080;
        const int alignedH = 1088;
        const int yStride = 64; // padded stride != width
        int uvH = (h + 1) >> 1;

        var surface = new byte[(yStride * alignedH) + (yStride * uvH)];
        // Garbage in the 8 padded rows (1080..1087)
        Array.Fill(surface, (byte)0x00);
        for (int y = 0; y < h; y++)
            for (int x = 0; x < w; x++)
                surface[y * yStride + x] = 235;
        int uvOff = yStride * alignedH;
        for (int y = 0; y < uvH; y++)
            for (int x = 0; x < w; x++)
                surface[uvOff + y * yStride + x] = 128;

        var outRgb = new byte[w * h * 3];
        Assert.True(MediaFoundationKeyframeDecoder.ConvertDecodedSurfaceToRgb24(
            surface, w, h, MfVideoFormatNv12, outRgb, yStride, alignedH));

        // Verify top row, middle row, AND last visible row (1079) are all pure white.
        foreach (int row in new[] { 0, h / 2, h - 1 })
        {
            int px = (row * w + w / 2) * 3;
            Assert.True(outRgb[px] >= 250 && outRgb[px + 1] >= 250 && outRgb[px + 2] >= 250,
                $"Row {row} had shifted color ({outRgb[px]},{outRgb[px + 1]},{outRgb[px + 2]})");
        }
    }

    [Theory]
    [InlineData(16, 10, 16, 16)]
    [InlineData(16, 10, 32, 16)]
    [InlineData(32, 18, 48, 32)]
    public void High43_ConvertIyuv_PaddedStrideAndAlignedHeight_DecodesCleanly(
        int width, int height, int yStride, int alignedHeight)
    {
        int uvStride = (yStride + 1) >> 1;
        int uvH = (height + 1) >> 1;
        int uvAlignedH = (alignedHeight + 1) >> 1;
        int uOff = yStride * alignedHeight;
        int vOff = uOff + (uvStride * uvAlignedH);
        var surface = new byte[vOff + (uvStride * uvH)];
        Array.Fill(surface, (byte)0x55);

        for (int y = 0; y < height; y++)
            for (int x = 0; x < width; x++)
                surface[y * yStride + x] = 16; // black
        for (int y = 0; y < uvH; y++)
            for (int x = 0; x < (width + 1) >> 1; x++)
            {
                surface[uOff + y * uvStride + x] = 128;
                surface[vOff + y * uvStride + x] = 128;
            }

        var outRgb = new byte[width * height * 3];
        Assert.True(MediaFoundationKeyframeDecoder.ConvertDecodedSurfaceToRgb24(
            surface, width, height, MfVideoFormatIyuv, outRgb, yStride, alignedHeight));
        Assert.All(outRgb, b => Assert.Equal((byte)0, b));
    }

    [Theory]
    [InlineData(4, 2, 0)]
    [InlineData(4, 2, 16)]
    [InlineData(4, 2, -16)]
    [InlineData(8, 6, -32)]
    [InlineData(16, 8, 64)]
    public void High43_ConvertRgb24_PositiveAndNegativeBottomUpStride_PreservesRowOrder(
        int width, int height, int rowStride)
    {
        int packed = width * 3;
        int absStride = rowStride == 0 ? packed : Math.Abs(rowStride);
        var surface = new byte[absStride * height];

        for (int y = 0; y < height; y++)
        {
            int srcRow = rowStride < 0 ? (height - 1 - y) : y;
            for (int x = 0; x < width; x++)
            {
                surface[srcRow * absStride + x * 3 + 0] = (byte)(y * 10);
                surface[srcRow * absStride + x * 3 + 1] = (byte)(x * 5);
                surface[srcRow * absStride + x * 3 + 2] = 77;
            }
        }

        var outRgb = new byte[width * height * 3];
        Assert.True(MediaFoundationKeyframeDecoder.ConvertDecodedSurfaceToRgb24(
            surface, width, height, MfVideoFormatRgb24, outRgb, rowStride));

        for (int y = 0; y < height; y++)
        {
            Assert.Equal((byte)(y * 10), outRgb[y * packed + 0]);
            Assert.Equal((byte)77, outRgb[y * packed + 2]);
        }
    }

    [Theory]
    [InlineData(0, 10, 0)]
    [InlineData(10, 0, 0)]
    [InlineData(-4, 4, 0)]
    [InlineData(16, 16, 8)] // stride < width
    public void High43_ConvertDecodedSurfaceToRgb24_RejectsInvalidGeometry(
        int width, int height, int stride)
    {
        var src = new byte[4096];
        var dst = new byte[4096];
        Assert.False(MediaFoundationKeyframeDecoder.ConvertDecodedSurfaceToRgb24(
            src, width, height, MfVideoFormatNv12, dst, stride, 0));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    public void High42_BuildAnnexBFrameBuffer_HandlesAllCodecTagsWithoutThrowing(ushort codecTag)
    {
        byte[] nalu = { 0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x00 };
        var res = MediaFoundationKeyframeDecoder.BuildAnnexBFrameBuffer(ReadOnlySpan<byte>.Empty, nalu, codecTag);
        Assert.NotEmpty(res);
    }

    [Fact]
    public void High42_TryDecodeKeyframePacketToRgb24_RejectsEmptyAndBadExtradataLength()
    {
        Assert.False(MediaFoundationKeyframeDecoder.TryDecodeKeyframePacketToRgb24(
            ReadOnlySpan<byte>.Empty, MediaFoundationKeyframeDecoder.CodecTagH264, 0,
            out _, out _, out _, out var err1));
        Assert.NotEmpty(err1);

        Assert.False(MediaFoundationKeyframeDecoder.TryDecodeKeyframePacketToRgb24(
            new byte[] { 1, 2, 3 }, MediaFoundationKeyframeDecoder.CodecTagH264, 10,
            out _, out _, out _, out var err2));
        Assert.NotEmpty(err2);
    }
}
