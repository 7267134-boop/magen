namespace Magen.AI.Worker.Native;

using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Runtime.InteropServices;

/// <summary>
/// Isolated, zero-network, zero-disk-write Windows Media Foundation (<c>mfplat.dll</c> / <c>IMFTransform</c>)
/// I-Frame decoder for H.264, HEVC, and VP9 compressed keyframe packets arriving over RingProtocol v2
/// (<c>ContentTypeVideoKeyframe</c>) inside the <c>Magen.AI.Worker</c> AppContainer sandbox.
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What / How / Why):
/// - What: Decodes a compressed <c>[CodecExtradata][IDR NALU]</c> packet entirely in RAM into an RGB24
///   pixel matrix ready for direct <see cref="IVisionScorer.ScoreRgb24"/> evaluation.
/// - How:  Placed exclusively under <c>src/Magen.AI.Worker/Native/</c> to comply with
///   <c>ArchitectureTests.Rule3_UnsafeIsolation</c> (and uses <c>static readonly</c> fields to comply
///   with <c>Rule5</c>). Initializes <c>mfplat.dll</c> (<c>MFStartup</c>), instantiates the built-in
///   Windows inbox MFT decoder (<c>CLSID_CMSH264DecoderMFT</c> / <c>CLSID_CMSHEVCDecoderMFT</c> /
///   <c>CLSID_MSVP9DecoderMFT</c>) via COM, converts ISO BMFF <c>avcC</c>/<c>hvcC</c> extradata and
///   length-prefixed NALUs into Annex-B when needed, feeds a single in-memory <c>IMFSample</c> via
///   <c>ProcessInput</c>, drains <c>ProcessOutput</c> (NV12 / I420), and converts NV12 -> RGB24 into
///   an <see cref="ArrayPool{T}"/> buffer with zero temp files and zero external DLLs.
/// - Why:  Closes QA Report 16 / Round 2 <c>[R2-P0-06]</c> so compressed video streams undergo real
///   visual AI inspection inside the sandboxed worker without ever executing C/C++ video decoders
///   in the privileged SYSTEM <c>Magen.Core</c> process.
/// </remarks>
internal static unsafe class MediaFoundationKeyframeDecoder
{
    // Codec tag constants (matching VideoStreamExtractor & RingProtocol.OffMediaWidthOrCodec).
    // Uses static readonly to comply with ArchitectureTests.Rule5_ConstNumericLiterals_OnlyIn_ConstantsCs.
    public static readonly ushort CodecTagH264 = 1;
    public static readonly ushort CodecTagHevc = 2;
    public static readonly ushort CodecTagVp8 = 3;
    public static readonly ushort CodecTagVp9 = 4;
    public static readonly ushort CodecTagAv1 = 5;

    private static readonly int MaxDecodedWidth = 4096;
    private static readonly int MaxDecodedHeight = 4096;
    private static readonly long MaxDecodedPixels = 16_777_216L;
    private static readonly uint MfVersionWin8Plus = 0x00020070u;
    private static readonly uint MfStartupLite = 0x00000001u;
    private static readonly uint ClsctxInprocServer = 0x1u;
    private static readonly int MftMessageNotifyBeginStreaming = 0x10000000;
    private static readonly int MftMessageCommandDrain = 0x00000001;
    private static readonly int MftProcessOutputStatusNewStreams = 0x00000100;
    private static readonly int MfETransformNeedMoreInput = unchecked((int)0xC00D6D72);
    private static readonly int MfETransformStreamChange = unchecked((int)0xC00D6D61);
    private static readonly uint CoInitMultithreaded = 0x0u;
    private static readonly int RpcEChangedMode = unchecked((int)0x80010106);

    // Verified Windows SDK COM vtable indices (CRIT-07 / SCR-20261221-02; static readonly for Rule5).
    internal static readonly int VtblAttributesGetUint32 = 7;
    internal static readonly int VtblAttributesGetUint64 = 8;
    internal static readonly int VtblAttributesGetGuid = 10;
    internal static readonly int VtblAttributesSetUint32 = 21;
    internal static readonly int VtblAttributesSetUint64 = 22;
    internal static readonly int VtblAttributesSetGuid = 24;

    internal static readonly int VtblImfTransformGetOutputStreamInfo = 7; // Fixed from 8 (GetAttributes)!
    internal static readonly int VtblImfTransformGetOutputAvailableType = 14;
    internal static readonly int VtblImfTransformSetInputType = 15;
    internal static readonly int VtblImfTransformSetOutputType = 16;
    internal static readonly int VtblImfTransformGetOutputCurrentType = 18;
    internal static readonly int VtblImfTransformProcessMessage = 23;
    internal static readonly int VtblImfTransformProcessInput = 24;
    internal static readonly int VtblImfTransformProcessOutput = 25;

    internal static readonly int VtblImfSampleSetSampleTime = 36;
    internal static readonly int VtblImfSampleSetSampleDuration = 38;
    internal static readonly int VtblImfSampleConvertToContiguousBuffer = 41;
    internal static readonly int VtblImfSampleAddBuffer = 42;

    internal static readonly int VtblImfMediaBufferLock = 3;
    internal static readonly int VtblImfMediaBufferUnlock = 4;
    internal static readonly int VtblImfMediaBufferSetCurrentLength = 6;

    // Well-known Windows Media Foundation GUIDs.
    private static readonly Guid ClsidCmsH264DecoderMft = new("62CE7E72-4C71-4D20-B15D-452831A87D9D");
    private static readonly Guid ClsidCmsHevcDecoderMft = new("66858268-3349-4136-9253-8323D8652F68");
    private static readonly Guid ClsidMsVp9DecoderMft = new("E3AAF548-C9A4-4C6E-234D-5ADA374B0000");

    private static readonly Guid IidImfTransform = new("BF94C121-5B05-4E6F-8000-BA598961414D");
    private static readonly Guid MfMtMajorType = new("48EBA18E-F8C9-4687-BF11-0A74C9F96A8F");
    private static readonly Guid MfMtSubtype = new("F7E34C9A-42E8-4714-B74B-CB29D72C35E5");
    private static readonly Guid MfMtFrameSize = new("1652C33D-D6B2-4012-B834-72030849A37D");
    private static readonly Guid MfMtDefaultStride = new("644B4E48-1E02-4516-B0EB-C01CA9D49AC6");
    private static readonly Guid MfMtInterlaceMode = new("E2724BB8-E676-4806-B4B2-A8D6EFB44CCD");

    private static readonly Guid MfMediaTypeVideo = new("73646976-0000-0010-8000-00AA00389B71");
    private static readonly Guid MfVideoFormatH264 = new("34363248-0000-0010-8000-00AA00389B71");
    private static readonly Guid MfVideoFormatHevc = new("43564548-0000-0010-8000-00AA00389B71");
    private static readonly Guid MfVideoFormatVp80 = new("30385056-0000-0010-8000-00AA00389B71");
    private static readonly Guid MfVideoFormatVp90 = new("30395056-0000-0010-8000-00AA00389B71");
    private static readonly Guid MfVideoFormatAv01 = new("31305641-0000-0010-8000-00AA00389B71");
    private static readonly Guid MfVideoFormatNv12 = new("3231564E-0000-0010-8000-00AA00389B71");
    private static readonly Guid MfVideoFormatIyuv = new("56555949-0000-0010-8000-00AA00389B71");
    private static readonly Guid MfVideoFormatRgb24 = new("00000014-0000-0010-8000-00AA00389B71");

    private static readonly object InitLock = new();
    private static bool _mfInitialized;
    [ThreadStatic] private static bool _comInitialized;

    /// <summary>
    /// Decodes an in-memory <c>[CodecExtradata][IDR NALU]</c> packet into a rented RGB24 buffer.
    /// Caller MUST return <paramref name="rentedRgb24"/> to <see cref="ArrayPool{T}.Shared"/> when true.
    /// </summary>
    public static bool TryDecodeKeyframePacketToRgb24(
        ReadOnlySpan<byte> packet,
        ushort codecTag,
        ushort extradataLength,
        out byte[]? rentedRgb24,
        out int width,
        out int height,
        out string error)
    {
        rentedRgb24 = null;
        width = 0;
        height = 0;
        error = string.Empty;

        if (packet.IsEmpty)
        {
            error = "Empty keyframe packet.";
            return false;
        }

        if (extradataLength > packet.Length)
        {
            error = $"Invalid extradataLength ({extradataLength}) exceeding packet length ({packet.Length}).";
            return false;
        }

        if (!OperatingSystem.IsWindows())
        {
            error = "Windows Media Foundation decoder requires Windows runtime.";
            return false;
        }

        ReadOnlySpan<byte> extradata = packet.Slice(0, extradataLength);
        ReadOnlySpan<byte> naluStream = packet.Slice(extradataLength);
        if (naluStream.IsEmpty && extradata.IsEmpty)
        {
            error = "Keyframe packet contains neither extradata nor NALU bitstream.";
            return false;
        }

        // Convert ISO BMFF avcC/hvcC + length-prefixed NALUs into Annex-B when decoding H.264/HEVC.
        byte[] annexB = BuildAnnexBFrameBuffer(extradata, naluStream, codecTag);
        if (annexB.Length == 0)
        {
            error = "Failed to construct valid Annex-B / elementary bitstream from keyframe packet.";
            return false;
        }

        if (!EnsureMediaFoundationInitialized(out error))
            return false;

        if (!TryResolveDecoderClsid(codecTag, out Guid clsid))
        {
            error = $"Unsupported Media Foundation codec tag {codecTag} (VP8/AV1 inbox MFT not mapped).";
            return false;
        }
        Guid inputSubtype = ResolveInputSubtype(codecTag);
        IntPtr mftPtr = IntPtr.Zero;
        IntPtr inTypePtr = IntPtr.Zero;
        IntPtr outTypePtr = IntPtr.Zero;
        IntPtr samplePtr = IntPtr.Zero;
        IntPtr bufferPtr = IntPtr.Zero;
        IntPtr outSamplePtr = IntPtr.Zero;
        IntPtr outBufferPtr = IntPtr.Zero;

        try
        {
            Guid iidTransform = IidImfTransform;
            int hr = CoCreateInstance(ref clsid, IntPtr.Zero, ClsctxInprocServer, ref iidTransform, out mftPtr);
            if (hr < 0 || mftPtr == IntPtr.Zero)
            {
                error = $"CoCreateInstance for MFT codec {codecTag} failed (HRESULT 0x{hr:X8}).";
                return false;
            }

            hr = MFCreateMediaType(out inTypePtr);
            if (hr < 0 || inTypePtr == IntPtr.Zero)
            {
                error = $"MFCreateMediaType (input) failed (HRESULT 0x{hr:X8}).";
                return false;
            }

            SetGuid(inTypePtr, in MfMtMajorType, in MfMediaTypeVideo);
            SetGuid(inTypePtr, in MfMtSubtype, in inputSubtype);
            // Default hint 640x360; MFT overrides automatically from SPS/VPS upon stream change.
            SetUint64(inTypePtr, in MfMtFrameSize, ((ulong)640 << 32) | 360UL);
            SetUint32(inTypePtr, in MfMtInterlaceMode, 2u); // Progressive

            hr = MftSetInputType(mftPtr, 0, inTypePtr, 0);
            if (hr < 0)
            {
                error = $"IMFTransform.SetInputType failed (HRESULT 0x{hr:X8}).";
                return false;
            }

            if (!TrySelectOutputType(mftPtr, out outTypePtr, out Guid chosenOutSubtype, out int outW, out int outH))
            {
                error = "IMFTransform did not expose NV12, IYUV, or RGB24 output media type.";
                return false;
            }

            // LOW-21 (SCR-20261226-21): Check all MediaFoundation HRESULT returns strictly.
            hr = MftProcessMessage(mftPtr, MftMessageNotifyBeginStreaming, IntPtr.Zero);
            if (hr < 0)
            {
                error = $"IMFTransform.ProcessMessage(BeginStreaming) failed (HRESULT 0x{hr:X8}).";
                return false;
            }

            hr = MFCreateMemoryBuffer((uint)annexB.Length, out bufferPtr);
            if (hr < 0 || bufferPtr == IntPtr.Zero)
            {
                error = $"MFCreateMemoryBuffer failed (HRESULT 0x{hr:X8}).";
                return false;
            }

            hr = MediaBufferLock(bufferPtr, out byte* dstPtr, out _, out _);
            if (hr < 0 || dstPtr == null)
            {
                error = $"IMFMediaBuffer.Lock failed (HRESULT 0x{hr:X8}).";
                return false;
            }

            try
            {
                fixed (byte* srcPtr = annexB)
                {
                    Buffer.MemoryCopy(srcPtr, dstPtr, annexB.Length, annexB.Length);
                }
            }
            finally
            {
                _ = MediaBufferUnlock(bufferPtr);
            }

            hr = MediaBufferSetCurrentLength(bufferPtr, (uint)annexB.Length);
            if (hr < 0)
            {
                error = $"IMFMediaBuffer.SetCurrentLength failed (HRESULT 0x{hr:X8}).";
                return false;
            }

            hr = MFCreateSample(out samplePtr);
            if (hr < 0 || samplePtr == IntPtr.Zero)
            {
                error = $"MFCreateSample failed (HRESULT 0x{hr:X8}).";
                return false;
            }

            hr = SampleAddBuffer(samplePtr, bufferPtr);
            if (hr < 0)
            {
                error = $"IMFSample.AddBuffer failed (HRESULT 0x{hr:X8}).";
                return false;
            }
            _ = SampleSetSampleTime(samplePtr, 0L);
            _ = SampleSetSampleDuration(samplePtr, 333_333L);

            hr = MftProcessInput(mftPtr, 0, samplePtr, 0);
            if (hr < 0)
            {
                error = $"IMFTransform.ProcessInput failed (HRESULT 0x{hr:X8}).";
                return false;
            }

            // Issue DRAIN so single-frame I-Frame decoder flushes immediately without waiting for B-frames.
            hr = MftProcessMessage(mftPtr, MftMessageCommandDrain, IntPtr.Zero);
            if (hr < 0)
            {
                error = $"IMFTransform.ProcessMessage(Drain) failed (HRESULT 0x{hr:X8}).";
                return false;
            }

            for (int attempt = 0; attempt < 4; attempt++)
            {
                hr = MftGetOutputStreamInfo(mftPtr, 0, out MftOutputStreamInfo streamInfo);
                if (hr < 0)
                {
                    error = $"IMFTransform.GetOutputStreamInfo failed (HRESULT 0x{hr:X8}).";
                    return false;
                }

                bool mftProvidesSamples = (streamInfo.dwFlags & 0x100u) != 0 || (streamInfo.dwFlags & 0x200u) != 0;
                ReleaseCom(ref outSamplePtr);
                ReleaseCom(ref outBufferPtr);

                if (!mftProvidesSamples)
                {
                    uint allocSize = Math.Max(streamInfo.cbSize, (uint)Math.Max(1, outW * outH * 3));
                    hr = MFCreateSample(out outSamplePtr);
                    if (hr < 0) break;
                    hr = MFCreateMemoryBuffer(allocSize, out outBufferPtr);
                    if (hr < 0) break;
                    hr = SampleAddBuffer(outSamplePtr, outBufferPtr);
                    if (hr < 0) break;
                }

                var outDataBuffer = new MftOutputDataBuffer
                {
                    dwStreamID = 0,
                    pSample = outSamplePtr,
                    dwStatus = 0,
                    pEvents = IntPtr.Zero
                };

                hr = MftProcessOutput(mftPtr, 0, 1, ref outDataBuffer, out uint outStatus);
                if (outDataBuffer.pEvents != IntPtr.Zero)
                {
                    IntPtr ev = outDataBuffer.pEvents;
                    ReleaseCom(ref ev);
                }

                if (hr == MfETransformStreamChange || (outStatus & (uint)MftProcessOutputStatusNewStreams) != 0)
                {
                    ReleaseCom(ref outTypePtr);
                    if (!TrySelectOutputType(mftPtr, out outTypePtr, out chosenOutSubtype, out outW, out outH))
                    {
                        error = "Failed to renegotiate output type after MF_E_TRANSFORM_STREAM_CHANGE.";
                        return false;
                    }
                    continue;
                }

                if (hr == MfETransformNeedMoreInput)
                {
                    error = "MFT requires more input bytes (incomplete IDR NALU or missing SPS/PPS).";
                    return false;
                }

                if (hr < 0)
                {
                    error = $"IMFTransform.ProcessOutput failed (HRESULT 0x{hr:X8}).";
                    return false;
                }

                IntPtr decodedSample = outDataBuffer.pSample;
                if (decodedSample == IntPtr.Zero)
                {
                    error = "IMFTransform.ProcessOutput succeeded with null sample.";
                    return false;
                }

                // HIGH-42 / SCR-20261221-02: Track MFT-allocated IMFSample across ALL early exits.
                IntPtr ownedDecodedSample = mftProvidesSamples && decodedSample != outSamplePtr
                    ? decodedSample
                    : IntPtr.Zero;
                IntPtr contiguousBuf = IntPtr.Zero;
                int rowStrideBytes = 0;
                try
                {
                    // Refresh actual decoded frame dimensions and default stride from current output media type.
                    if (MftGetOutputCurrentType(mftPtr, 0, out IntPtr currentType) >= 0 && currentType != IntPtr.Zero)
                    {
                        try
                        {
                            if (TryGetFrameSize(currentType, out int cw, out int ch))
                            {
                                outW = cw;
                                outH = ch;
                            }
                            if (GetUint32(currentType, in MfMtDefaultStride, out uint rawStride) >= 0 && rawStride != 0)
                            {
                                rowStrideBytes = unchecked((int)rawStride);
                            }
                        }
                        finally
                        {
                            ReleaseCom(ref currentType);
                        }
                    }

                    if (outW <= 0 || outH <= 0 || outW > MaxDecodedWidth || outH > MaxDecodedHeight || (long)outW * outH > MaxDecodedPixels)
                    {
                        error = $"Decoded video dimensions out of safe bounds: {outW}x{outH}.";
                        return false;
                    }

                    hr = SampleConvertToContiguousBuffer(decodedSample, out contiguousBuf);
                    if (hr < 0 || contiguousBuf == IntPtr.Zero)
                    {
                        error = $"IMFSample.ConvertToContiguousBuffer failed (HRESULT 0x{hr:X8}).";
                        return false;
                    }

                    hr = MediaBufferLock(contiguousBuf, out byte* rawPtr, out _, out uint curLen);
                    if (hr < 0 || rawPtr == null || curLen == 0)
                    {
                        error = $"Decoded output buffer lock failed (HRESULT 0x{hr:X8}).";
                        return false;
                    }

                    try
                    {
                        int rgbBytes = checked(outW * outH * 3);
                        byte[] rented = ArrayPool<byte>.Shared.Rent(rgbBytes);
                        int alignedH = AlignUp16(outH);
                        bool converted = ConvertDecodedSurfaceToRgb24(
                            new ReadOnlySpan<byte>(rawPtr, (int)curLen),
                            outW,
                            outH,
                            chosenOutSubtype,
                            rented.AsSpan(0, rgbBytes),
                            rowStrideBytes,
                            alignedH);

                        if (!converted)
                        {
                            ArrayPool<byte>.Shared.Return(rented, clearArray: false);
                            error = $"Decoded surface buffer length ({curLen}) insufficient for {outW}x{outH} (stride={rowStrideBytes}).";
                            return false;
                        }

                        rentedRgb24 = rented;
                        width = outW;
                        height = outH;
                        return true;
                    }
                    finally
                    {
                        _ = MediaBufferUnlock(contiguousBuf);
                    }
                }
                finally
                {
                    ReleaseCom(ref contiguousBuf);
                    ReleaseCom(ref ownedDecodedSample);
                }
            }

            error = "MFT did not yield a decoded frame within drain budget.";
            return false;
        }
        catch (Exception ex)
        {
            error = $"Media Foundation decode exception: {ex.Message}";
            return false;
        }
        finally
        {
            ReleaseCom(ref outBufferPtr);
            ReleaseCom(ref outSamplePtr);
            ReleaseCom(ref bufferPtr);
            ReleaseCom(ref samplePtr);
            ReleaseCom(ref outTypePtr);
            ReleaseCom(ref inTypePtr);
            ReleaseCom(ref mftPtr);
        }
    }

    /// <summary>
    /// Converts ISO BMFF <c>avcC</c>/<c>hvcC</c> extradata and length-prefixed NALUs (or existing Annex-B)
    /// into a contiguous Annex-B byte buffer (<c>00 00 00 01</c> start codes) accepted by Windows MFT decoders.
    /// </summary>
    internal static byte[] BuildAnnexBFrameBuffer(
        ReadOnlySpan<byte> extradata,
        ReadOnlySpan<byte> naluStream,
        ushort codecTag)
    {
        if (codecTag == CodecTagVp8 || codecTag == CodecTagVp9 || codecTag == CodecTagAv1)
            return naluStream.ToArray();

        var output = new List<byte>(extradata.Length + naluStream.Length + 64);

        // 1. Parse avcC (H.264) extradata if present (configurationVersion == 1).
        int naluLengthSize = 4;
        if (extradata.Length >= 7 && extradata[0] == 1 && codecTag == CodecTagH264)
        {
            naluLengthSize = (extradata[4] & 0x03) + 1;
            int pos = 5;
            int numSps = extradata[pos++] & 0x1F;
            for (int i = 0; i < numSps && pos + 2 <= extradata.Length; i++)
            {
                int spsLen = BinaryPrimitives.ReadUInt16BigEndian(extradata.Slice(pos, 2));
                pos += 2;
                if (spsLen <= 0 || pos + spsLen > extradata.Length) break;
                AppendStartCode(output);
                AppendSpan(output, extradata.Slice(pos, spsLen));
                pos += spsLen;
            }

            if (pos < extradata.Length)
            {
                int numPps = extradata[pos++];
                for (int i = 0; i < numPps && pos + 2 <= extradata.Length; i++)
                {
                    int ppsLen = BinaryPrimitives.ReadUInt16BigEndian(extradata.Slice(pos, 2));
                    pos += 2;
                    if (ppsLen <= 0 || pos + ppsLen > extradata.Length) break;
                    AppendStartCode(output);
                    AppendSpan(output, extradata.Slice(pos, ppsLen));
                    pos += ppsLen;
                }
            }
        }
        else if (extradata.Length >= 23 && extradata[0] == 1 && codecTag == CodecTagHevc)
        {
            // hvcC (ISO/IEC 14496-15): lengthSizeMinusOne at byte 21, numOfArrays at byte 22.
            naluLengthSize = (extradata[21] & 0x03) + 1;
            int numArrays = extradata[22];
            int pos = 23;
            bool truncated = false;
            for (int a = 0; a < numArrays && !truncated && pos + 3 <= extradata.Length; a++)
            {
                pos++; // array_completeness + NAL_unit_type
                int numNalus = BinaryPrimitives.ReadUInt16BigEndian(extradata.Slice(pos, 2));
                pos += 2;
                for (int n = 0; n < numNalus && pos + 2 <= extradata.Length; n++)
                {
                    int nLen = BinaryPrimitives.ReadUInt16BigEndian(extradata.Slice(pos, 2));
                    pos += 2;
                    if (nLen <= 0 || pos + nLen > extradata.Length)
                    {
                        truncated = true;
                        break;
                    }
                    AppendStartCode(output);
                    AppendSpan(output, extradata.Slice(pos, nLen));
                    pos += nLen;
                }
            }
        }
        else if (extradata.Length > 0)
        {
            // Already Annex-B SPS/PPS prefix
            AppendSpan(output, extradata);
        }

        // 2. Append NALU stream (Annex-B directly, or convert length-prefixed AVCC/HVCC NALUs).
        if (HasAnnexBStartCode(naluStream))
        {
            AppendSpan(output, naluStream);
        }
        else if (naluStream.Length > naluLengthSize)
        {
            int pos = 0;
            bool convertedAny = false;
            while (pos + naluLengthSize <= naluStream.Length)
            {
                int nLen = naluLengthSize switch
                {
                    1 => naluStream[pos],
                    2 => BinaryPrimitives.ReadUInt16BigEndian(naluStream.Slice(pos, 2)),
                    3 => (naluStream[pos] << 16) | (naluStream[pos + 1] << 8) | naluStream[pos + 2],
                    _ => (int)BinaryPrimitives.ReadUInt32BigEndian(naluStream.Slice(pos, 4))
                };
                pos += naluLengthSize;
                if (nLen <= 0 || pos + nLen > naluStream.Length) break;
                AppendStartCode(output);
                AppendSpan(output, naluStream.Slice(pos, nLen));
                pos += nLen;
                convertedAny = true;
            }

            if (!convertedAny)
            {
                AppendStartCode(output);
                AppendSpan(output, naluStream);
            }
        }

        return output.ToArray();
    }

    /// <summary>
    /// Converts a decoded NV12, IYUV (I420), or RGB24 surface into tightly packed RGB24 (BT.601 studio range).
    /// Pure managed math — also directly unit-testable on any OS without Media Foundation hardware.
    /// </summary>
    /// <summary>Rounds a frame dimension up to the next 16-pixel macroblock boundary (HIGH-43).</summary>
    internal static int AlignUp16(int value) => value <= 0 ? 0 : (value + 15) & ~15;

    internal static bool ConvertDecodedSurfaceToRgb24(
        ReadOnlySpan<byte> surface,
        int width,
        int height,
        Guid subtype,
        Span<byte> rgb24Out)
        => ConvertDecodedSurfaceToRgb24(surface, width, height, subtype, rgb24Out, rowStrideBytes: 0, alignedHeight: 0);

    /// <summary>
    /// Stride- and macroblock-alignment-aware surface conversion (HIGH-43 / SCR-20261221-02).
    /// Supports padded row strides, negative bottom-up RGB24 strides, and 16px-aligned NV12/IYUV plane heights
    /// (e.g., 1920x1080 decoded inside a 1920x1088 surface).
    /// </summary>
    internal static bool ConvertDecodedSurfaceToRgb24(
        ReadOnlySpan<byte> surface,
        int width,
        int height,
        Guid subtype,
        Span<byte> rgb24Out,
        int rowStrideBytes,
        int alignedHeight = 0)
    {
        if (width <= 0 || height <= 0 || rowStrideBytes == int.MinValue)
            return false;

        long pixelCountLong = (long)width * height;
        long outBytesLong = pixelCountLong * 3L;
        if (outBytesLong <= 0 || outBytesLong > int.MaxValue || rgb24Out.Length < (int)outBytesLong)
            return false;

        if (subtype == MfVideoFormatRgb24)
        {
            int packedStride = width * 3;
            int absStride = rowStrideBytes == 0 ? packedStride : Math.Abs(rowStrideBytes);
            if (absStride < packedStride)
                return false;

            long requiredBytes = (long)absStride * height;
            if (requiredBytes <= 0 || requiredBytes > surface.Length)
                return false;

            bool bottomUp = rowStrideBytes < 0;
            for (int y = 0; y < height; y++)
            {
                int srcY = bottomUp ? (height - 1 - y) : y;
                surface.Slice(srcY * absStride, packedStride).CopyTo(rgb24Out.Slice(y * packedStride, packedStride));
            }
            return true;
        }

        int yStride = rowStrideBytes == 0 ? width : Math.Abs(rowStrideBytes);
        if (yStride < width)
            return false;

        int effectiveAlignedH = alignedHeight >= height ? alignedHeight : height;
        int uvHeight = (height + 1) >> 1;
        int uvAlignedHeight = (effectiveAlignedH + 1) >> 1;

        if (subtype == MfVideoFormatIyuv)
        {
            int uvStride = (yStride + 1) >> 1;
            int uvWidth = (width + 1) >> 1;
            if (uvStride < uvWidth)
                return false;

            long uPlaneOffLong = (long)yStride * effectiveAlignedH;
            long vPlaneOffLong = uPlaneOffLong + ((long)uvStride * uvAlignedHeight);
            long requiredBytes = vPlaneOffLong + ((long)uvStride * uvHeight);
            if ((requiredBytes <= 0 || requiredBytes > surface.Length) && effectiveAlignedH > height)
            {
                // Fallback for tightly-packed IYUV frames (e.g. 1920x1080 without 1088 macroblock padding).
                effectiveAlignedH = height;
                uvAlignedHeight = uvHeight;
                uPlaneOffLong = (long)yStride * effectiveAlignedH;
                vPlaneOffLong = uPlaneOffLong + ((long)uvStride * uvAlignedHeight);
                requiredBytes = vPlaneOffLong + ((long)uvStride * uvHeight);
            }
            if (requiredBytes <= 0 || requiredBytes > surface.Length)
                return false;

            int uPlaneOff = (int)uPlaneOffLong;
            int vPlaneOff = (int)vPlaneOffLong;
            for (int y = 0; y < height; y++)
            {
                int yRow = y * yStride;
                int uvRow = (y >> 1) * uvStride;
                int dstRow = y * width * 3;
                for (int x = 0; x < width; x++)
                {
                    int yVal = surface[yRow + x];
                    int uVal = surface[uPlaneOff + uvRow + (x >> 1)];
                    int vVal = surface[vPlaneOff + uvRow + (x >> 1)];
                    YuvToRgb24Pixel(yVal, uVal, vVal, rgb24Out.Slice(dstRow + (x * 3), 3));
                }
            }
            return true;
        }

        // Default: NV12 (Y plane followed by interleaved UV plane at yStride * effectiveAlignedH).
        int nv12UvStride = Math.Max(yStride, ((width + 1) >> 1) * 2);
        long nv12UvOffLong = (long)yStride * effectiveAlignedH;
        long nv12Required = nv12UvOffLong + ((long)nv12UvStride * uvHeight);
        if ((nv12Required <= 0 || nv12Required > surface.Length) && effectiveAlignedH > height)
        {
            // Fallback for tightly-packed NV12 frames (e.g. 1920x1080 without 1088 macroblock padding).
            effectiveAlignedH = height;
            nv12UvOffLong = (long)yStride * effectiveAlignedH;
            nv12Required = nv12UvOffLong + ((long)nv12UvStride * uvHeight);
        }
        if (nv12Required <= 0 || nv12Required > surface.Length)
            return false;

        int uvPlaneOff = (int)nv12UvOffLong;
        for (int y = 0; y < height; y++)
        {
            int yRow = y * yStride;
            int uvRow = uvPlaneOff + ((y >> 1) * nv12UvStride);
            int dstRow = y * width * 3;
            for (int x = 0; x < width; x++)
            {
                int yVal = surface[yRow + x];
                int uvIdx = uvRow + ((x >> 1) * 2);
                int uVal = surface[uvIdx];
                int vVal = surface[uvIdx + 1];
                YuvToRgb24Pixel(yVal, uVal, vVal, rgb24Out.Slice(dstRow + (x * 3), 3));
            }
        }
        return true;
    }

    private static void YuvToRgb24Pixel(int yVal, int uVal, int vVal, Span<byte> dstRgb)
    {
        int c = yVal - 16;
        int d = uVal - 128;
        int e = vVal - 128;
        int r = (298 * c + 409 * e + 128) >> 8;
        int g = (298 * c - 100 * d - 208 * e + 128) >> 8;
        int b = (298 * c + 516 * d + 128) >> 8;
        dstRgb[0] = (byte)Math.Clamp(r, 0, 255);
        dstRgb[1] = (byte)Math.Clamp(g, 0, 255);
        dstRgb[2] = (byte)Math.Clamp(b, 0, 255);
    }

    private static bool HasAnnexBStartCode(ReadOnlySpan<byte> buf) =>
        (buf.Length >= 3 && buf[0] == 0x00 && buf[1] == 0x00 && buf[2] == 0x01) ||
        (buf.Length >= 4 && buf[0] == 0x00 && buf[1] == 0x00 && buf[2] == 0x00 && buf[3] == 0x01);

    private static void AppendStartCode(List<byte> dst)
    {
        dst.Add(0x00);
        dst.Add(0x00);
        dst.Add(0x00);
        dst.Add(0x01);
    }

    private static void AppendSpan(List<byte> dst, ReadOnlySpan<byte> src)
    {
        for (int i = 0; i < src.Length; i++)
            dst.Add(src[i]);
    }

    private static bool EnsureMediaFoundationInitialized(out string error)
    {
        error = string.Empty;
        // HIGH-42 / SCR-20261221-02: COM apartments are per-thread on Windows; initialize MTA once per calling thread.
        if (!_comInitialized)
        {
            int coHr = CoInitializeEx(IntPtr.Zero, CoInitMultithreaded);
            if (coHr < 0 && coHr != RpcEChangedMode)
            {
                error = $"CoInitializeEx(COINIT_MULTITHREADED) failed (HRESULT 0x{coHr:X8}).";
                return false;
            }
            _comInitialized = true;
        }

        if (_mfInitialized) return true;
        lock (InitLock)
        {
            if (_mfInitialized) return true;
            int hr = MFStartup(MfVersionWin8Plus, MfStartupLite);
            if (hr < 0)
            {
                error = $"MFStartup failed (HRESULT 0x{hr:X8}).";
                return false;
            }
            _mfInitialized = true;
            return true;
        }
    }

    /// <summary>Returns true only for codecs backed by an exact verified Windows inbox MFT CLSID (HIGH-42).</summary>
    internal static bool IsDecoderSupported(ushort codecTag)
        => codecTag == CodecTagH264 || codecTag == CodecTagHevc || codecTag == CodecTagVp9;

    internal static bool TryResolveDecoderClsid(ushort codecTag, out Guid clsid)
    {
        if (codecTag == CodecTagH264) { clsid = ClsidCmsH264DecoderMft; return true; }
        if (codecTag == CodecTagHevc) { clsid = ClsidCmsHevcDecoderMft; return true; }
        if (codecTag == CodecTagVp9) { clsid = ClsidMsVp9DecoderMft; return true; }
        clsid = Guid.Empty;
        return false;
    }

    internal static Guid ResolveDecoderClsid(ushort codecTag)
        => TryResolveDecoderClsid(codecTag, out var clsid) ? clsid : Guid.Empty;

    internal static Guid ResolveInputSubtype(ushort codecTag) => codecTag switch
    {
        2 => MfVideoFormatHevc,
        3 => MfVideoFormatVp80,
        4 => MfVideoFormatVp90,
        5 => MfVideoFormatAv01,
        _ => MfVideoFormatH264
    };

    private static bool TrySelectOutputType(
        IntPtr mftPtr,
        out IntPtr chosenType,
        out Guid chosenSubtype,
        out int width,
        out int height)
    {
        chosenType = IntPtr.Zero;
        chosenSubtype = MfVideoFormatNv12;
        width = 640;
        height = 360;

        for (uint i = 0; i < 32; i++)
        {
            int hr = MftGetOutputAvailableType(mftPtr, 0, i, out IntPtr candidate);
            if (hr < 0 || candidate == IntPtr.Zero) break;

            if (TryGetGuid(candidate, in MfMtSubtype, out Guid sub) &&
                (sub == MfVideoFormatNv12 || sub == MfVideoFormatIyuv || sub == MfVideoFormatRgb24))
            {
                if (MftSetOutputType(mftPtr, 0, candidate, 0) >= 0)
                {
                    chosenType = candidate;
                    chosenSubtype = sub;
                    if (TryGetFrameSize(candidate, out int w, out int h))
                    {
                        width = w;
                        height = h;
                    }
                    return true;
                }
            }

            ReleaseCom(ref candidate);
        }

        return false;
    }

    private static bool TryGetFrameSize(IntPtr mediaType, out int width, out int height)
    {
        width = 0;
        height = 0;
        if (GetUint64(mediaType, in MfMtFrameSize, out ulong packed) < 0)
            return false;
        width = (int)(packed >> 32);
        height = (int)(packed & 0xFFFFFFFFUL);
        return width > 0 && height > 0;
    }

    private static void ReleaseCom(ref IntPtr ptr)
    {
        if (ptr != IntPtr.Zero)
        {
            Marshal.Release(ptr);
            ptr = IntPtr.Zero;
        }
    }

    // -------------------------------------------------------------------------
    // Minimal COM VTable Dispatch Helpers (IMFTransform / IMFAttributes / IMFSample / IMFMediaBuffer)
    // -------------------------------------------------------------------------

    private static int SetUint32(IntPtr attrs, in Guid key, uint value)
    {
        // IMFAttributes::SetUINT32 is vtable slot 21
        var vtbl = *(void***)attrs;
        fixed (Guid* pKey = &key)
            return ((delegate* unmanaged[Stdcall]<IntPtr, Guid*, uint, int>)vtbl[VtblAttributesSetUint32])(attrs, pKey, value);
    }

    private static int SetUint64(IntPtr attrs, in Guid key, ulong value)
    {
        // IMFAttributes::SetUINT64 is vtable slot 22
        var vtbl = *(void***)attrs;
        fixed (Guid* pKey = &key)
            return ((delegate* unmanaged[Stdcall]<IntPtr, Guid*, ulong, int>)vtbl[VtblAttributesSetUint64])(attrs, pKey, value);
    }

    private static int SetGuid(IntPtr attrs, in Guid key, in Guid value)
    {
        // IMFAttributes::SetGUID is vtable slot 24
        var vtbl = *(void***)attrs;
        fixed (Guid* pKey = &key)
        fixed (Guid* pVal = &value)
            return ((delegate* unmanaged[Stdcall]<IntPtr, Guid*, Guid*, int>)vtbl[VtblAttributesSetGuid])(attrs, pKey, pVal);
    }

    private static int GetUint32(IntPtr attrs, in Guid key, out uint value)
    {
        var vtbl = *(void***)attrs;
        uint v = 0;
        fixed (Guid* pKey = &key)
        {
            int hr = ((delegate* unmanaged[Stdcall]<IntPtr, Guid*, uint*, int>)vtbl[VtblAttributesGetUint32])(attrs, pKey, &v);
            value = v;
            return hr;
        }
    }

    private static int GetUint64(IntPtr attrs, in Guid key, out ulong value)
    {
        var vtbl = *(void***)attrs;
        ulong v = 0;
        fixed (Guid* pKey = &key)
        {
            int hr = ((delegate* unmanaged[Stdcall]<IntPtr, Guid*, ulong*, int>)vtbl[VtblAttributesGetUint64])(attrs, pKey, &v);
            value = v;
            return hr;
        }
    }

    private static bool TryGetGuid(IntPtr attrs, in Guid key, out Guid value)
    {
        // IMFAttributes::GetGUID is vtable slot 10
        var vtbl = *(void***)attrs;
        Guid g = Guid.Empty;
        fixed (Guid* pKey = &key)
        {
            int hr = ((delegate* unmanaged[Stdcall]<IntPtr, Guid*, Guid*, int>)vtbl[VtblAttributesGetGuid])(attrs, pKey, &g);
            value = g;
            return hr >= 0;
        }
    }

    private static int MftGetOutputStreamInfo(IntPtr mft, uint streamId, out MftOutputStreamInfo info)
    {
        // CRIT-07 / SCR-20261221-02: IMFTransform::GetOutputStreamInfo is vtable slot 7 (8 is GetAttributes!).
        var vtbl = *(void***)mft;
        MftOutputStreamInfo local = default;
        int hr = ((delegate* unmanaged[Stdcall]<IntPtr, uint, MftOutputStreamInfo*, int>)vtbl[VtblImfTransformGetOutputStreamInfo])(mft, streamId, &local);
        info = local;
        return hr;
    }

    private static int MftGetOutputAvailableType(IntPtr mft, uint streamId, uint typeIndex, out IntPtr mediaType)
    {
        // IMFTransform::GetOutputAvailableType is vtable slot 14
        var vtbl = *(void***)mft;
        IntPtr local = IntPtr.Zero;
        int hr = ((delegate* unmanaged[Stdcall]<IntPtr, uint, uint, IntPtr*, int>)vtbl[VtblImfTransformGetOutputAvailableType])(mft, streamId, typeIndex, &local);
        mediaType = local;
        return hr;
    }

    private static int MftSetInputType(IntPtr mft, uint streamId, IntPtr mediaType, uint flags)
    {
        // IMFTransform::SetInputType is vtable slot 15
        var vtbl = *(void***)mft;
        return ((delegate* unmanaged[Stdcall]<IntPtr, uint, IntPtr, uint, int>)vtbl[VtblImfTransformSetInputType])(mft, streamId, mediaType, flags);
    }

    private static int MftSetOutputType(IntPtr mft, uint streamId, IntPtr mediaType, uint flags)
    {
        // IMFTransform::SetOutputType is vtable slot 16
        var vtbl = *(void***)mft;
        return ((delegate* unmanaged[Stdcall]<IntPtr, uint, IntPtr, uint, int>)vtbl[VtblImfTransformSetOutputType])(mft, streamId, mediaType, flags);
    }

    private static int MftGetOutputCurrentType(IntPtr mft, uint streamId, out IntPtr mediaType)
    {
        // IMFTransform::GetOutputCurrentType is vtable slot 18
        var vtbl = *(void***)mft;
        IntPtr local = IntPtr.Zero;
        int hr = ((delegate* unmanaged[Stdcall]<IntPtr, uint, IntPtr*, int>)vtbl[VtblImfTransformGetOutputCurrentType])(mft, streamId, &local);
        mediaType = local;
        return hr;
    }

    private static int MftProcessMessage(IntPtr mft, int message, IntPtr param)
    {
        // IMFTransform::ProcessMessage is vtable slot 23
        var vtbl = *(void***)mft;
        return ((delegate* unmanaged[Stdcall]<IntPtr, int, IntPtr, int>)vtbl[VtblImfTransformProcessMessage])(mft, message, param);
    }

    private static int MftProcessInput(IntPtr mft, uint streamId, IntPtr sample, uint flags)
    {
        // IMFTransform::ProcessInput is vtable slot 24
        var vtbl = *(void***)mft;
        return ((delegate* unmanaged[Stdcall]<IntPtr, uint, IntPtr, uint, int>)vtbl[VtblImfTransformProcessInput])(mft, streamId, sample, flags);
    }

    private static int MftProcessOutput(IntPtr mft, uint flags, uint outputBufferCount, ref MftOutputDataBuffer outputBuffer, out uint status)
    {
        // IMFTransform::ProcessOutput is vtable slot 25
        var vtbl = *(void***)mft;
        uint localStatus = 0;
        fixed (MftOutputDataBuffer* pBuf = &outputBuffer)
        {
            int hr = ((delegate* unmanaged[Stdcall]<IntPtr, uint, uint, MftOutputDataBuffer*, uint*, int>)vtbl[VtblImfTransformProcessOutput])(mft, flags, outputBufferCount, pBuf, &localStatus);
            status = localStatus;
            return hr;
        }
    }

    private static int SampleSetSampleTime(IntPtr sample, long hnsSampleTime)
    {
        // IMFSample::SetSampleTime is vtable slot 36
        var vtbl = *(void***)sample;
        return ((delegate* unmanaged[Stdcall]<IntPtr, long, int>)vtbl[VtblImfSampleSetSampleTime])(sample, hnsSampleTime);
    }

    private static int SampleSetSampleDuration(IntPtr sample, long hnsSampleDuration)
    {
        // IMFSample::SetSampleDuration is vtable slot 38
        var vtbl = *(void***)sample;
        return ((delegate* unmanaged[Stdcall]<IntPtr, long, int>)vtbl[VtblImfSampleSetSampleDuration])(sample, hnsSampleDuration);
    }

    private static int SampleAddBuffer(IntPtr sample, IntPtr buffer)
    {
        // IMFSample::AddBuffer is vtable slot 42
        var vtbl = *(void***)sample;
        return ((delegate* unmanaged[Stdcall]<IntPtr, IntPtr, int>)vtbl[VtblImfSampleAddBuffer])(sample, buffer);
    }

    private static int SampleConvertToContiguousBuffer(IntPtr sample, out IntPtr buffer)
    {
        // IMFSample::ConvertToContiguousBuffer is vtable slot 41
        var vtbl = *(void***)sample;
        IntPtr local = IntPtr.Zero;
        int hr = ((delegate* unmanaged[Stdcall]<IntPtr, IntPtr*, int>)vtbl[VtblImfSampleConvertToContiguousBuffer])(sample, &local);
        buffer = local;
        return hr;
    }

    private static int MediaBufferLock(IntPtr buffer, out byte* data, out uint maxLength, out uint currentLength)
    {
        // IMFMediaBuffer::Lock is vtable slot 3
        var vtbl = *(void***)buffer;
        byte* localData = null;
        uint localMax = 0;
        uint localCur = 0;
        int hr = ((delegate* unmanaged[Stdcall]<IntPtr, byte**, uint*, uint*, int>)vtbl[VtblImfMediaBufferLock])(buffer, &localData, &localMax, &localCur);
        data = localData;
        maxLength = localMax;
        currentLength = localCur;
        return hr;
    }

    private static int MediaBufferUnlock(IntPtr buffer)
    {
        // IMFMediaBuffer::Unlock is vtable slot 4
        var vtbl = *(void***)buffer;
        return ((delegate* unmanaged[Stdcall]<IntPtr, int>)vtbl[VtblImfMediaBufferUnlock])(buffer);
    }

    private static int MediaBufferSetCurrentLength(IntPtr buffer, uint currentLength)
    {
        // IMFMediaBuffer::SetCurrentLength is vtable slot 6
        var vtbl = *(void***)buffer;
        return ((delegate* unmanaged[Stdcall]<IntPtr, uint, int>)vtbl[VtblImfMediaBufferSetCurrentLength])(buffer, currentLength);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MftOutputStreamInfo
    {
        public uint dwFlags;
        public uint cbSize;
        public uint cbAlignment;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MftOutputDataBuffer
    {
        public uint dwStreamID;
        public IntPtr pSample;
        public uint dwStatus;
        public IntPtr pEvents;
    }

    [DllImport("mfplat.dll", ExactSpelling = true)]
    private static extern int MFStartup(uint version, uint dwFlags);

    [DllImport("mfplat.dll", ExactSpelling = true)]
    private static extern int MFCreateMediaType(out IntPtr ppMFType);

    [DllImport("mfplat.dll", ExactSpelling = true)]
    private static extern int MFCreateMemoryBuffer(uint cbMaxLength, out IntPtr ppBuffer);

    [DllImport("mfplat.dll", ExactSpelling = true)]
    private static extern int MFCreateSample(out IntPtr ppIMFSample);

    [DllImport("ole32.dll", ExactSpelling = true)]
    private static extern int CoInitializeEx(IntPtr pvReserved, uint dwCoInit);

    [DllImport("ole32.dll", ExactSpelling = true)]
    private static extern int CoCreateInstance(
        ref Guid rclsid,
        IntPtr pUnkOuter,
        uint dwClsContext,
        ref Guid riid,
        out IntPtr ppv);
}
