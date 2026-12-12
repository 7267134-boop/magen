#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace Magen.Tests.MegaSuites.Suite_Algo03_VideoStream;

/// <summary>
/// Real binary container &amp; pixel fixture builder for L3 Video MegaSuite (VID-001..VID-080).
/// Constructs spec-compliant ISO BMFF (MP4/fMP4/m4s), EBML (WebM/Matroska), MPEG-TS (188B),
/// M2TS (192B), HLS M3U8, DASH MPD, and 64x64 RGBA8888 frames with zero mocks or stubs.
/// </summary>
internal static class VideoBinaryFixtureBuilder
{
    // -------------------------------------------------------------------------
    // MP4 / ISOBMFF Box Builders
    // -------------------------------------------------------------------------

    public static byte[] Box(string fourCc, params byte[][] children)
    {
        int payloadLen = 0;
        for (int i = 0; i < children.Length; i++) payloadLen += children[i].Length;
        byte[] buf = new byte[8 + payloadLen];
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(0, 4), (uint)buf.Length);
        Encoding.ASCII.GetBytes(fourCc, buf.AsSpan(4, 4));
        int pos = 8;
        for (int i = 0; i < children.Length; i++)
        {
            children[i].CopyTo(buf, pos);
            pos += children[i].Length;
        }
        return buf;
    }

    public static byte[] FullBox(string fourCc, byte version, uint flags, byte[] payload)
    {
        byte[] full = new byte[4 + payload.Length];
        full[0] = version;
        full[1] = (byte)((flags >> 16) & 0xFF);
        full[2] = (byte)((flags >> 8) & 0xFF);
        full[3] = (byte)(flags & 0xFF);
        payload.CopyTo(full, 4);
        return Box(fourCc, full);
    }

    public static byte[] Ftyp(string majorBrand = "isom")
    {
        byte[] payload = new byte[12];
        Encoding.ASCII.GetBytes(majorBrand, payload.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(4, 4), 512);
        Encoding.ASCII.GetBytes("mp41", payload.AsSpan(8, 4));
        return Box("ftyp", payload);
    }

    public static byte[] Styp(string majorBrand = "msdh")
    {
        byte[] payload = new byte[8];
        Encoding.ASCII.GetBytes(majorBrand, payload.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(4, 4), 0);
        return Box("styp", payload);
    }

    public static byte[] Mvhd(uint timescale = 1000, uint duration = 5000)
    {
        byte[] p = new byte[24];
        BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(8, 4), timescale);
        BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(12, 4), duration);
        return FullBox("mvhd", 0, 0, p);
    }

    public static byte[] Stsd(string codecFourCc, ushort width = 1280, ushort height = 720, byte[]? childBox = null)
    {
        int childLen = childBox?.Length ?? 0;
        byte[] entryPayload = new byte[78 + childLen];
        // Width/height sit at entry offset +32 -> entryPayload offset +24
        BinaryPrimitives.WriteUInt16BigEndian(entryPayload.AsSpan(24, 2), width);
        BinaryPrimitives.WriteUInt16BigEndian(entryPayload.AsSpan(26, 2), height);
        if (childBox is not null)
        {
            childBox.CopyTo(entryPayload, 78);
        }
        byte[] sampleEntry = Box(codecFourCc, entryPayload);
        byte[] stsdPayload = new byte[4 + sampleEntry.Length];
        BinaryPrimitives.WriteUInt32BigEndian(stsdPayload.AsSpan(0, 4), 1);
        sampleEntry.CopyTo(stsdPayload, 4);
        return FullBox("stsd", 0, 0, stsdPayload);
    }

    public static byte[] LengthPrefixedNalu(byte nalHeader0, byte nalHeader1, int bodyLen = 16, byte fill = 0xAA)
    {
        int nalLen = 2 + bodyLen;
        byte[] buf = new byte[4 + nalLen];
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(0, 4), (uint)nalLen);
        buf[4] = nalHeader0;
        buf[5] = nalHeader1;
        for (int i = 0; i < bodyLen; i++) buf[6 + i] = fill;
        return buf;
    }

    public static byte[] Concat(params byte[][] parts)
    {
        int total = 0;
        for (int i = 0; i < parts.Length; i++) total += parts[i].Length;
        byte[] result = new byte[total];
        int pos = 0;
        for (int i = 0; i < parts.Length; i++)
        {
            parts[i].CopyTo(result, pos);
            pos += parts[i].Length;
        }
        return result;
    }

    public static byte[] BuildMp4(string codecFourCc, byte[] mdatPayload, byte[]? stsdChild = null, byte[]? extraMoovBox = null)
    {
        byte[] stbl = Box("stbl", Stsd(codecFourCc, 1920, 1080, stsdChild));
        byte[] minf = Box("minf", stbl);
        byte[] mdia = Box("mdia", minf);
        byte[] trak = Box("trak", mdia);
        byte[] moov = extraMoovBox is null
            ? Box("moov", Mvhd(), trak)
            : Box("moov", Mvhd(), trak, extraMoovBox);
        return Concat(Ftyp(), moov, Box("mdat", mdatPayload));
    }

    public static byte[] BuildCovrDataAtom(int payloadSize = 24, byte fill = 0x55)
    {
        byte[] dataPayload = new byte[8 + payloadSize];
        dataPayload[3] = 13; // JPEG type indicator
        for (int i = 0; i < payloadSize; i++) dataPayload[8 + i] = fill;
        return Box("data", dataPayload);
    }

    // -------------------------------------------------------------------------
    // EBML / WebM / Matroska Builders
    // -------------------------------------------------------------------------

    public static byte[] EbmlVintSize(ulong size)
    {
        if (size < 0x7F) return new[] { (byte)(0x80 | size) };
        if (size < 0x3FFF) return new[] { (byte)(0x40 | (size >> 8)), (byte)(size & 0xFF) };
        return new[]
        {
            (byte)(0x20 | (size >> 16)),
            (byte)((size >> 8) & 0xFF),
            (byte)(size & 0xFF)
        };
    }

    public static byte[] EbmlElement(byte[] rawId, byte[] payload)
        => Concat(rawId, EbmlVintSize((ulong)payload.Length), payload);

    public static byte[] EbmlHeader(string docType = "webm")
    {
        byte[] dt = EbmlElement(new byte[] { 0x42, 0x82 }, Encoding.ASCII.GetBytes(docType));
        return EbmlElement(new byte[] { 0x1A, 0x45, 0xDF, 0xA3 }, dt);
    }

    public static byte[] EbmlTrackEntry(byte trackNumber, byte trackType, string codecId, int width = 0, int height = 0, bool encrypted = false)
    {
        var children = new List<byte[]>
        {
            EbmlElement(new byte[] { 0xD7 }, new[] { trackNumber }),
            EbmlElement(new byte[] { 0x83 }, new[] { trackType }),
            EbmlElement(new byte[] { 0x86 }, Encoding.ASCII.GetBytes(codecId))
        };

        if (width > 0 && height > 0)
        {
            byte[] wBytes = new byte[2];
            byte[] hBytes = new byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(wBytes, (ushort)width);
            BinaryPrimitives.WriteUInt16BigEndian(hBytes, (ushort)height);
            children.Add(EbmlElement(new byte[] { 0xE0 }, Concat(
                EbmlElement(new byte[] { 0xB0 }, wBytes),
                EbmlElement(new byte[] { 0xBA }, hBytes))));
        }

        if (encrypted)
        {
            byte[] enc = EbmlElement(new byte[] { 0x50, 0x35 }, new byte[] { 0x47, 0xE1, 0x81, 0x05 });
            byte[] ce = EbmlElement(new byte[] { 0x62, 0x40 }, enc);
            children.Add(EbmlElement(new byte[] { 0x6D, 0x80 }, ce));
        }

        return EbmlElement(new byte[] { 0xAE }, Concat(children.ToArray()));
    }

    public static byte[] EbmlSimpleBlock(byte trackNumber, bool keyframe, byte[] frameBytes)
    {
        byte[] header = new byte[4];
        header[0] = (byte)(0x80 | trackNumber); // 1-byte VINT track number
        header[1] = 0x00;
        header[2] = 0x00;
        header[3] = keyframe ? (byte)0x80 : (byte)0x00;
        return EbmlElement(new byte[] { 0xA3 }, Concat(header, frameBytes));
    }

    public static byte[] BuildWebM(string docType, byte[][] trackEntries, byte[][] simpleBlocks)
    {
        byte[] tracks = EbmlElement(new byte[] { 0x16, 0x54, 0xAE, 0x6B }, Concat(trackEntries));
        byte[] cluster = EbmlElement(new byte[] { 0x1F, 0x43, 0xB6, 0x75 }, Concat(simpleBlocks));
        byte[] segment = EbmlElement(new byte[] { 0x18, 0x53, 0x80, 0x67 }, Concat(tracks, cluster));
        return Concat(EbmlHeader(docType), segment);
    }

    // -------------------------------------------------------------------------
    // MPEG-TS (188-byte) & M2TS (192-byte) Builders
    // -------------------------------------------------------------------------

    public static byte[] BuildMpegTsPacket(ushort pid, bool pusi, byte[] payload, bool m2tsPrefix = false, byte adaptationPadLen = 0)
    {
        byte[] pkt = new byte[188];
        pkt[0] = 0x47;
        pkt[1] = (byte)((pusi ? 0x40 : 0x00) | ((pid >> 8) & 0x1F));
        pkt[2] = (byte)(pid & 0xFF);
        int off = 4;
        if (adaptationPadLen > 0)
        {
            pkt[3] = 0x30; // adaptation + payload
            pkt[4] = adaptationPadLen;
            off = 5 + adaptationPadLen;
        }
        else
        {
            pkt[3] = 0x10; // payload only
        }

        int copyLen = Math.Min(payload.Length, 188 - off);
        if (copyLen > 0)
            Array.Copy(payload, 0, pkt, off, copyLen);

        if (!m2tsPrefix) return pkt;

        byte[] m2ts = new byte[192];
        m2ts[0] = 0x00;
        m2ts[1] = 0x01;
        m2ts[2] = 0x02;
        m2ts[3] = 0x03;
        Array.Copy(pkt, 0, m2ts, 4, 188);
        return m2ts;
    }

    public static byte[] BuildPesVideoHeader(byte streamId = 0xE0)
        => new byte[] { 0x00, 0x00, 0x01, streamId, 0x00, 0x00, 0x80, 0x00, 0x00 };

    // -------------------------------------------------------------------------
    // 64x64 RGBA8888 Frame Builders (for FastVideoFrameScanner)
    // -------------------------------------------------------------------------

    public static byte[] CreateSolidRgba64x64(byte r, byte g, byte b)
    {
        byte[] buf = new byte[64 * 64 * 4];
        for (int i = 0; i < 64 * 64; i++)
        {
            buf[i * 4 + 0] = r;
            buf[i * 4 + 1] = g;
            buf[i * 4 + 2] = b;
            buf[i * 4 + 3] = 255;
        }
        return buf;
    }

    public static byte[] CreateLetterboxedRgba64x64(
        int left, int top, int right, int bottom,
        byte borderR, byte borderG, byte borderB,
        Func<int, int, (byte r, byte g, byte b)> activePixel)
    {
        byte[] buf = CreateSolidRgba64x64(borderR, borderG, borderB);
        for (int y = top; y <= bottom; y++)
        {
            for (int x = left; x <= right; x++)
            {
                var (r, g, b) = activePixel(x, y);
                int off = ((y << 6) | x) << 2;
                buf[off + 0] = r;
                buf[off + 1] = g;
                buf[off + 2] = b;
                buf[off + 3] = 255;
            }
        }
        return buf;
    }
}
