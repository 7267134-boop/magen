namespace Magen.Tests.MegaSuites.Suite_Algo02_VisionGeo;

using System;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using Magen.Inspect;
using Magen.Shared;
using SkiaSharp;

/// <summary>
/// Deterministic synthetic image, multi-frame GIF89a, decompression-bomb header, and in-memory verdict store
/// builders for Suite_Algo02_VisionGeo (VGEO-001..VGEO-090).
/// </summary>
internal static class VisionGeoTestHelper
{
    public const int Grid = PixelHeuristicsEngine.Grid;
    public const int RgbaLength = PixelHeuristicsEngine.TotalPixels * 4;

    public static byte[] CreateSolidRgba(int width, int height, byte r, byte g, byte b, byte a = 255)
    {
        var buf = new byte[width * height * 4];
        for (int i = 0; i < buf.Length; i += 4)
        {
            buf[i] = r;
            buf[i + 1] = g;
            buf[i + 2] = b;
            buf[i + 3] = a;
        }
        return buf;
    }

    /// <summary>
    /// Creates an asymmetric textured RGBA pattern suitable for pHash/dHash &amp; horizontal-mirror tests.
    /// </summary>
    public static byte[] CreateAsymmetricPatternRgba(int width, int height, bool mirrorHorizontally = false)
    {
        var buf = new byte[width * height * 4];
        for (int y = 0; y < height; y++)
        {
            for (int x = 0; x < width; x++)
            {
                int sx = mirrorHorizontally ? (width - 1 - x) : x;
                // Strong left-vs-right and top-vs-bottom asymmetry so hash != mirrorHash
                double nx = (double)sx / width;
                double ny = (double)y / height;
                byte r = (byte)Math.Clamp((int)(30 + 200 * nx * nx + 25 * Math.Sin(ny * Math.PI * 3.0)), 0, 255);
                byte g = (byte)Math.Clamp((int)(40 + 170 * ny + 30 * Math.Cos(nx * Math.PI * 2.0)), 0, 255);
                byte b = (byte)Math.Clamp((int)(200 - 150 * nx + 20 * Math.Sin((nx + ny) * Math.PI * 4.0)), 0, 255);
                int off = (y * width + x) * 4;
                buf[off] = r;
                buf[off + 1] = g;
                buf[off + 2] = b;
                buf[off + 3] = 255;
            }
        }
        return buf;
    }

    /// <summary>
    /// Creates a 64x64 RGBA buffer with a smooth skin patch placed at [x0..x1, y0..y1] on a neutral background.
    /// </summary>
    public static byte[] CreateLocalizedSkinRgba64(
        int x0, int y0, int x1, int y1,
        byte skinR = 214, byte skinG = 168, byte skinB = 138,
        byte bgR = 240, byte bgG = 245, byte bgB = 250, byte bgA = 255)
    {
        var buf = CreateSolidRgba(Grid, Grid, bgR, bgG, bgB, bgA);
        for (int y = Math.Clamp(y0, 0, Grid); y < Math.Clamp(y1, 0, Grid); y++)
        {
            for (int x = Math.Clamp(x0, 0, Grid); x < Math.Clamp(x1, 0, Grid); x++)
            {
                int delta = ((x + y) % 5) - 2;
                int off = (y * Grid + x) * 4;
                buf[off] = (byte)Math.Clamp(skinR + delta, 0, 255);
                buf[off + 1] = (byte)Math.Clamp(skinG + delta, 0, 255);
                buf[off + 2] = (byte)Math.Clamp(skinB + delta, 0, 255);
                buf[off + 3] = 255;
            }
        }
        return buf;
    }

    public static byte[] EncodeRgbaToPng(byte[] rgba, int width = Grid, int height = Grid)
    {
        var info = new SKImageInfo(width, height, SKColorType.Rgba8888, SKAlphaType.Unpremul);
        using var bmp = new SKBitmap(info);
        rgba.AsSpan(0, width * height * 4).CopyTo(bmp.GetPixelSpan());
        using var img = SKImage.FromBitmap(bmp);
        using var data = img.Encode(SKEncodedImageFormat.Png, 100);
        return data.ToArray();
    }

    /// <summary>
    /// Synthesizes a minimal PNG header claiming arbitrary (width, height) dimensions to test
    /// OOM / decompression-bomb header guards without allocating gigabytes of RAM.
    /// </summary>
    public static byte[] CreateSyntheticPngHeaderBomb(int claimedWidth, int claimedHeight)
    {
        var bytes = new byte[33];
        // PNG signature
        bytes[0] = 0x89; bytes[1] = 0x50; bytes[2] = 0x4E; bytes[3] = 0x47;
        bytes[4] = 0x0D; bytes[5] = 0x0A; bytes[6] = 0x1A; bytes[7] = 0x0A;
        // IHDR length = 13
        BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(8, 4), 13);
        bytes[12] = (byte)'I'; bytes[13] = (byte)'H'; bytes[14] = (byte)'D'; bytes[15] = (byte)'R';
        BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(16, 4), claimedWidth);
        BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(20, 4), claimedHeight);
        bytes[24] = 8; // bit depth
        bytes[25] = 6; // RGBA
        return bytes;
    }

    /// <summary>
    /// Synthesizes a minimal GIF89a header claiming arbitrary (width, height) dimensions.
    /// </summary>
    public static byte[] CreateSyntheticGifHeaderBomb(ushort claimedWidth, ushort claimedHeight)
    {
        var bytes = new byte[14];
        bytes[0] = (byte)'G'; bytes[1] = (byte)'I'; bytes[2] = (byte)'F';
        bytes[3] = (byte)'8'; bytes[4] = (byte)'9'; bytes[5] = (byte)'a';
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(6, 2), claimedWidth);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(8, 2), claimedHeight);
        return bytes;
    }

    /// <summary>
    /// Builds a valid, spec-compliant multi-frame GIF89a binary with controllable per-frame skin exposure
    /// and GIF DisposalMethod (1=Keep, 2=RestoreBackgroundColor, 3=RestorePrevious).
    /// </summary>
    public static byte[] BuildMultiFrameGif89a(
        int width,
        int height,
        IReadOnlyList<(bool HasSkinExposure, byte DisposalMethod)> frames)
    {
        using var ms = new MemoryStream();
        // Header: GIF89a
        ms.Write("GIF89a"u8);
        Span<byte> lsd = stackalloc byte[7];
        BinaryPrimitives.WriteUInt16LittleEndian(lsd.Slice(0, 2), (ushort)width);
        BinaryPrimitives.WriteUInt16LittleEndian(lsd.Slice(2, 2), (ushort)height);
        lsd[4] = 0x91; // Global Color Table flag (1), color res (1), sort (0), size=1 (4 colors)
        lsd[5] = 0;    // Background color index
        lsd[6] = 0;    // Pixel aspect ratio
        ms.Write(lsd);

        // Global Color Table (4 RGB entries = 12 bytes):
        // 0 = Blue background (30, 70, 140)
        // 1 = Skin shade A (212, 166, 136)
        // 2 = Skin shade B (218, 172, 142)
        // 3 = White (255, 255, 255)
        ms.Write(new byte[]
        {
            30, 70, 140,
            212, 166, 136,
            218, 172, 142,
            255, 255, 255,
        });

        // Netscape 2.0 looping extension
        ms.Write(new byte[] { 0x21, 0xFF, 0x0B, (byte)'N', (byte)'E', (byte)'T', (byte)'S', (byte)'C', (byte)'A', (byte)'P', (byte)'E', (byte)'2', (byte)'.', (byte)'0', 0x03, 0x01, 0x00, 0x00, 0x00 });

        Span<byte> desc = stackalloc byte[9];
        for (int f = 0; f < frames.Count; f++)
        {
            var (hasSkin, disposal) = frames[f];
            // Graphic Control Extension
            byte packed = (byte)((disposal & 0x07) << 2);
            ms.Write(new byte[] { 0x21, 0xF9, 0x04, packed, 0x0A, 0x00, 0x00, 0x00 });

            // Image Descriptor (full canvas)
            ms.WriteByte(0x2C);
            BinaryPrimitives.WriteUInt16LittleEndian(desc.Slice(0, 2), 0);
            BinaryPrimitives.WriteUInt16LittleEndian(desc.Slice(2, 2), 0);
            BinaryPrimitives.WriteUInt16LittleEndian(desc.Slice(4, 2), (ushort)width);
            BinaryPrimitives.WriteUInt16LittleEndian(desc.Slice(6, 2), (ushort)height);
            desc[8] = 0x00;
            ms.Write(desc);

            // LZW Minimum Code Size = 2 (Clear=4, EOI=5, 3-bit codes; reset every 3 pixels so bit width stays 3)
            ms.WriteByte(2);
            var pixelIndices = new byte[width * height];
            for (int y = 0; y < height; y++)
            {
                for (int x = 0; x < width; x++)
                {
                    if (hasSkin && x >= width / 8 && x < (width * 7) / 8 && y >= height / 8 && y < (height * 7) / 8)
                        pixelIndices[y * width + x] = (byte)(((x + y) & 1) == 0 ? 1 : 2);
                    else
                        pixelIndices[y * width + x] = 0;
                }
            }

            WriteUncompressedLzw3Bit(ms, pixelIndices);
        }

        ms.WriteByte(0x3B); // GIF Trailer
        return ms.ToArray();
    }

    private static void WriteUncompressedLzw3Bit(Stream ms, ReadOnlySpan<byte> pixels)
    {
        var subBlock = new byte[255];
        int subLen = 0;
        int bitBuf = 0;
        int bitCount = 0;

        void EmitCode(int code)
        {
            bitBuf |= (code & 0x7) << bitCount;
            bitCount += 3;
            while (bitCount >= 8)
            {
                subBlock[subLen++] = (byte)(bitBuf & 0xFF);
                bitBuf >>= 8;
                bitCount -= 8;
                if (subLen == 255)
                {
                    ms.WriteByte(255);
                    ms.Write(subBlock, 0, 255);
                    subLen = 0;
                }
            }
        }

        EmitCode(4); // Clear
        int sinceClear = 0;
        for (int i = 0; i < pixels.Length; i++)
        {
            EmitCode(pixels[i] & 0x3);
            sinceClear++;
            if (sinceClear == 2)
            {
                EmitCode(4); // Clear before code table can grow past 3 bits
                sinceClear = 0;
            }
        }
        EmitCode(5); // EOI
        if (bitCount > 0)
            subBlock[subLen++] = (byte)(bitBuf & 0xFF);
        if (subLen > 0)
        {
            ms.WriteByte((byte)subLen);
            ms.Write(subBlock, 0, subLen);
        }
        ms.WriteByte(0x00); // Block terminator
    }

    /// <summary>
    /// Real in-memory state-machine implementation of <see cref="IShardedVerdictStore"/>
    /// for deterministic PolicyEpoch rotation and disk-fallback verification (zero mocking frameworks).
    /// </summary>
    internal sealed class InMemoryVerdictStoreDouble : IShardedVerdictStore
    {
        private readonly ConcurrentDictionary<(VerdictNamespace Ns, ulong Key), CachedVerdictEntry> _entries = new();
        private uint _epoch = 1;

        public uint CurrentPolicyEpoch => Volatile.Read(ref _epoch);

        public void AdvancePolicyEpoch() => Interlocked.Increment(ref _epoch);

        public bool TryGet(
            VerdictNamespace ns,
            ulong keyHash64,
            byte activeIntensity,
            out CachedVerdictEntry entry,
            ulong secondaryHash64 = 0)
        {
            if (_entries.TryGetValue((ns, keyHash64), out var found) && found.PolicyEpoch == CurrentPolicyEpoch)
            {
                bool monotonic = found.Directive == ActionDirective.Allow
                    ? activeIntensity <= found.IntensityBucket
                    : activeIntensity >= found.IntensityBucket;
                if (monotonic)
                {
                    entry = found;
                    return true;
                }
            }
            entry = default;
            return false;
        }

        public void Put(
            VerdictNamespace ns,
            ulong keyHash64,
            ActionDirective verdict,
            byte intensityBucket,
            TimeSpan ttl,
            ulong secondaryHash64 = 0)
        {
            uint expiry = (uint)Math.Min(uint.MaxValue, DateTimeOffset.UtcNow.ToUnixTimeSeconds() + (long)Math.Max(1, ttl.TotalSeconds));
            _entries[(ns, keyHash64)] = new CachedVerdictEntry(
                keyHash64,
                secondaryHash64,
                ns,
                verdict,
                intensityBucket,
                Constants.VerdictSlotFlagOccupied,
                CurrentPolicyEpoch,
                expiry,
                0u);
        }

        public void Flush() { }
        public long RamHitCount => 0;
        public long DiskHitCount => 0;
        public long BloomMissSkipCount => 0;
        public void Dispose() { }
    }
}
