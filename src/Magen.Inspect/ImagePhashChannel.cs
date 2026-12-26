namespace Magen.Inspect;

using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using Magen.Shared;
using SkiaSharp;

/// <summary>
/// IMAGE PERCEPTUAL-HASH CHANNEL (Magen 3.3 — Unified Canonical AC-Only Median DCT-II + OOM Guard + Fail-Closed).
/// Upgrades over Magen 3.2:
/// - Unified canonical pHash space across ComputePhash, ComputePhashFromRgba64x64, TryComputeHashAndMirror,
///   and TryComputeHashAndMirrorFromRgba64x64: 32x32 white-composited luma -> canonical (u,v) 8x8 DCT-II ->
///   AC-only median threshold (DC excluded, bit 0 always 0).
/// - Strict 8,388,608-pixel decoded-bitmap OOM cap (~32 MB RGBA) + fast header dimension pre-check +
///   codec.GetScaledDimensions in BOTH TryDecodeToLuma32x32 and ComputePhash (prevents 120 MB OOM spikes).
/// - Fail-Closed Decide() contract: oversized 8K / decompression-bomb / decode failures never return Allow
///   (bombs return BlockConnection; malformed/unreadable streams escalate with FailClosedError).
/// </summary>
internal sealed class ImagePhashChannel
{
    private const int GridSize = 32; // downscale target
    private const int HashBits = 8;  // top-left 8x8 low-frequency block
    internal const long MaxDecodedPixels = 30_000_000L;       // header decompression-bomb OOM guard
    internal const long MaxDecodedBufferPixels = 8_388_608L;  // actual native SKBitmap allocation cap (~32 MB RGBA)
    internal const int MaxImageDimension = 16_384;            // single-axis strip-bomb guard

    private static readonly float C0 = (float)Math.Sqrt(1.0 / GridSize);
    private static readonly float Cn = (float)Math.Sqrt(2.0 / GridSize);

    /// <summary>Precomputed 8x32 float DCT-II cosine table: index [u * GridSize + x] (only u=0..7 needed!).</summary>
    private static readonly float[] DctCosTableF = BuildCosTableF(GridSize, HashBits);

    private static readonly SKSamplingOptions FastHeuristicSampling =
        new(SKFilterMode.Linear, SKMipmapMode.None);

    private readonly IReadOnlySet<ulong> _knownHashes;
    private readonly ulong[] _knownArray;
    private readonly IPerceptualHashIndex? _perceptualHashIndex;

    // 4x16-bit flat CSR MIH index for O(1) lookup at Hamming <= 4 (zero Dictionary/List heap churn).
    private readonly int[][]? _mihOffsets;
    private readonly ulong[][]? _mihValues;

    // 8KB presence bitmaps per MIH table (skips 95%+ empty lookups in Phase 2).
    private readonly ulong[][]? _mihBitmaps;

    public ImagePhashChannel(
        IReadOnlySet<ulong>? knownHashes = null,
        IPerceptualHashIndex? perceptualHashIndex = null)
    {
        _perceptualHashIndex = perceptualHashIndex;
        _knownHashes = knownHashes ?? new HashSet<ulong>();
        int count = _knownHashes.Count;
        _knownArray = count > 0 ? new ulong[count] : Array.Empty<ulong>();
        if (count > 0)
        {
            int idx = 0;
            foreach (var h in _knownHashes)
                _knownArray[idx++] = h;
        }

        if (count > 32)
        {
            _mihOffsets = new int[4][];
            _mihValues = new ulong[4][];
            _mihBitmaps = new ulong[4][];
            int[] cursor = new int[65536];

            for (int t = 0; t < 4; t++)
            {
                int[] offsets = new int[65537];
                ulong[] bitmap = new ulong[1024];
                int shift = t * 16;

                for (int i = 0; i < _knownArray.Length; i++)
                {
                    ushort key = (ushort)((_knownArray[i] >> shift) & 0xFFFFUL);
                    bitmap[key >> 6] |= 1UL << (key & 63);
                    offsets[key + 1]++;
                }

                for (int k = 1; k <= 65536; k++)
                    offsets[k] += offsets[k - 1];

                Array.Copy(offsets, cursor, 65536);
                ulong[] values = new ulong[_knownArray.Length];
                for (int i = 0; i < _knownArray.Length; i++)
                {
                    ulong h = _knownArray[i];
                    ushort key = (ushort)((h >> shift) & 0xFFFFUL);
                    values[cursor[key]++] = h;
                }

                _mihOffsets[t] = offsets;
                _mihValues[t] = values;
                _mihBitmaps[t] = bitmap;
            }
        }
    }

    /// <summary>True when at least one known perceptual hash is loaded for near-match checks.</summary>
    public bool HasKnownHashes => _knownArray.Length > 0;

    /// <summary>
    /// Computes the canonical 64-bit perceptual hash of the image:
    /// fast header guard -> scaled decode (<= 8,388,608 px) -> white-composited 32x32 luma ->
    /// canonical (u,v) 2D DCT-II -> top-left 8x8 block -> AC-only median bit packing (DC excluded, bit 0 = 0).
    /// Produces the EXACT same hash space as <see cref="TryComputeHashAndMirror"/>.
    /// Returns null when the bytes are not a decodable image or exceed pixel/OOM limits.
    /// </summary>
    public ulong? ComputePhash(ReadOnlySpan<byte> imageBytes)
    {
        if (imageBytes.IsEmpty) return null;
        if (!TryDecodeToLuma32x32(imageBytes, out var luma, out _))
            return null;

        Span<float> dct = stackalloc float[64];
        ComputeDct8x8SimdSpan(luma, dct);
        return PackDct64Hash(dct);
    }

    /// <summary>Bit difference between two hashes.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int HammingDistance(ulong a, ulong b) => BitOperations.PopCount(a ^ b);

    /// <summary>
    /// True when any known hash is within threshold bits.
    /// Uses O(1) 4x16-bit MIH for threshold &lt;= 4 (100% mathematical recall),
    /// and 4-way unrolled hardware POPCNT for threshold &gt; 4.
    /// </summary>
    public bool IsNearMatch(ulong hash, int threshold = 10)
    {
        if (threshold < 0 || _knownArray.Length == 0)
            return false;

        if (threshold == 0)
            return _knownHashes.Contains(hash);

        // Fast O(1) flat CSR MIH + 8KB presence-bitmap path for Hamming <= 4 (100% recall, zero GC).
        if (threshold <= 4 && _mihOffsets is not null && _mihValues is not null && _mihBitmaps is not null)
        {
            for (int t = 0; t < 4; t++)
            {
                ushort key = (ushort)((hash >> (t * 16)) & 0xFFFFUL);
                if ((_mihBitmaps[t][key >> 6] & (1UL << (key & 63))) == 0)
                    continue;
                int start = _mihOffsets[t][key];
                int end = _mihOffsets[t][key + 1];
                ulong[] vals = _mihValues[t];
                for (int i = start; i < end; i++)
                {
                    if (BitOperations.PopCount(vals[i] ^ hash) <= threshold)
                        return true;
                }
            }

            if (threshold == 4)
            {
                ushort p0 = (ushort)(hash & 0xFFFFUL);
                int[] off0 = _mihOffsets[0];
                ulong[] vals0 = _mihValues[0];
                ulong[] bmp0 = _mihBitmaps[0];
                for (int bit = 0; bit < 16; bit++)
                {
                    ushort neighbor = (ushort)(p0 ^ (1 << bit));
                    if ((bmp0[neighbor >> 6] & (1UL << (neighbor & 63))) == 0)
                        continue;
                    int start = off0[neighbor];
                    int end = off0[neighbor + 1];
                    for (int i = start; i < end; i++)
                    {
                        if (BitOperations.PopCount(vals0[i] ^ hash) <= 4)
                            return true;
                    }
                }
            }

            return false;
        }

        // 4-way unrolled hardware POPCNT over contiguous ulong[] (0 B alloc).
        var arr = _knownArray;
        int len = arr.Length;
        int i4 = 0;
        int limit4 = len - 3;
        for (; i4 < limit4; i4 += 4)
        {
            if (BitOperations.PopCount(arr[i4] ^ hash) <= threshold ||
                BitOperations.PopCount(arr[i4 + 1] ^ hash) <= threshold ||
                BitOperations.PopCount(arr[i4 + 2] ^ hash) <= threshold ||
                BitOperations.PopCount(arr[i4 + 3] ^ hash) <= threshold)
                return true;
        }
        for (; i4 < len; i4++)
        {
            if (BitOperations.PopCount(arr[i4] ^ hash) <= threshold)
                return true;
        }
        return false;
    }

    /// <summary>
    /// Funnel verdict for an intercepted image body (Fail-Closed on 8K / decompression bombs and decode errors).
    /// </summary>
    public FunnelDecision Decide(ReadOnlySpan<byte> imageBytes)
    {
        if (imageBytes.IsEmpty)
            return new FunnelDecision(null, ReasonCode.FailClosedError, 0.75, GrayBand.Yes);

        if (!TryDecodeToLuma32x32(imageBytes, out var luma, out bool rejectedAsOversizedOrBomb))
        {
            // Fail-Closed: oversized 8K / decompression bombs are blocked immediately;
            // malformed or unreadable payloads escalate to AI / fail-closed policy (NEVER Allow).
            if (rejectedAsOversizedOrBomb)
                return new FunnelDecision(ActionDirective.BlockConnection, ReasonCode.FailClosedError, 1.0, GrayBand.No);

            return new FunnelDecision(null, ReasonCode.FailClosedError, 0.75, GrayBand.Yes);
        }

        if (!HasKnownHashes)
            return new FunnelDecision(null, ReasonCode.GrayEscalation, 0.5, GrayBand.Yes);

        Span<float> dct = stackalloc float[64];
        ComputeDct8x8SimdSpan(luma, dct);
        ulong hash = PackDct64Hash(dct);
        ulong mirrorHash = ComputeHorizontalMirrorHash(dct);

        // What/How/Why (SCR-20261226-18, MED-100):
        // Check BOTH canonical and horizontal-mirror hashes strictly at Constants.MihDefaultMaxHamming (4)
        // against both local known hashes and the encrypted L0.5 MIH index.
        if (IsNearMatch(hash, Constants.MihDefaultMaxHamming) ||
            IsNearMatch(mirrorHash, Constants.MihDefaultMaxHamming))
            return new FunnelDecision(ActionDirective.BlockConnection,
                ReasonCode.DecisiveBlock, 1.0, GrayBand.No);

        if (_perceptualHashIndex is not null &&
            TryLookupMirrorInvariant(hash, mirrorHash, activeIntensity: 100, out var idxVerdict, out _))
        {
            if (idxVerdict == ActionDirective.BlockConnection)
                return new FunnelDecision(ActionDirective.BlockConnection,
                    ReasonCode.DecisiveBlock, 1.0, GrayBand.No);
        }

        return new FunnelDecision(null, ReasonCode.GrayEscalation,
            0.5, GrayBand.Yes);
    }

    // ---- internals ----

    private static float[] BuildCosTableF(int n, int h)
    {
        var table = new float[h * n];
        var factor = Math.PI / (2.0 * n);
        for (var u = 0; u < h; u++)
        {
            var rowOffset = u * n;
            for (var x = 0; x < n; x++)
                table[rowOffset + x] = (float)Math.Cos((2 * x + 1) * u * factor);
        }
        return table;
    }

    /// <summary>
    /// Computes canonical 64-bit pHash directly from an already-decoded 64x64 RGBA8888 buffer
    /// (2x2 box-downsampled to 32x32 with white-background alpha compositing and AC-only median DCT-II).
    /// Produces the EXACT same hash as <see cref="TryComputeHashAndMirrorFromRgba64x64"/>.
    /// </summary>
    public ulong? ComputePhashFromRgba64x64(ReadOnlySpan<byte> rgba64x64)
    {
        if (!TryComputeHashAndMirrorFromRgba64x64(rgba64x64, out ulong hash, out _))
            return null;
        return hash;
    }

    /// <summary>
    /// Computes both the canonical 64-bit DCT-II pHash and its horizontal-mirror counterpart in O(1)
    /// without running a second 2D-DCT (unified AC-only median, DC excluded).
    /// </summary>
    public static bool TryComputeHashAndMirror(ReadOnlySpan<byte> imageBytes, out ulong hash, out ulong mirrorHash)
    {
        hash = 0;
        mirrorHash = 0;
        if (imageBytes.IsEmpty)
            return false;

        if (!TryDecodeToLuma32x32(imageBytes, out var luma, out _))
            return false;

        Span<float> dct = stackalloc float[64];
        ComputeDct8x8SimdSpan(luma, dct);
        hash = PackDct64Hash(dct);
        mirrorHash = ComputeHorizontalMirrorHash(dct);
        return true;
    }

    private static ulong ComputeHorizontalMirrorHash(ReadOnlySpan<float> dct)
    {
        // O(1) horizontal-mirror DCT: negate odd horizontal frequency columns v in {1, 3, 5, 7}.
        Span<float> mirrorDct = stackalloc float[64];
        var flipMask = Vector256.Create(0f, -0f, 0f, -0f, 0f, -0f, 0f, -0f);
        for (int u = 0; u < 8; u++)
        {
            int rowOff = u * 8;
            if (Vector256.IsHardwareAccelerated)
            {
                var row = Vector256.Create(
                    dct[rowOff], dct[rowOff + 1], dct[rowOff + 2], dct[rowOff + 3],
                    dct[rowOff + 4], dct[rowOff + 5], dct[rowOff + 6], dct[rowOff + 7]);
                var flipped = Vector256.Xor(row, flipMask);
                for (int v = 0; v < 8; v++)
                    mirrorDct[rowOff + v] = flipped.GetElement(v);
            }
            else
            {
                for (int v = 0; v < 8; v++)
                    mirrorDct[rowOff + v] = (v & 1) == 1 ? -dct[rowOff + v] : dct[rowOff + v];
            }
        }

        return PackDct64Hash(mirrorDct);
    }

    internal static bool TryReadFastHeaderDimensions(ReadOnlySpan<byte> bytes, out int width, out int height)
    {
        width = 0;
        height = 0;
        // PNG signature (8) + IHDR len (4) + "IHDR" (4) + width (4 BE) + height (4 BE) = 24 bytes
        if (bytes.Length >= 24 &&
            bytes[0] == 0x89 && bytes[1] == 0x50 && bytes[2] == 0x4E && bytes[3] == 0x47 &&
            bytes[4] == 0x0D && bytes[5] == 0x0A && bytes[6] == 0x1A && bytes[7] == 0x0A &&
            bytes[12] == (byte)'I' && bytes[13] == (byte)'H' && bytes[14] == (byte)'D' && bytes[15] == (byte)'R')
        {
            width = BinaryPrimitives.ReadInt32BigEndian(bytes.Slice(16, 4));
            height = BinaryPrimitives.ReadInt32BigEndian(bytes.Slice(20, 4));
            return true;
        }
        // GIF87a / GIF89a: width (2 LE) at offset 6, height (2 LE) at offset 8
        if (bytes.Length >= 10 &&
            bytes[0] == (byte)'G' && bytes[1] == (byte)'I' && bytes[2] == (byte)'F' && bytes[3] == (byte)'8' &&
            (bytes[4] == (byte)'7' || bytes[4] == (byte)'9') && bytes[5] == (byte)'a')
        {
            width = BinaryPrimitives.ReadUInt16LittleEndian(bytes.Slice(6, 2));
            height = BinaryPrimitives.ReadUInt16LittleEndian(bytes.Slice(8, 2));
            return true;
        }
        return false;
    }

    private static bool TryDecodeToLuma32x32(
        ReadOnlySpan<byte> imageBytes,
        out float[] luma,
        out bool rejectedAsOversizedOrBomb)
    {
        luma = Array.Empty<float>();
        rejectedAsOversizedOrBomb = false;

        // Fast zero-allocation header dimension check before SKData/SKCodec allocation.
        if (TryReadFastHeaderDimensions(imageBytes, out int fastW, out int fastH))
        {
            if (fastW <= 0 || fastH <= 0 ||
                fastW > MaxImageDimension || fastH > MaxImageDimension ||
                (long)fastW * fastH > MaxDecodedPixels)
            {
                rejectedAsOversizedOrBomb = true;
                return false;
            }
        }

        try
        {
            using var data = SKData.CreateCopy(imageBytes);
            using var codec = SKCodec.Create(data);
            if (codec is null) return false;

            var info = codec.Info;
            if (info.Width <= 0 || info.Height <= 0 ||
                info.Width > MaxImageDimension || info.Height > MaxImageDimension ||
                (long)info.Width * info.Height > MaxDecodedPixels)
            {
                rejectedAsOversizedOrBomb = true;
                return false;
            }

            // Use codec.GetScaledDimensions (e.g., 1/8 JPEG DCT decode) and cap actual native
            // SKBitmap allocation to <= 8,388,608 pixels (~32 MB RGBA) to prevent 120 MB OOM spikes.
            float desiredScale = Math.Min(1.0f, Math.Max((float)GridSize / info.Width, (float)GridSize / info.Height));
            var scaledSize = desiredScale < 0.95f
                ? codec.GetScaledDimensions(desiredScale)
                : new SKSizeI(info.Width, info.Height);
            int decW = Math.Clamp(scaledSize.Width, 1, info.Width);
            int decH = Math.Clamp(scaledSize.Height, 1, info.Height);

            // What/How/Why (SCR-20261226-18, MED-98):
            // Non-scalable PNG/BMP images between 8.4 MP and 30 MP are valid (not decompression bombs).
            // Stream via low-memory scanline sampling into 64x64; if unsupported (e.g. interlaced PNG),
            // return rejectedAsOversizedOrBomb=false so Decide() escalates to Vision AI instead of false-blocking.
            if ((long)decW * decH > MaxDecodedBufferPixels)
            {
                if (TryDecodeLargeViaScanlinesToLuma32(codec, info, out luma))
                    return true;
                rejectedAsOversizedOrBomb = false;
                return false;
            }

            var decodeInfo = new SKImageInfo(decW, decH, SKColorType.Rgba8888, SKAlphaType.Unpremul);
            using var bmp = new SKBitmap(decodeInfo);
            var pixelPtr = bmp.GetPixels();
            if (pixelPtr == IntPtr.Zero) return false;

            if (codec.GetPixels(decodeInfo, pixelPtr) is not (SKCodecResult.Success or SKCodecResult.IncompleteInput))
                return false;

            // What/How/Why (SCR-20261226-18, MED-97 & MED-101):
            // Resize to 64x64, apply EXIF EncodedOrigin, and run the exact same 2x2 white-composited box
            // downsampler as TryComputeHashAndMirrorFromRgba64x64 for 100% bit-exact pHash parity.
            var info64 = new SKImageInfo(PixelHeuristicsEngine.Grid, PixelHeuristicsEngine.Grid,
                SKColorType.Rgba8888, SKAlphaType.Unpremul);
            using var small64 = bmp.Resize(info64, FastHeuristicSampling);
            if (small64 is null) return false;

            using var oriented64 = PixelHeuristicsEngine.ApplyExifOrientation(small64, codec.EncodedOrigin, out _);
            var px64 = oriented64.GetPixelSpan();
            if (px64.Length < PixelHeuristicsEngine.TotalPixels * 4) return false;

            luma = new float[GridSize * GridSize];
            DownsampleRgba64ToLuma32(px64, luma);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool TryDecodeLargeViaScanlinesToLuma32(SKCodec codec, SKImageInfo info, out float[] luma)
    {
        luma = Array.Empty<float>();
        var rowInfo = new SKImageInfo(info.Width, info.Height, SKColorType.Rgba8888, SKAlphaType.Unpremul);
        var startResult = codec.StartScanlineDecode(rowInfo);
        if (startResult != SKCodecResult.Success || codec.ScanlineOrder != SKCodecScanlineOrder.TopDown)
            return false;

        int rowBytes = info.Width * 4;
        var rowInfoSingle = new SKImageInfo(info.Width, 1, SKColorType.Rgba8888, SKAlphaType.Unpremul);
        using var rowBmp = new SKBitmap(rowInfoSingle);
        IntPtr rowPtr = rowBmp.GetPixels();
        if (rowPtr == IntPtr.Zero) return false;
        Span<byte> rgba64 = stackalloc byte[PixelHeuristicsEngine.TotalPixels * 4];
        try
        {
            int targetRow = 0;
            int nextSampleY = 0;
            int y = 0;
            while (targetRow < PixelHeuristicsEngine.Grid && y < info.Height)
            {
                if (y < nextSampleY)
                {
                    if (!codec.SkipScanlines(nextSampleY - y))
                        return false;
                    y = nextSampleY;
                }

                int read = codec.GetScanlines(rowPtr, 1, rowBytes);
                if (read <= 0) return false;
                y++;

                var rowSpan = rowBmp.GetPixelSpan();
                int dstRowOff = targetRow * PixelHeuristicsEngine.Grid * 4;
                for (int tx = 0; tx < PixelHeuristicsEngine.Grid; tx++)
                {
                    int sx = (int)((long)tx * info.Width / PixelHeuristicsEngine.Grid);
                    int sOff = sx * 4;
                    int dOff = dstRowOff + tx * 4;
                    rgba64[dOff] = rowSpan[sOff];
                    rgba64[dOff + 1] = rowSpan[sOff + 1];
                    rgba64[dOff + 2] = rowSpan[sOff + 2];
                    rgba64[dOff + 3] = rowSpan[sOff + 3];
                }

                targetRow++;
                nextSampleY = (int)((long)targetRow * info.Height / PixelHeuristicsEngine.Grid);
            }

            if (codec.EncodedOrigin is not (SKEncodedOrigin.Default or SKEncodedOrigin.TopLeft))
            {
                using var tmp = new SKBitmap(new SKImageInfo(
                    PixelHeuristicsEngine.Grid, PixelHeuristicsEngine.Grid, SKColorType.Rgba8888, SKAlphaType.Unpremul));
                rgba64.CopyTo(tmp.GetPixelSpan());
                using var oriented = PixelHeuristicsEngine.ApplyExifOrientation(tmp, codec.EncodedOrigin, out _);
                luma = new float[GridSize * GridSize];
                DownsampleRgba64ToLuma32(oriented.GetPixelSpan(), luma);
                return true;
            }

            luma = new float[GridSize * GridSize];
            DownsampleRgba64ToLuma32(rgba64, luma);
            return true;
        }
        finally
        {
        }
    }

    private static void DownsampleRgba64ToLuma32(ReadOnlySpan<byte> rgba64x64, Span<float> luma)
    {
        for (int y = 0; y < GridSize; y++)
        {
            int sy = y << 1;
            int rowA = sy * 256;
            int rowB = (sy + 1) * 256;
            int outRow = y << 5;
            for (int x = 0; x < GridSize; x++)
            {
                int o0 = rowA + (x << 3);
                int o1 = o0 + 4;
                int o2 = rowB + (x << 3);
                int o3 = o2 + 4;
                luma[outRow + x] = 0.25f * (
                    AlphaCompositedLuminanceF(rgba64x64[o0], rgba64x64[o0 + 1], rgba64x64[o0 + 2], rgba64x64[o0 + 3]) +
                    AlphaCompositedLuminanceF(rgba64x64[o1], rgba64x64[o1 + 1], rgba64x64[o1 + 2], rgba64x64[o1 + 3]) +
                    AlphaCompositedLuminanceF(rgba64x64[o2], rgba64x64[o2 + 1], rgba64x64[o2 + 2], rgba64x64[o2 + 3]) +
                    AlphaCompositedLuminanceF(rgba64x64[o3], rgba64x64[o3 + 1], rgba64x64[o3 + 2], rgba64x64[o3 + 3]));
            }
        }
    }

    /// <summary>
    /// Canonical AC-only median bit packing:
    /// Computes the median over the 63 AC coefficients (dct[1..63]) and packs bits 1..63
    /// (bit[i] = dct[i] > median). DC coefficient (i = 0) is strictly excluded (bit 0 is always 0).
    /// </summary>
    internal static ulong PackDct64Hash(ReadOnlySpan<float> dct)
    {
        // Scale-relative AC deadband (strictly excluding dct[0] DC) eliminates float32 +/-1e-5
        // noise flips on symmetric/flat/zero-AC regions for mirror & brightness invariance.
        Span<float> ac = stackalloc float[63];
        float maxAbsAc = 0f;
        for (int i = 0; i < 63; i++)
        {
            float v = dct[i + 1];
            ac[i] = v;
            float av = MathF.Abs(v);
            if (av > maxAbsAc) maxAbsAc = av;
        }
        float eps = MathF.Max(1e-3f, maxAbsAc * 0.005f);
        for (int i = 0; i < 63; i++)
        {
            if (MathF.Abs(ac[i]) <= eps) ac[i] = 0f;
        }
        ac.Sort();
        float median = ac[31];
        ulong bits = 0UL;
        // What/How/Why (SCR-20261226-18, MED-101):
        // Both ac[] and v are already deadbanded by eps; compare strictly against median (not median + eps)
        // so double-deadbanding never collapses hashes to sparse PopCount <= 2 vectors.
        for (int i = 1; i < 64; i++)
        {
            float v = dct[i];
            if (MathF.Abs(v) <= eps) v = 0f;
            if (v > median)
                bits |= 1UL << i;
        }
        return bits;
    }

    /// <summary>
    /// Checks both canonical and horizontally mirrored pHash against the 4x16-bit MIH index.
    /// </summary>
    public bool IsNearMatchMirrorInvariant(ReadOnlySpan<byte> imageBytes, int maxHammingDistance, out ulong matchedHash)
    {
        matchedHash = 0;
        if (!TryComputeHashAndMirror(imageBytes, out var orig, out var mirrored))
            return false;

        if (IsNearMatch(orig, maxHammingDistance))
        {
            matchedHash = orig;
            return true;
        }
        if (IsNearMatch(mirrored, maxHammingDistance))
        {
            matchedHash = mirrored;
            return true;
        }
        return false;
    }

    /// <summary>
    /// [R2-P2-01] Zero-redecode Mirror-Invariant 64-bit DCT-II pHash directly from an already-decoded
    /// 64x64 RGBA8888 buffer (2x2 box-downsampled with white-background alpha compositing).
    /// Produces both canonical <paramref name="hash"/> and horizontal-mirror <paramref name="mirrorHash"/> in O(1).
    /// </summary>
    public static bool TryComputeHashAndMirrorFromRgba64x64(
        ReadOnlySpan<byte> rgba64x64,
        out ulong hash,
        out ulong mirrorHash)
    {
        hash = 0;
        mirrorHash = 0;
        if (rgba64x64.Length < 64 * 64 * 4)
            return false;

        Span<float> luma = stackalloc float[GridSize * GridSize];
        DownsampleRgba64ToLuma32(rgba64x64, luma);

        Span<float> dct = stackalloc float[64];
        ComputeDct8x8SimdSpan(luma, dct);
        hash = PackDct64Hash(dct);
        mirrorHash = ComputeHorizontalMirrorHash(dct);
        return true;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static float AlphaCompositedLuminanceF(byte r, byte g, byte b, byte a)
    {
        if (a == 255)
            return 0.299f * r + 0.587f * g + 0.114f * b;
        float inv = 255 - a;
        float rf = (r * a + 255f * inv) / 255f;
        float gf = (g * a + 255f * inv) / 255f;
        float bf = (b * a + 255f * inv) / 255f;
        return 0.299f * rf + 0.587f * gf + 0.114f * bf;
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void ComputeDct8x8SimdSpan(ReadOnlySpan<float> luma, Span<float> dctOut)
    {
        Span<float> tmp = stackalloc float[HashBits * GridSize];
        for (int v = 0; v < HashBits; v++)
        {
            float av = v == 0 ? C0 : Cn;
            int cosRow = v * GridSize;
            for (int y = 0; y < GridSize; y++)
            {
                int lumaRow = y * GridSize;
                float sum = 0f;
                if (Vector256.IsHardwareAccelerated)
                {
                    var acc = Vector256<float>.Zero;
                    for (int x = 0; x < GridSize; x += 8)
                    {
                        var vl = Vector256.Create(
                            luma[lumaRow + x], luma[lumaRow + x + 1], luma[lumaRow + x + 2], luma[lumaRow + x + 3],
                            luma[lumaRow + x + 4], luma[lumaRow + x + 5], luma[lumaRow + x + 6], luma[lumaRow + x + 7]);
                        var vc = Vector256.Create(
                            DctCosTableF[cosRow + x], DctCosTableF[cosRow + x + 1], DctCosTableF[cosRow + x + 2], DctCosTableF[cosRow + x + 3],
                            DctCosTableF[cosRow + x + 4], DctCosTableF[cosRow + x + 5], DctCosTableF[cosRow + x + 6], DctCosTableF[cosRow + x + 7]);
                        acc += vl * vc;
                    }
                    sum = Vector256.Sum(acc);
                }
                else
                {
                    for (int x = 0; x < GridSize; x++)
                        sum += luma[lumaRow + x] * DctCosTableF[cosRow + x];
                }
                tmp[v * GridSize + y] = av * sum;
            }
        }

        for (int u = 0; u < HashBits; u++)
        {
            float au = u == 0 ? C0 : Cn;
            int cosRow = u * GridSize;
            for (int v = 0; v < HashBits; v++)
            {
                int tmpRow = v * GridSize;
                float sum = 0f;
                for (int y = 0; y < GridSize; y++)
                    sum += tmp[tmpRow + y] * DctCosTableF[cosRow + y];
                dctOut[u * HashBits + v] = au * sum;
            }
        }
    }

    /// <summary>
    /// [R2-P2-01] Queries BOTH canonical and horizontally mirrored 64-bit pHashes with Hamming &lt;= <paramref name="maxHammingDistance"/>
    /// (default 4) against the encrypted L0.5 <see cref="IPerceptualHashIndex"/> (and local known-hash set) BEFORE Vision AI.
    /// Block verdicts always dominate Allow verdicts if both orientations match.
    /// </summary>
    private bool TryFindLocalKnownNearMatch(ulong hash, int threshold, out int minDistance)
    {
        minDistance = int.MaxValue;
        if (threshold < 0 || _knownArray.Length == 0)
            return false;

        if (_knownHashes.Contains(hash))
        {
            minDistance = 0;
            return true;
        }

        if (threshold == 0)
            return false;

        int best = int.MaxValue;
        if (threshold <= 4 && _mihOffsets is not null && _mihValues is not null && _mihBitmaps is not null)
        {
            for (int t = 0; t < 4; t++)
            {
                ushort key = (ushort)((hash >> (t * 16)) & 0xFFFFUL);
                if ((_mihBitmaps[t][key >> 6] & (1UL << (key & 63))) == 0)
                    continue;
                int start = _mihOffsets[t][key];
                int end = _mihOffsets[t][key + 1];
                ulong[] vals = _mihValues[t];
                for (int i = start; i < end; i++)
                {
                    int d = BitOperations.PopCount(vals[i] ^ hash);
                    if (d <= threshold && d < best)
                    {
                        best = d;
                        if (best == 0) { minDistance = 0; return true; }
                    }
                }
            }

            if (threshold == 4)
            {
                ushort p0 = (ushort)(hash & 0xFFFFUL);
                int[] off0 = _mihOffsets[0];
                ulong[] vals0 = _mihValues[0];
                ulong[] bmp0 = _mihBitmaps[0];
                for (int bit = 0; bit < 16; bit++)
                {
                    ushort neighbor = (ushort)(p0 ^ (1 << bit));
                    if ((bmp0[neighbor >> 6] & (1UL << (neighbor & 63))) == 0)
                        continue;
                    int start = off0[neighbor];
                    int end = off0[neighbor + 1];
                    for (int i = start; i < end; i++)
                    {
                        int d = BitOperations.PopCount(vals0[i] ^ hash);
                        if (d <= 4 && d < best)
                        {
                            best = d;
                            if (best == 0) { minDistance = 0; return true; }
                        }
                    }
                }
            }

            if (best != int.MaxValue)
            {
                minDistance = best;
                return true;
            }
            return false;
        }

        var arr = _knownArray;
        for (int i = 0; i < arr.Length; i++)
        {
            int d = BitOperations.PopCount(arr[i] ^ hash);
            if (d <= threshold && d < best)
            {
                best = d;
                if (best == 0) { minDistance = 0; return true; }
            }
        }
        if (best != int.MaxValue)
        {
            minDistance = best;
            return true;
        }
        return false;
    }

    public bool TryLookupMirrorInvariant(
        ulong hash,
        ulong mirrorHash,
        byte activeIntensity,
        out ActionDirective verdict,
        out int matchedDistance,
        IPerceptualHashIndex? indexOverride = null,
        int maxHammingDistance = Constants.MihDefaultMaxHamming)
    {
        verdict = ActionDirective.Allow;
        matchedDistance = int.MaxValue;

        // 1. Check local known-bad hash set (both orientations) and return the TRUE minimum Hamming distance.
        // What/How/Why (SCR-20261226-18, MED-100): Never hardcode matchedDistance = 0 on distance 1..4 matches.
        if (HasKnownHashes)
        {
            int localDistMirror = int.MaxValue;
            bool localOrig = TryFindLocalKnownNearMatch(hash, maxHammingDistance, out int localDistOrig);
            bool localMirror = mirrorHash != hash &&
                TryFindLocalKnownNearMatch(mirrorHash, maxHammingDistance, out localDistMirror);
            if (localOrig || localMirror)
            {
                verdict = ActionDirective.BlockConnection;
                matchedDistance = localOrig && localMirror
                    ? Math.Min(localDistOrig, localDistMirror)
                    : (localOrig ? localDistOrig : localDistMirror);
                return true;
            }
        }

        var idx = indexOverride ?? _perceptualHashIndex;
        if (idx is null)
            return false;

        // What/How/Why (SCR-20261222-07, HIGH-69):
        // Query PerceptualHashSpace.PHash (DCT-pHash) explicitly instead of default DHash space
        // so PHash verdicts are never missed (fail-open) and never collide with DHash bits.
        ActionDirective vMirror = ActionDirective.Allow;
        int dMirror = int.MaxValue;
        bool hitOrig = idx.TryFindNearMatchPHash(hash, activeIntensity, maxHammingDistance, out var vOrig, out int dOrig);
        bool hitMirror = mirrorHash != hash &&
            idx.TryFindNearMatchPHash(mirrorHash, activeIntensity, maxHammingDistance, out vMirror, out dMirror);

        if (!hitOrig && !hitMirror)
            return false;

        if (hitOrig && vOrig != ActionDirective.Allow)
        {
            verdict = vOrig;
            matchedDistance = hitMirror && vMirror != ActionDirective.Allow ? Math.Min(dOrig, dMirror) : dOrig;
            return true;
        }

        if (hitMirror && vMirror != ActionDirective.Allow)
        {
            verdict = vMirror;
            matchedDistance = dMirror;
            return true;
        }

        verdict = ActionDirective.Allow;
        matchedDistance = hitOrig && hitMirror ? Math.Min(dOrig, dMirror) : (hitOrig ? dOrig : dMirror);
        return true;
    }

    /// <summary>
    /// [R2-P2-01] Indexes both canonical and horizontal-mirror pHashes into <see cref="IPerceptualHashIndex"/>.
    /// </summary>
    public void IndexMirrorInvariant(
        ulong hash,
        ulong mirrorHash,
        ActionDirective directive,
        byte intensityBucket,
        TimeSpan ttl,
        IPerceptualHashIndex? indexOverride = null)
    {
        var idx = indexOverride ?? _perceptualHashIndex;
        if (idx is null) return;
        // What/How/Why (SCR-20261222-07, HIGH-69):
        // Store DCT pHash pairs strictly in PerceptualHashSpace.PHash to isolate MIH tables and disk keys from DHash.
        idx.IndexPHash(hash, directive, intensityBucket, ttl);
        if (mirrorHash != hash)
            idx.IndexPHash(mirrorHash, directive, intensityBucket, ttl);
    }
}
