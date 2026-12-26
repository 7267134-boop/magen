using System.Buffers.Binary;
using System.Numerics;
using System.Text;
using Magen.Inspect;
using Magen.Shared;
using SkiaSharp;
using Xunit;

namespace Magen.Tests.Wave18;

/// <summary>
/// Wave 18 Agent C (SCR-20261226-18): ImagePhashChannel bomb limit, mirror/MIH distance &amp; DCT parity.
/// Covers MED-98, MED-100, MED-101.
/// </summary>
public sealed class Wave18_AgentC_PhashBombMirrorAndParityTests
{
    private static byte[] CreateGradientPngBytes(int w, int h, bool withAlpha = false)
    {
        using var bmp = new SKBitmap(new SKImageInfo(w, h, SKColorType.Rgba8888, SKAlphaType.Unpremul));
        for (int y = 0; y < h; y++)
        {
            for (int x = 0; x < w; x++)
            {
                byte r = (byte)((x * 3 + y * 5) & 0xFF);
                byte g = (byte)((x * 7 + y * 2) & 0xFF);
                byte b = (byte)((x * 1 + y * 9) & 0xFF);
                byte a = withAlpha && (x + y) % 3 == 0 ? (byte)128 : (byte)255;
                bmp.SetPixel(x, y, new SKColor(r, g, b, a));
            }
        }
        using var img = SKImage.FromBitmap(bmp);
        using var encoded = img.Encode(SKEncodedImageFormat.Png, 100);
        return encoded.ToArray();
    }

    [Fact]
    public void MED98_OversizedBombHeader_IsBlocked_WhileValid12MpPngHeaderDoesNotHardBlockAsBomb()
    {
        var channel = new ImagePhashChannel();

        // Fake 100 MP PNG header (10000 x 10000) -> MUST be blocked immediately as decompression bomb
        byte[] bomb = new byte[32];
        byte[] pngSig = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        pngSig.CopyTo(bomb, 0);
        BinaryPrimitives.WriteUInt32BigEndian(bomb.AsSpan(8, 4), 13u);
        Encoding.ASCII.GetBytes("IHDR", bomb.AsSpan(12, 4));
        BinaryPrimitives.WriteInt32BigEndian(bomb.AsSpan(16, 4), 10_000);
        BinaryPrimitives.WriteInt32BigEndian(bomb.AsSpan(20, 4), 10_000);
        var bombDecision = channel.Decide(bomb);
        Assert.Equal(ActionDirective.BlockConnection, bombDecision.Directive);
        Assert.Equal(GrayBand.No, bombDecision.Gray);

        // Valid 12 MP PNG (4000 x 3000) with corrupt/empty IDAT should NOT be flagged as hard bomb
        byte[] valid12MpHdr = new byte[32];
        pngSig.CopyTo(valid12MpHdr, 0);
        BinaryPrimitives.WriteUInt32BigEndian(valid12MpHdr.AsSpan(8, 4), 13u);
        Encoding.ASCII.GetBytes("IHDR", valid12MpHdr.AsSpan(12, 4));
        BinaryPrimitives.WriteInt32BigEndian(valid12MpHdr.AsSpan(16, 4), 4000);
        BinaryPrimitives.WriteInt32BigEndian(valid12MpHdr.AsSpan(20, 4), 3000);
        var decision12Mp = channel.Decide(valid12MpHdr);
        Assert.Null(decision12Mp.Directive);
        Assert.Equal(GrayBand.Yes, decision12Mp.Gray);
    }

    [Fact]
    public void MED100_Decide_MatchesMirrorAtMihThreshold4_AndRejectsHamming6()
    {
        byte[] origPng = CreateGradientPngBytes(64, 64);
        Assert.True(ImagePhashChannel.TryComputeHashAndMirror(origPng, out ulong hash, out ulong mirrorHash));
        Assert.NotEqual(hash, mirrorHash);

        // Store the MIRROR hash in known set; Decide(origPng) must STILL catch and block it!
        var mirrorChannel = new ImagePhashChannel(new HashSet<ulong> { mirrorHash });
        var mirrorDecision = mirrorChannel.Decide(origPng);
        Assert.Equal(ActionDirective.BlockConnection, mirrorDecision.Directive);

        // Store a hash at Hamming distance 6 (> Constants.MihDefaultMaxHamming = 4) -> must escalate, not block!
        ulong farHash = hash ^ 0b0011_1111_0UL;
        Assert.Equal(6, BitOperations.PopCount(hash ^ farHash));
        var farChannel = new ImagePhashChannel(new HashSet<ulong> { farHash });
        var farDecision = farChannel.Decide(origPng);
        Assert.Null(farDecision.Directive);
        Assert.Equal(GrayBand.Yes, farDecision.Gray);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(4)]
    public void MED100_TryLookupMirrorInvariant_ReportsExactLocalHammingDistance(int flipBits)
    {
        ulong baseHash = 0x5A5A_3C3C_9696_0F0EUL;
        ulong mask = (1UL << flipBits) - 1UL;
        mask <<= 2; // avoid bit 0 (DC bit)
        ulong query = baseHash ^ mask;
        var channel = new ImagePhashChannel(new HashSet<ulong> { baseHash });

        Assert.True(channel.TryLookupMirrorInvariant(query, 0UL, 50, out var verdict, out int dist));
        Assert.Equal(ActionDirective.BlockConnection, verdict);
        Assert.Equal(flipBits, dist);
    }

    [Fact]
    public void MED101_ComputePhash_MatchesRgba64x64Identically_IncludingTransparentPixels()
    {
        byte[] png = CreateGradientPngBytes(64, 64, withAlpha: true);
        var channel = new ImagePhashChannel();
        ulong? encodedHash = channel.ComputePhash(png);
        Assert.NotNull(encodedHash);

        var rgba64 = new byte[64 * 64 * 4];
        Assert.True(PixelHeuristicsEngine.TryDecodeToRgba64x64(png, rgba64));
        ulong? rgbaHash = channel.ComputePhashFromRgba64x64(rgba64);
        Assert.NotNull(rgbaHash);
        Assert.Equal(encodedHash.Value, rgbaHash.Value);
    }

    [Fact]
    public void MED101_PackDct64Hash_SingleDeadband_ProducesBalancedNonSparseHash()
    {
        Span<float> dct = stackalloc float[64];
        for (int i = 1; i < 64; i++)
            dct[i] = (i - 32) * 0.5f;

        ulong hash = ImagePhashChannel.PackDct64Hash(dct);
        int pop = BitOperations.PopCount(hash);
        Assert.InRange(pop, 25, 35);
    }
}
