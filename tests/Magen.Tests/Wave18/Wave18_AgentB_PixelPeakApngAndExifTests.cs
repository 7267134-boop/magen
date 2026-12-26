using System.Buffers.Binary;
using System.Text;
using Magen.Inspect;
using SkiaSharp;
using Xunit;

namespace Magen.Tests.Wave18;

/// <summary>
/// Wave 18 Agent B (SCR-20261226-18): PixelHeuristicsEngine PeakCell guard, APNG chunk walk &amp; EXIF orientation.
/// Covers MED-95..MED-97.
/// </summary>
public sealed class Wave18_AgentB_PixelPeakApngAndExifTests
{
    private static byte[] MakePngChunk(string type, byte[] data)
    {
        var chunk = new byte[12 + data.Length];
        BinaryPrimitives.WriteUInt32BigEndian(chunk.AsSpan(0, 4), (uint)data.Length);
        Encoding.ASCII.GetBytes(type, chunk.AsSpan(4, 4));
        data.CopyTo(chunk, 8);
        return chunk;
    }

    [Fact]
    public void MED95_ConcentratedSkinPatchOnSolidWhite_IsNotBypassedBySolidOrBimodalGuard()
    {
        var rgba = new byte[64 * 64 * 4];
        // Fill 100% pure white background (low entropy, pure solid tile candidate)
        Array.Fill(rgba, (byte)255);
        // Paint a concentrated 9x9 realistic smooth skin patch (~1.97% total area, >35% inside 16x16 peak cell)
        for (int y = 24; y < 33; y++)
        {
            for (int x = 24; x < 33; x++)
            {
                int off = (y * 64 + x) * 4;
                rgba[off] = 224;
                rgba[off + 1] = 172;
                rgba[off + 2] = 138;
                rgba[off + 3] = 255;
            }
        }

        var engine = new PixelHeuristicsEngine();
        var verdict = engine.AnalyzeRgba64x64(rgba, 50.0);
        Assert.NotEqual(PixelVerdictAction.Allow, verdict.Action);
    }

    [Fact]
    public void MED96_MayBeAnimatedContainer_FindsAcTLAfterLargeIccpChunk_AndRejectsStaticPng()
    {
        byte[] sig = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        byte[] ihdr = MakePngChunk("IHDR", new byte[13]);
        byte[] largeIccp = MakePngChunk("iCCP", new byte[512]);
        byte[] actl = MakePngChunk("acTL", [0, 0, 0, 2, 0, 0, 0, 0]);
        byte[] idat = MakePngChunk("IDAT", new byte[32]);
        byte[] iend = MakePngChunk("IEND", []);

        byte[] apng = [.. sig, .. ihdr, .. largeIccp, .. actl, .. idat, .. iend];
        byte[] staticPng = [.. sig, .. ihdr, .. largeIccp, .. idat, .. iend];

        Assert.True(PixelHeuristicsEngine.IsPotentiallyAnimatedHeader(apng));
        Assert.False(PixelHeuristicsEngine.IsPotentiallyAnimatedHeader(staticPng));

        // Spoofed "acTL" bytes inside IDAT must NOT trigger animated detection
        byte[] spoofInIdat = [.. sig, .. ihdr, .. MakePngChunk("IDAT", Encoding.ASCII.GetBytes("xxxxacTLxxxx")), .. iend];
        Assert.False(PixelHeuristicsEngine.IsPotentiallyAnimatedHeader(spoofInIdat));
    }

    [Theory]
    [InlineData(SKEncodedOrigin.TopLeft)]
    [InlineData(SKEncodedOrigin.TopRight)]
    [InlineData(SKEncodedOrigin.BottomRight)]
    [InlineData(SKEncodedOrigin.BottomLeft)]
    [InlineData(SKEncodedOrigin.LeftTop)]
    [InlineData(SKEncodedOrigin.RightTop)]
    [InlineData(SKEncodedOrigin.RightBottom)]
    [InlineData(SKEncodedOrigin.LeftBottom)]
    public void MED97_ApplyExifOrientation_AllEightOrigins_ProduceValidBitmapAndCorrectCorner(SKEncodedOrigin origin)
    {
        using var src = new SKBitmap(new SKImageInfo(8, 8, SKColorType.Rgba8888, SKAlphaType.Unpremul));
        src.Erase(SKColors.Black);
        src.SetPixel(0, 0, SKColors.Red); // Top-left marker pixel

        using var oriented = PixelHeuristicsEngine.ApplyExifOrientation(src, origin, out bool owns);
        Assert.Equal(8, oriented.Width);
        Assert.Equal(8, oriented.Height);
        if (origin is SKEncodedOrigin.TopLeft or SKEncodedOrigin.Default)
            Assert.False(owns);
        else
            Assert.True(owns);

        var (ex, ey) = origin switch
        {
            SKEncodedOrigin.TopLeft => (0, 0),
            SKEncodedOrigin.TopRight => (7, 0),
            SKEncodedOrigin.BottomRight => (7, 7),
            SKEncodedOrigin.BottomLeft => (0, 7),
            SKEncodedOrigin.LeftTop => (0, 0),
            SKEncodedOrigin.RightTop => (7, 0),
            SKEncodedOrigin.RightBottom => (7, 7),
            SKEncodedOrigin.LeftBottom => (0, 7),
            _ => (0, 0)
        };
        var p = oriented.GetPixel(ex, ey);
        Assert.Equal((byte)255, p.Red);
        Assert.Equal((byte)0, p.Blue);
    }
}
