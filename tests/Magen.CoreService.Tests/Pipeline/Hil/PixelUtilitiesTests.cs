namespace Magen.CoreService.Tests.Pipeline.Hil;

using System;
using Xunit;
using Magen.CoreService.Pipeline.Hil;

public class PixelUtilitiesTests
{
    [Fact]
    public void ConvertToGreyscale_CalculatesCorrectBt601Luminance_WithIntegerMath()
    {
        // Arrange
        // Given RGB pixel: Red=255, Green=128, Blue=64, Alpha=255
        byte[] rgba = new byte[] { 255, 128, 64, 255 }; 
        byte[] outputGrey = new byte[1];

        // Act
        PixelUtilities.ConvertToGreyscale(rgba, 1, 1, 4, outputGrey);

        // Assert
        // BT.601 formal float match: 0.299 * 255 + 0.587 * 128 + 0.114 * 64 = 76.245 + 75.136 + 7.296 = 158.677
        // New SIMD Integer approx: (255 * 299 + 128 * 587 + 64 * 114) / 1000 = (76245 + 75136 + 7296) / 1000 = 158.677
        // The cast to byte truncates it to 158.
        Assert.Equal((byte)158, outputGrey[0]);
    }
}
