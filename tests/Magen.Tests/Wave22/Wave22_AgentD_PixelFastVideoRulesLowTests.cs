namespace Magen.Tests.Wave22;

using Magen.Inspect;
using Xunit;

/// <summary>
/// Wave 22 Agent D regression suite (SCR-20261226-22): LOW-41..43, LOW-45 &amp; INFO-10.
/// </summary>
public sealed class Wave22_AgentD_PixelFastVideoRulesLowTests
{
    [Fact]
    public void Low42_BuildUniformAnimatedFrameIndices_UsesExactInteriorSlotBudget()
    {
        Span<int> indices = stackalloc int[6];
        int count = PixelHeuristicsEngine.BuildUniformAnimatedFrameIndices(100, indices);
        Assert.Equal(6, count);
        Assert.Equal(0, indices[0]);
        Assert.Equal(1, indices[1]);
        Assert.Equal(99, indices[2]);
        // Ensure all indices are distinct and within [0, 99]
        var seen = new HashSet<int>();
        for (int i = 0; i < count; i++)
        {
            Assert.InRange(indices[i], 0, 99);
            Assert.True(seen.Add(indices[i]));
        }
    }

    [Fact]
    public void Low43_ComputeAcPhash64_FlatUniformFrameReturnsZero()
    {
        Span<float> flat = stackalloc float[64];
        flat.Fill(128.0f);
        Assert.Equal(0UL, FastVideoFrameScanner.ComputeAcPhash64(flat));

        Span<float> tinyRipple = stackalloc float[64];
        for (int i = 0; i < 64; i++)
            tinyRipple[i] = 128.0f + ((i & 1) == 0 ? 0.001f : -0.001f);
        Assert.Equal(0UL, FastVideoFrameScanner.ComputeAcPhash64(tinyRipple));
    }

    [Fact]
    public void Low45_VisionRulesEngine_FailsClosedOnNaNAndHonorsBackground()
    {
        var nanH = new PixelHeuristicsEngine.PixelHeuristicResult(
            SkinPercent: double.NaN, LargestBlobPercent: 0, AnomalyPercent: 0, Escalate: false);
        Assert.Equal(VisionRulesEngine.Verdict.Block, VisionRulesEngine.Combine(in nanH, VisionRulesEngine.VisionLabel.Face));

        var bgH = new PixelHeuristicsEngine.PixelHeuristicResult(
            SkinPercent: 30.0, LargestBlobPercent: 0, AnomalyPercent: 0, Escalate: false);
        Assert.Equal(VisionRulesEngine.Verdict.Allow, VisionRulesEngine.Combine(in bgH, VisionRulesEngine.VisionLabel.Background));
    }

    [Fact]
    public void Info10_Low41_PixelHeuristicsEngine_SourceContracts()
    {
        var src = File.ReadAllText(Path.Combine(FindRepoRoot(), "src", "Magen.Inspect", "PixelHeuristicsEngine.cs"));
        Assert.Contains("intEl.TryGetInt32(out var exactIdx)", src, StringComparison.Ordinal);
        Assert.Contains("gbDark", src, StringComparison.Ordinal);
        Assert.Contains("gbBright", src, StringComparison.Ordinal);
        Assert.Contains("int interiorSlots = maxSamples - 3;", src, StringComparison.Ordinal);
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !Directory.Exists(Path.Combine(dir.FullName, "src")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }
}
