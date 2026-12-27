namespace Magen.Tests.Wave22;

using Magen.Inspect;
using Xunit;

/// <summary>
/// Wave 22 Agent C regression suite (SCR-20261226-22): LOW-40 &amp; LOW-44 (Text/DOM &amp; VideoStreamExtractor).
/// </summary>
public sealed class Wave22_AgentC_InspectTextAndVideoLowTests
{
    [Fact]
    public void Low40_BinaryDictionary_ClearsPayloadBufAndUsesCaseInsensitiveGrouping()
    {
        var src = File.ReadAllText(Path.Combine(FindRepoRoot(), "src", "Magen.Inspect", "BinaryDictionary.cs"));
        Assert.Contains("ArrayPool<byte>.Shared.Return(payloadBuf, clearArray: true);", src, StringComparison.Ordinal);
        Assert.Contains(".GroupBy(e => e.Term, StringComparer.OrdinalIgnoreCase)", src, StringComparison.Ordinal);
    }

    [Fact]
    public void Low40_DualScoringEngine_UsesChecked2xLigatureBuffer()
    {
        var src = File.ReadAllText(Path.Combine(FindRepoRoot(), "src", "Magen.Inspect", "DualScoringEngine.cs"));
        Assert.Contains("checked(negLenRaw * 2 + 64)", src, StringComparison.Ordinal);
    }

    [Fact]
    public void Low40_DomTreeSurgicalFilter_InjectsStyleAfterDoctype()
    {
        var src = File.ReadAllText(Path.Combine(FindRepoRoot(), "src", "Magen.Inspect", "DomTreeSurgicalFilter.cs"));
        Assert.Contains("html.IndexOf(\"<!doctype\"", src, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Low44_VideoStreamExtractor_RejectsOversizedExtradataInsteadOfSilentTruncation()
    {
        var oversized = new byte[5000];
        var bitstream = new byte[] { 0, 0, 0, 1, 0x65, 0x88, 0x84, 0x00 };
        bool ok = VideoStreamExtractor.TryExtractCompressedKeyframePacket(
            bitstream, oversized, codecTag: 1, out _, out _);
        Assert.False(ok);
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
