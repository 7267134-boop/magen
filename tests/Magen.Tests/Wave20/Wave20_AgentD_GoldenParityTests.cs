using System.IO;
using System.Text.Json;
using Xunit;

namespace Magen.Tests.Wave20;

/// <summary>
/// Wave 20 Agent D (SCR-20261226-20): Validates golden_parity JSON artifacts directly in C# xUnit CI.
/// Covers MED-140.
/// </summary>
public sealed class Wave20_AgentD_GoldenParityTests
{
    private static string RepoRoot()
    {
        var dir = AppContext.BaseDirectory;
        while (!string.IsNullOrEmpty(dir))
        {
            if (File.Exists(Path.Combine(dir, "src", "Magen.sln")))
                return dir;
            dir = Directory.GetParent(dir)?.FullName;
        }
        throw new DirectoryNotFoundException("Could not locate Magen repo root.");
    }

    [Fact]
    public void MED140_GoldenParityVisionV47_ProbabilitySimplexAndSensitiveMassValid()
    {
        var path = Path.Combine(RepoRoot(), "golden_parity", "golden_parity_vision_v47.json");
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        Assert.Equal(JsonValueKind.Array, doc.RootElement.ValueKind);
        Assert.Equal(8, doc.RootElement.GetArrayLength());

        foreach (var item in doc.RootElement.EnumerateArray())
        {
            var probs = item.GetProperty("python_probs");
            Assert.Equal(8, probs.GetArrayLength());
            double sum = 0.0;
            double sens = 0.0;
            int idx = 0;
            foreach (var p in probs.EnumerateArray())
            {
                double v = p.GetDouble();
                Assert.True(double.IsFinite(v) && v >= 0.0 && v <= 1.0);
                sum += v;
                if (idx >= 5) sens += v;
                idx++;
            }
            Assert.InRange(sum, 0.999, 1.001);
            double expectedSens = item.GetProperty("python_sens_prob").GetDouble();
            Assert.InRange(Math.Abs(sens - expectedSens), 0.0, 0.002);
        }
    }

    [Fact]
    public void MED140_GoldenParityMetaAndTextJsonFiles_ParseCleanlyAndAreNonEmpty()
    {
        var metaPath = Path.Combine(RepoRoot(), "golden_parity", "golden_parity_meta_v36.json");
        var textPath = Path.Combine(RepoRoot(), "golden_parity", "golden_parity_text_v34.json");
        using var metaDoc = JsonDocument.Parse(File.ReadAllText(metaPath));
        using var textDoc = JsonDocument.Parse(File.ReadAllText(textPath));
        Assert.True(metaDoc.RootElement.ValueKind is JsonValueKind.Array or JsonValueKind.Object);
        Assert.True(textDoc.RootElement.ValueKind is JsonValueKind.Array or JsonValueKind.Object);
        Assert.True(new FileInfo(metaPath).Length > 100);
        Assert.True(new FileInfo(textPath).Length > 100);
    }
}
