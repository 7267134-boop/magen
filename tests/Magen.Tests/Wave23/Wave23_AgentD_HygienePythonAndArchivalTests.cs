using System.IO;
using Xunit;

namespace Magen.Tests.Wave23;

/// <summary>
/// SCR-20261226-23 — Wave 23 Agent D regression guards:
/// LOW-64 (no silent return in Wave25, v7.0/YOLO in Wave35/38),
/// LOW-65 (no os._exit(0) in 5 training scripts, clean Caltech-256 human sets, CJK min len 1, O(N) pigeonhole clustering),
/// LOW-66 (archival remarks on v3.4/v3.5 classes + active Node.js 24 documentation in windows-ci).
/// </summary>
public sealed class Wave23_AgentD_HygienePythonAndArchivalTests
{
    private static readonly string RepoRoot = FindRepoRoot();

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "src", "Magen.sln")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate repo root containing src/Magen.sln.");
    }

    [Theory]
    [InlineData("tools/train_vision_v5_targeted.py")]
    [InlineData("tools/vision_v5_cpu_extract_shards.py")]
    [InlineData("tools/vision_v5_cpu_quantize_and_qa.py")]
    [InlineData("tools/vision_v5_cpu_train_balanced.py")]
    [InlineData("tools/vision_v5_cpu_train_head.py")]
    public void TrainingScripts_DoNotCallOsExit(string relPath)
    {
        string py = File.ReadAllText(Path.Combine(RepoRoot, relPath));
        Assert.DoesNotContain("os._exit(", py);
    }

    [Fact]
    public void PythonCorporaDictionaryAndAnnotator_EnforceWave23Fixes()
    {
        string corpora = File.ReadAllText(Path.Combine(RepoRoot, "training", "vision", "v5_cpu", "extract_diagnosed_corpora.py"));
        string dictPy = File.ReadAllText(Path.Combine(RepoRoot, "tools", "compile_dictionary.py"));
        string storePy = File.ReadAllText(Path.Combine(RepoRoot, "magen_annotator", "dataset_store_v4_2.py"));

        Assert.DoesNotContain("\"026.cake\"", corpora);
        Assert.DoesNotContain("\"014.blimp\"", corpora);
        Assert.Contains("min_len = 1 if script == SCRIPT_CJK else 2", dictPy);
        Assert.Contains("band_specs =", storePy);
        Assert.Contains("executemany", storePy);
    }

    [Fact]
    public void ArchivalEnginesAndNodeStep_AreExplicitlyDocumented()
    {
        Assert.Contains("Superseded legacy v3.4 archival engine", File.ReadAllText(Path.Combine(RepoRoot, "src", "Magen.AI.Worker", "MagenV34CanonicalTextEngine.cs")));
        Assert.Contains("Superseded legacy v3.4 archival validator", File.ReadAllText(Path.Combine(RepoRoot, "src", "Magen.AI.Worker", "MagenV34ManifestValidator.cs")));
        Assert.Contains("Superseded legacy v3.4 archival reader", File.ReadAllText(Path.Combine(RepoRoot, "src", "Magen.AI.Worker", "MagenV34MdicV32Reader.cs")));
        Assert.Contains("Superseded legacy v3.5 archival decoder", File.ReadAllText(Path.Combine(RepoRoot, "src", "Magen.AI.Worker", "MagenV35CanonicalMediaDecoder.cs")));
        Assert.Contains("ACTIVE production YOLO-1C ROI person-gate engine", File.ReadAllText(Path.Combine(RepoRoot, "src", "Magen.AI.Worker", "MagenV34YoloAndMediaEngine.cs")));
        Assert.Contains("required by Wave09 V8 contract tests", File.ReadAllText(Path.Combine(RepoRoot, ".github", "workflows", "magen-windows-ci.yml")));
    }
}
