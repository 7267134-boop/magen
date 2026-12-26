using System.IO;
using Xunit;

namespace Magen.Tests.Wave23;

/// <summary>
/// SCR-20261226-23 — Wave 23 Agent C regression guards:
/// LOW-58 (DictaBERT 24/24 + SHA-256 across all CI workflows + Nightly 24/24 summary),
/// LOW-59 (reassemble_v2.ps1 canonical runtime output), LOW-61 (64-core bit-shift + -Execute doc),
/// LOW-62 (Check-MagenInstalled FAIL on missing Root CA + .sig/.pub checks),
/// LOW-63 (pinned Python deps in Vision workflow), INFO-11 (3.7.3 manifests/banners), INFO-12 (CSRF note).
/// </summary>
public sealed class Wave23_AgentC_CiScriptsAndManifestsTests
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
    [InlineData(".github/workflows/magen-nightly-soak-and-packaging.yml")]
    [InlineData(".github/workflows/magen-parallel-edge-matrix.yml")]
    [InlineData(".github/workflows/magen-vision-text-media-gate.yml")]
    [InlineData(".github/workflows/magen-windows-os-matrix.yml")]
    public void Workflows_Verify24DictaBertChunksSizeAndSha256(string relPath)
    {
        string yml = File.ReadAllText(Path.Combine(RepoRoot, relPath));
        Assert.Contains("if ($parts.Count -ne 24)", yml);
        Assert.Contains("165346425", yml);
        Assert.Contains("0eeb90693c9e7d0719e60a35ae6e2a9fe51b38d06618c0110ecb18592e9bd85f", yml);
        Assert.DoesNotContain("23/23 Publish Staging", yml);
    }

    [Fact]
    public void VisionWorkflow_PinsPythonDependencies()
    {
        string yml = File.ReadAllText(Path.Combine(RepoRoot, ".github", "workflows", "magen-vision-v5-eval-and-calibration.yml"));
        Assert.Contains("onnxruntime==", yml);
        Assert.Contains("numpy==", yml);
        Assert.Contains("pytest==", yml);
        Assert.Contains("cryptography==", yml);
    }

    [Fact]
    public void ScriptsAndReassembler_EnforceWave23Fixes()
    {
        string reasm = File.ReadAllText(Path.Combine(RepoRoot, "models-chunks", "dictabert", "reassemble_v2.ps1"));
        string hw = File.ReadAllText(Path.Combine(RepoRoot, "scripts", "Measure-MagenHardwareLimits.ps1"));
        string clean = File.ReadAllText(Path.Combine(RepoRoot, "scripts", "Clean-DriveHygiene.ps1"));
        string check = File.ReadAllText(Path.Combine(RepoRoot, "installer", "Check-MagenInstalled.ps1"));
        string readme = File.ReadAllText(Path.Combine(RepoRoot, "installer", "README-Sandbox-HE.md"));

        Assert.Contains(@"src\Magen.AI.Worker\models\text_dictabert_int8.onnx", reasm);
        Assert.Contains("if ($effectiveCores -ge 64)", hw);
        Assert.DoesNotContain("-ConfirmDelete", clean);
        Assert.Contains("Add-Check 'TLS' 'RootCA' 'FAIL'", check);
        Assert.Contains(@"models\magen-dict-signing.pub", check);
        Assert.Contains(@"models\magen-vision-v7.0-ultra-int8-fast.onnx.sig", check);
        Assert.Contains("X-Magen-Token", readme);
        Assert.Contains("401 Unauthorized", readme);
    }

    [Theory]
    [InlineData("src/Magen.Core/app.manifest")]
    [InlineData("src/Magen.Watchdog/app.manifest")]
    [InlineData("src/Magen.AI.Worker/app.manifest")]
    [InlineData("src/Magen.App/app.manifest")]
    [InlineData("tools/Magen.AdminQA/app.manifest")]
    public void AppManifests_ReportVersion3730(string relPath)
    {
        string xml = File.ReadAllText(Path.Combine(RepoRoot, relPath));
        Assert.Contains("version=\"3.7.3.0\"", xml);
        Assert.DoesNotContain("version=\"2.6.2.0\"", xml);
    }

    [Fact]
    public void BuildAndBootstrap_ReportVersion373()
    {
        string buildPs = File.ReadAllText(Path.Combine(RepoRoot, "build.ps1"));
        string bootPs = File.ReadAllText(Path.Combine(RepoRoot, "scripts", "Bootstrap-Magen.ps1"));
        string props = File.ReadAllText(Path.Combine(RepoRoot, "src", "Directory.Build.props"));
        Assert.Contains("Magen 3.7.3 Unified", buildPs);
        Assert.Contains("Magen 3.7.3 Unified", bootPs);
        Assert.DoesNotContain("Magen 2.6.2", props);
    }
}
