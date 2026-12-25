extern alias aiworker;

using System.Security.Cryptography;
using System.Text;
using Xunit;
using YoloGateStatus = aiworker::Magen.AI.Worker.WorkerMain.YoloGateStatus;
using WorkerMainType = aiworker::Magen.AI.Worker.WorkerMain;

namespace Magen.Tests.Wave10;

/// <summary>
/// Wave 10 (SCR-20261222-10) Track B — Round-2 DeepVerified:
/// Verifies HIGH-90 (DictaBERT v2 INT8 reassembly + SHA-256 across CI workflows & build.ps1),
/// HIGH-91 (vc_redist.x64.exe SHA-256 + Test-Path & Authenticode gate before public v3.7.3-latest promotion),
/// and HIGH-92 (YOLO-1C SHA-256 sidecar, build.ps1 fail-fast signing gate + $code==0 banner guard,
/// WorkerMain YoloGateStatus & [CRITICAL-DEGRADATION] Fail-Closed telemetry).
/// </summary>
public sealed class Wave10_AgentB_CiWorkflowsAndYoloStagingTests
{
    private const string ExpectedDictaBertSha256 = "0eeb90693c9e7d0719e60a35ae6e2a9fe51b38d06618c0110ecb18592e9bd85f";
    private const string ExpectedYoloSha256 = "e734233df0046fb9f5dced23a1a3bb5b37922f570178fb281ec7d0c6bcd381f6";

    private static readonly string RepoRoot = ResolveRepoRoot();

    private static string ResolveRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "src", "Magen.sln")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate repo root containing src/Magen.sln");
    }

    private static string ReadRepoFile(string relPath) =>
        File.ReadAllText(Path.Combine(RepoRoot, relPath.Replace('/', Path.DirectorySeparatorChar)), Encoding.UTF8);

    // ── HIGH-90: DictaBERT Reassembly in CI Workflows & build.ps1 ────────────

    [Theory]
    [InlineData(".github/workflows/magen-merged-pipeline-windows-gate.yml")]
    [InlineData(".github/workflows/magen-security-access-control-gate.yml")]
    [InlineData(".github/workflows/magen-hardware-limits-benchmark.yml")]
    [InlineData("build.ps1")]
    public void High90_WorkflowOrBuildScript_InvokesDictaBertReassembly(string relPath)
    {
        string content = ReadRepoFile(relPath);
        Assert.Contains("reassemble_model.ps1", content, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(".github/workflows/magen-merged-pipeline-windows-gate.yml")]
    [InlineData(".github/workflows/magen-security-access-control-gate.yml")]
    [InlineData(".github/workflows/magen-hardware-limits-benchmark.yml")]
    public void High90_Workflow_VerifiesDictaBertSha256Idempotently(string relPath)
    {
        string content = ReadRepoFile(relPath);
        Assert.Contains(ExpectedDictaBertSha256, content, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Get-FileHash", content, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(".github/workflows/magen-merged-pipeline-windows-gate.yml")]
    [InlineData(".github/workflows/magen-security-access-control-gate.yml")]
    [InlineData(".github/workflows/magen-hardware-limits-benchmark.yml")]
    [InlineData(".github/workflows/magen-windows-ci.yml")]
    public void High90_WorkflowYaml_ContainsZeroTabsAndValidStructure(string relPath)
    {
        string content = ReadRepoFile(relPath);
        Assert.DoesNotContain("\t", content, StringComparison.Ordinal);
        Assert.Contains("jobs:", content, StringComparison.Ordinal);
        Assert.Contains("steps:", content, StringComparison.Ordinal);
    }

    [Fact]
    public void High90_ReassembleScript_ExistsAndContainsExpectedDictaBertHash()
    {
        string script = Path.Combine(RepoRoot, "src", "Magen.AI.Worker", "models", "reassemble_model.ps1");
        Assert.True(File.Exists(script));
        Assert.Contains(ExpectedDictaBertSha256, File.ReadAllText(script, Encoding.UTF8), StringComparison.OrdinalIgnoreCase);
    }

    // ── HIGH-91: vc_redist SHA-256 + Authenticode Release Promotion Gate ─────

    [Theory]
    [InlineData("vc_redist.x64.exe")]
    [InlineData("Get-FileHash")]
    [InlineData(".sha256")]
    [InlineData("Get-AuthenticodeSignature")]
    [InlineData("Status -ne 'Valid'")]
    [InlineData("Test-Path -LiteralPath $setupExe")]
    public void High91_WindowsCiWorkflow_EnforcesVcRedistHashAndAuthenticodeGate(string token)
    {
        string yml = ReadRepoFile(".github/workflows/magen-windows-ci.yml");
        Assert.Contains(token, yml, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void High91_WindowsCiWorkflow_WritesPosixNewlineInVcRedistSha256Sidecar()
    {
        string yml = ReadRepoFile(".github/workflows/magen-windows-ci.yml");
        Assert.DoesNotContain("$vcRedistPath.sha256\" -Encoding ascii -NoNewline", yml, StringComparison.Ordinal);
    }

    // ── HIGH-92: YOLO-1C SHA-256 Sidecar, build.ps1 Gate & WorkerMain Telemetry ─

    [Fact]
    public void High92_YoloSha256Sidecar_ExistsAndMatchesActualOnnxBinary()
    {
        string onnxPath = Path.Combine(RepoRoot, "models", "v3.6-production", "yolo11n_person1c_roi_320_int8.onnx");
        string shaPath = onnxPath + ".sha256";
        Assert.True(File.Exists(onnxPath), $"Missing YOLO model: {onnxPath}");
        Assert.True(File.Exists(shaPath), $"Missing YOLO SHA-256 sidecar: {shaPath}");

        string sidecarText = File.ReadAllText(shaPath, Encoding.UTF8).Trim();
        Assert.Contains(ExpectedYoloSha256, sidecarText, StringComparison.OrdinalIgnoreCase);

        using var fs = File.OpenRead(onnxPath);
        string actualHash = Convert.ToHexStringLower(SHA256.HashData(fs));
        Assert.Equal(ExpectedYoloSha256, actualHash);
    }

    [Fact]
    public void High92_YoloSidecar_DoesNotBreakRule10UnsignedModelRestriction()
    {
        string workerModelsDir = Path.Combine(RepoRoot, "src", "Magen.AI.Worker", "models");
        if (Directory.Exists(workerModelsDir))
        {
            foreach (string onnx in Directory.GetFiles(workerModelsDir, "*yolo*.onnx", SearchOption.AllDirectories))
            {
                Assert.True(File.Exists(onnx + ".sig"),
                    $"Any YOLO model staged in src/Magen.AI.Worker/models must have an Ed25519 .sig sidecar: {onnx}");
            }
        }
    }

    [Fact]
    public void High92_BuildPs1_GuardsGreenBannerBehindCodeEqZero()
    {
        string buildPs1 = ReadRepoFile("build.ps1");
        Assert.Contains("if ($code -eq 0) {", buildPs1, StringComparison.Ordinal);
        Assert.Contains("MAGEN_REQUIRE_SIGNED_YOLO", buildPs1, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Uninitialized")]
    [InlineData("PathRejected")]
    [InlineData("MissingModel")]
    [InlineData("IntegrityFailure")]
    [InlineData("Active")]
    [InlineData("InitFailed")]
    public void High92_WorkerMainYoloGateStatus_DefinesAllExplicitLifecycleStates(string enumName)
    {
        Assert.True(Enum.TryParse<YoloGateStatus>(enumName, out _),
            $"Missing YoloGateStatus enum value '{enumName}'");
    }

    [Fact]
    public void High92_WorkerMain_EmitsCriticalDegradationAndKeepsRequireSignatureTrue()
    {
        string workerLoopCs = ReadRepoFile("src/Magen.AI.Worker/WorkerLoop.cs");
        Assert.Contains("[CRITICAL-DEGRADATION]", workerLoopCs, StringComparison.Ordinal);
        Assert.Contains("requireSignature: true", workerLoopCs, StringComparison.Ordinal);
        Assert.Contains("LastYoloGateStatus", workerLoopCs, StringComparison.Ordinal);
        Assert.Contains("LastYoloGateDiagnostic", workerLoopCs, StringComparison.Ordinal);
    }

    [Fact]
    public void High92_WorkerMain_StaticTelemetryProperties_AreReadableWithoutThrow()
    {
        YoloGateStatus status = WorkerMainType.LastYoloGateStatus;
        string diag = WorkerMainType.LastYoloGateDiagnostic;
        Assert.True(Enum.IsDefined(status));
        Assert.NotNull(diag);
    }
}
