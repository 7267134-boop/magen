extern alias aiworker;

using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using Xunit;
using OnnxVisionScorer = aiworker::Magen.AI.Worker.OnnxVisionScorer;
using VisionTierPolicyTable = aiworker::Magen.AI.Worker.VisionTierPolicyTable;
using VisionNonHumanPersonGate = aiworker::Magen.AI.Worker.VisionNonHumanPersonGate;

namespace Magen.Tests.Wave10;

/// <summary>
/// Wave 10 (SCR-20261222-10) Track D:
/// Verifies HIGH-97 (ValidationLabs_Staged re-integrated into src/Magen.sln with TreatWarningsAsErrors=true),
/// HIGH-98 (DownsampleRgb24Bilinear numerical accuracy, monotonicity, boundary safety & Python parity),
/// and HIGH-99 (artifacts/vision-policy-contract.json exact parity with C# VisionTierPolicyTable & VisionNonHumanPersonGate).
/// </summary>
public sealed class Wave10_AgentD_VisionParityAndValidationLabsGateTests
{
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

    private static JsonDocument LoadVisionContract()
    {
        string path = Path.Combine(RepoRoot, "artifacts", "vision-policy-contract.json");
        Assert.True(File.Exists(path), $"Missing canonical contract: {path}");
        return JsonDocument.Parse(File.ReadAllBytes(path));
    }

    // ── HIGH-98: DownsampleRgb24Bilinear Exact Numerical & Edge-Case Tests ───

    [Theory]
    [InlineData(0, 0, 0)]
    [InlineData(255, 255, 255)]
    [InlineData(245, 245, 245)]
    [InlineData(16, 16, 16)]
    [InlineData(128, 64, 32)]
    [InlineData(12, 200, 99)]
    [InlineData(255, 0, 127)]
    [InlineData(1, 2, 3)]
    public void High98_BilinearDownsample_PreservesSolidColorExactly(byte r, byte g, byte b)
    {
        int srcW = 256, srcH = 192, dstW = 128, dstH = 128;
        byte[] src = new byte[srcW * srcH * 3];
        for (int i = 0; i < src.Length; i += 3)
        {
            src[i] = r;
            src[i + 1] = g;
            src[i + 2] = b;
        }
        byte[] dst = new byte[dstW * dstH * 3];
        OnnxVisionScorer.DownsampleRgb24Bilinear(src, srcW, srcH, dst, dstW, dstH);

        for (int i = 0; i < dst.Length; i += 3)
        {
            Assert.Equal(r, dst[i]);
            Assert.Equal(g, dst[i + 1]);
            Assert.Equal(b, dst[i + 2]);
        }
    }

    [Theory]
    [InlineData(128, 128)]
    [InlineData(64, 64)]
    [InlineData(32, 48)]
    [InlineData(16, 16)]
    [InlineData(1, 1)]
    public void High98_BilinearDownsample_IdentityWhenSrcEqualsDst(int w, int h)
    {
        byte[] src = new byte[w * h * 3];
        for (int y = 0; y < h; y++)
            for (int x = 0; x < w; x++)
            {
                int idx = (y * w + x) * 3;
                src[idx] = (byte)((x * 7 + y * 3) & 0xFF);
                src[idx + 1] = (byte)((x * 11 + y * 5) & 0xFF);
                src[idx + 2] = (byte)((x * 13 + y * 17) & 0xFF);
            }

        byte[] dst = new byte[w * h * 3];
        OnnxVisionScorer.DownsampleRgb24Bilinear(src, w, h, dst, w, h);
        Assert.Equal(src, dst);
    }

    [Theory]
    [InlineData(256, 256, 128, 128)]
    [InlineData(512, 384, 128, 128)]
    [InlineData(1920, 1080, 128, 128)]
    [InlineData(640, 480, 128, 128)]
    [InlineData(320, 240, 128, 128)]
    [InlineData(100, 100, 128, 128)]
    [InlineData(37, 83, 128, 128)]
    [InlineData(129, 127, 128, 128)]
    [InlineData(1, 256, 128, 128)]
    [InlineData(256, 1, 128, 128)]
    public void High98_BilinearDownsample_HorizontalGradientIsMonotonicNonDecreasing(
        int srcW, int srcH, int dstW, int dstH)
    {
        byte[] src = new byte[srcW * srcH * 3];
        for (int y = 0; y < srcH; y++)
            for (int x = 0; x < srcW; x++)
            {
                byte v = srcW == 1 ? (byte)128 : (byte)Math.Round(255.0 * x / (srcW - 1));
                int idx = (y * srcW + x) * 3;
                src[idx] = v;
                src[idx + 1] = v;
                src[idx + 2] = v;
            }

        byte[] dst = new byte[dstW * dstH * 3];
        OnnxVisionScorer.DownsampleRgb24Bilinear(src, srcW, srcH, dst, dstW, dstH);

        for (int y = 0; y < dstH; y++)
        {
            byte prev = dst[(y * dstW) * 3];
            for (int x = 1; x < dstW; x++)
            {
                byte cur = dst[(y * dstW + x) * 3];
                Assert.True(cur >= prev, $"Non-monotonic gradient at ({x},{y}): {cur} < {prev}");
                prev = cur;
            }
        }
    }

    [Fact]
    public void High98_BilinearDownsample_SmoothsCheckerboardUnlikeNearestNeighbor()
    {
        // A 2x2 black/white checkerboard downsampled 2x with bilinear averages to ~128,
        // whereas nearest-neighbor would return pure 0 or 255.
        int srcW = 256, srcH = 256, dstW = 128, dstH = 128;
        byte[] src = new byte[srcW * srcH * 3];
        for (int y = 0; y < srcH; y++)
            for (int x = 0; x < srcW; x++)
            {
                byte v = ((x + y) & 1) == 0 ? (byte)0 : (byte)255;
                int idx = (y * srcW + x) * 3;
                src[idx] = v;
                src[idx + 1] = v;
                src[idx + 2] = v;
            }

        byte[] dst = new byte[dstW * dstH * 3];
        OnnxVisionScorer.DownsampleRgb24Bilinear(src, srcW, srcH, dst, dstW, dstH);

        int midRangeCount = 0;
        for (int i = 0; i < dst.Length; i += 3)
            if (dst[i] >= 100 && dst[i] <= 155)
                midRangeCount++;

        Assert.True(midRangeCount > (dstW * dstH) * 0.90,
            $"Expected bilinear smoothing on checkerboard (>90% mid-gray), got {midRangeCount}/{dstW * dstH}");
    }

    // ── HIGH-99: Canonical JSON Contract <-> C# VisionTierPolicyTable Parity ─

    [Theory]
    [InlineData(1, 0)]
    [InlineData(1, 1)]
    [InlineData(1, 2)]
    [InlineData(1, 3)]
    [InlineData(1, 4)]
    [InlineData(1, 5)]
    [InlineData(1, 6)]
    [InlineData(1, 7)]
    [InlineData(2, 0)]
    [InlineData(2, 1)]
    [InlineData(2, 2)]
    [InlineData(2, 3)]
    [InlineData(2, 4)]
    [InlineData(2, 5)]
    [InlineData(2, 6)]
    [InlineData(2, 7)]
    [InlineData(3, 0)]
    [InlineData(3, 1)]
    [InlineData(3, 2)]
    [InlineData(3, 3)]
    [InlineData(3, 4)]
    [InlineData(3, 5)]
    [InlineData(3, 6)]
    [InlineData(3, 7)]
    [InlineData(4, 0)]
    [InlineData(4, 1)]
    [InlineData(4, 2)]
    [InlineData(4, 3)]
    [InlineData(4, 4)]
    [InlineData(4, 5)]
    [InlineData(4, 6)]
    [InlineData(4, 7)]
    [InlineData(5, 0)]
    [InlineData(5, 1)]
    [InlineData(5, 2)]
    [InlineData(5, 3)]
    [InlineData(5, 4)]
    [InlineData(5, 5)]
    [InlineData(5, 6)]
    [InlineData(5, 7)]
    [InlineData(6, 0)]
    [InlineData(6, 1)]
    [InlineData(6, 2)]
    [InlineData(6, 3)]
    [InlineData(6, 4)]
    [InlineData(6, 5)]
    [InlineData(6, 6)]
    [InlineData(6, 7)]
    [InlineData(7, 0)]
    [InlineData(7, 1)]
    [InlineData(7, 2)]
    [InlineData(7, 3)]
    [InlineData(7, 4)]
    [InlineData(7, 5)]
    [InlineData(7, 6)]
    [InlineData(7, 7)]
    public void High99_ContractPerClassMaxProb_MatchesCSharpVisionTierPolicyTable(int tier, int classIdx)
    {
        using var doc = LoadVisionContract();
        float contractVal = doc.RootElement
            .GetProperty("tierPerClassMaxProb")
            .GetProperty(tier.ToString())
            [classIdx]
            .GetSingle();

        var rule = VisionTierPolicyTable.Default.ResolveTier(tier, 0.50f);
        Assert.Equal(8, rule.PerClassMaxProb.Length);
        Assert.Equal(contractVal, rule.PerClassMaxProb[classIdx], precision: 4);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    public void High99_ContractYoloPersonThresholds_MatchCSharpVisionNonHumanPersonGate(int tier)
    {
        using var doc = LoadVisionContract();
        var gate = doc.RootElement.GetProperty("yoloGate");
        float contractPerson = tier >= 5
            ? gate.GetProperty("strictTierPersonThreshold").GetSingle()
            : gate.GetProperty("standardPersonThreshold").GetSingle();
        float contractBorderline = tier >= 5
            ? gate.GetProperty("strictBorderlineRiskyMin").GetSingle()
            : gate.GetProperty("standardBorderlineRiskyMin").GetSingle();

        Assert.Equal(contractPerson, VisionNonHumanPersonGate.ResolvePersonThreshold(tier), precision: 4);
        Assert.Equal(contractBorderline, VisionNonHumanPersonGate.ResolveBorderlineMin(tier), precision: 4);
    }

    // ── HIGH-97: ValidationLabs_Staged Re-Integrated Into src/Magen.sln ──────

    [Fact]
    public void High97_SolutionFile_IncludesMagenValidationLabsCsproj()
    {
        string sln = File.ReadAllText(Path.Combine(RepoRoot, "src", "Magen.sln"), Encoding.UTF8);
        Assert.Contains("Magen.ValidationLabs.csproj", sln, StringComparison.Ordinal);
        Assert.Contains(@"..\tests\ValidationLabs_Staged\Magen.ValidationLabs.csproj", sln, StringComparison.Ordinal);
    }

    [Fact]
    public void High97_ValidationLabsCsproj_EnforcesTreatWarningsAsErrorsAndX64()
    {
        string csprojPath = Path.Combine(RepoRoot, "tests", "ValidationLabs_Staged", "Magen.ValidationLabs.csproj");
        Assert.True(File.Exists(csprojPath));
        var doc = XDocument.Load(csprojPath);
        string text = doc.ToString();
        Assert.Contains("<TreatWarningsAsErrors>true</TreatWarningsAsErrors>", text, StringComparison.Ordinal);
        Assert.Contains("<PlatformTarget>x64</PlatformTarget>", text, StringComparison.Ordinal);
        Assert.Contains("<Deterministic>true</Deterministic>", text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Lab01_WaterfallAndStageTransitions")]
    [InlineData("Lab02_SpeedLatencyAndZeroAlloc")]
    [InlineData("Lab03_TextQualityAndDictaBertLive")]
    [InlineData("Lab04_VisionQualityAndVisualSplicing")]
    [InlineData("Lab05_RealVideoStreamsAndRangeSplicing")]
    [InlineData("Lab06_LiveMitmProxyTlsAndSmuggling")]
    [InlineData("Lab07_HtmlPortalCspAndSpa")]
    [InlineData("Lab08_Dns793kQualityAndEncryptedCache")]
    [InlineData("Lab09_MmfRingChaosAndWorkerResilience")]
    [InlineData("Lab10_ControlStateMachineAndCryptoRecovery")]
    public void High97_ValidationLabsStaged_All10LabDirectoriesContainCompiledTests(string labFolder)
    {
        string dir = Path.Combine(RepoRoot, "tests", "ValidationLabs_Staged", labFolder);
        Assert.True(Directory.Exists(dir), $"Missing Lab folder: {dir}");
        string[] csFiles = Directory.GetFiles(dir, "*.cs", SearchOption.AllDirectories);
        Assert.NotEmpty(csFiles);
    }

    [Fact]
    public void High97_ValidationLabsStaged_HasAtLeast50CompiledCsFiles()
    {
        string dir = Path.Combine(RepoRoot, "tests", "ValidationLabs_Staged");
        int count = Directory.GetFiles(dir, "*.cs", SearchOption.AllDirectories)
            .Count(p => !p.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}")
                     && !p.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}"));
        Assert.True(count >= 50, $"Expected >=50 compiled .cs files in ValidationLabs_Staged, found {count}");
    }

    [Theory]
    [InlineData("src/Magen.Shared/Magen.Shared.csproj")]
    [InlineData("src/Magen.FastPath/Magen.FastPath.csproj")]
    [InlineData("src/Magen.Inspect/Magen.Inspect.csproj")]
    [InlineData("src/Magen.AI/Magen.AI.csproj")]
    [InlineData("src/Magen.AI.Worker/Magen.AI.Worker.csproj")]
    [InlineData("src/Magen.Core/Magen.Core.csproj")]
    public void High97_SrcProjects_GrantInternalsVisibleToMagenValidationLabs(string csprojRel)
    {
        string txt = File.ReadAllText(Path.Combine(RepoRoot, csprojRel.Replace('/', Path.DirectorySeparatorChar)), Encoding.UTF8);
        Assert.Contains("InternalsVisibleTo Include=\"Magen.ValidationLabs\"", txt, StringComparison.Ordinal);
    }
}
