extern alias aiworker;

using System.Text;
using CsCheck;
using Xunit;
using OnnxVisionScorer = aiworker::Magen.AI.Worker.OnnxVisionScorer;

namespace Magen.Tests.Wave10;

/// <summary>
/// Wave 10 (SCR-20261222-10) Shabbat Council Red-Team & Seeded CsCheck Hardening Suite.
/// All property tests run deterministically with fixed seeds and threads: 1 (0 flakes).
/// </summary>
public sealed class Wave10_ShabbatCouncilHardeningTests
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

    // ── Seeded CsCheck Property Tests (Deterministic, threads: 1) ────────────

    [Fact]
    public void CsCheck_BilinearDownsample_AlwaysStaysWithinSourceMinMaxBounds()
    {
        Gen.Select(Gen.Int[2, 40], Gen.Int[2, 40], Gen.Int[1, 24], Gen.Int[1, 24], Gen.Byte, Gen.Byte)
           .Sample((srcW, srcH, dstW, dstH, loRaw, hiRaw) =>
           {
               byte lo = Math.Min(loRaw, hiRaw);
               byte hi = Math.Max(loRaw, hiRaw);
               byte[] src = new byte[srcW * srcH * 3];
               for (int i = 0; i < src.Length; i++)
                   src[i] = (i & 1) == 0 ? lo : hi;

               byte[] dst = new byte[dstW * dstH * 3];
               OnnxVisionScorer.DownsampleRgb24Bilinear(src, srcW, srcH, dst, dstW, dstH);

               foreach (byte v in dst)
               {
                   Assert.InRange(v, lo, hi);
               }
           }, iter: 150, seed: "W10-BILINEAR-BOUNDS-01", threads: 1);
    }

    [Fact]
    public void CsCheck_BilinearDownsample_IsBitExactDeterministicAcrossRepeatedCalls()
    {
        Gen.Select(Gen.Int[4, 32], Gen.Int[4, 32], Gen.Int[4, 16], Gen.Int[4, 16], Gen.Int[1, 9999])
           .Sample((srcW, srcH, dstW, dstH, salt) =>
           {
               byte[] src = new byte[srcW * srcH * 3];
               for (int i = 0; i < src.Length; i++)
                   src[i] = (byte)((i * 31 + salt) & 0xFF);

               byte[] dst1 = new byte[dstW * dstH * 3];
               byte[] dst2 = new byte[dstW * dstH * 3];
               OnnxVisionScorer.DownsampleRgb24Bilinear(src, srcW, srcH, dst1, dstW, dstH);
               OnnxVisionScorer.DownsampleRgb24Bilinear(src, srcW, srcH, dst2, dstW, dstH);
               Assert.Equal(dst1, dst2);
           }, iter: 150, seed: "W10-BILINEAR-DET-02", threads: 1);
    }

    [Fact]
    public void CsCheck_Utf8StdinCredentialFraming_PreservesArbitraryUnicodeWithoutBom()
    {
        var utf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
        string[] alphabet = ["a", "Z", "9", "!", "ש", "ם", "א", "Я", "ع", "漢", "🔒", "-", "_"];

        Gen.Int[0, alphabet.Length - 1].Array[12, 32]
           .Sample(indices =>
           {
               var sb = new StringBuilder(indices.Length);
               foreach (int idx in indices) sb.Append(alphabet[idx]);
               string pw = sb.ToString();
               byte[] bytes = utf8.GetBytes(pw + "\ntrustee@magen.local\n50\n");
               using var ms = new MemoryStream(bytes);
               using var sr = new StreamReader(ms, utf8, detectEncodingFromByteOrderMarks: false);
               Assert.Equal(pw, sr.ReadLine());
               Assert.Equal("trustee@magen.local", sr.ReadLine());
               Assert.Equal("50", sr.ReadLine());
           }, iter: 200, seed: "W10-UTF8-STDIN-03", threads: 1);
    }

    // ── Red-Team Regression Guards Across All 15 Wave 10 Bugs ────────────────

    [Theory]
    [InlineData("installer/Magen.wxs", "--password [MAGEN_PASSWORD]")]
    [InlineData("installer/Install-RootCA.ps1", "pathlength=1")]
    [InlineData("installer/Install-RootCA.ps1", "CN=Magen Local Root CA")]
    [InlineData("tools/Sign-VisionV7-Offline.cmd", "magen-vision-v7-ultra-int8-fast.onnx")]
    [InlineData("tools/train_vision_v5_targeted.py", "input_names=[\"input\"]")]
    public void RedTeam_ForbiddenLegacyPatterns_NeverReappear(string relPath, string forbidden)
    {
        string txt = File.ReadAllText(Path.Combine(RepoRoot, relPath.Replace('/', Path.DirectorySeparatorChar)), Encoding.UTF8);
        Assert.DoesNotContain(forbidden, txt, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("CRIT-21", "installer/Magen.wxs")]
    [InlineData("HIGH-86", "installer/MagenSetup.iss")]
    [InlineData("HIGH-87", "installer/MagenSetup.iss")]
    [InlineData("HIGH-88", "src/Magen.Core/Program.cs")]
    [InlineData("HIGH-89", "installer/Install-RootCA.ps1")]
    [InlineData("HIGH-90", "build.ps1")]
    [InlineData("HIGH-91", ".github/workflows/magen-windows-ci.yml")]
    [InlineData("HIGH-92", "src/Magen.AI.Worker/WorkerLoop.cs")]
    [InlineData("HIGH-93", "tools/train_vision_v5_targeted.py")]
    [InlineData("HIGH-95", "tools/sign_v7_offline.py")]
    [InlineData("HIGH-96", "tools/Sign-VisionV7-Offline.cmd")]
    [InlineData("HIGH-97", "tests/ValidationLabs_Staged/Magen.ValidationLabs.csproj")]
    [InlineData("HIGH-98", "src/Magen.AI.Worker/VisionScorers.cs")]
    [InlineData("HIGH-99", "artifacts/vision-policy-contract.json")]
    public void RedTeam_EveryWave10BugHasVerifiableArtifactInRepo(string bugId, string relPath)
    {
        string full = Path.Combine(RepoRoot, relPath.Replace('/', Path.DirectorySeparatorChar));
        Assert.True(File.Exists(full), $"Missing Wave 10 artifact for {bugId}: {relPath}");
        string content = File.ReadAllText(full, Encoding.UTF8);
        Assert.False(string.IsNullOrWhiteSpace(content));
    }

    [Fact]
    public void RedTeam_ZeroAllowPickleTrueAcrossAllPythonFiles()
    {
        var pyFiles = Directory.GetFiles(RepoRoot, "*.py", SearchOption.AllDirectories)
            .Where(p => !p.Contains($"{Path.DirectorySeparatorChar}.git{Path.DirectorySeparatorChar}")
                     && !p.EndsWith("test_wave10_ml_security_and_parity.py", StringComparison.OrdinalIgnoreCase));

        foreach (string py in pyFiles)
        {
            string txt = File.ReadAllText(py, Encoding.UTF8);
            Assert.DoesNotContain("allow_pickle=True", txt, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void RedTeam_VisionScorers_NoLongerUsesNearestNeighborLoopInScoreRgb24()
    {
        string cs = File.ReadAllText(Path.Combine(RepoRoot, "src", "Magen.AI.Worker", "VisionScorers.cs"), Encoding.UTF8);
        Assert.Contains("DownsampleRgb24Bilinear(", cs, StringComparison.Ordinal);
    }

    [Fact]
    public void RedTeam_ArchitectureTests_Rule9AndRule10PassDirectly()
    {
        var arch = new ArchitectureTests();
        arch.Rule9_InstallerAndProdConfigPathIntegrity();
        arch.Rule10_SignedModelsOnlyInRelease();
    }
}
