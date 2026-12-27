extern alias aiworker;
using Xunit;
using System.Text.RegularExpressions;
using aiworker::Magen.AI.Worker;
using Magen.Core;
using Magen.FastPath;
using Magen.Shared;

namespace Magen.Tests.CrossWaveHardening;

/// <summary>
/// Cross-Wave Hardening Suite 06 (Waves 01-10):
/// CI workflows, build.ps1, reassemble_model.ps1, DictaBERT SHA-256 consistency, Authenticode gates,
/// Sign-VisionV7-Offline.cmd, ModelIntegrity pinned Ed25519 keyring parity with sign_v7_offline.py,
/// live verification of all 8 signed production models, and cross-wave policy/unlock invariants.
/// </summary>
public sealed class CrossWave_06_CiWorkflowsSupplyChainAndRegressionGuardsTests
{
    private const string ExpectedDictaBertSha256 = "0eeb90693c9e7d0719e60a35ae6e2a9fe51b38d06618c0110ecb18592e9bd85f";

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "src", "Magen.sln")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate repo root.");
    }

    // -------------------------------------------------------------------------
    // 1. CI Workflows & Build / Reassembly Supply-Chain Gates
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(".github/workflows/magen-windows-ci.yml")]
    [InlineData(".github/workflows/magen-hardware-limits-benchmark.yml")]
    [InlineData(".github/workflows/magen-merged-pipeline-windows-gate.yml")]
    [InlineData(".github/workflows/magen-security-access-control-gate.yml")]
    [InlineData(".github/workflows/magen-parallel-edge-matrix.yml")]
    [InlineData(".github/workflows/magen-vision-text-media-gate.yml")]
    public void CiWorkflows_CoreWorkflowFilesExistAndDeclareTriggersAndJobs(string relPath)
    {
        string full = Path.Combine(FindRepoRoot(), relPath);
        Assert.True(File.Exists(full), $"Missing workflow: {relPath}");
        string content = File.ReadAllText(full);
        Assert.Contains("jobs:", content, StringComparison.Ordinal);
        Assert.Matches(new Regex(@"(?m)^on:"), content);
    }

    [Theory]
    [InlineData("src/Magen.AI.Worker/models/reassemble_model.ps1")]
    [InlineData("build.ps1")]
    [InlineData(".github/workflows/magen-hardware-limits-benchmark.yml")]
    [InlineData(".github/workflows/magen-merged-pipeline-windows-gate.yml")]
    [InlineData(".github/workflows/magen-security-access-control-gate.yml")]
    [InlineData(".github/workflows/magen-windows-ci.yml")]
    public void DictaBertExpectedSha256_IsConsistentAcrossScriptsAndAll4Workflows(string relPath)
    {
        string content = File.ReadAllText(Path.Combine(FindRepoRoot(), relPath));
        Assert.Contains(ExpectedDictaBertSha256, content, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void WindowsCi_EnforcesVcRedistAuthenticodeAndSha256AndLatestReleaseGate()
    {
        string ci = File.ReadAllText(Path.Combine(FindRepoRoot(), ".github/workflows/magen-windows-ci.yml"));
        Assert.Contains("Get-AuthenticodeSignature", ci, StringComparison.Ordinal);
        Assert.Contains("MAGEN_VCREDIST_SHA256", ci, StringComparison.Ordinal);
        Assert.Contains("Test-Path -LiteralPath $setupExe", ci, StringComparison.Ordinal);
        Assert.Contains("$setupSig.Status -ne 'Valid'", ci, StringComparison.Ordinal);
    }

    [Fact]
    public void BuildPs1_EnforcesRequireSignedYoloFlagAndZeroExitCodeGate()
    {
        string buildPs1 = File.ReadAllText(Path.Combine(FindRepoRoot(), "build.ps1"));
        Assert.Contains("MAGEN_REQUIRE_SIGNED_YOLO", buildPs1, StringComparison.Ordinal);
        Assert.Contains("if ($code -eq 0)", buildPs1, StringComparison.Ordinal);
    }

    [Fact]
    public void SignVisionV7OfflineCmd_TargetsLiveWorkerModelPath()
    {
        string cmd = File.ReadAllText(Path.Combine(FindRepoRoot(), "tools/Sign-VisionV7-Offline.cmd"));
        Assert.Contains(@"src\Magen.AI.Worker\models\magen-vision-v7.0-ultra-int8-fast.onnx", cmd, StringComparison.OrdinalIgnoreCase);
    }

    // -------------------------------------------------------------------------
    // 2. Pinned Ed25519 Keyring Parity & Live Verification of All 8 Signed Production Models
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("a73e34018dd375d56ae7eb0c74317da626e71f7d654149c86162f0a6b1bcfdc3")]
    [InlineData("60f4a4e0cc3b4af911ae77b7d583d6f105f20d5a05577feaacc61bac92cbfead")]
    [InlineData("2cc305688ee391ec9044e79a5debf67e1454a7e4f1b34cb908b84372b59e4ee5")]
    [InlineData("7efbd5dcfc1dda0fc02de108721b8bc8f6b77857c8ff2a78bedb986a787e7ae9")]
    public void SignV7OfflinePy_PinnedPubKeysHex_ContainsAll4ReleaseKeysFromModelIntegrity(string pubHex)
    {
        string py = File.ReadAllText(Path.Combine(FindRepoRoot(), "tools/sign_v7_offline.py"));
        Assert.Contains(pubHex, py, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("src/Magen.AI.Worker/models/magen-vision-v7.0-ultra-int8-fast.onnx")]
    [InlineData("src/Magen.AI.Worker/models/vision_mobilenetv3_v4_1_qa_int8.onnx")]
    [InlineData("models/v3.6-production/magen-vision-v4.7-ultra-fp32.onnx")]
    [InlineData("models/v3.6-production/magen-meta-combiner-v3.6.onnx")]
    [InlineData("models/v3.6-production/student_4096_v2_int8.onnx")]
    public void ModelIntegrity_TryLoadVerifiedModel_VerifiesAllSignedProductionOnnxModels(string relPath)
    {
        string full = Path.Combine(FindRepoRoot(), relPath);
        Assert.True(File.Exists(full), $"Missing model: {relPath}");
        bool ok = ModelIntegrity.TryLoadVerifiedModel(full, out byte[]? bytes, out string? error, requireSignature: true);
        Assert.True(ok, $"ModelIntegrity failed for {relPath}: {error}");
        Assert.NotNull(bytes);
        Assert.True(bytes!.Length > 1024);
    }

    [Theory]
    [InlineData("src/Magen.AI.Worker/models/models-manifest.json")]
    [InlineData("src/Magen.AI.Worker/models/vocab.txt")]
    [InlineData("models/v3.6-production/magen-lexicon-v3.2.mdic")]
    public void ModelIntegrity_VerifyCompanionFile_VerifiesAllSignedCompanionArtifacts(string relPath)
    {
        string full = Path.Combine(FindRepoRoot(), relPath);
        Assert.True(File.Exists(full), $"Missing companion artifact: {relPath}");
        bool ok = ModelIntegrity.VerifyCompanionFile(full, out _, out string error);
        Assert.True(ok, $"Companion verification failed for {relPath}: {error}");
    }

    // -------------------------------------------------------------------------
    // 3. Cross-Wave Policy & Governance Invariants (Waves 01, 05, 08, 09)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(double.NaN)]
    [InlineData(double.PositiveInfinity)]
    [InlineData(double.NegativeInfinity)]
    [InlineData(-50.0)]
    [InlineData(250.0)]
    public void CrossWave_UnifiedPolicySnapshot_ClampsOutOfRangeAndNonFiniteIntensitySafely(double rawIntensity)
    {
        var snap = UnifiedPolicySnapshot.Create(rawIntensity);
        Assert.True(double.IsFinite(snap.Intensity));
        Assert.InRange(snap.Intensity, 0.0, 100.0);
        Assert.InRange((int)snap.Halachic.Tier, 0, 6);
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(20, 1)]
    [InlineData(40, 2)]
    [InlineData(55, 3)]
    [InlineData(75, 4)]
    [InlineData(90, 5)]
    [InlineData(100, 6)]
    public void CrossWave_UnifiedPolicySnapshot_MonotonicTierProgression0To100(double intensity, int minExpectedTier)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        Assert.True((int)snap.Halachic.Tier >= minExpectedTier, $"Intensity {intensity} yielded Tier {snap.Halachic.Tier}, expected >= {minExpectedTier}");
        if (intensity >= 75)
            Assert.True(snap.Ai.DenyBiasOnGrayZone);
    }

    [Theory]
    [InlineData(double.NaN)]
    [InlineData(double.NegativeInfinity)]
    [InlineData(double.PositiveInfinity)]
    public void CrossWave_DnsCategoryPolicy_NonFiniteIntensity_FailsClosedOnGamblingCategory(double nonFinite)
    {
        var decision = DnsCategoryPolicy.Evaluate(DnsCategory.Gambling, nonFinite, UnifiedPolicySnapshot.Create(50).Dns);
        Assert.Equal(VerdictKind.Block, decision);
    }


    // -------------------------------------------------------------------------
    // 4. Full 0..100 Intensity Sweep (21 Points) & DnsCategoryPolicy Cross-Wave Matrix
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(0)]
    [InlineData(5)]
    [InlineData(10)]
    [InlineData(15)]
    [InlineData(20)]
    [InlineData(25)]
    [InlineData(30)]
    [InlineData(35)]
    [InlineData(40)]
    [InlineData(45)]
    [InlineData(50)]
    [InlineData(55)]
    [InlineData(60)]
    [InlineData(65)]
    [InlineData(70)]
    [InlineData(75)]
    [InlineData(80)]
    [InlineData(85)]
    [InlineData(90)]
    [InlineData(95)]
    [InlineData(100)]
    public void CrossWave_UnifiedPolicySnapshot_FullIntensitySweep_AllThresholdsFiniteAndBounded(int intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        Assert.Equal(intensity, snap.Intensity);
        Assert.InRange((int)snap.Halachic.Tier, 0, 6);
        Assert.True(double.IsFinite(snap.Ai.PageBlockThreshold) && snap.Ai.PageBlockThreshold > 0 && snap.Ai.PageBlockThreshold <= 1.0);
        if (intensity > 0)
        {
            var prev = UnifiedPolicySnapshot.Create(intensity - 5);
            Assert.True((int)snap.Halachic.Tier >= (int)prev.Halachic.Tier,
                $"Tier regressed from {prev.Halachic.Tier} at {intensity - 5} to {snap.Halachic.Tier} at {intensity}");
        }
    }

    [Theory]
    [InlineData(DnsCategory.Adult, 0, VerdictKind.Block)]
    [InlineData(DnsCategory.Adult, 50, VerdictKind.Block)]
    [InlineData(DnsCategory.Adult, 100, VerdictKind.Block)]
    [InlineData(DnsCategory.Gambling, 50, VerdictKind.Block)]
    [InlineData(DnsCategory.Gambling, 100, VerdictKind.Block)]
    [InlineData(DnsCategory.MalwarePhishing, 0, VerdictKind.Block)]
    [InlineData(DnsCategory.MalwarePhishing, 50, VerdictKind.Block)]
    [InlineData(DnsCategory.MalwarePhishing, 100, VerdictKind.Block)]
    [InlineData(DnsCategory.DohVpnBypass, 0, VerdictKind.Block)]
    [InlineData(DnsCategory.DohVpnBypass, 100, VerdictKind.Block)]
    [InlineData(DnsCategory.GlobalClean, 0, VerdictKind.Allow)]
    [InlineData(DnsCategory.GlobalClean, 50, VerdictKind.Allow)]
    [InlineData(DnsCategory.Adult | DnsCategory.GlobalClean, 50, VerdictKind.Block)]
    [InlineData(DnsCategory.MalwarePhishing | DnsCategory.GlobalClean, 0, VerdictKind.Block)]
    [InlineData(DnsCategory.DohVpnBypass | DnsCategory.GlobalClean, 50, VerdictKind.Block)]
    public void CrossWave_DnsCategoryPolicy_BlockCategoriesAlwaysOverrideGlobalClean(
        DnsCategory category, double intensity, VerdictKind expected)
    {
        var policy = UnifiedPolicySnapshot.Create(intensity).Dns;
        var verdict = DnsCategoryPolicy.Evaluate(category, intensity, policy);
        Assert.Equal(expected, verdict);
    }



    [Theory]
    [InlineData(DnsCategory.IlEssential, 0, VerdictKind.Allow)]
    [InlineData(DnsCategory.IlEssential, 50, VerdictKind.Allow)]
    [InlineData(DnsCategory.IlEssential, 100, VerdictKind.Allow)]
    [InlineData(DnsCategory.TorahEdu, 0, VerdictKind.Allow)]
    [InlineData(DnsCategory.TorahEdu, 50, VerdictKind.Allow)]
    [InlineData(DnsCategory.TorahEdu, 100, VerdictKind.Allow)]
    [InlineData(DnsCategory.DrugsViolence, 25, VerdictKind.Block)]
    [InlineData(DnsCategory.DrugsViolence, 100, VerdictKind.Block)]
    [InlineData(DnsCategory.DatingChat, 30, VerdictKind.Block)]
    [InlineData(DnsCategory.DatingChat, 100, VerdictKind.Block)]
    [InlineData(DnsCategory.PiracyWarez, 35, VerdictKind.Block)]
    [InlineData(DnsCategory.PiracyWarez, 100, VerdictKind.Block)]
    [InlineData(DnsCategory.AdsTrackers, 20, VerdictKind.Block)]
    [InlineData(DnsCategory.AdsTrackers, 100, VerdictKind.Block)]
    [InlineData(DnsCategory.SocialMedia, 90, VerdictKind.Block)]
    [InlineData(DnsCategory.DynDnsShortener, 80, VerdictKind.Block)]
    public void CrossWave_DnsCategoryPolicy_ProtectedAllowAndTieredBlockingThresholds(
        DnsCategory category, double intensity, VerdictKind expected)
    {
        var policy = UnifiedPolicySnapshot.Create(intensity).Dns;
        var verdict = DnsCategoryPolicy.Evaluate(category, intensity, policy);
        Assert.Equal(expected, verdict);
    }

}
