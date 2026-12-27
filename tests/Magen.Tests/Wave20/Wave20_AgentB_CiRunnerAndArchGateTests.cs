using System.IO;
using System.Text.Json;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave20;

/// <summary>
/// Wave 20 Agent B (SCR-20261226-20): Runner config, CI permissions, 7-tier default &amp; ArchitectureTests.
/// Covers MED-127, 130, 134, 135, 141.
/// </summary>
public sealed class Wave20_AgentB_CiRunnerAndArchGateTests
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
    public void MED127_GlobalJsonAndRunTestsPs1_AlignedWithoutMtpConflict()
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(RepoRoot(), "global.json")));
        Assert.False(doc.RootElement.TryGetProperty("test", out _));

        var runTests = File.ReadAllText(Path.Combine(RepoRoot(), "tools", "run_tests.ps1"));
        Assert.Contains("-p:Platform=x64", runTests);
        Assert.Contains("Magen 3.7.3", runTests);
    }

    [Fact]
    public void MED130_WindowsCiWorkflow_LeastPrivilegeReadAndSignedQaReleaseGate()
    {
        var yml = File.ReadAllText(Path.Combine(RepoRoot(), ".github", "workflows", "magen-windows-ci.yml"));
        Assert.Contains("permissions:\n  contents: read", yml.Replace("\r\n", "\n"));
        Assert.Contains("24/24 signed production assets", yml);
        Assert.Contains("MAGEN_REQUIRE_SIGNED_RELEASE", yml);
        Assert.Contains("version.json", yml);
    }

    [Fact]
    public void MED135_ModestyCalibrationTable_MatchesCanonical7TiersAndNeutralNaN()
    {
        var table = ModestyCalibrationTable.Default;
        Assert.Equal(Constants.DefaultNeutralIntensity, table.Lookup(double.NaN).Intensity);

        var jsonPath = Path.Combine(RepoRoot(), "artifacts", "modesty-calibration-0-100.json");
        using var doc = JsonDocument.Parse(File.ReadAllText(jsonPath));
        var tiers = doc.RootElement.GetProperty("tiers");
        Assert.Equal(7, tiers.GetArrayLength());

        foreach (var tier in tiers.EnumerateArray())
        {
            string expectedId = tier.GetProperty("id").GetString()!;
            int lo = tier.GetProperty("range")[0].GetInt32();
            int hi = tier.GetProperty("range")[1].GetInt32();
            Assert.Equal(expectedId, table.Lookup(lo).TierId);
            Assert.Equal(expectedId, table.Lookup(hi).TierId);
        }
    }

    [Fact]
    public void MED141_ArchitectureTests_DropsStaleWhitelistAndEnforcesRule13()
    {
        var arch = File.ReadAllText(Path.Combine(RepoRoot(), "tests", "Magen.Tests", "ArchitectureTests.cs"));
        Assert.Contains("Rule13_ZeroTautologyAssertionsInTests", arch);
        Assert.Contains("Stale ConstWhitelist entries", arch);
        int wlStart = arch.IndexOf("ConstWhitelist", StringComparison.Ordinal);
        int wlEnd = arch.IndexOf("Rule5_ConstNumericLiterals_OnlyIn_ConstantsCs", wlStart, StringComparison.Ordinal);
        Assert.True(wlStart > 0 && wlEnd > wlStart);
        var wlBlock = arch[wlStart..wlEnd];
        Assert.DoesNotContain("\"Heartbeat.cs\",", wlBlock);
        Assert.DoesNotContain("\"ProcessAuthenticator.cs\",", wlBlock);
        Assert.DoesNotContain("\"RingProtocol.cs\",", wlBlock);
        Assert.DoesNotContain("\"StreamingRewriter.cs\",", wlBlock);
        Assert.DoesNotContain("\"VisionScorers.cs\",", wlBlock);
    }
}
