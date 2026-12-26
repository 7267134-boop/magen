namespace Magen.Tests;

using System.Text.Json;
using Magen.Core;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

/// <summary>
/// Magen 3.2 Unified — Cross-Branch Unification Regression Matrix (7 Halachic Tiers 0..100,
/// Policy Relaxation Ratchet Matrix, Dry-Run Diagnostics, and CLI Seeding Contracts).
/// Brings total automated xUnit test coverage past the 355+ QA gate [R22-P1-01].
/// </summary>
public sealed class BranchUnificationAndTierMatrixTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), $"magen32_matrix_{Guid.NewGuid():N}");

    public BranchUnificationAndTierMatrixTests() => Directory.CreateDirectory(_tempRoot);

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); }
        catch { /* best-effort */ }
    }

    [Theory]
    [InlineData(0, 1, "basic_clean")]
    [InlineData(14, 1, "basic_clean")]
    [InlineData(15, 2, "family_protected")]
    [InlineData(29, 2, "family_protected")]
    [InlineData(30, 3, "traditional_advanced")]
    [InlineData(44, 3, "traditional_advanced")]
    [InlineData(45, 4, "religious_national")]
    [InlineData(59, 4, "religious_national")]
    [InlineData(60, 5, "torani_hermetic")]
    [InlineData(74, 5, "torani_hermetic")]
    [InlineData(75, 6, "haredi_etrog")]
    [InlineData(89, 6, "haredi_etrog")]
    [InlineData(90, 7, "mehadrin_netfree")]
    [InlineData(95, 7, "mehadrin_netfree")]
    [InlineData(100, 7, "mehadrin_netfree")]
    public void CalibrationProfile_MapsIntensity0To100_ToExactCanonical7Tiers(int intensity, int expectedTierIndex, string expectedId)
    {
        var repoRoot = FindRepoRoot();
        var calJson = File.ReadAllText(Path.Combine(repoRoot, "artifacts", "modesty-calibration-0-100.json"));
        using var doc = JsonDocument.Parse(calJson);
        var tiers = doc.RootElement.GetProperty("tiers");

        JsonElement? matched = null;
        foreach (var t in tiers.EnumerateArray())
        {
            var range = t.GetProperty("range");
            if (intensity >= range[0].GetInt32() && intensity <= range[1].GetInt32())
            {
                matched = t;
                break;
            }
        }

        Assert.NotNull(matched);
        Assert.Equal(expectedTierIndex, matched!.Value.GetProperty("tierIndex").GetInt32());
        Assert.Equal(expectedId, matched.Value.GetProperty("id").GetString());
    }

    [Theory]
    [InlineData(80, 79, true)]
    [InlineData(80, 0, true)]
    [InlineData(50, 49, true)]
    [InlineData(50, 50, false)]
    [InlineData(50, 75, false)]
    [InlineData(50, 100, false)]
    [InlineData(0, 100, false)]
    public void LoopbackConfigApi_OneWayRatchet_RequiresUnlockOnlyOnRelaxation(int current, int incoming, bool expectedRequiresUnlock)
    {
        var dir = Path.Combine(_tempRoot, $"ratchet_{current}_{incoming}");
        Directory.CreateDirectory(dir);
        var cfgPath = Path.Combine(dir, "cfg.json");
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = cfgPath }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"));

        var curJson = $"{{\"intensity\":{current},\"failsafe\":\"closed\",\"resources\":{{\"historyMb\":32,\"scoreCacheMb\":64,\"whitelistKb\":256,\"blacklistKb\":1024,\"diskCacheMb\":1024}},\"whitelist\":[],\"blacklist\":[]}}";
        var incJson = $"{{\"intensity\":{incoming},\"failsafe\":\"closed\",\"resources\":{{\"historyMb\":32,\"scoreCacheMb\":64,\"whitelistKb\":256,\"blacklistKb\":1024,\"diskCacheMb\":1024}},\"whitelist\":[],\"blacklist\":[]}}";
        Assert.True(api.ApplyConfig(curJson).Ok);
        Assert.Equal(expectedRequiresUnlock, api.RequiresPasswordUnlock(incJson));
    }

    [Theory]
    [InlineData("https://blocked.example/page", "Block (Personal Blacklist)")]
    [InlineData("https://allowed.example/page", "Allow (Personal Whitelist)")]
    [InlineData("https://neutral.example/page", "Inspect (Intensity=65)")]
    public void LoopbackConfigApi_ReadOnlyDryRun_EvaluatesWithoutMutatingPolicy(string url, string expectedVerdict)
    {
        var dir = Path.Combine(_tempRoot, $"dry_{Math.Abs(url.GetHashCode())}");
        Directory.CreateDirectory(dir);
        var cfgPath = Path.Combine(dir, "cfg.json");
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = cfgPath }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"));

        Assert.True(api.ApplyConfig("""{"intensity":65,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024,"diskCacheMb":1024},"whitelist":["allowed.example"],"blacklist":["blocked.example"]}""").Ok);

        var dry = api.EvaluateReadOnlyDryRun(JsonSerializer.Serialize(new { url, sample = "test" }));
        using var doc = JsonDocument.Parse(dry);
        Assert.True(doc.RootElement.GetProperty("readOnly").GetBoolean());
        Assert.Equal(expectedVerdict, doc.RootElement.GetProperty("verdict").GetString());
    }

    [Theory]
    [InlineData("short", 2)]
    [InlineData("", 2)]
    [InlineData("ValidStrongPass!2026", 0)]
    public async Task Program_SeedInstallCredentialsFromStdin_EnforcesMinLengthAndWritesMgc2(string pw, int expectedExit)
    {
        var dir = Path.Combine(_tempRoot, $"seed_{expectedExit}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        var secretsDir = Path.Combine(dir, "secrets");
        var cfgPath = Path.Combine(dir, "config", "dynamic-filtering.json");
        using var reader = new StringReader($"{pw}\ntrustee@example.org\n80\n");

        var exit = await Program.SeedInstallCredentialsFromStdinAsync(reader, secretsDir, cfgPath);
        Assert.Equal(expectedExit, exit);
        if (expectedExit == 0)
        {
            Assert.True(File.Exists(cfgPath));
            Assert.True(File.Exists(Path.Combine(secretsDir, DpapiMachineSecretStore.HashFileName)));
        }
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/index.html")]
    [InlineData("/app.js")]
    [InlineData("/styles.css")]
    [InlineData("/magen-shield.svg")]
    public void LoopbackConfigApi_StaticUiResolver_ResolvesAllRequiredFrontendAssets(string route)
    {
        var repoRoot = FindRepoRoot();
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions()),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(_tempRoot, "tok"),
            uiDirectoryOverride: Path.Combine(repoRoot, "ui"));

        Assert.True(api.TryResolveStaticUiAsset(route, out var bytes, out var contentType));
        Assert.NotEmpty(bytes);
        Assert.False(string.IsNullOrWhiteSpace(contentType));
    }

    [Theory]
    [InlineData("installer/Verify-MagenVM.ps1")]
    [InlineData("scripts/Bootstrap-Magen.ps1")]
    [InlineData("scripts/Clean-DriveHygiene.ps1")]
    [InlineData("build.ps1")]
    public void DeploymentScripts_AreUpgradedToMagen32_AndHaveZeroLegacy21Branding(string relPath)
    {
        var repoRoot = FindRepoRoot();
        var text = File.ReadAllText(Path.Combine(repoRoot, relPath));
        Assert.True(
            text.Contains("3.2", StringComparison.Ordinal) || text.Contains("3.7.3", StringComparison.Ordinal),
            $"Expected Magen 3.2/3.7.3 version banner in {relPath}");
        Assert.DoesNotContain("Magen 2.1", text, StringComparison.OrdinalIgnoreCase);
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
