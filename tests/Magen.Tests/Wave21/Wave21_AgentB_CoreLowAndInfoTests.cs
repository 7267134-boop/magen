namespace Magen.Tests.Wave21;

using Magen.Core;
using Magen.FastPath;
using Magen.Shared;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

/// <summary>
/// Wave 21 Agent B regression suite (SCR-20261226-21): LOW-05..11 &amp; INFO-02 (Magen.Core).
/// </summary>
public sealed class Wave21_AgentB_CoreLowAndInfoTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), $"magen_w21b_{Guid.NewGuid():N}");

    public Wave21_AgentB_CoreLowAndInfoTests() => Directory.CreateDirectory(_tempDir);

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); }
        catch { /* best-effort */ }
    }

    [Fact]
    public void Low05_SystemResourceGovernor_UsesMonotonicStopwatch()
    {
        var src = File.ReadAllText(Path.Combine(FindRepoRoot(), "src", "Magen.Core", "SystemResourceGovernor.cs"));
        Assert.Contains("Stopwatch.GetTimestamp()", src, StringComparison.Ordinal);
        Assert.Contains("Stopwatch.GetElapsedTime(", src, StringComparison.Ordinal);
        var gov = new SystemResourceGovernor();
        var snap = gov.GetCurrentSnapshot();
        Assert.InRange(snap.CpuUsagePercent, 0.0, 100.0);
    }

    [Fact]
    public void Low06_Low07_LoopbackConfigApi_UsesStrictContentLengthAndFixedTimeUnlockHash()
    {
        var cfgPath = Path.Combine(_tempDir, "cfg.json");
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = cfgPath }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(_tempDir, "tok"));

        var tok = api.IssueUnlockToken();
        Assert.True(api.IsValidUnlockToken(tok));
        Assert.False(api.IsValidUnlockToken(tok + "0"));
        Assert.False(api.IsValidUnlockToken("invalid"));

        var src = File.ReadAllText(Path.Combine(FindRepoRoot(), "src", "Magen.Core", "LoopbackConfigApi.cs"));
        Assert.Contains("NumberStyles.None", src, StringComparison.Ordinal);
        Assert.Contains("CultureInfo.InvariantCulture", src, StringComparison.Ordinal);
        Assert.Contains("CryptographicOperations.FixedTimeEquals(entry.Hash, candidateHash)", src, StringComparison.Ordinal);
        Assert.Contains("if (!seenContentLength)", src, StringComparison.Ordinal);
    }

    [Fact]
    public void Low09_HydratePersistedConfig_PreservesValidDomainsWhenOneEntryIsInvalid()
    {
        var cfgPath = Path.Combine(_tempDir, "hydrate.json");
        var json = """
        {
          "intensity": 60,
          "failsafe": "closed",
          "resources": { "historyMb": 32, "scoreCacheMb": 64, "whitelistKb": 256, "blacklistKb": 1024, "diskCacheMb": 512 },
          "whitelist": ["valid-one.example", "bad domain with spaces", "valid-two.example"],
          "blacklist": ["blocked-one.example", "ctrl\u0001bad.example"]
        }
        """;
        File.WriteAllText(cfgPath, json);

        var gov = new ResourceGovernor(IntensityProfile.FromIntensity(50));
        var dynamicLists = new Magen.FastPath.DynamicListStore(gov);
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = cfgPath }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(_tempDir, "tok2"),
            dynamicLists: dynamicLists,
            governor: gov);

        api.HydratePersistedConfig();
        long nowTicks = DateTime.UtcNow.Ticks;
        Assert.Equal(VerdictKind.Allow, dynamicLists.Resolve("valid-one.example", nowTicks));
        Assert.Equal(VerdictKind.Allow, dynamicLists.Resolve("valid-two.example", nowTicks));
        Assert.Equal(VerdictKind.Block, dynamicLists.Resolve("blocked-one.example", nowTicks));
    }

    [Fact]
    public void Low08_Low10_Low11_Info02_CoreSourceContracts()
    {
        var root = FindRepoRoot();
        var prog = File.ReadAllText(Path.Combine(root, "src", "Magen.Core", "Program.cs"));
        Assert.Contains("if (total < respLen)", prog, StringComparison.Ordinal);
        Assert.Contains("reader.ReadLine()?.TrimEnd('\\r', '\\n')", prog, StringComparison.Ordinal);

        var sec = File.ReadAllText(Path.Combine(root, "src", "Magen.Core", "ServiceSecurity.cs"));
        Assert.Contains("out IntPtr pSecDesc, out uint len", sec, StringComparison.Ordinal);

        var di = File.ReadAllText(Path.Combine(root, "src", "Magen.Core", "DependencyInjection.cs"));
        Assert.DoesNotContain("TryAddSingleton<OfflineChallengeResponseVerifier>()", di, StringComparison.Ordinal);

        var uninst = File.ReadAllText(Path.Combine(root, "src", "Magen.Core", "UninstallProtection.cs"));
        Assert.DoesNotContain("bool applyAcl = true)", uninst, StringComparison.Ordinal);
    }

    [Fact]
    public void Low11_MagenFileLoggerProvider_WritesMultipleLinesWithPersistentWriter()
    {
        var logFile = Path.Combine(_tempDir, "core.log");
        using (var provider = new MagenFileLoggerProvider(logFile))
        {
            var logger = provider.CreateLogger("Wave21");
            logger.LogInformation("First line");
            logger.LogWarning("Second line");
        }

        var content = File.ReadAllText(logFile);
        Assert.Contains("First line", content, StringComparison.Ordinal);
        Assert.Contains("Second line", content, StringComparison.Ordinal);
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
