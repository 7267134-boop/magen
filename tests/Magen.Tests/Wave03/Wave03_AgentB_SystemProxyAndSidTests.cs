namespace Magen.Tests.Wave03;

using Magen.Interception;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

/// <summary>
/// Wave 03 — Agent B (SCR-20261221-03):
/// Comprehensive SystemProxyConfigurer &amp; Entra ID SID matrix verification covering:
/// - HIGH-27: Local/AD (S-1-5-21-*) + Microsoft Entra ID / Azure AD (S-1-12-1-*) SID validation &amp; rejection of system/malformed hives
/// - HIGH-23 / CRIT-18 contract: Hardened Registry Plan (ProxyEnable, ProxyServer, ProxyOverride, ClearAutoConfigUrl, AutoDetect=0, ProxySettingsPerUser=1)
/// - WinHTTP synchronization args &amp; crash-loopback snapshot self-healing restoration
/// </summary>
public sealed class Wave03_AgentB_SystemProxyAndSidTests
{
    // ── HIGH-27: Full Windows Local / AD / Entra ID / System / Service / Malformed SID Matrix ──

    [Theory]
    // Valid Local & Active Directory Domain user SIDs (S-1-5-21-*)
    [InlineData("S-1-5-21-3623811015-3361044348-30300820-1001", true)]
    [InlineData("S-1-5-21-3623811015-3361044348-30300820-500", true)]
    [InlineData("s-1-5-21-100-200-300-1000", true)]
    [InlineData("S-1-5-21-1-2-3-4", true)]
    [InlineData("S-1-5-21-4294967295-4294967295-4294967295-1002", true)]
    [InlineData("S-1-5-21-111111111-222222222-333333333-444444444-1005", true)]
    // Valid Microsoft Entra ID / Azure AD user SIDs (S-1-12-1-*) — HIGH-27 fix
    [InlineData("S-1-12-1-2437263829-1287364512-3984712345-1029384756", true)]
    [InlineData("S-1-12-1-1-2-3-4", true)]
    [InlineData("s-1-12-1-1000000001-2000000002-3000000003-4000000004", true)]
    [InlineData("S-1-12-1-987654321-123456789-555555555-1001", true)]
    [InlineData("S-1-12-1-0-0-0-1", true)]
    [InlineData("S-1-12-1-4294967295-1-2-3-4", true)]
    // Excluded _Classes hives (both S-1-5-21 and S-1-12-1)
    [InlineData("S-1-5-21-3623811015-3361044348-30300820-1001_Classes", false)]
    [InlineData("S-1-5-21-3623811015-3361044348-30300820-1001_classes", false)]
    [InlineData("S-1-12-1-2437263829-1287364512-3984712345-1029384756_Classes", false)]
    [InlineData("S-1-12-1-1-2-3-4_CLASSES", false)]
    // System, Service, Builtin, and Special Hives
    [InlineData(".DEFAULT", false)]
    [InlineData("S-1-5-18", false)]
    [InlineData("S-1-5-19", false)]
    [InlineData("S-1-5-20", false)]
    [InlineData("S-1-5-32-544", false)]
    [InlineData("S-1-5-80-1-2-3-4", false)]
    [InlineData("S-1-5-90-0-1-2-3", false)]
    [InlineData("S-1-5-96-0-1-2-3", false)]
    [InlineData("S-1-1-0", false)]
    [InlineData("S-1-0-0", false)]
    [InlineData("S-1-12-0-1-2-3-4", false)]
    [InlineData("S-1-12-2-1-2-3-4", false)]
    // Malformed, truncated, injection, traversal, and whitespace strings
    [InlineData(null, false)]
    [InlineData("", false)]
    [InlineData("   ", false)]
    [InlineData("S-1-5-21-", false)]
    [InlineData("S-1-12-1-", false)]
    [InlineData("S-1-5-21-100-200-300", false)]         // only 3 sub-authorities (< 4)
    [InlineData("S-1-12-1-100-200-300", false)]         // only 3 sub-authorities (< 4)
    [InlineData("S-1-5-21-100-200-300-1001-", false)]   // trailing hyphen
    [InlineData("S-1-12-1-100-200-300-1001-", false)]   // trailing hyphen
    [InlineData("S-1-5-21--100-200-300-1001", false)]   // double hyphen
    [InlineData("S-1-12-1-100--200-300-1001", false)]   // double hyphen
    [InlineData("S-1-5-21-100-200-300-abc", false)]     // non-numeric
    [InlineData("S-1-12-1-100-200-300-1001\\..\\evil", false)]
    [InlineData("S-1-5-21-100-200-300-1001/evil", false)]
    [InlineData(" S-1-5-21-100-200-300-1001", false)]
    [InlineData("S-1-12-1-100-200-300-1001 ", false)]
    [InlineData("S-1-12-1-100-200-300-1001_Temp", false)]
    [InlineData("HKEY_USERS\\S-1-12-1-100-200-300-1001", false)]
    public void High27_IsInteractiveUserSid_FullMatrix(string? sid, bool expected)
    {
        Assert.Equal(expected, SystemProxyConfigurer.IsInteractiveUserSid(sid));
    }

    [Fact]
    public void High27_FilterInteractiveUserSids_RetainsBothLocalAdAndEntraIdOnly()
    {
        var raw = new string?[]
        {
            ".DEFAULT",
            "S-1-5-18",
            "S-1-5-19",
            "S-1-5-20",
            "S-1-5-21-111-222-333-1001",
            "S-1-5-21-111-222-333-1001_Classes",
            "S-1-12-1-999-888-777-666",
            "S-1-12-1-999-888-777-666_Classes",
            "S-1-12-1-123-456",
            null,
            ""
        };

        var filtered = SystemProxyConfigurer.FilterInteractiveUserSids(raw);
        Assert.Equal(2, filtered.Count);
        Assert.Contains("S-1-5-21-111-222-333-1001", filtered);
        Assert.Contains("S-1-12-1-999-888-777-666", filtered);
    }

    // ── HIGH-23 / CRIT-18: Hardened Registry & WinHTTP Plan ──

    [Theory]
    [InlineData(8080, "127.0.0.1:8080")]
    [InlineData(8443, "127.0.0.1:8443")]
    [InlineData(1, "127.0.0.1:1")]
    [InlineData(65535, "127.0.0.1:65535")]
    [InlineData(0, "127.0.0.1:8080")]      // fallback to Constants.MitmProxyPort
    [InlineData(-1, "127.0.0.1:8080")]     // fallback to Constants.MitmProxyPort
    [InlineData(70000, "127.0.0.1:8080")]  // fallback to Constants.MitmProxyPort
    public void High23_BuildHardenedRegistryPlan_EnforcesPacClearWpadOffAndWinHttpSync(int port, string expectedServer)
    {
        var plan = SystemProxyConfigurer.BuildHardenedRegistryPlan(port);

        Assert.Equal(1, plan.ProxyEnable);
        Assert.Equal(expectedServer, plan.ProxyServer);
        Assert.Equal(SystemProxyConfigurer.DefaultProxyOverride, plan.ProxyOverride);
        Assert.True(plan.ClearAutoConfigUrl);
        Assert.Equal(0, plan.AutoDetect);
        Assert.Equal(1, plan.ProxySettingsPerUser);
        Assert.Equal(expectedServer, plan.WinHttpProxyServer);
        Assert.Equal(SystemProxyConfigurer.DefaultProxyOverride, plan.WinHttpBypassList);
        Assert.Contains($"proxy-server=\"{expectedServer}\"", plan.NetshWinHttpArgs, StringComparison.Ordinal);
        Assert.Contains("bypass-list=\"<local>;127.0.0.1;localhost;[::1]\"", plan.NetshWinHttpArgs, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(8080)]
    [InlineData(8443)]
    [InlineData(3128)]
    [InlineData(0)]
    public void High23_BuildWinHttpProxyArgs_StartsWithWinhttpSetProxy(int port)
    {
        var args = SystemProxyConfigurer.BuildWinHttpProxyArgs(port);
        Assert.StartsWith("winhttp set proxy ", args, StringComparison.Ordinal);
        Assert.Contains("127.0.0.1:", args, StringComparison.Ordinal);
        Assert.DoesNotContain(";", args.Split("proxy-server=\"")[1].Split('"')[0]);
    }

    // ── Snapshot Restoration & Self-Loopback Crash Recovery ──

    [Theory]
    [InlineData(0, null, null, null, null, 0, null)]
    [InlineData(1, "corp-proxy.local:3128", "*.corp.local", "http://corp/proxy.pac", 1, 1, "corp-proxy.local:3128")]
    [InlineData(0, null, "<local>", "http://pac.example/wpad.dat", 1, 0, null)]
    // Self-loopback crash recovery: snapshot pointed to Magen's own 127.0.0.1:8080 -> MUST reset ProxyEnable=0 & ProxyServer=null!
    [InlineData(1, "127.0.0.1:8080", "<local>;127.0.0.1;localhost;[::1]", null, 0, 0, null)]
    [InlineData(1, "http=127.0.0.1:8080;https=127.0.0.1:8080", "<local>", null, 0, 0, null)]
    public void ComputeRestoreValues_PreservesUserProxyAndSelfHealsStaleMagenLoopback(
        int prevEnable, string? prevServer, string? prevOverride, string? prevPac, int? prevAutoDetect,
        int expectedEnable, string? expectedServer)
    {
        var snap = new SystemProxyConfigurer.ProxySnapshot(prevEnable, prevServer, prevOverride, prevPac, prevAutoDetect);
        var restored = SystemProxyConfigurer.ComputeRestoreValues(snap, "127.0.0.1:8080");

        Assert.Equal(expectedEnable, restored.ProxyEnable);
        Assert.Equal(expectedServer, restored.ProxyServer);
        Assert.Equal(prevPac, restored.AutoConfigUrl);
        Assert.Equal(prevAutoDetect, restored.AutoDetect);
    }

    [Fact]
    public void ComputeRestoreValues_NullSnapshot_DisablesProxyCleanly()
    {
        var restored = SystemProxyConfigurer.ComputeRestoreValues(null, "127.0.0.1:8080");
        Assert.Equal(0, restored.ProxyEnable);
        Assert.Null(restored.ProxyServer);
        Assert.Null(restored.AutoConfigUrl);
        Assert.Null(restored.AutoDetect);
    }

    // ── Lifecycle, Idempotency & Port Validation ──

    [Theory]
    [InlineData(null, "127.0.0.1:8080")]
    [InlineData(0, "127.0.0.1:8080")]
    [InlineData(-5, "127.0.0.1:8080")]
    [InlineData(65536, "127.0.0.1:8080")]
    [InlineData(8443, "127.0.0.1:8443")]
    [InlineData(9090, "127.0.0.1:9090")]
    public void Constructor_SanitizesProxyPort(int? port, string expectedEndpoint)
    {
        using var cfg = new SystemProxyConfigurer(NullLogger<SystemProxyConfigurer>.Instance, port);
        Assert.Equal(expectedEndpoint, cfg.ProxyEndpoint);
    }

    [Fact]
    public void EnableDisableDispose_IsIdempotentAndInvokesCallbacksOnce()
    {
        int applyCount = 0;
        int restoreCount = 0;
        var cfg = new SystemProxyConfigurer(
            NullLogger<SystemProxyConfigurer>.Instance,
            proxyPort: 8080,
            applyOverride: () => { applyCount++; return true; },
            restoreOverride: () => { restoreCount++; });

        Assert.False(cfg.IsActive);
        Assert.True(cfg.Enable());
        Assert.True(cfg.Enable()); // idempotent
        Assert.True(cfg.IsActive);
        Assert.Equal(1, applyCount);

        cfg.Disable();
        cfg.Disable(); // idempotent
        Assert.False(cfg.IsActive);
        Assert.Equal(1, restoreCount);

        cfg.Dispose();
        cfg.Dispose();
        Assert.False(cfg.Enable()); // disposed -> returns false
        Assert.Equal(1, applyCount);
    }

    [Fact]
    public void Enable_WhenApplyOverrideReturnsFalse_RemainsInactive()
    {
        int restoreCount = 0;
        using var cfg = new SystemProxyConfigurer(
            NullLogger<SystemProxyConfigurer>.Instance,
            applyOverride: () => false,
            restoreOverride: () => restoreCount++);

        Assert.False(cfg.Enable());
        Assert.False(cfg.IsActive);
        cfg.Disable();
        Assert.Equal(0, restoreCount);
    }

    [Fact]
    public void ManagedNonWindowsMode_EnableAndDisable_TransitionsCleanly()
    {
        if (OperatingSystem.IsWindows())
            return;

        using var cfg = new SystemProxyConfigurer(NullLogger<SystemProxyConfigurer>.Instance, 8080);
        Assert.True(cfg.Enable());
        Assert.True(cfg.IsActive);
        cfg.Disable();
        Assert.False(cfg.IsActive);
    }

    [Theory]
    [InlineData("S-1-5-21-100-200-300-1000", true)]
    [InlineData("S-1-5-21-4294967295-0-1-500", true)]
    [InlineData("S-1-12-1-100-200-300-400", true)]
    [InlineData("S-1-12-1-999999999-888888888-777777777-666666666", true)]
    [InlineData("S-1-5-21-100-200-300-1000_Classes", false)]
    [InlineData("S-1-12-1-100-200-300-400_Classes", false)]
    [InlineData("S-1-5-21-100-200-300", false)]
    [InlineData("S-1-12-1-100-200-300", false)]
    [InlineData("S-1-5-21-100-200-300-", false)]
    [InlineData("S-1-12-1-100-200-300-", false)]
    [InlineData("S-1-5-21-100-200-abc-1000", false)]
    [InlineData("S-1-12-1-100-200-abc-400", false)]
    [InlineData("S-1-5-18", false)]
    [InlineData("S-1-5-19", false)]
    [InlineData("S-1-5-20", false)]
    [InlineData(".DEFAULT", false)]
    [InlineData("", false)]
    [InlineData("S-1-12-1", false)]
    [InlineData("S-1-5-21", false)]
    [InlineData("S-1-5-21--100-200-300", false)]
    public void High27_IsInteractiveUserSid_StrictBoundaryMatrix(string sid, bool expected)
    {
        Assert.Equal(expected, SystemProxyConfigurer.IsInteractiveUserSid(sid));
    }

    [Theory]
    [InlineData(8080, "127.0.0.1:8080")]
    [InlineData(8443, "127.0.0.1:8443")]
    [InlineData(9443, "127.0.0.1:9443")]
    [InlineData(18080, "127.0.0.1:18080")]
    [InlineData(31280, "127.0.0.1:31280")]
    [InlineData(65000, "127.0.0.1:65000")]
    public void High23_BuildHardenedRegistryPlan_AlwaysDisablesPacAndWpadForAnyPort(int port, string expectedServer)
    {
        var plan = SystemProxyConfigurer.BuildHardenedRegistryPlan(port);
        Assert.Equal(1, plan.ProxyEnable);
        Assert.Equal(expectedServer, plan.ProxyServer);
        Assert.Equal(0, plan.AutoDetect);
        Assert.True(plan.ClearAutoConfigUrl);
        Assert.Contains("127.0.0.1", plan.ProxyOverride);
        Assert.Contains("localhost", plan.ProxyOverride);
    }

    [Theory]
    [InlineData(null, null)]
    [InlineData("", 0)]
    [InlineData("http://corp.local/proxy.pac", 1)]
    [InlineData("https://wpad.example/wpad.dat", 0)]
    public void High23_ComputeRestoreValues_PreservesOriginalPacAndAutoDetectExactly(string? origPac, int? origAutoDetect)
    {
        var snap = new SystemProxyConfigurer.ProxySnapshot(0, null, null, origPac, origAutoDetect);
        var restore = SystemProxyConfigurer.ComputeRestoreValues(snap, "127.0.0.1:8080");
        Assert.Equal(origPac, restore.AutoConfigUrl);
        Assert.Equal(origAutoDetect, restore.AutoDetect);
        Assert.Equal(0, restore.ProxyEnable);
    }
}
