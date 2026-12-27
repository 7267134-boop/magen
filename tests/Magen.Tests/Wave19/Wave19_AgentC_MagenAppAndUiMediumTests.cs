using System.Diagnostics;
using System.IO;
using System.Text.RegularExpressions;
using Xunit;

namespace Magen.Tests.Wave19;

/// <summary>
/// Wave 19 Agent C (SCR-20261226-19): Magen.App WPF &amp; Web UI (ui/index.html + ui/app.js).
/// Covers MED-107, 108, 109, 119, 120, 121.
/// </summary>
public sealed class Wave19_AgentC_MagenAppAndUiMediumTests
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
    public void MED107_108_109_121_MagenAppXamlAndApiClient_EnforceHardening()
    {
        var xaml = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Magen.App", "MainWindow.xaml"));
        var appXaml = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Magen.App", "App.xaml"));
        var cs = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Magen.App", "MainWindow.xaml.cs"));
        var api = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Magen.App", "MagenApiClient.cs"));

        // MED-107: editable challenge textbox
        Assert.DoesNotContain("x:Name=\"TxtChallengeOut\" IsReadOnly=\"True\"", xaml);
        // MED-108: initial setup card & confirm password field
        Assert.Contains("x:Name=\"SetupPasswordCard\"", xaml);
        Assert.Contains("x:Name=\"PwdRecoveryNewConfirm\"", xaml);
        Assert.Contains("SetupPasswordAsync", api);
        // MED-104/105/109: auth lock, window CTS, Task.Run offload, tail read
        Assert.Contains("_authLock", api);
        Assert.Contains("maxTailBytes", api);
        Assert.Contains("_windowCts.Cancel()", cs);
        Assert.Contains("Task.Run", cs);
        Assert.Contains("_api.LockSession()", cs);
        // MED-121: dark DataGridColumnHeader
        Assert.Contains("TargetType=\"DataGridColumnHeader\"", appXaml);
        // Preserve Wave01 lock: zero "magen-csrf" in MagenApiClient
        Assert.DoesNotContain("magen-csrf", api);
        Assert.Contains("GET_UI_SESSION_TOKEN", api);
    }

    [Fact]
    public void MED107_108_109_119_120_UiIndexAndAppJs_ValidSyntaxDomIdsAndApiRoutes()
    {
        var html = File.ReadAllText(Path.Combine(RepoRoot(), "ui", "index.html"));
        var js = File.ReadAllText(Path.Combine(RepoRoot(), "ui", "app.js"));
        var api = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Magen.Core", "LoopbackConfigApi.cs"));

        // MED-107: challenge input is editable
        Assert.DoesNotContain("id=\"challengeOut\" rows=\"3\" readonly", html);
        // MED-108: setup, change-password, offline-key, confirm password present
        Assert.Contains("/api/auth/setup", js);
        Assert.Contains("/api/auth/change-password", js);
        Assert.Contains("/api/auth/recovery/offline-key", js);
        Assert.Contains("resetConfirmPassword", html);
        Assert.Contains("setupCard", html);
        Assert.Contains("מגן 3.7.3", html);
        // MED-109: TTL timer & lock button
        Assert.Contains("clearUnlockSession", js);
        Assert.Contains("lockSessionBtn", html);
        // MED-119: escapeHtml uses nullish coalescing and escapes single quote
        Assert.Contains("String(str ?? \"\")", js);
        Assert.Contains("&#39;", js);
        // MED-120: catch network errors in apiFetch & mutable csrfToken
        Assert.Contains("let csrfToken", js);
        Assert.Contains("} catch (err)", js);

        // Verify EVERY document.getElementById("...") exists in ui/index.html
        var idsInJs = Regex.Matches(js, @"getElementById\(""([^""]+)""\)")
            .Select(m => m.Groups[1].Value).Distinct();
        foreach (var id in idsInJs)
        {
            Assert.True(html.Contains($"id=\"{id}\"", StringComparison.Ordinal),
                $"Missing DOM id '{id}' in ui/index.html");
        }

        // Verify EVERY apiFetch("/api/...") route exists verbatim in LoopbackConfigApi.cs
        var routesInJs = Regex.Matches(js, @"apiFetch\(""(/api/[^""?]+)")
            .Select(m => m.Groups[1].Value).Distinct();
        foreach (var route in routesInJs)
        {
            Assert.True(api.Contains($"\"{route}\"", StringComparison.Ordinal),
                $"API route '{route}' not found in LoopbackConfigApi.cs");
        }

        // node --check ui/app.js
        var psi = new ProcessStartInfo("node")
        {
            RedirectStandardError = true,
            UseShellExecute = false
        };
        psi.ArgumentList.Add("--check");
        psi.ArgumentList.Add(Path.Combine(RepoRoot(), "ui", "app.js"));
        using var proc = Process.Start(psi)!;
        string stderr = proc.StandardError.ReadToEnd();
        proc.WaitForExit(10_000);
        Assert.True(proc.ExitCode == 0, $"node --check ui/app.js failed: {stderr}");
    }
}
