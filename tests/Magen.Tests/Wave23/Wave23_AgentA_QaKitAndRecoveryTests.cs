using System.IO;
using Xunit;

namespace Magen.Tests.Wave23;

/// <summary>
/// SCR-20261226-23 — Wave 23 Agent A regression guards:
/// LOW-47 (CPU null guard + embedded log timestamps), LOW-50 (duplicate autoLogTimer removed),
/// LOW-54 (VC++ warning + preserve explicit -InstallDir), LOW-56 (empty DNS search early break + longest parent),
/// LOW-46/48/49 (PS stream disposal, structured sni-bypass JSON, ProtectedAllowMask, HKU dedup),
/// INFO-16 (branch-minimized OAEP + honest V8 BigInt non-constant-time note).
/// </summary>
public sealed class Wave23_AgentA_QaKitAndRecoveryTests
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

    [Fact]
    public void StartAdminQaServer_EnforcesWave23Hardening()
    {
        string ps = File.ReadAllText(Path.Combine(RepoRoot, "qa-admin-kit", "scripts", "Start-Admin-QA-Server.ps1"));
        Assert.Contains("if ($matches.Count -ge $Limit) { break }", ps);
        Assert.Contains("$dom.Length -gt $parentMatch.domain.Length", ps);
        Assert.Contains("$null -ne $p.CPU", ps);
        Assert.Contains("if ($ln -match '^\\s*\\[?(\\d{4}-\\d{2}-\\d{2})[T ](\\d{2}:\\d{2}:\\d{2})')", ps);
        Assert.Contains("ConvertFrom-Json", ps);
        Assert.Contains("hasProtectedAllow", ps);
        Assert.Contains("allUserProxies", ps);
    }

    [Fact]
    public void AdminQaHtml_EliminatesDuplicateTimerAndRawBackticks()
    {
        string html = File.ReadAllText(Path.Combine(RepoRoot, "qa-admin-kit", "web", "admin-qa.html"));
        Assert.DoesNotContain("autoLogTimer = setInterval", html);
        Assert.DoesNotContain("step=\"128\"", html);
        Assert.Contains("step=\"1\"", html);
        Assert.Contains("async function copyOfflineKey()", html);
        Assert.Contains("await navigator.clipboard.writeText(v);", html);
        Assert.Contains("<code>L0</code>", html);
        Assert.Contains("<code>OFFLINE_RECOVERY_KEY</code>", html);
        Assert.Contains("id=\"wlBox\" rows=\"4\" dir=\"ltr\"", html);
        Assert.Contains("id=\"offlineKeyBox\" type=\"text\" dir=\"ltr\"", html);
    }

    [Fact]
    public void QuickStartAndUninstall_FixVcWarningAndPreserveInstallDir()
    {
        string startPs = File.ReadAllText(Path.Combine(RepoRoot, "qa-admin-kit", "scripts", "Quick-Start-Magen-QA.ps1"));
        string uninstallPs = File.ReadAllText(Path.Combine(RepoRoot, "qa-admin-kit", "scripts", "Quick-Uninstall-Magen-QA.ps1"));
        Assert.Contains("elseif ($needVc)", startPs);
        Assert.Contains("vc_redist.x64.exe was not found", startPs);
        Assert.Contains("-not $PSBoundParameters.ContainsKey('InstallDir')", uninstallPs);
    }

    [Fact]
    public void RecoveryPortal_UsesAccurateOaepCommentsAndLtrChallenge()
    {
        string codeGs = File.ReadAllText(Path.Combine(RepoRoot, "recovery-portal", "apps-script", "Code.gs"));
        string indexHtml = File.ReadAllText(Path.Combine(RepoRoot, "recovery-portal", "index.html"));
        Assert.Contains("branch-minimized", codeGs);
        Assert.Contains("NOT hardware constant-time", codeGs);
        Assert.Contains("id=\"challenge\" required placeholder=\"MAGEN-R2.eyJ...\" dir=\"ltr\"", indexHtml);
    }
}
