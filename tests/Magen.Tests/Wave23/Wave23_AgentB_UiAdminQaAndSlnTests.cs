using System.IO;
using Xunit;

namespace Magen.Tests.Wave23;

/// <summary>
/// SCR-20261226-23 — Wave 23 Agent B regression guards:
/// LOW-46 (Process disposal), LOW-48 (structured block detection), LOW-49 (SID dedup),
/// LOW-51 (UI LTR inputs &amp; SVG anchors), LOW-52 (WPF scrollbars, UnlockDialog height, Hebrew text),
/// LOW-53 (single startup load + queued refresh), LOW-55 (whitespace password + double-submit guard),
/// LOW-57/60 (Magen.AdminQA in Magen.sln + ProgramData UninstallDelete), INFO-14/15 (frozen brushes, CPU hours, SCM errors).
/// </summary>
public sealed class Wave23_AgentB_UiAdminQaAndSlnTests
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
    public void SolutionAndInstaller_IncludeAdminQaAndPurgeLegacyQaLabDirs()
    {
        string sln = File.ReadAllText(Path.Combine(RepoRoot, "src", "Magen.sln"));
        string iss = File.ReadAllText(Path.Combine(RepoRoot, "tools", "Magen.AdminQA", "MagenAdminQA.iss"));
        Assert.Contains("Magen.AdminQA.csproj", sln);
        Assert.Contains("#if FileExists(\"..\\..\\installer\\prereqs\\vc_redist.x64.exe\")", iss);
        Assert.Contains("{localappdata}\\Magen-QA-Lab", iss);
        Assert.Contains("{commonappdata}\\Magen\\qa-lab", iss);
    }

    [Fact]
    public void AdminQaEngine_EnforcesWave23DisposalDedupAndDiagnostics()
    {
        string eng = File.ReadAllText(Path.Combine(RepoRoot, "tools", "Magen.AdminQA", "AdminQaEngine.cs"));
        Assert.Contains("CountRunningProcesses(\"Magen.Core\", \"Magen.Watchdog\", \"Magen.AI.Worker\")", eng);
        Assert.Contains("WindowsIdentity.GetCurrent().User?.Value", eng);
        Assert.Contains("X-Magen-Blocked", eng);
        Assert.Contains("TotalHours:D2", eng);
        Assert.Contains("w32.NativeErrorCode == 1060", eng);
        Assert.Contains("AccessDenied", eng);
    }

    [Fact]
    public void WpfApps_FixLayoutRefreshBrushesAndWhitespacePasswords()
    {
        string unlock = File.ReadAllText(Path.Combine(RepoRoot, "src", "Magen.App", "UnlockDialog.xaml"));
        string appXaml = File.ReadAllText(Path.Combine(RepoRoot, "src", "Magen.App", "MainWindow.xaml"));
        string appCs = File.ReadAllText(Path.Combine(RepoRoot, "src", "Magen.App", "MainWindow.xaml.cs"));
        string apiCs = File.ReadAllText(Path.Combine(RepoRoot, "src", "Magen.App", "MagenApiClient.cs"));
        string qaXaml = File.ReadAllText(Path.Combine(RepoRoot, "tools", "Magen.AdminQA", "MainWindow.xaml"));
        string qaCs = File.ReadAllText(Path.Combine(RepoRoot, "tools", "Magen.AdminQA", "MainWindow.xaml.cs"));

        Assert.Contains("SizeToContent=\"Height\"", unlock);
        Assert.DoesNotContain(" OR ", appXaml);
        Assert.Contains("%ProgramData%\\Magen\\logs\\magen-core.log", appXaml);
        Assert.Contains("TxtDryRunSample\" Height=\"80\" AcceptsReturn=\"True\" TextWrapping=\"Wrap\" VerticalScrollBarVisibility=\"Auto\"", appXaml);
        Assert.Contains("ApiConnectedBrush", appCs);
        Assert.Contains("_refreshPending", appCs);
        Assert.Contains("string.IsNullOrWhiteSpace(PwdNew.Password)", appCs);
        Assert.Contains("w32.NativeErrorCode == 1060", apiCs);
        Assert.Contains("TxtQaWhitelist\" AcceptsReturn=\"True\" VerticalScrollBarVisibility=\"Auto\"", qaXaml);
        Assert.Contains("_pollPending", qaCs);
        Assert.Contains("ModeDeepBrush", qaCs);
    }

    [Fact]
    public void WebUi_EnforcesLtrSvgAnchorsStep1AndSaveGuard()
    {
        string html = File.ReadAllText(Path.Combine(RepoRoot, "ui", "index.html"));
        string js = File.ReadAllText(Path.Combine(RepoRoot, "ui", "app.js"));
        Assert.Contains("id=\"curveSvg\" viewBox=\"0 0 420 140\" dir=\"ltr\"", html);
        Assert.Contains("id=\"intensitySlider\" type=\"range\" dir=\"ltr\"", html);
        Assert.Contains("id=\"diskCacheSlider\" type=\"range\" dir=\"ltr\" min=\"0\" max=\"4096\" step=\"1\"", html);
        Assert.Contains("text-anchor=\"start\"", js);
        Assert.Contains("text-anchor=\"end\"", js);
        Assert.Contains("let isSavingConfig = false;", js);
        Assert.Contains("document.addEventListener(\"keydown\"", js);
    }
}
