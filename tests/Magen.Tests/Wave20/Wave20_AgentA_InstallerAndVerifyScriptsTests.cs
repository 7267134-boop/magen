using System.IO;
using System.Xml.Linq;
using Xunit;

namespace Magen.Tests.Wave20;

/// <summary>
/// Wave 20 Agent A (SCR-20261226-20): Installers, Verify-MagenVM, Merge-And-Build &amp; PS 5.1 Safety.
/// Covers MED-123, 124, 125, 126, 128, 129.
/// </summary>
public sealed class Wave20_AgentA_InstallerAndVerifyScriptsTests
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
    public void MED123_124_VerifyMagenVmAndCheckInstalled_NeverFalsePassAndExecuteXunit()
    {
        var verify = File.ReadAllText(Path.Combine(RepoRoot(), "installer", "Verify-MagenVM.ps1"));
        var check = File.ReadAllText(Path.Combine(RepoRoot(), "installer", "Check-MagenInstalled.ps1"));

        // MED-123: explicit 401/403 status code checks in both scripts
        Assert.Contains("$statusCode -in @(401, 403)", verify);
        Assert.Contains("$statusCode -in @(401, 403)", check);
        Assert.Contains("Magen 3.7.3", verify);
        // MED-124: Verify-MagenVM actually invokes Magen.Tests.dll and checks $ExpectedMinXunitTests
        Assert.Contains("dotnet exec $testDll -result-junit", verify);
        Assert.Contains("$totalTests -ge $ExpectedMinXunitTests", verify);
        // Check-MagenInstalled includes Magen.App.exe, vocab.txt, signing pub, sni-bypass-il.json
        Assert.Contains("Magen.App.exe", check);
        Assert.Contains(@"models\vocab.txt", check);
        Assert.Contains(@"models\magen-model-signing.pub", check);
        Assert.Contains(@"artifacts\sni-bypass-il.json", check);
    }

    [Fact]
    public void MED125_126_MagenSetupIssAndMagenWxs_CleanUninstallAndIncludeMagenApp()
    {
        var iss = File.ReadAllText(Path.Combine(RepoRoot(), "installer", "MagenSetup.iss"));
        Assert.Contains("procedure StopServiceAndWait", iss);
        Assert.Contains("Magen.AI.Worker.exe", iss);
        Assert.Contains("CheckNetIsolation.exe", iss);
        // Preserve CrossWave_01 locks
        Assert.Contains("Pos('@', DomainPart) = 0", iss);
        Assert.Contains("WasAlreadyInstalled", iss);
        Assert.Contains("CloseHandle", iss);

        var wxsPath = Path.Combine(RepoRoot(), "installer", "Magen.wxs");
        var doc = XDocument.Load(wxsPath); // Must remain valid XML
        Assert.NotNull(doc.Root);
        var wxs = File.ReadAllText(wxsPath);
        Assert.Contains("Magen.App.exe", wxs);
        Assert.Contains("dictionary-he-en.json", wxs);
        Assert.Contains("Check-MagenInstalled.ps1", wxs);
        Assert.Contains("WIX_UPGRADE_DETECTED", wxs);
        Assert.Contains("CA_RemoveProgramDataSecrets", wxs);
        Assert.Contains("Bitness=\"always64\"", wxs);
        Assert.DoesNotContain("Magen 3.2 -", wxs);
    }

    [Fact]
    public void MED128_129_MergeAndBuildAndInstallRootCa_FixedMappingsAndPs51Safe()
    {
        var merge = File.ReadAllText(Path.Combine(RepoRoot(), "Merge-And-Build-Magen-Final.ps1"));
        Assert.Contains("\"Magen.sln\"                = \"src/Magen.sln\"", merge);
        Assert.Contains("\"Directory.Build.props\"    = \"src/Directory.Build.props\"", merge);
        Assert.Contains("\"Magen.Interception-Native\" = \"src/Magen.Interception/Native\"", merge);
        Assert.Contains("\"Magen.App\"                 = \"src/Magen.App\"", merge);
        Assert.Contains("$protectedRoot in @($QaVerifiedDir, $V3Dir, $AutomationDir, $PSScriptRoot)", merge);

        var ca = File.ReadAllText(Path.Combine(RepoRoot(), "installer", "Install-RootCA.ps1"));
        Assert.Contains("ToUniversalTime()", ca);
        Assert.Contains("$ErrorActionPreference = \"Continue\"", ca);
        Assert.Contains("certutil.exe -store My", ca);
        Assert.Contains("if ($null -ne $rsaKey) { $rsaKey.Dispose() }", ca);
        // Preserve CrossWave_01 locks
        Assert.Contains("Magen Local Filtering CA", ca);
        Assert.Contains("ca=1&pathlength=0", ca);
        Assert.Contains("KeySize -ge 4096", ca);
    }
}
