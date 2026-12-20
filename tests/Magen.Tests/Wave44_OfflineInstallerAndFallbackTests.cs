extern alias aiworker;

using System;
using System.Buffers.Binary;
using System.IO;
using System.Linq;
using System.Net;
using Magen.FastPath;
using Magen.Inspect.MitmProxy;
using Magen.Interception;
using Magen.Shared;
using Xunit;
using InspectDi = Magen.Inspect.DependencyInjection;
using WorkerMain = aiworker::Magen.AI.Worker.WorkerMain;

namespace Magen.Tests;

/// <summary>
/// Wave 44 — Verifies 100% offline VM installer hardening (MagenSetup.iss + bundled VC++ x64),
/// Windows Service CWD=System32 path resilience (UseContentRoot + AppContext.BaseDirectory),
/// and multi-version asset/model fallback ladders (DNS, MDIC dictionary, calibration, ONNX).
/// </summary>
public sealed class Wave44_OfflineInstallerAndFallbackTests
{
    [Fact]
    public void ServiceConfigSearchPaths_IncludeAppContextBaseDirectoryArtifacts()
    {
        var expectedTrust = Path.Combine(AppContext.BaseDirectory, "artifacts", "trust-policy.json");
        var expectedDynamic = Path.Combine(AppContext.BaseDirectory, "artifacts", "dynamic-filtering.json");

        Assert.Contains(expectedTrust, Constants.TrustPolicySearchPaths, StringComparer.OrdinalIgnoreCase);
        Assert.Contains(expectedDynamic, Constants.DynamicProfileSearchPaths, StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void DnsSourceFetcher_DiscoverBestVersionedDnsSeed_PrefersSignedHighestVersion()
    {
        var tmpDir = Path.Combine(Path.GetTempPath(), $"magen-w44-dns-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        try
        {
            var v25 = Path.Combine(tmpDir, "magen-dns-v2.5-categorized.tsv.gz");
            var v32 = Path.Combine(tmpDir, "magen-dns-v3.2-categorized.tsv.gz");
            var v35Signed = Path.Combine(tmpDir, "magen-dns-v3.5-categorized.tsv.gz");
            var v40Unsigned = Path.Combine(tmpDir, "magen-dns-v4.0-categorized.tsv.gz");

            File.WriteAllBytes(v25, new byte[] { 1 });
            File.WriteAllBytes(v25 + ".sig", new byte[64]);
            File.WriteAllBytes(v32, new byte[] { 2 });
            File.WriteAllBytes(v32 + ".sig", new byte[64]);
            File.WriteAllBytes(v35Signed, new byte[] { 3 });
            File.WriteAllBytes(v35Signed + ".sig", new byte[64]);
            File.WriteAllBytes(v40Unsigned, new byte[] { 4 });

            var chosen = DnsSourceFetcher.DiscoverBestVersionedDnsSeed(new[] { tmpDir });
            Assert.Equal(Path.GetFullPath(v35Signed), chosen, ignoreCase: true);
        }
        finally
        {
            Directory.Delete(tmpDir, recursive: true);
        }
    }

    [Fact]
    public void InspectDependencyInjection_EnumerateVersionedCandidates_DiscoversFallbackMdicAndCalibration()
    {
        var tmpDir = Path.Combine(Path.GetTempPath(), $"magen-w44-assets-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        try
        {
            var mdic2 = Path.Combine(tmpDir, "dictionary_v2.mdic");
            var mdic3 = Path.Combine(tmpDir, "magen-lexicon-v3.2.mdic");
            var cal45 = Path.Combine(tmpDir, "modesty-calibration-0-100-v4.5.json");
            var cal47 = Path.Combine(tmpDir, "modesty-calibration-0-100-v4.7.json");

            File.WriteAllBytes(mdic2, new byte[] { 1 });
            File.WriteAllBytes(mdic3, new byte[] { 2 });
            File.WriteAllText(cal45, "{}");
            File.WriteAllText(cal47, "{}");

            var dicts = InspectDi.EnumerateVersionedCandidates(
                new[] { tmpDir }, new[] { "dictionary_v*.mdic", "magen-lexicon-v*.mdic" }).ToList();
            Assert.Equal(2, dicts.Count);
            Assert.Contains(Path.GetFullPath(mdic2), dicts, StringComparer.OrdinalIgnoreCase);
            Assert.Contains(Path.GetFullPath(mdic3), dicts, StringComparer.OrdinalIgnoreCase);

            var cals = InspectDi.EnumerateVersionedCandidates(
                new[] { tmpDir }, new[] { "modesty-calibration-0-100*.json" }).ToList();
            Assert.Equal(2, cals.Count);
            Assert.Equal(Path.GetFullPath(cal47), cals[0], ignoreCase: true);
        }
        finally
        {
            Directory.Delete(tmpDir, recursive: true);
        }
    }

    [Fact]
    public void WorkerMain_ModelLadders_IncludeV36ProductionSubfolder_AndFallbackWhenEnvModelMissing()
    {
        Assert.Contains("v3.6-production/magen-vision-v4.7-ultra-fp32.onnx", WorkerMain.DefaultVisionModelCandidates);
        Assert.Contains("v3.6-production/student_4096_v2_int8.onnx", WorkerMain.DefaultTextModelCandidates);
        Assert.Contains("v3.6-production/yolo11n_person1c_roi_320_int8.onnx", WorkerMain.DefaultYoloModelCandidates);

        // Path traversal must still be strictly rejected
        Assert.False(WorkerMain.TryResolveModelFromLadder(
            "..\\..\\windows\\system32\\evil.onnx",
            WorkerMain.DefaultVisionModelCandidates,
            out _,
            out _));

        // Missing safe env var falls back to an existing candidate in the ladder (if any model is staged in BaseDirectory/models)
        var modelsDir = Path.Combine(AppContext.BaseDirectory, "models");
        if (Directory.Exists(modelsDir) &&
            WorkerMain.DefaultVisionModelCandidates.Any(c => File.Exists(Path.Combine(modelsDir, c.Replace('/', Path.DirectorySeparatorChar)))))
        {
            var ok = WorkerMain.TryResolveModelFromLadder(
                "nonexistent-vision-v99.onnx",
                WorkerMain.DefaultVisionModelCandidates,
                out var resolved,
                out var err);
            Assert.True(ok, err);
            Assert.True(File.Exists(resolved), $"Expected fallback to existing model, got '{resolved}'");
            Assert.DoesNotContain("nonexistent-vision-v99.onnx", resolved, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void OfflineInstallerAndServiceHosts_MeetWave44CompatibilityAndHygieneContract()
    {
        var repoRoot = FindRepoRoot();
        var iss = File.ReadAllText(Path.Combine(repoRoot, "installer", "MagenSetup.iss"));
        var coreProgram = File.ReadAllText(Path.Combine(repoRoot, "src", "Magen.Core", "Program.cs"));
        var watchdogProgram = File.ReadAllText(Path.Combine(repoRoot, "src", "Magen.Watchdog", "Program.cs"));

        // Offline installer VC++ x64 bundling, Windows 10 1809+ MinVersion, and built-in VM guide/verifier
        Assert.Contains("MinVersion=10.0.17763", iss, StringComparison.Ordinal);
        Assert.Contains("BundleVcRedist", iss, StringComparison.Ordinal);
        Assert.Contains("vc_redist.x64.exe", iss, StringComparison.Ordinal);
        Assert.Contains("NeedsVcRedistX64", iss, StringComparison.Ordinal);
        Assert.Contains("Check-MagenInstalled.ps1", iss, StringComparison.Ordinal);
        Assert.Contains("EASY-VM-INSTALL-GUIDE-HE.md", iss, StringComparison.Ordinal);
        Assert.DoesNotContain("runhidden", iss, StringComparison.OrdinalIgnoreCase);

        // Bundled docs & verifier script exist in repository
        Assert.True(File.Exists(Path.Combine(repoRoot, "installer", "Check-MagenInstalled.ps1")));
        Assert.True(File.Exists(Path.Combine(repoRoot, "docs", "EASY-VM-INSTALL-GUIDE-HE.md")));

        // Service hosts explicitly pin ContentRoot to AppContext.BaseDirectory
        Assert.Contains(".UseContentRoot(AppContext.BaseDirectory)", coreProgram, StringComparison.Ordinal);
        Assert.Contains(".UseContentRoot(AppContext.BaseDirectory)", watchdogProgram, StringComparison.Ordinal);
        Assert.Contains("MagenFileLoggerProvider", coreProgram, StringComparison.Ordinal);

        // Native Desktop Control Center (Magen.App.exe) installed instead of browser URL shortcut,
        // and CreateProcessW passes CoreExePath explicitly (never empty string '').
        Assert.Contains("Magen.App.exe", iss, StringComparison.Ordinal);
        Assert.DoesNotContain("Filename: \"http://127.0.0.1:8099/\"", iss, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("CreateProcessW(\r\n       CoreExePath,".Replace("\r\n", Environment.NewLine), iss.Replace("\r\n", Environment.NewLine).Replace("\n", Environment.NewLine), StringComparison.Ordinal);
        Assert.True(File.Exists(Path.Combine(repoRoot, "src", "Magen.App", "Magen.App.csproj")));
        Assert.True(File.Exists(Path.Combine(repoRoot, "src", "Magen.App", "app.manifest")));
    }

    [Fact]
    public void SystemProxyConfigurer_IsInteractiveUserSid_MatchesOnlyRealUserHives()
    {
        Assert.True(SystemProxyConfigurer.IsInteractiveUserSid("S-1-5-21-3623811015-3361044348-30300820-1001"));
        Assert.True(SystemProxyConfigurer.IsInteractiveUserSid("s-1-5-21-100-200-300-500"));
        Assert.False(SystemProxyConfigurer.IsInteractiveUserSid("S-1-5-21-3623811015-3361044348-30300820-1001_Classes"));
        Assert.False(SystemProxyConfigurer.IsInteractiveUserSid(".DEFAULT"));
        Assert.False(SystemProxyConfigurer.IsInteractiveUserSid("S-1-5-18"));
        Assert.False(SystemProxyConfigurer.IsInteractiveUserSid("S-1-5-19"));
        Assert.False(SystemProxyConfigurer.IsInteractiveUserSid("S-1-5-20"));
        Assert.False(SystemProxyConfigurer.IsInteractiveUserSid(""));
        Assert.False(SystemProxyConfigurer.IsInteractiveUserSid(null));
    }

    [Fact]
    public void MitmProxyCore_MagenDnsQueryAndResponseParser_HandlesAllowedAndSinkholeBlocked()
    {
        Assert.True(MitmProxyCore.TryBuildDnsAQuery("example.com", out var query, out var txId));
        Assert.True(query.Length > 12);

        // 1. NXDOMAIN response (RCODE=3) -> must be marked blocked
        var nxResp = (byte[])query.Clone();
        nxResp[2] = 0x81; // QR=1, RD=1
        nxResp[3] = 0x83; // RA=1, RCODE=3 (NXDOMAIN)
        Assert.True(MitmProxyCore.TryParseDnsResponse(nxResp, txId, out var nxIps, out var nxBlocked));
        Assert.True(nxBlocked);
        Assert.Empty(nxIps);

        // 2. Valid A-record response (93.184.216.34)
        var okResp = new byte[query.Length + 16];
        Buffer.BlockCopy(query, 0, okResp, 0, query.Length);
        okResp[2] = 0x81;
        okResp[3] = 0x80; // NOERROR
        BinaryPrimitives.WriteUInt16BigEndian(okResp.AsSpan(6, 2), 1); // ANCOUNT=1
        var off = query.Length;
        okResp[off] = 0xC0; okResp[off + 1] = 0x0C; // compression pointer to QNAME
        BinaryPrimitives.WriteUInt16BigEndian(okResp.AsSpan(off + 2, 2), 1);  // TYPE=A
        BinaryPrimitives.WriteUInt16BigEndian(okResp.AsSpan(off + 4, 2), 1);  // CLASS=IN
        BinaryPrimitives.WriteUInt32BigEndian(okResp.AsSpan(off + 6, 4), 60); // TTL=60
        BinaryPrimitives.WriteUInt16BigEndian(okResp.AsSpan(off + 10, 2), 4); // RDLENGTH=4
        okResp[off + 12] = 93; okResp[off + 13] = 184; okResp[off + 14] = 216; okResp[off + 15] = 34;

        Assert.True(MitmProxyCore.TryParseDnsResponse(okResp, txId, out var okIps, out var okBlocked));
        Assert.False(okBlocked);
        Assert.Single(okIps);
        Assert.Equal(IPAddress.Parse("93.184.216.34"), okIps[0]);

        // 3. Sinkhole 0.0.0.0 A-record -> must be marked blocked
        okResp[off + 12] = 0; okResp[off + 13] = 0; okResp[off + 14] = 0; okResp[off + 15] = 0;
        Assert.True(MitmProxyCore.TryParseDnsResponse(okResp, txId, out _, out var zeroBlocked));
        Assert.True(zeroBlocked);
    }

    [Fact]
    public void NativeAdminQaDesktopApp_ExistsOutsideSrc_AndUsesLivePortsAndStdinPiping()
    {
        var repoRoot = FindRepoRoot();
        var adminDir = Path.Combine(repoRoot, "tools", "Magen.AdminQA");
        Assert.True(Directory.Exists(adminDir), "Missing separate tools/Magen.AdminQA desktop app directory");

        string[] requiredFiles =
        {
            "Magen.AdminQA.csproj",
            "app.manifest",
            "App.xaml",
            "MainWindow.xaml",
            "MainWindow.xaml.cs",
            "AdminQaEngine.cs",
            "MagenAdminQA.iss"
        };
        foreach (var rel in requiredFiles)
            Assert.True(File.Exists(Path.Combine(adminDir, rel)), $"Missing Admin QA desktop file: {rel}");

        var engineCs = File.ReadAllText(Path.Combine(adminDir, "AdminQaEngine.cs"));
        var adminIss = File.ReadAllText(Path.Combine(adminDir, "MagenAdminQA.iss"));
        Assert.Contains("DnsSinkholePort = 53353", engineCs, StringComparison.Ordinal);
        Assert.Contains("MitmProxyPort = 8080", engineCs, StringComparison.Ordinal);
        Assert.Contains("--seed-install-credentials", engineCs, StringComparison.Ordinal);
        Assert.DoesNotContain("--password=", engineCs, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Magen.AdminQA.exe", adminIss, StringComparison.Ordinal);
        Assert.Contains("magen-runtime", adminIss, StringComparison.Ordinal);
    }

    [Fact]
    public void SeparateAdminQaKit_ExistsAndStaysIsolatedFromProductionSource()
    {
        var repoRoot = FindRepoRoot();
        var kitRoot = Path.Combine(repoRoot, "qa-admin-kit");
        Assert.True(Directory.Exists(kitRoot), "Missing separate qa-admin-kit directory");

        string[] requiredFiles =
        {
            "1-Start-Magen-QA-Instant.cmd",
            "2-Open-Admin-QA-Studio.cmd",
            "3-Stop-And-Uninstall-QA.cmd",
            "README-QA-ADMIN-LAB-HE.md",
            Path.Combine("scripts", "Quick-Start-Magen-QA.ps1"),
            Path.Combine("scripts", "Quick-Uninstall-Magen-QA.ps1"),
            Path.Combine("scripts", "Start-Admin-QA-Server.ps1"),
            Path.Combine("web", "admin-qa.html")
        };

        foreach (var rel in requiredFiles)
        {
            var full = Path.Combine(kitRoot, rel);
            Assert.True(File.Exists(full), $"Missing QA Admin Kit file: {rel}");
        }

        // Verify QA Admin scripts never use forbidden AV/security bypass patterns and always use STDIN piping
        var quickStart = File.ReadAllText(Path.Combine(kitRoot, "scripts", "Quick-Start-Magen-QA.ps1"));
        var serverPs1 = File.ReadAllText(Path.Combine(kitRoot, "scripts", "Start-Admin-QA-Server.ps1"));
        Assert.Contains("--seed-install-credentials", quickStart, StringComparison.Ordinal);
        Assert.DoesNotContain("--password=", quickStart, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Invoke-Expression", serverPs1, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Add-MpPreference", serverPs1, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("/api/auth/unlock", serverPs1, StringComparison.Ordinal);
        Assert.Contains("/qa/dns-search", serverPs1, StringComparison.Ordinal);
        Assert.Contains("/qa/logs", serverPs1, StringComparison.Ordinal);
        Assert.Contains("/qa/network", serverPs1, StringComparison.Ordinal);
        Assert.Contains("/qa/explain-filter", serverPs1, StringComparison.Ordinal);
        Assert.Contains("/qa/benchmark/speed", serverPs1, StringComparison.Ordinal);
        Assert.Contains("/qa/tests/run-suite", serverPs1, StringComparison.Ordinal);
        Assert.Contains("/qa/probe/dns-batch", serverPs1, StringComparison.Ordinal);
        Assert.Contains("/qa/probe/image", serverPs1, StringComparison.Ordinal);
        Assert.Contains("/qa/probe/web-search", serverPs1, StringComparison.Ordinal);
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
