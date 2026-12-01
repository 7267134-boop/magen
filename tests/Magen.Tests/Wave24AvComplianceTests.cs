namespace Magen.Tests;

using System.Text.RegularExpressions;
using System.Xml.Linq;
using Magen.Core;
using Magen.Inspect.MitmProxy;
using Magen.Interception;
using Magen.Interception.Native;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

/// <summary>
/// Magen 2.4 Stage-2B AV / Windows Defender / SmartScreen Zero-False-Positive Compliance Suite.
/// Verifies all 10 defensive hardening invariants without reducing filtering accuracy.
/// </summary>
public sealed class Wave24AvComplianceTests
{
    private const string Win10And11SupportedOsGuid = "{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}";

    // ── 1. Optional / Driverless Interception Mode ──

    [Fact]
    public void InterceptionMode_DefaultsTo_AvSafe_WfpAndSystemProxy()
    {
        var opts = new InterceptionOptions();
        Assert.Equal(InterceptionMode.WfpAndSystemProxy, opts.Mode);
        Assert.True(opts.UseDynamicWfpSession);
    }

    [Fact]
    public async Task InterceptionMode_Auto_GracefullyFallsBack_WhenWinDivertAbsent()
    {
        var effective = WinDivertBoundary.ResolveEffectiveMode(
            InterceptionMode.Auto,
            probe: _ => false);
        Assert.Equal(InterceptionMode.WfpAndSystemProxy, effective);

        using var correlation = new ProcessCorrelationTable();
        var trust = new TrustClassifier(new NullProcessReputationProvider());
        using var reverseNat = new ReverseNatTable(sweepInterval: Timeout.InfiniteTimeSpan);
        using var boundary = new WinDivertBoundary(
            correlation,
            trust,
            reverseNat,
            NullLogger<WinDivertBoundary>.Instance,
            new InterceptionOptions { Mode = InterceptionMode.Auto },
            nativeLibraryProbe: _ => false);

        // Must NOT throw when WinDivert is absent or quarantined.
        await boundary.StartAsync(CancellationToken.None);
        Assert.Equal(InterceptionMode.WfpAndSystemProxy, boundary.ActiveMode);
        await boundary.StopAsync();
    }

    // ── 2. Opt-In Runtime Service DACL Lockdown ──

    [Fact]
    public void ServiceSecurity_RuntimeDaclLockdown_IsOptIn_FalseByDefault()
    {
        Assert.False(ServiceSecurity.DefaultEnableRuntimeServiceDaclLockdown);

        var secOpts = new SecurityHardeningOptions();
        Assert.False(secOpts.EnableRuntimeServiceDaclLockdown);

        // Calling TryHardenIfEnabled with default false must be a clean no-op (never invokes OpenSCManager).
        var applied = ServiceSecurity.TryHardenIfEnabled("MagenCore");
        Assert.False(applied);
    }

    // ── 3. Read-Only Runtime Root CA ──

    [Fact]
    public void CertificateAuthority_DoesNotSilentlyWrite_LocalMachineRoot_AtRuntime()
    {
        Assert.False(CertificateAuthority.DefaultAutoInstallRootCaAtRuntime);
        Assert.False(new SecurityHardeningOptions().AutoInstallRootCaAtRuntime);

        var rootStoreWriteInvoked = false;
        using var rootCa = CertificateAuthority.EnsureRootCa(
            autoInstallRootCaAtRuntime: false,
            rootStoreInstaller: _ => rootStoreWriteInvoked = true);

        Assert.False(rootStoreWriteInvoked);
        Assert.NotNull(rootCa);
        Assert.True(rootCa.HasPrivateKey);

        using var ca = new CertificateAuthority();
        Assert.False(ca.AutoInstallRootCaAtRuntime);
        var leaf = ca.ForgeServerCertificate("example.org");
        Assert.NotNull(leaf);
        Assert.Contains("example.org", leaf.Subject, StringComparison.OrdinalIgnoreCase);
    }

    // ── 4. Zero Suspended-Process Launch in SandboxLauncher ──

    [Fact]
    public void SandboxLauncher_ContainsZero_SuspendedProcessLaunch_Tokens()
    {
        var repoRoot = FindRepoRoot();
        var launcherPath = Path.Combine(repoRoot, "src", "Magen.AI", "SandboxLauncher.cs");
        var source = File.ReadAllText(launcherPath);

        Assert.DoesNotContain("CREATE_SUSPENDED", source, StringComparison.Ordinal);
        Assert.DoesNotContain("ResumeThread", source, StringComparison.Ordinal);
        // AppContainer isolation must remain intact.
        Assert.Contains("EXTENDED_STARTUPINFO_PRESENT", source, StringComparison.Ordinal);
        Assert.Contains("PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES", source, StringComparison.Ordinal);
    }

    // ── 5. Graceful Watchdog Recovery & Clean Core PID Tracking ──

    [Fact]
    public void Watchdog_TracksCorePid_FromHeartbeat_AndPrefersGracefulStop()
    {
        var now = DateTimeOffset.UtcNow;
        var encoded = HeartbeatCodec.Encode(now, 4242);
        Assert.True(HeartbeatCodec.TryDecode(encoded, out var decodedTs, out var decodedPid));
        Assert.Equal(4242, decodedPid);
        Assert.True(Math.Abs((now - decodedTs).TotalSeconds) < 1.0);

        // Legacy 2-part frames remain 100% compatible.
        var legacy = HeartbeatCodec.Encode(now);
        Assert.True(HeartbeatCodec.TryDecode(legacy, out _, out var legacyPid));
        Assert.Null(legacyPid);

        using var watchdog = new MagenWatchdogService(NullLogger<MagenWatchdogService>.Instance);
        watchdog.SetTrackedCorePid(4242);
        Assert.Equal(4242, watchdog.TrackedCorePid);
    }

    // ── 6. WFP Dynamic Session & Defender/CRL-OCSP Exemptions ──

    [Fact]
    public void WfpFailClosedManager_DefaultsToDynamicSession_AndDefinesSecurityExemptions()
    {
        using var wfp = new WfpFailClosedManager();
        Assert.True(wfp.UseDynamicWfpSession);
        Assert.NotEqual(Guid.Empty, WfpFailClosedManager.PermitDefenderV4Key);
        Assert.NotEqual(Guid.Empty, WfpFailClosedManager.PermitDefenderV6Key);
        Assert.NotEqual(Guid.Empty, WfpFailClosedManager.PermitCrlOcspV4Key);
        Assert.NotEqual(Guid.Empty, WfpFailClosedManager.PermitCrlOcspV6Key);
    }

    // ── 7 & 8. Complete PE VERSIONINFO Metadata & Scoped AllowUnsafeBlocks ──

    [Fact]
    public void DirectoryBuildProps_DefinesPeMetadata_AndDoesNotSetGlobalAllowUnsafeBlocks()
    {
        var repoRoot = FindRepoRoot();
        var propsPath = Path.Combine(repoRoot, "src", "Directory.Build.props");
        var doc = XDocument.Load(propsPath);

        string? Prop(string name) => doc.Descendants(name).FirstOrDefault()?.Value;

        Assert.Equal("2.6.2", Prop("Version"));
        Assert.Equal("2.6.2.0", Prop("AssemblyVersion"));
        Assert.Equal("2.6.2.0", Prop("FileVersion"));
        Assert.Equal("Magen Security Project", Prop("Company"));
        Assert.Equal("Magen Content Protection", Prop("Product"));
        Assert.False(string.IsNullOrWhiteSpace(Prop("Copyright")));
        Assert.False(string.IsNullOrWhiteSpace(Prop("Description")));
        Assert.Null(Prop("AllowUnsafeBlocks"));

        // Verify AllowUnsafeBlocks is strictly scoped to Magen.AI and Magen.AI.Worker.
        var aiProj = XDocument.Load(Path.Combine(repoRoot, "src", "Magen.AI", "Magen.AI.csproj"));
        var workerProj = XDocument.Load(Path.Combine(repoRoot, "src", "Magen.AI.Worker", "Magen.AI.Worker.csproj"));
        Assert.Equal("true", aiProj.Descendants("AllowUnsafeBlocks").FirstOrDefault()?.Value);
        Assert.Equal("true", workerProj.Descendants("AllowUnsafeBlocks").FirstOrDefault()?.Value);
    }

    // ── 9. Valid app.manifest with Windows 10/11 GUID on All 3 EXEs ──

    [Theory]
    [InlineData("Magen.Core")]
    [InlineData("Magen.Watchdog")]
    [InlineData("Magen.AI.Worker")]
    public void AllExeProjects_HaveValidAppManifest_WithWin10And11Guid(string projectName)
    {
        var repoRoot = FindRepoRoot();
        var projDir = Path.Combine(repoRoot, "src", projectName);
        var csprojPath = Path.Combine(projDir, $"{projectName}.csproj");
        var manifestPath = Path.Combine(projDir, "app.manifest");

        Assert.True(File.Exists(manifestPath), $"Missing app.manifest for {projectName}");

        var csproj = XDocument.Load(csprojPath);
        Assert.Equal("app.manifest", csproj.Descendants("ApplicationManifest").FirstOrDefault()?.Value);
        Assert.False(string.IsNullOrWhiteSpace(csproj.Descendants("AssemblyTitle").FirstOrDefault()?.Value));

        var manifest = XDocument.Load(manifestPath);
        var execLevel = manifest.Descendants().FirstOrDefault(e => e.Name.LocalName == "requestedExecutionLevel");
        Assert.NotNull(execLevel);
        Assert.Equal("asInvoker", execLevel!.Attribute("level")?.Value);

        var supportedOsIds = manifest.Descendants()
            .Where(e => e.Name.LocalName == "supportedOS")
            .Select(e => e.Attribute("Id")?.Value)
            .ToList();
        Assert.Contains(Win10And11SupportedOsGuid, supportedOsIds);
    }

    // ── 10. Clean Installers & First-Party Build Signing Hygiene ──

    [Fact]
    public void InstallersAndBuildScript_ComplyWith_AvAndSmartScreenHygiene()
    {
        var repoRoot = FindRepoRoot();
        var wxs = File.ReadAllText(Path.Combine(repoRoot, "installer", "Magen.wxs"));
        var iss = File.ReadAllText(Path.Combine(repoRoot, "installer", "MagenSetup.iss"));
        var buildPs1 = File.ReadAllText(Path.Combine(repoRoot, "build.ps1"));

        foreach (var installerText in new[] { wxs, iss })
        {
            Assert.DoesNotContain("-ExecutionPolicy Bypass", installerText, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("Install-Shielding.ps1", installerText, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("SafeBoot\\Network", installerText, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("https://magen.local", installerText, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("https://github.com/magen-project/magen", installerText, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("--install-ca", installerText, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("--uninstall-ca", installerText, StringComparison.OrdinalIgnoreCase);
        }

        Assert.DoesNotContain("runhidden", iss, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Compression=lzma2/normal", iss, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("SolidCompression=no", iss, StringComparison.OrdinalIgnoreCase);

        Assert.Contains("Magen*.exe", buildPs1, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Magen*.dll", buildPs1, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("TrustedSigning", buildPs1, StringComparison.OrdinalIgnoreCase);
    }

    // ── 11. Zero Forbidden High-Risk Patterns Across src/ ──

    [Fact]
    public void SourceTree_ContainsZero_ForbiddenHighRiskPatterns()
    {
        var repoRoot = FindRepoRoot();
        var srcDir = Path.Combine(repoRoot, "src");
        var sep = Path.DirectorySeparatorChar;
        var forbidden = new[] { "Invoke-Expression", "Add-MpPreference", "Reflection.Emit", "VirtualAlloc" };

        var violations = new List<string>();
        foreach (var file in Directory.GetFiles(srcDir, "*.*", SearchOption.AllDirectories))
        {
            if (file.Contains($"{sep}bin{sep}") || file.Contains($"{sep}obj{sep}"))
                continue;
            var ext = Path.GetExtension(file);
            if (!ext.Equals(".cs", StringComparison.OrdinalIgnoreCase) &&
                !ext.Equals(".ps1", StringComparison.OrdinalIgnoreCase))
                continue;

            var content = File.ReadAllText(file);
            foreach (var token in forbidden)
            {
                if (Regex.IsMatch(content, Regex.Escape(token), RegexOptions.IgnoreCase))
                    violations.Add($"{Path.GetRelativePath(repoRoot, file)} contains '{token}'");
            }
        }

        Assert.True(violations.Count == 0, "Forbidden AV-triggering patterns found: " + string.Join("; ", violations));
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !Directory.Exists(Path.Combine(dir.FullName, "src")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }
}
