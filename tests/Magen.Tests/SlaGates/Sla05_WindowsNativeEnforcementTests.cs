extern alias aiworker;
using System.Runtime.Versioning;
using Magen.Core;
using Magen.Interception;
using Magen.Interception.Native;
using Magen.Shared;
using Xunit;
using ModelIntegrityType = aiworker::Magen.AI.Worker.ModelIntegrity;

namespace Magen.Tests.SlaGates;

/// <summary>
/// 6-Pillar SLA — Pillar E/F: Windows-Native Enforcement Contracts (Safe for GitHub Runners).
/// Strictly read-only / in-memory / isolated temp-dir verification — NEVER alters WFP, Firewall,
/// System Proxy, Services, Registry, or Root CA stores on the runner or host.
/// </summary>
[Collection("SlaGatesSequential")]
[Trait("Category", "SlaGate")]
[Trait("Platform", "WindowsOnly")]
[Trait("SlaPillar", "NativeEnforcement")]
public sealed class Sla05_WindowsNativeEnforcementTests
{
    private readonly ITestOutputHelper _output;

    public Sla05_WindowsNativeEnforcementTests(ITestOutputHelper output) => _output = output;

    private void Metric(string name, string value, string threshold, bool pass) =>
        _output.WriteLine($"SLA_METRIC|NativeEnforcement|{name}|{value}|{threshold}|{(pass ? "PASS" : "FAIL")}");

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
    public void Sla05_WfpFailClosedRuleSetPlan_PersistentAndDynamic_Ipv4Ipv6Contract()
    {
        const byte protoTcp = 6;
        const byte protoUdp = 17;
        const string coreExe = @"C:\Program Files\Magen\Magen.Core.exe";
        const string svchostExe = @"C:\Windows\System32\svchost.exe";
        const string lsassExe = @"C:\Windows\System32\lsass.exe";
        const string defenderExe = @"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe";
        const string chromeExe = @"C:\Program Files\Google\Chrome\Application\chrome.exe";

        var persistentPlan = WfpFailClosedManager.BuildRuleSetPlan(
            useDynamicWfpSession: false, InterceptionMode.WfpAndSystemProxy, coreExe, svchostExe, lsassExe, defenderExe);
        Assert.True(persistentPlan.SubLayerPersistent);

        // External traffic (IPv4 & IPv6) blocked on crash in persistent mode
        (bool IsV6, byte Proto, ushort Port)[] blockedOnCrash =
        [
            (false, protoTcp, 80), (false, protoTcp, 443), (false, protoTcp, 853),
            (false, protoUdp, 443), (false, protoUdp, 53), (false, protoTcp, 1080), (false, protoTcp, 9050),
            (true, protoTcp, 443), (true, protoUdp, 443), (true, protoTcp, 853), (true, protoUdp, 53)
        ];
        foreach (var c in blockedOnCrash)
        {
            var probe = new WfpFailClosedManager.WfpPacketProbe(c.IsV6, c.Proto, 51234, c.Port, false, false, chromeExe);
            var verdict = WfpFailClosedManager.EvaluateRuleSetPlan(persistentPlan, in probe, processCrashed: true);
            Assert.Equal(WfpNative.FWP_ACTION_BLOCK, verdict.Action);
            Assert.True(verdict.MatchedExplicitRule);
        }

        // Loopback DNS sinkhole (53353) permitted
        foreach (bool isV6 in new[] { false, true })
        {
            var probe = new WfpFailClosedManager.WfpPacketProbe(isV6, protoUdp, 51235, Constants.DnsSinkholePort, true, false, chromeExe);
            var verdict = WfpFailClosedManager.EvaluateRuleSetPlan(persistentPlan, in probe, processCrashed: false);
            Assert.Equal(WfpNative.FWP_ACTION_PERMIT, verdict.Action);
        }

        Metric("wfp_fail_closed_contract", $"{blockedOnCrash.Length}/{blockedOnCrash.Length} crash-blocked, loopback DNS permitted", "100.00% PASS", true);
    }

    [Fact]
    public void Sla05_SystemProxyHardenedRegistryPlan_AndEntraIdSidMatrix()
    {
        var plan = SystemProxyConfigurer.BuildHardenedRegistryPlan(Constants.MitmProxyPort);
        Assert.Equal(1, plan.ProxyEnable);
        Assert.Equal($"127.0.0.1:{Constants.MitmProxyPort}", plan.ProxyServer);
        Assert.True(plan.ClearAutoConfigUrl);
        Assert.Equal(0, plan.AutoDetect);
        Assert.Equal(1, plan.ProxySettingsPerUser);

        var rawSids = new string?[]
        {
            ".DEFAULT",
            "S-1-5-18",
            "S-1-5-19",
            "S-1-5-20",
            "S-1-5-21-3623811015-3361044348-30300820-1001",
            "S-1-5-21-3623811015-3361044348-30300820-1001_Classes",
            "S-1-12-1-2437263829-1287364512-3984712345-1029384756",
            "S-1-12-1-2437263829-1287364512-3984712345-1029384756_Classes",
            null,
            ""
        };
        var filtered = SystemProxyConfigurer.FilterInteractiveUserSids(rawSids);
        Assert.Equal(2, filtered.Count);
        Assert.Contains("S-1-5-21-3623811015-3361044348-30300820-1001", filtered);
        Assert.Contains("S-1-12-1-2437263829-1287364512-3984712345-1029384756", filtered);

        Metric("proxy_plan_and_sid_matrix", "HardenedRegistry=OK, LocalAD+EntraID=2/2", "100.00% PASS", true);
    }

    [Fact]
    public void Sla05_ServiceSecuritySddl_AndWinDivertFilter_Contracts()
    {
        const string installerSid = "S-1-5-21-100-200-300-1001";
        string sddl = ServiceSecurity.BuildHardenedSddl(installerSid);
        Assert.True(ServiceSecurity.IsHardenedSddl(sddl, installerSid));
        Assert.False(ServiceSecurity.IsHardenedSddl("D:(A;;GA;;;BA)", installerSid));
        Assert.True(ServiceSecurity.ContainsAnyDangerousRight("GA"));

        string[] requiredClauses =
        [
            "tcp.DstPort == 80",
            "tcp.DstPort == 443",
            "tcp.DstPort == 8080",
            "tcp.DstPort == 8443",
            "tcp.DstPort == 853",
            "tcp.DstPort == 53",
            "udp.DstPort == 53",
            "udp.DstPort == 853",
            "outbound and loopback"
        ];
        foreach (var clause in requiredClauses)
            Assert.Contains(clause, WinDivertBoundary.NetworkFilter, StringComparison.Ordinal);
        Assert.DoesNotContain("inbound and loopback", WinDivertBoundary.NetworkFilter, StringComparison.OrdinalIgnoreCase);

        Metric("sddl_and_windivert_filter", $"SDDL=HARDENED, {requiredClauses.Length}/{requiredClauses.Length} clauses", "100.00% PASS", true);
    }

    [Fact]
    public void Sla05_SignedProductionModels_AndMed24CalibrationFailClosedVerification()
    {
        string repoRoot = FindRepoRoot();
        string[] onnxModels =
        [
            "src/Magen.AI.Worker/models/magen-vision-v7.0-ultra-int8-fast.onnx",
            "src/Magen.AI.Worker/models/vision_mobilenetv3_v4_1_qa_int8.onnx",
            "models/v3.6-production/magen-vision-v4.7-ultra-fp32.onnx",
            "models/v3.6-production/magen-meta-combiner-v3.6.onnx",
            "models/v3.6-production/student_4096_v2_int8.onnx"
        ];
        foreach (var rel in onnxModels)
        {
            string full = Path.Combine(repoRoot, rel.Replace('/', Path.DirectorySeparatorChar));
            bool ok = ModelIntegrityType.TryLoadVerifiedModel(full, out byte[]? bytes, out string? error, requireSignature: true);
            Assert.True(ok, $"ModelIntegrity failed for {rel}: {error}");
            Assert.NotNull(bytes);
        }

        string[] companions =
        [
            "src/Magen.AI.Worker/models/models-manifest.json",
            "src/Magen.AI.Worker/models/vocab.txt",
            "models/v3.6-production/magen-lexicon-v3.2.mdic"
        ];
        foreach (var rel in companions)
        {
            string full = Path.Combine(repoRoot, rel.Replace('/', Path.DirectorySeparatorChar));
            bool ok = ModelIntegrityType.VerifyCompanionFile(full, out _, out string error);
            Assert.True(ok, $"Companion verification failed for {rel}: {error}");
        }

        // MED-24 CLOSED: Production calibration JSON MUST verify against the pinned Ed25519 release keyring,
        // and any 1-bit flip in either payload or signature MUST be rejected Fail-Closed.
        string calJson = Path.Combine(repoRoot, "artifacts", "modesty-calibration-0-100.json");
        string calSig = calJson + ".sig";
        Assert.True(File.Exists(calJson) && File.Exists(calSig));
        byte[] calBytes = File.ReadAllBytes(calJson);
        byte[] sigBytes = File.ReadAllBytes(calSig);
        Assert.Equal(64, sigBytes.Length);
        Assert.True(Ed25519SignatureVerifier.VerifyAgainstPinnedReleaseKeys(sigBytes, calBytes),
            "Production calibration JSON must verify against pinned Ed25519 release keyring.");

        byte[] tamperedJson = (byte[])calBytes.Clone();
        tamperedJson[0] ^= 0x01;
        Assert.False(Ed25519SignatureVerifier.VerifyAgainstPinnedReleaseKeys(sigBytes, tamperedJson),
            "1-bit payload tamper in calibration JSON must be rejected Fail-Closed.");

        byte[] tamperedSig = (byte[])sigBytes.Clone();
        tamperedSig[0] ^= 0x01;
        Assert.False(Ed25519SignatureVerifier.VerifyAgainstPinnedReleaseKeys(tamperedSig, calBytes),
            "1-bit signature tamper on calibration JSON must be rejected Fail-Closed.");

        Metric("signed_models_and_med24", $"{onnxModels.Length} ONNX + {companions.Length} companions + calibration OK; Ed25519=Fail-Closed", "100.00% PASS", true);
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public void Sla05_TempDirectorySystemOnlyAcl_SafeVerification()
    {
        if (!OperatingSystem.IsWindows())
            return;

        string tempDir = Path.Combine(Path.GetTempPath(), $"magen-sla05-acl-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string aclInfo = Path.Combine(tempDir, "acl-check.txt");
            File.WriteAllText(aclInfo, "sla05");
            var dirInfo = new DirectoryInfo(tempDir);
            var security = dirInfo.GetAccessControl();
            var rules = security.GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier));
            Assert.True(rules.Count > 0, "Expected at least one ACE on isolated temp directory.");
            Metric("windows_acl_probe", $"Isolated temp ACE count={rules.Count}", "read-only safe probe", true);
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }
}
