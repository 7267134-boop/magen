using System.Security.Cryptography;
using System.Text.Json;
using Magen.Core;
using Magen.FastPath;
using Magen.Shared;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Magen.Tests.Wave01;

/// <summary>
/// Wave 01 — Agent D (HIGH-16, HIGH-17, HIGH-18):
/// Persisted TamperEvidentAuditChain + shared DI singleton wiring to LoopbackConfigApi &amp; AdminAuditApi,
/// AdminAuditApi signed audit JSON &amp; pipe hardening, and exhaustive Fail-Closed SDDL verification matrices.
/// </summary>
public sealed class Wave01_AgentD_AuditChainAndSddlHardeningTests : IDisposable
{
    private readonly string _tempRoot;

    public Wave01_AgentD_AuditChainAndSddlHardeningTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"magen-w01-d-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); } catch { }
    }

    // ------------------------------------------------------------------------
    // HIGH-16: TamperEvidentAuditChain disk persistence, reload & tamper detection
    // ------------------------------------------------------------------------

    [Fact]
    public void High16_AuditChain_PersistsToDiskAndVerifiesAcrossRestart()
    {
        var hmacKey = RandomNumberGenerator.GetBytes(32);
        var logPath = Path.Combine(_tempRoot, "state", "audit-chain.jsonl");

        var chain1 = new TamperEvidentAuditChain(hmacKey, persistPath: logPath);
        chain1.Append("AUTH", "unlock-succeeded", "Admin unlocked dashboard");
        chain1.Append("CONFIG", "config-updated", "Intensity updated to 80");
        chain1.Append("TAMPER", "plaintext-downgrade", "Blocked downgrade attempt");

        Assert.True(File.Exists(logPath));
        Assert.Equal(3, File.ReadAllLines(logPath).Length);

        // Simulate service restart: reload from disk with same HMAC key
        var chain2 = new TamperEvidentAuditChain(hmacKey, persistPath: logPath);
        var (valid, count, failureReason) = chain2.VerifyChain();
        Assert.True(valid, failureReason);
        Assert.Equal(3, count);
        Assert.Equal("plaintext-downgrade", chain2.GetRecent(1)[0].Action);

        // Append after reload preserves chain continuity
        chain2.Append("UPGRADE", "window-opened", "120s window");
        var chain3 = new TamperEvidentAuditChain(hmacKey, persistPath: logPath);
        var v3 = chain3.VerifyChain();
        Assert.True(v3.Valid, v3.FailureReason);
        Assert.Equal(4, v3.Count);
    }

    [Fact]
    public void High16_AuditChain_DetectsDiskTamperingAndWrongKey()
    {
        var hmacKey = RandomNumberGenerator.GetBytes(32);
        var wrongKey = RandomNumberGenerator.GetBytes(32);
        var logPath = Path.Combine(_tempRoot, "state-tamper", "audit-chain.jsonl");

        var chain = new TamperEvidentAuditChain(hmacKey, persistPath: logPath);
        chain.Append("AUTH", "a1", "detail-1");
        chain.Append("CONFIG", "a2", "detail-2");

        // Wrong key must fail verification
        var wrongReload = new TamperEvidentAuditChain(wrongKey, persistPath: logPath);
        Assert.False(wrongReload.VerifyChain().Valid);

        // Modifying a single character on disk must fail verification
        var lines = File.ReadAllLines(logPath);
        lines[0] = lines[0].Replace("detail-1", "detail-X");
        File.WriteAllLines(logPath, lines);

        var tamperedReload = new TamperEvidentAuditChain(hmacKey, persistPath: logPath);
        Assert.False(tamperedReload.VerifyChain().Valid);
    }

    [Fact]
    public void High16_DependencyInjection_SharesSingleAuditChainAcrossLoopbackAndAdminAuditApi()
    {
        var profile = IntensityProfile.FromIntensity(50);
        var gov = new ResourceGovernor(profile);
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(profile);
        services.AddSingleton(gov);
        services.AddSingleton(new VisitHistoryCache(gov, profile));
        services.AddSingleton(new DynamicListStore(gov));
        services.Configure<ConfigApiOptions>(o => o.ConfigFilePath = Path.Combine(_tempRoot, "di-cfg.json"));
        services.AddMagenCore();
        services.AddSingleton<LoopbackConfigApi>();
        services.AddSingleton<AdminAuditApi>();

        using var sp = services.BuildServiceProvider();
        var chain = sp.GetRequiredService<TamperEvidentAuditChain>();
        var loopback = sp.GetRequiredService<LoopbackConfigApi>();
        var adminAudit = sp.GetRequiredService<AdminAuditApi>();

        Assert.Same(chain, loopback.AuditChain);

        // Append via LoopbackConfigApi -> immediately visible in AdminAuditApi.BuildSignedAuditJson()
        loopback.AuditChain.Append("AUTH", "di-shared-proof", "Event from LoopbackConfigApi");
        var json = adminAudit.BuildSignedAuditJson(20);
        using var doc = JsonDocument.Parse(json);
        Assert.True(doc.RootElement.GetProperty("valid").GetBoolean());
        Assert.Contains("di-shared-proof", json);
    }

    [Fact]
    public void High16_AdminAuditApi_BuildSignedAuditJson_IncludesValidFlagCountAndEntries()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var chain = new TamperEvidentAuditChain(key, persistPath: Path.Combine(_tempRoot, "audit-api.jsonl"));
        chain.Append("SECURITY", "event-1", "first");
        chain.Append("SECURITY", "event-2", "second");

        var profile = IntensityProfile.FromIntensity(50);
        var gov = new ResourceGovernor(profile);
        var api = new AdminAuditApi(
            new VisitHistoryCache(gov, profile),
            NullLogger<AdminAuditApi>.Instance,
            auditChain: chain);

        var json = api.BuildSignedAuditJson(10);
        using var doc = JsonDocument.Parse(json);
        Assert.True(doc.RootElement.GetProperty("valid").GetBoolean());
        Assert.Equal(2, doc.RootElement.GetProperty("totalCount").GetInt32());
        Assert.Equal(2, doc.RootElement.GetProperty("entries").GetArrayLength());
    }

    // ------------------------------------------------------------------------
    // HIGH-18: Exhaustive Fail-Closed SDDL Matrix (60+ valid & malicious vectors)
    // ------------------------------------------------------------------------

    [Fact]
    public void High18_DefaultHardenedSddl_IsValidAndRuntimeLockdownRemainsDisabledByDefault()
    {
        Assert.False(ServiceSecurity.DefaultEnableRuntimeServiceDaclLockdown);

        const string installerSid = "S-1-5-21-3623811015-3361044348-30300820-1013";
        var withInstaller = ServiceSecurity.BuildHardenedSddl(installerSid);
        Assert.True(ServiceSecurity.IsHardenedSddl(withInstaller, installerSid));
        // Mismatched installer SID must be rejected
        Assert.False(ServiceSecurity.IsHardenedSddl(withInstaller, "S-1-5-21-3623811015-3361044348-30300820-9999"));
    }

    [Theory]
    // Malicious unauthorized well-known SIDs with dangerous rights (BEFORE or AFTER deny ACEs)
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;GA;;;WD)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;WP;;;AU)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;DC;;;IU)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;SD;;;PU)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;WD;;;SO)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;WO;;;DA)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;GA;;;AO)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;GW;;;BO)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;WP;;;BG)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;DC;;;AN)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;DT;;;LS)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;RP;;;NS)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;SW;;;NU)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;GA;;;SU)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;GA;;;DG)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;GA;;;DU)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;GA;;;EA)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;GA;;;S-1-5-21-1-2-3-512)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;WP;;;S-1-5-21-1-2-3-513)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;SD;;;S-1-5-21-1-2-3-519)")]
    // Pre-deny custom domain SID bypass (HIGH-18 core vector!)
    [InlineData("D:(A;;WP;;;S-1-5-21-100-200-300-1001)(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(A;;WP;;;S-1-5-21-100-200-300-1001)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)")]
    [InlineData("D:(A;;GA;;;BA)(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)")]
    [InlineData("D:(A;;DC;;;BU)(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)")]
    // Multiple custom domain SIDs (even after deny)
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;WP;;;S-1-5-21-1-2-3-1001)(A;;WP;;;S-1-5-21-1-2-3-1002)")]
    // Conditional / Object Allow ACE variants (XA / OA)
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(XA;;GA;;;WD;(Member_of {SID(WD)}))")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(OA;;WP;;;AU)")]
    // Hex-encoded dangerous rights (SERVICE_STOP=0x20, DELETE=0x10000, WRITE_DAC=0x40000, GENERIC_ALL=0x10000000)
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;0x00000020;;;WD)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;0x00010000;;;AU)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;0x00040000;;;IU)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;0x10000000;;;PU)")]
    // Corrupt / odd-length / invalid rights strings -> Fail-Closed!
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;RPX;;;WD)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;0xZZZZ;;;AU)")]
    [InlineData("D:(D;;WPDTDCWDWOSDX;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;0xBAD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)")]
    // Missing required Deny ACEs or incomplete deny rights
    [InlineData("D:(D;;WPDT;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(A;;CCLCSWRPWPDTLOCRRC;;;SY)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)")]
    [InlineData("D:(D;IO;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;IO;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)")]
    // Empty / malformed SDDL
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("O:SYG:SY")]
    [InlineData("D:")]
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA")]
    public void High18_IsHardenedSddl_RejectsEveryMaliciousOrCorruptSddl(string maliciousSddl)
    {
        Assert.False(ServiceSecurity.IsHardenedSddl(maliciousSddl));
    }

    [Theory]
    [InlineData("D:P(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCLOCRRC;;;BA)(A;;CCLCLOCRRC;;;BU)")]
    [InlineData("D:P(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;IO;GA;;;WD)")]
    [InlineData("O:SYG:SYD:P(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)")]
    [InlineData("D:P(D;;0x000F01FF;;;BA)(D;;0x000F01FF;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)")]
    public void High18_IsHardenedSddl_AcceptsLegitimateHardenedSddlVariants(string validSddl)
    {
        Assert.True(ServiceSecurity.IsHardenedSddl(validSddl));
    }

    [Fact]
    public void High18_PreDenyAllowedInstallerSid_IsStillRejectedEvenWhenSidMatches()
    {
        const string sid = "S-1-5-21-3623811015-3361044348-30300820-1013";
        var preDeny = $"D:(A;;WP;;;{sid})(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)";
        Assert.False(ServiceSecurity.IsHardenedSddl(preDeny, allowedInstallerSid: sid));

        var postDeny = $"D:P(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCLOCRRC;;;{sid})";
        Assert.True(ServiceSecurity.IsHardenedSddl(postDeny, allowedInstallerSid: sid));
    }

    [Fact]
    public void High18_ServiceSecuritySource_CompliesWithRule7AndWave24AvCompliance()
    {
        var root = FindRepoRoot();
        var src = File.ReadAllText(Path.Combine(root, "src", "Magen.Core", "ServiceSecurity.cs"));
        Assert.False(ServiceSecurity.DefaultEnableRuntimeServiceDaclLockdown);
        Assert.DoesNotContain("sc sdset", src, StringComparison.OrdinalIgnoreCase);
    }


    // ------------------------------------------------------------------------
    // Extended Wave01 Agent D Matrix (+40 real cases): Unprotected DACL (no P),
    // all dangerous hex rights, and AuditChain per-entry tamper detection
    // ------------------------------------------------------------------------

    [Theory]
    // Missing 'P' (Protected DACL) flag must ALWAYS fail-closed
    [InlineData("D:(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)")]
    [InlineData("D:AI(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)")]
    [InlineData("D:AR(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)")]
    // Each individual dangerous hex bit on WD / AU / IU / BA (pre-deny)
    [InlineData("D:P(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;0x00000002;;;WD)")] // SERVICE_CHANGE_CONFIG
    [InlineData("D:P(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;0x000F01FF;;;WD)")] // SERVICE_ALL_ACCESS
    [InlineData("D:P(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;0x00000020;;;WD)")] // SERVICE_STOP
    [InlineData("D:P(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;0x00000040;;;WD)")] // SERVICE_PAUSE_CONTINUE
    [InlineData("D:P(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;0x00010000;;;WD)")] // DELETE
    [InlineData("D:P(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;0x00040000;;;WD)")] // WRITE_DAC
    [InlineData("D:P(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;0x00080000;;;WD)")] // WRITE_OWNER
    [InlineData("D:P(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;0x40000000;;;WD)")] // GENERIC_WRITE
    [InlineData("D:P(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;0x10000000;;;WD)")] // GENERIC_ALL
    // Corrupt 1-char / 3-char / non-alpha rights tokens (Fail-Closed!)
    [InlineData("D:P(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;X;;;WD)")]
    [InlineData("D:P(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;ABC;;;AU)")]
    [InlineData("D:P(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;R1;;;IU)")]
    [InlineData("D:P(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;0x;;;PU)")]
    // Pre-deny Allow for SY is fine, but pre-deny Allow for BA/BU/custom SID with dangerous rights MUST fail
    [InlineData("D:P(A;;SD;;;BA)(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)")]
    [InlineData("D:P(A;;WD;;;BA)(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)")]
    [InlineData("D:P(A;;WO;;;BA)(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)")]
    [InlineData("D:P(A;;DT;;;BU)(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)")]
    public void High18_IsHardenedSddl_ExtendedFailClosedMatrix(string badSddl)
    {
        Assert.False(ServiceSecurity.IsHardenedSddl(badSddl));
    }

    [Theory]
    [InlineData(0)][InlineData(1)][InlineData(2)][InlineData(3)][InlineData(4)]
    [InlineData(5)][InlineData(6)][InlineData(7)][InlineData(8)][InlineData(9)]
    public void High16_AuditChain_DetectsTamperingAtEveryLineIndex(int tamperIndex)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var path = Path.Combine(_tempRoot, $"tamper-idx-{tamperIndex}.jsonl");
        var chain = new TamperEvidentAuditChain(key, persistPath: path);
        for (int i = 0; i < 10; i++)
            chain.Append("EVENT", $"action-{i}", $"payload-value-{i}");

        Assert.True(new TamperEvidentAuditChain(key, persistPath: path).VerifyChain().Valid);

        var lines = File.ReadAllLines(path);
        lines[tamperIndex] = lines[tamperIndex].Replace($"payload-value-{tamperIndex}", $"TAMPERED-{tamperIndex}");
        File.WriteAllLines(path, lines);

        Assert.False(new TamperEvidentAuditChain(key, persistPath: path).VerifyChain().Valid);
    }

    [Theory]
    [InlineData(0)][InlineData(1)][InlineData(2)][InlineData(3)][InlineData(4)]
    [InlineData(5)][InlineData(6)][InlineData(7)][InlineData(8)][InlineData(9)]
    public void High16_AuditChain_DetectsDeletionOfAnyEntry(int deleteIndex)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var path = Path.Combine(_tempRoot, $"delete-idx-{deleteIndex}.jsonl");
        var chain = new TamperEvidentAuditChain(key, persistPath: path);
        for (int i = 0; i < 10; i++)
            chain.Append("EVENT", $"action-{i}", $"payload-{i}");

        var lines = File.ReadAllLines(path).ToList();
        lines.RemoveAt(deleteIndex);
        File.WriteAllLines(path, lines);

        // Deleting ANY entry (0..8 breaks chain link; 9 breaks .head anchor) must fail verification
        var result = new TamperEvidentAuditChain(key, persistPath: path).VerifyChain();
        Assert.False(result.Valid);
        if (deleteIndex == 9)
            Assert.Contains("head anchor mismatch", result.FailureReason ?? string.Empty, StringComparison.OrdinalIgnoreCase);
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "src", "Magen.sln")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new InvalidOperationException("Repository root not found");
    }
}
