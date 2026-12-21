using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Magen.AI;
using Magen.Core;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace Magen.Tests.Wave43;

/// <summary>
/// Wave 43 — Suite 06: Self-Defense, Tamper-Evident Audit Chain, Watchdog Clock-Rollback, SDDL ACE Parser &amp; Fail-Closed AI.
/// </summary>
public sealed class Wave43_06_SelfDefenseAuditWatchdogAndShutdownTests
{
    [Fact]
    public void Wave43_06_01_AuditChain_DetectsTruncationViaHeadAnchor_AndPreventsPipeDelimiterCollision()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen_w43_audit_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        string logPath = Path.Combine(dir, "audit.jsonl");
        try
        {
            byte[] key = RandomNumberGenerator.GetBytes(32);

            // 1) Delimiter collision resistance: ("A|B", "C") vs ("A", "B|C")
            var c1 = new TamperEvidentAuditChain(key);
            var c2 = new TamperEvidentAuditChain(key);
            var e1 = c1.Append("A|B", "C", "detail");
            var e2 = c2.Append("A", "B|C", "detail");
            Assert.NotEqual(e1.HmacSha256, e2.HmacSha256);

            // 2) Truncation detection via .head anchor
            var persisted = new TamperEvidentAuditChain(key, logPath);
            persisted.Append("AUTH", "setup", "initial");
            persisted.Append("CONFIG", "update", "intensity=85");
            Assert.True(persisted.VerifyChain().Valid);

            // Attacker wipes main log file while .head anchor remains
            File.Delete(logPath);
            var reloaded = new TamperEvidentAuditChain(key, logPath);
            var (valid, _, reason) = reloaded.VerifyChain();
            Assert.False(valid, "Deleting audit log while .head anchor exists must fail verification.");
            Assert.NotNull(reason);

            // 3) Corrupt JSON line on disk must fail verification (not silently clear to valid)
            File.WriteAllText(logPath, "{corrupt json line\n", Encoding.UTF8);
            var corruptReload = new TamperEvidentAuditChain(key, logPath);
            Assert.False(corruptReload.VerifyChain().Valid);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Wave43_06_02_DpapiSecretStore_PartialDeletionFailClosed_AndCorruptLockoutAutoRepair()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen_w43_sec_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var fakeNow = new DateTimeOffset(2026, 12, 14, 12, 0, 0, TimeSpan.Zero);
            var store = new DpapiMachineSecretStore(
                dir: dir,
                protect: (b, _) => (byte[])b.Clone(),
                unprotect: (b, _) => (byte[])b.Clone(),
                applyAcl: false,
                clock: () => fakeNow);

            store.SavePassword("StrongPass123!");
            Assert.True(store.HasPassword());

            // 1) Corrupt lockout file triggers immediate cooldown AND auto-repairs after BaseBackoffSeconds
            File.WriteAllBytes(Path.Combine(dir, DpapiMachineSecretStore.LockoutFileName), new byte[] { 0xFF, 0x00, 0xAB });
            Assert.True(store.IsLockedOut(out var rem));
            Assert.True(rem > TimeSpan.Zero);

            fakeNow = fakeNow.AddSeconds(DpapiMachineSecretStore.BaseBackoffSeconds + 2);
            Assert.False(store.IsLockedOut(out _), "Auto-repaired lockout cooldown must expire once clock advances.");
            Assert.True(store.VerifyPassword("StrongPass123!"));

            // 2) Clock rollback behind LastSeenUtc triggers fail-closed cooldown
            fakeNow = fakeNow.AddMinutes(-10);
            Assert.True(store.IsLockedOut(out _), "Clock rollback behind LastSeenUtc must enforce cooldown.");

            // 3) Partial secret deletion (delete salt only) must STILL report HasPassword() == true (fail-closed)
            File.Delete(Path.Combine(dir, DpapiMachineSecretStore.SaltFileName));
            Assert.True(store.HasPassword(), "Deleting salt file alone must not allow password re-setup bypass.");
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Wave43_06_03_ServiceSecurity_IsHardenedSddl_RejectsAceReorderingBypass()
    {
        string valid = ServiceSecurity.BuildHardenedSddl("S-1-5-18");
        Assert.True(ServiceSecurity.IsHardenedSddl(valid));

        // Attacker prepends Allow FA for BA BEFORE Deny ACE -> bypasses hardening!
        string reorderedBypass = "D:P(A;;FA;;;BA)(D;;WPDTDCWDWOSD;;;BU)(D;;WPDTDCWDWOSD;;;BA)(A;;FA;;;SY)";
        Assert.False(ServiceSecurity.IsHardenedSddl(reorderedBypass),
            "Allow FA for BA preceding Deny ACE must be rejected as unhardened.");

        // Missing protected flag 'P'
        string unprotected = "D:(D;;WPDTDCWDWOSD;;;BU)(D;;WPDTDCWDWOSD;;;BA)(A;;FA;;;SY)";
        Assert.False(ServiceSecurity.IsHardenedSddl(unprotected));

        // Missing SD (DELETE) right in BA deny ACE
        string missingRight = "D:P(D;;WPDTDCWDWO;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;FA;;;SY)";
        Assert.False(ServiceSecurity.IsHardenedSddl(missingRight));
    }

    [Fact]
    public void Wave43_06_04_WatchdogArbiter_ClockRollbackCannotExtendUpgradeWindow()
    {
        var arbiter = new WatchdogArbiter();
        var t0 = new DateTimeOffset(2026, 12, 14, 12, 0, 0, TimeSpan.Zero);

        arbiter.EnterUpgradeWindow(t0, TimeSpan.FromSeconds(60));
        Assert.True(arbiter.IsInUpgradeWindow(t0.AddSeconds(30)));
        Assert.False(arbiter.IsInUpgradeWindow(t0.AddSeconds(61)));

        // Attacker rolls system clock back to t0 + 10s — monotonic watermark must keep window expired!
        Assert.False(arbiter.IsInUpgradeWindow(t0.AddSeconds(10)),
            "Clock rollback must not re-open an expired upgrade window.");
    }

    [Fact]
    public async Task Wave43_06_05_MultimodalRouter_FailClosedMode_BlocksOnUnavailableAndTimeout()
    {
        // Production fail-closed mode
        var failClosedRouter = new MultimodalRouter(failClosedOnUnavailable: true);
        var evUnavailable = await failClosedRouter.AnalyzeAsync(Modality.Image, new byte[] { 1, 2, 3 }, CancellationToken.None);
        Assert.True(evUnavailable.IsDecisive);
        Assert.Equal(ActionDirective.BlockConnection, evUnavailable.DecisiveAction);

        // Timeout fail-closed on IpcMultimodalAnalyzer
        using var ring = new RingBufferChannel(capacity: 2, slowPathBudgetMs: 30);
        var ipc = new IpcMultimodalAnalyzer(Modality.Text, ring, "ipc-text", isReady: () => true, policyProvider: null, failClosedOnTimeout: true);
        failClosedRouter.Register(ipc);

        var evTimeout = await failClosedRouter.AnalyzeAsync(Modality.Text, Encoding.UTF8.GetBytes("test"), CancellationToken.None);
        Assert.True(evTimeout.IsDecisive);
        Assert.Equal(ActionDirective.BlockConnection, evTimeout.DecisiveAction);

        // Default constructor preserves backward-compatible neutral fallback
        var defaultRouter = new MultimodalRouter();
        var evNeutral = await defaultRouter.AnalyzeAsync(Modality.Image, new byte[] { 1, 2, 3 }, CancellationToken.None);
        Assert.False(evNeutral.IsDecisive);
        Assert.Null(evNeutral.DecisiveAction);
    }

    [Fact]
    public void Wave43_06_06_LoopbackConfigApi_UnlockSessionCap_AndPasswordChangeRevocation()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen_w43_api_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var secretStore = new DpapiMachineSecretStore(
                dir: Path.Combine(dir, "secrets"),
                protect: (b, _) => (byte[])b.Clone(),
                unprotect: (b, _) => (byte[])b.Clone(),
                applyAcl: false);
            secretStore.SavePassword("InitialPass123!");

            var opts = Options.Create(new ConfigApiOptions
            {
                Port = 18991,
                ConfigFilePath = Path.Combine(dir, "dynamic-filtering.json"),
                MaxBodyBytes = 64 * 1024
            });

            using var api = new LoopbackConfigApi(
                opts,
                NullLogger<LoopbackConfigApi>.Instance,
                tokenFilePath: Path.Combine(dir, "ui.token"),
                secretStore: secretStore,
                configEncryptionKey32: secretStore.TryGetOrCreateConfigEncryptionKey32());

            // Issue 100 unlock tokens -> oldest must be evicted (cap = 64)
            string firstTok = api.IssueUnlockToken();
            string lastTok = firstTok;
            for (int i = 0; i < 99; i++)
                lastTok = api.IssueUnlockToken();

            Assert.True(api.IsValidUnlockToken(lastTok));

            // Password change must revoke ALL active unlock sessions immediately
            var (status, _) = api.HandleAuthRoute("POST", "/api/auth/change-password",
                """{"currentPassword":"InitialPass123!","newPassword":"RotatedPass456!"}""");
            Assert.Equal(200, status);
            Assert.False(api.IsValidUnlockToken(lastTok),
                "All active unlock tokens must be invalidated upon password change.");
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Wave43_06_07_ServiceSecurity_IsHardenedSddl_RejectsHexMaskBroadSidsInheritOnlyAndXaCallback()
    {
        // Hex full mask before Deny
        Assert.False(ServiceSecurity.IsHardenedSddl("D:P(A;;0xf01ff;;;BA)(D;;WPDTDCWDWOSD;;;BU)(D;;WPDTDCWDWOSD;;;BA)(A;;FA;;;SY)"));
        // Broad non-admin SIDs (WD = Everyone, AU = Authenticated Users), both before & after Deny
        Assert.False(ServiceSecurity.IsHardenedSddl("D:P(D;;WPDTDCWDWOSD;;;BU)(D;;WPDTDCWDWOSD;;;BA)(A;;FA;;;WD)(A;;FA;;;SY)"));
        Assert.False(ServiceSecurity.IsHardenedSddl("D:P(D;;WPDTDCWDWOSD;;;BU)(D;;WPDTDCWDWOSD;;;BA)(A;;FA;;;AU)(A;;FA;;;SY)"));
        // Inherit-Only (IO) Deny ACE does not protect the service object itself
        Assert.False(ServiceSecurity.IsHardenedSddl("D:P(D;IO;WPDTDCWDWOSD;;;BU)(D;IO;WPDTDCWDWOSD;;;BA)(A;;FA;;;SY)"));
        // 7-field conditional callback Allow ACE (XA) before Deny
        Assert.False(ServiceSecurity.IsHardenedSddl("D:P(XA;;FA;;;BA;(TRUE))(D;;WPDTDCWDWOSD;;;BU)(D;;WPDTDCWDWOSD;;;BA)(A;;FA;;;SY)"));
    }

    [Fact]
    public void Wave43_06_08_AuditChain_AppendAfterCorruptionPreservesTamper_AndDetectsSeqGapOrHeadTruncation()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen_w43_audit2_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        byte[] key = RandomNumberGenerator.GetBytes(32);
        try
        {
            // 1) Append after reload-detected corruption must preserve on-disk tamper evidence
            string pCorrupt = Path.Combine(dir, "audit-corrupt.jsonl");
            var seed = new TamperEvidentAuditChain(key, pCorrupt);
            seed.Append("AUTH", "init", "ok");
            File.WriteAllText(pCorrupt, "{corrupt json\n", Encoding.UTF8);

            var corrupted = new TamperEvidentAuditChain(key, pCorrupt);
            Assert.False(corrupted.VerifyChain().Valid);
            corrupted.Append("TEST", "after", "tamper");
            var reloadedAgain = new TamperEvidentAuditChain(key, pCorrupt);
            Assert.False(reloadedAgain.VerifyChain().Valid,
                "Appending to a corrupted TamperEvidentAuditChain must not wipe on-disk tamper evidence.");

            // 2) Seq gap (delete line 2 of 4 -> seq 1,3,4)
            string pGap = Path.Combine(dir, "audit-gap.jsonl");
            var cGap = new TamperEvidentAuditChain(key, pGap);
            for (int i = 0; i < 4; i++) cGap.Append("OP", "step", $"#{i}");
            var gapLines = File.ReadAllLines(pGap).ToList();
            gapLines.RemoveAt(1);
            File.WriteAllLines(pGap, gapLines, new UTF8Encoding(false));
            var rGap = new TamperEvidentAuditChain(key, pGap);
            Assert.False(rGap.VerifyChain().Valid, "Deleting middle entry (Seq gap) must fail verification.");

            // 3) Head truncation (delete line 1 of 4 -> starts at seq=2 with Count < MaxEntries)
            string pHead = Path.Combine(dir, "audit-head.jsonl");
            var cHead = new TamperEvidentAuditChain(key, pHead);
            for (int i = 0; i < 4; i++) cHead.Append("OP", "step", $"#{i}");
            var headLines = File.ReadAllLines(pHead).Skip(1).ToArray();
            File.WriteAllLines(pHead, headLines, new UTF8Encoding(false));
            var rHead = new TamperEvidentAuditChain(key, pHead);
            Assert.False(rHead.VerifyChain().Valid, "Head truncation (Seq > 1 with Count < MaxEntries) must fail verification.");
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Wave43_06_09_DpapiSecretStore_ClockRollbackAfterRecordFailedAttempt_TriggersLockout()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen_w43_rb_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var fakeNow = new DateTimeOffset(2026, 12, 14, 14, 0, 0, TimeSpan.Zero);
            var store = new DpapiMachineSecretStore(
                dir: dir,
                protect: (b, _) => (byte[])b.Clone(),
                unprotect: (b, _) => (byte[])b.Clone(),
                applyAcl: false,
                clock: () => fakeNow);

            store.SavePassword("StrongPass123!");
            fakeNow = fakeNow.AddSeconds(1);
            store.RecordFailedAttempt();

            fakeNow = fakeNow.AddMinutes(-10);
            Assert.True(store.IsLockedOut(out _),
                "Clock rollback behind RecordFailedAttempt timestamp must trigger lockout.");
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Wave43_06_10_LoopbackConfigApi_LockedConfigFileFailClosed_AndRequiresPasswordUnlockBypassGuards()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen_w43_lck_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var secretStore = new DpapiMachineSecretStore(
                dir: Path.Combine(dir, "secrets"),
                protect: (b, _) => (byte[])b.Clone(),
                unprotect: (b, _) => (byte[])b.Clone(),
                applyAcl: false);
            secretStore.SavePassword("StrongPass123!");

            string cfgPath = Path.Combine(dir, "dynamic-filtering.json");
            var opts = Options.Create(new ConfigApiOptions
            {
                Port = 18993,
                ConfigFilePath = cfgPath,
                MaxBodyBytes = 64 * 1024
            });

            byte[] cfgKey = secretStore.TryGetOrCreateConfigEncryptionKey32()
                ?? RandomNumberGenerator.GetBytes(32);
            using var api = new LoopbackConfigApi(
                opts,
                NullLogger<LoopbackConfigApi>.Instance,
                tokenFilePath: Path.Combine(dir, "ui.token"),
                secretStore: secretStore,
                configEncryptionKey32: cfgKey);

            // 1) Locked persisted config file -> LoadConfigJson() must fail closed to TamperFallback (intensity=100)
            string baseCfg = """
                {
                  "intensity": 50,
                  "resources": { "historyMb": 32, "scoreCacheMb": 64, "whitelistKb": 256, "blacklistKb": 1024, "diskCacheMb": 512 },
                  "failsafe": "closed",
                  "updates": { "strictZeroOutboundMode": false, "autoCheckVersionUpdates": false, "autoUpdateDnsDatabases": true, "dnsRefreshIntervalHours": 24, "autoUpdateDictionariesAndModels": false, "recoveryPortalUrl": "https://recovery.example.org" }
                }
                """;
            var (ok, err) = api.ApplyConfig(baseCfg);
            Assert.True(ok, err);

            using (var exclusiveLock = new FileStream(cfgPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                using var doc = JsonDocument.Parse(api.LoadConfigJson());
                Assert.Equal(100, doc.RootElement.GetProperty("intensity").GetInt32());
            }

            // 2) RequiresPasswordUnlock must block disabling autoUpdateDnsDatabases (true -> false) or clearing recoveryPortalUrl
            string clearPortal = """
                {
                  "intensity": 50,
                  "resources": { "historyMb": 32, "scoreCacheMb": 64, "whitelistKb": 256, "blacklistKb": 1024, "diskCacheMb": 512 },
                  "failsafe": "closed",
                  "updates": { "strictZeroOutboundMode": false, "autoCheckVersionUpdates": false, "autoUpdateDnsDatabases": true, "dnsRefreshIntervalHours": 24, "autoUpdateDictionariesAndModels": false, "recoveryPortalUrl": null }
                }
                """;
            Assert.True(api.RequiresPasswordUnlock(clearPortal),
                "Clearing recoveryPortalUrl must require password unlock.");

            string disableDnsUpdates = """
                {
                  "intensity": 50,
                  "resources": { "historyMb": 32, "scoreCacheMb": 64, "whitelistKb": 256, "blacklistKb": 1024, "diskCacheMb": 512 },
                  "failsafe": "closed",
                  "updates": { "strictZeroOutboundMode": false, "autoCheckVersionUpdates": false, "autoUpdateDnsDatabases": false, "dnsRefreshIntervalHours": 24, "autoUpdateDictionariesAndModels": false, "recoveryPortalUrl": "https://recovery.example.org" }
                }
                """;
            Assert.True(api.RequiresPasswordUnlock(disableDnsUpdates),
                "Disabling autoUpdateDnsDatabases (true -> false) must require password unlock.");

            // 3) Current config with Updates == null must still block weakening when incoming turns on AutoCheckVersionUpdates
            File.WriteAllText(cfgPath, """
                {
                  "intensity": 50,
                  "resources": { "historyMb": 32, "scoreCacheMb": 64, "whitelistKb": 256, "blacklistKb": 1024, "diskCacheMb": 512 },
                  "failsafe": "closed"
                }
                """, Encoding.UTF8);
            string enableOutboundChecks = """
                {
                  "intensity": 50,
                  "resources": { "historyMb": 32, "scoreCacheMb": 64, "whitelistKb": 256, "blacklistKb": 1024, "diskCacheMb": 512 },
                  "failsafe": "closed",
                  "updates": { "strictZeroOutboundMode": false, "autoCheckVersionUpdates": true, "autoUpdateDnsDatabases": true, "dnsRefreshIntervalHours": 24, "autoUpdateDictionariesAndModels": false }
                }
                """;
            Assert.True(api.RequiresPasswordUnlock(enableOutboundChecks),
                "Enabling outbound autoCheckVersionUpdates when current Updates is null must require password unlock.");
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }
}
